//! Execute CLI requests and observe retained job output.

use super::{
    DaemonCommand, ExecCommand, Invocation, Method, delegate, error_detail_with_id, grants, info,
    input, invocation, jobs, nodes, retry_delay, retry_observation, runner_defaults, setup, text,
    views::{print, submission_receipt, terminal_message},
    wait,
};
use aster_cli_kit::{Ctx, Error, Result};
use aster_exec_client::*;
use serde_json::{Value, json};

pub(crate) async fn run(ctx: &Ctx, command: ExecCommand, origin: &crate::OriginArgs) -> Result<()> {
    let mut follow = false;
    let mut idle = None;
    let mut tail_lines = None;
    let mut submission = None;
    #[cfg(feature = "workspace-transfer")]
    let mut workspace_source = None;
    let call = match command {
        ExecCommand::Nodes { refresh } => return nodes::run(ctx, refresh).await,
        ExecCommand::Info { node } => return info::run(ctx, node).await,
        ExecCommand::Alias { name, node } => return info::alias(ctx, name, node),
        ExecCommand::List { all, refresh } => return jobs::list(ctx, all, refresh, origin).await,
        ExecCommand::Whoami => {
            #[cfg(unix)]
            {
                let profile =
                    aster_config::load(&ctx.home)?.selected_profile_name(ctx.profile.as_deref());
                aster_config::validate_profile_name(&profile)?;
                let path = crate::broker_client::node_key_path(ctx, &profile);
                let key = crate::broker_client::load_node_key(&path)?;
                print(
                    ctx,
                    &json!({
                        "profile": profile,
                        "node_id": key.public_key_hex(),
                        "key_file": path,
                    }),
                )?;
                return Ok(());
            }
            #[cfg(not(unix))]
            return Err(Error::usage("Exec requires Unix"));
        }
        ExecCommand::Setup(args) => return setup::run(ctx, args),
        ExecCommand::Grant(args) => return grants::publish(ctx, args, false).await,
        ExecCommand::Revoke(args) => return grants::publish(ctx, args, true).await,
        ExecCommand::Check { node, target } => {
            let value = match crate::broker_client::call(
                ctx,
                invocation(
                    node.clone(),
                    Method::Capabilities,
                    TargetRefV1 { target_id: target },
                )?,
            )
            .await
            {
                Ok(value) => value,
                Err(error) => {
                    nodes::remember_failure(ctx, &info::resolve(ctx, &node)?, &error)?;
                    return Err(error);
                }
            };
            let capabilities: TargetCapabilitiesV1 = serde_json::from_value(value.clone())?;
            nodes::remember_check(ctx, &info::resolve(ctx, &node)?, &capabilities)?;
            print(ctx, &value)?;
            if !capabilities.backend_ready {
                return Err(Error::new(
                    aster_cli_kit::ErrorKind::Unavailable,
                    capabilities
                        .unavailable_reason
                        .unwrap_or_else(|| "target backend is not ready".into()),
                ));
            }
            return Ok(());
        }
        ExecCommand::Daemon(command) => {
            use crate::broker::Lifecycle;
            let intent = match command {
                DaemonCommand::Foreground => Lifecycle::Foreground,
                DaemonCommand::Status => Lifecycle::Status,
                DaemonCommand::Stop => Lifecycle::Stop,
                DaemonCommand::Restart => Lifecycle::Restart,
            };
            return crate::broker::lifecycle(ctx, intent).await;
        }
        ExecCommand::Targets { node } => invocation(node, Method::Targets, ())?,
        ExecCommand::Capabilities { node, target } => invocation(
            node,
            Method::Capabilities,
            TargetRefV1 { target_id: target },
        )?,
        ExecCommand::Run {
            node,
            target,
            cwd,
            execution_profile,
            request_id,
            stdin,
            timeout_ms,
            detach: _,
            follow: follow_output,
            output_idle,
            tail,
            on_behalf_of,
            principal,
            print_request_digest,
            #[cfg(feature = "workspace-transfer")]
            workspace,
            command,
        } => {
            #[cfg(feature = "workspace-transfer")]
            {
                workspace_source = workspace;
            }
            idle = output_idle;
            follow = follow_output || idle.is_some();
            if let Some(limit) = tail {
                if !follow {
                    return Err(Error::usage("--tail needs --follow or --output-idle"));
                }
                tail_lines = Some(tail_limit(ctx, limit)?);
            }
            let input = input::read(stdin)?;
            let (target, cwd) = runner_defaults(ctx, &node, target, cwd)?;
            let mut req = request(target, cwd, &command[0], command[1..].to_vec());
            req.stdin_bytes = input;
            req.profile = execution_profile;
            req.execution_timeout_ms = timeout_ms;
            if let Some(id) = request_id {
                req.request_id = id;
            }
            req.validate()?;
            if print_request_digest {
                return print(
                    ctx,
                    &json!({
                        "request_id": req.request_id,
                        "request_digest": hex::encode(req.on_behalf_digest()?),
                    }),
                );
            }
            if let (Some(path), Some(principal)) = (on_behalf_of, principal) {
                let chain = delegate::read_chain(&path)?;
                req = req.on_behalf(principal, chain);
                req.validate()?;
            }
            // Raw follow keeps successful pipes byte-exact, and structured
            // callers read the durable ID from the receipt. A stderr progress
            // line would be interleaved by a harness running `2>&1` and would
            // precede the JSON. A plain human submission still prints it so a
            // failed submission names the ID to reconcile.
            if !follow && !ctx.structured() {
                eprintln!("request_id: {}", req.request_id);
            }
            submission = Some((req.request_id.clone(), node.clone()));
            invocation(node, Method::Submit, req)?
        }
        ExecCommand::Status { node, target, job } => {
            let (node, job) = jobs::resolve(ctx, node, target, job)?;
            invocation(node, Method::Status, job)?
        }
        ExecCommand::Output {
            node,
            target,
            job,
            cursor,
            tail,
        } => {
            let (node, job) = jobs::resolve(ctx, node, target, job)?;
            if let Some(limit) = tail {
                let limit = tail_limit(ctx, limit)?;
                return output_tail(ctx, &node, &job, limit).await;
            }
            if !ctx.structured() {
                return output_text(ctx, &node, &job, cursor).await;
            }
            invocation(
                node,
                Method::Output,
                OutputRequestV1 {
                    job,
                    cursor,
                    max_bytes: MAX_PAGE_BYTES,
                },
            )?
        }
        ExecCommand::Cancel { node, target, job } => {
            let (node, job) = jobs::resolve(ctx, node, target, job)?;
            invocation(
                node,
                Method::Cancel,
                CancelRequestV1 {
                    job,
                    grace_ms: None,
                },
            )?
        }
        ExecCommand::Watch {
            node,
            target,
            job,
            cursor,
            output_idle,
            tail,
        } => {
            let (node, job) = jobs::resolve(ctx, node, target, job)?;
            let Some(limit) = tail else {
                return watch(ctx, node, job, cursor, None, output_idle, None).await;
            };
            let limit = tail_limit(ctx, limit)?;
            let tail = text::read_tail(ctx, &node, &job, limit).await?;
            if let Some(head) = tail.missing_before {
                eprintln!("job {}: {}", job.job_id, text::missing_notice(head));
            }
            if tail.status.state.is_terminal() {
                text::write_lines(tail.lines.into_lines())?;
                println!(
                    "{}",
                    text::status_line(&tail.status, &info::host_name(ctx, &node), None)
                );
                return terminal_outcome(&tail.status);
            }
            return watch(
                ctx,
                node,
                job,
                tail.end,
                None,
                output_idle,
                Some(tail.lines),
            )
            .await;
        }
    };
    let call = Invocation {
        node: info::resolve(ctx, &call.node)?,
        ..call
    };
    let node = call.node.clone();
    let method = call.method.clone();
    let result = async {
        Ok::<_, Error>(if method == Method::Submit {
            #[cfg(feature = "workspace-transfer")]
            {
                if let Some(source) = workspace_source {
                    jobs::submit_workspace_origin(ctx, call, origin.capture("cli")?, source).await?
                } else {
                    jobs::submit_origin(ctx, call, origin.capture("cli")?).await?
                }
            }
            #[cfg(not(feature = "workspace-transfer"))]
            {
                jobs::submit_origin(ctx, call, origin.capture("cli")?).await?
            }
        } else {
            crate::broker_client::call(ctx, call).await?
        })
    }
    .await;
    // The broker writes the durable entry before its capabilities call, so
    // every failure after a submission starts — the call, the job-reference
    // parse and the follow watch — carries the ID a retry must reuse.
    let submission_id = submission
        .as_ref()
        .map(|(request_id, _)| request_id.clone());
    let with_submission_id = |error: Error| match submission_id.as_deref() {
        Some(request_id) => submission_failure(error, request_id),
        None => error,
    };
    let mut value = match result {
        Ok(value) => value,
        Err(error) => {
            if follow
                && !ctx.structured()
                && let Some(request_id) = submission_id.as_deref()
            {
                eprintln!("request_id: {request_id}");
            }
            return Err(with_submission_id(error));
        }
    };
    if method == Method::Status {
        let status: JobStatusV1 = serde_json::from_value(value.clone())?;
        jobs::observe(ctx, &node, status.clone())?;
        if !ctx.structured() {
            println!(
                "{}",
                text::status_line(&status, &info::host_name(ctx, &node), None)
            );
            return Ok(());
        }
    }
    let submitted_job = if follow {
        Some(
            serde_json::from_value::<JobRefV1>(value.clone())
                .map_err(Error::from)
                .map_err(with_submission_id)?,
        )
    } else {
        None
    };
    if let Some((request_id, reference)) = submission {
        value = submission_receipt(value, &request_id, &node, &reference);
    }
    if let Some(job) = submitted_job {
        let tail = tail_lines.map(|limit| text::TailLines::new(limit, true));
        return watch(ctx, node, job, 0, Some(value), idle, tail)
            .await
            .map_err(|error| {
                // A terminal job outcome is a certain result: it carries the
                // remote exit code and must not invite a caller to reconcile
                // (and re-run) the command. Only uncertain watch and stream
                // failures carry the submission id; that includes
                // post-terminal-but-incomplete output, which is an uncertain
                // observation even though the job itself is terminal.
                if is_terminal_job_outcome(&error) {
                    error
                } else {
                    with_submission_id(error)
                }
            });
    }
    if method == Method::Targets {
        ctx.emit_value_columns(&value, &["target_id"])?;
    } else {
        print(ctx, &value)?;
    }
    Ok(())
}

async fn watch(
    ctx: &Ctx,
    node: String,
    job: JobRefV1,
    mut cursor: u64,
    submitted: Option<Value>,
    output_idle: Option<std::time::Duration>,
    mut tail: Option<text::TailLines>,
) -> Result<()> {
    // A watch attached by `exec run` tolerates a slid cursor: the event stream
    // names the gap and re-bases, like the follow path. `exec wait` resumes
    // from a cursor the caller chose, so a slid window is refused there and
    // the error names the retained head to resume from.
    let tolerate_slid = submitted.is_some();
    let mut events = aster_cli_kit::structured::EventWriter::new(ctx);
    if ctx.structured()
        && let Some(job) = submitted
    {
        events.submitted(&job)?;
    }
    let mut failure_deadline = None;
    let mut failures = 0usize;
    let mut output = text::Output::new();
    // The idle window is armed once and carried across stream reconnects: a
    // reconnect is not new output, and re-arming a fresh interval would push
    // the deadline past the server's watch limit whenever the interval is at
    // least as long as that limit.
    let mut idle = wait::OutputIdle::new(output_idle);
    loop {
        let deadline = *failure_deadline.get_or_insert_with(|| {
            tokio::time::Instant::now() + std::time::Duration::from_secs(15)
        });
        let result: Result<JobStatusV1> = async {
            let request = WatchRequestV1 {
                job: job.clone(),
                cursor,
            };
            let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
            let mut stream =
                retry_observation(budget, |_| crate::broker_client::follow(ctx, &node, &request)).await?;
            let mut last_status: Option<JobStatusV1> = None;
            // A stream that reconnects onto a quiet job publishes no event, so
            // arm the idle window from the snapshot this connection starts
            // with. An already-armed window stays armed: only a recovery from
            // falling behind re-arms it. A cursor behind the head does not arm
            // until the backlog arrives and the event batch arms it. Watches
            // without --output-idle pay no extra call.
            if output_idle.is_some() {
                let (head, _) = watch_snapshot(ctx, &node, &job, cursor, tolerate_slid).await?;
                idle.snapshot(cursor, head.output_cursor);
            }
            loop {
                // Preserve partial frame reads while the idle check uses another RPC.
                let next = stream.next();
                tokio::pin!(next);
                let reply = loop {
                    tokio::select! {
                        biased;
                        reply = &mut next => break reply?,
                        _ = idle.elapsed() => {
                            let (status, caught_up) =
                                watch_snapshot(ctx, &node, &job, cursor, tolerate_slid).await?;
                            jobs::observe(ctx, &node, status.clone())?;
                            if caught_up {
                                return Ok(status);
                            }
                            idle.catching_up();
                            last_status = Some(status);
                            continue;
                        }
                    }
                };
                if reply["finished"] == true {
                    let status = last_status.clone().ok_or_else(|| {
                        Error::new(
                            aster_cli_kit::ErrorKind::Unavailable,
                            "watch ended before a terminal result",
                        )
                    })?;
                    if status.state.is_terminal() && cursor >= status.output_cursor {
                        return Ok(status);
                    }
                    return Err(Error::new(
                        aster_cli_kit::ErrorKind::Unavailable,
                        "watch ended before complete terminal output",
                    ));
                }
                let event: JobEventV1 = serde_json::from_value(reply["event"].clone())?;
                match &event {
                    JobEventV1::OutputChunk(chunk) => {
                        if chunk.sequence < cursor {
                            continue;
                        }
                        if chunk.sequence > cursor {
                            // The retained window slid past this cursor, so the
                            // server starts its stream at the head. Name the
                            // loss, then follow the head: the caller still gets
                            // every byte that remains and the exit status.
                            output.finish()?;
                            if ctx.structured() {
                                events.emit(&json!({"kind":"output_truncated", "job":job, "dropped_before":chunk.sequence}))?;
                            } else {
                                eprintln!(
                                    "job {}: output before sequence {} was not retained; continuing at sequence {}",
                                    job.job_id, cursor, chunk.sequence
                                );
                            }
                            cursor = chunk.sequence;
                        }
                        if ctx.structured() {
                            events.emit(&event)?;
                        } else if let Some(tail) = tail.as_mut() {
                            tail.push(chunk.stream, &chunk.bytes);
                        } else {
                            output.write(chunk.stream, &chunk.bytes)?;
                        }
                        idle.output(&chunk.bytes);
                        cursor = cursor
                            .checked_add(1)
                            .ok_or_else(|| Error::usage("watch cursor overflow"))?;
                    }
                    JobEventV1::StateChanged(status) => {
                        if status.job != job {
                            return Err(Error::new(
                                aster_cli_kit::ErrorKind::Failure,
                                "watch returned a different job",
                            ));
                        }
                        let state_changed = last_status
                            .as_ref()
                            .is_none_or(|previous| previous.state != status.state);
                        if state_changed {
                            jobs::observe(ctx, &node, (**status).clone())?;
                        }
                        if ctx.structured() {
                            events.emit(&event)?;
                        }
                        last_status = Some((**status).clone());
                    }
                }
                if let Some(status) = &last_status {
                    idle.snapshot(cursor, status.output_cursor);
                }
                failure_deadline = None;
                failures = 0;
            }
        }
        .await;
        let error = match result {
            Ok(status) => {
                output.finish()?;
                // A tail ends with its lines and one closing line on stdout,
                // which also carries what the idle line would say.
                if let Some(lines) = tail.take() {
                    text::write_lines(lines.into_lines())?;
                    let idle_cursor = (!status.state.is_terminal()).then_some(cursor);
                    println!(
                        "{}",
                        text::status_line(&status, &info::host_name(ctx, &node), idle_cursor)
                    );
                } else if output_idle.is_some() {
                    let reason = if status.state.is_terminal() {
                        "terminal"
                    } else {
                        "output_idle"
                    };
                    if ctx.structured() {
                        events.emit(&json!({"kind":"wait_return", "return_reason":reason, "job":job, "state":status.state, "next_cursor":cursor}))?;
                    } else if !status.state.is_terminal() {
                        eprintln!(
                            "job {}: output idle; still {:?}; next cursor {}",
                            job.job_id, status.state, cursor
                        );
                    }
                }
                if !status.state.is_terminal() {
                    return Ok(());
                }
                return terminal_outcome(&status);
            }
            Err(error) => error,
        };
        let Some(delay) = retry_delay(&error, failures == 0) else {
            output.finish()?;
            return Err(flush_tail(tail, error));
        };
        let deadline = *failure_deadline.get_or_insert_with(|| {
            tokio::time::Instant::now() + std::time::Duration::from_secs(15)
        });
        if tokio::time::Instant::now() + delay >= deadline {
            output.finish()?;
            return Err(flush_tail(tail, error));
        }
        tracing::debug!(target:"ax_exec_profile",cursor,retry_delay_ms=delay.as_millis() as u64,"resuming existing job watch");
        failures += 1;
        tokio::time::sleep(delay).await;
    }
}

/// A watch that fails before its job ends still prints the lines it held,
/// without a closing line: the job's outcome is not known.
fn flush_tail(tail: Option<text::TailLines>, error: Error) -> Error {
    if let Some(lines) = tail
        && let Err(write) = text::write_lines(lines.into_lines())
    {
        return write.into();
    }
    error
}

/// A terminal job's outcome as the command result: success, or a failure
/// that carries the remote exit code `main` turns into the exit status.
fn terminal_outcome(status: &JobStatusV1) -> Result<()> {
    if status.state == JobStateV1::Succeeded {
        return Ok(());
    }
    let message = terminal_message(
        &status.job.job_id,
        status.state,
        status.exit_code,
        status.signal,
    );
    let code = terminal_exit_code(status.state, status.exit_code, status.signal);
    Err(Error::new(aster_cli_kit::ErrorKind::Failure, message)
        .with_details(json!({"remote_job_exit_code":code})))
}

/// `--tail` prints lines of text, which no page or event shape addresses:
/// those count whole frames by sequence, and a line can start mid-frame.
fn tail_limit(ctx: &Ctx, limit: u32) -> Result<usize> {
    if ctx.structured() {
        return Err(Error::usage(
            "--tail prints text; drop --json/--format, or page structured output with --cursor",
        ));
    }
    Ok(limit as usize)
}

/// One output page as decoded bytes on the streams they were captured from,
/// then a stderr line when the page is not the whole retained output.
async fn output_text(ctx: &Ctx, node: &str, job: &JobRefV1, cursor: u64) -> Result<()> {
    let page: OutputPageV1 = serde_json::from_value(
        crate::broker_client::call(
            ctx,
            invocation(
                node.into(),
                Method::Output,
                OutputRequestV1 {
                    job: job.clone(),
                    cursor,
                    max_bytes: MAX_PAGE_BYTES,
                },
            )?,
        )
        .await?,
    )?;
    let mut output = text::Output::new();
    for chunk in &page.chunks {
        output.write(chunk.stream, &chunk.bytes)?;
    }
    output.finish()?;
    if let Some(notice) = text::page_notice(&job.job_id, cursor, &page) {
        eprintln!("{notice}");
    }
    Ok(())
}

/// The last lines of retained output and the closing status line. Reading
/// output never fails on the job's outcome, so the exit status is success.
async fn output_tail(ctx: &Ctx, node: &str, job: &JobRefV1, limit: usize) -> Result<()> {
    let tail = text::read_tail(ctx, node, job, limit).await?;
    if let Some(head) = tail.missing_before {
        eprintln!("job {}: {}", job.job_id, text::missing_notice(head));
    }
    text::write_lines(tail.lines.into_lines())?;
    println!(
        "{}",
        text::status_line(&tail.status, &info::host_name(ctx, node), None)
    );
    Ok(())
}

/// The snapshot form a watch uses: the run path tolerates a slid cursor, the
/// explicit-wait path refuses it with the retained head to resume from.
async fn watch_snapshot(
    ctx: &Ctx,
    node: &str,
    job: &JobRefV1,
    cursor: u64,
    tolerate_slid: bool,
) -> Result<(JobStatusV1, bool)> {
    if tolerate_slid {
        wait::snapshot_tolerating_slid(ctx, node, job, cursor).await
    } else {
        wait::snapshot(ctx, node, job, cursor).await
    }
}

/// Whether an error is a certain terminal job outcome (as opposed to an
/// uncertain submission or observation failure). The remote exit code detail is
/// the exit-status carrier `main` reads; only the terminal branch sets it.
fn is_terminal_job_outcome(error: &Error) -> bool {
    error
        .details()
        .and_then(|details| details.get("remote_job_exit_code"))
        .is_some()
}

/// A failed submission that may have left a durable entry carries the same
/// request ID a retry must reuse. The human error text is unchanged; the ID is
/// structured error detail (visible under `--format json`).
pub(super) fn submission_failure(error: Error, request_id: &str) -> Error {
    error_detail_with_id(error, "request_id", request_id)
}

pub(super) fn terminal_exit_code(
    state: JobStateV1,
    exit_code: Option<i32>,
    signal: Option<i32>,
) -> u8 {
    if let Some(code) = exit_code.filter(|code| (1..=255).contains(code)) {
        return code as u8;
    }
    if let Some(signal) = signal.filter(|signal| (1..=127).contains(signal)) {
        return (128 + signal) as u8;
    }
    match state {
        JobStateV1::Succeeded => 0,
        JobStateV1::TimedOut => 124,
        JobStateV1::Cancelled => 130,
        _ => 125,
    }
}
