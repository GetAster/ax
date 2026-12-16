//! Caller-local journal. Never synchronize requests, credentials or action chains.
use super::{Invocation, Method, invocation};
use crate::exec_protocol::now_ms;
use crate::journal::jobs::{self as storage, Command, Entry};
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use aster_exec_client::{ExecRequestV1, JobRefV1, JobStatusV1, TargetCapabilitiesV1, TargetRefV1};
use serde_json::{Value, json};
#[cfg(feature = "workspace-transfer")]
use std::path::PathBuf;

fn caller(ctx: &Ctx) -> Result<String> {
    #[cfg(unix)]
    {
        let profile = aster_config::load(&ctx.home)?.selected_profile_name(ctx.profile.as_deref());
        aster_config::validate_profile_name(&profile)?;
        Ok(
            crate::broker_client::load_node_key(&crate::broker_client::node_key_path(
                ctx, &profile,
            ))?
            .public_key_hex(),
        )
    }
    #[cfg(not(unix))]
    let _ = ctx;
    #[cfg(not(unix))]
    Err(Error::usage("Exec currently requires Unix"))
}

fn key(caller: &str, node: &str, request_id: &str) -> String {
    format!("{caller}/{node}/{request_id}")
}

fn call(ctx: &Ctx, command: Command) -> Result<Value> {
    let started = std::time::Instant::now();
    #[cfg(unix)]
    if let Some(result) = crate::broker_client::journal_call(ctx, &command)? {
        tracing::debug!(target: "ax_exec_profile", journal_ms = started.elapsed().as_secs_f64()*1000.0, broker = true, "job journal call");
        return Ok(result);
    }
    let result = storage::Journal::open(ctx)?.execute(command);
    tracing::debug!(target: "ax_exec_profile", journal_ms = started.elapsed().as_secs_f64()*1000.0, broker = false, "job journal call");
    result
}

fn read(ctx: &Ctx, id: &str) -> Result<Entry> {
    Ok(serde_json::from_value(call(
        ctx,
        Command::Get { id: id.into() },
    )?)?)
}
fn prepare(ctx: &Ctx, entry: Entry) -> Result<Entry> {
    Ok(serde_json::from_value(call(
        ctx,
        Command::Reserve {
            entry: Box::new(entry),
        },
    )?)?)
}

/// Record the immutable request before any network operation. Only exact retries
/// within the original advertised reservation horizon may be sent again.
pub(super) async fn submit_origin(
    ctx: &Ctx,
    call: Invocation,
    origin: crate::origin::Origin,
) -> Result<Value> {
    submit_with_origin(ctx, call, origin, |call| {
        crate::broker_client::call(ctx, call)
    })
    .await
}

#[cfg(feature = "workspace-transfer")]
pub(super) async fn submit_workspace_origin(
    ctx: &Ctx,
    call: Invocation,
    origin: crate::origin::Origin,
    source: PathBuf,
) -> Result<Value> {
    submit_with_origin(ctx, call, origin, |call| {
        let source = source.clone();
        async move {
            if call.method != Method::Submit {
                return crate::broker_client::call(ctx, call).await;
            }
            let request: ExecRequestV1 = serde_json::from_value(call.request.clone())?;
            let result = crate::workspace_client::push(
                ctx,
                &crate::workspace_client::PushOptions {
                    node: call.node,
                    source,
                    to: request.cwd.clone(),
                    id: Some(request.request_id.clone()),
                    git: false,
                    directory: false,
                    exclude: vec![],
                    include: vec![],
                    allow_sensitive: vec![],
                    delete: false,
                    delete_path: vec![],
                    dry_run: false,
                    durability: Default::default(),
                },
                Some(request),
            )
            .await?;
            result.get("job").cloned().ok_or_else(|| {
                Error::new(
                    ErrorKind::Failure,
                    "verified transfer did not return a job reference",
                )
            })
        }
    })
    .await
}

async fn submit_with_origin<F, Fut>(
    ctx: &Ctx,
    call: Invocation,
    origin: crate::origin::Origin,
    mut rpc: F,
) -> Result<Value>
where
    F: FnMut(Invocation) -> Fut,
    Fut: std::future::Future<Output = Result<Value>>,
{
    let request: ExecRequestV1 = serde_json::from_value(call.request.clone())?;
    request.validate()?;
    // Normalize hex IDs: spelling/case must not bypass immutable request checks.
    let node = super::info::resolve(ctx, &call.node)?;
    let local_cwd = origin.workspace.clone();
    let entry = Entry {
        caller: caller(ctx)?,
        node: node.clone(),
        local_cwd,
        origin: Some(origin),
        request,
        created_at_ms: now_ms(),
        retry_until_ms: None,
        job: None,
        status: None,
        observed_at_ms: None,
    };
    let entry = prepare(ctx, entry)?;
    let id = key(&entry.caller, &entry.node, &entry.request.request_id);
    if let Some(job) = entry.job {
        return Ok(serde_json::to_value(job)?);
    }
    if entry.retry_until_ms.is_none() {
        let caps: TargetCapabilitiesV1 = serde_json::from_value(
            rpc(invocation(
                node.clone(),
                Method::Capabilities,
                TargetRefV1 {
                    target_id: entry.request.target_id.clone(),
                },
            )?)
            .await?,
        )?;
        if entry
            .request
            .stdin_bytes
            .as_ref()
            .is_some_and(|bytes| bytes.len() as u64 > caps.max_stdin_bytes)
        {
            return Err(Error::usage(format!(
                "stdin exceeds the target's {}-byte limit; move files with `ax workspace push`, not stdin (no job submitted)",
                caps.max_stdin_bytes
            )));
        }
        // Anchor the horizon before submit; never extend it on a later retry.
        // Zero advertises no age-based pruning, so the reservation has no
        // expiry instead of one anchored to a window the target never enforces.
        let retention = caps.request_retention_ms;
        let until_ms = if retention == 0 {
            u64::MAX
        } else {
            now_ms().saturating_add(retention.saturating_sub(60_000))
        };
        self::call(
            ctx,
            Command::Horizon {
                id: id.clone(),
                until_ms,
            },
        )?;
    }
    let current = read(ctx, &id)?;
    if now_ms() >= current.retry_until_ms.unwrap_or(0) {
        return Err(Error::usage(
            "request reservation horizon expired; reconcile the original job before submitting more work",
        ));
    }
    let value = rpc(Invocation { node, ..call }).await?;
    let job: JobRefV1 = serde_json::from_value(value.clone())?;
    if job.target_id != entry.request.target_id {
        return Err(Error::new(
            ErrorKind::Failure,
            "submit returned a job for a different target; acceptance remains unconfirmed",
        ));
    }
    self::call(ctx, Command::Attach { id, job })?;
    Ok(value)
}

pub(super) fn observe(ctx: &Ctx, node: &str, status: JobStatusV1) -> Result<()> {
    let caller = caller(ctx)?;
    let node = super::info::resolve(ctx, node)?;
    call(
        ctx,
        Command::Observe {
            caller,
            node,
            status: Box::new(status),
            at_ms: now_ms(),
        },
    )?;
    Ok(())
}

pub(super) fn resolve(
    ctx: &Ctx,
    node: Option<String>,
    target: Option<String>,
    job_id: String,
) -> Result<(String, JobRefV1)> {
    let node = node.map(|n| super::info::resolve(ctx, &n)).transpose()?;
    if let (Some(node), Some(target_id)) = (&node, &target) {
        return Ok((
            node.clone(),
            JobRefV1 {
                job_id,
                target_id: target_id.clone(),
            },
        ));
    }
    let mut matches = Vec::new();
    if storage::exists(ctx)? {
        let caller = caller(ctx)?;
        let entries: Vec<Entry> = serde_json::from_value(call(
            ctx,
            Command::List {
                caller,
                cwd: None,
                job_id: Some(job_id.clone()),
            },
        )?)?;
        matches = entries
            .into_iter()
            .filter_map(|e| e.job.map(|job| (e.node, job)))
            .collect();
    }
    resolve_matches(matches, node.as_deref(), target.as_deref(), &job_id)
}

fn resolve_matches(
    entries: Vec<(String, JobRefV1)>,
    node: Option<&str>,
    target: Option<&str>,
    job_id: &str,
) -> Result<(String, JobRefV1)> {
    let mut matches: Vec<_> = entries
        .into_iter()
        .filter(|(n, j)| {
            j.job_id == job_id
                && node.is_none_or(|v| n == v)
                && target.is_none_or(|v| j.target_id == v)
        })
        .collect();
    matches.sort_by(|a, b| (&a.0, &a.1.target_id).cmp(&(&b.0, &b.1.target_id)));
    matches.dedup();
    match matches.len() {
        1 => Ok(matches.remove(0)),
        0 => Err(Error::not_found(
            "no matching job in this caller's journal; pass --node and --target for an unrecorded job",
        )),
        _ => Err(Error::usage(
            "job ID is ambiguous; pass --node and/or --target to select it",
        )),
    }
}

pub(super) async fn list(
    ctx: &Ctx,
    all: bool,
    refresh: bool,
    origin: &crate::OriginArgs,
) -> Result<()> {
    // An unused installation has no index and requires no identity generation.
    if !storage::exists(ctx)? {
        return render(ctx, &[]);
    }
    let caller = caller(ctx)?;
    let cwd = origin.capture("cli")?.workspace;
    let mut entries: Vec<Entry> = serde_json::from_value(call(
        ctx,
        Command::List {
            caller,
            cwd: if all { None } else { Some(cwd) },
            job_id: None,
        },
    )?)?;
    entries.sort_by(|a, b| {
        b.created_at_ms
            .cmp(&a.created_at_ms)
            .then_with(|| a.request.request_id.cmp(&b.request.request_id))
    });
    // Names only label rows; an unreadable profile leaves them unnamed.
    let names = super::info::saved_names(ctx).unwrap_or_default();
    let mut rows = Vec::new();
    // Bound total refresh time, independent of how many jobs are recorded.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    for mut entry in entries {
        let mut freshness = "cached";
        let mut refresh_error = None;
        if refresh && let Some(job) = &entry.job {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let result = if remaining.is_zero() {
                Err(Error::new(
                    ErrorKind::Unavailable,
                    "list refresh budget exhausted",
                ))
            } else {
                match tokio::time::timeout(
                    remaining,
                    crate::broker_client::call_within(
                        ctx,
                        invocation(entry.node.clone(), Method::Status, job)?,
                        remaining,
                    ),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err(Error::new(
                        ErrorKind::Unavailable,
                        "list refresh deadline exceeded",
                    )),
                }
            };
            match result {
                Ok(value) => {
                    let status: JobStatusV1 = serde_json::from_value(value)?;
                    observe(ctx, &entry.node, status.clone())?;
                    entry.status = Some(status);
                    entry.observed_at_ms = Some(now_ms());
                    freshness = "fresh";
                }
                Err(error) => refresh_error = Some(error.message().to_owned()),
            }
        }
        rows.push(row(&entry, &names, freshness, refresh_error, now_ms())?);
    }
    render(ctx, &rows)
}

/// One `ls` row. Fields are projected deliberately: persisted action chains
/// are never printed. Exit code, signal and duration come from the last
/// observed status and are null for a job never observed; `host` is the
/// saved name for the node, or null.
fn row(
    entry: &Entry,
    names: &std::collections::BTreeMap<String, String>,
    freshness: &str,
    refresh_error: Option<String>,
    now_ms: u64,
) -> Result<Value> {
    let status = entry.status.as_ref();
    Ok(json!({
        "request_id": entry.request.request_id, "job": entry.job,
        "node": entry.node, "caller": entry.caller, "local_cwd": entry.local_cwd,
        "origin": entry.origin,
        "remote_cwd": entry.request.cwd, "executable": entry.request.executable,
        "argv": entry.request.argv, "created_at_ms": entry.created_at_ms,
        "age_ms": now_ms.saturating_sub(entry.created_at_ms),
        "state": status.map(|s| serde_json::to_value(s.state)).transpose()?.unwrap_or_else(|| json!(if entry.job.is_some() { "accepted" } else { "submission_unconfirmed" })),
        "freshness": freshness, "observed_at_ms": entry.observed_at_ms,
        "refresh_error": refresh_error,
        "exit_code": status.and_then(|s| s.exit_code),
        "signal": status.and_then(|s| s.signal),
        "duration_ms": status.and_then(super::text::duration_ms),
        "host": names.get(&entry.node),
    }))
}

fn render(ctx: &Ctx, rows: &[Value]) -> Result<()> {
    if ctx.structured() {
        ctx.emit_value_columns(
            &json!(rows),
            &[
                "request_id",
                "job",
                "node",
                "caller",
                "local_cwd",
                "origin",
                "remote_cwd",
                "executable",
                "argv",
                "created_at_ms",
                "age_ms",
                "state",
                "freshness",
                "observed_at_ms",
                "refresh_error",
                "exit_code",
                "signal",
                "duration_ms",
                "host",
            ],
        )?;
    } else if rows.is_empty() {
        println!("No recorded jobs.");
    } else {
        println!(
            "JOB / REQUEST\tHOST\tSTATE\tEXIT\tDURATION\tAGE\tOBSERVATION\tHARNESS / SESSION\tWORKSPACE\tCOMMAND"
        );
        for row in rows {
            let id = row["job"]["job_id"]
                .as_str()
                .or(row["request_id"].as_str())
                .unwrap_or_default();
            let exit = match (row["exit_code"].as_i64(), row["signal"].as_i64()) {
                (Some(code), _) => code.to_string(),
                (None, Some(signal)) => format!("signal {signal}"),
                (None, None) => "-".into(),
            };
            let duration = row["duration_ms"]
                .as_u64()
                .map_or_else(|| "-".into(), super::text::format_duration);
            println!(
                "{}\t{}\t{}\t{}\t{}\t{}s\t{}{}\t{} / {}\t{}\t{} {}",
                id,
                row["host"]
                    .as_str()
                    .or(row["node"].as_str())
                    .unwrap_or_default(),
                row["state"].as_str().unwrap_or_default(),
                exit,
                duration,
                row["age_ms"].as_u64().unwrap_or(0) / 1000,
                row["freshness"].as_str().unwrap_or_default(),
                if row["refresh_error"].is_null() {
                    ""
                } else {
                    " (unavailable)"
                },
                row["origin"]["harness"].as_str().unwrap_or("unknown"),
                row["origin"]["session_id"].as_str().unwrap_or("—"),
                row["local_cwd"].as_str().unwrap_or_default(),
                row["executable"],
                row["argv"]
            );
        }
    }
    Ok(())
}
