//! The `ax` command-line entry point.
//!
//! The binary in `main.rs` is a thin shim that calls [`crate::main`]; this
//! module is the entry's body, kept in the library so parsing, telemetry
//! selection and command dispatch live next to the command tree they drive.

use std::io::IsTerminal;
use std::process::ExitCode;
use std::time::Instant;

use aster_cli_kit::ctx::{OutputFormat, json_requested};
use aster_cli_kit::error::report;
use aster_cli_kit::out::Styler;
use aster_cli_kit::{Ctx, Error, ErrorKind};
use clap::Parser;
use clap::error::{ContextKind, ContextValue, ErrorKind as ClapKind};

use crate::{Cli, Command, OriginArgs};

/// Windows gives the process's main thread a 1 MiB stack, and a command's
/// async composition (deploy's transport and provision planning, serve/host
/// composition) overflows it. The command dispatch therefore runs on a
/// thread with an explicitly sized stack — the same 8 MiB the Windows host
/// uses for serve/host composition — instead of the main thread. Parsing
/// stays on the main thread: it is shallow, and its errors must print
/// before any thread machinery can fail.
const DISPATCH_THREAD_STACK_SIZE: usize = 8 * 1024 * 1024;

/// Names users guess that live somewhere else in the tree. clap's own
/// similarity suggestions point the wrong way for these (it suggests `trust`
/// for `ax status`), so an exact-name guess gets an exact pointer.
fn guessed_command(e: &clap::Error) -> Option<(String, &'static str)> {
    if e.kind() != ClapKind::InvalidSubcommand {
        return None;
    }
    let typed = e
        .get(ContextKind::InvalidSubcommand)
        .and_then(|value| match value {
            ContextValue::String(text) => Some(text.as_str()),
            _ => None,
        })?;
    let guess = match typed {
        "status" => "ax messages status MESSAGE-ID",
        "inbox" => "ax messages inbox",
        "processing" => "ax admin processing",
        _ => return None,
    };
    Some((typed.to_string(), guess))
}

fn parse_diagnostic(kind: ClapKind, message: impl Into<String>) -> Error {
    let error = Error::usage(message);
    if kind == ClapKind::InvalidSubcommand {
        return error.with_details(serde_json::json!({"code": crate::UNKNOWN_SUBCOMMAND_CODE}));
    }
    error
}

pub(crate) fn main() -> ExitCode {
    let started = Instant::now();
    let args: Vec<_> = std::env::args_os().collect();
    let json = json_requested(&args);
    let plain = Styler::new(false);
    let mut cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(e) if let Some((typed, guess)) = guessed_command(&e) => {
            if json {
                report(
                    &parse_diagnostic(
                        e.kind(),
                        format!("unrecognized subcommand '{typed}' — did you mean: {guess}"),
                    ),
                    true,
                    plain,
                );
            } else {
                eprintln!("error: unrecognized subcommand '{typed}'\n\ndid you mean: {guess}");
            }
            return ExitCode::from(e.exit_code() as u8);
        }
        Err(e) if matches!(e.kind(), ClapKind::DisplayHelp | ClapKind::DisplayVersion) || !json => {
            let _ = e.print();
            return ExitCode::from(e.exit_code() as u8);
        }
        Err(e) => {
            let rendered = e.to_string();
            let message = rendered.lines().next().unwrap_or_default();
            report(
                &parse_diagnostic(e.kind(), message.trim_start_matches("error: ")),
                true,
                plain,
            );
            return ExitCode::from(ErrorKind::Usage.exit_code());
        }
    };
    // Agents run commands with piped stdout; without an explicit format choice,
    // give them JSON while humans on a terminal keep the pretty output. Commands
    // that print a job's output print the same text in both places.
    if !cli.global.json
        && cli.global.format.is_none()
        && !crate::prints_output_text(&cli.command)
        && !std::io::stdout().is_terminal()
    {
        cli.global.format = Some(OutputFormat::Json);
    }
    let ctx = match Ctx::new(&cli.global) {
        Ok(ctx) => ctx,
        Err(e) => {
            report(&e, json, plain);
            return ExitCode::from(e.kind().exit_code());
        }
    };
    crate::library_logs::set_library_log_defaults(crate::is_service_process(&cli.command));
    // Before the dispatch thread creates the first runtime.
    if let Err(error) = ax_runtime::configure_blocking_pool() {
        let error = Error::new(
            ErrorKind::Failure,
            format!("cannot configure the Aster call budget: {error}"),
        );
        report(&error, json, plain);
        return ExitCode::from(error.kind().exit_code());
    }
    match std::thread::Builder::new()
        .name("ax-dispatch".into())
        .stack_size(DISPATCH_THREAD_STACK_SIZE)
        .spawn(move || dispatch(ctx, cli.command, cli.origin, started))
    {
        Ok(thread) => thread.join().unwrap_or(ExitCode::FAILURE),
        Err(error) => {
            report(
                &Error::new(
                    ErrorKind::Failure,
                    format!("cannot start the command dispatch thread: {error}"),
                ),
                json,
                plain,
            );
            ExitCode::from(ErrorKind::Failure.exit_code())
        }
    }
}

fn dispatch(ctx: Ctx, command: Command, origin: OriginArgs, started: Instant) -> ExitCode {
    let next = crate::next_after(&command);
    if let Some(result) = crate::run_internal(&command) {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                report(&error, ctx.json, ctx.err());
                ExitCode::from(error.kind().exit_code())
            }
        };
    }
    let telemetry = if crate::is_service_process(&command) {
        aster_exec::telemetry::init("ax")
    } else {
        aster_exec::telemetry::init_for_command("ax")
    };
    if let Err(error) = telemetry {
        report(
            &Error::from(anyhow::Error::from_boxed(error)),
            ctx.json,
            ctx.err(),
        );
        return ExitCode::from(ErrorKind::Failure.exit_code());
    }
    let outcome = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(Error::from)
        .and_then(|rt| {
            tracing::debug!(target: "ax_exec_profile", startup_ms = started.elapsed().as_secs_f64() * 1000.0, "CLI ready");
            rt.block_on(crate::run_with_origin(&ctx, command, origin))
        });
    match outcome {
        Ok(()) => {
            // The next step on the visible journey. Only for a human at a
            // terminal: piped stderr stays byte-exact for harnesses and the
            // follow tests enforce that contract.
            if let Some(line) = next
                && std::io::stderr().is_terminal()
            {
                eprintln!("next: {line}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            report(&e, ctx.json, ctx.err());
            let code = e
                .details()
                .and_then(|value| value.get("remote_job_exit_code"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|code| u8::try_from(code).ok())
                .filter(|code| *code != 0)
                .unwrap_or_else(|| e.kind().exit_code());
            ExitCode::from(code)
        }
    }
}
