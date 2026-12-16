//! Run host-side messaging commands and decode their diagnostics.

use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use serde::Deserialize;
use serde_json::Value;

use crate::messaging::harness::visible;

#[derive(Deserialize)]
struct ReportedError {
    error: RemoteError,
}

#[derive(Deserialize)]
struct RemoteError {
    kind: ErrorKind,
    message: String,
    #[serde(default)]
    details: Value,
}

pub(super) async fn run<T: serde::de::DeserializeOwned>(
    ctx: &Ctx,
    node: &str,
    args: &[&str],
    stdin: Option<Vec<u8>>,
    upgrade_hint: &str,
) -> Result<T> {
    let mut argv = vec!["--format".to_owned(), "json".to_owned()];
    argv.extend(args.iter().map(|arg| (*arg).to_owned()));
    let collected = crate::exec::run_collect(ctx, node, "ax", argv, stdin).await?;
    if !collected.succeeded {
        return Err(diagnostic(
            &String::from_utf8_lossy(&collected.stderr),
            upgrade_hint,
        ));
    }
    serde_json::from_slice(&collected.stdout).map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!("the host's answer is not valid: {error}"),
        )
    })
}

fn diagnostic(stderr: &str, upgrade_hint: &str) -> Error {
    let reported = stderr
        .lines()
        .rev()
        .find_map(|line| serde_json::from_str::<ReportedError>(line).ok())
        .map(|report| report.error);
    let (kind, message, code) = match &reported {
        Some(error) => (
            error.kind,
            error.message.as_str(),
            error.details["code"].as_str(),
        ),
        None => (ErrorKind::Failure, stderr.trim(), None),
    };
    let unknown_subcommand = match code {
        Some(code) => code == crate::UNKNOWN_SUBCOMMAND_CODE,
        // Older hosts reported the parser's wording without a code.
        None => message
            .trim_start_matches("error: ")
            .starts_with("unrecognized subcommand "),
    };
    let error = Error::new(kind, format!("on the host: {}", visible(message)));
    if unknown_subcommand {
        error.with_hint(upgrade_hint)
    } else {
        error
    }
}
