//! Structured command output and rendered Exec diagnostics.

use aster_cli_kit::{Ctx, Result};
use aster_exec_client::{JobStateV1, OutputChunkV1};
use serde_json::{Value, json};

pub(super) fn print(ctx: &Ctx, value: &Value) -> Result<()> {
    ctx.emit_value(value)
}

pub(super) fn submission_receipt(
    mut job: Value,
    request_id: &str,
    node_id: &str,
    reference: &str,
) -> Value {
    job["request_id"] = json!(request_id);
    job["node_id"] = json!(node_id);
    job["node_name"] = json!(
        if crate::messaging::keys::PublicKey::from_hex(reference).is_ok() {
            None
        } else {
            Some(reference)
        }
    );
    job
}

pub(super) fn terminal_message(
    job_id: &str,
    state: JobStateV1,
    exit_code: Option<i32>,
    signal: Option<i32>,
) -> String {
    let state = serde_json::to_value(state).expect("job state serializes");
    let mut result = format!(
        "remote job {job_id} ended {}",
        state.as_str().unwrap_or("unknown").replace('_', " ")
    );
    let details: Vec<String> = exit_code
        .map(|code| format!("exit {code}"))
        .into_iter()
        .chain(signal.map(|signal| format!("signal {signal}")))
        .collect();
    if !details.is_empty() {
        result.push_str(&format!(" ({})", details.join(", ")));
    }
    result
}

/// Output chunks reach a model as text rather than base64. Invalid UTF-8
/// is replaced, so the bytes are not exact; use the CLI for exact output.
pub(super) fn chunks_as_text(value: &mut Value) {
    let page = if value.get("output").is_some() {
        &mut value["output"]
    } else {
        value
    };
    let Some(Value::Array(chunks)) = page.get_mut("chunks") else {
        return;
    };
    for chunk in chunks {
        let Ok(decoded) = serde_json::from_value::<OutputChunkV1>(chunk.clone()) else {
            continue;
        };
        *chunk = json!({
            "sequence": decoded.sequence,
            "stream": decoded.stream,
            "text": String::from_utf8_lossy(&decoded.bytes),
        });
    }
}
