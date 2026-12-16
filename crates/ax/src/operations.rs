//! Local deployment provenance. In-progress means the remote outcome is unknown.
use crate::{journal, origin::Origin};
use aster_cli_kit::{Ctx, Error, Result};
use aster_exec::unix_millis as now_ms;
use redb::{ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const OPERATIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("deployment_operations_v1");

#[derive(Serialize, Deserialize)]
struct Operation {
    operation_id: String,
    #[serde(default = "deploy_action")]
    action: String,
    profile: String,
    destination: String,
    scope: String,
    plan: bool,
    origin: Origin,
    started_at_ms: u64,
    finished_at_ms: Option<u64>,
    state: String,
    error_kind: Option<String>,
    result: Option<Value>,
}

fn deploy_action() -> String {
    "deploy".into()
}

fn profile(ctx: &Ctx) -> Result<String> {
    Ok(aster_config::load(&ctx.home)?.selected_profile_name(ctx.profile.as_deref()))
}

pub(crate) fn begin(
    ctx: &Ctx,
    destination: &str,
    system: bool,
    plan: bool,
    origin: Origin,
) -> Result<String> {
    begin_action(ctx, destination, system, plan, origin, "deploy")
}

pub(crate) fn begin_action(
    ctx: &Ctx,
    destination: &str,
    system: bool,
    plan: bool,
    origin: Origin,
    action: &str,
) -> Result<String> {
    let operation_id = uuid::Uuid::new_v4().to_string();
    let entry = Operation {
        operation_id: operation_id.clone(),
        action: action.into(),
        profile: profile(ctx)?,
        destination: destination.into(),
        scope: if system { "system" } else { "user" }.into(),
        plan,
        origin,
        started_at_ms: now_ms(),
        finished_at_ms: None,
        state: "in_progress".into(),
        error_kind: None,
        result: None,
    };
    journal::with_table(ctx, OPERATIONS, |table| {
        table.insert(
            operation_id.as_str(),
            serde_json::to_vec(&entry)?.as_slice(),
        )?;
        Ok(())
    })?;
    Ok(operation_id)
}

pub(crate) fn finish(ctx: &Ctx, id: &str, outcome: &Result<Value>) -> Result<()> {
    journal::with_table(ctx, OPERATIONS, |table| {
        let mut entry: Operation = {
            let value = table
                .get(id)?
                .ok_or_else(|| Error::not_found("deployment operation missing"))?;
            serde_json::from_slice(value.value())?
        };
        entry.finished_at_ms = Some(now_ms());
        match outcome {
            Ok(value) => {
                entry.state = if entry.plan { "planned" } else { "completed" }.into();
                entry.result = Some(value.clone());
            }
            Err(error) => {
                // A failed SSH call can have changed the host. Never label it rolled back.
                entry.state = "failed_outcome_unverified".into();
                entry.error_kind = Some(format!("{:?}", error.kind()));
            }
        }
        table.insert(id, serde_json::to_vec(&entry)?.as_slice())?;
        Ok(())
    })
}

/// Journal a completed update performed on this node. The owner-side journal
/// records SSH deployments; a node-side update never runs the deploy command.
pub(crate) fn record_update(
    ctx: &Ctx,
    destination: &str,
    system: bool,
    origin: Origin,
    result: Value,
) -> Result<()> {
    let id = begin_action(ctx, destination, system, false, origin, "update")?;
    finish(ctx, &id, &Ok(result))
}

pub(crate) fn list(ctx: &Ctx, all: bool, origin: &crate::OriginArgs) -> Result<()> {
    let workspace = origin.capture("cli")?.workspace;
    let profile = profile(ctx)?;
    let mut rows = journal::with_table(ctx, OPERATIONS, |table| {
        let mut rows = Vec::new();
        for item in table.iter()? {
            let (_, value) = item?;
            let entry: Operation = serde_json::from_slice(value.value())?;
            if entry.profile == profile && (all || entry.origin.workspace == workspace) {
                rows.push(serde_json::to_value(entry)?);
            }
        }
        Ok(rows)
    })?;
    rows.sort_by_key(|v| std::cmp::Reverse(v["started_at_ms"].as_u64().unwrap_or(0)));
    if ctx.structured() {
        return ctx.emit_value_columns(
            &json!(rows),
            &[
                "operation_id",
                "action",
                "profile",
                "destination",
                "scope",
                "plan",
                "origin",
                "started_at_ms",
                "finished_at_ms",
                "state",
                "error_kind",
                "result",
            ],
        );
    }
    if rows.is_empty() {
        return ctx.print("No recorded deployment operations.");
    }
    ctx.print("OPERATION\tACTION\tHOST\tSTATE\tHARNESS / SESSION\tWORKSPACE")?;
    for row in rows {
        ctx.print(&format!(
            "{}\t{}\t{}\t{}\t{} / {}\t{}",
            row["operation_id"].as_str().unwrap_or_default(),
            row["action"].as_str().unwrap_or("deploy"),
            row["destination"].as_str().unwrap_or_default(),
            row["state"].as_str().unwrap_or_default(),
            row["origin"]["harness"].as_str().unwrap_or("unknown"),
            row["origin"]["session_id"].as_str().unwrap_or("—"),
            row["origin"]["workspace"].as_str().unwrap_or_default()
        ))?;
    }
    Ok(())
}
