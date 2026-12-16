use super::info;
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use redb::{ReadableTable, TableDefinition};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};

const COLUMNS: &[&str] = &[
    "names",
    "node_id",
    "status",
    "readiness",
    "target_count",
    "ready_target_count",
    "connection_state",
    "transport",
    "remote_address",
    "relay_url",
    "rtt_ms",
    "connection_observed_at_ms",
    "connection_error",
    "observed_at_ms",
    "observation_age_ms",
    "freshness",
    "checked_target_id",
    "errors",
    "platforms",
    "runner_version",
];

const OBSERVATIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("node_observations_v1");

fn cache_key(ctx: &Ctx, node: &str) -> Result<String> {
    let cfg = aster_config::load(&ctx.home)?;
    Ok(format!(
        "{}/{}",
        cfg.selected_profile(ctx.profile.as_deref())?,
        node
    ))
}

fn store(ctx: &Ctx, row: &Value) -> Result<()> {
    let key = cache_key(ctx, row["node_id"].as_str().expect("node ID"))?;
    let bytes = serde_json::to_vec(row)?;
    crate::journal::with_table(ctx, OBSERVATIONS, |table| {
        table.insert(key.as_str(), bytes.as_slice())?;
        Ok(())
    })
}

pub(super) fn remember(ctx: &Ctx, info: &Value) -> Result<()> {
    let mut row = json!({"node_id": info["node_id"]});
    refreshed(&mut row, Ok(info.clone()));
    store(ctx, &row)
}

pub(super) fn remember_check(
    ctx: &Ctx,
    node: &str,
    caps: &aster_exec_client::TargetCapabilitiesV1,
) -> Result<()> {
    let row = json!({
        "node_id": node, "status": "reachable", "readiness": if caps.backend_ready { "ready" } else { "unknown" },
        "checked_target_id": caps.target_id, "target_count": null, "ready_target_count": null,
        "observed_at_ms": crate::exec_protocol::now_ms(), "errors": [],
        "platforms": platforms([serde_json::to_value(caps)?].iter()),
        "runner_version": runner_version([serde_json::to_value(caps)?].iter()),
    });
    store(ctx, &row)
}

pub(super) fn remember_failure(ctx: &Ctx, node: &str, error: &Error) -> Result<()> {
    let mut row = json!({"node_id": node});
    refreshed(&mut row, Err(Error::new(error.kind(), error.message())));
    store(ctx, &row)
}

fn restore(ctx: &Ctx, row: &mut Value) -> Result<()> {
    if !ctx.home.join("exec-jobs").exists() {
        return Ok(());
    }
    let key = cache_key(ctx, row["node_id"].as_str().expect("node ID"))?;
    let cached = crate::journal::with_table(ctx, OBSERVATIONS, |table| {
        Ok(table
            .get(key.as_str())?
            .map(|bytes| serde_json::from_slice::<Value>(bytes.value()))
            .transpose()?)
    })?;
    let Some(cached) = cached else {
        return Ok(());
    };
    // The cache is keyed by profile and node, but its field shapes are set by
    // whichever version wrote it. A row with missing fields is read through
    // serde defaults; a row whose fields have other shapes is skipped whole,
    // so the saved unchecked state stays instead of a foreign value reaching
    // the renderer.
    let Ok(cached) = serde_json::from_value::<CachedObservation>(cached) else {
        return Ok(());
    };
    row["status"] = json!(cached.status);
    row["readiness"] = json!(cached.readiness);
    row["target_count"] = json!(cached.target_count);
    row["ready_target_count"] = json!(cached.ready_target_count);
    row["observed_at_ms"] = json!(cached.observed_at_ms);
    row["errors"] = json!(cached.errors);
    row["checked_target_id"] = json!(cached.checked_target_id);
    row["platforms"] = json!(cached.platforms);
    row["runner_version"] = json!(cached.runner_version);
    row["freshness"] = json!("cached");
    row["observation_age_ms"] = json!(
        crate::exec_protocol::now_ms().saturating_sub(row["observed_at_ms"].as_u64().unwrap_or(0))
    );
    Ok(())
}

/// One observation row as the cache restore reads it. Typed with serde
/// defaults so a row written by another version never aborts `ax exec nodes`:
/// a missing field defaults, and a differently shaped field rejects the whole
/// row (which then keeps its saved unchecked state).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct CachedObservation {
    status: Option<String>,
    readiness: Option<String>,
    target_count: Option<u64>,
    ready_target_count: Option<u64>,
    observed_at_ms: Option<u64>,
    errors: Vec<Value>,
    checked_target_id: Option<String>,
    platforms: Option<Vec<String>>,
    runner_version: Option<String>,
}

/// Drop the daemon's own broker identity from the listing. The broker is
/// not an exec target, and refreshing it would only record the exec
/// client's self-connection refusal as a spurious node error.
fn hide_self(rows: &mut Vec<Value>, self_id: Option<&str>) {
    if let Some(self_id) = self_id {
        rows.retain(|row| row["node_id"].as_str() != Some(self_id));
    }
}

fn saved(profile: Option<&aster_config::Profile>) -> Result<Vec<Value>> {
    let mut nodes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(profile) = profile {
        for (name, node) in &profile.exec_nodes {
            let node = crate::messaging::keys::PublicKey::from_hex(node)
                .map_err(|_| Error::usage(format!("saved node `{name}` has an invalid node ID")))?
                .to_hex();
            nodes.entry(node).or_default().push(name.clone());
        }
        for node in profile.exec_direct_addresses.keys() {
            let node = crate::messaging::keys::PublicKey::from_hex(node)
                .map_err(|_| Error::usage("configured direct-address node has an invalid node ID"))?
                .to_hex();
            nodes.entry(node).or_default();
        }
    }
    let mut rows: Vec<Value> = nodes.into_iter().map(|(node, names)| json!({
        "names": names, "node_id": node, "status": "unchecked", "readiness": "unknown",
        "target_count": null, "ready_target_count": null, "observed_at_ms": null, "errors": [],
        "freshness": "unchecked", "observation_age_ms": null,
    })).collect();
    rows.sort_by(|a, b| {
        a["names"][0]
            .as_str()
            .unwrap_or("~")
            .cmp(b["names"][0].as_str().unwrap_or("~"))
            .then_with(|| a["node_id"].as_str().cmp(&b["node_id"].as_str()))
    });
    Ok(rows)
}

/// The distinct platforms the observed targets report, as `OS ARCH` with the
/// execution environment appended when it is not native. Null when no target
/// reported capabilities, so an observation without them reads as unknown.
fn platforms<'a>(capabilities: impl Iterator<Item = &'a Value>) -> Value {
    let mut platforms: Vec<String> = capabilities
        .filter_map(|caps| {
            let os = caps["os"].as_str()?;
            let platform = match caps["architecture"].as_str() {
                Some(architecture) => format!("{os} {architecture}"),
                None => os.to_owned(),
            };
            Some(match caps["environment"]["kind"].as_str() {
                None | Some("native") => platform,
                Some("wsl_distribution") => format!("{platform} (wsl)"),
                Some("exec_inside_oci" | "per_job_oci") => format!("{platform} (oci)"),
                Some(other) => format!("{platform} ({})", other.replace('_', " ")),
            })
        })
        .collect();
    platforms.sort();
    platforms.dedup();
    if platforms.is_empty() {
        Value::Null
    } else {
        json!(platforms)
    }
}

/// The distinct software versions the observed targets report, joined.
/// Null when none reports one, as a host on an older ax does not.
fn runner_version<'a>(capabilities: impl Iterator<Item = &'a Value>) -> Value {
    let mut versions: Vec<&str> = capabilities
        .filter_map(|caps| caps["runner_version"].as_str())
        .filter(|version| !version.is_empty())
        .collect();
    versions.sort();
    versions.dedup();
    if versions.is_empty() {
        Value::Null
    } else {
        json!(versions.join(", "))
    }
}

fn refreshed(row: &mut Value, result: Result<Value>) {
    row["observed_at_ms"] = json!(crate::exec_protocol::now_ms());
    row["freshness"] = json!("fresh");
    row["observation_age_ms"] = json!(0);
    row["target_count"] = Value::Null;
    row["ready_target_count"] = Value::Null;
    row["readiness"] = json!("unknown");
    row["checked_target_id"] = Value::Null;
    row["platforms"] = Value::Null;
    row["runner_version"] = Value::Null;
    match result {
        Ok(info) => {
            row["status"] = json!("reachable");
            let targets = info["targets"]
                .as_array()
                .expect("info collection returns targets");
            let ready = targets
                .iter()
                .filter(|target| target["capabilities"]["backend_ready"] == true)
                .count();
            let errors: Vec<_> = targets
                .iter()
                .filter(|target| !target["error"].is_null())
                .map(|target| json!({"target_id": target["target_id"], "error": target["error"]}))
                .collect();
            row["target_count"] = json!(targets.len());
            row["ready_target_count"] = json!(ready);
            row["readiness"] = json!(if ready > 0 {
                "ready"
            } else if errors.is_empty() {
                "not_ready"
            } else {
                "unknown"
            });
            row["errors"] = json!(errors);
            row["platforms"] = platforms(targets.iter().map(|target| &target["capabilities"]));
            row["runner_version"] =
                runner_version(targets.iter().map(|target| &target["capabilities"]));
        }
        Err(error) => {
            row["status"] = json!(match error.kind() {
                ErrorKind::Denied => "denied",
                ErrorKind::Unavailable => "unavailable",
                _ => "error",
            });
            row["errors"] = json!([error.to_json()["error"]]);
        }
    }
}

pub(super) async fn run(ctx: &Ctx, refresh: bool) -> Result<()> {
    let config = aster_config::load(&ctx.home)?;
    let profile = config.selected_profile(ctx.profile.as_deref())?;
    let mut rows = saved(config.profiles.get(&profile))?;
    hide_self(
        &mut rows,
        crate::broker_client::self_node_id(ctx, &profile)
            .ok()
            .as_deref(),
    );
    for row in &mut rows {
        restore(ctx, row)?;
    }
    if refresh {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        for row in &mut rows {
            let budget = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .min(Duration::from_secs(3));
            if budget.is_zero() {
                // Not checked: a spent budget is not evidence the node is unavailable.
                row["errors"] = json!([{"message": "node refresh budget exhausted; not checked"}]);
                continue;
            }
            let node = row["node_id"].as_str().expect("saved node ID").to_owned();
            let result = match tokio::time::timeout(
                budget,
                info::collect(node.clone(), node, |call| {
                    crate::broker_client::call(ctx, call)
                }),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => Err(Error::new(
                    ErrorKind::Unavailable,
                    "node refresh deadline exceeded",
                )),
            };
            refreshed(row, result);
            store(ctx, row)?;
        }
    }
    let snapshots = crate::broker_client::connections(ctx).await;
    for row in &mut rows {
        let snapshot = match &snapshots {
            Ok(snapshots) => snapshots
                .get(row["node_id"].as_str().unwrap())
                .cloned()
                .unwrap_or_else(super::connection::ConnectionInfo::idle),
            Err(error) => super::connection::ConnectionInfo::unavailable(error.message()),
        };
        row["connection_state"] = json!(snapshot.state);
        row["transport"] = json!(snapshot.transport);
        row["remote_address"] = json!(snapshot.remote_address);
        row["relay_url"] = json!(snapshot.relay_url);
        row["rtt_ms"] = json!(snapshot.rtt_ms);
        row["connection_observed_at_ms"] = json!(snapshot.observed_at_ms);
        row["connection_error"] = json!(snapshot.error);
    }
    if ctx.structured() {
        return ctx.emit_value_columns(&json!(rows), COLUMNS);
    }
    if rows.is_empty() {
        return ctx.print("No saved nodes. Save one with `ax exec alias <NAME> <NODE_ID>`.");
    }
    let cells = rows.iter().map(row_cells).collect::<Vec<_>>();
    ctx.print(&aster_cli_kit::out::table(
        ctx.out(),
        &[
            "NAME",
            "NODE ID",
            "CHECK",
            "CONNECTION",
            "REMOTE",
            "READINESS",
            "PLATFORM",
            "VERSION",
            "TARGETS",
        ],
        &cells,
    ))
}

/// One row as the table renderer reads it. Typed with serde defaults so a row
/// written by another version renders with fallbacks instead of aborting the
/// command: a missing or foreign field becomes its default, never an unwrap.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RenderedRow {
    names: Vec<String>,
    node_id: String,
    status: String,
    readiness: String,
    connection_state: Option<String>,
    transport: Option<String>,
    remote_address: Option<String>,
    relay_url: Option<String>,
    platforms: Vec<String>,
    runner_version: Option<String>,
    target_count: Option<u64>,
    freshness: String,
    observation_age_ms: Option<u64>,
}

fn row_cells(row: &Value) -> Vec<String> {
    let row: RenderedRow = serde_json::from_value(row.clone()).unwrap_or_default();
    let short = row.node_id.get(..12).unwrap_or(&row.node_id);
    vec![
        row.names.join(", "),
        format!("{short}…"),
        row.status,
        match (row.connection_state.as_deref(), row.transport.as_deref()) {
            (Some("connected"), Some(route)) => format!("connected ({route})"),
            (Some(state), _) => state.replace('_', " "),
            _ => "unknown".into(),
        },
        row.remote_address
            .as_deref()
            .or(row.relay_url.as_deref())
            .unwrap_or("—")
            .to_owned(),
        format!(
            "{}{}",
            row.readiness,
            if row.freshness == "cached" {
                format!(
                    " (cached {}s ago)",
                    row.observation_age_ms.unwrap_or(0) / 1000
                )
            } else {
                String::new()
            }
        ),
        if row.platforms.is_empty() {
            "-".into()
        } else {
            row.platforms.join(", ")
        },
        row.runner_version.as_deref().unwrap_or("-").to_owned(),
        row.target_count
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".into()),
    ]
}
