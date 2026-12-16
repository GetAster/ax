mod display;
use super::{Invocation, Method, invocation};
use crate::exec_protocol::aliases::resolve_in;
pub(super) use crate::exec_protocol::aliases::{host_name, resolve, saved_names};
use aster_cli_kit::{Ctx, Error, Result};
use aster_exec_client::{TargetCapabilitiesV1, TargetRefV1};
use serde_json::{Value, json};

pub(super) fn alias(ctx: &Ctx, name: String, node: String) -> Result<()> {
    aster_config::validate_profile_name(&name)?;
    if crate::messaging::keys::PublicKey::from_hex(&name).is_ok() {
        return Err(Error::usage("a node alias cannot itself be a node ID"));
    }
    let node = crate::messaging::keys::PublicKey::from_hex(&node)
        .map_err(|_| Error::usage("expected a valid node ID"))?
        .to_string();
    aster_config::update(&ctx.home, |cfg| -> Result<()> {
        let profile = cfg.selected_profile(ctx.profile.as_deref())?;
        let aliases = &mut cfg.profiles.entry(profile).or_default().exec_nodes;
        if aliases.get(&name).is_some_and(|existing| existing != &node) {
            return Err(Error::usage(
                "this alias already names a different node; choose another name",
            ));
        }
        aliases.insert(name.clone(), node.clone());
        Ok(())
    })?;
    ctx.emit_value(&json!({"name": name, "node_id": node}))
}

pub(super) async fn run(ctx: &Ctx, reference: String) -> Result<()> {
    let cfg = aster_config::load(&ctx.home)?;
    let profile = cfg.selected_profile(ctx.profile.as_deref())?;
    let node = resolve_in(cfg.profiles.get(&profile), &reference)?;
    // The broker node is not an exec target; refuse up front so the daemon's
    // self-connection refusal never gets recorded as a node failure.
    if crate::broker_client::self_node_id(ctx, &profile).is_ok_and(|self_id| self_id == node) {
        return Err(Error::not_found(format!(
            "`{reference}` is this daemon's own node and has no execution targets"
        )));
    }
    let value = match collect(node.clone(), reference, |call| {
        crate::broker_client::call(ctx, call)
    })
    .await
    {
        Ok(value) => value,
        Err(error) => {
            super::nodes::remember_failure(ctx, &node, &error)?;
            return Err(error);
        }
    };
    super::nodes::remember(ctx, &value)?;
    if ctx.structured() {
        return ctx.emit_value(&value);
    }
    ctx.print(&display::render(&value)?)
}

pub(super) async fn collect<F, Fut>(node: String, reference: String, mut rpc: F) -> Result<Value>
where
    F: FnMut(Invocation) -> Fut,
    Fut: std::future::Future<Output = Result<Value>>,
{
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    let targets: Vec<TargetRefV1> = serde_json::from_value(
        tokio::time::timeout_at(
            deadline,
            rpc(invocation(node.clone(), Method::Targets, ())?),
        )
        .await
        .map_err(|_| {
            Error::new(
                aster_cli_kit::ErrorKind::Unavailable,
                "node info deadline exceeded",
            )
        })??,
    )?;
    let mut details = Vec::new();
    for target in targets {
        let result = match tokio::time::timeout_at(
            deadline,
            rpc(invocation(node.clone(), Method::Capabilities, &target)?),
        )
        .await
        {
            Ok(value) => value.and_then(|v| Ok(serde_json::from_value::<TargetCapabilitiesV1>(v)?)),
            Err(_) => Err(Error::new(
                aster_cli_kit::ErrorKind::Unavailable,
                "node info deadline exceeded",
            )),
        };
        let row = match result {
            Ok(caps) if caps.target_id == target.target_id => {
                json!({"target_id": target.target_id, "capabilities": caps, "error": null})
            }
            Ok(_) => {
                json!({"target_id": target.target_id, "capabilities": null, "error": {"message": "capabilities returned a different target"}})
            }
            Err(error) => {
                json!({"target_id": target.target_id, "capabilities": null, "error": error.to_json()["error"]})
            }
        };
        details.push(row);
    }
    let connection = match tokio::time::timeout_at(
        deadline,
        rpc(invocation(node.clone(), Method::Connection, ())?),
    )
    .await
    {
        Ok(Ok(value)) => serde_json::from_value::<super::connection::ConnectionInfo>(value)?,
        Ok(Err(error)) => super::connection::ConnectionInfo::unavailable(error.message()),
        Err(_) => {
            super::connection::ConnectionInfo::unavailable("connection snapshot deadline exceeded")
        }
    };
    Ok(json!({
        "node_id": node,
        "name": if crate::messaging::keys::PublicKey::from_hex(&reference).is_ok() { None } else { Some(reference) },
        "observed_at_ms": crate::exec_protocol::now_ms(),
        "targets": details,
        "connection": connection,
    }))
}
