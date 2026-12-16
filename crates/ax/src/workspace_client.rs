//! Profile-scoped workspace transfer operations for the CLI and Exec.

use crate::exec_protocol::{aliases::resolve, error_detail_with_id, invocation};
use crate::workspace_host::{
    Configuration, PublishRequest, PullRequest, TransferRequest, read_json, save_json,
    transfer_error,
};
use aster_cli_kit::{Ctx, Error, Result};
use serde_json::{Value, json};
use std::path::PathBuf;

pub(crate) struct PushOptions {
    pub node: String,
    pub source: PathBuf,
    pub to: String,
    pub id: Option<String>,
    pub git: bool,
    pub directory: bool,
    pub exclude: Vec<String>,
    pub include: Vec<String>,
    pub allow_sensitive: Vec<String>,
    pub delete: bool,
    pub delete_path: Vec<String>,
    pub dry_run: bool,
    pub durability: crate::workspace_host::TransferDurability,
}

pub(crate) struct PullOptions {
    pub node: String,
    pub from: String,
    pub to: PathBuf,
    pub id: Option<String>,
    pub git: bool,
    pub directory: bool,
    pub exclude: Vec<String>,
    pub include: Vec<String>,
    pub allow_sensitive: Vec<String>,
    pub dry_run: bool,
    pub durability: crate::workspace_host::TransferDurability,
}

pub(crate) async fn status(ctx: &Ctx, node: &str, id: &str) -> Result<Value> {
    call(
        ctx,
        node,
        "workspace_status",
        json!({"id":canonical_transfer_id(id)?}),
    )
    .await
}

fn directory(ctx: &Ctx) -> Result<PathBuf> {
    let config = aster_config::load(&ctx.home)?;
    let profile = config.selected_profile_name(ctx.profile.as_deref());
    aster_config::validate_profile_name(&profile)?;
    Ok(ctx.home.join("workspaces").join(profile))
}
async fn call(ctx: &Ctx, node: &str, method: &str, request: Value) -> Result<Value> {
    crate::broker_client::call(ctx, invocation(resolve(ctx, node)?, method, request)?).await
}
pub(crate) async fn setup(ctx: &Ctx, node: &str) -> Result<Value> {
    let node = resolve(ctx, node)?;
    let config = aster_config::load(&ctx.home)?;
    let profile = config.selected_profile_name(ctx.profile.as_deref());
    let settings = config
        .profiles
        .get(&profile)
        .ok_or_else(|| Error::usage("profile missing"))?;
    let root = settings
        .root_pubkey
        .clone()
        .ok_or_else(|| Error::usage("profile root missing"))?;
    let caps = call(ctx, &node, "capabilities", json!({"target_id":node})).await?;
    if !caps["adapters"]
        .as_array()
        .is_some_and(|adapters| adapters.iter().any(|v| v == "workspace-transfer"))
    {
        return Err(Error::usage(
            "workspace transfer requires a user-mode runner built with workspace-transfer",
        ));
    }
    let identity = call(ctx, &node, "workspace_identity", Value::Null).await?;
    let caller = identity["node_id"]
        .as_str()
        .ok_or_else(|| Error::usage("broker identity missing"))?
        .to_owned();
    ax_workspace::live::node_bytes(&caller).map_err(|error| transfer_error(error.into()))?;
    if identity["access_version"] != crate::workspace_host::ACCESS_VERSION {
        return Err(Error::usage(
            "workspace access version differs; update both endpoints",
        ));
    }
    let path = directory(ctx)?.join(format!("{node}.json"));
    let configuration = if path.try_exists()? {
        let mut saved: Configuration = read_json(&path).map_err(|error| {
            let legacy = read_json::<Value>(&path).ok().is_some_and(|value|
                value.get("version").is_none() && value.get("namespace").is_some()
                    && value.get("tree").is_some() && value.get("peers").is_some());
            let recovery = if legacy {
                format!("obsolete workspace metadata from before the upgrade; move this file aside and repeat ax workspace setup --node {node}")
            } else {
                "preserve this file and restore its known workspace identity and configuration from backup; do not replace it with a new workspace identity".to_owned()
            };
            Error::usage(format!("cannot use workspace configuration {}: {error:#}; {recovery}", path.display()))
        })?;
        if saved.root != root {
            // This explicit owner setup preserves identity/roles and advances
            // the revision; automatic transfer setup never replaces saved state.
            let old_root = hex::decode(&saved.root)?
                .try_into()
                .map_err(|_| Error::usage("invalid stored root"))?;
            saved.validate(&old_root, None).map_err(transfer_error)?;
            saved.root = root.clone();
            saved.revision = saved
                .revision
                .checked_add(1)
                .ok_or_else(|| Error::usage("workspace revision exhausted"))?;
        }
        saved
            .validate(
                &hex::decode(&root)?
                    .try_into()
                    .map_err(|_| Error::usage("invalid root"))?,
                None,
            )
            .map_err(transfer_error)?;
        saved
            .permits(&saved.tree, &caller, &caller, true)
            .map_err(transfer_error)?;
        saved
            .permits(&saved.tree, &caller, &node, false)
            .map_err(transfer_error)?;
        saved
    } else {
        Configuration {
            version: crate::workspace_host::ACCESS_VERSION,
            root,
            tree: random_identity()?,
            revision: 1,
            active: true,
            members: [
                (caller, crate::workspace_host::Role::Write),
                (node.clone(), crate::workspace_host::Role::Read),
            ]
            .into(),
            peers: vec![],
        }
    };
    // Keep stable intent, including files written by versions that saved before
    // acknowledgement. Only matching confirmation proves both endpoints accepted it.
    save_json(&path, &configuration).map_err(transfer_error)?;
    let result = call(
        ctx,
        &node,
        "workspace_configure",
        serde_json::to_value(&configuration)?,
    )
    .await?;
    save_json(&path.with_extension("confirmed.json"), &configuration).map_err(transfer_error)?;
    Ok(result)
}

fn random_identity() -> Result<String> {
    Ok(hex::encode(
        aster_keystore::RootSecret::generate()?.as_bytes(),
    ))
}
fn canonical_transfer_id(id: &str) -> Result<String> {
    uuid::Uuid::parse_str(id)
        .map(|id| id.to_string())
        .map_err(|_| Error::usage("invalid transfer UUID"))
}

/// Every successful transfer result carries the ID it created, so structured
/// callers never depend on the human stderr progress line.
fn transfer_receipt(mut result: Value, id: &str) -> Value {
    if let Some(object) = result.as_object_mut() {
        object.insert("transfer_id".into(), json!(id));
    }
    result
}

/// A transfer failure that may have a durable host record carries the same ID a
/// retry must reuse. The human error text is unchanged; the ID is structured
/// error detail (visible under `--format json`), merged into object details or
/// preserved beside a non-object value.
fn transfer_failure(error: Error, id: &str) -> Error {
    error_detail_with_id(error, "transfer_id", id)
}

/// Load the workspace configuration for `node`, running setup first when the
/// saved config is missing. A dry run never configures access, so it keeps the
/// explicit setup hint instead.
async fn workspace_config(ctx: &Ctx, node: &str, auto_setup: bool) -> Result<Configuration> {
    let path = directory(ctx)?.join(format!("{node}.json"));
    match read_json::<Configuration>(&path) {
        Ok(config) => {
            let confirmed = read_json::<Configuration>(&path.with_extension("confirmed.json")).ok();
            if auto_setup && confirmed.as_ref() != Some(&config) {
                let settings = aster_config::load(&ctx.home)?;
                let profile = settings.selected_profile_name(ctx.profile.as_deref());
                if settings
                    .profiles
                    .get(&profile)
                    .and_then(|p| p.root_pubkey.as_ref())
                    != Some(&config.root)
                {
                    return Err(Error::usage(format!(
                        "workspace root differs; run ax workspace setup --node {node} explicitly"
                    )));
                }
                setup(ctx, node).await?;
                read_json(&path).map_err(transfer_error)
            } else {
                Ok(config)
            }
        }
        Err(first) => {
            let hint = format!("run ax workspace setup --node {node} first: {first}");
            if auto_setup {
                setup(ctx, node).await?;
                read_json(&path).map_err(|_| Error::usage(hint))
            } else {
                Err(Error::usage(hint))
            }
        }
    }
}

pub(crate) async fn push(
    ctx: &Ctx,
    args: &PushOptions,
    execute: Option<aster_exec::contract::ExecRequestV1>,
) -> Result<Value> {
    let node = resolve(ctx, &args.node)?;
    let config = workspace_config(ctx, &node, !args.dry_run).await?;
    let source = args.source.canonicalize()?;
    let git = args.git || (!args.directory && source.join(".git").exists());
    if args.delete && !git {
        return Err(Error::usage(
            "--delete currently requires Git selection; use --delete-path for explicit directory removals",
        ));
    }
    let id = execute
        .as_ref()
        .map(|r| r.request_id.clone())
        .or(args.id.clone())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let id = canonical_transfer_id(&id)?;
    // Structured output carries the id in its receipt; a stderr line would be
    // merged into that stream by a harness running `2>&1`.
    if !ctx.structured() {
        eprintln!("transfer_id: {id}");
    }
    let transfer: Result<Value> = async {
        let mut request = TransferRequest {
            durability: args.durability,
            id: id.clone(),
            tree: config.tree.clone(),
            destination: args.to.clone(),
            manifest: String::new(),
            live: None,
            execute: execute.clone(),
        };
        let prepared = if args.dry_run {
            Value::Null
        } else {
            call(
                ctx,
                &node,
                "workspace_prepare",
                serde_json::to_value(&request)?,
            )
            .await?
        };
        let publish = PublishRequest {
            id: id.clone(),
            tree: config.tree.clone(),
            source,
            destination: args.to.clone(),
            destination_root: serde_json::from_value(prepared["destination_root"].clone())?,
            durability: args.durability,
            execute,
            git,
            directory: args.directory,
            excludes: args.exclude.clone(),
            includes: args.include.iter().cloned().collect(),
            sensitive_overrides: args.allow_sensitive.iter().cloned().collect(),
            delete: args.delete,
            delete_paths: args.delete_path.iter().cloned().collect(),
        };
        if !prepared["status"].is_null() {
            call(
                ctx,
                &node,
                "workspace_validate_publication",
                serde_json::to_value(&publish)?,
            )
            .await?;
            let result =
                wait_transfer(ctx, &node, &id, prepared["status"].clone(), Value::Null).await?;
            if let Err(error) = call(ctx, &node, "workspace_retire", json!({"id":id})).await {
                tracing::warn!(%error,"source publication cleanup failed");
            }
            return Ok(transfer_receipt(result, &id));
        }
        let input = call(
            ctx,
            &node,
            if args.dry_run {
                "workspace_source_plan"
            } else {
                "workspace_publish"
            },
            serde_json::to_value(publish)?,
        )
        .await?;
        request.manifest = input["manifest"].as_str().unwrap_or_default().to_owned();
        request.live = serde_json::from_value(input["live"].clone())?;
        let mut result = call(
            ctx,
            &node,
            if args.dry_run {
                "workspace_plan"
            } else {
                "workspace_receive"
            },
            serde_json::to_value(request)?,
        )
        .await?;
        if args.dry_run {
            result["selection"] = input["selection"].clone();
            return Ok(transfer_receipt(result, &id));
        }
        let result = wait_transfer(ctx, &node, &id, result, input).await?;
        if let Err(error) = call(ctx, &node, "workspace_retire", json!({"id":id})).await {
            tracing::warn!(%error,"source publication cleanup failed");
        }
        Ok(transfer_receipt(result, &id))
    }
    .await;
    transfer.map_err(|error| transfer_failure(error, &id))
}
pub(crate) async fn pull(ctx: &Ctx, args: &PullOptions) -> Result<Value> {
    let node = resolve(ctx, &args.node)?;
    let config = workspace_config(ctx, &node, !args.dry_run).await?;
    if !std::path::Path::new(&args.from).is_absolute() {
        return Err(Error::usage(
            "--from is a path on the runner; use an absolute remote path",
        ));
    }
    let destination = args.to.canonicalize().map_err(|e| {
        Error::usage(format!(
            "cannot resolve local destination {}: {e}",
            args.to.display()
        ))
    })?;
    let id = args
        .id
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let id = canonical_transfer_id(&id)?;
    if !ctx.structured() {
        eprintln!("transfer_id: {id}");
    }
    let transfer: Result<Value> = async {
        let mut request = PullRequest {
            durability: args.durability,
            id: id.clone(),
            tree: config.tree.clone(),
            source_node: node.clone(),
            destination: destination.to_string_lossy().into_owned(),
            manifest: String::new(),
            live: None,
        };
        let prepared = if args.dry_run {
            Value::Null
        } else {
            call(
                ctx,
                &node,
                "workspace_pull_prepare",
                serde_json::to_value(&request)?,
            )
            .await?
        };
        let publish = PublishRequest {
            id: id.clone(),
            tree: config.tree.clone(),
            source: args.from.clone().into(),
            destination: destination.to_string_lossy().into_owned(),
            destination_root: serde_json::from_value(prepared["destination_root"].clone())?,
            durability: args.durability,
            execute: None,
            git: args.git,
            directory: args.directory,
            excludes: args.exclude.clone(),
            includes: args.include.iter().cloned().collect(),
            sensitive_overrides: args.allow_sensitive.iter().cloned().collect(),
            delete: false,
            delete_paths: Default::default(),
        };
        if !prepared["status"].is_null() {
            call(
                ctx,
                &node,
                "workspace_pull_validate",
                serde_json::to_value(&publish)?,
            )
            .await?;
            let result =
                wait_transfer(ctx, &node, &id, prepared["status"].clone(), Value::Null).await?;
            if let Err(error) = call(ctx, &node, "workspace_pull_retire", json!({"id":id})).await {
                tracing::warn!(%error,"source publication cleanup failed");
            }
            return Ok(transfer_receipt(result, &id));
        }
        let input = call(
            ctx,
            &node,
            if args.dry_run {
                "workspace_pull_source_plan"
            } else {
                "workspace_pull_publish"
            },
            serde_json::to_value(publish)?,
        )
        .await?;
        request.manifest = input["manifest"].as_str().unwrap_or_default().to_owned();
        request.live = serde_json::from_value(input["live"].clone())?;
        let mut result = call(
            ctx,
            &node,
            if args.dry_run {
                "workspace_pull_plan"
            } else {
                "workspace_pull_receive"
            },
            serde_json::to_value(request)?,
        )
        .await?;
        if args.dry_run {
            result["selection"] = input["selection"].clone();
            return Ok(transfer_receipt(result, &id));
        }
        let result = wait_transfer(ctx, &node, &id, result, input).await?;
        if let Err(error) = call(ctx, &node, "workspace_pull_retire", json!({"id":id})).await {
            tracing::warn!(%error,"source publication cleanup failed");
        }
        Ok(transfer_receipt(result, &id))
    }
    .await;
    transfer.map_err(|error| transfer_failure(error, &id))
}
async fn wait_transfer(
    ctx: &Ctx,
    node: &str,
    id: &str,
    mut result: Value,
    input: Value,
) -> Result<Value> {
    loop {
        match result["state"].as_str() {
            Some("complete") => {
                result["source_inventory"] = input["source_inventory"].clone();
                result["source_timings_us"] = input["source_timings_us"].clone();
                result["source_capture_api"] = input["source_capture_api"].clone();
                return Ok(result);
            }
            Some("failed" | "interrupted") => {
                return Err(Error::new(
                    aster_cli_kit::ErrorKind::Failure,
                    format!("transfer {id}: {}", result["error"]),
                ));
            }
            _ => (),
        }
        result = call(
            ctx,
            node,
            "workspace_wait",
            json!({"id":id,"timeout_ms":20_000}),
        )
        .await?;
    }
}
