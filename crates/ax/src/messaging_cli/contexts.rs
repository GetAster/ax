//! CLI for registering session-discovery roots.

use std::path::PathBuf;

use clap::Subcommand;

use crate::messaging::contexts::{
    RegisteredContext, context_lines, context_value, ensure_managed_writable, load, manage_lock,
    prepare_root, resolve_cli_location, same_root, save, standard_root, usage_error,
    validate_context, validate_label,
};
use crate::platform::principal::PlatformPrincipal;

/// Owner-registered harness configuration roots for session discovery. A
/// context labels roots outside the host daemon's own environment so running
/// sessions that never ran setup are still found; the label is display and
/// filter metadata only.
#[derive(Debug, Subcommand)]
pub(crate) enum ContextsCommand {
    /// Register or update one discovery context
    Add {
        /// Context label used by `--context` and the Context column
        name: String,
        /// Absolute Claude configuration root to discover under this label
        #[arg(long)]
        claude_config_dir: Option<PathBuf>,
        /// Absolute Codex state root (`CODEX_HOME`) to discover under this label
        #[arg(long)]
        codex_home: Option<PathBuf>,
    },
    /// List registered discovery contexts
    List,
    /// Remove a registered discovery context
    Remove {
        /// Context label to remove
        name: String,
    },
}

/// The CLI's `ax agent contexts` surface. The file is owner-managed local
/// state, so the command needs neither the local daemon nor any authority
/// beyond the account's own filesystem access.
pub(super) fn run(ctx: &aster_cli_kit::Ctx, command: ContextsCommand) -> aster_cli_kit::Result<()> {
    let location = resolve_cli_location(&ctx.home, ctx.profile.as_deref())?;
    let state = location.directory.clone();
    let principal = PlatformPrincipal::current()?.for_storage();
    match command {
        ContextsCommand::Add {
            name,
            claude_config_dir,
            codex_home,
        } => {
            ensure_managed_writable(&location)
                .map_err(|error| usage_error(format!("discovery contexts: {error:#}")))?;
            let _lock = manage_lock(&state)
                .map_err(|error| usage_error(format!("discovery contexts: {error:#}")))?;
            let mut stored = load(&state)
                .map_err(|error| usage_error(format!("discovery contexts: {error:#}")))?;
            validate_label(&name)
                .map_err(|error| usage_error(format!("discovery contexts: {error:#}")))?;
            let claude_config_dir = claude_config_dir
                .map(prepare_root)
                .transpose()
                .map_err(|error| usage_error(format!("{error:#}")))?;
            let codex_home = codex_home
                .map(prepare_root)
                .transpose()
                .map_err(|error| usage_error(format!("{error:#}")))?;
            if claude_config_dir.is_none() && codex_home.is_none() {
                return Err(usage_error(
                    "a discovery context needs at least one of --claude-config-dir or --codex-home",
                ));
            }
            // A context that names only the standard fallback roots may be
            // fully shadowed by the host's default context, but the host's
            // ambient configuration can legitimately differ (a daemon started
            // with CLAUDE_CONFIG_DIR set), so it is a warning, not a refusal.
            let standard = |harness: &str, root: &Option<PathBuf>| match root {
                Some(root) => standard_root(harness).is_some_and(|known| same_root(root, &known)),
                None => true,
            };
            let mut warnings = Vec::new();
            if standard("claude", &claude_config_dir) && standard("codex", &codex_home) {
                warnings.push(
                    "this context names only the standard fallback configuration roots; if the host's default context uses the same root, discovery ignores this entry because one root is probed once"
                        .to_owned(),
                );
            }
            let candidate = RegisteredContext {
                label: name.clone(),
                claude_config_dir,
                codex_home,
            };
            validate_context(&candidate, &principal)
                .map_err(|error| usage_error(format!("{error:#}")))?;
            // Two labels must not name the same configuration root: discovery
            // probes one context per harness root, so the second label could
            // never select a distinct set of sessions.
            for (harness, root) in candidate.roots() {
                let conflicting = stored.iter().find(|other| {
                    other.label != name
                        && match harness {
                            "Claude" => other
                                .claude_config_dir
                                .as_deref()
                                .is_some_and(|known| same_root(known, root)),
                            _ => other
                                .codex_home
                                .as_deref()
                                .is_some_and(|known| same_root(known, root)),
                        }
                });
                if let Some(other) = conflicting {
                    return Err(usage_error(format!(
                        "discovery context `{}` already names this {harness} configuration root; remove it first or reuse that context",
                        other.label
                    )));
                }
            }
            stored.retain(|context| context.label != name);
            stored.push(candidate.clone());
            stored.sort_by(|left, right| left.label.cmp(&right.label));
            save(&state, &stored)
                .map_err(|error| usage_error(format!("discovery contexts: {error:#}")))?;
            if ctx.structured() {
                let mut value = context_value(&candidate, &principal);
                if !warnings.is_empty() {
                    value["warnings"] = serde_json::json!(warnings);
                }
                return ctx.emit_value(&value);
            }
            ctx.print(&format!(
                "Registered discovery context: {}\n{}",
                crate::messaging::harness::visible(&candidate.label),
                context_lines(&candidate, &principal)
            ))?;
            for warning in &warnings {
                eprintln!("Warning: {warning}");
            }
            Ok(())
        }
        ContextsCommand::List => {
            let stored = load(&state)
                .map_err(|error| usage_error(format!("discovery contexts: {error:#}")))?;
            if ctx.structured() {
                let values: Vec<serde_json::Value> = stored
                    .iter()
                    .map(|context| context_value(context, &principal))
                    .collect();
                return ctx.emit_value(&serde_json::json!(values));
            }
            if stored.is_empty() {
                return ctx.print("No discovery contexts registered");
            }
            let mut text = String::new();
            for context in &stored {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(&crate::messaging::harness::visible(&context.label));
                text.push('\n');
                text.push_str(&context_lines(context, &principal));
            }
            ctx.print(&text)
        }
        ContextsCommand::Remove { name } => {
            ensure_managed_writable(&location)
                .map_err(|error| usage_error(format!("discovery contexts: {error:#}")))?;
            let _lock = manage_lock(&state)
                .map_err(|error| usage_error(format!("discovery contexts: {error:#}")))?;
            let mut stored = load(&state)
                .map_err(|error| usage_error(format!("discovery contexts: {error:#}")))?;
            let before = stored.len();
            stored.retain(|context| context.label != name);
            if stored.len() == before {
                return Err(usage_error(format!(
                    "no discovery context named `{}` is registered",
                    crate::messaging::harness::visible(&name)
                )));
            }
            save(&state, &stored)
                .map_err(|error| usage_error(format!("discovery contexts: {error:#}")))?;
            if ctx.structured() {
                return ctx.emit_value(&serde_json::json!({"name": name, "removed": true}));
            }
            ctx.print(&format!(
                "Removed discovery context: {}",
                crate::messaging::harness::visible(&name)
            ))
        }
    }
}
