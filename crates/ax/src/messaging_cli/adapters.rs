//! `ax agent adapters install opencode`: write the executable-hook adapter ax
//! ships for opencode into the host's messaging state directory and add its
//! `[adapters.opencode]` entry to that directory's `adapters.toml`.
//!
//! The hook travels inside the ax binary, so every way ax reaches a machine
//! (the release archive, `ax update`, `ax deploy ssh`) carries it without a
//! second file. A release archive with a new member would be refused by the
//! updater of every installed version. The registration is the same owner-local
//! file any hook uses (`AdapterRegistry::default_path`), at the location the
//! daemon reads, resolved as `ax agent contexts` resolves its own file. The
//! daemon reads the registration only when it starts.
//!
//! An `adapters.toml` that already exists is never rewritten: a missing
//! opencode entry is appended, so the owner's other entries and comments stay
//! as they are, and a different opencode entry is reported for the owner to
//! replace by hand.

use crate::messaging::harness::visible;
#[cfg(unix)]
use crate::messaging::v1::adapters::AdapterRegistry;
use aster_cli_kit::{Ctx, Error, Result};
use clap::Subcommand;
#[cfg(unix)]
use serde_json::json;
use std::path::{Path, PathBuf};

/// The opencode hook, embedded at build time.
#[cfg(unix)]
const OPENCODE_HOOK: &str = include_str!("../../adapters/opencode/ax-opencode-hook");

/// Install the executable-hook adapters ax ships.
// `pub` for the same reason as `ContextsCommand`: `AgentCommand` embeds it.
#[derive(Debug, Subcommand)]
pub(crate) enum AdaptersCommand {
    /// Install the opencode hook and register it for this host's ax service
    Install {
        /// Harness whose shipped adapter to install (`opencode`)
        harness: String,
        /// Absolute opencode program for the hook to run, recorded as
        /// OPENCODE_BIN (default: the program the agent's session runs, else
        /// `opencode` on the service PATH, else ~/.opencode/bin/opencode)
        #[arg(long, value_name = "PATH")]
        opencode: Option<PathBuf>,
    },
}

pub(crate) fn run(ctx: &Ctx, command: AdaptersCommand) -> Result<()> {
    let AdaptersCommand::Install { harness, opencode } = command;
    if harness != "opencode" {
        return Err(Error::usage(format!(
            "ax ships an executable-hook adapter only for opencode, not {}",
            visible(&harness)
        )));
    }
    install(ctx, opencode.as_deref())
}

#[cfg(not(unix))]
fn install(_ctx: &Ctx, _opencode: Option<&Path>) -> Result<()> {
    Err(Error::usage(
        "the opencode hook ax ships is a Unix executable script; it is not installed on this platform",
    ))
}

#[cfg(unix)]
fn install(ctx: &Ctx, opencode: Option<&Path>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let usage = |error: &dyn std::fmt::Display| Error::usage(visible(&format!("{error:#}")));
    if let Some(program) = opencode
        && !(program.is_absolute() && program.is_file())
    {
        return Err(Error::usage(format!(
            "--opencode must name an absolute opencode program; {} is not one",
            visible(&program.display().to_string())
        )));
    }
    let location = crate::messaging::contexts::resolve_location(
        &ctx.home,
        ctx.profile.as_deref(),
        crate::messaging::contexts::discovery_source(),
    )
    .map_err(|error| usage(&format!("adapter registration: {error:#}")))?;
    crate::messaging::contexts::ensure_managed_writable(&location)
        .map_err(|error| usage(&format!("adapter registration: {error:#}")))?;
    let state = &location.directory;
    let directory = state.join("adapters").join("opencode");
    crate::platform::private::private_dir(&directory)?;
    let hook = directory.join("ax-opencode-hook");
    let hook_written = match std::fs::read(&hook) {
        Ok(existing) if existing == OPENCODE_HOOK.as_bytes() => false,
        _ => {
            crate::platform::private::save_private(&hook, OPENCODE_HOOK.as_bytes())?;
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o700))?;
            true
        }
    };
    let config = AdapterRegistry::default_path(state);
    let registration_written = register(&config, &hook, opencode)?;
    let restart = hook_written || registration_written;
    if ctx.structured() {
        return ctx.emit_value(&json!({
            "harness": "opencode",
            "hook": {"path": hook, "state": if hook_written { "written" } else { "unchanged" }},
            "registration": {
                "path": config,
                "state": if registration_written { "written" } else { "already_present" },
            },
            "opencode": opencode,
            "restart_required": restart,
        }));
    }
    let shown = |path: &Path| visible(&path.display().to_string());
    ctx.print(&format!(
        "opencode hook: {} {}\nRegistration: {} {}",
        if hook_written {
            "written to"
        } else {
            "unchanged at"
        },
        shown(&hook),
        if registration_written {
            "added to"
        } else {
            "already in"
        },
        shown(&config),
    ))?;
    if restart {
        ctx.print(
            "Restart the ax service on this host so it loads the hook; it reads adapters.toml only when it starts.",
        )?;
    }
    Ok(())
}

/// Add the opencode entry to `config`. `Ok(false)` when an equal entry is
/// already there.
#[cfg(unix)]
fn register(config: &Path, hook: &Path, opencode: Option<&Path>) -> Result<bool> {
    let string = |value: &Path| toml::Value::String(value.display().to_string()).to_string();
    let mut entry = format!(
        "[adapters.opencode]\nexecutable = {}\ncontract_version = 1\n",
        string(hook)
    );
    if let Some(program) = opencode {
        entry.push_str(&format!(
            "environment = {{ OPENCODE_BIN = {} }}\n",
            string(program)
        ));
    }
    let existing = match std::fs::symlink_metadata(config) {
        Ok(_) => Some(
            String::from_utf8(crate::files::read_bounded(
                config,
                crate::messaging::v1::adapters::hook::MAX_HOOK_CONFIG_BYTES,
                true,
            )?)
            .map_err(|_| Error::usage("adapters.toml is not UTF-8"))?,
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let text = match existing {
        None => format!("version = 1\n\n{entry}"),
        Some(text) => {
            let parsed: toml::Table = toml::from_str(&text).map_err(|error| {
                Error::usage(format!(
                    "{} is not valid TOML ({}); fix it before registering opencode",
                    visible(&config.display().to_string()),
                    error.message()
                ))
            })?;
            if let Some(current) = parsed
                .get("adapters")
                .and_then(|adapters| adapters.get("opencode"))
            {
                let same_hook =
                    current.get("executable").and_then(toml::Value::as_str) == hook.to_str();
                let same_program = opencode.is_none_or(|program| {
                    current
                        .get("environment")
                        .and_then(|environment| environment.get("OPENCODE_BIN"))
                        .and_then(toml::Value::as_str)
                        == program.to_str()
                });
                if same_hook && same_program {
                    return Ok(false);
                }
                return Err(Error::usage(format!(
                    "{} already registers opencode differently; replace its [adapters.opencode] table with:\n{entry}",
                    visible(&config.display().to_string())
                )));
            }
            let mut text = text;
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push('\n');
            text.push_str(&entry);
            text
        }
    };
    toml::from_str::<toml::Table>(&text).map_err(|error| {
        Error::usage(format!("the registration would be invalid TOML: {error}"))
    })?;
    crate::platform::private::save_private(config, text.as_bytes())?;
    Ok(true)
}
