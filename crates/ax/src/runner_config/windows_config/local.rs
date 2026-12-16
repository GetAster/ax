//! Local host configuration written during Windows owner setup.

use std::path::{Path, PathBuf};

use aster_cli_kit::{Ctx, Error, ErrorKind, Result};

use crate::messaging::provisioning::MessagingConfig;

use super::HostConfig;

/// `%LOCALAPPDATA%\ax\server.json`, the path the deploy-registered logon task
/// passes to `ax serve`.
pub(crate) fn default_config_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|base| Path::new(&base).join("ax").join("server.json"))
}

/// Write (or verify) the owner's Windows host configuration after identity
/// bootstrap. An existing configuration for another identity or home is
/// refused; the v1 reset has no silent migration.
pub(crate) fn write_default_config(
    ctx: &Ctx,
    profile: &str,
    messaging: &MessagingConfig,
    root_public_key: &str,
) -> Result<PathBuf> {
    let path = default_config_path().ok_or_else(|| {
        Error::usage("cannot determine the Windows host configuration path (LOCALAPPDATA is unset)")
    })?;
    write_default_config_at(&path, ctx, profile, messaging, root_public_key)?;
    Ok(path)
}

/// The path-taking form of [`write_default_config`], so the strict-equality
/// refusal is testable without process environment changes.
pub(crate) fn write_default_config_at(
    path: &std::path::Path,
    ctx: &Ctx,
    profile: &str,
    messaging: &MessagingConfig,
    root_public_key: &str,
) -> Result<()> {
    let config = HostConfig::local_only(
        ctx.home.join("messaging").join(profile),
        root_public_key.to_owned(),
        ctx.home.join("keys").join(format!("{profile}.node.key")),
        messaging.clone(),
    );
    config.validate()?;
    if std::fs::symlink_metadata(path).is_ok() {
        let existing = HostConfig::load(path)?;
        if existing != config {
            return Err(Error::new(
                ErrorKind::Denied,
                "an existing Windows host configuration belongs to another home or profile; explicit migration is required",
            ));
        }
        return Ok(());
    }
    crate::platform::private::private_dir(
        path.parent().ok_or_else(|| {
            Error::usage("Windows host configuration path has no parent directory")
        })?,
    )?;
    crate::platform::private::save_private(path, &serde_json::to_vec_pretty(&config)?)?;
    Ok(())
}
