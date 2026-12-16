//! Remove obsolete workspace metadata only after a successful update.
use std::{fs, io::Read, path::Path};

use anyhow::{Context, Result};
use serde_json::Value;

fn directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

fn hex_id(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn old_configuration(value: &Value) -> bool {
    let Some(record) = value.as_object() else {
        return false;
    };
    record.len() == 3
        && record
            .get("namespace")
            .and_then(Value::as_str)
            .is_some_and(hex_id)
        && record
            .get("tree")
            .and_then(Value::as_str)
            .is_some_and(hex_id)
        && record.get("peers").is_some_and(Value::is_array)
}

fn old_authority(value: &Value) -> bool {
    let Some(record) = value.as_object() else {
        return false;
    };
    record.len() == 3
        && record
            .get("root")
            .and_then(Value::as_str)
            .is_some_and(hex_id)
        && record
            .get("secret")
            .and_then(Value::as_str)
            .is_some_and(hex_id)
        && record
            .get("trees")
            .and_then(Value::as_object)
            .is_some_and(|trees| {
                trees.iter().all(|(id, pair)| {
                    hex_id(id)
                        && pair.as_array().is_some_and(|pair| {
                            pair.len() == 2
                                && pair.iter().all(|value| value.as_str().is_some_and(hex_id))
                        })
                })
            })
}

fn remove_recognized(path: &Path, matches: fn(&Value) -> bool) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => metadata,
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // Old writers stored these files privately. Unexpected permissions or
    // ownership are left for the owner, rather than broadening cleanup scope.
    if metadata.mode() & 0o077 != 0
        || metadata.uid() != fs::symlink_metadata(path.parent().context("metadata parent")?)?.uid()
        || metadata.len() > 1024 * 1024
    {
        return Ok(());
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let opened = file.metadata()?;
    if (opened.dev(), opened.ino()) != (metadata.dev(), metadata.ino()) {
        return Ok(());
    }
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if serde_json::from_slice(&bytes).is_ok_and(|value| matches(&value)) {
        fs::remove_file(path).context("remove obsolete workspace metadata")?;
    }
    Ok(())
}

pub(super) fn cleanup(home: &Path, host_config: Option<&Path>) -> Result<()> {
    let profiles = home.join("workspaces");
    if directory(&profiles) {
        for profile in fs::read_dir(&profiles)? {
            let profile = profile?;
            if !profile.file_type()?.is_dir() {
                continue;
            }
            let path = profile.path();
            remove_recognized(&path.join("authority.json"), old_authority)?;
            for entry in fs::read_dir(&path)? {
                let entry = entry?;
                let path = entry.path();
                if path
                    .extension()
                    .is_some_and(|extension| extension == "json")
                    && path
                        .file_stem()
                        .and_then(|name| name.to_str())
                        .is_some_and(hex_id)
                {
                    remove_recognized(&path, old_configuration)?;
                }
            }
        }
    }
    let brokers = home.join("exec-runtime");
    if directory(&brokers) {
        for profile in fs::read_dir(&brokers)? {
            let profile = profile?;
            let workspaces = profile.path().join("workspaces");
            if profile.file_type()?.is_dir() && directory(&workspaces) {
                remove_recognized(&workspaces.join("configuration.json"), old_configuration)?;
            }
        }
    }
    if let Some(config) = host_config.filter(|path| path.exists()) {
        let value: Value = serde_json::from_slice(&fs::read(config)?)?;
        if let Some(state) = value["state_directory"].as_str() {
            let state = Path::new(state);
            let workspaces = state.join("workspaces");
            if state.is_absolute() && directory(&workspaces) {
                remove_recognized(&workspaces.join("configuration.json"), old_configuration)?;
            }
        }
    }
    Ok(())
}
