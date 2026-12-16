//! Register ax's own host API. Never label the caller broker as an execution host.
#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(target_os = "macos")]
pub(crate) mod macos;
#[cfg(target_os = "windows")]
pub(super) mod windows;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use aster_cli_kit::Error;
use aster_cli_kit::Result;
use serde_json::Value;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::path::Path;

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn write_managed(path: &Path, body: &str, replace: bool) -> Result<()> {
    use std::io::Write;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.is_file() {
            return Err(Error::usage(format!(
                "{} must be a regular file",
                path.display()
            )));
        }
        let old = std::fs::read_to_string(path)?;
        if !old.starts_with("# Managed by ax deploy v1\n")
            && !old.starts_with("#!/bin/sh\n# Managed by ax deploy v1\n")
            && !old.starts_with(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- Managed by ax deploy v1 -->\n",
            )
        {
            if !replace {
                return Err(Error::usage(format!(
                    "{} is unmanaged; use --replace",
                    path.display()
                )));
            }
            let backup = path.with_extension(format!("previous-{}", uuid::Uuid::new_v4().simple()));
            std::fs::copy(path, backup)?;
        }
        if old == body {
            return Ok(());
        }
    }
    let temp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if body.starts_with("#!/") {
            0o755
        } else {
            0o644
        });
    }
    let mut file = options.open(&temp)?;
    file.write_all(body.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(temp, path)?;
    Ok(())
}

/// The supervisor script the job backend spawns; `role` selects the `internal`
/// entry point (`supervisor` for Linux system scope, `user-supervisor`
/// otherwise). The launcher resolves to the installed release.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(in crate::deploy) fn supervisor_wrapper(launcher: &Path, role: &str) -> String {
    format!(
        "#!/bin/sh\n# Managed by ax deploy v1\nexec {} internal {role} \"$@\"\n",
        super::quote(&launcher.to_string_lossy())
    )
}

pub(super) async fn register(system: bool, replace: bool) -> Result<Value> {
    #[cfg(target_os = "macos")]
    return macos::register(system, replace).await;
    #[cfg(target_os = "linux")]
    return linux::register(system, replace).await;
    #[cfg(target_os = "windows")]
    return windows::register(system, replace).await;
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (system, replace);
        Ok(
            serde_json::json!({"registered": false, "boot_enabled": false, "role": "execution_host", "reason": "Startup integration is not available on this platform"}),
        )
    }
}
