//! Linux systemd service registration.
//!
//! The definition writers are pure and compiled for tests on every platform,
//! so removal's recognition can be checked against exactly what deploy writes.
use super::supervisor_wrapper;
#[cfg(target_os = "linux")]
use super::write_managed;
#[cfg(target_os = "linux")]
use aster_cli_kit::{Error, Result};
#[cfg(target_os = "linux")]
use serde_json::{Value, json};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::{process::Stdio, time::Duration};

fn unit_quote(value: &str) -> String {
    format!(
        "\"{}\"",
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
            .replace('$', "$$")
    )
}

/// Creates the unit directory with an explicit mode, so removal's ancestor
/// check never refuses directories registration made under a group-writable
/// umask (`~/.config/systemd` is absent on a fresh account).
#[cfg(target_os = "linux")]
fn create_unit_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(path)
}

#[cfg(target_os = "linux")]
async fn command(program: &str, args: &[&str]) -> Result<std::process::Output> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args).stdin(Stdio::null()).kill_on_drop(true);
    if program == "systemctl" && args.contains(&"--user") {
        let runtime = format!("/run/user/{}", crate::platform::euid());
        cmd.env("XDG_RUNTIME_DIR", &runtime).env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={runtime}/bus"),
        );
    }
    Ok(tokio::time::timeout(Duration::from_secs(20), cmd.output())
        .await
        .map_err(|_| Error::usage(format!("{program} service operation timed out")))??)
}

#[cfg(target_os = "linux")]
pub(super) async fn register(system: bool, replace: bool) -> Result<Value> {
    if !Path::new("/run/systemd/system").is_dir() {
        return Ok(
            json!({"registered": false, "boot_enabled": false, "role": "execution_host", "reason": "Host is not running systemd"}),
        );
    }
    if system && crate::platform::euid() != 0 {
        return Err(Error::usage("system service registration requires root"));
    }
    let home = std::env::home_dir().ok_or_else(|| Error::usage("cannot determine host home"))?;
    let unit_dir = if system {
        "/etc/systemd/system".into()
    } else {
        home.join(".config/systemd/user")
    };
    create_unit_dir(&unit_dir)?;
    let config = if system {
        "/etc/ax/server.json".into()
    } else {
        home.join(".config/ax/server.json")
    };
    // The launcher resolves to the installed release, so definitions and
    // supervisor wrappers never embed a checksum-named path that updates and
    // retention pruning would strand.
    let launcher = if system {
        Path::new("/usr/local/bin/ax").to_path_buf()
    } else {
        home.join(".local/bin/ax")
    };
    let unit = unit_body(system, &launcher, &config);
    write_managed(&unit_dir.join("ax.service"), &unit, replace)?;
    let mut units = vec!["ax.service"];
    if system {
        // The helper is the same installed ax executable in a privileged role.
        // Configuration is owner-provisioned; absent files keep units inactive.
        let helper = helper_body(&launcher);
        write_managed(&unit_dir.join("ax-helper.service"), &helper, replace)?;
        std::fs::create_dir_all("/usr/local/libexec")?;
        // The helper's fixed systemd unit template takes one sealed-spec argument.
        // A real executable script needs its shebang first; write_managed marker is
        // for units, so refuse an existing unmanaged wrapper separately.
        write_managed(
            Path::new("/usr/local/libexec/ax-supervisor"),
            &supervisor_wrapper(&launcher, "supervisor"),
            replace,
        )?;

        units.insert(0, "ax-helper.service");
    }
    if !system {
        write_managed(
            &home.join(".local/share/ax/supervisor"),
            &supervisor_wrapper(&launcher, "user-supervisor"),
            replace,
        )?;
    }
    let mut prefix = Vec::new();
    if !system {
        prefix.push("--user");
    }
    let mut errors = Vec::new();
    for action in ["daemon-reload", "enable"] {
        let mut args = prefix.clone();
        args.push(action);
        if action == "enable" {
            args.extend(units.iter().copied());
        }
        let output = command("systemctl", &args).await?;
        if !output.status.success() {
            errors.push(String::from_utf8_lossy(&output.stderr).trim().to_owned());
        }
    }
    let mut lingering = system;
    if !system {
        // No implicit sudo: local policy may let this user enable lingering.
        let uid = command("id", &["-u"]).await?;
        let uid = String::from_utf8_lossy(&uid.stdout).trim().to_owned();
        let output = command("loginctl", &["--no-ask-password", "enable-linger", &uid]).await?;
        lingering = output.status.success();
        if !lingering {
            errors.push(
                "An administrator must enable lingering for this SSH user to start ax before login"
                    .into(),
            );
        }
    }
    // Start only a configured service, and never restart a running service during
    // an ordinary binary upgrade. Existing jobs keep their lifetime owners.
    let configured = config.is_file();
    if configured {
        let mut args = prefix.clone();
        args.push("start");
        args.extend(units.iter().copied());
        let output = command("systemctl", &args).await?;
        if !output.status.success() {
            errors.push(String::from_utf8_lossy(&output.stderr).trim().to_owned());
        }
    }
    let wsl = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .is_ok_and(|kernel| kernel.to_ascii_lowercase().contains("microsoft"));
    Ok(
        json!({"registered": true, "role": "execution_host", "unit": "ax.service", "scope": if system { "system" } else { "user" },
        "boot_enabled": errors.is_empty() && lingering, "boot_scope": "linux_distribution",
        "windows_keepalive_required": wsl, "configured": configured, "configuration": config,
        "helper_required": system, "account_required": if system { Some(crate::SERVICE_ACCOUNT) } else { None },
        "errors": errors, "note": "Complete owner-provisioned helper/account and enrollment configuration. No running service was restarted."}),
    )
}

/// The generated service unit; a pure function so tests pin what deploy writes.
pub(in crate::deploy) fn unit_body(system: bool, launcher: &Path, config: &Path) -> String {
    let binary = unit_quote(&launcher.to_string_lossy());
    let config_argument = unit_quote(&config.to_string_lossy());
    let condition = config.to_string_lossy().replace('%', "%%");
    let identity = service_identity(system);
    let dependencies = if system {
        "After=ax-helper.service\nRequires=ax-helper.service\n"
    } else {
        ""
    };
    let isolation = if system {
        "ProtectSystem=strict\nPrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nCapabilityBoundingSet=\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n"
    } else {
        ""
    };
    format!(
        "# Managed by ax deploy v1\n[Unit]\nDescription=ax execution host\nAfter=network-online.target time-sync.target\nWants=network-online.target time-sync.target\n{dependencies}ConditionPathExists={condition}\n\n[Service]\nType=simple\n{identity}ExecStart={binary} serve --config {config_argument}\nRestart=on-failure\nRestartSec=30\n{isolation}MemoryMax=512M\nTasksMax=128\nLimitNOFILE=4096\nTimeoutStartSec=30\nTimeoutStopSec=10\nUMask=0077\nNoNewPrivileges=yes\n\n[Install]\nWantedBy={}\n",
        if system {
            "multi-user.target"
        } else {
            "default.target"
        }
    )
}

/// The system-scope helper unit; the launcher selects the privileged release.
pub(in crate::deploy) fn helper_body(launcher: &Path) -> String {
    let binary = unit_quote(&launcher.to_string_lossy());
    format!(
        "# Managed by ax deploy v1\n[Unit]\nDescription=ax local execution helper\nAfter=local-fs.target\nConditionPathExists=/etc/ax/helper.json\n\n[Service]\nType=simple\nUser=root\nGroup=root\nExecStart={binary} internal helper /etc/ax/helper.json\nRuntimeDirectory=ax\nRuntimeDirectoryMode=0755\nStateDirectory=ax-helper\nStateDirectoryMode=0700\nUMask=0077\nRestart=on-failure\nRestartSec=5\nTimeoutStopSec=10\nProtectSystem=strict\nProtectHome=yes\nReadWritePaths=/run/ax /var/lib/ax-helper\nPrivateTmp=yes\nNoNewPrivileges=yes\nCapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE\nPrivateDevices=yes\nProtectControlGroups=yes\nProtectKernelLogs=yes\nProtectClock=yes\nRestrictNamespaces=yes\nSystemCallFilter=@system-service\nPrivateNetwork=yes\nMemoryDenyWriteExecute=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nRestrictAddressFamilies=AF_UNIX\nMemoryMax=256M\nTasksMax=64\nLimitNOFILE=1024\n\n[Install]\nWantedBy=multi-user.target\n"
    )
}

fn service_identity(system: bool) -> String {
    if system {
        format!(
            "User={}\nGroup={}\nRuntimeDirectory=ax-messaging\nRuntimeDirectoryMode=0755\nStateDirectory=ax\nStateDirectoryMode=0700\n",
            crate::SERVICE_ACCOUNT,
            crate::SERVICE_ACCOUNT
        )
    } else {
        String::new()
    }
}
