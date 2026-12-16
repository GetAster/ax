//! SSH-account provisioning. No sudo, account creation or root helper.
use super::common::{command, protected, read_request, validate_request, write};
use super::*;
use crate::runner_config::transport;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};

struct Lock(PathBuf);
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}
fn private_dir(path: &Path) -> Result<()> {
    let uid = crate::platform::euid();
    if !path.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
    }
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(Error::new(
            ErrorKind::Denied,
            "runner directory must be private and owned by this user",
        ));
    }
    Ok(())
}
pub(super) async fn run(action: Action) -> Result<Value> {
    let uid = crate::platform::euid();
    let gid = crate::platform::egid();
    if uid == 0 {
        return Err(Error::usage(
            "user runner requires a non-root SSH account; use --system --run-as ACCOUNT",
        ));
    }
    let home = std::env::home_dir().ok_or_else(|| Error::usage("cannot determine home"))?;
    let config_dir = home.join(".config/ax");
    let state = home.join(".local/state/ax");
    let install = home.join(".local/share/ax");
    let lock = install.join(".deploy-lock");
    std::fs::create_dir(&lock).map_err(|_| {
        Error::usage("another installation or provisioning operation holds the deploy lock")
    })?;
    let _lock = Lock(lock);
    private_dir(&config_dir)?;
    private_dir(&state)?;
    let meta = config_dir.join("deployment.json");
    let key_path = state.join("node.key");
    match action {
        Action::Prepare(account) => {
            let actual = String::from_utf8(command("/usr/bin/id", &["-un"]).await?)?
                .trim()
                .to_owned();
            if account != actual {
                return Err(Error::usage("user mode can only run as the SSH account"));
            }
            let secret = if key_path.exists() {
                let text = String::from_utf8(protected(&key_path, uid, true)?)?;
                let bytes: [u8; 32] = hex::decode(text.trim())
                    .map_err(|_| Error::usage("invalid node key"))?
                    .try_into()
                    .map_err(|_| Error::usage("invalid node key"))?;
                aster_keystore::RootSecret::from_bytes(bytes)
            } else {
                if meta.exists() {
                    return Err(Error::new(
                        ErrorKind::Denied,
                        "runner key missing; refusing identity replacement",
                    ));
                }
                let secret = aster_keystore::RootSecret::generate()?;
                aster_keystore::write_secret_file(&key_path, &hex::encode(secret.as_bytes()))?;
                secret
            };
            let groups = String::from_utf8(command("/usr/bin/id", &["-G"]).await?)?
                .split_whitespace()
                .map(str::parse)
                .collect::<std::result::Result<Vec<u32>, _>>()
                .map_err(|_| Error::usage("invalid account groups"))?;
            let prepared = Prepared {
                node_id: secret.public_key_hex(),
                api_uid: uid,
                api_gid: gid,
                payload_uid: uid,
                payload_gid: gid,
                payload_groups: groups,
                account: actual,
                home,
            };
            let value = serde_json::to_value(&prepared)?;
            if meta.exists()
                && serde_json::from_slice::<Value>(&protected(&meta, uid, true)?)? != value
            {
                return Err(Error::new(
                    ErrorKind::Denied,
                    "runner identity/account changed; explicit migration required",
                ));
            }
            write(&meta, &serde_json::to_vec(&prepared)?, uid, gid, 0o600)?;
            Ok(value)
        }
        Action::Configure => {
            let prepared: Prepared = serde_json::from_slice(&protected(&meta, uid, true)?)?;
            let request = read_request()?;
            validate_request(&prepared, &request, &key_path, uid)?;
            let mut generated = server_config(&prepared, &request);
            generated["state_directory"] = json!(state);
            generated["credential_file"] =
                json!(transport::deployment_credential_file(&config_dir, true));
            generated["helper_socket"] = json!(state.join("unused.sock"));
            generated["user_supervisor"] = json!(install.join("supervisor"));
            generated["issuer"]["delegation_file"] = json!(config_dir.join("issuer.chain"));
            generated["messaging"] =
                serde_json::to_value(crate::messaging::provisioning::MessagingConfig {
                    grant_file: config_dir.join("registration-grant.json"),
                    inbox: state.join("inbox.db"),
                    registration_socket: state.join("registration.sock"),
                    registration_principal:
                        crate::platform::principal::PlatformPrincipal::unix_unnamed(uid, gid),
                    discovery_file: config_dir.join("messaging.json"),
                })?;
            let config_path = config_dir.join("server.json");
            let config = if config_path.exists() {
                let old = serde_json::from_slice(&protected(&config_path, uid, true)?)?;
                preserve_owner_config(old, generated, request.credential_scopes)?
            } else {
                generated
            };
            super::common::write_messaging(&config, &prepared, &request, uid, gid, true)?;
            let delegation_path = config_dir.join("issuer.chain");
            let restart = !config_path.exists()
                || protected(&config_path, uid, true)? != serde_json::to_vec(&config)?
                || !delegation_path.exists()
                || protected(&delegation_path, uid, true)? != request.delegation.as_bytes();
            write(
                &delegation_path,
                request.delegation.as_bytes(),
                uid,
                gid,
                0o600,
            )?;
            write(&config_path, &serde_json::to_vec(&config)?, uid, gid, 0o600)?;
            // One spelling per mode: the config value and the written file
            // both come from the shared rule, so they cannot drift apart.
            write(
                &transport::deployment_credential_file(&config_dir, true),
                request.credential.as_bytes(),
                uid,
                gid,
                0o600,
            )?;
            #[cfg(target_os = "linux")]
            {
                // A login session is not required; use the standard per-UID user bus.
                let runtime = format!("/run/user/{uid}");
                let output = tokio::process::Command::new("/usr/bin/systemctl")
                    .args([
                        "--user",
                        if restart { "restart" } else { "start" },
                        "ax.service",
                    ])
                    .env("XDG_RUNTIME_DIR", &runtime)
                    .env(
                        "DBUS_SESSION_BUS_ADDRESS",
                        format!("unix:path={runtime}/bus"),
                    )
                    .kill_on_drop(true)
                    .output();
                let output = tokio::time::timeout(Duration::from_secs(20), output)
                    .await
                    .map_err(|_| Error::usage("user service start timed out"))??;
                if !output.status.success() {
                    return Err(Error::usage(
                        "user systemd manager unavailable; check lingering and the user bus",
                    ));
                }
            }
            #[cfg(target_os = "macos")]
            super::super::services::macos::start(&config_path, restart).await?;
            Ok(json!({"configured":true,"node_id":prepared.node_id,"account":prepared.account}))
        }
        Action::Start => Err(Error::usage(
            "start-host is a Windows-only provisioning action",
        )),
        Action::Address => {
            let prepared: Prepared = serde_json::from_slice(&protected(&meta, uid, true)?)?;
            let address: Value =
                serde_json::from_slice(&protected(&state.join("address.json"), uid, true)?)?;
            if address["node_id"] != prepared.node_id {
                return Err(Error::new(
                    ErrorKind::Denied,
                    "runner address identity mismatch",
                ));
            }
            Ok(address)
        }
    }
}
