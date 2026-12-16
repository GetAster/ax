use super::common::*;
use super::*;
use crate::runner_config::transport;
use std::{
    fs,
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
};

const META: &str = "/etc/ax/deployment.json";

struct InstallLock(PathBuf);
impl Drop for InstallLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

fn owned_dir(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let created = match fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(error) => return Err(error.into()),
    };
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if meta.uid() != if created { 0 } else { uid } || meta.mode() & 0o022 != 0 {
        return Err(Error::new(
            ErrorKind::Denied,
            format!("unsafe provision directory: {}", path.display()),
        ));
    }
    // SAFETY: the descriptor belongs to the open directory File and stays
    // valid for the call; fchown takes integer uid/gid arguments only,
    // and the ownership/mode checks above gate which paths reach it.
    if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    Ok(())
}

async fn account(name: &str) -> Result<(u32, u32, PathBuf)> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(Error::usage("unsupported execution account name"));
    }
    let bytes = command("/usr/bin/getent", &["passwd", name]).await?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::usage("invalid account record"))?;
    let fields: Vec<_> = text.trim_end().split(':').collect();
    if fields.len() != 7 || fields[0] != name {
        return Err(Error::usage("invalid account record"));
    }
    let uid = fields[2]
        .parse()
        .map_err(|_| Error::usage("invalid account UID"))?;
    let gid = fields[3]
        .parse()
        .map_err(|_| Error::usage("invalid account GID"))?;
    let home = PathBuf::from(fields[5]);
    if !home.is_absolute() || uid == 0 || gid == 0 {
        return Err(Error::usage(
            "runner/API accounts must be non-root with absolute home directories",
        ));
    }
    Ok((uid, gid, home))
}

fn helper(prepared: &Prepared) -> Value {
    json!({"socket":"/run/ax/helper.sock","state_root":"/var/lib/ax-helper",
        "supervisor":"/usr/local/libexec/ax-supervisor","systemd_run":"/usr/bin/systemd-run",
        "api_uid":prepared.api_uid,"api_gid":prepared.api_gid,"payload_uid":prepared.payload_uid,
        "payload_gid":prepared.payload_gid,"payload_groups":prepared.payload_groups,
        "resource_limits":{"cpu_millis_per_second":null,"memory_bytes":null,"processes":null,"file_bytes":null}})
}

async fn prepare(name: &str) -> Result<Prepared> {
    let (payload_uid, payload_gid, home) = account(name).await?;
    if !home.is_dir() {
        return Err(Error::usage("execution account home is unavailable"));
    }
    // Fail before adopting an existing unmanaged service configuration.
    if Path::new("/etc/ax/server.json").exists() && !Path::new(META).exists() {
        return Err(Error::new(
            ErrorKind::Denied,
            "existing server configuration is not owned by automatic provisioning",
        ));
    }
    if account(crate::SERVICE_ACCOUNT).await.is_err() {
        if Path::new(META).exists() {
            return Err(Error::new(
                ErrorKind::Denied,
                "managed service account is missing or renamed; migrate it explicitly before deployment",
            ));
        }
        command(
            "/usr/sbin/useradd",
            &[
                "--system",
                "--user-group",
                "--home-dir",
                "/var/lib/ax",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                crate::SERVICE_ACCOUNT,
            ],
        )
        .await?;
    }
    let (api_uid, api_gid, api_home) = account(crate::SERVICE_ACCOUNT).await?;
    let api_record =
        String::from_utf8(command("/usr/bin/getent", &["passwd", crate::SERVICE_ACCOUNT]).await?)
            .map_err(|_| Error::usage("invalid API account record"))?;
    let shell = api_record.trim_end().rsplit(':').next().unwrap_or_default();
    let api_groups =
        String::from_utf8(command("/usr/bin/id", &["-G", crate::SERVICE_ACCOUNT]).await?)
            .map_err(|_| Error::usage("invalid API group record"))?;
    if !matches!(
        shell,
        "/usr/sbin/nologin" | "/sbin/nologin" | "/bin/false" | "/usr/bin/false"
    ) || api_groups.split_whitespace().collect::<Vec<_>>() != vec![api_gid.to_string()]
    {
        return Err(Error::new(
            ErrorKind::Denied,
            "existing API account has an interactive shell or extra groups",
        ));
    }
    if api_uid == payload_uid || api_gid == payload_gid || api_home != Path::new("/var/lib/ax") {
        return Err(Error::new(
            ErrorKind::Denied,
            "API account conflicts with the execution account or managed home",
        ));
    }
    let groups = command("/usr/bin/id", &["-G", name]).await?;
    let payload_groups = String::from_utf8(groups)
        .map_err(|_| Error::usage("invalid supplementary groups"))?
        .split_whitespace()
        .map(|v| {
            v.parse::<u32>()
                .map_err(|_| Error::usage("invalid supplementary group"))
        })
        .collect::<Result<Vec<_>>>()?;
    if payload_groups.contains(&0) || payload_groups.contains(&api_gid) {
        return Err(Error::new(
            ErrorKind::Denied,
            "payload groups include root or the API group",
        ));
    }
    // Refuse account migrations before changing any directory ownership.
    if Path::new(META).exists() {
        let old: Prepared = serde_json::from_slice(&protected(Path::new(META), 0, true)?)?;
        if old.api_uid != api_uid
            || old.api_gid != api_gid
            || old.payload_uid != payload_uid
            || old.payload_gid != payload_gid
            || old.payload_groups != payload_groups
            || old.account != name
            || old.home != home
        {
            return Err(Error::new(
                ErrorKind::Denied,
                "runner account binding changed; explicit migration is required",
            ));
        }
    }
    for path in ["/etc", "/var", "/var/lib", "/run"] {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(Error::new(
                ErrorKind::Denied,
                "unsafe system state ancestor",
            ));
        }
    }
    owned_dir(Path::new("/etc/ax"), 0, api_gid, 0o750)?;
    owned_dir(Path::new("/var/lib/ax"), api_uid, api_gid, 0o700)?;
    owned_dir(Path::new("/var/lib/ax/audit"), api_uid, api_gid, 0o700)?;
    owned_dir(Path::new("/var/lib/ax-helper"), 0, api_gid, 0o710)?;
    owned_dir(Path::new("/run/ax"), 0, api_gid, 0o755)?;
    let path = Path::new("/var/lib/ax/node.key");
    let secret = if fs::symlink_metadata(path).is_ok() {
        let bytes = protected(path, api_uid, true)?;
        aster_keystore::RootSecret::from_bytes(key(std::str::from_utf8(&bytes)
            .map_err(|_| Error::usage("invalid node key"))?
            .trim())?)
    } else {
        if Path::new(META).exists() {
            return Err(Error::new(
                ErrorKind::Denied,
                "provisioned node key is missing; refusing identity replacement",
            ));
        }
        let secret = aster_keystore::RootSecret::generate()?;
        write(
            path,
            hex::encode(secret.as_bytes()).as_bytes(),
            api_uid,
            api_gid,
            0o600,
        )?;
        secret
    };
    let prepared = Prepared {
        node_id: secret.public_key_hex(),
        api_uid,
        api_gid,
        payload_uid,
        payload_gid,
        payload_groups,
        account: name.into(),
        home,
    };
    let bytes = serde_json::to_vec(&prepared)?;
    if Path::new(META).exists() && protected(Path::new(META), 0, true)? != bytes {
        return Err(Error::new(
            ErrorKind::Denied,
            "existing runner identity/account binding differs; explicit migration is required",
        ));
    }
    if fs::symlink_metadata("/etc/ax/helper.json").is_ok() {
        let old: Value =
            serde_json::from_slice(&protected(Path::new("/etc/ax/helper.json"), 0, true)?)?;
        let mut managed = old.clone();
        if let Some(allow_sudo) = managed
            .as_object_mut()
            .and_then(|value| value.remove("allow_sudo"))
            && !allow_sudo.is_boolean()
        {
            return Err(Error::usage("helper allow_sudo must be a boolean"));
        }
        managed["resource_limits"] = helper(&prepared)["resource_limits"].clone();
        if managed != helper(&prepared) {
            return Err(Error::new(
                ErrorKind::Denied,
                "existing helper configuration differs; refusing to overwrite owner choices",
            ));
        }
    } else {
        write(
            Path::new("/etc/ax/helper.json"),
            &serde_json::to_vec(&helper(&prepared))?,
            0,
            0,
            0o600,
        )?;
    }
    write(Path::new(META), &bytes, 0, 0, 0o600)?;
    Ok(prepared)
}

async fn configure(request: Configure) -> Result<Value> {
    let prepared: Prepared = serde_json::from_slice(&protected(Path::new(META), 0, true)?)?;
    validate_request(
        &prepared,
        &request,
        Path::new("/var/lib/ax/node.key"),
        prepared.api_uid,
    )?;
    let generated = server_config(&prepared, &request);
    let config_path = Path::new("/etc/ax/server.json");
    let config = if config_path.exists() {
        let old = serde_json::from_slice(&protected(config_path, 0, false)?)?;
        preserve_owner_config(old, generated, request.credential_scopes)?
    } else {
        generated
    };
    write_messaging(&config, &prepared, &request, 0, prepared.api_gid, false)?;
    let delegation_path = Path::new("/etc/ax/issuer.chain");
    let restart = !config_path.exists()
        || protected(config_path, 0, false)? != serde_json::to_vec(&config)?
        || !delegation_path.exists()
        || protected(delegation_path, 0, false)? != request.delegation.as_bytes();
    for (path, bytes) in [
        (
            transport::DEPLOYED_CREDENTIAL_FILE,
            request.credential.as_bytes(),
        ),
        ("/etc/ax/issuer.chain", request.delegation.as_bytes()),
    ] {
        write(Path::new(path), bytes, 0, prepared.api_gid, 0o640)?;
    }
    write(
        config_path,
        &serde_json::to_vec(&config)?,
        0,
        prepared.api_gid,
        0o640,
    )?;
    command("/usr/bin/systemctl", &["start", "ax-helper.service"]).await?;
    command(
        "/usr/bin/systemctl",
        &[if restart { "restart" } else { "start" }, "ax.service"],
    )
    .await?;
    Ok(json!({"configured":true,"node_id":prepared.node_id,"account":prepared.account}))
}

pub(super) async fn run(action: Action) -> Result<Value> {
    if crate::platform::euid() != 0 {
        return Err(Error::new(
            ErrorKind::Denied,
            "runner provisioning requires root",
        ));
    }
    if !Path::new("/run/systemd/system").is_dir() {
        return Err(Error::usage("a running systemd is required"));
    }
    let base = Path::new("/usr/local/share/ax");
    for path in base.ancestors() {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(Error::new(
                ErrorKind::Denied,
                "unsafe system install ancestor",
            ));
        }
    }
    let path = base.join(".deploy-lock");
    fs::create_dir(&path).map_err(|_| {
        Error::new(
            ErrorKind::Unavailable,
            "another deployment/removal holds the system install lock",
        )
    })?;
    let _lock = InstallLock(path);
    match action {
        Action::Prepare(account) => {
            serde_json::to_value(prepare(&account).await?).map_err(Error::from)
        }
        Action::Configure => configure(read_request()?).await,
        Action::Start => Err(Error::usage(
            "start-host is a Windows-only provisioning action",
        )),
        Action::Address => {
            let prepared: Prepared = serde_json::from_slice(&protected(Path::new(META), 0, true)?)?;
            let address: Value = serde_json::from_slice(&protected(
                Path::new("/var/lib/ax/address.json"),
                prepared.api_uid,
                true,
            )?)?;
            if address["node_id"] != prepared.node_id {
                return Err(Error::new(
                    ErrorKind::Denied,
                    "runner address does not match its pinned node key",
                ));
            }
            Ok(address)
        }
    }
}
