//! Shared, profile-scoped owner and local transport identity initialization.
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use fs2::FileExt;
use std::path::Path;

pub(crate) struct Identities {
    pub profile: String,
    pub root: aster_keystore::RootSecret,
    pub node: aster_keystore::RootSecret,
}

fn exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn initialize(ctx: &Ctx) -> Result<Identities> {
    let identities = initialize_keys(ctx)?;
    Ok(identities)
}

/// Refuse local identity bootstrap on a host that `ax deploy` manages.
///
/// A deploy-managed host already carries an owner root, node key and enrolled
/// peer transport in `%LOCALAPPDATA%\ax\server.json`. Running `ax admin setup`
/// there would generate a second root before `write_default_config` noticed
/// the existing file, so the refusal happens before any key work. The host is
/// identified by the parsed transport mode, never by structural key presence;
/// an unreadable or invalid configuration is refused too, because it cannot
/// prove this host is local-only.
#[cfg(windows)]
fn refuse_deploy_managed_host() -> Result<()> {
    match crate::runner_config::windows_config::default_config_path() {
        Some(path) => refuse_deploy_managed_path(&path),
        None => Ok(()),
    }
}

#[cfg(windows)]
fn refuse_deploy_managed_path(path: &Path) -> Result<()> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    let config = crate::runner_config::windows_config::HostConfig::load(path).map_err(|error| {
        Error::new(
            ErrorKind::Denied,
            format!(
                "existing Windows host configuration {} is unreadable or invalid: {}",
                path.display(),
                error.message()
            ),
        )
    })?;
    if config.peer_transport {
        return Err(Error::new(
            ErrorKind::Denied,
            "this Windows machine is managed by ax deploy; configure it from the owner machine instead of running ax admin setup here",
        )
        .with_hint(
            "run `ax deploy ssh <destination> --name <name>` from the owner machine; local setup would generate a second root",
        ));
    }
    Ok(())
}

pub(crate) fn initialize_keys(ctx: &Ctx) -> Result<Identities> {
    #[cfg(windows)]
    refuse_deploy_managed_host()?;
    let profile = crate::profile_keys::profile_name(ctx)?;
    let mut selected_ctx = ctx.clone();
    selected_ctx.profile = Some(profile.clone());
    aster_config::validate_profile_name(&profile)?;
    let keys = ctx.home.join("keys");
    crate::platform::private::private_dir(&keys)?;
    let lock_path = keys.join(format!("{profile}.identity.lock"));
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let lock = options.open(&lock_path)?;
    crate::files::read_bounded(&lock_path, 0, true)?;
    lock.try_lock_exclusive().map_err(|_| {
        Error::new(
            ErrorKind::Unavailable,
            "another operation owns this profile's identity initialization",
        )
    })?;
    let cfg = aster_config::load(&ctx.home)?;
    let settings = cfg.profiles.get(&profile).cloned().unwrap_or_default();
    let store = aster_keystore::KeyStore::open(&ctx.home)?;
    let root = match store.get(&profile)? {
        Some(root) => root,
        None => {
            if settings.root_pubkey.is_some() {
                return Err(Error::new(
                    ErrorKind::Denied,
                    "bootstrap needs the selected profile's existing root private key",
                )
                .with_hint(crate::root_key_elsewhere(false)));
            }
            let root = aster_keystore::RootSecret::generate()?;
            crate::profile_keys::store_root(
                &selected_ctx,
                &root,
                crate::profile_keys::RootKeyAction::Generated,
            )?;
            root
        }
    };
    if settings
        .root_pubkey
        .as_ref()
        .is_some_and(|p| p != &root.public_key_hex())
    {
        return Err(Error::new(
            ErrorKind::Denied,
            "profile root and keystore disagree",
        ));
    }
    let key_path = keys.join(format!("{profile}.node.key"));
    // Persist public identity separately so loss or replacement of an admin-created
    // node key is detected before deployment has created any credentials.
    let id_path = keys.join(format!("{profile}.node.id"));
    let recorded = if exists(&id_path)? {
        Some(
            String::from_utf8(crate::files::read_bounded(&id_path, 64, true)?)
                .map_err(|_| Error::usage("invalid recorded node identity"))?,
        )
    } else {
        None
    };
    let node = if exists(&key_path)? {
        let bytes = zeroize::Zeroizing::new(crate::files::read_bounded(&key_path, 128, true)?);
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::usage("invalid caller key"))?;
        let key = aster_exec::policy::parse_node_id(text.trim())
            .ok_or_else(|| Error::usage("invalid caller key"))?;
        aster_keystore::RootSecret::from_bytes(key)
    } else {
        if recorded.is_some() || settings.exec_credential_file.is_some() {
            return Err(Error::new(
                ErrorKind::Denied,
                "existing caller key is missing; refusing identity replacement",
            ));
        }
        let node = aster_keystore::RootSecret::generate()?;
        aster_keystore::write_secret_file(
            &key_path,
            &zeroize::Zeroizing::new(hex::encode(*node.as_bytes())),
        )?;
        node
    };
    let node_id = node.public_key_hex();
    if recorded.as_ref().is_some_and(|id| id != &node_id) {
        return Err(Error::new(
            ErrorKind::Denied,
            "recorded node identity and key disagree",
        ));
    }
    if recorded.is_none() {
        aster_keystore::write_secret_file(&id_path, &node_id)?;
    }
    aster_config::update(&ctx.home, |cfg| -> Result<()> {
        let settings = cfg.profiles.entry(profile.clone()).or_default();
        if settings
            .root_pubkey
            .as_ref()
            .is_some_and(|p| p != &root.public_key_hex())
        {
            return Err(Error::new(
                ErrorKind::Denied,
                "profile root and keystore disagree",
            ));
        }
        settings.root_pubkey = Some(root.public_key_hex());
        Ok(())
    })?;
    let grant_path = keys.join(format!("{profile}.registration-grant.json"));
    let pin_path = keys.join(format!("{profile}.registration-grant.pin.json"));
    crate::messaging::provisioning::load_or_issue(
        &grant_path,
        &pin_path,
        root.as_bytes(),
        identity_bytes(&node_id)?,
    )?;
    let messaging_base = ctx.home.join("messaging");
    crate::platform::private::private_dir(&messaging_base)?;
    let messaging_dir = messaging_base.join(&profile);
    crate::platform::private::private_dir(&messaging_dir)?;
    let principal = crate::platform::principal::PlatformPrincipal::current()?.for_storage();
    let messaging = crate::messaging::provisioning::MessagingConfig {
        grant_file: grant_path,
        inbox: messaging_dir.join("inbox.db"),
        registration_socket: messaging_dir.join("registration.sock"),
        registration_principal: principal.clone(),
        discovery_file: messaging_dir.join("discovery.json"),
    };
    let config_path = messaging_dir.join("config.json");
    if exists(&config_path)? {
        let old: crate::messaging::provisioning::MessagingConfig =
            serde_json::from_slice(&crate::files::read_bounded(&config_path, 65536, true)?)?;
        if old != messaging {
            return Err(Error::new(
                ErrorKind::Denied,
                "local messaging identity or access changed; explicit migration is required",
            ));
        }
    }
    crate::platform::private::save_private(&config_path, &serde_json::to_vec(&messaging)?)?;
    // Windows has no deploy provisioning step for a host configuration yet;
    // `ax admin setup` writes the one the logon task and on-demand `ensure`
    // both pass to `ax serve`. The owner opts in to startup by registering the
    // task (ax deploy); setup never registers it implicitly.
    #[cfg(windows)]
    crate::runner_config::windows_config::write_default_config(
        ctx,
        &profile,
        &messaging,
        &root.public_key_hex(),
    )?;
    let discovery_root = crate::messaging::keys::PublicKey(identity_bytes(&root.public_key_hex())?);
    let discovery_node = crate::messaging::keys::PublicKey(identity_bytes(&node_id)?);
    write_discovery_record(&messaging.discovery_file, |pipe_secret| {
        crate::messaging::provisioning::Discovery {
            version: crate::messaging::provisioning::DISCOVERY_VERSION,
            root: discovery_root,
            node: discovery_node,
            registration_socket: messaging.registration_socket,
            registration_principal: principal,
            pipe_secret,
        }
    })?;
    Ok(Identities {
        profile,
        root,
        node,
    })
}

/// Write the local messaging discovery record.
///
/// The existing Windows pipe secret is read here, before `path` is replaced:
/// the record is the only place a live endpoint's derived pipe name is
/// recorded, so generating (or reading) the secret after the write would
/// rename the running service. Unix names a real socket and records no secret.
fn write_discovery_record(
    path: &Path,
    build: impl FnOnce(String) -> crate::messaging::provisioning::Discovery,
) -> Result<()> {
    #[cfg(windows)]
    let pipe_secret = crate::messaging::provisioning::Discovery::retained_pipe_secret(path);
    #[cfg(not(windows))]
    let pipe_secret = String::new();
    crate::platform::private::save_private(path, &serde_json::to_vec(&build(pipe_secret))?)
        .map_err(Into::into)
}

fn identity_bytes(value: &str) -> Result<[u8; 32]> {
    aster_exec::policy::parse_node_id(value).ok_or_else(|| Error::usage("invalid public identity"))
}
