//! Store and load the selected profile's root identity.

use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use aster_config::Profile;
use aster_keystore::{KeyStore, RootSecret};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RootKeyAction {
    Generated,
    Imported,
}

#[derive(Debug, Serialize)]
pub(crate) struct RootKeyChanged {
    pub(crate) profile: String,
    pub(crate) action: RootKeyAction,
    pub(crate) root_pubkey: String,
    pub(crate) store: String,
}

/// `--profile` / `AX_PROFILE`, else the active profile.
pub(crate) fn profile_name(ctx: &Ctx) -> Result<String> {
    aster_config::load(&ctx.home)?
        .selected_profile(ctx.profile.as_deref())
        .map_err(|e| Error::from(e).with_kind(ErrorKind::Usage))
}

pub(crate) fn public_hex(secret: &RootSecret) -> String {
    secret.public_key_hex()
}

pub(crate) fn parse_key(text: &str) -> Result<RootSecret> {
    let trimmed = text.trim();
    let hex = if trimmed.starts_with('{') {
        let mut file: KeyFile = serde_json::from_str(trimmed)
            .map_err(|_| Error::usage("the key file is not valid JSON"))?;
        zeroize::Zeroizing::new(
            file.private_key
                .take()
                .ok_or_else(|| Error::usage("the key file has no `private_key`"))?,
        )
    } else {
        zeroize::Zeroizing::new(trimmed.to_string())
    };
    RootSecret::from_hex(&hex).map_err(|e| Error::usage(e.to_string()))
}

/// Only the field we need, wiped on drop (other fields are skipped unread).
#[derive(serde::Deserialize)]
struct KeyFile {
    private_key: Option<String>,
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(k) = &mut self.private_key {
            k.zeroize();
        }
    }
}

/// Store `secret` for the selected profile and record its public key. The
/// profile is created when missing (and made active if the active name
/// points at nothing). If recording fails, the stored key is removed again.
pub(crate) fn store_root(
    ctx: &Ctx,
    secret: &RootSecret,
    action: RootKeyAction,
) -> Result<RootKeyChanged> {
    let name = profile_name(ctx)?;
    let store = KeyStore::open(&ctx.home)?;
    let pubkey = public_hex(secret);
    let cfg = aster_config::load(&ctx.home)?;
    let recorded = cfg.profiles.get(&name).and_then(|p| p.root_pubkey.clone());
    match (&recorded, store.get(&name)?) {
        (_, Some(existing)) if public_hex(&existing) == pubkey => {
            return Err(Error::usage(format!(
                "profile `{name}` already holds this root key"
            )));
        }
        (_, Some(_)) => {
            return Err(Error::usage(format!(
                "profile `{name}` already has a different root key in {}",
                store.location(&name)
            ))
            .with_hint("use a new profile: `ax key root generate --profile <new>`"));
        }
        (Some(recorded), None) if *recorded != pubkey => {
            return Err(Error::usage(format!(
                "profile `{name}` belongs to root public key {recorded}, not {pubkey}"
            ))
            .with_hint(match action {
                RootKeyAction::Generated => {
                    "import that key's backup, or use a new profile with --profile"
                }
                RootKeyAction::Imported => {
                    "import the matching key, or use a new profile with --profile"
                }
            }));
        }
        _ => {}
    }

    store.put_new(&name, secret)?;
    let recorded = aster_config::update(&ctx.home, |cfg| -> Result<()> {
        let profile = cfg
            .profiles
            .entry(name.clone())
            .or_insert_with(Profile::default);
        profile.root_pubkey = Some(pubkey.clone());
        if !cfg.profiles.contains_key(&cfg.active_profile) {
            cfg.active_profile = name.clone();
        }
        Ok(())
    });
    if let Err(e) = recorded {
        let _ = store.delete(&name);
        return Err(e);
    }
    Ok(RootKeyChanged {
        store: store.location(&name),
        profile: name,
        action,
        root_pubkey: pubkey,
    })
}
