#![deny(missing_docs)]
//! Where Aster operator tools keep each profile's root private key (an
//! Ed25519 seed). Two stores:
//!
//! - **OS**: the macOS Keychain or Windows Credential Manager, service
//!   `aster`, account `root-key/<profile>`. The default on those platforms.
//! - **File**: `<home>/keys/<profile>.root.key`, 64 hex characters, in an
//!   owner-only directory (0700) and file (0600). The default elsewhere, and
//!   what headless hosts use.
//!
//! Each profile has two slots ([`Slot`]): the active root, and the next root
//! a pre-rotation commitment names (account `next-root-key/<profile>`, file
//! `<profile>.next-root.key`). The next root is meant to leave this machine
//! once committed; see `aster trust`.
//!
//! `AX_KEYSTORE=os|file` overrides the choice and `AX_KEYRING_SERVICE`
//! the OS service name; tests set both so they never touch real entries.
//!
//! **Trust boundary on macOS:** an item's partition is the whole signing team
//! (`teamid:<TEAM>`), so *any* binary signed by that Developer ID team, not
//! only the `aster` CLI, can read Aster root keys without a prompt. Signing a
//! binary with the team identity therefore grants it the deployment's trust
//! anchors; keep the team's signing to tools you would trust with them.
//!
//! Items also record the binary that created them as their owner. Builds
//! signed with the same Developer ID can read and
//! update each other's items without a prompt, but only the creating build
//! can delete one (`errSecInvalidOwnerEdit`), so after an upgrade deletion
//! falls back to `/usr/bin/security`. Release builds are signed with a stable
//! Developer ID and identifier (`scripts/macos/sign-cli.sh`); an ad-hoc build
//! is a different owner and may be refused or prompted. The data-protection
//! keychain would avoid this but needs an entitlement a bare CLI binary
//! cannot carry. Qualified by `scripts/macos/qualify-cli-keychain.sh`.

use std::fmt;
#[cfg(unix)]
use std::io::Read;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

mod error;
pub use error::{Error, Result};

/// The calling process's effective user id. The same policy as
/// `ax_platform::euid`: `geteuid` has no preconditions and cannot fail, so
/// the call is wrapped once here instead of carrying `unsafe` at every
/// ownership-check site (aster-keystore is published independently of
/// ax-platform and does not depend on aster-exec).
#[cfg(unix)]
pub(crate) fn euid() -> libc::uid_t {
    // SAFETY: geteuid has no preconditions and returns the calling process's
    // effective user id; nothing about the call can violate memory safety.
    unsafe { libc::geteuid() }
}

#[cfg(windows)]
mod windows;

/// Environment variable selecting the keyring or private-file backend.
pub const STORE_ENV: &str = "AX_KEYSTORE";
/// Environment variable selecting the service namespace within the OS keyring.
pub const SERVICE_ENV: &str = "AX_KEYRING_SERVICE";
const DEFAULT_SERVICE: &str = "ax";

/// A 32-byte Ed25519 seed, wiped from memory on drop.
pub struct RootSecret(Zeroizing<[u8; 32]>);

impl RootSecret {
    /// Hold the supplied Ed25519 seed in a memory buffer cleared on drop.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// A fresh key from the OS random number generator.
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(bytes.as_mut()).map_err(Error::Random)?;
        Ok(Self(bytes))
    }

    /// The Ed25519 public key, as 64 lowercase hex characters. The expanded
    /// signing key is wiped when it goes out of scope.
    pub fn public_key_hex(&self) -> String {
        let key = ed25519_dalek::SigningKey::from_bytes(&self.0);
        key.verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Write the key to a new owner-only file (64 hex characters and a
    /// newline, the secret-key file format), never replacing one.
    pub fn write_new_file(&self, path: &Path) -> Result<()> {
        let mut text = self.to_hex();
        text.push('\n');
        write_secret_file(path, &text)
    }

    /// 64 hex characters, either case, surrounding whitespace ignored.
    pub fn from_hex(text: &str) -> Result<Self> {
        let text = text.trim();
        if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::InvalidSeed);
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("validated hex");
        }
        Ok(Self(bytes))
    }

    /// Borrow the secret seed for a signing or encoding operation.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode the secret seed as lowercase hex in a buffer cleared on drop.
    pub fn to_hex(&self) -> Zeroizing<String> {
        let mut s = Zeroizing::new(String::with_capacity(64));
        for b in self.0.iter() {
            s.push(char::from_digit(u32::from(b >> 4), 16).expect("nibble"));
            s.push(char::from_digit(u32::from(b & 0xf), 16).expect("nibble"));
        }
        s
    }
}

impl fmt::Debug for RootSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RootSecret(<redacted>)")
    }
}

/// Which of a profile's keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// The active root.
    Root,
    /// The committed next root, which signs the rotation to itself.
    NextRoot,
}

impl Slot {
    fn account(self, profile: &str) -> String {
        match self {
            Self::Root => format!("root-key/{profile}"),
            Self::NextRoot => format!("next-root-key/{profile}"),
        }
    }
    fn file_name(self, profile: &str) -> String {
        match self {
            Self::Root => format!("{profile}.root.key"),
            Self::NextRoot => format!("{profile}.next-root.key"),
        }
    }
}

/// Active backend for private-key storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The operating system's native credential store.
    Os,
    /// Private files under the operator's configuration home.
    File,
}

/// A backend and service namespace used to read and write profile key slots.
#[derive(Debug, Clone)]
pub struct KeyStore {
    kind: Kind,
    service: String,
    dir: PathBuf,
}

impl KeyStore {
    /// The store for this platform, or the one `AX_KEYSTORE` names.
    pub fn open(home: &Path) -> Result<Self> {
        let kind = match std::env::var(STORE_ENV).ok().as_deref() {
            None | Some("") => default_kind(),
            Some("os") => Kind::Os,
            Some("file") => Kind::File,
            Some(other) => return Err(Error::InvalidBackend(other.to_owned())),
        };
        if kind == Kind::Os && !cfg!(any(target_os = "macos", windows)) {
            return Err(Error::BackendUnavailable(
                "no OS credential store support on this platform; use AX_KEYSTORE=file",
            ));
        }
        let service = std::env::var(SERVICE_ENV)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_SERVICE.into());
        Ok(Self {
            kind,
            service,
            dir: home.join("keys"),
        })
    }

    /// The file store under `home/keys`, independent of `AX_KEYSTORE`.
    /// Callers that must not consult or mutate the process environment (tests
    /// running in parallel, for example) select the store explicitly.
    pub fn file_store(home: &Path) -> Self {
        Self {
            kind: Kind::File,
            service: DEFAULT_SERVICE.into(),
            dir: home.join("keys"),
        }
    }

    /// Backend selected for this store.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Where `profile`'s root key lives, for messages.
    pub fn location(&self, profile: &str) -> String {
        self.location_in(profile, Slot::Root)
    }

    /// Where `profile`'s key in `slot` lives, for messages.
    pub fn location_in(&self, profile: &str, slot: Slot) -> String {
        match self.kind {
            Kind::Os if cfg!(windows) => format!(
                "Windows Credential Manager ({}, {})",
                self.service,
                slot.account(profile)
            ),
            Kind::Os => format!(
                "macOS Keychain (service {}, account {})",
                self.service,
                slot.account(profile)
            ),
            Kind::File => self.file(profile, slot).display().to_string(),
        }
    }

    /// Read the profile's current root seed, returning `None` for an empty slot.
    pub fn get(&self, profile: &str) -> Result<Option<RootSecret>> {
        self.get_in(profile, Slot::Root)
    }

    /// Read an explicit key slot, returning `None` if it is empty.
    pub fn get_in(&self, profile: &str, slot: Slot) -> Result<Option<RootSecret>> {
        check_profile(profile)?;
        let file = self.file(profile, slot);
        let hex = match self.kind {
            Kind::Os => os::get(&self.service, &slot.account(profile))?,
            // Refusal messages from `read_file_key` already name the file,
            // which is the file store's whole location; wrapping them in a
            // context would hide the chmod hint behind the top-level text.
            Kind::File => self.read_file_key(&file)?,
        };
        hex.map(|h| {
            RootSecret::from_hex(&h)
                .map_err(|error| error.at(format!("reading {}", self.location_in(profile, slot))))
        })
        .transpose()
    }

    /// Read one file key under the platform's private-file check. On Unix the
    /// file is opened first and its ownership and mode are verified on the
    /// opened object, so a path swap between a check and the read cannot
    /// substitute another file, and a final symlink or a blocking FIFO is
    /// refused by the open itself.
    fn read_file_key(&self, file: &Path) -> Result<Option<Zeroizing<String>>> {
        #[cfg(unix)]
        {
            let mut opened = match open_owner_only(file) {
                Ok(opened) => opened,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            let mut text = String::new();
            opened
                .read_to_string(&mut text)
                .map_err(|error| Error::from(error).at(format!("reading {}", file.display())))?;
            Ok(Some(Zeroizing::new(text)))
        }
        #[cfg(not(unix))]
        {
            match std::fs::read_to_string(file) {
                Ok(s) => {
                    let s = Zeroizing::new(s);
                    check_owner_only(file)?;
                    Ok(Some(s))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.into()),
            }
        }
    }

    /// Store a root key for a profile that has none; an existing key is
    /// never replaced.
    pub fn put_new(&self, profile: &str, secret: &RootSecret) -> Result<()> {
        self.put_new_in(profile, Slot::Root, secret)
    }

    /// Store a key in an explicit slot, refusing a slot that already holds one.
    pub fn put_new_in(&self, profile: &str, slot: Slot, secret: &RootSecret) -> Result<()> {
        check_profile(profile)?;
        if self.get_in(profile, slot)?.is_some() {
            return Err(Error::AlreadyExists(format!(
                "profile `{profile}` already has a key in {}",
                self.location_in(profile, slot)
            )));
        }
        match self.kind {
            Kind::Os => os::set(&self.service, &slot.account(profile), &secret.to_hex()),
            Kind::File => self.write_file(profile, slot, secret),
        }
        .map_err(|error| {
            error.at(format!(
                "storing the key in {}",
                self.location_in(profile, slot)
            ))
        })
    }

    /// `Ok(false)` when there was no key. An error leaves the key in place.
    pub fn delete(&self, profile: &str) -> Result<bool> {
        self.delete_in(profile, Slot::Root)
    }

    /// Remove the key in an explicit slot and report whether a key existed.
    pub fn delete_in(&self, profile: &str, slot: Slot) -> Result<bool> {
        check_profile(profile)?;
        match self.kind {
            Kind::Os => os::delete(&self.service, &slot.account(profile)),
            Kind::File => match std::fs::remove_file(self.file(profile, slot)) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e.into()),
            },
        }
        .map_err(|error| {
            error.at(format!(
                "removing the key from {}",
                self.location_in(profile, slot)
            ))
        })
    }

    fn file(&self, profile: &str, slot: Slot) -> PathBuf {
        self.dir.join(slot.file_name(profile))
    }

    fn write_file(&self, profile: &str, slot: Slot, secret: &RootSecret) -> Result<()> {
        #[cfg(windows)]
        crate::windows::set_private_directory(&self.dir)?;
        #[cfg(not(windows))]
        {
            let mut dir = std::fs::DirBuilder::new();
            dir.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
            dir.create(&self.dir)?;
            // An existing directory keeps its mode unless tightened here.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        secret.write_new_file(&self.file(profile, slot))
    }
}

fn default_kind() -> Kind {
    if cfg!(any(target_os = "macos", windows)) {
        Kind::Os
    } else {
        Kind::File
    }
}

/// The one profile-name rule, shared by every Aster tool.
fn check_profile(profile: &str) -> Result<()> {
    aster_config::validate_profile_name(profile).map_err(Error::InvalidProfile)
}

/// Write `text` to a new owner-only file at `path`, never replacing one: the
/// text is written and flushed to a temporary file first and then linked into
/// place, so a failure leaves no partial key behind.
pub fn write_secret_file(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).map_err(Error::Random)?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("key"),
        nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ));
    #[cfg(windows)]
    let result = (|| -> Result<()> {
        // The Windows file store creates the key file with a private DACL, so
        // moving it out of a protected directory does not widen access.
        let mut file = crate::windows::create_private_file(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        match std::fs::hard_link(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Error::AlreadyExists(
                format!("{} already exists; it is never overwritten", path.display()),
            )),
            Err(e) => Err(e.into()),
        }
    })();
    #[cfg(not(windows))]
    let result = (|| -> Result<()> {
        let mut open = std::fs::OpenOptions::new();
        open.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
        let mut file = open.open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        // A hard link fails if `path` exists, unlike a rename.
        match std::fs::hard_link(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Error::AlreadyExists(
                format!("{} already exists; it is never overwritten", path.display()),
            )),
            Err(e) => Err(e.into()),
        }
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

/// Open a key file without following a final symlink or blocking on a FIFO,
/// then verify ownership and mode on the opened object. This is the same
/// open-then-check sequence as the `ax-platform` file reader: a mode check by
/// path after the read leaves a window where the path can be swapped, and a
/// read through a symlink never sees the stored object's own mode.
#[cfg(unix)]
fn open_owner_only(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = options.open(path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            std::io::Error::new(
                e.kind(),
                format!("{} must not be a symbolic link", path.display()),
            )
        } else {
            e
        }
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} must be a regular file", path.display()),
        ));
    }
    if meta.uid() != crate::euid() || meta.mode() & 0o077 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} must be owned by this user with mode 0600 (run `chmod 600` on it)",
                path.display()
            ),
        ));
    }
    Ok(file)
}

/// Refuse a key file that grants access beyond this account, LocalSystem and
/// Administrators.
#[cfg(windows)]
fn check_owner_only(path: &Path) -> Result<()> {
    crate::windows::check_private_file(path)
        .map_err(|error| error.at(format!("{} is not private", path.display())))?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn check_owner_only(_: &Path) -> Result<()> {
    Ok(())
}

#[cfg(any(target_os = "macos", windows))]
mod os {
    use std::sync::OnceLock;

    use super::{Error, Result};
    use keyring_core::{Entry, Error as BackendError};
    use zeroize::Zeroizing;

    fn init() -> Result<()> {
        static INIT: OnceLock<std::result::Result<(), String>> = OnceLock::new();
        INIT.get_or_init(|| {
            #[cfg(target_os = "macos")]
            let store = apple_native_keyring_store::keychain::Store::new();
            #[cfg(windows)]
            let store = windows_native_keyring_store::Store::new();
            store
                .map(|s| keyring_core::set_default_store(s))
                .map_err(|e| e.to_string())
        })
        .clone()
        .map_err(Error::Backend)
    }

    pub fn get(service: &str, account: &str) -> Result<Option<Zeroizing<String>>> {
        init()?;
        match Entry::new(service, account)?.get_password() {
            Ok(v) => Ok(Some(Zeroizing::new(v))),
            Err(BackendError::NoEntry) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn set(service: &str, account: &str, secret: &str) -> Result<()> {
        init()?;
        Entry::new(service, account)?
            .set_password(secret)
            .map_err(Error::from)
    }

    pub fn delete(service: &str, account: &str) -> Result<bool> {
        init()?;
        match Entry::new(service, account)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(BackendError::NoEntry) => Ok(false),
            #[cfg(target_os = "macos")]
            Err(BackendError::NoStorageAccess(e)) => delete_with_security_tool(service, account)
                .map_err(|fallback| {
                    Error::Backend(format!("{e}; `security` fallback: {fallback}"))
                }),
            Err(e) => Err(e.into()),
        }
    }

    /// An item created by an earlier build of the CLI can be read but not
    /// deleted by this one; Apple's `security` tool can. Only the service and
    /// account names reach its command line.
    #[cfg(target_os = "macos")]
    fn delete_with_security_tool(service: &str, account: &str) -> Result<bool> {
        let out = std::process::Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", service, "-a", account])
            .stdin(std::process::Stdio::null())
            .output()?;
        if !out.status.success() {
            return Err(Error::Backend(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ));
        }
        Ok(true)
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod os {
    use super::{Error, Result};
    use zeroize::Zeroizing;

    pub fn get(_: &str, _: &str) -> Result<Option<Zeroizing<String>>> {
        Err(Error::BackendUnavailable(
            "no OS credential store on this platform",
        ))
    }
    pub fn set(_: &str, _: &str, _: &str) -> Result<()> {
        Err(Error::BackendUnavailable(
            "no OS credential store on this platform",
        ))
    }
    pub fn delete(_: &str, _: &str) -> Result<bool> {
        Err(Error::BackendUnavailable(
            "no OS credential store on this platform",
        ))
    }
}
