//! Platform account principals.
//!
//! A Unix local endpoint is authorized to a uid; a Windows local endpoint is
//! authorized to a Security Identifier. Treating the Windows account as a
//! numeric UID (or the reverse) loses the identity that admission compares, so
//! both are kept in one tagged type and every comparison goes through
//! [`PlatformPrincipal::admits`].
//!
//! The SID string parsing, canonicalisation, principal-kind classification and
//! display forms are platform-independent and unit-tested on every host. Only
//! [`PlatformPrincipal::current`] needs the operating system.

use crate::{Error, ErrorKind, Result};
use serde::{Deserialize, Serialize};

/// Classification of a Windows principal. It is informational: admission
/// compares SIDs, never this kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsPrincipalKind {
    /// An ordinary user account.
    User,
    /// The built-in Administrators group (`S-1-5-32-544`).
    Administrator,
    /// LocalSystem (`S-1-5-18`).
    System,
    /// A service account (`S-1-5-19` LocalService or `S-1-5-20` NetworkService).
    Service,
}

impl WindowsPrincipalKind {
    /// Return the stable configuration label for this kind of account.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Administrator => "administrator",
            Self::System => "system",
            Self::Service => "service",
        }
    }
}

/// A live operating-system account, in the form the platform actually uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "platform", rename_all = "snake_case")]
pub enum PlatformPrincipal {
    /// A Unix account, matched by numeric user ID.
    Unix {
        /// Numeric Unix user ID used for admission.
        uid: u32,
        /// Primary group ID associated with the account.
        gid: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        /// Optional account name for configuration and display.
        name: Option<String>,
    },
    /// A Windows account, matched by its canonical SID.
    Windows {
        /// Canonical SID string, for example `S-1-5-21-1-2-3-1001`.
        sid: String,
        /// Classification of the Windows account for configuration and display.
        kind: WindowsPrincipalKind,
    },
}

impl PlatformPrincipal {
    /// A Unix principal without an account-name lookup. Provisioning records
    /// name accounts by uid and gid; the name is display-only.
    #[cfg(unix)]
    pub fn unix(uid: u32, gid: u32) -> Self {
        Self::Unix {
            uid,
            gid,
            name: unix_account_name(uid),
        }
    }

    /// A Unix principal for a payload account that may not exist on this host
    /// (deployment payloads), so no name is recorded.
    #[cfg(any(unix, feature = "test-support"))]
    pub fn unix_unnamed(uid: u32, gid: u32) -> Self {
        Self::Unix {
            uid,
            gid,
            name: None,
        }
    }

    /// A Windows principal from a SID string. The SID is validated and
    /// canonicalised; a Windows account never becomes a numeric identifier.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn windows(sid: &str) -> Result<Self> {
        let sid = canonical_sid(sid)?;
        let kind = windows_kind_for_sid(&sid);
        Ok(Self::Windows { sid, kind })
    }

    /// The principal of the current process token. This is the only operation
    /// that needs an operating-system call.
    pub fn current() -> Result<Self> {
        #[cfg(unix)]
        {
            Ok(Self::unix(crate::euid(), crate::egid()))
        }
        #[cfg(windows)]
        {
            let sid = super::windows::current_token_sid()?;
            Self::windows(&sid)
        }
        #[cfg(not(any(unix, windows)))]
        {
            Err(Error::new(
                ErrorKind::Unavailable,
                "operating-system principals are not implemented on this platform",
            ))
        }
    }

    /// The form persisted in provisioning configuration: identity fields only,
    /// with the display-only account name removed. Account-name lookup is not
    /// part of admission and can transiently fail, so storing it would make
    /// configuration comparison depend on the name service.
    pub fn for_storage(&self) -> Self {
        match self {
            Self::Unix { uid, gid, .. } => Self::Unix {
                uid: *uid,
                gid: *gid,
                name: None,
            },
            Self::Windows { .. } => self.clone(),
        }
    }

    /// Whether a peer credential identifies the same account as this
    /// principal. Unix compares uid only: gid and the account name are
    /// descriptive. Windows compares SIDs case-insensitively because the SID
    /// string form is not case-sensitive.
    pub fn admits(&self, peer: &Self) -> bool {
        match (self, peer) {
            (Self::Unix { uid, .. }, Self::Unix { uid: peer, .. }) => uid == peer,
            (Self::Windows { sid, .. }, Self::Windows { sid: peer, .. }) => {
                sid.eq_ignore_ascii_case(peer)
            }
            _ => false,
        }
    }

    /// Stable display form for diagnostics and operator output.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn display(&self) -> String {
        match self {
            Self::Unix {
                uid,
                gid,
                name: Some(name),
            } => format!("{name} (uid {uid}, gid {gid})"),
            Self::Unix {
                uid,
                gid,
                name: None,
            } => format!("uid {uid}, gid {gid}"),
            Self::Windows { sid, kind } => format!("{sid} ({})", kind.as_str()),
        }
    }

    /// The Unix uid when this is a Unix principal.
    #[cfg(any(unix, feature = "test-support"))]
    pub fn unix_uid(&self) -> Option<u32> {
        match self {
            Self::Unix { uid, .. } => Some(*uid),
            Self::Windows { .. } => None,
        }
    }

    /// The Windows SID when this is a Windows principal.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn windows_sid(&self) -> Option<&str> {
        match self {
            Self::Windows { sid, .. } => Some(sid),
            Self::Unix { .. } => None,
        }
    }
}

/// Look up the account name for a uid. A missing or undecodable entry is not
/// an error: the uid remains the authoritative identity.
#[cfg(unix)]
fn unix_account_name(uid: u32) -> Option<String> {
    let mut buffer = [0 as libc::c_char; 1024];
    // SAFETY: zeroing a POD passwd struct is sound, and getpwuid_r fully
    // overwrites the fields it reports before the null checks read them.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: the buffer and entry are valid for the duration of the call and
    // result points at entry on success.
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() || entry.pw_name.is_null() {
        return None;
    }
    // SAFETY: pw_name is a NUL-terminated string owned by the entry.
    let name = unsafe { std::ffi::CStr::from_ptr(entry.pw_name) };
    let name = name.to_string_lossy().into_owned();
    if name.is_empty() || name.chars().any(char::is_control) {
        None
    } else {
        Some(name)
    }
}

/// Validate and canonicalise a Windows SID string.
///
/// Accepted form: `S-<revision>-<authority>-<subauthority>...`, matching the
/// textual SID form Windows produces. Numbers are parsed and re-rendered, so
/// leading zeros and letter case do not change the identity. The revision and
/// authority are bounded to their on-the-wire sizes; subauthorities to 32 bits.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn canonical_sid(input: &str) -> Result<String> {
    let trimmed = input.trim();
    let Some(rest) = trimmed
        .strip_prefix("S-")
        .or_else(|| trimmed.strip_prefix("s-"))
    else {
        return Err(invalid_sid(input));
    };
    let mut parts = rest.split('-');
    let revision = parts
        .next()
        .and_then(parse_sid_number)
        .filter(|value| *value <= u64::from(u8::MAX))
        .ok_or_else(|| invalid_sid(input))?;
    let authority = parts
        .next()
        .and_then(parse_sid_number)
        .filter(|value| *value <= 0xffff_ffff_ffff)
        .ok_or_else(|| invalid_sid(input))?;
    let mut subauthorities = Vec::new();
    for part in parts {
        let value = parse_sid_number(part)
            .filter(|value| *value <= u64::from(u32::MAX))
            .ok_or_else(|| invalid_sid(input))?;
        subauthorities.push(value);
    }
    if subauthorities.len() > 15 {
        return Err(invalid_sid(input));
    }
    let mut canonical = format!("S-{revision}-{authority}");
    for value in subauthorities {
        canonical.push('-');
        canonical.push_str(&value.to_string());
    }
    Ok(canonical)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn parse_sid_number(part: &str) -> Option<u64> {
    if part.is_empty() || part.len() > 20 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

#[cfg_attr(not(windows), allow(dead_code))]
fn invalid_sid(input: &str) -> Error {
    Error::new(
        ErrorKind::Usage,
        format!("invalid Windows Security Identifier: {input}"),
    )
}

/// The well-known SID classification used for display. Any other SID is an
/// ordinary user.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn windows_kind_for_sid(sid: &str) -> WindowsPrincipalKind {
    let canonical = canonical_sid(sid).unwrap_or_default();
    match canonical.as_str() {
        "S-1-5-18" => WindowsPrincipalKind::System,
        "S-1-5-19" | "S-1-5-20" => WindowsPrincipalKind::Service,
        "S-1-5-32-544" => WindowsPrincipalKind::Administrator,
        _ => WindowsPrincipalKind::User,
    }
}
