//! Small parsing and file-publish helpers shared between the enrollment
//! CLI and exec delegation; both write credential files to
//! operator-supplied paths.

use std::io::Write;
use std::path::Path;

use aster_cli_kit::{Error, Result};

/// Seconds since the Unix epoch for signing and verifying credentials.
/// A clock before the epoch fails instead of issuing a timestamp of zero.
pub(crate) fn unix_now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

const DAY: u64 = 86_400;

/// Publish only a complete file, atomically and without replacing an
/// existing path.
pub(crate) fn write_new(out: &Path, unique: &str, text: &str) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temporary = parent.join(format!(".aster-enrollment-{unique}.tmp"));
    let mut file = options.open(&temporary)?;
    let written = (|| -> std::io::Result<()> {
        writeln!(file, "{text}")?;
        file.sync_all()?;
        drop(file);
        std::fs::hard_link(&temporary, out)
    })();
    let _ = std::fs::remove_file(&temporary);
    written?;
    Ok(())
}

pub(crate) fn parse_key(value: &str, what: &str) -> Result<[u8; 32]> {
    hex::decode(value)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| Error::usage(format!("{what} must be a 32-byte public key in hex")))
}

/// `<n>s`, `<n>m`, `<n>h` or `<n>d`; a bare number is seconds.
pub(crate) fn parse_duration(value: &str) -> Result<u64> {
    let value = value.trim();
    let (digits, unit) = match value.char_indices().last() {
        Some((index, unit)) if unit.is_ascii_alphabetic() => (&value[..index], unit),
        _ => (value, 's'),
    };
    let scale = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => DAY,
        _ => 0,
    };
    digits
        .parse::<u64>()
        .ok()
        .filter(|_| scale > 0)
        .and_then(|n| n.checked_mul(scale))
        .ok_or_else(|| {
            Error::usage(format!(
                "invalid duration `{value}`; use a number with s, m, h or d"
            ))
        })
}
