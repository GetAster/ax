//! One executable-resolution rule for every supervisor.
//!
//! The Unix supervisors and the native Windows supervisor both start a
//! planned executable against a PATH the launch plan carries, never their own
//! inherited environment. The platforms differ only in extension probing and
//! in whether a hit recovers the on-disk spelling; the directory walk itself
//! is the same and lives here once.
//!
//! The same default install locations also compose the payload PATH a Unix
//! supervisor supplies when the plan carries no override.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// How a bare executable name is probed for extensions.
#[derive(Clone, Copy)]
pub enum Extensions<'a> {
    /// The exact name is the executable; the PATH list full-names its entries.
    None,
    /// Windows `PATHEXT`: the account's declared suffix list, or `None` when
    /// the variable is absent, in which case the loader's `.exe` fallback
    /// applies. Extensions are only probed for a name without its own.
    Windows(Option<&'a OsStr>),
}

/// One executable search: the PATH value, the extension rule, and whether a
/// case-insensitive hit recovers the on-disk spelling of the file name.
pub struct Search<'a> {
    /// Search path used to resolve program names.
    pub path: &'a OsStr,
    /// Executable suffixes accepted when searching directories.
    pub extensions: Extensions<'a>,
    /// Whether to recover the stored casing of an executable path.
    pub recover_case: bool,
}

/// Resolve `executable` against the PATH value in `search`.
///
/// On Unix the exact name is the executable. On Windows a name without an
/// extension is resolved only by appending each declared `PATHEXT` extension
/// in order, exactly as cmd.exe does: the bare extensionless file is never the
/// command. That matters because npm-style installs place a POSIX shell shim
/// (which `CreateProcessW` cannot start) beside the `.cmd`/`.ps1` shims, and a
/// name-first probe would hand back the unusable script. A name that already
/// carries an extension is used as given. The first existing file wins and the
/// returned path is anchored in the directory that held it. `None` means no
/// directory contained the executable; the caller decides how to report that.
pub fn find_in_path(executable: &OsStr, search: &Search<'_>) -> Option<PathBuf> {
    let name_has_extension = Path::new(executable).extension().is_some();
    let extensions = match search.extensions {
        Extensions::None => Vec::new(),
        Extensions::Windows(pathext) => executable_extensions(pathext),
    };
    for directory in std::env::split_paths(search.path) {
        if directory.as_os_str().is_empty() {
            continue;
        }
        let candidate = directory.join(executable);
        if matches!(search.extensions, Extensions::None) || name_has_extension {
            if candidate.is_file() {
                return Some(candidate);
            }
            continue;
        }
        for extension in &extensions {
            let mut probed = executable.to_owned();
            probed.push(extension);
            let candidate = directory.join(&probed);
            if !candidate.is_file() {
                continue;
            }
            if !search.recover_case {
                return Some(candidate);
            }
            // The probe matched case-insensitively; recover the on-disk
            // spelling so the resolved path names the real file — PATHEXT is
            // conventionally uppercase while scripts often are not.
            let found = std::fs::read_dir(&directory).ok().and_then(|entries| {
                entries
                    .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
                    .find(|entry| {
                        entry
                            .to_string_lossy()
                            .eq_ignore_ascii_case(&probed.to_string_lossy())
                    })
            });
            return Some(found.map(|name| directory.join(name)).unwrap_or(candidate));
        }
    }
    None
}

/// The suffixes a bare name is probed with. `PATHEXT` is the account's
/// declared list; `.exe` is the loader's fallback when it is absent or empty.
fn executable_extensions(pathext: Option<&OsStr>) -> Vec<String> {
    let Some(pathext) = pathext else {
        return vec![".exe".to_owned()];
    };
    let extensions: Vec<String> = pathext
        .to_string_lossy()
        .split(';')
        .map(str::trim)
        .filter(|extension| !extension.is_empty())
        .map(|extension| {
            if extension.starts_with('.') {
                extension.to_owned()
            } else {
                format!(".{extension}")
            }
        })
        .collect();
    if extensions.is_empty() {
        vec![".exe".to_owned()]
    } else {
        extensions
    }
}

/// The default install locations a payload PATH starts with, in order. The
/// account's own install locations come first, matching the native harness
/// installers and the deployed ax launcher.
pub fn default_search_directories(home: Option<&Path>) -> Vec<PathBuf> {
    let mut directories = Vec::new();
    if let Some(home) = home {
        directories.push(home.join(".local").join("bin"));
        directories.push(home.join(".cargo").join("bin"));
    }
    directories.extend(
        [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
        ]
        .map(PathBuf::from),
    );
    directories
}

/// The PATH a Unix supervisor gives a supervised payload when the plan does
/// not override it.
pub fn default_payload_path(home: &Path) -> String {
    default_search_directories(Some(home))
        .iter()
        .map(|directory| directory.display().to_string())
        .collect::<Vec<_>>()
        .join(":")
}
