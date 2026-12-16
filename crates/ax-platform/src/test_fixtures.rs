//! Shared test-only filesystem fixtures.
//!
//! Private host state has to be private in production's sense on every
//! platform: mode 0700/0600 on Unix and an owner-only DACL on Windows. The
//! unit tests that seed such state share these two helpers so each test does
//! not restate the platform rule.

use std::path::Path;

/// Create `path` (and any missing parents) as a directory only this account
/// can read.
pub fn private_dir(path: &Path) {
    #[cfg(windows)]
    crate::windows::create_private_directory(path).expect("a test fixture directory is private");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(path).expect("a test fixture directory is created");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .expect("a test fixture directory is private");
    }
}

/// Write one private file, creating and keeping its directory private too.
pub fn write_private(path: &Path, bytes: impl AsRef<[u8]>) {
    private_dir(path.parent().expect("a test fixture file has a parent"));
    #[cfg(windows)]
    crate::private::save_private(path, bytes.as_ref())
        .expect("a test fixture file is written privately");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .expect("a test fixture file is created");
        file.write_all(bytes.as_ref())
            .expect("a test fixture file is written");
    }
}
