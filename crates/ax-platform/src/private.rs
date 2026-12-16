//! Private file and directory helpers shared by identity bootstrap and every
//! module that writes private state (mode 0700/0600 on Unix, DACL on Windows).
use crate::{Error, ErrorKind, Result};
use std::{io::Write, path::Path};

/// Create or verify a real, owner-private state directory.
pub fn private_dir(path: &Path) -> Result<()> {
    #[cfg(windows)]
    crate::windows::create_private_directory(path)?;
    #[cfg(not(windows))]
    {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path)?;
    }
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return Err(Error::usage("bootstrap state must be a real directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != crate::euid() || meta.mode() & 0o077 != 0 {
            return Err(Error::new(
                ErrorKind::Denied,
                "bootstrap state must be private and owned by this user",
            ));
        }
    }
    #[cfg(windows)]
    crate::windows::verify_private_directory(path).map_err(|error| {
        Error::new(
            ErrorKind::Denied,
            format!("bootstrap state must be private and owned by this user: {error}"),
        )
    })?;
    Ok(())
}

/// Atomically replace a private state file with a fully written copy.
pub fn save_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if std::fs::symlink_metadata(path).is_ok() {
        crate::files::read_bounded(path, 65536, true)?;
    }
    let temp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
    #[cfg(windows)]
    let mut file = crate::windows::create_private_file_new(&temp)?;
    #[cfg(not(windows))]
    let mut file = {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&temp)?
    };
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(temp, path)?;
    // NTFS journals the rename; Windows has no supported directory fsync, so
    // only Unix flushes the parent entry.
    #[cfg(unix)]
    std::fs::File::open(path.parent().unwrap())?.sync_all()?;
    Ok(())
}
