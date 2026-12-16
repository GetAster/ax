//! Bounded reads of operator-supplied files and the exclusive lock file type.
#[cfg(unix)]
use crate::ErrorKind;
use crate::{Error, Result};
use std::{io::Read, path::Path};

/// Read a regular file of at most `limit` bytes without following a final
/// symlink or blocking on a FIFO. A `secret` file must also be owned by this
/// user with no group or other access.
pub fn read_bounded(path: &Path, limit: usize, secret: bool) -> Result<Vec<u8>> {
    // A secret file is opened so that a symlink is refused and the access
    // control list is verified on the opened object, not on a path that could
    // be swapped between the check and the read.
    #[cfg(windows)]
    let file = if secret {
        crate::windows::open_private_read(path)?
    } else {
        crate::windows::open_regular_read(path)?
    };
    #[cfg(not(windows))]
    let file = {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        options.open(path)?
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err(Error::usage(format!(
            "{} must be a regular file of at most {limit} bytes",
            path.display()
        )));
    }
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != crate::euid() || meta.mode() & 0o077 != 0 {
            return Err(Error::new(
                ErrorKind::Denied,
                format!(
                    "{} must be owned by this user with mode 0600",
                    path.display()
                ),
            )
            .with_hint("restrict the file to mode 0600 before retrying"));
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = secret;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Error::usage(format!(
            "{} exceeds its size limit",
            path.display()
        )));
    }
    Ok(bytes)
}

/// A file holding an exclusive advisory lock, released explicitly when its
/// owner drops.
///
/// Closing the descriptor is not enough on Unix: a child process that another
/// thread is spawning at that moment shares the locked open file description
/// until its exec closes the inherited copy, so the lock would outlive its
/// owner and a re-acquisition in this process would be refused. An explicit
/// unlock releases the lock for every duplicate at once. On Windows the
/// unlock covers the range the lock took and only precedes the close that
/// releases it anyway.
pub struct LockedFile(pub std::fs::File);

impl Drop for LockedFile {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
