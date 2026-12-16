//! Host capacity checks, adapted from Portal embed_capacity (MIT OR Apache-2.0).

use std::path::{Path, PathBuf};

use crate::{Error, Result};
/// Space available on one filesystem at the time of the check.
pub struct VolumeCapacity {
    /// Stable identity used to group paths on the same volume.
    pub volume_id: String,
    /// Bytes available to the calling account.
    pub available_bytes: u64,
}

/// Native filesystem capacity checks using the host's actual filesystem view.
///
/// Supply the Aster blob backing path separately to `execute_with_capacity`;
/// an embedded node intentionally does not expose or guess its storage path.
/// The host must use that same real path, including mounts, when constructing
/// its node. A RAM-only store needs a separate host memory-budget provider.
///
/// Available bytes are for the calling OS account. They are evidence at the
/// instant of the check, rather than reserved capacity. The transfer checks at
/// execution time; disk usage can change afterwards. Unsupported platforms fail
/// explicitly. Windows uses the mount manager's volume GUID, not a drive letter;
/// network shares and filesystems that cannot supply that identity fail closed.
#[derive(Debug, Clone, Copy, Default)]
pub struct HostCapacity;

impl HostCapacity {
    /// Measure capacity on the nearest existing ancestor of an absolute path.
    pub fn available(&self, path: &Path) -> Result<VolumeCapacity> {
        native_capacity(&existing_ancestor(path)?)
    }
}

/// Query an intended, not-yet-created staging path through its closest existing
/// ancestor. `canonicalize` resolves real mount placement without making files.
fn existing_ancestor(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(at_path(path, "capacity path must be absolute"));
    }
    let mut candidate = path;
    loop {
        match candidate.canonicalize() {
            Ok(existing) => return Ok(existing),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                candidate = candidate
                    .parent()
                    .ok_or_else(|| at_path(path, "no existing capacity ancestor"))?;
            }
            Err(error) => {
                return Err(Error::CapacityIo {
                    operation: format!("resolving capacity filesystem for {}", path.display()),
                    source: error,
                });
            }
        }
    }
}

#[cfg(unix)]
fn native_capacity(path: &Path) -> Result<VolumeCapacity> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    let path_c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| at_path(path, "capacity path contains a NUL"))?;
    // The existing daemon disk guard uses the same statvfs contract. Here an
    // unknown capacity is an error because finite readiness must not fail open.
    // statvfs initializes the complete struct on success before we read it.
    let mut space = libc::statvfs::default();
    // SAFETY: path_c is NUL-terminated and space is a writable statvfs struct.
    if unsafe { libc::statvfs(path_c.as_ptr(), &mut space) } != 0 {
        return Err(capacity_io(path, "reading capacity for"));
    }
    let block_size = if space.f_frsize == 0 {
        space.f_bsize
    } else {
        space.f_frsize
    };
    if block_size == 0 || space.f_blocks == 0 {
        return Err(at_path(path, "filesystem reports unknown capacity"));
    }
    let available_bytes = u64::try_from(u128::from(space.f_bavail) * u128::from(block_size))
        .map_err(|_| at_path(path, "filesystem capacity exceeds u64 bytes"))?;
    let volume_id = format!("unix-device:{}", std::fs::metadata(path)?.dev());
    Ok(VolumeCapacity {
        volume_id,
        available_bytes,
    })
}

#[cfg(windows)]
fn native_capacity(path: &Path) -> Result<VolumeCapacity> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW,
    };

    // The free-space API takes a directory, even when the backing path is an
    // existing file. canonicalize above has already resolved reparse targets.
    let metadata = std::fs::metadata(path)?;
    let directory = if metadata.is_dir() {
        path
    } else {
        if !metadata.is_file() {
            return Err(at_path(path, "capacity path is not a file or directory"));
        }
        path.parent()
            .ok_or_else(|| at_path(path, "capacity file has no parent directory"))?
    };
    let mut wide: Vec<u16> = directory.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(at_path(directory, "capacity path contains a NUL"));
    }
    // UNC directory names require a trailing separator; it is valid for local
    // and extended-length directory paths as well.
    if wide.last() != Some(&u16::from(b'\\')) {
        wide.push(u16::from(b'\\'));
    }
    wide.push(0);
    let mut available_bytes = 0u64;
    // SAFETY: wide is NUL-terminated and the output points to writable u64.
    // The caller-available value honors per-user quotas; global free bytes do not.
    if unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut available_bytes,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(capacity_io(directory, "reading capacity for"));
    }
    let mut mount = vec![0u16; 32_768];
    // SAFETY: the input is terminated, and mount is writable for the supplied
    // number of UTF-16 characters, including the API's terminating NUL.
    if unsafe { GetVolumePathNameW(wide.as_ptr(), mount.as_mut_ptr(), mount.len() as u32) } == 0 {
        return Err(capacity_io(directory, "resolving capacity volume for"));
    }
    let end = mount
        .iter()
        .position(|c| *c == 0)
        .ok_or_else(|| at_path(directory, "unterminated volume mount path"))?;
    if end == 0 || mount[end - 1] != u16::from(b'\\') {
        return Err(at_path(directory, "incomplete volume mount path"));
    }
    mount.truncate(end + 1);
    let mut volume = [0u16; 64];
    // SAFETY: mount contains the terminated mount path, and volume is a writable
    // buffer larger than the documented maximum volume GUID path.
    if unsafe {
        GetVolumeNameForVolumeMountPointW(mount.as_ptr(), volume.as_mut_ptr(), volume.len() as u32)
    } == 0
    {
        return Err(capacity_io(
            directory,
            "identifying a local capacity volume for",
        ));
    }
    let end = volume
        .iter()
        .position(|c| *c == 0)
        .ok_or_else(|| at_path(directory, "unterminated volume GUID"))?;
    if end == 0 {
        return Err(at_path(directory, "empty capacity volume GUID"));
    }
    let identity = String::from_utf16(&volume[..end])
        .map_err(|_| at_path(directory, "invalid capacity volume GUID"))?;
    Ok(VolumeCapacity {
        volume_id: format!("windows-volume:{}", identity.to_ascii_lowercase()),
        available_bytes,
    })
}

#[cfg(not(any(unix, windows)))]
fn native_capacity(path: &Path) -> Result<VolumeCapacity> {
    Err(at_path(
        path,
        "native transfer capacity is unsupported on this platform",
    ))
}

fn at_path(path: &Path, reason: &'static str) -> Error {
    Error::Capacity {
        path: path.to_owned(),
        reason,
    }
}

#[cfg(any(unix, windows))]
fn capacity_io(path: &Path, operation: &str) -> Error {
    Error::CapacityIo {
        source: std::io::Error::last_os_error(),
        operation: format!("{operation} {}", path.display()),
    }
}
