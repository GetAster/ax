//! Standalone hosts retain a bounded, fsynced local audit without a collector.
//!
//! The sink is portable: Unix enforces its private mode on the directory and
//! segment files, Windows enforces the private NTFS policy through the same
//! platform helpers every other private object uses.
use aster_exec::service::AuditEvent;
use aster_exec::{contract::*, service::ExecAudit};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const SEGMENT_BYTES: u64 = 64 * 1024 * 1024;
const SEGMENTS: usize = 4;

/// Local audit sink used by ax’s execution backends.
#[derive(Clone)]
pub struct LocalAudit {
    directory: Arc<PathBuf>,
    writer: Arc<Mutex<()>>,
}

impl LocalAudit {
    /// Open the local audit log under the requested directory.
    pub fn open(directory: &Path) -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            let meta = std::fs::symlink_metadata(directory)?;
            if !meta.is_dir() || meta.uid() != crate::platform::euid() || meta.mode() & 0o077 != 0 {
                return Err(std::io::Error::other(
                    "audit directory must be private and owned by the API account",
                ));
            }
        }
        #[cfg(windows)]
        crate::platform::windows::verify_private_directory(directory)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        #[cfg(not(any(unix, windows)))]
        {
            if !std::fs::symlink_metadata(directory)?.is_dir() {
                return Err(std::io::Error::other("audit directory is not a directory"));
            }
        }
        Ok(Self {
            directory: Arc::new(directory.into()),
            writer: Arc::new(Mutex::new(())),
        })
    }

    fn append(&self, event: &AuditEvent) -> std::io::Result<()> {
        let _held = self
            .writer
            .lock()
            .map_err(|_| std::io::Error::other("audit writer unavailable"))?;
        let mut bytes = serde_json::to_vec(event)?;
        bytes.push(b'\n');
        if bytes.len() > 1024 * 1024 {
            return Err(std::io::Error::other("audit event too large"));
        }
        let path = self.directory.join("events.jsonl");
        let mut file = open(&path)?;
        repair_tail(&mut file)?;
        if file.metadata()?.len().saturating_add(bytes.len() as u64) > SEGMENT_BYTES {
            drop(file);
            let oldest = self
                .directory
                .join(format!("events.{}.jsonl", SEGMENTS - 1));
            match std::fs::remove_file(oldest) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
            for n in (1..SEGMENTS - 1).rev() {
                let from = self.directory.join(format!("events.{n}.jsonl"));
                if std::fs::symlink_metadata(&from).is_ok() {
                    // Validate each existing segment before rotating it.
                    drop(open(&from)?);
                    std::fs::rename(from, self.directory.join(format!("events.{}.jsonl", n + 1)))?;
                }
            }
            // Descending order, not rename semantics: each existing segment
            // moves to its next slot before the segment before it is moved
            // into the slot it just vacated. `std::fs::rename` replaces an
            // existing destination on Windows (MOVEFILE_REPLACE_EXISTING), so
            // the oldest segment is removed explicitly above and an ascending
            // order would instead overwrite the newer evidence.
            std::fs::rename(&path, self.directory.join("events.1.jsonl"))?;
            file = open(&path)?;
        }
        // Position the write at the durable end after tail repair. Unix's
        // append-mode handle ignores the position; Windows opens the private
        // file read-write (its FlushFileBuffers right is GENERIC_WRITE), so the
        // explicit end seek is what keeps the record append-only.
        file.seek(SeekFrom::End(0))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        // Windows has no supported directory fsync; NTFS journals the
        // directory entry. Unix flushes the parent entry explicitly.
        #[cfg(unix)]
        File::open(&*self.directory)?.sync_all()?;
        Ok(())
    }
}

/// Open or create the current segment for appending and reading.
#[cfg(unix)]
fn open(path: &Path) -> std::io::Result<File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != crate::platform::euid() || meta.mode() & 0o077 != 0 {
        return Err(std::io::Error::other(
            "audit segment must be a private owned regular file",
        ));
    }
    Ok(file)
}

#[cfg(windows)]
fn open(path: &Path) -> std::io::Result<File> {
    crate::platform::windows::open_private_file(path)
        .map_err(|error| std::io::Error::other(error.to_string()))
}

fn repair_tail(file: &mut File) -> std::io::Result<()> {
    let length = file.metadata()?.len();
    if length == 0 {
        return Ok(());
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    if last[0] == b'\n' {
        return Ok(());
    }
    let window = length.min(1024 * 1024 + 1);
    file.seek(SeekFrom::End(-(window as i64)))?;
    let mut tail = vec![0u8; window as usize];
    file.read_exact(&mut tail)?;
    let end = match tail.iter().rposition(|b| *b == b'\n') {
        Some(index) => length - window + index as u64 + 1,
        None if window == length => 0,
        None => {
            return Err(std::io::Error::other(
                "audit tail cannot be recovered within one event",
            ));
        }
    };
    file.set_len(end)?;
    file.sync_all()
}

#[async_trait::async_trait]
impl ExecAudit for LocalAudit {
    async fn admit(&self, event: AuditEvent) -> Result<(), ExecErrorV1> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.append(&event))
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or_else(|| {
                aster_exec::service::error(
                    ExecErrorCodeV1::AuditUnavailable,
                    "durable local audit unavailable",
                )
            })
    }
}
