//! Age-based cleanup of finished workspace transfers.
//!
//! Push and pull leave durable records behind: capture journals, publication
//! records and live-publication bindings. They exist so a later caller can
//! recover a job by its transfer ID, but nothing retired them, and a busy
//! development home grew to 7.8 GB of capture journals in under a week.
//!
//! The daemon prunes records older than [`CAPTURE_RETENTION`](crate::workspace_host::retention::CAPTURE_RETENTION)
//! once at startup and then every [`PRUNE_PERIOD`](crate::workspace_host::retention::PRUNE_PERIOD).
//! A transfer older than the window is no
//! longer recoverable through ax, so deleting its records gives up nothing the
//! window has not already given up. Content-addressed blob chunks in the node
//! store are reclaimed by Portal's blob GC, not by this pass.

use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// How long a finished transfer stays recoverable through ax.
pub(crate) const CAPTURE_RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// How often a running daemon repeats the prune after the startup pass.
pub(crate) const PRUNE_PERIOD: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Debug, Default)]
pub(crate) struct RetentionSummary {
    pub removed_entries: u64,
    pub removed_bytes: u64,
}
impl RetentionSummary {
    pub(crate) fn is_empty(&self) -> bool {
        self.removed_entries == 0
    }
}

/// Removes retired transfer state older than `cutoff`. Missing directories are
/// not an error, and a removal that fails is logged and skipped so one bad
/// entry cannot stop the pass.
pub(crate) fn prune_before(state: &Path, cutoff: SystemTime) -> Result<RetentionSummary> {
    let mut summary = RetentionSummary::default();
    // Released builds journal each capture as a whole directory.
    remove_old_entries(state.join("direct-captures"), cutoff, &mut summary)?;
    // Publication records written alongside those journals; the current
    // publish path reads them only to refuse a transfer ID collision.
    remove_old_entries(state.join("published"), cutoff, &mut summary)?;
    // Capture manifests from earlier development layouts.
    remove_old_entries(state.join("captures"), cutoff, &mut summary)?;
    // Live publication records and their identity bindings. After the window
    // an old transfer ID starts cleanly instead of erroring forever.
    remove_old_entries(state.join("live-publications"), cutoff, &mut summary)?;
    Ok(summary)
}

pub(crate) async fn prune(state: &Path) -> Result<RetentionSummary> {
    let state = state.to_path_buf();
    // The pass walks and removes journal directories, so it runs on the
    // blocking pool and never stalls the daemon's async runtime.
    tokio::task::spawn_blocking(move || prune_before(&state, SystemTime::now() - CAPTURE_RETENTION))
        .await?
}

fn remove_old_entries(
    directory: PathBuf,
    cutoff: SystemTime,
    summary: &mut RetentionSummary,
) -> Result<()> {
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // `symlink_metadata` keeps a symlink from being followed: the link is
        // removed, whatever it points at is left alone.
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                tracing::warn!(target: "ax::workspace", path = %path.display(), %error, "cannot inspect retired transfer entry");
                continue;
            }
        };
        let modified = match metadata.modified() {
            Ok(modified) => modified,
            Err(error) => {
                tracing::warn!(target: "ax::workspace", path = %path.display(), %error, "cannot age retired transfer entry");
                continue;
            }
        };
        if modified >= cutoff {
            continue;
        }
        // Sized before removal; after it the path is gone.
        let bytes = if metadata.is_dir() {
            directory_size(&path)
        } else {
            metadata.len()
        };
        let removed = if metadata.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        match removed {
            Ok(()) => {
                summary.removed_entries += 1;
                summary.removed_bytes += bytes;
            }
            Err(error) => {
                tracing::warn!(target: "ax::workspace", path = %path.display(), %error, "cannot remove retired transfer entry");
            }
        }
    }
    Ok(())
}

/// Best-effort byte count for a removed directory; the pass does not fail on
/// accounting errors.
fn directory_size(path: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut bytes = 0;
    for entry in entries.flatten() {
        let Ok(metadata) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if metadata.is_dir() {
            bytes += directory_size(&entry.path());
        } else {
            bytes += metadata.len();
        }
    }
    bytes
}
