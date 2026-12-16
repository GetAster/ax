//! A bounded worker permit for the helper's accept loop.
//!
//! `linux_helper::serve` holds one permit per worker thread so it stops
//! accepting while every worker is busy. A worker must return its permit on
//! every exit path: unwinding skips ordinary return paths, and each lost
//! permit eventually blocks the accept loop for good. The guard here is
//! platform-independent so its return-on-panic contract is testable on every
//! build host, not only where the helper runs.

use std::sync::mpsc;

/// A permit taken from the helper's worker pool. Dropping it returns the
/// permit to the accept loop, panic unwind included.
///
/// Only the Linux helper constructs it; on other platforms its tests are the
/// consumer, so the type is dead code outside Linux builds.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct WorkerPermit {
    release: Option<mpsc::SyncSender<()>>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl WorkerPermit {
    /// Block until a worker slot is free, then take it. The guard keeps a
    /// clone of the shared release sender, so dropping it frees the slot.
    pub(crate) fn acquire(
        permits: &mpsc::Receiver<()>,
        release: &mpsc::SyncSender<()>,
    ) -> std::io::Result<Self> {
        permits
            .recv()
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        Ok(Self {
            release: Some(release.clone()),
        })
    }

    /// Return the permit without spawning a worker, for example when the
    /// accept itself failed. Consuming the guard means its drop does nothing,
    /// so the permit is returned exactly once.
    pub(crate) fn release(mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
    }
}

impl Drop for WorkerPermit {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            // The channel is bounded and this send frees a slot, so it never
            // blocks. A failure means the receiver is gone and there is no
            // loop left to return the permit to.
            let _ = release.send(());
        }
    }
}
