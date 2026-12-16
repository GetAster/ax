use anyhow::Result;
use ax_workspace::{ExecutionJournal, transfer};
pub(super) struct ReceiverEngine {
    // Owns the native receiver connection while this engine is cached.
    #[cfg_attr(windows, allow(dead_code))]
    receiver: transfer::Receiver,
}
impl ReceiverEngine {
    fn open(journal: &ExecutionJournal, path: &Path) -> Result<Self> {
        let destination = journal
            .context()
            .destination(
                path.to_str()
                    .ok_or_else(|| anyhow::anyhow!("destination path is not UTF-8"))?,
            )?
            .wait()?;
        let receiver = journal.native().receiver(&destination)?.wait()?;
        Ok(Self { receiver })
    }
    #[cfg(unix)]
    pub(super) fn receiver(&self) -> transfer::Receiver {
        self.receiver.clone()
    }
}
use std::{
    collections::{BTreeMap, VecDeque},
    ops::Deref,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const IDLE_CAPACITY: usize = 32;

#[derive(Clone, Default)]
pub(super) struct ReceiverCache {
    inner: Arc<Mutex<Entries>>,
    opening: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Default)]
struct Entries {
    engines: BTreeMap<PathBuf, Entry>,
    idle: VecDeque<PathBuf>,
}

struct Entry {
    engine: Arc<ReceiverEngine>,
    users: usize,
}

pub(super) struct ReceiverUse {
    engine: Arc<ReceiverEngine>,
    cache: ReceiverCache,
    target: PathBuf,
}

impl ReceiverCache {
    pub(super) async fn acquire(
        &self,
        journal: &ExecutionJournal,
        target: &Path,
    ) -> Result<Arc<ReceiverUse>> {
        // Preserve serialized engine opening without blocking runtime worker threads.
        let _opening = self.opening.lock().await;
        let cached = {
            let mut entries = crate::platform::unpoisoned(self.inner.lock());
            let engine = entries.engines.get_mut(target).map(|entry| {
                entry.users += 1;
                entry.engine.clone()
            });
            if engine.is_some() {
                entries.idle.retain(|path| path != target);
            }
            engine
        };
        let engine = if let Some(engine) = cached {
            engine
        } else {
            let journal = journal.clone();
            let path = target.to_owned();
            let engine = Arc::new(
                tokio::task::spawn_blocking(move || ReceiverEngine::open(&journal, &path))
                    .await??,
            );
            crate::platform::unpoisoned(self.inner.lock())
                .engines
                .insert(
                    target.to_owned(),
                    Entry {
                        engine: engine.clone(),
                        users: 1,
                    },
                );
            engine
        };
        Ok(Arc::new(ReceiverUse {
            engine,
            cache: self.clone(),
            target: target.to_owned(),
        }))
    }
}

impl Deref for ReceiverUse {
    type Target = ReceiverEngine;

    fn deref(&self) -> &Self::Target {
        &self.engine
    }
}

impl Drop for ReceiverUse {
    fn drop(&mut self) {
        let mut entries = crate::platform::unpoisoned(self.cache.inner.lock());
        let entry = entries
            .engines
            .get_mut(&self.target)
            .expect("checked-out receiver");
        entry.users -= 1;
        if entry.users == 0 {
            entries.idle.push_back(self.target.clone());
            while entries.idle.len() > IDLE_CAPACITY {
                let oldest = entries.idle.pop_front().expect("idle receiver");
                entries.engines.remove(&oldest);
            }
        }
    }
}
