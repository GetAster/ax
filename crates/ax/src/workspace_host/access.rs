//! Ax-owned workspace access, accepted only through the existing owner configure path.
use super::*;
use std::collections::BTreeMap;

pub(crate) const ACCESS_VERSION: u32 = 1;
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Role {
    Read,
    Write,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Configuration {
    pub version: u32,
    pub root: String,
    #[serde(rename = "workspace_id")]
    pub tree: String,
    pub revision: u64,
    pub active: bool,
    pub members: BTreeMap<String, Role>,
    pub peers: Vec<Route>,
}
impl Configuration {
    pub(crate) fn validate(&self, root: &[u8; 32], previous: Option<&Self>) -> Result<()> {
        ensure!(
            self.version == ACCESS_VERSION,
            "unsupported workspace access version; update both endpoints"
        );
        ensure!(
            self.root == hex::encode(root),
            "workspace access belongs to another root"
        );
        ensure!(
            self.revision > 0,
            "workspace access revision must be positive"
        );
        for key in std::iter::once(&self.tree).chain(self.members.keys()) {
            ensure!(
                hex::encode(ax_workspace::live::node_bytes(key)?) == *key,
                "workspace identities must be canonical hexadecimal"
            );
        }
        let mut peers = BTreeSet::new();
        for peer in &self.peers {
            peer.address()?;
            ensure!(
                peers.insert(&peer.node_id),
                "duplicate workspace peer route"
            );
        }
        if let Some(old) = previous {
            ensure!(
                self.tree == old.tree,
                "workspace identity is already pinned"
            );
            ensure!(
                self.revision >= old.revision,
                "stale workspace access revision"
            );
            ensure!(
                self.revision != old.revision || self == old,
                "conflicting workspace access revision"
            );
        }
        Ok(())
    }
    pub(crate) fn permits(
        &self,
        workspace: &str,
        local: &str,
        peer: &str,
        write: bool,
    ) -> Result<()> {
        ensure!(
            self.active && self.tree == workspace,
            "workspace access withdrawn or identity differs"
        );
        ensure!(
            self.members.contains_key(local),
            "local workspace member withdrawn"
        );
        let role = self
            .members
            .get(peer)
            .ok_or_else(|| anyhow::anyhow!("workspace peer is not a member"))?;
        ensure!(
            !write || *role == Role::Write,
            "workspace peer has no write role"
        );
        Ok(())
    }
}

#[cfg(unix)]
#[derive(Default)]
pub(super) struct Transfers(std::sync::Mutex<(u64, BTreeMap<u64, Active>)>);
#[cfg(unix)]
struct Active {
    workspace: String,
    peer: String,
    write: bool,
    cancel: Arc<std::sync::atomic::AtomicBool>,
}
#[cfg(unix)]
pub(super) struct TransferGuard {
    registry: Arc<Transfers>,
    id: u64,
}
#[cfg(unix)]
impl Drop for TransferGuard {
    fn drop(&mut self) {
        crate::platform::unpoisoned(self.registry.0.lock())
            .1
            .remove(&self.id);
    }
}
#[cfg(unix)]
impl Transfers {
    fn register(
        self: &Arc<Self>,
        workspace: &str,
        peer: &str,
        write: bool,
        cancel: Arc<std::sync::atomic::AtomicBool>,
    ) -> TransferGuard {
        let mut state = crate::platform::unpoisoned(self.0.lock());
        state.0 += 1;
        let id = state.0;
        state.1.insert(
            id,
            Active {
                workspace: workspace.into(),
                peer: peer.into(),
                write,
                cancel,
            },
        );
        TransferGuard {
            registry: self.clone(),
            id,
        }
    }
    pub(super) fn cancel(&self, local: &str, config: Option<&Configuration>, peer: Option<&str>) {
        for active in crate::platform::unpoisoned(self.0.lock()).1.values() {
            let denied = match (config, peer) {
                (Some(config), _) if config.tree != active.workspace => false,
                (Some(config), _) => config
                    .permits(&active.workspace, local, &active.peer, active.write)
                    .is_err(),
                (_, Some(peer)) => peer == local || peer == active.peer,
                _ => true,
            };
            if denied {
                active
                    .cancel
                    .store(true, std::sync::atomic::Ordering::Release);
            }
        }
    }
}
#[cfg(unix)]
impl PortalHost {
    async fn track_transfer(
        &self,
        workspace: &str,
        peer: &str,
        write: bool,
        cancel: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<TransferGuard> {
        let current = self.current.lock().await;
        let admission = current
            .get(workspace)
            .ok_or_else(|| anyhow::anyhow!("workspace access unavailable"))
            .and_then(|config| config.permits(workspace, &self.node_id, peer, write));
        if let Err(error) = admission {
            cancel.store(true, std::sync::atomic::Ordering::Release);
            return Err(error);
        }
        let guard = self
            .transfers
            .register(workspace, peer, write, cancel.clone());
        drop(current);
        // Register before checking live admission: an intervening revocation
        // either cancels this guard or makes the native check refuse.
        if peer != self.node_id
            && let Err(error) = self.check_peer(peer).await
        {
            cancel.store(true, std::sync::atomic::Ordering::Release);
            return Err(error);
        }
        Ok(guard)
    }
    /// Own the receive until rejection has drained its worker. The caller's
    /// receiver/engine lease remains held while this operation is awaited.
    pub(super) async fn track_receive(
        &self,
        workspace: &str,
        peer: &str,
        write: bool,
        attempt: ax_workspace::direct::ReceiveAttempt,
    ) -> Result<(TransferGuard, ax_workspace::direct::ReceiveAttempt)> {
        match self
            .track_transfer(workspace, peer, write, attempt.cancellation_flag())
            .await
        {
            Ok(guard) => Ok((guard, attempt)),
            Err(error) => {
                let _ = attempt.finish().await;
                Err(error)
            }
        }
    }
    /// Stop the work of revoked peers until the server's enrollment ends.
    /// `revocations` is a receiver of the attached server's enrollment taken
    /// before anything it must cover started; without one this subscribes now.
    #[cfg(unix)]
    pub(crate) async fn watch_enrollment(
        &self,
        revocations: Option<ax_runtime::sdk::enrollment::Revocations>,
    ) -> Result<()> {
        use ax_runtime::sdk::enrollment::RecvError;
        let mut revocations = match revocations {
            Some(revocations) => revocations,
            None => self.attached()?.enrollment.revocations(),
        };
        loop {
            let revoked = match revocations.recv().await {
                Ok(revoked) => Some(hex::encode(revoked.peer)),
                Err(RecvError::Lagged(_)) => None,
                Err(RecvError::Closed) => {
                    self.transfers.cancel(&self.node_id, None, None);
                    let _publication = self.publication.lock().await;
                    self.close_publications(None, None).await?;
                    anyhow::bail!("workspace enrollment monitor stopped");
                }
            };
            match revoked {
                Some(peer) => {
                    self.transfers.cancel(&self.node_id, None, Some(&peer));
                    let _publication = self.publication.lock().await;
                    self.close_publications(None, Some(&peer)).await?;
                }
                None => {
                    let peers: Vec<_> = self
                        .current
                        .lock()
                        .await
                        .values()
                        .flat_map(|c| c.members.keys().cloned())
                        .collect();
                    for peer in peers {
                        if peer != self.node_id && self.check_peer(&peer).await.is_err() {
                            // Unavailable and denied both stop current work, but
                            // neither rewrites the durable owner access list.
                            self.transfers.cancel(&self.node_id, None, Some(&peer));
                            let _publication = self.publication.lock().await;
                            self.close_publications(None, Some(&peer)).await?;
                        }
                    }
                }
            }
        }
    }
    /// Withdraw live publications. The caller holds `self.publication`.
    pub(super) async fn close_publications(
        &self,
        config: Option<&Configuration>,
        peer: Option<&str>,
    ) -> Result<()> {
        let withdrawn = {
            let mut publications = self.live_publications.lock().await;
            let ids: Vec<_> = publications
                .iter()
                .filter_map(|(id, (request, reference, _, write))| {
                    let receiver = hex::encode(reference.receiver);
                    let denied = if let Some(config) = config {
                        if config.tree != request.tree {
                            return None;
                        }
                        config
                            .permits(&request.tree, &self.node_id, &receiver, false)
                            .and_then(|_| {
                                config.permits(&request.tree, &self.node_id, &self.node_id, *write)
                            })
                            .is_err()
                    } else {
                        peer.is_none_or(|peer| peer == self.node_id || peer == receiver)
                    };
                    denied.then(|| id.clone())
                })
                .collect();
            ids.into_iter()
                .filter_map(|id| publications.remove(&id))
                .collect::<Vec<_>>()
        };
        for (_, _, publication, _) in withdrawn {
            ax_workspace::wait(publication.close()?).await?;
        }
        self.release_unused_sources().await;
        Ok(())
    }
}
