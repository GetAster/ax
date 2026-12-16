//! The broker's pooled Exec connections.
//!
//! The pool holds one shared cell per node. Every request that finds the cell
//! shares the client it eventually holds, and clients run concurrently, so a
//! failure can reach a request after the pool has already replaced the
//! connection it used. A [`Pooled`] client therefore carries the cell it came
//! from, and [`Remotes::evict`] drops only that cell.
use super::*;
use std::ops::Deref;

/// The shared, lazily connected client of one node.
pub(super) type Cell = Arc<OnceCell<aster_exec_client::Client>>;

/// A pooled client together with the pool cell that produced it.
pub(super) struct Pooled {
    node: String,
    cell: Cell,
    client: aster_exec_client::Client,
}

impl Pooled {}

impl Deref for Pooled {
    type Target = aster_exec_client::Client;

    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

/// Whether a failed call says the pooled connection must not be reused:
/// transport or deadline loss, UNAUTHENTICATED status, or an Exec
/// unauthenticated denial. A permission denial leaves it usable.
pub(super) fn invalidates_connection(error: &aster_exec_client::Error) -> bool {
    error.is_unavailable()
        || matches!(error, aster_exec_client::Error::Status(status) if status.code == 16)
        || matches!(
            error,
            aster_exec_client::Error::Exec(failure)
                if failure.code == aster_exec_client::ExecErrorCodeV1::Unauthenticated
        )
}

impl Remotes {
    /// The pooled connection to `node_id`, enrolling and connecting once.
    pub(super) async fn client(&self, node_id: &str) -> Result<Pooled> {
        crate::exec_protocol::identity(node_id)?;
        let cell = self
            .pool
            .lock()
            .await
            .entry(node_id.to_owned())
            .or_default()
            .clone();
        let client = cell
            .get_or_try_init(|| async {
                tokio::time::timeout(Duration::from_secs(15), self.connect(node_id))
                    .await
                    .map_err(|_| {
                        Error::new(
                            ErrorKind::Unavailable,
                            "remote enrollment/connection deadline exceeded",
                        )
                    })?
            })
            .await?
            .clone();
        Ok(Pooled {
            node: node_id.to_owned(),
            cell,
            client,
        })
    }

    /// Drop the connection `pooled` came from. A later failure of an
    /// already replaced connection leaves its replacement in place; the
    /// comparison and the removal happen under one hold of the pool lock.
    pub(super) async fn evict(&self, pooled: &Pooled) {
        let mut pool = self.pool.lock().await;
        if pool
            .get(&pooled.node)
            .is_some_and(|current| Arc::ptr_eq(current, &pooled.cell))
        {
            pool.remove(&pooled.node);
        }
    }
}
