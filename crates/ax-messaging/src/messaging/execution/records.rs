//! Durable records in the messaging v1 store.
use super::{AttemptRecord, ExecutionStore};
use crate::messaging::v1::db::Store;
use async_trait::async_trait;

/// Adapter over the one serialized messaging-store connection. The record
/// value is stored exactly as serialized, so a later schema migration can read
/// the same `records(kind,id)` row.
#[derive(Clone)]
pub(crate) struct StoreRecords {
    store: Store,
}

impl StoreRecords {
    pub(in crate::messaging) fn new(store: Store) -> Self {
        Self { store }
    }
}

#[async_trait]
impl ExecutionStore for StoreRecords {
    async fn get_record(&self, request_id: &str) -> anyhow::Result<Option<AttemptRecord>> {
        self.store.execution_record(request_id.to_owned()).await
    }

    async fn put_record(
        &self,
        record: &AttemptRecord,
        create_only: bool,
    ) -> anyhow::Result<AttemptRecord> {
        self.store
            .save_execution_record(record.clone(), create_only)
            .await
    }
}
