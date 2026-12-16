//! Relaying signed disposition observations.
//!
//! After the destination host accepts a message, the sender retains one
//! [`OutgoingState`](super::local::OutgoingState) row for it. That row is the
//! durable work set for observation: the sender periodically asks the
//! destination host for the recipient-signed terminal disposition of each
//! forwarded message using one bounded batched request per peer per pass.
//!
//! The receiver serves only messages it retained as incoming whose signed
//! `origin_node` is the authenticated requesting node. This is the plan's
//! "original author" proof: an enrolled same-root peer asking about another
//! node's message receives no entry at all, so the response leaks no
//! existence information. A message that is retained and authorized but has
//! no terminal disposition yet is reported as explicitly
//! [`DispositionObservationEntry::Pending`], which the sender distinguishes
//! from an omitted ID.
//!
//! The served value is the exact recipient-signed [`DispositionPayload`] bytes
//! retained at `reply_commit` time, verified again under the record's
//! recipient key before it leaves this node. Parsing a response is never
//! verification: the sender re-authenticates the payload under the retained
//! outgoing envelope's destination key before storing anything.
//!
//! Labeled limitations of this chunk:
//! - Only terminal dispositions (`final`, `no_action`) are served. Progress
//!   dispositions stay local to the receiver; relaying them is a small
//!   follow-up because the wire already carries `kind` and the optional reply
//!   reference.
//! - Only the original author node is proven. The plan's "author or authorized
//!   owner" alternative — owner-principal remote observation — is deferred.
//! - Replica-to-replica relay is not implemented. Only the owning receiver
//!   serves; a third node never receives another node's observation.
//! - Observation is read-only: it carries no control operation. Delivering the
//!   author's cancel to the destination host (peer-side cancel control) remains
//!   out of scope.
//! - There is no separate durable observation cursor. The sender's retained
//!   `OutgoingState` rows are the durable work set, and a terminal disposition
//!   is unique per message and idempotent to apply, so restart recovery is the
//!   retained row set. The three-day forwarding window governs transfer only;
//!   observation continues as long as the sender retains the row.
//! - Observation traffic never restarts transfer responsibility and never
//!   creates an event, inbox row or harness notification on the sender.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use super::Operation;
use super::payloads::DispositionPayload;
use super::records::{DispositionKind, canonical_ulid};
use super::signing::Signed;

/// RPC method name for the disposition observation exchange.
pub(crate) const DISPOSITION_OBSERVATION_METHOD: &str = "disposition_observation";

/// Largest number of message IDs one observation request may carry. The
/// forwarder splits a larger work set across passes; a request above this is
/// rejected rather than clamped, because the caller can re-batch.
pub(crate) const MAX_OBSERVATION_MESSAGE_IDS: usize = 64;

/// Deadline for one outbound observation call. The forwarder owns scheduling
/// on its own per-peer observation backoff, separate from the send/pull
/// schedule.
pub(crate) const DISPOSITION_OBSERVATION_TIMEOUT: Duration = Duration::from_secs(30);

/// One bounded observation request. Every ID must be a canonical ULID; the
/// response may omit any of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DispositionObservationRequest {
    pub message_ids: Vec<String>,
}

impl DispositionObservationRequest {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.message_ids.len() <= MAX_OBSERVATION_MESSAGE_IDS,
            "observation request exceeds {MAX_OBSERVATION_MESSAGE_IDS} message IDs"
        );
        let mut seen = std::collections::BTreeSet::new();
        for id in &self.message_ids {
            canonical_ulid(id, "observation message ID")?;
            ensure!(seen.insert(id), "observation request repeats a message ID");
        }
        Ok(())
    }
}

/// One entry in an observation response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum DispositionObservationEntry {
    /// The message is retained and authorized for this caller, but the
    /// recipient has not committed a terminal disposition yet.
    Pending,
    /// The exact recipient-signed terminal disposition retained at commit.
    Observed { signed: Signed<DispositionPayload> },
}

impl DispositionObservationEntry {
    /// Structural validation only. `Observed` bytes are authenticated by the
    /// caller under the recipient key before any state changes.
    pub(crate) fn validate(&self, message_id: &str) -> Result<()> {
        let Self::Observed { signed } = self else {
            return Ok(());
        };
        let payload: DispositionPayload = serde_json::from_slice(signed.payload_bytes())
            .context("observation disposition payload is malformed")?;
        payload.validate()?;
        ensure!(
            payload.message_id == message_id,
            "observation entry does not describe its message ID"
        );
        ensure!(
            matches!(
                payload.kind,
                DispositionKind::Final | DispositionKind::NoAction | DispositionKind::Cleared
            ),
            "only terminal dispositions are relayed in this version"
        );
        Ok(())
    }
}

/// Entries keyed by the exact requested message ID. An omitted ID was not
/// retained, was not accepted as incoming, or was authored at another node;
/// the response therefore never reveals another node's message existence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DispositionObservationResponse {
    pub entries: BTreeMap<String, DispositionObservationEntry>,
}

impl DispositionObservationResponse {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.entries.len() <= MAX_OBSERVATION_MESSAGE_IDS,
            "observation response exceeds {MAX_OBSERVATION_MESSAGE_IDS} entries"
        );
        for (message_id, entry) in &self.entries {
            canonical_ulid(message_id, "observation message ID")?;
            entry.validate(message_id)?;
        }
        Ok(())
    }
}

/// One outbound observation exchange over an enrolled session.
pub(crate) async fn call_disposition_observation(
    session: &ax_runtime::sdk::rpc::RpcSession,
    request: &DispositionObservationRequest,
) -> Result<DispositionObservationResponse> {
    request
        .validate()
        .context("observation request is invalid")?;
    let bytes = super::rpc::session_unary(
        session,
        DISPOSITION_OBSERVATION_METHOD,
        serde_json::to_vec(request)?,
        DISPOSITION_OBSERVATION_TIMEOUT,
    )
    .await
    .context("disposition observation call failed")?;
    let result: super::rpc::V1Result<DispositionObservationResponse> =
        serde_json::from_slice(&bytes).context("disposition observation response is malformed")?;
    let response =
        result.map_err(|error| anyhow::anyhow!("disposition observation rejected: {error}"))?;
    response.validate()?;
    Ok(response)
}

/// The operations required for observation relay. Keeping the gate separate
/// from full v1 peer compatibility lets the forwarder skip a peer without
/// recording a forwarding obstacle on the sender's rows.
pub(crate) fn observation_supported(operations: &[Operation]) -> bool {
    operations.contains(&Operation::DispositionObservation)
}
