//! The `invite` method's second request and reply shapes, shared by the
//! runner that answers them, the broker that forwards them and the
//! `ax enroll invite` command that reads them.
use serde::{Deserialize, Serialize};

/// The exact reply of a runner from before the `v: 2` request, which
/// rejects any body other than `null` in its dispatcher, before it creates
/// anything. A broker that receives it for a `v: 2` request without a
/// delegation falls back to the `null` request; no other reply does that.
#[cfg(unix)]
pub(crate) const LEGACY_REJECTION: &str = "invalid invite request";

/// The `invite` method's request limit: room for a chain of
/// [`MAX_CHAIN_BYTES`](ax_runtime::authority::MAX_CHAIN_BYTES). Declared as
/// the method's frame limit (payload plus one flags byte, so a payload of at
/// most `FRAME_LIMIT - 1` bytes). The library applies it to the wire frame
/// and to the decompressed request; either way a larger request is refused
/// with `INVALID_ARGUMENT` before the handler runs, and the runner checks the
/// decoded chain again after parsing.
#[cfg(unix)]
pub(crate) const FRAME_LIMIT: usize = 32 * 1024;

/// `{"v": 2, "delegation": null | "<chain text>"}`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct InviteRequest {
    pub v: u32,
    #[serde(default)]
    pub delegation: Option<String>,
}

impl InviteRequest {
    pub(crate) const VERSION: u32 = 2;

    pub(crate) fn new(delegation: Option<String>) -> Self {
        Self {
            v: Self::VERSION,
            delegation,
        }
    }
}

/// The runner's delegation after a created invite.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct InstalledDelegation {
    /// Whether this request installed a new delegation.
    pub installed: bool,
    pub expires_at: u64,
}

/// One reply to a `v: 2` request, tagged by `outcome`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub(crate) enum InviteReply {
    Created {
        ticket: String,
        invite_id: String,
        expires_at: u64,
        uses: u32,
        profile: String,
        registration: String,
        /// `None` only when the broker fell back to a runner from before
        /// the `v: 2` request, which does not report its delegation.
        delegation: Option<InstalledDelegation>,
    },
    /// The installed delegation does not cover a new invite. Sent before
    /// invite creation: no ticket exists.
    DelegationRequired {
        issuer: String,
        delegation_expires_at: u64,
        required_until: u64,
    },
    Refused {
        code: RefusalCode,
        message: String,
        /// False only for checks that run before the invite record is
        /// written. True is handled exactly as a lost reply.
        ticket_possible: bool,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RefusalCode {
    NotOwner,
    OwnerNotAdmitted,
    BadRequest,
    ChainTooLarge,
    DelegationInvalid,
    DelegationNotLater,
    ReplacementBusy,
    DelegationCommitFailed,
    StillInsufficient,
    InviteRefused,
    InviteStore,
}

impl RefusalCode {
    /// Whether an invite record, and so a ticket nobody saw, may exist. Only
    /// a store failure from invite creation is ambiguous: the library writes
    /// the record before it encodes the ticket and reports both failures
    /// alike.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn ticket_possible(self) -> bool {
        self == Self::InviteStore
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::NotOwner => "not_owner",
            Self::OwnerNotAdmitted => "owner_not_admitted",
            Self::BadRequest => "bad_request",
            Self::ChainTooLarge => "chain_too_large",
            Self::DelegationInvalid => "delegation_invalid",
            Self::DelegationNotLater => "delegation_not_later",
            Self::ReplacementBusy => "replacement_busy",
            Self::DelegationCommitFailed => "delegation_commit_failed",
            Self::StillInsufficient => "still_insufficient",
            Self::InviteRefused => "invite_refused",
            Self::InviteStore => "invite_store",
        }
    }
}

/// Replies are built by the runner's invite service, which runs where the
/// service does.
#[cfg(any(target_os = "linux", target_os = "macos"))]
impl InviteReply {
    pub(crate) fn refused(code: RefusalCode, message: impl Into<String>) -> Self {
        Self::Refused {
            code,
            message: message.into(),
            ticket_possible: code.ticket_possible(),
        }
    }
}
