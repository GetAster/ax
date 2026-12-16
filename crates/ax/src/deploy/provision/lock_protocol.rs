//! One shared record of the provisioning-lock protocol.
//!
//! The deploy-side Rust lock (`deploy::provision::windows`), the native
//! Windows removal script (`deploy/undeploy/remove.ps1`) must agree on every
//! name, prefix, age bound and read bound. A change to any of them belongs
//! here.

/// The wire facts of the provisioning-lock protocol.
pub(crate) struct Protocol {
    /// The canonical lock directory name below the deployment base.
    pub lock_directory: &'static str,
    /// The private owner record inside the lock directory.
    pub owner_file: &'static str,
    /// Prefix of a prepared claim directory (owner pid and claim time follow).
    pub claim_prefix: &'static str,
    /// Prefix of a stale lock moved aside for inspection.
    pub taken_prefix: &'static str,
    /// Prefix of a lock renamed aside by its owner's release.
    pub released_prefix: &'static str,
    /// The latest automatic stale-lock takeover, kept for diagnosis.
    pub takeover_file: &'static str,
    /// The creation-time tolerance between a stored process start and the
    /// kernel's answer. The fail-safe direction is to treat a skewed stored
    /// value as live and block, never to take over a live owner.
    pub creation_skew_tolerance_ms: u64,
    /// The age bound for a lock directory with no owner record at all. A
    /// recorded owner's liveness is verified directly (PID and creation time)
    /// and wins over age; a record that is present but unreadable or
    /// malformed is refused in place, never recovered by age.
    pub ownerless_fresh_bound_ms: u64,
    /// The largest owner record either side reads. A larger file is refused
    /// rather than partially parsed.
    pub owner_record_max_bytes: u64,
}

/// The one protocol both implementations follow.
pub(crate) const PROTOCOL: Protocol = Protocol {
    lock_directory: ".provision-lock",
    owner_file: "owner.json",
    claim_prefix: ".provision-lock.claim-",
    taken_prefix: ".provision-lock.taken-",
    released_prefix: ".provision-lock.released-",
    takeover_file: "provision-lock-takeover.json",
    creation_skew_tolerance_ms: 2_000,
    ownerless_fresh_bound_ms: 60 * 60 * 1000,
    owner_record_max_bytes: 4096,
};
