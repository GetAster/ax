//! Messaging v1: signed identities, a durable local store and session-scoped
//! RPC.
//!
//! Local registration and inbox inspection require authorization by the local
//! interface. Network methods independently require current transport admission.
//! Registration proofs and the messaging wire contract are separate concerns:
//! [`registration`] protects local agent registration, while [`v1`] defines the
//! replaced message protocol and its single durable host boundary.

pub mod attachment;
pub mod contexts;
pub mod execution;
pub mod harness;
pub mod keys;
pub mod paths;
pub mod provisioning;
pub mod registration;
pub mod routing;
pub mod selection;
pub mod v1;

/// Live Claude Code Unix-domain socket attachment.
#[cfg(unix)]
pub mod claude;

/// Live Claude Code named-pipe attachment on Windows.
#[cfg(windows)]
pub(crate) mod claude_windows;

pub mod local;
