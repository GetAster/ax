//! Resolve the launch intent from a saved session observation.

use crate::messaging::v1::{
    records::{
        DEFAULT_FALLBACK_PREAMBLE, FreshFallbackSession, HeldReason, MailboxPolicy, ResumePolicy,
        SessionFallback, SessionIntent, SessionReference,
    },
    sessions::SessionProbe,
};

/// Resolve the session intent for a claim. Under `Fresh` every launch is an
/// initial one: a saved session is never resumed, and a pending fallback
/// marker is consumed without a restoration preamble. A `ConfirmedUnavailable`
/// saved session permits a fresh fallback only under `ResumePrevious`; an
/// uncertain attachment always holds, under every policy, because it may be a
/// live session that should be told instead, and login/permission/
/// configuration observations arrive as `Uncertain` and are never retried
/// automatically. A `Resumable` observation is an adapter-verified saved
/// session without a live endpoint; it resolves exactly like a reachable
/// attachment.
///
/// Returns the intent plus whether a stored fallback marker was consumed.
pub(super) fn resolve_session(
    policy: &MailboxPolicy,
    probe: &SessionProbe,
    fallback: Option<&SessionFallback>,
    last_failed_attempt: Option<&str>,
) -> std::result::Result<(SessionIntent, bool), (HeldReason, String)> {
    if let SessionProbe::Uncertain { detail } = probe {
        return Err((HeldReason::SessionUnavailable, detail.clone()));
    }
    if policy.resume == ResumePolicy::Fresh {
        return Ok((SessionIntent::Initial, fallback.is_some()));
    }
    if let Some(fallback) = fallback {
        if policy.resume == ResumePolicy::ResumeOnly {
            return Err((
                HeldReason::SessionSetupRequired,
                format!(
                    "the saved session {} is missing and the mailbox is resume-only; \
                     repeat setup from the intended session",
                    fallback.session.session_id
                ),
            ));
        }
        // A reachable, different session means the owner reattached while the
        // fallback was pending; prefer the explicit new attachment.
        if let SessionProbe::Reachable(reference) | SessionProbe::Resumable(reference) = probe
            && reference != &fallback.session
        {
            session_compatible(policy, reference)?;
            return Ok((SessionIntent::Resume(reference.clone()), true));
        }
        // The confirmed-missing session must not be resumed again, even if its
        // socket still answers; failure evidence outranks a stale binding.
        return Ok((
            fallback_intent(policy, Some(&fallback.failed_attempt)),
            true,
        ));
    }
    match probe {
        SessionProbe::Uncertain { .. } => unreachable!("uncertain probes are held above"),
        SessionProbe::Reachable(reference) | SessionProbe::Resumable(reference) => {
            session_compatible(policy, reference)?;
            Ok((SessionIntent::Resume(reference.clone()), false))
        }
        SessionProbe::NotAttached => match policy.resume {
            ResumePolicy::Fresh => unreachable!("fresh launches are resolved above"),
            ResumePolicy::ResumePrevious => Ok((SessionIntent::Initial, false)),
            ResumePolicy::ResumeOnly => Err((
                HeldReason::SessionSetupRequired,
                "the mailbox is resume-only and has no saved session; \
                 run setup from the intended session"
                    .into(),
            )),
        },
        SessionProbe::ConfirmedUnavailable { detail } => match policy.resume {
            ResumePolicy::Fresh => unreachable!("fresh launches are resolved above"),
            ResumePolicy::ResumePrevious => {
                Ok((fallback_intent(policy, last_failed_attempt), false))
            }
            ResumePolicy::ResumeOnly => Err((
                HeldReason::SessionSetupRequired,
                format!(
                    "the saved session is unavailable ({detail}) and the mailbox is resume-only; \
                     repeat setup from the intended session"
                ),
            )),
        },
    }
}

fn session_compatible(
    policy: &MailboxPolicy,
    reference: &SessionReference,
) -> std::result::Result<(), (HeldReason, String)> {
    if reference.harness != policy.harness.harness {
        return Err((
            HeldReason::SessionUnavailable,
            format!(
                "the saved session uses harness {} but the mailbox is configured for {}; \
                 repeat setup with the intended harness",
                reference.harness, policy.harness.harness
            ),
        ));
    }
    if let Some(workspace) = &policy.harness.workspace
        && std::path::Path::new(workspace) != std::path::Path::new(&reference.workspace)
    {
        return Err((
            HeldReason::SessionUnavailable,
            format!(
                "the saved session belongs to {} but the mailbox workspace is {workspace}; \
                 repeat setup in the intended workspace",
                reference.workspace
            ),
        ));
    }
    Ok(())
}

fn fallback_intent(policy: &MailboxPolicy, previous_attempt: Option<&str>) -> SessionIntent {
    SessionIntent::FreshFallback(FreshFallbackSession {
        preamble: policy
            .fallback_preamble
            .clone()
            .unwrap_or_else(|| DEFAULT_FALLBACK_PREAMBLE.to_owned()),
        previous_attempt: previous_attempt.map(str::to_owned),
    })
}
