//! Local adapter registry: the built-in harnesses plus owner-configured
//! executable hooks.
//!
//! A stable harness id selects a local implementation. The registry is loaded
//! from one private owner-local file in the messaging state directory; it
//! never consults message metadata for an executable, arguments, environment
//! or harness identity. Built-in ids cannot be replaced. An id with no usable
//! local adapter stays addressable in directories and its messages are
//! retained with an adapter-unavailable diagnostic.
//!
//! Registration: `<state directory>/adapters.toml`
//!
//! ```toml
//! version = 1
//!
//! [adapters.example]
//! executable = "/absolute/path/to/hook"
//! argv = ["--mode", "full"]
//! cwd = "/absolute/workspace"
//! contract_version = 1
//! timeout_ms = 15000
//! output_limit_bytes = 4194304
//! environment = { EXAMPLE_MODE = "full" }
//! ```
//!
//! The file is read as an owner-private regular file (mode 0600); a schema or
//! built-in-collision error stops messaging runtime startup rather than
//! silently ignoring configuration. A hook that cannot answer its own
//! `capabilities` operation is retained as unavailable instead.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::Value;

use crate::messaging::v1::directory::HarnessCapabilities;
use crate::messaging::v1::local::LocalAgent;
use crate::messaging::v1::records::{Attempt, ResumePolicy, SessionIntent, SessionReference};

use super::hook::{
    AdapterError, HookAdapter, HookDiscoverInput, HookDiscoverResult, HookFetchNotice,
    HookInspectInput, HookInspectResult, HookIntent, HookLaunchResult, HookMailbox,
    HookNotifyInput, HookOperation, HookPrepareInput, HookReconcileInput, HookReconcileResult,
    HookRegistration, HookSession, HookSessionInput, HookStaleNotice, MAX_HOOK_ADAPTERS,
    MAX_HOOK_CONFIG_BYTES, accepted_result, response_error, success_result,
};
use super::{AdapterCapabilities, LaunchInput, LaunchPlan};

/// Owner-local configuration file name inside the messaging state directory.
pub(crate) const ADAPTERS_CONFIG_FILE: &str = "adapters.toml";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdapterConfig {
    version: u32,
    #[serde(default)]
    adapters: BTreeMap<String, HookRegistration>,
}

/// The local adapter registry for one host. Cloning the `Arc` is the intended
/// sharing path: the host, the session channel and the daemon's local runtime
/// must observe the same registered set.
#[derive(Default)]
pub struct AdapterRegistry {
    hooks: BTreeMap<String, HookAdapter>,
}

impl AdapterRegistry {
    /// Default registration location for one messaging state directory.
    pub fn default_path(state_directory: &Path) -> PathBuf {
        state_directory.join(ADAPTERS_CONFIG_FILE)
    }

    /// Load the owner-local registration file. A missing file means no custom
    /// adapters. Structural errors are returned; a registered hook that cannot
    /// report capabilities is kept with an availability diagnostic.
    pub async fn load(path: &Path) -> Result<Self> {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        let bytes = crate::files::read_bounded(path, MAX_HOOK_CONFIG_BYTES, true)
            .map_err(|error| anyhow!("{error}"))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|error| anyhow!("adapter configuration is not UTF-8: {error}"))?;
        let document: AdapterConfig = toml::from_str(text)?;
        ensure!(
            document.version == 1,
            "unsupported adapter configuration version {}",
            document.version
        );
        ensure!(
            document.adapters.len() <= MAX_HOOK_ADAPTERS,
            "too many local adapter registrations"
        );
        let mut hooks = BTreeMap::new();
        for (id, registration) in document.adapters {
            let adapter = HookAdapter::load(id.clone(), registration).await?;
            hooks.insert(id, adapter);
        }
        Ok(Self { hooks })
    }

    pub(crate) fn has_hook(&self, harness: &str) -> bool {
        self.hooks.contains_key(harness)
    }

    /// Every configured hook id, including ones that failed their capability
    /// probe. Used for discovery diagnostics and display.
    pub(crate) fn hook_ids(&self) -> impl Iterator<Item = &str> {
        self.hooks.keys().map(String::as_str)
    }

    /// Built-in or configured hook, regardless of current availability.
    pub(crate) fn has_adapter(&self, harness: &str) -> bool {
        super::builtin(harness).is_some() || self.hooks.contains_key(harness)
    }

    /// Whether the harness can currently be dispatched. An unknown or broken
    /// registration is not silently replaced.
    pub fn availability(&self, harness: &str) -> Result<(), AdapterError> {
        if super::builtin(harness).is_some() {
            return Ok(());
        }
        match self.hooks.get(harness) {
            Some(hook) if hook.available() => Ok(()),
            Some(hook) => Err(AdapterError::unavailable(
                harness,
                hook.diagnostic.as_deref().unwrap_or("registration failed"),
            )),
            None => Err(AdapterError {
                code: "adapter_unavailable".into(),
                diagnostic: format!(
                    "no local adapter is registered for harness {harness}; the message is retained"
                ),
                classification: super::AdapterFailureClass::Blocked,
                unsupported: false,
            }),
        }
    }

    /// Look up the negotiated capabilities of the selected harness adapter.
    pub fn capabilities(&self, harness: &str) -> Option<AdapterCapabilities> {
        if let Some(adapter) = super::builtin(harness) {
            return Some(adapter.capabilities());
        }
        self.hooks
            .get(harness)
            .filter(|hook| hook.available())
            .map(|hook| hook.capabilities)
    }

    /// Public capability data for a directory descriptor. Unknown ids have no
    /// capabilities; the descriptor can still carry the harness id.
    pub(crate) fn directory_capabilities(&self, harness: &str) -> Option<HarnessCapabilities> {
        self.capabilities(harness)
            .map(|capabilities| HarnessCapabilities {
                session_discovery: capabilities.session_discovery,
                attachment_inspection: capabilities.attachment_inspection,
                live_notification: capabilities.live_notification,
                fresh_launch: capabilities.fresh_launch,
                resume: capabilities.resume,
                session_reconciliation: capabilities.session_reconciliation,
            })
    }

    /// Adapter version recorded on attempts. A hook reports its own version;
    /// built-ins report their pinned version; an unknown harness keeps the
    /// configured value.
    pub fn adapter_version(&self, harness: &str, configured: &str) -> String {
        if let Some(adapter) = super::builtin(harness) {
            return adapter.contract_version().to_owned();
        }
        match self.hooks.get(harness) {
            Some(hook) if hook.available() => hook.adapter_version.clone(),
            _ => configured.to_owned(),
        }
    }

    /// Capability validation of a frozen intent. This mirrors the built-in
    /// helper and is the only dispatch decision for a saved session.
    pub(crate) fn intent_supported(&self, harness: &str, intent: &SessionIntent) -> Result<()> {
        let Some(capabilities) = self.capabilities(harness) else {
            return Ok(());
        };
        let required = match intent {
            SessionIntent::Initial | SessionIntent::FreshFallback(_) => capabilities.fresh_launch,
            SessionIntent::Resume(_) => capabilities.resume,
        };
        ensure!(
            required,
            "the {harness} adapter does not support {}; automatic processing is held",
            match intent {
                SessionIntent::Resume(_) => "resuming a saved session",
                _ => "starting a fresh session",
            }
        );
        Ok(())
    }

    /// Validate a requested mailbox policy against installed capabilities. A
    /// missing or unusable adapter rejects enabling automatic processing with
    /// an explicit diagnostic; it is never replaced by another harness.
    pub(crate) fn policy_supported(
        &self,
        harness: &str,
        resume: ResumePolicy,
        enabled: bool,
    ) -> Result<()> {
        if !enabled {
            return Ok(());
        }
        // A harness with no local adapter may still be configured: the work is
        // retained with an adapter-unavailable diagnostic when it arrives, so
        // installing the adapter later needs no policy rewrite. A registered
        // but unusable adapter or a capability mismatch is rejected now.
        let Some(capabilities) = self.capabilities(harness) else {
            return Ok(());
        };
        ensure!(
            capabilities.fresh_launch || capabilities.resume,
            "the {harness} adapter supports neither a fresh launch nor resume; automatic processing is unavailable"
        );
        ensure!(
            resume != ResumePolicy::ResumeOnly || capabilities.resume,
            "the {harness} adapter cannot resume a saved session; a resume-only mailbox is unsupported"
        );
        Ok(())
    }

    /// Whether a launch can carry the owner's model. A built-in passes it as
    /// `--model`; a hook receives it only once it declares `launch_model`, so
    /// an older or third-party hook's strict input parser never sees the
    /// field. A harness with no usable adapter is held when work arrives, as
    /// for [`Self::policy_supported`].
    pub(crate) fn model_supported(&self, harness: &str) -> Result<()> {
        let Some(capabilities) = self.capabilities(harness) else {
            return Ok(());
        };
        ensure!(
            capabilities.launch_model,
            "the {harness} adapter does not accept a launch model; for the opencode hook ax ships, rerun `ax agent adapters install opencode` on the host and restart its ax service"
        );
        Ok(())
    }

    /// Build a launch plan. Built-ins plan in process; hooks are dispatched
    /// only for a declared intent capability.
    pub async fn prepare_launch(
        &self,
        harness: &str,
        input: &LaunchInput<'_>,
    ) -> Result<LaunchPlan, AdapterError> {
        if let Some(adapter) = super::builtin(harness) {
            return adapter
                .prepare_launch(input)
                .map_err(|error| AdapterError::blocked("launch_plan", error.to_string()));
        }
        let hook = self.hook(harness)?;
        match input.session {
            SessionIntent::Resume(reference) => {
                if reference.harness != harness {
                    return Err(AdapterError::blocked(
                        "hook_launch_plan",
                        format!("a {harness} launch cannot resume another harness's session"),
                    ));
                }
                if !hook.capabilities.resume {
                    return Err(AdapterError::unsupported(
                        harness,
                        HookOperation::PrepareLaunch,
                    ));
                }
            }
            SessionIntent::Initial | SessionIntent::FreshFallback(_) => {
                if !hook.capabilities.fresh_launch {
                    return Err(AdapterError::unsupported(
                        harness,
                        HookOperation::PrepareLaunch,
                    ));
                }
            }
        }
        let workspace = input
            .workspace
            .to_str()
            .ok_or_else(|| AdapterError::blocked("hook_launch_plan", "workspace is not UTF-8"))?
            .to_owned();
        let (intent, session, preamble, previous_attempt) = match input.session {
            SessionIntent::Initial => (HookIntent::Initial, None, None, None),
            SessionIntent::Resume(reference) => (
                HookIntent::Resume,
                Some(HookSessionInput::from_reference(reference)),
                None,
                None,
            ),
            SessionIntent::FreshFallback(fallback) => (
                HookIntent::FreshFallback,
                None,
                Some(fallback.preamble.clone()),
                fallback.previous_attempt.clone(),
            ),
        };
        // A model set while the hook declared `launch_model` and a hook
        // replaced since by one that does not: hold rather than launch with
        // the harness default the owner chose against.
        if input.model.is_some() && !hook.capabilities.launch_model {
            return Err(AdapterError::blocked(
                "launch_model",
                format!(
                    "the {harness} adapter does not accept a launch model; reinstall it, or clear the model with `ax admin processing enable {} --model ''`",
                    input.agent_name
                ),
            ));
        }
        let request = HookPrepareInput {
            intent,
            session,
            workspace,
            agent: input.agent_name.to_owned(),
            messages: input.messages.to_vec(),
            preamble,
            previous_attempt,
            model: input.model.map(str::to_owned),
        };
        let payload = serde_json::to_value(&request)
            .map_err(|error| AdapterError::blocked("hook_request", error.to_string()))?;
        let response = hook
            .call_with_notice(
                HookOperation::PrepareLaunch,
                HookMailbox::from_key(&input.mailbox.node.0, &input.mailbox.agent.0),
                Some(input.request_id.to_owned()),
                payload,
                Some(input.workspace),
                None,
                input.launcher,
            )
            .await?;
        let result: HookLaunchResult = success_result(&response, harness)?;
        let mut plan = hook.launch_plan(result)?;
        // ax's own launch environment comes first, so a launched session
        // resolves the bare `ax` its instructions name to this host's binary;
        // the owner-configured values the plan selected override it.
        let mut environment = super::owner_launch_environment();
        environment.append(&mut plan.environment);
        plan.environment = environment;
        Ok(plan)
    }

    /// Session discovery for a hook. A declared-missing capability never
    /// invokes the hook.
    pub(crate) async fn discover_sessions(
        &self,
        harness: &str,
    ) -> Result<Vec<HookSession>, AdapterError> {
        let hook = self.hook(harness)?;
        hook.requires(HookOperation::DiscoverSessions)?;
        let response = hook
            .call(
                HookOperation::DiscoverSessions,
                HookMailbox::from_key(&[0; 32], &[0; 32]),
                None,
                serde_json::to_value(HookDiscoverInput {}).unwrap_or(Value::Null),
                None,
            )
            .await?;
        let result: HookDiscoverResult = accepted_result(&response, harness)?;
        for session in &result.sessions {
            session
                .validate()
                .map_err(|error| AdapterError::blocked("hook_protocol", error.to_string()))?;
        }
        Ok(result.sessions)
    }

    /// Attachment inspection. Declared-missing inspection returns the typed
    /// unsupported result without spawning the hook.
    pub async fn inspect_attachment(
        &self,
        harness: &str,
        local: &LocalAgent,
        reference: &SessionReference,
    ) -> Result<HookInspectResult, AdapterError> {
        self.inspect_attachment_with_notice(harness, local, reference, None)
            .await
    }

    /// Attachment inspection with an optional bounded one-time stale-binding
    /// notice. The notice rides the ordinary state-check request; the hook is
    /// the in-session surface that shows it to the agent.
    pub(crate) async fn inspect_attachment_with_notice(
        &self,
        harness: &str,
        local: &LocalAgent,
        reference: &SessionReference,
        notice: Option<HookStaleNotice>,
    ) -> Result<HookInspectResult, AdapterError> {
        let hook = self.hook(harness)?;
        hook.requires(HookOperation::InspectAttachment)?;
        let request = HookInspectInput {
            session: HookSessionInput::from_reference(reference),
        };
        let payload = serde_json::to_value(&request)
            .map_err(|error| AdapterError::blocked("hook_request", error.to_string()))?;
        let response = hook
            .call_with_notice(
                HookOperation::InspectAttachment,
                HookMailbox::from_key(&local.node.0, &local.agent.0),
                None,
                payload,
                Some(&local.workspace),
                notice,
                local.launcher.as_deref(),
            )
            .await?;
        let result: HookInspectResult = accepted_result(&response, harness)?;
        result
            .validate()
            .map_err(|error| AdapterError::blocked("hook_protocol", error.to_string()))?;
        Ok(result)
    }

    /// Deliver a one-shot fetch notice to a live session. A failure never marks
    /// pickup and never changes processing state.
    pub(crate) async fn notify(
        &self,
        harness: &str,
        local: &LocalAgent,
        attempt: &Attempt,
        reference: &SessionReference,
    ) -> Result<(), AdapterError> {
        self.notify_pending(
            harness,
            local,
            reference,
            &attempt.messages,
            &attempt.attempt_id,
            Some(&attempt.attempt_id),
        )
        .await
    }

    /// Deliver one-shot fetch notices to a live session without a processing
    /// attempt. `label` names the notice for the receiver; `attempt` is `None`
    /// on the no-launch pending path and carries the claim's attempt id on the
    /// attempt path. A failure never marks pickup and never changes processing
    /// state.
    pub async fn notify_pending(
        &self,
        harness: &str,
        local: &LocalAgent,
        reference: &SessionReference,
        message_ids: &[String],
        label: &str,
        attempt: Option<&str>,
    ) -> Result<(), AdapterError> {
        let hook = self.hook(harness)?;
        hook.requires(HookOperation::Notify)?;
        let request = HookNotifyInput {
            session: HookSessionInput::from_reference(reference),
            messages: message_ids.to_vec(),
            fetch: HookFetchNotice {
                attempt: attempt.map(str::to_owned),
                workspace: local.workspace.display().to_string(),
                agent: local.name.clone(),
            },
        };
        let payload = serde_json::to_value(&request)
            .map_err(|error| AdapterError::blocked("hook_request", error.to_string()))?;
        let response = hook
            .call_with_notice(
                HookOperation::Notify,
                HookMailbox::from_key(&local.node.0, &local.agent.0),
                Some(label.to_string()),
                payload,
                Some(&local.workspace),
                None,
                local.launcher.as_deref(),
            )
            .await?;
        if response.is_success() {
            Ok(())
        } else {
            Err(response_error(&response, harness))
        }
    }

    /// Session reconciliation. A missing capability is reported as
    /// unsupported; it is never evidence that a session is gone.
    pub async fn reconcile_session(
        &self,
        harness: &str,
        reference: Option<&SessionReference>,
        workspace: &Path,
        launch_request_id: Option<&str>,
    ) -> Result<HookReconcileResult, AdapterError> {
        let hook = self.hook(harness)?;
        hook.requires(HookOperation::ReconcileSession)?;
        let request = HookReconcileInput {
            session: reference.map(HookSessionInput::from_reference),
            workspace: workspace
                .to_str()
                .ok_or_else(|| AdapterError::blocked("hook_reconcile", "workspace is not UTF-8"))?
                .to_owned(),
            launch_request_id: launch_request_id.map(str::to_owned),
        };
        let payload = serde_json::to_value(&request)
            .map_err(|error| AdapterError::blocked("hook_request", error.to_string()))?;
        let response = hook
            .call(
                HookOperation::ReconcileSession,
                HookMailbox::from_key(&[0; 32], &[0; 32]),
                launch_request_id.map(str::to_owned),
                payload,
                Some(workspace),
            )
            .await?;
        accepted_result(&response, harness)
    }

    fn hook(&self, harness: &str) -> Result<&HookAdapter, AdapterError> {
        self.availability(harness)?;
        self.hooks
            .get(harness)
            .ok_or_else(|| AdapterError::unavailable(harness, "not a hook adapter"))
    }
}

impl AdapterRegistry {
    /// Hook ids that declare a session discovery operation, for local discovery.
    pub(crate) fn discovery_hooks(&self) -> Vec<String> {
        self.hooks
            .iter()
            .filter(|(_, hook)| hook.available() && hook.capabilities.session_discovery)
            .map(|(id, _)| id.clone())
            .collect()
    }
}

impl std::fmt::Debug for AdapterRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdapterRegistry")
            .field("hooks", &self.hooks.keys().collect::<Vec<_>>())
            .finish()
    }
}
