//! Explicit live-runner qualification; stops before root promotion.
use ax_runtime::sdk::{
    self,
    rpc::{AsterClient, CallOptions, StreamHeader},
};
use std::{collections::BTreeMap, path::PathBuf, time::Duration};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    anyhow::ensure!(
        args.len() == 3 || (args.len() == 4 && args[3] == "--exec-allowed"),
        "usage: verify_runner_invite <owner-ax-home> <invite-json-file> <new-state-directory> [--exec-allowed]"
    );
    let owner_home = PathBuf::from(&args[0]);
    let ticket: serde_json::Value = serde_json::from_slice(&std::fs::read(&args[1])?)?;
    let state = PathBuf::from(&args[2]);
    std::fs::create_dir(&state)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
    }
    let cfg = aster_config::load(&owner_home)?;
    let profile = cfg.selected_profile_name(None);
    let settings = cfg
        .profiles
        .get(&profile)
        .ok_or_else(|| anyhow::anyhow!("owner profile missing"))?;
    let root = settings
        .root_pubkey
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("root pin missing"))?;
    let audience = settings
        .exec_audience
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("audience missing"))?;
    let fleet = settings
        .exec_policy_namespace
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("fleet missing"))?;
    let ticket = ticket["ticket"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("invite ticket missing"))?;
    let address = sdk::Ticket::from_base58(ticket)?.to_node_addr()?;
    let mut config = sdk::AsterConfig::default();
    config.secret_key_file = Some(state.join("joiner.key"));
    config.hook_failure_mode = sdk::HookFailureMode::FailClosed;
    config.root_pubkey = Some(sdk::PublicKey::from_hex(root)?);
    config.enrollment_credential_file = Some(state.join("joiner.chain"));
    config.enrollment.audience = Some(audience.clone());
    config.enrollment.fleet_namespace = Some(fleet.clone());
    config.enrollment.state_path = Some(state.join("policy.json"));
    config.enrollment.invite = Some(ticket.to_owned());
    // The client side of enrollment: it redeems the invite with the
    // ticket's node when it enrolls there.
    let client = tokio::time::timeout(Duration::from_secs(30), async {
        let client = AsterClient::builder()
            .config(config)
            .without_server()
            .connect()
            .await?;
        client.node().add_node_addr(address.clone())?;
        client.node().enroll(&address).await?;
        Ok::<_, anyhow::Error>(client)
    })
    .await??;
    let node = client.node();
    let credential = node
        .credential()?
        .ok_or_else(|| anyhow::anyhow!("redeemed credential missing"))?;
    let evidence = credential.evidence();
    anyhow::ensure!(
        evidence.registration == Some(sdk::enrollment::Registration::Persistent),
        "credential is not persistent"
    );
    anyhow::ensure!(
        evidence
            .scopes
            .as_ref()
            .is_some_and(|scopes| scopes.contains("aster.exec")),
        "Exec scope missing"
    );
    let subject = hex::encode(evidence.subject);
    let connection = node.rpc_connect(&address.node_id).await?;
    let caller = aster_exec_client::Client::new(connection.clone());
    let denied = caller
        .submit(&aster_exec_client::ExecRequestV1 {
            request_id: uuid::Uuid::new_v4().to_string(),
            target_id: address.node_id.as_str().to_owned(),
            profile: Some("open".into()),
            cwd: "/tmp".into(),
            executable: "/usr/bin/true".into(),
            argv: vec![],
            environment_overrides: BTreeMap::new(),
            stdin_bytes: None,
            execution_timeout_ms: Some(1000),
            output_limit_bytes: Some(1024),
            on_behalf_of: None,
        })
        .await;
    if args.len() == 4 {
        let job = denied.map_err(|error| anyhow::anyhow!("joiner submission failed: {error}"))?;
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let status = match caller.status(&job).await {
                    Ok(status) => status,
                    Err(aster_exec_client::Error::Exec(error)) if error.retryable => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                if status.state.is_terminal() {
                    anyhow::ensure!(
                        status.state == aster_exec_client::JobStateV1::Succeeded,
                        "test job failed"
                    );
                    break Ok::<_, anyhow::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await??;
    } else {
        anyhow::ensure!(
            matches!(
                denied,
                Err(aster_exec_client::Error::Exec(
                    aster_exec_client::ExecErrorV1 {
                        code: aster_exec_client::ExecErrorCodeV1::PermissionDenied,
                        ..
                    }
                ))
            ),
            "runner must deny execution without a grant while credential_scopes is off: {denied:?}"
        );
    }
    // The owner invite service is shared: session 0 on the connection.
    let header = StreamHeader {
        service: "ax.enrollment.OwnerV1".into(),
        method: "invite".into(),
        version: 1,
        call_id: 0,
        deadline: 0,
        serialization_mode: 0,
        metadata_keys: Vec::new(),
        metadata_values: Vec::new(),
        session_id: 0,
    };
    let reply = connection
        .unary_with(
            &header,
            b"null".to_vec(),
            &CallOptions::new().deadline(Duration::from_secs(10)),
        )
        .await?;
    let reply: std::result::Result<serde_json::Value, String> = serde_json::from_slice(&reply)?;
    anyhow::ensure!(reply.is_err(), "a joiner must not create owner invites");
    let summary = serde_json::json!({"subject":subject,"root_anchor":hex::encode(evidence.root),"registration":"persistent","scopes":evidence.scopes,"credential_expires_at":evidence.expires_at,"exec_without_grant":if args.len()==4 {"succeeded"} else {"denied"},"owner_invite":"denied","promoted":false});
    std::fs::write(
        state.join("result.json"),
        serde_json::to_vec_pretty(&summary)?,
    )?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    drop(caller);
    drop(connection);
    client.close().await;
    Ok(())
}
