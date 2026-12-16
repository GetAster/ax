//! Checks execution using a saved joiner before and after root registration.
use aster_exec_client::{Client, ExecErrorCodeV1, ExecRequestV1, JobStateV1, OutputRequestV1};
use ax_runtime::sdk::{
    self,
    enrollment::{EvidenceSource, Standing},
    rpc::{AsterClient, AsterServer},
};
use std::{collections::BTreeMap, path::PathBuf, time::Duration};

fn main() -> anyhow::Result<()> {
    for (name, value) in aster_exec::telemetry::library_log_defaults(true) {
        // SAFETY: no other thread exists yet; the Tokio runtime and the
        // Aster library's threads start below.
        unsafe { std::env::set_var(name, value) };
    }
    aster_exec::telemetry::init("ax-membership-check").map_err(anyhow::Error::from_boxed)?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run())
}

async fn run() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    anyhow::ensure!(
        args.len() == 4,
        "usage: verify_runner_membership <owner-home> <invite-json> <joiner-state> <credential|registration|key-only>"
    );
    let mode = args[3].as_str();
    anyhow::ensure!(
        ["credential", "registration", "key-only"].contains(&mode),
        "invalid mode"
    );
    let state = PathBuf::from(&args[2]);
    let key =
        aster_keystore::RootSecret::from_hex(&std::fs::read_to_string(state.join("joiner.key"))?)?;
    let subject = ax_runtime::sdk::SecretKey::from_bytes(*key.as_bytes())
        .public_key()
        .to_bytes();
    let cfg = aster_config::load(&PathBuf::from(&args[0]))?;
    let settings = &cfg.profiles[&cfg.selected_profile_name(None)];
    let root = settings
        .root_pubkey
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("root missing"))?;
    let audience = settings
        .exec_audience
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("audience missing"))?;
    let fleet = settings
        .exec_policy_namespace
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("fleet missing"))?;
    let invite: serde_json::Value = serde_json::from_slice(&std::fs::read(&args[1])?)?;
    let mut address = sdk::Ticket::from_base58(
        invite["ticket"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("ticket missing"))?,
    )?
    .to_node_addr()?;
    if let Some(current) = settings.exec_direct_addresses.get(address.node_id.as_str()) {
        address.direct_addresses = current.clone();
    }
    let credential = if mode == "key-only" {
        None
    } else {
        Some(
            std::fs::read_to_string(state.join("joiner.chain"))?
                .trim()
                .to_owned(),
        )
    };
    let mut config = sdk::AsterConfig::default();
    config.secret_key = Some(sdk::SecretKey::from_bytes(*key.as_bytes()));
    config.hook_failure_mode = sdk::HookFailureMode::FailClosed;
    config.root_pubkey = Some(sdk::PublicKey::from_hex(root)?);
    config.enrollment_credential_chain = credential;
    config.enrollment.audience = Some(audience.clone());
    config.enrollment.fleet_namespace = Some(fleet.clone());
    config.enrollment.state_path = Some(state.join("policy.json"));
    config.enrollment.require_synchronized_clock = true;
    // A key-only joiner is the server side of enrollment, attaching its
    // fleet reader from the runner; the others are clients.
    let joiner = if mode == "key-only" {
        config.enrollment.replicas =
            vec![sdk::Ticket::from_node_addr(&address, sdk::Credential::Open)?.to_base58()?];
        config.enrollment.renew = Some(false);
        Joiner::Server(AsterServer::builder().config(config).start().await?)
    } else {
        Joiner::Client(Box::new(
            AsterClient::builder()
                .config(config)
                .without_server()
                .connect()
                .await?,
        ))
    };
    let node = joiner.node();
    node.add_node_addr(address.clone())?;
    tokio::time::timeout(Duration::from_secs(30), node.enroll(&address)).await??;
    let doc = node
        .policy_document()
        .await?
        .ok_or_else(|| anyhow::anyhow!("policy document unavailable"))?;
    let status = node.enrollment_status()?;
    let presented = node.credential()?;
    let evidence = status
        .local_evidence
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("admission evidence unavailable"))?;
    if mode == "credential" {
        anyhow::ensure!(
            status.local_standing == Some(Standing::Unregistered),
            "joiner was already registered"
        );
        anyhow::ensure!(
            evidence.source == EvidenceSource::Chain,
            "credential evidence expected"
        );
    } else {
        anyhow::ensure!(
            evidence.source == EvidenceSource::Registration,
            "root registration expected"
        );
        anyhow::ensure!(
            evidence.expires_at.is_none(),
            "registration must have no expiry"
        );
    }
    if mode == "key-only" {
        anyhow::ensure!(
            presented.is_none(),
            "key-only session unexpectedly loaded a credential"
        );
    }
    // The root's author id is its public key.
    let author = sdk::AuthorId::from_hex(root.as_str());
    anyhow::ensure!(
        !doc.entry_exists(
            &author,
            aster_exec::policy::grant_key(
                &subject,
                &hex::decode(address.node_id.as_str())?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid target id"))?
            )
        )
        .await?,
        "test requires no root Exec grant"
    );
    let target = address.node_id.as_str().to_owned();
    let expected_account = &settings
        .exec_runner_defaults
        .get(&target)
        .ok_or_else(|| anyhow::anyhow!("runner defaults missing"))?
        .account;
    let connection = node.rpc_connect(&address.node_id).await?;
    let rpc = Client::new(connection.clone());
    let request = ExecRequestV1 {
        request_id: uuid::Uuid::new_v4().to_string(),
        target_id: target,
        profile: Some("open".into()),
        cwd: "/tmp".into(),
        executable: "/usr/bin/id".into(),
        argv: vec!["-un".into()],
        environment_overrides: BTreeMap::new(),
        stdin_bytes: None,
        execution_timeout_ms: Some(5000),
        output_limit_bytes: Some(4096),
        on_behalf_of: None,
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let job = loop {
        match rpc.submit(&request).await {
            Ok(job) => break job,
            Err(aster_exec_client::Error::Exec(e))
                if e.code == ExecErrorCodeV1::PolicyUnavailable
                    && e.retryable
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(100)).await
            }
            Err(e) => return Err(e.into()),
        }
    };
    let status = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let status = rpc.status(&job).await?;
            if status.state.is_terminal() {
                break Ok::<_, aster_exec_client::Error>(status);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await??;
    anyhow::ensure!(
        status.state == JobStateV1::Succeeded && status.exit_code == Some(0),
        "job failed: {status:?}"
    );
    let output = rpc
        .output(&OutputRequestV1 {
            job: job.clone(),
            cursor: 0,
            max_bytes: 4096,
        })
        .await?;
    let bytes: Vec<_> = output
        .chunks
        .iter()
        .flat_map(|chunk| chunk.bytes.iter().copied())
        .collect();
    anyhow::ensure!(
        output.eof && !output.truncated && bytes == format!("{expected_account}\n").as_bytes(),
        "unexpected job output"
    );
    let result = serde_json::json!({"mode":mode,"subject":hex::encode(subject),"job":job,"state":status.state,"execution_account":expected_account,"root_exec_grant":false,"admission_expires_at":evidence.expires_at,"credential_loaded":presented.is_some(),"admission_source":if mode=="credential" {"credential"} else {"registration"}});
    std::fs::write(
        state.join(format!("{mode}-exec.json")),
        serde_json::to_vec_pretty(&result)?,
    )?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    drop(rpc);
    doc.leave().await?;
    drop(connection);
    joiner.close().await;
    Ok(())
}

/// The joiner's enrolled node, on the side of enrollment its mode needs.
enum Joiner {
    Client(Box<AsterClient>),
    Server(AsterServer),
}

impl Joiner {
    fn node(&self) -> &sdk::Node {
        match self {
            Self::Client(client) => client.node(),
            Self::Server(server) => server.node(),
        }
    }

    async fn close(self) {
        match self {
            Self::Client(client) => client.close().await,
            Self::Server(server) => server.shutdown().await,
        }
    }
}
