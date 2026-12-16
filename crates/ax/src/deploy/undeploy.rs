//! Removal uses the bootstrap transport, not a potentially missing host binary.
use super::*;
use clap::{Args, Subcommand};

#[derive(Debug, Subcommand)]
pub(crate) enum UndeployCommand {
    /// Remove a managed installation over SSH
    Ssh(RemoveArgs),
    /// List deployment and removal attempts in this workspace
    #[command(name = "ls", alias = "list")]
    List {
        /// Include every workspace in the selected profile
        #[arg(short = 'a', long)]
        all: bool,
    },
}

#[derive(Debug, Args)]
pub(crate) struct RemoveArgs {
    #[command(flatten)]
    connection: SshConnection,
    /// Remove the machine-wide Linux installation using root/noninteractive sudo
    #[arg(long)]
    system: bool,
    /// Inspect removal and blockers without changing remote files or services
    #[arg(long)]
    plan: bool,
    /// Also delete standard ax configuration, credentials, state and job history
    #[arg(long)]
    purge: bool,
    /// Permit stopping managed host services; never cancels jobs or kills clients
    #[arg(long)]
    stop_services: bool,
    /// Hide removal progress; still print the final result or error
    #[arg(long)]
    quiet: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Removal {
    protocol: u32,
    plan: bool,
    purge: bool,
    stop_services: bool,
    removed: bool,
    changed: bool,
    blocked: bool,
    reasons: Vec<String>,
    releases: u64,
    services: u64,
    launcher: bool,
    data_paths: u64,
}

#[derive(Serialize)]
struct ReportRemoval {
    operation_id: String,
    origin: crate::origin::Origin,
    destination: String,
    scope: String,
    platform: Probe,
    removal: Removal,
    notes: Vec<String>,
}

impl Report for ReportRemoval {
    fn human(&self, _: aster_cli_kit::out::Styler) -> String {
        let r = &self.removal;
        let mut lines = vec![
            format!("Host: {} ({})", self.destination, self.scope),
            format!("Operation: {}", self.operation_id),
            format!(
                "{}: {} release(s), {} service file(s), launcher={}",
                if r.plan { "Removal plan" } else { "Removed" },
                r.releases,
                r.services,
                r.launcher
            ),
        ];
        if r.plan {
            lines.push("Plan only: no remote files or services changed.".into());
        }
        if r.blocked {
            lines.push("Removal blocked:".into());
            lines.extend(r.reasons.iter().map(|reason| format!("  {reason}")));
        }
        lines.extend(self.notes.iter().cloned());
        lines.join("\n")
    }
}

fn removal_command(args: &RemoveArgs, platform: &Probe, token: &str) -> RemoteInstall {
    if platform.os == "windows" {
        return powershell_stdin(
            include_str!("undeploy/remove.ps1")
                .replace("__MARKER__", token)
                .replace("__PLAN__", if args.plan { "$true" } else { "$false" })
                .replace("__PURGE__", if args.purge { "$true" } else { "$false" })
                .replace(
                    "__STOP_SERVICES__",
                    if args.stop_services {
                        "$true"
                    } else {
                        "$false"
                    },
                ),
        );
    }
    let script = include_str!("undeploy/remove.sh")
        .replace("__MARKER__", &quote(token))
        .replace(
            "__LAUNCHD__",
            if platform.os == "macos" {
                "true"
            } else {
                "false"
            },
        )
        .replace("__SYSTEM__", if args.system { "true" } else { "false" })
        .replace("__PLAN__", if args.plan { "true" } else { "false" })
        .replace("__PURGE__", if args.purge { "true" } else { "false" })
        .replace(
            "__STOP_SERVICES__",
            if args.stop_services { "true" } else { "false" },
        )
        .replace(
            "__SYSTEMD__",
            if platform.systemd { "true" } else { "false" },
        );
    let command = format!("sh -c {}", quote(&script));
    let command = if args.system {
        format!(r#"if [ "$(id -u)" = 0 ]; then {command}; else sudo -n {command}; fi"#)
    } else {
        command
    };
    RemoteInstall {
        command,
        prefix: vec![],
        transfer: None,
    }
}

async fn remove(args: &RemoveArgs, progress: &progress::Progress) -> Result<(Probe, Removal)> {
    validate_destination(&args.connection.destination)?;
    if args.connection.port == Some(0) {
        return Err(Error::usage("SSH port must be positive"));
    }
    let platform = progress
        .stage(
            "Connecting over SSH and checking the host",
            probe(&args.connection),
        )
        .await?;
    if args.system && platform.os != "linux" {
        return Err(Error::usage("--system removal is supported only on Linux"));
    }
    let token = marker();
    let command = removal_command(args, &platform, &token);
    let phase = if args.plan {
        "Inspecting managed installation and removal blockers"
    } else if args.purge {
        "Checking blockers and removing managed installation and standard ax data"
    } else {
        "Checking blockers and removing managed installation"
    };
    let reply = progress
        .stage(
            phase,
            ssh(
                &args.connection,
                &command.command,
                Some((None, &command.prefix)),
            ),
        )
        .await?;
    if reply.code != Some(0) {
        return Err(ssh_error(&reply));
    }
    let removal: Removal = serde_json::from_value(protocol(&reply.stdout, &token)?)?;
    if removal.protocol != 1
        || removal.plan != args.plan
        || removal.purge != args.purge
        || removal.stop_services != args.stop_services
        || (!args.plan && !removal.blocked && !removal.removed)
        || (args.plan && (removal.changed || removal.removed))
        || (removal.blocked && (removal.removed || removal.reasons.is_empty()))
    {
        return Err(Error::usage(
            "invalid SSH removal response; remote outcome unverified",
        ));
    }
    if removal.blocked && !args.plan {
        return Err(Error::new(
            ErrorKind::Denied,
            format!("Removal blocked: {}", removal.reasons.join("; ")),
        )
        .with_details(serde_json::to_value(&removal)?));
    }
    Ok((platform, removal))
}

pub(crate) async fn run(
    ctx: &Ctx,
    command: UndeployCommand,
    origin: &crate::OriginArgs,
) -> Result<()> {
    let args = match command {
        UndeployCommand::List { all } => return crate::operations::list(ctx, all, origin),
        UndeployCommand::Ssh(args) => args,
    };
    let origin = origin.capture("cli")?;
    let id = crate::operations::begin_action(
        ctx,
        &args.connection.destination,
        args.system,
        args.plan,
        origin.clone(),
        "undeploy",
    )?;
    let progress = progress::Progress::new(ctx, args.quiet);
    let outcome = remove(&args, &progress).await.map(|(platform, removal)| ReportRemoval {
        operation_id: id.clone(), origin,
        destination: args.connection.destination.clone(),
        scope: if args.system { "system" } else { "user" }.into(),
        platform, removal,
        notes: vec![
            if args.purge { "Purge covers standard ax data paths only; custom state paths and external credentials are not removed." }
            else { "Configuration, credentials, state and job history are preserved." }.into(),
            "Launcher backups, OS accounts, user lingering and the other installation scope are preserved. No jobs are cancelled.".into(),
        ],
    });
    let stored = match &outcome {
        Ok(report) => serde_json::to_value(report).map_err(Error::from),
        Err(error) => Err(Error::new(
            error.kind(),
            "removal failed; remote outcome unverified",
        )),
    };
    crate::operations::finish(ctx, &id, &stored)?;
    let report = outcome.map_err(|error| error.with_hint(format!(
        "Removal operation {id} recorded locally; inspect with ax undeploy ls -a. Inspect the host before retrying a partial removal."
    )))?;
    ctx.emit(&report)
}
