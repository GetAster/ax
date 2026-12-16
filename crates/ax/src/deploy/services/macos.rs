//! The user's execution host is independent of each launchd-owned job.
use aster_cli_kit::{Error, ErrorKind, Result};
use serde_json::{Value, json};
use std::{os::unix::fs::MetadataExt, path::Path, process::Stdio, time::Duration};

const LABEL: &str = "dev.getaster.ax.host";

fn canonical(path: &Path) -> std::path::PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())
}

fn managed_program(home: &Path, program: &str) -> bool {
    let base = canonical(&home.join(".local/share/ax/versions"));
    let program = canonical(Path::new(program));
    program
        .strip_prefix(base)
        .ok()
        .and_then(Path::to_str)
        .and_then(|path| path.strip_suffix("/ax"))
        .is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

fn managed_arguments(arguments: &[&str], program: &str, config: &Path) -> bool {
    let Some((last, prefix)) = arguments.split_last() else {
        return false;
    };
    canonical(Path::new(last)) == canonical(config)
        && (prefix == [program, "serve", "--config"]
            || prefix == [program, "internal", "managed-host", "--config"])
}

fn denied_definition() -> Error {
    Error::new(
        ErrorKind::Denied,
        "A different service is using ax's launchd name; refusing to start or stop it",
    )
}

fn verify_service(
    description: &aster_exec::launchd::ServiceDescription,
    home: &Path,
    config: &Path,
) -> Result<()> {
    let plist = home
        .join("Library/LaunchAgents")
        .join(format!("{LABEL}.plist"));
    let arguments: Vec<_> = description.arguments.iter().map(String::as_str).collect();
    if aster_exec::launchd::definition_path(Path::new(&description.path))
        != aster_exec::launchd::definition_path(&plist)
        || !managed_program(home, &description.program)
        || !managed_arguments(&arguments, &description.program, config)
    {
        return Err(denied_definition());
    }
    Ok(())
}

fn verify_definition(home: &Path, config: &Path, path: &Path, uid: u32) -> Result<()> {
    for directory in [home.join("Library"), home.join("Library/LaunchAgents")] {
        let meta = std::fs::symlink_metadata(directory)?;
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o022 != 0 {
            return Err(denied_definition());
        }
    }
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o022 != 0 {
        return Err(denied_definition());
    }
    let bytes = crate::files::read_bounded(path, 65536, false)?;
    if !bytes.starts_with(
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- Managed by ax deploy v1 -->\n",
    ) {
        return Err(denied_definition());
    }
    let output = std::process::Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(path)
        .output()?;
    if !output.status.success() {
        return Err(denied_definition());
    }
    let value: Value = serde_json::from_slice(&output.stdout)?;
    let arguments: Vec<&str> = value["ProgramArguments"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let program = arguments.first().copied().unwrap_or_default();
    let state = home.join(".local/state/ax");
    // Exact generated fields also reject alternate Program/environment/log destinations.
    let expected = json!({"Label":LABEL,"ProgramArguments":arguments,"LimitLoadToSessionType":"Background",
        "RunAtLoad":true,"KeepAlive":{"SuccessfulExit":false},"ThrottleInterval":30,"ProcessType":"Standard","Umask":63,
        "StandardOutPath":state.join("host.stdout.log"),"StandardErrorPath":state.join("host.stderr.log")});
    if value != expected
        || !managed_program(home, program)
        || !managed_arguments(&arguments, program, config)
    {
        return Err(denied_definition());
    }
    Ok(())
}

fn observed(
    output: std::process::Output,
) -> Result<Option<aster_exec::launchd::ServiceDescription>> {
    let text = std::str::from_utf8(&output.stdout).map_err(|_| denied_definition())?;
    match aster_exec::launchd::observe_service(output.status.code(), text) {
        Ok(aster_exec::launchd::ServiceObservation::Absent) => Ok(None),
        Ok(aster_exec::launchd::ServiceObservation::Loaded(description)) => Ok(Some(description)),
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => Err(denied_definition()),
        Err(_) => Err(Error::new(
            ErrorKind::Unavailable,
            "Cannot establish macOS service state: launchctl print failed",
        )),
    }
}

fn xml(value: &str) -> Result<String> {
    if value.chars().any(|c| c.is_control()) {
        return Err(Error::usage(
            "service paths must not contain control characters",
        ));
    }
    Ok(value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;"))
}

pub(in crate::deploy) fn plist(binary: &Path, config: &Path, state: &Path) -> Result<String> {
    let binary = xml(&binary.to_string_lossy())?;
    let config = xml(&config.to_string_lossy())?;
    let stdout = xml(&state.join("host.stdout.log").to_string_lossy())?;
    let stderr = xml(&state.join("host.stderr.log").to_string_lossy())?;
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- Managed by ax deploy v1 -->
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{LABEL}</string>
<key>ProgramArguments</key><array><string>{binary}</string><string>internal</string><string>managed-host</string><string>--config</string><string>{config}</string></array>
<key>LimitLoadToSessionType</key><string>Background</string>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>ThrottleInterval</key><integer>30</integer>
<key>ProcessType</key><string>Standard</string>
<key>Umask</key><integer>63</integer>
<key>StandardOutPath</key><string>{stdout}</string>
<key>StandardErrorPath</key><string>{stderr}</string>
</dict></plist>
"#
    ))
}

async fn launchctl(args: &[&str]) -> Result<std::process::Output> {
    Ok(tokio::time::timeout(
        Duration::from_secs(20),
        tokio::process::Command::new("/bin/launchctl")
            .args(args)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| Error::usage("macOS service operation timed out"))??)
}

// Private command adapter keeps ownership tests away from the user's launchd domain.
trait Launchctl {
    async fn run(&mut self, args: &[&str]) -> Result<std::process::Output>;
}

struct SystemLaunchctl;
impl Launchctl for SystemLaunchctl {
    async fn run(&mut self, args: &[&str]) -> Result<std::process::Output> {
        launchctl(args).await
    }
}

fn checked(output: std::process::Output) -> Result<()> {
    if !output.status.success() {
        return Err(Error::new(
            ErrorKind::Unavailable,
            format!(
                "macOS service could not start: {}",
                String::from_utf8_lossy(&output.stderr)
                    .trim()
                    .escape_debug()
            ),
        ));
    }
    Ok(())
}

pub(crate) async fn start(config: &Path, restart: bool) -> Result<()> {
    let home = std::env::home_dir().ok_or_else(|| Error::usage("cannot determine home"))?;
    start_in(
        &home,
        crate::platform::euid(),
        config,
        restart,
        &mut SystemLaunchctl,
    )
    .await
}

/// Unload the managed ax host service, tolerating an absent service. The
/// loaded definition is verified first, so a foreign service using ax's
/// launchd name is refused, never stopped.
pub(crate) async fn stop(config: &Path) -> Result<()> {
    let home = std::env::home_dir().ok_or_else(|| Error::usage("cannot determine home"))?;
    stop_in(&home, crate::platform::euid(), config, &mut SystemLaunchctl).await
}

async fn stop_in(
    home: &Path,
    uid: u32,
    config: &Path,
    commands: &mut impl Launchctl,
) -> Result<()> {
    let service = format!("user/{uid}/{LABEL}");
    let Some(text) = observed(commands.run(&["print", &service]).await?)? else {
        return Ok(());
    };
    verify_service(&text, home, config)?;
    let output = commands.run(&["bootout", &service]).await?;
    // 113 is launchctl's definite missing-service result (the service
    // unloaded between print and bootout); that is a successful stop.
    if !output.status.success() && output.status.code() != Some(113) {
        return Err(Error::new(
            ErrorKind::Unavailable,
            format!(
                "macOS service could not stop: {}",
                String::from_utf8_lossy(&output.stderr)
                    .trim()
                    .escape_debug()
            ),
        ));
    }
    Ok(())
}

async fn start_in(
    home: &Path,
    uid: u32,
    config: &Path,
    restart: bool,
    commands: &mut impl Launchctl,
) -> Result<()> {
    if !config.is_file() {
        return Err(Error::usage("macOS runner configuration is missing"));
    }
    if uid == 0 {
        return Err(Error::usage("macOS runner requires a non-root account"));
    }
    let path = home
        .join("Library/LaunchAgents")
        .join(format!("{LABEL}.plist"));
    let domain = format!("user/{uid}");
    let service = format!("{domain}/{LABEL}");
    verify_definition(home, config, &path, uid)?;
    let observation = observed(commands.run(&["print", &service]).await?)?;
    let loaded = observation.is_some();
    if let Some(text) = observation {
        verify_service(&text, home, config)?;
    }
    if loaded && restart {
        checked(commands.run(&["bootout", &service]).await?)?;
    }
    if !loaded || restart {
        // bootout can return before launchd finishes removing the old service.
        // Retry only our verified replacement, never an unrelated first start.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut delay = Duration::from_millis(100);
        loop {
            let output = commands
                .run(&["bootstrap", &domain, &path.to_string_lossy()])
                .await?;
            if output.status.success()
                || !(loaded && restart)
                || output.status.code() != Some(5)
                || tokio::time::Instant::now() >= deadline
            {
                checked(output)?;
                break;
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(1));
        }
    } else {
        checked(commands.run(&["kickstart", &service]).await?)?;
    }
    Ok(())
}

pub(super) async fn register(system: bool, replace: bool) -> Result<Value> {
    let home = std::env::home_dir().ok_or_else(|| Error::usage("cannot determine home"))?;
    register_in(
        &home,
        crate::platform::euid(),
        system,
        replace,
        &mut SystemLaunchctl,
    )
    .await
}

async fn register_in(
    home: &Path,
    uid: u32,
    system: bool,
    replace: bool,
    commands: &mut impl Launchctl,
) -> Result<Value> {
    if system || uid == 0 {
        return Err(Error::usage(
            "macOS deployment uses a non-root account; omit --system",
        ));
    }
    let directory = home.join("Library/LaunchAgents");
    // Created with an explicit mode, so the check below never refuses a
    // directory this call made under a group-writable umask.
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&directory)?;
    }
    for path in [home.join("Library"), directory.clone()] {
        let meta = std::fs::symlink_metadata(&path)?;
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o022 != 0 {
            return Err(Error::new(
                ErrorKind::Denied,
                "LaunchAgents directory must be owned by this user and not writable by others",
            ));
        }
    }
    let state = home.join(".local/state/ax");
    crate::platform::private::private_dir(&state)?;
    let config = home.join(".config/ax/server.json");
    let service = format!("user/{}/{LABEL}", uid);
    if let Some(text) = observed(commands.run(&["print", &service]).await?)? {
        verify_service(&text, home, &config)?;
    }
    let path = directory.join(format!("{LABEL}.plist"));
    // The launcher resolves to the installed release, so the definition and
    // supervisor never embed a checksum-named path that updates would strand.
    let launcher = home.join(".local/bin/ax");
    let definition = plist(&launcher, &config, &state)?;
    let changed = std::fs::read_to_string(&path).ok().as_deref() != Some(&definition);
    super::write_managed(&path, &definition, replace)?;
    super::write_managed(
        &home.join(".local/share/ax/supervisor"),
        &super::supervisor_wrapper(&launcher, "user-supervisor"),
        replace,
    )?;
    let configured = config.is_file();
    if configured {
        start_in(home, uid, &config, changed, commands).await?;
    }
    Ok(
        json!({"registered":true,"boot_enabled":true,"boot_scope":"user_login","role":"execution_host",
        "unit":LABEL,"scope":"user","configured":configured,"configuration":config,
        "helper_required":false,"errors":[],"note":"Jobs run as this user with the account's normal OS privileges. No running job was restarted."}),
    )
}
