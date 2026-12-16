use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use tokio::io::AsyncReadExt;

use crate::release_feed::release::file_hash;
use crate::service_startup::{BROKER_RESTART, host_service_restart};

pub(crate) struct Layout {
    executable: PathBuf,
    original_hash: String,
    kind: Kind,
}

enum Kind {
    Managed {
        root: PathBuf,
        launcher: PathBuf,
    },
    /// A layout created by `deploy/install.sh`: `<base>/versions/<digest>/ax`
    /// selected by a `<bin>/ax` symlink. `system` records the install.sh scope
    /// so activation can pass the same option to the post-install report.
    SshDeployed {
        root: PathBuf,
        launcher: PathBuf,
        system: bool,
    },
    Standalone,
}

/// The deployment-style change an update made, recorded in the node's journal.
pub(super) struct SshDeployedUpdate {
    pub(super) launcher: PathBuf,
    pub(super) binary: PathBuf,
    pub(super) digest: String,
    pub(super) backup: Option<PathBuf>,
    pub(super) system: bool,
    pub(super) changed: bool,
}

pub(crate) struct Stage {
    directory: tempfile::TempDir,
    _lock: crate::files::LockedFile,
    /// install.sh's deployment lock, so a deploy and an update cannot switch
    /// the same installation concurrently. Removed when the stage is dropped.
    _deployment: Option<DeploymentLock>,
}

struct DeploymentLock(PathBuf);

impl Drop for DeploymentLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

impl Stage {
    pub(crate) fn path(&self) -> &Path {
        self.directory.path()
    }
}

/// Container installations update in place; the caller only adds an advisory.
pub(super) fn in_container() -> bool {
    container_evidence(
        Path::new("/.dockerenv").exists(),
        Path::new("/run/.containerenv").exists(),
        std::env::var_os("container").as_deref(),
    )
}

pub(super) fn container_evidence(
    docker_marker: bool,
    podman_marker: bool,
    variable: Option<&std::ffi::OsStr>,
) -> bool {
    docker_marker || podman_marker || variable.is_some_and(|value| !value.is_empty())
}

impl Layout {
    pub(crate) fn current() -> anyhow::Result<Self> {
        Self::detect(fs::canonicalize(std::env::current_exe()?)?)
    }

    pub(super) fn detect(executable: PathBuf) -> anyhow::Result<Self> {
        let parent = executable
            .parent()
            .context("Executable has no parent directory")?;
        let text = executable.to_string_lossy();
        ensure!(
            ![
                "/usr/bin/",
                "/usr/sbin/",
                "/bin/",
                "/sbin/",
                "/usr/lib/",
                "/usr/libexec/",
                "/nix/store/",
                "/snap/"
            ]
            .iter()
            .any(|prefix| text.starts_with(prefix))
                && !text.contains("/Cellar/")
                && !text.contains("/linuxbrew/")
                && !text.contains("/.cargo/bin/"),
            "This ax belongs to a package manager; update it with that package manager"
        );
        ensure!(
            !text.contains("/libexec/ax-versions/"),
            "This ax is managed by the development updater; run the checkout's update script"
        );
        ensure!(
            !executable
                .components()
                .any(|part| part.as_os_str() == "target"),
            "This ax runs from a Cargo build directory; rebuild the checkout instead"
        );
        let kind = if text.contains("/share/ax/versions/") {
            ssh_deployed(&executable, parent)?
        } else if cfg!(target_os = "macos")
            && let Some(kind) = mislaid_deployment(&executable, parent)?
        {
            kind
        } else if let Some(root) = parent.parent()
            && root.file_name().is_some_and(|v| v == "ax")
            && root
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|v| v == "lib")
        {
            let prefix = root
                .parent()
                .and_then(Path::parent)
                .context("Invalid managed installation")?;
            let launcher = prefix.join("bin/ax");
            ensure!(
                fs::symlink_metadata(&launcher)?.file_type().is_symlink()
                    && fs::canonicalize(&launcher)? == executable,
                "Managed ax launcher no longer selects this executable; run the selected ax instead"
            );
            let digest = parent
                .file_name()
                .and_then(|v| v.to_str())
                .context("Invalid managed version directory")?;
            ensure!(
                file_hash(&executable)? == digest,
                "Managed ax executable differs from its directory checksum"
            );
            Kind::Managed {
                root: root.to_path_buf(),
                launcher,
            }
        } else {
            Kind::Standalone
        };
        Ok(Self {
            original_hash: file_hash(&executable)?,
            executable,
            kind,
        })
    }

    /// The deployed `server.json` this layout's host service reads, when the
    /// layout has a fixed provisioning path. SSH-deployed layouts do (user
    /// scope under `~/.config/ax`, system scope under `/etc/ax`); standalone
    /// and managed layouts are not deploy-provisioned, so an update cannot
    /// know their configuration and skips the preflight check.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn config_path(&self) -> Option<PathBuf> {
        let Kind::SshDeployed { root, system, .. } = &self.kind else {
            return None;
        };
        if *system {
            Some(Path::new("/etc/ax/server.json").to_path_buf())
        } else {
            // root is `<home>/.local/share/ax`; the same pairing install.sh
            // and user provisioning write.
            let home = root.parent()?.parent()?.parent()?;
            Some(home.join(".config/ax/server.json"))
        }
    }

    /// The path that runs the installed version after activation: the
    /// launcher of a managed or SSH-deployed layout, the replaced executable
    /// of a standalone one.
    pub(super) fn installed_binary(&self) -> &Path {
        match &self.kind {
            Kind::Managed { launcher, .. } | Kind::SshDeployed { launcher, .. } => launcher,
            Kind::Standalone => &self.executable,
        }
    }

    /// Whether this is a system-scope SSH deployment (`/etc/ax/server.json`).
    pub(super) fn system_scope(&self) -> bool {
        matches!(self.kind, Kind::SshDeployed { system: true, .. })
    }

    /// The command that restarts what this layout keeps running, and what that
    /// thing is. Managed and standalone installations keep the local client
    /// broker; an SSH-deployed host keeps the old binary alive inside its host
    /// service — `ax.service` under systemd, `dev.getaster.ax.host` under
    /// launchd — which `ax exec daemon restart` does not touch, and that
    /// command fails outright on deployed Linux nodes. `--system` deployments
    /// are Linux-only.
    pub(super) fn restart_hint(&self) -> (&'static str, &'static str) {
        match &self.kind {
            Kind::Managed { .. } | Kind::Standalone => (BROKER_RESTART, "local daemon"),
            Kind::SshDeployed { system, .. } => (host_service_restart(*system), "host service"),
        }
    }

    /// Move the staged release into its checksum-named version directory
    /// without switching the launcher. `ax update` uses this when the
    /// incoming version's configuration check refuses, so the release stays
    /// addressable for the transition the node still has to make (the
    /// installed version predates the command that runs it).
    #[cfg(unix)]
    pub(super) fn stage_release(&self, staged: &Path, digest: &str) -> anyhow::Result<PathBuf> {
        let Kind::SshDeployed { root, system, .. } = &self.kind else {
            bail!("Only SSH deployments keep a refused update's release");
        };
        ensure!(
            file_hash(&staged.join("ax"))? == digest,
            "Staged executable checksum mismatch"
        );
        let versions = root.join("versions");
        let release = versions.join(digest);
        match fs::symlink_metadata(&release) {
            Ok(metadata) => ensure!(
                !metadata.file_type().is_symlink() && metadata.is_dir(),
                "Existing SSH deployment release is not a directory"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&release)?;
                if let Err(error) = fs::rename(staged.join("ax"), release.join("ax")) {
                    let _ = fs::remove_dir(&release);
                    return Err(error.into());
                }
            }
            Err(error) => return Err(error.into()),
        }
        let binary = release.join("ax");
        let binary_metadata = fs::symlink_metadata(&binary)?;
        ensure!(
            !binary_metadata.file_type().is_symlink()
                && binary_metadata.is_file()
                && file_hash(&binary)? == digest,
            "Existing SSH deployment release has unexpected bytes"
        );
        // install.sh chmods system releases so the service account — which
        // runs the host, and the reset's job census through this kept binary —
        // can traverse them. The Rust update path must apply the same rule:
        // a restrictive root umask would otherwise leave the release 0700 and
        // the refusal's node-side reset would fail to reach the census.
        if *system {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&release, fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(&binary, fs::Permissions::from_mode(0o755))?;
        }
        Ok(binary)
    }

    pub(crate) fn stage(&self) -> anyhow::Result<Stage> {
        let root = match &self.kind {
            Kind::Managed { root, .. } | Kind::SshDeployed { root, .. } => root.as_path(),
            Kind::Standalone => self
                .executable
                .parent()
                .context("Executable has no parent")?,
        };
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let lock = options
            .open(root.join(".ax-update.lock"))
            .context("Cannot write the installation directory; use its owner account to update")?;
        fs2::FileExt::try_lock_exclusive(&lock).context("Another ax update is already running")?;
        let deployment = match &self.kind {
            Kind::SshDeployed { root, .. } => {
                let path = root.join(".deploy-lock");
                fs::create_dir(&path).with_context(|| {
                    format!(
                        "Another deployment holds {}; inspect it before retrying",
                        path.display()
                    )
                })?;
                Some(DeploymentLock(path))
            }
            _ => None,
        };
        let directory = tempfile::Builder::new()
            .prefix(".ax-update-")
            .tempdir_in(root)?;
        Ok(Stage {
            directory,
            _lock: crate::files::LockedFile(lock),
            _deployment: deployment,
        })
    }

    pub(crate) fn activate(
        &self,
        staged: &Path,
        digest: &str,
    ) -> anyhow::Result<Option<SshDeployedUpdate>> {
        ensure!(
            file_hash(&self.executable)? == self.original_hash,
            "Installed ax changed during the update; run the selected ax and try again"
        );
        ensure!(
            file_hash(&staged.join("ax"))? == digest,
            "Staged executable checksum mismatch"
        );
        match &self.kind {
            #[cfg(unix)]
            Kind::Managed { root, launcher } => {
                ensure!(
                    fs::symlink_metadata(launcher)?.file_type().is_symlink()
                        && fs::canonicalize(launcher)? == self.executable,
                    "Managed launcher changed during the update; run the selected ax and try again"
                );
                let previous = self
                    .executable
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|value| value.to_str())
                    .context("Invalid managed version directory")?
                    .to_owned();
                let destination = root.join(digest);
                if destination.exists() {
                    ensure!(
                        !fs::symlink_metadata(&destination)?.file_type().is_symlink()
                            && !fs::symlink_metadata(destination.join("ax"))?
                                .file_type()
                                .is_symlink()
                            && file_hash(&destination.join("ax"))? == digest,
                        "Existing managed version has unexpected bytes"
                    );
                } else {
                    fs::rename(staged, &destination)?;
                }
                #[cfg(unix)]
                {
                    let link =
                        launcher.with_file_name(format!(".ax-update-{}", uuid::Uuid::new_v4()));
                    std::os::unix::fs::symlink(destination.join("ax"), &link)?;
                    let result = fs::rename(&link, launcher);
                    let _ = fs::remove_file(&link);
                    result.context("Switch managed ax launcher")?;
                    // Keep the release this update replaced; older ones are bounded away.
                    prune_versions(root, [digest, &previous]);
                    Ok(None)
                }
            }
            #[cfg(not(unix))]
            Kind::Managed { launcher, .. } => {
                let _ = launcher;
                bail!("Managed self-update is not available on this platform");
            }
            #[cfg(unix)]
            Kind::SshDeployed {
                root,
                launcher,
                system,
            } => {
                ensure!(
                    fs::symlink_metadata(launcher)?.file_type().is_symlink()
                        && fs::canonicalize(launcher)? == self.executable,
                    "SSH deployment launcher changed during the update; run the selected ax and try again"
                );
                let previous = self
                    .executable
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|value| value.to_str())
                    .context("Invalid SSH deployment version directory")?
                    .to_owned();
                let binary = self.stage_release(staged, digest)?;
                // install.sh treats an unchanged launcher as a reconcile:
                // no backup, no switch and no pruning.
                let changed = digest != previous;
                let backup = if changed {
                    let backup = root.join(format!("previous-{}", uuid::Uuid::new_v4().simple()));
                    // install.sh's `cp -P`: copy the launcher symlink itself.
                    let target = fs::read_link(launcher)?;
                    std::os::unix::fs::symlink(&target, &backup)?;
                    let link =
                        launcher.with_file_name(format!(".ax-update-{}", uuid::Uuid::new_v4()));
                    std::os::unix::fs::symlink(&binary, &link)?;
                    let result = fs::rename(&link, launcher);
                    let _ = fs::remove_file(&link);
                    result.context("Switch the SSH deployment ax launcher")?;
                    prune_previous(root, &backup);
                    prune_versions(&root.join("versions"), [digest, &previous]);
                    Some(backup)
                } else {
                    None
                };
                Ok(Some(SshDeployedUpdate {
                    launcher: launcher.clone(),
                    binary,
                    digest: digest.to_owned(),
                    backup,
                    system: *system,
                    changed,
                }))
            }
            #[cfg(not(unix))]
            Kind::SshDeployed {
                launcher, system, ..
            } => {
                let _ = (launcher, system);
                bail!("SSH deployment self-update is not available on this platform");
            }
            Kind::Standalone => {
                #[cfg(unix)]
                {
                    let candidate = staged.join("ax");
                    fs::set_permissions(&candidate, fs::metadata(&self.executable)?.permissions())?;
                    let mut backup_name = self
                        .executable
                        .file_name()
                        .context("Executable has no filename")?
                        .to_os_string();
                    backup_name.push(".previous");
                    let previous = self.executable.with_file_name(backup_name);
                    let backup = staged.join("ax.previous");
                    if fs::hard_link(&self.executable, &backup).is_err() {
                        fs::copy(&self.executable, &backup)?;
                    }
                    fs::rename(&backup, &previous)?;
                    fs::rename(&candidate, &self.executable).context("Replace ax executable")?;
                    Ok(None)
                }
                #[cfg(not(unix))]
                bail!("Self-update is not available on this platform");
            }
        }
    }
}

/// A macOS host deployed by `ax deploy ssh` that an older updater rewrote
/// into the release-managed client shape: `~/.local/lib/ax/<digest>/ax`
/// behind a `~/.local/bin/ax` launcher. The host service still runs and still
/// reads the deployed provisioning — `~/.config/ax/server.json` (user scope)
/// or `/etc/ax/server.json` (system scope) — and the deployed version base
/// (`~/.local/share/ax/versions` or `/usr/local/share/ax/versions`) remains.
/// Classifying the managed shape alone would report the broker restart, which
/// never restarts the host service; classifying by what the layout keeps
/// running lets this update write the canonical deployed shape back and
/// report the real restart. A true managed client has none of the deployed
/// marks and falls through to the managed branch.
#[cfg(target_os = "macos")]
fn mislaid_deployment(executable: &Path, directory: &Path) -> anyhow::Result<Option<Kind>> {
    // Managed-shape checks, mirroring the managed branch of `detect`.
    let Some(root) = directory.parent() else {
        return Ok(None);
    };
    if !root.file_name().is_some_and(|v| v == "ax") {
        return Ok(None);
    }
    let Some(lib) = root.parent() else {
        return Ok(None);
    };
    if !lib.file_name().is_some_and(|v| v == "lib") {
        return Ok(None);
    };
    let Some(prefix) = lib.parent() else {
        return Ok(None);
    };
    let Some(home) = prefix.parent() else {
        return Ok(None);
    };
    let launcher = prefix.join("bin/ax");
    if !(fs::symlink_metadata(&launcher)?.file_type().is_symlink()
        && fs::canonicalize(&launcher)? == executable)
    {
        return Ok(None);
    }
    let digest = directory
        .file_name()
        .and_then(|v| v.to_str())
        .context("Invalid managed version directory")?;
    ensure!(
        file_hash(executable)? == digest,
        "Managed ax executable differs from its directory checksum"
    );

    // Deploy-provisioning marks. User scope pairs `~/.config/ax` with
    // `~/.local/share/ax`, the same pairing `config_path` derives; system
    // scope is install.sh's fixed `/usr/local/share/ax` base.
    let user_config = home.join(".config/ax/server.json");
    let user_base = home.join(".local/share/ax");
    let system_base = Path::new("/usr/local/share/ax");
    if user_config.is_file() && user_base.join("versions").is_dir() {
        Ok(Some(Kind::SshDeployed {
            root: user_base,
            launcher,
            system: false,
        }))
    } else if Path::new("/etc/ax/server.json").is_file() && system_base.join("versions").is_dir() {
        Ok(Some(Kind::SshDeployed {
            root: system_base.to_path_buf(),
            launcher,
            system: true,
        }))
    } else {
        Ok(None)
    }
}

/// Non-macOS form of [`mislaid_deployment`]. `detect` calls it behind a
/// runtime `cfg!`, which does not remove the call on other platforms, so the
/// function must exist everywhere. No other platform has the macOS managed
/// client shape to be mislaid into, so there is nothing to detect.
#[cfg(not(target_os = "macos"))]
fn mislaid_deployment(_executable: &Path, _directory: &Path) -> anyhow::Result<Option<Kind>> {
    Ok(None)
}

/// Recognizes the layout written by `deploy/install.sh` and resolves its launcher.
///
/// install.sh runs the launcher as `$bin/ax` and the release as
/// `$base/versions/<sha256>/ax`, with `$base` and `$bin` fixed per scope:
/// `$HOME/.local/share/ax` + `$HOME/.local/bin` for user installs and
/// `/usr/local/share/ax` + `/usr/local/bin` for system installs.
fn ssh_deployed(executable: &Path, directory: &Path) -> anyhow::Result<Kind> {
    ensure!(
        executable.file_name().is_some_and(|value| value == "ax"),
        "Invalid SSH deployment executable"
    );
    let digest = directory
        .file_name()
        .and_then(|value| value.to_str())
        .context("Invalid SSH deployment version directory")?;
    ensure!(
        digest_name(digest),
        "Invalid SSH deployment version directory"
    );
    ensure!(
        file_hash(executable)? == digest,
        "SSH deployment executable differs from its directory checksum"
    );
    let versions = directory
        .parent()
        .context("Invalid SSH deployment layout")?;
    ensure!(
        versions
            .file_name()
            .is_some_and(|value| value == "versions"),
        "Invalid SSH deployment layout"
    );
    let base = versions.parent().context("Invalid SSH deployment layout")?;
    ensure!(
        base.file_name().is_some_and(|value| value == "ax")
            && base
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|value| value == "share"),
        "Invalid SSH deployment layout"
    );
    let (launcher, system) = deployment_launcher(base).context(
        "Unrecognized SSH deployment location; expected $HOME/.local/share/ax or /usr/local/share/ax",
    )?;
    ensure!(
        fs::symlink_metadata(&launcher)?.file_type().is_symlink()
            && fs::canonicalize(&launcher)? == executable,
        "SSH deployment launcher no longer selects this executable; run the selected ax instead"
    );
    Ok(Kind::SshDeployed {
        root: base.to_path_buf(),
        launcher,
        system,
    })
}

/// Resolve install.sh's `$base`/`$bin` pairing from the executable's own path.
///
/// The home directory comes from the installation path rather than `$HOME`, so
/// a fixture tree (and a `sudo` invocation with another home) resolves the same
/// launcher install.sh created.
pub(super) fn deployment_launcher(base: &Path) -> Option<(PathBuf, bool)> {
    if base == Path::new("/usr/local/share/ax") {
        return Some((Path::new("/usr/local/bin/ax").to_path_buf(), true));
    }
    let local = base.parent()?.parent()?;
    (local.file_name()? == ".local").then(|| (local.join("bin/ax"), false))
}

/// Best-effort removal of launcher backups other than the one just created.
#[cfg(unix)]
fn prune_previous(root: &Path, keep: &Path) {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(target: "ax::update", %error, "Could not inspect ax launcher backups");
            return;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with("previous-") {
            continue;
        }
        let path = entry.path();
        if path == keep {
            continue;
        }
        let removed = match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(&path),
            Ok(_) => fs::remove_file(&path),
            Err(error) => Err(error),
        };
        if let Err(error) = removed {
            tracing::warn!(target: "ax::update", %error, path = %path.display(),
                "Could not remove an old ax launcher backup");
        }
    }
}

/// Best-effort cleanup of checksum-named version directories older than the one that ran.
///
/// Shared by the managed and SSH-deployed layouts. Only checksum-shaped
/// directory names are candidates, so updater staging directories and lock
/// files in the same root are never touched.
#[cfg(unix)]
fn prune_versions(root: &Path, keep: [&str; 2]) {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(target: "ax::update", %error, "Could not inspect managed ax versions");
            return;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if keep.contains(&name) || !digest_name(name) {
            continue;
        }
        let path = entry.path();
        if !fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
            continue;
        }
        if let Err(error) = fs::remove_dir_all(&path) {
            tracing::warn!(target: "ax::update", %error, path = %path.display(),
                "Could not remove an old managed ax version");
        }
    }
}

fn digest_name(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) async fn check_binary(path: &Path, version: &str) -> anyhow::Result<()> {
    let mut child = tokio::process::Command::new(path)
        .arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("Run verified update version check")?;
    let mut stdout = child
        .stdout
        .take()
        .context("Version check has no stdout")?
        .take(4097);
    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let mut output = Vec::new();
        stdout.read_to_end(&mut output).await?;
        ensure!(
            output.len() <= 4096,
            "Candidate version output exceeds its size limit"
        );
        let status = child.wait().await?;
        ensure!(
            status.success() && std::str::from_utf8(&output)?.trim() == format!("ax {version}"),
            "Candidate executable reports another version"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await;
    match result {
        Ok(Ok(())) => Ok(()),
        failure => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            match failure {
                Ok(Err(error)) => Err(error),
                Err(_) => bail!("Candidate version check timed out"),
                Ok(Ok(())) => unreachable!(),
            }
        }
    }
}
