//! The Codex rules a mailbox's session needs to pick up and answer its
//! messages: Codex runs tool commands in a sandbox that blocks connecting to
//! the ax socket, and a `prefix_rule` with `decision="allow"` runs a matching
//! command outside it without a prompt. Every other command stays sandboxed.
//!
//! Codex loads `<workspace>/.codex/rules` only for a trusted workspace. When
//! `$CODEX_HOME/config.toml` does not trust it, ax adds the one
//! `[projects."<path>"]` table Codex itself would write, and changes nothing
//! else in that file; an entry the user set to another trust level is left
//! as it is.

use crate::messaging::harness::visible;
use crate::messaging_cli::claude_permissions::{PermissionsState, replace_file};
use crate::messaging_cli::harness_permissions::{
    LeftInPlace, already_allowed, list, outcome, partition,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The rules every ax-written fetch and reply command matches. Codex matches
/// the words of each command, so these hold only because ax names itself as
/// bare `ax` (see `harness::fetch_notice` and
/// `adapters::supervised_instructions`).
pub(crate) const RULES: [&str; 2] = [
    r#"prefix_rule(pattern=["ax", "messages", "fetch"], decision="allow", justification="ax supervised mailbox fetch")"#,
    r#"prefix_rule(pattern=["ax", "reply"], decision="allow", justification="ax supervised reply")"#,
];

/// The command each of [`RULES`] allows, as the human lines name it.
fn command(rule: &str) -> String {
    if rule == RULES[0] {
        "`ax messages fetch`".into()
    } else {
        "`ax reply`".into()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TrustState {
    Trusted,
    NotTrusted,
    Unknown,
}

/// Whether Codex will load the workspace's rules.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CodexTrust {
    pub(crate) state: TrustState,
    /// ax added the trust entry in this run.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) written: bool,
    /// The Codex configuration file read; absent when no Codex home is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) config: Option<PathBuf>,
    /// The `[projects."…"]` key that trusts the workspace, or the one to add:
    /// the repository root inside a Git repository, otherwise the workspace.
    pub(crate) project: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
}

/// What ax did to the workspace's Codex rules.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CodexPermissions {
    pub(crate) path: PathBuf,
    pub(crate) state: PermissionsState,
    pub(crate) rules: Vec<String>,
    /// The rules ax added in this run; the rest of `rules` were already there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) added: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    pub(crate) trust: CodexTrust,
}

impl CodexPermissions {
    /// The human lines reporting the outcome: the rules file, then trust.
    pub(crate) fn description(&self) -> String {
        let path = visible(&self.path.display().to_string());
        let rules = match self.state {
            PermissionsState::Written => {
                let (added, present) = partition(&self.rules, &self.added, |rule| command(rule));
                format!(
                    "Codex permissions: allowed {} outside the sandbox in {path}{}",
                    list(&added),
                    already_allowed(&present)
                )
            }
            PermissionsState::AlreadyPresent => format!(
                "Codex permissions: `ax messages fetch` and `ax reply` already allowed in {path}"
            ),
            PermissionsState::NotWritten => format!(
                "Codex permissions: could not update {path} ({}); add these lines to it by hand:\n{}",
                visible(self.reason.as_deref().unwrap_or("unknown reason")),
                self.rules.join("\n")
            ),
        };
        let trust = &self.trust;
        let project = visible(&trust.project.display().to_string());
        let config = trust
            .config
            .as_deref()
            .map(|config| visible(&config.display().to_string()))
            .unwrap_or_else(|| "$CODEX_HOME/config.toml".into());
        // A TOML string for the key, escaped as needed (a Windows path holds
        // backslashes).
        let key = visible(&toml::Value::String(trust.project.display().to_string()).to_string());
        let reason = visible(trust.reason.as_deref().unwrap_or("unknown reason"));
        let status = match trust.state {
            TrustState::Trusted if trust.written => {
                return format!(
                    "{rules}\nCodex trust: ax trusted {project} for Codex in {config}; to undo, remove its [projects.{key}] table"
                );
            }
            TrustState::Trusted => {
                return format!("{rules}\nCodex trust: {project} is trusted in {config}");
            }
            TrustState::NotTrusted if trust.reason.is_some() => {
                format!("{project} is not trusted in {config} ({reason})")
            }
            TrustState::NotTrusted => format!("{project} is not trusted in {config}"),
            TrustState::Unknown => format!("unknown ({reason})"),
        };
        let directory = self
            .path
            .parent()
            .map(|directory| visible(&directory.display().to_string()))
            .unwrap_or_default();
        format!(
            "{rules}\nCodex trust: {status}. Codex ignores {directory} until the folder is trusted: open `codex` in {project} once and accept the trust prompt, or set trust_level = \"trusted\" under [projects.{key}] in {config}"
        )
    }
}

/// Add the rules to `<workspace>/.codex/rules/ax.rules`, and trust the
/// workspace in the Codex home of this process's environment.
pub(crate) fn ensure(workspace: &Path) -> CodexPermissions {
    let codex_home = crate::messaging::v1::adapters::AdapterEnvironment::from_env().codex_home;
    ensure_in(workspace, codex_home.as_deref())
}

fn ensure_in(workspace: &Path, codex_home: Option<&Path>) -> CodexPermissions {
    let path = workspace.join(".codex").join("rules").join("ax.rules");
    let (state, added, reason) = outcome(add_rules(workspace, &path));
    CodexPermissions {
        path,
        state,
        rules: RULES.map(str::to_owned).to_vec(),
        added: added.into_iter().map(str::to_owned).collect(),
        reason,
        trust: trust(workspace, codex_home),
    }
}

/// The rules added to the file, or none when both were already present. A
/// symlink anywhere below the workspace, or a file that is not UTF-8, is left
/// untouched.
fn add_rules(workspace: &Path, path: &Path) -> std::result::Result<Vec<&'static str>, String> {
    let codex = workspace.join(".codex");
    let rules = codex.join("rules");
    for (directory, label) in [(&codex, ".codex"), (&rules, ".codex/rules")] {
        match std::fs::symlink_metadata(directory) {
            Ok(metadata) if !metadata.is_dir() => {
                return Err(format!("{label} is not a directory"));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    let existing = match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => {
            return Err("it is not a regular file".into());
        }
        Ok(_) => String::from_utf8(std::fs::read(path).map_err(|error| error.to_string())?)
            .map_err(|_| "it is not UTF-8 text".to_owned())?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error.to_string()),
    };
    let missing: Vec<&str> = RULES
        .into_iter()
        .filter(|rule| !existing.lines().any(|line| line.trim() == *rule))
        .collect();
    if missing.is_empty() {
        return Ok(missing);
    }
    let mut text = existing;
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    for rule in &missing {
        text.push_str(rule);
        text.push('\n');
    }
    std::fs::create_dir_all(&rules).map_err(|error| error.to_string())?;
    replace_file(&rules, path, text.as_bytes())?;
    Ok(missing)
}

/// Codex trusts a workspace through a `[projects."<path>"]` entry with
/// `trust_level = "trusted"` for the workspace itself or, inside a Git
/// repository, for the repository root. A trusted parent of a workspace that
/// is not in a repository does not count. When neither is trusted and no
/// entry for the key names another trust level, ax adds the entry.
fn trust(workspace: &Path, codex_home: Option<&Path>) -> CodexTrust {
    let root = repository_root(workspace);
    let project = root.clone().unwrap_or_else(|| workspace.to_owned());
    let unknown = |config: Option<PathBuf>, reason: String| CodexTrust {
        state: TrustState::Unknown,
        written: false,
        config,
        project: project.clone(),
        reason: Some(reason),
    };
    let Some(home) = codex_home else {
        return unknown(None, "no Codex home: CODEX_HOME and HOME are unset".into());
    };
    let config = home.join("config.toml");
    let text = match std::fs::read_to_string(&config) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return add_trust(home, &config, "", project);
        }
        Err(error) => {
            return unknown(
                Some(config.clone()),
                format!("{} could not be read: {error}", config.display()),
            );
        }
    };
    let parsed: toml::Table = match toml::from_str(&text) {
        Ok(parsed) => parsed,
        Err(error) => {
            return unknown(
                Some(config.clone()),
                format!(
                    "{} is not valid TOML: {}",
                    config.display(),
                    error.message()
                ),
            );
        }
    };
    let candidates: Vec<&Path> = std::iter::once(workspace).chain(root.as_deref()).collect();
    let entries = || {
        parsed
            .get("projects")
            .and_then(toml::Value::as_table)
            .into_iter()
            .flatten()
            .map(|(key, entry)| {
                let level = entry.get("trust_level").and_then(toml::Value::as_str);
                (Path::new(key), level)
            })
    };
    let trusted = entries()
        .filter(|(_, level)| *level == Some("trusted"))
        .find_map(|(key, _)| {
            let canonical = std::fs::canonicalize(key).ok();
            candidates
                .iter()
                .find(|candidate| key == **candidate || canonical.as_deref() == Some(**candidate))
                .map(|candidate| candidate.to_path_buf())
        });
    if let Some(trusted) = trusted {
        return CodexTrust {
            state: TrustState::Trusted,
            written: false,
            config: Some(config),
            project: trusted,
            reason: None,
        };
    }
    // The user's own entry for the key: whatever it says, it was their
    // decision.
    let chosen = entries().find(|(key, _)| {
        *key == project || std::fs::canonicalize(key).ok().as_deref() == Some(&*project)
    });
    if let Some((_, level)) = chosen {
        let level = match level {
            Some(level) => format!("trust_level = {}", toml::Value::String(level.into())),
            None => "no trust_level".into(),
        };
        return CodexTrust {
            state: TrustState::NotTrusted,
            written: false,
            config: Some(config),
            project,
            reason: Some(format!(
                "its entry for the folder sets {level}, which ax leaves as it is"
            )),
        };
    }
    add_trust(home, &config, &text, project)
}

/// The Git repository a workspace is in, whose root Codex keys trust by.
fn repository_root(workspace: &Path) -> Option<PathBuf> {
    workspace
        .ancestors()
        .find(|directory| directory.join(".git").exists())
        .map(Path::to_owned)
}

/// The rules still in the workspace's `ax.rules`, and the Codex trust entry
/// for the folder ax would have added, unless another Codex agent's
/// workspace (`others`) is trusted through the same entry.
pub(crate) fn left_in_place(workspace: &Path, others: &[&Path]) -> Vec<LeftInPlace> {
    let codex_home = crate::messaging::v1::adapters::AdapterEnvironment::from_env().codex_home;
    left_in_place_in(workspace, others, codex_home.as_deref())
}

fn left_in_place_in(
    workspace: &Path,
    others: &[&Path],
    codex_home: Option<&Path>,
) -> Vec<LeftInPlace> {
    let mut left = Vec::new();
    let path = workspace.join(".codex").join("rules").join("ax.rules");
    if let Some(text) = std::fs::symlink_metadata(&path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .and_then(|_| std::fs::read_to_string(&path).ok())
    {
        let entries: Vec<String> = RULES
            .into_iter()
            .filter(|rule| text.lines().any(|line| line.trim() == *rule))
            .map(str::to_owned)
            .collect();
        if !entries.is_empty() {
            left.push(LeftInPlace {
                path,
                entries,
                remove: "delete these lines (or the file, if nothing else is in it) if no Codex session there should run them outside the sandbox".into(),
            });
        }
    }
    let project_of =
        |workspace: &Path| repository_root(workspace).unwrap_or_else(|| workspace.to_owned());
    let project = project_of(workspace);
    if others.iter().any(|other| project_of(other) == project) {
        return left;
    }
    let Some(config) = codex_home.map(|home| home.join("config.toml")) else {
        return left;
    };
    let Some(parsed) = std::fs::read_to_string(&config)
        .ok()
        .and_then(|text| toml::from_str::<toml::Table>(&text).ok())
    else {
        return left;
    };
    let trusted = parsed
        .get("projects")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
        .any(|(key, entry)| {
            entry.get("trust_level").and_then(toml::Value::as_str) == Some("trusted")
                && (Path::new(key) == project
                    || std::fs::canonicalize(key).ok().as_deref() == Some(&*project))
        });
    if trusted {
        let key = toml::Value::String(project.display().to_string());
        left.push(LeftInPlace {
            path: config,
            entries: vec![format!("[projects.{key}] trust_level = \"trusted\"")],
            remove: format!(
                "ax adds this table when Codex does not trust the folder yet and cannot tell whether you added it; remove it if you do not use Codex in {}",
                project.display()
            ),
        });
    }
    left
}

/// Add `[projects."<project>"] trust_level = "trusted"` to `config`, whose
/// current contents are `text` (empty when it does not exist), keeping every
/// other byte. The file is replaced atomically with its permissions kept; a
/// new one is private, in a private Codex home, as Codex creates them. A
/// symlinked or non-regular file is left untouched.
fn add_trust(home: &Path, config: &Path, text: &str, project: PathBuf) -> CodexTrust {
    let written = (|| {
        let permissions = match std::fs::symlink_metadata(config) {
            Ok(metadata) if !metadata.is_file() => {
                return Err("it is not a regular file".to_owned());
            }
            Ok(metadata) => Some(metadata.permissions()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.to_string()),
        };
        let mut document: toml_edit::DocumentMut = text
            .parse()
            .map_err(|error| format!("it is not valid TOML: {error}"))?;
        // Comments that end the file stay ahead of the new table.
        let trailing = document.trailing().as_str().map(str::to_owned);
        if trailing.is_some() {
            document.set_trailing("");
        }
        let projects = document
            .entry("projects")
            .or_insert_with(|| {
                let mut projects = toml_edit::Table::new();
                projects.set_implicit(true);
                toml_edit::Item::Table(projects)
            })
            .as_table_mut()
            .ok_or("its `projects` is not a table ax can add to")?;
        let mut entry = toml_edit::Table::new();
        entry.insert("trust_level", toml_edit::value("trusted"));
        // After everything else, separated from it by a blank line.
        entry.set_position(usize::MAX);
        if !text.is_empty() {
            entry
                .decor_mut()
                .set_prefix(format!("{}\n", trailing.unwrap_or_default()));
        }
        projects.insert(
            &project.display().to_string(),
            toml_edit::Item::Table(entry),
        );
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(home).map_err(|error| error.to_string())?;
        let write = || {
            use std::io::Write;
            let mut file = tempfile::NamedTempFile::new_in(home)?;
            if let Some(permissions) = permissions {
                file.as_file().set_permissions(permissions)?;
            }
            file.write_all(document.to_string().as_bytes())?;
            file.as_file().sync_all()?;
            file.persist(config).map_err(|error| error.error)?;
            std::io::Result::Ok(())
        };
        write().map_err(|error| error.to_string())
    })();
    match written {
        Ok(()) => CodexTrust {
            state: TrustState::Trusted,
            written: true,
            config: Some(config.to_owned()),
            project,
            reason: None,
        },
        Err(reason) => CodexTrust {
            state: TrustState::NotTrusted,
            written: false,
            config: Some(config.to_owned()),
            project,
            reason: Some(format!("ax could not add the entry: {reason}")),
        },
    }
}
