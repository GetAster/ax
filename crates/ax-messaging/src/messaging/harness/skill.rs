//! The ax agent skill, placed in each harness's skill folder.
//!
//! The skill files travel inside the ax binary, so every way ax reaches a
//! machine (the installer, `ax update`, `ax deploy ssh`) carries them without
//! a second download, and `ax agent setup` places them for the harness it
//! registers. ax owns `<harness root>/skills/ax` while it is a real
//! directory: a file there whose bytes differ from the binary's copy is
//! replaced, and other files are left alone. A symbolic link at `skills`,
//! `skills/ax`, `skills/ax/references` or one of the skill files marks a copy
//! the user manages, and ax writes nothing for that harness. A missing harness
//! root means the harness is not installed, and nothing is created.
//!
//! Placement never fails its caller: every refusal and I/O error becomes an
//! outcome for that harness.

use crate::messaging::harness::{replace_file, visible};
use crate::messaging::v1::adapters::AdapterEnvironment;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The skill's files, relative to `skills/ax`, embedded at build time.
const FILES: [(&str, &[u8]); 3] = [
    (
        "SKILL.md",
        include_bytes!("../../../../../skills/ax/SKILL.md"),
    ),
    (
        "references/cli.md",
        include_bytes!("../../../../../skills/ax/references/cli.md"),
    ),
    (
        "references/messaging.md",
        include_bytes!("../../../../../skills/ax/references/messaging.md"),
    ),
];

/// What placement did for one harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SkillState {
    /// No skill file existed; all were written.
    Installed,
    /// At least one existing skill file differed and was replaced.
    Updated,
    /// Every skill file already matched.
    Unchanged,
    /// The harness root does not exist, so the harness is not installed.
    HarnessNotFound,
    /// A symbolic link or non-directory sits on the skill path; the user
    /// manages that copy.
    ManagedElsewhere,
    /// An I/O error stopped placement for this harness.
    Failed,
}

/// The placement outcome for one harness. `path` is its `skills/ax` folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillOutcome {
    pub(crate) harness: String,
    pub(crate) path: PathBuf,
    pub(crate) state: SkillState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) detail: Option<String>,
}

impl SkillOutcome {
    /// One human line.
    pub fn description(&self) -> String {
        let name = match self.harness.as_str() {
            "claude" => "Claude Code",
            "codex" => "Codex",
            other => other,
        };
        let path = visible(&self.path.display().to_string());
        let detail = visible(self.detail.as_deref().unwrap_or_default());
        match self.state {
            SkillState::Installed => format!("ax skill for {name}: installed in {path}"),
            SkillState::Updated => format!("ax skill for {name}: updated in {path}"),
            SkillState::Unchanged => format!("ax skill for {name}: up to date in {path}"),
            SkillState::HarnessNotFound => {
                format!("ax skill for {name}: skipped because {name} is not set up here")
            }
            SkillState::ManagedElsewhere => {
                format!("ax skill for {name}: left alone because {detail}")
            }
            SkillState::Failed => format!("ax skill for {name}: not placed in {path} ({detail})"),
        }
    }
}

/// Place the skill for Claude Code, then Codex, or only for the harness named
/// by `only`. A harness whose root is unknown (no home directory and no
/// configured root) or that `only` excludes has no outcome.
pub fn place(env: &AdapterEnvironment, only: Option<&str>) -> Vec<SkillOutcome> {
    [
        ("claude", env.claude_config_dir.as_deref()),
        ("codex", env.codex_home.as_deref()),
    ]
    .into_iter()
    .filter(|(harness, _)| only.is_none_or(|only| only == *harness))
    .filter_map(|(harness, root)| root.map(|root| place_in(harness, root)))
    .collect()
}

fn place_in(harness: &str, root: &Path) -> SkillOutcome {
    let skills = root.join("skills");
    let directory = skills.join("ax");
    let references = directory.join("references");
    let outcome = |state, detail: Option<String>| SkillOutcome {
        harness: harness.to_owned(),
        path: directory.clone(),
        state,
        detail,
    };
    let failed =
        |error: &dyn std::fmt::Display| outcome(SkillState::Failed, Some(error.to_string()));
    // The root itself may be a symbolic link to the harness's real folder.
    match std::fs::metadata(root) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return outcome(SkillState::HarnessNotFound, None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return outcome(SkillState::HarnessNotFound, None);
        }
        Err(error) => return failed(&error),
    }
    for folder in [&skills, &directory, &references] {
        match std::fs::symlink_metadata(folder) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return managed_elsewhere(&outcome, folder, "is a symbolic link");
            }
            Ok(metadata) if !metadata.is_dir() => {
                return managed_elsewhere(&outcome, folder, "is not a directory");
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return failed(&error),
        }
    }
    let files: Vec<(PathBuf, &[u8])> = FILES
        .iter()
        .map(|(relative, bytes)| {
            let file = relative
                .split('/')
                .fold(directory.clone(), |path, part| path.join(part));
            (file, *bytes)
        })
        .collect();
    // Every file is checked before any is written, so a refused harness is
    // left exactly as it was.
    let mut existed = false;
    for (file, _) in &files {
        match std::fs::symlink_metadata(file) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return managed_elsewhere(&outcome, file, "is a symbolic link");
            }
            Ok(metadata) if !metadata.is_file() => {
                return managed_elsewhere(&outcome, file, "is not a regular file");
            }
            Ok(_) => existed = true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return failed(&error),
        }
    }
    if let Err(error) = std::fs::create_dir_all(&references) {
        return failed(&error);
    }
    let mut written = false;
    for (file, bytes) in &files {
        match std::fs::read(file) {
            Ok(existing) if existing == *bytes => continue,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return failed(&error),
        }
        let parent = file.parent().unwrap_or(&directory);
        if let Err(error) = replace_file(parent, file, bytes) {
            return failed(&error);
        }
        written = true;
    }
    let state = match (written, existed) {
        (false, _) => SkillState::Unchanged,
        (true, false) => SkillState::Installed,
        (true, true) => SkillState::Updated,
    };
    outcome(state, None)
}

fn managed_elsewhere(
    outcome: &dyn Fn(SkillState, Option<String>) -> SkillOutcome,
    path: &Path,
    reason: &str,
) -> SkillOutcome {
    outcome(
        SkillState::ManagedElsewhere,
        Some(format!("{} {reason}", path.display())),
    )
}
