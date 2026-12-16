//! The opencode permission rules a mailbox's session needs to pick up and
//! answer its messages without an approval prompt.
//!
//! opencode reads project rules from `<workspace>/.opencode/opencode.jsonc`
//! (observed on opencode 2.2.5): a `permissions` array of
//! `{"action", "resource", "effect"}` entries, combined with the user's own
//! rules, where the last matching rule wins. ax appends the two `allow` rules
//! for the commands it names, so they win over an earlier `ask`. opencode has
//! no sandbox; the rules only decide whether it asks first.
//!
//! The file is JSON with comments. ax rewrites it only when it is plain JSON,
//! where a rewrite can lose nothing; a file with comments or trailing commas
//! is read to see whether the rules are already there and is otherwise left
//! untouched, with the rules reported for the owner to add by hand.

use crate::messaging::harness::visible;
use crate::messaging_cli::claude_permissions::{PermissionsState, replace_file};
use crate::messaging_cli::harness_permissions::{
    LeftInPlace, already_allowed, list, outcome, partition,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// The command patterns every ax-written fetch and reply command matches;
/// they hold because ax names itself as bare `ax` (see
/// `harness::fetch_notice` and the opencode hook's instructions).
pub(crate) const RESOURCES: [&str; 2] = ["ax messages fetch *", "ax reply *"];

fn rule(resource: &str) -> Value {
    json!({"action": "shell", "resource": resource, "effect": "allow"})
}

/// The command a rule allows, as the human lines name it.
fn command(rule: &Value) -> String {
    let resource = rule["resource"].as_str().unwrap_or_default();
    format!("`{}`", resource.trim_end_matches(" *"))
}

/// What ax did to the workspace's opencode project configuration.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OpencodePermissions {
    pub(crate) path: PathBuf,
    pub(crate) state: PermissionsState,
    pub(crate) rules: Vec<Value>,
    /// The rules ax added in this run; the rest of `rules` were already there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) added: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
}

impl OpencodePermissions {
    /// The one human line reporting the outcome, followed by the rules to add
    /// when ax could not write them.
    pub(crate) fn description(&self) -> String {
        let path = visible(&self.path.display().to_string());
        let commands = "`ax messages fetch` and `ax reply`";
        match self.state {
            PermissionsState::Written => {
                let (added, present) = partition(&self.rules, &self.added, command);
                format!(
                    "opencode permissions: allowed {} without asking in {path}{}",
                    list(&added),
                    already_allowed(&present)
                )
            }
            PermissionsState::AlreadyPresent => {
                format!("opencode permissions: {commands} already allowed in {path}")
            }
            PermissionsState::NotWritten => format!(
                "opencode permissions: could not update {path} ({}); add these entries to the end of its \"permissions\" array by hand:\n{}",
                visible(self.reason.as_deref().unwrap_or("unknown reason")),
                self.rules
                    .iter()
                    .map(Value::to_string)
                    .collect::<Vec<_>>()
                    .join("\n")
            ),
        }
    }
}

/// Add the rules to `<workspace>/.opencode/opencode.jsonc`, creating it when
/// absent.
pub(crate) fn ensure(workspace: &Path) -> OpencodePermissions {
    let path = workspace.join(".opencode").join("opencode.jsonc");
    let (state, added, reason) = outcome(add_rules(workspace, &path));
    OpencodePermissions {
        path,
        state,
        rules: RESOURCES.map(rule).to_vec(),
        added: added.into_iter().map(rule).collect(),
        reason,
    }
}

/// The resources whose rules were added to the file, or none when both were
/// already present.
fn add_rules(workspace: &Path, path: &Path) -> std::result::Result<Vec<&'static str>, String> {
    let directory = workspace.join(".opencode");
    match std::fs::symlink_metadata(&directory) {
        Ok(metadata) if !metadata.is_dir() => return Err(".opencode is not a directory".into()),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    let text = match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => return Err("it is not a regular file".into()),
        Ok(_) => Some(
            String::from_utf8(std::fs::read(path).map_err(|error| error.to_string())?)
                .map_err(|_| "it is not UTF-8 text".to_owned())?,
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.to_string()),
    };
    let mut document = match &text {
        None => json!({}),
        Some(text) => match serde_json::from_str::<Value>(text) {
            Ok(document) => document,
            Err(_) => {
                // JSON with comments or trailing commas: never rewritten.
                let document: Value = serde_json::from_str(&strip_jsonc(text))
                    .map_err(|error| format!("it is not valid JSONC ({error})"))?;
                let permissions = permissions(&document)?;
                if missing(permissions).is_empty() {
                    return Ok(Vec::new());
                }
                return Err("it has comments or trailing commas, which ax does not rewrite".into());
            }
        },
    };
    let object = document.as_object_mut().ok_or("it is not a JSON object")?;
    let entries = object
        .entry("permissions")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or("its `permissions` is not a JSON array")?;
    let missing: Vec<&str> = missing(entries);
    if missing.is_empty() {
        return Ok(missing);
    }
    entries.extend(missing.iter().copied().map(rule));
    let mut bytes = serde_json::to_vec_pretty(&document).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    replace_file(&directory, path, &bytes)?;
    Ok(missing)
}

/// The rules of [`RESOURCES`] still in the workspace's opencode
/// configuration.
pub(crate) fn left_in_place(workspace: &Path) -> Vec<LeftInPlace> {
    let path = workspace.join(".opencode").join("opencode.jsonc");
    let Some(document) = std::fs::symlink_metadata(&path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .and_then(|_| std::fs::read_to_string(&path).ok())
        .and_then(|text| serde_json::from_str::<Value>(&strip_jsonc(&text)).ok())
    else {
        return Vec::new();
    };
    let Ok(entries) = permissions(&document) else {
        return Vec::new();
    };
    let absent = missing(entries);
    let entries: Vec<String> = RESOURCES
        .into_iter()
        .filter(|resource| !absent.contains(resource))
        .map(|resource| rule(resource).to_string())
        .collect();
    if entries.is_empty() {
        return Vec::new();
    }
    vec![LeftInPlace {
        path,
        entries,
        remove: "delete them from its \"permissions\" array if no opencode session there should run them without asking".into(),
    }]
}

fn permissions(document: &Value) -> std::result::Result<&[Value], String> {
    let object = document.as_object().ok_or("it is not a JSON object")?;
    match object.get("permissions") {
        None => Ok(&[]),
        Some(value) => value
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| "its `permissions` is not a JSON array".into()),
    }
}

/// The resources with no exact `allow` rule among `entries`.
fn missing(entries: &[Value]) -> Vec<&'static str> {
    RESOURCES
        .into_iter()
        .filter(|resource| {
            !entries.iter().any(|entry| {
                entry["action"] == "shell"
                    && entry["resource"] == *resource
                    && entry["effect"] == "allow"
            })
        })
        .collect()
}

/// JSONC as JSON: comments and trailing commas outside strings removed. Used
/// only to read a file ax will not rewrite.
fn strip_jsonc(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    let mut in_string = false;
    while let Some(character) = characters.next() {
        if in_string {
            output.push(character);
            match character {
                '\\' => {
                    if let Some(next) = characters.next() {
                        output.push(next);
                    }
                }
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match (character, characters.peek()) {
            ('"', _) => {
                in_string = true;
                output.push(character);
            }
            ('/', Some('/')) => {
                for next in characters.by_ref() {
                    if next == '\n' {
                        output.push('\n');
                        break;
                    }
                }
            }
            ('/', Some('*')) => {
                characters.next();
                let mut previous = '\0';
                for next in characters.by_ref() {
                    if previous == '*' && next == '/' {
                        break;
                    }
                    previous = next;
                }
                output.push(' ');
            }
            (',', _) => {
                // A comma whose next significant character closes a container
                // is a trailing comma.
                if !matches!(next_significant(characters.clone()), Some('}' | ']')) {
                    output.push(',');
                }
            }
            _ => output.push(character),
        }
    }
    output
}

/// The next character that is not whitespace or inside a comment.
fn next_significant(mut characters: impl Iterator<Item = char>) -> Option<char> {
    loop {
        let character = characters.next()?;
        if character.is_whitespace() {
            continue;
        }
        if character != '/' {
            return Some(character);
        }
        match characters.next() {
            Some('/') => {
                characters.by_ref().find(|next| *next == '\n')?;
            }
            Some('*') => {
                let mut previous = '\0';
                for next in characters.by_ref() {
                    if previous == '*' && next == '/' {
                        break;
                    }
                    previous = next;
                }
            }
            _ => return Some('/'),
        }
    }
}
