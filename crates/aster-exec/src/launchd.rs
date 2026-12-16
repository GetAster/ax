//! Conservative observations of launchctl's human-readable service output.
//! Unknown or ambiguous output cannot establish definition ownership. launchctl
//! explicitly does not promise a stable output API; this parser fails closed.
use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
};

#[derive(Debug, PartialEq, Eq)]
/// Fields observed for one loaded launchd service.
pub struct ServiceDescription {
    /// Path launchd reports for the registered service definition.
    pub path: String,
    /// Executable launchd runs for the service.
    pub program: String,
    /// Argument vector launchd reports for the service.
    pub arguments: Vec<String>,
    /// Process ID reported while the service is running.
    pub pid: Option<u32>,
    /// Service state label reported by launchd.
    pub state: Option<String>,
    /// Run count reported by launchd, when present.
    pub runs: Option<u64>,
    /// None also covers launchctl's explicit `(never exited)` value.
    pub last_exit_code: Option<i32>,
    /// Signal launchd last reported for a terminated process.
    pub last_terminating_signal: Option<i32>,
}

fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "unrecognized launchd service description",
    )
}

fn unsigned<T: std::str::FromStr>(value: &str) -> io::Result<T> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(malformed());
    }
    value.parse().map_err(|_| malformed())
}
fn signed(value: &str) -> io::Result<i32> {
    let digits = value.strip_prefix('-').unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(malformed());
    }
    value.parse().map_err(|_| malformed())
}

// Darwin may print a signal number alone or its description followed by the
// number, for example `Killed: 9`. The description is informational.
fn terminating_signal(value: &str) -> io::Result<i32> {
    let number = match value.split_once(": ") {
        Some((description, number)) if !description.trim().is_empty() => number,
        Some(_) => return Err(malformed()),
        None => value,
    };
    let signal = unsigned::<i32>(number)?;
    if signal == 0 {
        return Err(malformed());
    }
    Ok(signal)
}

impl ServiceDescription {
    /// Parse the supported fields from a launchd service description.
    pub fn parse(text: &str) -> io::Result<Self> {
        if text.len() > 65536 {
            return Err(malformed());
        }
        let lines: Vec<_> = text.lines().collect();
        let start = lines
            .iter()
            .position(|line| !line.trim().is_empty())
            .ok_or_else(malformed)?;
        let first = lines[start].trim();
        let rooted = first.contains('/') && first.ends_with(" = {");
        let mut index = start + usize::from(rooted);
        let mut depth = 0usize;
        let mut closed = !rooted;
        let mut fields = BTreeSet::new();
        let mut path = None;
        let mut program = None;
        let mut arguments = None;
        let mut pid = None;
        let mut state = None;
        let mut runs = None;
        let mut last_exit_code = None;
        let mut last_terminating_signal = None;
        while index < lines.len() {
            let raw = lines[index];
            let line = raw.trim_start();
            index += 1;
            if line.trim().is_empty() {
                continue;
            }
            if line.trim() == "}" {
                if depth > 0 {
                    depth -= 1;
                    continue;
                }
                if !rooted || lines[index..].iter().any(|line| !line.trim().is_empty()) {
                    return Err(malformed());
                }
                closed = true;
                break;
            }
            if depth > 0 {
                if line.ends_with(" = {") {
                    depth += 1;
                }
                continue;
            }
            let Some((key, value)) = line.split_once(" = ") else {
                continue;
            };
            if matches!(
                key,
                "path"
                    | "program"
                    | "arguments"
                    | "pid"
                    | "state"
                    | "runs"
                    | "last exit code"
                    | "last terminating signal"
            ) {
                if !fields.insert(key) || value.is_empty() {
                    return Err(malformed());
                }
                match key {
                    "path" => path = Some(value.to_owned()),
                    "program" => program = Some(value.to_owned()),
                    "arguments" => {
                        if value != "{" {
                            return Err(malformed());
                        }
                        let indentation =
                            raw.strip_suffix("arguments = {").ok_or_else(malformed)?;
                        let prefix = if indentation.is_empty() {
                            String::new()
                        } else {
                            format!("{indentation}\t")
                        };
                        let mut values = Vec::new();
                        let mut ended = false;
                        while index < lines.len() {
                            let raw_argument = lines[index];
                            index += 1;
                            if raw_argument.trim() == "}" {
                                ended = true;
                                break;
                            }
                            let argument =
                                raw_argument.strip_prefix(&prefix).ok_or_else(malformed)?;
                            if argument.trim() == "{" || argument.ends_with(" = {") {
                                return Err(malformed());
                            }
                            values.push(argument.to_owned());
                        }
                        if !ended || values.is_empty() {
                            return Err(malformed());
                        }
                        arguments = Some(values);
                    }
                    "pid" => pid = Some(unsigned(value)?),
                    "state" => state = Some(value.to_owned()),
                    "runs" => runs = Some(unsigned(value)?),
                    "last exit code" => {
                        if value != "(never exited)" {
                            last_exit_code = Some(signed(value)?);
                        }
                    }
                    "last terminating signal" => {
                        last_terminating_signal = Some(terminating_signal(value)?)
                    }
                    _ => unreachable!(),
                }
            } else if value == "{" {
                depth += 1;
            }
        }
        if !closed || depth != 0 {
            return Err(malformed());
        }
        Ok(Self {
            path: path.ok_or_else(malformed)?,
            program: program.ok_or_else(malformed)?,
            arguments: arguments.ok_or_else(malformed)?,
            pid,
            state,
            runs,
            last_exit_code,
            last_terminating_signal,
        })
    }

    /// Executable and argv comparison stays exact. Callers retain their own
    /// host/job argument policy and file ownership checks.
    pub fn matches_identity(&self, plist: &Path, program: &Path, arguments: &[&str]) -> bool {
        definition_path(Path::new(&self.path)) == definition_path(plist)
            && program.to_str() == Some(self.program.as_str())
            && self
                .arguments
                .iter()
                .map(String::as_str)
                .eq(arguments.iter().copied())
    }
}

/// Resolve parent-directory aliases, preserving the final component so ownership
/// checks cannot accidentally follow a different definition or spec symlink.
/// Missing parents remain literal for callers inspecting retained definitions.
pub fn definition_path(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => std::fs::canonicalize(parent)
            .unwrap_or_else(|_| parent.to_owned())
            .join(name),
        _ => path.to_owned(),
    }
}

#[derive(Debug, PartialEq, Eq)]
/// Observation of one service in its launchd domain.
pub enum ServiceObservation {
    /// The service is absent from the queried domain.
    Absent,
    /// The service is loaded and its description is available.
    Loaded(ServiceDescription),
}

/// Only launchctl's explicit missing-service status proves absence. A malformed
/// successful observation and every other failure preserve caller uncertainty.
pub fn observe_service(code: Option<i32>, text: &str) -> io::Result<ServiceObservation> {
    match code {
        Some(0) => Ok(ServiceObservation::Loaded(ServiceDescription::parse(text)?)),
        Some(113) => Ok(ServiceObservation::Absent),
        _ => Err(io::Error::other("launchctl service observation failed")),
    }
}
