//! Global options and the per-invocation context every command receives.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::PathBuf;

use clap::{Args, ValueEnum};

use crate::error::{Error, Result};
use crate::out::Styler;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
/// When the command renders ANSI styling.
pub enum ColorChoice {
    /// Use each stream’s terminal status and the colour environment overrides.
    Auto,
    /// Emit styling even when a stream is redirected.
    Always,
    /// Disable styling on all streams.
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
/// Output layout selected by the operator.
pub enum OutputFormat {
    /// Encode the original value as JSON.
    Json,
    /// Write comma-separated records with headers and quoted fields.
    Csv,
    /// Write tab-separated records with headers and quoted fields.
    Tsv,
    /// Explicit human-readable layout, even when output is redirected
    Pretty,
}

/// Options accepted by every command; flatten into the top-level parser.
#[derive(Debug, Clone, Args)]
pub struct GlobalArgs {
    /// ax state directory [default: ~/.ax]
    #[arg(long, global = true, env = "AX_HOME", value_name = "DIR")]
    pub home: Option<PathBuf>,

    /// Profile to act as, instead of the active one
    #[arg(long, global = true, env = "AX_PROFILE", value_name = "NAME")]
    pub profile: Option<String>,

    /// Write machine-readable JSON to stdout
    #[arg(long, global = true, conflicts_with = "format")]
    pub json: bool,

    /// Structured output format (CSV/TSV include a header row)
    #[arg(long, global = true, value_enum, value_name = "FORMAT")]
    pub format: Option<OutputFormat>,

    /// When to use colour
    #[arg(long, global = true, value_enum, value_name = "WHEN", default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,
}

#[derive(Debug, Clone)]
/// Resolved state location, profile and output settings for one invocation.
pub struct Ctx {
    /// Directory holding this invocation’s local state and profiles.
    pub home: PathBuf,
    /// `--profile` / `AX_PROFILE`; resolve with
    /// `aster_config::Config::selected_profile_name`.
    pub profile: Option<String>,
    /// Whether JSON was explicitly selected by either JSON option.
    pub json: bool,
    /// Selected structured format. Human-readable output uses `None`.
    pub format: Option<OutputFormat>,
    pub(crate) stdin_tty: bool,
    pub(crate) stdout_tty: bool,
    pub(crate) stderr_tty: bool,
    color: ColorChoice,
}

impl Ctx {
    /// Resolve the state directory and detect which standard streams are terminals.
    pub fn new(args: &GlobalArgs) -> Result<Self> {
        let home = match &args.home {
            Some(h) => h.clone(),
            None => aster_config::default_home().ok_or_else(|| {
                Error::usage("cannot determine the home directory")
                    .with_hint("pass --home or set AX_HOME")
            })?,
        };
        Ok(Self {
            home,
            profile: args.profile.clone(),
            json: args.json || args.format == Some(OutputFormat::Json),
            format: args
                .format
                .filter(|format| *format != OutputFormat::Pretty)
                .or(args.json.then_some(OutputFormat::Json)),
            stdin_tty: std::io::stdin().is_terminal(),
            stdout_tty: std::io::stdout().is_terminal(),
            stderr_tty: std::io::stderr().is_terminal(),
            color: args.color,
        })
    }

    /// Context for MCP tool calls: JSON, no terminal, no colour.
    pub fn for_tools(&self) -> Self {
        Self {
            home: self.home.clone(),
            profile: self.profile.clone(),
            json: true,
            format: Some(OutputFormat::Json),
            stdin_tty: false,
            stdout_tty: false,
            stderr_tty: false,
            color: ColorChoice::Never,
        }
    }

    /// Styling for stdout.
    pub fn out(&self) -> Styler {
        Styler::new(self.colour(self.stdout_tty))
    }

    /// Styling for stderr (errors, prompts, progress).
    pub fn err(&self) -> Styler {
        Styler::new(self.colour(self.stderr_tty))
    }

    /// Whether a y/N question can be asked: never with `--json` or without a
    /// terminal on stdin and stderr.
    pub fn can_prompt(&self) -> bool {
        !self.structured() && self.stdin_tty && self.stderr_tty
    }

    /// Whether a full-screen live view may take over the terminal.
    pub fn can_draw_live(&self) -> bool {
        !self.structured() && self.stdout_tty && self.stdin_tty
    }

    /// Whether command results are encoded as JSON or delimited records.
    pub fn structured(&self) -> bool {
        self.format.is_some()
    }

    fn colour(&self, tty: bool) -> bool {
        let set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
        match self.color {
            ColorChoice::Always => true,
            ColorChoice::Never => false,
            ColorChoice::Auto if set("NO_COLOR") => false,
            ColorChoice::Auto if std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0") => {
                true
            }
            ColorChoice::Auto => tty,
        }
    }
}

/// Whether `--json` appears before any `--`, for reporting argument errors
/// before parsing has succeeded.
pub fn json_requested(args: &[OsString]) -> bool {
    let args: Vec<_> = args.iter().skip(1).take_while(|a| *a != "--").collect();
    args.iter().any(|a| *a == "--json" || *a == "--format=json")
        || args
            .windows(2)
            .any(|pair| pair[0] == "--format" && pair[1] == "json")
}
