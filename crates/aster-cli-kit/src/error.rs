//! Render a structured diagnostic on the CLI.

use std::io::Write;

pub use aster_diagnostics::{Error, ErrorKind, Result};

use crate::out::{ERROR, HINT, Styler};

/// Write the error to stderr in the human or JSON form.
pub fn report(error: &Error, json: bool, style: Styler) {
    let mut err = std::io::stderr().lock();
    if json {
        let _ = writeln!(err, "{}", error.to_json());
        return;
    }
    // A user's own cancellation is reported, not treated as a fault.
    if error.kind() == ErrorKind::Cancelled {
        let _ = writeln!(err, "{}", error.message());
        return;
    }
    let _ = writeln!(err, "{} {}", style.paint(ERROR, "error:"), error.message());
    for cause in error.causes() {
        let _ = writeln!(err, "  caused by: {cause}");
    }
    if let Some(hint) = error.hint() {
        let _ = writeln!(err, "  {} {hint}", style.paint(HINT, "hint:"));
    }
}
