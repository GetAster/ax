//! Platform-independent batch-argument policy for the Windows supervisor.
//!
//! A `.cmd`/`.bat` target runs through `cmd.exe`. Its command processor
//! expands `%NAME%` even inside a quoted token, so quoting cannot protect
//! against percent expansion: arguments for a batch target are refused when
//! they carry a percent. A carriage return or line feed would break the
//! generated batch line structure, so those are refused too. `!` expansion
//! requires delayed expansion, which the generated batch never enables, and
//! the supervisor's cmd invocation passes `/V:OFF` explicitly, so even a
//! machine- or user-wide `DelayedExpansion` default in the Command Processor
//! registry keys cannot make `!` expand; `!` stays literal. The separator,
//! redirection and escape characters (`& | < > ^`) are literal inside the
//! quotes the supervisor adds around every argument, so they are allowed; a
//! caller that needs percent expansion must submit the command through a
//! different interpreter. Parentheses stay allowed (literal inside quotes,
//! and present in ordinary Windows paths such as `Program Files (x86)`), as
//! does `"`, which the caller's quoting convention doubles.

/// The first character `argument` may not contain when it is passed to a
/// batch target, or `None` when the argument is acceptable.
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn refused_batch_argument_metacharacter(argument: &str) -> Option<char> {
    argument
        .chars()
        .find(|character| matches!(character, '%' | '\r' | '\n'))
}

/// The fixed `cmd.exe` switch list the supervisor passes to launch a batch
/// target, ending at `/C`: everything cmd parses after `/C` is the command
/// string, so every switch must precede the operand position. `/D` disables
/// AutoRun commands. `/V:OFF` disables delayed expansion so a registry
/// `DelayedExpansion` default cannot expand `!NAME!` inside the quoted batch
/// arguments. `/S` stays immediately before `/C` as the documented `/s /c`
/// pair that strips the first and last quotes around the command string,
/// unchanged from the previous invocation.
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn cmd_batch_invocation_prefix() -> &'static [&'static str] {
    &["/D", "/V:OFF", "/S", "/C"]
}
