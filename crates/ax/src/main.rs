//! The `ax` binary is a thin shim over the library entry point `ax::main`:
//! parsing, telemetry selection and command dispatch live in the library with
//! the command tree they drive.

fn main() -> std::process::ExitCode {
    ax::main()
}
