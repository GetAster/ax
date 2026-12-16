<!-- status: [lab] -->
# Report a problem

Report a problem with ax in the [ax issue tracker](https://github.com/GetAster/ax/issues/new/choose) on GitHub.

Before you report, search [Troubleshooting](troubleshooting.md) for the message or symptom you see.

## What to include

A report is easier to act on when it includes:

- the output of `ax --version`
- the operating system of the machine where you ran the command, and of the runner if one was involved
- the harness you used (Claude Code, Codex or opencode), or "terminal" if you typed the command yourself
- the command you ran and what it printed

For a job, add the output of `ax exec status JOB_ID --json`. This prints the full status record, which adds the target, the execution account, the accept, start and finish times, the output cursor and the runner's guarantees to what the one-line status shows. For a message, add the output of `ax messages status MESSAGE_ID`.

Remove host names, addresses, keys and tokens from anything you paste.

<!-- src: https://github.com/GetAster/ax (issue templates ask for the same fields); crates/ax/src/exec/jobs.rs (job status); crates/aster-exec-contract/src/lib.rs (JobStatusV1 fields); crates/ax/src/messaging_cli/handlers.rs (messages status) -->

## Ask a question

Use [Discussions](https://github.com/GetAster/ax/discussions) for questions about installing or using ax.

## Report a security problem

Send a private report through [Report a vulnerability](https://github.com/GetAster/ax/security/advisories/new) on GitHub, or write to security@getaster.now. Do not open a public issue for a security problem.

## Next

- [Security model](security.md) describes what ax protects and where its limits are.
- [Release notes](release-notes.md) list what changed in each release.
