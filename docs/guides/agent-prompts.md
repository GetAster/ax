<!-- status: [lab] -->
# Agent prompts

These prompts are for a Codex or Claude Code session. Paste one into the session and let the harness show you its plan before it acts. Replace the placeholder names and paths with your own.

<!-- src: docs/harness-integration.md (CLI attribution and structured output) -->

## 1. Audit your own sessions for SSH and wait-loop cost

Run this one before you install anything. The harness reads its own saved session records and reports what failed and what it cost. The audit is read-only, and the prompt tells the harness to remove private host names and paths from its report.

```markdown
Audit your own saved session transcripts from the last 30 days. This is read-only: do not run remote commands, edit files or install anything.

Find:
1. SSH commands that timed out, were retried, or left an unknown remote state.
2. `pgrep -f` or `pkill -f` wait loops, especially loops that match their own command line.
3. `rsync`, `scp` and `tar` transfers to a remote host.
4. Time spent in a later session reconstructing what a previous session left running.

For each distinct failure, report the command with private host names and paths removed, what went wrong, and the elapsed time it cost. Group repeated descriptions of the same incident; do not count a replay or a summary as a new failure. Finish with a one-paragraph estimate of how much of this work a submitted job with a durable ID and retained output would have removed.
```

We used the same audit to find the session excerpts on [What is ax](../index.md).

<!-- src: skills/ax/SKILL.md (inspect retained work before using SSH) -->

## 2. Find SSH hosts that are not runners

This prompt has the harness read your SSH configuration and compare it with the runners ax already knows. It deploys nothing until you approve the list.

Deployment uses your existing SSH configuration and host-key checks. A host that accepts the installation over SSH may still be unable to run jobs, so the prompt asks for the `exec_ready` result from each deployment.

```markdown
Read my SSH configuration (~/.ssh/config, or %USERPROFILE%\.ssh\config on Windows). List every concrete Host alias, excluding wildcard and negation entries. Compare that list with the runner names reported by `ax exec nodes --format json`. Do not deploy anything yet: show me the aliases that are reachable over SSH and have no saved ax runner, with the user and host each alias resolves to. After I confirm the list, run `ax deploy ssh <alias> --name <alias> --plan` for each approved alias, show me the plan, and deploy only the ones I approve. Report the exec_ready value from each deployment. Skip hosts that fail to resolve or authenticate; do not retry them automatically.
```

<!-- src: skills/ax/SKILL.md (deploy over SSH only when requested; check exec_ready); docs/guides/first-task.md (deploy and readiness); crates/ax/src/deploy/views.rs (exec_ready in the deployment report); crates/ax/src/deploy/bootstrap.rs -->

## 3. Resume a past session's job

This prompt finds a job in the local journal and recovers it without submitting the command again.

```markdown
Find a job that a previous session submitted from this project. Use `ax exec ls -a --format json` and match the job's local_cwd to this project's absolute path. Do not submit the original command again. If exactly one job matches, show its job ID, request ID, state, command and harness/session labels, then run `ax exec status <job_id>` and report the one-line status it prints. If the job has not finished, run `ax exec watch <job_id> --tail 50` to wait for it to end; otherwise run `ax exec output <job_id> --tail 50`. Both print the last 50 lines of output and a closing status line. If several match, list them with timestamps and ask which one. If none match, say so and stop.
```

This is one entry from our own job list:

```json
{
  "request_id": "b24f540e-7e85-4fc4-b060-4f507d55fe0d",
  "job_id": "e222c08a-3be8-499b-adfe-18737cabb544",
  "state": "succeeded",
  "executable": "/bin/echo",
  "argv": [
    "ax-docs-attribution"
  ],
  "harness": "claude",
  "session": null,
  "created_at_ms": 1793563374633
}
```

`created_at_ms` is the submission time in milliseconds since the epoch.

The journal lists the jobs that you submitted from this exact workspace. `-a` adds the jobs you submitted from your other workspaces. The runner keeps each job's status and output, so the next session reads the same job instead of starting another copy.

<!-- src: crates/ax/src/exec/jobs.rs (local_cwd, origin and list scope); docs/tasks-and-results.md (find work, recover output, retry); docs/harness-integration.md (origin labels and local history); crates/ax/src/exec/text.rs (status line and --tail) -->

## 4. Send, fetch and reply with messaging

These two prompts rely on the ax skill. ax installs the skill for Claude Code and Codex itself, and [Use ax from an agent](../harness-integration.md#agent-skill) says where it goes. The skill tells the agent which commands to run.

Paste the first prompt into each agent's own session to give it a mailbox. Use a name that is unique on that machine.

```markdown
Use the ax skill to register this session for ax messaging. Run `ax agent setup` yourself in this session, with the mailbox name <name> and this workspace's absolute path. Do not take over a mailbox that another session holds. Tell me the mailbox name and whether the session is attached.
```

Then ask one agent to write to another. For an agent on the same machine, leave the host out.

```markdown
Use the ax skill to send a message to <agent> on <host> with `ax send`: <what you want to ask>. Show me the recipient and the text before you send it. Keep the message ID, and tell me when the reply arrives and what it says.
```

The receiving agent is notified, fetches the message and replies without another prompt. [Agent messaging](messaging.md) shows the commands the agents run and explains what each status means.

<!-- src: skills/ax/SKILL.md and skills/ax/references/messaging.md (setup in the agent's own session, discovery, send, fetch on notice, reply); crates/ax/src/messaging_cli/handlers.rs (setup, send, fetch and reply); docs/guides/messaging.md (the commands and the status meanings) -->

## Next

Continue with [Agent messaging](messaging.md) for the commands behind the messaging prompts, with [Why ax exec](why-ax-exec.md) for the job model the other prompts use, or with [Your first remote job](first-task.md) to deploy a runner and recover a job.

<!-- src: docs/guides/messaging.md; docs/guides/first-task.md; docs/guides/why-ax-exec.md -->
