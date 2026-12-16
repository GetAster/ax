import { renderMarkdown } from "@getaster/docs";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

export async function landingContent(root: string): Promise<string> {
  const paragraphs = readFileSync(resolve(root, "README.md"), "utf8").split(/\n\s*\n/);
  const quoteIndex = paragraphs.findIndex(paragraph => paragraph.startsWith("> "));
  const attribution = paragraphs[quoteIndex + 1];
  if (quoteIndex < 0 || !attribution?.startsWith("— ")) {
    throw new Error("The landing page needs the approved README quote and attribution");
  }
  const quote = await renderMarkdown(`${paragraphs[quoteIndex]}\n\n${attribution}`);
  const start = await renderMarkdown("```sh\nax exec run --node buildbox --cwd /srv/project \\\n  --format json -- bash scripts/check.sh\n```");
  const recover = await renderMarkdown("```sh\nax exec ls --refresh\nax exec status \"$job_id\"\nax exec watch \"$job_id\"\n```");
  const execPillar = await renderMarkdown("```sh\nax exec run --node buildbox -- /bin/hostname\nax exec ls --refresh\nax exec watch \"$job_id\"\n```");
  const msgPillar = await renderMarkdown("```sh\nax agent setup --name assistant --workspace \"$PWD\"\nax send buildbox/assistant \"Hello\"\nax messages fetch \"$message_id\" --workspace \"$PWD\" --agent assistant\n```");

  return `<section class="landing-intro" aria-labelledby="landing-title">
    <p class="eyebrow">ax</p>
    <h1 id="landing-title">Remote commands you can return to</h1>
    <p class="lead">Start a build or test on another machine. Close your client, return in another agent session, and recover the same job's status and output. Send signed messages between agents on your machines and follow each one to acceptance and pickup.</p>
    <p>Run ordinary commands on a Linux or WSL runner from your existing agent harness. Each command gets a job ID, retained stdout and stderr, and a recorded outcome.</p>
    <div class="doc-actions">
      <a class="doc-action primary" href="docs/guides/first-task.html">Run your first job →</a>
      <a class="doc-action" href="docs/">Documentation overview</a>
      <a class="doc-action" href="docs/harness-integration.html">Use it from your agent</a>
    </div>
  </section>

  <section class="landing-pillars" aria-labelledby="what-ax-does">
    <h2 id="what-ax-does" class="sr-only">What ax does</h2>
    <a class="landing-pillar" href="docs/tasks-and-results.html">
      <span class="pillar-index">Aster Exec</span>
      <strong>Leave a job and return to it</strong>
      <span>Submit an ordinary command and get a job ID back. The runner supervises the process and keeps its status and output while your client is gone.</span>
      ${execPillar.html}
    </a>
    <a class="landing-pillar" href="docs/guides/messaging.html">
      <span class="pillar-index">AgentXchange messaging</span>
      <strong>Send messages that reach the agent</strong>
      <span>Signed messages move between agents on your machines, with host acceptance and agent pickup recorded separately.</span>
      ${msgPillar.html}
    </a>
  </section>

  <section aria-labelledby="outcomes">
    <h2 id="outcomes">Keep control when a session ends</h2>
    <div class="doc-cards">
      <a class="doc-card" href="docs/tasks-and-results.html#recover-output"><span class="card-index">Recovery</span><strong>Return to the same job</strong><span>Read status and retained output after a tool timeout or client disconnect. Resume at an output cursor.</span></a>
      <a class="doc-card" href="docs/tasks-and-results.html#stop-the-intended-job"><span class="card-index">Cancellation</span><strong>Stop the intended work</strong><span>Cancel a job by ID and confirm its final state. Keep other sessions’ jobs out of the cleanup.</span></a>
      <a class="doc-card" href="docs/native-cli.html#send-stdin"><span class="card-index">Command input</span><strong>Deliver arguments and scripts intact</strong><span>Send executable arguments directly. Use bounded stdin for a script instead of nesting another remote shell.</span></a>
      <a class="doc-card" href="docs/harness-integration.html"><span class="card-index">Agent sessions</span><strong>Leave a record the next session can use</strong><span>Find jobs by local project, with request IDs and harness/session labels when supplied. Read structured results through the CLI or MCP.</span></a>
    </div>
  </section>

  <section class="landing-evidence" aria-labelledby="agent-experience">
    <h2 id="agent-experience">From real agent sessions</h2>
    ${quote.html}
    <p>This is one of the repeated wait-loop and cleanup failures that led to ax. <a href="docs/guides/why-agentxchange.html">Read more excerpts from Codex and Claude Code →</a></p>
  </section>

  <section aria-labelledby="job-workflow">
    <h2 id="job-workflow">Start a job and recover its output</h2>
    <p>With a <a href="docs/guides/first-task.html">configured runner</a> and a project already on that machine, submit your ordinary build or test command.</p>
    <div class="landing-steps">
      <section><h3>Submit once</h3><p>The receipt identifies the request, runner, target and job. The runner continues after the client stops waiting.</p>${start.html}</section>
      <section><h3>Return later</h3><p>Find the job from the same local project. Set <code>job_id</code> from its receipt or job list, then inspect or watch that execution.</p>${recover.html}</section>
    </div>
    <div class="doc-actions"><a class="doc-action primary" href="docs/guides/first-task.html">Follow the complete walkthrough →</a><a class="doc-action" href="docs/guides/identity-and-access.html">Understand access and accounts</a></div>
  </section>

  <footer class="article-footer"><a href="docs/">Browse the documentation</a></footer>`;
}
