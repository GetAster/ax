import { buildDocsSite, renderNavigation, searchText, type DocsSiteConfig } from "@getaster/docs";
import { dirname, relative, resolve } from "node:path";
import { chmodSync, cpSync, readFileSync, writeFileSync } from "node:fs";


export const docsConfig: DocsSiteConfig = {
  root: resolve(import.meta.dir, ".."),
  outdir: "dist/docs",
  siteName: "ax",
  description: "Run remote commands as jobs you can recover, copy project files to a runner and send messages between agents.",
  wordmark: "aster.",
  section: "ax / Docs",
  home: "index.html",
  navigation: [
    { label: "Start", links: [
      { href: "docs/guides/install.html", label: "Install ax" },
      { href: "docs/guides/first-task.html", label: "Your first remote job" },
      { href: "docs/guides/agent-prompts.html", label: "Prompts for your harness" },
      { href: "docs/harness-integration.html", label: "Use ax from an agent" },
    ] },
    { label: "Work with jobs", links: [
      { href: "docs/guides/why-ax-exec.html", label: "Why ax exec" },
      { href: "docs/tasks-and-results.html", label: "Jobs and results" },
      { href: "docs/workspaces.html", label: "Send files to a runner" },
      { href: "docs/guides/devices-and-sync.html", label: "Where jobs run" },
    ] },
    { label: "Messaging", links: [
      { href: "docs/guides/messaging.html", label: "Agent messaging" },
      { href: "docs/guides/messaging-in-practice.html", label: "Messaging in practice" },
      { href: "docs/guides/messaging-mailboxes.html", label: "Mailboxes and sessions" },
      { href: "docs/guides/messaging-status.html", label: "Follow and cancel a message" },
      { href: "docs/guides/messaging-permissions.html", label: "Harness permissions" },
      { href: "docs/guides/messaging-opencode.html", label: "opencode sessions" },
      { href: "docs/guides/messaging-launch.html", label: "Let mail start a session" },
    ] },
    { label: "Operate", links: [
      { href: "docs/guides/identity-and-access.html", label: "Access and accounts" },
      { href: "docs/security.html", label: "Security model" },
      { href: "docs/guides/hosting.html", label: "Run ax as a service" },
    ] },
    { label: "Deploy runners", links: [
      { href: "docs/ssh-deployment.html", label: "Install ax over SSH" },
      { href: "docs/deploy-linux.html", label: "Linux runners" },
      { href: "docs/deploy-macos.html", label: "macOS runners" },
      { href: "docs/deploy-windows.html", label: "Windows runners" },
      { href: "docs/windows-host.html", label: "Windows host reference" },
    ] },
    { label: "Reference", links: [
      { href: "docs/native-cli.html", label: "CLI reference" },
      { href: "docs/runner-invites.html", label: "Runner invites" },
      { href: "docs/release-notes.html", label: "Release notes" },
      { href: "docs/troubleshooting.html", label: "Troubleshooting" },
      { href: "docs/support.html", label: "Report a problem" },
    ] },
  ],
  pages: [
    { source: "README.md", output: "index.html" },
    { source: "NOTICE.md", output: "NOTICE.html" },
    { source: "docs/README.md", output: "docs/overview.html" },
    { source: "docs/index.md", output: "docs/index.html" },
    { source: "docs/guides/install.md", output: "docs/guides/install.html" },
    { source: "docs/guides/first-task.md", output: "docs/guides/first-task.html" },
    { source: "docs/guides/agent-prompts.md", output: "docs/guides/agent-prompts.html" },
    { source: "docs/guides/messaging.md", output: "docs/guides/messaging.html" },
    { source: "docs/guides/messaging-in-practice.md", output: "docs/guides/messaging-in-practice.html" },
    { source: "docs/guides/messaging-mailboxes.md", output: "docs/guides/messaging-mailboxes.html" },
    { source: "docs/guides/messaging-status.md", output: "docs/guides/messaging-status.html" },
    { source: "docs/guides/messaging-permissions.md", output: "docs/guides/messaging-permissions.html" },
    { source: "docs/guides/messaging-opencode.md", output: "docs/guides/messaging-opencode.html" },
    { source: "docs/guides/messaging-launch.md", output: "docs/guides/messaging-launch.html" },
    { source: "docs/guides/why-ax-exec.md", output: "docs/guides/why-ax-exec.html" },
    { source: "docs/guides/why-agentxchange.md", output: "docs/guides/why-agentxchange.html" },
    { source: "docs/guides/devices-and-sync.md", output: "docs/guides/devices-and-sync.html" },
    { source: "docs/guides/identity-and-access.md", output: "docs/guides/identity-and-access.html" },
    { source: "docs/security.md", output: "docs/security.html" },
    { source: "docs/guides/hosting.md", output: "docs/guides/hosting.html" },
    { source: "docs/harness-integration.md", output: "docs/harness-integration.html" },
    { source: "docs/tasks-and-results.md", output: "docs/tasks-and-results.html" },
    { source: "docs/workspaces.md", output: "docs/workspaces.html" },
    { source: "docs/native-cli.md", output: "docs/native-cli.html" },
    { source: "docs/ssh-deployment.md", output: "docs/ssh-deployment.html" },
    { source: "docs/deploy-linux.md", output: "docs/deploy-linux.html" },
    { source: "docs/deploy-macos.md", output: "docs/deploy-macos.html" },
    { source: "docs/deploy-windows.md", output: "docs/deploy-windows.html" },
    { source: "docs/windows-host.md", output: "docs/windows-host.html" },
    { source: "docs/update.md", output: "docs/update.html" },
    { source: "docs/runner-invites.md", output: "docs/runner-invites.html" },
    { source: "docs/release-notes.md", output: "docs/release-notes.html" },
    { source: "docs/troubleshooting.md", output: "docs/troubleshooting.html" },
    { source: "docs/support.md", output: "docs/support.html" },
    { source: "skills/ax/SKILL.md", output: "skills/ax/SKILL.html" },
    { source: "skills/ax/references/cli.md", output: "skills/ax/references/cli.html" },
    { source: "skills/ax/references/messaging.md", output: "skills/ax/references/messaging.html" },
  ],
  assets: [],
};

const promptStyles = "docs-assets/prompts.css";

// A `markdown` fence holds a prompt, which the page shows as wrapped prose. The
// shared builder leaves that language unhighlighted, so inline code spans are
// marked here. The backticks stay in the text: the copy button copies the
// block's text content, which must remain the prompt exactly as written.
function markPromptCode(html: string): string {
  return html.replace(/(<pre><code class="language-markdown">)([\s\S]*?)(<\/code><\/pre>)/g,
    (_block, open: string, body: string, close: string) =>
      open + body.replace(/`[^`\n]+`/g, span => `<span class="prompt-code">${span}</span>`) + close);
}

export async function buildDocumentation(outdir = docsConfig.outdir): Promise<void> {
  const landing = readFileSync(resolve(docsConfig.root, "scripts/landing-page/index.html"), "utf8");
  await buildDocsSite({ ...docsConfig, outdir });
  cpSync(resolve(docsConfig.root, "scripts/docs-prompts.css"), resolve(docsConfig.root, outdir, promptStyles));
  cpSync(resolve(docsConfig.root, "scripts/landing-page"), resolve(docsConfig.root, outdir), { recursive: true });
  // The landing page's prompt sends a coding agent to /llms.txt, which is
  // written for that agent and published as plain text.
  cpSync(resolve(docsConfig.root, "docs/llms.txt"), resolve(docsConfig.root, outdir, "llms.txt"));
  // The exported landing page addresses its assets and the docs area by
  // site-root paths. Relativize those so the built site also works under a
  // URL prefix (e.g. a local /ax alias), matching how the shared docs shell
  // links its assets; at the origin root both spellings resolve to the same
  // URLs. External links (https://), protocol-relative URLs (//) and in-page
  // anchors keep their leading characters.
  for (const file of ["index.html", "landing.css"] as const) {
    const path = resolve(docsConfig.root, outdir, file);
    const prefixed = readFileSync(path, "utf8")
      .replace(/(href|src)="\/(?=[^/"])/g, '$1="')
      .replace(/url\(\/(?=[^/)])/g, "url(");
    writeFileSync(path, prefixed);
  }
  for (const page of docsConfig.pages) {
    if (page.output === docsConfig.home) continue;
    const href = (target: string) => relative(dirname(page.output), target).replaceAll("\\", "/");
    const groups = docsConfig.navigation.map(group => ({ ...group,
      links: group.links.map(link => ({ ...link, href: href(link.href) })),
    }));
    const overview = href("docs/index.html").replace(/index\.html$/, "") || "./";
    const navigation = renderNavigation(groups, { href: overview, label: "Documentation overview" });
    const rewriter = new HTMLRewriter().on("#nav", {
      element(element) { element.setInnerContent(navigation, { html: true }); },
    }).on("head", {
      element(element) { element.append(`<link rel="stylesheet" href="${href(promptStyles)}">`, { html: true }); },
    });
    const path = resolve(docsConfig.root, outdir, page.output);
    writeFileSync(path, markPromptCode(await rewriter.transform(new Response(readFileSync(path))).text()));
  }
  for (const page of docsConfig.pages) {
    if (!/```diagram\s*\n/.test(readFileSync(resolve(docsConfig.root, page.source), "utf8"))) continue;
    const html = readFileSync(resolve(docsConfig.root, outdir, page.output), "utf8");
    if (!html.includes("docs-diagram")) {
      throw new Error(`The vendored docs package did not render diagram fences on ${page.output}; refresh node_modules/@getaster/docs from vendor/getaster-docs-0.1.0.tgz`);
    }
  }
  const searchPath = resolve(docsConfig.root, outdir, "search.json");
  const index = JSON.parse(readFileSync(searchPath, "utf8"));
  const home = index.find((item: { href: string }) => item.href === docsConfig.home);
  home.description = searchText(landing);
  // The shared builder renders diagram figures but leaves their descriptions out
  // of the search feed; merge them in per the package's searchable-text contract.
  for (const page of docsConfig.pages) {
    let markdown: string;
    try { markdown = readFileSync(resolve(docsConfig.root, page.source), "utf8"); } catch { continue; }
    const descriptions: string[] = [];
    for (const match of markdown.matchAll(/```diagram\s*\n([\s\S]*?)```/g)) {
      const spec = JSON.parse(match[1]!) as { description?: unknown };
      if (spec && typeof spec.description === "string" && spec.description.trim()) {
        descriptions.push(spec.description.trim());
      }
    }
    if (descriptions.length > 0) {
      const item = index.find((entry: { href: string }) => entry.href === page.output);
      if (item) item.description = `${item.description} ${descriptions.join(" ")}`.trim();
    }
  }
  writeFileSync(searchPath, JSON.stringify(index));
  // The static server reads the completed site under a different OS account.
  chmodSync(resolve(docsConfig.root, outdir), 0o755);
}

if (import.meta.main) {
  await buildDocumentation();
  console.log(`Built ${docsConfig.pages.length} pages with @getaster/docs into ${docsConfig.outdir}`);
}
