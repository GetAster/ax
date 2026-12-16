import { instrumentDirectory } from '../analytics/publish.mjs';
// Prepare the built docs (dist/docs) as a Cloudflare Build Output Specification
// for the aster-ax worker at https://ax.getaster.now. Mirrors aster-webdata's
// site/scripts/prepare-cloudflare.mjs: verify the build, copy assets, declare
// directory indexes and write the deployment receipt.
import { cp, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import config from "../cloudflare.config.ts";

const siteOrigin = "https://ax.getaster.now";
const root = resolve(dirname(fileURLToPath(import.meta.url)), ".."); // site/
const source = resolve(root, "../dist/docs");
const output = resolve(root, ".cloudflare/output/v0");

const required = [
  "index.html",
  "landing.css",
  "search.json",
  "docs/index.html",
  "docs/native-cli.html",
  "docs-assets/docs.css",
  "skills/ax/SKILL.html",
];
for (const name of required) {
  const bytes = await readFile(resolve(source, name)).catch(() => {
    throw new Error(`Missing built output: ${name}`);
  });
  if (bytes.length === 0) throw new Error(`Empty built output: ${name}`);
}

async function files(directory) {
  const entries = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = resolve(directory, entry.name);
    if (entry.isDirectory()) entries.push(...(await files(path)));
    else if (entry.isFile()) entries.push(path);
    else throw new Error(`Unsupported site entry: ${path}`);
  }
  return entries;
}

const receipt = { site: siteOrigin, generated_at: new Date().toISOString(), files: {} };
for (const path of await files(source)) {
  const key = relative(source, path);
  receipt.files[key] = createHash("sha256").update(await readFile(path)).digest("hex");
}

const indexFiles = Object.keys(receipt.files).filter(path => path === "index.html" || path.endsWith("/index.html"));
const routes = indexFiles.sort().flatMap(path => {
  const directory = `/${path.slice(0, -"index.html".length)}`;
  return [...(directory === "/" ? [] : [`${directory.slice(0, -1)} ${directory} 308`]), `${directory} /${path} 200`];
});

const htmlPages = Object.keys(receipt.files).filter(path => path.endsWith(".html") && path !== "404.html");
const sitemap = `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${htmlPages.map(p => `<url><loc>${siteOrigin}/${p}</loc></url>`).join("")}</urlset>`;

await rm(output, { recursive: true, force: true });
await mkdir(resolve(output, "workers/default"), { recursive: true });
await cp(source, resolve(output, "workers/default/assets"), { recursive: true });
await writeFile(resolve(output, "workers/default/assets/_redirects"), routes.join("\n") + "\n");

// Link previews (Open Graph and Twitter cards). They need absolute URLs, so
// they are added here, where the public origin is known. A documentation
// page describes itself with its opening paragraph; the landing page keeps
// its own description.
const socialCard = "social-card.png";
await cp(resolve(root, socialCard), resolve(output, "workers/default/assets", socialCard));
receipt.files[socialCard] = createHash("sha256").update(await readFile(resolve(root, socialCard))).digest("hex");
const attribute = text => text.replace(/&(?!(?:amp|lt|gt|quot|#\d+|#x[0-9a-f]+);)/gi, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
function socialTags(html, path) {
  const title = html.match(/<title>([\s\S]*?)<\/title>/i)?.[1]?.trim();
  if (!title || !/<\/head\s*>/i.test(html)) throw new Error(`No title or head for link previews: ${path}`);
  const opening = html.match(/<main\b[^>]*>[\s\S]*?<p>([\s\S]*?)<\/p>/i)?.[1]?.replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim();
  const summary = html.match(/<meta name="description" content="([^"]*)"/i)?.[1];
  let description = opening || summary || title;
  if (description.length > 220) description = description.slice(0, 217).replace(/\s+\S*$/, "") + "…";
  const url = `${siteOrigin}/${path === "index.html" ? "" : path.endsWith("/index.html") ? path.slice(0, -"index.html".length) : path}`;
  const image = `${siteOrigin}/${socialCard}`;
  const tags = [
    ["property", "og:type", "website"], ["property", "og:site_name", "ax"],
    ["property", "og:title", title], ["property", "og:description", description],
    ["property", "og:url", url], ["property", "og:image", image],
    ["property", "og:image:width", "1200"], ["property", "og:image:height", "630"],
    ["property", "og:image:alt", "ax: remote commands you can return to, and messages between your coding agents"],
    ["name", "twitter:card", "summary_large_image"], ["name", "twitter:title", title],
    ["name", "twitter:description", description], ["name", "twitter:image", image],
  ].map(([kind, name, content]) => `<meta ${kind}="${name}" content="${attribute(content)}">`).join("");
  return html.replace(/<\/head\s*>/i, tags + "</head>");
}
for (const path of htmlPages) {
  const file = resolve(output, "workers/default/assets", path);
  await writeFile(file, socialTags(await readFile(file, "utf8"), path));
}
await writeFile(
  resolve(output, "workers/default/assets/404.html"),
  `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Page not found · ax</title><h1>Page not found</h1><p><a href="/">Open the ax documentation</a>.</p></html>\n`,
);
await writeFile(resolve(output, "workers/default/assets/robots.txt"), `User-agent: *\nAllow: /\nSitemap: ${siteOrigin}/sitemap.xml\n`);
await writeFile(resolve(output, "workers/default/assets/sitemap.xml"), sitemap);
receipt.files["404.html"] = createHash("sha256").update(await readFile(resolve(output, "workers/default/assets/404.html"))).digest("hex");
receipt.files["robots.txt"] = createHash("sha256").update(await readFile(resolve(output, "workers/default/assets/robots.txt"))).digest("hex");
receipt.files["sitemap.xml"] = createHash("sha256").update(await readFile(resolve(output, "workers/default/assets/sitemap.xml"))).digest("hex");
await writeFile(resolve(output, "workers/default/assets/deployment.json"), JSON.stringify(receipt, null, 2) + "\n");
await instrumentDirectory(resolve(output, "workers/default/assets"));
await writeFile(resolve(output, "config.json"), JSON.stringify({ buildContext: { isPreview: false } }));
await writeFile(resolve(output, "workers/default/worker.config.json"), JSON.stringify(config.worker));
console.log(`Prepared ${Object.keys(receipt.files).length} assets for ${config.worker.name}; checksums verified.`);
