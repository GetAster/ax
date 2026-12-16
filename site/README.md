# ax product site and documentation

The `aster-ax` Cloudflare worker serves https://ax.getaster.now/.

The approved landing-page source is `site/src/pages/mockup/ax.astro` in the
`getaster.now` checkout. After building that site, run its exporter:

```sh
rtk npm run build
rtk proxy node scripts/export-ax-landing.mjs /path/to/aster-agentxchange
```

The exporter creates `scripts/landing-page/` in this repository: the standalone
HTML, stylesheet, interactions and credited photo. These are versioned production
inputs; the normal documentation build does not require the marketing checkout.
Do not edit the exported files directly. Font assets and their licences come
from the existing shared documentation package.

From the AgentXchange checkout:

```sh
rtk proxy bun run docs:build
rtk proxy bun site/scripts/prepare-cloudflare.mjs
```

Then from `site/`, publish using the existing Cloudflare login:

```sh
rtk proxy cf deploy --prebuilt
```

Check `/`, `/docs/`, the landing CSS/JS and photo, and `/deployment.json`.

The preparer adds link-preview tags (Open Graph and Twitter cards) to every page and publishes `site/social-card.png` as the preview image. Its source is `site/social-card.html`: copy that file into a built `dist/docs`, open it at 1200 by 630 and capture the page to regenerate the image.
The deployment receipt contains content checksums. The product landing page
has its own layout; documentation pages retain the shared documentation shell.

## Analytics

The Cloudflare preparer adds the shared Aster Umami tracker to every HTML page, including the landing page, documentation and 404. Configuration and the publishing helper are vendored in `analytics/` from getaster.now. Update them with that repository’s `analytics/sync.mjs`; keep the existing shared website ID and production hostname list. The preparer updates published HTML hashes without changing the underlying documentation build.
