# ZeroDayRadar

A static, Spanish-language vulnerability and threat blog for LATAM. Built with Astro and Markdown, deployed to GitHub Pages with no paid hosting. Site content follows neutral LATAM Spanish and addresses readers as **ustedes**; code and documentation are in English.

**Production URL:** <https://g0xlden.github.io/zerodayradar/>

**Spanish operations guide:** [MAINTAINER_GUIDE.md](MAINTAINER_GUIDE.md) (Telegram approvals, watchlist editing, metrics, secrets, and troubleshooting).

## Local development

```sh
nvm install
nvm use
npm ci
npm run dev
```

Open <http://localhost:4321/zerodayradar/>. Node 24 LTS is selected by `.nvmrc`; the minimum supported version is 22.23.4. No secrets or backend services are required. There are no pre-commit hooks.

```sh
npm run lint       # ESLint + Prettier
npm run check      # Astro + TypeScript
npm test           # Contract, publication policy, glossary links, negative real builds
npm run build      # Publication policy + static production build
npm run preview    # Serve dist at /zerodayradar/
```

All scripts operate on the blog, not `pipeline/`. The production artifact is only `dist/`. Fonts are self-hosted. No client-side framework is shipped.

## Content contract with BOT

BOT owns the independent `pipeline/` directory. Its only public output consumed by this blog is **`src/content/posts/<slug>.md`**. Use flat, lowercase, hyphenated ASCII slugs; no subdirectories, MDX, sidecar files or `layout` field. The URL is `/zerodayradar/posts/<slug>/` for every format. BOT must not build URLs from format names or use the provisional Cloudflare domain.

All fields below are **required**. Unknown fields fail validation. The Astro `posts` collection and command-line publication check share one strict Zod schema in `src/lib/post-schema.mjs`.

```yaml
---
title: 'A short Spanish title'
date: '2025-01-14'
format: alerta
summary: 'A concise Spanish summary.'
cves: ['CVE-2024-55591']
vendors: ['Fortinet']
severity: critica
kev: true
sources:
  - name: 'NVD — CVE-2024-55591'
    url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-55591'
---

## Qué se sabe

Spanish editorial prose, with no raw indicators or inline external URLs.

## Qué hacer

Concrete defensive actions supported by the attributed sources.
```

| Field      | Accepted values                                                    |
| ---------- | ------------------------------------------------------------------ |
| `title`    | Nonempty text, up to 160 characters                                |
| `date`     | ISO calendar date or ISO timestamp with timezone; displayed in UTC |
| `format`   | `alerta`, `radar`, `analisis`                                      |
| `summary`  | Nonempty text, up to 360 characters                                |
| `cves`     | Array of `CVE-YYYY-NNNN…` identifiers; may be empty                |
| `vendors`  | Array of nonempty vendor names; may be empty                       |
| `severity` | `critica`, `alta`, `media`, `baja`                                 |
| `kev`      | YAML boolean, not a quoted string                                  |
| `sources`  | At least one `{name, url}`; HTTPS only, no embedded credentials    |

Each format has its own template. Every article includes severity, KEV status, vendor names, dated context, NVD CVE links, named source attribution and glossary links for CVE, CVSS, KEV and IOC. First occurrences of those terms and patch, exploit, RCE, bypass and SSL VPN in Markdown are linked to the glossary automatically.

For Radar and analysis posts, the top-level severity/KEV values summarize the post, not every CVE. Explain per-CVE differences in the body. `kev: false` means no KEV inclusion indicated by the post, not proof that exploitation is absent. There is intentionally no numeric CVSS field: include verified, attributed scores in the body without inventing schema fields.

The three seed posts are **clearly labeled historical editorial examples**, not fresh alerts or automated pipeline results. The Radar example contains two documented cases, not an invented weekly top 10 or fabricated feed statistics. Replace or supplement them only after editorial approval.

### Publication safety and editorial rules

`npm run build` fails on invalid frontmatter or prohibited post content. The same guard runs in Astro's build hook, so invoking `astro build` directly does not bypass it.

- IP addresses (IPv4/IPv6), domains, URLs and email addresses are blocked in visible metadata and body text. Only `sources[].url` may contain addresses; source names must be human-readable labels without raw addresses.
- Common defanged, percent-encoded and HTML-encoded indicators are checked too. Raw IOC hashes are also rejected. Never copy raw restricted-feed data into this repository or into an attribution URL.
- Raw HTML and embedded images are rejected. Markdown links may point only to local fragments such as `#qué-hacer`, matching the accents in the “Qué hacer” heading (percent-encoded fragments work too). Put external citations in `sources`, not inline links or link definitions. Automatic glossary/NVD links are generated by trusted templates.
- Use Spanish headings and prose, **ustedes**, a sober tone, full dates such as “14 de enero de 2025”, and CVSS decimals with a point. Finish every post with concrete “Qué hacer” guidance. Do not publish exploitation steps or unverified regional-impact claims.
- The guard enforces a conservative publication policy, not feed licensing or editorial truth. A person must verify every source, score, KEV status, version and recommendation. Paraphrase in Spanish; if quoting the official NVD description, retain the original English and attribute it.

BOT should run `npm ci && npm run build` before publishing. Editorial Markdown is exempt from Prettier: validation and rendering, not whitespace style, gate publication. An approved content commit on `main` triggers the same checks and a full redeploy. A failure preserves the previous live artifact. `pipeline/` is excluded from content loading, lint, formatting, TypeScript checks and the deployment artifact; pipeline-only changes do not trigger the blog workflow.

New official source hosts must also be approved in the pipeline's editorial allowlist, as documented in [its setup guide](pipeline/README.md). Its independent CI scan applies to all published Markdown. The sample articles use the configured FIRST, Fortinet PSIRT and Microsoft advisory hosts in addition to NVD and CISA.

## Pages deployment

1. In [repository Settings → Pages](https://github.com/g0xlden/zerodayradar/settings/pages), **Build and deployment → Source** is set to **GitHub Actions**.
2. Every push to `main` (outside `pipeline/**`) and every `workflow_dispatch` runs **Blog checks and GitHub Pages** (`.github/workflows/deploy.yml`): lint, Astro checks, tests, publication-policy validation, build, and deployment to the `github-pages` environment.
3. Live site: <https://g0xlden.github.io/zerodayradar/> (including `/alerta/`, `/radar/`, `/analisis/`, `/glosario/`, `/rss.xml`, `/sitemap-index.xml`, and `/og.png`).
4. To retry deployment without another commit, run **Blog checks and GitHub Pages** manually from the Actions tab on `main`.

PRs run checks but **never deploy**. Only the deploy job has `pages: write` and `id-token: write`; other jobs have `contents: read`. Actions are pinned to verified commit SHAs. No personal token is required.

BOT's Publish button dispatches `.github/workflows/deploy.yml` with `ref: main` after committing an approved Markdown post. The workflow supports `workflow_dispatch` with no inputs.

## Analytics and SEO

The owner supplied the public GoatCounter site code **`g0xlden`**. `src/config.ts` controls it; set `goatCounterCode` to an empty string to disable analytics. The script uses `https://gc.zgo.at/count.js` and sends cookie-less page views to the configured GoatCounter endpoint. No analytics credentials are stored in the repo.

The owner should set the site's website URL to <https://g0xlden.github.io/zerodayradar/> in [GoatCounter settings](https://g0xlden.goatcounter.com/settings) and verify the first production page views in the dashboard. Localhost visits are not counted by default. Production collection cannot be verified until the first deployment; dashboard access is not part of this repository.

SEO includes canonical URLs, per-post titles/descriptions and article dates, Open Graph and Twitter metadata with the approved Ojo facetado banner in `public/og.png`, sitemap at `/zerodayradar/sitemap-index.xml`, and RSS at `/zerodayradar/rss.xml`. `site` and `base` live in `astro.config.mjs`; update all base-aware helpers, the glossary plugin and `public/robots.txt` if the hosting URL changes. GitHub project Pages cannot serve this repository's robots file at the host's root.

## Scope boundaries

The repository root contains the Astro blog (`src/`, `scripts/`, `tests/`), while `pipeline/` contains the ThreatPulse-IOC → Telegram → blog/X automation, watchlist config, and publications CSV. CI runs blog checks (`deploy.yml`), pipeline tests + IOC scan + pipeline-to-blog contract checks + `gitleaks` (`ci.yml`).

## Pipeline and maintenance

- [MAINTAINER_GUIDE.md](MAINTAINER_GUIDE.md) — Spanish maintainer guide (Telegram approvals, watchlist/settings edits, metrics, secrets, troubleshooting).
- [pipeline/README.md](pipeline/README.md) — Pipeline setup and local check commands.
- [pipeline/APRENDIZAJE_Y_ARQUITECTURA.md](pipeline/APRENDIZAJE_Y_ARQUITECTURA.md) — Pipeline architecture notes in Spanish.
