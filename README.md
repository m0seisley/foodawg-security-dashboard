# Foodawg Security Dashboard

Public, static CVE and DevOps monitoring dashboard. The standalone preview carries the historical editorial data from 28 December 2026 and the NVD observation from 30 December 2026. A successful scheduled collection replaces the relevant observations. No private Defender data is included.

## Local preview
Requires Python 3.11+ (3.12 used by pipelines); no third-party packages.
```bash
python -m unittest discover -s tests -v
python scripts/build.py
python -m http.server 8000 --directory dist
```
Open http://localhost:8000. To fetch the public sources before building, run `python scripts/refresh.py`. Network access is required and the NVD API is rate-limited. Never put keys in HTML, JSON, or repository files.

## GitHub Pages — recommended
1. Create a repository (for example `foodawg-security-dashboard`) with default branch `main`. Extract this archive and upload or commit the **contents** of the folder, including hidden `.github` files.
2. Settings → Pages → Build and deployment → Source: **GitHub Actions**. Confirm that your repository/organisation permits Actions, Pages and the deployment environment.
3. Optional: Settings → Secrets and variables → Actions → New repository secret: `NVD_API_KEY` (obtain your own key from https://nvd.nist.gov/developers/request-an-api-key). The anonymous API works with slower limits. Do not expose the key in client-side code.
4. Actions → **Refresh public dashboard and deploy Pages** → Run workflow → main. After success, open the deployment URL; the default project URL is `https://<owner>.github.io/<repository>/`. The current page is replaced in place, not given a new URL each day.
5. The workflow schedules 10:15 Europe/London daily and 08:15 Europe/London Mondays, with an additional run on main changes and manual dispatch. Scheduled executions may be delayed or disabled by GitHub activity/policy. The Monday cycle refreshes machine-readable public releases, not a generated editorial briefing. 
6. The archive job creates a separate data-only branch `dashboard-history`, with narrowly scoped contents:write permission. Do not configure this branch to require manual pull requests unless you adapt the archive job. Protect main normally. The Pages deployment uses the built-in job token and Pages OIDC permissions; no PAT is needed.
7. For a Foodawg subdomain, set the Pages custom domain (e.g. `security.foodawg.co.uk`), add a 123 Reg CNAME record for `security` to `<owner>.github.io`, verify the domain and enable HTTPS when available. Do not change apex DNS or other subdomains.

## Archives, date and time
- `content/archive.json`: `retention_days` (integer 1–90, default 30), `timezone` (Europe/London). The date is determined by the configured time zone; the dashboard clock always displays UK time.
- The latest capture each UK calendar day is saved as JSON on `dashboard-history`; published site paths are `archive/YYYY-MM-DD/index.html`. The selector lists actual saved dates, not fabricated backfills. On the first deployment it contains only the first capture; missed days remain gaps. A later same-day run replaces that day's capture. Local captures are possible with `python scripts/build.py --archive-dir .archive-store/snapshots`.
- Retention applies to the published site and current branch tree, not old Git commit history. Never archive non-public information. Set retention before building; large archives may need a smaller window.
- The header displays the live UK date/time, build time, last CVE snapshot, NVD observation, and weekly brief date separately. Staleness and failed refreshes are explicitly labelled. Health probes are point-in-time reachability from the runner, not continuous uptime or guaranteed global availability.
- CVE data is public NVD published/modified records in a rolling seven-day window with a score at least 7 or KEV membership; newly listed KEVs are included even if older. Missing scores remain unknown. CISA KEV confirms observed exploitation, not tenant exposure. Use advisories and internal inventory for remediation decisions.

## Azure DevOps / Azure Static Web Apps (alternative)
Create a Static Web App in Azure (choose Other as deployment source), retrieve its deployment token, and create an Azure DevOps pipeline from `azure-pipelines.yml`. Create variable group `foodawg-dashboard-secrets` with secret `AZURE_STATIC_WEB_APPS_API_TOKEN` and optional secret `NVD_API_KEY` (empty if absent). Authorise the variable group only for the pipeline. The YAML builds the same dashboard and publishes dist using AzureStaticWebApp@0. Azure pipeline cron is UTC (10:15 daily and 08:15 Monday), not automatically adjusted for BST. This alternative caches public state; it does **not** implement durable archive branch storage out of the box. To retain archive days on Azure, connect a persistent private storage location for public snapshot JSON, restore it before build, call build with --archive-dir, and store the updated snapshots after build. Avoid competing writers; choose one primary publishing pipeline. Do not commit Azure deployment tokens.

## Maintenance
- `content/weekly-brief.json`: update the dated reviewed editorial briefing each Monday with what changed, impact, recommended action and source links. Keep the ChatGPT CVE and Vulnerability Dashboard Page as the central editorial reference. There is no automatic Page/Gmail-to-repository integration; manually transfer reviewed public entries or set up an authorised integration. GitHub public release feeds refresh automatically from `content/sources.json`. GitHub Releases alone do not cover every Azure, AWS or proprietary changelog.
- `content/seed.json`: historical public initial snapshot, not an assertion of current CVEs.
- `queries/*.kql`: Microsoft Defender Advanced Hunting examples, including generated public watchlist, coverage and aggregates. Run inside your authorised Defender tenant. Confirm schema and permissions/licensing. Do not export device names, results, internal tickets, exceptions, tenant credentials or business-sensitive information into this public repo or website.
- `site/`: HTML template, CSS, JS and original Foodawg logo. No browser-side calls to NVD or Azure. Data collection is runner-side, with HTTPS, limited credentials, bounded retries and previous-state fallback.
- `scripts/refresh.py`: NVD website/API/feed probes, NVD pagination, CISA KEV join, public GitHub release feed; `scripts/build.py`: self-contained page and archive views.
- `tests/`: run offline with unittest. Validation workflow runs on PRs. Review dependency/action version updates and pin actions to verified commit SHAs in production.

## Source and service references
- NVD CVE API: https://nvd.nist.gov/developers/vulnerabilities
- NVD feeds: https://nvd.nist.gov/vuln/data-feeds
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- GitHub Pages custom workflows: https://docs.github.com/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages
- GitHub Actions schedule: https://docs.github.com/actions/using-workflows/events-that-trigger-workflows#schedule
- Azure Static Web Apps pipeline: https://learn.microsoft.com/azure/static-web-apps/azure-devops
- Defender advanced hunting: https://learn.microsoft.com/defender-xdr/advanced-hunting-overview

The HTML preview is the recovered original; this repository was reconstructed from its embedded template, styling, scripts, logo and public data. Local tests and static generation were validated, but remote APIs and actual cloud deployment were not executed as part of this regeneration.

## Rendering correction
The full report is generated as HTML before scripts execute: CVE records, summaries, source references, NVD observation/history, KQL and weekly brief. JavaScript is optional for filtering, live clock, copy/export and archive selector. Local archive links work without it. Open the standalone HTML in a normal browser for live interactions; some file previews disable scripts. Automated releases include source-supplied summary excerpts when available.

## SEO and retained-history search

The build now creates:
- `dist/index.html`: dashboard, descriptive HTML title, description, Open Graph metadata and canonical URL.
- `dist/cve/index.html`: crawlable catalogue with a page per CVE identifier at `cve/CVE-YYYY-NNNN/`. Individual detail pages contain the latest retained record and distinct observed versions, remediation, score sources, observation dates and links to the originating report. A historical record does not imply continued exposure.
- `dist/search/index.html`: browser-side text search across current and all retained CVE variants, reviewed DevOps briefings and upstream release summaries. Filter by content type and CVE severity. The index is also exported at `search/index.json`, with deduplicated record versions and dates. Embedded index allows search without API calls; local links work with the entire generated directory. Without JavaScript, the catalogue and reports remain browsable.
- `dist/archive/YYYY-MM-DD/index.html`: dated page with unique title, description and canonical URL.
- `dist/sitemap.xml`: absolute canonical page URLs; splits into multiple maps when necessary. `dist/robots.txt`: allows crawlers and refers to the sitemap. The latter is authoritative for a custom domain hosted at its root; on a username.github.io/project path, submit the project sitemap URL directly in Search Console because robots.txt is normally read from the origin root.

GitHub Actions now sets SITE_URL using the base URL returned by actions/configure-pages, including the project path or configured custom domain. No hardcoded username or domain is needed. For Azure DevOps set a non-secret pipeline variable SITE_URL to the actual HTTPS site URL (e.g. https://security.foodawg.co.uk if configured). Local builds can use --site-url; omit it for an offline build with no invented canonical URLs or sitemap. Never publish a sitemap that points to a different domain. The scheduled build regenerates the catalogue and index from public captures, automatically dropping expired records. No older reports are invented; the historical 28–30 December preview has no actual archived daily snapshots. After expiry, old CVE pages may disappear if no retained snapshot contains them; old Git commits can still retain their data.

Upgrade an existing repository: clone or pull main, copy the new source files (including hidden .github) into the clone, preserving any customised content/archive.json, content/sources.json, content/weekly-brief.json and seed data. Review the diff, run the tests, commit and push. Do not copy .git or overwrite the dashboard-history branch. The existing NVD secret remains in GitHub settings. Run the existing publish workflow after updating.

Local preview:
```bash
python scripts/build.py --site-url https://security.foodawg.co.uk
python -m http.server 8000 --directory dist
```
The address above is only an example of a configured future domain. Open http://localhost:8000/ and use Search all reports or CVE catalogue. For a preview ZIP, extract the whole folder and open index.html; use the local HTTP server if your browser restricts file:// navigation or CSS.

Google Search Console: verify the actual site, then submit https://<actual-site>/sitemap.xml and request crawling of the homepage. Search engine indexing and ranking are not guaranteed. The generated index is public; do not include private Defender output, credentials, internal tickets, or device inventories. Review public source summaries and keep weekly editorial data maintained.
