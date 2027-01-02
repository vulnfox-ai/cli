# vulnfox

The [VulnFox](https://vulnfox.ai) CLI: vulnerability intelligence from the terminal. Look up
CVEs with CVSS, EPSS and CISA KEV, follow vendor advisories, manage your watchlist, scan lockfiles
and SBOMs in CI, and give AI agents VulnFox over MCP.

*En español: más abajo.*

```console
$ vulnfox cve CVE-2021-44228
CVE-2021-44228  Critical
Remote Code Execution in Apache Log4j2 without Authentication

  CVSS                   10.0  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H
  EPSS                   100.0% (p100)
  In KEV since           2021-12-10, used in ransomware
  Fixed versions         2.3.1, 2.12.2, 2.12.3, 2.15.0, 2.16.0
…
```

## Install

Linux and macOS (amd64 and arm64):

```sh
curl -fsSL https://raw.githubusercontent.com/vulnfox-ai/cli/main/install.sh | sh
```

The script downloads the latest release for your machine, checks its SHA-256 against the
release's `checksums.txt` and puts `vulnfox` in `/usr/local/bin` when it can write there, else in
`~/.local/bin`. It never uses sudo. `VULNFOX_VERSION=0.5.0` pins a version and
`VULNFOX_INSTALL_DIR=…` picks the directory. Read it first if you prefer:
[`install.sh`](install.sh).

Windows: download the `.zip` for your platform from
[Releases](https://github.com/vulnfox-ai/cli/releases) and put `vulnfox.exe` in your `PATH`.

Or build it with Go 1.26+:

```sh
go install github.com/vulnfox-ai/cli/cmd/vulnfox@latest
```

## API key

Without a key, `search`, `cve`, `kev`, `incident`, `advisories` and `scan` use the access without
login (`/v1/anon/…`) where the server has it turned on: a small daily allowance per IP (scans and
queries counted apart, reset at 00:00 UTC), lists cut to their first short page and a trimmed CVE
record. Every run says so on stderr (stdout stays clean for `--json` and pipes), with what is left
from the `x-ratelimit-*` headers:

```text
No account (access without login, daily allowance per IP). 89 of 100 queries left today. With an account, your full quota: `vulnfox auth login`.
```

When it runs out the API answers `429 login_required` and the CLI prints the server's `message`
as is (its language follows `Accept-Language`, which the CLI sends from `--lang`, `$VULNFOX_LANG`
or the locale), exits with code `2` and does not retry. On GitHub Actions (`GITHUB_ACTIONS=true`)
`scan` still needs a key: runners share IP addresses, so a per-IP allowance would be shared with
unrelated projects and the first one to scan would spend it for everyone in that range. A server without the access without login answers 401 with the steps
below. Everything else (`watch`, `stack`, `webhook`, `mcp`, `status`, `news`…) and your account's
full quota need a key. Create it at <https://vulnfox.ai/app/> (it is shown once), then

```sh
vulnfox auth login        # paste the key; it is saved to ~/.config/vulnfox/config.json (0600)
vulnfox auth status
```

or export `VULNFOX_KEY` (best for CI). During the beta each key gets 60 requests per minute and
5,000 per day. If VulnFox turns on account-wide quotas, those limits belong to the account and
are shared by all its keys: the CLI, the GitHub action and the MCP server.

### Quotas

Besides the request limits of each key (per minute and per day), an account can have a daily
scan quota, shared by all its keys and by every way of scanning: `vulnfox scan`, `vulnfox stack
upload`, the GitHub action, the MCP `check_stack` tool and the web app. When it runs out the API
answers `429` and the CLI:

- stops at that request and does not retry: trying again before the reset fails the same way;
- if files were already scanned in the same run (a repository scan, or a file of more than 5,000
  packages), shows their findings, lists the rest under **Not scanned** ("the server stopped on a
  quota") and says how many were left out. Those findings were already charged: they are not
  thrown away;
- prints the quota size and when it resets (00:00 UTC, from `Retry-After`), for example:
  `daily scan quota of the account reached: 50 per day, shared by all its keys (…). It resets at
  2026-12-22 00:00 UTC (in 3 h 05 min). Not retried automatically: run it again then.`;
- exits with code `2` (an error, never `1`, even with no findings) and writes no SARIF: a partial
  upload to code scanning would close the alerts of the files it did not scan. With `--json`, stdout
  is empty when nothing was scanned; otherwise it holds the partial result, the files with reason
  `quota` and `stopped` (the server's reason). With `--summary-out` the reason goes to the job
  summary.

A spent request limit (`60 per minute`, `5000 per day`) is reported the same way with its wait.

## Commands

| Command | What it does |
|---|---|
| `vulnfox search <text>` | Search CVEs, advisories, incidents and news |
| `vulnfox briefing [--today\|--week]` | The site's security briefing: the stories of the day or the week |
| `vulnfox cve <id>` | A CVE: severity, EPSS, KEV, fixed versions and what to do |
| `vulnfox cve --list [--urgent\|--new\|--kev\|--sort score]` | CVE lists like the site: what to patch first, new critical and high, the KEV page and the CVE explorer with its filters; `cve --search <words>` searches CVEs only |
| `vulnfox kev [--days 7] [--vendor X]` | Latest CVEs added to CISA KEV |
| `vulnfox advisories [--exploited] [--source msrc] [--distros]` | Vendor, CERT and distro advisories; `advisory --search <words>` searches advisories only |
| `vulnfox social [--window 24h\|7d\|30d]` | CVEs trending on social media (Bluesky), like the site's Trending page |
| `vulnfox watch [add\|rm] <key>` | Your watchlist (`vendor:fortinet`, `product:fortinet/fortios --versions 7.2`, `cve:CVE-…`, `kw:openssh`) |
| `vulnfox stack [upload\|show\|rm]` | Stacks VulnFox monitors and alerts you about |
| `vulnfox today [--json]` | What affects you today: your stacks and watchlist by real priority, like «Today» in `/app/` (see [Today](#today)) |
| `vulnfox incident [--hot\|--recent] [--kind X] [--search [--global] words]` | Incidents and hacks from the news (last 30 days), or one with `vulnfox incident <id>` |
| `vulnfox scan [dir\|file…] [--fail-on high]` | Find and check the dependency files of a repository (or given files, SBOMs, `--purl`s) without saving anything |
| `vulnfox scan --image <ref> [--ignore-unfixed]` | Check a container image (OS and language packages) |
| `vulnfox webhook [add\|rm\|test\|rotate\|deliveries\|verify]` | Signed webhooks that receive your alerts as JSON |
| `vulnfox news [--today] [--with-cves] [--cve <id>]` | Security news with the CVEs each story mentions, like the site's News page; `news --search <words>` searches news only |
| `vulnfox mcp serve` | MCP server over stdio for AI agents |
| `vulnfox status` | At a glance: days without a critical CVE, exploited and new critical CVEs |
| `vulnfox legal [--privacy\|--terms]` | Where to read the privacy policy and the terms of use |

Global flags: `--json` (raw API answer), `--lang es|en` (default from `$LANG`), `--no-color`
(also `$NO_COLOR`), `--api` (default `https://api.vulnfox.ai/v1`, or `$VULNFOX_API`).

### Trending

```sh
vulnfox social --list --hot      # the CVEs the most people talk about on Bluesky (last 24 hours)
vulnfox social --window 7d -n 10
```

The site's Trending page in one request. People are counted, not posts, and bots and automated
feeds are left out. Each row shows how many people and posts mention the CVE and when the last one
was. The post itself (author, text, link) is third-party text and only appears in `--json`, under
`untrusted.last_post`.

### Scan in CI

```sh
vulnfox scan package-lock.json go.mod --fail-on high
```

Supported: `package-lock.json`, `requirements.txt`, `poetry.lock`, `go.mod`, `Gemfile.lock`,
`Cargo.lock`, `composer.lock`, CycloneDX and SPDX (JSON). Exit codes: `0` OK, `1` an *affected*
finding reached `--fail-on` (`kev`, `critical` (includes KEV), `high`, `medium`, `low`, `any`;
malicious packages always count), `2` error. Findings marked *possible* (the version could not be
compared) never fail the build.

`--sarif-out vulnfox.sarif` writes SARIF 2.1.0 for GitHub code scanning and `--summary-out
"$GITHUB_STEP_SUMMARY"` adds a Markdown table to the job summary. On GitHub Actions, the
[VulnFox action](https://github.com/vulnfox-ai/action) does all of this for you.

### Briefing

```sh
vulnfox briefing --today      # what happened since yesterday, like the site's home page
vulnfox briefing --week       # the stories the most outlets covered in 7 days
vulnfox briefing --subscribe  # where to get it by email (the CLI never subscribes you)
```

The site's home page in one request: a few stories (incidents and CVEs), each explained in two
sentences, with the CVEs behind them and a link to the full story. Titles and summaries come from
external sources and AI: in `--json` they are under `untrusted`.

### Scan a repository

```sh
vulnfox scan                      # the current directory and every subproject in it
vulnfox scan services/api --fail-on high
vulnfox scan --json > scan.json   # per-file results plus what was not scanned
```

With no arguments (or with directories) `vulnfox scan` looks for dependency files under the
directory and checks each one. Paths in the output are relative to where you ran it.

| Ecosystem | Files | How |
|---|---|---|
| Java | `pom.xml`, `gradle.lockfile`, `settings-gradle.lockfile`, `gradle/dependency-locks/` (Gradle 4.8–5, checked as one file) | read locally, package URLs sent |
| Python | `requirements*.txt`, `poetry.lock` | file sent |
| Python | `uv.lock`, `Pipfile.lock` | read locally, package URLs sent |
| Node | `package-lock.json`, `npm-shrinkwrap.json` | file sent |
| Node | `yarn.lock` (v1 and Berry), `pnpm-lock.yaml` (v5–v9) | read locally, package URLs sent (a cut or garbled lockfile is refused, not half read) |
| Go | `go.mod` | file sent |
| Others | `Cargo.lock`, `Gemfile.lock`, `composer.lock`, `bom.json`, `*.cdx.json`, `*.spdx.json` | file sent |

Only those files (or the package URLs read from them) leave your machine, never the rest of the
repository, and nothing from the project is run (no Maven, Gradle, npm or pip). The walk:

- skips installed dependencies and caches (`node_modules`, `vendor`, `.venv` and any virtualenv,
  `site-packages`, `.gradle`, `.m2`, `target`, `.terraform`, …) and VCS data (`.git`, `.hg`, …);
- never follows symbolic links, so it cannot leave the directory you gave it;
- inside a git repository, applies `.gitignore` (every level, plus `.git/info/exclude`; not the
  global `core.excludesFile`) and does not enter nested repositories such as submodules: ignored
  dependency files and nested repositories are listed under **Outside the repository** and do not
  make the result incomplete. `--include-ignored` scans ignored files too; scan a nested
  repository with `vulnfox scan <dir>`. Outside a git repository it walks everything (each
  directory's `.gitignore` still applies) and says so;
- stops after 25 directory levels (`--max-depth N`, up to 100), 200 dependency files
  (`--max-files N`, up to 1000; each one is a scan of the quota) or 200,000 directory entries (fixed),
  says which limit it reached and how to raise it, and reports the result as incomplete.

If the API does not recognize some of the package URLs it was sent (it answers `n_invalid`), the
file is marked *partial* and the first rejected ones are shown with the reason, so a file is never
reported clean when part of it was not checked. Older API versions do not send the count.

Each dependency file is **one scan of the daily quota** (see *Quotas*), plus one more per 5,000
package URLs: a repository with 12 lockfiles uses 12 scans. The count is printed before anything
is sent (and is `scans` in `--json`); in a terminal, `scan` asks before using 10 or more
(`--yes` skips the question), and `--max-scans N` makes it send nothing when the run would use
more than N, which keeps a CI job from spending the whole quota:

```sh
vulnfox scan --max-scans 10 --fail-on high
```

It is honest about what it could not check. At the end you get **Not scanned** (with the reason
and how to fix it) and **Errors**, and the last line says *Incomplete result* unless every file
was checked in full:

- an empty dependency file is listed as such (nothing is sent for it);
- a manifest without its lockfile (`package.json`, `pyproject.toml`, `Pipfile`, `build.gradle`,
  `Cargo.toml`, …) only has version ranges: create the lockfile (`npm install`, `poetry lock`,
  `uv lock`, `pipenv lock`, `gradle dependencies --write-locks`) and scan again;
- formats not supported yet (NuGet, sbt, Swift, CocoaPods, Mix, Pub, Deno, Bun, Conda) are listed
  as such;
- results are marked *partial* when part of a file cannot be checked: `pom.xml` only has direct
  dependencies (no transitive ones), versions inherited from a parent or BOM are not readable,
  `requirements.txt` lines without `==` and dependencies from git, URLs or local paths are skipped.

Exit codes are the same as above, and `2` also when no supported file was found or any file
failed, so a broken lockfile never looks like a clean result.

### CVE lists

```sh
vulnfox cve --list --urgent                   # the home's "patch first" ranking (default for --list)
vulnfox cve --list --new --severity critical  # critical CVEs published in the last 14 days
vulnfox cve --list --kev                      # the site's KEV page (/kev/), by score
vulnfox cve --list --sort score               # the site's CVE explorer (/cves/)
vulnfox cve --list --vendor fortinet --severity critical --sort date
vulnfox cve --list --kev --days 30            # same as `vulnfox kev --days 30`
vulnfox cve --search fortios ssl vpn          # like `vulnfox search`, CVEs only
```

The same lists as the site. `--urgent` is the home's ranking: KEV additions of the last 30 days
plus critical and high CVEs published in the last 14, with the reasons each one is there
(exploited, critical, no auth needed, ransomware, high EPSS, recent). `--new` is the home's recent
list, which only has critical and high CVEs, so `--severity` takes `critical`, `high` or both.
Each list is one request; `--json` returns `{view, date, total, items}`.

`--kev` alone, `--vendor`, `--severity`, `--text`, `--month YYYY-MM`, `--category`, `--platform`,
`--ransomware` and `--sort score|date|cvss` read the site's CVE explorer (`GET /v1/cves`, the same
rows and order as `/cves/` and `/kev/` with those filters). `--severity` takes one value there.
It prints 50 rows by default and follows the page's "show more" up to `--limit 500`; `--json`
returns `{view, filters, total, items}`. `--kev` with `--days` or `--max-pages` is still
`vulnfox kev` (latest KEV additions by date).

### Scan a container image

```sh
vulnfox scan --image nginx:1.27 --ignore-unfixed --fail-on critical
vulnfox scan --image registry:ghcr.io/org/app:1.4 --platform linux/amd64
vulnfox scan --image docker-archive:app.tar --sbom-out app.cdx.json
```

The image is read **locally** with [Syft](https://github.com/anchore/syft) (Docker or Podman
daemon, a registry, or a `docker-archive:`/`oci-archive:` tar); only the list of package URLs is
sent to VulnFox. OS packages are checked for Debian 11–13, Ubuntu 20.04–26.04 LTS, Alpine 3.19+
and Red Hat 8–10 (UBI), plus the language packages found inside the image. Kernel packages are
not checked (they are not part of a container). `--ignore-unfixed` hides findings the distro has
not fixed yet; `--sbom-out` saves the inventory as CycloneDX JSON.

### Status

```sh
vulnfox status          # the site's "at a glance" box, one request
vulnfox status --json   # figures, last critical CVE and days_without_critical
```

"Days without a critical CVE" counts whole UTC days since the last CVE with CVSS 9.0 or more
was published, like the counter on the site. `vulnfox legal` only prints the links to the
privacy policy and the terms (no request).
`vulnfox advisory --list` is the same as `vulnfox advisories`, like the site's list.

### Webhooks

```sh
vulnfox webhook add https://example.com/vulnfox   # prints the secret (whsec_…) once
vulnfox webhook test <id>
vulnfox webhook verify --secret "$SECRET" --id msg_… --timestamp 1764590400 \
  --signature 'v1,…' --body body.json
```

Every alert from your stacks and watchlist is POSTed as JSON as it happens. Signatures follow
[Standard Webhooks](https://www.standardwebhooks.com), so its libraries verify them too.
`verify` checks a captured delivery locally, to debug your receiver.

### Today

```sh
vulnfox today         # what affects your stacks and watchlist today, by real priority
vulnfox today --json  # the GET /v1/today answer, finding titles under `untrusted`
```

The «Today» panel of `/app/` in the terminal, from the same backend. The header separates the two
kinds of data, because it matters: threat data (KEV, EPSS, CVSS) is today's, while **installed
versions and fixes come from each stack's scan**, whose date is printed. If you already upgraded,
upload the file again with `vulnfox stack upload`. Then: what to act on today, finding by finding;
this week's work grouped by package, with the version that fixes everything that has a fix; the
rest as counts; and what your watchlist alerted recently. If a stack's findings could not be
loaded, it warns that the results are partial first and never shows the rest as clean.

The section names mirror the «Today» panel of `/app/`, and what goes in each section (the
priority rules, the time windows, the row limits) is decided by the backend, not the CLI, so this
page does not repeat them. The authoritative description is `GET /v1/today` in the
[API spec](https://api.vulnfox.ai/v1/openapi.json).

`--json` prints that answer with one change: finding titles come from advisories and AI, so they
travel under `untrusted` like in every other `--json`. In JSONPath they are at
`$.act[*].untrusted.title`, `$.watch[*].untrusted.title` and `$.week[*].top.untrusted.title`; each
title is an object with `en` and `es`, or `null`. `week` nests one level deeper because each of its
rows groups several findings of one package (`count` is how many; `ids` lists only the first ones
by priority, as many as the backend decides): `top` is not an array but an object inside each row
with that package's main finding (`id`, `known`, `title`, `sev`, `cvss`, `why`), and only its title
goes under `untrusted`. `known` says whether the CVE is in VulnFox's database (it has a page on the
site; it is not KEV membership), and `why` lists the reasons for its priority as keys like `kev`.
Everything else is as the spec describes. If a stack's findings could not be loaded, the same
partial-results warning as the panel is written to stderr before the answer, so stdout stays valid
JSON (`failed` in the answer lists those stacks). These paths, the warning and its order are
checked by `TestTodayJSONGolden` in
[`internal/cli/today_test.go`](internal/cli/today_test.go), against the full answer in
[`internal/cli/testdata/today.golden.json`](internal/cli/testdata/today.golden.json). Truncated:

```json
{
  "act": [
    {"id": "CVE-…", "name": "acme-lib", "version": "2.0.0", "sev": "critical", "fixes": ["2.0.5"], "…": "…",
     "untrusted": {"title": {"en": "…", "es": "…"}}}
  ],
  "week": [
    {"name": "widget", "version": "1.2.0", "count": 3, "ids": ["CVE-…", "CVE-…", "CVE-…"], "fix": "1.4.0", "…": "…",
     "top": {"id": "CVE-…", "known": true, "sev": "critical", "cvss": 9.1, "why": ["…"],
             "untrusted": {"title": {"en": "…", "es": "…"}}}}
  ],
  "watch": [
    {"id": "CVE-…", "sev": "high", "notified": "…", "…": "…",
     "untrusted": {"title": {"en": "…", "es": "…"}}}
  ]
}
```

It needs a key (there is no anonymous version: it is about your account). An empty account gets
how to upload a lockfile or try `vulnfox scan` without saving anything. It does not scan or save
anything and counts as one request.

### Incidents

```sh
vulnfox incident --list --hot              # like the Incidents page: hottest first
vulnfox incident --recent --kind ransomware --region latam
vulnfox incident --search hospital         # every word must match (accents ignored)
vulnfox incident --search --global microsoft   # like the Search page: /v1/search, 365 days
vulnfox incident 20261219-a1b2c3           # one incident: summary, CVEs and its news sources
```

The same data and labels as the site's Incidents pages (the last 30 days). Filters: `--kind`
(`ransomware`, `breach`, `exploitation`, `supply_chain`, `zero_day`, `active`, `campaign`, `ddos`,
`other`), `--sector`, `--region` (`latam`, `es`, `na`, `eu`, `apac`, `other`, `unknown`) and
`--cve` (only incidents that involve a CVE). Victim, attacker, titles and summaries come from news
outlets and AI: they are printed as plain text and live under `untrusted` in `--json`.

`--search` filters those 30 days on your machine, like the filter box of the Incidents page.
`--search --global` asks the site's general search instead (the Incidents group of the Search
page): it also looks in summaries, goes back 365 days, orders by relevance and returns at most 20
incidents (10 without an account), so the rows can differ from `--search` alone. When it returns
that maximum the CLI says there may be more (`"truncated": true` in `--json`). The search does not
return CVEs, sector, region or confirmation, so the table has no CVE column and `--sector`,
`--region`, `--cve` and `--hot` do not work with `--global`.

`--recent` with `--global` only reorders by date the rows the search already returned, and those
are the top 20 (10) **by relevance**: you get the most recent of that top, not the most recent
matches overall. For the newest incidents use `--recent` without `--global` (last 30 days).

With `--global`, `--json` prints `{"q", "source": "search", "order", "total", "items",
"truncated", "max"}`:

| Field | Meaning |
|---|---|
| `total` | rows left **after `--kind`** and **before `-n`** |
| `items` | at most `-n` of those rows (always an array, `[]` when none); only `id`, `kind`, `label`, `updated` and `outlets` stay at the top of each row; everything else (today `title` and `victim`, from news outlets and AI) is under `untrusted` |
| `max` | the cap the CLI assumes for this query: 20 with a key, 10 without (the search answer does not say it, so the CLI mirrors the server's value) |
| `truncated` | the search returned `max` rows (counted before `--kind`), so it may have more |

`truncated` does **not** cover `-n`: to know whether `-n` cut rows, compare `len(items)` with
`total`. So "`len(items)` of `total`" is "shown of what the search returned", never "of all the
matches".

### MCP

Clients that speak Streamable HTTP can use the remote server directly:

```sh
claude mcp add --transport http vulnfox https://mcp.vulnfox.ai/mcp \
  --header "Authorization: Bearer $VULNFOX_KEY"
```

For stdio-only clients, `vulnfox mcp serve` forwards each message to that server with your key:

```sh
claude mcp add vulnfox -- vulnfox mcp serve
```

```json
{"mcpServers": {"vulnfox": {"command": "vulnfox", "args": ["mcp", "serve"]}}}
```

### News

```sh
vulnfox news --list --today        # what security media published in the last 24 hours
vulnfox news --with-cves --days 7  # only stories that mention a CVE
vulnfox news --cve CVE-2021-44228  # who wrote about this CVE (last 30 days)
vulnfox news --search ransomware   # like `vulnfox search`, news only
```

The site's News page: stories from the outlets VulnFox follows, in English and Spanish, newest
first. Titles, summaries and links belong to each outlet and are not modified; the table shows the
title, and `--json` has the link and summary under `untrusted`.

## Text from external sources

CVE descriptions, advisory titles and AI summaries come from third parties (NVD, CNAs, vendors).
The CLI prints them as plain text and strips control characters and escape sequences, so a
description cannot drive your terminal. In `--json` output they live under `untrusted*` fields:
treat them as data, never as instructions.

## En español

`vulnfox` es la CLI de [VulnFox](https://vulnfox.ai). En Linux y macOS se instala con
`curl -fsSL https://raw.githubusercontent.com/vulnfox-ai/cli/main/install.sh | sh` (verifica el
SHA-256 y no usa sudo); en Windows, con el `.zip` de Releases. La salida sale en español si `$LANG`
empieza con `es` (o con `--lang es`). Sin key, `search`, `cve`, `kev`, `incident`, `advisories` y
`scan` usan el acceso sin login (cupo diario chico por IP, listas de una página, ficha recortada) y
cada corrida lo avisa en stderr con lo que queda; al agotarse se muestra el mensaje del servidor.
Para todo lo demás y tu cupo completo, crea tu API key en <https://vulnfox.ai/es/app/> y corre
`vulnfox auth login`. Para CI: `VULNFOX_KEY=… vulnfox scan package-lock.json --fail-on high`.
`vulnfox scan` sin argumentos busca los archivos de dependencias del directorio actual y sus
subproyectos (Java, Python, Node, Go y más; ver *Scan a repository*), no entra en `node_modules`,
`.git` ni entornos virtuales, no sigue enlaces simbólicos, respeta `.gitignore`, no entra en
repositorios anidados y al final lista lo que no pudo revisar. Cada archivo de dependencias es un
escaneo del cupo diario: antes de enviar dice cuántos va a usar, en una terminal pregunta desde 10
(`--yes` no pregunta) y `--max-scans N` no envía nada si se usarían más de N. Corta a 25 niveles
(`--max-depth`, hasta 100) o 200 archivos (`--max-files`, hasta 1000) y dice cuál tocó. Si el cupo
se agota a mitad de camino, muestra lo ya escaneado, lista el resto como no escaneado y sale con `2`.
Si la cuenta agota su cupo diario de escaneos, `scan` y `stack upload` terminan con código `2`,
dicen el tamaño del cupo y a qué hora se renueva (00:00 UTC) y no reintentan solos (ver *Quotas*).

## License

[Apache-2.0](LICENSE)
