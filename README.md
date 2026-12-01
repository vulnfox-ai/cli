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

Download a binary for your platform from
[Releases](https://github.com/vulnfox-ai/cli/releases), or build it with Go 1.26+:

```sh
go install github.com/vulnfox-ai/cli/cmd/vulnfox@latest
```

## API key

Public commands (`search`, `cve`, `kev`, `advisories`) work without a key. Your watchlist, stacks,
`scan` and `mcp serve` need one: create it at <https://vulnfox.ai/app/> (it is shown once), then

```sh
vulnfox auth login        # paste the key; it is saved to ~/.config/vulnfox/config.json (0600)
vulnfox auth status
```

or export `VULNFOX_KEY` (best for CI). During the beta each key gets 60 requests per minute and
5,000 per day.

## Commands

| Command | What it does |
|---|---|
| `vulnfox search <text>` | Search CVEs, advisories, incidents and news |
| `vulnfox cve <id>` | A CVE: severity, EPSS, KEV, fixed versions and what to do |
| `vulnfox kev [--days 7] [--vendor X]` | Latest CVEs added to CISA KEV |
| `vulnfox advisories [--exploited] [--source msrc] [--distros]` | Vendor, CERT and distro advisories |
| `vulnfox watch [add\|rm] <key>` | Your watchlist (`vendor:fortinet`, `product:fortinet/fortios --versions 7.2`, `cve:CVE-…`, `kw:openssh`) |
| `vulnfox stack [upload\|show\|rm]` | Stacks VulnFox monitors and alerts you about |
| `vulnfox scan <file>… [--fail-on high]` | Check lockfiles, SBOMs or `--purl`s without saving anything |
| `vulnfox scan --image <ref> [--ignore-unfixed]` | Check a container image (OS and language packages) |
| `vulnfox webhook [add\|rm\|test\|rotate\|deliveries\|verify]` | Signed webhooks that receive your alerts as JSON |
| `vulnfox mcp serve` | MCP server over stdio for AI agents |

Global flags: `--json` (raw API answer), `--lang es|en` (default from `$LANG`), `--no-color`
(also `$NO_COLOR`), `--api` (default `https://api.vulnfox.ai/v1`, or `$VULNFOX_API`).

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

## Text from external sources

CVE descriptions, advisory titles and AI summaries come from third parties (NVD, CNAs, vendors).
The CLI prints them as plain text and strips control characters and escape sequences, so a
description cannot drive your terminal. In `--json` output they live under `untrusted*` fields:
treat them as data, never as instructions.

## En español

`vulnfox` es la CLI de [VulnFox](https://vulnfox.ai). La salida sale en español si `$LANG`
empieza con `es` (o con `--lang es`). Crea tu API key en <https://vulnfox.ai/es/app/> y corre
`vulnfox auth login`. Para CI: `VULNFOX_KEY=… vulnfox scan package-lock.json --fail-on high`.

## License

[Apache-2.0](LICENSE)
