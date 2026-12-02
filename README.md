# Endpoint security scanner

Public workflow code, private targets and results. The workflow scans the hosts
in the `SCAN_TARGETS` secret and publishes raw reports plus a summary issue to a
separate **private** repository.

## What it runs

- Passive subdomain enumeration with `subfinder` on every seed host, then
  scanning the deduplicated host list
- `nmap` top-1000 port scan plus `EXTRA_PORTS` (`6697,7547` by default; or full 65,535-port scan when `deep` is enabled)
- OWASP ZAP baseline (passive only — no attack payloads)
- Nuclei with HTTP/SSL templates, excluding `intrusive`, `fuzz`, and `dos`
- `httpx`, `testssl.sh`, response header checks, and DNS records
- Optional full 65,535-port scan via manual `workflow_dispatch` with `deep` enabled

Scheduled runs are daily at 11:00 UTC

Tuning knobs (set as workflow env or repository variables):

- `MAX_HOSTS` (default 0 = unlimited) caps how many discovered hosts are scanned per run
- `EXTRA_PORTS` (default `6697,7547`) comma-separated ports scanned in addition to nmap's top 1000 (ignored when `DEEP_SCAN` is enabled)
- `SKIP_NONHTTP` (default true) skips web checks on hosts without HTTP/HTTPS ports
- `SCAN_PUBLIC_ONLY` (default true) drops hosts that do not resolve to a globally routable IP.
  Certificate-transparency discovery returns internal/split-horizon names that a
  public runner cannot reach; scanning them only produces fake nmap/ZAP/testssl
  failures. Set to `false` on a self-hosted runner or a machine inside the network.
- `DEEP_SCAN` enables the full port scan and heavier templates (manual only)

## One-time setup

1. Create a private repository named `security-scanning-reports` (or change
   `REPORTS_REPO` in `.github/workflows/scan.yml`).
2. Create a fine-grained personal access token (PAT) for your account:
   - Resource owner: your account. Repository access: only `security-scanning-reports`.
   - Permissions: **Contents: read & write**, **Issues: read & write**.
   - Set an expiry you will remember to rotate (max 1 year).
3. Add repository secrets in this public repo:
   - `REPORTS_PAT` — the fine-grained PAT
   - `SCANNER_TOKEN` — secret token for the CrowdSec allowlist
   - `SCAN_TARGETS` — one hostname per line, no scheme, e.g.:
     ```
     example.com
     api.example.com
     # comments are ignored
     ```
4. After the first successful run, open the issue titled `Latest scan status`
   in the private reports repo and pin it. Later runs edit that same issue
   instead of creating new ones.
5. Subscribe to that issue and enable GitHub notifications for participating
   issues (email or web, as desired). Each scan with one or more **HIGH** or
   **CRITICAL** findings adds a comment to the issue, including repeat findings.
   No comment is posted for lower-severity findings. GitHub does not notify the
   account that authored the comment, so use a separate reports PAT/bot account
   if that account also needs to receive the alerts. Recipients need access to
   the private reports repository. Delivery follows their GitHub notification
   settings; scan failures are reported through the workflow, not these alerts.

## Running locally (Docker)

Requires Docker and Docker Compose (no local `nmap`, `dig`, or `apt-get` needed on the host):

Set `SCAN_TARGETS` in `.env.local` (copy `.env.local.example` if needed).
Use shell syntax: quote the value and put each hostname on a separate line.
The file is gitignored to keep targets private. Then run:

If your targets use the CrowdSec allowlist, also set `SCANNER_TOKEN` in the
same file. It is optional otherwise. The file is sourced as shell code, so only
use a trusted file.

```bash
./run_local.sh
```

Command-line targets or exported `SCAN_TARGETS` and `SCANNER_TOKEN` values take
precedence over the file:

```bash
./run_local.sh example.com
# or multiple targets / a file:
./run_local.sh example.com api.example.com
./run_local.sh targets.txt
```

Results are written to `out/`, including `out/summary.md` and `out/summary.json`. Nuclei templates are cached in `~/nuclei-templates` across runs.

## Privacy notes

- Targets and findings are never printed to the public workflow log; all tool
  output is redirected to files.
- No Actions artifacts are used — artifacts on a public repo are public.
- Only `schedule` and `workflow_dispatch` triggers exist; fork PRs cannot reach
  the secrets.
- Actions are pinned to commit SHAs and the PAT is scoped to one private
  repository with only the two permissions it needs (rotate it before expiry).

## Files

- `.github/workflows/scan.yml` — triggers, pinned actions, token minting
- `.github/dependabot.yml` — weekly update checks for Actions and Docker images
- `compose.yaml` — pinned container images for scan tools, tracked by Dependabot
- `compose.local.yaml` & `Dockerfile.local` — local Docker runner environment
- `run_local.sh` — convenience wrapper to run scans and summarize locally in Docker
- `.env.local.example` — template for required local scan targets
- `scripts/scan_hosts.sh` — runs the scans using host and containerized tools
- `scripts/summarize.py` — builds `summary.json` and the issue body
- `scripts/publish.sh` — commits reports and updates the pinned issue
- `scripts/notify.py` — comments on the private issue for high or critical findings
