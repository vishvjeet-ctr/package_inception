# SlopSquat Shield

SlopSquat Shield exposes package verification to the existing Express/LangChain/Gemini chat API and to local coding agents over authenticated Streamable HTTP MCP. Registry checks, archive downloads, extraction, static inspection, OSV lookups, and deterministic package verdicts run in the constrained `verification-worker` container.

## Start with Docker Compose (PowerShell)

Requirements: Docker Desktop with Compose v2, Node.js 22.5+ (for built-in SQLite), and PowerShell.

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
notepad .env
```

Set `GOOGLE_API_KEY` for Gemini chat. Generate two different tokens and save them as `MCP_BEARER_TOKEN` and `SANDBOX_MANAGER_TOKEN` in `.env`:

```powershell
node -p "require('node:crypto').randomBytes(32).toString('base64url')"
```

Run the command twice. Do not commit `.env` or paste either token into a tracked configuration. The MCP and sandbox-manager services require tokens of at least 32 characters.

Start and inspect the services:

```powershell
docker compose up --build -d
docker compose ps
docker compose logs --tail 100 api verification-worker egress-proxy mcp sandbox-manager
```

The API is published on `http://127.0.0.1:5000`; the MCP endpoint is published only on `http://127.0.0.1:7002/mcp`. The worker port is never published.

Open `http://127.0.0.1:5000` for the local developer dashboard. Security scans call the existing package verification API; reports and integrity status come from the shared SQLite report store. Dependency analysis currently supports npm `package-lock.json` v2/v3 and pinned PyPI `requirements.txt` files only. Sandbox job history is held in manager memory and is lost when that service restarts.

The **MCP Connections** page preserves the setup flow for Cursor, Claude Code, Antigravity, and generic MCP clients. Paste `MCP_BEARER_TOKEN` from `.env` into the page to validate and preview a configuration; the token is masked in the preview, held only in page memory, and included only after confirming the copy action. Keep the copied config private and out of source control. The dashboard does not perform an MCP handshake because no browser-safe connection-test API exists. API-key management, usage analytics, team management, PDF export, and pnpm/yarn/poetry analysis are not implemented and are clearly marked in the UI.

When a developer asks a connected coding agent to add dependencies, the agent can call `verify_dependencies_before_install` with the complete set of exact npm/PyPI package versions. A `NEEDS_REVIEW` result automatically requests a bounded `STATIC_INSPECTION` sandbox review when the exact published version is confirmed; the review is included with urgent priority in the tool result. The static profile does not execute package code. Findings include bounded source line references; large finding lists and repeated matches are capped and explicitly marked as truncated. If an exact version cannot be confirmed or the sandbox is unavailable, the report says `NOT_RUN` or `NOT_AVAILABLE`. Installation is recommended only if every verification report is `ALLOW`; otherwise the agent should stop and report the findings. `ALLOW` covers only configured checks and is not a safety guarantee. The MCP server does not install packages or edit the agent's workspace; the connected agent performs those project changes.

To enable the npm-only execution profiles, build the pinned local sandbox runtime and configure its immutable local image ID. This is optional; without it those profiles fail closed as `NOT_AVAILABLE`.

```powershell
docker build -f sandbox-manager/sandbox-runtime.Dockerfile -t slopsquat-sandbox-runtime:local .
$imageId = (docker image inspect slopsquat-sandbox-runtime:local --format '{{.Id}}').Trim()
$envPath = Join-Path (Get-Location) ".env"
$envLines = @(Get-Content $envPath | Where-Object { $_ -notmatch '^SANDBOX_IMAGE=' })
$envLines += "SANDBOX_IMAGE=$imageId"
[System.IO.File]::WriteAllLines($envPath, $envLines, [System.Text.UTF8Encoding]::new($false))
docker compose up --build -d sandbox-manager

# Opt-in benign lifecycle-script smoke test; the package runs only in a disposable container.
docker compose exec -T -e RUN_SANDBOX_MANAGER_DOCKER_SMOKE=1 `
  sandbox-manager node --test test/docker-smoke.test.js
```

### API and chat checks

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:5000/health

$body = @{
  packageName = "express"
  version = "latest"
  ecosystem = "npm"
} | ConvertTo-Json

$report = Invoke-RestMethod -Method Post `
  -Uri http://127.0.0.1:5000/api/packages/verify `
  -ContentType "application/json" `
  -Body $body
$report | ConvertTo-Json -Depth 10

$chat = @{ prompt = "Verify whether express latest is safe to use in npm." } | ConvertTo-Json
Invoke-RestMethod -Method Post `
  -Uri http://127.0.0.1:5000/chat `
  -ContentType "application/json" `
  -Body $chat
```

Request a non-executing sandbox inspection of an exact package release:

```powershell
$job = @{
  packageName = "express"
  version = "5.1.0"
  ecosystem = "npm"
  reason = "EXPLICIT_ANALYST_REQUEST"
  testProfile = "STATIC_INSPECTION"
} | ConvertTo-Json

$sandboxJob = Invoke-RestMethod -Method Post `
  -Uri http://127.0.0.1:5000/api/sandbox/jobs `
  -ContentType "application/json" `
  -Body $job

Invoke-RestMethod `
  -Uri "http://127.0.0.1:5000/api/sandbox/jobs/$($sandboxJob.jobId)/report"
```

Job creation responds with `202`; poll `/api/sandbox/jobs/{jobId}` until its status is terminal. Use the `/report` endpoint to retrieve observations and the `/cancel` endpoint to cancel a queued or running job.

Each saved report includes a `reportId`, creation time, and SHA-256 integrity digest. Retrieve it with:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:5000/api/packages/reports/$($report.reportId)"
```

Reports are stored in the `security-reports` Docker volume and capped at 5,000 records. The API and MCP service share this volume; the verification worker has no access to it.

## MCP tools

The authenticated MCP server implements Streamable HTTP with stateful sessions and these tools:

- `verify_dependency` — registry metadata, OSV, repository, similarity, and deterministic verdict checks.
- `inspect_package` — downloads an integrity-verified npm tarball or PyPI source archive in the worker, safely extracts regular files only, and scans bounded source text. Unsupported PyPI wheels or missing integrity data return `NEEDS_REVIEW`.
- `investigate_in_sandbox` — validates a fixed reason/profile set, verifies the exact package version, submits a bounded job to `sandbox-manager`, and returns its structured report while preserving the original advisory verdict.
- `test_package_in_sandbox` — compatibility alias for `investigate_in_sandbox`; requires the same exact-version, reason, and fixed-profile fields.
- `analyze_dependency_tree` — analyzes npm lockfile v2/v3 or pinned PyPI `requirements.txt` (up to 100 packages), including transitive versions, integrity, exact-version OSV advisories, and current-latest freshness checks.
- `get_security_report` — retrieves a report by ID and checks its SHA-256 digest.
- `propose_dependency_fix` — compares current/candidate verification results and returns a read-only proposal requiring human approval.

No MCP tool changes the developer's project or applies a proposed fix. Verification and archive-inspection reports include deterministic escalation recommendations; they never start execution automatically. `investigate_in_sandbox` is the explicit request path. The API also exposes authenticated-manager-backed `POST /api/sandbox/jobs`, `GET /api/sandbox/jobs/:jobId`, `GET /api/sandbox/jobs/:jobId/report`, and `POST /api/sandbox/jobs/:jobId/cancel` routes.

### Cursor

The project includes [.cursor/mcp.json](.cursor/mcp.json), which uses Cursor's documented environment interpolation. Set the environment variable before launching Cursor:

```powershell
$env:SLOPSQUAT_MCP_TOKEN = "<the MCP_BEARER_TOKEN from .env>"
code .
```

Restart Cursor after changing the environment. Cursor's project MCP config is documented at [Cursor MCP](https://cursor.com/docs/mcp).

### Antigravity

In the Antigravity App/IDE, open **Customizations > Installed > MCP Servers**, choose **Add MCP Server**, or use **Copy Config File Path** and add this server entry to the user-level `mcp_config.json`:

```json
{
  "mcpServers": {
    "slopsquat-shield": {
      "serverUrl": "http://127.0.0.1:7002/mcp",
      "headers": {
        "Authorization": "Bearer <the MCP_BEARER_TOKEN from .env>"
      },
      "timeoutSeconds": 180
    }
  }
}
```

Keep that user-level file out of source control. Antigravity's documented `serverUrl` and `headers` configuration is at [Antigravity MCP](https://antigravity.google/docs/mcp/).

### Claude Code

The following PowerShell command adds an HTTP MCP server to Claude Code's local, project-specific user config (not the tracked project `.mcp.json`):

```powershell
$env:SLOPSQUAT_MCP_TOKEN = "<the MCP_BEARER_TOKEN from .env>"
claude mcp add --scope local --transport http `
  --header "Authorization: Bearer $env:SLOPSQUAT_MCP_TOKEN" `
  slopsquat-shield http://127.0.0.1:7002/mcp
claude mcp list
```

Claude Code documents HTTP transport and bearer headers at [Claude Code MCP](https://code.claude.com/docs/en/mcp).

These settings target a local Docker Desktop service. Do not expose port 7002 publicly. Remote use requires a TLS-terminating gateway and a production authentication design.

## Isolation and network policy

- The API forwards verification to `http://verification-worker:7001`; all package-related registry and artifact processing is in that worker.
- The worker runs as non-root, with a read-only root filesystem, a size-limited `noexec` tmpfs, dropped capabilities, `no-new-privileges`, CPU/memory/PID limits, and Docker's default seccomp profile.
- The worker has no project bind mount, Docker socket, API/Gemini secret, persistent report volume, or public port.
- Only the trusted non-root `sandbox-manager` receives the Docker socket (through a supplementary socket group). It fetches a fixed-host, integrity-checked artifact through the allowlisted proxy; the disposable execution container receives only that artifact over stdin and has no network, host mounts, or Docker socket. The sandbox container runs as UID/GID 1000 with a read-only root, bounded no-exec tmpfs, dropped capabilities, `no-new-privileges`, default seccomp, CPU/memory/PID limits, and a fixed profile command. Docker socket access grants broad Docker-daemon control, so the manager remains a highly trusted component.
- `STATIC_INSPECTION` runs without package execution. `INSTALL_BEHAVIOUR` and `IMPORT_SMOKE_TEST` use a fixed harness only for npm and require the optional, locally built `SANDBOX_IMAGE`; the manager never pulls it. The provided pinned runtime image can be built with the PowerShell commands above. `ADVISORY_REACHABILITY`, `COMPATIBILITY_TEST`, PyPI execution, and comprehensive behavior monitoring are not implemented.
- Worker egress is routed through `egress-proxy`, which allows HTTPS CONNECT only to `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`, `api.osv.dev`, and `api.github.com`. Artifact metadata URLs are validated against fixed registry hosts and path policies before requests; arbitrary package metadata URLs are never fetched.
- Archive downloads are capped at 10 MB, archive entries at 2,000, expanded data at 40 MB, individual files at 2 MB, and scanned source files at 500. Only regular files are extracted; links and special files are rejected. Job directories are removed in `finally`.
- The MCP service has no Gemini credentials and communicates with the worker over the private application network. It is also attached to the `mcp-host` bridge so Docker Desktop can publish its loopback-only host port; as a result, the MCP container has outbound network connectivity. Do not treat the bearer token or MCP endpoint as safe for public exposure.
- SQLite reports are shared only between API and MCP. SHA-256 digests detect report payload changes but are not signed attestations.

## Verdicts and limitations

- `ALLOW` means only that the package verifier's required configured checks passed; it is not proof of safety.
- Missing packages and explicit malicious-package markers can result in `BLOCK`.
- Incomplete checks, applicable advisories, missing metadata, suspicious name similarity, or install lifecycle scripts result in `NEEDS_REVIEW`.
- Archive inspection is static and deliberately never imports, installs, tests, or executes package code. A clean static scan does not produce an `ALLOW` verdict.
- Sandbox reports never upgrade a package to `ALLOW`. Lack of observed behavior is inconclusive, and a confirmed OSV advisory is retained regardless of sandbox results. The opt-in benign npm lifecycle smoke test was run inside the disposable container; it does not provide comprehensive behavior monitoring or validate arbitrary packages.
- PyPI wheel archives are not extracted; the current archive inspector supports source `.tar.gz`/`.tgz` artifacts only.
- Dependency-tree analysis checks exact lockfile versions against OSV and registry freshness. It requires npm lockfile integrity fields and SHA-256 `--hash` entries for PyPI requirements; missing integrity, unavailable registry data, or non-latest pinned versions requires review. Reports with no reported advisory are not package safety verdicts.

## CI dependency policy

`.github/workflows/dependency-policy.yml` starts the same Docker worker/proxy/API stack for pull requests that change `package.json`, `package-lock.json`, or `requirements.txt`. The runner forwards the base and proposed manifest/lockfile text; the worker performs all parsing, diffing, and exact-version verification. Changed packages must also have recorded lockfile integrity hashes (npm `integrity` or PyPI requirements `--hash=sha256:`); otherwise they require review and CI fails closed. The check passes only when every changed package returns `ALLOW`, and permits up to 25 changed packages per pull request. The workflow has no Google API key and does not execute the dependencies being checked.

## Agent instructions

Dependency safety instructions are available to Antigravity (`AGENTS.md` and `.agents/rules/package-verification.md`), Cursor (`.cursor/rules/package-verification.mdc`, always applied), and Claude Code (`CLAUDE.md`).

## Tests

```powershell
npm.cmd test
npm.cmd audit --prefix verification-worker
```

The deterministic suite covers mocked registry/OSV results, archive integrity and static inspection, URL allowlisting, dependency-tree parsing, SQLite persistence and integrity checks, MCP bearer validation/tool registration, temp cleanup, API-to-worker forwarding, and Compose isolation rules. It does not claim a live Docker run or a live registry result.
#   p a c k a g e _ i n c e p t i o n  
 