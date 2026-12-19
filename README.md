# holt

The community chatbox as a standalone service, embedded by platforms through an iframe. Platforms
(abulxt, Abstract AI, partner sites, …) keep their own accounts and vouch for users with a short-lived
signed token; holt owns channels, messages, moderation and the Discord bridge. Every account action
in holt sends the user to the platform's own pages.

Read `docs/PLAN.md` first. `AGENTS.md` has the rules for agents working here; `VENDOR.md` explains
the client-protection pipeline borrowed from abulxt.

## Install (Linux, macOS, Windows)

Requires Node.js 20+.

Linux, macOS, WSL, and Git Bash:

```sh
curl -fsSL https://raw.githubusercontent.com/Fracital/holt/main/install.sh | sh
```

Windows (PowerShell 5.1+ or 7+):

```powershell
irm https://raw.githubusercontent.com/Fracital/holt/main/install.ps1 | iex
```

This installs the `holt` CLI and `holt-mcp` server under `~/.holt` (`%USERPROFILE%\.holt` on Windows), places launchers in `~/.local/bin` (`%USERPROFILE%\.holt\bin` added to User `PATH` on Windows), and installs Bash completion for all commands and 22 vendor slugs.

Common commands:

```sh
holt check example.org
holt check pornhub.com --vendor lightspeed
holt check example.org --expanded            # show unconfigured vendors too
holt bulkcheck "example.org,iana.org" --page 1
holt vendors
holt health
holt update
holt mcp                                     # start holt-mcp stdio server
```

Installer overrides (environment variables or flags after `sh -s --`):
- `HOLT_HOME` / `--home <dir>` (default `~/.holt`)
- `HOLT_BIN_DIR` / `--bin-dir <dir>` (default `~/.local/bin` on POSIX, `%USERPROFILE%\.holt\bin` on Windows)
- `HOLT_NO_MODIFY_PATH=1` / `--no-path`
- `HOLT_NO_COMPLETIONS=1` / `--no-completions`
- `HOLT_API_URL` (override API base URL; default `https://fracit.al`)

Docs:
- Filter REST API reference: [`docs/FILTER_API.md`](docs/FILTER_API.md)
- `holt-mcp` admin and Discord MCP tools: [`docs/HOLT_MCP.md`](docs/HOLT_MCP.md)

## Layout

| Path | What it is |
|------|-----------|
| `main/` | The deployable app: what lands in `/opt/holt` on amph. |
| `main/src/server/` | The service (`holt-service.ts`), platform registry, identity tokens, sessions. |
| `main/src/embed/` | The embed page client (React), compiled to shield bytecode. |
| `main/loader/holt-embed.js` | The loader script partners include. Served as written (a public SDK). |
| `main/src/server/shield/`, `main/src/lib/holy-*`, `main/src/components/common/Holy*`, `scripts/*.mjs` | The client-protection pipeline (from abulxt originally; holt's own, see VENDOR.md). |
| `scripts/canary-list.json` | holt's canaries. |
| `deploy/holt.service` | systemd unit. |

## Working

```sh
cd main && npm ci && cp config.example.js config.js   # fill in secrets; config.js is gitignored
cd .. && make build    # Vite build -> obfuscator -> canary check (exit 2 on a leak) -> dist refs
make check             # typecheck + tests
make e2e               # build, then load the compiled embed in Chrome, framed cross-site
cd main && npm run holt   # 127.0.0.1:8830; serves main/dist, so build first
```

Routes today: `GET /healthz`, `GET /holt-embed.js`, `GET /embed?platform=<id>`, the compiled assets,
`POST /api/session`, `GET /api/me`. The chat itself arrives in later phases.

Public filter check REST API (C11 `libhw_holt.so`, 15/22 live zero-key probes including GoGuardian smart-filtering, Sophos SXL4, Symantec / Norton Safe Web, iBoss, and LanSchool Netsweeper): `GET /_holt/api/filter/vendors` (reports `configuredCount` and per-vendor `configured`),
`GET|POST /_holt/api/filter/check`, `POST /_holt/api/filter/bulkcheck`,
`GET /_holt/api/filter/extensions`, and `GET /_holt/api/filter/openapi.json`.
Per-IP rate limits are 300 req/min (burst 120) standard and 120 req/min (burst 40) with `nocache=true`,
reporting `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset` headers (HTTP `429` with `Retry-After` when exhausted).
Full reference: `docs/FILTER_API.md`.

Discord bot commands (`fracital/bot-c`, `Meal#0242`, 14 global commands): `/check`, `/bulkcheck` (supports optional `file:` `.txt` attachment up to 32 KB / 25 URLs, Redis pagination `fb:bulk:<token>` TTL 900 s),
`Check URLs` message context menu (`type: 3`), `/help`, `/invite`, and `/status`. All are user-installable and work in servers, DMs, and group DMs.
Completed `/check all` embeds use an aligned 18-character fixed-width vendor column grouped into `Live Filters` and `Unconfigured` sections, include `Cached · ` in the footer when all 22 rows are cached (plus `[source]` when `expanded` is enabled), and attach `Recheck` and `API Docs` buttons. `/help` and `/invite` include link buttons (`Add to My Apps`, `Add to Server`, `OpenAPI Spec`).

## Embedding (for a partner)

**The simple way: two proxy rules on your site.** Full guide in `docs/EMBEDDING.md`.

```nginx
location /chat/api/ { proxy_pass http://127.0.0.1:3000/api/; }   # your own user-state endpoint
location /chat/     { proxy_pass https://holt.abstracteducation.loan/<platform-id>/; proxy_ssl_server_name on;
                      proxy_set_header X-Holt-License "<license>"; }
```

holt asks your `/chat/api/me` who the visitor is, with the cookies the browser sent, server to server.

**Iframe embedding, for sites that cannot proxy:**

```html
<script src="https://HOLT_ORIGIN/holt-embed.js"></script>
<script>
  Holt.mount({
    origin: 'https://HOLT_ORIGIN',
    platform: 'your-platform-id',
    container: document.getElementById('chat'),
    getToken: () => fetch('/api/holt-token', { credentials: 'include' }).then((r) => (r.ok ? r.text() : null)),
  })
</script>
```

Your backend's `/api/holt-token` returns an HS256 JWT signed with your platform secret. The claims
are in `docs/PLAN.md` under "Onboarding a platform".
