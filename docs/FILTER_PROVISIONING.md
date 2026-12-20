# Filter provisioning guide

Official provisioning, API access, and environment variables for web filter vendors in Holt (as of 2026-12-19).

Holt defines 43 vendors. 29 have live zero-key C11 probes (`goguardian`, `lightspeed`, `securly`, `contentkeeper`, `linewize`, `cisco`, `iboss`, `fortiguard`, `lanschool`, `blocksi`, `blocksiai`, `aristotlek12`, `senso`, `gaggle`, `symantec`, `smoothwall`, `sophos`, `deledao`, `cloudflare`, `cleanbrowsing`, `adguard`, `quad9`, `controld`, `ultradns`, `loilo`, `cira`, `yandex`, `safesurfer`, `dnsforfamily`). The remaining 14 need credentials or a tenant (`palo`, `dnsfilter`, `drewcotech-horizon`, `zscaler`, `hapara`, `prisma`, `dyknow`, `classlink`, `gopherbuddy`, `impero`, `imtlazarus`, `interclass`, `mobileguardian`, `netsupport`) and stay dark until their environment variables or tenant accounts exist.

`contentkeeper` and `gaggle` answer without credentials: the ContentKeeper probe derives its key from the fixed client password the product ships with, and the Gaggle guest category API is public. `smoothwall` reads an offline mini-blocklist. `loilo` uses the public fallback categorization endpoint, where the `can` field is the block signal and `can: false` means blocked. `dnsfilter` claims a slot only when Webshrinker credentials are absent and the guest lookup path is used.

Unconfigured vendors are hidden from `/check all` and `/bulkcheck` responses and excluded from `total` counts. `GET /_holt/api/filter/vendors` reports `configured`, `reason`, `probe`, and `auth` for every vendor, and an explicit single-vendor lookup (`vendor=<slug>`) returns that vendor's status.

Probe failures return `verdict: "error"` with `category: "Probe error: <short reason>"`. Holt never submits CAPTCHAs, never strips DOM fields, and never calls WAF-blocked public portals (`urlfiltering.paloaltonetworks.com`, `sitereview.zscaler.com`, or unregistered DNSFilter IPs `103.247.36.36` / `103.247.37.37`).

## Environment variables

| Vendor | Env vars | What it buys |
| :--- | :--- | :--- |
| `palo` | `HOLT_PALO_API_URL`, `HOLT_PALO_API_KEY` | Official NGFW or Panorama XML API (`GET <url>/api/?type=op&cmd=<test><url><host></url></test>&key=<key>`). Registers `palo-xml-api` with `auth: "env"`. |
| `zscaler` | `HOLT_ZSCALER_TENANT`, `HOLT_ZSCALER_CLIENT_ID`, `HOLT_ZSCALER_CLIENT_SECRET` | Official ZIA Cloud Service API (OAuth2 client credentials to `/oauth2/v1/token`, then `POST /api/v1/urlLookup`). Registers `zscaler-zia-api` with `auth: "env"`. |
| `dnsfilter` | `HOLT_WEBSHRINKER_KEY`, `HOLT_WEBSHRINKER_SECRET` | Official Webshrinker Website Category API v3 (`GET https://api.webshrinker.com/categories/v3/<urlsafe_b64_url>` with HTTP Basic auth). Registers `webshrinker-v3` with `auth: "env"`. |
| `hapara` | `HOLT_HAPARA_EMAIL` | Hapara Highlights student config (`/admin/config/highlights`), state (`/hlstate/student/state`), and `HLBusURL` WebSocket (8 s cap). Registers `hapara-api` with `auth: "env"`. |
| `goguardian` | `HOLT_GOGUARDIAN_TOKEN` | Optional bearer token for the full-category path (`https://panther.goguardian.com/api/v1/ext/filter/url`). Falls back to smart-filter models when absent or rejected. |
| `linewize` | `HOLT_LINEWIZE_EMAIL` | Optional student email for regional discovery across `beta-1`, `sit`, `syd-1`, `syd-2`, `uk-1`, `us-1` (`/get/configuration/userid` and `/get/configuration/chrome-extension` with `X-Actor-Id`). Falls back to `mvgateway.syd-1.linewize.net`. |
| `securly` | `HOLT_SECURLY_EMAIL` | Optional school email for Securly cluster discovery (`crextn/cluster`). Extension version is fetched from `update-manifest.xml` (highest semver, 6 h cache). |
| `iboss` | `HOLT_IBOSS_SECURITY_KEY` (or `IBOSS_SECURITY_KEY`), `HOLT_IBOSS_CLUSTER`, `HOLT_IBOSS_EMAIL` | Overrides the default iBoss cloud key, cluster host, and email for `performUrlFiltering`. Intrinsic bypass and allow domains short-circuit before the cloud call. |
| `lanschool` | `HOLT_LANSCHOOL_HOST` (or `CIVIL_REP_LANSCHOOL_URL`) | Overrides the default Netsweeper node (`https://filter.wavenetcloud.netsweeper.com:3431`). |
| `aristotlek12` | `HOLT_ARISTOTLE_HOST`, `HOLT_ARISTOTLE_SECRET` | Overrides the default Aristotle K12 WebSocket host and agent secret. |
| `cdp` | `HOLT_CDP_URL` | Optional Chrome DevTools Protocol base URL for wildcard fallback (`chrome-cdp`). No default; provider does not register when unset. |
| `extensions` | `HOLT_EXT_AUTO_DIR` | Directory of unpacked vendor extension bundles to auto-load at init (`auto_load_ext_dir()` in `src/c/hw_module.c`). Defaults to `/opt/holt/extensions`; empty or `"none"` disables it. |
| `guard` | `HOLT_GUARD_IP_ALLOW` | Comma-separated IPv4 addresses and CIDR blocks whose clients bypass the guard challenge (`src/c/guard_ip_allow.c`). No default; empty when unset. |
| `warp` | `HOLT_WARP_DISABLE`, `HOLT_WARP_STATE_PATH` | Disables or relocates WARP `SO_MARK` fwmark selection (default `/run/abulxt-edge-router/warp.json`). |

### `HOLT_CDP_URL`

- Purpose: base URL of a Chrome DevTools Protocol endpoint. When set and non-empty, `holt` registers the wildcard filter provider (`*`, probe name `chrome-cdp`, implemented by `chrome_cdp_probe_check` in `src/c/filter_vendor_probes.c`) that drives real Chrome to load a page and classify the result.
- Default: no default; the provider does not register at all when unset or empty.
- Format: HTTP base URL pointing at Chromium's `--remote-debugging-port` listener.
- Example: `http://127.0.0.1:9222`

### `HOLT_EXT_AUTO_DIR`

- Purpose: directory of unpacked vendor extension bundles to auto-load on startup. Implemented by `auto_load_ext_dir()` in `src/c/hw_module.c` (line 974). It walks direct subdirectories, checks for a readable `manifest.json` in each one, and installs each bundle through the extension runtime registry.
- Default: `/opt/holt/extensions`. Setting it to an empty string or `none` disables auto-loading.
- Format: filesystem directory path containing one subdirectory per unpacked extension bundle.
- Example: `/opt/holt/extensions`

### `HOLT_GUARD_IP_ALLOW`

- Purpose: comma-separated list of IPv4 addresses and CIDR blocks whose clients bypass the guard challenge page. Implemented in `src/c/guard_ip_allow.c` (`include/holt/guard_ip_allow.h`). Consulted in `src/c/guard_routes.c` (line 412), where `ip_allowed` feeds the `decision = "allow"` branch instead of `"challenge"`.
- Default: no default; feature disabled when unset or when every entry is malformed (zero entries loaded).
- Format: comma-separated IPv4 dotted-quad addresses (treated as `/32`) and IPv4 CIDR blocks with prefix lengths `1` to `32`, up to 256 entries. Leading and trailing spaces or tabs around each entry are trimmed. IPv4-mapped IPv6 client addresses such as `::ffff:203.0.113.7` are accepted and compared as IPv4 for dual-stack sockets.
- Safety rules: a malformed entry or a `/0` prefix is ignored rather than widening the allowlist. The allowlist bypasses the challenge only; a held or pinned client, permanent decoy referer, filter vendor referer, decoy cookie, or obvious scraper (without verified crawler status) still receives `"cover"`.
- Example: `203.0.113.7,198.51.100.0/24`

## Vendors without a public lookup API

### ContentKeeper / Impero (`contentkeeper`)

Needs an Impero tenant and API key; no public categorization endpoint is documented.

### Smoothwall / Qoria (`smoothwall`)

Needs a managed tenant `TenantId` and client serial (UNCL) from MDM enrollment.

### Gaggle (`gaggle`)

No public URL API; district-level Google Workspace or Microsoft 365 integration only.

### DrewcoTech Horizon (`drewcotech-horizon`)

No public API or Chrome Web Store extension.

## LanSchool Air note

LanSchool Air is not implementable server-side because its URL verdict depends on a local Chrome native-messaging host running on the managed device. Do not add a separate LanSchool Air vendor entry that can only ever report unconfigured. The existing `lanschool` entry uses the Netsweeper node protocol.

## Lightspeed signature verification

Lightspeed replies are verified with Ed25519 over recursive UTF-16-sorted canonical JSON using the public key `EL37vf6CEFtOP+141jvhQhNmHTQtQovjLxdTPBlZYTw=` when Holt is compiled with `HOLT_HAVE_OPENSSL=1` and linked against `OpenSSL::Crypto`. When OpenSSL is not compiled in, the probe still runs and sets `source` to `"lightspeed-ws-unverified"`.
