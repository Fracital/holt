# Holt Filter Check REST API

The Holt filter check REST API checks URLs against 43 web filter vendors through a pure C11 engine (`libhw_holt.so`) backed by a 4,096-entry L1 in-memory cache, an L2 Redis cache, pure C11 DNS/HTTP/WebSocket probes, and the optional `holyWisp` Chrome extension runtime.

Production base URL: `https://fracit.al`

Interactive OpenAPI 3.1.0 schema: `GET https://fracit.al/_holt/api/filter/openapi.json`

## Authentication and CORS

| Route group | Auth required | CORS |
| :--- | :--- | :--- |
| `GET/HEAD /_holt/health` | None | Default |
| `GET /_holt/api/filter/openapi.json` | None (public) | `Access-Control-Allow-Origin: *` |
| `GET /_holt/api/filter/vendors` | None (public) | `Access-Control-Allow-Origin: *` |
| `GET /_holt/api/filter/extensions` | None (public) | `Access-Control-Allow-Origin: *` |
| `GET /_holt/api/filter/check` | None (public) | `Access-Control-Allow-Origin: *` |
| `POST /_holt/api/filter/check` | None (public) | `Access-Control-Allow-Origin: *` |
| `POST /_holt/api/filter/bulkcheck` | None (public) | `Access-Control-Allow-Origin: *` |
| `OPTIONS /_holt/api/filter/*` | None (preflight, `204`) | `Access-Control-Allow-Origin: *` |
| `POST /_holt/api/filter/extensions/install` | `X-Holt-License` + `X-BYOD-Token` | `Access-Control-Allow-Origin: *` |
| `POST /_holt/api/filter/extensions/uninstall` | `X-Holt-License` + `X-BYOD-Token` | `Access-Control-Allow-Origin: *` |
| `POST /_holt/api/filter/extensions/policy` | `X-Holt-License` + `X-BYOD-Token` | `Access-Control-Allow-Origin: *` |

All `/_holt/api/filter/*` responses include:

```http
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, POST, OPTIONS
Access-Control-Allow-Headers: Content-Type, X-BYOD-Token, X-Holt-License
Access-Control-Max-Age: 86400
```

Banned client IPs still receive `403 {"error":"banned"}` on `/_holt/*` before any handler runs. Embed and platform endpoints (`/_holt/me`, `/<platform>/_holt/*`) remain gated by `X-Holt-License`.

## Rate limiting

Per-IP token-bucket rate limiting applies to `/_holt/api/filter/check`, `/_holt/api/filter/bulkcheck`, and `/_holt/api/filter/unblocked` (loopback `127.0.0.1`, `::1`, and `::ffff:127.0.0.1` are exempt). Standard and uncached requests use separate buckets:

| Request type | Sustained refill | Burst limit |
| :--- | :--- | :--- |
| Standard (`nocache=false`) | 300 req/min (`5.0/s`) | `120` |
| Uncached (`nocache=true`) | 120 req/min (`2.0/s`) | `40` |

Handled check and bulkcheck responses include both legacy and IETF header names:

```http
X-RateLimit-Limit: 120
X-RateLimit-Remaining: 119
X-RateLimit-Reset: 1
RateLimit-Limit: 120
RateLimit-Remaining: 119
RateLimit-Reset: 1
```

When a bucket is exhausted, the API returns HTTP `429` with CORS headers, `Retry-After: <seconds>`, and:

```json
{"error":"rate limit exceeded","retryAfter":1,"retryAfterSeconds":1}
```

## Endpoints

### `GET /_holt/health`

Returns service health without authentication.

```sh
curl -s https://fracit.al/_holt/health
```

Response (`200 OK`):

```json
{"ok":true,"service":"holt"}
```

### `GET /_holt/api/filter/openapi.json`

Returns the OpenAPI 3.1.0 JSON specification for all filter endpoints.

### `GET /_holt/api/filter/vendors`

Lists all 43 filter vendors with display name, description, role weight, default status, and live provisioning metadata (`configured`, `reason`, `probe`, `auth`).

```sh
curl -s https://fracit.al/_holt/api/filter/vendors
```

Response (`200 OK`):

```json
{
  "count": 43,
  "configuredCount": 29,
  "vendors": [
    {
      "slug": "fortiguard",
      "displayName": "FortiGuard",
      "description": "Check against FortiGuard",
      "roleWeight": 0,
      "defaultEnabled": true,
      "configured": true,
      "reason": "",
      "probe": "fortiguard-api",
      "auth": "none"
    },
    {
      "slug": "palo",
      "displayName": "Palo Alto",
      "description": "Check against Palo Alto",
      "roleWeight": 0,
      "defaultEnabled": true,
      "configured": false,
      "reason": "Needs HOLT_PALO_API_URL and HOLT_PALO_API_KEY (NGFW or Panorama XML API)",
      "probe": "",
      "auth": "none"
    }
  ]
}
```

`auth` is `"none"` for zero-key probes (and when no probe is registered), and `"env"` for probes enabled through environment variables. `reason` is empty when `configured` is `true`.

### `GET /_holt/api/filter/check`

Checks a URL against one vendor or all configured vendors using query parameters.

Parameters:

| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `url` | string | required | Domain or URL to check (for example `example.org` or `https://example.org/path`). |
| `vendor` | string | `all` | `all` or any vendor slug from `/vendors`. |
| `nocache` | boolean | `false` | Set `true` or `1` to bypass L1 and L2 Redis caches. |
| `showms` | boolean | `false` | Include `elapsedMs` per vendor. |
| `expanded` | boolean | `false` | Include `roleWeight` per vendor. |
| `hidden` | boolean | `false` | Passed through to report metadata (used by Discord bots for ephemeral replies). |
| `format` | string | `json` | `json` (default) or `discord` (Discord embed payload). |

### `POST /_holt/api/filter/check`

Checks a URL using a JSON request body. Accepts the same fields as `GET /_holt/api/filter/check`.

Response (`200 OK`, `format: "json"`):

```json
{
  "inputUrl": "example.org",
  "canonicalUrl": "https://example.org/",
  "host": "example.org",
  "cached": false,
  "blocked": 0,
  "total": 29,
  "roleScore": 626,
  "maxRoleScore": 626,
  "classification": "green",
  "results": [
    {
      "vendor": "goguardian",
      "displayName": "GoGuardian",
      "verdict": "allow",
      "category": "Clean (Smart Filter)",
      "categories": ["Other"],
      "cached": false,
      "elapsedMs": 12,
      "source": "goguardian-sf",
      "roleWeight": 189
    }
  ]
}
```

Verdicts:
- `allow`: allowed or clean by the vendor.
- `block`: blocked by the vendor.
- `warn`: paused, caution, challenge wall, or newly observed/dynamic DNS warning. Never cached in L1 or L2.
- `unknown`: unrated, fail-open, or unconfigured.
- `error`: probe transport, timeout, signature, settle, or parse failure (`category` starts with `"Probe error: "`). Never cached in L1 or L2, excluded from `blocked`, `total`, `roleScore`, `maxRoleScore`, and classification, and still emitted as a real row in JSON and Discord output (emoji U+1F7E0 orange circle).

### Chrome CDP probe verdicts

When `HOLT_CDP_URL` is set, the `chrome-cdp` wildcard provider waits for the page to settle before reading it (default 6000 ms budget, 400 ms quiet period, up to 1 continuation control click). A page that does not settle returns `error` (`"Probe error: page did not settle"`), never `allow`. A challenge page returns `warn`, never `allow` and never `block`. When the per-vendor block detector reports a block, its label is returned as `category`. See [FILTER_AND_EXT_RUNTIME.md](FILTER_AND_EXT_RUNTIME.md#page-settling-cdp-probe-behavior) for the full sequence.

Each result includes:
- `category`: the raw vendor category text (or `"Probe error: <short reason>"`).
- `categories`: array of up to 3 normalized category names from the shared Civil vocabulary (`holt_filter_normalize_category`).
- `source`: the probe name that answered (for example `fortiguard-api`, `cisco-doh`, `lightspeed-ws`, `lightspeed-ws-unverified`, `cache`, `ext-runtime`).

Error responses:
- `400 {"error":"invalid request body"}` (empty body or body >= 4096 bytes)
- `400 {"error":"missing url"}`
- `400 {"error":"invalid url or vendor"}`
- `405 {"error":"method not allowed"}`
- `429 {"error":"rate limit exceeded","retryAfter":1,"retryAfterSeconds":1}` (includes `Retry-After`, `X-RateLimit-*`, and `RateLimit-*` headers)

### `POST /_holt/api/filter/bulkcheck`

Checks multiple URLs separated by commas or newlines, paginated by `page` and `pageSize`.

Request fields: `urls` (required), `page` (default `1`), `pageSize` (default `1`), `nocache`, `showms`, `expanded`, `format` (`json` or `discord`), `messageId` (default `"0"`).

### `GET /_holt/api/filter/extensions`

Lists Chrome extensions loaded in the `holyWisp` backend extension runtime.

### Admin extension endpoints

Require both `X-Holt-License` and `X-BYOD-Token`. Missing or invalid credentials return `403`.

- `POST /_holt/api/filter/extensions/install`: `{"dirPath": "/opt/exts/securly", "id": "<optional 32-char override>"}`
- `POST /_holt/api/filter/extensions/uninstall`: `{"id": "<32-char chrome id>"}`
- `POST /_holt/api/filter/extensions/policy`: `{"id": "<32-char chrome id>", "key": "ManagedPolicyKey", "valueJson": "{...}"}`

Each successful mutation clears the L1 filter cache immediately.

## Supported vendors (43)

Live zero-key probes (29):

| Slug | Display name | Role weight | Probe |
| :--- | :--- | ---: | :--- |
| `goguardian` | GoGuardian | 189 | `goguardian-sf` (optional `HOLT_GOGUARDIAN_TOKEN`) |
| `lightspeed` | Lightspeed | 159 | `lightspeed-ws` (`lightspeed-ws-unverified` without OpenSSL) |
| `securly` | Securly | 97 | `securly-broker` |
| `contentkeeper` | ContentKeeper | 0 | `contentkeeper-sync` |
| `linewize` | Linewize | 70 | `linewize-api` (optional `HOLT_LINEWIZE_EMAIL` region discovery) |
| `cisco` | Cisco Umbrella | 26 | `cisco-doh` (UDP `208.67.222.123:53` fallback) |
| `iboss` | iBoss | 0 | `iboss-api` |
| `fortiguard` | FortiGuard | 0 | `fortiguard-api` |
| `lanschool` | LanSchool | 18 | `lanschool-netsweeper` |
| `blocksi` | Blocksi Web | 0 | `blocksi-api` |
| `blocksiai` | Blocksi AI | 0 | `blocksi-api` |
| `aristotlek12` | AristotleK12 | 0 | `aristotle-ws` |
| `senso` | Senso Cloud | 0 | `senso-api` |
| `gaggle` | Gaggle | 0 | `gaggle-api` |
| `symantec` | Symantec | 0 | `norton-safeweb` |
| `smoothwall` | Smoothwall | 0 | `smoothwall-mini` |
| `sophos` | Sophos | 0 | `sophos-sxl4` |
| `deledao` | Deledao | 0 | `deledao-api` |
| `cloudflare` | Cloudflare Families | 30 | `cloudflare-dns` |
| `cleanbrowsing` | CleanBrowsing | 40 | `cleanbrowsing-dns` |
| `adguard` | AdGuard Family | 25 | `adguard-dns` |
| `quad9` | Quad9 Security | 20 | `quad9-dns` |
| `controld` | Control D Family | 20 | `controld-dns` |
| `ultradns` | UltraDNS Family | 20 | `ultradns-dns` |
| `loilo` | LoiLo | 0 | `loilo-fallback` |
| `cira` | CIRA Canadian Shield | 20 | `cira-dns` |
| `yandex` | Yandex Family DNS | 15 | `yandex-dns` |
| `safesurfer` | Safe Surfer DNS | 15 | `safesurfer-dns` |
| `dnsforfamily` | DNS for Family | 15 | `dnsforfamily-dns` |

Credentialed or tenant-gated vendors (14; not live without credentials, see [FILTER_PROVISIONING.md](FILTER_PROVISIONING.md)):

| Slug | Display name | Role weight | Reason |
| :--- | :--- | ---: | :--- |
| `palo` | Palo Alto | 0 | Needs `HOLT_PALO_API_URL` and `HOLT_PALO_API_KEY` (NGFW or Panorama XML API) |
| `dnsfilter` | DNSFilter | 0 | Needs `HOLT_WEBSHRINKER_KEY` and `HOLT_WEBSHRINKER_SECRET` (Webshrinker v3), or `HOLT_DNSFILTER_TOKEN` (guest lookup) |
| `drewcotech-horizon` | DrewcoTech Horizon | 0 | No public API or extension |
| `zscaler` | Zscaler | 0 | Needs `HOLT_ZSCALER_TENANT`, `HOLT_ZSCALER_CLIENT_ID`, `HOLT_ZSCALER_CLIENT_SECRET` (ZIA API) |
| `hapara` | Hapara | 0 | No public categorization API; the extension evaluates teacher-pushed Focus Session lists |
| `prisma` | Prisma Browser | 0 | Needs a Prisma Access Browser tenant; the talon classifier rejects an inactive credential |
| `dyknow` | Dyknow Cloud | 0 | No public categorization API; the extension evaluates teacher-pushed local lists |
| `classlink` | ClassLink | 0 | No public categorization API; the extension posts SSO telemetry only |
| `gopherbuddy` | Gopher Buddy | 0 | Needs a GoGuardian Admin tenant; the categories API rejects an unauthenticated request |
| `impero` | Impero | 0 | No public categorization API; the extension evaluates tutor-pushed lists locally |
| `imtlazarus` | IMTLazarus | 0 | Needs an IMTLazarus district tenant; the endpoint needs a tenant subdomain and device code |
| `interclass` | InterCLASS | 0 | Needs an InterCLASS Filtering Service tenant; the endpoint rejects an unauthenticated request |
| `mobileguardian` | Mobile Guardian | 0 | Needs a Mobile Guardian managed school tenant; no public URL categorization API |
| `netsupport` | NetSupport | 0 | No public categorization API; the extension filters tabs against tutor-pushed lists |

## Caching and classification

- L1 cache: 4,096-entry, 4-way set-associative in-memory table protected by `pthread_rwlock_t`, 60 s TTL.
- L2 cache: shared Redis keys with 300 s TTL. Single-vendor checks use `holt:fcheck:v1:<slug>:<host>`; multi-vendor `all` checks are batched into `holt:fcheck:v1:all:<host>`.
- Single-flight coalescing: concurrent uncached lookups for the same `(vendor, host)` share one upstream probe burst.
- Bypass: `nocache=true` skips both L1 and L2.
- Transient results: `warn` and `error` verdicts are never written to L1 or L2.
- Classifications and Discord embed colors:
  - `green` (`5763719` / `#57F287`): allowed across key weighted filters.
  - `yellow` (`16705372` / `#FEE75C`): mixed or partial blocks.
  - `avoid-newreg` (`16705372` / `#FEE75C`): flagged as newly registered domain.
  - `blocked` (`15548997` / `#ED4245`): hard proxy/filter block.
