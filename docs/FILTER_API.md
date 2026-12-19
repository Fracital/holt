# Holt Filter Check REST API

The Holt filter check REST API checks URLs against 22 web filter vendors through a pure C11 engine (`libhw_holt.so`) backed by a 4,096-entry L1 in-memory cache, an L2 Redis cache, pure C11 DNS/HTTP probes, and the optional `holyWisp` Chrome extension runtime.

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

Banned client IPs still receive `403 {"error":"banned"}` on `/_holt/*` before any handler runs. Embed and platform endpoints (`/_holt/me`, `/<platform>/_holt/*`) remain strictly gated by `X-Holt-License`.

## Rate limiting

Per-IP token-bucket rate limiting applies to `/_holt/api/filter/check` and `/_holt/api/filter/bulkcheck` (loopback `127.0.0.1`, `::1`, and `::ffff:127.0.0.1` are exempt). Standard and uncached requests use separate buckets:

| Request type | Sustained refill | Burst limit |
| :--- | :--- | :--- |
| Standard (`nocache=false`) | 300 req/min (`5.0/s`) | `120` |
| Uncached (`nocache=true`) | 120 req/min (`2.0/s`) | `40` |

Handled check and bulkcheck responses include:

```http
X-RateLimit-Limit: 120
X-RateLimit-Remaining: 119
X-RateLimit-Reset: 1
```

When a bucket is exhausted, the API returns HTTP `429` with CORS headers, `Retry-After: <seconds>`, and:

```json
{"error":"rate limit exceeded","retryAfter":1}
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

```sh
curl -s https://fracit.al/_holt/api/filter/openapi.json
```

### `GET /_holt/api/filter/vendors`

Lists all 22 supported filter vendors with display name, description, role weight, and default status.

```sh
curl -s https://fracit.al/_holt/api/filter/vendors
```

Response (`200 OK`):

```json
{
  "count": 22,
  "configuredCount": 13,
  "vendors": [
    {
      "slug": "goguardian",
      "displayName": "GoGuardian",
      "description": "Check against GoGuardian",
      "roleWeight": 189,
      "defaultEnabled": true,
      "configured": true
    }
  ]
}
```

### `GET /_holt/api/filter/check`

Checks a URL against one vendor or all 22 vendors using query parameters.

Parameters:

| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `url` | string | required | Domain or URL to check (for example `example.org` or `https://example.org/path`). |
| `vendor` | string | `all` | `all` or any vendor slug from `/vendors`. |
| `nocache` | boolean | `false` | Set `true` or `1` to bypass L1 and L2 Redis caches. |
| `showms` | boolean | `false` | Include `elapsedMs` per vendor. |
| `expanded` | boolean | `false` | Include `source` and `roleWeight` per vendor. |
| `hidden` | boolean | `false` | Passed through to report metadata (used by Discord bots for ephemeral replies). |
| `format` | string | `json` | `json` (default) or `discord` (Discord embed payload). |

```sh
curl -s "https://fracit.al/_holt/api/filter/check?url=example.org&vendor=securly&showms=true&expanded=true"
```

### `POST /_holt/api/filter/check`

Checks a URL using a JSON request body. Accepts the same fields as `GET /_holt/api/filter/check`.

```sh
curl -s -X POST https://fracit.al/_holt/api/filter/check \
  -H "Content-Type: application/json" \
  -d '{"url":"example.org","vendor":"all","nocache":false,"showms":true,"expanded":true}'
```

Response (`200 OK`, `format: "json"`):

```json
{
  "inputUrl": "example.org",
  "canonicalUrl": "https://example.org/",
  "host": "example.org",
  "cached": false,
  "blocked": 0,
  "total": 22,
  "roleScore": 0,
  "maxRoleScore": 585,
  "classification": "green",
  "results": [
    {
      "vendor": "goguardian",
      "displayName": "GoGuardian",
      "verdict": "allow",
      "category": "Education",
      "cached": false,
      "elapsedMs": 12,
      "source": "probe",
      "roleWeight": 189
    }
  ]
}
```

Discord embed format (`"format": "discord"`):

```sh
curl -s -X POST https://fracit.al/_holt/api/filter/check \
  -H "Content-Type: application/json" \
  -d '{"url":"example.org","vendor":"all","format":"discord"}'
```

Response (`200 OK`):

```json
{
  "embeds": [
    {
      "author": {
        "name": "Holt Filter Check"
      },
      "title": "example.org",
      "url": "https://example.org/",
      "color": 5763719,
      "description": "> **Status:** 🟢 Clean · **0/13 blocked** (13 live, 9 unconfigured)\n\n**Live Filters**\n🟢 `GoGuardian        ` Allowed (Smart Filter)\n...\n\n**Unconfigured**\n⚪ `DrewcoTech Horizon` Unconfigured\n...",
      "fields": [
        {
          "name": "Public API",
          "value": "```sh\ncurl \"https://fracit.al/_holt/api/filter/check?url=example.org&vendor=all\"\n```"
        }
      ],
      "footer": {
        "text": "Filters use default settings · 0/22 blocked"
      }
    }
  ],
  "components": []
}
```

Discord embed layout (`format: "discord"`):
- Uses a left-aligned status emoji and an 18-character fixed-width monospace vendor column (matching `DrewcoTech Horizon`) so categories align vertically.
- Keeps all 22 vendors visible in two sections when multiple vendors are returned: `Live Filters` and `Unconfigured`.
- Discord bot (`Meal#0242`) attaches `Recheck` (uncached re-scan) and `API Docs` link buttons on completed `/check all` embeds, and `Add to My Apps`, `Add to Server`, and `OpenAPI Spec` link buttons on `/help` and `/invite`. Use `/status` to inspect live engine health, vendor counts, loaded extensions, and rate-limit configuration.

Error responses:
- `400 {"error":"invalid request body"}` (empty body or body >= 4096 bytes)
- `400 {"error":"missing url"}`
- `400 {"error":"invalid url or vendor"}`
- `405 {"error":"method not allowed"}`
- `429 {"error":"rate limit exceeded","retryAfter":1}` (includes `Retry-After` and `X-RateLimit-*` headers)

### `POST /_holt/api/filter/bulkcheck`

Checks multiple URLs separated by commas or newlines, paginated by `page` and `pageSize`.

Request fields:

| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `urls` | string | required | Comma, space, or newline separated list of URLs. |
| `page` | integer | `1` | 1-based page number (clamped to `[1, totalPages]`). |
| `pageSize` | integer | `1` | Number of URLs per page. |
| `nocache` | boolean | `false` | Bypass L1 and L2 Redis caches. |
| `showms` | boolean | `false` | Include `elapsedMs` per vendor. |
| `expanded` | boolean | `false` | Include `source` and `roleWeight` per vendor. |
| `format` | string | `json` | `json` or `discord` (returns embed + pagination buttons). |
| `messageId` | string | `"0"` | Token placed in Discord button `custom_id` values (`bp:<messageId>`, `bn:<messageId>`). |

```sh
curl -s -X POST https://fracit.al/_holt/api/filter/bulkcheck \
  -H "Content-Type: application/json" \
  -d '{"urls":"example.org,iana.org","page":1,"pageSize":1,"format":"discord","messageId":"abc123"}'
```

Response (`200 OK`, `format: "json"`):

```json
{
  "totalUrls": 2,
  "page": 1,
  "pageSize": 1,
  "totalPages": 2,
  "items": [ { "...": "same schema as /check" } ]
}
```

### `GET /_holt/api/filter/extensions`

Lists Chrome extensions currently loaded in the `holyWisp` backend extension runtime.

```sh
curl -s https://fracit.al/_holt/api/filter/extensions
```

Response (`200 OK`):

```json
{
  "count": 0,
  "extensions": []
}
```

### Admin extension endpoints

These endpoints require both `X-Holt-License` (valid Holt license JWT when licensing is enabled) and `X-BYOD-Token`. Missing or invalid credentials return `403`.

- `POST /_holt/api/filter/extensions/install`
  - Body: `{"dirPath": "/opt/exts/securly", "id": "<optional 32-char override>"}`
  - Returns `200 {"ok":true,"id":"<32-char chrome id>"}`, `400` on invalid manifest/path, or `501` if extension runtime is unavailable.
- `POST /_holt/api/filter/extensions/uninstall`
  - Body: `{"id": "<32-char chrome id>"}`
  - Returns `200 {"ok":true,"id":"..."}` or `404 {"error":"extension not found"}`.
- `POST /_holt/api/filter/extensions/policy`
  - Body: `{"id": "<32-char chrome id>", "key": "ManagedPolicyKey", "valueJson": "{...}"}`
  - Returns `200 {"ok":true,"id":"...","key":"..."}` or `400 {"error":"policy seed failed"}`.

Each successful mutation clears the L1 filter cache immediately so subsequent checks reflect the updated extension rules.

## Supported vendors (22)

| Slug | Display name | Role weight | Default enabled |
| :--- | :--- | ---: | :--- |
| `goguardian` | GoGuardian | 189 | yes |
| `lightspeed` | Lightspeed | 159 | yes |
| `securly` | Securly | 97 | yes |
| `contentkeeper` | ContentKeeper | 0 | yes |
| `linewize` | Linewize | 70 | yes |
| `cisco` | Cisco Umbrella | 26 | yes |
| `iboss` | iBoss | 0 | yes |
| `fortiguard` | FortiGuard | 0 | yes |
| `lanschool` | LanSchool | 18 | yes |
| `palo` | Palo Alto | 0 | yes |
| `blocksi` | Blocksi Web | 0 | yes |
| `blocksiai` | Blocksi AI | 0 | yes |
| `aristotlek12` | AristotleK12 | 0 | yes |
| `senso` | Senso Cloud | 0 | yes |
| `gaggle` | Gaggle | 0 | yes |
| `dnsfilter` | DNSFilter | 0 | yes |
| `symantec` | Symantec | 0 | yes |
| `smoothwall` | Smoothwall | 0 | yes |
| `sophos` | Sophos | 0 | yes |
| `deledao` | Deledao | 0 | yes |
| `drewcotech-horizon` | DrewcoTech Horizon | 0 | yes |
| `zscaler` | Zscaler | 0 | yes |

## Caching and classification

- **L1 cache**: 4,096-entry, 4-way set-associative in-memory table protected by `pthread_rwlock_t`, 60 s TTL.
- **L2 cache**: shared Redis keys with 300 s TTL. Single-vendor checks use `holt:fcheck:v1:<slug>:<host>`; multi-vendor `all` checks are batched into `holt:fcheck:v1:all:<host>`.
- **Single-flight coalescing**: concurrent uncached lookups for the same `(vendor, host)` share one upstream probe burst.
- **Live probe coverage**: 13/22 vendors have live zero-key C11 probes (including GoGuardian smart-filtering, Sophos SXL4 protobuf at `https://4.sophosxl.net/lookup`, and Symantec / Norton Safe Web JSON API `norton-safeweb` at `https://safeweb.norton.com/safeweb/sites/v1/details?url=<host>&insert=0` over WARP `SO_MARK`, zero CAPTCHA/Turnstile). The remaining 9 (`palo`, `zscaler`, `smoothwall`, `dnsfilter`, `iboss`, `lanschool`, `contentkeeper`, `gaggle`, `drewcotech-horizon`) are gated by CAPTCHA/WAF, paid/private keys, dead hosts, or lack a public lookup API. The optional CDP extension bridge caches target discovery for 30 s and limits concurrency to 4 tabs.
- **Auto-loaded extensions**: `HOLT_EXT_AUTO_DIR` (default `/opt/holt/extensions`) auto-loads up to 64 unpacked Chrome Web Store vendor extensions (`goguardian`, `contentkeeper`, `iboss`, `lanschool`, `smoothwall`, `sophos`, `symantec`, `symantec-bp`).
- **Bypass**: `nocache=true` skips both L1 and L2.
- **Errors**: transient `warn` verdicts are never written to L1 or L2.
- **Classifications and Discord embed colors**:
  - `green` (`5763719` / `#57F287`): allowed across key weighted filters.
  - `yellow` (`16705372` / `#FEE75C`): mixed or partial blocks.
  - `avoid_newreg` (`16705372` / `#FEE75C`): flagged as newly registered domain.
  - `blocked` (`15548997` / `#ED4245`): hard proxy/filter block.
