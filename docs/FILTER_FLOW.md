# Holt filter engine architecture and flow

Last verified: 2026-12-20.

This document maps the C11 web filter checking engine in `/home/dev/src/holt/src/c/` and its public header `/home/dev/src/holt/include/holt/filter_check.h`.

## Request and evaluation flow

```mermaid
flowchart TD
    A["HTTP request (/_holt/api/filter/*)"] --> B["holt_on_http (holt.c:380)"]
    B -->|"/_holt/health"| H["200 OK JSON (holt.c:519)"]
    B -->|"IP banned"| BAN["403 banned (holt.c:527)"]
    B -->|"/_holt/api/filter/*"| C["holt_filter_handle_http (filter_check.c:2975)"]
    C --> D["filter_handle_http_inner (filter_check.c:2607)"]
    D -->|"OPTIONS"| OPT["204 + CORS (filter_check.c:2611)"]
    D -->|"Guard routes"| GRD["holt_guard_handle_http (guard_routes.c:140)"]
    D -->|"/unblocked or /recommend"| UNB["filter_handle_unblocked_route (filter_check.c:2425)"]
    D -->|"/check or /bulkcheck"| RL["filter_ratelimit_check (filter_check.c:2148)"]
    RL -->|"Tokens < 1.0"| R429["429 + Retry-After + RateLimit-* headers"]
    RL -->|"Allowed"| ENT{"Endpoint"}
    ENT -->|"/bulkcheck"| BLK["holt_filter_bulk_check (filter_check.c:1637)"]
    BLK -->|"Paginated loop per URL"| CHK["holt_filter_check (filter_check.c:1368)"]
    ENT -->|"/check"| CHK
    CHK --> CAN["holt_filter_canonicalize_url (filter_check.c:780)"]
    CAN -->|"Invalid URL or vendor"| E400["Return -1 -> HTTP 400"]
    CAN -->|"Valid"| NC{"nocache == 1?"}
    NC -->|"No"| L1R["L1 rwlock rdlock + l1_read_locked (filter_check.c:1413)"]
    L1R -->|"All hit"| L1HIT["cached=1 -> holt_filter_classify_report -> return 0"]
    L1R -->|"Misses"| SF["Singleflight slot lookup (filter_check.c:1439)"]
    SF -->|"Follower"| SFW["Wait on sf_cv, copy leader_rep, return leader_rc"]
    SF -->|"Leader or slot busy"| L2R{"vendor_scope == -1 and nl1_miss >= 2?"}
    L2R -->|"Yes"| L2B["cache_read_all_bundle (filter_check.c:930)"]
    L2R -->|"No"| L2S["cache_read per miss (filter_check.c:885)"]
    L2B --> L1B["Backfill L2 hits to L1 (filter_check.c:1499)"]
    L2S --> L1B
    NC -->|"Yes"| SNAP["Snapshot providers and ext_ops (filter_check.c:1511)"]
    L1B -->|"nprobe > 0"| SNAP
    L1B -->|"nprobe == 0"| CLS["holt_filter_classify_report (filter_check.c:1040)"]
    SNAP --> PAR{"parallel && nprobe >= 2 && has_provider?"}
    PAR -->|"Yes"| INF{"uncached_inflight >= 24?"}
    INF -->|"Yes"| E503["Release sf slot, return -2 -> HTTP 503"]
    INF -->|"No"| POOL["dispatch_parallel_batch (filter_check.c:1315)"]
    PAR -->|"No"| SEQ["Sequential loop -> eval_one_vendor (filter_check.c:1573)"]
    POOL --> EV["eval_one_vendor (filter_check.c:1147)"]
    SEQ --> EV
    EV -->|"1. per_vendor[id].ops.check"| P1{"Result"}
    P1 -->|"rc == 0 & BLOCK/WARN/UNKNOWN"| DONEV["Record elapsed_ms"]
    P1 -->|"rc == 0 & ALLOW"| EXT1["Override if ext_ops.match_vendor blocks (filter_check.c:1177)"]
    P1 -->|"rc != 0"| PERR["HOLT_VERDICT_ERROR (filter_check.c:1163)"]
    P1 -->|"No per-vendor provider"| EXT2["2. ext_ops.match_vendor (filter_check.c:1190)"]
    EXT2 -->|"No match"| FB["3. fallback.ops.check (filter_check.c:1205)"]
    FB -->|"None active"| UNC["HOLT_VERDICT_UNKNOWN / Unconfigured (filter_check.c:1222)"]
    EXT1 --> DONEV
    PERR --> DONEV
    UNC --> DONEV
    DONEV --> CW{"nocache == 0?"}
    CW -->|"Yes"| CWR["Write L1 + L2 Redis, skip WARN and ERROR (filter_check.c:1580)"]
    CW -->|"No"| CLS
    CWR --> CLS
    CLS --> SFD["Publish leader_rep, wake sf_cv, return 0 (filter_check.c:1621)"]
    SFD --> SER["Serialize JSON or Discord embed -> HTTP 200"]
```

## Filter subsystem file map

All filter C sources live under `/home/dev/src/holt/src/c/`.

| File | Size (bytes) | Lines | Role |
| --- | ---: | ---: | --- |
| `filter_check.c` | 116,932 | 2,982 | Core engine, vendor table, L1/L2 cache, singleflight, worker pool, rate limiter, classifier, category normalizer, JSON and Discord serializers, HTTP handlers |
| `filter_vendor_probes.c` | 230,011 | 6,936 | Live vendor probe implementations (DNS, DoH, HTTPS, WebSocket, MessagePack, CDP fallback) and `holt_filter_install_live_probes()` |
| `filter_probes.c` | 13,362 | 447 | Pure C11 RFC 1035 UDP DNS A-record query builder, response parser, and `holt_filter_register_dns_probe()` |
| `filter_block_detect.c` | 19,611 | 535 | Block-page URL/body matcher and captcha/challenge detector shared by probes |
| `filter_settle.c` | 20,053 | 651 | CDP page-settling wait loop and safe continuation planner |
| `filter_probe_barracuda.c` / `.h` | 12,844 / 1,947 | 418 / 55 | Barracuda Central public web reputation form probe (zero-key) |
| `filter_probe_classlink.c` / `.h` | 12,698 / 4,755 | 395 / 110 | ClassLink Analytics+ credential-gated ingest probe (returns UNKNOWN; telemetry-only) |
| `filter_probe_drewcotech.c` / `.h` | 12,002 / 2,537 | 442 / 70 | DrewcoTech Horizon public `hrzn.php` JSON probe (zero-key) |
| `filter_probe_dyknow.c` / `.h` | 22,141 / 5,150 | 709 / 119 | Dyknow Cloud blocking-plan evaluator and OAuth/Core API probe (credential-gated) |
| `filter_probe_hapara.c` / `.h` | 27,235 / 6,053 | 882 / 141 | Hapara Highlights session state and HLBus WebSocket probe (credential-gated) |
| `filter_probe_impero.c` / `.h` | 25,768 / 6,311 | 770 / 143 | Impero Backdrop MV3 policy parser and live WebSocket hub probe (credential-gated) |
| `filter_probe_imtlazarus.c` / `.h` | 11,808 / 2,328 | 409 / 65 | IMTLazarus offline category list suffix matcher from on-disk extension bundle (zero-key) |
| `filter_probe_interclass.c` / `.h` | 19,229 / 2,652 | 625 / 78 | InterCLASS Filtering Service `url_check/v3` JSON probe (zero-key) |
| `filter_probe_mobileguardian.c` / `.h` | 14,769 / 4,405 | 482 / 106 | Mobile Guardian `urlIsAllowed` API probe (credential-gated) |
| `filter_probe_netsupport.c` / `.h` | 24,407 / 4,991 | 804 / 112 | NetSupport `classroom.cloud` and NetSupport School Student filter probe (credential-gated) |
| `filter_probe_prisma.c` / `.h` | 17,881 / 4,517 | 556 / 109 | Prisma Access Browser PANW AUF URL lookup probe (credential-gated) |
| `filter_probe_zscaler.c` / `.h` | 16,632 / 4,355 | 536 / 107 | Zscaler ZIA OneAPI OAuth2 + `urlLookup` probe (credential-gated) |

Integration callers in `/home/dev/src/holt/src/c/`:
- `holt.c` (25,790 B, 739 lines): `holt_on_http()` dispatches `/_holt/health` and `/_holt/api/filter/*`.
- `hw_module.c` (49,917 B, 1,382 lines): `mod_init()` wires the extension bridge and calls `holt_filter_install_live_probes()`.
- `guard_routes.c` (46,471 B, 1,196 lines): `holt_guard_handle_http()` handles `/_holt/api/filter/detect.js`, `/_holt/api/filter/extensions/catalog`, and `/_holt/api/filter/detect`.

## Engine flow details

1. **URL canonicalization**: `holt_filter_canonicalize_url()` (`filter_check.c:780`) trims ASCII whitespace, rejects empty strings or inputs `>= 500` bytes, prepends `https://` when no scheme precedes `/`, `?`, or `#`, lowercases scheme and host, strips `user@` authority prefixes and trailing host dots, validates hostname or `[IPv6]` characters, and appends a trailing `/` when no path/query/fragment is present.
2. **Vendor selection**: `holt_filter_check()` (`filter_check.c:1368`) maps `NULL`, `""`, or `"all"` (case-insensitive) to all 44 vendors (`vendor_scope = -1`), or looks up a single slug with `holt_filter_find_vendor()` (`filter_check.c:282`), returning `-1` on unknown slugs.
3. **L1 cache lookup**: When `nocache == 0`, `holt_filter_check()` takes a shared read lock on `eng->l1_rw` (`filter_check.c:1413`) and calls `l1_read_locked()` (`filter_check.c:577`) for every target vendor. If `nl1_miss == 0`, it sets `out->cached = 1`, calls `holt_filter_classify_report()`, and returns `0`.
4. **Singleflight coalescing**: On L1 misses with `nocache == 0` (`filter_check.c:1439`), the engine hashes `(vendor_scope, host)` into `eng->sf_slots[256]` via `sf_hash_key()` (`filter_check.c:1357`). A follower matching `(active, in_flight, vendor_scope, host)` increments `readers`, waits on `sf_cv`, copies `*leader_rep` (preserving its own `showms`, `expanded`, and `hidden` flags), decrements `readers`, and returns `leader_rc`. A leader claims an inactive slot and later publishes `leader_rep` and wakes waiters (`filter_check.c:1621`), blocking until `readers == 0` before releasing the slot.
5. **L2 Redis lookup**: For `vendor_scope == -1` and `nl1_miss >= 2`, the engine performs one batched GET via `cache_read_all_bundle()` (`filter_check.c:930`); otherwise it calls `cache_read()` (`filter_check.c:885`) per missed vendor. Any L2 hits are written back into L1 under `l1_rw` write lock (`filter_check.c:1499`).
6. **Per-vendor probe loop**: When `nprobe > 0`, the engine snapshots `per_vendor`, `fallback`, `ext_ops`, and `parallel` under `eng->mu` (`filter_check.c:1511`). If `parallel && nprobe >= 2 && has_provider`, it increments atomic `uncached_inflight` (`filter_check.c:1538`). If `prev_inflight >= 24` (`HOLT_FILTER_MAX_UNCACHED_INFLIGHT`), it decrements the counter, releases the singleflight slot with `leader_rc = -2`, and returns `-2` (mapped to HTTP 503 with `Retry-After: 1`). Otherwise it runs `dispatch_parallel_batch()` (`filter_check.c:1315`) across a lazy 31-thread pool (`HOLT_FILTER_MAX_WORKERS - 1`) plus the calling thread as worker 0. Non-parallel or single-probe checks run sequentially (`filter_check.c:1573`).
7. **Single-vendor dispatch**: `eval_one_vendor()` (`filter_check.c:1147`) runs in strict precedence order:
   - Per-vendor provider `per_vendor[info->id].ops.check`. If it returns `0` with `HOLT_VERDICT_ALLOW` and an extension bridge is attached, `ext_ops.match_vendor` is still checked so a tenant extension block overrides a generic allow (`filter_check.c:1177`). If `ops.check` returns non-zero, the error path sets `HOLT_VERDICT_ERROR` and category `"Probe error: upstream failure"` unless the probe already wrote a `"Probe error:"` prefix (`filter_check.c:1163`).
   - Extension runtime `ext_ops.match_vendor` if unresolved (`filter_check.c:1190`).
   - Wildcard fallback provider `fallback.ops.check` if unresolved (`filter_check.c:1205`), with the same error handling.
   - Unconfigured path if still unresolved (`filter_check.c:1222`): sets `HOLT_VERDICT_UNKNOWN`, category `"Unconfigured"`, source `"unconfigured"`, and returns `resolved = 0` so unconfigured results are not cached.
8. **Cache write-back**: When `nocache == 0`, resolved results are written to L1 (`l1_write_locked()`, `filter_check.c:598`) and to L2 Redis (`cache_write_all_bundle()` for multi-vendor all-checks with `nprobe >= 2`, or `cache_write()` per vendor). Both L1 and L2 skip `HOLT_VERDICT_WARN` and `HOLT_VERDICT_ERROR`.
9. **Role score and classification**: `holt_filter_classify_report()` (`filter_check.c:1040`) iterates `report->results[]`:
   - Skips `HOLT_VERDICT_ERROR` entries entirely.
   - Counts non-unconfigured entries toward `evaluated_count` (`total_count` for multi-vendor reports; single-vendor reports use `0` on `HOLT_VERDICT_ERROR`, else `1`).
   - For any vendor with `role_weight > 0`, adds `role_weight` to `max_role_score`, and adds `role_weight` to `role_score` only when `verdict == HOLT_VERDICT_ALLOW`.
   - Counts `verdict == HOLT_VERDICT_BLOCK` into `blocked_count`.
   - Scans `category` against `HARD_KW` (on 9 hard vendors: FortiGuard, Palo Alto, Cisco, Securly, Sophos, DNSFilter, Lightspeed, GoGuardian, iBoss), `BLOCK_KW` (all vendors), `NEWREG_KW`, and `PARKED_KW` (with `risk_parked` on 6 risk vendors: FortiGuard, Palo Alto, Cisco, Securly, Sophos, DNSFilter).
   - Assigns classification: `HOLT_FCLASS_BLOCKED` if `hard_hit || block_hits >= 2`; else `HOLT_FCLASS_YELLOW` if `block_hits == 1`; else `HOLT_FCLASS_AVOID_NEWREG` if `newreg_hit`; else `HOLT_FCLASS_YELLOW` if `risk_parked >= 1 && parked_hits >= 2`; else `HOLT_FCLASS_GREEN`.
10. **Bulk path**: `holt_filter_bulk_check()` (`filter_check.c:1637`) splits `comma_urls` on commas and newlines up to `HOLT_FILTER_MAX_BULK_URLS` (32), computes pagination (`page`, `page_size`, `total_pages`), and calls `holt_filter_check()` sequentially with `vendor_slug = "all"` for each URL on the requested page.

## Provider registration

- **Vtable**: `holt_filter_provider_ops` (`filter_check.h:188`) has four fields: `name`, `auth` (`"none"` when `NULL`, or `"env"`), `check(ud, info, canonical_url, host, out)`, and optional `destroy(ud)`.
- **Registration**: `holt_filter_register_provider()` (`filter_check.c:718`) locks `eng->mu`. Passing `NULL`, `""`, or `"*"` installs the wildcard fallback slot (`eng->fallback`); passing a valid slug resolves `info->id` via `holt_filter_find_vendor()` and populates `eng->per_vendor[info->id]`. If replacing a previous provider with a different `ud`, the old `destroy` callback runs after unlocking. Registration clears L1 via `holt_filter_l1_clear()`.
- **DNS wrapper**: `holt_filter_register_dns_probe()` (`filter_probes.c:398`) copies `holt_dns_probe_cfg` into a heap `dns_probe_state` and calls `holt_filter_register_provider()` with `dns_probe_check` and `dns_probe_destroy`.
- **Live probe installer**: `holt_filter_install_live_probes()` lives in `src/c/filter_vendor_probes.c:6562` and is invoked at module startup from `hw_module.c:1090`. It registers DNS probes (Cisco UDP + DoH override when `HOLT_HAVE_CURL` is set, plus 10 extra DNS resolvers), zero-key HTTP/WS/offline probes, optional credential-gated probes when their `HOLT_*` env vars are present, optional `chrome-cdp` wildcard fallback when `HOLT_CDP_URL` is set, and finally enables parallel evaluation with `holt_filter_set_parallel(eng, 1)`.

## Cache layers

| Layer | Location | Capacity / layout | TTL | Key format | Eviction |
| --- | --- | --- | --- | --- | --- |
| L1 in-process | `filter_check.c:566-649` (`eng->l1`) | 65,536 entries (`HOLT_FILTER_L1_CAP`), 4-way set-associative (16,384 sets), `pthread_rwlock_t` | 300 s (`HOLT_FILTER_L1_TTL_MS`) | FNV-1a 64-bit hash of `(vendor_id, host)` + exact `(vendor, host_len, host)` check | Within the 4-way set: overwrite matching key, else first empty or expired way, else lowest `seq` (LRU by insertion order). Full flush via `holt_filter_l1_clear()` on provider/extension change |
| L2 Redis (single) | `filter_check.c:885-925` | Shared `hw_redis_client` | 300 s (`HOLT_FILTER_CACHE_TTL_MS`) | `holt:fcheck:v1:<slug>:<host>` (JSON `{"verdict":"...","category":"..."}`) | Redis TTL expiry |
| L2 Redis (all bundle) | `filter_check.c:930-1036` | Shared `hw_redis_client` | 300 s (`HOLT_FILTER_CACHE_TTL_MS`) | `holt:fcheck:v1:all:<host>` (TSV lines `<slug>\t<verdict_id>\t<category>\n`, max 4,096 B) | Redis TTL expiry |

Both caches are bypassed when `nocache == 1`, and neither caches `HOLT_VERDICT_WARN`, `HOLT_VERDICT_ERROR`, or unconfigured results.

## Rate limiter

- **Location**: `filter_ratelimit_check()` in `src/c/filter_check.c:2148-2225`, backed by `eng->rl_slots[4096]` under `eng->rl_mu`.
- **Algorithm**: Per-IP dual token bucket (separate `std` and `nocache` buckets per IP slot). Fixed 4,096-slot table with LRU eviction by `last_access_seq` when full. Loopback IPs (`127.0.0.1`, `::1`, `::ffff:127.0.0.1`, or empty IP) are exempt.
- **Limits**:
  - Standard requests (`nocache == 0`): burst `120`, refill rate `5.0` tokens/s (`300 req/min`).
  - Uncached requests (`nocache == 1`): burst `40`, refill rate `2.0` tokens/s (`120 req/min`).
- **Response on trip**: HTTP `429`, JSON body `{"error":"rate limit exceeded","retryAfter":<sec>,"retryAfterSeconds":<sec>}`, `Retry-After: <sec>`, plus `X-RateLimit-Limit`, `RateLimit-Limit`, `X-RateLimit-Remaining`, `RateLimit-Remaining`, `X-RateLimit-Reset`, and `RateLimit-Reset` headers.

## Role weights

Role weights are compiled directly into the static table `g_vendors[HOLT_FILTER_VENDOR_COUNT]` in `src/c/filter_check.c:61-106`. Sixteen vendors carry non-zero weights (total `779`); the other 28 have weight `0`.

| ID | Enum | Slug | Display name | Role weight |
| ---: | --- | --- | --- | ---: |
| 0 | `HOLT_FV_GOGUARDIAN` | `goguardian` | GoGuardian | 189 |
| 1 | `HOLT_FV_LIGHTSPEED` | `lightspeed` | Lightspeed | 159 |
| 2 | `HOLT_FV_SECURLY` | `securly` | Securly | 97 |
| 3 | `HOLT_FV_CONTENTKEEPER` | `contentkeeper` | ContentKeeper | 0 |
| 4 | `HOLT_FV_LINEWIZE` | `linewize` | Linewize | 70 |
| 5 | `HOLT_FV_CISCO` | `cisco` | Cisco Umbrella | 26 |
| 6 | `HOLT_FV_IBOSS` | `iboss` | iBoss | 0 |
| 7 | `HOLT_FV_FORTIGUARD` | `fortiguard` | FortiGuard | 0 |
| 8 | `HOLT_FV_LANSCHOOL` | `lanschool` | LanSchool | 18 |
| 9 | `HOLT_FV_PALO` | `palo` | Palo Alto | 0 |
| 10 | `HOLT_FV_BLOCKSI` | `blocksi` | Blocksi Web | 0 |
| 11 | `HOLT_FV_BLOCKSIAI` | `blocksiai` | Blocksi AI | 0 |
| 12 | `HOLT_FV_ARISTOTLEK12` | `aristotlek12` | AristotleK12 | 0 |
| 13 | `HOLT_FV_SENSO` | `senso` | Senso Cloud | 0 |
| 14 | `HOLT_FV_GAGGLE` | `gaggle` | Gaggle | 0 |
| 15 | `HOLT_FV_DNSFILTER` | `dnsfilter` | DNSFilter | 0 |
| 16 | `HOLT_FV_SYMANTEC` | `symantec` | Symantec | 0 |
| 17 | `HOLT_FV_SMOOTHWALL` | `smoothwall` | Smoothwall | 0 |
| 18 | `HOLT_FV_SOPHOS` | `sophos` | Sophos | 0 |
| 19 | `HOLT_FV_DELEDAO` | `deledao` | Deledao | 0 |
| 20 | `HOLT_FV_DREWCOTECH_HORIZON` | `drewcotech-horizon` | DrewcoTech Horizon | 0 |
| 21 | `HOLT_FV_ZSCALER` | `zscaler` | Zscaler | 0 |
| 22 | `HOLT_FV_CLOUDFLARE` | `cloudflare` | Cloudflare Families | 30 |
| 23 | `HOLT_FV_CLEANBROWSING` | `cleanbrowsing` | CleanBrowsing | 40 |
| 24 | `HOLT_FV_ADGUARD` | `adguard` | AdGuard Family | 25 |
| 25 | `HOLT_FV_QUAD9` | `quad9` | Quad9 Security | 20 |
| 26 | `HOLT_FV_CONTROLD` | `controld` | Control D Family | 20 |
| 27 | `HOLT_FV_ULTRADNS` | `ultradns` | UltraDNS Family | 20 |
| 28 | `HOLT_FV_HAPARA` | `hapara` | Hapara | 0 |
| 29 | `HOLT_FV_PRISMA` | `prisma` | Prisma Browser | 0 |
| 30 | `HOLT_FV_DYKNOW` | `dyknow` | Dyknow Cloud | 0 |
| 31 | `HOLT_FV_CLASSLINK` | `classlink` | ClassLink | 0 |
| 32 | `HOLT_FV_GOPHERBUDDY` | `gopherbuddy` | Gopher Buddy | 0 |
| 33 | `HOLT_FV_IMPERO` | `impero` | Impero | 0 |
| 34 | `HOLT_FV_IMTLAZARUS` | `imtlazarus` | IMTLazarus | 0 |
| 35 | `HOLT_FV_INTERCLASS` | `interclass` | InterCLASS | 0 |
| 36 | `HOLT_FV_LOILO` | `loilo` | LoiLo | 0 |
| 37 | `HOLT_FV_MOBILEGUARDIAN` | `mobileguardian` | Mobile Guardian | 0 |
| 38 | `HOLT_FV_NETSUPPORT` | `netsupport` | NetSupport | 0 |
| 39 | `HOLT_FV_CIRA` | `cira` | CIRA Canadian Shield | 20 |
| 40 | `HOLT_FV_YANDEX` | `yandex` | Yandex Family DNS | 15 |
| 41 | `HOLT_FV_SAFESURFER` | `safesurfer` | Safe Surfer DNS | 15 |
| 42 | `HOLT_FV_DNSFORFAMILY` | `dnsforfamily` | DNS for Family | 15 |
| 43 | `HOLT_FV_BARRACUDA` | `barracuda` | Barracuda Central | 0 |

## Public HTTP routes

`holt_on_http()` (`src/c/holt.c:380`) handles `/_holt/health` directly and forwards `/_holt/api/filter/*` and `/_holt/api/t/*` to `holt_filter_handle_http()` (`src/c/filter_check.c:2975`), which adds CORS `*` headers around `filter_handle_http_inner()` (`src/c/filter_check.c:2607`).

| Route | Method | Handler function | File and line |
| --- | --- | --- | --- |
| `/_holt/health` | GET, HEAD | `holt_on_http` | `src/c/holt.c:519` |
| `/_holt/api/filter/openapi.json` | GET, HEAD | `filter_handle_http_inner` | `src/c/filter_check.c:2620` |
| `/_holt/api/filter/vendors` | GET | `filter_handle_http_inner` | `src/c/filter_check.c:2639` |
| `/_holt/api/filter/extensions` | GET | `filter_handle_http_inner` | `src/c/filter_check.c:2653` |
| `/_holt/api/filter/extensions/install` | POST (admin) | `filter_handle_http_inner` | `src/c/filter_check.c:2667` |
| `/_holt/api/filter/extensions/uninstall` | POST (admin) | `filter_handle_http_inner` | `src/c/filter_check.c:2722` |
| `/_holt/api/filter/extensions/policy` | POST (admin) | `filter_handle_http_inner` | `src/c/filter_check.c:2764` |
| `/_holt/api/filter/check` | GET, POST | `filter_handle_http_inner` | `src/c/filter_check.c:2820` |
| `/_holt/api/filter/bulkcheck` | POST | `filter_handle_http_inner` | `src/c/filter_check.c:2905` |
| `/_holt/api/filter/unblocked` (alias `/recommend`) | POST | `filter_handle_unblocked_route` | `src/c/filter_check.c:2430` |
| `/_holt/api/filter/detect.js` | GET | `holt_guard_handle_http` | `src/c/guard_routes.c:145` |
| `/_holt/api/filter/extensions/catalog` | GET | `holt_guard_handle_http` | `src/c/guard_routes.c:268` |
| `/_holt/api/filter/detect` | POST | `holt_guard_handle_http` | `src/c/guard_routes.c:288` |
