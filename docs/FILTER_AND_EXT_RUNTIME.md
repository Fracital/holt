# Filter check framework and Chrome extension runtime integration

This document records the C11 scaffolds added to `~/src/holt` and `~/src/holyWisp` on 2026-12-18, how they map to `~/src/Civil/misc/extensionHost` and `~/src/solar`, and what remains to run real vendor filter bundles on the backend.

## Implemented now (pure C11)

### 1. `holyWisp` C11 Chrome extension runtime

- Header: `/home/dev/src/holyWisp/include/holywisp/ext_runtime.h`
- DNR matcher and match patterns: `/home/dev/src/holyWisp/src/server/ext_dnr.c`
- Registry, JSON loader, storage, alarms, and JS bridge: `/home/dev/src/holyWisp/src/server/ext_runtime.c`
- Unit test: `/home/dev/src/holyWisp/tests/test_ext_runtime.c`

Capabilities:
- Installs unpacked MV2/MV3 directories (`manifest.json`), validates `manifest_version` (`2` or `3`), `name`, and `version`, and parses `background`, `permissions`, `host_permissions`, and `declarative_net_request.rule_resources`.
- Derives deterministic 32-character Chrome extension IDs (`a`..`p` over the first 16 bytes of SHA-256 via `holywisp/sha256.h`) when no override ID is supplied.
- Evaluates static and dynamic DNR rules: `urlFilter` (`||domain^`, `|prefix`, `suffix|`, `*`, `^` separator), POSIX ERE `regexFilter`, `requestDomains`/`excludedRequestDomains`, `resourceTypes`/`excludedResourceTypes`, and Chrome priority plus action precedence (`allow`/`allowAllRequests` > `block` > `upgradeScheme` > `redirect` > `modifyHeaders`).
- Matches Chrome URL patterns (`<all_urls>`, `*://*.domain.tld/*`, explicit schemes).
- Provides sandboxed packaged-file reads (`hw_ext_read_resource`) rejecting absolute paths and `..` traversal.
- Implements in-memory `chrome.storage.{local,sync,session,managed}` with read-only enforcement on `managed` and host seeding via `hw_ext_storage_seed_managed()`.
- Implements virtual-clock `chrome.alarms` (`create`, `get`, `clear`, `clear_all`, `advance_ms`).
- Exposes `hw_ext_webrequest_hook` and `hw_ext_js_backend` vtables so `plugins/hw-v8` (`libhw_v8.so`) can run MV3 service workers or MV2 background scripts directly against C11 state.

### 2. `holt` Solar-aligned 43-vendor filter check engine

- Header: `/home/dev/src/holt/include/holt/filter_check.h`
- Implementation: `/home/dev/src/holt/src/c/filter_check.c`
- Unit and HTTP route test: `/home/dev/src/holt/tests/c/test_filter_check.c`

Capabilities:
- Catalogs all 22 live Solar `/check` vendors captured on 2026-12-18 (`goguardian`, `lightspeed`, `securly`, `contentkeeper`, `linewize`, `cisco`, `iboss`, `fortiguard`, `lanschool`, `palo`, `blocksi`, `blocksiai`, `aristotlek12`, `senso`, `gaggle`, `dnsfilter`, `symantec`, `smoothwall`, `sophos`, `deledao`, `drewcotech-horizon`, `zscaler`), including role weights from `~/src/cloaks-fracital`.
- Mirrors Solar options (`url`, `vendor` `"all"` or slug, `nocache`, `showms`, `expanded`, `hidden`).
- Caches per-vendor results in Holt's borrowed `hw_redis_client` under `holt:fcheck:v1:<slug>:<host>` (300 s TTL); `nocache=1` bypasses Redis, and transient `warn` errors are not cached.
- Keeps `libholt.a` free of any hard link dependency on `libholywisp-server`: `hw_ext_registry` plugs in via `holt_ext_bridge_ops` (`list_exts`, `match_vendor`), and direct HTTP/DNS vendor probes plug in via `holt_filter_provider_ops`.
- Computes Solar-style strict blocked counts (`block`/`warn`/`unknown` count as blocked), `cloaks-fracital` role-weighted scores, and `classifyCheck()` categories (`green`, `yellow`, `avoid-newreg`, `blocked`).
- Implements paginated bulk checks (`holt_filter_bulk_check`), matching Solar's `/bulkcheck` paging model.
- Exposes public filter check HTTP endpoints under `/_holt/api/filter/*` with `Access-Control-Allow-Origin: *` (full reference in [`FILTER_API.md`](FILTER_API.md)), while extension mutation endpoints stay gated by `X-Holt-License` + `X-BYOD-Token`:
  - `GET /_holt/api/filter/openapi.json`
  - `GET /_holt/api/filter/vendors`
  - `GET /_holt/api/filter/extensions`
  - `GET|POST /_holt/api/filter/check`
  - `POST /_holt/api/filter/bulkcheck`
  - `POST /_holt/api/filter/extensions/{install,uninstall,policy}` (admin)

## Reference mapping: `~/src/Civil/misc/extensionHost` -> C11 + `hw-v8`

`Civil` tracks 28 real filter bundles touching 59 `chrome.*` namespaces (top namespaces by member count: `tabs` 36, `runtime` 29, `action` 17, `management` 16, `bookmarks` 16, `browsingData` 16, `accessibilityFeatures` 16, `contentSettings` 14, `windows` 13, `webRequest` 13, `declarativeNetRequest` 13).

| Subsystem | `Civil` reference | Target layer in our stack | Status |
| :--- | :--- | :--- | :--- |
| Manifest & ID | `manifest.ts` | C11 (`ext_runtime.c`) | Implemented (add `app.background.scripts` + `background.page` `<script>` extraction next) |
| DNR rules & matching | `api/declarativeNetRequest.ts` | C11 (`ext_dnr.c`) | Implemented (`urlFilter`, `regexFilter`, `requestDomains`, exclusions, priority/action rank; add `initiatorDomains` and `requestMethods` next) |
| Match patterns | `browserApiEmulators/extensions/chrome/shim/matchPattern.ts` | C11 (`ext_dnr.c`) | Implemented |
| `storage.{local,sync,session,managed}` | `api/storage.ts` | C11 (`ext_runtime.c`) | Implemented (`managed` read-only + host seeding; add `onChanged` listener dispatch next) |
| Virtual `alarms` | `api/alarms.ts` | C11 (`ext_runtime.c`) | Implemented |
| `webRequest` hook | `api/webRequest.ts` | C11 hook + `hw-v8` bridge | C11 callback hook implemented; JS listener registration belongs in `plugins/hw-v8` |
| Universal no-throw stub | `api/stub.ts` | `plugins/hw-v8` JS shim | Not started (must return `undefined` for `__*`, `default`, `talon`, and `then`; invoke trailing callbacks on microtask except listener methods) |
| Dual promise/callback wrapper | `api/callbacks.ts` | `plugins/hw-v8` JS shim | Not started (MV2 uses trailing callbacks; MV3 uses promises) |
| Service worker / MV2 globals | `api/platform.ts` | `plugins/hw-v8` (`shims.js` + `host_bindings.rs`) | Not started (`self`, `clients`, `caches`, `importScripts`, `WebAssembly`, Chromebook-shaped `navigator`, packaged-file `fetch`/`XHR` via `hw_ext_read_resource`) |
| Vendor managed policies & mock endpoints | `vendorEmulation.ts` | C11 JSON config + `hw-v8` network interceptor | Not started (e.g. Securly cluster/broker/phrase-match AES-CBC, Lightspeed Insight `agent.catchon.com`, Linewize, Aristotle, Cisco) |

## Benchmarks and live deployment (2026-12-18)

### `holyWisp` DNR matcher (`build-release/bench_ext_dnr`)

Loadavg: start `58.26 36.36 25.95`, end `58.26 36.36 25.95`. Workload: mixed 50% hit / 50% miss over 256 URLs (priorities 1..5).

| Mode | Rules | Threads | Ops/sec | Latency (ns/op) | Scaling |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `fast_domain` | 1,000 | 1 | 133,229 | 7,505.9 | 1.00x |
| `fast_domain` | 1,000 | 4 | 362,046 | 2,762.1 | 2.72x |
| `regex` | 1,000 | 1 | 2,399 | 416,802.4 | 1.00x |
| `regex` | 1,000 | 4 | 3,992 | 250,502.9 | 1.66x |
| `fast_domain` | 10,000 | 1 | 14,775 | 67,681.7 | 1.00x |
| `fast_domain` | 10,000 | 4 | 25,571 | 39,107.0 | 1.73x |
| `regex` | 10,000 | 1 | 30 | 33,035,656.6 | 1.00x |
| `regex` | 10,000 | 4 | 98 | 10,175,751.9 | 3.25x |

Single-thread `fast_domain` is 55.5x faster than `regex` at 1,000 rules and 488x faster at 10,000 rules.

### `holt` filter engine (`build-c-release/bench_filter_check`)

Loadavg: `22.09 26.75 22.19`.

| Case | Iterations | Ops/sec | Latency (ns/op) |
| :--- | ---: | ---: | ---: |
| `l1_hit_22_vendors` | 200,000 | 31,841 | 31,405.8 |
| `uncached_22_vendors_seq` | 50,000 | 30,885 | 32,378.1 |
| `uncached_22_vendors_parallel` | 1,000 | 4,860 | 205,753.7 |
| `bulkcheck_4urls_p1_sz2_l1` | 50,000 | 15,345 | 65,165.9 |
| `serialize_report_json` | 100,000 | 329,749 | 3,032.6 |
| `serialize_discord_embed_single` | 100,000 | 370,715 | 2,697.5 |
| `serialize_discord_embed_bulk` | 100,000 | 304,756 | 3,281.3 |

### Edge deployment status

- `holywisp` binary deployed via `hw_deploy` job `mxtqc1bv-c91897` (8.7s, `async: true`, `callbackOnStage: true`), with `hw_ext_registry_try_attach_v8()` auto-binding `hw_ext_js_backend_v1` inside `hw_ext_global_registry()`.
- `libhw_v8.so` (65,751,736 bytes, exports `hw_ext_js_backend_v1`) atomically deployed to `edge:/usr/lib/holywisp/apps/libhw_v8.so` with `.prev` backup.
- `libhw_holt.so` deployed via `hw_deploy` job `mxtq68a7-e90daf` (8.8s, `async: true`, `callbackOnStage: true`; 11/11 CTests passed).
- Live checks on `edge` (PID `782974`):
  - `GET https://fracit.al/_holt/health`: `200 OK` (`{"ok":true,"service":"holt"}`, 11 ms).
  - `GET https://fracit.al/_holt/api/filter/vendors`: `403 Forbidden` (`{"code":"unlicensed","error":"unlicensed"}`, confirming license gate is active).
  - `GET https://k.eli.gift/_kewl/health`: `200 OK` (`"v8Attached":true,"v8Ticks":10,"lobbyBootstrapped":true`, 84 ms).
  - `hw_libs_health`: `13` libraries checked, `0` unhealthy.

## Page-settling CDP probe behavior

When `HOLT_CDP_URL` is configured, `chrome_cdp_probe_check()` in `src/c/filter_vendor_probes.c` drives a real Chromium tab over CDP. After `Page.loadEventFired` or `Page.frameStoppedLoading`, it calls `holt_settle_page()` (`include/holt/filter_settle.h`) before reading the DOM:

- A filter extension injects its own UI and runs its checks before displaying the final block or allow page, so reading immediately on load can see an intermediate screen. The probe waits until the rendered HTML stays unchanged for `quiet_ms` (default `400` ms) within `budget_ms` (default `6000` ms).
- If the page shows an interstitial continuation control (such as "Continue" or "Proceed to site"), the planner activates it up to `max_actions` times (default `1`; `0` disables). It refuses to activate controls when a CAPTCHA or human-verification marker is present on the page.
- A page that does not settle within the budget (`HOLT_SETTLE_UNSETTLED`) produces `verdict: "error"` with `category: "Probe error: page did not settle"`, never `allow`.
- Once settled (`HOLT_SETTLE_LOADED` or `HOLT_SETTLE_PROGRESSED`), `holt_block_detect_inspect()` checks the vendor slug, settled URL, and settled HTML:
  - A block produces `verdict: "block"`, and the per-vendor block detector's label wins as `category`.
  - A challenge page produces `verdict: "warn"` with the detector's label, never `allow` and never `block`.
  - Otherwise, the probe produces `verdict: "allow"` with `category: "Allowed (Chrome CDP)"`.
- Both `warn` and `error` verdicts are excluded from L1 and L2 caches so unsettled or challenged pages are never cached as clean.

## Remaining integration work to answer live "is this domain blocked?"

1. **Bind `hw_ext_registry` into `holt_filter_engine` inside `holyWisp` (`src/server/` + `hw_module.c`)**:
   - Instantiate one shared `hw_ext_registry` inside `holyWisp`'s server state, load configured extension directories from `holywisp.conf` or `/_holt/api/filter/extensions`, and pass an `holt_ext_bridge_ops` adapter to `holt_filter_set_ext_bridge()`.
   - Add an admin-authenticated (`X-BYOD-Token` or admin session) endpoint to install, uninstall, seed `managed` storage, and inspect extension rule counts.
2. **Extend `ext_dnr.c` and `ext_runtime.c` for remaining real-bundle rules**:
   - Parse `app.background.scripts` (legacy Chrome Apps such as LanSchool Student) and extract `<script src>` / inline scripts from MV2 `background.page` (GoGuardian, ContentKeeper).
   - Add `initiatorDomains`, `excludedInitiatorDomains`, `requestMethods`, `updateSessionRules`, and `MAX_NUMBER_OF_DYNAMIC_AND_SESSION_RULES` (`30000`) enforcement.
3. **Implement `hw_ext_js_backend` inside `plugins/hw-v8` (`libhw_v8.so`)**:
   - Add a `chrome.*` JS bootstrap matching `Civil`'s `api/stub.ts` (`withFallback`, `shouldLeaveMissing`, `LISTENER_METHODS`) and `api/callbacks.ts`.
   - Expose native Rust/V8 bindings back to C11 `hw_ext_storage_*`, `hw_ext_dnr_*`, `hw_ext_alarms_*`, and `hw_ext_read_resource` so extension background scripts read packaged `.wasm`/rule JSON offline and persist dynamic rules directly into `ext_runtime.c`.
   - Implement an isolated `network` responder callback (mirroring `Civil/misc/extensionHost/vendorEmulation.ts`) so vendor startup checks never leak real district identities or spam upstream production servers.
4. **Add direct C11 vendor probes (`holt_filter_provider_ops`) for non-extension / cloud-lookup filters**:
   - Wire `libcurl` (already dlopened in `holyWisp`) or C11 HTTP/DNS resolvers for public categorization/rating endpoints used by cloud-only vendors (FortiGuard, Palo Alto, Cisco Umbrella, DNSFilter, Zscaler, Symantec, Smoothwall, Sophos, Deledao, DrewcoTech Horizon), keeping timeouts bounded and returning `HOLT_VERDICT_WARN` on upstream errors so Redis does not cache transient failures.
5. **Frontend / Discord parity**:
   - Build a UI tab or Discord bot adapter over `POST /_holt/api/filter/check` and `POST /_holt/api/filter/bulkcheck` mapping `allow` -> green check, `block`/`unknown` -> red X, `warn` -> warning triangle, and `cached: true` -> `Cached · ` footer prefix matching `~/src/solar`.
