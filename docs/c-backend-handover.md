# Holt C11 backend handover (2026-12-23)

This note records the production state of the Holt C11 module (`libhw_holt.so`) running inside `holyWisp` on `edge` (`172.16.5.10`), so a future reader can locate every subsystem without reconstructing history from logs.

## Live architecture

- Binary host: `holyWisp` on `edge` (commit `300c668`, tests `90c3d51`, deployed via `hw_deploy` job `6b2b3055-d566c0`).
- App module: `/usr/lib/holywisp/apps/libhw_holt.so` loaded via `use holt;` in `edge:/etc/holywisp/sites-available/fracital.conf:29`.
- Runtime flags: `HOLT_C_BACKEND_V2=1` and `HOLT_CREDENTIALS_FILE=/etc/holywisp/holt-credentials.env` in `edge:/etc/holywisp/fracital.env`.
- Platform config: `edge:/etc/holywisp/holt.json` (mode `0600`, owner `abulxt-wisp`, 5 platforms: `lab`, `abulxt`, `abstract`, `fracital`, `systemya`).
- Shared memory arena: `/dev/shm/holt_shared_v2_arena` (`HWSM` host arena, `HOLT_SHM_VERSION=2`, payload `4,250,048` bytes, `256 KiB` host header reserve, `filter_list_entries=3`).

## Filter catalog (121 vendors, 105 configured, 16 unconfigured)

- Catalog definition: `include/holt/filter_check.h` (`HOLT_FILTER_VENDOR_COUNT = 121`) and `src/c/filter_check.c` (`g_vendors[]`).
- 16 unconfigured vendors (snapshot of this deploy): 13 credential-bound dark vendors (`docs/filter-catalog-gap.md`) plus 3 taxonomy-only vendors (`cisco-umbrella-doh`, `dnsfilter-doh`, `sophos-sxl4-t14`) whose public endpoints do not block or do not resolve; their taxonomy tables remain compiled in while their `*_register()` hooks return `1` so `configuredCount` reflects only live deciding probes. Candidates to return via offline/local lanes or real keys are `dyknow`, `impero`, `securly-non-cipa`, `netsupport`, and the 3 taxonomy-only vendors (`cisco-umbrella-doh`, `dnsfilter-doh`, `sophos-sxl4-t14`); `classlink`, `gopherbuddy`, and `zscaler` are not offline-lane candidates.
- Credential hot-reload: `include/holt/filter_creds.h` and `src/c/filter_creds.c` (`holt_cred_get()`, `holt_cred_generation()`). Process env wins over `HOLT_CREDENTIALS_FILE`; file mtime/size changes trigger request-driven re-registration in `holt_filter_refresh_credentialed_probes()` (`src/c/filter_vendor_probes.c:6706`) with no service restart.
- Local blocklist precedence (`src/c/filter_check.c:1439-1495`): primary `BLOCK` or explicit `ERROR` is never overridden; when primary returns `ALLOW`, a local secondary blocklist hit (`BLOCK`) wins with `out->source` set to the secondary slug (`netsupport_ctiru`, `securly_cipa`, `linewize_fallback`), while a local miss preserves primary `ALLOW`.
- Offline credential-free lanes staged on `edge` (all public filter endpoints `/_holt/api/filter/check` and `/_holt/api/filter/vendors` answer without a platform license; platform-scoped `/<platform>/_holt/api/*` routes require `X-Holt-License`):

| Offline lane | Path on `edge` | Size / entries | Needs credential | Needs license (`/_holt/api/filter/check`) |
| --- | --- | --- | --- | --- |
| `securly-iwf` | `/opt/holt/extensions/securly/iwf-encode.txt` | 41 B (1 SHA-1 digest) | No | No |
| `securly-pmatch` | `/opt/holt/extensions/securly/pmatch.json` | 438,680 B (AES-256-CBC phrases: Bully, Grief, Violence) | No | No |
| `securly_cipa` | `/opt/holt/extensions/securly/cipa-set-encrypted.txt` | 868,584 B (cached in SHM) | No | No |
| `smoothwall-iwf-ctiru` | `/opt/holt/extensions/smoothwall/mini-blocklist-data/assets/{ctirulist,iwflist}.json` | 677,704 B + 499,774 B | No | No |
| `netsupport_ctiru` | `/opt/holt/extensions/netsupport/Data/ctiru.txt` | 1,012,876 B (10,457 lines, 82,832 B `HFL2` in SHM) | No | No |
| `linewize_fallback` | `/opt/holt/extensions/linewizeConnect/domains.json` | 3,533,421 B (cached in SHM) | No | No |
| `imtlazarus` | `/opt/holt/extensions/imtlazarus/bl/categories.js` | 9,588,400 B | No | No |
| `ut1-toulouse`, `dnsbl-feeds` | `/var/lib/holt/feeds/*.idx` | 14 `HOLTFIDX` v1 files (32 MiB cap, 5.60 MiB peak) | No | No |
| `gaggle-rules` | `/opt/holt/extensions/gaggle/rules/*.json` | 14 MV3 DNR JSONs (570 rules) | No | No |
| `gaggle-easylist` | `/opt/holt/extensions/gaggle/easylist.idx` | 425,640 B (53,152 pure `||domain^` hosts, 2026-12-23) | No | No |

- Live audit methodology: include a `youtube.com/watch?v=` URL in any sweep so `fortiguard-vrquery` is exercised against a valid video ID, and recheck any transient upstream disagreement (for example `talos`, `ultradns`, `ultradns-threat`, and `iboss` multi-tenant crosschecks) before classifying a vendor as broken.
- Canonical category vocabulary: `include/holt/filter_category_vocab.h` (24 Smoothwall IDs plus distinct `HOLT_CANON_ID_GENERAL_WEB = 9001` `"General Web"`). Netsweeper 1202-entry mapping in `src/c/filter_probe_vocab.c` (9 exact, 48 partial, 853 approximate, 292 `"Non-Content Marker"`):
  - `General Web` (`9001`): 584 entries (0 violence, drugs, weapons, self-harm, terrorism, or adult entries; the 11 poker/casino/betting entries `1321..1335` moved to `Gambling` (`13`), raising `Gambling` from 1 to 12).
  - `Adult Mixed Content` (`11`): 3 entries (`68` Open Mixed Content, `69` Adult Mixed Content, `79` Age Restriction). Other adult/sexual Netsweeper categories map to dedicated canonical buckets (`23` Pornography and `2504` P3 Pornography to `Pornography`; `3` Nudity to `Nudity`; `27` Sex Education to `Sexuality`; `112` Child Erotica and `113` Child Sexual Abuse to `Child Abuse`; `2509` P2 Sexual Words to `Inappropriate/Vulgar Search Terms`).
  - `Unsafe AI Tools` (`1536`): 0 entries (verified 0 AI/LLM names across all 1202 Netsweeper entries; `53` Generative AI at `src/c/filter_probe_vocab.c:1322` is in a separate vendor table).
- Disjoint vendor ID spaces (every cross-vendor mapping is an explicit table, never an arithmetic relation):

| Vendor / Source | ID range | Entries | Notes |
| --- | --- | --- | --- |
| Smoothwall (canonical) | `6..1536` (plus `9001`) | 25 | 24 Smoothwall canonical IDs plus Holt `9001` (`General Web`) |
| Netsweeper | `0..2903` | 1,202 | Includes `2000..2299` GeoIP country codes and `2500+` P2/P3 diagnostic/content codes |
| Gaggle MV3 DNR | `186258..99999000` | 570 (14 JSONs) | Banded by file: `186258..499133` adult_content, `30000922..30001431` gambling, `40000000..40000072` social_media, `60000000..60000037` ai_tools, `70000000..70000105` games, `90000000..90000050` streaming, `91000000..91000106` online_shopping, `95000001..95000021` ai_search_answers, `96000001..96000014` safesearch, `99001000..99999000` allowlists/google/microsoft/learning/penalty |

- Closing 13-vendor dark backlog: documented one line per vendor in `docs/filter-catalog-gap.md`.

## Verification and test inventory

- `holyWisp`:
  - `tests/test_app_framework.c` (`test_app_ws_pre101_refusal_and_accept`, commit `90c3d51`, 234 checks covering `4003->403`, `4001->401`, `1013->503`, `4999->403`, and `allow->101+hello`).
  - `tests/test_ws_app_abi.c` (commit `5cde556`, 16/16 raw-socket cases passed, 750 lines, registered via `hw_test(test_ws_app_abi)` in `CMakeLists.txt`).
- `holt`: 100/100 local ctests (`99/99` in standalone CI where `HOLT_HAVE_HOLYWISP_APP` is off), including `tests/c/test_room_ws_e2e.c` (WS replay ring buffer, presence decrement on close, auth/subscribe), `tests/c/test_filter_wot.c` (empty `{}` -> `Unknown rating`), and `tests/c/test_filter_offline_registration.c` (conditional offline registration, Netsweeper canonical mapping, gambling/General Web/Non-Content Marker assertions).

## HTTP and WebSocket backend

- Migrated HTTP routes (`src/c/c_backend_v2.c`, `include/holt/c_backend_v2.h`): health, status, CORS preflight, session/account, BYOD resolve, captcha, embed routes, static `distFile` serving, and all 27 Discord bridge routes.
- WebSocket route (`/<platform>/_holt/api/rt` and `/room/<id>`): `src/c/hw_module.c:1526-1564` -> `src/c/holt.c:701-742` -> `src/c/room.c` (`holt_room_on_ws`, `holt_room_publish_event`, 64-event replay ring buffer, presence decrement on close, in-band `auth`/`subscribe`).
- Pre-101 refusal contract (`holyWisp` commit `300c668`, documented in `/home/dev/src/holyWisp/docs/websocket-app-api.md`, 426 lines at `5cde556`): any app calling `conn->close(conn, code, reason)` during `HW_APP_WS_OPEN` rewinds `101 Switching Protocols` so zero `101` bytes hit the wire (`4003 -> 403`, `4001 -> 401`, `1008/4000 -> 400`, `1013 -> 503`, unmapped -> `403`, with `Content-Length` and `Connection: close`).

## Repository workflow discipline

- `holyWisp` main checkout on devbox is shared across concurrent sessions and may hold uncommitted edits. Every `holyWisp` build and commit must run in a clean temporary worktree branched off `origin/master`, and every `conn.c` line citation must name its commit hash and blob SHA.
- Deploy `holt` via `hw_deploy(target="holt", mode="so", autoRollback=true)` and `holyWisp` via `hw_deploy(target="holywisp", autoRollback=true)`. Push as `e9x` (`github.com`) only.
