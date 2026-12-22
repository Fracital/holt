# Holt C backend rewrite plan

Date: 2026-12-22
Repository: `/home/dev/src/holt`
Reference notes: `/home/dev/src/holt/docs/js2wasm-notes.md`

## 1. Scope: TypeScript server modules moving to C

Holt already has a substantial C11 core in `src/c/` (`holt.c`, `hw_module.c`, `auth.c`, `embed_policy.c`, `identity_token.c`, `bridge_db.c`, `chat_service.c`, `client_guard.c`, `guard_routes.c`, `room.c`, `byod_route.c`, `domain_gate.c`, `filter_check.c`, `filter_vendor_probes.c`, `filter_probe_*.c`, `giveaway_panel.c`, `lab_service.c`).

The remaining TypeScript server endpoints and modules in `main/src/server/` are grouped into migration slices below:

### Slice 1 (implemented: 10 new school-filter vendor probes + `hw_app_health_v1`)

Ten new vendor probes were wired into `include/holt/filter_check.h` (`HOLT_FILTER_VENDOR_COUNT` bumped 82 -> 92), `src/c/filter_check.c` (`g_vendors[]` + `unconfigured_reason_for_slug()`), `src/c/filter_vendor_probes.c` (`holt_filter_install_live_probes()`), and `CMakeLists.txt` (each with a dedicated `tests/c/test_filter_<slug>.c` ctest target):

- Phase A (archive-backed from `/home/dev/src/holt/tooling/scratch/filters/`, recipes in `docs/school-filters-gap-wiring.md`):
  - `securly-non-cipa`: `src/c/filter_probe_securly_non_cipa.{h,c}`, `tests/c/test_filter_securly_non_cipa.c`
  - `securly-iwf`: `src/c/filter_probe_securly_iwf.{h,c}`, `tests/c/test_filter_securly_iwf.c`
  - `smoothwall-iwf-ctiru`: `src/c/filter_probe_smoothwall_iwf_ctiru.{h,c}`, `tests/c/test_filter_smoothwall_iwf_ctiru.c` (includes all 24 `categorydata.json` IDs)
  - `gaggle-rules`: `src/c/filter_probe_gaggle_rules.{h,c}`, `tests/c/test_filter_gaggle_rules.c`
  - `sophos-sxl4-t14`: `src/c/filter_probe_sophos_sxl4_t14.{h,c}`, `tests/c/test_filter_sophos_sxl4_t14.c` (also wired into `filter_vendor_probes.c` to resolve Sophos T14 IDs instead of raw `"Category %llu"`)
- Phase B (school filter gaps):
  - `ut1-toulouse`: `src/c/filter_probe_ut1_toulouse.{h,c}`, `tests/c/test_filter_ut1_toulouse.c` (backed by `src/c/filter_feed_index.c`)
  - `dnsbl-feeds`: `src/c/filter_probe_dnsbl_feeds.{h,c}`, `tests/c/test_filter_dnsbl_feeds.c` (StevenBlack/OISD/Hagezi via `src/c/filter_feed_index.c`)
  - `forcepoint`: `src/c/filter_probe_forcepoint.{h,c}`, `tests/c/test_filter_forcepoint.c` (dark unless credentials/feed URL set)
  - `akamai-sia`: `src/c/filter_probe_akamai_sia.{h,c}`, `tests/c/test_filter_akamai_sia.c` (dark unless credentials set)
  - `netspark`: `src/c/filter_probe_netspark.{h,c}`, `tests/c/test_filter_netspark.c` (dark unless credentials set)
- Exported `hw_app_health_v1` in `src/c/hw_module.c` so `libhw_holt.so` passes `hw_libs_health`.
- Shared-memory integration follows `/home/dev/src/holt/docs/shared-memory-plan.md` (`hw_shm_arena` + host service broker on `hw_app_host_ctx` for `libhw_holt.so` and `libhw_js2wasm.so`).

### Slice 2 (next: proxy own-accounts API behind `HOLT_C_BACKEND_V2`)

Moves the proxy-embedded own-accounts API from `main/src/server/holt-service.ts` (`handleOwnAccounts`, lines 482-542) and `main/src/server/holt-account-api.ts` (`handleAccount`, lines 63-103) into C11 backed by a POSIX shared memory region:

- `GET /<platform>/_holt/api/auth/me` (`holt-service.ts:514-527`) -> `holt_c_backend_v2_handle_http()` in `src/c/c_backend_v2.c`.
- `POST /<platform>/_holt/api/auth/presence` (`holt-service.ts:530-533`, `holt-account-api.ts:70-76`, `presence.ts`) -> validates status (`online`, `idle`, `dnd`, `invisible`, `offline`) and stores per-identity presence in `holt_shm_region`.
- `GET /<platform>/_holt/api/account/guild-folders` and `POST /<platform>/_holt/api/account/guild-folders` (`holt-service.ts:530-533`, `holt-account-api.ts:78-101`, `guild-folders.ts`) -> validates and stores per-identity `guildFolders` JSON in `holt_shm_region` (and persists to Postgres when `pg` is attached).
- `POST /<platform>/_holt/api/auth/resend-verification` (`holt-service.ts:534-536`) -> returns 400 with `{ error, verifyEmail }`.
- `GET /<platform>/_holt/api/avatars/me` (`holt-service.ts:538-540`) -> returns `{ active, latest }` from verified session principal.
- `GET /_holt/api/c-backend/status` -> diagnostic JSON reporting `c_backend_v2` flag state, shared memory mapping metadata, and JS2WASM cache slot counts.
- Export `hw_app_health_v1` in `src/c/hw_module.c` so `hw_app_registry_health_json` (`holyWisp/src/server/app_registry.c:387`) reports live health and shared memory status.

### Slice 2: Forward-auth and platform hooks

- `main/src/server/forward-auth.ts` (`forwardedCookies`, `principalFromUserState`, `principalFromPlatform`) -> `src/c/forward_auth.c` using libcurl (`HOLT_HAVE_CURL`) with shared-memory TTL cache (`SIGNED_IN_TTL_MS = 30000`, `SIGNED_OUT_TTL_MS = 10000`, `redirect: manual`).
- `main/src/server/holt-account-api.ts` (`handlePlatform`, lines 105-149: `/api/holt-platform/identities`, `/api/holt-platform/forget`) -> already partially in `src/c/chat_service.c` (`holt_chat_handle_http` lines 1609-1750); unify with `holt-service.ts` `handlePlatformPush` (lines 554-585) so no loopback proxy hop to port `8831` is needed.
- `main/src/server/partner-avatars-api.ts` and `partner-avatars.ts` -> complete WebP serving and moderation queue state in `src/c/chat_service.c` (lines 1524-1560).

### Slice 3: Chat realtime, sealed API crypto, and guard parity

- `main/src/server/chat-rt.ts` -> unify `/<platform>/_holt/api/rt` WebSocket upgrade and event fan-out directly in `src/c/room.c` + `src/c/hw_module.c` (`mod_on_ws`, lines 1478-1516).
- `main/src/server/api-crypto.ts` and `api-guard.ts` -> full parity with `src/c/client_guard.c` and `src/c/guard_routes.c`, including `/<platform>/_holt/api/captcha/*`.

### Slice 4: Discord bridge API and gateway bot

- `main/src/server/discord-bridge-api.ts`, `discord-bridge-db.ts`, `discord-channel-access.ts`, `discord-chat-perms.ts`, `discord-onboarding-api.ts` -> incremental migration into `src/c/bridge_db.c` and `src/c/chat_service.c`.
- `main/src/server/discord-service.ts`, `discord-bridge-bot.ts`, `discord-platform-relay.ts` -> kept behind JS2WASM or migrated last after REST/WS endpoints are 100% C11.

## 2. FFI and JS2WASM boundary

Holt uses the same JS2WASM toolchain as PowerMouse (`/home/dev/src/powermouse/rust/js2wasm` and `rust/js2wasm_runner`) and publishes the standalone JS/WASM tooling package `js2wasm` on `https://pm.eli.gift`.

- Build-time / CLI boundary (`tooling/js2wasm`):
  - `js2wasm.wasm` exports `alloc`, `dealloc`, `compile_js`, `lift_scopes`, `out_ptr`, `out_len`, `meta_ptr`, `meta_len`, `memory`.
  - Compiles JS helper modules (or extension/platform scripts) to MVP WASM (`\0asm\x01\0\0\0`) plus JSON debug metadata.
- Native C FFI boundary (matching `powermouse/native/stomp-remote-worker/rw_js2wasm.h`):
  - Compiler FFI (from `libjs2wasm.a` or `libjs2wasm.so`):
    ```c
    int32_t js2wasm_compile_c(const uint8_t *src, size_t src_len,
                              const uint8_t *url, size_t url_len,
                              uint8_t **out_ptr, size_t *out_len);
    void js2wasm_free_buf(uint8_t *ptr, size_t len);
    ```
  - Execution FFI (from `libjs2wasm_runner.a` / Cranelift JIT):
    ```c
    int32_t js2wasm_runner_run(const uint8_t *src_ptr, size_t src_len,
                               const uint8_t *url_ptr, size_t url_len);
    int32_t js2wasm_runner_take_logs(uint8_t **out_ptr, size_t *out_len);
    int32_t js2wasm_runner_take_error(uint8_t **out_ptr, size_t *out_len);
    void js2wasm_runner_free(uint8_t *ptr, size_t len);
    ```
- Holt keeps all hot HTTP/WS request handling, licensing (`holt_check_license`), session crypto (`holt_verify_session`), and filter probes in pure C11. JS2WASM is used at the boundary for JS-authored scripts/hooks, with compiled WASM binaries stored in the shared memory cache (`holt_shm_region`) so they are compiled once and reused across threads and processes.

## 3. Module loading and shared memory plan

1. **holyWisp in-process `.so` loading**:
   - `CMakeLists.txt` builds `libhw_holt.so` (`hw_holt` target, lines 175-183) and `libholt.a` (`holt` target, lines 163-172).
   - holyWisp loads `/usr/lib/holywisp/apps/libhw_holt.so` via `hw_app_registry_load_so` (`dlopen(path, RTLD_NOW | RTLD_LOCAL)`, `app_registry.c:209`), resolving `hw_app_module_v1`, `hw_app_health_v1`, and `hw_app_filter_check_v1`.
   - `libhw_holt.so` pins its own ELF mapping (`dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD)` in `hw_module.c:1111`) and shares holyWisp's `hw_app_redis` and `hw_app_pg_pool` directly in-process without duplicating connection pools.
2. **Shared memory space (`include/holt/shm_region.h`, `src/c/shm_region.c`)**:
   - Uses POSIX shared memory `shm_open(name, O_CREAT | O_RDWR, 0600)` + `ftruncate` + `mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)` (with `MAP_SHARED | MAP_ANONYMOUS` fallback when `name == NULL` or `/dev/shm` is unavailable in a restricted sandbox).
   - Synchronizes cross-thread and cross-process access with a `pthread_mutex_t` initialized with `PTHREAD_PROCESS_SHARED` (`pthread_mutexattr_setpshared`) and `PTHREAD_MUTEX_ROBUST` (`pthread_mutexattr_setrobust`, recovering via `pthread_mutex_consistent` if a peer exits mid-write), plus atomic `generation` counters in the header.
   - Layout inside `holt_shm_header` (`src/c/shm_region.c`, aligned with `include/holt/hw_shm_contract.h`):
     - `magic` (`0x484F4C54U`, `"HOLT"`), `version` (`1U`), `total_size`, `generation` (atomic `uint64_t`), `mu` (`pthread_mutex_t` with `PTHREAD_PROCESS_SHARED` and `PTHREAD_MUTEX_ROBUST`).
     - `wasm_slots[32]` (`HOLT_SHM_WASM_SLOTS`, 64 KiB payload each, `HOLT_SHM_WASM_MAX_BYTES = 65536`): keyed by script name/hash (`char key[128]`), storing `uint32_t len` + `uint8_t data[65536]` for compiled JS2WASM MVP WebAssembly binaries (`holt_shm_wasm_put` / `holt_shm_wasm_get`). Verified cross-process via `fork()` in `tests/c/test_c_backend_v2.c`.
     - `acct_slots[256]` (`HOLT_SHM_ACCT_SLOTS`): keyed by identity `ext_key` (`<namespace>:<id>`), storing `presence[16]`, `presence_ms`, and `guild_folders[2048]`.
   - Host-side contract (`include/holt/hw_shm_contract.h`): defines `hw_shm_arena`, `hw_shm_slot_view`, `hw_shm_host_syms`, and canonical slot names (`holt.filter_lists`, `holt.filter_l1`, `holt.accounts`, `js2wasm.bytecode`, `js2wasm.linear_pool`). `src/c/hw_module.c` probes `dlsym(RTLD_DEFAULT, "hw_shm_arena_open")` at init and falls back to POSIX `shm_open()` until holyWisp exports the host arena symbols.
   - Optional dynamic loading of `libjs2wasm.so` uses `dlopen(path, RTLD_NOW | RTLD_GLOBAL)` when explicitly configured via `HOLT_JS2WASM_SO`, placing its symbols in the shared process symbol table alongside `libhw_holt.so`.

## 4. Build integration

- `CMakeLists.txt`:
  - Add `src/c/shm_region.c` and `src/c/c_backend_v2.c` to `HOLT_CORE_SOURCES` (lines 82-154), so both `libholt.a` (`holt`) and `libhw_holt.so` (`hw_holt`) and `holt-standalone` include them.
  - Add CMake option `HOLT_ENABLE_C_BACKEND_V2` (default `ON` for compilation, gated at runtime by the feature flag so deployments opt in explicitly).
  - Add test target `test_c_backend_v2` to `HOLT_TESTS` (lines 191-264).
  - Keep `-Wall -Wextra -Wpedantic -Werror -Wstrict-prototypes -Wmissing-prototypes` clean with zero warnings.
- Public headers:
  - `include/holt/shm_region.h`
  - `include/holt/c_backend_v2.h`

## 5. Feature flag

- Runtime environment variable: `HOLT_C_BACKEND_V2=1` (default `0` / disabled).
- Shared memory segment name override: `HOLT_SHM_NAME=/holt_shared_v1` (default `/holt_shared_v1`; set to `anon` for anonymous `MAP_SHARED` in isolated tests).
- Struct config flag: `holt_c_backend_v2_config.enabled` (0 or 1).
- When `enabled == 0`, `holt_c_backend_v2_handle_http()` immediately returns `0` (pass-through) so every existing route and test behaves identically to before.
- Licensing (`holt_check_license`) is always checked before any `/<platform>/_holt/*` route executes; the feature flag never bypasses `licenseRefusal`.

## 6. Test plan

1. **Unit and shared-memory tests (`tests/c/test_c_backend_v2.c`)**:
   - Open two independent `holt_shm_region` handles on the same POSIX shm name (`shm_open` + `MAP_SHARED`), write a WASM artifact and an account presence/guild-folders record through handle A, and assert handle B reads the exact bytes and incremented `generation`.
   - Verify feature flag OFF returns `0` (pass-through) on `/<platform>/_holt/api/auth/me` and `/_holt/api/c-backend/status`.
   - Verify feature flag ON:
     - Enforces `X-Holt-License` (403 when unlicensed).
     - Enforces Bearer session auth (401 when missing/invalid).
     - `GET /<platform>/_holt/api/auth/me` returns exact `user` JSON shape.
     - `POST /<platform>/_holt/api/auth/presence` validates allowed statuses (200 on `dnd`, 400 on `invalid`, 405 on `GET`) and persists in shared memory.
     - `POST` and `GET /<platform>/_holt/api/account/guild-folders` round-trip JSON through shared memory.
     - `POST /<platform>/_holt/api/auth/resend-verification` returns 400 with `verifyEmail`.
     - `GET /<platform>/_holt/api/avatars/me` returns `{active, latest}`.
     - `GET /_holt/api/c-backend/status` reports `c_backend_v2: true`, `shm_mapped: true`, and slot counts.
2. **Dynamic module ABI test (`tests/c/test_hw_app_module.c`)**:
   - Confirm `libhw_holt.so` loads via `hw_app_registry_load_so` and exports `hw_app_module_v1`, `hw_app_health_v1`, and `hw_app_filter_check_v1`.
3. **Full verification**:
   - `cmake --build /home/dev/src/holt/build-c -j$(nproc) && ctest --test-dir /home/dev/src/holt/build-c -j$(nproc) --output-on-failure`
   - `hw_verify` on `holt`.

## 7. Shipped status (2026-12-22)

- **Filter catalog and live edge deploy**:
  - `HOLT_FILTER_VENDOR_COUNT` is 97 (`g_vendors[]` verified by `test_filter_catalog_consistency`).
  - Deployed `/home/dev/src/holt/build-c-release/libhw_holt.so` to `edge:/usr/lib/holywisp/apps/libhw_holt.so` via `hw_ship` (`jobId: mxzae5te-e730e7`, `rolledBack: false`, `sha256: b3809991d75ca24cd2d502e4c9b40bd75af241b09b1c589dcdc357e71500356b`, 33 extension bundles synced to `edge:/opt/holt/extensions`).
  - Verified live on `edge`: `GET https://fracit.al/_holt/health` returns HTTP 200 (`{"ok":true,"service":"holt"}`), `GET https://fracit.al/_holt/api/filter/vendors` returns `count: 97`, `holywisp libs` shows `libhw_holt.so` `mapped=yes`, `abi=v1+health`, `status=healthy`.
- **GCC 16.2.1 (`host-bench`) findings and CI runs**:
  - `host-bench` runs GCC 16.2.1 with `-Wall -Wextra -Wpedantic -Werror` (devbox runs GCC 14.2.0).
  - Run `6b2af89e-ee32`: failed on GCC 16 `-Werror` in `src/c/client_guard.c` and `src/c/embed_policy.c` (fixed in `927ec5c`).
  - Run `6b2afbbe-7f4`: failed on GCC 16 `-Werror=format-truncation=` in `src/c/c_backend_v2.c:394` (`snprintf` worst-case 2804 bytes into 2800-byte buffer; fixed in `4777571` by sizing `json[3072]`).
  - Run `6b2afbd7-8c4f`: failed in standalone CI because `tests/c/test_c_backend_v2.c` included `holywisp/app.h` unconditionally (fixed in `f74eba0` with `HOLT_HAVE_HOLYWISP_APP` and `HOLT_HAVE_HOLYWISP_SHM_ARENA` CMake guards).
  - Run `6b2afc1e-6124`: GREEN on `host-bench` (`15072 ms` total: `build` `9550 ms`, `test` `3824 ms`, `90/90` tests passed in `3.50 s`).
  - Run `6b2afe53-120e`: GREEN on `devbox` (`27517 ms` total: `build` `19747 ms`, `test` `7161 ms`, `90/90` tests passed in `7.08 s`).
  - Note on test count: standalone CI reports `93/93` (earlier `90/90` -> `91/91`) while local `build-c` reports `94/94` (earlier `91/91` -> `92/92`) because `HOLT_HAVE_HOLYWISP_APP` is off in the CI sandbox (no `../holyWisp` sibling checkout), so `test_hw_app_module` is skipped in CI and runs locally.
- **Migrated `HOLT_C_BACKEND_V2` routes (`src/c/c_backend_v2.c`, tested in `tests/c/test_c_backend_v2.c`)**:
  - Status and health: `GET /healthz`, `GET /_holt/api/c-backend/status`, `GET /_holt/api/health` (both report `shm_mode` and `shm_name`).
  - Embed, loader, and avatars: `GET /holt-embed.js`, `GET /embed`, `GET /<platform>` (308 redirect to `/<platform>/`), `GET/HEAD /<platform>/` (proxy embed page with CSP, COEP `credentialless`, Referrer-Policy, and `#holt-platform` JSON block), `GET/HEAD /avatars/<64hex>.webp`.
  - Iframe session and CORS: `OPTIONS /api/*`, `GET /api/me`, `POST /api/session`.
  - Internal account routes: `POST /api/holt-account/presence`, `GET/POST /api/holt-account/guild-folders` (`X-Holt-Principal` authenticated, 64 KiB body cap, IP ban check).
  - Filter routes: `GET /_holt/api/filter/vendors`, `GET /_holt/api/filter/check`, `POST /_holt/api/filter/bulkcheck`.
  - Guard routes: `/_holt/api/t/*`, `/_holt/api/filter/detect`, `/_holt/api/filter/detect.js`, `/_holt/api/filter/extensions/catalog` (with IP ban check and 64 KiB body cap).
  - BYOD routes: `GET /<platform>/_holt/api/byod/status`, `GET /<platform>/_holt/api/byod/resolve`, `POST /<platform>/_holt/api/byod/invalidate` (license, `X-Holt: 1`, IP ban, and `X-BYOD-Token` gates).
  - Captcha routes: `GET /<platform>/_holt/api/captcha/config`, `POST /<platform>/_holt/api/captcha/verify` (license, `X-Holt: 1`, IP ban, 8 KiB body cap).
  - Discord onboarding and bridge routes: `GET /<platform>/_holt/api/discord/bridge/onboarding`, `POST /<platform>/_holt/api/discord/bridge/onboarding/responses`, `POST /<platform>/_holt/api/discord/bridge/channel-optin`, `POST /<platform>/_holt/api/discord/bridge/channel-optin/show-all`, `GET /<platform>/_holt/api/discord/bridge/presence` (reads shm presence, maps `invisible` to `offline`), `POST /<platform>/_holt/api/discord/bridge/typing` (license, IP ban, 16 KiB body cap, snowflake validation, Bearer-authenticated writes).
  - Accounts and forward-auth: `GET /<platform>/_holt/me`, `POST /<platform>/_holt/session` (honors platform `trusted` and `identity_namespace`), `GET /<platform>/_holt/api/auth/me`, `POST /<platform>/_holt/api/auth/presence`, `POST /<platform>/_holt/api/auth/logout`, `GET /<platform>/_holt/api/account/profile`, `GET/POST /<platform>/_holt/api/account/guild-folders`, `POST /<platform>/_holt/api/auth/resend-verification`, `GET /<platform>/_holt/api/avatars/me`, `POST /api/platform/<id>/(identities|forget)`.

## 8. Production flip and rollback procedure for `HOLT_C_BACKEND_V2`

Production `edge` currently runs with `HOLT_C_BACKEND_V2` unset (`0`), so `/_holt/api/c-backend/status` falls through to the core license gate (`403 {"code":"unlicensed","error":"unlicensed"}`). Enabling it requires explicit authorization.

- **Config file**: `edge:/etc/holywisp/fracital.env` (loaded into `abulxt-edge-wisp.service` via `EnvironmentFile=-/etc/holywisp/fracital.env`, alongside `HOLT_LICENSE`, `HOLT_ORIGIN`, `HOLT_HOOK_SECRET`, `HOLT_HOOK_PORT`).
- **Key and value**: `HOLT_C_BACKEND_V2=1`
- **Enable procedure** (after authorization):
  1. Back up and append the flag:
     ```sh
     ssh edge 'cp -a /etc/holywisp/fracital.env /etc/holywisp/fracital.env.prev && printf "\nHOLT_C_BACKEND_V2=1\n" >> /etc/holywisp/fracital.env'
     ```
  2. Restart `abulxt-edge-wisp.service` via `hw_service_control(service="abulxt-edge-wisp.service", action="restart", validateFirst=false)`.
  3. Verify live:
     ```sh
     curl -sS https://fracit.al/_holt/health
     curl -sS https://fracit.al/_holt/api/c-backend/status
     ```
- **Rollback procedure**:
  1. Restore backup:
     ```sh
     ssh edge 'cp -a /etc/holywisp/fracital.env.prev /etc/holywisp/fracital.env && rm -f /etc/holywisp/fracital.env.prev'
     ```
  2. Restart `abulxt-edge-wisp.service` via `hw_service_control(service="abulxt-edge-wisp.service", action="restart", validateFirst=false)`.
  3. Confirm `curl -sS -w " [HTTP %{http_code}]\n" https://fracit.al/_holt/api/c-backend/status` returns `403 {"code":"unlicensed","error":"unlicensed"}`.

## 9. Edge platform licensing config gap and fix

On `edge`, `GET /<platform>/_holt/api/account/profile` and `GET /<platform>/_holt/api/byod/resolve` return `403 {"code":"unlicensed","error":"unlicensed"}` and `GET /embed?platform=systemya` returns `404 unknown platform`. This is a config gap on `edge`, not a bug in `c_backend_v2.c`.

### Why it happens

- `edge:/etc/holywisp/sites-available/fracital.conf:29` mounts bare `use holt;` with no `config=<path>` argument.
- `edge:/etc/holywisp/fracital.env` sets `HOLT_LICENSE` (Fracital's client license token), `HOLT_ORIGIN`, `HOLT_HOOK_SECRET`, `HOLT_HOOK_PORT`, `HOLT_C_BACKEND_V2=1`, and `HOLT_CREDENTIALS_FILE=/etc/holywisp/holt-credentials.env`, but does not set `HOLT_CONFIG_JSON`, `HOLT_LICENSE_SECRET`, `HOLT_SESSION_SECRET`, or `HOLT_LICENSING`.
- Because `apply_host_arg()` (`src/c/hw_module.c:565-610`) starts from `holt_config_defaults()`, `cfg->licensing_enabled` stays `1`, `cfg->platform_count` stays `0`, and `cfg->license_secret` stays empty. Every `/<platform>/_holt/*` route runs `holt_check_license()` first and fails with `403 unlicensed`, and `/embed?platform=<id>` cannot match any platform.

### Exact fix (requires a real platform config file first)

`HOLT_LICENSE` / `X-Holt-License` tokens can only verify once a platform config JSON exists with the real platform list and signing secrets. Without that file, setting `HOLT_LICENSE` alone has no effect.

Authoritative live platform data comes from `amph:/opt/holt/config.js` (`publicOrigin`, `sessionSecret`, `licensing.secret`, `platforms[]`, and `bridge.<id>.defaultGuild`), cross-checked with `infra/ansible/roles/edge_wisp/templates/etc-holywisp/sites-available/edge-services.conf.j2:61` (`systemya_holt_license`).

1. Create `edge:/etc/holywisp/holt.json` (owned `abulxt-wisp:abulxt-wisp`, mode `0600`) with the real signing secrets copied from `amph:/opt/holt/config.js` and the 5 live platform entries read by `load_config_json_file()` (`src/c/hw_module.c:483-563`):
   ```json
   {
     "licensing": true,
     "license_secret": "<from amph:/opt/holt/config.js licensing.secret>",
     "session_secret": "<from amph:/opt/holt/config.js sessionSecret>",
     "byod_token": "<from infra vault byod_token>",
     "public_origin": "https://holt.abstracteducation.loan",
     "platforms": [
       {
         "id": "lab",
         "name": "holt lab",
         "identityNamespace": "lab",
         "trusted": false,
         "chat": true,
         "tokenStorageKey": "lab-session",
         "accountLink": "/account",
         "settingsLink": "/account",
         "signInLink": "/"
       },
       {
         "id": "abulxt",
         "name": "abulxt",
         "identityNamespace": "abulxt",
         "trusted": true,
         "chat": true,
         "defaultGuild": "1548417587291881574",
         "hookSecret": "<from amph:/opt/holt/config.js platforms[id=abulxt].hook.secret>",
         "tokenStorageKey": "abulxt:auth-token",
         "accountLink": "/#/account",
         "settingsLink": "/#/settings",
         "verifyEmailLink": "/#/verify-email",
         "signInLink": "/#/account"
       },
       {
         "id": "abstract",
         "name": "Abstract AI",
         "identityNamespace": "abulxt",
         "trusted": true,
         "chat": true,
         "tokenStorageKey": "abulxt:auth-token",
         "accountLink": "https://abstracteducation.loan/#/account",
         "settingsLink": "https://abstracteducation.loan/#/settings",
         "verifyEmailLink": "https://abstracteducation.loan/#/verify-email",
         "signInLink": "https://abstracteducation.loan/#/account"
       },
       {
         "id": "fracital",
         "name": "Fracital",
         "identityNamespace": "fracital",
         "trusted": false,
         "chat": true,
         "defaultGuild": "1568402496848666636",
         "accountLink": "https://fracit.al/",
         "settingsLink": "https://fracit.al/"
       },
       {
         "id": "systemya",
         "name": "SystemYA",
         "identityNamespace": "systemya",
         "trusted": false,
         "chat": true,
         "defaultGuild": "1568402496848666636",
         "accountLink": "https://systemya.fracit.al/",
         "settingsLink": "https://systemya.fracit.al/"
       }
     ]
   }
   ```
   Notes on `systemya`: `issuer`, `secret`, and `hookSecret` are absent (`null`) in `amph:/opt/holt/config.js` because SystemYA embeds by proxy (`userState.url = https://systemya.fracit.al/api/me/chat`, `allowedOrigins = ["https://systemya.fracit.al"]`, 1 registered license in `bridge.systemya.license` matching `systemya_holt_license`).
2. Wire the config path in either (or both) of:
   - `edge:/etc/holywisp/fracital.env`: add `HOLT_CONFIG_JSON=/etc/holywisp/holt.json` (optionally also `HOLT_LICENSE_SECRET`, `HOLT_SESSION_SECRET`, `HOLT_BYOD_TOKEN` as env overrides).
   - `edge:/etc/holywisp/sites-available/fracital.conf:29`: change `use holt;` to `use holt config=/etc/holywisp/holt.json;`.
3. Validate with `hw_config_test` and restart `abulxt-edge-wisp.service` via `hw_service_control`.
4. Verify with a real `X-Holt-License` token for a configured platform: `GET /<platform>/_holt/api/account/profile` returns `401 {"error":"Sign in to continue."}` without a Bearer session (instead of `403 unlicensed`), and `GET /embed?platform=<id>` enforces `403` without `license=` and `200` with a valid license.
