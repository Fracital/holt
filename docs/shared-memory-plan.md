# Shared Memory and Module Loading Plan for Holt and JS2WASM

Date: 2026-12-22
Scope: `libhw_holt.so` (Holt C11 module) and a future `libhw_js2wasm.so` library hosted by `holyWisp`.

## 1. How holyWisp Loads App Modules Today

`holyWisp` runs as a single OS process with pthread workers (`src/server/server.c:2503-2526`, spawning `maint_thread` at line 2508 and `nworkers` worker pthreads via `pthread_create(..., worker_main, w)` at line 2518). There is no `fork()` worker pool.

### 1.1 Exact loader files and line numbers

- **App registry and `.so` loader**: `/home/dev/src/holyWisp/src/server/app_registry.c`
  - `hw_app_registry_new` (L117-119): allocates a per-site `hw_app_registry`.
  - `hw_app_registry_free` (L121-135): calls `inst->mod->destroy(inst->state)` (L126) and `dlclose(inst->dl_handle)` (L131).
  - `hw_app_registry_register` (L137-190): verifies `mod->abi_version == HW_APP_ABI_VERSION` (L143), calls `mod->init(&local_host, ...)` (L172), stores `inst->mod` and `inst->state` (L183-184).
  - `hw_app_registry_load_so` (L192-255): formats `<module_dir>/libhw_<name>.so` (L204), loads it with `dlopen(path, RTLD_NOW | RTLD_LOCAL)` (L209), resolves `hw_app_module_v1` via `dlsym` (L214), invokes `entry()` (L222), registers the module (L236), stores `dl_handle` (L240), and resolves optional `hw_app_health_v1` (L241) and `hw_app_filter_check_v1` (L247).
- **App ABI header**: `/home/dev/src/holyWisp/include/holywisp/app.h`
  - `hw_app_host_ctx` (L159-172): host-supplied Redis, Postgres, clock, arg, and WARP hooks.
  - `hw_app_module` (L174-191): module descriptor and lifecycle callbacks.
  - Registry API declarations (L211-241).
- **Config mount / load caller**: `/home/dev/src/holyWisp/src/server/nginx_conf.c`
  - `compile_tables` (L3010-3090): for each `server {}` block with `use <name> [arg];`, allocates `site->apps = hw_app_registry_new()` (L3012), binds `host.redis = st->shared_redis` (L3019) and `host.pg = st->shared_pg` (L3020), checks built-in module names (L3028-3076), and otherwise calls `hw_app_registry_load_so(site->apps, app_dir, u->name, &host, ...)` (L3084) with `app_dir` from `HOLYWISP_APP_DIR` or `/usr/lib/holywisp/apps` (L3082-3083).
- **Host symbol exports**: `/home/dev/src/holyWisp/CMakeLists.txt`
  - Line 423 sets `ENABLE_EXPORTS ON` (`-rdynamic`) on `holywisp-bin`, allowing loaded `.so` modules (such as `/home/dev/src/holt/src/c/hw_module.c:965`) to resolve host symbols via `dlsym(RTLD_DEFAULT, name)`.
- **Other `.so` loaders in holyWisp** (for reference):
  - JS runtime plugins: `src/server/nextjs.c:543-595`, `dlopen(so_path, RTLD_NOW | RTLD_LOCAL)` at L562 (cached process-wide in `g_js_plugins`, never `dlclose`d at L601-605).
  - Extension V8 backend: `src/server/ext_runtime.c:879-903`, `dlsym(RTLD_DEFAULT, "hw_ext_js_backend_v1")` at L886, fallback `dlopen(path, RTLD_NOW | RTLD_GLOBAL)` at L890.
  - Stomp edge HMR: `src/server/stomp_edge.c:339-390`, copies `.so` to a temp path and calls `dlopen(tmp_path, RTLD_NOW | RTLD_LOCAL)` at L357, unlinks at L358.
  - System library helper: `src/common/sys_linux_crypt.c:29-31`, `dlopen(name, RTLD_LAZY | RTLD_LOCAL)`.

### 1.2 Do app modules share memory with the server today?

**Yes, within one process (same virtual address space); no explicit cross-process shared-memory arena exists.**

- **Shared today (in-process)**: Because `holywisp` loads `libhw_holt.so` via `dlopen(path, RTLD_NOW | RTLD_LOCAL)` (`app_registry.c:209`) inside a single pthread-based server process (`server.c:2518`), all worker threads and the server core share one virtual address space. Modules receive direct pointers to `st->shared_redis`, `st->shared_pg` (`nginx_conf.c:3019-3020`), and `hw_ext_global_registry()` (`ext_runtime.c:905`).
- **Not shared today**:
  - There are zero calls to `shm_open`, `shm_unlink`, or `memfd_create` anywhere in `/home/dev/src/holyWisp/src` or `/home/dev/src/holyWisp/include`.
  - The only `mmap()` calls in `holyWisp` are `src/npm_core/packument_bin.c:313` (HNPK packument sidecar, `MAP_SHARED`), `src/common/sys_linux.c:314,325,334` (`io_uring` rings, `MAP_SHARED | MAP_POPULATE`), `src/common/sys_linux.c:1221` (crash altstack, `MAP_PRIVATE | MAP_ANONYMOUS`), and `src/apps/roblox_hwpk_serve.c:1219` (HWPK file read, `MAP_PRIVATE`).
  - **Three concrete gaps**:
    1. `RTLD_LOCAL` (`app_registry.c:209`) hides symbols between sibling `.so` modules, so `libhw_holt.so` and `libhw_js2wasm.so` cannot call each other directly without a host-mediated service table.
    2. Per-site registries (`nginx_conf.c:3012,3084`) call `mod->init()` once per `server {}` block that declares `use holt;`, duplicating private heap allocations (such as Holt's 65,536-entry L1 filter cache and vendor tables) across virtual hosts even though the `.so` text segment is shared.
    3. Across restarts (`reuseport_replace` overlap) or helper processes, there is no `MAP_SHARED` arena for read-mostly datasets (blocklist indexes, vendor taxonomies, compiled JS2WASM artifacts), so each process rebuilds and duplicates them in private RAM.

## 2. Target Architecture: Shared Arena + Service Broker

Separate **code sharing** from **data sharing**:

1. **Code pages (`.text`, `.rodata`)**: Keep loading `libhw_holt.so` and `libhw_js2wasm.so` into the single `holywisp` process with `dlopen(path, RTLD_NOW | RTLD_LOCAL)`. Linux already shares clean file-backed `.text` and `.rodata` pages in the page cache across mappings and processes that open the same inode.
2. **Cross-module symbols**: Add a host-owned **service broker** on `hw_app_host_ctx` so `libhw_js2wasm.so` registers a versioned C vtable (`"js2wasm_v1"`) and `libhw_holt.so` looks it up without switching to `RTLD_GLOBAL`.
3. **Shared data arena**: Add a host-owned **shared memory arena** (`hw_shm_arena`) backed by `memfd_create` + `mmap(MAP_SHARED)` (or an optional named file in `/run/holywisp/` for `reuseport_replace` handoff). Both `libhw_holt.so` and `libhw_js2wasm.so` place large read-mostly or cross-site data into named slots inside this arena using relative offsets (never raw pointers across process boundaries):
   - **`libhw_holt.so` slots**:
     - `holt.filter_lists`: flattened domain/URL blocklist tries and vendor category tables (read-only after load, sealable).
     - `holt.filter_l1`: fixed-size open-addressed L1 verdict cache shared across all `server {}` blocks (eliminates per-site duplication).
   - **`libhw_js2wasm.so` slots**:
     - `js2wasm.bytecode`: parsed/compiled Wasm module binaries and constant pools (read-only after compile, sealable).
     - `js2wasm.linear_pool`: pre-reserved shared linear memory slab for read-only guest snapshots or copy-on-write forks.

## 3. Required C API Surface on the holyWisp Side

### 3.1 New header: `include/holywisp/shm_arena.h`

```c
#ifndef HOLYWISP_SHM_ARENA_H
#define HOLYWISP_SHM_ARENA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HW_SHM_ABI_VERSION 1U

// Arena creation/open flags.
#define HW_SHM_READ              (1U << 0)
#define HW_SHM_WRITE             (1U << 1)
#define HW_SHM_CREATE            (1U << 2) // Create if absent; reuse if already open in host.
#define HW_SHM_SEALABLE          (1U << 3) // Allow sealing via F_ADD_SEALS (memfd only).
#define HW_SHM_FALLBACK_PRIVATE  (1U << 4) // Fall back to MAP_PRIVATE|MAP_ANONYMOUS if shm fails.

// Seal flags (mapped to Linux F_SEAL_* when memfd-backed; enforced logically otherwise).
#define HW_SHM_SEAL_SHRINK       (1U << 0)
#define HW_SHM_SEAL_GROW         (1U << 1)
#define HW_SHM_SEAL_WRITE        (1U << 2)

typedef struct hw_shm_arena hw_shm_arena;

typedef struct hw_shm_slot_view {
	uint64_t offset;     // Byte offset from hw_shm_arena_base(arena).
	uint64_t len;        // Payload length in bytes.
	uint64_t generation; // Monotonic generation incremented on publish.
	uint32_t flags;      // Slot flags (e.g. read-only).
	uint32_t reserved;
} hw_shm_slot_view;

// Host-exported functions (also passed via hw_shm_ops in hw_app_host_ctx).
hw_shm_arena *hw_shm_arena_open(const char *name, size_t size_bytes, uint32_t flags,
                                char *err, size_t err_cap);
int hw_shm_arena_attach_fd(int fd, size_t size_bytes, uint32_t flags,
                           hw_shm_arena **out, char *err, size_t err_cap);
void *hw_shm_arena_base(const hw_shm_arena *arena);
size_t hw_shm_arena_size(const hw_shm_arena *arena);
int hw_shm_arena_fd(const hw_shm_arena *arena);          // Returns >=0 fd, or -1 if private fallback.
int hw_shm_arena_is_shared(const hw_shm_arena *arena);   // 1 if MAP_SHARED, 0 if private fallback.
void *hw_shm_arena_alloc(hw_shm_arena *arena, size_t size, size_t align, uint64_t *offset_out);
int hw_shm_arena_seal(hw_shm_arena *arena, uint32_t seal_flags);
int hw_shm_arena_publish_slot(hw_shm_arena *arena, const char *slot_name,
                              uint64_t offset, uint64_t len, uint64_t gen);
int hw_shm_arena_lookup_slot(const hw_shm_arena *arena, const char *slot_name,
                             hw_shm_slot_view *out);
void hw_shm_arena_close(hw_shm_arena *arena);

typedef struct hw_shm_ops {
	uint32_t abi_version;
	hw_shm_arena *(*open)(void *ud, const char *name, size_t size_bytes, uint32_t flags,
	                      char *err, size_t err_cap);
	int (*attach_fd)(void *ud, int fd, size_t size_bytes, uint32_t flags,
	                 hw_shm_arena **out, char *err, size_t err_cap);
	void *(*base)(const hw_shm_arena *arena);
	size_t (*size)(const hw_shm_arena *arena);
	int (*fd)(const hw_shm_arena *arena);
	int (*is_shared)(const hw_shm_arena *arena);
	void *(*alloc)(hw_shm_arena *arena, size_t size, size_t align, uint64_t *offset_out);
	int (*seal)(hw_shm_arena *arena, uint32_t seal_flags);
	int (*publish_slot)(hw_shm_arena *arena, const char *slot_name,
	                    uint64_t offset, uint64_t len, uint64_t gen);
	int (*lookup_slot)(const hw_shm_arena *arena, const char *slot_name,
	                   hw_shm_slot_view *out);
	void (*close)(hw_shm_arena *arena);
} hw_shm_ops;

#ifdef __cplusplus
}
#endif

#endif
```

### 3.2 Additive extension to `include/holywisp/app.h`

Append to the end of `hw_app_host_ctx` (after `void *warp_ud;` at `include/holywisp/app.h:171`) to preserve v1 ABI field offsets, matching the existing convention in `app.h:169`:

```c
	// Optional shared-memory arena operations and cross-module service broker.
	// Appended at the end to preserve v1 ABI field offsets.
	const struct hw_shm_ops *shm;
	void *shm_ud;
	// Register or look up a named versioned vtable across RTLD_LOCAL modules
	// (e.g. "js2wasm_v1" published by libhw_js2wasm.so and consumed by libhw_holt.so).
	int (*service_register)(void *svc_ud, const char *name, uint32_t abi_version, const void *vtable);
	const void *(*service_lookup)(void *svc_ud, const char *name, uint32_t abi_version);
	void *svc_ud;
```

Implementation notes on the holyWisp side:
- `hw_site_table` (or process-global `hw_server`) owns the `hw_shm_ops` context and service broker table, protected by a `pthread_rwlock_t`.
- Calling `hw_shm_arena_open("holt.shared", ...)` twice from two `server {}` blocks returns a refcounted handle to the same underlying mapping instead of allocating a second arena.
- All pointers stored inside an arena must be **base-relative byte offsets** (`uint64_t offset`), never raw `void *`, so a second process attaching the same fd at a different virtual address reads valid structures.

## 4. What Falls Back to Per-Process Copies

Even with a shared arena, the following remain per-process (or per-thread):

1. **ELF writable segments (`.data`, `.bss`, GOT, PLT)**: The dynamic linker maps these `MAP_PRIVATE` (copy-on-write). Each process gets its own copy on first write; `.text` and `.rodata` stay shared via the kernel page cache.
2. **File descriptors and sockets**: Redis/Postgres sockets, epoll/io_uring fds, and open TLS sessions are per-process kernel table entries.
3. **Standard locks and C heap allocations**: `malloc`/`calloc` state, per-request scratch buffers, and `pthread_mutex_t`/`pthread_rwlock_t` initialized without `PTHREAD_PROCESS_SHARED`.
4. **JS2WASM per-isolate execution state and JIT pages**:
   - Wasm call stacks, mutable globals, and per-request linear memory instances must stay private to avoid cross-request corruption.
   - JIT-compiled code buffers require W^X handling; sharing RWX mappings across processes is a security risk. Share only immutable bytecode/IR or sealed AOT read-only data in the arena, and materialize executable JIT pages per process.
5. **Restricted-environment fallback**: If `memfd_create` returns `ENOSYS`/`EPERM` (older kernels, non-Linux dev hosts like macOS, or tight seccomp) or `tmpfs` hits `ENOSPC`, `hw_shm_arena_open` with `HW_SHM_FALLBACK_PRIVATE` falls back to `mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)`. `hw_shm_arena_is_shared()` returns `0` and `hw_shm_arena_fd()` returns `-1`, while all slot and allocation calls continue to work in-process across all worker pthreads.

## 5. Load-Time Ordering Constraints

Startup and reload must follow this strict order:

1. **Host arena and broker init (before config site compilation)**:
   - `holywisp` initializes the process-wide service broker and opens (or inherits via `SCM_RIGHTS` / inherited fd on `reuseport_replace`) the shared arenas before `compile_tables()` (`nginx_conf.c:2680`).
2. **Host pool init**:
   - `st->shared_redis` (`nginx_conf.c:2700`) and `st->shared_pg` (`nginx_conf.c:2707`) are created and attached to `hw_app_host_ctx` along with `shm` and `service_register`/`service_lookup`.
3. **Provider modules before consumer modules**:
   - Library modules that export services (`use js2wasm;` -> `libhw_js2wasm.so`) must be listed and loaded before modules that consume them (`use holt;` -> `libhw_holt.so`).
   - In `libhw_js2wasm.so`'s `mod_init`: open/attach its shared arena, publish read-only slots, and call `host->service_register(host->svc_ud, "js2wasm_v1", 1, &JS2WASM_VT)`.
   - In `libhw_holt.so`'s `mod_init`: open/attach the `"holt"` shared arena (reusing existing slots if already populated by another `server {}` block or inherited process), and call `host->service_lookup(host->svc_ud, "js2wasm_v1", 1)`.
   - **Defensive lazy bind**: If `service_lookup` returns `NULL` during `mod_init` (for example, `use holt;` appeared before `use js2wasm;` in config), `libhw_holt.so` must not fail startup; it retries `service_lookup` lazily on first JS2WASM call (protected by `pthread_once` or atomic pointer).
4. **Populate and seal before workers start**:
   - Read-only arena slots (`holt.filter_lists`, `js2wasm.bytecode`) are written and sealed (`hw_shm_arena_seal`) during `mod_init` before `hw_server_start()` (`server.c:2503`) spawns worker pthreads. Workers then read sealed slots lock-free.
5. **Reload and teardown order**:
   - On fast-path SIGHUP (`server.c:1753-1784`), `hw_app_registry_reload_all` updates generation counters and publishes new slots into the arena without calling `dlclose`.
   - On full config reload (`server.c:1810-1821`), `next_sites` is built and attaches to the same named arenas before `old_sites` is unref'd (`hw_site_table_unref(old_sites)` at L1818). Modules call `hw_shm_arena_close` in `destroy`, which drops only their refcount; the underlying mapping is unmapped only when the last refcount drops at process exit.
   - Modules with background threads (like `libhw_holt.so`'s `pin_module_mapping()` at `src/c/hw_module.c:1098-1117`) keep their `.so` mapping pinned so `dlclose` never unmaps live code.

## 6. Alternatives and Tradeoffs

| Approach | Sharing scope | Crash cleanup | Sealing / immutability | Tradeoffs |
| --- | --- | --- | --- | --- |
| **1. One process, many `.so` (`dlopen` only)** | All worker pthreads in one `holywisp` process | Automatic on process exit | None (process heap is writable by any module) | Zero syscall overhead, direct pointers, already how `holyWisp` works (`app_registry.c:209`). Does not share across `reuseport_replace` restarts or external CLI/helper processes, and `RTLD_LOCAL` blocks sibling `.so` calls without a service broker. |
| **2. `memfd_create` + `mmap(MAP_SHARED)`** | In-process threads + any child/sibling process given the fd (`SCM_RIGHTS` or exec inheritance) | Automatic (kernel frees when last fd/mapping closes; no stale files) | Native Linux `F_ADD_SEALS` (`F_SEAL_WRITE`, `F_SEAL_SHRINK`, `F_SEAL_GROW`) | Clean lifecycle, no `/dev/shm` name collisions or stale files on SIGKILL, supports hardware-enforced read-only sealing for blocklists and Wasm blobs. Linux-only (needs private `mmap` fallback on macOS/BSD); unrelated processes need fd passing rather than a path. |
| **3. POSIX `shm_open` (`/dev/shm/<name>`) + `mmap(MAP_SHARED)`** | Any process on the host with matching UID/permissions | Stale `/dev/shm/<name>` files remain after `SIGKILL` unless unlinked | None (no `F_ADD_SEALS`; only `mprotect` per process) | Easy for unrelated processes to attach by name without fd passing; POSIX portable. Requires careful permissions (`0600`), tmpfs quota management, and startup cleanup of orphaned segments. |
| **4. File-backed `mmap(MAP_SHARED)` (`/run/holywisp/*.arena`)** | Any process on the host with path access; survives restarts if kept on tmpfs | Stale files on crash unless unlinked or recreated atomically via rename | Read-only via `chmod 0444` + `PROT_READ` mapping (no kernel seals) | Matches `holyWisp`'s existing HNPK sidecar pattern (`src/npm_core/packument_bin.c:313`); supports atomic swap by `rename()` + new `mmap`. Slightly more filesystem plumbing than `memfd_create`, and writable arenas can trigger dirty page writeback if placed on disk instead of tmpfs (`/run`). |

## 7. Recommended Approach

Keep the single-process `dlopen(RTLD_NOW | RTLD_LOCAL)` model for loading `libhw_holt.so` and `libhw_js2wasm.so` (sharing code pages and zero-copy host pools across all worker pthreads), and add a host-owned `memfd_create` + `mmap(MAP_SHARED)` arena (`include/holywisp/shm_arena.h`) plus a `service_register`/`service_lookup` broker on `hw_app_host_ctx` (with automatic `MAP_PRIVATE | MAP_ANONYMOUS` fallback on non-Linux or restricted hosts).

Why this wins:
- Fits `holyWisp`'s existing single-process pthread architecture without adding IPC latency on the hot HTTP/filter path.
- Fixes all three current gaps: enables `RTLD_LOCAL` sibling modules (`libhw_holt.so` <-> `libhw_js2wasm.so`) to bind cleanly, eliminates per-site heap duplication when multiple `server {}` blocks use the same module, and supports sealed read-only data sharing (`F_ADD_SEALS`) plus fd-based handoff across `reuseport_replace` restarts without leaving stale `/dev/shm` files on crash.

## 8. Shipped status (2026-12-22)

- **Contract header and ABI test**: `include/holt/hw_shm_contract.h` and `tests/c/test_hw_shm_contract.c` verify binary ABI compatibility with `/home/dev/src/holyWisp/include/holywisp/shm_arena.h` (`HW_SHM_ABI_VERSION == 1`, `sizeof(hw_shm_slot_view) == 32`, field offsets `0/8/16/24/28`, all open/seal flags, all 5 canonical slot names, and all 10 `hw_shm_arena_*` function signatures).
- **Host arena binding and POSIX fallback (`src/c/shm_region.c`)**:
  - `holt_shm_open()` and `holt_shm_open_with_host()` resolve `hw_shm_arena_*` via `dlsym(RTLD_DEFAULT, ...)` and bind to the host arena when all required symbols are exported.
  - When bound to a host arena, `holt_shm_wasm_put()` publishes `js2wasm.bytecode` (`HW_SHM_SLOT_JS2WASM_BYTECODE`) and `holt_shm_filter_list_put()` publishes `holt.filter_lists` (`HW_SHM_SLOT_HOLT_FILTER_LISTS`) through `hw_shm_arena_publish_slot`, verified by `holt_shm_lookup_host_slot()` in `tests/c/test_hw_shm_contract.c`.
  - When host symbols are absent, `holt_shm_open()` falls back cleanly to POSIX `shm_open` (`posix_shm`) or anonymous `MAP_SHARED` (`anon`).
- **Observability (`src/c/hw_module.c`, `src/c/c_backend_v2.c`)**:
  - `hw_app_health_v1` reports `shm=<0|1> shm_mode=<host_arena|posix_shm|anon|off> shm_name=<segment>`, and `/_holt/api/c-backend/status` and `/_holt/api/health` report both `shm_mode` and `shm_name` (from `holt_shm_segment_name()`), so operators can tell the host arena (`<name>_arena`) apart from the POSIX fallback (`<name>`) without guessing.
- **Current host status on `edge` vs `devbox`**:
  - `devbox` `/home/dev/src/holyWisp/build/release/holywisp`: `nm -D` shows 10/10 `hw_shm_arena_*` dynamic symbols (`T`).
  - `edge` `/opt/abulxt-wisp/holywisp` (deployed via `mxzatri5-6f809b`, `sha256: 88f6a9735b2a0c1eaeeea75aedbd059197b9051761ec2b9e3fdcf06478f07f32`): `nm -D` shows 10/10 `hw_shm_arena_*` dynamic symbols (`T`).
  - **Stale-segment incident (2026-12-22)**: after holyWisp deployed the arena symbols to `edge`, `libhw_holt.so` initially stayed on `posix_shm` because a pre-existing `/dev/shm/holt_shared_v1` (3,201,472 bytes, magic `54 4c 4f 48` = `HOLT` from the earlier POSIX fallback) sat at the same path; `hw_shm_arena_open` opened it via `EEXIST`, rejected `HOLT != HWSM`, and returned `NULL`. Removing the stale file and restarting `edge` flipped live PID `1346251` to `host_arena` without rebuilding `libhw_holt.so` (`/dev/shm/holt_shared_v1` recreated at `3,463,616 bytes` with magic `4d 53 57 48` = `HWSM`, mapped `rw-s`).
  - **Durable fix**: `src/c/shm_region.c` opens the host arena under `<name>_arena` (`/holt_shared_v1_arena`) so it never collides with a raw POSIX `HOLT` segment, serializes named opens with a process-local mutex plus `flock(LOCK_EX)`, validates existing POSIX segments via `fstat` size plus `magic`, `version`, and `total_bytes` (rebuilding older or truncated layouts via `ftruncate` + `init_layout` before `mmap` instead of reusing or hitting `SIGBUS`), logs `hw_shm_arena_open` errors to `stderr`, and exposes `holt_shm_segment_name()` for health output. `tests/c/test_hw_shm_contract.c` (`test_stale_magic_rejection_and_rebuild`, `test_wrong_version_rebuild`, `test_undersized_segment_rebuild`, `test_concurrent_two_thread_open`) verifies foreign-magic host rejection, stale-magic rebuild, version mismatch rebuild, undersized layout rebuild, concurrent two-thread open, and distinct segment names.
