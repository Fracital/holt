# JS2WASM and holyWisp module loader notes

Date: 2026-12-22
Sources: `/home/dev/src/powermouse` (peer agent `01a8cacf-b620-46f7-81e6-911a9275fb20`), `/home/dev/src/holyWisp`, and `/home/dev/src/holt`.

## 1. PowerMouse JS2WASM toolchain

PowerMouse implements an AOT JavaScript-to-WebAssembly compiler and an AST scope-lifter as standalone, workspace-free Rust crates under `/home/dev/src/powermouse/rust/`:

- `/home/dev/src/powermouse/rust/js2wasm/Cargo.toml` (lines 1-32):
  - Crate name: `js2wasm`, edition `2024`, `crate-type = ["cdylib", "rlib", "staticlib"]` (lines 13-15).
  - Parser dependency: `oxc = { version = "=0.158.0", default-features = false, features = ["ast_visit"] }` (line 18).
  - Release profile: `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true`, with `opt-level = 3` overrides for `oxc_parser` and `js2wasm` (lines 20-32).
- `/home/dev/src/powermouse/rust/js2wasm/src/compiler.rs`:
  - Entry point `compile_js_to_wasm(source: &str, script_url: &str) -> Result<CompileOutput, String>`.
  - Parses JS with OXC (`0.158.0`) and emits an MVP WebAssembly binary (`\0asm\x01\0\0\0`).
  - Uses NaN-boxed `i64` tagged values, bump-allocated linear memory (`STR`, `ENV`, `CLOSURE`, `OBJ`, `ARR` heaps), a shadow call stack for JS-style stack traces, verbatim `fn.toString()` source slices, and direct host imports without a JS engine in the loop.
- `/home/dev/src/powermouse/rust/js2wasm/src/scope_lift.rs`:
  - Entry point `lift_scopes_for_suspend(source: &str, script_id: &str) -> LiftResult` for AST scope-lifting (suspend/resume).
- `/home/dev/src/powermouse/rust/js2wasm/src/lib.rs`:
  - WASM32 cdylib exports: `alloc` (line 26), `dealloc` (line 37), `out_ptr` (line 47), `out_len` (line 52), `meta_ptr` (line 57), `meta_len` (line 123), `compile_js` (line 136), `lift_scopes` (line 173). Uses `thread_local!` buffers `OUT_PRIMARY` and `OUT_META` (lines 20-23).
  - Native C ABI exports: `js2wasm_compile_c(src, src_len, url, url_len, out_ptr, out_len) -> i32` (lines 65-109) and `js2wasm_free_buf(ptr, len)` (lines 113-120).
- `/home/dev/src/powermouse/rust/js2wasm_runner/Cargo.toml` (lines 1-22) and `src/lib.rs` (lines 1-202):
  - Standalone Cranelift JIT runner (`crate-type = ["rlib", "staticlib"]`, line 14).
  - Depends on `js2wasm` (path dep) and `cranelift-codegen`, `cranelift-frontend`, `cranelift-jit`, `cranelift-module`, `cranelift-native` pinned to `=0.138.1` (lines 17-22).
  - Exposes C ABI: `js2wasm_runner_run` (line 68), `js2wasm_runner_take_logs` (line 152), `js2wasm_runner_take_error` (line 174), and `js2wasm_runner_free` (line 195).
  - Offline crate cache note on devbox: `oxc 0.158.0` and `cranelift-* 0.138.1` are cached locally; `wasmi` and `wasmtime` are not cached, so offline builds use `cranelift-jit`.
- C11 wrapper in PowerMouse:
  - `/home/dev/src/powermouse/native/stomp-remote-worker/rw_js2wasm.h` (lines 12-27) and `rw_js2wasm.c` (lines 5-25) wrap `js2wasm_compile_c` and `js2wasm_free_buf` behind `rw_js2wasm_compile` and `rw_js2wasm_free`.

### Build commands (offline)

```sh
cargo test --manifest-path rust/js2wasm/Cargo.toml --offline
cargo build --manifest-path rust/js2wasm/Cargo.toml --release --offline
cargo build --manifest-path rust/js2wasm/Cargo.toml --release --target wasm32-unknown-unknown --offline
```

## 2. Output artifact layout

- `rust/js2wasm/target/release/libjs2wasm.a`: native staticlib (51,158,150 bytes).
- `assets/js2wasm.wasm` and `dist/js2wasm.wasm`: wasm32 cdylib (895,972 bytes), copied in `/home/dev/src/powermouse/build.js` lines 2214-2217.
- Sibling WASM modules in `dist/`: `vdomCore.wasm`, `lowerer.wasm`, `scopedCss.wasm`, `codec.wasm`, `blocker.wasm`, `core.wasm`, `rtc.wasm`.

## 3. Runtime loading in PowerMouse

- JS/Node/Browser loader: `/home/dev/src/powermouse/src/vdom/js2wasmLoader.ts` (lines 118-413).
  - `initJs2Wasm(input)` (lines 118-135) compiles a `WebAssembly.Module` and caches a singleton `WebAssembly.Instance` with exports `memory`, `alloc`, `dealloc`, `compile_js`, `lift_scopes`, `out_ptr`, `out_len`, `meta_ptr`, `meta_len`.
  - `loadWasmBytesNode()` (lines 151-218) resolves `js2wasm.wasm` relative to `import.meta.url` or `process.cwd()` using `process.getBuiltinModule('node:fs')`.
  - `compileJsWithRust(source, scriptUrl)` (lines 296-345) copies UTF-8 input into linear memory via `alloc`, calls `compile_js`, reads JSON metadata from `meta_ptr`/`meta_len` and WASM bytes from `out_ptr`/`out_len`, frees input buffers with `dealloc`, and trims the instance if linear memory exceeds 16 MiB (`MAX_RETAINED_WASM_MEMORY_BYTES`, line 109).
- Native remote worker: `/home/dev/src/powermouse/native/stomp-remote-worker/rw_bootstrap.js` lines 1037-1041 loads `js2wasm.wasm` into the worker. PowerMouse currently links `libjs2wasm.a` statically into native binaries rather than loading it as a holyWisp `.so`.

## 4. holyWisp app module loader, dlopen, and shared memory

Inspected directly in `/home/dev/src/holyWisp`:

- ABI header: `/home/dev/src/holyWisp/include/holywisp/app.h` (lines 20-208).
  - `HW_APP_ABI_VERSION = 1U` (line 20), `HW_APP_MAX_MODULES = 32` (line 21), `HW_APP_MAX_MOUNTS = 16` (line 22).
  - `hw_app_host_ctx` (lines 159-172) passes borrowed shared `hw_app_redis *redis`, shared `hw_app_pg_pool *pg`, clock callbacks `now_ms`/`wall_sec`, `arg` from `use <name> <arg>;`, and `warp_mark_socket`.
  - `hw_app_module` (lines 174-191) defines `init`, `on_http`, `on_ws`, `allow_domain`, `on_reload`, `destroy`, and `default_mounts`.
  - Exported `.so` symbols:
    - Required: `const hw_app_module *hw_app_module_v1(void)` (line 195).
    - Optional: `int hw_app_health_v1(void *state, char *detail, size_t detail_cap)` (line 200).
    - Optional: `int hw_app_filter_check_v1(void *state, const char *url, const char *vendor_slug, char *category_out, size_t category_cap)` (line 206).
- Module discovery and `dlopen`: `/home/dev/src/holyWisp/src/server/app_registry.c` (lines 192-255) and `/home/dev/src/holyWisp/src/server/nginx_conf.c` (lines 3010-3090).
  - Built-in modules are matched by name in `nginx_conf.c` lines 3028-3076. External modules fall through to `hw_app_registry_load_so` (lines 3082-3086) using `HOLYWISP_APP_DIR` (default `/usr/lib/holywisp/apps`).
  - `hw_app_registry_load_so` validates `[a-z0-9_-]`, formats `<module_dir>/libhw_<name>.so` (line 204), and calls `dlopen(path, RTLD_NOW | RTLD_LOCAL)` (line 209).
  - It resolves `hw_app_module_v1` (line 214), optional `hw_app_health_v1` (line 241), and optional `hw_app_filter_check_v1` (line 247).
  - On shutdown, `hw_app_registry_free` calls `mod->destroy(state)` and then `dlclose(dl_handle)` (lines 126-131).
- Process and shared memory model:
  - holyWisp runs as a single multi-threaded process (worker threads created with `pthread_create`; no HTTP worker `fork()`). All loaded `libhw_*.so` modules live in the same virtual address space and share one Redis adapter (`hw_app_redis_adapter_new`) and one Postgres pool (`hw_app_pg_pool_new`, `/home/dev/src/holyWisp/src/server/app_pools.h` lines 15-21).
  - Because `app_registry.c:209` loads app modules with `RTLD_LOCAL`, symbols inside one `libhw_*.so` are not visible to other `.so` modules via `dlsym(RTLD_DEFAULT, ...)` unless the host exports them (as `ext_runtime.c:890` does with `dlopen(path, RTLD_NOW | RTLD_GLOBAL)` for `libhw_v8.so`) or the modules share a named POSIX shared memory segment (`shm_open` + `mmap(..., MAP_SHARED, ...)`).
  - Existing Holt `.so` integration in `/home/dev/src/holt/src/c/hw_module.c`:
    - Builds `libhw_holt.so` (`/home/dev/src/holt/CMakeLists.txt` lines 175-183).
    - Exports `hw_app_module_v1` (`hw_module.c`), `hw_app_health_v1` (reporting `vendors`, `platforms`, `c_backend_v2`, `shm`, and `shm_mode`), and `hw_app_filter_check_v1`.
    - Resolves host extension runtime and `hw_shm_arena_*` symbols via `dlsym(RTLD_DEFAULT, ...)` and publishes compiled WASM bytecode under `js2wasm.bytecode` when bound to a host arena (falling back to POSIX `shm_open` otherwise). Pins its own mapping via `dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD)` so background threads never run on unmapped text pages during unload.
