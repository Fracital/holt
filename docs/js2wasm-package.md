# js2wasm package

Date: 2026-12-22
Package directory: `/home/dev/src/holt/tooling/js2wasm`
Target registry: `https://pm.eli.gift` (writable origin: `https://pm.int.eli.gift`)

## Package layout

- `/home/dev/src/holt/tooling/js2wasm/package.json`: `"name": "js2wasm"`, `"version": "0.1.0"`, ESM entry `./index.mjs`, CLI binary `./bin/js2wasm.mjs`.
- `/home/dev/src/holt/tooling/js2wasm/index.mjs`: exports `initJs2Wasm`, `resetJs2WasmInstance`, `compileJs(source, scriptUrl)`, and `liftScopes(source, scriptId)`.
- `/home/dev/src/holt/tooling/js2wasm/bin/js2wasm.mjs`: CLI entry point supporting `compile`, `lift`, `--version`, and `--help`.
- `/home/dev/src/holt/tooling/js2wasm/wasm/js2wasm.wasm`: 895,972-byte OXC JS-to-WASM compiler (`sha256: 02484714f3e77f68640f2bb03438790fa809e1ec53b712a3301904874b936f08`, copied from `/home/dev/src/powermouse/assets/js2wasm.wasm`).

## Install

Once published to `pm.eli.gift`:

```sh
holywisp pm install js2wasm
```

Or configure the registry URL `https://pm.eli.gift` in your package manager configuration and install `js2wasm@0.1.0`.

## CLI usage

```sh
# Compile JavaScript to MVP WebAssembly
js2wasm compile input.js -o output.wasm --meta

# Compile from stdin
printf 'function add(a, b) { return a + b; }\n' | js2wasm compile - -o out.wasm --meta

# Scope-lift JavaScript for suspend/resume
js2wasm lift input.js --id s0 -o lifted.js --meta
```

## ESM API usage

```js
import { compileJs, liftScopes } from 'js2wasm';

const { wasmBinary, functionCount } = compileJs('function add(a, b) { return a + b; }', 'add.js');
const lifted = liftScopes('let c = 0; function inc() { return ++c; }', 's0');
```

## Publish status (2026-12-22)

- Published to `https://pm.int.eli.gift/js2wasm` (HTTP 201) using a `js2wasm`-scoped token (`holt:devbox`, key `k_holt_js2wasm`):
  - Package: `js2wasm@0.1.0` (`tag: latest`, visibility `public`)
  - Tarball size: `476,674 bytes` (`465.5 KB`)
  - Integrity: `sha512-PWNH+Wf13U9WvnYj1vRt5bsXTQm3bIAT2PVVcEoP7Ez9e2TpMOuahsPJzwg5kNG9VR84r6SeLsz4KoSoYX/F7g==`
- Synced to `https://pm.eli.gift` via `hw_pm_deploy` (`deploymentId: 27b40dc9-674f-412f-a04f-a20df27e7f36`).
- Verified retrieval via `hw_npm_info` and `hw_npm_browse` against `https://pm.eli.gift`.
- Shared-memory integration: `src/c/shm_region.c` publishes compiled WASM payloads to the canonical `js2wasm.bytecode` slot via `hw_shm_arena_publish_slot` when host arena symbols are present, verified by `tests/c/test_hw_shm_contract.c`.
