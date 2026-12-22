# js2wasm

OXC-powered JavaScript-to-WebAssembly AOT compiler and AST scope-lifter, packaged for `https://pm.eli.gift`.

## Install

Configure the `pm.eli.gift` registry and install `js2wasm` via your package manager or holyWisp CLI.

## CLI usage

```sh
js2wasm compile input.js -o output.wasm
js2wasm lift input.js --id s0 -o lifted.js
```

## ESM API

```js
import { compileJs, liftScopes } from 'js2wasm';

const { wasmBinary, functionCount } = compileJs('function add(a, b) { return a + b; }', 'add.js');
const lifted = liftScopes('let x = 0; function inc() { return ++x; }', 's0');
```
