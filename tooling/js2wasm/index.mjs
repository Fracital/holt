import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const MAX_RETAINED_WASM_MEMORY_BYTES = 16 * 1024 * 1024;

let cachedModule = null;
let cachedExports = null;

function defaultWasmPath() {
	const here = path.dirname(fileURLToPath(import.meta.url));
	return path.resolve(here, 'wasm/js2wasm.wasm');
}

export function initJs2Wasm(input) {
	let mod;
	if (input instanceof WebAssembly.Module) {
		mod = input;
	} else if (input instanceof Uint8Array) {
		const copy = input.buffer.slice(input.byteOffset, input.byteOffset + input.byteLength);
		mod = new WebAssembly.Module(copy);
	} else {
		mod = new WebAssembly.Module(input);
	}
	cachedModule = mod;
	const inst = new WebAssembly.Instance(mod, {});
	cachedExports = inst.exports;
	return cachedExports;
}

export function resetJs2WasmInstance() {
	cachedExports = null;
}

function getExports() {
	if (cachedExports) return cachedExports;
	if (cachedModule) {
		cachedExports = new WebAssembly.Instance(cachedModule, {}).exports;
		return cachedExports;
	}
	const raw = readFileSync(defaultWasmPath());
	return initJs2Wasm(new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength));
}

function maybeTrimInstance(ex) {
	if (ex.memory.buffer.byteLength > MAX_RETAINED_WASM_MEMORY_BYTES) {
		cachedExports = null;
	}
}

function writeBytes(ex, bytes) {
	if (bytes.byteLength === 0) return 0;
	const ptr = ex.alloc(bytes.byteLength);
	if (ptr === 0) {
		throw new Error(`js2wasm.wasm alloc(${bytes.byteLength}) failed`);
	}
	new Uint8Array(ex.memory.buffer, ptr, bytes.byteLength).set(bytes);
	return ptr;
}

export function compileJs(source, scriptUrl = 'inline.js') {
	const ex = getExports();
	const srcBytes = textEncoder.encode(String(source));
	const urlBytes = textEncoder.encode(String(scriptUrl));
	const srcPtr = writeBytes(ex, srcBytes);
	const urlPtr = writeBytes(ex, urlBytes);
	try {
		const status = ex.compile_js(srcPtr, srcBytes.byteLength, urlPtr, urlBytes.byteLength);
		const mPtr = ex.meta_ptr();
		const mLen = ex.meta_len();
		const metaStr = mLen > 0
			? textDecoder.decode(new Uint8Array(ex.memory.buffer, mPtr, mLen))
			: '';
		if (status !== 0) {
			throw new Error(metaStr || 'js2wasm compilation failed');
		}
		const oPtr = ex.out_ptr();
		const oLen = ex.out_len();
		const wasmBinary = new Uint8Array(ex.memory.buffer, oPtr, oLen).slice();
		const meta = metaStr ? JSON.parse(metaStr) : {};
		return {
			wasmBinary,
			functionCount: meta.functionCount ?? 0,
			staticStringCount: meta.staticStringCount ?? 0,
			initialHeapTop: meta.initialHeapTop ?? 0,
			debugInfo: meta.debugInfo ?? null,
		};
	} finally {
		if (urlPtr !== 0) ex.dealloc(urlPtr, urlBytes.byteLength);
		if (srcPtr !== 0) ex.dealloc(srcPtr, srcBytes.byteLength);
		maybeTrimInstance(ex);
	}
}

export function liftScopes(source, scriptId = 'script') {
	if (!source || !String(source).trim()) {
		return { code: String(source ?? ''), lifted: false, fnIds: [] };
	}
	const ex = getExports();
	const srcBytes = textEncoder.encode(String(source));
	const idBytes = textEncoder.encode(String(scriptId));
	const srcPtr = writeBytes(ex, srcBytes);
	const idPtr = writeBytes(ex, idBytes);
	try {
		const status = ex.lift_scopes(srcPtr, srcBytes.byteLength, idPtr, idBytes.byteLength);
		const mPtr = ex.meta_ptr();
		const mLen = ex.meta_len();
		const metaStr = mLen > 0
			? textDecoder.decode(new Uint8Array(ex.memory.buffer, mPtr, mLen))
			: '';
		if (status !== 0) {
			return { code: String(source), lifted: false, fnIds: [], reason: metaStr || 'scope lift failed' };
		}
		const meta = metaStr ? JSON.parse(metaStr) : { lifted: false, fnIds: [] };
		if (!meta.lifted) {
			return {
				code: String(source),
				lifted: false,
				fnIds: meta.fnIds ?? [],
				...(meta.reason !== undefined ? { reason: meta.reason } : {}),
			};
		}
		const oPtr = ex.out_ptr();
		const oLen = ex.out_len();
		const code = oLen > 0
			? textDecoder.decode(new Uint8Array(ex.memory.buffer, oPtr, oLen))
			: '';
		return { code, lifted: true, fnIds: meta.fnIds ?? [] };
	} finally {
		if (idPtr !== 0) ex.dealloc(idPtr, idBytes.byteLength);
		if (srcPtr !== 0) ex.dealloc(srcPtr, srcBytes.byteLength);
		maybeTrimInstance(ex);
	}
}
