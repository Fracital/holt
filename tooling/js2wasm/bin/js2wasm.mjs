#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { compileJs, liftScopes } from '../index.mjs';

function readPkgVersion() {
	const pkgPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../package.json');
	return JSON.parse(readFileSync(pkgPath, 'utf8')).version;
}

function usage() {
	console.log(`js2wasm ${readPkgVersion()} - OXC JS-to-WASM AOT compiler and AST scope-lifter

Usage:
  js2wasm compile <input.js> [-o <out.wasm>] [--url <scriptUrl>] [--meta]
  js2wasm lift <input.js> [-o <out.js>] [--id <scriptId>] [--meta]
  js2wasm --version
  js2wasm --help`);
}

function parseArgs(argv) {
	const args = argv.slice(2);
	if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
		usage();
		process.exit(0);
	}
	if (args.includes('-v') || args.includes('--version')) {
		console.log(readPkgVersion());
		process.exit(0);
	}
	const cmd = args[0];
	let input = null;
	let output = null;
	let url = null;
	let id = 'script';
	let printMeta = false;

	for (let i = 1; i < args.length; i++) {
		const a = args[i];
		if ((a === '-o' || a === '--out') && i + 1 < args.length) {
			output = args[++i];
		} else if (a === '--url' && i + 1 < args.length) {
			url = args[++i];
		} else if (a === '--id' && i + 1 < args.length) {
			id = args[++i];
		} else if (a === '--meta') {
			printMeta = true;
		} else if ((a === '-' || !a.startsWith('-')) && input === null) {
			input = a;
		} else {
			console.error(`js2wasm: unknown argument: ${a}`);
			process.exit(2);
		}
	}
	return { cmd, input, output, url, id, printMeta };
}

const opts = parseArgs(process.argv);
if (!opts.input) {
	console.error('js2wasm: missing input file');
	process.exit(2);
}

const source = opts.input === '-' ? readFileSync(0, 'utf8') : readFileSync(opts.input, 'utf8');

if (opts.cmd === 'compile') {
	const scriptUrl = opts.url || (opts.input === '-' ? 'stdin.js' : path.basename(opts.input));
	const res = compileJs(source, scriptUrl);
	const outPath = opts.output || (opts.input === '-' ? null : opts.input.replace(/\.[^.]+$/, '') + '.wasm');
	if (outPath) {
		writeFileSync(outPath, res.wasmBinary);
	} else {
		process.stdout.write(Buffer.from(res.wasmBinary));
	}
	if (opts.printMeta || outPath) {
		const summary = {
			output: outPath,
			bytes: res.wasmBinary.byteLength,
			functionCount: res.functionCount,
			staticStringCount: res.staticStringCount,
			initialHeapTop: res.initialHeapTop,
		};
		console.log(JSON.stringify(summary));
	}
} else if (opts.cmd === 'lift') {
	const res = liftScopes(source, opts.id);
	if (opts.output) {
		writeFileSync(opts.output, res.code, 'utf8');
	} else if (!opts.printMeta) {
		process.stdout.write(res.code);
	}
	if (opts.printMeta) {
		console.log(JSON.stringify({ lifted: res.lifted, fnIds: res.fnIds, reason: res.reason ?? null }));
	}
} else {
	console.error(`js2wasm: unknown command: ${opts.cmd}`);
	usage();
	process.exit(2);
}
