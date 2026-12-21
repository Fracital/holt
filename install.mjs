#!/usr/bin/env node
/**
 * Cross-platform installer for holt CLI and holt-mcp (Linux, macOS, Windows).
 * Uses zero external dependencies and runs on Node.js >= 20.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const FILES = [
  "mcp/cli.mjs",
  "mcp/server.mjs",
  "mcp/lib/holt_api.mjs",
  "mcp/lib/discord_edge.mjs",
  "mcp/lib/edge_admin.mjs",
  "mcp/lib/giveaway_api.mjs",
];

function shQuote(s) {
  return `'${String(s).replace(/'/g, `'\\''`)}'`;
}

function psQuote(s) {
  return `'${String(s).replace(/'/g, "''")}'`;
}

function cmdQuote(s) {
  const str = String(s);
  if (/[\r\n"]/.test(str)) {
    throw new Error(`Unsupported character in Windows launcher path: ${str}`);
  }
  return `"${str.replace(/%/g, "%%")}"`;
}

function parseArgs(argv) {
  const opts = {
    home: process.env.HOLT_HOME || path.join(os.homedir(), ".holt"),
    binDir:
      process.env.HOLT_BIN_DIR ||
      (process.platform === "win32"
        ? path.join(os.homedir(), ".holt", "bin")
        : path.join(os.homedir(), ".local", "bin")),
    repo: process.env.HOLT_REPO_SLUG || "Fracital/holt",
    branch: process.env.HOLT_BRANCH || "main",
    rawBase: (process.env.HOLT_GITHUB_RAW || "https://raw.githubusercontent.com").replace(/\/$/, ""),
    source: "",
    noPath: process.env.HOLT_NO_MODIFY_PATH === "1",
    noCompletions: process.env.HOLT_NO_COMPLETIONS === "1",
  };
  const takeValue = (i, flag) => {
    if (i + 1 >= argv.length) {
      throw new Error(`Missing value for ${flag}`);
    }
    return argv[i + 1];
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--home") opts.home = takeValue(i++, a);
    else if (a.startsWith("--home=")) opts.home = a.slice("--home=".length);
    else if (a === "--bin-dir") opts.binDir = takeValue(i++, a);
    else if (a.startsWith("--bin-dir=")) opts.binDir = a.slice("--bin-dir=".length);
    else if (a === "--repo") opts.repo = takeValue(i++, a);
    else if (a.startsWith("--repo=")) opts.repo = a.slice("--repo=".length);
    else if (a === "--branch") opts.branch = takeValue(i++, a);
    else if (a.startsWith("--branch=")) opts.branch = a.slice("--branch=".length);
    else if (a === "--source") opts.source = takeValue(i++, a);
    else if (a.startsWith("--source=")) opts.source = a.slice("--source=".length);
    else if (a === "--no-path") opts.noPath = true;
    else if (a === "--no-completions") opts.noCompletions = true;
    else if (a === "--help" || a === "-h") {
      console.log(`Usage: node install.mjs [--home DIR] [--bin-dir DIR] [--source DIR] [--repo OWNER/REPO] [--branch BRANCH] [--no-path] [--no-completions]`);
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  opts.home = path.resolve(opts.home);
  opts.binDir = path.resolve(opts.binDir);
  if (opts.source) opts.source = path.resolve(opts.source);
  if (!opts.repo || opts.repo.startsWith("/") || opts.repo.includes("..")) {
    throw new Error(`Invalid --repo value: ${opts.repo}`);
  }
  if (!opts.branch || opts.branch.startsWith("/") || opts.branch.includes("..")) {
    throw new Error(`Invalid --branch value: ${opts.branch}`);
  }
  return opts;
}

async function readSourceFile(opts, rel) {
  if (opts.source) {
    const full = path.join(opts.source, rel);
    return fs.readFileSync(full, "utf8");
  }
  const url = `${opts.rawBase}/${opts.repo}/${opts.branch}/${rel}`;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 30000);
  try {
    const res = await fetch(url, { signal: ac.signal });
    if (!res.ok) {
      throw new Error(`Failed to download ${url} (HTTP ${res.status})`);
    }
    return await res.text();
  } catch (err) {
    if (err?.name === "AbortError") {
      throw new Error(`Timed out downloading ${url}`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

function writeAtomic(dest, content, mode = undefined) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const tmp = `${dest}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmp, content, mode !== undefined ? { encoding: "utf8", mode } : "utf8");
  fs.renameSync(tmp, dest);
  if (mode !== undefined && process.platform !== "win32") {
    fs.chmodSync(dest, mode);
  }
}

function writeLauncher(binDir, name, scriptPath, nodeBin) {
  const resolvedScript = path.resolve(scriptPath);
  if (process.platform === "win32") {
    const cmdPath = path.resolve(binDir, `${name}.cmd`);
    const ps1Path = path.resolve(binDir, `${name}.ps1`);
    if (cmdPath === resolvedScript || ps1Path === resolvedScript) {
      throw new Error(`Refusing to overwrite ${resolvedScript} with a launcher`);
    }
    writeAtomic(cmdPath, `@echo off\r\n${cmdQuote(nodeBin)} ${cmdQuote(resolvedScript)} %*\r\n`);
    writeAtomic(ps1Path, `& ${psQuote(nodeBin)} ${psQuote(resolvedScript)} @args\r\nexit $LASTEXITCODE\r\n`);
  } else {
    const binPath = path.resolve(binDir, name);
    if (binPath === resolvedScript) {
      throw new Error(`Refusing to overwrite ${resolvedScript} with a launcher`);
    }
    writeAtomic(binPath, `#!/bin/sh\nexec ${shQuote(nodeBin)} ${shQuote(resolvedScript)} "$@"\n`, 0o755);
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const nodeBin = process.env.HOLT_NODE_BIN || process.execPath;

  const cliPath = path.resolve(opts.home, "mcp/cli.mjs");
  const serverPath = path.resolve(opts.home, "mcp/server.mjs");

  // Guard before touching disk if binDir points at the target script directory.
  if (opts.binDir === path.dirname(cliPath) || opts.binDir === path.dirname(serverPath)) {
    throw new Error(`Refusing to use ${opts.binDir} as --bin-dir (collides with installed mcp files)`);
  }
  if (opts.source) {
    const srcMcp = path.resolve(opts.source, "mcp");
    if (opts.binDir === srcMcp) {
      throw new Error(`Refusing to use ${opts.binDir} as --bin-dir (collides with source mcp directory)`);
    }
  }

  fs.mkdirSync(opts.home, { recursive: true });
  fs.mkdirSync(opts.binDir, { recursive: true });

  for (const rel of FILES) {
    const content = await readSourceFile(opts, rel);
    const dest = path.resolve(opts.home, rel);
    const isExec = (rel.endsWith("cli.mjs") || rel.endsWith("server.mjs")) && process.platform !== "win32";
    writeAtomic(dest, content, isExec ? 0o755 : undefined);
  }

  writeLauncher(opts.binDir, "holt", cliPath, nodeBin);
  writeLauncher(opts.binDir, "holt-mcp", serverPath, nodeBin);

  if (!opts.noCompletions && process.platform !== "win32") {
    const r = spawnSync(nodeBin, [cliPath, "completion", "install"], { stdio: "inherit" });
    if (r.status !== 0) {
      console.warn(`Warning: failed to install shell completions (exit ${r.status ?? "unknown"})`);
    }
  }

  console.log(`Installed holt and holt-mcp to ${opts.binDir} (files in ${opts.home}).`);
  console.log(`Try: holt check example.org`);
}

main().catch((err) => {
  console.error(`holt install failed: ${err?.message || err}`);
  process.exit(1);
});
