import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { sanitizeSnowflake, discordEdgeRequest } from "./lib/discord_edge.mjs";
import {
  byodSet,
  banAdd,
  byodAskCheck,
  edgeExtAdmin,
  getHoltLogs,
  parseRsyncOutput,
  syncExtensions,
  validateExtFolderName,
  validateExtInstallDir,
  validateLogsGrep,
  validateRemoteExtRoot,
  validateTarget,
} from "./lib/edge_admin.mjs";
import {
  announceGiveaway,
  buildAdvertUrl,
  createGiveaway,
  drawGiveaway,
  listGiveaways,
  validateGiveawayId,
  validateRewardType,
} from "./lib/giveaway_api.mjs";
import { bulkCheckFilter, checkFilter, fetchHoltJson, getHealth } from "./lib/holt_api.mjs";

const REPO_ROOT = "/home/dev/src/holt";
const SERVER_PATH = path.join(REPO_ROOT, "mcp/server.mjs");
const CLI_PATH = path.join(REPO_ROOT, "mcp/cli.mjs");
const INSTALL_MJS = path.join(REPO_ROOT, "install.mjs");
const INSTALL_SH = path.join(REPO_ROOT, "install.sh");
const INSTALL_PS1 = path.join(REPO_ROOT, "install.ps1");

function startClient(env = {}) {
  const proc = spawn(process.execPath, [SERVER_PATH], {
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, ...env },
  });
  const rl = readline.createInterface({ input: proc.stdout });
  const pending = new Map();
  const unkeyed = [];
  let seq = 1;

  rl.on("line", (line) => {
    const msg = JSON.parse(line);
    if (msg.id !== undefined && msg.id !== null && pending.has(msg.id)) {
      const entry = pending.get(msg.id);
      pending.delete(msg.id);
      entry.resolve(msg);
    } else {
      unkeyed.push(msg);
    }
  });

  function call(method, params = {}) {
    const id = seq++;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }

  function sendRaw(line) {
    return new Promise((resolve) => {
      const onLine = (out) => {
        rl.off("line", onLine);
        resolve(JSON.parse(out));
      };
      rl.on("line", onLine);
      proc.stdin.write(`${line}\n`);
    });
  }

  function close() {
    rl.close();
    proc.kill();
  }

  return { call, sendRaw, close, unkeyed };
}

function runCli(args, env = {}) {
  return new Promise((resolve) => {
    const proc = spawn(process.execPath, [CLI_PATH, ...args], {
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, ...env },
    });
    const out = [];
    const err = [];
    proc.stdout.on("data", (d) => out.push(d));
    proc.stderr.on("data", (d) => err.push(d));
    proc.on("close", (code) => {
      resolve({
        code,
        stdout: Buffer.concat(out).toString("utf8"),
        stderr: Buffer.concat(err).toString("utf8"),
      });
    });
  });
}

function startMockApi() {
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      if (req.url === "/_holt/health") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, service: "holt-mock" }));
        return;
      }
      if (req.url === "/_holt/api/filter/vendors") {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "mock_down" }));
        return;
      }
      if (req.url === "/_holt/api/filter/check") {
        const parsed = JSON.parse(rawBody || "{}");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            host: parsed.url,
            classification: "allowed",
            blocked: 0,
            total: 1,
            cached: false,
            results: [
              {
                vendor: parsed.vendor || "all",
                displayName: "MockVendor",
                verdict: "allow",
                category: "Test",
                elapsedMs: 12,
              },
            ],
          }),
        );
        return;
      }
      if (req.url === "/_holt/api/filter/bulkcheck") {
        const parsed = JSON.parse(rawBody || "{}");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, echo: parsed }));
        return;
      }
      if (req.url === "/_holt/slow") {
        setTimeout(() => {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
        }, 400);
        return;
      }
      if (req.url === "/_holt/plain") {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("not json");
        return;
      }
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "not_found" }));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

test("holt-mcp initialize, ping, tools/list, and JSON-RPC error handling", async () => {
  const c = startClient();
  try {
    const init = await c.call("initialize", { protocolVersion: "2024-11-05" });
    assert.equal(init.result.serverInfo.name, "holt-mcp");

    const ping = await c.call("ping");
    assert.deepEqual(ping.result, {});

    const list = await c.call("tools/list");
    const names = list.result.tools.map((t) => t.name);
    assert.ok(names.length >= 29, `expected >=29 tools, got ${names.length}`);
    for (const req of [
      "holt_health",
      "holt_filter_vendors",
      "holt_filter_check",
      "holt_filter_bulkcheck",
      "holt_ext_list",
      "holt_ext_install",
      "holt_ext_sync",
      "holt_byod_list",
      "holt_bans_list",
      "holt_cache_flush",
      "holt_logs",
      "holt_discord_app",
      "holt_discord_commands_list",
      "holt_discord_guilds",
      "holt_discord_message_send",
      "holt_discord_mod",
      "holt_discord_audit_log",
      "holt_giveaway_list",
      "holt_giveaway_create",
      "holt_giveaway_draw",
      "holt_giveaway_announce",
    ]) {
      assert.ok(names.includes(req), `missing tool ${req}`);
    }

    const unknown = await c.call("does/not/exist");
    assert.equal(unknown.error.code, -32601);

    const parseErr = await c.sendRaw("{not valid json");
    assert.equal(parseErr.error.code, -32700);

    const invalidReq = await c.sendRaw("null");
    assert.equal(invalidReq.error.code, -32600);
  } finally {
    c.close();
  }
});

test("holt-mcp tool input validation rejects malformed inputs before SSH", async () => {
  const c = startClient();
  try {
    const cases = [
      { name: "holt_discord_channels", arguments: { guildId: "abc" }, match: /snowflake/i },
      { name: "holt_ext_install", arguments: { dirPath: "relative/path" }, match: /absolute/i },
      { name: "holt_ext_uninstall", arguments: { id: "bad-id" }, match: /32/i },
      { name: "holt_ext_policy", arguments: { id: "a".repeat(32), key: "k", valueJson: "{bad" }, match: /JSON/i },
      {
        name: "holt_discord_member_role",
        arguments: {
          guildId: "123456789012345678",
          userId: "123456789012345678",
          roleId: "123456789012345678",
          action: "promote",
        },
        match: /add.*remove/i,
      },
      {
        name: "holt_discord_message_send",
        arguments: { channelId: "123456789012345678" },
        match: /content, embeds, or components/i,
      },
      {
        name: "holt_discord_message_edit",
        arguments: { channelId: "123456789012345678", messageId: "123456789012345678" },
        match: /content or embeds/i,
      },
      { name: "holt_byod_check", arguments: { domain: "foo.com'$(id)" }, match: /Invalid domain/i },
      { name: "holt_ban_add", arguments: { ip: "not-an-ip" }, match: /Invalid IP/i },
      { name: "holt_ext_sync", arguments: { vendor: "../escape" }, match: /Invalid extension vendor folder name/i },
      { name: "holt_ext_sync", arguments: { vendor: ".bundle-hidden" }, match: /Invalid extension vendor folder name/i },
      { name: "holt_ext_sync", arguments: { vendor: "foo;id" }, match: /Invalid extension vendor folder name/i },
      { name: "holt_nonexistent", arguments: {}, match: /Unknown tool/i },
    ];
    for (const tc of cases) {
      const res = await c.call("tools/call", { name: tc.name, arguments: tc.arguments });
      assert.equal(res.result.isError, true, `${tc.name} should return isError=true`);
      assert.match(res.result.content[0].text, tc.match, `${tc.name} error mismatch`);
    }
  } finally {
    c.close();
  }
});

test("discord_edge and edge_admin unit validation helpers", async () => {
  assert.equal(sanitizeSnowflake("1557636591579828304"), "1557636591579828304");
  assert.throws(() => sanitizeSnowflake(1557636591579828304), /unsafe JS number/i);
  assert.throws(() => sanitizeSnowflake("123"), /snowflake/i);
  await assert.rejects(() => discordEdgeRequest("TRACE", "/applications/@me"), /Unsupported HTTP method/i);
  await assert.rejects(() => discordEdgeRequest("GET", "//evil.com/x"), /Invalid Discord API path/i);
  await assert.rejects(() => discordEdgeRequest("GET", "/guilds/../x"), /Invalid Discord API path/i);
  assert.throws(() => byodSet("bad domain", "fracital"), /Invalid domain/i);
  assert.throws(() => banAdd("999.999.999.999"), /Invalid IP/i);
  assert.throws(() => banAdd("1.2.3.4/99"), /CIDR/i);
  assert.throws(() => byodAskCheck("a.com;id"), /Invalid domain/i);
  assert.throws(() => edgeExtAdmin("../escape", {}), /Invalid extension admin path/i);
});

test("holt_api handles mock endpoints, timeouts, non-JSON, and validation", async () => {
  const mock = await startMockApi();
  const prev = process.env.HOLT_API_URL;
  process.env.HOLT_API_URL = mock.url;
  try {
    const h = await getHealth();
    assert.equal(h.ok, true);
    assert.equal(h.data.service, "holt-mock");

    const plain = await fetchHoltJson("/_holt/plain");
    assert.equal(plain.ok, true);
    assert.deepEqual(plain.data, { raw: "not json" });

    await assert.rejects(() => fetchHoltJson("/_holt/slow", { timeoutMs: 80 }), /timed out/i);
    assert.throws(() => checkFilter({ url: "  " }), /non-empty url/i);
    assert.throws(() => bulkCheckFilter({ urls: "" }), /non-empty urls/i);

    const bulk = await bulkCheckFilter({ urls: ["a.com", "b.com"], page: 0, pageSize: -3 });
    assert.equal(bulk.ok, true);
    assert.equal(bulk.data.echo.urls, "a.com\nb.com");
    assert.equal(bulk.data.echo.page, 1);
    assert.equal(bulk.data.echo.pageSize, 1);
  } finally {
    if (prev === undefined) delete process.env.HOLT_API_URL;
    else process.env.HOLT_API_URL = prev;
    await mock.close();
  }
});

test("cli.mjs flags, completions, exit codes, and mock API check", async () => {
  const ver = await runCli(["--version"]);
  assert.equal(ver.code, 0);
  assert.match(ver.stdout, /^holt \d+\.\d+\.\d+/);

  const checkHelp = await runCli(["check", "--help"]);
  assert.equal(checkHelp.code, 0);
  assert.match(checkHelp.stdout, /Usage:/);

  for (const sh of ["bash", "zsh", "powershell"]) {
    const comp = await runCli(["completion", sh]);
    assert.equal(comp.code, 0, `completion ${sh} should exit 0`);
    assert.ok(comp.stdout.includes("holt"), `completion ${sh} should mention holt`);
  }

  const badCmd = await runCli(["bogus-cmd"]);
  assert.equal(badCmd.code, 2);

  const missingUrl = await runCli(["check"]);
  assert.equal(missingUrl.code, 2);

  const mock = await startMockApi();
  try {
    const chk = await runCli(["check", "example.org", "--vendor=lightspeed", "--json"], {
      HOLT_API_URL: mock.url,
    });
    assert.equal(chk.code, 0);
    const parsed = JSON.parse(chk.stdout);
    assert.equal(parsed.host, "example.org");
    assert.equal(parsed.results[0].vendor, "lightspeed");

    const vendorsErr = await runCli(["vendors"], { HOLT_API_URL: mock.url });
    assert.equal(vendorsErr.code, 1, "vendors should exit 1 on HTTP 500");
  } finally {
    await mock.close();
  }
});

test("install.mjs and install.sh handle spaces/quotes and block self-overwrite", () => {
  execFileSync("sh", ["-n", INSTALL_SH]);

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "holt-inst test's-"));
  try {
    const homeDir = path.join(tmpRoot, "my holt");
    const binDir = path.join(tmpRoot, "my bin");

    execFileSync(process.execPath, [
      INSTALL_MJS,
      "--source",
      REPO_ROOT,
      "--home",
      homeDir,
      "--bin-dir",
      binDir,
      "--no-completions",
    ]);

    for (const rel of [
      "mcp/cli.mjs",
      "mcp/server.mjs",
      "mcp/lib/holt_api.mjs",
      "mcp/lib/discord_edge.mjs",
      "mcp/lib/edge_admin.mjs",
      "mcp/lib/giveaway_api.mjs",
    ]) {
      assert.ok(fs.existsSync(path.join(homeDir, rel)), `missing installed ${rel}`);
    }

    const out = execFileSync(path.join(binDir, "holt"), ["--version"], { encoding: "utf8" });
    assert.match(out, /^holt \d+\.\d+\.\d+/);

    // Self-overwrite guard: refusing --bin-dir <source>/mcp
    assert.throws(() => {
      execFileSync(
        process.execPath,
        [INSTALL_MJS, "--source", REPO_ROOT, "--home", homeDir, "--bin-dir", path.join(REPO_ROOT, "mcp"), "--no-completions"],
        { stdio: "pipe" },
      );
    });

    // Self-overwrite guard: refusing --bin-dir <home>/mcp
    assert.throws(() => {
      execFileSync(
        process.execPath,
        [INSTALL_MJS, "--source", REPO_ROOT, "--home", homeDir, "--bin-dir", path.join(homeDir, "mcp"), "--no-completions"],
        { stdio: "pipe" },
      );
    });

    // install.sh end-to-end with spaces and single quote in paths
    const shHome = path.join(tmpRoot, "sh holt's");
    const shBin = path.join(tmpRoot, "sh bin");
    execFileSync(
      "sh",
      [INSTALL_SH, "--source", REPO_ROOT, "--home", shHome, "--bin-dir", shBin, "--no-path", "--no-completions"],
      { encoding: "utf8" },
    );
    const shOut = execFileSync(path.join(shBin, "holt"), ["--version"], { encoding: "utf8" });
    assert.match(shOut, /^holt \d+\.\d+\.\d+/);

    // install.sh arg validation
    assert.throws(() => execFileSync("sh", [INSTALL_SH, "--home"], { stdio: "pipe" }));
    assert.throws(() => execFileSync("sh", [INSTALL_SH, "--unknown-flag"], { stdio: "pipe" }));
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("install.ps1 includes Windows safety guards", () => {
  const ps1 = fs.readFileSync(INSTALL_PS1, "utf8");
  assert.match(ps1, /Tls12/);
  assert.match(ps1, /-LiteralPath/);
  assert.match(ps1, /Normalize-PathEntry/);
  assert.match(ps1, /-TimeoutSec 30/);
});

test("holt_ext_sync uploads bundles idempotently, skips unchanged files, and respects prune", async () => {
  assert.throws(() => validateExtFolderName("../evil"), /Invalid extension vendor folder name/i);
  assert.throws(() => validateExtFolderName(".bundle-123"), /Invalid extension vendor folder name/i);
  assert.throws(() => validateExtFolderName("a/b"), /Invalid extension vendor folder name/i);
  assert.throws(() => validateRemoteExtRoot("relative/dir"), /Invalid remote extension root/i);
  assert.throws(() => validateRemoteExtRoot("/opt/holt/../etc"), /Invalid remote extension root/i);
  assert.throws(() => validateRemoteExtRoot("/"), /Invalid remote extension root/i);

  const sampleOut = [
    ">f+++++++++ manifest.json",
    ">f..t...... data/list.json",
    "cd+++++++++ data/",
    "*deleting   stale.txt",
    "Total file size: 1,234 bytes",
    "Total transferred file size: 567 bytes",
  ].join("\n");
  const parsed = parseRsyncOutput(sampleOut);
  assert.deepEqual(parsed.copied, ["manifest.json", "data/list.json"]);
  assert.deepEqual(parsed.deleted, ["stale.txt"]);
  assert.equal(parsed.bytesTransferred, 567);
  assert.equal(parsed.totalFileSize, 1234);

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "holt-ext-sync-test-"));
  const stagingRoot = path.join(tmpRoot, "staging");
  const remoteRoot = path.join(tmpRoot, "remote");
  try {
    // Hidden scratch directory must be ignored when syncing all.
    fs.mkdirSync(path.join(stagingRoot, ".bundle-tmp"), { recursive: true });
    fs.writeFileSync(path.join(stagingRoot, ".bundle-tmp", "ignore.txt"), "skip");

    // Two fake vendor bundles (fake manifest/data, no real credentials).
    fs.mkdirSync(path.join(stagingRoot, "imtlazarus", "data"), { recursive: true });
    fs.writeFileSync(
      path.join(stagingRoot, "imtlazarus", "manifest.json"),
      JSON.stringify({ manifest_version: 3, name: "FakeImt", version: "1.0.0" }),
    );
    fs.writeFileSync(path.join(stagingRoot, "imtlazarus", "data", "list.txt"), "fake.example\n");

    fs.mkdirSync(path.join(stagingRoot, "fakevendor"), { recursive: true });
    fs.writeFileSync(
      path.join(stagingRoot, "fakevendor", "manifest.json"),
      JSON.stringify({ manifest_version: 3, name: "FakeVendor", version: "0.1.0" }),
    );

    // Pre-existing extra file on destination must survive when prune is false.
    fs.mkdirSync(path.join(remoteRoot, "imtlazarus"), { recursive: true });
    fs.writeFileSync(path.join(remoteRoot, "imtlazarus", "keep-me.txt"), "operator-file");
    fs.mkdirSync(path.join(remoteRoot, "untouched-vendor"), { recursive: true });
    fs.writeFileSync(path.join(remoteRoot, "untouched-vendor", "stay.txt"), "stay");

    // 1. Single-vendor sync
    const first = await syncExtensions({
      vendor: "imtlazarus",
      stagingRoot,
      remoteRoot,
      localTransport: true,
    });
    assert.equal(first.ok, true);
    assert.equal(first.vendorCount, 1);
    assert.equal(first.vendors[0].vendor, "imtlazarus");
    assert.equal(first.vendors[0].copiedCount, 2);
    assert.ok(first.totalBytesTransferred > 0);
    assert.equal(first.totalDeletedFiles, 0);
    assert.ok(fs.existsSync(path.join(remoteRoot, "imtlazarus", "manifest.json")));
    assert.ok(fs.existsSync(path.join(remoteRoot, "imtlazarus", "data", "list.txt")));
    assert.ok(fs.existsSync(path.join(remoteRoot, "imtlazarus", "keep-me.txt")));
    assert.ok(!fs.existsSync(path.join(remoteRoot, "fakevendor")));

    // 2. Idempotent re-run skips unchanged files by size + mtime
    const second = await syncExtensions({
      vendor: "imtlazarus",
      stagingRoot,
      remoteRoot,
      localTransport: true,
    });
    assert.equal(second.ok, true);
    assert.equal(second.totalCopiedFiles, 0);
    assert.equal(second.totalBytesTransferred, 0);
    assert.deepEqual(second.vendors[0].copied, []);

    // 3. All-vendor sync copies only missing fakevendor, ignores hidden .bundle-tmp, preserves untouched-vendor
    const allRes = await syncExtensions({
      vendor: "all",
      stagingRoot,
      remoteRoot,
      localTransport: true,
    });
    assert.equal(allRes.ok, true);
    assert.equal(allRes.vendorCount, 2);
    assert.deepEqual(
      allRes.vendors.map((v) => v.vendor),
      ["fakevendor", "imtlazarus"],
    );
    assert.equal(allRes.vendors.find((v) => v.vendor === "imtlazarus").copiedCount, 0);
    assert.equal(allRes.vendors.find((v) => v.vendor === "fakevendor").copiedCount, 1);
    assert.ok(!fs.existsSync(path.join(remoteRoot, ".bundle-tmp")));
    assert.ok(fs.existsSync(path.join(remoteRoot, "untouched-vendor", "stay.txt")));
    assert.ok(fs.existsSync(path.join(remoteRoot, "imtlazarus", "keep-me.txt")));

    // 4. Explicit prune=true deletes extraneous file inside synced vendor dir, still preserves untouched-vendor
    const pruned = await syncExtensions({
      vendor: "imtlazarus",
      prune: true,
      stagingRoot,
      remoteRoot,
      localTransport: true,
    });
    assert.equal(pruned.ok, true);
    assert.equal(pruned.totalDeletedFiles, 1);
    assert.deepEqual(pruned.vendors[0].deleted, ["keep-me.txt"]);
    assert.ok(!fs.existsSync(path.join(remoteRoot, "imtlazarus", "keep-me.txt")));
    assert.ok(fs.existsSync(path.join(remoteRoot, "untouched-vendor", "stay.txt")));

    // 5. MCP stdio invocation using env overrides for local transport
    const c = startClient({
      HOLT_EXT_STAGING_DIR: stagingRoot,
      HOLT_EXT_REMOTE_DIR: remoteRoot,
      HOLT_EXT_SYNC_LOCAL: "1",
    });
    try {
      const mcpRes = await c.call("tools/call", {
        name: "holt_ext_sync",
        arguments: { vendor: "imtlazarus" },
      });
      assert.equal(mcpRes.result.isError, false);
      const body = JSON.parse(mcpRes.result.content[0].text);
      assert.equal(body.ok, true);
      assert.equal(body.vendorCount, 1);
      assert.equal(body.totalCopiedFiles, 0);
      assert.equal(body.totalBytesTransferred, 0);
    } finally {
      c.close();
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("holt-mcp live holt_discord_app never leaks bot token", async () => {
  const c = startClient();
  try {
    const res = await c.call("tools/call", {
      name: "holt_discord_app",
      arguments: {},
    });
    const text = res.result.content[0].text;
    const parsed = JSON.parse(text);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.data.id, "1557636591579828304");
    assert.equal(parsed.data.bot_public, true);
    assert.ok(!text.includes("Bot "), "must never leak bot token header");
  } finally {
    c.close();
  }
});

function createMockSshBin() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "holt-mock-ssh-"));
  const sshPath = path.join(dir, "ssh");
  const script = `#!/usr/bin/env node
import fs from "node:fs";
const stdin = fs.readFileSync(0, "utf8");
const m = stdin.match(/base64\\.b64decode\\("([^"]+)"\\)/);
const payload = m ? JSON.parse(Buffer.from(m[1], "base64").toString("utf8")) : null;
process.stdout.write(JSON.stringify({ ok: true, captured: payload }) + "\\n");
`;
  fs.writeFileSync(sshPath, script, { mode: 0o755 });
  return {
    env: { PATH: `${dir}:${process.env.PATH || ""}`, HOLT_SSH_MULTIPLEX: "0" },
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

test("holt_ext_install sends dir (not dirPath) and accepts normal paths under /opt/holt/extensions", async () => {
  assert.equal(validateExtInstallDir("/opt/holt/extensions/imtlazarus"), "/opt/holt/extensions/imtlazarus");
  assert.equal(validateExtInstallDir("/opt/holt/extensions/imtlazarus/"), "/opt/holt/extensions/imtlazarus");
  assert.equal(validateExtInstallDir("/opt/holt/extensions/./imtlazarus/v2"), "/opt/holt/extensions/imtlazarus/v2");

  const mockSsh = createMockSshBin();
  const c = startClient(mockSsh.env);
  try {
    const extId = "a".repeat(32);
    const res = await c.call("tools/call", {
      name: "holt_ext_install",
      arguments: { dirPath: "/opt/holt/extensions/imtlazarus/", id: extId },
    });
    assert.equal(res.result.isError, false);
    const parsed = JSON.parse(res.result.content[0].text);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.captured.path, "/_hw/ext/install");
    assert.equal(parsed.captured.body.dir, "/opt/holt/extensions/imtlazarus");
    assert.equal(parsed.captured.body.id, extId);
    assert.equal("dirPath" in parsed.captured.body, false);
  } finally {
    c.close();
    mockSsh.cleanup();
  }
});

test("holt_ext_policy sends value (not valueJson) to /_hw/ext/policy", async () => {
  const mockSsh = createMockSshBin();
  const c = startClient(mockSsh.env);
  try {
    const extId = "b".repeat(32);
    const res = await c.call("tools/call", {
      name: "holt_ext_policy",
      arguments: { id: extId, key: "PolicyKey", valueJson: '{"enabled":true}' },
    });
    assert.equal(res.result.isError, false);
    const parsed = JSON.parse(res.result.content[0].text);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.captured.path, "/_hw/ext/policy");
    assert.deepEqual(parsed.captured.body, {
      id: extId,
      key: "PolicyKey",
      value: '{"enabled":true}',
    });
    assert.equal("valueJson" in parsed.captured.body, false);
  } finally {
    c.close();
    mockSsh.cleanup();
  }
});

test("holt_ext_install rejects traversal, paths outside /opt/holt/extensions, NUL, and control chars", async () => {
  const badPaths = [
    { dirPath: "/opt/holt/extensions/../etc/passwd", match: /traversal|\.\./i },
    { dirPath: "/opt/holt/extensions/imtlazarus/..", match: /traversal|\.\./i },
    { dirPath: "/etc/passwd", match: /\/opt\/holt\/extensions/i },
    { dirPath: "/opt/holt/extensions", match: /\/opt\/holt\/extensions/i },
    { dirPath: "/opt/holt/extensions-evil/foo", match: /\/opt\/holt\/extensions/i },
    { dirPath: "/opt/holt/extensions/foo\0bar", match: /control/i },
    { dirPath: "/opt/holt/extensions/foo\nbar", match: /control/i },
    { dirPath: "/opt/holt/extensions/foo\x1fbar", match: /control/i },
  ];
  for (const tc of badPaths) {
    assert.throws(() => validateExtInstallDir(tc.dirPath), tc.match);
  }

  const c = startClient();
  try {
    for (const tc of badPaths) {
      const res = await c.call("tools/call", {
        name: "holt_ext_install",
        arguments: { dirPath: tc.dirPath },
      });
      assert.equal(res.result.isError, true, `expected error for ${JSON.stringify(tc.dirPath)}`);
      assert.match(res.result.content[0].text, tc.match);
    }
  } finally {
    c.close();
  }
});

test("holt_logs rejects over-long grep and nested-quantifier patterns", async () => {
  assert.equal(validateLogsGrep("holt|fracital_bot"), "holt|fracital_bot");
  assert.equal(validateLogsGrep("(holt|fracital_bot).*error"), "(holt|fracital_bot).*error");
  assert.equal(validateLogsGrep("(?:error|warn)"), "(?:error|warn)");
  assert.equal(validateLogsGrep(""), "");

  const badPatterns = [
    { grep: "a".repeat(257), match: /exceeds max/i },
    { grep: "(a+)+", match: /nested quantifiers/i },
    { grep: "(a*)+", match: /nested quantifiers/i },
    { grep: "([a-zA-Z]+)*", match: /nested quantifiers/i },
    { grep: "((a+))+", match: /nested quantifiers/i },
    { grep: "(a{1,5}){2,}", match: /nested quantifiers/i },
    { grep: "(a?)+", match: /nested quantifiers/i },
    { grep: "(a|aa)+", match: /quantified alternation/i },
    { grep: "a++", match: /chained quantifiers/i },
    { grep: "(a)\\1", match: /backreferences/i },
    { grep: "holt\0bad", match: /control characters/i },
  ];
  for (const tc of badPatterns) {
    assert.throws(() => validateLogsGrep(tc.grep), tc.match, `expected reject for ${tc.grep}`);
    assert.throws(() => getHoltLogs({ grep: tc.grep }), tc.match);
  }

  const c = startClient();
  try {
    for (const tc of [
      { grep: "a".repeat(300), match: /exceeds max/i },
      { grep: "(a+)+$", match: /nested quantifiers/i },
    ]) {
      const res = await c.call("tools/call", {
        name: "holt_logs",
        arguments: { grep: tc.grep },
      });
      assert.equal(res.result.isError, true);
      assert.match(res.result.content[0].text, tc.match);
    }
  } finally {
    c.close();
  }
});

test("vendor count is 44 in MCP tool descriptions and CLI completions", async () => {
  const c = startClient();
  try {
    const list = await c.call("tools/list");
    const tools = list.result.tools;
    const vendorsTool = tools.find((t) => t.name === "holt_filter_vendors");
    const checkTool = tools.find((t) => t.name === "holt_filter_check");
    assert.match(vendorsTool.description, /\b44\b/);
    assert.match(checkTool.description, /\b44\b/);
    for (const t of tools) {
      assert.ok(!/\b43\b/.test(t.description), `stale 43 in ${t.name}: ${t.description}`);
    }
  } finally {
    c.close();
  }

  const zsh = await runCli(["completion", "zsh"]);
  assert.equal(zsh.code, 0);
  assert.match(zsh.stdout, /44 supported vendors/);
  assert.ok(!/\b43\b/.test(zsh.stdout));

  const bash = await runCli(["completion", "bash"]);
  assert.equal(bash.code, 0);
  assert.ok(bash.stdout.includes("barracuda"), "bash completion should include barracuda");
});

test("holt_byod_set enforces target enum and filter_check validates format", async () => {
  for (const okTarget of ["abstract", "fracital", "stomp", "holy", "krunk", "splash"]) {
    assert.equal(validateTarget(okTarget), okTarget);
  }
  assert.throws(() => validateTarget("arbitrary-site"), /Invalid BYOD target/i);
  assert.throws(() => validateTarget(""), /Invalid BYOD target/i);
  assert.throws(() => checkFilter({ url: "example.org", format: "xml" }), /Invalid format/i);
  assert.throws(() => bulkCheckFilter({ urls: "example.org", format: "yaml" }), /Invalid format/i);

  const c = startClient();
  try {
    const res = await c.call("tools/call", {
      name: "holt_byod_set",
      arguments: { domain: "example.org", target: "unknown-site" },
    });
    assert.equal(res.result.isError, true);
    assert.match(res.result.content[0].text, /Invalid BYOD target/i);
  } finally {
    c.close();
  }
});

test("giveaway_api buildAdvertUrl and input validation", async () => {
  assert.equal(
    buildAdvertUrl("gw-123_abc"),
    "https://roblox.in.net/giveaways?id=gw-123_abc&ref=discord",
  );
  assert.throws(() => buildAdvertUrl(""), /Invalid giveaway id/i);
  assert.throws(() => buildAdvertUrl("../etc/passwd"), /Invalid giveaway id/i);
  assert.throws(() => validateGiveawayId("gw:2026.1"), /Invalid giveaway id/i);
  assert.throws(() => validateGiveawayId("a".repeat(65)), /Invalid giveaway id/i);
  assert.throws(() => validateGiveawayId("bad id"), /Invalid giveaway id/i);
  assert.throws(() => validateGiveawayId("a/b"), /Invalid giveaway id/i);
  assert.throws(() => validateGiveawayId(".."), /Invalid giveaway id/i);

  assert.equal(validateRewardType("robux"), "robux");
  assert.equal(validateRewardType("TIX"), "tix");
  assert.equal(validateRewardType("item"), "item");
  assert.throws(() => validateRewardType("cash"), /Invalid rewardType/i);
  assert.throws(() => validateRewardType(""), /Invalid rewardType/i);

  const prevGw = process.env.HOLT_ROBLOX_GIVEAWAY_SECRET;
  const prevByod = process.env.HOLT_BYOD_TOKEN;
  delete process.env.HOLT_ROBLOX_GIVEAWAY_SECRET;
  delete process.env.HOLT_BYOD_TOKEN;
  try {
    assert.throws(
      () => createGiveaway({ title: "", rewardType: "robux", secret: "test-secret" }),
      /non-empty title/i,
    );
    assert.throws(
      () => createGiveaway({ title: "Test", rewardType: "gold", secret: "test-secret" }),
      /Invalid rewardType/i,
    );
    assert.throws(
      () => createGiveaway({ title: "Test", rewardType: "robux" }),
      /Missing giveaway admin secret/i,
    );
    assert.throws(
      () => createGiveaway({ title: "Test", rewardType: "robux", rewardAmount: -5, secret: "test-secret" }),
      /non-negative number/i,
    );
    assert.throws(
      () => drawGiveaway({ id: "../bad", secret: "test-secret" }),
      /Invalid giveaway id/i,
    );
    assert.throws(
      () => drawGiveaway({ id: "gw-1" }),
      /Missing giveaway admin secret/i,
    );
    assert.throws(
      () => announceGiveaway({ id: "gw-1", channelId: "not-a-snowflake", secret: "test-secret" }),
      /snowflake/i,
    );
    assert.throws(
      () => announceGiveaway({ id: "gw-1", channelId: "123456789012345678", rewardType: "gems", secret: "test-secret" }),
      /Invalid rewardType/i,
    );
    assert.throws(
      () => announceGiveaway({ id: "gw-1", channelId: "123456789012345678" }),
      /Missing giveaway admin secret/i,
    );
  } finally {
    if (prevGw === undefined) delete process.env.HOLT_ROBLOX_GIVEAWAY_SECRET;
    else process.env.HOLT_ROBLOX_GIVEAWAY_SECRET = prevGw;
    if (prevByod === undefined) delete process.env.HOLT_BYOD_TOKEN;
    else process.env.HOLT_BYOD_TOKEN = prevByod;
  }

  const c = startClient({
    HOLT_ROBLOX_GIVEAWAY_SECRET: "",
    HOLT_BYOD_TOKEN: "",
  });
  try {
    const cases = [
      { name: "holt_giveaway_list", arguments: { id: "../bad" }, match: /Invalid giveaway id/i },
      { name: "holt_giveaway_create", arguments: { title: "Bad", rewardType: "gems" }, match: /Invalid rewardType/i },
      { name: "holt_giveaway_create", arguments: { title: "   ", rewardType: "robux" }, match: /non-empty title/i },
      { name: "holt_giveaway_draw", arguments: { id: "a/b" }, match: /Invalid giveaway id/i },
      {
        name: "holt_giveaway_announce",
        arguments: { id: "gw-1", channelId: "abc" },
        match: /snowflake/i,
      },
    ];
    for (const tc of cases) {
      const res = await c.call("tools/call", { name: tc.name, arguments: tc.arguments });
      assert.equal(res.result.isError, true, `${tc.name} should return isError=true`);
      assert.match(res.result.content[0].text, tc.match);
    }
  } finally {
    c.close();
  }
});

test("giveaway_api mock fetch calls for list, create, draw, announce", async () => {
  const calls = [];
  const mockFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method, headers: init.headers || {}, body: init.body });
    return {
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ ok: true, id: "gw-42" }),
    };
  };

  const listAll = await listGiveaways({
    fetchImpl: mockFetch,
    apiBase: "https://holt.test/",
    secret: "gw-secret-123",
  });
  assert.equal(listAll.ok, true);
  assert.equal(calls[0].method, "GET");
  assert.equal(calls[0].url, "https://holt.test/_holt/api/giveaways");
  assert.equal(calls[0].headers["X-Holt-Giveaway-Secret"], "gw-secret-123");

  await listGiveaways({
    id: "gw-42",
    fetchImpl: mockFetch,
    apiBase: "https://holt.test",
    secret: "gw-secret-123",
  });
  assert.equal(calls[1].url, "https://holt.test/_holt/api/giveaways?id=gw-42");

  const created = await createGiveaway({
    title: "Summer Robux Drop",
    description: "Join the server",
    rewardType: "robux",
    rewardAmount: 1000,
    requireDiscordGuild: true,
    endsAt: "2026-12-31T23:59:59Z",
    fetchImpl: mockFetch,
    apiBase: "https://holt.test",
    secret: "unit-test-secret",
  });
  assert.equal(created.ok, true);
  assert.equal(calls[2].method, "POST");
  assert.equal(calls[2].url, "https://holt.test/_holt/api/giveaways");
  assert.equal(calls[2].headers["X-Holt-Giveaway-Secret"], "unit-test-secret");
  assert.deepEqual(JSON.parse(calls[2].body), {
    title: "Summer Robux Drop",
    description: "Join the server",
    rewardType: "robux",
    rewardAmount: 1000,
    requireDiscordGuild: true,
    endsAt: "2026-12-31T23:59:59Z",
  });

  const drawn = await drawGiveaway({
    id: "gw-42",
    fetchImpl: mockFetch,
    apiBase: "https://holt.test",
    secret: "unit-test-secret",
  });
  assert.equal(drawn.ok, true);
  assert.equal(calls[3].method, "POST");
  assert.equal(calls[3].url, "https://holt.test/_holt/api/giveaways/gw-42/draw");
  assert.equal(calls[3].headers["X-Holt-Giveaway-Secret"], "unit-test-secret");

  const announced = await announceGiveaway({
    id: "gw-42",
    channelId: "123456789012345678",
    title: "Summer Robux Drop",
    rewardType: "item",
    rewardItemName: "Dominus",
    endsAt: "2026-12-31T23:59:59Z",
    note: "Good luck",
    fetchImpl: mockFetch,
    apiBase: "https://holt.test",
    secret: "unit-test-secret",
  });
  assert.equal(announced.ok, true);
  assert.equal(calls[4].method, "POST");
  assert.equal(calls[4].url, "https://holt.test/_holt/api/giveaways/gw-42/announce");
  assert.equal(calls[4].headers["X-Holt-Giveaway-Secret"], "unit-test-secret");
  assert.deepEqual(JSON.parse(calls[4].body), {
    channelId: "123456789012345678",
    title: "Summer Robux Drop",
    rewardType: "item",
    rewardItemName: "Dominus",
    endsAt: "2026-12-31T23:59:59Z",
    note: "Good luck",
  });
});

test("cli.mjs giveaway subcommands work against mock HTTP server", async () => {
  const seen = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      seen.push({
        method: req.method,
        url: req.url,
        secret: req.headers["x-holt-giveaway-secret"] || null,
        body: raw ? JSON.parse(raw) : null,
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, url: req.url }));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const usageErr = await runCli(["giveaway"]);
    assert.equal(usageErr.code, 2);

    const drawMissing = await runCli(["giveaway", "draw"]);
    assert.equal(drawMissing.code, 2);

    const listRes = await runCli(["giveaway", "list"], {
      HOLT_API_BASE: base,
      HOLT_ROBLOX_GIVEAWAY_SECRET: "cli-secret",
    });
    assert.equal(listRes.code, 0);

    const createRes = await runCli(
      ["giveaway", "create", "--title", "Tix Party", "--reward-type", "tix", "--reward-amount", "500", "--require-discord-guild"],
      { HOLT_API_BASE: base, HOLT_ROBLOX_GIVEAWAY_SECRET: "cli-secret" },
    );
    assert.equal(createRes.code, 0);

    const drawRes = await runCli(["giveaway", "draw", "gw-9"], {
      HOLT_API_BASE: base,
      HOLT_BYOD_TOKEN: "byod-fallback",
    });
    assert.equal(drawRes.code, 0);

    const annRes = await runCli(
      ["giveaway", "announce", "gw-9", "--channel", "123456789012345678", "--note", "Enter now"],
      { HOLT_API_BASE: base, HOLT_ROBLOX_GIVEAWAY_SECRET: "cli-secret" },
    );
    assert.equal(annRes.code, 0);

    assert.equal(seen[0].method, "GET");
    assert.equal(seen[0].url, "/_holt/api/giveaways");
    assert.equal(seen[1].method, "POST");
    assert.equal(seen[1].url, "/_holt/api/giveaways");
    assert.equal(seen[1].secret, "cli-secret");
    assert.deepEqual(seen[1].body, {
      title: "Tix Party",
      rewardType: "tix",
      rewardAmount: 500,
      requireDiscordGuild: true,
    });
    assert.equal(seen[2].method, "POST");
    assert.equal(seen[2].url, "/_holt/api/giveaways/gw-9/draw");
    assert.equal(seen[2].secret, "byod-fallback");
    assert.equal(seen[3].method, "POST");
    assert.equal(seen[3].url, "/_holt/api/giveaways/gw-9/announce");
    assert.equal(seen[3].secret, "cli-secret");
    assert.deepEqual(seen[3].body, {
      channelId: "123456789012345678",
      note: "Enter now",
    });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
