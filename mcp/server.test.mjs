import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { sanitizeSnowflake, discordEdgeRequest } from "./lib/discord_edge.mjs";
import { byodSet, banAdd, byodAskCheck, edgeExtAdmin } from "./lib/edge_admin.mjs";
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
