import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  bundleDirs,
  buildOmahaUrl,
  pathDerivedId,
  updateForApp,
  zipFromCrx,
} from "./extnav.mjs";

const TOOL = fileURLToPath(new URL("./extnav.mjs", import.meta.url));
const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), "extnav-test-"));
const FIXTURES = path.join(ROOT, "extensions");
const BUNDLE = path.join(FIXTURES, "acme");
const CATALOG = path.join(ROOT, "catalog.json");
const INDEX = path.join(ROOT, "index.json");

const MARKER = "EXTNAV_TEST_MARKER";
const KNOWN_URL = "https://api.acme-filter.example/v1/lookup";
const EXT_PATH = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/blocked.html";

function extnav(args, env = {}) {
  const r = spawnSync(process.execPath, [TOOL, ...args], {
    encoding: "utf8",
    env: { ...process.env, EXTNAV_CATALOG: CATALOG, ...env },
  });
  return { status: r.status, stdout: r.stdout || "", stderr: r.stderr || "" };
}

/** The CDP test serves /json/list from this process, so the child must run
 *  asynchronously: a synchronous child would block the event loop that has to
 *  answer its request. */
function extnavAsync(args, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [TOOL, ...args], {
      env: { ...process.env, EXTNAV_CATALOG: CATALOG, ...env },
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

before(() => {
  fs.mkdirSync(BUNDLE, { recursive: true });
  fs.writeFileSync(
    path.join(BUNDLE, "manifest.json"),
    JSON.stringify(
      {
        manifest_version: 3,
        name: "Acme Filter",
        version: "1.2.3",
        background: { service_worker: "sw.js" },
        content_scripts: [{ matches: ["<all_urls>"], js: ["content.js"] }],
        permissions: ["declarativeNetRequest", "storage"],
        host_permissions: ["<all_urls>"],
        declarative_net_request: {
          rule_resources: [{ id: "rules", path: "rules.json", enabled: true }],
        },
      },
      null,
      2,
    ),
  );
  fs.writeFileSync(
    path.join(BUNDLE, "sw.js"),
    [
      "// service worker",
      `const endpoint = "${KNOWN_URL}";`,
      `const MARKER = "${MARKER}";`,
      `const page = "${EXT_PATH}";`,
      `fetch("${KNOWN_URL}", { method: "POST" });`,
      "",
    ].join("\n"),
  );
  fs.writeFileSync(
    path.join(BUNDLE, "content.js"),
    'document.title = "acme";\n',
  );
  fs.writeFileSync(
    path.join(BUNDLE, "rules.json"),
    JSON.stringify([
      { id: 1, priority: 1, action: { type: "block" }, condition: { urlFilter: "||bad.example^" } },
      { id: 2, priority: 1, action: { type: "block" }, condition: { urlFilter: "||worse.example^" } },
    ]),
  );
  fs.writeFileSync(CATALOG, JSON.stringify([]));
  // A dot directory is a scratch extraction, not a bundle, so it must stay out of the index.
  fs.mkdirSync(path.join(FIXTURES, ".scratch-1a2b"), { recursive: true });
  fs.writeFileSync(path.join(FIXTURES, ".scratch-1a2b", "manifest.json"), "{}");
});

after(() => {
  fs.rmSync(ROOT, { recursive: true, force: true });
});

describe("extnav list", () => {
  it("reports the path-derived id and the manifest version", () => {
    const r = extnav(["list", "--dir", FIXTURES, "--json"]);
    assert.equal(r.status, 0, r.stderr);
    const rows = JSON.parse(r.stdout);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].slug, "acme");
    assert.equal(rows[0].version, "1.2.3");
    assert.equal(rows[0].manifestVersion, 3);
    assert.equal(rows[0].id, pathDerivedId(BUNDLE));
    assert.equal(rows[0].idSource, "path");
  });

  it("skips a dot directory when listing bundles", () => {
    assert.deepEqual(bundleDirs(FIXTURES), ["acme"]);
  });
});

describe("extnav index", () => {
  it("extracts URLs, extension paths and the DNR rule count", () => {
    const r = extnav(["index", "--dir", FIXTURES, "--out", INDEX, "--json"]);
    assert.equal(r.status, 0, r.stderr);
    const index = JSON.parse(fs.readFileSync(INDEX, "utf8"));
    const bundle = index.bundles.acme;
    assert.ok(bundle.signals.urls.some((u) => u.url === KNOWN_URL), "known URL missing");
    assert.ok(bundle.signals.hosts.includes("api.acme-filter.example"));
    assert.ok(bundle.signals.extPaths.some((e) => e.path === EXT_PATH), "extension path missing");
    assert.ok(bundle.signals.fetchEndpoints.some((f) => f.url === KNOWN_URL));
    assert.equal(bundle.manifest.dnr.ruleCounts["rules.json"], 2);
    assert.equal(bundle.manifest.serviceWorker, "sw.js");
    const sw = bundle.files.find((f) => f.path === "sw.js");
    assert.equal(sw.role, "sw");
    assert.equal(sw.sha256, crypto.createHash("sha256").update(fs.readFileSync(path.join(BUNDLE, "sw.js"))).digest("hex"));
  });
});

describe("extnav grep", () => {
  it("prefixes hits with vendor/role/file:line", () => {
    const r = extnav(["grep", MARKER, "--dir", FIXTURES]);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^acme\/sw\/sw\.js:3:/m);
    assert.match(r.stdout, /-- 1 hits/);
  });

  it("filters by role", () => {
    const r = extnav(["grep", "acme", "--dir", FIXTURES, "--role", "content"]);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^acme\/content\/content\.js:1:/m);
    assert.doesNotMatch(r.stdout, /sw\.js/);
  });
});

describe("extnav cdp", () => {
  let server;
  let base;

  before(async () => {
    const id = pathDerivedId(BUNDLE);
    const payload = [
      { type: "page", url: "https://example.com/" },
      { type: "background_page", url: `chrome-extension://${id}/sw.js` },
      { type: "background_page", url: "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/manifest.json" },
    ];
    server = http.createServer((req, res) => {
      if (req.url === "/json/list") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(payload));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = `http://127.0.0.1:${server.address().port}`;
  });

  after(() => server?.close());

  it("maps a loaded extension id to its vendor", async () => {
    const r = await extnavAsync(["cdp", "--url", base, "--dir", FIXTURES, "--json"]);
    assert.equal(r.status, 0, r.stderr);
    const rows = JSON.parse(r.stdout);
    const known = rows.find((x) => x.id === pathDerivedId(BUNDLE));
    assert.ok(known, "fixture id not reported");
    assert.equal(known.vendor, "acme");
    assert.equal(known.source, "local-path");
    const unknown = rows.find((x) => x.id === "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    assert.equal(unknown.vendor, "unknown");
  });
});

describe("pure helpers", () => {
  it("scopes an Omaha updatecheck to the requested app id", () => {
    const xml = [
      "<response>",
      "<app appid='other'><updatecheck codebase='https://vendor.example/wrong.crx' version='1.0'/></app>",
      "<app appid='wanted'><updatecheck codebase=\"https://vendor.example/right.crx\" version=\"2.5\"/></app>",
      "</response>",
    ].join("");
    const u = updateForApp(xml, "wanted");
    assert.equal(u.codebase, "https://vendor.example/right.crx");
    assert.equal(u.advertisedVersion, "2.5");
    assert.equal(updateForApp(xml, "missing"), null);
  });

  it("builds an Omaha URL that asks for an uninstalled version", () => {
    const url = buildOmahaUrl("https://clients2.google.com/service/update2/crx", "abcdefghijklmnopabcdefghijklmnop", "151.0");
    assert.match(url, /x=id%3Dabcdefghijklmnopabcdefghijklmnop%26v%3D0\.0\.0\.0%26installsource%3Dondemand%26uc/);
    assert.match(url, /prodversion=151\.0/);
  });

  it("strips CRX3 and CRX2 headers and passes a bare ZIP through", () => {
    const zip = Buffer.from("PK\u0003\u0004payload");
    const crx3 = Buffer.concat([Buffer.from("Cr24"), u32(3), u32(8), Buffer.alloc(8), zip]);
    assert.deepEqual(zipFromCrx(crx3), zip);
    const crx2 = Buffer.concat([Buffer.from("Cr24"), u32(2), u32(4), u32(2), Buffer.alloc(6), zip]);
    assert.deepEqual(zipFromCrx(crx2), zip);
    assert.deepEqual(zipFromCrx(zip), zip);
    assert.throws(() => zipFromCrx(Buffer.from("nope")));
  });
});

function u32(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
}
