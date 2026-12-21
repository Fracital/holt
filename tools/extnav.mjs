#!/usr/bin/env node
/**
 * extnav.mjs - navigator for the school-filter Chrome extension bundles.
 *
 * The bundles are large (62 MB for the eight live ones, hundreds of MB once the
 * missing vendors are fetched) and every question about a vendor ("which
 * endpoint does it call", "what is its block page", "which extension id does
 * Chrome give it when it is loaded from disk") used to cost a fresh grep over
 * the whole tree. This indexes a bundle directory once and answers those
 * questions in milliseconds.
 *
 * Dev-only. deploy/deploy.sh ships main/src/ alone, so nothing here reaches a
 * host. No npm dependencies: Node built-ins plus curl, unzip, rg and firejail.
 *
 *   extnav list [--dir D] [--json]
 *   extnav index [--dir D] [--out F] [--json]
 *   extnav grep <pattern> [--vendor S] [-i] [--role sw|content|popup|html|js|wasm|json] [--dir D]
 *   extnav show <vendor> [relpath] [--lines A-B] [--dir D]
 *   extnav endpoints <vendor> [--dir D] [--json]
 *   extnav cdp [--port 9444] [--url U] [--dir D] [--json]
 *   extnav fetch <folder|all> [--catalog F] [--out D] [--proxy socks5h://H:P]
 *   extnav diff <vendor> [--dir D] [--json]
 *
 * --dir defaults to $HOLT_EXTENSIONS_DIR or ~/.local/share/holt/extensions.
 * The index and the catalog cache live in ~/.cache/holt-ext-index/.
 */

import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..");
const HOME = os.homedir();
const DEFAULT_DIR =
  process.env.HOLT_EXTENSIONS_DIR || path.join(HOME, ".local/share/holt/extensions");
const DEFAULT_STAGING = path.join(HOME, ".local/share/holt/extensions-staging");
const CACHE_DIR = path.join(HOME, ".cache/holt-ext-index");
const DEFAULT_INDEX = path.join(CACHE_DIR, "index.json");
const CATALOG_CACHE = path.join(CACHE_DIR, "catalog.json");
const HOLT_PROBES_C = path.join(REPO, "src/c/filter_vendor_probes.c");
const CIVIL_PROBE_DATA = path.join(HOME, "src/Civil/misc/filterProbe/probeData.json");
const FILTER_SOURCES_JSON =
  "https://raw.githubusercontent.com/civilnetwork-dev/Filter-Sources/main/extensions.json";
const USER_AGENT =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36";
const MAX_STRING_BYTES = 8 * 1024 * 1024;
const MAX_SIGNALS_PER_FILE = 400;
const MAX_SIGNALS_PER_BUNDLE = 4000;
const GREP_MAX_HITS = 200;
// A minified module puts thousands of characters on one line; a window around
// the match is what stays useful, the rest of the line is not.
const GREP_CONTEXT = 60;

/** Extension folder (Filter-Sources / Civil naming) to holt vendor slug.
 *  Mirrors ~/src/Civil/misc/filterProbe/vendors.ts FOLDER_TO_VENDOR, with
 *  Civil's group names spelled the way holt's vendor table spells them. */
const FOLDER_TO_VENDOR = {
  aristotleEducator: "aristotlek12",
  aristotleStudent: "aristotlek12",
  blocksi: "blocksi",
  ciscoSecurity: "cisco",
  ciscoUmbrellaApp: "cisco",
  ciscoUmbrellaExtension: "cisco",
  ckauthenticatorg3: "contentkeeper",
  contentkeeper: "contentkeeper",
  classroomcloud: "netsupport",
  netsupport: "netsupport",
  fortiguard: "fortiguard",
  goguardian: "goguardian",
  gopherbuddy: "gopherbuddy",
  gopherBuddyPremium: "gopherbuddy",
  prismaBrowser: "prisma",
  dyknowCloud: "dyknow",
  classlinkAnalyticsPlus: "classlink",
  classlinkOneClick: "classlink",
  haparahighlights: "hapara",
  iboss: "iboss",
  impero: "impero",
  imtlazarus: "imtlazarus",
  interclass: "interclass",
  lanschoolAir: "lanschool",
  lanschoolStudent: "lanschool",
  lanschoolWebHelper: "lanschool",
  lightspeedFilterAgent: "lightspeed",
  lightspeedInsightAgent: "lightspeed",
  linewizeConnect: "linewize",
  loilo: "loilo",
  mobileguardian: "mobileguardian",
  securly: "securly",
  securlyClassroom: "securly",
  "symantec-bp": "symantec-bp",
};

/** Civil's five catalog additions (misc/filterProbe/extensionCatalog.ts), which
 *  upstream Filter-Sources has not adopted yet.
 *
 *  Known catalog vs derived ID notes:
 *  - dyknowCloud: the bundle's manifest.key hashes to kmpjlilnemjciohjckjadmgmicoldglf,
 *    while Securly's update-manifest.xml advertises it under fetchId
 *    ehldjdeaoebgafllfobddbfbfpmammmc.
 *  - impero (jjpmjccpemllnmgiaojaocgnakpmfgjg -> jnnejhhnkmjfggogngajkbcckjnionla),
 *    netsupport (gcjpefhffmcgplgklffgbebganmhffje -> nfblomkellpmloemdpbifkagfndpmljf),
 *    and classlinkAnalyticsPlus (ihidolefpgnimlmgfljonacidpkmbhcl ->
 *    mjbokmgfdmggdiiledcgfcpfehdgfmgi) ship without manifest.key, so Chrome and
 *    extnav derive a path-based ID from the unpacked staging directory. */
const CIVIL_ADDITIONS = [
  {
    folder: "prismaBrowser",
    id: "dbpnkcjkchadgbgihmmolkjcgjkodoaf",
    updateUrl:
      "https://hawkeye-extensions.talon-sec.com/crx/iopqrweunlsadkfcmvkfdhsja?prodchannel=stable",
    source: "manifest",
  },
  {
    folder: "dyknowCloud",
    id: "kmpjlilnemjciohjckjadmgmicoldglf",
    fetchId: "ehldjdeaoebgafllfobddbfbfpmammmc",
    updateUrl:
      "https://crextnaut.securly.com/subscribers/defaultfrommanifest@securly.com/update-manifest.xml",
    source: "manifest",
  },
  {
    folder: "gopherBuddyPremium",
    id: "becdplfalooflanipjoblcmpaekkbbhe",
    updateUrl: "https://clients2.google.com/service/update2/crx",
    source: "omaha",
  },
  {
    folder: "classlinkAnalyticsPlus",
    id: "ihidolefpgnimlmgfljonacidpkmbhcl",
    updateUrl: "https://clients2.google.com/service/update2/crx",
    source: "omaha",
  },
  {
    folder: "classlinkOneClick",
    id: "jgfbgkjjlonelmpenhpfeeljjlcgnkpe",
    updateUrl: "https://clients2.google.com/service/update2/crx",
    source: "omaha",
  },
];

const PRODVERSION = "151.0.7922.173";

/* ------------------------------------------------------------------ utils */

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-i" || a === "--ignore-case") out.i = true;
    else if (a === "--json") out.json = true;
    else if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq > 0) out[a.slice(2, eq)] = a.slice(eq + 1);
      else if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) out[a.slice(2)] = argv[++i];
      else out[a.slice(2)] = true;
    } else out._.push(a);
  }
  return out;
}

function slugForFolder(folder) {
  return FOLDER_TO_VENDOR[folder] || folder;
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function exists(p) {
  try {
    fs.statSync(p);
    return true;
  } catch {
    return false;
  }
}

function walk(dir, base = dir, acc = []) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return acc;
  }
  for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    // Dot-directories are fetch leftovers, not vendor bundles, and can hold
    // files with no read bit for the owner.
    if (e.name.startsWith(".")) continue;
    const abs = path.join(dir, e.name);
    const rel = path.relative(base, abs);
    if (e.isDirectory()) walk(abs, base, acc);
    else if (e.isFile()) acc.push(rel);
  }
  return acc;
}

function pad(s, n) {
  s = String(s ?? "");
  return s.length >= n ? s : s + " ".repeat(n - s.length);
}

function humanBytes(n) {
  const units = ["B", "K", "M", "G"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 10 || i === 0 ? Math.round(v) : v.toFixed(1)}${units[i]}`;
}

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: "utf8", maxBuffer: 256 * 1024 * 1024, ...opts });
  return r;
}

/** Offset of the first match of an rg pattern in a line, or null when the
 *  pattern is Rust-regex-only and JavaScript cannot compile it. */
export function rgHit(pattern, line, ignoreCase) {
  try {
    const m = new RegExp(pattern, ignoreCase ? "i" : "").exec(line);
    return m ? m.index : null;
  } catch {
    return null;
  }
}

/* ------------------------------------------------------- extension ids */

/** Chrome's id for an unpacked extension with no manifest key: the first 16
 *  bytes of sha256(absolute path), hex nibbles mapped 0-9a-f to a-p. */
export function pathDerivedId(absPath) {
  const hex = crypto.createHash("sha256").update(absPath).digest("hex").slice(0, 32);
  return [...hex].map((c) => "abcdefghijklmnop"[parseInt(c, 16)]).join("");
}

/** Chrome's id for an extension whose manifest carries a `key` (base64 DER
 *  SubjectPublicKeyInfo): the same nibble mapping over sha256(key bytes). */
export function keyDerivedId(keyB64) {
  const der = Buffer.from(keyB64, "base64");
  const hex = crypto.createHash("sha256").update(der).digest("hex").slice(0, 32);
  return [...hex].map((c) => "abcdefghijklmnop"[parseInt(c, 16)]).join("");
}

export function extensionIdForBundle(dir, manifest) {
  if (manifest && typeof manifest.key === "string" && manifest.key.length > 0) {
    return { id: keyDerivedId(manifest.key), idSource: "key" };
  }
  return { id: pathDerivedId(path.resolve(dir)), idSource: "path" };
}

/* -------------------------------------------------------------- bundles */

export function findManifestPath(dir) {
  const direct = path.join(dir, "manifest.json");
  if (exists(direct)) return direct;
  // A CRX unpacked by Chrome keeps a single version directory.
  let subs = [];
  try {
    subs = fs
      .readdirSync(dir, { withFileTypes: true })
      .filter((e) => e.isDirectory())
      .map((e) => e.name);
  } catch {
    return null;
  }
  for (const s of subs) {
    const p = path.join(dir, s, "manifest.json");
    if (exists(p)) return p;
  }
  return null;
}

function roleMap(manifest) {
  const roles = new Map();
  const bg = manifest.background || {};
  if (typeof bg.service_worker === "string") roles.set(bg.service_worker, "sw");
  for (const s of bg.scripts || []) roles.set(s, "sw");
  if (typeof bg.page === "string") roles.set(bg.page, "sw");
  for (const cs of manifest.content_scripts || []) {
    for (const js of cs.js || []) roles.set(js, "content");
  }
  const popup =
    manifest.action?.default_popup ||
    manifest.browser_action?.default_popup ||
    manifest.page_action?.default_popup;
  if (typeof popup === "string") roles.set(popup, "popup");
  return roles;
}

function roleFor(rel, roles) {
  if (roles.has(rel)) return roles.get(rel);
  const ext = path.extname(rel).toLowerCase();
  if (ext === ".html" || ext === ".htm") return "html";
  if (ext === ".js" || ext === ".mjs") return "js";
  if (ext === ".wasm") return "wasm";
  if (ext === ".json") return "json";
  return "other";
}

function kindFor(rel) {
  const ext = path.extname(rel).toLowerCase();
  if (ext === ".js" || ext === ".mjs") return "js";
  if (ext === ".wasm") return "wasm";
  if (ext === ".json") return "json";
  if (ext === ".html" || ext === ".htm") return "html";
  return "other";
}

function manifestSummary(manifest, dir) {
  const bg = manifest.background || {};
  const dnr = manifest.declarative_net_request || {};
  const ruleResources = (dnr.rule_resources || []).map((r) => ({
    id: r.id,
    path: r.path,
    enabled: r.enabled !== false,
  }));
  const ruleCounts = {};
  for (const r of ruleResources) {
    const p = path.join(dir, r.path);
    if (!exists(p)) {
      ruleCounts[r.path] = null;
      continue;
    }
    try {
      const data = readJson(p);
      ruleCounts[r.path] = Array.isArray(data) ? data.length : (data.rules || []).length;
    } catch {
      ruleCounts[r.path] = null;
    }
  }
  return {
    background: bg,
    serviceWorker: typeof bg.service_worker === "string" ? bg.service_worker : null,
    contentScripts: (manifest.content_scripts || []).map((cs) => ({
      matches: cs.matches || [],
      js: cs.js || [],
      css: cs.css || [],
      runAt: cs.run_at || null,
    })),
    permissions: manifest.permissions || [],
    hostPermissions: manifest.host_permissions || [],
    webAccessibleResources: manifest.web_accessible_resources || [],
    dnr: { ruleResources, ruleCounts },
    key: typeof manifest.key === "string" ? manifest.key : null,
  };
}

/* --------------------------------------------------------------- signals */

const URL_RE = /https?:\/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]{4,200}/g;
const EXT_RE = /chrome-extension:\/\/[a-p]{32}\/[A-Za-z0-9._/-]{0,120}/g;
const FETCH_RE = /\b(fetch|XMLHttpRequest|\.open|axios\.(get|post|request))\s*\(/;

function hostOf(url) {
  try {
    return new URL(url).host;
  } catch {
    return null;
  }
}

function extractSignals(text, rel, bucket) {
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    let m;
    URL_RE.lastIndex = 0;
    while ((m = URL_RE.exec(line))) {
      const url = m[0].replace(/[.,;)]+$/, "");
      if (bucket.urls.length < MAX_SIGNALS_PER_FILE) {
        bucket.urls.push({ file: rel, line: i + 1, url });
      }
      const host = hostOf(url);
      if (host && !bucket.hosts.includes(host)) bucket.hosts.push(host);
      if (FETCH_RE.test(line) && bucket.fetchEndpoints.length < MAX_SIGNALS_PER_FILE) {
        bucket.fetchEndpoints.push({ file: rel, line: i + 1, url });
      }
    }
    EXT_RE.lastIndex = 0;
    while ((m = EXT_RE.exec(line))) {
      if (bucket.extPaths.length < MAX_SIGNALS_PER_FILE) {
        bucket.extPaths.push({ file: rel, line: i + 1, path: m[0] });
      }
    }
  }
}

function parseWasm(buf) {
  const out = { imports: [], exports: [], strings: [] };
  if (buf.length < 8 || buf.readUInt32LE(0) !== 0x6d736100) return out;
  let off = 8;
  const u32 = () => {
    let r = 0;
    let s = 0;
    let b;
    do {
      b = buf[off++];
      r |= (b & 0x7f) << s;
      s += 7;
    } while (b & 0x80 && off < buf.length);
    return r >>> 0;
  };
  const name = () => {
    const len = u32();
    const s = buf.toString("utf8", off, off + len);
    off += len;
    return s;
  };
  const limits = () => {
    const flags = u32();
    u32();
    if (flags & 1) u32();
  };
  while (off < buf.length) {
    const id = buf[off++];
    const size = u32();
    const end = Math.min(buf.length, off + size);
    if (id === 2) {
      const n = u32();
      for (let i = 0; i < n && off < end; i++) {
        const mod = name();
        const field = name();
        const kind = buf[off++];
        if (kind === 0) u32();
        else if (kind === 1) {
          off++;
          limits();
        } else if (kind === 2) limits();
        else if (kind === 3) off += 2;
        else if (kind === 4) {
          off++;
          u32();
        } else break;
        out.imports.push(`${mod}.${field}`);
      }
    } else if (id === 7) {
      const n = u32();
      for (let i = 0; i < n && off < end; i++) {
        const nm = name();
        off++;
        u32();
        out.exports.push(nm);
      }
    }
    off = end;
  }
  const text = buf.toString("latin1");
  const seen = new Set();
  for (const m of text.matchAll(/[\x20-\x7e]{6,120}/g)) {
    const s = m[0].trim();
    if (s.length >= 6 && !seen.has(s)) {
      seen.add(s);
      out.strings.push(s);
      if (out.strings.length >= 400) break;
    }
  }
  return out;
}

function emptySignals() {
  return { urls: [], hosts: [], extPaths: [], fetchEndpoints: [], wasm: [] };
}

export function buildBundleEntry(dir, folder, { light = false } = {}) {
  const manifestPath = findManifestPath(dir);
  const bundleDir = manifestPath ? path.dirname(manifestPath) : dir;
  let manifest = {};
  if (manifestPath) {
    try {
      manifest = readJson(manifestPath);
    } catch {
      manifest = {};
    }
  }
  const { id, idSource } = extensionIdForBundle(bundleDir, manifest);
  const roles = roleMap(manifest);
  const rels = walk(bundleDir);
  const files = [];
  const signals = emptySignals();
  let sizeBytes = 0;
  let signalCount = 0;
  let truncated = false;
  for (const rel of rels) {
    const abs = path.join(bundleDir, rel);
    let st;
    try {
      st = fs.statSync(abs);
    } catch {
      continue;
    }
    sizeBytes += st.size;
    const kind = kindFor(rel);
    const file = {
      path: rel,
      size: st.size,
      kind,
      role: roleFor(rel, roles),
    };
    if (light) {
      files.push(file);
      continue;
    }
    let buf;
    try {
      buf = fs.readFileSync(abs);
    } catch {
      // A staged bundle can carry files with no read bit for the owner
      // (mode --w----r--), which would abort the whole index.
      file.unreadable = true;
      files.push(file);
      continue;
    }
    file.sha256 = crypto.createHash("sha256").update(buf).digest("hex");
    const isText = kind === "js" || kind === "json" || kind === "html";
    const wantStrings = (isText || kind === "wasm") && st.size <= MAX_STRING_BYTES;
    if (!wantStrings) {
      if (isText || kind === "wasm") file.skipped = "over 8 MB";
      files.push(file);
      continue;
    }
    if (kind === "wasm") {
      const w = parseWasm(buf);
      signals.wasm.push({ file: rel, imports: w.imports, exports: w.exports, strings: w.strings });
      file.wasmImports = w.imports.length;
      file.wasmExports = w.exports.length;
    } else {
      const bucket = { urls: [], hosts: [], extPaths: [], fetchEndpoints: [] };
      extractSignals(buf.toString("utf8"), rel, bucket);
      if (signalCount + bucket.urls.length + bucket.extPaths.length > MAX_SIGNALS_PER_BUNDLE) {
        truncated = true;
      } else {
        signals.urls.push(...bucket.urls);
        signals.extPaths.push(...bucket.extPaths);
        signals.fetchEndpoints.push(...bucket.fetchEndpoints);
        for (const h of bucket.hosts) if (!signals.hosts.includes(h)) signals.hosts.push(h);
        signalCount += bucket.urls.length + bucket.extPaths.length;
      }
    }
    files.push(file);
  }
  return {
    slug: slugForFolder(folder),
    folder,
    dir: bundleDir,
    name: manifest.name || null,
    version: manifest.version || null,
    manifestVersion: manifest.manifest_version || null,
    id,
    idSource,
    webstoreId: null,
    sizeBytes,
    fileCount: files.length,
    manifestPath: manifestPath ? path.relative(bundleDir, manifestPath) : null,
    manifest: manifestSummary(manifest, bundleDir),
    files,
    signals,
    signalsTruncated: truncated,
  };
}

export function bundleDirs(dir) {
  if (!exists(dir)) return [];
  return fs
    .readdirSync(dir, { withFileTypes: true })
    // A dot directory is a scratch extraction, not a bundle, so it stays out of the index.
    .filter((e) => e.isDirectory() && !e.name.startsWith('.'))
    .map((e) => e.name)
    .sort();
}

export function buildIndex(dir) {
  const bundles = {};
  for (const folder of bundleDirs(dir)) {
    const entry = buildBundleEntry(path.join(dir, folder), folder);
    bundles[folder] = entry;
  }
  return { dir, generatedAt: new Date().toISOString(), bundles };
}

/* --------------------------------------------------------------- catalog */

export function loadCatalog(catalogFile) {
  let base = [];
  const file = catalogFile || process.env.EXTNAV_CATALOG || null;
  if (file) {
    const parsed = readJson(file);
    base = Array.isArray(parsed) ? parsed : parsed.entries || [];
  } else if (exists(CATALOG_CACHE)) {
    const parsed = readJson(CATALOG_CACHE);
    base = Array.isArray(parsed) ? parsed : parsed.entries || [];
  } else {
    const r = run("curl", ["-sSL", "--fail", "--max-time", "60", FILTER_SOURCES_JSON]);
    if (r.status !== 0) throw new Error(`catalog fetch failed: ${(r.stderr || "").trim()}`);
    base = JSON.parse(r.stdout);
  }
  const byFolder = new Map(base.map((e) => [e.folder, e]));
  for (const add of CIVIL_ADDITIONS) {
    if (!byFolder.has(add.folder)) byFolder.set(add.folder, { ...add });
  }
  return [...byFolder.values()];
}

function catalogEntriesForSlug(catalog, slug) {
  return catalog.filter((e) => e.folder === slug || slugForFolder(e.folder) === slug);
}

/* ----------------------------------------------------------- holt table */

export function parseHoltCdpTable() {
  const rows = [];
  if (!exists(HOLT_PROBES_C)) return rows;
  const src = fs.readFileSync(HOLT_PROBES_C, "utf8");
  const start = src.indexOf("k_cdp_ext_ids[] = {");
  if (start < 0) return rows;
  const end = src.indexOf("};", start);
  const body = src.slice(start, end);
  for (const m of body.matchAll(
    /\{\s*"([^"]+)"\s*,\s*"([a-p]{32})"\s*,\s*"([a-p]{32})"\s*\}/g,
  )) {
    rows.push({ slug: m[1], webstoreId: m[2], devboxId: m[3] });
  }
  return rows;
}

/* --------------------------------------------------------------- output */

function printList(entries, asJson) {
  if (asJson) {
    process.stdout.write(JSON.stringify(entries, null, 2) + "\n");
    return;
  }
  const head = `${pad("slug", 18)}${pad("name", 30)}${pad("version", 14)}${pad("mv", 4)}${pad("id", 34)}${pad("src", 6)}${pad("webstore", 34)}${pad("size", 8)}files`;
  process.stdout.write(head + "\n");
  for (const e of entries) {
    process.stdout.write(
      `${pad(e.slug, 18)}${pad((e.name || "-").slice(0, 29), 30)}${pad(e.version || "-", 14)}${pad(e.manifestVersion ?? "-", 4)}${pad(e.id, 34)}${pad(e.idSource, 6)}${pad(e.webstoreId || "-", 34)}${pad(humanBytes(e.sizeBytes), 8)}${e.fileCount}\n`,
    );
  }
}

/* ------------------------------------------------------------- commands */

function cmdList(args) {
  const dir = path.resolve(args.dir || DEFAULT_DIR);
  const catalog = loadCatalogSafe();
  const entries = bundleDirs(dir).map((folder) => {
    const b = buildBundleEntry(path.join(dir, folder), folder, { light: true });
    const cat = catalogEntriesForSlug(catalog, b.slug).find((c) => c.folder === b.folder);
    return { ...b, webstoreId: cat ? cat.id : null };
  });
  printList(entries, args.json);
  return 0;
}

function loadCatalogSafe() {
  try {
    return loadCatalog(null);
  } catch {
    return [];
  }
}

function cmdIndex(args) {
  const dir = path.resolve(args.dir || DEFAULT_DIR);
  const out = args.out || DEFAULT_INDEX;
  const index = buildIndex(dir);
  const catalog = loadCatalogSafe();
  for (const b of Object.values(index.bundles)) {
    const cat = catalogEntriesForSlug(catalog, b.slug).find((c) => c.folder === b.folder);
    b.webstoreId = cat ? cat.id : null;
  }
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify(index, null, 1));
  if (args.json) {
    process.stdout.write(JSON.stringify({ out, bundles: Object.keys(index.bundles).length }, null, 2) + "\n");
    return 0;
  }
  process.stdout.write(`wrote ${out}\n`);
  for (const b of Object.values(index.bundles)) {
    process.stdout.write(
      `${pad(b.slug, 18)} ${pad(humanBytes(b.sizeBytes), 8)} files=${pad(b.fileCount, 5)} urls=${pad(b.signals.urls.length, 5)} ext=${pad(b.signals.extPaths.length, 4)} wasm=${b.signals.wasm.length}\n`,
    );
  }
  return 0;
}

function cmdGrep(args) {
  const pattern = args._[1];
  if (!pattern) {
    process.stderr.write("usage: extnav grep <pattern> [--vendor S] [-i] [--role R]\n");
    return 2;
  }
  const dir = path.resolve(args.dir || DEFAULT_DIR);
  const folders = bundleDirs(dir).filter(
    (f) => !args.vendor || slugForFolder(f) === args.vendor || f === args.vendor,
  );
  if (!folders.length) {
    process.stderr.write(`no bundle matches ${args.vendor}\n`);
    return 1;
  }
  const roles = new Map();
  for (const f of folders) {
    const entry = buildBundleEntry(path.join(dir, f), f, { light: true });
    for (const file of entry.files) roles.set(path.join(entry.dir, file.path), file.role);
  }
  const rgArgs = ["-n", "--no-heading", "--color", "never"];
  if (args.i) rgArgs.push("-i");
  rgArgs.push("-e", pattern, ...folders.map((f) => path.join(dir, f)));
  const r = run("rg", rgArgs);
  if (r.status === 2) {
    process.stderr.write(`rg failed: ${(r.stderr || "").trim()}\n`);
    return 1;
  }
  let hits = 0;
  let total = 0;
  for (const line of (r.stdout || "").split("\n")) {
    if (!line) continue;
    const m = line.match(/^([^:]+):(\d+):(.*)$/);
    if (!m) continue;
    const abs = m[1];
    const rel = path.relative(dir, abs);
    const parts = rel.split(path.sep);
    const folder = parts[0];
    const file = parts.slice(1).join("/");
    const role = roles.get(abs) || "other";
    if (args.role && role !== args.role) continue;
    total++;
    if (hits++ >= GREP_MAX_HITS) continue;
    const hit = rgHit(pattern, m[3], args.i);
    const text =
      hit === null
        ? m[3]
        : `...${m[3].slice(Math.max(0, hit - GREP_CONTEXT), hit + GREP_CONTEXT)}...(+${m[3].length - GREP_CONTEXT * 2})`;
    process.stdout.write(`${slugForFolder(folder)}/${role}/${file}:${m[2]}:${text}\n`);
  }
  process.stdout.write(`-- ${total} hits${total > GREP_MAX_HITS ? `, showing first ${GREP_MAX_HITS}` : ""}\n`);
  return 0;
}

function cmdShow(args) {
  const slug = args._[1];
  if (!slug) {
    process.stderr.write("usage: extnav show <vendor> [relpath] [--lines A-B]\n");
    return 2;
  }
  const dir = args.dir || DEFAULT_DIR;
  const folder = bundleDirs(dir).find((f) => f === slug || slugForFolder(f) === slug);
  if (!folder) {
    process.stderr.write(`no bundle for ${slug} in ${dir}\n`);
    return 1;
  }
  const bundleDir = path.dirname(findManifestPath(path.join(dir, folder)) || path.join(dir, folder));
  const rel = args._[2] || "manifest.json";
  const abs = path.resolve(bundleDir, rel);
  if (!abs.startsWith(path.resolve(bundleDir) + path.sep)) {
    process.stderr.write("path escapes the bundle\n");
    return 1;
  }
  if (!exists(abs)) {
    process.stderr.write(`missing ${abs}\n`);
    return 1;
  }
  if (rel === "manifest.json") {
    process.stdout.write(JSON.stringify(readJson(abs), null, 2) + "\n");
    return 0;
  }
  let lines;
  try {
    lines = fs.readFileSync(abs, "utf8").split("\n");
  } catch {
    process.stderr.write(`cannot read ${abs}\n`);
    return 1;
  }
  let [a, b] = [1, lines.length];
  if (args.lines) {
    const m = String(args.lines).match(/^(\d+)-(\d+)$/);
    if (m) [a, b] = [Number(m[1]), Number(m[2])];
  }
  for (let i = Math.max(1, a); i <= Math.min(lines.length, b); i++) {
    process.stdout.write(`${String(i).padStart(5)}  ${lines[i - 1]}\n`);
  }
  return 0;
}

function loadIndexFor(dir) {
  if (!exists(DEFAULT_INDEX)) return null;
  try {
    const idx = readJson(DEFAULT_INDEX);
    return idx.dir === dir ? idx : null;
  } catch {
    return null;
  }
}

function cmdEndpoints(args) {
  const slug = args._[1];
  if (!slug) {
    process.stderr.write("usage: extnav endpoints <vendor>\n");
    return 2;
  }
  const dir = args.dir || DEFAULT_DIR;
  let entry = null;
  const idx = loadIndexFor(dir);
  if (idx) entry = Object.values(idx.bundles).find((b) => b.slug === slug || b.folder === slug);
  if (!entry) {
    const folder = bundleDirs(dir).find((f) => f === slug || slugForFolder(f) === slug);
    if (!folder) {
      process.stderr.write(`no bundle for ${slug} in ${dir}\n`);
      return 1;
    }
    entry = buildBundleEntry(path.join(dir, folder), folder);
  }
  if (args.json) {
    process.stdout.write(JSON.stringify(entry.signals, null, 2) + "\n");
    return 0;
  }
  const byFile = new Map();
  for (const u of entry.signals.urls) {
    if (!byFile.has(u.file)) byFile.set(u.file, new Set());
    byFile.get(u.file).add(u.url);
  }
  for (const [file, urls] of [...byFile].sort()) {
    process.stdout.write(`${file}\n`);
    for (const u of [...urls].sort()) process.stdout.write(`  ${u}\n`);
  }
  process.stdout.write(`-- hosts: ${[...entry.signals.hosts].sort().join(", ") || "(none)"}\n`);
  if (entry.signals.fetchEndpoints.length) {
    process.stdout.write("-- fetch/xhr endpoints:\n");
    for (const f of entry.signals.fetchEndpoints) process.stdout.write(`  ${f.file}:${f.line} ${f.url}\n`);
  }
  return 0;
}

async function cmdCdp(args) {
  const base = args.url || `http://127.0.0.1:${args.port || 9444}`;
  const dir = args.dir || DEFAULT_DIR;
  let targets;
  try {
    const res = await fetch(`${base}/json/list`);
    targets = await res.json();
  } catch (err) {
    process.stderr.write(`CDP list failed at ${base}: ${err.message}\n`);
    return 1;
  }
  const idMap = new Map();
  const catalog = loadCatalogSafe();
  for (const e of catalog) {
    if (e.id) idMap.set(e.id, { vendor: slugForFolder(e.folder), source: "catalog" });
  }
  for (const row of parseHoltCdpTable()) {
    if (!idMap.has(row.webstoreId)) idMap.set(row.webstoreId, { vendor: row.slug, source: "holt-table" });
    if (!idMap.has(row.devboxId)) idMap.set(row.devboxId, { vendor: row.slug, source: "holt-table" });
  }
  for (const folder of bundleDirs(dir)) {
    const entry = buildBundleEntry(path.join(dir, folder), folder, { light: true });
    idMap.set(entry.id, { vendor: entry.slug, source: `local-${entry.idSource}` });
  }
  const rows = [];
  for (const t of targets) {
    const m = String(t.url || "").match(/^chrome-extension:\/\/([a-p]{32})\//);
    if (!m) continue;
    const hit = idMap.get(m[1]);
    rows.push({
      vendor: hit ? hit.vendor : "unknown",
      id: m[1],
      source: hit ? hit.source : "unknown",
      type: t.type || "",
      url: t.url,
    });
  }
  rows.sort((a, b) => a.vendor.localeCompare(b.vendor) || a.url.localeCompare(b.url));
  if (args.json) {
    process.stdout.write(JSON.stringify(rows, null, 2) + "\n");
    return 0;
  }
  process.stdout.write(`${pad("vendor", 18)}${pad("id", 34)}${pad("source", 14)}${pad("type", 16)}url\n`);
  for (const r of rows) {
    process.stdout.write(`${pad(r.vendor, 18)}${pad(r.id, 34)}${pad(r.source, 14)}${pad(r.type, 16)}${r.url}\n`);
  }
  const unknown = rows.filter((r) => r.vendor === "unknown").length;
  process.stdout.write(`-- ${rows.length} extension targets, ${unknown} unknown\n`);
  return 0;
}

/* ----------------------------------------------------------------- fetch */

function curlGet(url, proxy, { asText = false } = {}) {
  const args = ["-sSL", "--fail", "--max-time", "180", "--retry", "2", "-A", USER_AGENT];
  if (proxy) args.push("--socks5-hostname", proxy.replace(/^socks5h?:\/\//, ""));
  args.push(url);
  const r = run("curl", args, { encoding: "buffer" });
  if (r.status !== 0) {
    const err = (r.stderr || Buffer.alloc(0)).toString().trim().split("\n").pop() || `exit ${r.status}`;
    throw new Error(`GET ${url}: ${err}`);
  }
  return asText ? r.stdout.toString("utf8") : r.stdout;
}

/** Omaha update URL: advertise an uninstalled version so the service answers
 *  with a full record. Mirrors Civil's buildOmahaUrl. */
export function buildOmahaUrl(updateUrl, id, prodversion = PRODVERSION) {
  return (
    `${updateUrl}?os=linux&arch=x64&os_arch=x86_64&nacl_arch=x86-64` +
    `&prod=chromiumcrx&prodchannel=&prodversion=${prodversion}` +
    `&lang=en-US&acceptformat=crx2,crx3` +
    `&x=id%3D${id}%26v%3D0.0.0.0%26installsource%3Dondemand%26uc`
  );
}

/** Read `codebase` for `id` out of an Omaha response. Vendor endpoints answer
 *  a query for one id with their whole catalogue, so the updatecheck has to
 *  come from the matching `<app appid>` block (some use single quotes). */
export function updateForApp(xml, id) {
  const appRe = /<app\b[^>]*\bappid\s*=\s*(['"])([^'"]*)\1[^>]*>([\s\S]*?)<\/app>/g;
  for (const m of xml.matchAll(appRe)) {
    if (m[2] !== id) continue;
    const block = m[3];
    const uc = block.match(/<updatecheck\b([^>]*)>/);
    if (!uc) continue;
    const attrs = uc[1];
    const codebase = attrs.match(/\bcodebase\s*=\s*(['"])([^'"]*)\1/);
    const version = attrs.match(/\bversion\s*=\s*(['"])([^'"]*)\1/);
    if (!codebase) continue;
    return { codebase: codebase[2], advertisedVersion: version ? version[2] : undefined };
  }
  return null;
}

function downloadPackage(entry, proxy) {
  if (entry.source === "crx") {
    return { bytes: curlGet(entry.updateUrl, proxy), advertisedVersion: undefined };
  }
  const fetchId = entry.fetchId || entry.id;
  const url = entry.source === "manifest" ? entry.updateUrl : buildOmahaUrl(entry.updateUrl, fetchId);
  const xml = curlGet(url, proxy, { asText: true });
  const update = updateForApp(xml, fetchId);
  if (!update) throw new Error(`no <updatecheck codebase> for ${fetchId} at ${url}`);
  if (!/^https:\/\//.test(update.codebase)) throw new Error(`non-HTTPS codebase ${update.codebase}`);
  return { bytes: curlGet(update.codebase, proxy), advertisedVersion: update.advertisedVersion };
}

/** The ZIP inside a .crx. CRX3 is Cr24 + version + a protobuf header; CRX2 is
 *  Cr24 + version + key length + signature length. Some vendors hand back a
 *  bare ZIP. */
export function zipFromCrx(buf) {
  if (buf.length < 4) throw new Error("package too small");
  if (buf[0] === 0x50 && buf[1] === 0x4b) return buf;
  if (buf.toString("latin1", 0, 4) !== "Cr24") throw new Error("not a CRX (missing Cr24 magic)");
  const version = buf.readUInt32LE(4);
  if (version === 3) {
    const headerLen = buf.readUInt32LE(8);
    return buf.subarray(12 + headerLen);
  }
  if (version === 2) {
    const pubKeyLen = buf.readUInt32LE(8);
    const sigLen = buf.readUInt32LE(12);
    return buf.subarray(16 + pubKeyLen + sigLen);
  }
  throw new Error(`unknown CRX version ${version}`);
}

function comparableVersion(value) {
  if (typeof value !== "string" || !/^(0|[1-9]\d{0,4})(\.(0|[1-9]\d{0,4})){0,3}$/.test(value)) {
    return undefined;
  }
  if (value.split(".").some((p) => Number(p) > 65535)) return undefined;
  return value.replace(/(?:\.0)+$/, "");
}

function guardOut(out) {
  const resolved = path.resolve(out);
  const live = path.resolve(DEFAULT_DIR);
  if (resolved === live || resolved.startsWith(live + path.sep)) {
    throw new Error(`refusing to write into the live bundle dir ${live}`);
  }
  if (resolved === "/opt/holt/extensions" || resolved.startsWith("/opt/holt/extensions/")) {
    throw new Error("refusing to write onto edge");
  }
  return resolved;
}

function unpackPackage(bytes, dir, advertisedVersion) {
  const zip = zipFromCrx(bytes);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "extnav-"));
  const zipPath = path.join(tmp, "pkg.zip");
  let staging = null;
  let note = "ok";
  try {
    fs.writeFileSync(zipPath, zip);
    const listing = run("unzip", ["-Z1", zipPath]);
    if (listing.status !== 0) throw new Error(`unzip -Z1 failed: ${(listing.stderr || "").trim()}`);
    for (const name of listing.stdout.split("\n").filter(Boolean)) {
      if (name.startsWith("/") || name.includes("..") || name.includes("\\") || name.includes(":")) {
        throw new Error(`package file escapes the extension directory: ${name}`);
      }
    }
    const parent = path.dirname(path.resolve(dir));
    fs.mkdirSync(parent, { recursive: true });
    staging = fs.mkdtempSync(path.join(parent, ".bundle-"));
    // firejail without --private: the staging dir has to stay visible and
    // writable, and the only untrusted code here is unzip parsing a foreign
    // archive. --net=none keeps the unpack step offline.
    const firejail = exists("/usr/bin/firejail");
    const attempt = (withJail) => {
      const head = withJail
        ? ["firejail", "--quiet", "--noprofile", "--net=none", "--caps.drop=all", "--nonewprivs", "unzip"]
        : ["unzip"];
      return run(head[0], [...head.slice(1), "-q", "-o", zipPath, "-d", staging]);
    };
    let r = firejail ? attempt(true) : attempt(false);
    if (r.status !== 0 && firejail) {
      // A sandbox that cannot start (no user namespaces on this kernel) is not
      // an archive problem: retry once unjailed so the fetch still lands.
      const why = (r.stderr || "").trim();
      r = attempt(false);
      if (r.status === 0) note = "ok (firejail unavailable)";
      else throw new Error(`unzip failed: ${(r.stderr || r.stdout || "").trim().split("\n").pop()} (jail: ${why.split("\n").pop() || "?"})`);
    }
    if (r.status !== 0) {
      throw new Error(`unzip failed: ${(r.stderr || r.stdout || "").trim().split("\n").pop()}`);
    }
    const mf = path.join(staging, "manifest.json");
    if (!exists(mf)) throw new Error("package manifest is missing");
    const parsed = readJson(mf);
    if (advertisedVersion !== undefined) {
      const expected = comparableVersion(advertisedVersion);
      if (expected === undefined || comparableVersion(parsed.version) !== expected) {
        note = `ok (version ${parsed.version} vs feed ${advertisedVersion})`;
      }
    }
    fs.rmSync(dir, { recursive: true, force: true });
    fs.renameSync(staging, dir);
    staging = null;
    return note;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    if (staging) fs.rmSync(staging, { recursive: true, force: true });
  }
}

function cmdFetch(args) {
  const target = args._[1];
  if (!target) {
    process.stderr.write("usage: extnav fetch <folder|all> [--catalog F] [--out D] [--proxy socks5h://H:P]\n");
    return 2;
  }
  const out = guardOut(args.out || DEFAULT_STAGING);
  const proxy = args.proxy || null;
  let catalog;
  try {
    catalog = loadCatalog(args.catalog || null);
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    return 1;
  }
  fs.mkdirSync(CACHE_DIR, { recursive: true });
  fs.writeFileSync(CATALOG_CACHE, JSON.stringify({ fetchedAt: new Date().toISOString(), entries: catalog }, null, 1));
  const rows = [];
  for (const entry of catalog) {
    if (target !== "all" && entry.folder !== target) continue;
    if (!/^[a-z0-9_-]+$/i.test(entry.folder)) {
      rows.push({ folder: entry.folder, bytes: 0, result: "failed: bad folder name" });
      continue;
    }
    const dir = path.join(out, entry.folder);
    if (exists(path.join(dir, "manifest.json"))) {
      rows.push({ folder: entry.folder, bytes: 0, result: "cached" });
      continue;
    }
    try {
      const { bytes, advertisedVersion } = downloadPackage(entry, proxy);
      const note = unpackPackage(bytes, dir, advertisedVersion);
      rows.push({ folder: entry.folder, bytes: bytes.length, result: note });
    } catch (err) {
      rows.push({ folder: entry.folder, bytes: 0, result: `failed: ${err.message}` });
    }
  }
  process.stdout.write(`${pad("folder", 26)}${pad("bytes", 10)}result\n`);
  for (const r of rows) {
    process.stdout.write(`${pad(r.folder, 26)}${pad(humanBytes(r.bytes), 10)}${r.result}\n`);
  }
  const failed = rows.filter((r) => r.result.startsWith("failed"));
  process.stdout.write(
    `-- ${rows.length - failed.length} ok, ${failed.length} failed${failed.length ? `: ${failed.map((f) => f.folder).join(", ")}` : ""}\n`,
  );
  return failed.length ? 1 : 0;
}

/* ------------------------------------------------------------------ diff */

function cmdDiff(args) {
  const slug = args._[1];
  if (!slug) {
    process.stderr.write("usage: extnav diff <vendor>\n");
    return 2;
  }
  const dir = args.dir || DEFAULT_DIR;
  const folder = bundleDirs(dir).find((f) => f === slug || slugForFolder(f) === slug);
  const local = folder ? buildBundleEntry(path.join(dir, folder), folder) : null;
  const catalog = loadCatalogSafe();
  const cats = catalogEntriesForSlug(catalog, slug);
  const report = { slug, local: null, catalog: [], probeData: null, mismatches: [] };
  if (local) {
    report.local = {
      folder: local.folder,
      id: local.id,
      idSource: local.idSource,
      version: local.version,
      name: local.name,
    };
  } else {
    report.mismatches.push(`no local bundle for ${slug} in ${dir}`);
  }
  for (const c of cats) {
    report.catalog.push({ folder: c.folder, id: c.id, version: c.version || null, updateUrl: c.updateUrl });
    if (!local) continue;
    if (c.version && local.version && comparableVersion(c.version) !== comparableVersion(local.version)) {
      report.mismatches.push(`version: local ${local.version} vs catalog ${c.folder} ${c.version}`);
    }
    if (c.id && c.id !== local.id) {
      report.mismatches.push(
        `id: local ${local.id} (${local.idSource}) vs catalog ${c.folder} ${c.id}` +
          (c.folder === local.folder ? "" : " (different folder, expected)"),
      );
    }
  }
  if (exists(CIVIL_PROBE_DATA)) {
    try {
      const pd = readJson(CIVIL_PROBE_DATA);
      const key = Object.keys(pd).find((k) => k === slug || slugForFolder(k) === slug);
      if (key) {
        const entry = pd[key];
        report.probeData = { key, ...entry };
        if (local) {
          const needles = [...(entry.domains || []), ...(entry.blockPages || [])];
          for (const needle of needles) {
            const r = run("rg", ["-F", "-l", "--color", "never", "-e", needle, local.dir]);
            if (r.status !== 0) {
              report.mismatches.push(`probeData string not found in bundle: ${needle}`);
            }
          }
        }
      }
    } catch (err) {
      report.mismatches.push(`probeData unreadable: ${err.message}`);
    }
  }
  if (args.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    return 0;
  }
  process.stdout.write(`vendor ${slug}\n`);
  if (local) {
    process.stdout.write(`  local   ${local.folder} ${local.version} id=${local.id} (${local.idSource})\n`);
  }
  for (const c of report.catalog) {
    process.stdout.write(`  catalog ${c.folder} ${c.version || "-"} id=${c.id}\n`);
  }
  if (report.probeData) {
    process.stdout.write(
      `  civil   domains=${(report.probeData.domains || []).join(",")} blockPages=${(report.probeData.blockPages || []).join(",")}\n`,
    );
  }
  for (const m of report.mismatches) process.stdout.write(`  MISMATCH ${m}\n`);
  if (!report.mismatches.length) process.stdout.write("  no mismatches\n");
  return 0;
}

/* ------------------------------------------------------------------ main */

const USAGE = `extnav - navigator for school-filter Chrome extension bundles

  extnav list [--dir D] [--json]
  extnav index [--dir D] [--out F] [--json]
  extnav grep <pattern> [--vendor S] [-i] [--role sw|content|popup|html|js|wasm|json] [--dir D]
  extnav show <vendor> [relpath] [--lines A-B] [--dir D]
  extnav endpoints <vendor> [--dir D] [--json]
  extnav cdp [--port 9444] [--url U] [--dir D] [--json]
  extnav fetch <folder|all> [--catalog F] [--out D] [--proxy socks5h://H:P]
  extnav diff <vendor> [--dir D] [--json]
`;

export async function main(argv) {
  const args = parseArgs(argv);
  const cmd = args._[0];
  switch (cmd) {
    case "list":
      return cmdList(args);
    case "index":
      return cmdIndex(args);
    case "grep":
      return cmdGrep(args);
    case "show":
      return cmdShow(args);
    case "endpoints":
      return cmdEndpoints(args);
    case "cdp":
      return cmdCdp(args);
    case "fetch":
      return cmdFetch(args);
    case "diff":
      return cmdDiff(args);
    case "help":
    case "--help":
    case undefined:
      process.stdout.write(USAGE);
      return cmd === undefined ? 2 : 0;
    default:
      process.stderr.write(`unknown command ${cmd}\n${USAGE}`);
      return 2;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code ?? 0),
    (err) => {
      process.stderr.write(`${err.stack || err.message}\n`);
      process.exit(1);
    },
  );
}
