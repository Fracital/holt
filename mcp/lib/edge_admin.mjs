/**
 * edge_admin.mjs - Edge runtime management helpers for Holt (BYOD, bans, Redis cache,
 * Chrome extension runtime, and journald logs) executed over SSH on edge.
 */
import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const MAX_STDOUT_BYTES = 8 * 1024 * 1024;
const MAX_STDERR_BYTES = 64 * 1024;

function getEdgeHost() {
  const host = (process.env.HOLT_EDGE_HOST || "edge").trim();
  if (!host || host.startsWith("-") || /[\s\0]/.test(host)) {
    throw new Error(`Invalid HOLT_EDGE_HOST: ${host}`);
  }
  return host;
}

function getSshArgs() {
  const args = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"];
  if (process.platform !== "win32" && process.env.HOLT_SSH_MULTIPLEX !== "0") {
    const uid = typeof process.getuid === "function" ? process.getuid() : "user";
    const ctrlDir = path.join(os.tmpdir(), `holt-mcp-ssh-${uid}`);
    try {
      fs.mkdirSync(ctrlDir, { recursive: true, mode: 0o700 });
      args.push(
        "-o",
        "ControlMaster=auto",
        "-o",
        "ControlPersist=60",
        "-o",
        `ControlPath=${path.join(ctrlDir, "cm-%C")}`,
      );
    } catch {
      // Fall back to non-multiplexed SSH if control dir cannot be created.
    }
  }
  return args;
}

function validateDomain(domain) {
  const s = String(domain ?? "").trim();
  if (!s || /[\s\r\n\0]/.test(s) || !/^[a-zA-Z0-9._:-]+$/.test(s)) {
    throw new Error(`Invalid domain: ${s || "(empty)"}`);
  }
  return s;
}

const ALLOWED_BYOD_TARGETS = new Set(["abstract", "fracital", "stomp", "holy", "krunk", "splash"]);

export function validateTarget(target) {
  const s = String(target ?? "").trim();
  if (!ALLOWED_BYOD_TARGETS.has(s)) {
    throw new Error(
      `Invalid BYOD target: ${s || "(empty)"} (expected one of: ${[...ALLOWED_BYOD_TARGETS].join(", ")})`,
    );
  }
  return s;
}

function validateIpOrCidr(ip) {
  const s = String(ip ?? "").trim();
  if (!s) throw new Error("IP address must be non-empty");
  const slash = s.indexOf("/");
  if (slash === -1) {
    if (net.isIP(s) === 0) {
      throw new Error(`Invalid IP address: ${s}`);
    }
    return s;
  }
  const addr = s.slice(0, slash);
  const prefix = s.slice(slash + 1);
  const family = net.isIP(addr);
  if (family === 0 || !/^\d{1,3}$/.test(prefix)) {
    throw new Error(`Invalid IP/CIDR: ${s}`);
  }
  const bits = Number(prefix);
  const maxBits = family === 4 ? 32 : 128;
  if (bits < 0 || bits > maxBits) {
    throw new Error(`Invalid CIDR prefix length in: ${s}`);
  }
  return s;
}

function sshPython(script, inputObj = null, timeout = 20000) {
  const host = getEdgeHost();
  return new Promise((resolve, reject) => {
    const child = spawn("ssh", [...getSshArgs(), host, "python3", "-"], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    const out = [];
    const err = [];
    let outTotal = 0;
    let errTotal = 0;
    let settled = false;

    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(value);
    };

    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      finish(reject, new Error(`ssh python timed out after ${timeout}ms`));
    }, timeout);

    child.stdin.on("error", () => {
      // Ignore EPIPE when ssh closes early; close event reports the error.
    });
    child.stdout.on("data", (d) => {
      outTotal += d.length;
      if (outTotal > MAX_STDOUT_BYTES) {
        child.kill("SIGKILL");
        finish(reject, new Error(`ssh stdout exceeded ${MAX_STDOUT_BYTES} bytes`));
        return;
      }
      out.push(d);
    });
    child.stderr.on("data", (d) => {
      errTotal += d.length;
      if (errTotal <= MAX_STDERR_BYTES) err.push(d);
    });
    child.on("error", (e) => finish(reject, e));
    child.on("close", (code) => {
      if (code !== 0) {
        const stderrText = Buffer.concat(err).toString("utf8").trim();
        finish(reject, new Error(stderrText || `ssh exited ${code}`));
        return;
      }
      const text = Buffer.concat(out).toString("utf8").trim();
      try {
        finish(resolve, text ? JSON.parse(text) : { ok: true });
      } catch (e) {
        finish(reject, e);
      }
    });

    const wrapped =
      inputObj !== null
        ? `import base64, io, sys\nsys.stdin = io.StringIO(base64.b64decode("${Buffer.from(JSON.stringify(inputObj), "utf8").toString("base64")}").decode("utf-8"))\n${script}`
        : script;
    child.stdin.end(wrapped);
  });
}

const REMOTE_REDIS_PY = String.raw`
import os, sys, json, socket, subprocess

def redact(text, secret):
    if not secret:
        return text
    return text.replace(secret, "[REDACTED]")

req = json.loads(sys.stdin.read())
op = req.get("op")
args = req.get("args", [])

pw = ""
try:
    pid = subprocess.check_output(
        ["systemctl", "show", "-p", "MainPID", "--value", "abulxt-edge-wisp.service"],
        text=True,
        timeout=5,
    ).strip()
except Exception:
    pid = ""

env = {}
if pid and pid.isdigit() and pid != "0":
    with open(f"/proc/{pid}/environ", "rb") as f:
        for item in f.read().split(b"\0"):
            if b"=" in item:
                k, v = item.split(b"=", 1)
                env[k.decode("utf-8", "ignore")] = v.decode("utf-8", "ignore")

host = env.get("REDIS_HOST", "terp.db")
try:
    port = int(env.get("REDIS_PORT", "6380"))
except ValueError:
    port = 6380
pw = env.get("REDIS_PASSWORD", "")

def resp_cmd(sock, parts):
    buf = ("*" + str(len(parts)) + "\r\n").encode()
    for p in parts:
        b = str(p).encode("utf-8")
        buf += ("$" + str(len(b)) + "\r\n").encode() + b + b"\r\n"
    sock.sendall(buf)

def read_line(f):
    line = f.readline()
    if not line:
        raise EOFError("redis closed")
    return line.rstrip(b"\r\n")

def read_resp(f):
    line = read_line(f)
    prefix = line[:1]
    rest = line[1:]
    if prefix == b"+":
        return rest.decode("utf-8", "replace")
    if prefix == b"-":
        raise RuntimeError("redis error: " + rest.decode("utf-8", "replace"))
    if prefix == b":":
        return int(rest)
    if prefix == b"$":
        n = int(rest)
        if n < 0:
            return None
        data = f.read(n)
        if len(data) < n:
            raise EOFError("redis truncated bulk string")
        f.read(2)
        return data.decode("utf-8", "replace")
    if prefix == b"*":
        n = int(rest)
        if n < 0:
            return None
        return [read_resp(f) for _ in range(n)]
    return line.decode("utf-8", "replace")

sock = None
try:
    sock = socket.create_connection((host, port), timeout=5)
    f = sock.makefile("rb")
    if pw:
        resp_cmd(sock, ["AUTH", pw])
        read_resp(f)
    if op == "hgetall":
        resp_cmd(sock, ["HGETALL", args[0]])
        flat = read_resp(f) or []
        d = {}
        for i in range(0, len(flat) - 1, 2):
            d[flat[i]] = flat[i + 1]
        print(json.dumps({"ok": True, "count": len(d), "entries": d}))
    elif op == "hset":
        resp_cmd(sock, ["HSET", args[0], args[1], args[2]])
        res = read_resp(f)
        print(json.dumps({"ok": True, "updated": res}))
    elif op == "hdel":
        resp_cmd(sock, ["HDEL", args[0], args[1]])
        res = read_resp(f)
        print(json.dumps({"ok": True, "deleted": res}))
    elif op == "smembers":
        resp_cmd(sock, ["SMEMBERS", args[0]])
        res = read_resp(f) or []
        print(json.dumps({"ok": True, "members": res}))
    elif op == "sadd":
        resp_cmd(sock, ["SADD", args[0], args[1]])
        res = read_resp(f)
        print(json.dumps({"ok": True, "added": res}))
    elif op == "srem":
        resp_cmd(sock, ["SREM", args[0], args[1]])
        res = read_resp(f)
        print(json.dumps({"ok": True, "removed": res}))
    elif op == "flush_prefix":
        prefix = args[0]
        cursor = "0"
        deleted = 0
        while True:
            resp_cmd(sock, ["SCAN", cursor, "MATCH", prefix + "*", "COUNT", "200"])
            scan_res = read_resp(f)
            if not scan_res or len(scan_res) < 2:
                break
            cursor = scan_res[0]
            keys = scan_res[1] or []
            if keys:
                resp_cmd(sock, ["DEL"] + keys)
                deleted += int(read_resp(f) or 0)
            if cursor == "0":
                break
        print(json.dumps({"ok": True, "prefix": prefix, "deleted": deleted}))
    else:
        print(json.dumps({"ok": False, "error": "unknown op"}))
except Exception as e:
    print(json.dumps({"ok": False, "error": redact(str(e), pw)}))
finally:
    if sock is not None:
        try:
            sock.close()
        except Exception:
            pass
`;

export function byodList() {
  return sshPython(REMOTE_REDIS_PY, { op: "hgetall", args: ["linkroute:v1"] });
}

export function byodSet(domain, target) {
  return sshPython(REMOTE_REDIS_PY, {
    op: "hset",
    args: ["linkroute:v1", validateDomain(domain), validateTarget(target)],
  });
}

export function byodDelete(domain) {
  return sshPython(REMOTE_REDIS_PY, {
    op: "hdel",
    args: ["linkroute:v1", validateDomain(domain)],
  });
}

export function bansList() {
  return sshPython(REMOTE_REDIS_PY, { op: "smembers", args: ["holt:bans:v1"] });
}

export function banAdd(ip) {
  return sshPython(REMOTE_REDIS_PY, { op: "sadd", args: ["holt:bans:v1", validateIpOrCidr(ip)] });
}

export function banRemove(ip) {
  return sshPython(REMOTE_REDIS_PY, { op: "srem", args: ["holt:bans:v1", validateIpOrCidr(ip)] });
}

export function flushFilterCache() {
  return sshPython(REMOTE_REDIS_PY, { op: "flush_prefix", args: ["holt:fcheck:v1:"] });
}

const REMOTE_ASK_PY = String.raw`
import sys, json, urllib.request, urllib.parse, urllib.error

req_in = json.loads(sys.stdin.read())
domain = req_in["domain"]
url = "http://127.0.0.1:8080/ask?domain=" + urllib.parse.quote(domain, safe="")
try:
    with urllib.request.urlopen(url, timeout=8) as r:
        body = r.read().decode("utf-8", "replace")
        print(json.dumps({"ok": 200 <= r.status < 300, "status": r.status, "domain": domain, "body": body}))
except urllib.error.HTTPError as e:
    body = e.read().decode("utf-8", "replace")
    print(json.dumps({"ok": False, "status": e.code, "domain": domain, "body": body}))
except Exception as e:
    print(json.dumps({"ok": False, "status": 502, "domain": domain, "body": str(e)}))
`;

export function byodAskCheck(domain) {
  return sshPython(REMOTE_ASK_PY, { domain: validateDomain(domain) }, 15000);
}

const REMOTE_EXT_PY = String.raw`
import os, sys, json, subprocess, urllib.request, urllib.error

def redact(text, secret):
    if not secret:
        return text
    return text.replace(secret, "[REDACTED]")

req_in = json.loads(sys.stdin.read())
tok = ""
try:
    pid = subprocess.check_output(
        ["systemctl", "show", "-p", "MainPID", "--value", "abulxt-edge-wisp.service"],
        text=True,
        timeout=5,
    ).strip()
except Exception:
    pid = ""

env = {}
if pid and pid.isdigit() and pid != "0":
    with open(f"/proc/{pid}/environ", "rb") as f:
        for item in f.read().split(b"\0"):
            if b"=" in item:
                k, v = item.split(b"=", 1)
                env[k.decode("utf-8", "ignore")] = v.decode("utf-8", "ignore")

tok = env.get("HOLYWISP_CTRL_TOKEN") or env.get("BYOD_TOKEN") or ""
if not tok:
    print(json.dumps({"ok": False, "status": 500, "error": "control token not found in edge env"}))
    raise SystemExit(0)

path_suffix = req_in["path"]
if not path_suffix.startswith("/") or path_suffix.startswith("//") or ".." in path_suffix:
    print(json.dumps({"ok": False, "status": 400, "error": "invalid extension admin path"}))
    raise SystemExit(0)

url = "http://127.0.0.1:8080" + path_suffix
headers = {
    "Authorization": "Bearer " + tok,
    "X-BYOD-Token": tok,
    "Content-Type": "application/json",
}
data = json.dumps(req_in.get("body", {})).encode("utf-8")
req = urllib.request.Request(url, data=data, headers=headers, method="POST")
try:
    with urllib.request.urlopen(req, timeout=10) as r:
        raw = r.read().decode("utf-8", "replace")
        print(json.dumps({"ok": True, "status": r.status, "data": json.loads(raw) if raw else None}))
except urllib.error.HTTPError as e:
    raw = redact(e.read().decode("utf-8", "replace"), tok)
    print(json.dumps({"ok": False, "status": e.code, "error": raw[:400]}))
except Exception as e:
    print(json.dumps({"ok": False, "status": 502, "error": redact(str(e), tok)}))
`;

export function edgeExtAdmin(pathSuffix, body) {
  if (typeof pathSuffix !== "string" || !pathSuffix.startsWith("/") || pathSuffix.includes("..")) {
    throw new Error(`Invalid extension admin path: ${pathSuffix}`);
  }
  return sshPython(REMOTE_EXT_PY, { path: pathSuffix, body });
}

const REMOTE_LOGS_PY = String.raw`
import sys, json, re, subprocess

req_in = json.loads(sys.stdin.read())
lines = max(1, min(500, int(req_in.get("lines", 60))))
pattern = req_in.get("grep", "holt|fracital_bot")
try:
    rx = re.compile(pattern, re.IGNORECASE) if pattern else None
except re.error as e:
    print(json.dumps({"ok": False, "error": f"invalid regex: {e}"}))
    raise SystemExit(0)

try:
    out = subprocess.check_output(
        ["journalctl", "-u", "abulxt-edge-wisp.service", "-n", str(lines), "--no-pager"],
        text=True,
        stderr=subprocess.STDOUT,
        timeout=12,
    )
    matched = [ln for ln in out.splitlines() if ln and (rx is None or rx.search(ln))]
    print(json.dumps({"ok": True, "lines": matched}))
except Exception as e:
    print(json.dumps({"ok": False, "error": str(e)}))
`;

const MAX_LOGS_GREP_LEN = 256;
const MAX_LOGS_GREP_DEPTH = 8;
const MAX_LOGS_GREP_REPEAT = 100;

export function validateLogsGrep(grep) {
  if (grep === undefined || grep === null) return "holt|fracital_bot";
  if (typeof grep !== "string") {
    throw new Error("holt_logs grep must be a string");
  }
  if (grep === "") return "";
  if (grep.length > MAX_LOGS_GREP_LEN) {
    throw new Error(`Invalid grep pattern: length ${grep.length} exceeds max ${MAX_LOGS_GREP_LEN}`);
  }
  if (/[\x00-\x1f\x7f]/.test(grep)) {
    throw new Error("Invalid grep pattern: control characters are not allowed");
  }

  // Scan the regex to reject nested quantifiers, quantified alternations,
  // backreferences, and excessive repetition bounds before sending to Python re.
  const stack = [{ hasQuantifier: false, hasAlternation: false }];
  let inCharClass = false;
  let lastToken = null; // "atom" | "group" | "quantifier" | null
  let lastClosedGroup = null;

  for (let i = 0; i < grep.length; i++) {
    const ch = grep[i];

    if (ch === "\\") {
      if (i + 1 >= grep.length) {
        throw new Error("Invalid grep pattern: trailing backslash");
      }
      const next = grep[++i];
      if (!inCharClass && next >= "1" && next <= "9") {
        throw new Error("Invalid grep pattern: backreferences are not allowed");
      }
      if (!inCharClass) {
        lastToken = "atom";
        lastClosedGroup = null;
      }
      continue;
    }

    if (inCharClass) {
      if (ch === "]") {
        inCharClass = false;
        lastToken = "atom";
        lastClosedGroup = null;
      }
      continue;
    }

    if (ch === "[") {
      inCharClass = true;
      if (grep[i + 1] === "^") i++;
      if (grep[i + 1] === "]") i++;
      continue;
    }

    if (ch === "(") {
      if (stack.length > MAX_LOGS_GREP_DEPTH) {
        throw new Error(`Invalid grep pattern: group nesting exceeds max depth ${MAX_LOGS_GREP_DEPTH}`);
      }
      stack.push({ hasQuantifier: false, hasAlternation: false });
      if (grep[i + 1] === "?") i++;
      lastToken = null;
      lastClosedGroup = null;
      continue;
    }

    if (ch === ")") {
      if (stack.length <= 1) {
        throw new Error("Invalid grep pattern: unmatched ')'");
      }
      lastClosedGroup = stack.pop();
      if (lastClosedGroup.hasQuantifier) {
        stack[stack.length - 1].hasQuantifier = true;
      }
      lastToken = "group";
      continue;
    }

    if (ch === "|") {
      stack[stack.length - 1].hasAlternation = true;
      lastToken = null;
      lastClosedGroup = null;
      continue;
    }

    const isStarOrPlus = ch === "+" || ch === "*";
    const isBraceQuant = ch === "{";
    if (isStarOrPlus || isBraceQuant) {
      let isRepeating = isStarOrPlus;
      if (isBraceQuant) {
        const closeIdx = grep.indexOf("}", i + 1);
        const body = closeIdx !== -1 ? grep.slice(i + 1, closeIdx) : "";
        const m = /^(\d+)(?:,(\d*))?$/.exec(body);
        if (!m) {
          // Literal '{'
          lastToken = "atom";
          lastClosedGroup = null;
          continue;
        }
        const minRep = Number(m[1]);
        const maxRep = m[2] === undefined ? minRep : m[2] === "" ? Infinity : Number(m[2]);
        if (minRep > MAX_LOGS_GREP_REPEAT || (Number.isFinite(maxRep) && maxRep > MAX_LOGS_GREP_REPEAT)) {
          throw new Error(`Invalid grep pattern: repetition bound exceeds max ${MAX_LOGS_GREP_REPEAT}`);
        }
        isRepeating = maxRep > 1;
        i = closeIdx;
      }

      if (lastToken === "quantifier") {
        throw new Error("Invalid grep pattern: chained quantifiers are not allowed");
      }
      if (isRepeating && lastToken === "group" && lastClosedGroup) {
        if (lastClosedGroup.hasQuantifier) {
          throw new Error("Invalid grep pattern: nested quantifiers are not allowed");
        }
        if (lastClosedGroup.hasAlternation) {
          throw new Error("Invalid grep pattern: quantified alternation groups are not allowed");
        }
      }
      if (isRepeating) {
        stack[stack.length - 1].hasQuantifier = true;
      }
      // Allow optional lazy modifier '?' after a quantifier.
      if (grep[i + 1] === "?") i++;
      lastToken = "quantifier";
      lastClosedGroup = null;
      continue;
    }

    if (ch === "?") {
      if (lastToken === "quantifier") {
        throw new Error("Invalid grep pattern: chained quantifiers are not allowed");
      }
      stack[stack.length - 1].hasQuantifier = true;
      lastToken = "quantifier";
      lastClosedGroup = null;
      continue;
    }

    lastToken = "atom";
    lastClosedGroup = null;
  }

  if (inCharClass) {
    throw new Error("Invalid grep pattern: unclosed character class");
  }
  if (stack.length !== 1) {
    throw new Error("Invalid grep pattern: unclosed group");
  }
  return grep;
}

export function getHoltLogs({ lines = 60, grep = "holt|fracital_bot" } = {}) {
  const safeLines = Math.max(1, Math.min(500, Math.floor(Number(lines) || 60)));
  const safeGrep = validateLogsGrep(grep);
  return sshPython(REMOTE_LOGS_PY, { lines: safeLines, grep: safeGrep }, 18000);
}

export async function getEdgeModuleStatus() {
  const host = getEdgeHost();
  const { stdout } = await execFileAsync(
    "ssh",
    [
      ...getSshArgs(),
      host,
      "systemctl show -p ActiveState -p MainPID abulxt-edge-wisp.service --no-pager && (ls -la /usr/lib/holywisp/apps/*holt* /usr/lib/holywisp/apps/*bot* 2>&1 || true)",
    ],
    { timeout: 10000 },
  );
  return { ok: true, status: stdout.trim() };
}

const DEFAULT_EXT_STAGING_ROOT = path.join(os.homedir(), ".local", "share", "holt", "extensions-staging");
const DEFAULT_EXT_REMOTE_ROOT = "/opt/holt/extensions";

export function validateExtInstallDir(dirPath) {
  if (typeof dirPath !== "string" || !dirPath) {
    throw new Error("holt_ext_install requires an absolute dirPath under /opt/holt/extensions");
  }
  if (/[\x00-\x1f\x7f]/.test(dirPath)) {
    throw new Error("Invalid dirPath: NUL and control characters are not allowed");
  }
  if (!dirPath.startsWith("/")) {
    throw new Error("holt_ext_install requires an absolute dirPath starting with '/' under /opt/holt/extensions");
  }
  if (dirPath.split("/").includes("..")) {
    throw new Error("Invalid dirPath: path traversal ('..') is not allowed");
  }
  const normalized = path.posix.normalize(dirPath).replace(/\/+$/, "");
  if (
    !normalized.startsWith(`${DEFAULT_EXT_REMOTE_ROOT}/`) ||
    normalized.length <= DEFAULT_EXT_REMOTE_ROOT.length + 1 ||
    normalized.split("/").includes("..")
  ) {
    throw new Error(`Invalid dirPath: path must be under ${DEFAULT_EXT_REMOTE_ROOT}`);
  }
  return normalized;
}

export function validateExtFolderName(name) {
  const s = String(name ?? "").trim();
  if (!s || s === "." || s === ".." || s.startsWith(".") || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(s)) {
    throw new Error(`Invalid extension vendor folder name: ${s || "(empty)"}`);
  }
  return s;
}

export function validateRemoteExtRoot(remoteRoot) {
  const s = String(remoteRoot ?? "").trim();
  if (!s || !s.startsWith("/") || s.includes("..") || /[\s\r\n\0'"\\$`;&|<>]/.test(s)) {
    throw new Error(`Invalid remote extension root: ${s || "(empty)"}`);
  }
  const normalized = path.posix.normalize(s).replace(/\/+$/, "");
  if (!normalized || normalized === "/") {
    throw new Error(`Invalid remote extension root: ${s}`);
  }
  return normalized;
}

function shellSingleQuote(s) {
  return `'${String(s).replace(/'/g, `'\\''`)}'`;
}

function resolveStagingRoot(stagingRoot) {
  const raw = stagingRoot ?? process.env.HOLT_EXT_STAGING_DIR ?? DEFAULT_EXT_STAGING_ROOT;
  const resolved = path.resolve(String(raw));
  let stat;
  try {
    stat = fs.statSync(resolved);
  } catch {
    throw new Error(`Extension staging directory does not exist: ${resolved}`);
  }
  if (!stat.isDirectory()) {
    throw new Error(`Extension staging path is not a directory: ${resolved}`);
  }
  return resolved;
}

function resolveSyncTargets(stagingRoot, vendor) {
  if (vendor !== undefined && vendor !== null && String(vendor).trim() !== "" && String(vendor).trim() !== "all") {
    const folder = validateExtFolderName(vendor);
    const full = path.join(stagingRoot, folder);
    let st;
    try {
      st = fs.lstatSync(full);
    } catch {
      throw new Error(`Extension bundle not found in staging: ${folder}`);
    }
    if (!st.isDirectory()) {
      throw new Error(`Staging entry is not a directory: ${folder}`);
    }
    return [folder];
  }

  const entries = fs.readdirSync(stagingRoot, { withFileTypes: true });
  const folders = [];
  for (const ent of entries) {
    if (ent.name.startsWith(".")) continue;
    if (!ent.isDirectory()) continue;
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(ent.name)) continue;
    folders.push(ent.name);
  }
  folders.sort();
  return folders;
}

/**
 * Parse `rsync --itemize-changes --stats` output for copied/deleted paths and
 * transferred byte counts.
 */
export function parseRsyncOutput(stdout) {
  const copied = [];
  const deleted = [];
  let bytesTransferred = 0;
  let totalFileSize = 0;

  for (const rawLine of String(stdout || "").split(/\r?\n/)) {
    const line = rawLine.trimEnd();
    if (!line) continue;

    if (line.startsWith("*deleting   ")) {
      deleted.push(line.slice("*deleting   ".length).trim());
      continue;
    }

    const xferMatch = line.match(/^Total transferred file size:\s*([\d,]+)\s+bytes/i);
    if (xferMatch) {
      bytesTransferred = Number(xferMatch[1].replace(/,/g, "")) || 0;
      continue;
    }
    const totalMatch = line.match(/^Total file size:\s*([\d,]+)\s+bytes/i);
    if (totalMatch) {
      totalFileSize = Number(totalMatch[1].replace(/,/g, "")) || 0;
      continue;
    }

    // rsync --itemize-changes emits an 11-char code followed by a space and path.
    // '>' or '<' at index 0 with 'f' at index 1 indicates a transferred regular file.
    const itemMatch = line.match(/^([<>ch.*][fdLDS][.+a-zA-Z?]{9})\s+(.+)$/);
    if (itemMatch) {
      const flags = itemMatch[1];
      const relPath = itemMatch[2];
      if ((flags[0] === ">" || flags[0] === "<") && flags[1] === "f") {
        copied.push(relPath);
      }
    }
  }

  return { copied, deleted, bytesTransferred, totalFileSize };
}

function buildRsyncSshCommand() {
  const parts = ["ssh", ...getSshArgs()];
  return parts.map(shellSingleQuote).join(" ");
}

function runCommandWithLimits(cmd, args, timeoutMs) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"] });
    const out = [];
    const err = [];
    let outTotal = 0;
    let errTotal = 0;
    let settled = false;

    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(value);
    };

    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      finish(reject, new Error(`${cmd} timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    child.stdout.on("data", (d) => {
      outTotal += d.length;
      if (outTotal > MAX_STDOUT_BYTES) {
        child.kill("SIGKILL");
        finish(reject, new Error(`${cmd} stdout exceeded ${MAX_STDOUT_BYTES} bytes`));
        return;
      }
      out.push(d);
    });
    child.stderr.on("data", (d) => {
      errTotal += d.length;
      if (errTotal <= MAX_STDERR_BYTES) err.push(d);
    });
    child.on("error", (e) => finish(reject, e));
    child.on("close", (code) => {
      const stdout = Buffer.concat(out).toString("utf8");
      const stderr = Buffer.concat(err).toString("utf8").trim();
      if (code !== 0) {
        finish(reject, new Error(stderr || `${cmd} exited ${code}`));
      } else {
        finish(resolve, { stdout, stderr });
      }
    });
  });
}

/**
 * Sync staged Chrome extension bundles from local staging to edge
 * (/opt/holt/extensions/<folder>/) via rsync over SSH.
 *
 * Options:
 * - vendor: single folder name or "all" / omitted for all staged folders
 * - prune: delete extraneous files inside synced destination folder(s) on edge (default false)
 * - dryRun: pass --dry-run to rsync (default false)
 * - timeoutMs: per-vendor rsync timeout in ms (default 120000, max 600000)
 * - stagingRoot / remoteRoot / localTransport: overrides for testing or custom paths
 */
export async function syncExtensions({
  vendor = "all",
  prune = false,
  dryRun = false,
  timeoutMs = 120000,
  stagingRoot = undefined,
  remoteRoot = undefined,
  localTransport = false,
} = {}) {
  const safeTimeout = Math.max(5000, Math.min(600000, Math.floor(Number(timeoutMs) || 120000)));
  const resolvedStaging = resolveStagingRoot(stagingRoot);
  const resolvedRemoteRoot = validateRemoteExtRoot(
    remoteRoot ?? process.env.HOLT_EXT_REMOTE_DIR ?? DEFAULT_EXT_REMOTE_ROOT,
  );
  const folders = resolveSyncTargets(resolvedStaging, vendor);
  const useLocal = Boolean(localTransport) || process.env.HOLT_EXT_SYNC_LOCAL === "1";
  const host = useLocal ? null : getEdgeHost();

  const results = [];
  let totalBytesTransferred = 0;
  let totalCopiedFiles = 0;
  let totalDeletedFiles = 0;
  let allOk = true;

  for (const folder of folders) {
    const srcDir = `${path.join(resolvedStaging, folder)}/`;
    const destDir = `${resolvedRemoteRoot}/${folder}/`;
    const rsyncArgs = [
      "-rt",
      "--itemize-changes",
      "--stats",
      "--no-owner",
      "--no-group",
      "--chmod=Du=rwx,Dg=rx,Do=rx,Fu=rw,Fg=r,Fo=r",
    ];
    if (prune) rsyncArgs.push("--delete");
    if (dryRun) rsyncArgs.push("--dry-run");

    if (useLocal) {
      if (!dryRun) {
        fs.mkdirSync(destDir, { recursive: true, mode: 0o755 });
      }
      rsyncArgs.push("--", srcDir, destDir);
    } else {
      const mkdirCmd = `mkdir -p -- ${shellSingleQuote(destDir)}`;
      rsyncArgs.push(
        "-e",
        buildRsyncSshCommand(),
        `--rsync-path=${mkdirCmd} && rsync`,
        "--",
        srcDir,
        `${host}:${destDir}`,
      );
    }

    try {
      const { stdout } = await runCommandWithLimits("rsync", rsyncArgs, safeTimeout);
      const parsed = parseRsyncOutput(stdout);
      totalBytesTransferred += parsed.bytesTransferred;
      totalCopiedFiles += parsed.copied.length;
      totalDeletedFiles += parsed.deleted.length;
      results.push({
        vendor: folder,
        ok: true,
        destination: useLocal ? destDir : `${host}:${destDir}`,
        copiedCount: parsed.copied.length,
        copied: parsed.copied,
        deletedCount: parsed.deleted.length,
        deleted: parsed.deleted,
        bytesTransferred: parsed.bytesTransferred,
        totalFileSize: parsed.totalFileSize,
      });
    } catch (err) {
      allOk = false;
      results.push({
        vendor: folder,
        ok: false,
        destination: useLocal ? destDir : `${host}:${destDir}`,
        error: err?.message || String(err),
        copiedCount: 0,
        copied: [],
        deletedCount: 0,
        deleted: [],
        bytesTransferred: 0,
        totalFileSize: 0,
      });
    }
  }

  return {
    ok: allOk,
    stagingRoot: resolvedStaging,
    remoteRoot: resolvedRemoteRoot,
    host: useLocal ? "local" : host,
    prune: Boolean(prune),
    dryRun: Boolean(dryRun),
    vendorCount: results.length,
    totalCopiedFiles,
    totalDeletedFiles,
    totalBytesTransferred,
    vendors: results,
  };
}
