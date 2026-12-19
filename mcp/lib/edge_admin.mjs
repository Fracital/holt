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

function validateTarget(target) {
  const s = String(target ?? "").trim();
  if (!s || /[\r\n\0]/.test(s)) {
    throw new Error("Target must be a non-empty string without control characters");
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

export function getHoltLogs({ lines = 60, grep = "holt|fracital_bot" } = {}) {
  const safeLines = Math.max(1, Math.min(500, Math.floor(Number(lines) || 60)));
  const safeGrep = typeof grep === "string" ? grep : "holt|fracital_bot";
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
