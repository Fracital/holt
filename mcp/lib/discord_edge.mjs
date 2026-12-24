/**
 * discord_edge.mjs - Discord API v10 admin helper executed over SSH on edge.
 *
 * Reads the running abulxt-edge-wisp.service bot token from /proc/$PID/environ
 * strictly inside the remote Python process so bot tokens never leave edge,
 * never enter command lines, and never appear in MCP responses or logs.
 */
import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const MAX_STDOUT_BYTES = 8 * 1024 * 1024;
const MAX_STDERR_BYTES = 64 * 1024;
const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);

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

function runSshWithStdin(cmdArgs, inputStr, timeoutMs = 25000) {
  const host = getEdgeHost();
  return new Promise((resolve, reject) => {
    const child = spawn("ssh", [...getSshArgs(), host, ...cmdArgs], {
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
      finish(reject, new Error(`ssh timed out after ${timeoutMs}ms`));
    }, timeoutMs);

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
      } else {
        finish(resolve, Buffer.concat(out).toString("utf8"));
      }
    });
    child.stdin.end(inputStr);
  });
}

function validateDiscordPath(p) {
  if (typeof p !== "string" || !p.trim()) {
    throw new Error("Discord API path must be a non-empty string");
  }
  const normalized = p.startsWith("/") ? p : `/${p}`;
  if (normalized.startsWith("//") || normalized.includes("..") || /[\r\n\0\s]/.test(normalized)) {
    throw new Error(`Invalid Discord API path: ${p}`);
  }
  return normalized;
}

const REMOTE_DISCORD_PY = String.raw`
import os, sys, json, subprocess, urllib.request, urllib.error

def redact(text, secret):
    if not secret:
        return text
    return text.replace(secret, "[REDACTED]")

req_in = json.loads(sys.stdin.read())
method = req_in.get("method", "GET")
path = req_in.get("path", "")
body = req_in.get("body", None)
if not path.startswith("/") or path.startswith("//") or ".." in path:
    print(json.dumps({"ok": False, "status": 400, "error": "invalid discord path"}))
    raise SystemExit(0)

try:
    pid = subprocess.check_output(
        ["systemctl", "show", "-p", "MainPID", "--value", "abulxt-edge-wisp.service"],
        text=True,
        timeout=5,
    ).strip()
except Exception as e:
    print(json.dumps({"ok": False, "status": 503, "error": f"failed to query edge service PID: {e}"}))
    raise SystemExit(0)

if not pid or not pid.isdigit() or pid == "0":
    print(json.dumps({"ok": False, "status": 503, "error": "abulxt-edge-wisp.service not running"}))
    raise SystemExit(0)

env = {}
with open(f"/proc/{pid}/environ", "rb") as f:
    for item in f.read().split(b"\0"):
        if b"=" in item:
            k, v = item.split(b"=", 1)
            env[k.decode("utf-8", "ignore")] = v.decode("utf-8", "ignore")

tok = env.get("COMMUNITY_DISCORD_BOT_TOKEN") or env.get("DISCORD_BOT_TOKEN") or ""
if not tok:
    print(json.dumps({"ok": False, "status": 500, "error": "Discord bot token not present in edge service env"}))
    raise SystemExit(0)

url = "https://discord.com/api/v10" + path
headers = {
    "Authorization": "Bot " + tok,
    "User-Agent": "holt-mcp/1.0",
    "Accept": "application/json",
}
data = None
if body is not None:
    headers["Content-Type"] = "application/json"
    data = json.dumps(body).encode("utf-8")

req = urllib.request.Request(url, data=data, headers=headers, method=method)
try:
    with urllib.request.urlopen(req, timeout=15) as r:
        raw = r.read().decode("utf-8", "replace")
        parsed = json.loads(raw) if raw else None
        print(json.dumps({"ok": True, "status": r.status, "data": parsed}))
except urllib.error.HTTPError as e:
    raw = redact(e.read().decode("utf-8", "replace"), tok)
    try:
        parsed = json.loads(raw) if raw else None
    except Exception:
        parsed = {"raw": raw[:400]}
    print(json.dumps({"ok": False, "status": e.code, "error": parsed}))
except Exception as e:
    print(json.dumps({"ok": False, "status": 502, "error": redact(str(e), tok)}))
`;

export async function discordEdgeRequest(method, apiPath, body = null) {
  const upperMethod = String(method || "GET").toUpperCase();
  if (!ALLOWED_METHODS.has(upperMethod)) {
    throw new Error(`Unsupported HTTP method: ${upperMethod}`);
  }
  const safePath = validateDiscordPath(apiPath);
  const payloadB64 = Buffer.from(
    JSON.stringify({ method: upperMethod, path: safePath, body }),
    "utf8",
  ).toString("base64");
  const wrapped = `import base64, io, sys\nsys.stdin = io.StringIO(base64.b64decode("${payloadB64}").decode("utf-8"))\n${REMOTE_DISCORD_PY}`;
  const stdout = await runSshWithStdin(["python3", "-"], wrapped, 25000);
  const text = stdout.trim();
  if (!text) {
    return { ok: false, status: 502, error: "empty response from edge discord bridge" };
  }
  return JSON.parse(text);
}

export function sanitizeSnowflake(id, label = "id") {
  if (typeof id === "number" && !Number.isSafeInteger(id)) {
    throw new Error(`Invalid Discord ${label}: unsafe JS number (pass as string)`);
  }
  const s = String(id ?? "").trim();
  if (!/^\d{15,22}$/.test(s)) {
    throw new Error(`Invalid Discord ${label}: expected 15-22 digit snowflake`);
  }
  return s;
}

export async function getDiscordApp() {
  return discordEdgeRequest("GET", "/applications/@me");
}

export async function listGlobalCommands() {
  const app = await getDiscordApp();
  if (!app.ok || !app.data?.id) return app;
  const cmds = await discordEdgeRequest("GET", `/applications/${app.data.id}/commands`);
  return { ...cmds, appId: app.data.id };
}

export async function triggerCommandResync() {
  const host = getEdgeHost();
  await execFileAsync(
    "ssh",
    [
      ...getSshArgs(),
      host,
      "rm -f /tmp/fracital-bot-commands.sha256 && if [ -x /usr/local/sbin/holywisp-zero-downtime-swap ]; then /usr/local/sbin/holywisp-zero-downtime-swap; else systemctl restart abulxt-edge-wisp.service; fi",
    ],
    { timeout: 120000 },
  );
  return { ok: true, action: "cleared_command_hash_and_swapped_edge" };
}
