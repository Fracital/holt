#!/usr/bin/env node
/**
 * holt CLI: check URLs against Holt's public 44-vendor filter REST API,
 * inspect health/extensions, generate shell completions, self-update,
 * or launch the holt-mcp stdio server.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  announceGiveaway,
  createGiveaway,
  drawGiveaway,
  listGiveaways,
} from "./lib/giveaway_api.mjs";
import {
  bulkCheckFilter,
  checkFilter,
  getHealth,
  listExtensions,
  listVendors,
} from "./lib/holt_api.mjs";

const VERSION = "1.0.0";
const REPO_SLUG = process.env.HOLT_REPO_SLUG || "Fracital/holt";
const BRANCH = process.env.HOLT_BRANCH || "main";
const RAW_BASE = (process.env.HOLT_GITHUB_RAW || "https://raw.githubusercontent.com").replace(/\/$/, "");
const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));

const VENDORS = [
  "all",
  "goguardian",
  "lightspeed",
  "securly",
  "contentkeeper",
  "linewize",
  "cisco",
  "iboss",
  "fortiguard",
  "lanschool",
  "palo",
  "blocksi",
  "blocksiai",
  "aristotlek12",
  "senso",
  "gaggle",
  "dnsfilter",
  "symantec",
  "smoothwall",
  "sophos",
  "deledao",
  "drewcotech-horizon",
  "zscaler",
  "cloudflare",
  "cleanbrowsing",
  "adguard",
  "quad9",
  "controld",
  "ultradns",
  "hapara",
  "prisma",
  "dyknow",
  "classlink",
  "gopherbuddy",
  "impero",
  "imtlazarus",
  "interclass",
  "loilo",
  "mobileguardian",
  "netsupport",
  "cira",
  "yandex",
  "safesurfer",
  "dnsforfamily",
  "barracuda",
];

function useColor(flags) {
  if (flags.noColor) return false;
  if (flags.color) return true;
  return Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
}

function paint(enabled, code, s) {
  return enabled ? `\x1b[${code}m${s}\x1b[0m` : s;
}

function parseArgs(argv) {
  const flags = {
    vendor: "all",
    nocache: false,
    showms: true,
    expanded: false,
    format: "json",
    page: 1,
    pageSize: 1,
    json: false,
    color: false,
    noColor: false,
    help: false,
    version: false,
    id: undefined,
    title: undefined,
    description: undefined,
    rewardType: undefined,
    rewardAmount: undefined,
    rewardItemId: undefined,
    rewardItemName: undefined,
    requireDiscordGuild: false,
    endsAt: undefined,
    channelId: undefined,
    note: undefined,
  };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--") {
      rest.push(...argv.slice(i + 1));
      break;
    }
    if (a === "--help" || a === "-h") flags.help = true;
    else if (a === "--version" || a === "-V") flags.version = true;
    else if (a === "--vendor" || a === "-v") flags.vendor = argv[++i] || "all";
    else if (a.startsWith("--vendor=")) flags.vendor = a.slice("--vendor=".length) || "all";
    else if (a === "--nocache") flags.nocache = true;
    else if (a === "--no-ms") flags.showms = false;
    else if (a === "--showms") flags.showms = true;
    else if (a === "--expanded") flags.expanded = true;
    else if (a === "--format") flags.format = argv[++i] || "json";
    else if (a.startsWith("--format=")) flags.format = a.slice("--format=".length) || "json";
    else if (a === "--page") flags.page = Math.max(1, Math.floor(Number(argv[++i]) || 1));
    else if (a.startsWith("--page=")) flags.page = Math.max(1, Math.floor(Number(a.slice("--page=".length)) || 1));
    else if (a === "--page-size") flags.pageSize = Math.max(1, Math.floor(Number(argv[++i]) || 1));
    else if (a.startsWith("--page-size=")) flags.pageSize = Math.max(1, Math.floor(Number(a.slice("--page-size=".length)) || 1));
    else if (a === "--id") flags.id = argv[++i];
    else if (a.startsWith("--id=")) flags.id = a.slice("--id=".length);
    else if (a === "--title") flags.title = argv[++i];
    else if (a.startsWith("--title=")) flags.title = a.slice("--title=".length);
    else if (a === "--description") flags.description = argv[++i];
    else if (a.startsWith("--description=")) flags.description = a.slice("--description=".length);
    else if (a === "--reward-type") flags.rewardType = argv[++i];
    else if (a.startsWith("--reward-type=")) flags.rewardType = a.slice("--reward-type=".length);
    else if (a === "--reward-amount") flags.rewardAmount = argv[++i];
    else if (a.startsWith("--reward-amount=")) flags.rewardAmount = a.slice("--reward-amount=".length);
    else if (a === "--reward-item-id") flags.rewardItemId = argv[++i];
    else if (a.startsWith("--reward-item-id=")) flags.rewardItemId = a.slice("--reward-item-id=".length);
    else if (a === "--reward-item-name") flags.rewardItemName = argv[++i];
    else if (a.startsWith("--reward-item-name=")) flags.rewardItemName = a.slice("--reward-item-name=".length);
    else if (a === "--require-discord-guild") flags.requireDiscordGuild = true;
    else if (a === "--ends-at") flags.endsAt = argv[++i];
    else if (a.startsWith("--ends-at=")) flags.endsAt = a.slice("--ends-at=".length);
    else if (a === "--channel" || a === "--channel-id") flags.channelId = argv[++i];
    else if (a.startsWith("--channel=")) flags.channelId = a.slice("--channel=".length);
    else if (a.startsWith("--channel-id=")) flags.channelId = a.slice("--channel-id=".length);
    else if (a === "--note") flags.note = argv[++i];
    else if (a.startsWith("--note=")) flags.note = a.slice("--note=".length);
    else if (a === "--json") flags.json = true;
    else if (a === "--color") flags.color = true;
    else if (a === "--no-color") flags.noColor = true;
    else rest.push(a);
  }
  return { flags, rest };
}

function printReport(data, flags) {
  if (flags.json || flags.format === "discord") {
    console.log(JSON.stringify(data, null, 2));
    return;
  }
  const c = useColor(flags);
  const allResults = Array.isArray(data.results) ? data.results : [];
  const rows = allResults.filter((r) => {
    if (flags.expanded || allResults.length === 1) return true;
    return !(r.verdict === "unknown" && r.category === "Unconfigured");
  });
  const clsColor =
    data.classification === "blocked"
      ? "31"
      : data.classification === "yellow" || data.classification === "avoid_newreg"
        ? "33"
        : "32";
  console.log(
    `${paint(c, "1", data.host || data.canonicalUrl)}  ` +
      `${paint(c, clsColor, (data.classification || "unknown").toUpperCase())}  ` +
      `(${data.blocked}/${data.total} blocked${data.cached ? ", cached" : ""})`,
  );
  for (const r of rows) {
    const icon =
      r.verdict === "allow"
        ? paint(c, "32", "ALLOW")
        : r.verdict === "block"
          ? paint(c, "31", "BLOCK")
          : r.verdict === "warn"
            ? paint(c, "33", "WARN ")
            : r.verdict === "error"
              ? paint(c, "33", "ERR  ")
              : paint(c, "90", "UNKN ");
    const name = String(r.displayName || r.vendor).padEnd(20);
    const ms = r.elapsedMs !== undefined ? paint(c, "90", ` (${r.elapsedMs}ms)`) : "";
    console.log(`  ${name} ${icon}  ${r.category || ""}${ms}`);
  }
}

function bashCompletion() {
  return `# bash completion for holt
_holt_completions() {
  local cur prev words cword
  if declare -F _init_completion >/dev/null 2>&1; then
    _init_completion || return
  else
    cur="\${COMP_WORDS[COMP_CWORD]}"
    prev="\${COMP_WORDS[COMP_CWORD-1]}"
  fi
  local cmds="check bulkcheck vendors extensions health giveaway mcp completion update --version --help"
  local vendors="${VENDORS.join(" ")}"
  if [[ \${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "\${cmds}" -- "\${cur}") )
    return 0
  fi
  if [[ "\${prev}" == "--vendor" || "\${prev}" == "-v" ]]; then
    COMPREPLY=( $(compgen -W "\${vendors}" -- "\${cur}") )
    return 0
  fi
  case "\${COMP_WORDS[1]}" in
    check)
      COMPREPLY=( $(compgen -W "--vendor --nocache --showms --no-ms --expanded --format --json --color --no-color" -- "\${cur}") )
      ;;
    bulkcheck)
      COMPREPLY=( $(compgen -W "--page --page-size --nocache --showms --no-ms --expanded --format --json --color --no-color" -- "\${cur}") )
      ;;
    completion)
      COMPREPLY=( $(compgen -W "bash zsh powershell install" -- "\${cur}") )
      ;;
    giveaway)
      COMPREPLY=( $(compgen -W "list create draw announce" -- "\${cur}") )
      ;;
  esac
}
complete -F _holt_completions holt
`;
}

function zshCompletion() {
  return `#compdef holt
_holt() {
  local -a cmds
  cmds=(
    'check:Check a URL against web filters'
    'bulkcheck:Check multiple URLs with pagination'
    'vendors:List all 44 supported vendors'
    'extensions:List loaded backend Chrome extensions'
    'health:Check Holt API health'
    'giveaway:Manage roblox.in.net giveaways'
    'mcp:Run holt-mcp stdio server'
    'completion:Generate or install shell completions'
    'update:Update holt CLI and MCP from GitHub'
  )
  _describe 'command' cmds
}
_holt "$@"
`;
}

function psCompletion() {
  return `Register-ArgumentCompleter -Native -CommandName holt -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  $cmds = @('check','bulkcheck','vendors','extensions','health','giveaway','mcp','completion','update','--version','--help')
  $cmds | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
  }
}
`;
}

function installCompletions() {
  if (process.platform === "win32") {
    console.log("Run: holt completion powershell | Out-String | Invoke-Expression");
    return;
  }
  const bashDir = path.join(os.homedir(), ".local", "share", "bash-completion", "completions");
  fs.mkdirSync(bashDir, { recursive: true });
  const bashPath = path.join(bashDir, "holt");
  fs.writeFileSync(bashPath, bashCompletion(), "utf8");
  console.log(`Installed bash completion to ${bashPath}`);
}

function printHelp() {
  console.log(`holt v${VERSION} - Filter check CLI and MCP launcher

Usage:
  holt check <url> [--vendor <slug|all>] [--nocache] [--expanded] [--no-ms] [--format json|discord] [--json]
  holt bulkcheck <urls> [--page N] [--page-size N] [--nocache] [--expanded] [--format json|discord] [--json]
  holt vendors [--json]
  holt extensions [--json]
  holt health [--json]
  holt giveaway list [--id <id>] [--json]
  holt giveaway create --title <text> --reward-type <robux|tix|item> [--description <text>] [--reward-amount N] [--reward-item-id <id>] [--reward-item-name <name>] [--require-discord-guild] [--ends-at <iso>] [--json]
  holt giveaway draw <id> [--json]
  holt giveaway announce <id> --channel <channelId> [--title <text>] [--reward-type <robux|tix|item>] [--reward-amount N] [--reward-item-name <name>] [--ends-at <iso>] [--note <text>] [--json]
  holt mcp
  holt completion <bash|zsh|powershell|install>
  holt update
  holt --version | --help

Environment:
  HOLT_API_URL                  Override filter API base URL (default: https://fracit.al)
  HOLT_API_BASE                 Override giveaway API base URL (default: https://fracit.al)
  HOLT_ROBLOX_GIVEAWAY_SECRET   Admin secret for giveaway write routes
  HOLT_BYOD_TOKEN               Fallback admin secret for giveaway write routes
`);
}

async function main() {
  const { flags, rest } = parseArgs(process.argv.slice(2));
  const cmd = rest[0];

  if (flags.version) {
    console.log(`holt ${VERSION}`);
    return;
  }
  if (flags.help || !cmd || cmd === "help") {
    printHelp();
    return;
  }
  if (cmd === "health") {
    const res = await getHealth();
    console.log(flags.json ? JSON.stringify(res.data, null, 2) : `${res.status} ${JSON.stringify(res.data)}`);
    process.exit(res.ok ? 0 : 1);
  }
  if (cmd === "vendors") {
    const res = await listVendors();
    if (!res.ok) {
      console.error(JSON.stringify(res.data));
      process.exit(1);
    }
    if (flags.json) {
      console.log(JSON.stringify(res.data, null, 2));
    } else {
      for (const v of res.data?.vendors || []) {
        console.log(`${String(v.slug).padEnd(20)} ${v.displayName} (weight ${v.roleWeight})`);
      }
    }
    return;
  }
  if (cmd === "extensions") {
    const res = await listExtensions();
    if (!res.ok) {
      console.error(JSON.stringify(res.data));
      process.exit(1);
    }
    console.log(JSON.stringify(res.data, null, 2));
    return;
  }
  if (cmd === "giveaway") {
    const action = rest[1];
    let res;
    if (action === "list") {
      res = await listGiveaways({ id: flags.id ?? rest[2] });
    } else if (action === "create") {
      if (!flags.title || !flags.rewardType) {
        console.error("Usage: holt giveaway create --title <text> --reward-type <robux|tix|item> [--description <text>] [--reward-amount N] [--reward-item-id <id>] [--reward-item-name <name>] [--require-discord-guild] [--ends-at <iso>]");
        process.exit(2);
      }
      res = await createGiveaway({
        title: flags.title,
        description: flags.description,
        rewardType: flags.rewardType,
        rewardAmount: flags.rewardAmount,
        rewardItemId: flags.rewardItemId,
        rewardItemName: flags.rewardItemName,
        requireDiscordGuild: flags.requireDiscordGuild,
        endsAt: flags.endsAt,
      });
    } else if (action === "draw") {
      const id = flags.id ?? rest[2];
      if (!id) {
        console.error("Usage: holt giveaway draw <id>");
        process.exit(2);
      }
      res = await drawGiveaway({ id });
    } else if (action === "announce") {
      const id = flags.id ?? rest[2];
      if (!id || !flags.channelId) {
        console.error("Usage: holt giveaway announce <id> --channel <channelId> [--title <text>] [--reward-type <robux|tix|item>] [--reward-amount N] [--reward-item-name <name>] [--ends-at <iso>] [--note <text>]");
        process.exit(2);
      }
      res = await announceGiveaway({
        id,
        channelId: flags.channelId,
        title: flags.title,
        rewardType: flags.rewardType,
        rewardAmount: flags.rewardAmount,
        rewardItemName: flags.rewardItemName,
        endsAt: flags.endsAt,
        note: flags.note,
      });
    } else {
      console.error("Usage: holt giveaway <list|create|draw|announce> [options]");
      process.exit(2);
    }
    if (!res.ok) {
      console.error(JSON.stringify(res.data));
      process.exit(1);
    }
    console.log(JSON.stringify(res.data, null, 2));
    return;
  }
  if (cmd === "check") {
    const url = rest[1];
    if (!url) {
      console.error("Usage: holt check <url> [--vendor <slug|all>]");
      process.exit(2);
    }
    const res = await checkFilter({
      url,
      vendor: flags.vendor,
      nocache: flags.nocache,
      showms: flags.showms,
      expanded: flags.expanded,
      format: flags.format,
    });
    if (!res.ok) {
      console.error(JSON.stringify(res.data));
      process.exit(1);
    }
    printReport(res.data, flags);
    return;
  }
  if (cmd === "bulkcheck") {
    const urls = rest[1];
    if (!urls) {
      console.error("Usage: holt bulkcheck <url1,url2,...> [--page N] [--page-size N]");
      process.exit(2);
    }
    const res = await bulkCheckFilter({
      urls,
      page: flags.page,
      pageSize: flags.pageSize,
      nocache: flags.nocache,
      showms: flags.showms,
      expanded: flags.expanded,
      format: flags.format,
    });
    if (!res.ok) {
      console.error(JSON.stringify(res.data));
      process.exit(1);
    }
    if (flags.json || flags.format === "discord") {
      console.log(JSON.stringify(res.data, null, 2));
    } else {
      console.log(`Page ${res.data.page}/${res.data.totalPages} (${res.data.totalUrls} URLs)`);
      for (const item of res.data.items || []) {
        printReport(item, flags);
      }
    }
    return;
  }
  if (cmd === "mcp") {
    const server = path.join(SCRIPT_DIR, "server.mjs");
    const child = spawn(process.execPath, [server], { stdio: "inherit" });
    const forward = (sig) => {
      try { child.kill(sig); } catch {}
    };
    process.on("SIGINT", () => forward("SIGINT"));
    process.on("SIGTERM", () => forward("SIGTERM"));
    child.on("error", (err) => {
      console.error(err?.message || String(err));
      process.exit(1);
    });
    child.on("exit", (code, signal) => process.exit(code ?? (signal ? 1 : 0)));
    return;
  }
  if (cmd === "completion") {
    const shell = rest[1] || "bash";
    if (shell === "bash") process.stdout.write(bashCompletion());
    else if (shell === "zsh") process.stdout.write(zshCompletion());
    else if (shell === "powershell" || shell === "pwsh") process.stdout.write(psCompletion());
    else if (shell === "install") installCompletions();
    else {
      console.error("Usage: holt completion <bash|zsh|powershell|install>");
      process.exit(2);
    }
    return;
  }
  if (cmd === "update") {
    const installUrl = `${RAW_BASE}/${REPO_SLUG}/${BRANCH}/install.mjs`;
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 30000);
    let res;
    try {
      res = await fetch(installUrl, { signal: ac.signal });
    } finally {
      clearTimeout(timer);
    }
    if (!res.ok) {
      console.error(`Failed to fetch ${installUrl} (HTTP ${res.status})`);
      process.exit(1);
    }
    const tmp = path.join(os.tmpdir(), `holt-update-${process.pid}-${Date.now()}.mjs`);
    fs.writeFileSync(tmp, await res.text(), "utf8");
    const cleanup = () => {
      try { fs.unlinkSync(tmp); } catch {}
    };
    const child = spawn(process.execPath, [tmp], { stdio: "inherit" });
    child.on("error", (err) => {
      cleanup();
      console.error(err?.message || String(err));
      process.exit(1);
    });
    child.on("exit", (code, signal) => {
      cleanup();
      process.exit(code ?? (signal ? 1 : 0));
    });
    return;
  }

  console.error(`Unknown command: ${cmd}. Run 'holt --help' for usage.`);
  process.exit(2);
}

main().catch((err) => {
  console.error(err?.message || String(err));
  process.exit(1);
});
