#!/usr/bin/env node
/**
 * holt-mcp: JSON-RPC 2.0 stdio MCP server for Holt filter checks, extension
 * runtime management, BYOD/ban/cache/log edge administration, and full Discord
 * platform control (reading the bot token strictly inside edge's process env).
 */
import readline from "node:readline";
import {
  discordEdgeRequest,
  getDiscordApp,
  listGlobalCommands,
  sanitizeSnowflake,
  triggerCommandResync,
} from "./lib/discord_edge.mjs";
import {
  banAdd,
  banRemove,
  bansList,
  byodAskCheck,
  byodDelete,
  byodList,
  byodSet,
  edgeExtAdmin,
  flushFilterCache,
  getEdgeModuleStatus,
  getHoltLogs,
  syncExtensions,
  validateExtInstallDir,
} from "./lib/edge_admin.mjs";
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

const SERVER_INFO = {
  name: "holt-mcp",
  version: "1.0.0",
};
const PROTOCOL_VERSION = "2024-11-05";

const TOOLS = [
  // ---- Holt health & filter REST API ----
  {
    name: "holt_health",
    description: "Check Holt HTTP health (https://fracit.al/_holt/health) and edge .so module status.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "holt_filter_vendors",
    description: "List all 44 supported web filter vendors and role weights.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "holt_filter_check",
    description: "Check a URL against one or all 44 web filter vendors via Holt's public REST API.",
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: {
        url: { type: "string", description: "URL or domain to check." },
        vendor: { type: "string", description: "Vendor slug or 'all' (default 'all')." },
        nocache: { type: "boolean", description: "Bypass L1 and Redis caches." },
        showms: { type: "boolean", description: "Include probe latency in ms (default true)." },
        expanded: { type: "boolean", description: "Include source and roleWeight metadata." },
        format: { type: "string", enum: ["json", "discord"], description: "Response format." },
      },
    },
  },
  {
    name: "holt_filter_bulkcheck",
    description: "Check multiple comma or newline separated URLs with pagination.",
    inputSchema: {
      type: "object",
      required: ["urls"],
      properties: {
        urls: { type: "string", description: "Comma or newline separated URLs." },
        page: { type: "integer", description: "1-based page number (default 1)." },
        pageSize: { type: "integer", description: "Items per page (default 1)." },
        nocache: { type: "boolean" },
        showms: { type: "boolean" },
        expanded: { type: "boolean" },
        format: { type: "string", enum: ["json", "discord"] },
        messageId: { type: "string" },
      },
    },
  },
  // ---- Extension runtime ----
  {
    name: "holt_ext_list",
    description: "List Chrome extensions loaded in the holyWisp backend extension runtime.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "holt_ext_install",
    description: "Install an unpacked Chrome extension directory on edge (uses edge control token).",
    inputSchema: {
      type: "object",
      required: ["dirPath"],
      properties: {
        dirPath: { type: "string", description: "Absolute directory path under /opt/holt/extensions on edge." },
        id: { type: "string", description: "Optional 32-char Chrome extension ID override." },
      },
    },
  },
  {
    name: "holt_ext_uninstall",
    description: "Uninstall a Chrome extension by 32-char ID on edge.",
    inputSchema: {
      type: "object",
      required: ["id"],
      properties: {
        id: { type: "string", description: "32-char Chrome extension ID." },
      },
    },
  },
  {
    name: "holt_ext_policy",
    description: "Seed chrome.storage.managed policy JSON for an extension on edge.",
    inputSchema: {
      type: "object",
      required: ["id", "key", "valueJson"],
      properties: {
        id: { type: "string" },
        key: { type: "string" },
        valueJson: { type: "string", description: "JSON-encoded value string." },
      },
    },
  },
  {
    name: "holt_ext_sync",
    description:
      "Upload staged Chrome extension bundles from /home/dev/.local/share/holt/extensions-staging/<folder>/ to /opt/holt/extensions/<folder>/ on edge over SSH using rsync (idempotent by size and mtime, non-destructive unless prune is true).",
    inputSchema: {
      type: "object",
      properties: {
        vendor: {
          type: "string",
          description: "Single staged folder name (for example 'imtlazarus') or 'all' (default 'all').",
        },
        prune: {
          type: "boolean",
          description: "Delete extraneous files inside the synced destination folder(s) on edge (default false).",
        },
        dryRun: {
          type: "boolean",
          description: "Preview what would be copied or deleted without modifying edge (default false).",
        },
      },
    },
  },
  // ---- BYOD, bans, cache, logs ----
  {
    name: "holt_byod_list",
    description: "List all BYOD domain routing entries in Redis linkroute:v1 on edge.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "holt_byod_set",
    description: "Set a BYOD domain route in Redis linkroute:v1.",
    inputSchema: {
      type: "object",
      required: ["domain", "target"],
      properties: {
        domain: { type: "string" },
        target: {
          type: "string",
          enum: ["abstract", "fracital", "stomp", "holy", "krunk", "splash"],
          description: "Target site (abstract, fracital, stomp, holy, krunk, splash).",
        },
      },
    },
  },
  {
    name: "holt_byod_delete",
    description: "Delete a BYOD domain route from Redis linkroute:v1.",
    inputSchema: {
      type: "object",
      required: ["domain"],
      properties: { domain: { type: "string" } },
    },
  },
  {
    name: "holt_byod_check",
    description: "Test Holt's in-process /ask on-demand TLS approval gate for a domain on edge.",
    inputSchema: {
      type: "object",
      required: ["domain"],
      properties: { domain: { type: "string" } },
    },
  },
  {
    name: "holt_bans_list",
    description: "List IP bans in Redis holt:bans:v1.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "holt_ban_add",
    description: "Add an IP address to Redis holt:bans:v1.",
    inputSchema: {
      type: "object",
      required: ["ip"],
      properties: { ip: { type: "string" } },
    },
  },
  {
    name: "holt_ban_remove",
    description: "Remove an IP address from Redis holt:bans:v1.",
    inputSchema: {
      type: "object",
      required: ["ip"],
      properties: { ip: { type: "string" } },
    },
  },
  {
    name: "holt_cache_flush",
    description: "Flush all Redis filter check cache keys (holt:fcheck:v1:*).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "holt_logs",
    description: "Pull recent holt and fracital_bot journald logs from edge.",
    inputSchema: {
      type: "object",
      properties: {
        lines: { type: "integer", description: "Number of journal lines to scan (default 60, max 500)." },
        grep: { type: "string", description: "Extended regex filter (default 'holt|fracital_bot')." },
      },
    },
  },
  // ---- Discord Platform Admin (API v10 over SSH on edge, zero token exposure) ----
  {
    name: "holt_discord_app",
    description: "Inspect Discord application metadata (id, name, bot_public, integration_types_config).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "holt_discord_commands_list",
    description: "List all globally registered Discord slash commands and their install/context flags.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "holt_discord_commands_sync",
    description: "Clear /tmp/fracital-bot-commands.sha256 and restart abulxt-edge-wisp.service to force command re-sync.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "holt_discord_guilds",
    description: "List Discord guilds the bot is a member of.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "holt_discord_channels",
    description: "List channels in a Discord guild.",
    inputSchema: {
      type: "object",
      required: ["guildId"],
      properties: { guildId: { type: "string" } },
    },
  },
  {
    name: "holt_discord_roles",
    description: "List roles in a Discord guild.",
    inputSchema: {
      type: "object",
      required: ["guildId"],
      properties: { guildId: { type: "string" } },
    },
  },
  {
    name: "holt_discord_messages_read",
    description: "Read recent messages from a Discord channel.",
    inputSchema: {
      type: "object",
      required: ["channelId"],
      properties: {
        channelId: { type: "string" },
        limit: { type: "integer", description: "1..100 (default 20)." },
      },
    },
  },
  {
    name: "holt_discord_message_send",
    description: "Send a message (content and/or embeds) to a Discord channel.",
    inputSchema: {
      type: "object",
      required: ["channelId"],
      properties: {
        channelId: { type: "string" },
        content: { type: "string" },
        embeds: { type: "array", items: { type: "object" } },
        components: { type: "array", items: { type: "object" } },
      },
    },
  },
  {
    name: "holt_discord_message_edit",
    description: "Edit a bot message in a Discord channel.",
    inputSchema: {
      type: "object",
      required: ["channelId", "messageId"],
      properties: {
        channelId: { type: "string" },
        messageId: { type: "string" },
        content: { type: "string" },
        embeds: { type: "array", items: { type: "object" } },
      },
    },
  },
  {
    name: "holt_discord_message_delete",
    description: "Delete a message in a Discord channel.",
    inputSchema: {
      type: "object",
      required: ["channelId", "messageId"],
      properties: {
        channelId: { type: "string" },
        messageId: { type: "string" },
      },
    },
  },
  {
    name: "holt_discord_member_get",
    description: "Fetch a guild member record by user ID.",
    inputSchema: {
      type: "object",
      required: ["guildId", "userId"],
      properties: {
        guildId: { type: "string" },
        userId: { type: "string" },
      },
    },
  },
  {
    name: "holt_discord_member_role",
    description: "Add or remove a role on a Discord guild member.",
    inputSchema: {
      type: "object",
      required: ["guildId", "userId", "roleId", "action"],
      properties: {
        guildId: { type: "string" },
        userId: { type: "string" },
        roleId: { type: "string" },
        action: { type: "string", enum: ["add", "remove"] },
      },
    },
  },
  {
    name: "holt_discord_mod",
    description: "Perform a moderation action (kick, ban, unban, timeout) on a guild member.",
    inputSchema: {
      type: "object",
      required: ["guildId", "userId", "action"],
      properties: {
        guildId: { type: "string" },
        userId: { type: "string" },
        action: { type: "string", enum: ["kick", "ban", "unban", "timeout"] },
        timeoutMinutes: { type: "integer", description: "Duration for timeout (0 clears timeout)." },
        deleteMessageSeconds: { type: "integer", description: "For ban (0..604800)." },
      },
    },
  },
  {
    name: "holt_discord_audit_log",
    description: "Fetch recent guild audit log entries.",
    inputSchema: {
      type: "object",
      required: ["guildId"],
      properties: {
        guildId: { type: "string" },
        limit: { type: "integer", description: "1..100 (default 20)." },
      },
    },
  },
  // ---- Roblox giveaways (roblox.in.net via Holt proxy routes) ----
  {
    name: "holt_giveaway_list",
    description: "List active and drawn roblox.in.net giveaways, or fetch one giveaway by id.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string", description: "Optional giveaway id to fetch a single giveaway." },
      },
    },
  },
  {
    name: "holt_giveaway_create",
    description: "Create a roblox.in.net giveaway via Holt admin proxy (requires giveaway secret).",
    inputSchema: {
      type: "object",
      required: ["title", "rewardType"],
      properties: {
        title: { type: "string", description: "Giveaway title." },
        description: { type: "string", description: "Optional description." },
        rewardType: { type: "string", enum: ["robux", "tix", "item"], description: "Reward type." },
        rewardAmount: { type: "number", description: "Optional amount for robux or tix rewards." },
        rewardItemId: { type: "string", description: "Optional item id for item rewards." },
        rewardItemName: { type: "string", description: "Optional item name for item rewards." },
        requireDiscordGuild: { type: "boolean", description: "Require Fracital Discord guild membership." },
        endsAt: { type: "string", description: "Optional ISO-8601 end timestamp." },
      },
    },
  },
  {
    name: "holt_giveaway_draw",
    description: "Draw a winner for a roblox.in.net giveaway by id (requires giveaway secret).",
    inputSchema: {
      type: "object",
      required: ["id"],
      properties: {
        id: { type: "string", description: "Giveaway id to draw." },
      },
    },
  },
  {
    name: "holt_giveaway_announce",
    description: "Post a Discord giveaway announcement embed for a roblox.in.net giveaway (requires giveaway secret).",
    inputSchema: {
      type: "object",
      required: ["id", "channelId"],
      properties: {
        id: { type: "string", description: "Giveaway id to announce." },
        channelId: { type: "string", description: "Target Discord channel snowflake." },
        title: { type: "string", description: "Optional title override." },
        rewardType: { type: "string", enum: ["robux", "tix", "item"], description: "Optional reward type override." },
        rewardAmount: { type: "number", description: "Optional reward amount override." },
        rewardItemName: { type: "string", description: "Optional item name override." },
        endsAt: { type: "string", description: "Optional ISO-8601 end timestamp override." },
        note: { type: "string", description: "Optional announcement note." },
      },
    },
  },
];

function validateExtId(id) {
  const s = String(id ?? "").trim();
  if (!/^[a-z0-9]{32}$/i.test(s)) {
    throw new Error("Invalid extension ID: expected 32 alphanumeric characters");
  }
  return s;
}

function clampInt(value, fallback, min, max) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

async function runTool(name, args = {}) {
  const a = args && typeof args === "object" && !Array.isArray(args) ? args : {};
  switch (name) {
    case "holt_health": {
      const [http, edge] = await Promise.all([getHealth(), getEdgeModuleStatus()]);
      return { http, edge };
    }
    case "holt_filter_vendors":
      return listVendors();
    case "holt_filter_check":
      return checkFilter(a);
    case "holt_filter_bulkcheck":
      return bulkCheckFilter(a);
    case "holt_ext_list":
      return listExtensions();
    case "holt_ext_install": {
      const dir = validateExtInstallDir(a.dirPath);
      const body = { dir };
      if (a.id !== undefined && a.id !== null && String(a.id).trim() !== "") {
        body.id = validateExtId(a.id);
      }
      return edgeExtAdmin("/_hw/ext/install", body);
    }
    case "holt_ext_uninstall":
      return edgeExtAdmin("/_hw/ext/uninstall", { id: validateExtId(a.id) });
    case "holt_ext_policy": {
      const id = validateExtId(a.id);
      if (typeof a.key !== "string" || !a.key.trim()) {
        throw new Error("holt_ext_policy requires a non-empty key string");
      }
      if (typeof a.valueJson !== "string") {
        throw new Error("holt_ext_policy requires valueJson as a JSON-encoded string");
      }
      // Validate JSON before sending over SSH.
      JSON.parse(a.valueJson);
      return edgeExtAdmin("/_hw/ext/policy", {
        id,
        key: a.key,
        value: a.valueJson,
      });
    }
    case "holt_ext_sync":
      return syncExtensions({
        vendor: a.vendor,
        prune: Boolean(a.prune),
        dryRun: Boolean(a.dryRun),
      });
    case "holt_byod_list":
      return byodList();
    case "holt_byod_set":
      return byodSet(a.domain, a.target);
    case "holt_byod_delete":
      return byodDelete(a.domain);
    case "holt_byod_check":
      return byodAskCheck(a.domain);
    case "holt_bans_list":
      return bansList();
    case "holt_ban_add":
      return banAdd(a.ip);
    case "holt_ban_remove":
      return banRemove(a.ip);
    case "holt_cache_flush":
      return flushFilterCache();
    case "holt_logs":
      return getHoltLogs(a);
    case "holt_discord_app":
      return getDiscordApp();
    case "holt_discord_commands_list":
      return listGlobalCommands();
    case "holt_discord_commands_sync":
      return triggerCommandResync();
    case "holt_discord_guilds":
      return discordEdgeRequest("GET", "/users/@me/guilds");
    case "holt_discord_channels":
      return discordEdgeRequest("GET", `/guilds/${sanitizeSnowflake(a.guildId, "guildId")}/channels`);
    case "holt_discord_roles":
      return discordEdgeRequest("GET", `/guilds/${sanitizeSnowflake(a.guildId, "guildId")}/roles`);
    case "holt_discord_messages_read": {
      const cid = sanitizeSnowflake(a.channelId, "channelId");
      const limit = clampInt(a.limit, 20, 1, 100);
      return discordEdgeRequest("GET", `/channels/${cid}/messages?limit=${limit}`);
    }
    case "holt_discord_message_send": {
      const cid = sanitizeSnowflake(a.channelId, "channelId");
      const body = {};
      if (a.content !== undefined) body.content = a.content;
      if (a.embeds !== undefined) body.embeds = a.embeds;
      if (a.components !== undefined) body.components = a.components;
      if (Object.keys(body).length === 0) {
        throw new Error("holt_discord_message_send requires at least one of content, embeds, or components");
      }
      return discordEdgeRequest("POST", `/channels/${cid}/messages`, body);
    }
    case "holt_discord_message_edit": {
      const cid = sanitizeSnowflake(a.channelId, "channelId");
      const mid = sanitizeSnowflake(a.messageId, "messageId");
      const body = {};
      if (a.content !== undefined) body.content = a.content;
      if (a.embeds !== undefined) body.embeds = a.embeds;
      if (Object.keys(body).length === 0) {
        throw new Error("holt_discord_message_edit requires at least one of content or embeds");
      }
      return discordEdgeRequest("PATCH", `/channels/${cid}/messages/${mid}`, body);
    }
    case "holt_discord_message_delete": {
      const cid = sanitizeSnowflake(a.channelId, "channelId");
      const mid = sanitizeSnowflake(a.messageId, "messageId");
      return discordEdgeRequest("DELETE", `/channels/${cid}/messages/${mid}`);
    }
    case "holt_discord_member_get": {
      const gid = sanitizeSnowflake(a.guildId, "guildId");
      const uid = sanitizeSnowflake(a.userId, "userId");
      return discordEdgeRequest("GET", `/guilds/${gid}/members/${uid}`);
    }
    case "holt_discord_member_role": {
      const gid = sanitizeSnowflake(a.guildId, "guildId");
      const uid = sanitizeSnowflake(a.userId, "userId");
      const rid = sanitizeSnowflake(a.roleId, "roleId");
      if (a.action !== "add" && a.action !== "remove") {
        throw new Error(`Invalid role action: expected 'add' or 'remove', got ${String(a.action)}`);
      }
      const method = a.action === "remove" ? "DELETE" : "PUT";
      return discordEdgeRequest(method, `/guilds/${gid}/members/${uid}/roles/${rid}`);
    }
    case "holt_discord_mod": {
      const gid = sanitizeSnowflake(a.guildId, "guildId");
      const uid = sanitizeSnowflake(a.userId, "userId");
      if (a.action === "kick") {
        return discordEdgeRequest("DELETE", `/guilds/${gid}/members/${uid}`);
      }
      if (a.action === "ban") {
        const secs = clampInt(a.deleteMessageSeconds, 0, 0, 604800);
        return discordEdgeRequest("PUT", `/guilds/${gid}/bans/${uid}`, { delete_message_seconds: secs });
      }
      if (a.action === "unban") {
        return discordEdgeRequest("DELETE", `/guilds/${gid}/bans/${uid}`);
      }
      if (a.action === "timeout") {
        const mins = clampInt(a.timeoutMinutes, 0, 0, 40320);
        const until = mins > 0 ? new Date(Date.now() + mins * 60_000).toISOString() : null;
        return discordEdgeRequest("PATCH", `/guilds/${gid}/members/${uid}`, {
          communication_disabled_until: until,
        });
      }
      throw new Error(`Unsupported moderation action: ${a.action}`);
    }
    case "holt_discord_audit_log": {
      const gid = sanitizeSnowflake(a.guildId, "guildId");
      const limit = clampInt(a.limit, 20, 1, 100);
      return discordEdgeRequest("GET", `/guilds/${gid}/audit-logs?limit=${limit}`);
    }
    case "holt_giveaway_list":
      return listGiveaways({ id: a.id });
    case "holt_giveaway_create":
      return createGiveaway({
        title: a.title,
        description: a.description,
        rewardType: a.rewardType,
        rewardAmount: a.rewardAmount,
        rewardItemId: a.rewardItemId,
        rewardItemName: a.rewardItemName,
        requireDiscordGuild: a.requireDiscordGuild,
        endsAt: a.endsAt,
      });
    case "holt_giveaway_draw":
      return drawGiveaway({ id: a.id });
    case "holt_giveaway_announce":
      return announceGiveaway({
        id: a.id,
        channelId: a.channelId,
        title: a.title,
        rewardType: a.rewardType,
        rewardAmount: a.rewardAmount,
        rewardItemName: a.rewardItemName,
        endsAt: a.endsAt,
        note: a.note,
      });
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

async function handleRequest(req) {
  if (!req || typeof req !== "object" || typeof req.method !== "string") {
    send({
      jsonrpc: "2.0",
      id: req && req.id !== undefined ? req.id : null,
      error: { code: -32600, message: "Invalid Request" },
    });
    return;
  }
  const { id, method, params } = req;
  if (method.startsWith("notifications/")) return;

  if (method === "initialize") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    });
    return;
  }

  if (method === "ping") {
    send({ jsonrpc: "2.0", id, result: {} });
    return;
  }

  if (method === "tools/list") {
    send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
    return;
  }

  if (method === "tools/call") {
    try {
      const result = await runTool(params?.name, params?.arguments || {});
      send({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          isError: Boolean(result && result.ok === false),
        },
      });
    } catch (err) {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify({ ok: false, error: err?.message || String(err) }) }],
          isError: true,
        },
      });
    }
    return;
  }

  if (id !== undefined) {
    send({
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    });
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    send({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700, message: "Parse error" },
    });
    return;
  }
  handleRequest(req).catch((err) => {
    if (req?.id !== undefined) {
      send({
        jsonrpc: "2.0",
        id: req.id,
        error: { code: -32603, message: err?.message || "internal error" },
      });
    }
  });
});
