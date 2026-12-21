/**
 * giveaway_api.mjs - HTTP client for Holt's roblox.in.net giveaway proxy routes.
 * Sends X-Holt-Giveaway-Secret on admin endpoints and never logs secrets.
 */
import { sanitizeSnowflake } from "./discord_edge.mjs";

const ALLOWED_REWARD_TYPES = new Set(["robux", "tix", "item"]);
const GIVEAWAY_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

function resolveApiBase(apiBase) {
  const raw = apiBase || process.env.HOLT_API_BASE || "https://fracit.al";
  const base = String(raw).trim().replace(/\/+$/, "");
  if (!/^https?:\/\/\S+$/i.test(base)) {
    throw new Error("Invalid HOLT_API_BASE: expected an http or https URL");
  }
  return base;
}

function resolveSecret(secret) {
  const s =
    secret !== undefined && secret !== null
      ? String(secret).trim()
      : String(process.env.HOLT_ROBLOX_GIVEAWAY_SECRET || process.env.HOLT_BYOD_TOKEN || "").trim();
  if (!s) {
    throw new Error(
      "Missing giveaway admin secret: set HOLT_ROBLOX_GIVEAWAY_SECRET or HOLT_BYOD_TOKEN",
    );
  }
  return s;
}

export function validateGiveawayId(id) {
  if (typeof id !== "string" && typeof id !== "number") {
    throw new Error("Invalid giveaway id: expected a non-empty string");
  }
  const s = String(id).trim();
  if (!s || !GIVEAWAY_ID_RE.test(s)) {
    throw new Error("Invalid giveaway id: expected 1..64 alphanumeric, underscore, or hyphen characters");
  }
  return s;
}

export function validateRewardType(rewardType) {
  if (typeof rewardType !== "string") {
    throw new Error("Invalid rewardType: expected one of 'robux', 'tix', 'item'");
  }
  const s = rewardType.trim().toLowerCase();
  if (!ALLOWED_REWARD_TYPES.has(s)) {
    throw new Error(`Invalid rewardType: expected one of 'robux', 'tix', 'item', got '${s}'`);
  }
  return s;
}

export function buildAdvertUrl(id) {
  const safeId = validateGiveawayId(id);
  return `https://roblox.in.net/giveaways?id=${encodeURIComponent(safeId)}&ref=discord`;
}

function normalizeTimeout(timeoutMs, fallback = 15000) {
  const n = Number(timeoutMs);
  return Number.isFinite(n) && n > 0 ? Math.min(n, 120000) : fallback;
}

async function requestGiveawayApi(
  pathname,
  { method = "GET", body = null, secret = undefined, apiBase = undefined, fetchImpl = globalThis.fetch, timeoutMs = 15000 } = {},
) {
  if (typeof fetchImpl !== "function") {
    throw new Error("No fetch implementation available");
  }
  const base = resolveApiBase(apiBase);
  const url = `${base}${pathname}`;
  const headers = { Accept: "application/json" };
  if (secret !== undefined) {
    headers["X-Holt-Giveaway-Secret"] = secret;
  }
  let payload;
  if (body !== null && body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const ms = normalizeTimeout(timeoutMs);
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), ms);
  try {
    const res = await fetchImpl(url, {
      method,
      headers,
      body: payload,
      signal: ac.signal,
    });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = { raw: text };
    }
    return { ok: Boolean(res.ok), status: res.status, url, data };
  } catch (err) {
    if (err?.name === "AbortError") {
      throw new Error(`Request to ${url} timed out after ${ms}ms`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export function listGiveaways({
  id = undefined,
  fetchImpl = globalThis.fetch,
  apiBase = undefined,
  secret = undefined,
} = {}) {
  let pathname = "/_holt/api/giveaways";
  if (id !== undefined && id !== null && String(id).trim() !== "") {
    const safeId = validateGiveawayId(id);
    pathname = `${pathname}?id=${encodeURIComponent(safeId)}`;
  }
  const authSecret = resolveSecret(secret);
  return requestGiveawayApi(pathname, { method: "GET", secret: authSecret, apiBase, fetchImpl });
}

export function createGiveaway({
  title,
  description,
  rewardType,
  rewardAmount,
  rewardItemId,
  rewardItemName,
  requireDiscordGuild,
  endsAt,
  fetchImpl = globalThis.fetch,
  apiBase = undefined,
  secret = undefined,
} = {}) {
  if (typeof title !== "string" || !title.trim()) {
    throw new Error("createGiveaway requires a non-empty title string");
  }
  const safeRewardType = validateRewardType(rewardType);
  const resolvedSecret = resolveSecret(secret);

  const body = {
    title: title.trim(),
    rewardType: safeRewardType,
  };
  if (description !== undefined && description !== null) {
    body.description = String(description);
  }
  if (rewardAmount !== undefined && rewardAmount !== null) {
    const amount = Number(rewardAmount);
    if (!Number.isFinite(amount) || amount < 0) {
      throw new Error("Invalid rewardAmount: expected a non-negative number");
    }
    body.rewardAmount = amount;
  }
  if (rewardItemId !== undefined && rewardItemId !== null && String(rewardItemId).trim() !== "") {
    body.rewardItemId = String(rewardItemId).trim();
  }
  if (rewardItemName !== undefined && rewardItemName !== null && String(rewardItemName).trim() !== "") {
    body.rewardItemName = String(rewardItemName).trim();
  }
  if (requireDiscordGuild !== undefined) {
    body.requireDiscordGuild = Boolean(requireDiscordGuild);
  }
  if (endsAt !== undefined && endsAt !== null && String(endsAt).trim() !== "") {
    body.endsAt = String(endsAt).trim();
  }

  return requestGiveawayApi("/_holt/api/giveaways", {
    method: "POST",
    body,
    secret: resolvedSecret,
    apiBase,
    fetchImpl,
  });
}

export function drawGiveaway({
  id,
  fetchImpl = globalThis.fetch,
  apiBase = undefined,
  secret = undefined,
} = {}) {
  const safeId = validateGiveawayId(id);
  const resolvedSecret = resolveSecret(secret);
  return requestGiveawayApi(`/_holt/api/giveaways/${encodeURIComponent(safeId)}/draw`, {
    method: "POST",
    secret: resolvedSecret,
    apiBase,
    fetchImpl,
  });
}

export function announceGiveaway({
  id,
  channelId,
  title,
  rewardType,
  rewardAmount,
  rewardItemName,
  endsAt,
  note,
  fetchImpl = globalThis.fetch,
  apiBase = undefined,
  secret = undefined,
} = {}) {
  const safeId = validateGiveawayId(id);
  const safeChannelId = sanitizeSnowflake(channelId, "channelId");
  const body = { channelId: safeChannelId };

  if (title !== undefined && title !== null && String(title).trim() !== "") {
    body.title = String(title).trim();
  }
  if (rewardType !== undefined && rewardType !== null && String(rewardType).trim() !== "") {
    body.rewardType = validateRewardType(rewardType);
  }
  if (rewardAmount !== undefined && rewardAmount !== null) {
    const amount = Number(rewardAmount);
    if (!Number.isFinite(amount) || amount < 0) {
      throw new Error("Invalid rewardAmount: expected a non-negative number");
    }
    body.rewardAmount = amount;
  }
  if (rewardItemName !== undefined && rewardItemName !== null && String(rewardItemName).trim() !== "") {
    body.rewardItemName = String(rewardItemName).trim();
  }
  if (endsAt !== undefined && endsAt !== null && String(endsAt).trim() !== "") {
    body.endsAt = String(endsAt).trim();
  }
  if (note !== undefined && note !== null && String(note).trim() !== "") {
    body.note = String(note).trim();
  }

  const resolvedSecret = resolveSecret(secret);
  return requestGiveawayApi(`/_holt/api/giveaways/${encodeURIComponent(safeId)}/announce`, {
    method: "POST",
    body,
    secret: resolvedSecret,
    apiBase,
    fetchImpl,
  });
}
