/**
 * holt_api.mjs - Public HTTP client for Holt's filter check REST API.
 * Uses Node.js built-in fetch (undici HTTP keep-alive pool) with explicit timeouts.
 */

function getBaseUrl() {
  return (process.env.HOLT_API_URL || "https://fracit.al").replace(/\/$/, "");
}

function normalizeTimeout(timeoutMs, fallback) {
  const n = Number(timeoutMs);
  return Number.isFinite(n) && n > 0 ? Math.min(n, 120000) : fallback;
}

export async function fetchHoltJson(
  pathname,
  { method = "GET", body = null, headers = {}, timeoutMs = 10000 } = {},
) {
  if (typeof pathname !== "string" || !pathname.startsWith("/")) {
    throw new Error(`Invalid API path: ${pathname}`);
  }
  const url = `${getBaseUrl()}${pathname}`;
  const reqHeaders = {
    Accept: "application/json",
    ...headers,
  };
  let payload;
  if (body !== null && body !== undefined) {
    reqHeaders["Content-Type"] = "application/json";
    payload = typeof body === "string" ? body : JSON.stringify(body);
  }
  const ms = normalizeTimeout(timeoutMs, 10000);
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), ms);
  try {
    const res = await fetch(url, {
      method,
      headers: reqHeaders,
      body: payload,
      signal: ac.signal,
    });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = { raw: text };
    }
    return { ok: res.ok, status: res.status, url, data: json };
  } catch (err) {
    if (err?.name === "AbortError") {
      throw new Error(`Request to ${url} timed out after ${ms}ms`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export function getHealth({ timeoutMs = 10000 } = {}) {
  return fetchHoltJson("/_holt/health", { timeoutMs });
}

export function listVendors({ timeoutMs = 10000 } = {}) {
  return fetchHoltJson("/_holt/api/filter/vendors", { timeoutMs });
}

export function listExtensions({ timeoutMs = 10000 } = {}) {
  return fetchHoltJson("/_holt/api/filter/extensions", { timeoutMs });
}

const ALLOWED_FORMATS = new Set(["json", "discord"]);

function validateFormat(format) {
  if (format === undefined || format === null || format === "") return "json";
  const s = String(format).trim().toLowerCase();
  if (!ALLOWED_FORMATS.has(s)) {
    throw new Error(`Invalid format: expected 'json' or 'discord', got '${String(format)}'`);
  }
  return s;
}

export function checkFilter({
  url,
  vendor = "all",
  nocache = false,
  showms = true,
  expanded = false,
  format = "json",
  timeoutMs = 30000,
} = {}) {
  if (typeof url !== "string" || !url.trim()) {
    throw new Error("checkFilter requires a non-empty url string");
  }
  const safeFormat = validateFormat(format);
  return fetchHoltJson("/_holt/api/filter/check", {
    method: "POST",
    body: {
      url: url.trim(),
      vendor: vendor || "all",
      nocache: Boolean(nocache),
      showms: showms !== false,
      expanded: Boolean(expanded),
      format: safeFormat,
    },
    timeoutMs,
  });
}

export function bulkCheckFilter({
  urls,
  page = 1,
  pageSize = 1,
  nocache = false,
  showms = true,
  expanded = false,
  format = "json",
  messageId = undefined,
  timeoutMs = 45000,
} = {}) {
  const normalizedUrls = Array.isArray(urls) ? urls.join("\n") : urls;
  if (typeof normalizedUrls !== "string" || !normalizedUrls.trim()) {
    throw new Error("bulkCheckFilter requires a non-empty urls string");
  }
  const safeFormat = validateFormat(format);
  const safePage = Math.max(1, Math.floor(Number(page) || 1));
  const safePageSize = Math.max(1, Math.floor(Number(pageSize) || 1));
  const body = {
    urls: normalizedUrls,
    page: safePage,
    pageSize: safePageSize,
    nocache: Boolean(nocache),
    showms: showms !== false,
    expanded: Boolean(expanded),
    format: safeFormat,
  };
  if (messageId !== undefined && messageId !== null && String(messageId).trim()) {
    body.messageId = String(messageId).trim();
  }
  return fetchHoltJson("/_holt/api/filter/bulkcheck", {
    method: "POST",
    body,
    timeoutMs,
  });
}
