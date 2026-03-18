require("dotenv").config({ quiet: true });
const crypto = require("crypto");
const express = require("express");
const OpenAI = require("openai");

const app = express();

const host = String(process.env.HOST || "127.0.0.1").trim() || "127.0.0.1";
const bindIsLoopback = isLoopbackHost(host);
const requireAppAuth = parseBooleanEnv(process.env.REQUIRE_APP_AUTH, !bindIsLoopback);
const appAuthToken = String(process.env.APP_AUTH_TOKEN || "").trim();
const appAuthUser = String(process.env.APP_AUTH_USER || "assistant").trim() || "assistant";
const allowedOrigin = normalizeOrigin(process.env.APP_ORIGIN || "");
const fetchTimeoutMs = readBoundedInt(process.env.FETCH_TIMEOUT_MS, 15000, 1000, 60000);
const maxMessageChars = readBoundedInt(process.env.MAX_MESSAGE_CHARS, 2000, 1, 10000);
const jsonBodyLimit = String(process.env.JSON_BODY_LIMIT || "8kb");
const chatRateLimitWindowMs = readBoundedInt(
  process.env.CHAT_RATE_LIMIT_WINDOW_MS,
  60000,
  1000,
  3600000
);
const maxChatRequestsPerWindow = readBoundedInt(
  process.env.MAX_CHAT_REQUESTS_PER_WINDOW,
  20,
  1,
  500
);
const executionRateLimitWindowMs = readBoundedInt(
  process.env.EXECUTION_RATE_LIMIT_WINDOW_MS,
  300000,
  1000,
  3600000
);
const maxExecutionRequestsPerWindow = readBoundedInt(
  process.env.MAX_EXECUTION_REQUESTS_PER_WINDOW,
  5,
  1,
  100
);
const marketDataCacheMaxEntries = readBoundedInt(
  process.env.MARKET_DATA_CACHE_MAX_ENTRIES,
  200,
  10,
  1000
);

if (requireAppAuth && !appAuthToken) {
  throw new Error("Missing APP_AUTH_TOKEN while app auth is enabled.");
}

if (parseBooleanEnv(process.env.TRUST_PROXY, false)) {
  app.set("trust proxy", true);
}

app.disable("x-powered-by");

app.use((req, res, next) => {
  const requestId = req.get("x-request-id") || crypto.randomUUID();
  req.requestId = String(requestId).slice(0, 128);
  res.set("X-Request-Id", req.requestId);
  next();
});

app.use(express.json({ limit: jsonBodyLimit, strict: true }));

const openai = new OpenAI({
  apiKey: process.env.OPENAI_API_KEY,
  timeout: fetchTimeoutMs
});
const model = process.env.OPENAI_MODEL || "gpt-4.1-mini";
const port = Number(process.env.PORT || 3000);

const envName = (process.env.T212_ENV || "demo").toLowerCase();
if (envName !== "demo") throw new Error("Safety lock: T212_ENV must be demo.");

const apiKey = process.env.T212_API_KEY_INVEST || process.env.T212_API_KEY;
const apiSecret = process.env.T212_API_SECRET_INVEST || process.env.T212_API_SECRET;
if (!apiKey || !apiSecret) throw new Error("Missing Trading 212 API credentials.");

const baseUrl = `https://${envName}.trading212.com/api/v0`;
const authHeader = "Basic " + Buffer.from(`${apiKey}:${apiSecret}`).toString("base64");
const alphaVantageKey = process.env.ALPHA_VANTAGE_API_KEY || "";
const twelveDataKey = process.env.TWELVE_DATA_API_KEY || "";
const marketDataCacheTtlMs = Number(process.env.MARKET_DATA_CACHE_TTL_MS || 120000);
const listingStatusCacheTtlMs = Number(process.env.LISTING_STATUS_CACHE_TTL_MS || 21600000);
const marketDataCache = new Map();
const marketTextCache = new Map();
const listingStatusCache = { ts: 0, symbols: [] };
let pennyScanCursor = 0;
const chatRateLimiter = createRateLimiter(chatRateLimitWindowMs, maxChatRequestsPerWindow);
const executionRateLimiter = createRateLimiter(
  executionRateLimitWindowMs,
  maxExecutionRequestsPerWindow
);

app.use((req, res, next) => {
  res.set("Cache-Control", "no-store, max-age=0");
  res.set("Pragma", "no-cache");
  res.set("Expires", "0");
  res.set("Referrer-Policy", "no-referrer");
  res.set("X-Content-Type-Options", "nosniff");
  res.set("X-Frame-Options", "DENY");
  res.set("Cross-Origin-Opener-Policy", "same-origin");
  res.set("Cross-Origin-Resource-Policy", "same-origin");
  res.set("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), microphone=()");
  res.append("Vary", "Authorization");

  const forwardedProto = String(req.get("x-forwarded-proto") || "").toLowerCase();
  if (req.secure || forwardedProto === "https") {
    res.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains");
  }

  next();
});

function parseBooleanEnv(value, fallback = false) {
  if (value === undefined || value === null || value === "") return fallback;
  const normalized = String(value).trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(normalized)) return true;
  if (["0", "false", "no", "off"].includes(normalized)) return false;
  return fallback;
}

function readBoundedInt(value, fallback, min, max) {
  const parsed = Number.parseInt(String(value ?? ""), 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(min, Math.min(max, parsed));
}

function isLoopbackHost(value) {
  const normalized = String(value || "")
    .trim()
    .replace(/^\[|\]$/g, "")
    .toLowerCase();
  return normalized === "127.0.0.1" || normalized === "::1" || normalized === "localhost";
}

function normalizeOrigin(value) {
  const raw = String(value || "").trim();
  if (!raw) return "";
  try {
    return new URL(raw).origin;
  } catch {
    throw new Error("APP_ORIGIN must be an absolute origin, e.g. https://example.com");
  }
}

function createRateLimiter(windowMs, maxRequests) {
  const hits = new Map();
  let nextCleanupAt = 0;

  function cleanup(now) {
    if (now < nextCleanupAt) return;
    for (const [key, entry] of hits.entries()) {
      if (entry.resetAt <= now) hits.delete(key);
    }
    nextCleanupAt = now + windowMs;
  }

  return {
    check(key) {
      const now = Date.now();
      cleanup(now);

      const current = hits.get(key);
      const entry =
        current && current.resetAt > now
          ? current
          : { count: 0, resetAt: now + windowMs };

      entry.count += 1;
      hits.set(key, entry);

      return {
        allowed: entry.count <= maxRequests,
        limit: maxRequests,
        remaining: Math.max(0, maxRequests - entry.count),
        retryAfterMs: Math.max(0, entry.resetAt - now)
      };
    }
  };
}

function makeRateLimitKey(req, scope) {
  const ip = req.ip || req.socket?.remoteAddress || "unknown";
  const authToken = extractPresentedToken(req) || "anonymous";
  const authHash = crypto.createHash("sha256").update(authToken).digest("hex").slice(0, 16);
  return `${scope}:${ip}:${authHash}`;
}

function enforceRateLimit(req, res, scope, limiter) {
  const result = limiter.check(makeRateLimitKey(req, scope));
  res.set("RateLimit-Limit", String(result.limit));
  res.set("RateLimit-Remaining", String(result.remaining));
  res.set("RateLimit-Reset", String(Math.ceil(result.retryAfterMs / 1000)));

  if (result.allowed) return true;

  res.set("Retry-After", String(Math.max(1, Math.ceil(result.retryAfterMs / 1000))));
  res
    .status(429)
    .json({ error: "Too many requests. Please slow down.", requestId: req.requestId });
  return false;
}

function normalizeTradingTicker(input) {
  const raw = String(input || "").trim().toUpperCase();
  return raw.replace(/[^A-Z0-9._-]/g, "");
}

function validateTickerArgument(input) {
  const raw = String(input || "").trim().toUpperCase();
  const ticker = normalizeTradingTicker(raw);
  if (!ticker || ticker !== raw || !/^[A-Z0-9][A-Z0-9._-]{0,31}$/.test(ticker)) {
    return {
      ok: false,
      error: "ticker must contain only letters, numbers, dots, underscores or dashes (max 32 chars)."
    };
  }
  return { ok: true, ticker };
}

function validateOrderQuantity(input) {
  const quantity = Number(input);
  if (!Number.isFinite(quantity) || quantity === 0) {
    return { ok: false, error: "quantity must be a non-zero number." };
  }

  const decimalPlaces = (String(quantity).split(".")[1] || "").length;
  if (decimalPlaces > 6) {
    return { ok: false, error: "quantity cannot have more than 6 decimal places." };
  }

  if (Math.abs(quantity) > 1000000) {
    return { ok: false, error: "quantity is too large." };
  }

  return { ok: true, quantity };
}

function validateOrderId(input) {
  const orderId = String(input || "").trim();
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(orderId)) {
    return { ok: false, error: "orderId format is invalid." };
  }
  return { ok: true, orderId };
}

function validateMessageInput(input) {
  const message = String(input || "").trim();
  if (!message) {
    return { ok: false, status: 400, error: "message is required" };
  }
  if (message.length > maxMessageChars) {
    return {
      ok: false,
      status: 400,
      error: `message must be ${maxMessageChars} characters or fewer`
    };
  }
  return { ok: true, message };
}

function validateToolArgs(name, args = {}) {
  if (!args || typeof args !== "object" || Array.isArray(args)) {
    return { ok: false, error: "Tool arguments must be a JSON object." };
  }

  if (name === "get_earnings_calendar") {
    if (args.date && !normalizeIsoDateInput(args.date)) {
      return { ok: false, error: "date must be in YYYY-MM-DD or MM/DD/YYYY format." };
    }
    if (args.limit !== undefined && (!Number.isFinite(Number(args.limit)) || Number(args.limit) <= 0)) {
      return { ok: false, error: "limit must be a positive number." };
    }
    return { ok: true, args };
  }

  if (name === "analyze_ticker") {
    const ticker = validateTickerArgument(args.ticker);
    if (!ticker.ok) return ticker;
    return { ok: true, args: { ticker: ticker.ticker } };
  }

  if (name === "place_market_order") {
    const ticker = validateTickerArgument(args.ticker);
    if (!ticker.ok) return ticker;

    const quantity = validateOrderQuantity(args.quantity);
    if (!quantity.ok) return quantity;

    return { ok: true, args: { ticker: ticker.ticker, quantity: quantity.quantity } };
  }

  if (name === "cancel_order") {
    const orderId = validateOrderId(args.orderId);
    if (!orderId.ok) return orderId;
    return { ok: true, args: { orderId: orderId.orderId } };
  }

  return { ok: true, args };
}

function setBoundedCacheEntry(cache, key, value, maxEntries) {
  if (cache.has(key)) cache.delete(key);
  cache.set(key, value);

  while (cache.size > maxEntries) {
    const oldestKey = cache.keys().next().value;
    cache.delete(oldestKey);
  }
}

function createCspNonce() {
  return crypto.randomBytes(16).toString("base64");
}

function buildCspHeader(cspNonce) {
  return [
    "default-src 'self'",
    `style-src 'self' 'nonce-${cspNonce}'`,
    `script-src 'self' 'nonce-${cspNonce}'`,
    "img-src 'self' data:",
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "object-src 'none'"
  ].join("; ");
}

function extractPresentedToken(req) {
  const authHeader = String(req.get("authorization") || "").trim();

  if (/^bearer\s+/i.test(authHeader)) {
    return authHeader.replace(/^bearer\s+/i, "").trim();
  }

  if (/^basic\s+/i.test(authHeader)) {
    const encoded = authHeader.replace(/^basic\s+/i, "").trim();
    try {
      const decoded = Buffer.from(encoded, "base64").toString("utf8");
      const separatorIndex = decoded.indexOf(":");
      if (separatorIndex === -1) return "";

      const username = decoded.slice(0, separatorIndex);
      const password = decoded.slice(separatorIndex + 1);
      if (username !== appAuthUser) return "";
      return password.trim();
    } catch {
      return "";
    }
  }

  return String(req.get("x-app-token") || "").trim();
}

function safeTokenEquals(a, b) {
  const left = Buffer.from(String(a || ""));
  const right = Buffer.from(String(b || ""));
  if (left.length === 0 || right.length === 0 || left.length !== right.length) {
    return false;
  }
  return crypto.timingSafeEqual(left, right);
}

function isAuthorizedRequest(req) {
  if (!requireAppAuth) return true;
  const token = extractPresentedToken(req);
  return safeTokenEquals(token, appAuthToken);
}

function requireAppAuthMiddleware(req, res, next) {
  if (isAuthorizedRequest(req)) return next();

  res.set("WWW-Authenticate", `Basic realm="t212-assistant", charset="UTF-8"`);
  res.status(401).json({ error: "Unauthorized", requestId: req.requestId });
}

function enforceOriginIfConfigured(req, res) {
  if (!allowedOrigin) return true;
  const origin = String(req.get("origin") || "").trim();
  if (!origin || origin === allowedOrigin) return true;

  res.status(403).json({ error: "Origin not allowed", requestId: req.requestId });
  return false;
}

function createAbortSignal(timeoutMs) {
  return AbortSignal.timeout(timeoutMs);
}

function toSafeServerErrorPayload(req) {
  return { error: "Internal server error", requestId: req.requestId };
}

function logUnexpectedError(req, err) {
  console.error(`[${req.requestId}]`, err);
}

function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value));
}

function toNumber(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

function round(value, decimals = 4) {
  if (value === null || value === undefined) return null;
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

function normalizeMarketSymbol(input) {
  if (!input) return "";
  const raw = String(input).trim().toUpperCase();
  if (!raw) return "";
  const base = raw.includes("_") ? raw.split("_")[0] : raw;
  return base.replace(/[^A-Z0-9.\-]/g, "");
}

function getCurrentIsoDateUtc() {
  return new Date().toISOString().slice(0, 10);
}

function normalizeIsoDateInput(input) {
  if (!input) return null;
  const raw = String(input).trim();
  if (!raw) return null;

  const ymd = raw.match(/^(\d{4})-(\d{1,2})-(\d{1,2})$/);
  if (ymd) {
    const y = ymd[1];
    const m = ymd[2].padStart(2, "0");
    const d = ymd[3].padStart(2, "0");
    return `${y}-${m}-${d}`;
  }

  const mdy = raw.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
  if (mdy) {
    const m = mdy[1].padStart(2, "0");
    const d = mdy[2].padStart(2, "0");
    const y = mdy[3];
    return `${y}-${m}-${d}`;
  }

  return null;
}

function addDaysIsoUtc(isoDate, daysDelta) {
  const dt = new Date(`${isoDate}T00:00:00.000Z`);
  if (Number.isNaN(dt.getTime())) return isoDate;
  dt.setUTCDate(dt.getUTCDate() + daysDelta);
  return dt.toISOString().slice(0, 10);
}

function isEarningsCalendarIntent(message) {
  const text = String(message || "").toLowerCase();
  if (!text) return false;
  return /(earnings?|earnings calendar|reports?\s+scheduled|stocks?\s+reporting)/i.test(text);
}

function extractEarningsDateFromMessage(message) {
  const text = String(message || "");
  const explicitYmd = text.match(/\b(\d{4}-\d{1,2}-\d{1,2})\b/);
  if (explicitYmd) return normalizeIsoDateInput(explicitYmd[1]);

  const explicitMdy = text.match(/\b(\d{1,2}\/\d{1,2}\/\d{4})\b/);
  if (explicitMdy) return normalizeIsoDateInput(explicitMdy[1]);

  const lower = text.toLowerCase();
  const todayIso = getCurrentIsoDateUtc();
  if (/\btoday\b/.test(lower)) return todayIso;
  if (/\btomorrow\b/.test(lower)) return addDaysIsoUtc(todayIso, 1);
  if (/\byesterday\b/.test(lower)) return addDaysIsoUtc(todayIso, -1);
  return null;
}

function extractResultLimitFromMessage(message) {
  const text = String(message || "");
  const m = text.match(/\b(?:top|first|limit|show)\s+(\d{1,3})\b/i);
  if (!m) return null;
  const n = Number(m[1]);
  if (!Number.isFinite(n) || n <= 0) return null;
  return Math.min(200, Math.floor(n));
}

function isPennyScannerIntent(message) {
  const text = String(message || "").toLowerCase();
  if (!text) return false;
  return /(penny|microcap|liquidity spike|small-?cap.*boom|breakout.*penny|penny.*opportunit|hot penny)/i.test(text);
}

function extractPennyScanParamsFromMessage(message) {
  const text = String(message || "");
  const params = {};

  const topMatch = text.match(/\b(?:top|show|first)\s+(\d{1,3})\b/i);
  if (topMatch) params.limit = Math.max(1, Math.min(40, Number(topMatch[1])));

  const underMatch = text.match(/\b(?:under|below|max)\s+\$?(\d+(?:\.\d+)?)\b/i);
  if (underMatch) params.maxPrice = Math.max(0.1, Number(underMatch[1]));

  const aboveMatch = text.match(/\b(?:above|min)\s+\$?(\d+(?:\.\d+)?)\b/i);
  if (aboveMatch) params.minPrice = Math.max(0, Number(aboveMatch[1]));

  const scanMatch = text.match(/\bscan\s+(\d{1,4})\b/i);
  if (scanMatch) params.scanUniverse = Math.max(10, Math.min(400, Number(scanMatch[1])));

  const dollarVolMatch = text.match(/\b(?:min(?:imum)?\s+)?(?:dollar\s+)?vol(?:ume)?\s+(\d+(?:\.\d+)?)([kKmM]?)\b/);
  if (dollarVolMatch) {
    const raw = Number(dollarVolMatch[1]);
    const suffix = String(dollarVolMatch[2] || "").toLowerCase();
    let multiplier = 1;
    if (suffix === "k") multiplier = 1000;
    if (suffix === "m") multiplier = 1000000;
    params.minDollarVolume = Math.max(0, raw * multiplier);
  }

  return params;
}

function toSafeUpperSymbol(value) {
  return String(value || "").trim().toUpperCase();
}

function percentile(sortedValues, p) {
  if (!Array.isArray(sortedValues) || sortedValues.length === 0) return null;
  const clamped = clamp(p, 0, 1);
  const idx = (sortedValues.length - 1) * clamped;
  const low = Math.floor(idx);
  const high = Math.ceil(idx);
  if (low === high) return sortedValues[low];
  const weight = idx - low;
  return sortedValues[low] * (1 - weight) + sortedValues[high] * weight;
}

function formatEarningsCalendarReply(result, fallbackDate) {
  const dateLabel = result?.targetDate || fallbackDate || getCurrentIsoDateUtc();
  if (!result?.ok) {
    return `I couldn't load the earnings calendar for ${dateLabel}. ${result?.error || "Unknown error."}`;
  }

  const total = Number(result.totalForDate || 0);
  const items = Array.isArray(result.items) ? result.items : [];
  if (total === 0 || items.length === 0) {
    return `No earnings reports are scheduled for ${dateLabel}.`;
  }

  const lines = items.map((item, idx) => {
    const namePart = item.name ? ` - ${item.name}` : "";
    const estPart = item.estimate ? ` | est EPS ${item.estimate}` : "";
    const curPart = item.currency ? ` ${item.currency}` : "";
    return `${idx + 1}. ${item.symbol}${namePart}${estPart}${curPart}`;
  });

  let msg = `Earnings scheduled for ${dateLabel} (showing ${items.length} of ${total}):\n${lines.join("\n")}`;
  if (result.truncated) {
    msg += `\nMore are available. Ask: "show top ${Math.min(200, total)} earnings for ${dateLabel}".`;
  }
  return msg;
}

function toFixedOrDash(value, decimals = 2) {
  const n = toNumber(value);
  return n === null ? "-" : n.toFixed(decimals);
}

function recommendationToSignal(action) {
  if (action === "buy_bias") return "BUY";
  if (action === "sell_bias") return "SELL";
  return "HOLD";
}

function formatTableCell(value, width) {
  const raw = String(value ?? "-");
  if (raw.length > width) {
    return width > 3 ? `${raw.slice(0, width - 3)}...` : raw.slice(0, width);
  }
  return raw.padEnd(width, " ");
}

async function runTasksWithConcurrency(items, concurrency, worker) {
  const safeConcurrency = Math.max(1, Math.floor(concurrency || 1));
  const results = new Array(items.length);
  let index = 0;

  async function next() {
    while (true) {
      const i = index;
      index += 1;
      if (i >= items.length) return;
      try {
        results[i] = await worker(items[i], i);
      } catch (err) {
        results[i] = { ok: false, error: err?.message || "Unknown task error" };
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(safeConcurrency, items.length) }, () => next()));
  return results;
}

async function buildEarningsSuggestionTableReply(dateInput, limitInput) {
  const dateLabel = normalizeIsoDateInput(dateInput) || getCurrentIsoDateUtc();
  const requestedLimit =
    Number.isFinite(Number(limitInput)) && Number(limitInput) > 0
      ? Math.floor(Number(limitInput))
      : 12;
  const resultLimit = Math.min(40, requestedLimit);
  const sentimentRowLimit = Math.max(
    0,
    Math.min(
      resultLimit,
      Number.isFinite(Number(process.env.EARNINGS_SENTIMENT_LIMIT))
        ? Math.floor(Number(process.env.EARNINGS_SENTIMENT_LIMIT))
        : 5
    )
  );

  const earnings = await getEarningsCalendar(dateLabel, resultLimit);
  if (!earnings?.ok) {
    return `I couldn't load the earnings calendar for ${dateLabel}. ${earnings?.error || "Unknown error."}`;
  }

  const items = Array.isArray(earnings.items) ? earnings.items : [];
  if (items.length === 0) {
    return `No earnings reports are scheduled for ${earnings.targetDate || dateLabel}.`;
  }

  const analyses = await runTasksWithConcurrency(items, 3, async (item, idx) => {
    const includeSentiment = idx < sentimentRowLimit;
    const analysis = await analyzeTicker(item.symbol, { includeSentiment, includeTechnicals: true });
    if (!analysis?.ok) {
      return {
        symbol: item.symbol,
        estimate: item.estimate || "-",
        sentiment: "n/a",
        trend: "n/a",
        volSpike: "-",
        signal: "HOLD",
        confidence: "-",
        score: "-",
        note: analysis?.error || "analysis unavailable"
      };
    }

    const signal = recommendationToSignal(analysis.recommendation?.action);
    return {
      symbol: item.symbol,
      estimate: item.estimate || "-",
      sentiment: analysis.sentiment?.bias || "n/a",
      trend: analysis.technicals?.bias || "n/a",
      volSpike:
        analysis.technicals?.volumeSpikeRatio1m !== undefined &&
        analysis.technicals?.volumeSpikeRatio1m !== null
          ? `${toFixedOrDash(analysis.technicals.volumeSpikeRatio1m, 2)}x`
          : "-",
      signal,
      confidence:
        analysis.recommendation?.confidencePct !== undefined &&
        analysis.recommendation?.confidencePct !== null
          ? `${Math.round(analysis.recommendation.confidencePct)}%`
          : "-",
      score: toFixedOrDash(analysis.recommendation?.combinedScore, 2),
      note: ""
    };
  });

  const rows = analyses.map((r) => ({
    symbol: r.symbol || "-",
    estimate: r.estimate || "-",
    sentiment: (r.sentiment || "n/a").toLowerCase(),
    trend: (r.trend || "n/a").toLowerCase(),
    volSpike: r.volSpike || "-",
    signal: r.signal || "HOLD",
    confidence: r.confidence || "-",
    score: r.score || "-",
    note: r.note || ""
  }));

  const summary = { BUY: 0, HOLD: 0, SELL: 0 };
  rows.forEach((row) => {
    if (summary[row.signal] !== undefined) summary[row.signal] += 1;
  });

  const columns = [
    { key: "symbol", label: "Ticker", width: 8 },
    { key: "estimate", label: "EstEPS", width: 8 },
    { key: "sentiment", label: "Sent", width: 8 },
    { key: "trend", label: "Trend", width: 8 },
    { key: "volSpike", label: "Vol1m", width: 8 },
    { key: "signal", label: "Signal", width: 6 },
    { key: "confidence", label: "Conf", width: 6 },
    { key: "score", label: "Score", width: 6 }
  ];
  const headerLine = columns.map((c) => formatTableCell(c.label, c.width)).join(" | ");
  const divider = columns.map((c) => "-".repeat(c.width)).join("-+-");
  const body = rows
    .map((row) => columns.map((c) => formatTableCell(row[c.key], c.width)).join(" | "))
    .join("\n");

  const unavailable = rows.filter((r) => r.note).length;
  let out =
    `Earnings + analysis for ${earnings.targetDate} ` +
    `(showing ${rows.length} of ${earnings.totalForDate}).\n` +
    `Signal summary: BUY ${summary.BUY}, HOLD ${summary.HOLD}, SELL ${summary.SELL}.\n` +
    `${headerLine}\n${divider}\n${body}`;

  if (earnings.truncated) {
    out += `\nMore are available. Ask "show top ${Math.min(200, earnings.totalForDate)} earnings for ${earnings.targetDate}".`;
  }
  if (unavailable > 0) {
    out += `\n${unavailable} ticker(s) had incomplete analysis data.`;
  }
  if (sentimentRowLimit < rows.length) {
    out += `\nSentiment was applied to the first ${sentimentRowLimit} row(s) to stay within free API limits.`;
  }
  out += "\nEducational analysis only; not financial advice.";
  return out;
}

function parseCsvLine(line) {
  const out = [];
  let current = "";
  let inQuotes = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "\"") {
      if (inQuotes && line[i + 1] === "\"") {
        current += "\"";
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === "," && !inQuotes) {
      out.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  out.push(current);
  return out;
}

function parseCsvTable(text) {
  const lines = String(text || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  if (lines.length === 0) {
    return [];
  }

  const headers = parseCsvLine(lines[0]).map((h) => h.trim());
  const rows = [];
  for (const line of lines.slice(1)) {
    const values = parseCsvLine(line);
    const row = {};
    headers.forEach((h, i) => {
      row[h] = (values[i] ?? "").trim();
    });
    rows.push(row);
  }
  return rows;
}

async function cachedJsonFetch(url) {
  const now = Date.now();
  const cached = marketDataCache.get(url);
  if (cached && now - cached.ts < marketDataCacheTtlMs) {
    return { ok: true, data: cached.data, cached: true };
  }

  let res;
  try {
    res = await fetch(url, { signal: createAbortSignal(fetchTimeoutMs) });
  } catch (err) {
    const isTimeout = err?.name === "TimeoutError" || err?.name === "AbortError";
    return { ok: false, error: isTimeout ? "Request timed out." : `Network error: ${err.message}` };
  }

  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    return { ok: false, error: `Non-JSON response (HTTP ${res.status})` };
  }

  if (!res.ok) {
    return { ok: false, status: res.status, error: `HTTP ${res.status}`, data };
  }

  setBoundedCacheEntry(marketDataCache, url, { ts: now, data }, marketDataCacheMaxEntries);
  return { ok: true, data, cached: false };
}

async function cachedTextFetch(url) {
  const now = Date.now();
  const cached = marketTextCache.get(url);
  if (cached && now - cached.ts < marketDataCacheTtlMs) {
    return { ok: true, text: cached.text, cached: true };
  }

  let res;
  try {
    res = await fetch(url, { signal: createAbortSignal(fetchTimeoutMs) });
  } catch (err) {
    const isTimeout = err?.name === "TimeoutError" || err?.name === "AbortError";
    return { ok: false, error: isTimeout ? "Request timed out." : `Network error: ${err.message}` };
  }

  const text = await res.text();
  if (!res.ok) {
    return { ok: false, status: res.status, error: `HTTP ${res.status}`, text };
  }

  setBoundedCacheEntry(marketTextCache, url, { ts: now, text }, marketDataCacheMaxEntries);
  return { ok: true, text, cached: false };
}

async function alphaVantageQuery(fn, params) {
  if (!alphaVantageKey) {
    return { ok: false, error: "Missing ALPHA_VANTAGE_API_KEY in .env." };
  }

  const query = new URLSearchParams({ function: fn, apikey: alphaVantageKey, ...params });
  const url = `https://www.alphavantage.co/query?${query.toString()}`;
  const result = await cachedJsonFetch(url);
  if (!result.ok) return result;

  const data = result.data;
  if (data.Note) {
    return { ok: false, error: `Alpha Vantage rate limit: ${data.Note}` };
  }
  if (data.Information) {
    return { ok: false, error: `Alpha Vantage info: ${data.Information}` };
  }
  if (data["Error Message"]) {
    return { ok: false, error: `Alpha Vantage error: ${data["Error Message"]}` };
  }
  return { ok: true, data };
}

async function alphaVantageCsvQuery(fn, params) {
  if (!alphaVantageKey) {
    return { ok: false, error: "Missing ALPHA_VANTAGE_API_KEY in .env." };
  }

  const query = new URLSearchParams({ function: fn, apikey: alphaVantageKey, ...params });
  const url = `https://www.alphavantage.co/query?${query.toString()}`;
  const result = await cachedTextFetch(url);
  if (!result.ok) return result;

  const text = result.text;
  const trimmed = text.trim();
  if (!trimmed) return { ok: false, error: "Empty CSV response from Alpha Vantage." };

  if (trimmed.startsWith("{")) {
    try {
      const data = JSON.parse(trimmed);
      if (data.Note) return { ok: false, error: `Alpha Vantage rate limit: ${data.Note}` };
      if (data.Information) return { ok: false, error: `Alpha Vantage info: ${data.Information}` };
      if (data["Error Message"]) return { ok: false, error: `Alpha Vantage error: ${data["Error Message"]}` };
      return { ok: false, error: "Unexpected JSON response from Alpha Vantage.", data };
    } catch {
      return { ok: false, error: "Unexpected non-CSV response from Alpha Vantage." };
    }
  }

  const rows = parseCsvTable(text);
  return { ok: true, rows };
}

function getPennyScanConfig(input = {}) {
  const hasInputMinPrice = input.minPrice !== undefined && input.minPrice !== null;
  const hasInputMaxPrice = input.maxPrice !== undefined && input.maxPrice !== null;
  const hasInputMinDollarVolume =
    input.minDollarVolume !== undefined && input.minDollarVolume !== null;
  const hasInputMinRvol = input.minRvol !== undefined && input.minRvol !== null;

  const cfg = {
    minPrice:
      Number.isFinite(Number(input.minPrice))
        ? Number(input.minPrice)
        : Number(process.env.PENNY_MIN_PRICE || 0.01),
    maxPrice:
      hasInputMaxPrice && Number.isFinite(Number(input.maxPrice))
        ? Number(input.maxPrice)
        : null,
    minDollarVolume:
      hasInputMinDollarVolume && Number.isFinite(Number(input.minDollarVolume))
        ? Number(input.minDollarVolume)
        : null,
    minRvol:
      hasInputMinRvol && Number.isFinite(Number(input.minRvol))
        ? Number(input.minRvol)
        : null,
    limit:
      Number.isFinite(Number(input.limit))
        ? Number(input.limit)
        : Number(process.env.PENNY_TOP_RESULTS || 10),
    scanUniverse:
      Number.isFinite(Number(input.scanUniverse))
        ? Number(input.scanUniverse)
        : Number(process.env.PENNY_SCAN_UNIVERSE || 30),
    deepDive:
      Number.isFinite(Number(input.deepDive))
        ? Number(input.deepDive)
        : Number(process.env.PENNY_DEEP_DIVE || 5)
  };

  cfg.minPrice = clamp(cfg.minPrice, 0, 20);
  if (cfg.maxPrice !== null) cfg.maxPrice = clamp(cfg.maxPrice, Math.max(cfg.minPrice, 0.1), 20);
  if (cfg.minDollarVolume !== null) cfg.minDollarVolume = clamp(cfg.minDollarVolume, 0, 1e10);
  if (cfg.minRvol !== null) cfg.minRvol = clamp(cfg.minRvol, 0, 20);
  cfg.limit = Math.floor(clamp(cfg.limit, 1, 40));
  cfg.scanUniverse = Math.floor(clamp(cfg.scanUniverse, 10, 400));
  cfg.deepDive = Math.floor(clamp(cfg.deepDive, 0, Math.min(20, cfg.limit)));
  cfg.userProvidedFilters = {
    minPrice: hasInputMinPrice,
    maxPrice: hasInputMaxPrice,
    minDollarVolume: hasInputMinDollarVolume,
    minRvol: hasInputMinRvol
  };
  return cfg;
}

function parseAllowedExchanges() {
  const envVal = process.env.PENNY_ALLOWED_EXCHANGES;
  if (!envVal) {
    return new Set(["NYSE", "NASDAQ", "NYSE ARCA", "NYSE AMERICAN", "AMEX"]);
  }
  return new Set(
    String(envVal)
      .split(",")
      .map((v) => v.trim().toUpperCase())
      .filter(Boolean)
  );
}

async function getActiveStockUniverse() {
  const now = Date.now();
  if (listingStatusCache.symbols.length > 0 && now - listingStatusCache.ts < listingStatusCacheTtlMs) {
    return { ok: true, symbols: listingStatusCache.symbols, cached: true };
  }

  const csvResult = await alphaVantageCsvQuery("LISTING_STATUS", { state: "active" });
  if (!csvResult.ok) return csvResult;

  const allowedExchanges = parseAllowedExchanges();
  const symbols = (csvResult.rows || [])
    .filter((row) => {
      const symbol = toSafeUpperSymbol(row.symbol);
      const exchange = toSafeUpperSymbol(row.exchange);
      const assetType = toSafeUpperSymbol(row.assetType);
      const status = toSafeUpperSymbol(row.status);

      if (!symbol || !/^[A-Z][A-Z0-9.\-]{0,6}$/.test(symbol)) return false;
      if (status && status !== "ACTIVE") return false;
      if (!allowedExchanges.has(exchange)) return false;
      if (assetType && !/STOCK|COMMON/i.test(assetType)) return false;
      return true;
    })
    .map((row) => ({
      symbol: toSafeUpperSymbol(row.symbol),
      name: row.name || "",
      exchange: toSafeUpperSymbol(row.exchange)
    }));

  listingStatusCache.symbols = symbols;
  listingStatusCache.ts = now;
  return { ok: true, symbols, cached: false };
}

function getUniverseSlice(universe, scanUniverse) {
  if (!Array.isArray(universe) || universe.length === 0) return [];
  if (scanUniverse >= universe.length) return universe.slice();

  const out = [];
  for (let i = 0; i < scanUniverse; i += 1) {
    out.push(universe[(pennyScanCursor + i) % universe.length]);
  }
  pennyScanCursor = (pennyScanCursor + scanUniverse) % universe.length;
  return out;
}

function computePennyPreScore(snapshot) {
  const rvol = snapshot.rvol ?? 0;
  const changePct = snapshot.changePct ?? 0;
  const dollarVolume = snapshot.dollarVolume ?? 0;

  const rvolScore = clamp((rvol - 1) / 4, 0, 1);
  const momentumScore = clamp((changePct + 5) / 15, 0, 1);
  const liquidityScore = clamp((Math.log10(Math.max(dollarVolume, 1)) - 5.5) / 2, 0, 1);
  const preScore = clamp(rvolScore * 0.45 + momentumScore * 0.25 + liquidityScore * 0.3, 0, 1);

  return {
    preScore: round(preScore, 4),
    rvolScore: round(rvolScore, 4),
    momentumScore: round(momentumScore, 4),
    liquidityScore: round(liquidityScore, 4)
  };
}

function formatPennyScanReply(result) {
  if (!result?.ok) {
    return `Penny scan failed: ${result?.error || "unknown error"}`;
  }

  const items = Array.isArray(result.items) ? result.items : [];
  if (items.length === 0) {
    return `No penny candidates found in this scan pass (AI penny cutoff ${result.inferredPennyMaxPrice ? `<= $${result.inferredPennyMaxPrice}` : "not available"}). Try increasing scan size, e.g. "scan 120 penny stocks".`;
  }

  const columns = [
    { key: "symbol", label: "Ticker", width: 8 },
    { key: "price", label: "Price", width: 8 },
    { key: "changePct", label: "%Chg", width: 7 },
    { key: "rvol", label: "RVOL", width: 6 },
    { key: "dollarVolM", label: "$VolM", width: 8 },
    { key: "sentiment", label: "Sent", width: 8 },
    { key: "trend", label: "Trend", width: 8 },
    { key: "signal", label: "Signal", width: 7 },
    { key: "confidence", label: "Conf", width: 6 }
  ];

  const header = columns.map((c) => formatTableCell(c.label, c.width)).join(" | ");
  const divider = columns.map((c) => "-".repeat(c.width)).join("-+-");
  const body = items
    .map((row) =>
      columns
        .map((c) => formatTableCell(row[c.key], c.width))
        .join(" | ")
    )
    .join("\n");

  const summary = result.summary || {};
  let out =
    `Penny opportunity scan (${result.asOfUtc})\n` +
    `AI-defined penny range: $${toFixedOrDash(result.scanConfig.minPrice, 2)} to ` +
    `${result.inferredPennyMaxPrice ? `$${toFixedOrDash(result.inferredPennyMaxPrice, 2)}` : "dynamic max"}. ` +
    (result.scanConfig.maxPrice !== null ? `User max override: $${toFixedOrDash(result.scanConfig.maxPrice, 2)}. ` : "") +
    `Scanned ${result.symbolsScanned}/${result.universeSize} symbols. Candidates: ${result.candidatesFound}. ` +
    `Signals BUY ${summary.BUY || 0}, HOLD ${summary.HOLD || 0}, SELL ${summary.SELL || 0}.\n` +
    `${header}\n${divider}\n${body}`;

  if (Array.isArray(result.notes) && result.notes.length) {
    out += `\nNotes: ${result.notes.join(" | ")}`;
  }
  out += "\nHigh risk strategy: penny stocks are volatile and prone to pumps/dumps.";
  return out;
}

async function scanPennyOpportunities(input = {}) {
  const cfg = getPennyScanConfig(input);
  const notes = [];

  if (!twelveDataKey) {
    return {
      ok: false,
      error: "TWELVE_DATA_API_KEY is required for penny scanning."
    };
  }
  if (!alphaVantageKey) {
    notes.push("ALPHA_VANTAGE_API_KEY missing: sentiment/news signals disabled.");
  }

  const universeResult = await getActiveStockUniverse();
  if (!universeResult.ok) {
    return {
      ok: false,
      error: universeResult.error || "Failed loading stock universe.",
      setupHint: "Set ALPHA_VANTAGE_API_KEY to enable LISTING_STATUS universe fetch."
    };
  }

  const universe = universeResult.symbols || [];
  if (universe.length === 0) {
    return { ok: false, error: "No symbols found in active stock universe." };
  }

  const slice = getUniverseSlice(universe, cfg.scanUniverse);
  const snapshots = await runTasksWithConcurrency(slice, 5, async (entry) => {
    const quoteResult = await twelveDataQuery("quote", { symbol: entry.symbol });
    if (!quoteResult.ok) {
      return { ok: false, symbol: entry.symbol, error: quoteResult.error || "quote error" };
    }

    const q = quoteResult.data;
    const price = toNumber(q.close);
    const changePct = toNumber(q.percent_change);
    const volume = toNumber(q.volume);
    const avgVolume = toNumber(q.average_volume);
    if (price === null || volume === null) {
      return { ok: false, symbol: entry.symbol, error: "missing quote fields" };
    }

    const rvol =
      avgVolume !== null && avgVolume > 0
        ? volume / avgVolume
        : null;
    const dollarVolume = price * volume;

    return {
      ok: true,
      symbol: entry.symbol,
      name: q.name || entry.name || "",
      exchange: q.exchange || entry.exchange || "",
      price,
      changePct,
      volume,
      avgVolume,
      rvol,
      dollarVolume
    };
  });

  const quoteSnapshots = snapshots
    .filter((s) => s && s.ok)
    .filter((s) => s.price !== null && s.price > 0);

  if (quoteSnapshots.length === 0) {
    return { ok: false, error: "No valid quote snapshots returned for this scan pass." };
  }

  const sortedPrices = quoteSnapshots
    .map((s) => s.price)
    .filter((v) => Number.isFinite(v))
    .sort((a, b) => a - b);

  const p35 = percentile(sortedPrices, 0.35);
  let inferredPennyMaxPrice =
    cfg.maxPrice !== null
      ? cfg.maxPrice
      : clamp((p35 ?? 5) * 1.1, 0.5, 8);
  inferredPennyMaxPrice = round(inferredPennyMaxPrice, 4);

  const pennyPool = quoteSnapshots
    .filter((s) => s.price >= cfg.minPrice && s.price <= inferredPennyMaxPrice)
    .filter((s) => (cfg.minDollarVolume === null ? true : s.dollarVolume >= cfg.minDollarVolume))
    .filter((s) => {
      if (cfg.minRvol === null) return true;
      if (s.rvol === null) return false;
      return s.rvol >= cfg.minRvol;
    })
    .map((s) => ({ ...s, ...computePennyPreScore(s) }))
    .sort((a, b) => b.preScore - a.preScore);

  let candidates = pennyPool;
  if (candidates.length === 0) {
    notes.push("No symbols matched the inferred penny threshold; fallback to lowest-priced symbols in this scan pass.");
    candidates = quoteSnapshots
      .slice()
      .sort((a, b) => a.price - b.price)
      .slice(0, Math.min(25, quoteSnapshots.length))
      .map((s) => ({ ...s, ...computePennyPreScore(s) }))
      .sort((a, b) => b.preScore - a.preScore);
  }

  const preselected = candidates.slice(0, Math.max(cfg.limit, cfg.deepDive));
  const deepDiveTargets = preselected.slice(0, cfg.deepDive);

  const deepDiveMap = new Map();
  if (deepDiveTargets.length > 0) {
    const deepResults = await runTasksWithConcurrency(deepDiveTargets, 2, async (item) => {
      const analysis = await analyzeTicker(item.symbol, { includeSentiment: true, includeTechnicals: true });
      return { symbol: item.symbol, analysis };
    });
    deepResults.forEach((r) => {
      if (r?.symbol) deepDiveMap.set(r.symbol, r.analysis);
    });
  }

  const merged = preselected.slice(0, cfg.limit).map((item) => {
    const analysis = deepDiveMap.get(item.symbol);
    const sentimentScore = toNumber(analysis?.sentiment?.normalizedScore);
    const sentimentComponent = sentimentScore === null ? 0.5 : clamp((sentimentScore + 1) / 2, 0, 1);
    const techScore = toNumber(analysis?.technicals?.score);
    const techComponent = techScore === null ? clamp(item.preScore, 0, 1) : clamp((techScore + 1) / 2, 0, 1);
    const finalScore = clamp(item.preScore * 0.55 + sentimentComponent * 0.25 + techComponent * 0.2, 0, 1);

    let signal = "HOLD";
    if (
      finalScore >= 0.72 &&
      (item.changePct ?? 0) >= 0 &&
      (item.rvol ?? 0) >= 2 &&
      (analysis?.sentiment?.bias || "neutral") !== "bearish"
    ) {
      signal = "BUY";
    } else if (finalScore < 0.4 || (item.changePct ?? 0) < -6) {
      signal = "SELL";
    }

    const confidence = Math.round(clamp(40 + finalScore * 50 + (analysis?.sentiment ? 5 : 0), 30, 95));
    return {
      symbol: item.symbol,
      price: toFixedOrDash(item.price, 3),
      changePct: `${toFixedOrDash(item.changePct, 2)}%`,
      rvol: toFixedOrDash(item.rvol, 2),
      dollarVolM: toFixedOrDash(item.dollarVolume / 1e6, 2),
      sentiment: analysis?.sentiment?.bias || "n/a",
      trend: analysis?.technicals?.bias || "n/a",
      signal,
      confidence: `${confidence}%`,
      finalScore: round(finalScore, 4)
    };
  });

  const summary = { BUY: 0, HOLD: 0, SELL: 0 };
  merged.forEach((row) => {
    if (summary[row.signal] !== undefined) summary[row.signal] += 1;
  });

  if (cfg.deepDive < cfg.limit) {
    notes.push(`Deep analysis applied to top ${cfg.deepDive} rows due API constraints.`);
  }
  if (universeResult.cached) {
    notes.push("Universe cache reused.");
  }

  if (
    cfg.userProvidedFilters.minPrice ||
    cfg.userProvidedFilters.maxPrice ||
    cfg.userProvidedFilters.minDollarVolume ||
    cfg.userProvidedFilters.minRvol
  ) {
    notes.push("User filter overrides applied.");
  }

  return {
    ok: true,
    asOfUtc: new Date().toISOString(),
    scanConfig: cfg,
    inferredPennyMaxPrice,
    universeSize: universe.length,
    symbolsScanned: slice.length,
    candidatesFound: candidates.length,
    items: merged,
    summary,
    notes
  };
}

async function twelveDataQuery(path, params) {
  if (!twelveDataKey) {
    return { ok: false, error: "Missing TWELVE_DATA_API_KEY in .env." };
  }

  const query = new URLSearchParams({ apikey: twelveDataKey, ...params });
  const url = `https://api.twelvedata.com/${path.replace(/^\/+/, "")}?${query.toString()}`;
  const result = await cachedJsonFetch(url);
  if (!result.ok) return result;

  const data = result.data;
  if (String(data.status || "").toLowerCase() === "error") {
    return { ok: false, error: `Twelve Data error: ${data.message || "unknown error"}` };
  }

  return { ok: true, data };
}

function computePriceMetrics(payload) {
  const series = payload["Time Series (Daily)"];
  if (!series || typeof series !== "object") {
    return { ok: false, error: "Price series unavailable for this ticker." };
  }

  const rows = Object.entries(series)
    .map(([date, values]) => ({ date, close: toNumber(values["4. close"]) }))
    .filter((row) => row.close !== null)
    .sort((a, b) => b.date.localeCompare(a.date));

  if (rows.length < 2) {
    return { ok: false, error: "Not enough daily price history." };
  }

  const closes = rows.map((r) => r.close);
  const latestClose = closes[0];
  const previousClose = closes[1];
  const close5 = closes[5] ?? null;
  const close20 = closes[20] ?? null;

  const pctChange = (a, b) => (a !== null && b !== null && b !== 0 ? ((a - b) / b) * 100 : null);
  const change1dPct = pctChange(latestClose, previousClose);
  const change5dPct = pctChange(latestClose, close5);
  const change20dPct = pctChange(latestClose, close20);
  const sma20 = closes.length >= 20 ? closes.slice(0, 20).reduce((sum, v) => sum + v, 0) / 20 : null;

  let score = 0;
  if (change1dPct !== null) score += change1dPct > 0 ? 0.1 : -0.1;
  if (change5dPct !== null) score += change5dPct > 0 ? 0.3 : -0.3;
  if (change20dPct !== null) score += change20dPct > 0 ? 0.2 : -0.2;
  if (sma20 !== null) score += latestClose > sma20 ? 0.3 : -0.3;
  score = clamp(score, -1, 1);

  let bias = "neutral";
  if (score >= 0.25) bias = "bullish";
  else if (score <= -0.25) bias = "bearish";

  return {
    ok: true,
    data: {
      source: "alpha_vantage_daily",
      latestDate: rows[0].date,
      latestClose: round(latestClose, 4),
      previousClose: round(previousClose, 4),
      change1dPct: round(change1dPct, 3),
      change5dPct: round(change5dPct, 3),
      change20dPct: round(change20dPct, 3),
      sma20: round(sma20, 4),
      bias,
      score: round(score, 3),
      summary:
        `Daily trend ${bias}; 1D ${round(change1dPct, 3) ?? "n/a"}%, ` +
        `5D ${round(change5dPct, 3) ?? "n/a"}%, 20D ${round(change20dPct, 3) ?? "n/a"}%.`
    }
  };
}

function computeTwelveRealtimeMetrics(quotePayload, intradayPayload) {
  const values = Array.isArray(intradayPayload.values) ? intradayPayload.values : [];
  if (values.length < 6) {
    return { ok: false, error: "Not enough 1-minute bars from Twelve Data for realtime analysis." };
  }

  const closes = values
    .map((row) => toNumber(row.close))
    .filter((v) => v !== null);
  const volumes = values
    .map((row) => toNumber(row.volume))
    .filter((v) => v !== null);

  if (closes.length < 6) {
    return { ok: false, error: "Intraday close data is incomplete for realtime analysis." };
  }

  const latestClose = toNumber(quotePayload.close) ?? closes[0];
  const previousClose = toNumber(quotePayload.previous_close) ?? closes[1] ?? null;

  const pctChange = (a, b) => (a !== null && b !== null && b !== 0 ? ((a - b) / b) * 100 : null);
  const changeFromPrevClosePct =
    toNumber(quotePayload.percent_change) ?? pctChange(latestClose, previousClose);
  const change5BarPct = pctChange(latestClose, closes[5] ?? null);
  const change20BarPct = pctChange(latestClose, closes[20] ?? null);
  const sma20Bars = closes.length >= 20 ? closes.slice(0, 20).reduce((s, v) => s + v, 0) / 20 : null;

  const latestVol = volumes[0] ?? null;
  const priorWindow = volumes.slice(1, 31).filter((v) => v > 0);
  const avgVolPrior30 =
    priorWindow.length > 0
      ? priorWindow.reduce((sum, v) => sum + v, 0) / priorWindow.length
      : null;
  const volumeSpikeRatio1m =
    latestVol !== null && avgVolPrior30 !== null && avgVolPrior30 > 0
      ? latestVol / avgVolPrior30
      : null;

  let score = 0;
  if (changeFromPrevClosePct !== null) score += changeFromPrevClosePct > 0 ? 0.2 : -0.2;
  if (change5BarPct !== null) score += change5BarPct > 0 ? 0.2 : -0.2;
  if (change20BarPct !== null) score += change20BarPct > 0 ? 0.2 : -0.2;
  if (sma20Bars !== null) score += latestClose > sma20Bars ? 0.2 : -0.2;
  if (volumeSpikeRatio1m !== null && volumeSpikeRatio1m >= 1.8) {
    score += change5BarPct !== null && change5BarPct >= 0 ? 0.2 : -0.2;
  }
  score = clamp(score, -1, 1);

  let bias = "neutral";
  if (score >= 0.25) bias = "bullish";
  else if (score <= -0.25) bias = "bearish";

  const ts =
    values[0]?.datetime ||
    quotePayload.datetime ||
    quotePayload.timestamp ||
    null;

  return {
    ok: true,
    data: {
      source: "twelve_data_realtime",
      latestTimestamp: ts,
      latestClose: round(latestClose, 4),
      previousClose: round(previousClose, 4),
      changeFromPrevClosePct: round(changeFromPrevClosePct, 3),
      change5BarPct: round(change5BarPct, 3),
      change20BarPct: round(change20BarPct, 3),
      sma20Bars: round(sma20Bars, 4),
      latestVolume1m: round(latestVol, 4),
      avgVolumePrior30Bars: round(avgVolPrior30, 4),
      volumeSpikeRatio1m: round(volumeSpikeRatio1m, 3),
      bias,
      score: round(score, 3),
      summary:
        `Realtime 1m trend ${bias}; prev-close ${round(changeFromPrevClosePct, 3) ?? "n/a"}%, ` +
        `5-bar ${round(change5BarPct, 3) ?? "n/a"}%, volume spike ${round(volumeSpikeRatio1m, 3) ?? "n/a"}x.`
    }
  };
}

function summarizeSentiment(payload, marketSymbol) {
  const feed = Array.isArray(payload.feed) ? payload.feed : [];
  if (feed.length === 0) {
    return { ok: false, error: "No recent news items found for this ticker." };
  }

  const symbol = marketSymbol.toUpperCase();
  const scores = [];
  const recentHeadlines = [];
  for (const item of feed.slice(0, 20)) {
    let score = toNumber(item.overall_sentiment_score);

    if (Array.isArray(item.ticker_sentiment)) {
      const match = item.ticker_sentiment.find(
        (entry) => String(entry.ticker || "").toUpperCase() === symbol
      );
      if (match) {
        const tickerScore = toNumber(match.ticker_sentiment_score);
        if (tickerScore !== null) score = tickerScore;
      }
    }

    if (score !== null) scores.push(score);
    if (recentHeadlines.length < 5) {
      recentHeadlines.push({
        title: item.title || "Untitled",
        source: item.source || "Unknown source",
        timePublished: item.time_published || null,
        sentimentLabel: item.overall_sentiment_label || null
      });
    }
  }

  if (scores.length === 0) {
    return { ok: false, error: "News was returned, but sentiment scores were missing." };
  }

  const averageRawScore = scores.reduce((sum, v) => sum + v, 0) / scores.length;
  const normalizedScore = clamp(averageRawScore / 0.35, -1, 1);

  let bias = "neutral";
  if (normalizedScore >= 0.2) bias = "bullish";
  else if (normalizedScore <= -0.2) bias = "bearish";

  return {
    ok: true,
    data: {
      totalNewsItems: feed.length,
      newsItemsAnalyzed: scores.length,
      averageRawScore: round(averageRawScore, 4),
      normalizedScore: round(normalizedScore, 3),
      bias,
      recentHeadlines
    }
  };
}

function buildRecommendation(sentiment, technicals) {
  const sentimentScore = sentiment ? sentiment.normalizedScore : 0;
  const technicalScore = technicals ? technicals.score : 0;
  const combinedScore = clamp(sentimentScore * 0.6 + technicalScore * 0.4, -1, 1);

  let action = "hold_bias";
  if (combinedScore >= 0.35) action = "buy_bias";
  else if (combinedScore <= -0.35) action = "sell_bias";

  let confidencePct = 45 + Math.abs(combinedScore) * 35;
  if (sentiment?.newsItemsAnalyzed >= 8) confidencePct += 8;
  if (!sentiment || !technicals) confidencePct -= 12;
  confidencePct = Math.round(clamp(confidencePct, 30, 90));

  const reasons = [];
  if (sentiment) {
    reasons.push(`News sentiment bias is ${sentiment.bias} (score ${sentiment.normalizedScore}).`);
  } else {
    reasons.push("News sentiment unavailable.");
  }
  if (technicals) {
    reasons.push(technicals.summary || `Price trend is ${technicals.bias}.`);
  } else {
    reasons.push("Price trend data unavailable.");
  }

  return {
    action,
    confidencePct,
    combinedScore: round(combinedScore, 3),
    reasons
  };
}

async function analyzeTicker(tickerInput, options = {}) {
  const marketSymbol = normalizeMarketSymbol(tickerInput);
  if (!marketSymbol) {
    return { ok: false, error: "Ticker is required (e.g., PLTR or PLTR_US_EQ)." };
  }

  const includeSentiment = options.includeSentiment !== false;
  const includeTechnicals = options.includeTechnicals !== false;
  const caveats = [];
  let sentiment = null;
  let technicals = null;
  let sentimentProvider = null;
  let technicalProvider = null;

  if (includeSentiment && alphaVantageKey) {
    const newsResult = await alphaVantageQuery("NEWS_SENTIMENT", {
      tickers: marketSymbol,
      sort: "LATEST",
      limit: "20"
    });
    if (newsResult.ok) {
      const parsed = summarizeSentiment(newsResult.data, marketSymbol);
      if (parsed.ok) {
        sentiment = parsed.data;
        sentimentProvider = "alpha_vantage";
      } else {
        caveats.push(parsed.error);
      }
    } else {
      caveats.push(newsResult.error);
    }
  } else {
    caveats.push(
      includeSentiment
        ? "News sentiment unavailable (set ALPHA_VANTAGE_API_KEY)."
        : "News sentiment skipped for this request."
    );
  }

  if (includeTechnicals && twelveDataKey) {
    const [quoteResult, intradayResult] = await Promise.all([
      twelveDataQuery("quote", { symbol: marketSymbol }),
      twelveDataQuery("time_series", {
        symbol: marketSymbol,
        interval: "1min",
        outputsize: "120"
      })
    ]);

    if (quoteResult.ok && intradayResult.ok) {
      const parsed = computeTwelveRealtimeMetrics(quoteResult.data, intradayResult.data);
      if (parsed.ok) {
        technicals = parsed.data;
        technicalProvider = "twelve_data";
      } else {
        caveats.push(parsed.error);
      }
    } else {
      if (!quoteResult.ok) caveats.push(quoteResult.error);
      if (!intradayResult.ok) caveats.push(intradayResult.error);
    }
  } else if (includeTechnicals) {
    caveats.push("Realtime technicals unavailable (set TWELVE_DATA_API_KEY).");
  }

  if (includeTechnicals && !technicals && alphaVantageKey) {
    const priceResult = await alphaVantageQuery("TIME_SERIES_DAILY", {
      symbol: marketSymbol,
      outputsize: "compact"
    });
    if (priceResult.ok) {
      const parsed = computePriceMetrics(priceResult.data);
      if (parsed.ok) {
        technicals = parsed.data;
        technicalProvider = "alpha_vantage";
      } else {
        caveats.push(parsed.error);
      }
    } else {
      caveats.push(priceResult.error);
    }
  }

  if (!sentiment && !technicals) {
    return {
      ok: false,
      error: "Analysis data unavailable for this ticker.",
      marketSymbol,
      details: caveats,
      setupHint:
        "Set TWELVE_DATA_API_KEY (realtime technicals) and/or ALPHA_VANTAGE_API_KEY (news sentiment) in .env and retry."
    };
  }

  const recommendation = buildRecommendation(sentiment, technicals);
  caveats.push("Educational analysis only; not financial advice.");

  return {
    ok: true,
    tickerInput,
    marketSymbol,
    asOfUtc: new Date().toISOString(),
    dataProviders: {
      sentiment: sentimentProvider,
      technicals: technicalProvider
    },
    recommendation,
    sentiment,
    technicals,
    caveats
  };
}

async function getEarningsCalendar(dateInput, limitInput) {
  const targetDate = normalizeIsoDateInput(dateInput) || getCurrentIsoDateUtc();
  const limit =
    Number.isFinite(Number(limitInput)) && Number(limitInput) > 0
      ? Math.min(200, Math.floor(Number(limitInput)))
      : 60;

  const csvResult = await alphaVantageCsvQuery("EARNINGS_CALENDAR", { horizon: "3month" });
  if (!csvResult.ok) {
    return {
      ok: false,
      error: csvResult.error || "Failed to load earnings calendar.",
      setupHint: "Set ALPHA_VANTAGE_API_KEY in .env and retry."
    };
  }

  const rows = csvResult.rows || [];
  if (rows.length === 0) {
    return {
      ok: false,
      error: "Earnings calendar returned no rows.",
      targetDate
    };
  }

  const itemsForDate = rows
    .filter((row) => normalizeIsoDateInput(row.reportDate) === targetDate)
    .map((row) => ({
      symbol: row.symbol || null,
      name: row.name || null,
      reportDate: normalizeIsoDateInput(row.reportDate) || row.reportDate || null,
      fiscalDateEnding: normalizeIsoDateInput(row.fiscalDateEnding) || row.fiscalDateEnding || null,
      estimate: row.estimate || null,
      currency: row.currency || null
    }))
    .filter((row) => row.symbol)
    .sort((a, b) => String(a.symbol).localeCompare(String(b.symbol)));

  const limitedItems = itemsForDate.slice(0, limit);
  return {
    ok: true,
    source: "alpha_vantage_earnings_calendar",
    targetDate,
    totalForDate: itemsForDate.length,
    returned: limitedItems.length,
    truncated: itemsForDate.length > limitedItems.length,
    items: limitedItems
  };
}

async function t212(method, path, body) {
  let res;
  try {
    res = await fetch(`${baseUrl}/${path.replace(/^\/+/, "")}`, {
      method,
      headers: {
        Authorization: authHeader,
        ...(body ? { "Content-Type": "application/json" } : {})
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: createAbortSignal(fetchTimeoutMs)
    });
  } catch (err) {
    const isTimeout = err?.name === "TimeoutError" || err?.name === "AbortError";
    return {
      ok: false,
      status: 502,
      error: isTimeout ? "Trading 212 request timed out." : "Trading 212 request failed."
    };
  }

  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }

  return { ok: res.ok, status: res.status, data };
}

const tools = [
  {
    type: "function",
    name: "get_balance",
    description: "Get account summary and balance.",
    parameters: { type: "object", properties: {}, additionalProperties: false }
  },
  {
    type: "function",
    name: "get_positions",
    description: "Get open positions.",
    parameters: { type: "object", properties: {}, additionalProperties: false }
  },
  {
    type: "function",
    name: "get_open_orders",
    description: "Get currently open orders.",
    parameters: { type: "object", properties: {}, additionalProperties: false }
  },
  {
    type: "function",
    name: "get_earnings_calendar",
    description:
      "Get earnings calendar entries for a specific date (default today). Uses Alpha Vantage earnings calendar.",
    parameters: {
      type: "object",
      properties: {
        date: {
          type: "string",
          description: "Date in YYYY-MM-DD format. If omitted, uses today's UTC date."
        },
        limit: {
          type: "number",
          description: "Maximum results to return (default 60, max 200)."
        }
      },
      additionalProperties: false
    }
  },
  {
    type: "function",
    name: "scan_penny_opportunities",
    description:
      "Scan US penny stocks for liquidity spikes and breakout potential using price, volume, relative volume, trend and sentiment.",
    parameters: {
      type: "object",
      properties: {
        minPrice: { type: "number" },
        maxPrice: { type: "number" },
        minDollarVolume: { type: "number" },
        minRvol: { type: "number" },
        limit: { type: "number" },
        scanUniverse: { type: "number" },
        deepDive: { type: "number" }
      },
      additionalProperties: false
    }
  },
  {
    type: "function",
    name: "analyze_ticker",
    description:
      "Analyze a ticker using realtime trend/volume (via Twelve Data when available) plus sentiment and return a risk-aware buy/hold/sell bias.",
    parameters: {
      type: "object",
      properties: {
        ticker: { type: "string" }
      },
      required: ["ticker"],
      additionalProperties: false
    }
  },
  {
    type: "function",
    name: "place_market_order",
    description: "Place market order. quantity > 0 buy, quantity < 0 sell.",
    parameters: {
      type: "object",
      properties: {
        ticker: { type: "string" },
        quantity: { type: "number" }
      },
      required: ["ticker", "quantity"],
      additionalProperties: false
    }
  },
  {
    type: "function",
    name: "cancel_order",
    description: "Cancel an order by orderId.",
    parameters: {
      type: "object",
      properties: {
        orderId: { type: "string" }
      },
      required: ["orderId"],
      additionalProperties: false
    }
  }
];

async function runTool(name, args, allowExecution) {
  const validation = validateToolArgs(name, args);
  if (!validation.ok) {
    return { ok: false, error: validation.error };
  }
  const safeArgs = validation.args || {};

  if (name === "get_balance") return t212("GET", "equity/account/summary");
  if (name === "get_positions") return t212("GET", "equity/positions");
  if (name === "get_open_orders") return t212("GET", "equity/orders");
  if (name === "get_earnings_calendar") return getEarningsCalendar(safeArgs.date, safeArgs.limit);
  if (name === "scan_penny_opportunities") return scanPennyOpportunities(safeArgs || {});
  if (name === "analyze_ticker") return analyzeTicker(safeArgs.ticker);

  if (name === "place_market_order") {
    if (!allowExecution) {
      return {
        ok: false,
        blocked: true,
        reason: "Execution blocked. Re-send with message starting: CONFIRM:"
      };
    }
    return t212("POST", "equity/orders/market", {
      ticker: safeArgs.ticker,
      quantity: safeArgs.quantity
    });
  }

  if (name === "cancel_order") {
    if (!allowExecution) {
      return {
        ok: false,
        blocked: true,
        reason: "Execution blocked. Re-send with message starting: CONFIRM:"
      };
    }
    return t212("DELETE", `equity/orders/${encodeURIComponent(safeArgs.orderId)}`);
  }

  return { ok: false, error: `Unknown tool: ${name}` };
}

app.get("/health", (_req, res) => {
  const response = {
    ok: true,
    serverDateUtc: getCurrentIsoDateUtc(),
    authRequired: requireAppAuth
  };

  if (!requireAppAuth || isAuthorizedRequest(_req)) {
    response.env = envName;
    response.analysisProviders = {
      alphaVantage: Boolean(alphaVantageKey),
      twelveData: Boolean(twelveDataKey)
    };
    response.analysisReady = Boolean(alphaVantageKey || twelveDataKey);
    response.earningsCalendarReady = Boolean(alphaVantageKey);
    response.pennyScannerReady = Boolean(alphaVantageKey && twelveDataKey);
  }

  res.json(response);
});

function renderHomePage(cspNonce) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>T212 Demo Assistant</title>
  <style nonce="${cspNonce}">
    :root {
      --bg: #0f172a;
      --panel: #111827;
      --panel-2: #1f2937;
      --text: #e5e7eb;
      --muted: #9ca3af;
      --accent: #22c55e;
      --danger: #ef4444;
      --border: #334155;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Segoe UI, Arial, sans-serif;
      background: radial-gradient(circle at top, #1e293b 0%, #0f172a 45%);
      color: var(--text);
      min-height: 100vh;
      padding: 16px;
    }
    .wrap {
      max-width: min(96vw, 1580px);
      margin: 0 auto;
    }
    .card {
      background: linear-gradient(180deg, var(--panel) 0%, #0b1220 100%);
      border: 1px solid var(--border);
      border-radius: 14px;
      overflow: hidden;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
    }
    .head {
      padding: 14px 16px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .title {
      margin: 0;
      font-size: 16px;
      font-weight: 700;
    }
    .status {
      font-size: 12px;
      color: #052e16;
      background: var(--accent);
      border-radius: 999px;
      padding: 4px 10px;
      font-weight: 700;
    }
    .hint {
      padding: 10px 16px;
      font-size: 13px;
      color: var(--muted);
      border-bottom: 1px solid var(--border);
      background: rgba(31, 41, 55, 0.55);
    }
    .hint b {
      color: #fca5a5;
      font-weight: 700;
    }
    .quick {
      padding: 10px 16px;
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      border-bottom: 1px solid var(--border);
    }
    .quick button {
      border: 1px solid #475569;
      background: #1e293b;
      color: #dbeafe;
      border-radius: 8px;
      padding: 8px 10px;
      font-size: 12px;
      cursor: pointer;
    }
    .quick button:hover { background: #273449; }
    #chat {
      height: 70vh;
      min-height: 620px;
      overflow-y: auto;
      overflow-x: hidden;
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .msg {
      max-width: 85%;
      border-radius: 10px;
      padding: 10px 12px;
      white-space: pre-wrap;
      line-height: 1.45;
      border: 1px solid var(--border);
    }
    .msg.user {
      align-self: flex-end;
      background: #0b3b2a;
      border-color: #14532d;
    }
    .msg.assistant {
      align-self: flex-start;
      background: var(--panel-2);
      font-family: ui-monospace, "Cascadia Mono", "Consolas", "Courier New", monospace;
      max-width: 100%;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      word-break: break-word;
      line-height: 1.5;
    }
    .msg.assistant.table-output {
      white-space: pre;
      overflow-x: auto;
      overflow-y: visible;
      width: 100%;
      min-width: 100%;
      word-break: normal;
      overflow-wrap: normal;
    }
    .msg.error {
      align-self: flex-start;
      background: #3f1d1d;
      border-color: #7f1d1d;
      color: #fecaca;
    }
    .foot {
      border-top: 1px solid var(--border);
      padding: 12px;
      display: grid;
      grid-template-columns: 1fr auto;
      gap: 10px;
    }
    #input {
      width: 100%;
      resize: none;
      min-height: 58px;
      max-height: 180px;
      border-radius: 10px;
      border: 1px solid #475569;
      background: #0b1220;
      color: var(--text);
      padding: 10px;
      font-family: inherit;
      font-size: 14px;
    }
    #send {
      border: 1px solid #166534;
      background: #16a34a;
      color: #04130b;
      font-weight: 700;
      border-radius: 10px;
      padding: 0 16px;
      cursor: pointer;
      min-width: 94px;
    }
    #send[disabled] {
      opacity: 0.6;
      cursor: not-allowed;
    }

    @media (max-width: 900px) {
      body { padding: 10px; }
      .wrap { max-width: 100%; }
      #chat {
        height: 62vh;
        min-height: 460px;
      }
      .msg {
        max-width: 100%;
      }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <div class="head">
        <h1 class="title">Trading 212 Demo Assistant</h1>
        <span class="status">DEMO ONLY</span>
      </div>
      <div class="hint">
        Trades/cancels require confirmation. Start your message with <b>CONFIRM:</b> to execute.
      </div>
      <div class="quick">
        <button data-msg="What is my balance?">Balance</button>
        <button data-msg="Show my positions">Positions</button>
        <button data-msg="Show my open orders">Open orders</button>
        <button data-msg="What stocks have earnings today?">Earnings table</button>
        <button data-msg="Scan penny stocks with liquidity spikes and show top 10 opportunities">Penny scanner</button>
        <button data-msg="List all your capabilities">List all your capabilities</button>
        <button data-msg="Buy 1 share of PLTR_US_EQ">Propose buy 1 PLTR</button>
        <button data-msg="CONFIRM: Buy 1 share of PLTR_US_EQ">Confirm buy 1 PLTR</button>
      </div>
      <div id="chat"></div>
      <div class="foot">
        <textarea id="input" placeholder="Ask a question or request an action..."></textarea>
        <button id="send">Send</button>
      </div>
    </div>
  </div>

  <script nonce="${cspNonce}">
    const chatEl = document.getElementById("chat");
    const inputEl = document.getElementById("input");
    const sendEl = document.getElementById("send");

    function addMessage(kind, text) {
      const el = document.createElement("div");
      el.className = "msg " + kind;
      const isTableLike =
        kind === "assistant" &&
        /\\|/.test(text) &&
        /-+\\+-+/.test(text) &&
        String(text || "").split("\\n").length >= 4;
      if (isTableLike) {
        el.classList.add("table-output");
      }
      el.textContent = text;
      chatEl.appendChild(el);
      chatEl.scrollTop = chatEl.scrollHeight;
    }

    async function sendMessage(message) {
      const text = (message || "").trim();
      if (!text) return;
      addMessage("user", text);
      inputEl.value = "";
      sendEl.disabled = true;
      sendEl.textContent = "Sending...";
      try {
        const res = await fetch("/chat", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ message: text })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          addMessage("error", "Error: " + (data.error || ("HTTP " + res.status)));
        } else {
          addMessage("assistant", data.reply || "(No reply)");
        }
      } catch (err) {
        addMessage("error", "Network error: " + err.message);
      } finally {
        sendEl.disabled = false;
        sendEl.textContent = "Send";
        inputEl.focus();
      }
    }

    sendEl.addEventListener("click", () => sendMessage(inputEl.value));
    inputEl.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        sendMessage(inputEl.value);
      }
    });

    document.querySelectorAll(".quick button").forEach((btn) => {
      btn.addEventListener("click", () => sendMessage(btn.getAttribute("data-msg")));
    });

    addMessage("assistant", "Ready. Ask for balance, positions, open orders, earnings table, or a penny-stock liquidity scan with BUY/HOLD/SELL suggestions.");
  </script>
</body>
</html>`;
}

app.get("/", requireAppAuthMiddleware, (_req, res) => {
  const cspNonce = createCspNonce();
  res.set("Content-Security-Policy", buildCspHeader(cspNonce));
  res.type("html").send(renderHomePage(cspNonce));
});


app.post("/chat", requireAppAuthMiddleware, async (req, res) => {
  try {
    if (!enforceOriginIfConfigured(req, res)) return;
    if (!req.is("application/json")) {
      return res
        .status(415)
        .json({ error: "Content-Type must be application/json", requestId: req.requestId });
    }
    if (!enforceRateLimit(req, res, "chat", chatRateLimiter)) return;

    const messageValidation = validateMessageInput(req.body?.message);
    if (!messageValidation.ok) {
      return res
        .status(messageValidation.status)
        .json({ error: messageValidation.error, requestId: req.requestId });
    }
    const message = messageValidation.message;

    if (isEarningsCalendarIntent(message)) {
      const requestedDate = extractEarningsDateFromMessage(message);
      const requestedLimit = extractResultLimitFromMessage(message);
      const reply = await buildEarningsSuggestionTableReply(requestedDate, requestedLimit);
      return res.json({ reply });
    }

    if (isPennyScannerIntent(message)) {
      const params = extractPennyScanParamsFromMessage(message);
      const scan = await scanPennyOpportunities(params);
      const reply = formatPennyScanReply(scan);
      return res.json({ reply });
    }

    const allowExecution = /^confirm\s*:/i.test(message);
    if (allowExecution && !enforceRateLimit(req, res, "execution", executionRateLimiter)) return;
    const todayUtc = getCurrentIsoDateUtc();

    let response = await openai.responses.create({
      model,
      input: [
        {
          role: "system",
          content:
            `Today's UTC date is ${todayUtc}. ` +
            "You are a Trading 212 demo assistant. Use tools for facts. Use get_earnings_calendar for earnings-date questions, scan_penny_opportunities for penny-stock/liquidity-spike scans, and analyze_ticker for single-ticker market analysis. Never assume balances. Never invent tickers, quantities, dates, order IDs, or credentials. " +
            "For trade/cancel actions, only proceed when the user message starts with CONFIRM: and the request provides exact order details."
        },
        { role: "user", content: message }
      ],
      tools
    });

    for (let i = 0; i < 6; i++) {
      const calls = (response.output || []).filter((x) => x.type === "function_call");
      if (!calls.length) break;

      const outputs = [];
      for (const call of calls) {
        let args = {};
        try { args = JSON.parse(call.arguments || "{}"); } catch {}
        const result = await runTool(call.name, args, allowExecution);
        outputs.push({
          type: "function_call_output",
          call_id: call.call_id,
          output: JSON.stringify(result)
        });
      }

      response = await openai.responses.create({
        model,
        previous_response_id: response.id,
        input: outputs
      });
    }

    res.json({ reply: response.output_text || "No response text." });
  } catch (err) {
    logUnexpectedError(req, err);
    res.status(500).json(toSafeServerErrorPayload(req));
  }
});

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);

  if (err?.type === "entity.too.large") {
    return res.status(413).json({ error: "Request body too large", requestId: req.requestId });
  }

  if (err instanceof SyntaxError && Object.prototype.hasOwnProperty.call(err, "body")) {
    return res.status(400).json({ error: "Invalid JSON body", requestId: req.requestId });
  }

  logUnexpectedError(req, err);
  return res.status(500).json(toSafeServerErrorPayload(req));
});

function startServer(override = {}) {
  const listenPort = override.port ?? port;
  const listenHost = override.host ?? host;
  const server = app.listen(listenPort, listenHost, () => {
    const address = server.address();
    const actualPort =
      address && typeof address === "object" && address.port ? address.port : listenPort;
    console.log(`t212-assistant listening on http://${listenHost}:${actualPort}`);
  });
  return server;
}

module.exports = {
  app,
  buildCspHeader,
  createRateLimiter,
  enforceOriginIfConfigured,
  isAuthorizedRequest,
  renderHomePage,
  requireAppAuth,
  safeTokenEquals,
  startServer,
  validateMessageInput,
  validateOrderId,
  validateOrderQuantity,
  validateTickerArgument,
  validateToolArgs
};

if (require.main === module) {
  startServer();
}
