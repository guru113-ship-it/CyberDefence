const express = require("express");

const DEFAULT_AI_SERVICE_URL = process.env.AI_SERVICE_URL || "http://localhost:8000";
const ALLOWED_RANGES = new Set(["1h", "6h", "24h", "7d"]);
const DEFAULT_RANGE = "24h";
const UPSTREAM_TIMEOUT_MS = 8000;

function sanitizeRange(value) {
  const normalized = String(value || "").trim().toLowerCase();
  return ALLOWED_RANGES.has(normalized) ? normalized : DEFAULT_RANGE;
}

function buildUpstreamUrl(baseUrl, range) {
  const base = String(baseUrl || DEFAULT_AI_SERVICE_URL).replace(/\/+$/, "");
  const url = new URL(`${base}/api/v1/overview/summary`);
  url.searchParams.set("range", sanitizeRange(range));
  return url;
}

async function fetchOverviewSummary({
  baseUrl = DEFAULT_AI_SERVICE_URL,
  range = DEFAULT_RANGE,
  fetchImpl = globalThis.fetch,
  timeoutMs = UPSTREAM_TIMEOUT_MS,
} = {}) {
  if (typeof fetchImpl !== "function") {
    const error = new Error("Fetch API is unavailable in this Node runtime.");
    error.code = "FETCH_UNAVAILABLE";
    throw error;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const upstreamUrl = buildUpstreamUrl(baseUrl, range);

  try {
    const response = await fetchImpl(upstreamUrl.toString(), {
      method: "GET",
      headers: { Accept: "application/json", Authorization: "Bearer " + process.env.VIEWER_KEY },
      signal: controller.signal,
    });
    const rawText = await response.text();
    let payload = {};
    if (rawText) {
      try {
        payload = JSON.parse(rawText);
      } catch (error) {
        payload = { detail: rawText.slice(0, 500) };
      }
    }

    if (!response.ok) {
      const upstreamError = new Error(
        payload?.detail || payload?.error || `AI service returned HTTP ${response.status}`
      );
      upstreamError.code = "AI_SERVICE_ERROR";
      upstreamError.status = response.status;
      upstreamError.payload = payload;
      throw upstreamError;
    }

    return payload;
  } catch (error) {
    if (error?.name === "AbortError") {
      const timeoutError = new Error("Overview request timed out.");
      timeoutError.code = "AI_SERVICE_TIMEOUT";
      throw timeoutError;
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function createOverviewRouter({
  aiServiceUrl = DEFAULT_AI_SERVICE_URL,
  fetchImpl = globalThis.fetch,
  timeoutMs = UPSTREAM_TIMEOUT_MS,
} = {}) {
  const router = express.Router();

  router.get("/summary", async (req, res) => {
    const range = sanitizeRange(req.query.range);
    try {
      const summary = await fetchOverviewSummary({
        baseUrl: aiServiceUrl,
        range,
        fetchImpl,
        timeoutMs,
      });
      res.set("Cache-Control", "no-store");
      res.json(summary);
    } catch (error) {
      const timedOut = error?.code === "AI_SERVICE_TIMEOUT";
      res.status(503).json({
        error: "Overview service unavailable",
        code: timedOut ? "AI_SERVICE_TIMEOUT" : error?.code || "AI_SERVICE_UNAVAILABLE",
        detail: error?.message || "Unable to reach the AI service.",
        range,
        timestamp: new Date().toISOString(),
      });
    }
  });

  return router;
}

const router = createOverviewRouter();

module.exports = router;
module.exports.createOverviewRouter = createOverviewRouter;
module.exports.fetchOverviewSummary = fetchOverviewSummary;
module.exports.buildUpstreamUrl = buildUpstreamUrl;
module.exports.sanitizeRange = sanitizeRange;
module.exports.ALLOWED_RANGES = ALLOWED_RANGES;
