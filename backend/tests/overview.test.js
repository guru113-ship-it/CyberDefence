const assert = require("node:assert/strict");
const test = require("node:test");

const overview = require("../routes/overview");

function jsonResponse(payload, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => JSON.stringify(payload),
  };
}

function routeHandler(router) {
  const layer = router.stack.find((item) => item.route?.path === "/summary");
  assert.ok(layer, "overview summary route must be registered");
  return layer.route.stack[0].handle;
}

function fakeResponse() {
  return {
    statusCode: 200,
    headers: {},
    body: null,
    set(key, value) {
      this.headers[key] = value;
      return this;
    },
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(payload) {
      this.body = payload;
      return this;
    },
  };
}

test("sanitizeRange allow-lists supported windows", () => {
  assert.equal(overview.sanitizeRange("1h"), "1h");
  assert.equal(overview.sanitizeRange("7d"), "7d");
  assert.equal(overview.sanitizeRange("30d"), "24h");
  assert.equal(overview.sanitizeRange("../../admin"), "24h");
  assert.equal(overview.sanitizeRange(undefined), "24h");
});

test("buildUpstreamUrl targets only the overview endpoint", () => {
  const url = overview.buildUpstreamUrl("http://ai-service:8000/", "6h");
  assert.equal(url.pathname, "/api/v1/overview/summary");
  assert.equal(url.searchParams.get("range"), "6h");
  assert.equal(url.host, "ai-service:8000");
});

test("fetchOverviewSummary forwards parsed payload", async () => {
  let requestedUrl = null;
  const payload = await overview.fetchOverviewSummary({
    baseUrl: "http://localhost:8000",
    range: "24h",
    fetchImpl: async (url) => {
      requestedUrl = url;
      return jsonResponse({ kpis: { events_detected: { value: 3 } } });
    },
  });
  assert.match(requestedUrl, /range=24h/);
  assert.equal(payload.kpis.events_detected.value, 3);
});

test("fetchOverviewSummary exposes upstream failures", async () => {
  await assert.rejects(
    () =>
      overview.fetchOverviewSummary({
        fetchImpl: async () => jsonResponse({ detail: "AI offline" }, 503),
      }),
    (error) => error.status === 503 && error.code === "AI_SERVICE_ERROR"
  );
});

test("route returns 503 when AI service is unavailable", async () => {
  const router = overview.createOverviewRouter({
    fetchImpl: async () => {
      throw Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" });
    },
  });
  const res = fakeResponse();
  await routeHandler(router)({ query: { range: "24h" } }, res, () => {});
  assert.equal(res.statusCode, 503);
  assert.equal(res.body.error, "Overview service unavailable");
  assert.equal(res.body.code, "ECONNREFUSED");
  assert.equal(res.body.range, "24h");
});

test("route forwards a successful summary and prevents caching", async () => {
  let requestedUrl = null;
  const router = overview.createOverviewRouter({
    fetchImpl: async (url) => {
      requestedUrl = url;
      return jsonResponse({ generated_at: "2026-10-22T12:00:00Z", kpis: {} });
    },
  });
  const res = fakeResponse();
  await routeHandler(router)({ query: { range: "30d" } }, res, () => {});
  assert.match(requestedUrl, /range=24h/);
  assert.equal(res.statusCode, 200);
  assert.equal(res.headers["Cache-Control"], "no-store");
  assert.equal(res.body.generated_at, "2026-10-22T12:00:00Z");
});
