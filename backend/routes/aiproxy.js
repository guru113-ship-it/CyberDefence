const express = require("express");
const router = express.Router();
const http = require("http");

const AI_SERVICE_URL = process.env.AI_SERVICE_URL || "http://localhost:8000";

function proxyRequest(req, res, targetPath) {
  const url = new URL(targetPath, AI_SERVICE_URL);
  const options = {
    hostname: url.hostname,
    port: url.port || 8000,
    path: url.pathname + url.search,
    method: req.method,
    headers: { "Content-Type": "application/json" },
  };
  const proxyReq = http.request(options, (proxyRes) => {
    res.status(proxyRes.statusCode);
    proxyRes.pipe(res);
  });
  proxyReq.on("error", () => res.status(503).json({ error: "AI service unavailable" }));
  if (req.body && Object.keys(req.body).length > 0) {
    proxyReq.write(JSON.stringify(req.body));
  }
  proxyReq.end();
}

router.get("/stats", (req, res) => proxyRequest(req, res, "/api/data/stats"));
router.get("/runtime/status", (req, res) => proxyRequest(req, res, "/api/runtime/status"));
router.get("/ml/performance", (req, res) => proxyRequest(req, res, "/api/ml/performance"));
router.get("/rl/stats", (req, res) => proxyRequest(req, res, "/api/rl/stats"));
router.post("/rl/decide", (req, res) => proxyRequest(req, res, "/api/rl/decide"));
router.post("/detect", (req, res) => proxyRequest(req, res, "/api/detect"));
router.post("/simulation/trigger", (req, res) => proxyRequest(req, res, "/api/v1/simulation/trigger"));
router.get("/redteam/simulate", (req, res) => proxyRequest(req, res, "/api/redteam/simulate"));
router.get("/honeypot/stats", (req, res) => proxyRequest(req, res, "/api/honeypot/stats"));
router.get("/trust/scores", (req, res) => proxyRequest(req, res, "/api/trust/scores"));
router.get("/lateral/graph", (req, res) => proxyRequest(req, res, "/api/lateral/graph"));
router.get("/predict/next-target", (req, res) => proxyRequest(req, res, "/api/predict/next-target"));

module.exports = router;
