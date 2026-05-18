const express = require("express");
const router = express.Router();
const { addLog, getLogs } = require("../services/liveStore");

router.get("/", (req, res) => {
  const limit = parseInt(req.query.limit) || 100;
  const level = req.query.level;
  const result = getLogs(limit, level);
  res.json({ logs: result, total: result.length });
});

router.post("/", (req, res) => {
  const log = addLog(req.body || {});
  req.app.get("io")?.emit("log_entry", log);
  res.status(201).json(log);
});

module.exports = router;
