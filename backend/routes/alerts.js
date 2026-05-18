const express = require("express");
const router = express.Router();
const { addAlert, getAlerts, updateAlert } = require("../services/liveStore");

router.get("/", (req, res) => {
  const severity = req.query.severity;
  const result = getAlerts(severity, 200);
  res.json({ alerts: result, total: result.length });
});

router.post("/", (req, res) => {
  const alert = addAlert(req.body || {});
  req.app.get("io")?.emit("attack_alert", alert);
  res.status(201).json(alert);
});

router.patch("/:id", (req, res) => {
  const alert = updateAlert(req.params.id, req.body || {});
  if (!alert) return res.status(404).json({ error: "Alert not found" });
  res.json(alert);
});

module.exports = router;
