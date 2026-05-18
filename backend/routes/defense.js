/**
 * Defense Route - Manual and automated defense actions
 */
const express = require("express");
const router = express.Router();
const { getDashboardStats } = require("../services/liveStore");

const AI_URL = process.env.AI_SERVICE_URL || process.env.AI_ENGINE_URL || "http://localhost:8000";

// GET /api/defense/stats
router.get("/stats", (req, res) => {
  const stats = getDashboardStats();
  res.json({
    totalEvents: stats.total_events_today,
    totalAttacks: stats.active_threats,
    blockedIPs: stats.blocked_ips,
    riskScore: 1 - stats.network_health,
    trustScore: Math.round(stats.network_health * 100),
  });
});

// POST /api/defense/decide - Ask RL agent to decide
router.post("/decide", async (req, res) => {
  try {
    const response = await fetch(`${AI_URL}/api/rl/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(req.body || {}),
    });
    const payload = await response.json();
    res.status(response.status).json(payload);
  } catch (err) {
    res.status(503).json({ error: "AI Engine unavailable", detail: err.message });
  }
});

// POST /api/defense/action - Execute a manual defense action
router.post("/action", (req, res) => {
  const { action, targetIp, reason } = req.body;
  if (!action) return res.status(400).json({ error: "action is required" });

  const executed = {
    id: `ACT-${Date.now()}`,
    action,
    targetIp: targetIp || "unknown",
    reason: reason || "Manual trigger",
    timestamp: new Date().toISOString(),
    source: "MANUAL",
    status: "executed",
  };

  req.app.get("io")?.emit("DEFENSE_EXECUTED", executed);
  res.json({ success: true, ...executed });
});

// GET /api/defense/playbooks - Predefined playbooks
router.get("/playbooks", (req, res) => {
  res.json({
    playbooks: [
      {
        id: "PB-001",
        name: "Brute Force Response",
        trigger: "brute_force",
        steps: ["block_ip", "alert_admin", "revoke_credentials", "trigger_honeypot"],
        auto: true,
      },
      {
        id: "PB-002",
        name: "DDoS Mitigation",
        trigger: "ddos",
        steps: ["rate_limit", "block_ip", "alert_admin", "deploy_countermeasure"],
        auto: true,
      },
      {
        id: "PB-003",
        name: "Lateral Movement Containment",
        trigger: "lateral_movement",
        steps: ["isolate_node", "revoke_credentials", "alert_admin"],
        auto: true,
      },
      {
        id: "PB-004",
        name: "Data Exfiltration Prevention",
        trigger: "data_exfiltration",
        steps: ["block_ip", "isolate_node", "revoke_credentials", "alert_admin"],
        auto: false,
      },
    ]
  });
});

module.exports = router;
