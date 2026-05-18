const express = require("express");
const router = express.Router();
const PLAYBOOKS = [
  {
    id: "pb_ransomware", name: "Ransomware Response", trigger: "ransomware",
    steps: ["Isolate affected node", "Block outbound connections", "Alert CISO", "Restore from backup", "Forensic analysis"],
    severity: "critical", auto_execute: true
  },
  {
    id: "pb_brute_force", name: "Brute Force Mitigation", trigger: "brute_force",
    steps: ["Rate-limit source IP", "Enable CAPTCHA", "Notify admin", "Block after 5 failures"],
    severity: "high", auto_execute: true
  },
  {
    id: "pb_lateral_movement", name: "Lateral Movement Containment", trigger: "lateral_movement",
    steps: ["Isolate compromised node", "Revoke credentials", "Scan neighboring nodes", "Force re-authentication"],
    severity: "critical", auto_execute: true
  },
  {
    id: "pb_ddos", name: "DDoS Mitigation", trigger: "ddos",
    steps: ["Activate scrubbing center", "Enable rate limiting", "Blackhole routing", "CDN activation"],
    severity: "high", auto_execute: false
  },
  {
    id: "pb_data_exfil", name: "Data Exfiltration Response", trigger: "data_exfiltration",
    steps: ["Block outbound transfer", "Audit data access", "Notify DLP", "Revoke API keys", "Forensic imaging"],
    severity: "critical", auto_execute: true
  },
];
router.get("/", (req, res) => res.json({ playbooks: PLAYBOOKS }));
router.get("/:id", (req, res) => {
  const pb = PLAYBOOKS.find(p => p.id === req.params.id);
  if (!pb) return res.status(404).json({ error: "Playbook not found" });
  res.json(pb);
});
router.post("/:id/execute", (req, res) => {
  const pb = PLAYBOOKS.find(p => p.id === req.params.id);
  if (!pb) return res.status(404).json({ error: "Playbook not found" });
  req.app.get("io")?.emit("playbook_executed", { playbook: pb, timestamp: new Date().toISOString() });
  res.json({ status: "executed", playbook: pb.name, steps: pb.steps.length });
});
module.exports = router;
