/**
 * Honeypot Route
 */
const express = require("express");
const router = express.Router();
const axios = require("axios");

const AI_URL = process.env.AI_ENGINE_URL || "http://localhost:8000";

router.get("/report", async (req, res) => {
  try {
    const result = await axios.get(`${AI_URL}/honeypot/report`, { timeout: 5000 });
    res.json(result.data);
  } catch (err) {
    res.status(503).json({ error: "AI Engine unavailable" });
  }
});

router.post("/trigger", async (req, res) => {
  try {
    const result = await axios.post(`${AI_URL}/honeypot/trigger`, req.body, { timeout: 5000 });
    res.json(result.data);
  } catch (err) {
    res.status(503).json({ error: "AI Engine unavailable" });
  }
});

module.exports = router;
