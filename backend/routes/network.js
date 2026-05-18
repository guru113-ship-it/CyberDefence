/**
 * Network Route - topology and attack path prediction
 */
const express = require("express");
const axios = require("axios");
const router = express.Router();

const AI_URL = process.env.AI_ENGINE_URL || "http://localhost:8000";

router.get("/topology", async (req, res) => {
  try {
    const result = await axios.get(`${AI_URL}/network/topology`, { timeout: 5000 });
    res.json(result.data);
  } catch (err) {
    res.status(503).json({ error: "AI Engine unavailable" });
  }
});

router.post("/predict-path", async (req, res) => {
  try {
    const result = await axios.post(`${AI_URL}/predict/attack-path`, req.body, { timeout: 5000 });
    res.json(result.data);
  } catch (err) {
    res.status(503).json({ error: "AI Engine unavailable" });
  }
});

module.exports = router;
