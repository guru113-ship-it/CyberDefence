const express = require("express");
const router = express.Router();
const {
  getDashboardStats,
  getDashboardTimeline,
  getGeoAttacks,
} = require("../services/liveStore");

router.get("/stats", (req, res) => {
  res.json(getDashboardStats());
});

router.get("/timeline", (req, res) => {
  res.json({ timeline: getDashboardTimeline() });
});

router.get("/geo-attacks", (req, res) => {
  res.json({ attacks: getGeoAttacks() });
});

module.exports = router;
