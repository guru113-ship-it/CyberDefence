const express = require("express");
const router = express.Router();
const { addEvent, getEvents } = require("../services/liveStore");

router.get("/", (req, res) => {
  const limit = parseInt(req.query.limit) || 50;
  const events = getEvents(limit);
  res.json({ events, total: events.length });
});

router.post("/", (req, res) => {
  const event = addEvent(req.body || {});
  res.status(201).json(event);
});

module.exports = router;
