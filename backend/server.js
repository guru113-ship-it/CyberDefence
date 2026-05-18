/**
 * ALMCE backend relay.
 *
 * Runs in Docker, reads alerts that the native Python AI engine writes into
 * MongoDB, and broadcasts them to the React frontend over Socket.IO.
 */

require("dotenv").config();
const express = require("express");
const http = require("http");
const { Server: SocketIO } = require("socket.io");
const cors = require("cors");
const helmet = require("helmet");
const morgan = require("morgan");
const mongoose = require("mongoose");
const rateLimit = require("express-rate-limit");

const logsRouter = require("./routes/logs");
const alertsRouter = require("./routes/alerts");
const eventsRouter = require("./routes/events");
const playbooksRouter = require("./routes/playbooks");
const zeroTrustRouter = require("./routes/zerotrust");
const dashboardRouter = require("./routes/dashboard");
const { recordAttack, getDashboardStats, getRecentAttacks } = require("./services/liveStore");

const MONGO_URI = "mongodb://mongodb:27017/cyberdefense";
const PORT = 4000;
const RELAY_POLL_INTERVAL_MS = 1500;

const runtimeEventSchema = new mongoose.Schema({}, { strict: false, collection: "runtime_events" });
const RuntimeEvent = mongoose.models.RuntimeEvent || mongoose.model("RuntimeEvent", runtimeEventSchema);

const app = express();
const server = http.createServer(app);

const io = new SocketIO(server, {
  cors: { origin: "*", methods: ["GET", "POST"] },
  transports: ["websocket", "polling"],
});

let relayCursor = null;
let relayTimer = null;

app.set("io", io);
app.use(cors({ origin: "*" }));
app.use(helmet({ contentSecurityPolicy: false }));
app.use(morgan("dev"));
app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true }));
app.use("/api/", rateLimit({ windowMs: 15 * 60 * 1000, max: 1000 }));


function normalizeRuntimeEvent(doc) {
  const event = doc.event || {};
  const detection = doc.detection || {};
  const risk = doc.risk || {};
  const xai = doc.xai || risk.explanation_object || null;
  const rlAction = doc.rl_action || {};

  return {
    timestamp: doc.timestamp || doc.stored_at || new Date().toISOString(),
    src_ip: doc.src_ip || event.src_ip || "0.0.0.0",
    dst_ip: doc.dst_ip || event.dst_ip || "0.0.0.0",
    src_port: Number(doc.src_port ?? event.src_port ?? 0),
    dst_port: Number(doc.dst_port ?? event.dst_port ?? 0),
    protocol: doc.protocol || event.protocol || "TCP",
    packet_size: Number(doc.packet_size ?? event.packet_size ?? 0),
    duration: Number(doc.duration ?? event.duration ?? 0),
    confidence: Number(doc.confidence ?? detection.confidence ?? 0.9),
    attack_type: doc.attack_type || detection.attack_type || "anomalous_traffic",
    threat_level: doc.severity || detection.severity || risk.level || "medium",
    threat: doc.severity || detection.severity || risk.level || "medium",
    action: doc.action || rlAction.name || "alert_admin",
    response_reason: doc.response_reason || rlAction.reason || "Threat detected by native AI engine",
    xai,
    response_context: rlAction.target_entity || null,
    terminated_user_id: rlAction.target_entity?.user_id || null,
    terminated_process_id: rlAction.target_entity?.process_id || null,
    reward: Number(doc.reward || 0),
  };
}


function broadcastStoredAlert(doc) {
  const payload = normalizeRuntimeEvent(doc);
  const { event, decision, alert, log } = recordAttack(payload);
  const stats = getDashboardStats();

  console.log("[DEBUG - BACKEND] Alert detected in DB, broadcasting to Frontend...");
  io.emit("attack", { event, decision, alert, log, stats });
  io.emit("network_event", event);
  io.emit("rl_decision", decision);
  io.emit("attack_alert", alert);
  io.emit("log_entry", log);
  io.emit("dashboard_stats", stats);
}


async function initializeRelayCursor() {
  const latest = await RuntimeEvent.findOne().sort({ _id: -1 }).lean();
  relayCursor = latest?._id || null;
}


async function pollRuntimeEvents() {
  if (mongoose.connection.readyState !== 1) {
    return;
  }

  const query = relayCursor ? { _id: { $gt: relayCursor } } : {};
  const docs = await RuntimeEvent.find(query).sort({ _id: 1 }).limit(100).lean();
  for (const doc of docs) {
    broadcastStoredAlert(doc);
    relayCursor = doc._id;
  }
}


async function startMongoRelay() {
  await initializeRelayCursor();
  relayTimer = setInterval(() => {
    pollRuntimeEvents().catch((err) => {
      console.error("Runtime relay polling failed:", err.message);
    });
  }, RELAY_POLL_INTERVAL_MS);
}


async function connectMongo() {
  await mongoose.connect(MONGO_URI, {
    serverSelectionTimeoutMS: 5000,
    connectTimeoutMS: 5000,
    socketTimeoutMS: 5000,
  });
  console.log(`✅ Backend connected to MongoDB via ${MONGO_URI}`);
  await startMongoRelay();
}


app.use("/api/logs", logsRouter);
app.use("/api/alerts", alertsRouter);
app.use("/api/events", eventsRouter);
app.use("/api/playbooks", playbooksRouter);
app.use("/api/zerotrust", zeroTrustRouter);
app.use("/api/dashboard", dashboardRouter);

app.get("/health", (req, res) => {
  res.json({
    status: "operational",
    uptime: process.uptime(),
    timestamp: new Date().toISOString(),
    mongodb: mongoose.connection.readyState === 1 ? "connected" : "disconnected",
    mongoUri: MONGO_URI,
  });
});

io.on("connection", (socket) => {
  console.log(`🔌 Client connected: ${socket.id}`);
  socket.emit("welcome", {
    message: "Connected to ALMCE backend relay",
    timestamp: new Date().toISOString(),
  });
  socket.on("subscribe", (channel) => socket.join(channel));
  socket.on("disconnect", () => console.log(`🔌 Client disconnected: ${socket.id}`));
});

app.post("/api/attack", (req, res) => {
  const attack = req.body || {};
  const { event, decision, alert, log } = recordAttack(attack);
  const stats = getDashboardStats();

  console.log("[DEBUG - BACKEND] Alert detected in DB, broadcasting to Frontend...");
  io.emit("attack", { event, decision, alert, log, stats });
  io.emit("network_event", event);
  io.emit("rl_decision", decision);
  io.emit("attack_alert", alert);
  io.emit("log_entry", log);
  io.emit("dashboard_stats", stats);

  res.status(200).json({ ok: true, event_id: event.event_id });
});

app.get("/api/attacks", (req, res) => {
  const limit = Number(req.query.limit || 100);
  res.json(getRecentAttacks(limit));
});

app.use((err, req, res, next) => {
  res.status(err.status || 500).json({ error: err.message || "Internal Server Error" });
});


connectMongo()
  .then(() => {
    server.listen(PORT, () => {
      console.log(`🚀 Backend running on http://localhost:${PORT}`);
      console.log(`🔌 WebSocket ready on ws://localhost:${PORT}`);
    });
  })
  .catch((err) => {
    console.error(`❌ Backend failed to connect to MongoDB: ${err.message}`);
    process.exit(1);
  });


process.on("SIGTERM", async () => {
  if (relayTimer) clearInterval(relayTimer);
  await mongoose.disconnect();
  process.exit(0);
});
