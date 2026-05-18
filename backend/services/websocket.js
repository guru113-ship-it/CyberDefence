/**
 * WebSocket Service
 * Manages real-time event broadcasting to all connected dashboard clients.
 */

const { v4: uuidv4 } = require("uuid");

let wss = null;
const clients = new Map(); // clientId → ws

/**
 * Initialize the WebSocket server with connection handling.
 * @param {import('ws').WebSocketServer} wsServer
 */
function initWebSocket(wsServer) {
  wss = wsServer;

  wss.on("connection", (ws, req) => {
    const clientId = uuidv4();
    clients.set(clientId, ws);

    const ip = req.socket.remoteAddress;
    console.log(`📡 WS Client connected: ${clientId} from ${ip} (total: ${clients.size})`);

    // Send initial state snapshot
    ws.send(JSON.stringify({
      type: "CONNECTED",
      clientId,
      timestamp: Date.now(),
      message: "Connected to CyberDefense Platform"
    }));

    ws.on("message", (data) => {
      try {
        const msg = JSON.parse(data.toString());
        handleClientMessage(clientId, msg, ws);
      } catch (e) {
        ws.send(JSON.stringify({ type: "ERROR", message: "Invalid JSON" }));
      }
    });

    ws.on("close", () => {
      clients.delete(clientId);
      console.log(`📴 WS Client disconnected: ${clientId} (remaining: ${clients.size})`);
    });

    ws.on("error", (err) => {
      console.error(`WS error for ${clientId}:`, err.message);
      clients.delete(clientId);
    });
  });
}

/**
 * Handle messages FROM clients (e.g., manual defense triggers).
 */
function handleClientMessage(clientId, msg, ws) {
  switch (msg.type) {
    case "PING":
      ws.send(JSON.stringify({ type: "PONG", timestamp: Date.now() }));
      break;

    case "SUBSCRIBE":
      // Client subscribes to specific event types
      ws.subscriptions = msg.events || ["ALL"];
      ws.send(JSON.stringify({ type: "SUBSCRIBED", events: ws.subscriptions }));
      break;

    case "MANUAL_ACTION":
      // Dashboard user triggered manual defense action
      broadcastEvent({
        type: "DEFENSE_ACTION",
        source: "MANUAL",
        triggeredBy: clientId,
        action: msg.action,
        targetIp: msg.targetIp,
        timestamp: Date.now(),
      });
      break;

    default:
      ws.send(JSON.stringify({ type: "UNKNOWN_MSG_TYPE", received: msg.type }));
  }
}

/**
 * Broadcast an event to ALL connected clients.
 * @param {Object} event - Event payload
 */
function broadcastEvent(event) {
  if (!wss) return;
  
  const payload = JSON.stringify({
    ...event,
    _broadcast_ts: Date.now(),
  });

  let sent = 0;
  for (const [clientId, ws] of clients) {
    if (ws.readyState === 1) { // WebSocket.OPEN
      try {
        ws.send(payload);
        sent++;
      } catch (e) {
        console.error(`Failed to send to ${clientId}:`, e.message);
        clients.delete(clientId);
      }
    } else {
      clients.delete(clientId);
    }
  }
  return sent;
}

/**
 * Broadcast to specific client.
 */
function sendToClient(clientId, event) {
  const ws = clients.get(clientId);
  if (ws && ws.readyState === 1) {
    ws.send(JSON.stringify(event));
  }
}

function getConnectedCount() {
  return clients.size;
}

module.exports = { initWebSocket, broadcastEvent, sendToClient, getConnectedCount };
