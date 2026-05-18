const MAX_EVENTS = 5000;
const MAX_LOGS = 10000;
const MAX_ALERTS = 5000;
const MAX_ATTACKS = 2000;
const MAX_DECISIONS = 2000;

const TARGET_GEO = { lat: 12.9716, lon: 77.5946, country: "India" };

const state = {
  events: [],
  logs: [],
  alerts: [],
  attacks: [],
  decisions: [],
  blockedIps: new Set(),
  counters: {
    totalEvents: 0,
    totalAttacks: 0,
    honeypotCaptures: 0,
    falsePositives: 0,
  },
  timeline: new Map(),
};

function capPush(array, item, max) {
  array.unshift(item);
  if (array.length > max) array.length = max;
}

function nowIso() {
  return new Date().toISOString();
}

function severityFromThreat(threatLevel) {
  const lvl = String(threatLevel || "medium").toLowerCase();
  if (lvl === "critical" || lvl === "high") return lvl;
  if (lvl === "low") return "low";
  return "medium";
}

function updateTimeline(isAttack) {
  const dt = new Date();
  const key = `${dt.getUTCFullYear()}-${dt.getUTCMonth() + 1}-${dt.getUTCDate()}-${dt.getUTCHours()}`;
  if (!state.timeline.has(key)) state.timeline.set(key, { attacks: 0, normal: 0 });
  const bucket = state.timeline.get(key);
  if (isAttack) bucket.attacks += 1;
  else bucket.normal += 1;
}

function recordAttack(input = {}) {
  const ts = new Date(input.timestamp || Date.now());
  const eventId = `evt_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  const severity = severityFromThreat(input.threat_level || input.threat);
  const attackType = input.attack_type || (input.features?.is_scan ? "port_scan" : "anomalous_traffic");

  const srcGeo = {
    ip: input.ip || input.src_ip || "0.0.0.0",
    lat: Number(input.geo?.src?.lat ?? input.lat ?? 0),
    lon: Number(input.geo?.src?.lon ?? input.lon ?? 0),
    country: input.geo?.src?.country || input.country || "Unknown",
  };
  const dstGeo = {
    lat: Number(input.geo?.dst?.lat ?? TARGET_GEO.lat),
    lon: Number(input.geo?.dst?.lon ?? TARGET_GEO.lon),
    country: input.geo?.dst?.country || TARGET_GEO.country,
  };

  const event = {
    event_id: eventId,
    timestamp: ts.toISOString(),
    type: "network_event",
    is_attack: true,
    attack_type: attackType,
    severity,
    src_ip: srcGeo.ip,
    dst_ip: input.dst_ip || "0.0.0.0",
    src_port: Number(input.src_port || 0),
    dst_port: Number(input.dst_port || 0),
    protocol: input.protocol || "IP",
    packet_size: Number(input.packet_size || 0),
    duration: Number(input.duration || 0),
    connection_count: Number(input.features?.request_count || 0),
    geo: {
      src: srcGeo,
      dst: dstGeo,
    },
  };

  const decision = {
    decision_id: `rl_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    timestamp: ts.toISOString(),
    trigger_event: eventId,
    attack_type: attackType,
    action: String(input.action || "ALERT").toLowerCase(),
    action_label: String(input.action || "ALERT"),
    reason: input.response_reason || input.xai?.summary || "RL policy decision",
    confidence: Number(input.confidence || 0.8),
    reward_signal: Number(input.reward || 0),
    epsilon: Number(input.epsilon || 0.1),
    state: Number(input.state || 0),
    target_entity: input.response_context || null,
    terminated_user_id: input.terminated_user_id || null,
    terminated_process_id: input.terminated_process_id || null,
    xai: input.xai || null,
  };

  const alert = {
    alert_id: `alert_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    timestamp: ts.toISOString(),
    title: `${attackType.replace(/_/g, " ").toUpperCase()} DETECTED`,
    description: `Traffic from ${event.src_ip} to ${event.dst_ip}`,
    severity,
    src_ip: event.src_ip,
    dst_ip: event.dst_ip,
    action_taken: decision.action_label,
    geo: event.geo,
    threat: String(input.threat || severity).toUpperCase(),
    status: /(block|revoke|isolate)/i.test(decision.action_label) ? "blocked" : "active",
  };

  const log = {
    log_id: `log_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    timestamp: ts.toISOString(),
    level: severity === "critical" ? "CRITICAL" : severity === "high" ? "HIGH" : "WARN",
    message: `[RL:${decision.action_label}] ${attackType} ${event.src_ip} -> ${event.dst_ip} (${event.protocol})`,
    source: "ai_engine",
    event_id: eventId,
  };

  capPush(state.events, event, MAX_EVENTS);
  capPush(state.decisions, decision, MAX_DECISIONS);
  capPush(state.alerts, alert, MAX_ALERTS);
  capPush(state.logs, log, MAX_LOGS);
  capPush(state.attacks, { ...alert, ip: event.src_ip, lat: srcGeo.lat, lon: srcGeo.lon, country: srcGeo.country }, MAX_ATTACKS);

  state.counters.totalEvents += 1;
  state.counters.totalAttacks += 1;
  if (/(block|revoke|isolate)/i.test(decision.action_label)) {
    state.blockedIps.add(event.src_ip);
  }
  updateTimeline(true);

  return { event, decision, alert, log };
}

function getDashboardStats() {
  const recentAttacks = state.events.slice(0, 100).filter((e) => e.is_attack).length;
  const threatLevel = recentAttacks > 40 ? "critical" : recentAttacks > 10 ? "high" : "medium";
  const networkHealth = Math.max(0.2, 1 - recentAttacks / 120);

  return {
    total_events_today: state.counters.totalEvents,
    attacks_blocked: state.blockedIps.size,
    active_threats: state.alerts.slice(0, 100).filter((a) => a.status !== "blocked").length,
    honeypot_captures: state.counters.honeypotCaptures,
    nodes_monitored: 12,
    nodes_healthy: Math.max(1, 12 - Math.min(11, Math.floor(recentAttacks / 10))),
    threat_level: threatLevel,
    network_health: Number(networkHealth.toFixed(3)),
    blocked_ips: state.blockedIps.size,
    rl_decisions_today: state.decisions.length,
    rl_accuracy: 0.9,
    false_positives: state.counters.falsePositives,
    mean_time_to_detect: 0.4,
    mean_time_to_respond: 0.8,
    timestamp: nowIso(),
  };
}

function getDashboardTimeline() {
  const points = [];
  for (let i = 23; i >= 0; i -= 1) {
    const d = new Date();
    d.setHours(d.getHours() - i);
    const key = `${d.getUTCFullYear()}-${d.getUTCMonth() + 1}-${d.getUTCDate()}-${d.getUTCHours()}`;
    const bucket = state.timeline.get(key) || { attacks: 0, normal: 0 };
    points.push({
      hour: d.getHours(),
      attacks: bucket.attacks,
      normal: bucket.normal,
    });
  }
  return points;
}

function getGeoAttacks() {
  const grouped = new Map();
  for (const attack of state.attacks) {
    const key = `${attack.country}|${attack.lat}|${attack.lon}`;
    if (!grouped.has(key)) {
      grouped.set(key, {
        country: attack.country || "Unknown",
        lat: attack.lat || 0,
        lon: attack.lon || 0,
        count: 0,
        severity: attack.severity || "medium",
      });
    }
    const entry = grouped.get(key);
    entry.count += 1;
  }
  return Array.from(grouped.values()).sort((a, b) => b.count - a.count);
}

function getLogs(limit = 100, level) {
  const normalizedLevel = level ? String(level).toUpperCase() : null;
  const all = normalizedLevel ? state.logs.filter((l) => l.level === normalizedLevel) : state.logs;
  return all.slice(0, limit);
}

function addLog(log) {
  const saved = {
    log_id: `log_${Date.now()}`,
    timestamp: nowIso(),
    ...log,
  };
  capPush(state.logs, saved, MAX_LOGS);
  return saved;
}

function getAlerts(severity, limit = 50) {
  const normalized = severity ? String(severity).toLowerCase() : null;
  const all = normalized ? state.alerts.filter((a) => String(a.severity).toLowerCase() === normalized) : state.alerts;
  return all.slice(0, limit);
}

function addAlert(alert) {
  const saved = {
    alert_id: `alert_${Date.now()}`,
    timestamp: nowIso(),
    status: "active",
    ...alert,
  };
  capPush(state.alerts, saved, MAX_ALERTS);
  return saved;
}

function updateAlert(id, patch) {
  const found = state.alerts.find((a) => a.alert_id === id);
  if (!found) return null;
  Object.assign(found, patch);
  return found;
}

function getEvents(limit = 50) {
  return state.events.slice(0, limit);
}

function addEvent(event) {
  const saved = {
    event_id: `evt_${Date.now()}`,
    timestamp: nowIso(),
    ...event,
  };
  capPush(state.events, saved, MAX_EVENTS);
  updateTimeline(Boolean(saved.is_attack));
  return saved;
}

function getRecentAttacks(limit = 100) {
  return state.attacks.slice(0, limit);
}

module.exports = {
  recordAttack,
  getDashboardStats,
  getDashboardTimeline,
  getGeoAttacks,
  getLogs,
  addLog,
  getAlerts,
  addAlert,
  updateAlert,
  getEvents,
  addEvent,
  getRecentAttacks,
};
