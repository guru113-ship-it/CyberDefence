// All live and historical messages share the same projection of a durable record.
function project(doc) {
  const id = doc.runtime_event_id || doc.event_id || String(doc._id);
  const type = doc.attack_type || doc.detection?.attack_type || 'unknown';
  const attack = Boolean(doc.is_attack ?? doc.detection?.is_attack ??
    (doc.traffic_profile ? doc.traffic_profile === 'malicious' :
      !['unknown', 'normal', 'benign', 'benign_traffic'].includes(type.toLowerCase())));
  const simulated = doc.provenance ? doc.provenance === 'synthetic' :
    Boolean(doc.campaign_id || doc.event_kind === 'simulation_trigger');
  const c = doc.containment || {};
  const applied = doc.outcome !== "demo_proposal" && attack && c.managed === true && (c.command_applied === true || c.apply_result?.success === true)
    && ['BLOCK_IP', 'ISOLATE_NODE'].includes(c.action);
  const resolved = ['system healed','healed','resolved'].includes(String(doc.system_state || doc.status).toLowerCase());
  const status = resolved ? 'resolved' : applied ? 'blocked' : attack ? 'active' : 'observed';
  const action = doc.proposed_action || doc.action_raw || doc.action || 'observe';
  const event = {
    event_id: id, runtime_event_id: id, sensor_event_id: doc.sensor_event_id,
    timestamp: doc.observed_at || doc.timestamp || doc.stored_at,
    observed_at: doc.observed_at || doc.timestamp, updated_at: doc.updated_at || doc.timestamp,
    provenance: doc.provenance || 'legacy', is_simulated: simulated,
    src_ip: doc.src_ip || doc.event?.src_ip, dst_ip: doc.dst_ip || doc.event?.dst_ip,
    src_port: doc.src_port, dst_port: doc.dst_port, protocol: doc.protocol,
    packet_size: doc.packet_size, duration: doc.duration, connection_count: doc.connection_count,
    severity: doc.severity || doc.detection?.severity || 'low', attack_type: type, is_attack: attack,
    action, proposed_action: doc.proposed_action, confirmed_block: applied, outcome: doc.outcome || 'legacy',
    risk_level: doc.risk?.level, risk_score: doc.risk?.score, system_state: doc.system_state, status,
  };
  const label = simulated ? 'SYNTHETIC' : event.provenance.toUpperCase();
  const proposal = doc.outcome === 'demo_proposal' ? 'DEMO PROPOSAL' : applied ? 'APPLIED' : 'RECORDED';
  const log = {
    ...event, log_id: id, level: !attack ? 'INFO' : ['high','critical'].includes(event.severity) ?
      event.severity.toUpperCase() : 'WARN',
    message: `[${label}] ${id} · ${type} · risk ${event.risk_level || 'unknown'} · ${event.src_ip}:${event.src_port ?? '?'} → ${event.dst_ip}:${event.dst_port ?? '?'} ${event.protocol || ''} · ${proposal} ${action} · ${status}`,
  };
  const alert = attack ? { ...event, alert_id: id, title: type.replace(/_/g,' ').toUpperCase(),
    action_taken: action, proposal } : null;
  const decision = attack ? { ...event, decision_id: id, trigger_event: id, action: action.toLowerCase(),
    reason: doc.xai?.summary || doc.response_reason, xai: doc.xai, reward_signal: doc.reward,
    confidence: doc.confidence, epsilon: doc.epsilon, proposal } : null;
  return {event, decision, alert, log};
}

module.exports = { project };
