import { useEffect, useRef, useState, useCallback } from 'react';
import { io } from 'socket.io-client';

const BACKEND_URL = process.env.REACT_APP_BACKEND_URL || 'http://localhost:4000';
const MAX_EVENTS = 200;
const MAX_LOGS   = 300;
const MAX_ALERTS = 100;

export function useSocket() {
  const socketRef = useRef(null);
  const [connected, setConnected] = useState(false);
  const [connectionState, setConnectionState] = useState('connecting');
  const [networkEvents, setNetworkEvents] = useState([]);
  const [logs,          setLogs]          = useState([]);
  const [alerts,        setAlerts]        = useState([]);
  const [rlDecisions,   setRlDecisions]   = useState([]);
  const [redTeamEvents, setRedTeamEvents] = useState([]);
  const [honeypotEvents,setHoneypotEvents]= useState([]);
  const [dashStats,     setDashStats]     = useState(null);
  const [eventSequence, setEventSequence] = useState(0);
  const [lastEventAt,   setLastEventAt]   = useState(null);

  const seenRef = useRef({
    events: new Set(),
    logs: new Set(),
    alerts: new Set(),
    decisions: new Set(),
  });

  const pushUnique = useCallback((setter, seen, key, item, max) => {
    if (!item) return false;
    const stableKey = key || JSON.stringify(item);
    if (seen.has(stableKey)) return false;
    seen.add(stableKey);
    if (seen.size > 3000) seen.clear();
    setter(prev => [item, ...prev].slice(0, max));
    return true;
  }, []);

  const pushCapped = useCallback((setter, item, max) => {
    if (!item) return;
    setter(prev => [item, ...prev].slice(0, max));
  }, []);

  const ingestNetworkEvent = useCallback((ev) => {
    if (!ev) return;
    const key = ev.event_id || `${ev.timestamp}|${ev.src_ip}|${ev.dst_ip}|${ev.attack_type}|${ev.severity}`;
    if (pushUnique(setNetworkEvents, seenRef.current.events, key, ev, MAX_EVENTS)) {
      setEventSequence(sequence => sequence + 1);
      setLastEventAt(ev.timestamp || new Date().toISOString());
    }
  }, [pushUnique]);

  const ingestLog = useCallback((ev) => {
    pushUnique(setLogs, seenRef.current.logs, ev?.log_id, ev, MAX_LOGS);
  }, [pushUnique]);

  const ingestAlert = useCallback((ev) => {
    pushUnique(setAlerts, seenRef.current.alerts, ev?.alert_id, ev, MAX_ALERTS);
  }, [pushUnique]);

  const ingestDecision = useCallback((ev) => {
    pushUnique(setRlDecisions, seenRef.current.decisions, ev?.decision_id, ev, 50);
  }, [pushUnique]);

  const connect = useCallback(() => {
    if (socketRef.current?.connected) return;

    const socket = io(BACKEND_URL, {
      transports: ['websocket', 'polling'],
      reconnectionAttempts: Infinity,
      reconnectionDelay: 2000,
    });

    socket.on('connect', () => {
      setConnected(true);
      setConnectionState('live');
    });
    socket.on('disconnect', () => {
      setConnected(false);
      setConnectionState('reconnecting');
    });
    socket.on('connect_error', () => {
      setConnected(false);
      setConnectionState('reconnecting');
    });
    socket.io.on('reconnect_attempt', () => setConnectionState('reconnecting'));
    socket.io.on('reconnect_failed', () => {
      setConnected(false);
      setConnectionState('disconnected');
    });

    socket.on('network_event', ingestNetworkEvent);
    socket.on('attack', (payload) => {
      if (payload?.event) ingestNetworkEvent(payload.event);
      if (payload?.log) ingestLog(payload.log);
      if (payload?.alert) ingestAlert(payload.alert);
      if (payload?.decision) ingestDecision(payload.decision);
      if (payload?.stats) setDashStats(payload.stats);
    });

    socket.on('log_entry',       ingestLog);
    socket.on('attack_alert',    ingestAlert);
    socket.on('rl_decision',     ingestDecision);
    socket.on('red_team_attack', (ev) => pushCapped(setRedTeamEvents, ev, 30));
    socket.on('honeypot_capture',(ev) => pushCapped(setHoneypotEvents,ev, 30));
    socket.on('dashboard_stats', (ev) => setDashStats(ev));

    socketRef.current = socket;
  }, [ingestAlert, ingestDecision, ingestLog, ingestNetworkEvent, pushCapped]);

  useEffect(() => {
    connect();
    return () => { socketRef.current?.disconnect(); };
  }, [connect]);

  const emit = useCallback((event, data) => socketRef.current?.emit(event, data), []);

  return {
    connected, connectionState, emit,
    networkEvents, logs, alerts, rlDecisions,
    redTeamEvents, honeypotEvents, dashStats,
    eventSequence, lastEventAt,
  };
}
