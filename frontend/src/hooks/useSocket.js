import { useEffect, useRef, useState, useCallback } from 'react';
import { io } from 'socket.io-client';

const BACKEND_URL = process.env.REACT_APP_BACKEND_URL || 'http://localhost:4000';
const MAX_EVENTS = 200;
const MAX_LOGS   = 300;
const MAX_ALERTS = 100;

export function useSocket() {
  const socketRef = useRef(null);
  const [connected, setConnected] = useState(false);
  const [networkEvents, setNetworkEvents] = useState([]);
  const [logs,          setLogs]          = useState([]);
  const [alerts,        setAlerts]        = useState([]);
  const [rlDecisions,   setRlDecisions]   = useState([]);
  const [redTeamEvents, setRedTeamEvents] = useState([]);
  const [honeypotEvents,setHoneypotEvents]= useState([]);
  const [dashStats,     setDashStats]     = useState(null);

  const pushCapped = (setter, item, max) =>
    setter(prev => [item, ...prev].slice(0, max));

  const ingestNetworkEvent = useCallback((ev) => {
    if (!ev) return;
    pushCapped(setNetworkEvents, ev, MAX_EVENTS);
  }, []);

  const connect = useCallback(() => {
    if (socketRef.current?.connected) return;

    const socket = io(BACKEND_URL, {
      transports: ['websocket', 'polling'],
      reconnectionAttempts: Infinity,
      reconnectionDelay: 2000,
    });

    socket.on('connect', () => { setConnected(true); });
    socket.on('disconnect', () => setConnected(false));

    socket.on('network_event', ingestNetworkEvent);
    socket.on('attack', (payload) => {
      if (payload?.event) ingestNetworkEvent(payload.event);
      if (payload?.log) pushCapped(setLogs, payload.log, MAX_LOGS);
      if (payload?.alert) pushCapped(setAlerts, payload.alert, MAX_ALERTS);
      if (payload?.decision) pushCapped(setRlDecisions, payload.decision, 50);
      if (payload?.stats) setDashStats(payload.stats);
    });

    socket.on('log_entry',       (ev) => pushCapped(setLogs,          ev, MAX_LOGS));
    socket.on('attack_alert',    (ev) => pushCapped(setAlerts, ev, MAX_ALERTS));
    socket.on('rl_decision',     (ev) => pushCapped(setRlDecisions,   ev, 50));
    socket.on('red_team_attack', (ev) => pushCapped(setRedTeamEvents, ev, 30));
    socket.on('honeypot_capture',(ev) => pushCapped(setHoneypotEvents,ev, 30));
    socket.on('dashboard_stats', (ev) => setDashStats(ev));

    socketRef.current = socket;
  }, [ingestNetworkEvent]);

  useEffect(() => {
    connect();
    return () => { socketRef.current?.disconnect(); };
  }, [connect]);

  const emit = useCallback((event, data) => socketRef.current?.emit(event, data), []);

  return {
    connected, emit,
    networkEvents, logs, alerts, rlDecisions,
    redTeamEvents, honeypotEvents, dashStats,
  };
}
