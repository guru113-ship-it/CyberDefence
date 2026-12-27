import { useState, useEffect } from 'react';
import { io } from 'socket.io-client';

export function mergeRows(previous, incoming, key, limit) {
  const map = new Map(previous.map(item => [item[key], item]));
  for (const item of incoming.filter(Boolean)) {
    const old = map.get(item[key]);
    if (old && (old.updated_at || '') > (item.updated_at || '')) continue;
    map.set(item[key], item);
  }
  return [...map.values()].sort((a,b) => Date.parse(b.timestamp) - Date.parse(a.timestamp)).slice(0,limit);
}

export function useSocket() {
  const [connectionState, setState] = useState('connecting');
  const [networkEvents, events] = useState([]);
  const [logs, setLogs] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [rlDecisions, decisions] = useState([]);
  const [eventSequence, sequence] = useState(0);
  const [historyError, setError] = useState(false);
  useEffect(() => {
    let active = true;
    const socket = io({transports:['websocket','polling']});
    function ingest(batch) {
      if (!active) return;
      const add = (set,field,key,cap) => set(prev => mergeRows(prev,batch.map(x=>x[field]),key,cap));
      add(events,'event','event_id',300);
      add(setLogs,'log','log_id',300);
      add(setAlerts,'alert','alert_id',100);
      add(decisions,'decision','decision_id',50);
      sequence(n => n+1);
    }
    async function reconcile() {
      if (typeof fetch !== 'function') return;
      try {
        const response = await fetch('/api/history',{cache:'no-store'});
        if (!response.ok) throw Error();
        ingest((await response.json()).items);
        if (active) setError(false);
      } catch { if (active) setError(true); }
    }
    socket.on('connect', () => { setState('live'); reconcile(); });
    socket.on('disconnect', () => setState('reconnecting'));
    socket.on('connect_error', () => setState('reconnecting'));
    socket.on('reconcile', reconcile);
    socket.on('runtime_event', data => ingest([data]));
    // Compatibility with a relay that still fans out a batch.
    socket.on('attack', data => ingest([data]));
    for (const [name,field] of Object.entries({network_event:'event',log_entry:'log',attack_alert:'alert',rl_decision:'decision'}))
      socket.on(name, value => ingest([{[field]:value}]));
    reconcile();
    const timer = setInterval(reconcile, 30000);
    return () => { active=false; clearInterval(timer); socket.disconnect(); };
  }, []);
  return {networkEvents, logs, alerts, rlDecisions, eventSequence, connectionState, historyError,
    connected:connectionState==='live', lastEventAt:networkEvents[0]?.timestamp,
    redTeamEvents:[], honeypotEvents:[]};
}
