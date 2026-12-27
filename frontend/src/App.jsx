import LiveMonitor, { useLiveMonitor } from './components/LiveMonitor';
import Login from "./components/Login";
import { fetchOverviewSummary } from "./utils/api";
import React, { useState, useEffect } from 'react';
import { useSocket } from './hooks/useSocket';
import Header from './components/Header';
import Sidebar from './components/Sidebar';
import OverviewDash from './components/OverviewDash';
import AIDecisionPanel from './components/AIDecisionPanel';
import LogsPanel from './components/LogsPanel';
import AlertsPanel from './components/AlertsPanel';
import NetworkGraph from './components/NetworkGraph';
import RedTeamPanel from './components/RedTeamPanel';
import HoneypotPanel from './components/HoneypotPanel';
import TrustPanel from './components/TrustPanel';

const VIEWS = {
  overview: 'Overview',
  live: 'Live Monitor',
  ai: 'AI Engine',
  logs: 'Live Logs',
  alerts: 'Alerts',
  network: 'Network Graph',
  redteam: 'Red Team',
  honeypot: 'Honeypot',
  trust: 'Trust Scores',
};

export default function App() {
  const [role, setRole] = useState(null);
  useEffect(() => {
    fetch('/api/session').then(r => r.ok ? r.json() : null).then(d => setRole(d?.role || '')).catch(()=>setRole(''));
  }, []);
  if (role === null) return null;
  if (!role) return <Login onLogin={setRole} />;
  return <Dashboard role={role} signOut={() => setRole('')} />;
}

function Dashboard({role, signOut}) {
  const [view, setView] = useState('overview');
  const socket = useSocket();
  const monitoring = useLiveMonitor();
  const [health, setHealth] = useState(null);
  const [stats, setStats] = useState(null);
  useEffect(() => {
    let live = true;
    async function refresh() {
      try {
        const session = await fetch('/api/session');
        if (session.status === 401) { if (live) signOut(); return; }
        const health = await (await fetch('/health')).json();
        if (live) setHealth(health);
        if (health.status !== 'ready') throw Error();
        const summary = await fetchOverviewSummary('24h');
        const {kpis, incidents, topology_health: graph} = summary;
        if (live) setStats({
          total_events:kpis.events_detected.value, attacks_blocked:kpis.attacks_blocked.value,
          active_threats:kpis.active_incidents.value,
          network_health:graph.managed_nodes ? graph.healthy_nodes/graph.managed_nodes : null,
          threat_level:['critical','high','medium'].find(level=>incidents.some(i=>i.severity===level)) || 'low'
        });
      } catch { if (live) { setHealth(h=>({...h,status:'degraded'})); setStats(null); } }
    }
    const first = setTimeout(refresh, 250);
    const timer = setInterval(refresh, 5000);
    return () => { live=false; clearTimeout(first); clearInterval(timer); };
  }, [signOut]);
  const threatLevel = stats?.threat_level || 'unknown';
  return (
    <div className="app-root" style={{ display:'flex', flexDirection:'column', minHeight:'100vh', background:'var(--bg-primary)' }}>
      <div className="scan-overlay hex-grid" style={{ position:'fixed', inset:0, pointerEvents:'none', zIndex:0 }} />
      <Header connected={socket.connected} threatLevel={threatLevel} stats={stats} onLogout={async () => { await fetch("/api/session",{method:"DELETE"}); signOut(); }} />
      {(health?.status==='degraded' || socket.historyError || (health?.checkpoint && !['saved','loaded','new'].includes(health.checkpoint))) &&
        <div role="alert" style={{color:'#f59e0b',padding:'6px 16px'}}>DEGRADED · MongoDB {health?.mongodb || 'unknown'} · AI {health?.ai || 'unknown'} · checkpoint {health?.checkpoint || 'unknown'} · Data may be stale</div>}
      <div className="app-shell" style={{ display:'flex', flex:1, overflow:'hidden', position:'relative', zIndex:1 }}>
        <Sidebar monitoring={monitoring} activeView={view} onNavigate={setView} views={VIEWS} alerts={socket.alerts.filter(a=>a.status==="active")} health={health} connected={socket.connected} />
        <main className="app-main" style={{ flex:1, overflow:'auto', padding:'12px 16px 16px 12px' }}>
          {view === 'live' && <LiveMonitor data={monitoring} />}
          {view === 'alerts' && <LiveMonitor data={monitoring} compact onOpen={() => setView('live')} />}
          {view === 'overview'  && <OverviewDash socket={{...socket,dashStats:stats}} onNavigate={setView} />}
          {view === 'ai'        && <AIDecisionPanel decisions={socket.rlDecisions} events={socket.networkEvents} />}
          {view === 'logs'      && <LogsPanel connected={socket.connected} logs={socket.logs} />}
          {view === 'alerts'    && <AlertsPanel admin={role==="admin"} alerts={socket.alerts} />}
          {view === 'network'   && <NetworkGraph showUpload={role==="admin"} events={socket.networkEvents} />}
          {view === 'redteam'   && <RedTeamPanel admin={role==="admin"} events={socket.redTeamEvents} />}
          {view === 'honeypot'  && <HoneypotPanel events={socket.honeypotEvents} />}
          {view === 'trust'     && <TrustPanel />}
        </main>
      </div>
    </div>
  );
}
