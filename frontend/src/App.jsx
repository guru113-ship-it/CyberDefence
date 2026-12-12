import React, { useState } from 'react';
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
  ai: 'AI Engine',
  logs: 'Live Logs',
  alerts: 'Alerts',
  network: 'Network Graph',
  redteam: 'Red Team',
  honeypot: 'Honeypot',
  trust: 'Trust Scores',
};

export default function App() {
  const [view, setView] = useState('overview');
  const socket = useSocket();
  const threatLevel = socket.dashStats?.threat_level || 'medium';
  return (
    <div className="app-root" style={{ display:'flex', flexDirection:'column', minHeight:'100vh', background:'var(--bg-primary)' }}>
      <div className="scan-overlay hex-grid" style={{ position:'fixed', inset:0, pointerEvents:'none', zIndex:0 }} />
      <Header connected={socket.connected} threatLevel={threatLevel} stats={socket.dashStats} />
      <div className="app-shell" style={{ display:'flex', flex:1, overflow:'hidden', position:'relative', zIndex:1 }}>
        <Sidebar activeView={view} onNavigate={setView} views={VIEWS} alerts={socket.alerts} />
        <main className="app-main" style={{ flex:1, overflow:'auto', padding:'12px 16px 16px 12px' }}>
          {view === 'overview'  && <OverviewDash socket={socket} onNavigate={setView} />}
          {view === 'ai'        && <AIDecisionPanel decisions={socket.rlDecisions} events={socket.networkEvents} />}
          {view === 'logs'      && <LogsPanel logs={socket.logs} />}
          {view === 'alerts'    && <AlertsPanel alerts={socket.alerts} />}
          {view === 'network'   && <NetworkGraph events={socket.networkEvents} />}
          {view === 'redteam'   && <RedTeamPanel events={socket.redTeamEvents} />}
          {view === 'honeypot'  && <HoneypotPanel events={socket.honeypotEvents} />}
          {view === 'trust'     && <TrustPanel />}
        </main>
      </div>
    </div>
  );
}
