import React, { useState, useEffect } from 'react';

const THREAT_CONFIG = {
  low:      { color: '#10b981', label: 'LOW',      glow: 'rgba(16,185,129,0.4)' },
  medium:   { color: '#f59e0b', label: 'MEDIUM',   glow: 'rgba(245,158,11,0.4)' },
  high:     { color: '#f97316', label: 'HIGH',     glow: 'rgba(249,115,22,0.5)' },
  critical: { color: '#ef4444', label: 'CRITICAL', glow: 'rgba(239,68,68,0.6)' },
};

export default function Header({ connected, threatLevel, stats, onLogout }) {
  const [time, setTime] = useState(new Date());
  useEffect(() => { const t = setInterval(() => setTime(new Date()), 1000); return () => clearInterval(t); }, []);

  const threat = THREAT_CONFIG[threatLevel] || {color:'#7dd3fc',label:'—'};
  const fmt = (n) => n?.toLocaleString() ?? '—';

  return (
    <header className="app-header" style={{
      background: 'rgba(0,14,26,0.98)',
      borderBottom: '1px solid var(--border-color)',
      padding: '0 20px',
      height: 56,
      display: 'flex', alignItems: 'center', justifyContent: 'space-between',
      position: 'sticky', top: 0, zIndex: 100,
      backdropFilter: 'blur(20px)',
      boxShadow: '0 2px 20px rgba(0,0,0,0.8), 0 1px 0 rgba(6,182,212,0.1)',
    }}>
      <div className="header-brand" style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
        <div style={{ position: 'relative', width: 32, height: 32 }}>
          <svg viewBox="0 0 32 32" fill="none" style={{ width: 32, height: 32 }}>
            <polygon points="16,2 30,10 30,22 16,30 2,22 2,10" fill="none" stroke="#06b6d4" strokeWidth="1.5"/>
            <polygon points="16,7 25,12 25,20 16,25 7,20 7,12" fill="rgba(6,182,212,0.1)" stroke="#06b6d4" strokeWidth="1"/>
            <circle cx="16" cy="16" r="4" fill="#06b6d4" style={{ filter: 'drop-shadow(0 0 6px #06b6d4)' }}/>
          </svg>
        </div>
        <div>
          <div style={{ fontFamily: 'Orbitron, sans-serif', fontSize: 14, fontWeight: 900, color: '#00f5ff', letterSpacing: '0.15em', lineHeight: 1 }}>AXIOM DEFENSE</div>
          <div style={{ fontFamily: "'Share Tech Mono', monospace", fontSize: 9, color: '#38bdf8', letterSpacing: '0.2em', marginTop: 2 }}>DEMO · PROPOSALS ONLY</div>
        </div>
      </div>

      <div className="header-stats" style={{ display: 'flex', gap: 32 }}>
        {[
          { label: 'EVENTS · 24H', value: fmt(stats?.total_events), color: '#06b6d4' },
          { label: 'BLOCKED · 24H', value: fmt(stats?.attacks_blocked), color: '#ef4444' },
          { label: 'INCIDENTS · 24H', value: stats?.active_threats ?? '—', color: '#f59e0b' },
          { label: 'HEALTH NOW', value: stats?.network_health != null ? `${(stats.network_health * 100).toFixed(0)}%` : '—', color: '#10b981' },
        ].map(({ label, value, color }) => (
          <div key={label} style={{ textAlign: 'center' }}>
            <div style={{ fontFamily: 'Orbitron', fontSize: 18, fontWeight: 700, color, lineHeight: 1, filter: `drop-shadow(0 0 4px ${color})` }}>{value}</div>
            <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#38bdf8', marginTop: 3, letterSpacing: '0.1em' }}>{label}</div>
          </div>
        ))}
      </div>

      <button className="overview-link-btn" onClick={onLogout}>SIGN OUT</button>
      <div className="header-right" style={{ display: 'flex', alignItems: 'center', gap: 20 }}>
        <div style={{
          padding: '4px 14px', border: `1px solid ${threat.color}`,
          background: `rgba(${threat.color.slice(1).match(/../g).map(x=>parseInt(x,16)).join(',')},0.1)`,
          borderRadius: 2,
          boxShadow: `0 0 12px ${threat.glow}`,
        }}>
          <div style={{ fontFamily: 'Orbitron', fontSize: 9, color: threat.color, letterSpacing: '0.15em' }}>THREAT LEVEL</div>
          <div style={{ fontFamily: 'Orbitron', fontSize: 14, fontWeight: 900, color: threat.color, lineHeight: 1.2 }}>{threat.label}</div>
        </div>

        <div className="header-clock" style={{ fontFamily: "'Share Tech Mono'", fontSize: 13, color: '#38bdf8', textAlign: 'right' }}>
          <div style={{ fontSize: 18, color: '#06b6d4', lineHeight: 1 }}>{time.toLocaleTimeString('en-US', { hour12: false, timeZone:'UTC' })}</div>
          <div style={{ fontSize: 10, marginTop: 1 }}>{time.toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric', timeZone:'UTC' }).toUpperCase()} UTC</div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <div style={{
            width: 8, height: 8, borderRadius: '50%',
            background: connected ? '#10b981' : '#ef4444',
            boxShadow: connected ? '0 0 8px #10b981' : '0 0 8px #ef4444',
            animation: connected ? 'pulse 2s infinite' : 'none',
          }} />
          <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: connected ? '#10b981' : '#ef4444' }}>
            {connected ? 'LIVE' : 'OFFLINE'}
          </span>
        </div>
      </div>
    </header>
  );
}
