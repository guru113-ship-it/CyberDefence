import React from 'react';

const NAV_ICONS = {
  overview: '⬡', live: '◉', ai: '🧠', logs: '📋',
  alerts: '⚠', network: '🕸', redteam: '🎯', honeypot: '🍯',
  trust: '👤',
};

export default function Sidebar({ monitoring, activeView, onNavigate, views, alerts, health, connected }) {
  const criticalCount = alerts.filter(a => a.severity === 'critical').length;
  const highCount = alerts.filter(a => a.severity === 'high').length;

  return (
    <aside className="app-sidebar" style={{
      width: 200, minHeight: '100%',
      background: 'rgba(0,14,26,0.95)',
      borderRight: '1px solid var(--border-color)',
      display: 'flex', flexDirection: 'column',
      padding: '8px 0',
      backdropFilter: 'blur(10px)',
    }}>
      <div className="sidebar-status" style={{ padding: '8px 16px 12px', borderBottom: '1px solid rgba(14,77,107,0.4)' }}>
        <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#38bdf8', letterSpacing: '0.15em', marginBottom: 6 }}>SYSTEM STATUS</div>
        {[
          { label: 'Live sensor', ok: monitoring?.status === 'online' && monitoring?.ml === 'ready' && ['tcp','defender','logons'].every(k=>monitoring[k]==='reading'), value: monitoring?.status },
          { label: 'AI Engine', ok: health?.ai === 'ready' },
          { label: 'Classifier', ok: health?.model_ready },
          { label: 'DQN updates', ok: health?.rl_updates > 0, value: health?.rl_updates },
          { label: 'Socket.IO', ok: connected },
          { label: 'MongoDB', ok: health?.mongodb === 'connected' },
        ].map(({ label, ok, value }) => (
          <div key={label} style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 3 }}>
            <div style={{
              width: 6, height: 6, borderRadius: '50%',
              background: ok ? '#10b981' : '#f59e0b',
              boxShadow: ok ? '0 0 4px #10b981' : '0 0 4px #f59e0b',
              flexShrink: 0,
            }} />
            <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#7dd3fc' }}>{label}</span>
            <span style={{ marginLeft: 'auto', fontFamily: "'Share Tech Mono'", fontSize: 9, color: ok ? '#10b981' : '#f59e0b' }}>
              {value ?? (ok ? 'ON' : '—')}
            </span>
          </div>
        ))}
      </div>

      {(criticalCount > 0 || highCount > 0) && (
        <div className="sidebar-alerts" style={{ padding: '8px 16px', borderBottom: '1px solid rgba(14,77,107,0.4)', display: 'flex', gap: 8 }}>
          {criticalCount > 0 && (
            <div style={{ flex: 1, background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)', borderRadius: 2, padding: '3px 6px', textAlign: 'center' }}>
              <div style={{ fontFamily: 'Orbitron', fontSize: 14, color: '#ef4444' }}>{criticalCount}</div>
              <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#ef4444' }}>CRIT</div>
            </div>
          )}
          {highCount > 0 && (
            <div style={{ flex: 1, background: 'rgba(245,158,11,0.1)', border: '1px solid rgba(245,158,11,0.3)', borderRadius: 2, padding: '3px 6px', textAlign: 'center' }}>
              <div style={{ fontFamily: 'Orbitron', fontSize: 14, color: '#f59e0b' }}>{highCount}</div>
              <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#f59e0b' }}>HIGH</div>
            </div>
          )}
        </div>
      )}

      <nav className="sidebar-nav" style={{ flex: 1, padding: '8px 0', overflowY: 'auto' }}>
        {Object.entries(views).map(([key, label]) => {
          const isActive = activeView === key;
          const isAlerts = key === 'alerts';
          return (
            <button
              key={key}
              className={`sidebar-nav-item${isActive ? ' active' : ''}`}
              aria-current={isActive ? 'page' : undefined}
              onClick={() => onNavigate(key)}
              style={{
                width: '100%', textAlign: 'left',
                padding: '9px 16px',
                display: 'flex', alignItems: 'center', gap: 10,
                background: isActive ? 'rgba(6,182,212,0.12)' : 'transparent',
                borderLeft: isActive ? '2px solid #06b6d4' : '2px solid transparent',
                border: 'none', cursor: 'pointer',
                transition: 'all 0.15s',
                color: isActive ? '#06b6d4' : '#7dd3fc',
              }}
              onMouseEnter={e => { if (!isActive) { e.currentTarget.style.background='rgba(6,182,212,0.05)'; e.currentTarget.style.color='#e0f2fe'; }}}
              onMouseLeave={e => { if (!isActive) { e.currentTarget.style.background='transparent'; e.currentTarget.style.color='#7dd3fc'; }}}
            >
              <span style={{ fontSize: 14, width: 18, textAlign: 'center', flexShrink: 0 }}>{NAV_ICONS[key]}</span>
              <span style={{ fontFamily: isActive ? 'Orbitron' : "'Share Tech Mono'", fontSize: isActive ? 10 : 11, letterSpacing: '0.05em', fontWeight: isActive ? 700 : 400 }}>
                {label.toUpperCase()}
              </span>
              {key === 'live' && monitoring?.alerts?.length > 0 && <strong style={{marginLeft:'auto', color:'#fb7185'}}>{monitoring.alerts.length}</strong>}
              {isAlerts && alerts.length > 0 && (
                <span style={{
                  marginLeft: 'auto', background: '#ef4444', color: '#fff',
                  borderRadius: 10, fontSize: 9, padding: '1px 5px',
                  fontFamily: 'Orbitron', fontWeight: 700, minWidth: 18, textAlign: 'center',
                }}>
                  {alerts.length > 99 ? '99+' : alerts.length}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="sidebar-footer" style={{ padding: '8px 16px', borderTop: '1px solid rgba(14,77,107,0.4)' }}>
        <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#1e4d6b', textAlign: 'center', letterSpacing: '0.1em' }}>
          AXIOM DEFENSE · DEMO
        </div>
      </div>
    </aside>
  );
}
