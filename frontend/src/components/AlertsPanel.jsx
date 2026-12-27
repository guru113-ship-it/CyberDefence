import React, { useState } from 'react';
import { resolveIncident } from '../utils/api';
import AnalyticsPanel from './AnalyticsPanel';

const SEV_COLOR = { critical:'#ef4444', high:'#f59e0b', medium:'#06b6d4', low:'#10b981' };

export default function AlertsPanel({ alerts = [], admin }) {
  const [tab, setTab] = useState(() => {
    try {
      const requested = window.sessionStorage.getItem('axiom:alerts-tab');
      if (requested) window.sessionStorage.removeItem('axiom:alerts-tab');
      return requested === 'analytics' ? 'analytics' : 'alerts';
    } catch {
      return 'alerts';
    }
  });
  const [error, setError] = useState("");
  const [filter, setFilter] = useState('all');
  const filtered = filter === 'all' ? alerts : alerts.filter(a => a.severity === filter);

  return (
    <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
      <div className="cyber-panel" style={{ padding:'8px 12px', display:'flex', alignItems:'center', gap:10, flexWrap:'wrap' }}>
        <div className="alerts-mode-tabs" role="tablist" aria-label="Alerts views">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'alerts'}
            className={`alerts-mode-tab${tab === 'alerts' ? ' active' : ''}`}
            onClick={() => setTab('alerts')}
          >
            ALERTS
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'analytics'}
            className={`alerts-mode-tab${tab === 'analytics' ? ' active' : ''}`}
            onClick={() => setTab('analytics')}
          >
            DETECTION ANALYTICS
          </button>
        </div>

        {tab === 'alerts' && (
          <>
            <div style={{ display:'flex', gap:5, flexWrap:'wrap' }}>
              {['all','critical','high','medium','low'].map(s => (
                <button key={s} onClick={() => setFilter(s)} className="btn-cyber"
                  style={{ padding:'3px 10px', fontSize:9, borderColor: filter===s ? SEV_COLOR[s]||'#06b6d4' : 'rgba(14,77,107,0.5)',
                    color: filter===s ? SEV_COLOR[s]||'#06b6d4' : '#38bdf8', background: filter===s ? `${SEV_COLOR[s]||'#06b6d4'}18` : 'transparent' }}>
                  {s.toUpperCase()} {s!=='all' && `(${alerts.filter(a=>a.severity===s).length})`}
                </button>
              ))}
            </div>
            <span style={{ marginLeft:'auto', fontFamily:"'Share Tech Mono'", fontSize:10, color:'#ef4444' }}>
              {alerts.filter(a=>a.severity==='critical' && a.status==='active').length} CRITICAL ACTIVE
            </span>
          </>
        )}

        {tab === 'analytics' && (
          <span style={{ marginLeft:'auto', fontFamily:"'Share Tech Mono'", fontSize:8, color:'#4f9db8' }}>
            ACTIVITY TIMELINE · ATTACK DISTRIBUTION · POSTURE · CONTAINMENT · RL DIAGNOSTICS
          </span>
        )}
      </div>

      {error && <div role="alert">{error}</div>}
      {tab === 'analytics' ? <AnalyticsPanel /> : (
        <div style={{ display:'grid', gridTemplateColumns:'repeat(auto-fill,minmax(340px,1fr))', gap:10 }}>
          {filtered.slice(0,50).map((alert, i) => {
            const c = SEV_COLOR[alert.severity] || '#06b6d4';
            return (
              <div key={alert.alert_id||i} style={{
                padding:'14px 16px',
                background:`rgba(${alert.severity==='critical'?'239,68,68':alert.severity==='high'?'245,158,11':'6,182,212'},0.05)`,
                border:`1px solid ${c}35`, borderLeft:`3px solid ${c}`, borderRadius:3,
                animation: i===0 ? 'countUp 0.3s ease-out' : 'none',
              }}>
                <div style={{ display:'flex', justifyContent:'space-between', marginBottom:8 }}>
                  <span className={`badge badge-${alert.severity}`}>{alert.severity?.toUpperCase()}</span>
                  <span style={{ fontFamily:"'Share Tech Mono'", fontSize:9, color:'#38bdf8' }}>
                    {new Date(alert.timestamp).toLocaleTimeString('en-US',{hour12:false})}
                  </span>
                </div>
                <div style={{ fontFamily:'Orbitron', fontSize:11, color:'#e0f2fe', fontWeight:700, marginBottom:6 }}>
                  {alert.is_simulated && "SYNTHETIC · "}{alert.title || alert.attack_type?.replace(/_/g,' ').toUpperCase() || 'THREAT DETECTED'}
                </div>
                <div style={{ display:'flex', gap:12, fontFamily:"'Share Tech Mono'", fontSize:10, color:'#38bdf8', marginBottom:8 }}>
                  <span>SRC: {alert.src_ip}</span>
                  <span>DST: {alert.dst_ip || '—'}</span>
                </div>
                <div style={{color:'#7dd3fc',fontSize:12,marginBottom:8}}>{alert.event_id} · {alert.status.toUpperCase()}
                  {admin && alert.status === 'active' && alert.outcome==='demo_proposal' &&
                    <button style={{marginLeft:12}} className="overview-link-btn" onClick={()=>resolveIncident(alert.event_id).then(()=>setError("")).catch(()=>setError("Update failed"))}>RESOLVE</button>}
                </div>
                {alert.action_taken && (
                  <div style={{ padding:'4px 8px', background:'rgba(6,182,212,0.1)', border:'1px solid rgba(6,182,212,0.2)', borderRadius:2 }}>
                    <span style={{ fontFamily:"'Share Tech Mono'", fontSize:9, color:'#38bdf8' }}>{alert.proposal} · </span>
                    <span style={{ fontFamily:"'Share Tech Mono'", fontSize:9, color:'#10b981' }}>
                      {alert.action_taken?.replace(/_/g,' ').toUpperCase()}
                    </span>
                  </div>
                )}
              </div>
            );
          })}
          {!filtered.length && (
            <div style={{ gridColumn:'1/-1', textAlign:'center', padding:40 }}>
              <div style={{ fontFamily:'Orbitron', fontSize:14, color:'#10b981', marginBottom:8 }}>NO MATCHING ALERTS</div>
              <div style={{ fontFamily:"'Share Tech Mono'", fontSize:11, color:'#38bdf8' }}>No {filter==='all'?'':filter} alerts at this time</div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

