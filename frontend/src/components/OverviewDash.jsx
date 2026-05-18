import React, { useState, useEffect } from 'react';
import { AreaChart, Area, BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, PieChart, Pie, Cell } from 'recharts';
import { fetchDashboardTimeline } from '../utils/api';

const SEVERITY_COLORS = { critical: '#ef4444', high: '#f59e0b', medium: '#06b6d4', low: '#10b981' };

function StatCard({ label, value, sub, color = '#06b6d4', icon }) {
  return (
    <div className="cyber-panel" style={{ padding: '14px 18px', position: 'relative', overflow: 'hidden' }}>
      <div style={{ position: 'absolute', top: 0, left: 0, right: 0, height: 2, background: `linear-gradient(90deg, transparent, ${color}, transparent)` }} />
      <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#38bdf8', letterSpacing: '0.15em', marginBottom: 6 }}>{label}</div>
      <div style={{ fontFamily: 'Orbitron', fontSize: 26, fontWeight: 900, color, lineHeight: 1, filter: `drop-shadow(0 0 6px ${color})` }}>{value ?? '—'}</div>
      {sub && <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#38bdf8', marginTop: 4 }}>{sub}</div>}
      {icon && <div style={{ position: 'absolute', right: 14, top: '50%', transform: 'translateY(-50%)', fontSize: 28, opacity: 0.12 }}>{icon}</div>}
    </div>
  );
}

function ThreatPieChart({ events }) {
  const counts = {};
  events.filter(e => e.is_attack).forEach(e => {
    const t = e.attack_type || 'unknown';
    counts[t] = (counts[t] || 0) + 1;
  });
  const data = Object.entries(counts).map(([name, value]) => ({ name, value }));
  const COLORS = ['#ef4444','#f59e0b','#06b6d4','#8b5cf6','#10b981','#f97316','#e11d48'];
  if (!data.length) return <div style={{ color: '#38bdf8', textAlign: 'center', padding: 30, fontFamily: "'Share Tech Mono'", fontSize: 11 }}>Collecting data...</div>;
  return (
    <ResponsiveContainer width="100%" height={180}>
      <PieChart>
        <Pie data={data} cx="50%" cy="50%" innerRadius={40} outerRadius={80} paddingAngle={2} dataKey="value">
          {data.map((_, i) => <Cell key={i} fill={COLORS[i % COLORS.length]} />)}
        </Pie>
        <Tooltip contentStyle={{ background: '#001424', border: '1px solid #06b6d4', borderRadius: 2, fontFamily: "'Share Tech Mono'", fontSize: 11, color: '#e0f2fe' }} />
      </PieChart>
    </ResponsiveContainer>
  );
}

function LiveEventFeed({ events }) {
  return (
    <div style={{ maxHeight: 260, overflowY: 'auto' }}>
      {events.slice(0, 20).map((ev, i) => (
        <div key={ev.event_id || i} style={{
          display: 'flex', alignItems: 'center', gap: 8,
          padding: '5px 0', borderBottom: '1px solid rgba(14,77,107,0.2)',
          animation: i === 0 ? 'countUp 0.3s ease-out' : 'none',
        }}>
          <div style={{ width: 6, height: 6, borderRadius: '50%', flexShrink: 0,
            background: ev.is_attack ? (ev.severity === 'critical' ? '#ef4444' : '#f59e0b') : '#10b981',
            boxShadow: ev.is_attack ? '0 0 4px #ef4444' : '0 0 4px #10b981',
          }} />
          <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#38bdf8', flexShrink: 0 }}>
            {new Date(ev.timestamp).toLocaleTimeString('en-US', { hour12: false })}
          </span>
          <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#7dd3fc', flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {ev.src_ip} → {ev.dst_ip}
          </span>
          {ev.is_attack && (
            <span className={`badge badge-${ev.severity}`} style={{ flexShrink: 0 }}>
              {ev.attack_type?.replace(/_/g,' ').toUpperCase().slice(0,12)}
            </span>
          )}
        </div>
      ))}
    </div>
  );
}

function RLDecisionFeed({ decisions }) {
  const ACTION_COLORS = {
    block_ip: '#ef4444', isolate_node: '#dc2626', trigger_honeypot: '#8b5cf6',
    alert_admin: '#f59e0b', rate_limit: '#06b6d4', revoke_access: '#f97316',
    full_lockdown: '#ef4444', allow_traffic: '#10b981',
  };
  return (
    <div style={{ maxHeight: 260, overflowY: 'auto' }}>
      {decisions.slice(0, 10).map((d, i) => (
        <div key={d.decision_id || i} style={{
          padding: '8px 0', borderBottom: '1px solid rgba(14,77,107,0.2)',
          animation: i === 0 ? 'countUp 0.3s ease-out' : 'none',
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 3 }}>
            <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#38bdf8' }}>
              {new Date(d.timestamp).toLocaleTimeString('en-US', { hour12: false })}
            </span>
            <span style={{
              padding: '1px 8px', borderRadius: 2, fontSize: 9, fontFamily: 'Orbitron', fontWeight: 700,
              background: `rgba(${ACTION_COLORS[d.action] ? '0,0,0' : '6,182,212'},0.2)`,
              color: ACTION_COLORS[d.action] || '#06b6d4',
              border: `1px solid ${ACTION_COLORS[d.action] || '#06b6d4'}50`,
            }}>
              {d.action?.replace(/_/g,' ').toUpperCase()}
            </span>
            <span style={{ marginLeft: 'auto', fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#10b981' }}>
              +{d.reward_signal?.toFixed(1)}
            </span>
          </div>
          <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#7dd3fc', paddingLeft: 2 }}>
            {d.attack_type?.replace(/_/g,' ')} · ε={d.epsilon?.toFixed(3)}
          </div>
        </div>
      ))}
      {!decisions.length && (
        <div style={{ textAlign: 'center', padding: 20, color: '#38bdf8', fontFamily: "'Share Tech Mono'", fontSize: 11 }}>
          Awaiting RL decisions...
        </div>
      )}
    </div>
  );
}

export default function OverviewDash({ socket }) {
  const { networkEvents, logs, alerts, rlDecisions, dashStats } = socket;
  const [timeline, setTimeline] = useState([]);

  useEffect(() => {
    fetchDashboardTimeline()
      .then(d => setTimeline(d.timeline || []))
      .catch(() => {
        const pts = [];
        for (let i = 23; i >= 0; i--) {
          pts.push({ hour: i, attacks: Math.floor(Math.random()*40), normal: Math.floor(Math.random()*800+200) });
        }
        setTimeline(pts);
      });
  }, []);

  const attackCount = networkEvents.filter(e => e.is_attack).length;
  const normalCount = networkEvents.filter(e => !e.is_attack).length;
  const mlAccuracy  = dashStats?.rl_accuracy ? `${(dashStats.rl_accuracy * 100).toFixed(1)}%` : '—';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 10 }}>
        <StatCard label="EVENTS TODAY"     value={dashStats?.total_events_today?.toLocaleString() ?? networkEvents.length} color="#06b6d4" icon="⚡" />
        <StatCard label="ATTACKS BLOCKED"  value={dashStats?.attacks_blocked?.toLocaleString() ?? attackCount} color="#ef4444" icon="🛡" />
        <StatCard label="ACTIVE THREATS"   value={dashStats?.active_threats ?? '—'} color="#f59e0b" icon="⚠" />
        <StatCard label="RL ACCURACY"      value={mlAccuracy} color="#10b981" sub="Q-Learning Agent" icon="🧠" />
        <StatCard label="NODES HEALTHY"    value={dashStats?.nodes_healthy != null ? `${dashStats.nodes_healthy}/12` : '—'} color="#8b5cf6" icon="🖧" />
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr 1fr', gap: 12, alignItems: 'start' }}>
        <div className="cyber-panel" style={{ padding: '14px 18px' }}>
          <PanelTitle>24H TRAFFIC TIMELINE</PanelTitle>
          <ResponsiveContainer width="100%" height={180}>
            <AreaChart data={timeline} margin={{ top: 5, right: 5, bottom: 5, left: 0 }}>
              <defs>
                <linearGradient id="cgNormal" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%"  stopColor="#06b6d4" stopOpacity={0.4}/>
                  <stop offset="95%" stopColor="#06b6d4" stopOpacity={0}/>
                </linearGradient>
                <linearGradient id="cgAttack" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%"  stopColor="#ef4444" stopOpacity={0.5}/>
                  <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                </linearGradient>
              </defs>
              <XAxis dataKey="hour" tick={{ fill: '#38bdf8', fontSize: 9, fontFamily: "'Share Tech Mono'" }} />
              <YAxis tick={{ fill: '#38bdf8', fontSize: 9, fontFamily: "'Share Tech Mono'" }} />
              <Tooltip contentStyle={{ background: '#001424', border: '1px solid #06b6d4', borderRadius: 2, fontFamily: "'Share Tech Mono'", fontSize: 11, color: '#e0f2fe' }} />
              <Area type="monotone" dataKey="normal"  stroke="#06b6d4" fill="url(#cgNormal)" strokeWidth={1.5} />
              <Area type="monotone" dataKey="attacks" stroke="#ef4444" fill="url(#cgAttack)" strokeWidth={1.5} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        <div className="cyber-panel" style={{ padding: '14px 18px' }}>
          <PanelTitle>ATTACK DISTRIBUTION</PanelTitle>
          <ThreatPieChart events={networkEvents} />
        </div>

        <div className="cyber-panel" style={{ padding: '14px 18px' }}>
          <PanelTitle>NETWORK HEALTH</PanelTitle>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginTop: 8 }}>
            {[
              { label: 'Overall Health', val: dashStats?.network_health ?? 0.87, color: '#10b981' },
              { label: 'RL Confidence',  val: dashStats?.rl_accuracy ?? 0.92,    color: '#06b6d4' },
              { label: 'Threat Index',   val: dashStats?.active_threats / 15 ?? 0.3, color: '#ef4444' },
              { label: 'Detection Rate', val: attackCount / Math.max(networkEvents.length, 1), color: '#f59e0b' },
            ].map(({ label, val, color }) => (
              <div key={label}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                  <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#7dd3fc' }}>{label}</span>
                  <span style={{ fontFamily: 'Orbitron', fontSize: 11, color }}>{(val * 100).toFixed(0)}%</span>
                </div>
                <div style={{ height: 3, background: 'rgba(14,77,107,0.4)', borderRadius: 2 }}>
                  <div className="progress-bar" style={{ width: `${Math.min(val * 100, 100)}%`, background: `linear-gradient(90deg, ${color}, ${color}88)`, boxShadow: `0 0 6px ${color}` }} />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <div className="cyber-panel" style={{ padding: '14px 18px' }}>
          <PanelTitle badge={networkEvents.length}>LIVE NETWORK EVENTS</PanelTitle>
          <LiveEventFeed events={networkEvents} />
        </div>

        <div className="cyber-panel" style={{ padding: '14px 18px' }}>
          <PanelTitle badge={rlDecisions.length}>AI DEFENSE DECISIONS</PanelTitle>
          <RLDecisionFeed decisions={rlDecisions} />
        </div>
      </div>

      <div className="cyber-panel" style={{ padding: '14px 18px' }}>
        <PanelTitle badge={alerts.filter(a => a.severity === 'critical').length} badgeColor="#ef4444">ACTIVE ALERTS</PanelTitle>
        <div style={{ display: 'flex', gap: 10, overflowX: 'auto', paddingBottom: 4 }}>
          {alerts.slice(0, 8).map((alert, i) => (
            <div key={alert.alert_id || i} style={{
              minWidth: 220, padding: '10px 14px',
              background: `rgba(${alert.severity === 'critical' ? '239,68,68' : '245,158,11'},0.08)`,
              border: `1px solid ${alert.severity === 'critical' ? 'rgba(239,68,68,0.3)' : 'rgba(245,158,11,0.3)'}`,
              borderRadius: 3, flexShrink: 0,
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                <span className={`badge badge-${alert.severity}`}>{alert.severity?.toUpperCase()}</span>
                <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#38bdf8' }}>
                  {new Date(alert.timestamp).toLocaleTimeString('en-US', { hour12: false })}
                </span>
              </div>
              <div style={{ fontFamily: 'Rajdhani', fontSize: 12, fontWeight: 600, color: '#e0f2fe', marginBottom: 3 }}>
                {alert.title || alert.attack_type?.replace(/_/g,' ').toUpperCase() || 'THREAT DETECTED'}
              </div>
              <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#38bdf8' }}>
                {alert.src_ip} → {alert.dst_ip || 'internal'}
              </div>
            </div>
          ))}
          {!alerts.length && (
            <div style={{ flex: 1, textAlign: 'center', color: '#10b981', fontFamily: "'Share Tech Mono'", fontSize: 11, padding: 16 }}>
              ✓ No active alerts — system secure
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function PanelTitle({ children, badge, badgeColor = '#06b6d4' }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12 }}>
      <span style={{ fontFamily: 'Orbitron', fontSize: 10, fontWeight: 700, color: '#06b6d4', letterSpacing: '0.1em' }}>{children}</span>
      {badge > 0 && (
        <span style={{ background: badgeColor, color: '#000', borderRadius: 10, fontSize: 9, padding: '1px 6px', fontFamily: 'Orbitron', fontWeight: 700 }}>{badge}</span>
      )}
    </div>
  );
}
