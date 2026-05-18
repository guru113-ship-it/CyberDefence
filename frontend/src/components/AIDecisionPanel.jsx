import React, { useState, useEffect } from 'react';
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, LineChart, Line } from 'recharts';
import { fetchRLStats, fetchQTable } from '../utils/api';

const ACTION_META = {
  allow_traffic:   { color: '#10b981', icon: '✓', risk: 0 },
  alert_admin:     { color: '#f59e0b', icon: '🔔', risk: 1 },
  rate_limit:      { color: '#06b6d4', icon: '⚡', risk: 2 },
  block_ip:        { color: '#ef4444', icon: '🚫', risk: 3 },
  trigger_honeypot:{ color: '#8b5cf6', icon: '🍯', risk: 4 },
  isolate_node:    { color: '#dc2626', icon: '⛔', risk: 5 },
  revoke_access:   { color: '#f97316', icon: '🔑', risk: 4 },
  full_lockdown:   { color: '#ef4444', icon: '🔒', risk: 8 },
};

function DecisionCard({ decision, index }) {
  const meta = ACTION_META[decision.action] || { color: '#06b6d4', icon: '?', risk: 0 };
  const isNew = index === 0;
  const topFeatures = decision.xai?.top_features || [];
  return (
    <div style={{
      padding: '14px 16px', marginBottom: 8,
      background: isNew ? `rgba(${meta.color.slice(1).match(/../g).map(x=>parseInt(x,16)).join(',')},0.08)` : 'rgba(0,38,61,0.6)',
      border: `1px solid ${isNew ? meta.color + '50' : 'rgba(14,77,107,0.3)'}`,
      borderLeft: `3px solid ${meta.color}`,
      borderRadius: 3,
      animation: isNew ? 'countUp 0.3s ease-out' : 'none',
      transition: 'all 0.3s',
    }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span style={{ fontSize: 20 }}>{meta.icon}</span>
          <div>
            <div style={{ fontFamily: 'Orbitron', fontSize: 11, color: meta.color, fontWeight: 700 }}>
              {decision.action?.replace(/_/g, ' ').toUpperCase()}
            </div>
            <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#38bdf8', marginTop: 2 }}>
              {new Date(decision.timestamp).toLocaleTimeString('en-US', { hour12: false })} · {decision.attack_type?.replace(/_/g, ' ')}
            </div>
          </div>
        </div>
        <div style={{ textAlign: 'right' }}>
          <div style={{ fontFamily: 'Orbitron', fontSize: 16, color: '#10b981' }}>+{decision.reward_signal?.toFixed(2) ?? '—'}</div>
          <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#38bdf8' }}>REWARD</div>
        </div>
      </div>

      <div style={{ marginBottom: 6 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 3 }}>
          <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#7dd3fc' }}>CONFIDENCE</span>
          <span style={{ fontFamily: 'Orbitron', fontSize: 10, color: '#06b6d4' }}>{((decision.confidence || 0.85) * 100).toFixed(0)}%</span>
        </div>
        <div style={{ height: 3, background: 'rgba(14,77,107,0.4)', borderRadius: 2 }}>
          <div style={{ height: 3, width: `${(decision.confidence || 0.85) * 100}%`, background: 'linear-gradient(90deg, #06b6d4, #00f5ff)', borderRadius: 2, boxShadow: '0 0 4px #06b6d4' }} />
        </div>
      </div>

      <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#7dd3fc' }}>
        ε = {decision.epsilon?.toFixed(4) ?? '0.1500'} · Q-Learning Agent
      </div>

      <div style={{
        marginTop: 8, padding: '6px 10px',
        background: 'rgba(6,182,212,0.05)', border: '1px solid rgba(6,182,212,0.15)',
        borderRadius: 2,
      }}>
        <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#38bdf8', marginBottom: 2 }}>EXPLAINABLE AI — DECISION RATIONALE</div>
        <div style={{ fontFamily: 'Rajdhani', fontSize: 12, color: '#7dd3fc', lineHeight: 1.5 }}>
          {decision.reason || 'RL agent selected optimal defense action based on current threat state and historical Q-values.'}
        </div>
        {!!topFeatures.length && (
          <div style={{ marginTop: 8, display: 'grid', gap: 4 }}>
            {topFeatures.map((feature) => (
              <div key={feature.key} style={{ display: 'flex', justifyContent: 'space-between', gap: 10 }}>
                <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#7dd3fc' }}>{feature.name}</span>
                <span style={{ fontFamily: 'Orbitron', fontSize: 10, color: '#10b981' }}>+{feature.contribution}</span>
              </div>
            ))}
          </div>
        )}
        {(decision.terminated_user_id || decision.terminated_process_id) && (
          <div style={{ marginTop: 8, fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#f97316' }}>
            Target: {decision.terminated_user_id || decision.target_entity?.user_id || 'session'} / {decision.terminated_process_id || decision.target_entity?.process_id || 'n/a'}
          </div>
        )}
      </div>
    </div>
  );
}

export default function AIDecisionPanel({ decisions }) {
  const [rlStats, setRlStats] = useState(null);
  const [qTable, setQTable] = useState(null);

  useEffect(() => {
    Promise.all([fetchRLStats(), fetchQTable()])
      .then(([stats, qt]) => { setRlStats(stats); setQTable(qt); })
      .catch(() => {});
  }, []);

  const actionCounts = decisions.reduce((acc, d) => {
    const a = d.action || 'unknown';
    acc[a] = (acc[a] || 0) + 1;
    return acc;
  }, {});
  const actionData = Object.entries(actionCounts).map(([action, count]) => ({
    action: action.replace(/_/g, ' ').slice(0, 12),
    count,
    color: ACTION_META[action]?.color || '#06b6d4',
  }));

  const rewardData = decisions.slice(0, 20).reverse().map((d, i) => ({
    t: i, reward: d.reward_signal || 0,
  }));

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '1fr 340px', gap: 12, height: '100%', alignItems: 'start' }}>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        {rlStats && (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4,1fr)', gap: 10 }}>
            {[
              { label: 'TOTAL DECISIONS', value: rlStats.total_decisions?.toLocaleString() ?? '—', color: '#06b6d4' },
              { label: 'ACCURACY', value: `${((rlStats.decision_accuracy ?? 0) * 100).toFixed(1)}%`, color: '#10b981' },
              { label: 'Q-TABLE STATES', value: rlStats.q_table_states?.toLocaleString() ?? '—', color: '#8b5cf6' },
              { label: 'EPSILON', value: rlStats.epsilon?.toFixed(4) ?? '—', color: '#f59e0b' },
            ].map(({ label, value, color }) => (
              <div key={label} className="cyber-panel" style={{ padding: '10px 14px' }}>
                <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#38bdf8', marginBottom: 4 }}>{label}</div>
                <div style={{ fontFamily: 'Orbitron', fontSize: 18, color, fontWeight: 700, filter: `drop-shadow(0 0 4px ${color})` }}>{value}</div>
              </div>
            ))}
          </div>
        )}

        <div className="cyber-panel" style={{ padding: '14px 18px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
            <span style={{ fontFamily: 'Orbitron', fontSize: 10, color: '#06b6d4', letterSpacing: '0.1em' }}>AUTONOMOUS DEFENSE DECISIONS</span>
            <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#10b981' }}>
              Q-Learning + DQN Active
            </span>
          </div>
          <div style={{ maxHeight: 500, overflowY: 'auto' }}>
            {decisions.slice(0, 15).map((d, i) => (
              <DecisionCard key={d.decision_id || i} decision={d} index={i} />
            ))}
            {!decisions.length && (
              <div style={{ textAlign: 'center', padding: 40, color: '#38bdf8', fontFamily: "'Share Tech Mono'", fontSize: 11 }}>
                RL agent monitoring... no attacks detected yet
              </div>
            )}
          </div>
        </div>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div className="cyber-panel" style={{ padding: '14px 18px' }}>
          <div style={{ fontFamily: 'Orbitron', fontSize: 10, color: '#06b6d4', marginBottom: 10 }}>ACTION DISTRIBUTION</div>
          {actionData.length > 0 ? (
            <ResponsiveContainer width="100%" height={160}>
              <BarChart data={actionData} layout="vertical" margin={{ left: 0, right: 20 }}>
                <XAxis type="number" tick={{ fill: '#38bdf8', fontSize: 9, fontFamily: "'Share Tech Mono'" }} />
                <YAxis type="category" dataKey="action" tick={{ fill: '#7dd3fc', fontSize: 9, fontFamily: "'Share Tech Mono'" }} width={80} />
                <Tooltip contentStyle={{ background: '#001424', border: '1px solid #06b6d4', borderRadius: 2, fontFamily: "'Share Tech Mono'", fontSize: 11, color: '#e0f2fe' }} />
                <Bar dataKey="count" fill="#06b6d4" radius={[0, 2, 2, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <div style={{ textAlign: 'center', padding: 20, color: '#38bdf8', fontFamily: "'Share Tech Mono'", fontSize: 11 }}>Collecting data...</div>
          )}
        </div>

        <div className="cyber-panel" style={{ padding: '14px 18px' }}>
          <div style={{ fontFamily: 'Orbitron', fontSize: 10, color: '#06b6d4', marginBottom: 10 }}>REWARD TREND</div>
          <ResponsiveContainer width="100%" height={120}>
            <LineChart data={rewardData} margin={{ top: 5, right: 5, bottom: 0, left: 0 }}>
              <XAxis dataKey="t" hide />
              <YAxis tick={{ fill: '#38bdf8', fontSize: 9 }} />
              <Tooltip contentStyle={{ background: '#001424', border: '1px solid #06b6d4', borderRadius: 2, fontFamily: "'Share Tech Mono'", fontSize: 11, color: '#e0f2fe' }} />
              <Line type="monotone" dataKey="reward" stroke="#10b981" strokeWidth={2} dot={false} />
            </LineChart>
          </ResponsiveContainer>
        </div>

        {qTable && (
          <div className="cyber-panel" style={{ padding: '14px 18px' }}>
            <div style={{ fontFamily: 'Orbitron', fontSize: 10, color: '#06b6d4', marginBottom: 10 }}>Q-TABLE TOP STATES</div>
            {qTable.entries?.slice(0, 5).map((entry, i) => (
              <div key={i} style={{ marginBottom: 8, padding: '6px 8px', background: 'rgba(6,182,212,0.04)', border: '1px solid rgba(14,77,107,0.3)', borderRadius: 2 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 3 }}>
                  <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#7dd3fc' }}>
                    {entry.best_action?.replace(/_/g,' ')}
                  </span>
                  <span style={{ fontFamily: 'Orbitron', fontSize: 10, color: '#10b981' }}>
                    Q={entry.q_value}
                  </span>
                </div>
                <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#38bdf8' }}>{entry.state?.slice(0, 25)}...</div>
              </div>
            ))}
          </div>
        )}

        <div className="cyber-panel" style={{ padding: '14px 18px' }}>
          <div style={{ fontFamily: 'Orbitron', fontSize: 10, color: '#06b6d4', marginBottom: 10 }}>ZERO TRUST STATUS</div>
          {['Never Trust', 'Always Verify', 'Least Privilege', 'Micro-Segment'].map(p => (
            <div key={p} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
              <div style={{ width: 6, height: 6, borderRadius: '50%', background: '#10b981', boxShadow: '0 0 4px #10b981', flexShrink: 0 }} />
              <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#7dd3fc' }}>{p}</span>
              <span style={{ marginLeft: 'auto', fontFamily: 'Orbitron', fontSize: 9, color: '#10b981' }}>ACTIVE</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
