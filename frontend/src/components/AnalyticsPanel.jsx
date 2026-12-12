import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Area,
  AreaChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { RefreshCw } from 'lucide-react';
import { fetchOverviewSummary } from '../utils/api';
import { asArray, RANGE_OPTIONS } from '../utils/overview';

const ATTACK_COLORS = ['#ef4444', '#f59e0b', '#06b6d4', '#a855f7', '#10b981', '#f97316', '#e11d48'];

const TOOLTIP_STYLE = {
  background: '#02111d',
  border: '1px solid rgba(0,217,245,0.4)',
  borderRadius: 2,
  fontFamily: "'Share Tech Mono'",
  fontSize: 10,
  color: '#e0f2fe',
};

function formatUtcClock(value) {
  if (!value) return '--:--:--Z';
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return '--:--:--Z';
  return `${date.toLocaleTimeString('en-US', { hour12: false, timeZone: 'UTC' })}Z`;
}

function Panel({ title, badge, children, className = '' }) {
  return (
    <section className={`cyber-panel analytics-panel ${className}`.trim()}>
      <div className="analytics-panel-head">
        <span>{title}</span>
        {badge != null && <span className="analytics-badge">{badge}</span>}
      </div>
      {children}
    </section>
  );
}

function ActivityTimeline({ data }) {
  return (
    <Panel title="ACTIVITY TIMELINE" badge={data.length}>
      {data.length ? (
        <ResponsiveContainer width="100%" height={190}>
          <AreaChart data={data} margin={{ top: 4, right: 6, bottom: 0, left: 0 }}>
            <defs>
              <linearGradient id="analyticsEvents" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.3} />
                <stop offset="95%" stopColor="#22d3ee" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="analyticsAttacks" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#ef4444" stopOpacity={0.38} />
                <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="analyticsBlocked" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#10b981" stopOpacity={0.3} />
                <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
              </linearGradient>
            </defs>
            <XAxis dataKey="label" tick={{ fill: '#4f8ba1', fontSize: 7, fontFamily: "'Share Tech Mono'" }} />
            <YAxis allowDecimals={false} tick={{ fill: '#4f8ba1', fontSize: 7, fontFamily: "'Share Tech Mono'" }} width={24} />
            <Tooltip contentStyle={TOOLTIP_STYLE} />
            <Area type="monotone" dataKey="events" name="Events" stroke="#22d3ee" fill="url(#analyticsEvents)" strokeWidth={1.3} />
            <Area type="monotone" dataKey="attacks" name="Attacks" stroke="#ef4444" fill="url(#analyticsAttacks)" strokeWidth={1.3} />
            <Area type="monotone" dataKey="blocked" name="Confirmed blocks" stroke="#10b981" fill="url(#analyticsBlocked)" strokeWidth={1.2} />
          </AreaChart>
        </ResponsiveContainer>
      ) : (
        <div className="analytics-empty">No runtime activity in this window.</div>
      )}
    </Panel>
  );
}

function AttackDistribution({ data }) {
  return (
    <Panel title="ATTACK DISTRIBUTION" badge={data.length}>
      {data.length ? (
        <div className="analytics-distribution">
          <ResponsiveContainer width="52%" height={190}>
            <PieChart>
              <Pie data={data} cx="50%" cy="50%" innerRadius={38} outerRadius={64} paddingAngle={2} dataKey="value">
                {data.map((entry, index) => <Cell key={entry.name} fill={ATTACK_COLORS[index % ATTACK_COLORS.length]} />)}
              </Pie>
              <Tooltip contentStyle={TOOLTIP_STYLE} />
            </PieChart>
          </ResponsiveContainer>
          <div className="analytics-distribution-list">
            {data.slice(0, 7).map((entry, index) => (
              <div key={entry.name}>
                <span style={{ background: ATTACK_COLORS[index % ATTACK_COLORS.length] }} />
                <span>{String(entry.name).replace(/_/g, ' ')}</span>
                <strong>{entry.value}</strong>
              </div>
            ))}
          </div>
        </div>
      ) : (
        <div className="analytics-empty">No attacks recorded in this window.</div>
      )}
    </Panel>
  );
}

function PostureMetric({ label, value, display, color, help }) {
  const available = value !== null && value !== undefined && value !== ''
    && Number.isFinite(Number(value));
  const percent = available ? Math.max(0, Math.min(100, Number(value) * 100)) : 0;
  return (
    <div className="analytics-metric" title={help}>
      <div className="analytics-metric-top">
        <span>{label}</span>
        <strong style={{ color: available ? color : '#64748b' }}>{available ? display : 'UNAVAILABLE'}</strong>
      </div>
      <div className="analytics-meter">
        <span style={{ width: `${percent}%`, background: color, boxShadow: `0 0 6px ${color}` }} />
      </div>
    </div>
  );
}

function PosturePanel({ health, detection, blockedKpi, rl, warnings }) {
  const managed = Number(health?.managed_nodes || 0);
  const healthyRatio = managed > 0 ? Number(health.healthy_nodes) / managed : null;
  const compromisedRatio = managed > 0 ? Number(health.compromised_nodes) / managed : null;
  const attacksDetected = Number(blockedKpi?.attacks_detected ?? 0);
  const blocked = Number(blockedKpi?.value ?? 0);
  const containmentRatio = attacksDetected > 0 ? blocked / attacksDetected : null;
  const rlAccuracy = rl?.total_decisions > 0 ? rl.decision_accuracy : null;

  return (
    <Panel title="SECURITY POSTURE">
      <PostureMetric label="Managed nodes healthy" value={healthyRatio} display={`${Math.round((healthyRatio || 0) * 100)}%`} color="#10b981" help={health?.definition} />
      <PostureMetric label="Managed nodes compromised" value={compromisedRatio} display={`${health?.compromised_nodes ?? 0}/${health?.managed_nodes ?? 0}`} color="#ef4444" help="Managed nodes with status active_attack." />
      <PostureMetric label="Detection coverage" value={detection?.live_coverage} display={`${Math.round((detection?.live_coverage || 0) * 100)}%`} color="#22d3ee" help="Runtime records carrying a detection confidence outcome." />
      <PostureMetric label="Confirmed containment" value={containmentRatio} display={`${blocked}/${attacksDetected}`} color="#a3e635" help="Applied BLOCK_IP / ISOLATE_NODE commands divided by detected attacks." />
      <PostureMetric label="RL positive reward" value={rlAccuracy} display={`${Math.round((rlAccuracy || 0) * 100)}%`} color="#a855f7" help="Share of RL transitions with a positive reward signal." />
      {warnings.length > 0 && (
        <div className="analytics-warnings">
          {warnings.map((warning) => <div key={warning}>⚠ {warning}</div>)}
        </div>
      )}
    </Panel>
  );
}

function TopologyHealth({ health }) {
  const rows = [
    { label: 'Managed nodes', value: health?.managed_nodes },
    { label: 'Healthy nodes', value: health?.healthy_nodes },
    { label: 'Compromised', value: health?.compromised_nodes },
    { label: 'Suspected', value: health?.suspected_nodes },
    { label: 'Isolated', value: health?.isolated_nodes },
    { label: 'Honeypots', value: health?.honeypot_nodes },
    { label: 'Total discovered', value: health?.total_nodes },
  ];
  return (
    <Panel title="TOPOLOGY HEALTH REPORT">
      <div className="analytics-health-grid">
        {rows.map((row) => (
          <div key={row.label}>
            <span>{row.label}</span>
            <strong>{row.value ?? '—'}</strong>
          </div>
        ))}
      </div>
      <div className="analytics-note">{health?.definition || 'Topology health definition is unavailable.'}</div>
    </Panel>
  );
}

function RLDiagnostics({ rl, kpi, decisions }) {
  return (
    <Panel title="RL DIAGNOSTICS" badge={rl?.policy_trained ? 'TRAINED' : 'UNTRAINED'}>
      <div className="analytics-health-grid analytics-health-grid--rl">
        <div><span>Updates</span><strong>{rl?.total_updates ?? 0}</strong></div>
        <div><span>Decisions</span><strong>{rl?.total_decisions ?? 0}</strong></div>
        <div><span>Avg reward</span><strong>{Number(rl?.average_reward ?? 0).toFixed(2)}</strong></div>
        <div><span>Epsilon</span><strong>{Number(rl?.epsilon ?? 0).toFixed(2)}</strong></div>
      </div>
      {!rl?.policy_trained && (
        <div className="analytics-note">Policy is untrained: zero gradient updates recorded. Live RL performance is unavailable until training begins.</div>
      )}
      {kpi?.available === false && kpi?.caveat && <div className="analytics-note">{kpi.caveat}</div>}
      <div className="analytics-subhead">RECENT DECISIONS</div>
      <div className="analytics-rows">
        {asArray(decisions).length ? asArray(decisions).slice(0, 6).map((decision) => (
          <div key={decision.decision_id} className="analytics-row">
            <span className="analytics-row-time">{formatUtcClock(decision.timestamp)}</span>
            <span className="analytics-row-main">
              <strong>{String(decision.action || 'monitor').replace(/_/g, ' ')}</strong>
              <span>{decision.reason || decision.system_state || 'Policy decision'}</span>
            </span>
            <span style={{ color: decision.blocked ? '#10b981' : '#a855f7' }}>{decision.blocked ? 'APPLIED' : 'PROPOSED'}</span>
          </div>
        )) : <div className="analytics-empty">No defense decisions in this window.</div>}
      </div>
    </Panel>
  );
}

function containmentState(path) {
  if (path?.simulated) return { label: 'SIMULATED', color: '#a855f7' };
  if (path?.proposed || path?.command_applied === false || path?.confirmed === false) {
    return { label: 'PROPOSED', color: '#f59e0b' };
  }
  return { label: 'APPLIED', color: '#10b981' };
}

function ContainmentHistory({ paths }) {
  return (
    <Panel title="HISTORICAL CONTAINMENT" badge={paths.length} className="analytics-panel--wide">
      <div className="analytics-rows analytics-rows--containment">
        {paths.length ? paths.map((path) => {
          const state = containmentState(path);
          return (
            <div key={path.session_id || `${path.action}-${path.source_ip}-${path.target_ip}`} className="analytics-row">
              <span className="analytics-row-time">{formatUtcClock(path.timestamp || path.applied_at)}</span>
              <span className="analytics-row-main">
                <strong style={{ color: '#10b981' }}>{String(path.action || 'contain').replace(/_/g, ' ')}</strong>
                <span>{path.source_ip || '—'} → {path.target_ip || '—'}{path.seconds_until_heal != null ? ` · self-heal ${path.seconds_until_heal}s` : ''}</span>
              </span>
              <span style={{ color: state.color }}>{state.label}</span>
            </div>
          );
        }) : <div className="analytics-empty">No containment commands reported in this window.</div>}
      </div>
    </Panel>
  );
}

export default function AnalyticsPanel() {
  const [range, setRange] = useState('24h');
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [lastUpdated, setLastUpdated] = useState(null);
  const [refreshToken, setRefreshToken] = useState(0);
  const hasSummaryRef = useRef(false);

  const requestRefresh = useCallback(() => setRefreshToken((token) => token + 1), []);

  useEffect(() => {
    let active = true;
    if (hasSummaryRef.current) setRefreshing(true);
    else setLoading(true);
    setError('');

    fetchOverviewSummary(range)
      .then((payload) => {
        if (!active) return;
        if (!payload?.kpis) throw new Error('Overview payload did not include KPI data.');
        hasSummaryRef.current = true;
        setSummary(payload);
        setLastUpdated(new Date());
      })
      .catch((fetchError) => {
        if (!active) return;
        setError(
          fetchError?.response?.data?.detail
          || fetchError?.response?.data?.error
          || fetchError?.message
          || 'Unable to load analytics.'
        );
      })
      .finally(() => {
        if (!active) return;
        setLoading(false);
        setRefreshing(false);
      });

    return () => { active = false; };
  }, [range, refreshToken]);

  useEffect(() => {
    const intervalId = window.setInterval(requestRefresh, 30000);
    return () => window.clearInterval(intervalId);
  }, [requestRefresh]);

  const kpis = summary?.kpis || {};
  const warnings = useMemo(() => asArray(summary?.data_quality?.warnings), [summary?.data_quality?.warnings]);

  return (
    <div className="analytics-page">
      <div className="analytics-toolbar cyber-panel">
        <div>
          <div className="analytics-kicker">DETECTION INTELLIGENCE // DETAILED VIEW</div>
          <div className="analytics-title">OPERATIONAL ANALYTICS</div>
        </div>
        <div className="analytics-toolbar-actions">
          <div className="overview-range-tabs" role="group" aria-label="Analytics time range">
            {RANGE_OPTIONS.map((option) => (
              <button
                key={option.key}
                type="button"
                className={`overview-range-tab${range === option.key ? ' active' : ''}`}
                onClick={() => {
                  if (option.key === range) return;
                  setSummary(null);
                  setRange(option.key);
                }}
                aria-pressed={range === option.key}
              >
                {option.label}
              </button>
            ))}
          </div>
          <span className="analytics-sync">SYNC {formatUtcClock(lastUpdated)}</span>
          <button type="button" className="overview-icon-btn" onClick={requestRefresh} disabled={refreshing} title="Refresh analytics">
            <RefreshCw size={12} className={refreshing ? 'overview-spin' : undefined} />
          </button>
        </div>
      </div>

      {error && (
        <div className="overview-error-banner" role="alert">
          {summary ? `Refresh failed; showing the last successful snapshot. ${error}` : `Analytics unavailable. ${error}`}
        </div>
      )}

      {loading && !summary ? (
        <div className="analytics-loading">Synchronizing detailed analytics...</div>
      ) : (
        <>
          <div className="analytics-grid analytics-grid--top">
            <ActivityTimeline data={asArray(summary?.timeline)} />
            <AttackDistribution data={asArray(summary?.attack_distribution)} />
          </div>

          <div className="analytics-grid analytics-grid--three">
            <PosturePanel
              health={summary?.topology_health}
              detection={summary?.detection}
              blockedKpi={kpis.attacks_blocked}
              rl={summary?.rl}
              warnings={warnings}
            />
            <TopologyHealth health={summary?.topology_health} />
            <RLDiagnostics rl={summary?.rl} kpi={kpis.rl_performance} decisions={summary?.recent_decisions} />
          </div>

          <ContainmentHistory paths={asArray(summary?.blocked_paths)} />

          <div className="analytics-sources">
            SOURCES: {asArray(summary?.sources).join(' · ') || 'Awaiting overview payload.'}
            {' '}Unavailable metrics are never substituted with synthetic runtime values.
          </div>
        </>
      )}
    </div>
  );
}


