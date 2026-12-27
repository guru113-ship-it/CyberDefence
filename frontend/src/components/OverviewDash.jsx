import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ArrowUpRight,
  Pause,
  Play,
  RefreshCw,
} from 'lucide-react';
import NetworkGraph from './NetworkGraph';
import { fetchOverviewSummary } from '../utils/api';
import {
  asArray,
  eventMatchesConnection,
  filterEventsByNode,
  formatTrend,
  kpiDisplay,
  kpiStatusColor,
  mergeEvents,
  RANGE_OPTIONS,
  severityColor,
} from '../utils/overview';

const KPI_META = {
  events_detected: { label: 'EVENTS DETECTED', code: 'EVT', color: '#22d3ee' },
  attacks_blocked: { label: 'ATTACKS BLOCKED', code: 'BLK', color: '#10b981' },
  active_incidents: { label: 'ACTIVE INCIDENTS', code: 'INC', color: '#f59e0b' },
  detection_rate: { label: 'HOLDOUT RECALL', code: 'DET', color: '#f59e0b' },
  rl_performance: { label: 'TRAINING REWARD +', code: 'RL', color: '#a855f7' },
  healthy_nodes: { label: 'HEALTHY NOW', code: 'NET', color: '#10b981' },
};

const ACTIVE_ALERT_STATES = new Set(['active', 'open', 'investigating', 'acknowledged']);

function mergeByKey(primary, secondary, key) {
  const merged = new Map();
  [...asArray(primary), ...asArray(secondary)].forEach((item) => {
    if (!item) return;
    const id = item[key];
    if (!id || !merged.has(id)) merged.set(id || Symbol('item'), item);
  });
  return Array.from(merged.values());
}

function formatUtcClock(value) {
  if (!value) return '--:--:--Z';
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return '--:--:--Z';
  return `${date.toLocaleTimeString('en-US', { hour12: false, timeZone: 'UTC' })}Z`;
}

function metricState(metricKey, kpi, loading, error) {
  if (loading && !kpi) return { label: 'SYNCING', color: '#38bdf8', tone: 'pending' };
  if (error && !kpi) return { label: 'NO SIGNAL', color: '#ef4444', tone: 'critical' };
  if (!kpi) return { label: 'WAITING', color: '#64748b', tone: 'pending' };
  if (kpi.available === false) {
    if (metricKey === 'rl_performance' && /untrain/i.test(String(kpi.caveat || ''))) {
      return { label: 'UNTRAINED', color: '#a855f7', tone: 'unavailable' };
    }
    return { label: 'UNAVAILABLE', color: '#64748b', tone: 'unavailable' };
  }
  if (metricKey === 'detection_rate' && /synthetic/i.test(String(kpi.caveat || ''))) {
    return { label: 'SYNTHETIC BASELINE', color: '#f59e0b', tone: 'warning' };
  }
  const color = kpiStatusColor(kpi.status);
  const labels = {
    healthy: metricKey === 'active_incidents' ? 'NOMINAL' : 'OPERATIONAL',
    warning: 'WATCH',
    critical: 'CRITICAL',
    ai: 'ADVISORY',
    neutral: metricKey === 'attacks_blocked' ? 'CONFIRMED ONLY' : 'LIVE WINDOW',
  };
  return { label: labels[kpi.status] || 'TELEMETRY', color, tone: kpi.status || 'neutral' };
}

function metricDetail(metricKey, kpi, summary, rangeLabel, error) {
  if (kpi?.available === false) {
    return kpi.caveat || kpi.trend_reason || 'The backing source did not return a value.';
  }
  if (error && !kpi) return 'No KPI payload received.';
  if (!summary) return 'Waiting for the first overview snapshot.';
  switch (metricKey) {
    case 'events_detected':
      return `${summary.data_quality?.runtime_records_in_window ?? 0} timestamped records · ${rangeLabel}`;
    case 'attacks_blocked':
      return `${kpi?.attacks_detected ?? 0} attacks detected · applied commands only`;
    case 'active_incidents':
      return `${asArray(summary.incidents).length} lifecycle-aware groups`;
    case 'detection_rate':
      return kpi?.runtime_samples > 0
        ? `${kpi.runtime_samples} runtime-labelled samples`
        : 'Synthetic holdout baseline · no runtime labels';
    case 'rl_performance':
      return `${kpi?.total_updates ?? 0} updates · ${kpi?.total_decisions ?? 0} decisions`;
    case 'healthy_nodes':
      return `${kpi?.compromised_nodes ?? 0} compromised · ${kpi?.suspected_nodes ?? 0} suspected`;
    default:
      return '';
  }
}

function MetricModule({ metricKey, kpi, summary, rangeLabel, loading, error }) {
  const meta = KPI_META[metricKey];
  const state = metricState(metricKey, kpi, loading, error);
  const unavailable = loading || (kpi?.available === false) || (error && !kpi);
  const valueText = loading && !kpi
    ? '—'
    : error && !kpi
      ? 'NO DATA'
      : kpi?.available === false
        ? '—'
        : kpiDisplay(kpi);
  const detail = metricDetail(metricKey, kpi, summary, rangeLabel, error);
  const tooltip = kpi
    ? `${kpi.definition || meta.label}\nSource: ${kpi.source || 'n/a'}${kpi.caveat ? `\nCaveat: ${kpi.caveat}` : ''}${kpi.trend_reason ? `\nTrend: ${kpi.trend_reason}` : ''}`
    : 'No KPI payload is available yet.';

  return (
    <section
      className={`overview-metric${unavailable ? ' is-unavailable' : ''}`}
      style={{ '--metric-color': meta.color }}
      title={tooltip}
      aria-label={`${meta.label}: ${valueText}. ${state.label}. ${detail}`}
    >
      <div className="overview-metric-top">
        <span className="overview-metric-code">{meta.code}</span>
        <span className="overview-metric-led" style={{ background: state.color, boxShadow: `0 0 7px ${state.color}` }} />
      </div>
      <div className="overview-metric-label">{meta.label}</div>
      <div className="overview-metric-value" style={{ color: unavailable ? '#64748b' : state.color }}>
        {valueText}
      </div>
      <div className="overview-metric-status" style={{ color: state.color }}>
        <span className="overview-metric-status-dot" style={{ background: state.color }} />
        {state.label}
        {kpi?.trend && (
          <span className="overview-metric-trend" style={{ color: kpi.trend.direction === 'up' ? '#f59e0b' : '#10b981' }}>
            {kpi.trend.direction === 'up' ? '▲' : '▼'} {formatTrend(kpi.trend)}
          </span>
        )}
      </div>
      <div className="overview-metric-detail">{detail}</div>
    </section>
  );
}

function timestampValue(value) {
  const parsed = new Date(value || 0).getTime();
  return Number.isFinite(parsed) ? parsed : 0;
}

function titleCase(value) {
  return String(value || 'unknown').replace(/_/g, ' ');
}
function CountBlock({ label, value, color, detail }) {
  return (
    <div className="overview-count-block" style={{ '--count-color': color }}>
      <div className="overview-count-label">{label}</div>
      <div className="overview-count-value">{value}</div>
      <div className="overview-count-detail">{detail}</div>
    </div>
  );
}

function containmentState(path) {
  if (path?.simulated) return { label: 'SIMULATED', color: '#a855f7' };
  if (path?.proposed || path?.command_applied === false || path?.confirmed === false) {
    return { label: 'PROPOSED', color: '#f59e0b' };
  }
  return { label: 'APPLIED', color: '#10b981' };
}

function IncidentDefensePanel({
  incidents,
  containmentPaths,
  activeAlerts,
  selectedIncidentId,
  selectedPathKey,
  onSelectIncident,
  onSelectPath,
  onOpenAlerts,
}) {
  return (
    <section className="cyber-panel overview-panel overview-defense-panel" aria-label="Incidents and defense">
      <div className="overview-panel-head">
        <div className="overview-panel-title">INCIDENTS / DEFENSE</div>
        {onOpenAlerts && (
          <button type="button" className="overview-link-btn" onClick={onOpenAlerts}>
            ALERTS <ArrowUpRight size={11} />
          </button>
        )}
      </div>

      <div className="overview-count-strip" aria-live="polite">
        <CountBlock
          label="ACTIVE INCIDENTS"
          value={incidents.length}
          color={incidents.length ? '#f59e0b' : '#10b981'}
          detail={incidents.length ? 'Lifecycle open' : 'No open groups'}
        />
        <CountBlock
          label="CONFIRMED CONTAINMENT"
          value={containmentPaths.length}
          color={containmentPaths.length ? '#10b981' : '#64748b'}
          detail={containmentPaths.length ? 'Applied commands' : 'No applied actions'}
        />
        <CountBlock
          label="ACTIVE ALERTS"
          value={activeAlerts.length}
          color={activeAlerts.length ? '#ef4444' : '#10b981'}
          detail={activeAlerts.length ? 'Awaiting disposition' : 'No active alerts'}
        />
      </div>

      <div className="overview-defense-columns">
        <div className="overview-defense-column">
          <div className="overview-subhead">
            <span>ACTIVE INCIDENTS</span>
            <span>{incidents.length}</span>
          </div>
          <div className="overview-list">
            {incidents.length ? incidents.slice(0, 4).map((incident) => {
              const selected = selectedIncidentId === incident.incident_id;
              return (
                <button
                  key={incident.incident_id}
                  type="button"
                  className={`overview-list-row${selected ? ' is-selected' : ''}`}
                  onClick={() => onSelectIncident(incident)}
                  title={selected ? 'Clear incident highlight' : 'Highlight incident nodes (read-only)'}
                >
                  <span className="overview-row-led" style={{ background: severityColor(incident.severity) }} />
                  <span className="overview-row-main">
                    <span className="overview-row-title">{incident.title || 'Untitled incident'}</span>
                    <span className="overview-row-sub">
                      {incident.src_ip || '—'} → {incident.dst_ip || '—'} · {incident.event_count ?? 0} events
                    </span>
                  </span>
                  <span className="overview-row-tags">
                    {incident.simulated && <span className="overview-mini-tag sim">SIM</span>}
                    <span className="overview-mini-tag" style={{ color: severityColor(incident.severity) }}>
                      {String(incident.status || incident.severity || 'open').slice(0, 8).toUpperCase()}
                    </span>
                  </span>
                </button>
              );
            }) : (
              <div className="overview-empty-row">No active incidents in this window.</div>
            )}
          </div>
        </div>

        <div className="overview-defense-column">
          <div className="overview-subhead">
            <span>CONFIRMED CONTAINMENT</span>
            <span>{containmentPaths.length}</span>
          </div>
          <div className="overview-list">
            {containmentPaths.length ? containmentPaths.slice(0, 4).map((path) => {
              const key = path.session_id || `${path.action}-${path.source_ip}-${path.target_ip}`;
              const state = containmentState(path);
              const selected = selectedPathKey === key;
              return (
                <button
                  key={key}
                  type="button"
                  className={`overview-list-row${selected ? ' is-selected' : ''}`}
                  onClick={() => onSelectPath(path)}
                  title={selected ? 'Clear containment highlight' : 'Highlight contained path (read-only)'}
                >
                  <span className="overview-row-led" style={{ background: state.color }} />
                  <span className="overview-row-main">
                    <span className="overview-row-title">{String(path.action || 'contain').replace(/_/g, ' ')}</span>
                    <span className="overview-row-sub">
                      {path.source_ip || '—'} → {path.target_ip || '—'}
                    </span>
                  </span>
                  <span className="overview-row-tags">
                    <span className="overview-mini-tag" style={{ color: state.color }}>{state.label}</span>
                  </span>
                </button>
              );
            }) : (
              <div className="overview-empty-row">No confirmed containment commands.</div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}


const LIVE_KIND = {
  DET: { color: '#22d3ee' },
  AI: { color: '#a855f7' },
  ALR: { color: '#ef4444' },
};

function buildLiveItems(events, decisions, alerts) {
  const items = [];

  events.slice(0, 24).forEach((event) => {
    const blocked = Boolean(event.confirmed_block);
    items.push({
      id: `event-${event.event_id}`,
      kind: 'DET',
      timestamp: event.timestamp,
      title: titleCase(event.attack_type || 'traffic detection') + ' · risk ' + (event.risk_level || 'unknown') + ' · ' + (event.provenance || 'legacy'),
      meta: `${event.event_id} · ${event.src_ip}:${event.src_port ?? '?'} → ${event.dst_ip}:${event.dst_port ?? '?'} ${event.protocol || ''}`,
      outcome: blocked ? 'BLOCKED' : event.outcome === 'demo_proposal' ? 'PROPOSED' : 'OBSERVED',
      outcomeColor: blocked ? '#10b981' : severityColor(event.severity),
      severity: event.severity,
      simulated: event.is_simulated,
      event,
      target: 'logs',
    });
  });

  decisions.slice(0, 12).forEach((decision) => {
    items.push({
      id: `decision-${decision.decision_id}`,
      kind: 'AI',
      timestamp: decision.timestamp,
      title: titleCase(decision.action || 'policy decision'),
      meta: decision.reason || decision.system_state || 'No rationale recorded',
      outcome: (decision.blocked || decision.confirmed_block) ? 'APPLIED' : 'PROPOSED',
      outcomeColor: decision.blocked ? '#10b981' : '#a855f7',
      severity: decision.severity,
      simulated: decision.simulated || decision.is_simulated,
      target: 'ai',
    });
  });

  alerts.slice(0, 12).forEach((alert) => {
    items.push({
      id: `alert-${alert.alert_id}`,
      kind: 'ALR',
      timestamp: alert.timestamp,
      title: alert.title || titleCase(alert.attack_type || 'detection alert'),
      meta: `${alert.src_ip || '—'} → ${alert.dst_ip || 'internal'}`,
      outcome: String(alert.status || 'ACTIVE').replace(/_/g, ' ').toUpperCase(),
      outcomeColor: severityColor(alert.severity),
      severity: alert.severity,
      simulated: alert.is_simulated,
      target: 'alerts',
    });
  });

  return items
    .sort((left, right) => timestampValue(right.timestamp) - timestampValue(left.timestamp))
    .slice(0, 10);
}

function LiveFeedPanel({
  items,
  selectedEventId,
  filterLabel,
  onClearFilter,
  onSelectItem,
  onOpenAlerts,
  onOpenLogs,
}) {
  return (
    <section className="cyber-panel overview-panel overview-live-panel" aria-label="Live security feed">
      <div className="overview-panel-head">
        <div className="overview-panel-title">
          <span className="overview-live-dot" />
          LIVE SECURITY FEED
        </div>
        <div className="overview-panel-actions">
          {filterLabel && (
            <button type="button" className="overview-link-btn" onClick={onClearFilter}>
              CLEAR FILTER
            </button>
          )}
          {onOpenAlerts && (
            <button type="button" className="overview-link-btn" onClick={onOpenAlerts}>
              ALERTS <ArrowUpRight size={11} />
            </button>
          )}
          {onOpenLogs && (
            <button type="button" className="overview-link-btn" onClick={onOpenLogs}>
              LOGS <ArrowUpRight size={11} />
            </button>
          )}
        </div>
      </div>

      {filterLabel && (
        <div className="overview-filter-note">
          <span>FILTERED · {filterLabel}</span>
        </div>
      )}

      <div className="overview-live-feed">
        {items.length ? items.map((item) => {
          const kind = LIVE_KIND[item.kind] || LIVE_KIND.DET;
          const selected = item.event?.event_id && item.event.event_id === selectedEventId;
          return (
            <button
              key={item.id}
              type="button"
              className={`overview-feed-row${selected ? ' selected' : ''}`}
              onClick={() => onSelectItem(item)}
              title={`Open ${item.kind === 'DET' ? 'detection' : item.kind === 'AI' ? 'AI decision' : 'alert'} context`}
            >
              <span className="overview-feed-kind" style={{ color: kind.color, borderColor: `${kind.color}44` }}>
                {item.kind}
              </span>
              <span className="overview-feed-time">{formatUtcClock(item.timestamp)}</span>
              <span className="overview-feed-body">
                <span className="overview-feed-title">{item.title}</span>
                <span className="overview-feed-meta" style={{whiteSpace:"normal",overflowWrap:"anywhere"}}>{item.meta}</span>
              </span>
              <span className="overview-feed-outcome">
                {item.simulated && <span className="overview-mini-tag sim">SIM</span>}
                {item.severity && <span className="overview-mini-tag" style={{ color: severityColor(item.severity) }}>{item.severity}</span>}
                <span className="overview-feed-state" style={{ color: item.outcomeColor }}>{item.outcome}</span>
              </span>
            </button>
          );
        }) : (
          <div className="overview-empty-row">No detections, AI decisions, or status transitions in this window.</div>
        )}
      </div>
    </section>
  );
}

export default function OverviewDash({ socket = {}, onNavigate }) {
  const {
    networkEvents = [],
    alerts = [],
    rlDecisions = [],
    dashStats = null,
    connectionState = 'connecting',
    eventSequence = 0,
    lastEventAt = null,
  } = socket;

  const [range, setRange] = useState('24h');
  const [paused, setPaused] = useState(false);
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [lastUpdated, setLastUpdated] = useState(null);
  const [refreshToken, setRefreshToken] = useState(0);
  const [selectedNode, setSelectedNode] = useState(null);
  const [selectedLink, setSelectedLink] = useState(null);
  const [selectedEventId, setSelectedEventId] = useState(null);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [selectedBlockedPath, setSelectedBlockedPath] = useState(null);
  const [graphSummary, setGraphSummary] = useState(null);
  const hasSummaryRef = useRef(false);
  const eventRefreshTimerRef = useRef(null);
  const previousConnectionRef = useRef(connectionState);

  const requestRefresh = useCallback(() => setRefreshToken((token) => token + 1), []);

  const handleGraphSummary = useCallback((nextSummary) => {
    setGraphSummary(nextSummary || {});
  }, []);

  const handleSelectNode = useCallback((node) => {
    setSelectedNode(node || null);
    setSelectedLink(null);
    setSelectedEventId(null);
    setSelectedIncident(null);
    setSelectedBlockedPath(null);
  }, []);

  const handleSelectLink = useCallback((link) => {
    setSelectedLink(link || null);
    setSelectedNode(null);
    setSelectedEventId(null);
    setSelectedIncident(null);
    setSelectedBlockedPath(null);
  }, []);

  const handleSelectEvent = useCallback((event) => {
    if (!event) return;
    const nodeId = event.target_node_id || event.dst_ip || event.src_ip;
    setSelectedEventId(event.event_id);
    setSelectedIncident(null);
    setSelectedBlockedPath(null);
    setSelectedLink(null);
    setSelectedNode(nodeId ? {
      id: String(nodeId),
      label: event.target_label || String(nodeId),
      status: 'monitored',
    } : null);
  }, []);

  const handleSelectIncident = useCallback((incident) => {
    setSelectedIncident((current) => (
      current?.incident_id === incident?.incident_id ? null : incident
    ));
    setSelectedNode(null);
    setSelectedLink(null);
    setSelectedEventId(null);
    setSelectedBlockedPath(null);
  }, []);

  const handleSelectBlockedPath = useCallback((path) => {
    setSelectedBlockedPath((current) => {
      const currentKey = current?.session_id || `${current?.action}-${current?.source_ip}-${current?.target_ip}`;
      const nextKey = path?.session_id || `${path?.action}-${path?.source_ip}-${path?.target_ip}`;
      return currentKey === nextKey && current ? null : path;
    });
    setSelectedNode(null);
    setSelectedLink(null);
    setSelectedEventId(null);
    setSelectedIncident(null);
  }, []);

  const clearEventFilter = useCallback(() => {
    setSelectedNode(null);
    setSelectedLink(null);
    setSelectedEventId(null);
  }, []);

  const handleRangeChange = useCallback((nextRange) => {
    if (nextRange === range) return;
    hasSummaryRef.current = false;
    setSummary(null);
    setLoading(true);
    setError('');
    setSelectedEventId(null);
    setSelectedIncident(null);
    setSelectedBlockedPath(null);
    setRange(nextRange);
  }, [range]);

  useEffect(() => {
    let active = true;
    if (!hasSummaryRef.current) {
      setLoading(true);
    } else {
      setRefreshing(true);
    }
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
        const detail = fetchError?.response?.data?.detail
          || fetchError?.response?.data?.error
          || fetchError?.message
          || 'Unable to load overview metrics.';
        setError(detail);
      })
      .finally(() => {
        if (!active) return;
        setLoading(false);
        setRefreshing(false);
      });

    return () => { active = false; };
  }, [range, refreshToken]);

  useEffect(() => {
    if (paused) return undefined;
    const intervalId = window.setInterval(requestRefresh, 15000);
    return () => window.clearInterval(intervalId);
  }, [paused, requestRefresh]);

  useEffect(() => {
    if (paused || !eventSequence) return undefined;
    if (eventRefreshTimerRef.current) return undefined;
    eventRefreshTimerRef.current = window.setTimeout(() => {
      eventRefreshTimerRef.current = null;
      requestRefresh();
    }, 1200);
    return undefined;
  }, [eventSequence, paused, requestRefresh]);

  useEffect(() => () => {
    if (eventRefreshTimerRef.current) window.clearTimeout(eventRefreshTimerRef.current);
  }, []);

  useEffect(() => {
    const previous = previousConnectionRef.current;
    previousConnectionRef.current = connectionState;
    if (!paused && connectionState === 'live' && previous !== 'live' && previous !== 'connecting') {
      requestRefresh();
    }
  }, [connectionState, paused, requestRefresh]);


  const kpis = summary?.kpis || {};
  const rangeLabel = summary?.window?.label || `${range} window`;
  const liveEvents = useMemo(
    () => mergeEvents(networkEvents, summary?.recent_events).filter(e => !summary?.window || Date.parse(e.timestamp)>=Date.parse(summary.window.start)),
    [networkEvents, summary?.recent_events]
  );
  const mergedAlerts = useMemo(
    () => mergeByKey(alerts, summary?.recent_alerts, 'alert_id').filter(e=>!summary?.window || Date.parse(e.timestamp)>=Date.parse(summary.window.start)),
    [alerts, summary?.recent_alerts]
  );
  const mergedDecisions = useMemo(
    () => mergeByKey(rlDecisions, summary?.recent_decisions, 'decision_id').filter(e=>!summary?.window || Date.parse(e.timestamp)>=Date.parse(summary.window.start)),
    [rlDecisions, summary?.recent_decisions]
  );
  const incidents = useMemo(() => asArray(summary?.incidents), [summary?.incidents]);
  const containmentPaths = useMemo(() => asArray(summary?.blocked_paths), [summary?.blocked_paths]);
  const activeAlerts = useMemo(
    () => mergedAlerts.filter((alert) => ACTIVE_ALERT_STATES.has(String(alert.status || 'active').toLowerCase())),
    [mergedAlerts]
  );

  const selectedLinkSource = selectedLink ? String(selectedLink.source?.id ?? selectedLink.source ?? '') : '';
  const selectedLinkTarget = selectedLink ? String(selectedLink.target?.id ?? selectedLink.target ?? '') : '';
  const filteredEvents = useMemo(() => {
    if (selectedNode?.id) return filterEventsByNode(liveEvents, selectedNode.id);
    if (selectedLinkSource && selectedLinkTarget) {
      return liveEvents.filter((event) => eventMatchesConnection(event, {
        source: selectedLinkSource,
        target: selectedLinkTarget,
      }));
    }
    return liveEvents;
  }, [liveEvents, selectedLinkSource, selectedLinkTarget, selectedNode?.id]);

  const highlightedEvent = useMemo(() => {
    if (selectedEventId) {
      return liveEvents.find((event) => event.event_id === selectedEventId) || null;
    }
    if (selectedBlockedPath) {
      return liveEvents.find((event) => (
        event.confirmed_block
        && (
          (String(event.src_ip) === String(selectedBlockedPath.source_ip) && String(event.dst_ip) === String(selectedBlockedPath.target_ip))
          || (String(event.src_ip) === String(selectedBlockedPath.target_ip) && String(event.dst_ip) === String(selectedBlockedPath.source_ip))
        )
      )) || liveEvents.find((event) => (
        String(event.src_ip) === String(selectedBlockedPath.source_ip)
        && String(event.dst_ip) === String(selectedBlockedPath.target_ip)
      )) || null;
    }
    return null;
  }, [liveEvents, selectedBlockedPath, selectedEventId]);

  const highlightLink = useMemo(() => (
    highlightedEvent
      ? { source: highlightedEvent.src_ip, target: highlightedEvent.dst_ip }
      : selectedBlockedPath
        ? { source: selectedBlockedPath.source_ip, target: selectedBlockedPath.target_ip }
        : null
  ), [highlightedEvent, selectedBlockedPath]);
  const highlightNodeIds = useMemo(
    () => selectedIncident?.node_ids || [],
    [selectedIncident]
  );
  const eventFilterLabel = selectedNode?.id
    ? `NODE ${selectedNode.label || selectedNode.id}`
    : selectedLinkSource && selectedLinkTarget
      ? `CONNECTION ${selectedLinkSource} → ${selectedLinkTarget}`
      : '';
  const selectedPathKey = selectedBlockedPath?.session_id
    || `${selectedBlockedPath?.action}-${selectedBlockedPath?.source_ip}-${selectedBlockedPath?.target_ip}`;
  const warnings = asArray(summary?.data_quality?.warnings);
  const liveItems = useMemo(
    () => buildLiveItems(filteredEvents, mergedDecisions, activeAlerts),
    [activeAlerts, filteredEvents, mergedDecisions]
  );

  const connectionLabel = {
    live: 'LIVE',
    reconnecting: 'RECONNECTING',
    disconnected: 'DISCONNECTED',
    connecting: 'CONNECTING',
  }[connectionState] || 'CONNECTING';
  const connectionClass = connectionState === 'live' ? '' : connectionState === 'disconnected' ? ' disconnected' : ' reconnecting';
  const threatLevel = String(dashStats?.threat_level || 'unknown').toLowerCase();

  const handleLiveItem = useCallback((item) => {
    if (item.kind === 'DET' && item.event) {
      handleSelectEvent(item.event);
      return;
    }
    if (onNavigate) onNavigate(item.target === 'ai' ? 'ai' : 'alerts');
  }, [handleSelectEvent, onNavigate]);


  return (
    <div className="overview-page">
      <header className="overview-command-strip" aria-label="Executive security overview command strip">
        <div className="overview-command-id">
          <div className="overview-command-kicker">
            <span className="overview-led" style={{ background: connectionState === 'live' ? '#10b981' : '#f59e0b' }} />
            OVERVIEW // COMMAND
          </div>
          <h1 className="overview-command-title">EXECUTIVE SECURITY</h1>
        </div>

        <div className="overview-command-telemetry" aria-label="Current telemetry context">
          <div className="overview-telemetry-cell">
            <span>WINDOW</span>
            <strong>{rangeLabel}</strong>
          </div>
          <div className="overview-telemetry-cell">
            <span>THREAT</span>
            <strong style={{ color: severityColor(threatLevel) }}>{threatLevel.toUpperCase()}</strong>
          </div>
          <div className="overview-telemetry-cell">
            <span>LINK</span>
            <strong className={connectionClass ? connectionClass.trim() : ''} style={{ color: connectionClass ? '#f59e0b' : '#10b981' }}>
              {connectionLabel}
            </strong>
          </div>
          <div className="overview-telemetry-cell">
            <span>SYNC</span>
            <strong>{formatUtcClock(lastUpdated)}</strong>
          </div>
          <div className="overview-telemetry-cell">
            <span>NODES</span>
            <strong>{graphSummary?.node_count ?? '—'}</strong>
          </div>
          <div className="overview-telemetry-cell">
            <span>QUALITY</span>
            <strong style={{ color: warnings.length ? '#f59e0b' : '#10b981' }}>
              {warnings.length ? `${warnings.length} WARN` : 'NOMINAL'}
            </strong>
          </div>
        </div>

        <div className="overview-command-actions">
          <div className="overview-range-tabs" role="group" aria-label="Overview time range">
            {RANGE_OPTIONS.map((option) => (
              <button
                key={option.key}
                type="button"
                className={`overview-range-tab${range === option.key ? ' active' : ''}`}
                onClick={() => handleRangeChange(option.key)}
                aria-pressed={range === option.key}
              >
                {option.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            className={`overview-live-pill${connectionClass}${paused ? ' paused' : ''}`}
            onClick={() => setPaused((current) => !current)}
            aria-pressed={paused}
            title={paused ? 'Resume automatic refresh' : 'Pause automatic refresh'}
          >
            {paused ? <Play size={10} /> : connectionState === 'live' ? <Pause size={10} /> : <Activity size={10} />}
            {paused ? 'PAUSED' : connectionLabel}
          </button>

          <button
            type="button"
            className="overview-icon-btn"
            onClick={requestRefresh}
            disabled={refreshing}
            title="Refresh overview metrics"
            aria-label="Refresh overview metrics"
          >
            <RefreshCw size={12} className={refreshing ? 'overview-spin' : undefined} />
          </button>

          {onNavigate && (
            <button
              type="button"
              className="overview-icon-btn overview-icon-btn--text"
              onClick={() => onNavigate('network')}
              title="Open the full network graph"
            >
              FULL TOPOLOGY <ArrowUpRight size={11} />
            </button>
          )}
          {onNavigate && (
            <button
              type="button"
              className="overview-icon-btn overview-icon-btn--text"
              onClick={() => {
                try {
                  window.sessionStorage.setItem('axiom:alerts-tab', 'analytics');
                } catch {
                  // Session storage can be unavailable in hardened browser modes.
                }
                onNavigate('alerts');
              }}
              title="Open detailed detection analytics"
            >
              ANALYTICS <ArrowUpRight size={11} />
            </button>
          )}
        </div>
      </header>

      {error && (
        <div className="overview-error-banner" role="alert">
          {summary
            ? `Refresh failed; showing the last successful snapshot from ${formatUtcClock(lastUpdated)}. ${error}`
            : `KPI data unavailable. ${error}`}
        </div>
      )}


      <div className="overview-metric-strip" role="list" aria-label="Operational metrics">
        {Object.keys(KPI_META).map((metricKey) => (
          <div role="listitem" key={metricKey}>
            <MetricModule
              metricKey={metricKey}
              kpi={kpis[metricKey]}
              summary={summary}
              rangeLabel={rangeLabel}
              loading={loading && !summary}
              error={Boolean(error)}
            />
          </div>
        ))}
      </div>

      <NetworkGraph
        compact
        height={410}
        showUpload={false}
        events={liveEvents}
        alerts={mergedAlerts}
        decisions={mergedDecisions}
        liveEventKey={`${eventSequence}:${lastEventAt || ''}`}
        onSummaryChange={handleGraphSummary}
        selectedNodeId={selectedNode?.id || null}
        onSelectNode={handleSelectNode}
        onSelectLink={handleSelectLink}
        highlightNodeIds={highlightNodeIds}
        highlightLink={highlightLink}
        onOpenTopology={onNavigate ? () => onNavigate('network') : undefined}
      />

      <div className="overview-intel-grid">
        <IncidentDefensePanel
          incidents={incidents}
          containmentPaths={containmentPaths}
          activeAlerts={activeAlerts}
          selectedIncidentId={selectedIncident?.incident_id}
          selectedPathKey={selectedPathKey}
          onSelectIncident={handleSelectIncident}
          onSelectPath={handleSelectBlockedPath}
          onOpenAlerts={onNavigate ? () => onNavigate('alerts') : undefined}
        />
        <LiveFeedPanel
          items={liveItems}
          selectedEventId={selectedEventId}
          filterLabel={eventFilterLabel}
          onClearFilter={clearEventFilter}
          onSelectItem={handleLiveItem}
          onOpenAlerts={onNavigate ? () => onNavigate('alerts') : undefined}
          onOpenLogs={onNavigate ? () => onNavigate('logs') : undefined}
        />
      </div>
    </div>
  );
}

