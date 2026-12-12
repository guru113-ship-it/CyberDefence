export const RANGE_OPTIONS = [
  { key: '1h', label: '1H' },
  { key: '6h', label: '6H' },
  { key: '24h', label: '24H' },
  { key: '7d', label: '7D' },
];

export const KPI_STATUS_COLORS = {
  healthy: '#10b981',
  warning: '#f59e0b',
  critical: '#ef4444',
  ai: '#a855f7',
  neutral: '#06b6d4',
};

export const SEVERITY_COLORS = {
  critical: '#ef4444',
  high: '#f59e0b',
  medium: '#06b6d4',
  low: '#10b981',
};

export function asArray(value) {
  return Array.isArray(value) ? value : [];
}

export function eventKey(event) {
  if (!event) return '';
  return (
    event.event_id ||
    event.runtime_event_id ||
    `${event.timestamp || ''}|${event.src_ip || ''}|${event.dst_ip || ''}|${event.attack_type || ''}`
  );
}

export function eventNodeIds(event) {
  if (!event) return [];
  const ids = Array.isArray(event.node_ids) ? event.node_ids : [];
  return Array.from(new Set([
    ...ids,
    event.src_ip,
    event.dst_ip,
    event.target_node_id,
  ].filter(Boolean).map(String)));
}

export function eventBelongsToNode(event, nodeId) {
  if (!nodeId) return true;
  return eventNodeIds(event).includes(String(nodeId));
}

export function eventMatchesConnection(event, connection) {
  if (!connection?.source || !connection?.target) return true;
  const source = String(connection.source);
  const target = String(connection.target);
  return (
    (String(event.src_ip) === source && String(event.dst_ip) === target) ||
    (String(event.src_ip) === target && String(event.dst_ip) === source)
  );
}

export function mergeEvents(...sources) {
  const merged = new Map();
  sources.flat().filter(Boolean).forEach((event) => {
    const key = eventKey(event);
    if (!key) return;
    const existing = merged.get(key);
    if (!existing || new Date(event.timestamp || 0) > new Date(existing.timestamp || 0)) {
      merged.set(key, event);
    }
  });
  return Array.from(merged.values()).sort(
    (left, right) => new Date(right.timestamp || 0) - new Date(left.timestamp || 0)
  );
}

export function filterEventsByNode(events, nodeId) {
  if (!nodeId) return asArray(events);
  return asArray(events).filter((event) => eventBelongsToNode(event, nodeId));
}

export function formatTrend(trend) {
  if (!trend || typeof trend.percentage !== 'number' || !Number.isFinite(trend.percentage)) {
    return '';
  }
  const sign = trend.percentage > 0 ? '+' : '';
  return `${sign}${trend.percentage.toFixed(1)}% vs prior`;
}

export function kpiDisplay(kpi) {
  if (!kpi || kpi.available === false) return 'Unavailable';
  return kpi.display ?? (kpi.value == null ? 'Unavailable' : String(kpi.value));
}

export function kpiStatusColor(status) {
  return KPI_STATUS_COLORS[status] || KPI_STATUS_COLORS.neutral;
}

export function severityColor(severity) {
  return SEVERITY_COLORS[String(severity || '').toLowerCase()] || '#38bdf8';
}

export function nodeHealthBucket(node) {
  const status = String(node?.status || 'healthy').toLowerCase();
  const health = Number(node?.health);
  if (status === 'active_attack') return 'critical';
  if (status === 'isolated' || status === 'blocked' || status === 'healed') return 'warning';
  if (Number.isFinite(health) && health < 0.7) return 'warning';
  return 'healthy';
}

export function nodeSeverity(node) {
  return String(node?.last_attack_severity || node?.severity || 'none').toLowerCase();
}

export function nodeMatchesFilters(node, filters = {}) {
  const search = String(filters.search || '').trim().toLowerCase();
  if (search) {
    const haystack = [node.id, node.label, node.type, node.role, node.zone]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
    if (!haystack.includes(search)) return false;
  }
  if (filters.type && filters.type !== 'all' && String(node.type || '').toLowerCase() !== filters.type) {
    return false;
  }
  if (filters.health && filters.health !== 'all' && nodeHealthBucket(node) !== filters.health) {
    return false;
  }
  if (filters.severity && filters.severity !== 'all' && nodeSeverity(node) !== filters.severity) {
    return false;
  }
  return true;
}

export function filterGraph(graph, filters = {}) {
  const nodes = asArray(graph?.nodes).filter((node) => nodeMatchesFilters(node, filters));
  const visible = new Set(nodes.map((node) => String(node.id)));
  const links = asArray(graph?.links).filter((link) => {
    const source = String(link.source?.id || link.source);
    const target = String(link.target?.id || link.target);
    return visible.has(source) && visible.has(target);
  });
  return { ...graph, nodes, links };
}
