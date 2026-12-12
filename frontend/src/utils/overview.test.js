import {
  eventBelongsToNode,
  filterEventsByNode,
  filterGraph,
  formatTrend,
  kpiDisplay,
  mergeEvents,
  nodeHealthBucket,
  nodeMatchesFilters,
} from './overview';

const events = [
  {
    event_id: 'evt-1',
    timestamp: '2026-10-22T12:00:00Z',
    src_ip: '203.0.113.9',
    dst_ip: '10.0.0.5',
    node_ids: ['203.0.113.9', '10.0.0.5'],
    attack_type: 'port_scan',
  },
  {
    event_id: 'evt-2',
    timestamp: '2026-10-22T12:01:00Z',
    src_ip: '10.0.0.5',
    dst_ip: '10.0.0.9',
    attack_type: 'lateral_movement',
  },
];

const graph = {
  nodes: [
    { id: '10.0.0.5', label: 'App Server', type: 'server', zone: 'internal', status: 'healthy', health: 0.95 },
    { id: '10.0.0.9', label: 'Vault', type: 'crown_jewel', zone: 'secure', status: 'active_attack', health: 0.62, last_attack_severity: 'critical' },
    { id: '10.0.0.20', label: 'Decoy', type: 'honeypot', zone: 'deception', status: 'healthy', health: 0.99 },
  ],
  links: [
    { source: '10.0.0.5', target: '10.0.0.9', status: 'active_attack' },
    { source: '10.0.0.9', target: '10.0.0.20', status: 'monitored' },
  ],
};

describe('overview helpers', () => {
  test('mergeEvents deduplicates socket and summary payloads', () => {
    const merged = mergeEvents(events, [
      events[0],
      { ...events[1], timestamp: '2026-10-22T12:02:00Z', severity: 'high' },
    ]);
    expect(merged).toHaveLength(2);
    expect(merged[0].event_id).toBe('evt-2');
    expect(merged[0].severity).toBe('high');
    expect(merged[1].event_id).toBe('evt-1');
  });

  test('eventBelongsToNode matches identity and node_ids', () => {
    expect(eventBelongsToNode(events[0], '10.0.0.5')).toBe(true);
    expect(eventBelongsToNode(events[1], '10.0.0.5')).toBe(true);
    expect(eventBelongsToNode(events[1], '10.0.0.20')).toBe(false);
    expect(filterEventsByNode(events, '10.0.0.9')).toHaveLength(1);
  });

  test('filterGraph applies search, type, health, and severity filters', () => {
    expect(filterGraph(graph, { search: 'vault' }).nodes).toHaveLength(1);
    expect(filterGraph(graph, { type: 'honeypot' }).nodes[0].id).toBe('10.0.0.20');
    expect(filterGraph(graph, { health: 'critical' }).nodes[0].id).toBe('10.0.0.9');
    expect(filterGraph(graph, { severity: 'critical' }).nodes[0].id).toBe('10.0.0.9');
    expect(filterGraph(graph, { type: 'server' }).links).toHaveLength(0);
  });

  test('nodeMatchesFilters rejects non-matching nodes', () => {
    expect(nodeMatchesFilters(graph.nodes[0], { health: 'healthy' })).toBe(true);
    expect(nodeMatchesFilters(graph.nodes[0], { severity: 'critical' })).toBe(false);
    expect(nodeHealthBucket(graph.nodes[1])).toBe('critical');
  });

  test('formatTrend only formats valid comparison data', () => {
    expect(formatTrend({ percentage: 12.5 })).toBe('+12.5% vs prior');
    expect(formatTrend({ percentage: -4 })).toBe('-4.0% vs prior');
    expect(formatTrend(null)).toBe('');
    expect(formatTrend({ percentage: NaN })).toBe('');
  });

  test('kpiDisplay never renders NaN for unavailable metrics', () => {
    expect(kpiDisplay({ available: false, value: null, display: 'Unavailable' })).toBe('Unavailable');
    expect(kpiDisplay({ available: true, value: 0, display: '0' })).toBe('0');
    expect(kpiDisplay(null)).toBe('Unavailable');
  });
});
