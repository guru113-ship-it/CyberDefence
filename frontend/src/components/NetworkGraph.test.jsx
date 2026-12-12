import React from 'react';
import ReactDOM from 'react-dom/client';
import { act } from 'react-dom/test-utils';
import NetworkGraph from './NetworkGraph';

jest.mock('three', () => {
  class Dummy {
    constructor() {
      this.userData = {};
      this.rotation = { x: 0, y: 0, z: 0 };
      this.position = { set: jest.fn() };
      this.scale = { set: jest.fn() };
    }
    add() {}
  }
  return {
    AmbientLight: Dummy,
    DirectionalLight: Dummy,
    PointLight: Dummy,
    SphereGeometry: Dummy,
    TorusGeometry: Dummy,
    Group: Dummy,
    Mesh: Dummy,
    MeshStandardMaterial: Dummy,
    MeshBasicMaterial: Dummy,
    Color: Dummy,
  };
});

jest.mock('react-force-graph-3d', () => {
  const React = require('react');
  const MockForceGraph = React.forwardRef((props, ref) => {
    React.useImperativeHandle(ref, () => ({
      d3ReheatSimulation: jest.fn(),
      scene: () => null,
      controls: () => ({}),
      d3Force: () => ({ strength: jest.fn(), distance: jest.fn() }),
      cameraPosition: jest.fn(),
      zoomToFit: jest.fn(),
    }));
    return React.createElement(
      'div',
      { 'data-testid': 'force-graph' },
      props.graphData.nodes.map((node) => React.createElement(
        'button',
        {
          key: node.id,
          type: 'button',
          'data-testid': `node-${node.id}`,
          onClick: () => props.onNodeClick?.(node),
        },
        node.label
      )),
      props.graphData.links.map((link) => React.createElement(
        'button',
        {
          key: link.id,
          type: 'button',
          'data-testid': `link-${link.id}`,
          onClick: () => props.onLinkClick?.(link),
        },
        link.id
      ))
    );
  });
  return { __esModule: true, default: MockForceGraph };
});

const GRAPH_PAYLOAD = {
  name: 'Fixture Topology',
  nodes: [
    { id: '10.0.0.5', label: 'App Server', type: 'server', zone: 'internal', status: 'healthy', health: 0.95, risk_weight: 4.1 },
    { id: '10.0.0.9', label: 'Vault', type: 'crown_jewel', zone: 'secure', status: 'active_attack', health: 0.62, risk_weight: 8.8, last_attack_severity: 'critical', forecast_hot: true },
    { id: '10.0.0.20', label: 'Decoy', type: 'honeypot', zone: 'deception', status: 'healthy', health: 0.99, risk_weight: 3.2 },
  ],
  links: [
    { id: 'edge-1', from: '10.0.0.5', to: '10.0.0.9', relation: 'internal_to_secure', status: 'blocked', blocked_path: true, simulated: true, suspicious: true },
    { id: 'edge-2', from: '10.0.0.9', to: '10.0.0.20', relation: 'internal_to_deception', status: 'monitored' },
  ],
  blocked_paths: [
    { session_id: 'heal-1', action: 'BLOCK_IP', source_ip: '10.0.0.5', target_ip: '10.0.0.9', command_applied: true, seconds_until_heal: 18 },
  ],
  summary: {
    node_count: 3,
    edge_count: 2,
    healthy_nodes: 1,
    managed_nodes: 3,
    blocked_path_count: 1,
    suspicious_edges: 1,
    honeypot_nodes: 1,
    forecast_path: { nodes: ['10.0.0.5', '10.0.0.9'], lateral_movement_probability: 0.72 },
  },
};

const EVENTS = [
  {
    event_id: 'evt-1',
    timestamp: '2026-10-22T12:00:00Z',
    src_ip: '10.0.0.5',
    dst_ip: '10.0.0.9',
    node_ids: ['10.0.0.5', '10.0.0.9'],
    attack_type: 'lateral_movement',
    severity: 'critical',
    is_attack: true,
    confirmed_block: true,
    is_simulated: true,
    action: 'block_ip',
    system_state: 'Contained',
    reason: 'policy applied containment',
  },
];

async function renderGraph(props = {}) {
  const container = document.createElement('div');
  document.body.appendChild(container);
  const root = ReactDOM.createRoot(container);
  await act(async () => {
    root.render(<NetworkGraph compact showUpload={false} events={EVENTS} {...props} />);
    await new Promise((resolve) => setTimeout(resolve, 10));
  });
  return { container, root };
}

async function click(element) {
  await act(async () => {
    element.dispatchEvent(new MouseEvent('click', { bubbles: true }));
  });
}

beforeEach(() => {
  global.fetch = jest.fn().mockResolvedValue({
    ok: true,
    status: 200,
    text: async () => JSON.stringify(GRAPH_PAYLOAD),
  });
  window.requestAnimationFrame = jest.fn(() => 1);
  window.cancelAnimationFrame = jest.fn();
});

afterEach(() => {
  jest.clearAllMocks();
  document.body.innerHTML = '';
});

test('renders live graph nodes and opens a read-only node inspector on selection', async () => {
  const { container, root } = await renderGraph();
  expect(container.textContent).toContain('App Server');
  expect(container.textContent).toContain('Vault');
  expect(container.textContent).toContain('Decoy');

  await click(container.querySelector('[data-testid="node-10.0.0.5"]'));

  expect(container.textContent).toContain('NODE INSPECTOR');
  expect(container.textContent).toContain('App Server');
  expect(container.textContent).toContain('Selection is read-only');
  expect(global.fetch).toHaveBeenCalledWith(
    expect.stringContaining('/api/v1/network/graph'),
    expect.anything()
  );
  expect(global.fetch).not.toHaveBeenCalledWith(
    expect.stringContaining('/api/v1/network/topology'),
    expect.anything()
  );
  root.unmount();
});

test('opens a connection inspector with confirmed block context', async () => {
  const { container, root } = await renderGraph();
  await click(container.querySelector('[data-testid="link-edge-1"]'));

  expect(container.textContent).toContain('CONNECTION INSPECTOR');
  expect(container.textContent).toContain('CONFIRMED BLOCK');
  expect(container.textContent).toContain('BLOCK_IP applied');
  root.unmount();
});

test('node search filters the rendered topology', async () => {
  const { container, root } = await renderGraph();
  const input = container.querySelector('[aria-label="Search topology nodes"]');
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
  await act(async () => {
    setter.call(input, 'vault');
    input.dispatchEvent(new Event('input', { bubbles: true }));
  });

  expect(container.querySelector('[data-testid="node-10.0.0.9"]')).not.toBeNull();
  expect(container.querySelector('[data-testid="node-10.0.0.5"]')).toBeNull();
  expect(container.textContent).toContain('1/3 NODES');
  root.unmount();
});

test('renders the awaiting-telemetry state and opens the full topology route', async () => {
  global.fetch.mockResolvedValue({
    ok: true,
    status: 200,
    text: async () => JSON.stringify({
      name: 'Empty Topology',
      nodes: [],
      links: [],
      summary: { node_count: 0, edge_count: 0, active_attacks: 0, blocked_path_count: 0, honeypot_nodes: 0 },
    }),
  });
  const onOpenTopology = jest.fn();
  const { container, root } = await renderGraph({ onOpenTopology });

  expect(container.textContent).toContain('AWAITING TELEMETRY');
  expect(container.textContent).toContain('No topology nodes discovered');
  expect(container.textContent).toContain('READ-ONLY VISUALIZATION');

  const openButton = Array.from(container.querySelectorAll('button'))
    .find((button) => button.textContent.includes('OPEN NETWORK GRAPH'));
  expect(openButton).not.toBeUndefined();
  await click(openButton);
  expect(onOpenTopology).toHaveBeenCalledTimes(1);
  expect(global.fetch.mock.calls.every(([url]) => !String(url).includes('/topology'))).toBe(true);
  root.unmount();
});

test('node selection reports to the parent without triggering containment', async () => {
  const onSelectNode = jest.fn();
  const { container, root } = await renderGraph({ onSelectNode });
  await click(container.querySelector('[data-testid="node-10.0.0.9"]'));

  expect(onSelectNode).toHaveBeenCalledTimes(1);
  expect(onSelectNode.mock.calls[0][0].id).toBe('10.0.0.9');
  expect(global.fetch.mock.calls.every(([url]) => !String(url).includes('/topology'))).toBe(true);
  root.unmount();
});

