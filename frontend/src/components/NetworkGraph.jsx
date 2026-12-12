import React, {
  startTransition,
  useCallback,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import ForceGraph3D from 'react-force-graph-3d';
import * as THREE from 'three';
import { Activity, Maximize2, Network, Radar, RotateCcw, Search, ShieldAlert, X } from 'lucide-react';
import {
  asArray,
  eventBelongsToNode,
  eventMatchesConnection,
  filterGraph,
  mergeEvents,
} from '../utils/overview';

const AI_SERVICE_URL = process.env.REACT_APP_AI_URL || 'http://localhost:8000';
const SCENE_BACKGROUND = '#020617';
const DEFAULT_EDGE_COLOR = '#67e8f9';
const ACTIVE_EDGE_COLOR = '#ff355e';
const FORECAST_EDGE_COLOR = '#fbbf24';
const BLOCKED_EDGE_COLOR = '#10b981';
const SIMULATED_EDGE_COLOR = '#c084fc';
const HIGHLIGHT_COLOR = '#f8fafc';
const PANEL_BACKGROUND = 'linear-gradient(180deg, rgba(2, 6, 23, 0.96), rgba(8, 47, 73, 0.72))';
const POLL_INTERVAL_MS = 6000;
const LIVE_REFRESH_DELAY_MS = 750;

const ZONE_ORDER = {
  internet: 0,
  external: 0,
  transit: 0,
  dmz: 1,
  deception: 1,
  access: 1,
  discovered: 2,
  internal: 2,
  enterprise: 2,
  ops: 3,
  secure: 4,
  vault: 4,
  crown: 4,
  crown_jewel: 4,
};

const EMPTY_GRAPH = { nodes: [], links: [], blocked_paths: [], summary: {} };
const CORE_GEOMETRY = new THREE.SphereGeometry(3, 32, 32);
const RING_GEOMETRY = new THREE.TorusGeometry(6, 0.1, 18, 120);

const SELECT_STYLE = {
  background: 'rgba(15, 23, 42, 0.95)',
  color: '#cbd5e1',
  border: '1px solid rgba(34, 211, 238, 0.25)',
  borderRadius: 6,
  padding: '7px 9px',
  fontFamily: "'Share Tech Mono'",
  fontSize: 10,
  outline: 'none',
};

function zoneRank(zone) {
  return ZONE_ORDER[String(zone || 'internal').toLowerCase()] ?? 2;
}

function numberOr(value, fallback = 0) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function formatRisk(value) {
  return numberOr(value).toFixed(1);
}

function pathPreview(summary) {
  const forecastPath = summary?.forecast_path;
  if (!forecastPath?.nodes?.length) {
    return 'Waiting for enough telemetry to forecast a lateral path.';
  }
  return forecastPath.nodes.join(' -> ');
}

function deepCloneGraphData(graph) {
  if (!graph) return EMPTY_GRAPH;
  if (typeof globalThis.structuredClone === 'function') {
    return globalThis.structuredClone(graph);
  }
  return JSON.parse(JSON.stringify(graph));
}

function linkEndpoint(value) {
  return String(value?.id ?? value ?? '');
}

function normalizeGraphPayload(payload) {
  const nodes = Array.isArray(payload?.nodes) ? payload.nodes : [];
  const edges = Array.isArray(payload?.edges)
    ? payload.edges
    : Array.isArray(payload?.links)
      ? payload.links
      : [];

  return {
    name: payload?.name || 'ALMCE Digital Twin',
    summary: payload?.summary || {},
    blocked_paths: Array.isArray(payload?.blocked_paths) ? payload.blocked_paths : [],
    nodes: nodes.map((node) => {
      const zone = String(node.zone || node.type || node.role || 'internal').toLowerCase();
      const type = String(node.type || node.role || 'server').toLowerCase();
      const health = numberOr(node.health, 0.95);
      const status = String(node.status || 'healthy').toLowerCase();
      return {
        ...node,
        id: String(node.id),
        label: node.label || node.name || String(node.id),
        zone,
        type,
        status,
        health,
        risk_weight: numberOr(node.risk_weight, 5),
        forecast_probability: numberOr(node.forecast_probability, 0.5),
        last_attack_severity: node.last_attack_severity || 'none',
        honeypot: Boolean(
          zone === 'deception'
          || zone === 'honeypot'
          || ['honeypot', 'deception', 'decoy'].includes(type)
        ),
        compromised: status === 'active_attack',
        suspected: Boolean(node.forecast_hot) && status !== 'active_attack',
        level: zoneRank(zone),
      };
    }),
    links: edges.map((edge, index) => {
      const status = String(edge.status || 'monitored').toLowerCase();
      return {
        ...edge,
        id: String(edge.id || `edge-${index}`),
        source: linkEndpoint(edge.from ?? edge.source),
        target: linkEndpoint(edge.to ?? edge.target),
        status,
        technique: edge.technique || edge.relation || 'network_link',
        forecast_hot: Boolean(edge.forecast_hot),
        suspicious: Boolean(edge.suspicious) || status === 'active_attack',
        blocked_path: Boolean(edge.blocked_path) || status === 'blocked',
        simulated: Boolean(edge.simulated),
      };
    }),
  };
}

function nodeColor(node) {
  if (node._selected) return HIGHLIGHT_COLOR;
  if (node._highlighted) return '#c084fc';
  switch (String(node.status || '').toLowerCase()) {
    case 'active_attack':
      return '#ff355e';
    case 'isolated':
      return '#f59e0b';
    case 'blocked':
      return '#38bdf8';
    case 'healed':
      return '#94a3b8';
    default:
      return node.honeypot ? '#a3e635' : '#22d3ee';
  }
}

function ringColor(node) {
  if (node._selected) return HIGHLIGHT_COLOR;
  if (node._highlighted) return '#c084fc';
  if (node.status === 'active_attack') return ACTIVE_EDGE_COLOR;
  if (node.forecast_hot) return FORECAST_EDGE_COLOR;
  if (node.honeypot) return '#a3e635';
  return '#7dd3fc';
}

function buildNodeObject(node) {
  const color = nodeColor(node);
  const group = new THREE.Group();
  const isHot = node.status === 'active_attack';
  const isForecast = Boolean(node.forecast_hot);
  const isHoneypot = Boolean(node.honeypot);

  const coreMaterial = new THREE.MeshStandardMaterial({
    color,
    emissive: color,
    emissiveIntensity: isHot ? 1.2 : isForecast ? 0.7 : 0.45,
    metalness: 0.18,
    roughness: 0.18,
  });
  const core = new THREE.Mesh(CORE_GEOMETRY, coreMaterial);
  core.userData.pulse = isHot ? 0.07 : isForecast ? 0.045 : 0.025;
  group.add(core);

  const ringMaterial = new THREE.MeshBasicMaterial({
    color: ringColor(node),
    wireframe: true,
    transparent: true,
    opacity: isHot || node._selected ? 0.96 : isForecast ? 0.82 : 0.6,
  });
  const ring = new THREE.Mesh(RING_GEOMETRY, ringMaterial);
  ring.rotation.x = Math.PI / 2;
  ring.userData.isPlexusRing = true;
  ring.userData.spin = isHot ? 0.09 : isForecast ? 0.06 : 0.04;
  group.add(ring);

  if (node._selected || node._highlighted) {
    const shell = new THREE.Mesh(
      new THREE.SphereGeometry(node._selected ? 5.4 : 4.8, 24, 24),
      new THREE.MeshBasicMaterial({
        color: node._selected ? HIGHLIGHT_COLOR : '#c084fc',
        transparent: true,
        opacity: node._selected ? 0.18 : 0.1,
      })
    );
    shell.userData.pulse = 0.03;
    group.add(shell);
  } else if ((isForecast || isHoneypot) && !isHot) {
    const shell = new THREE.Mesh(
      new THREE.SphereGeometry(4.5, 24, 24),
      new THREE.MeshBasicMaterial({
        color: isHoneypot ? '#a3e635' : FORECAST_EDGE_COLOR,
        transparent: true,
        opacity: 0.08,
      })
    );
    shell.userData.pulse = 0.03;
    group.add(shell);
  }

  return group;
}

function readJsonFile(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      try {
        resolve(JSON.parse(String(reader.result || '')));
      } catch (error) {
        reject(new Error('Selected file is not valid JSON.'));
      }
    };
    reader.onerror = () => reject(new Error('Failed to read the selected file.'));
    reader.readAsText(file);
  });
}

async function readResponseJson(response) {
  const rawText = await response.text();
  if (!rawText) return {};
  try {
    return JSON.parse(rawText);
  } catch (error) {
    return { detail: rawText };
  }
}

function linkColor(link) {
  if (link._highlighted) return HIGHLIGHT_COLOR;
  if (link.blocked_path) return BLOCKED_EDGE_COLOR;
  if (link.simulated) return SIMULATED_EDGE_COLOR;
  if (link.suspicious || link.status === 'active_attack') return ACTIVE_EDGE_COLOR;
  if (link.forecast_hot) return FORECAST_EDGE_COLOR;
  return DEFAULT_EDGE_COLOR;
}

function linkWidth(link) {
  if (link._highlighted || link.blocked_path) return 1.6;
  if (link.suspicious || link.status === 'active_attack') return 1.4;
  if (link.simulated) return 1;
  if (link.forecast_hot) return 0.8;
  return 0.3;
}

function linkParticles(link) {
  if (link.suspicious || link.status === 'active_attack') return 10;
  if (link.blocked_path) return 6;
  if (link.simulated) return 7;
  if (link.forecast_hot) return 5;
  return 2;
}

function linkLineDash(link) {
  if (link.simulated) return [4, 3];
  if (link.blocked_path) return [2, 2];
  return null;
}

function nodeStatusLabel(status) {
  const labels = {
    healthy: 'Healthy',
    active_attack: 'Active threat',
    isolated: 'Isolated',
    blocked: 'Blocked source',
    healed: 'Healed',
    monitored: 'Monitored',
  };
  return labels[String(status || '').toLowerCase()] || String(status || 'Unknown');
}

function TopologyEmptyState({ mode, onOpenTopology, onClearFilters, canImport, onImport }) {
  const config = mode === 'filtered'
    ? {
      kicker: 'FILTER RESULT',
      title: 'NO MATCHING NODES',
      copy: 'Active filters exclude every node in the current graph. Clear the filter set to restore the topology.',
    }
    : mode === 'loading'
      ? {
        kicker: 'DIGITAL TWIN LINK',
        title: 'SYNCHRONIZING TOPOLOGY',
        copy: 'Querying the AI service for the latest node and connection snapshot.',
      }
      : mode === 'offline'
        ? {
          kicker: 'LINK DEGRADED',
          title: 'TELEMETRY LINK OFFLINE',
          copy: 'The AI service did not return a topology snapshot. The viewport retries automatically; no cached nodes are available.',
        }
        : {
          kicker: 'TELEMETRY CHANNEL',
          title: 'AWAITING TELEMETRY',
          copy: 'No topology nodes discovered. Import a topology JSON or connect VM telemetry to populate the digital twin.',
        };

  return (
    <div className={`topology-empty-state topology-empty-${mode}`} role="status" aria-live="polite">
      <div className="topology-empty-motif" aria-hidden="true">
        <span className="topology-empty-ring topology-empty-ring--1" />
        <span className="topology-empty-ring topology-empty-ring--2" />
        <span className="topology-empty-ring topology-empty-ring--3" />
        <span className="topology-empty-sweep" />
        <span className="topology-empty-core"><Network size={24} /></span>
      </div>
      <div className="topology-empty-kicker"><Radar size={10} /> {config.kicker}</div>
      <div className="topology-empty-title">{config.title}</div>
      <div className="topology-empty-copy">{config.copy}</div>
      <div className="topology-empty-actions">
        {mode === 'filtered' && (
          <button type="button" className="btn-cyber" onClick={onClearFilters}>CLEAR FILTERS</button>
        )}
        {mode === 'empty' && onOpenTopology && (
          <button type="button" className="btn-cyber" onClick={onOpenTopology}>
            OPEN NETWORK GRAPH
          </button>
        )}
        {mode === 'empty' && !onOpenTopology && canImport && (
          <button type="button" className="btn-cyber" onClick={onImport}>IMPORT TOPOLOGY</button>
        )}
      </div>
      <div className="topology-empty-foot">
        <span style={{ background: mode === 'loading' ? '#38bdf8' : mode === 'offline' ? '#ef4444' : '#f59e0b' }} />
        {mode === 'loading' ? 'ACQUIRING SNAPSHOT' : mode === 'offline' ? 'RETRY LOOP ACTIVE' : 'READ-ONLY VISUALIZATION'}
      </div>
    </div>
  );
}


function DetailSection({ title, children, count }) {
  return (
    <div style={{ marginTop: 14 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 6 }}>
        <span style={{ fontFamily: 'Orbitron', fontSize: 9, color: '#67e8f9', letterSpacing: '0.1em' }}>{title}</span>
        {count > 0 && (
          <span style={{ color: '#020617', background: '#67e8f9', borderRadius: 8, fontSize: 8, padding: '1px 5px', fontFamily: 'Orbitron' }}>
            {count}
          </span>
        )}
      </div>
      {children}
    </div>
  );
}

function EmptyDetail({ children }) {
  return (
    <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#64748b', padding: '4px 0' }}>{children}</div>
  );
}

export default function NetworkGraph({
  events = [],
  alerts = [],
  decisions = [],
  compact = false,
  height,
  liveEventKey = null,
  onSummaryChange,
  onSelectNode,
  onSelectLink,
  selectedNodeId,
  highlightNodeIds = [],
  highlightLink = null,
  showUpload = true,
  onOpenTopology,
}) {
  const graphRef = useRef(null);
  const animationRef = useRef(null);
  const fileInputRef = useRef(null);
  const mountedRef = useRef(true);
  const lastLiveKeyRef = useRef(liveEventKey);

  const [graphData, setGraphData] = useState(EMPTY_GRAPH);
  const [loading, setLoading] = useState(true);
  const [selectedFile, setSelectedFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [statusMessage, setStatusMessage] = useState('Ready for topology upload or live VM discovery.');
  const [errorMessage, setErrorMessage] = useState('');
  const [backendOnline, setBackendOnline] = useState(true);
  const [internalSelectedNodeId, setInternalSelectedNodeId] = useState(null);
  const [selectedLink, setSelectedLink] = useState(null);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('all');
  const [healthFilter, setHealthFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');

  const selectionControlled = selectedNodeId !== undefined;
  const activeSelectedNodeId = selectionControlled ? selectedNodeId : internalSelectedNodeId;

  const deferredGraphData = useDeferredValue(graphData);
  const sceneLights = useMemo(() => {
    const ambient = new THREE.AmbientLight('#c4f1ff', 0.58);
    const rim = new THREE.DirectionalLight('#7dd3fc', 1.12);
    rim.position.set(120, 90, 140);
    const fill = new THREE.PointLight('#22d3ee', 0.9, 600);
    fill.position.set(-120, -80, -40);
    return { ambient, rim, fill };
  }, []);

  const loadGraph = useCallback(async (signal, options = {}) => {
    const { silent = false } = options;
    try {
      const response = await fetch(`${AI_SERVICE_URL}/api/v1/network/graph`, { signal });
      const payload = await readResponseJson(response);
      if (!response.ok) {
        throw new Error(payload?.detail || `Failed to load network graph (HTTP ${response.status}).`);
      }
      if (!mountedRef.current) return false;

      startTransition(() => setGraphData(normalizeGraphPayload(payload)));
      setBackendOnline(true);
      setErrorMessage('');
      setStatusMessage(`Live graph synchronized${payload?.name ? `: ${payload.name}` : '.'}`);
      return true;
    } catch (error) {
      if (signal?.aborted || !mountedRef.current) return false;
      setBackendOnline(false);
      if (!silent) {
        setErrorMessage(error.message || 'Unable to reach ai-service.');
      } else {
        setStatusMessage('Awaiting ai-service recovery. Holding last known topology snapshot.');
      }
      return false;
    }
  }, []);

  async function handleUpload() {
    if (!selectedFile) {
      setErrorMessage('Choose a JSON topology file before uploading.');
      return;
    }
    setUploading(true);
    setErrorMessage('');
    try {
      const topology = await readJsonFile(selectedFile);
      const hasEdges = Array.isArray(topology?.edges);
      const hasLinks = Array.isArray(topology?.links);
      if (!Array.isArray(topology?.nodes) || (!hasEdges && !hasLinks)) {
        throw new Error('Topology JSON must contain "nodes" plus either an "edges" array or a "links" array.');
      }
      const response = await fetch(`${AI_SERVICE_URL}/api/v1/network/topology`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(topology),
      });
      const payload = await readResponseJson(response);
      if (!response.ok) {
        throw new Error(payload?.detail || `Upload failed with HTTP ${response.status}.`);
      }
      setBackendOnline(true);
      setStatusMessage(
        `Digital twin uploaded: ${payload.topology_name} (${payload.node_count} nodes / ${payload.edge_count} edges).`
      );
      if (fileInputRef.current) fileInputRef.current.value = '';
      setSelectedFile(null);
      await loadGraph(undefined, { silent: false });
    } catch (error) {
      setErrorMessage(error.message || 'Upload failed.');
    } finally {
      setUploading(false);
    }
  }

  useEffect(() => {
    mountedRef.current = true;
    const controller = new AbortController();
    loadGraph(controller.signal, { silent: false }).then(() => {
      if (mountedRef.current) setLoading(false);
    });
    const intervalId = window.setInterval(() => {
      loadGraph(undefined, { silent: true }).catch(() => {});
    }, POLL_INTERVAL_MS);
    return () => {
      mountedRef.current = false;
      controller.abort();
      window.clearInterval(intervalId);
    };
  }, [loadGraph]);

  const filters = useMemo(
    () => ({ search, type: typeFilter, health: healthFilter, severity: severityFilter }),
    [search, typeFilter, healthFilter, severityFilter]
  );
  const filteredGraphData = useMemo(
    () => filterGraph(deferredGraphData, filters),
    [deferredGraphData, filters]
  );
  const graphSignature = useMemo(
    () => `${filteredGraphData.nodes.map((node) => node.id).join('|')}#${filteredGraphData.links.map((link) => link.id).join('|')}`,
    [filteredGraphData]
  );
  const highlightSet = useMemo(
    () => new Set(asArray(highlightNodeIds).map(String)),
    [highlightNodeIds]
  );
  const highlightLinkSource = String(highlightLink?.source ?? '');
  const highlightLinkTarget = String(highlightLink?.target ?? '');
  const selectedLinkId = selectedLink?.id ? String(selectedLink.id) : '';

  const renderGraphData = useMemo(() => {
    const cloned = deepCloneGraphData(filteredGraphData);
    return {
      ...cloned,
      nodes: cloned.nodes.map((node) => ({
        ...node,
        _selected: activeSelectedNodeId != null && String(node.id) === String(activeSelectedNodeId),
        _highlighted: highlightSet.has(String(node.id)),
      })),
      links: cloned.links.map((link) => {
        const source = linkEndpoint(link.source);
        const target = linkEndpoint(link.target);
        const onHighlightedConnection = Boolean(
          highlightLinkSource
          && highlightLinkTarget
          && (
            (source === highlightLinkSource && target === highlightLinkTarget)
            || (source === highlightLinkTarget && target === highlightLinkSource)
          )
        );
        return {
          ...link,
          _highlighted: onHighlightedConnection || Boolean(selectedLinkId && String(link.id) === selectedLinkId),
        };
      }),
    };
  }, [
    activeSelectedNodeId,
    filteredGraphData,
    highlightLinkSource,
    highlightLinkTarget,
    highlightSet,
    selectedLinkId,
  ]);

  const summary = useMemo(() => deferredGraphData.summary || {}, [deferredGraphData.summary]);
  const forecastProbability = numberOr(summary?.forecast_path?.lateral_movement_probability, 0);
  const typeOptions = useMemo(
    () => Array.from(new Set(asArray(graphData.nodes).map((node) => node.type).filter(Boolean))).sort(),
    [graphData.nodes]
  );
  const severityOptions = useMemo(
    () => Array.from(new Set(asArray(graphData.nodes).map((node) => node.last_attack_severity || 'none'))).sort(
      (left, right) => ['critical', 'high', 'medium', 'low', 'none'].indexOf(left)
        - ['critical', 'high', 'medium', 'low', 'none'].indexOf(right)
    ),
    [graphData.nodes]
  );
  const filtersActive = Boolean(
    search || typeFilter !== 'all' || healthFilter !== 'all' || severityFilter !== 'all'
  );
  const clearFilters = useCallback(() => {
    setSearch('');
    setTypeFilter('all');
    setHealthFilter('all');
    setSeverityFilter('all');
  }, []);

  useEffect(() => {
    if (liveEventKey == null || liveEventKey === lastLiveKeyRef.current) return undefined;
    lastLiveKeyRef.current = liveEventKey;
    const timer = window.setTimeout(() => {
      loadGraph(undefined, { silent: true }).catch(() => {});
    }, LIVE_REFRESH_DELAY_MS);
    return () => window.clearTimeout(timer);
  }, [liveEventKey, loadGraph]);

  useEffect(() => {
    if (onSummaryChange) onSummaryChange(summary);
  }, [onSummaryChange, summary]);

  useEffect(() => {
    if (!graphRef.current || !renderGraphData.nodes.length) return;
    graphRef.current.d3ReheatSimulation?.();
  }, [graphSignature, renderGraphData.nodes.length]);

  useEffect(() => {
    if (!graphRef.current) return undefined;
    const scene = graphRef.current.scene?.();
    if (scene && !scene.userData.__almceBlueprintLights) {
      scene.background = new THREE.Color(SCENE_BACKGROUND);
      scene.add(sceneLights.ambient);
      scene.add(sceneLights.rim);
      scene.add(sceneLights.fill);
      scene.userData.__almceBlueprintLights = true;
    }

    const controls = graphRef.current.controls?.();
    if (controls) {
      controls.enableDamping = true;
      controls.dampingFactor = 0.08;
      controls.rotateSpeed = 0.72;
      controls.zoomSpeed = 0.9;
      controls.panSpeed = 0.8;
      controls.minDistance = 80;
      controls.maxDistance = 1800;
    }

    const chargeForce = graphRef.current.d3Force('charge');
    if (chargeForce) chargeForce.strength(-190);

    const linkForce = graphRef.current.d3Force('link');
    if (linkForce) {
      linkForce.distance((link) => {
        const sourceLevel = zoneRank(link?.source?.zone);
        const targetLevel = zoneRank(link?.target?.zone);
        return 90 + Math.abs(targetLevel - sourceLevel) * 60;
      });
    }

    const prefersReducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches;
    const animate = () => {
      if (prefersReducedMotion || document.hidden) {
        animationRef.current = requestAnimationFrame(animate);
        return;
      }
      const activeScene = graphRef.current?.scene?.();
      const time = performance.now() * 0.0025;
      if (activeScene) {
        activeScene.traverse((object) => {
          if (object.userData?.isPlexusRing) {
            object.rotation.z += object.userData.spin || 0.02;
          }
          if (object.geometry === CORE_GEOMETRY || object.userData?.pulse) {
            const pulse = object.userData?.pulse || 0.02;
            const scale = 1 + Math.sin(time) * pulse;
            object.scale.set(scale, scale, scale);
          }
        });
      }
      animationRef.current = requestAnimationFrame(animate);
    };
    animationRef.current = requestAnimationFrame(animate);
    return () => {
      if (animationRef.current) cancelAnimationFrame(animationRef.current);
    };
  }, [sceneLights, deferredGraphData.nodes.length]);

  const focusNode = useCallback((node) => {
    if (!node || !graphRef.current) return;
    const distance = 165;
    const distRatio = 1 + distance / Math.max(1, Math.hypot(node.x || 0, node.y || 0, node.z || 0));
    graphRef.current.cameraPosition(
      {
        x: (node.x || 0) * distRatio,
        y: (node.y || 0) * distRatio,
        z: (node.z || 0) * distRatio + distance,
      },
      node,
      900
    );
  }, []);

  const handleNodeClick = useCallback((node) => {
    if (!node) return;
    setSelectedLink(null);
    if (!selectionControlled) setInternalSelectedNodeId(String(node.id));
    if (onSelectNode) onSelectNode(node);
    focusNode(node);
  }, [focusNode, onSelectNode, selectionControlled]);

  const handleLinkClick = useCallback((link) => {
    setSelectedLink(link || null);
    if (!selectionControlled) setInternalSelectedNodeId(null);
    if (onSelectNode) onSelectNode(null);
    if (onSelectLink) onSelectLink(link || null);
  }, [onSelectLink, onSelectNode, selectionControlled]);

  const clearSelection = useCallback(() => {
    setSelectedLink(null);
    if (!selectionControlled) setInternalSelectedNodeId(null);
    if (onSelectNode) onSelectNode(null);
    if (onSelectLink) onSelectLink(null);
  }, [onSelectLink, onSelectNode, selectionControlled]);

  const handleReset = useCallback(() => {
    setSearch('');
    setTypeFilter('all');
    setHealthFilter('all');
    setSeverityFilter('all');
    clearSelection();
    loadGraph(undefined, { silent: false }).catch(() => {});
    window.setTimeout(() => graphRef.current?.zoomToFit?.(800, 80), 250);
  }, [clearSelection, loadGraph]);

  const handleFit = useCallback(() => {
    graphRef.current?.zoomToFit?.(800, 80);
  }, []);

  const selectedNode = useMemo(
    () => asArray(graphData.nodes).find((node) => String(node.id) === String(activeSelectedNodeId || '')),
    [activeSelectedNodeId, graphData.nodes]
  );
  const allEvents = useMemo(() => mergeEvents(events), [events]);
  const nodeEvents = useMemo(() => {
    if (!selectedNode) return [];
    return allEvents
      .filter((event) => eventBelongsToNode(event, selectedNode.id))
      .slice(0, 12);
  }, [allEvents, selectedNode]);
  const nodeAlerts = useMemo(() => {
    if (!selectedNode) return [];
    return asArray(alerts)
      .filter((alert) => String(alert.src_ip) === String(selectedNode.id) || String(alert.dst_ip) === String(selectedNode.id))
      .slice(0, 8);
  }, [alerts, selectedNode]);
  const nodeDecisions = useMemo(() => {
    if (!selectedNode) return [];
    return asArray(decisions)
      .filter((decision) => {
        const ids = [
          ...asArray(decision.node_ids),
          decision.src_ip,
          decision.dst_ip,
          decision.target_entity?.user_id,
        ].filter(Boolean).map(String);
        return ids.includes(String(selectedNode.id));
      })
      .slice(0, 8);
  }, [decisions, selectedNode]);
  const nodeConnections = useMemo(() => {
    if (!selectedNode) return [];
    return asArray(graphData.links)
      .filter((link) => linkEndpoint(link.source) === String(selectedNode.id) || linkEndpoint(link.target) === String(selectedNode.id))
      .map((link) => {
        const source = linkEndpoint(link.source);
        const target = linkEndpoint(link.target);
        const otherId = source === String(selectedNode.id) ? target : source;
        const otherNode = asArray(graphData.nodes).find((node) => String(node.id) === otherId);
        return { link, otherId, otherNode };
      })
      .slice(0, 12);
  }, [graphData.links, graphData.nodes, selectedNode]);
  const nodeBlockedPaths = useMemo(() => {
    if (!selectedNode) return [];
    return asArray(graphData.blocked_paths).filter(
      (path) => String(path.source_ip) === String(selectedNode.id) || String(path.target_ip) === String(selectedNode.id)
    );
  }, [graphData.blocked_paths, selectedNode]);

  const selectedLinkSource = selectedLink ? linkEndpoint(selectedLink.source) : '';
  const selectedLinkTarget = selectedLink ? linkEndpoint(selectedLink.target) : '';
  const selectedLinkTechnique = selectedLink?.technique || selectedLink?.relation || 'network_link';
  const selectedLinkStatus = selectedLink?.blocked_path
    ? 'confirmed blocked'
    : selectedLink?.suspicious
      ? 'suspicious traffic'
      : selectedLink?.status || 'monitored';
  const selectedLinkHighlighted = Boolean(
    selectedLinkSource && selectedLinkTarget
    && highlightLinkSource
    && (
      (selectedLinkSource === highlightLinkSource && selectedLinkTarget === highlightLinkTarget)
      || (selectedLinkSource === highlightLinkTarget && selectedLinkTarget === highlightLinkSource)
    )
  );
  const selectedLinkEvents = useMemo(() => {
    if (!selectedLinkSource || !selectedLinkTarget) return [];
    return allEvents
      .filter((event) => eventMatchesConnection(event, {
        source: selectedLinkSource,
        target: selectedLinkTarget,
      }))
      .slice(0, 8);
  }, [allEvents, selectedLinkSource, selectedLinkTarget]);
  const selectedLinkBlock = useMemo(() => {
    if (!selectedLinkSource || !selectedLinkTarget) return null;
    return asArray(graphData.blocked_paths).find((path) => (
      (String(path.source_ip) === selectedLinkSource && String(path.target_ip) === selectedLinkTarget)
      || (String(path.source_ip) === selectedLinkTarget && String(path.target_ip) === selectedLinkSource)
    )) || null;
  }, [graphData.blocked_paths, selectedLinkSource, selectedLinkTarget]);

  return (
    <div className={`topology-root${compact ? ' topology-root--compact' : ''}`}>
      <div
        className={`cyber-panel topology-shell${compact ? ' topology-shell--compact' : ''}`}
        style={{
          padding: compact ? '8px' : '14px 18px',
          background: PANEL_BACKGROUND,
          border: '1px solid rgba(103, 232, 249, 0.14)',
          boxShadow: '0 20px 70px rgba(2, 6, 23, 0.35)',
        }}
      >
        {showUpload && (
          <div className="topology-upload-row">
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              aria-label="Upload topology JSON"
              onChange={(event) => {
                const file = event.target.files?.[0] || null;
                setSelectedFile(file);
                setErrorMessage('');
                if (file) setStatusMessage(`Selected ${file.name}. Ready to upload.`);
              }}
              style={{
                width: '100%',
                color: '#cbd5e1',
                fontFamily: "'Share Tech Mono'",
                fontSize: 11,
                background: 'rgba(15, 23, 42, 0.95)',
                border: '1px solid rgba(34, 211, 238, 0.25)',
                borderRadius: 8,
                padding: '9px 11px',
              }}
            />
            <button type="button" className="btn-cyber" onClick={handleUpload} disabled={uploading}>
              {uploading ? 'UPLOADING...' : 'Upload Topology'}
            </button>
            <div style={{ fontFamily: 'Orbitron', fontSize: 10, color: '#22d3ee', letterSpacing: '0.12em' }}>
              PLEXUS BLUEPRINT
            </div>
          </div>
        )}

        <div className="topology-toolbar">
          <div className="topology-search-wrap">
            <Search size={13} style={{ position: 'absolute', left: 9, top: '50%', transform: 'translateY(-50%)', color: '#67e8f9' }} />
            <input
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' && renderGraphData.nodes.length) {
                  focusNode(renderGraphData.nodes[0]);
                }
              }}
              placeholder="Search node, IP, zone..."
              aria-label="Search topology nodes"
              className="topology-search"
              style={{
                ...SELECT_STYLE,
                width: '100%',
                paddingLeft: 28,
                borderColor: search ? 'rgba(34, 211, 238, 0.7)' : 'rgba(34, 211, 238, 0.25)',
              }}
            />
          </div>

          <select
            aria-label="Filter by node type"
            value={typeFilter}
            onChange={(event) => setTypeFilter(event.target.value)}
            style={SELECT_STYLE}
          >
            <option value="all">ALL TYPES</option>
            {typeOptions.map((type) => <option key={type} value={type}>{type.toUpperCase()}</option>)}
          </select>

          <select
            aria-label="Filter by node health"
            value={healthFilter}
            onChange={(event) => setHealthFilter(event.target.value)}
            style={SELECT_STYLE}
          >
            <option value="all">ALL HEALTH</option>
            <option value="healthy">HEALTHY</option>
            <option value="warning">WARNING</option>
            <option value="critical">CRITICAL</option>
          </select>

          <select
            aria-label="Filter by threat severity"
            value={severityFilter}
            onChange={(event) => setSeverityFilter(event.target.value)}
            style={SELECT_STYLE}
          >
            <option value="all">ALL SEVERITY</option>
            {severityOptions.map((severity) => (
              <option key={severity} value={severity}>{severity.toUpperCase()}</option>
            ))}
          </select>

          <button type="button" className="btn-cyber topology-icon-btn" onClick={handleFit} title="Fit topology to screen">
            <Maximize2 size={12} /> FIT
          </button>
          <button type="button" className="btn-cyber topology-icon-btn" onClick={handleReset} title="Reset filters and camera">
            <RotateCcw size={12} /> RESET
          </button>
          {filtersActive && (
            <button
              type="button"
              className="btn-cyber topology-icon-btn"
              onClick={clearFilters}
              title="Clear topology filters"
            >
              <X size={12} /> CLEAR
            </button>
          )}

          <div className="topology-status">
            <span style={{ color: errorMessage ? '#fb7185' : backendOnline ? '#67e8f9' : '#fbbf24' }}>
              {errorMessage || statusMessage}
            </span>
            <span style={{ fontFamily: 'Orbitron', fontSize: 9, color: backendOnline ? '#cbd5e1' : '#fbbf24' }}>
              {backendOnline ? deferredGraphData.name : 'AI SERVICE OFFLINE'}
              {filtersActive ? ` · ${filteredGraphData.nodes.length}/${graphData.nodes.length} NODES` : ''}
            </span>
          </div>
        </div>

        {!compact && (
          <div
            style={{
              marginBottom: 12,
              padding: '9px 12px',
              borderRadius: 8,
              border: '1px solid rgba(251, 191, 36, 0.18)',
              background: 'linear-gradient(180deg, rgba(51, 65, 85, 0.18), rgba(2, 6, 23, 0.88))',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 10, marginBottom: 4 }}>
              <span style={{ fontFamily: 'Orbitron', fontSize: 9, letterSpacing: '0.12em', color: FORECAST_EDGE_COLOR }}>
                SIMULATED / FORECAST PATH
              </span>
              <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#fcd34d' }}>
                {Math.round(forecastProbability * 100)}% lateral probability
              </span>
            </div>
            <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#e2e8f0', lineHeight: 1.5 }}>
              {pathPreview(summary)}
            </div>
          </div>
        )}

        <div
          className="topology-canvas"
          style={{
            height: height || (compact ? 400 : 'calc(100vh - 360px)'),
            minHeight: compact ? 360 : 520,
            borderRadius: 6,
            overflow: 'hidden',
            position: 'relative',
            border: '1px solid rgba(34, 211, 238, 0.18)',
            background: SCENE_BACKGROUND,
          }}
        >
          {!loading && !backendOnline && !deferredGraphData.nodes.length ? (
            <TopologyEmptyState mode="offline" />
          ) : !loading && !deferredGraphData.nodes.length ? (
            <TopologyEmptyState
              mode="empty"
              onOpenTopology={onOpenTopology}
              canImport={showUpload}
              onImport={() => fileInputRef.current?.click()}
            />
          ) : loading && !deferredGraphData.nodes.length ? (
            <TopologyEmptyState mode="loading" />
          ) : filteredGraphData.nodes.length === 0 ? (
            <TopologyEmptyState mode="filtered" onClearFilters={clearFilters} />
          ) : (
            <ForceGraph3D
              ref={graphRef}
              graphData={renderGraphData}
              backgroundColor={SCENE_BACKGROUND}
              dagLevelDistance={170}
              nodeThreeObject={buildNodeObject}
              nodeThreeObjectExtend={false}
              nodeLabel={(node) =>
                `${node.label}\nID: ${node.id}\nType: ${node.type}\nZone: ${node.zone}\nStatus: ${nodeStatusLabel(node.status)}\nHealth: ${Math.round(numberOr(node.health) * 100)}%\nRisk Weight: ${formatRisk(node.risk_weight)}\nForecast Probability: ${Math.round(numberOr(node.forecast_probability) * 100)}%\nInbound: ${node.inbound_events || 0}`
              }
              nodePositionUpdate={(object, coords, node) => {
                if (String(node.zone || '').toLowerCase() === 'discovered') return false;
                const targetX = zoneRank(node.zone) * 170 - 320;
                object.position.set(targetX, coords.y, coords.z);
                return true;
              }}
              onNodeClick={handleNodeClick}
              onLinkClick={handleLinkClick}
              onBackgroundClick={clearSelection}
              linkLabel={(link) =>
                `${link.technique || 'network_link'} · ${link.blocked_path ? 'confirmed blocked' : link.suspicious ? 'suspicious traffic' : link.status}\n${link.simulated ? 'Simulated path' : link.forecast_hot ? 'Forecast path' : 'Observed link'}`
              }
              linkColor={linkColor}
              linkWidth={linkWidth}
              linkOpacity={0.8}
              linkLineDash={linkLineDash}
              linkDirectionalParticles={linkParticles}
              linkDirectionalParticleWidth={(link) => (link.suspicious ? 2.2 : link.blocked_path || link.simulated ? 1.6 : 0.7)}
              linkDirectionalParticleSpeed={(link) => (link.suspicious ? 0.03 : link.blocked_path || link.simulated ? 0.02 : 0.012)}
              linkDirectionalParticleColor={linkColor}
              enableNodeDrag={false}
              cooldownTicks={0}
              d3AlphaDecay={0.05}
              d3VelocityDecay={0.25}
              warmupTicks={90}
              showNavInfo={false}
            />
          )}

          {selectedNode && !selectedLink && (
            <aside className="topology-inspector" aria-label="Node details">
              <div className="topology-inspector-header">
                <div>
                  <div style={{ fontFamily: 'Orbitron', fontSize: 9, color: '#67e8f9', letterSpacing: '0.12em' }}>NODE INSPECTOR</div>
                  <div style={{ fontFamily: 'Rajdhani', fontSize: 18, fontWeight: 700, color: '#e0f2fe', marginTop: 2 }}>
                    {selectedNode.label}
                  </div>
                  <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#94a3b8' }}>{selectedNode.id}</div>
                </div>
                <button type="button" className="topology-close" onClick={clearSelection} aria-label="Close node details">
                  <X size={14} />
                </button>
              </div>

              <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap', marginTop: 8 }}>
                <span className="badge" style={{ background: `${nodeColor(selectedNode)}22`, color: nodeColor(selectedNode), border: `1px solid ${nodeColor(selectedNode)}55` }}>
                  {nodeStatusLabel(selectedNode.status).toUpperCase()}
                </span>
                {selectedNode.honeypot && <span className="badge" style={{ color: '#a3e635', border: '1px solid #a3e63555' }}>HONEYPOT</span>}
                {selectedNode.compromised && <span className="badge badge-critical">COMPROMISED</span>}
                {selectedNode.suspected && <span className="badge" style={{ color: '#c084fc', border: '1px solid #c084fc55' }}>SUSPECTED</span>}
                {selectedNode.forecast_hot && <span className="badge badge-medium">FORECAST PATH</span>}
              </div>

              <div className="topology-inspector-metrics">
                {[
                  { label: 'Health', value: `${Math.round(numberOr(selectedNode.health) * 100)}%` },
                  { label: 'Risk weight', value: formatRisk(selectedNode.risk_weight) },
                  { label: 'Forecast', value: `${Math.round(numberOr(selectedNode.forecast_probability) * 100)}%` },
                  { label: 'Inbound', value: selectedNode.inbound_events ?? 0 },
                  { label: 'Outbound', value: selectedNode.outbound_events ?? 0 },
                  { label: 'Severity', value: (selectedNode.last_attack_severity || 'none').toUpperCase() },
                ].map((item) => (
                  <div key={item.label} className="topology-metric">
                    <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#7dd3fc' }}>{item.label}</div>
                    <div style={{ fontFamily: 'Orbitron', fontSize: 12, color: '#e0f2fe' }}>{item.value}</div>
                  </div>
                ))}
              </div>

              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 10, fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#94a3b8' }}>
                <span>TYPE <strong style={{ color: '#cbd5e1' }}>{selectedNode.type}</strong></span>
                <span>ZONE <strong style={{ color: '#cbd5e1' }}>{selectedNode.zone}</strong></span>
                {selectedNode.criticality != null && <span>CRITICALITY <strong style={{ color: '#cbd5e1' }}>{Math.round(numberOr(selectedNode.criticality) * 100)}%</strong></span>}
              </div>

              {nodeBlockedPaths.length > 0 && (
                <DetailSection title="CONFIRMED DEFENSE OUTCOMES" count={nodeBlockedPaths.length}>
                  {nodeBlockedPaths.map((path) => (
                    <div key={path.session_id || `${path.action}-${path.target_ip}`} style={{ padding: '5px 0', borderBottom: '1px solid rgba(16,185,129,0.15)' }}>
                      <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                        <ShieldAlert size={11} style={{ color: '#10b981' }} />
                        <span style={{ fontFamily: 'Orbitron', fontSize: 8, color: '#10b981' }}>{path.action}</span>
                        <span style={{ marginLeft: 'auto', fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#64748b' }}>
                          {path.seconds_until_heal != null ? `heal in ${path.seconds_until_heal}s` : 'contained'}
                        </span>
                      </div>
                      <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#94a3b8' }}>
                        {path.source_ip} → {path.target_ip}
                      </div>
                    </div>
                  ))}
                </DetailSection>
              )}

              <DetailSection title="CONNECTIONS" count={nodeConnections.length}>
                {nodeConnections.length ? nodeConnections.map(({ link, otherId, otherNode }) => (
                  <button
                    key={link.id || `${otherId}-${link.status}`}
                    type="button"
                    onClick={() => handleNodeClick(otherNode || { id: otherId, label: otherId, status: 'monitored' })}
                    className="topology-connection-row"
                  >
                    <span style={{ color: link.blocked_path ? '#10b981' : link.suspicious ? '#ff355e' : '#67e8f9', fontSize: 10 }}>↔</span>
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{otherNode?.label || otherId}</span>
                    <span style={{ marginLeft: 'auto', color: '#64748b', fontSize: 8 }}>
                      {link.blocked_path ? 'BLOCKED' : link.suspicious ? 'SUSPICIOUS' : link.status}
                    </span>
                  </button>
                )) : <EmptyDetail>No recorded connections.</EmptyDetail>}
              </DetailSection>

              <DetailSection title="RECENT EVENTS" count={nodeEvents.length}>
                {nodeEvents.length ? nodeEvents.map((event) => (
                  <div key={event.event_id} className="topology-inspector-row">
                    <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                      <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#67e8f9' }}>
                        {event.timestamp ? new Date(event.timestamp).toLocaleTimeString('en-US', { hour12: false }) : '—'}
                      </span>
                      <span className={`badge badge-${event.severity || 'medium'}`} style={{ fontSize: 8 }}>{event.severity || 'medium'}</span>
                      {event.confirmed_block && <span className="badge" style={{ fontSize: 8, color: '#10b981', border: '1px solid #10b98155' }}>BLOCKED</span>}
                      {event.is_simulated && <span className="badge" style={{ fontSize: 8, color: '#c084fc', border: '1px solid #c084fc55' }}>SIM</span>}
                    </div>
                    <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#cbd5e1' }}>
                      {event.src_ip} → {event.dst_ip}
                    </div>
                    <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#64748b' }}>
                      {String(event.attack_type || 'traffic').replace(/_/g, ' ')} · {event.action || event.system_state || 'monitoring'}
                    </div>
                  </div>
                )) : <EmptyDetail>No recent events in the loaded window for this node.</EmptyDetail>}
              </DetailSection>

              <DetailSection title="ASSOCIATED ALERTS" count={nodeAlerts.length}>
                {nodeAlerts.length ? nodeAlerts.map((alert) => (
                  <div key={alert.alert_id || `${alert.src_ip}-${alert.timestamp}`} style={{ padding: '4px 0', borderBottom: '1px solid rgba(14,77,107,0.2)' }}>
                    <div style={{ display: 'flex', gap: 5, alignItems: 'center' }}>
                      <span className={`badge badge-${alert.severity || 'medium'}`} style={{ fontSize: 8 }}>{alert.severity || 'medium'}</span>
                      <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#94a3b8', marginLeft: 'auto' }}>
                        {alert.status || 'active'}
                      </span>
                    </div>
                    <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#cbd5e1', marginTop: 2 }}>
                      {alert.title || alert.attack_type || 'Detection alert'}
                    </div>
                  </div>
                )) : <EmptyDetail>No associated alerts in the loaded window.</EmptyDetail>}
              </DetailSection>

              <DetailSection title="DEFENSE DECISIONS" count={nodeDecisions.length}>
                {nodeDecisions.length ? nodeDecisions.map((decision) => (
                  <div key={decision.decision_id} style={{ padding: '4px 0', borderBottom: '1px solid rgba(14,77,107,0.2)' }}>
                    <div style={{ display: 'flex', gap: 5 }}>
                      <span style={{ fontFamily: 'Orbitron', fontSize: 8, color: decision.blocked ? '#10b981' : '#c084fc' }}>
                        {String(decision.action || 'monitor').replace(/_/g, ' ').toUpperCase()}
                      </span>
                      <span style={{ marginLeft: 'auto', fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#64748b' }}>
                        {decision.system_state || 'Monitoring'}
                      </span>
                    </div>
                    <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#94a3b8', marginTop: 2 }}>
                      {decision.reason || decision.attack_type || 'Policy decision'}
                    </div>
                  </div>
                )) : <EmptyDetail>No defense decisions associated with this node.</EmptyDetail>}
              </DetailSection>

              <div style={{ marginTop: 14, padding: '7px 8px', border: '1px solid rgba(148,163,184,0.18)', borderRadius: 5, fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#64748b' }}>
                Selection is read-only. No containment action is triggered from this inspector.
              </div>
            </aside>
          )}

          {selectedLink && (
            <aside className="topology-inspector" aria-label="Connection details">
              <div className="topology-inspector-header">
                <div>
                  <div style={{ fontFamily: 'Orbitron', fontSize: 9, color: '#67e8f9', letterSpacing: '0.12em' }}>CONNECTION INSPECTOR</div>
                  <div style={{ fontFamily: 'Rajdhani', fontSize: 17, fontWeight: 700, color: '#e0f2fe', marginTop: 2 }}>
                    {selectedLinkSource} → {selectedLinkTarget}
                  </div>
                  <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#94a3b8' }}>
                    {selectedLinkTechnique}
                  </div>
                </div>
                <button type="button" className="topology-close" onClick={clearSelection} aria-label="Close connection details">
                  <X size={14} />
                </button>
              </div>

              <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap', marginTop: 8 }}>
                <span className="badge" style={{
                  color: selectedLink.blocked_path ? '#10b981' : selectedLink.suspicious ? '#ff355e' : '#67e8f9',
                  border: `1px solid ${selectedLink.blocked_path ? '#10b98155' : selectedLink.suspicious ? '#ff355e55' : '#67e8f955'}`,
                }}>
                  {selectedLinkStatus.toUpperCase()}
                </span>
                {selectedLink.simulated && <span className="badge" style={{ color: '#c084fc', border: '1px solid #c084fc55' }}>SIMULATED PATH</span>}
                {selectedLink.forecast_hot && <span className="badge badge-medium">FORECAST PATH</span>}
                {selectedLinkHighlighted && <span className="badge" style={{ color: '#f8fafc', border: '1px solid #f8fafc55' }}>EVENT-LINKED</span>}
                {selectedLink.severity && <span className={`badge badge-${selectedLink.severity}`}>{selectedLink.severity.toUpperCase()}</span>}
              </div>

              <div className="topology-inspector-metrics">
                {[
                  { label: 'Status', value: selectedLinkStatus.toUpperCase() },
                  { label: 'Technique', value: String(selectedLinkTechnique).replace(/_/g, ' ') },
                  { label: 'Severity', value: selectedLink.severity ? selectedLink.severity.toUpperCase() : '—' },
                  { label: 'Last seen', value: selectedLink.last_seen ? new Date(selectedLink.last_seen).toLocaleTimeString('en-US', { hour12: false }) : '—' },
                ].map((item) => (
                  <div key={item.label} className="topology-metric">
                    <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#7dd3fc' }}>{item.label}</div>
                    <div style={{ fontFamily: 'Orbitron', fontSize: 10, color: '#e0f2fe' }}>{item.value}</div>
                  </div>
                ))}
              </div>

              {selectedLink.blocked_path && (
                <DetailSection title="CONFIRMED BLOCK">
                  <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#10b981', lineHeight: 1.6 }}>
                    {selectedLinkBlock
                      ? `${selectedLinkBlock.action} applied to ${selectedLinkBlock.source_ip} → ${selectedLinkBlock.target_ip}. ${selectedLinkBlock.seconds_until_heal != null ? `Self-heal window: ${selectedLinkBlock.seconds_until_heal}s.` : 'Containment session is active.'}`
                      : 'This edge is marked blocked by the graph summary; no active session detail is currently available.'}
                  </div>
                </DetailSection>
              )}

              <DetailSection title="RELATED EVENTS" count={selectedLinkEvents.length}>
                {selectedLinkEvents.length ? selectedLinkEvents.map((event) => (
                  <div key={event.event_id} style={{ padding: '5px 0', borderBottom: '1px solid rgba(14,77,107,0.2)' }}>
                    <div style={{ display: 'flex', gap: 5, alignItems: 'center' }}>
                      <span className={`badge badge-${event.severity || 'medium'}`} style={{ fontSize: 8 }}>{event.severity || 'medium'}</span>
                      <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#67e8f9' }}>
                        {event.timestamp ? new Date(event.timestamp).toLocaleTimeString('en-US', { hour12: false }) : '—'}
                      </span>
                      {event.confirmed_block && <span className="badge" style={{ fontSize: 8, color: '#10b981', border: '1px solid #10b98155' }}>BLOCKED</span>}
                      {event.is_simulated && <span className="badge" style={{ fontSize: 8, color: '#c084fc', border: '1px solid #c084fc55' }}>SIM</span>}
                    </div>
                    <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#cbd5e1', marginTop: 2 }}>
                      {String(event.attack_type || 'traffic').replace(/_/g, ' ')} · {event.action || event.system_state || 'monitoring'}
                    </div>
                    <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#64748b' }}>
                      {event.reason || 'No decision rationale recorded.'}
                    </div>
                  </div>
                )) : <EmptyDetail>No recent events for this connection in the loaded window.</EmptyDetail>}
              </DetailSection>

              <div style={{ marginTop: 14, padding: '7px 8px', border: '1px solid rgba(148,163,184,0.18)', borderRadius: 5, fontFamily: "'Share Tech Mono'", fontSize: 8, color: '#64748b' }}>
                Connection selection is read-only. Confirm outcomes are only shown when the containment command reported success.
              </div>
            </aside>
          )}
        </div>

        <div className="topology-legend">
          <div className="topology-legend-group">
            <span className="topology-legend-title">NODES</span>
            {[
              { label: 'Healthy', color: '#22d3ee' },
              { label: 'Active threat', color: '#ff355e' },
              { label: 'Isolated', color: '#f59e0b' },
              { label: 'Blocked source', color: '#38bdf8' },
              { label: 'Honeypot', color: '#a3e635' },
              { label: 'Healed', color: '#94a3b8' },
              { label: 'Forecast / selected', color: '#c084fc' },
            ].map((item) => (
              <span key={item.label} className="topology-legend-item">
                <span style={{ width: 7, height: 7, borderRadius: '50%', background: item.color, boxShadow: `0 0 6px ${item.color}` }} />
                {item.label}
              </span>
            ))}
          </div>
          <div className="topology-legend-group">
            <span className="topology-legend-title">CONNECTIONS</span>
            {[
              { label: 'Traffic', color: DEFAULT_EDGE_COLOR },
              { label: 'Suspicious traffic', color: ACTIVE_EDGE_COLOR },
              { label: 'Confirmed blocked', color: BLOCKED_EDGE_COLOR },
              { label: 'Forecast', color: FORECAST_EDGE_COLOR },
              { label: 'Simulated', color: SIMULATED_EDGE_COLOR, dashed: true },
            ].map((item) => (
              <span key={item.label} className="topology-legend-item">
                <span style={{
                  width: 18,
                  height: 2,
                  background: item.dashed
                    ? `repeating-linear-gradient(90deg, ${item.color} 0 4px, transparent 4px 7px)`
                    : item.color,
                  boxShadow: `0 0 8px ${item.color}`,
                }} />
                {item.label}
              </span>
            ))}
          </div>
          <div className="topology-legend-note">
            <Activity size={11} /> Pan and zoom with the mouse. Click a node or connection for read-only details.
          </div>
        </div>

        <div className="topology-summary-strip" role="status" aria-label="Topology summary">
          {[
            { label: 'NODES', value: graphData.nodes.length, color: '#22d3ee' },
            { label: 'LINKS', value: graphData.links.length, color: '#7dd3fc' },
            {
              label: 'ACTIVE THREATS',
              value: summary.active_attacks ?? graphData.nodes.filter((node) => node.status === 'active_attack').length,
              color: '#ff355e',
            },
            {
              label: 'BLOCKED PATHS',
              value: summary.blocked_path_count ?? asArray(graphData.blocked_paths).length,
              color: '#10b981',
            },
            {
              label: 'HONEYPOTS',
              value: summary.honeypot_nodes ?? graphData.nodes.filter((node) => node.honeypot).length,
              color: '#c084fc',
            },
          ].map((item) => (
            <span key={item.label} className="topology-summary-item">
              <span>{item.label}</span>
              <strong style={{ color: item.color }}>{item.value}</strong>
            </span>
          ))}
          <span className="topology-summary-source">
            {backendOnline ? 'AI SERVICE LINKED' : 'AI SERVICE OFFLINE'} · READ-ONLY
          </span>
        </div>
      </div>
    </div>
  );
}
