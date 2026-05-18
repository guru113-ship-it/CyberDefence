import React, { startTransition, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react';
import ForceGraph3D from 'react-force-graph-3d';
import * as THREE from 'three';

const AI_SERVICE_URL = process.env.REACT_APP_AI_URL || 'http://localhost:8000';
const SCENE_BACKGROUND = '#020617';
const DEFAULT_EDGE_COLOR = '#67e8f9';
const ACTIVE_EDGE_COLOR = '#ff355e';
const FORECAST_EDGE_COLOR = '#fbbf24';
const PANEL_BACKGROUND = 'linear-gradient(180deg, rgba(2, 6, 23, 0.96), rgba(8, 47, 73, 0.72))';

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

const EMPTY_GRAPH = {
  name: 'ALMCE Digital Twin',
  summary: {},
  nodes: [],
  links: [],
};

const CORE_GEOMETRY = new THREE.SphereGeometry(3, 32, 32);
const RING_GEOMETRY = new THREE.TorusGeometry(6, 0.1, 18, 120);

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

function normalizeGraphPayload(payload) {
  const nodes = Array.isArray(payload?.nodes) ? payload.nodes : [];
  const edges = Array.isArray(payload?.edges) ? payload.edges : [];

  return {
    name: payload?.name || 'ALMCE Digital Twin',
    summary: payload?.summary || {},
    nodes: nodes.map((node) => ({
      ...node,
      id: String(node.id),
      label: node.label || node.name || String(node.id),
      zone: String(node.zone || node.type || node.role || 'internal').toLowerCase(),
      status: String(node.status || 'healthy').toLowerCase(),
      risk_weight: numberOr(node.risk_weight, 5),
      forecast_probability: numberOr(node.forecast_probability, 0.5),
      level: zoneRank(node.zone || node.type || node.role),
    })),
    links: edges.map((edge, index) => ({
      ...edge,
      id: String(edge.id || `edge-${index}`),
      source: String(edge.from || edge.source),
      target: String(edge.to || edge.target),
      status: String(edge.status || 'monitored').toLowerCase(),
      technique: edge.technique || edge.relation || 'network_link',
      forecast_hot: Boolean(edge.forecast_hot),
    })),
  };
}

function nodeColor(node) {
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
      return '#22d3ee';
  }
}

function ringColor(node) {
  if (node.status === 'active_attack') {
    return ACTIVE_EDGE_COLOR;
  }
  if (node.forecast_hot) {
    return FORECAST_EDGE_COLOR;
  }
  return '#7dd3fc';
}

function buildNodeObject(node) {
  const color = nodeColor(node);
  const group = new THREE.Group();
  const isHot = node.status === 'active_attack';
  const isForecast = Boolean(node.forecast_hot);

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
    opacity: isHot ? 0.96 : isForecast ? 0.82 : 0.6,
  });
  const ring = new THREE.Mesh(RING_GEOMETRY, ringMaterial);
  ring.rotation.x = Math.PI / 2;
  ring.userData.isPlexusRing = true;
  ring.userData.spin = isHot ? 0.09 : isForecast ? 0.06 : 0.04;
  group.add(ring);

  if (isForecast && !isHot) {
    const shell = new THREE.Mesh(
      new THREE.SphereGeometry(4.5, 24, 24),
      new THREE.MeshBasicMaterial({
        color: FORECAST_EDGE_COLOR,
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
  if (!rawText) {
    return {};
  }
  try {
    return JSON.parse(rawText);
  } catch (error) {
    return { detail: rawText };
  }
}

export default function NetworkGraph() {
  const graphRef = useRef(null);
  const animationRef = useRef(null);
  const fileInputRef = useRef(null);
  const mountedRef = useRef(true);

  const [graphData, setGraphData] = useState(EMPTY_GRAPH);
  const [loading, setLoading] = useState(true);
  const [selectedFile, setSelectedFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [statusMessage, setStatusMessage] = useState('Ready for topology upload or live VM discovery.');
  const [errorMessage, setErrorMessage] = useState('');
  const [backendOnline, setBackendOnline] = useState(true);

  const deferredGraphData = useDeferredValue(graphData);

  const sceneLights = useMemo(() => {
    const ambient = new THREE.AmbientLight('#c4f1ff', 0.58);
    const rim = new THREE.DirectionalLight('#7dd3fc', 1.12);
    rim.position.set(120, 90, 140);
    const fill = new THREE.PointLight('#22d3ee', 0.9, 600);
    fill.position.set(-120, -80, -40);
    return { ambient, rim, fill };
  }, []);

  async function loadGraph(signal, options = {}) {
    const { silent = false } = options;

    try {
      const response = await fetch(`${AI_SERVICE_URL}/api/v1/network/graph`, { signal });
      const payload = await readResponseJson(response);

      if (!response.ok) {
        throw new Error(payload?.detail || `Failed to load network graph (HTTP ${response.status}).`);
      }

      if (!mountedRef.current) {
        return false;
      }

      startTransition(() => {
        setGraphData(normalizeGraphPayload(payload));
      });
      setBackendOnline(true);
      setErrorMessage('');
      setStatusMessage(`Live graph synchronized${payload?.name ? `: ${payload.name}` : '.'}`);
      return true;
    } catch (error) {
      if (signal?.aborted || !mountedRef.current) {
        return false;
      }

      setBackendOnline(false);
      if (!silent) {
        setErrorMessage(error.message || 'Unable to reach ai-service.');
      } else {
        setStatusMessage('Awaiting ai-service recovery. Holding last known topology snapshot.');
      }
      return false;
    }
  }

  async function handleUpload() {
    if (!selectedFile) {
      setErrorMessage('Choose a JSON topology file before uploading.');
      return;
    }

    setUploading(true);
    setErrorMessage('');

    try {
      const topology = await readJsonFile(selectedFile);
      if (!Array.isArray(topology?.nodes) || !Array.isArray(topology?.edges)) {
        throw new Error('Topology JSON must contain both "nodes" and "edges" arrays.');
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
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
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

    const primeGraph = async () => {
      await loadGraph(controller.signal, { silent: false });
      if (mountedRef.current) {
        setLoading(false);
      }
    };

    primeGraph();
    const intervalId = window.setInterval(() => {
      loadGraph(undefined, { silent: true }).catch(() => {});
    }, 4000);

    return () => {
      mountedRef.current = false;
      controller.abort();
      window.clearInterval(intervalId);
    };
  }, []);

  useEffect(() => {
    if (!graphRef.current) {
      return undefined;
    }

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
    if (chargeForce) {
      chargeForce.strength(-190);
    }

    const linkForce = graphRef.current.d3Force('link');
    if (linkForce) {
      linkForce.distance((link) => {
        const sourceLevel = zoneRank(link?.source?.zone);
        const targetLevel = zoneRank(link?.target?.zone);
        return 90 + Math.abs(targetLevel - sourceLevel) * 60;
      });
    }

    const animate = () => {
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
      if (animationRef.current) {
        cancelAnimationFrame(animationRef.current);
      }
    };
  }, [sceneLights, deferredGraphData.nodes.length]);

  const summary = deferredGraphData.summary || {};
  const forecastProbability = numberOr(summary?.forecast_path?.lateral_movement_probability, 0);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div
        className="cyber-panel"
        style={{
          padding: '14px 18px',
          background: PANEL_BACKGROUND,
          border: '1px solid rgba(103, 232, 249, 0.14)',
          boxShadow: '0 20px 70px rgba(2, 6, 23, 0.35)',
        }}
      >
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'minmax(220px, 360px) auto auto auto 1fr',
            gap: 12,
            alignItems: 'center',
            marginBottom: 12,
          }}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            onChange={(event) => {
              const file = event.target.files?.[0] || null;
              setSelectedFile(file);
              setErrorMessage('');
              if (file) {
                setStatusMessage(`Selected ${file.name}. Ready to upload.`);
              }
            }}
            style={{
              width: '100%',
              color: '#cbd5e1',
              fontFamily: "'Share Tech Mono'",
              fontSize: 11,
              background: 'rgba(15, 23, 42, 0.95)',
              border: '1px solid rgba(34, 211, 238, 0.25)',
              borderRadius: 8,
              padding: '10px 12px',
            }}
          />

          <button
            type="button"
            className="btn-cyber"
            onClick={handleUpload}
            disabled={uploading}
            style={{ minWidth: 190 }}
          >
            {uploading ? 'UPLOADING...' : 'Upload Topology'}
          </button>

          <div style={{ fontFamily: 'Orbitron', fontSize: 10, color: '#22d3ee', letterSpacing: '0.12em' }}>
            PLEXUS BLUEPRINT
          </div>

          <div style={{ display: 'flex', gap: 14 }}>
            {[
              { label: 'Traffic', color: DEFAULT_EDGE_COLOR },
              { label: 'Attack', color: ACTIVE_EDGE_COLOR },
              { label: 'Forecast', color: FORECAST_EDGE_COLOR },
            ].map((item) => (
              <div key={item.label} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <div
                  style={{
                    width: 18,
                    height: 2,
                    background: item.color,
                    boxShadow: `0 0 10px ${item.color}`,
                  }}
                />
                <span style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#7dd3fc' }}>{item.label}</span>
              </div>
            ))}
          </div>

          <div style={{ textAlign: 'right' }}>
            <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: errorMessage ? '#fb7185' : '#7dd3fc' }}>
              {errorMessage || statusMessage}
            </div>
            <div style={{ fontFamily: 'Orbitron', fontSize: 10, color: backendOnline ? '#cbd5e1' : '#fbbf24', marginTop: 4 }}>
              {backendOnline ? deferredGraphData.name : 'AI SERVICE OFFLINE'}
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', gap: 12, marginBottom: 12, flexWrap: 'wrap' }}>
          {[
            { label: 'Nodes', value: deferredGraphData.nodes.length, color: '#22d3ee' },
            { label: 'Links', value: deferredGraphData.links.length, color: '#7dd3fc' },
            { label: 'Active Attacks', value: summary.active_attacks ?? 0, color: '#ff355e' },
            { label: 'Risk Avg', value: formatRisk(summary.average_risk_weight), color: FORECAST_EDGE_COLOR },
            { label: 'Forecast %', value: `${Math.round(forecastProbability * 100)}%`, color: '#f8fafc' },
          ].map((item) => (
            <div
              key={item.label}
              style={{
                minWidth: 140,
                padding: '10px 12px',
                borderRadius: 8,
                border: `1px solid ${item.color}33`,
                background: 'linear-gradient(180deg, rgba(8, 47, 73, 0.28), rgba(2, 6, 23, 0.92))',
              }}
            >
              <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 9, color: '#7dd3fc', marginBottom: 4 }}>
                {item.label}
              </div>
              <div style={{ fontFamily: 'Orbitron', fontSize: 18, color: item.color }}>{item.value}</div>
            </div>
          ))}
        </div>

        <div
          style={{
            marginBottom: 12,
            padding: '10px 12px',
            borderRadius: 8,
            border: '1px solid rgba(251, 191, 36, 0.18)',
            background: 'linear-gradient(180deg, rgba(51, 65, 85, 0.18), rgba(2, 6, 23, 0.88))',
          }}
        >
          <div style={{ fontFamily: 'Orbitron', fontSize: 10, letterSpacing: '0.12em', color: FORECAST_EDGE_COLOR, marginBottom: 4 }}>
            PATH FORECAST
          </div>
          <div style={{ fontFamily: "'Share Tech Mono'", fontSize: 10, color: '#e2e8f0', lineHeight: 1.5 }}>
            {pathPreview(summary)}
          </div>
        </div>

        <div
          style={{
            height: 'calc(100vh - 330px)',
            minHeight: 560,
            borderRadius: 10,
            overflow: 'hidden',
            border: '1px solid rgba(34, 211, 238, 0.18)',
            background: SCENE_BACKGROUND,
          }}
        >
          {!loading && !deferredGraphData.nodes.length ? (
            <div
              style={{
                height: '100%',
                display: 'grid',
                placeItems: 'center',
                color: '#7dd3fc',
                fontFamily: "'Share Tech Mono'",
                fontSize: 12,
              }}
            >
              Upload a topology or start live VM telemetry to auto-discover the graph.
            </div>
          ) : (
            <ForceGraph3D
              ref={graphRef}
              graphData={deferredGraphData}
              backgroundColor={SCENE_BACKGROUND}
              dagMode="lr"
              dagLevelDistance={170}
              nodeThreeObject={buildNodeObject}
              nodeThreeObjectExtend={false}
              nodeLabel={(node) =>
                `${node.label}\nZone: ${node.zone}\nStatus: ${node.status}\nRisk Weight: ${formatRisk(node.risk_weight)}\nForecast Probability: ${Math.round(numberOr(node.forecast_probability) * 100)}%\nInbound: ${node.inbound_events || 0}`
              }
              nodePositionUpdate={(object, coords, node) => {
                if (String(node.zone || '').toLowerCase() === 'discovered') {
                  return false;
                }
                const targetX = zoneRank(node.zone) * 170 - 320;
                object.position.set(targetX, coords.y, coords.z);
                return true;
              }}
              linkLabel={(link) =>
                `${link.technique || 'network_link'} • ${link.status}\nForecast Path: ${link.forecast_hot ? 'Yes' : 'No'}`
              }
              linkColor={(link) => {
                if (link.status === 'active_attack') {
                  return ACTIVE_EDGE_COLOR;
                }
                if (link.forecast_hot) {
                  return FORECAST_EDGE_COLOR;
                }
                return DEFAULT_EDGE_COLOR;
              }}
              linkWidth={(link) => {
                if (link.status === 'active_attack') {
                  return 1.4;
                }
                if (link.forecast_hot) {
                  return 0.8;
                }
                return 0.3;
              }}
              linkOpacity={0.8}
              linkDirectionalParticles={(link) => {
                if (link.status === 'active_attack') {
                  return 10;
                }
                if (link.forecast_hot) {
                  return 5;
                }
                return 2;
              }}
              linkDirectionalParticleWidth={(link) => {
                if (link.status === 'active_attack') {
                  return 2.2;
                }
                if (link.forecast_hot) {
                  return 1.2;
                }
                return 0.7;
              }}
              linkDirectionalParticleSpeed={(link) => {
                if (link.status === 'active_attack') {
                  return 0.03;
                }
                if (link.forecast_hot) {
                  return 0.018;
                }
                return 0.012;
              }}
              linkDirectionalParticleColor={(link) => {
                if (link.status === 'active_attack') {
                  return ACTIVE_EDGE_COLOR;
                }
                if (link.forecast_hot) {
                  return FORECAST_EDGE_COLOR;
                }
                return '#a5f3fc';
              }}
              enableNodeDrag={false}
              cooldownTicks={0}
              d3AlphaDecay={0.05}
              d3VelocityDecay={0.25}
              warmupTicks={90}
              showNavInfo={false}
            />
          )}
        </div>
      </div>
    </div>
  );
}
