# Axiom Defense — Overview Command Screen

## Purpose

The Overview is the SOC operator's single-screen command view. It answers four questions in order:

1. What is the current operational posture?
2. What does the network topology look like right now?
3. What incidents and containment outcomes need attention?
4. What is the live detection / AI decision feed doing?

The default Overview intentionally renders only four regions:

- Compact command strip.
- Six-module operational metric strip.
- Interactive network-intelligence viewport.
- Incidents / Defense and Live Security Feed rail.

Detailed analytics do not render on the default Overview. They remain available through
**Alerts → DETECTION ANALYTICS**; RL diagnostics remain available on **AI Engine**.

## Architecture

| Layer | Responsibility |
| --- | --- |
| `frontend/src/components/OverviewDash.jsx` | Command strip, metric strip, graph integration, incidents/containment counts, live feed, polling and selection state. |
| `frontend/src/components/NetworkGraph.jsx` | Reused `react-force-graph-3d` topology, filters, fit/reset, read-only inspectors, legend, five-metric footer, telemetry-empty state. |
| `frontend/src/components/AnalyticsPanel.jsx` | Detailed timeline, attack distribution, posture, topology-health report, containment history and RL diagnostics. Hosted under Alerts. |
| `frontend/src/components/AlertsPanel.jsx` | Existing alerts grid plus `DETECTION ANALYTICS` tab. |
| `frontend/src/utils/overview.js` | KPI display, event merge/filter helpers and graph filtering. |
| `frontend/src/index.css` | Command-screen design system, responsive shell/navigation and reduced-motion rules. |
| `backend/routes/overview.js` | Allow-listed range proxy from the backend to the AI service overview endpoint. |
| `ai-service/modules/overview_metrics.py` | Authoritative KPI aggregation and data-quality caveats. |

## Data flow

The native dashboard and its authenticated gateway share port 4000. Compose serves
the dashboard on port 3000 through nginx. The host sensor alone posts captured flows
directly to FastAPI on loopback port 8000.

- The summary request uses `GET /api/overview/summary?range=1h|6h|24h|7d`.
- The 3D component fetches `GET /ai/api/v1/network/graph` through the same origin.
- `useSocket` subscribes to authenticated `runtime_event` messages. The browser
  merges `/api/history` by runtime ID and revision on connection and reconnect.
- The Overview has a 15-second poll plus event and reconnect refresh. The header
  reports the 24-hour window and current topology health. The selected window
  applies to Overview event metrics. Model and health data are current snapshots.
- Normal flows never create attack alerts. A loopback observation appears as one
  local node without an invented link. The separate synthetic fixture is labelled.
  New demo decisions are proposals and do not count as confirmed blocks.

## KPI contract

Every KPI is rendered from the backend payload:

```json
{
  "value": 0,
  "display": "0",
  "available": true,
  "status": "neutral",
  "definition": "...",
  "source": "...",
  "caveat": "",
  "trend": null,
  "trend_reason": "..."
}
```

Rules:

- `available: false` renders an em dash and an explicit `UNAVAILABLE` / `UNTRAINED`
  status. Values are never fabricated.
- Trends render only when a genuine prior-period baseline exists.
- Detection rate is labelled **HOLDOUT RECALL**. Until `runtime_samples > 0`, it is
  displayed with the **SYNTHETIC BASELINE** status and the backend caveat.
- `attacks_blocked` counts only attacks whose containment record reports an applied
  `BLOCK_IP` or `ISOLATE_NODE` command. Policy proposals are not counted.
- Healthy nodes remain unavailable when no managed-topology health snapshot exists.
- RL status shows `UNTRAINED` when the policy has zero gradient updates.

## Topology behavior

- The viewport targets 410 px on desktop (360 px tablets, 320 px phones) with
  fit-to-view, reset, search, type, health and severity filters.
- Footer values are backend-derived only:
  `NODES | LINKS | ACTIVE THREATS | BLOCKED PATHS | HONEYPOTS`.
- Normal traffic is cyan, suspicious traffic red, confirmed blocked paths green,
  forecast paths amber, simulated paths dashed violet.
- Node and connection selection opens read-only inspectors. Selection never submits a
  containment command.
- Empty topology renders `AWAITING TELEMETRY` with a radar sweep, an instruction to
  import topology or connect VM telemetry, and a real link to **Network Graph**.
- Filter-empty and synchronization states are visually distinct from the empty state.

## Design system

- Near-black navy surfaces (`#020914`, `#031827`, `#052237`) with cyan borders (`#07536a`)
  and an electric cyan accent (`#00d9f5`).
- Semantic color only: red for genuine active threat/failure, green for verified healthy
  or applied containment, amber for warning/forecast, violet for AI/simulated state.
- Compact uppercase technical labels, monospace timestamps/IPs/log counters, thin
  separators and corner accents.
- Motion is limited to status LEDs, the telemetry empty-state sweep, refresh indicators
  and short state transitions. `prefers-reduced-motion` disables these animations, and
  the graph animation loop pauses while the document is hidden.

## Responsive behavior

- At 1920×1080 the command strip, metric row, full topology and the beginning of the
  incident rail are visible with minimal scrolling.
- Metrics wrap 6 → 3 → 2 → 1 columns.
- The incident rail becomes one column below 900 px.
- Below 820 px the fixed sidebar becomes a horizontally scrollable navigation strip and
  the global header hides non-operational summary counters, preventing horizontal page
  overflow.
- The topology canvas reduces to 360 px / 320 px on smaller screens.

## Accessibility

- All range tabs, filters, fit/reset, graph nodes/links, incident rows and feed rows are
  keyboard reachable with visible focus outlines.
- Status is conveyed by text as well as color (`NOMINAL`, `WATCH`, `UNAVAILABLE`,
  `UNTRAINED`, `APPLIED`, `PROPOSED`, `SIMULATED`, `BLOCKED`).
- Empty and error states use `role="status"` / `role="alert"` and explicitly state what
  is missing.
- Graph selection is read-only and this is stated in both inspectors.

## Validation and limits

See the [project guide](PROJECT_GUIDE.md) for tests, identity requirements and the
native integration results, and the [demo runbook](FINAL_DEMO.md) for exact startup
commands. API calls need an authenticated session. Old direct unauthenticated UI
URLs and copied virtual environments are outside the supported launch path.

Holdout recall is based on the generator. The positive reward percentage describes
a training signal. A forecast is a heuristic score. The graph renders no placeholder
attacks on an empty installation. Recent lists and summary history are bounded.
