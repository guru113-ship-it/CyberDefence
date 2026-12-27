# Axiom Defense | Working guide

Use the [final-demo runbook](FINAL_DEMO.md) for installation, sign-in, sensor configuration, demonstration and shutdown. The Git root is the inner folder containing `docker-compose.yml`. ALMCE is an earlier name still used in some component labels.

## What the demonstration proves

A normal Windows command can open a connection to a dedicated HTTP target. A separate host process sees that TCP connection through the operating system. The AI service classifies its metadata and stores an identified record. Express distributes it to the existing React dashboard. The operator can separately add a labelled synthetic incident, inspect a response proposal and record its resolution.

This installation is a single-PC educational demo. It does not implement packet inspection, remote enforcement, a honeypot listener or production identity management. All proposals are advisory. Do not expose local services to untrusted networks.

```mermaid
flowchart LR
  CMD[Windows CMD curl] --> T[Loopback HTTP target 8765]
  T -. established connection visible in Windows TCP table .-> S[Host sensor]
  S -->|Sensor role| A[FastAPI 8000]
  A --> M[(MongoDB runtime_events)]
  M -->|Cursor and updates| N[Express 4000]
  N -->|Authenticated Socket.IO and history| U[React dashboard]
  U -->|Session cookie| N
  N -->|Read or admin role| A
  A --> D[Local signed model state and topology]
```

## Source map

| Entry point | Active responsibility |
|---|---|
| [scripts/setup_demo.py](../scripts/setup_demo.py) and [run_demo.py](../scripts/run_demo.py) | Create role keys once and orchestrate the private native stack. |
| [demo_target.py](../demo_target.py) | Serve `GET /health` and hold its TCP connection open briefly. No logging or event submission. |
| [endpoint_sensor.py](../endpoint_sensor.py) | Sample established IPv4 TCP connections, select the server-side tuple for the authorized local address and port and send one bounded metadata summary per observed connection. |
| [ai-service/main.py](../ai-service/main.py) | FastAPI handlers, flow normalization and discovery, classification, policy evaluation, durable writes, graph and summary. |
| [modules/access.py](../ai-service/modules/access.py) and [containment.py](../ai-service/containment.py) | Enforce API roles and the proposal-only boundary. No recovery timer, restoration of legacy sessions or OS executor. Setting `DEMO_MODE=0` refuses startup. |
| [ml_detector.py](../ai-service/modules/ml_detector.py), [risk_scorer.py](../ai-service/modules/risk_scorer.py), [rl_agent.py](../ai-service/rl_agent.py) | Classifier, explanatory risk score and current DQN. [demo_state.py](../ai-service/modules/demo_state.py) manages trusted model artifacts. |
| [overview_metrics.py](../ai-service/modules/overview_metrics.py) | KPI definitions, time windows, incidents, topology health, trend baselines and data-quality caveats. |
| [backend/server.js](../backend/server.js), [access.js](../backend/services/access.js), [liveStore.js](../backend/services/liveStore.js) | Session-protected gateway, Mongo cursors, unified projection of live and historical rows, Socket.IO delivery and native static hosting. |
| [App.jsx](../frontend/src/App.jsx), [useSocket.js](../frontend/src/hooks/useSocket.js), [api.js](../frontend/src/utils/api.js) | Eight views, session login, status polling, reconnect history and one same-origin socket. The build entry is `src/index.js` through react-scripts. |
| [docker-compose.yml](../docker-compose.yml) | Alternative Mongo, FastAPI, Node and nginx stack. Only dashboard and ingestion are published on loopback. Redis has no role in the active implementation. |

Earlier modules including `rl_engine.py`, `runtime_support.py`, `self_healer.py`, old standalone senders, `useWebSocket.js` and the Vite entry do not implement this workflow. The previous relay-only attack injector, random zero-trust verifier and playbook execution stubs are not mounted. Standalone backend route files left for reference do not expand the API. Do not use `scripts/nuke-and-rebuild.ps1` or `setup_network_bridge.ps1`. Neither is needed for setup.

## From a connection to a durable record

The sensor uses psutil's host TCP table. It selects ESTABLISHED server rows whose local IP matches the chosen adapter and target address, whose local port is the configured demo port and whose peer is private. Dashboard, database and ingestion ports are excluded. The client-side mirror on localhost does not pass this filter. The OS table exposes endpoint metadata to the process. Only matches are aggregated. No cookies, HTTP paths, credentials, packet payloads or TLS contents are collected.

The sampling loop sleeps about 80 ms between reads. It stores the first and latest observation for a tuple during a bounded window, 0.5 seconds by default, and emits only once until the tuple disappears. Duration is a sampled span. Connection count is one per observation. This is not a packet or request counter. Connections shorter than the polling interval can be missed. A queue of 128 and up to 1,024 tracked flows limit memory. Queue overflow, missing listeners and failed delivery are reported in the sensor terminal. Delivery uses timeouts and four attempts with a stable UUID. Sensor liveness is not inferred from dashboard connectivity.

| Field | Interpretation |
|---|---|
| `sensor_event_id` | Client UUID reused on retry. A partial unique index leaves legacy documents without this field intact. |
| `runtime_event_id` | Service-generated ID carried through MongoDB, the relay event, log, decision, alert, Overview and display. Older rows fall back to event ID or Mongo ID. |
| `observed_at` / `stored_at` / `updated_at` | Observation time, record creation time and latest revision, in UTC. The window prefers observation time. |
| `provenance` | `windows_tcp` for the sensor role, `manual` for admin telemetry, `synthetic` for the fixture. Legacy markers are interpreted conservatively. Old rows incorrectly marked simulation cannot be reliably relabelled. |
| `is_attack` / `detection` / `risk` | Classifier flag and evidence, including probability, severity and derived risk. Only attack records create alerts. |
| `proposed_action` / `outcome` | `ALLOW`, `THROTTLE` or `ISOLATE_NODE` with `demo_proposal` and `command_applied=false`. THROTTLE stays a proposal. |
| `system_state` | Monitoring or Resolved for demo records. Legacy applied and healed states remain readable. Resolution updates the existing document and does not mean a firewall was changed. |

A missing MongoDB connection or unconfirmed insert returns 503. A retry with the same sender ID retrieves the durable record if the first write reached MongoDB. The service runs one worker, rolls back agent changes on a failed insert and updates its topology and checkpoint after a successful write. The event store and checkpoint file do not form one cross-system transaction. A crash between them can leave counters behind history.

Express polls without overlapping calls and consumes cursors in batches of 100. It watches new IDs and `updated_at` revisions, suppresses identical versions and emits `runtime_event` with an event, log and optional decision and alert. The authenticated history query returns 300 recent documents by default, up to 500. The browser merges by ID and revision on load, reconnect, recovery and periodic reconciliation. The UI caps events/logs at 300, alerts at 100 and decisions at 50. The alert list is a recent snapshot. Overview aggregates up to 5,000 documents and displays at most 120 recent events. Historical reports can therefore differ from bounded live lists.

## Models and evaluation

The classifier uses a stable order of 13 inputs. These are source and destination ports, packet size, duration, entropy, connection count, TCP/UDP/ICMP flags and four derived signals for lateral SSH, WMI, credential activity and remote administration. The Windows sensor cannot measure packet size or entropy. Captured fields remain null in storage, `imputed_features` lists the missing values and the model uses training medians for them. The port does not set a threat label.

The classifier uses soft voting across logistic regression, a decision tree, a random forest and an RBF SVM, with double weight for the forest. Scaling is fitted after a stratified 80/20 split. Attack family and severity also involve heuristics. Sensor telemetry drops supplied attack labels. A labelled synthetic scan can override the binary prediction. This fixture tests presentation and policy, not classifier performance.

### Measured synthetic evaluation

The project generator produced 6,000 labelled rows using seed 42, with 4,800 for training and 1,200 for testing. Precision, recall, F1 and accuracy were each **1.000** on this synthetic holdout, with **0 false positives**. The same result was observed after clean dependency installation.

| True class | Predicted normal | Predicted attack |
|---|---:|---:|
| Normal | 660 | 0 |
| Attack | 0 | 540 |

No independently validated real dataset was established. The small local example CSV has no verified independent provenance. The active trainer excludes its own runtime predictions from the training labels. Real-world performance remains unverified.

The risk function assigns 0.05 to benign observations. Attack risk combines confidence (35%), severity (25%), impact (20%), time (10%) and historical/location context (10%). Risk levels change at 0.30, 0.55 and 0.78. Feature explanations are heuristics. The legacy `shap_values` field does not implement a formal SHAP evaluation.

The rule-assisted PyTorch DQN uses threat level, asset criticality and traffic volume with hidden layers of 32 and 24 units. Rules can override adjusted action scores. It uses Adam, replay up to 5,000 transitions and a target network synchronized every 25 updates. Positive reward is the share of recent transitions with positive internally computed rewards. It is a training signal, not evidence of successful defense. The DQN endpoint skips training if no transitions can be generated.

### Persistence and trust

Native files live under `.demo/state` and MongoDB under `.demo/mongo`. Compose uses separate `demo_state` and `demo_mongo` volumes. The topology is persisted as JSON. The classifier, scaler, evaluation, DQN networks, optimizer, replay, history and counters are atomically checkpointed together. Before loading pickle data the application verifies its HMAC using a local signing key, then checks the schema, feature and action order and library versions. Use only locally generated trusted checkpoints. Anyone with the signing key can authorize arbitrary content. Keep the key and directory private. Incompatible or corrupt checkpoints are rejected with a health warning and preserved for inspection. Existing checkpoint files are not a source of ground truth for model evaluation.

## API and access

Use the browser origin for UI requests. Native port 4000 serves the built React app, the authenticated APIs and Socket.IO. Compose port 3000 proxies these to Express. HTTP-only SameSite Strict session cookies expire after eight hours. Node restart clears these in-memory sessions. Browser cross-origin requests outside the supported local origins are refused. Role keys are random local bearer credentials. The sensor sends its key directly to FastAPI on port 8000. Use this only on an isolated, trusted machine.

| Route | Behavior |
|---|---|
| `GET /health` on both services | Public readiness without connection strings. Express returns 503 while degraded. Check the AI JSON flags, not its HTTP status alone. |
| `POST /api/session`, `GET /api/session`, `DELETE /api/session` | Sign in with admin or viewer key, inspect session, sign out. Login attempts are rate limited. |
| `GET /api/history`, `/api/logs`, `/api/events`, `/api/alerts`, `/api/attacks` | Session-protected recent data. |
| `GET /api/overview/summary?range=24h` | Allow-listed summary proxy for 1h, 6h, 24h or 7d. |
| `/ai/api/...` on the dashboard origin | Authenticated gateway to the corresponding AI `/api/...` path. Only admins can issue writes through the gateway. |
| AI `POST /api/v1/telemetry/ingest` | Sensor or admin. Sensor must include a stable UUID. Sensor authorization is limited to this route. |
| AI `POST /api/v1/simulation/trigger` and `/api/v1/incidents/{id}/resolve` | Admin only, synthetic record and demo disposition. No enforcement. |
| AI `POST /api/v1/network/topology` | Admin upload. Supply nodes and edges or links with existing endpoint IDs. Upload replaces the blueprint. |
| AI `GET /api/v1/network/graph`, `/api/v1/overview/summary` | Current topology overlay and time-window aggregation. |
| AI `POST /api/detect`, `/api/ml/train`, `/api/rl/train` | Admin classification-only request or training. |
| AI `GET /api/v1/model/metrics`, `/api/rl/stats` | Classifier evaluation and live DQN statistics. The compatibility Q-table endpoint is not a real tabular policy. |
| AI `GET /api/trust/scores`, `/api/honeypot/stats`, `/api/honeypot/captures` | Derived asset scores and recent service-matched detections. |
| AI `GET /api/redteam/scenarios`, `GET /api/redteam/simulate`, `POST /api/redteam/run-campaign` | Descriptive previews. The distinct incident button uses the guarded simulation write route. |

Administrative attempts and failures emit audit logs with time, role, method, route and status. No raw credential, request body or database URL is required for diagnosis. This is a local role-key demo. Multi-user identity lifecycle, tamper-resistant centralized audit and external network exposure are outside its scope.

## Dashboard interpretation

The existing colors, typography, responsive navigation and 3D component remain in use. [Overview](OVERVIEW_DASHBOARD.md) uses a selected window, while header totals cover 24 hours and health describes the current graph. Incidents group attacks by campaign or source-to-target flow. A disposition closes a group when its latest event is resolved. Confirmed block totals require evidence of an applied legacy action. New demo events cannot increase them.

The graph merges up to 200 recent flows. Local traffic adds a single workstation with no self-edge. The active overlay considers attack flags and a 90-second window. A forecast is a heuristic path score. **Live Logs** and **Alerts** show reconciled records. **AI Engine** shows measured evaluation, learning updates and reward statistics. **Red Team** separates previews and the labelled fixture. **Honeypot** filters recent attacks on matching services. **Trust Scores** are estimates for up to ten assets from counts and criticality. Neither derived view establishes an actual user identity or active deception service.

## Reproduce checks

Run from the inner root in PowerShell after setup.

```powershell
$py = '.\.demo\verify-env\Scripts\python.exe'
& $py -X utf8 -m unittest discover -s ai-service/tests -v
& $py scripts/test_sensor.py
npm.cmd --prefix backend test
npm.cmd --prefix frontend test -- --watchAll=false --runInBand --silent
npm.cmd --prefix frontend run build
docker compose config --quiet
& $py -X utf8 docs/offline_walkthrough.py
& $py -X utf8 scripts/run_demo.py --check
```

The verification run passed **15 AI tests, 3 sensor tests, 10 Node tests and 14 React tests**. Both clean npm installs, Python pip check, the production build, native launcher check and Compose configuration succeeded. The production build warned about browser data and a roughly 641 kB compressed JavaScript bundle. Docker Desktop's engine was unavailable.

| Live acceptance check | Evidence observed |
|---|---|
| Native stack | Separate MongoDB 8.2 on 27018, Python 3.11, Node 24 and the built React app. Existing Mongo service on 27017 left alone. |
| CMD to website | `curl.exe http://127.0.0.1:8765/health` produced sender UUID `3e677fa6-63e3-4642-a183-ac58b4c629c2` and runtime ID `rt-f519d21f496a`. Matched sensor output, FastAPI log, Mongo document, Socket.IO message and browser logs/Overview. |
| Benign behavior | TCP 127.0.0.1:63159 to 127.0.0.1:8765, sampled 0.5 s. Normal, low risk, ALLOW proposal, no alert, one node, no self-edge and no block. Retry gave the same ID with one row. |
| Separate fixture | `rt-f12f50b04d14` appeared as one synthetic alert with THROTTLE proposed and zero blocks. Resolving it updated the existing row and the browser. |
| Reload and restart | Two distinct log rows survived browser refresh and authenticated socket reconnect. After restarting the services the graph had three nodes and one link, the alert stayed resolved and the checkpoint reported loaded with one DQN update and one replay item. |
| Controlled database outage | Backend reported disconnected and the browser displayed DEGRADED. Ingest returned 503. After MongoDB recovery, the warning cleared and the same event retry returned its original ID. |
| Access checks | Anonymous protected requests returned 401, viewer and sensor administrative writes returned 403, sensor browser login failed and an unauthenticated socket was rejected. |

Verification used a disposable database and test administrator. The normal launcher uses a separate database, so these identifiers serve as evidence of the test run only. Windows TCP observations were tested directly. Raw packet capture, the two-machine fallback, high-volume load behavior and live container deployment were not tested.
