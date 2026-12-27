# Axiom Defense | Windows presentation runbook

Use one Windows PC and ordinary user permissions. Run from the **inner** folder containing `docker-compose.yml`. The supported path uses native MongoDB Community, Node.js and Python. The dashboard is served by Express on port **4000**. No firewall changes, driver installation, attack scripts or external target are needed.

## Prepare once

Open PowerShell in the Git root. On the reviewed PC the dependencies, private key file and built dashboard are already present. Skip to **Start** there. For a clean checkout use Python 3.11, Node.js 22 or 24, and a local `mongod.exe`. The launcher locates MongoDB in PATH or under Program Files. The Python environment name below matches the one verified on this PC.

```powershell
python -m venv .demo\verify-env
.\.demo\verify-env\Scripts\python.exe -m pip install -r ai-service\requirements.txt -r requirements-sensor.txt
.\.demo\verify-env\Scripts\python.exe scripts\setup_demo.py
npm.cmd --prefix backend ci
npm.cmd --prefix frontend ci
npm.cmd --prefix frontend run build
.\.demo\verify-env\Scripts\python.exe -X utf8 scripts\run_demo.py --check
```

`--check` starts a private database and both services, checks the dashboard, signs in as viewer, reads history and summary, then shuts down. A normal startup stays running. Rebuild after editing React.

## Start with independent monitoring

For automatic passive monitoring and simulations together, use the [Windows live guide](LIVE_MONITOR.md). Start the launcher with `--live` in one terminal. The three-terminal exercise below is only for the older single-port demo.

## Start

Open **three CMD windows**. In each, first select the repository. On this PC use

```bat
cd /d "C:\ai project\major project\cyber-defense-platform (3)\cyber-defense-platform\cyber-defense-platform"
```

**CMD 1 · application**

```bat
.demo\verify-env\Scripts\python.exe -X utf8 scripts\run_demo.py
```

Wait for [backend readiness](http://127.0.0.1:4000/health) to say `ready`, MongoDB `connected` and AI `ready`. Check [AI readiness](http://127.0.0.1:8000/health) if needed. Open [Axiom Defense](http://127.0.0.1:4000). Privately open the root `.demo.env` in an editor. Paste only the value after `ADMIN_KEY=` into the local sign-in field. Use `VIEWER_KEY` for a read-only presentation. Close the editor before sharing your screen. Never show or send the keys. Leave the service window open.

**CMD 2 · HTTP target**

```bat
.demo\verify-env\Scripts\python.exe demo_target.py --host 127.0.0.1 --port 8765
```

**CMD 3 · host sensor**

```bat
.demo\verify-env\Scripts\python.exe endpoint_sensor.py --list
.demo\verify-env\Scripts\python.exe -X utf8 endpoint_sensor.py --interface loopback --target 127.0.0.1 --port 8765 --interval 0.5 --ingest http://127.0.0.1:8000/api/v1/telemetry/ingest
```

Check for `TCP table readable`, the loopback address and a sampled listener. The sensor reads `SENSOR_KEY` from the private file or environment. Never put it on the command line. This sensor samples established TCP connections independently through Windows and psutil. It sees endpoints and sampled timing. It does **not** capture packets or HTTP contents. Npcap is unnecessary.

## Demonstrate two separate claims

1. **Real traffic.** Start on Overview and note the current totals. Open a fourth CMD window anywhere and run

   ```bat
   curl.exe http://127.0.0.1:8765/health
   ```

   The HTTP response is `{"status":"ok"}` after about 1.25 seconds. CMD 3 prints `Observed` and `Stored <sensor UUID> => rt-…`. Find the same runtime ID in **Live Logs** and **Overview → Live Security Feed**. Expect UTC time, `WINDOWS_TCP`, TCP, a varying client port, destination 8765, normal classification, low risk and a demo ALLOW proposal. The observed test added one event, no attack alert and no confirmed block. The 24-hour header refreshes about every five seconds. On a fresh graph expect one local node, zero self-links and zero active threats. A prior run may leave other nodes or history.

   To look up your own ID in native MongoDB and authenticated history, run from the root, replacing the example ID with the new one.

   ```bat
   .demo\verify-env\Scripts\python.exe scripts\evidence.py rt-f519d21f496a
   ```

   The example ID belongs to the isolated verification database. It is absent from a fresh presentation database. Look for one matching Mongo document and one recent relay row. A browser refresh should keep one log for that ID.

2. **Synthetic incident.** As administrator, open **Red Team → Add Synthetic Incident** once. The preview controls only describe scenarios. The fixture writes a labelled record without sending traffic to the addresses in it. Open **Alerts** for one synthetic port-scan alert, **AI Engine** for its proposed action and **Overview** for zero new confirmed blocks. Click **Resolve** on the alert. Its existing ID changes to resolved, stays in history and drops out of active counts. Resolution is a recorded disposition. No OS action occurs.

Optional topology upload replaces the current blueprint. For the simplest demo start empty. Use **Network Graph → Choose File → Upload Topology** with [example-topology.json](example-topology.json) in an isolated demo only. Recent observed flows may add nodes again.

## Shutdown and alternatives

Stop the sensor and target with **Ctrl+C**, sign out, then **Ctrl+C** in the application terminal. Allow MongoDB to finish stopping. The launcher owns only its own database on `127.0.0.1:27018` and keeps `.demo/mongo` and `.demo/state`. It does not stop the Windows MongoDB service on 27017. Do not run the firewall bridge, rebuild/prune script or legacy traffic scripts.

- **Offline fallback** from CMD or PowerShell — `.\.demo\verify-env\Scripts\python.exe -X utf8 docs\offline_walkthrough.py`. The demonstration uses real models and temporary test storage and does not populate the site.
- **Docker alternative** from the root after private key setup — `docker compose config --quiet`, `docker compose up -d --build`, `docker compose ps`. Use [dashboard on port 3000](http://127.0.0.1:3000) and `http://127.0.0.1:3000/health`. Run CMD 2 and 3 on Windows exactly as above. Stop with `docker compose down` and keep volumes. Stop the native stack before Docker. Compose configuration was validated. The Docker engine was unavailable for a live test.
- **Private lab fallback** — Run target and sensor on the same authorized Windows host. Identify the adapter with `--list`. Use its private local IPv4 for both `--host` and `--target`, and its quoted adapter name for `--interface`. Request only that host's health URL from an authorized private client. Leave ingestion on loopback. This changes target exposure and was not tested. An existing permitted lab connection is required.

## Troubleshooting

| Symptom | Check |
|---|---|
| No sensor record | Start sensor before curl. Verify the target address, listener, port and selected IPv4. Use the supplied target because very short TCP sessions can fall between samples. `--interval` bounds a flow sample. It does not set the polling period. |
| Interface or driver error | The `loopback` alias maps to 127.0.0.1. The sensor requires readable Windows TCP tables and the separate Python requirements. Installing Scapy or Npcap cannot fix a denied TCP table. |
| HTTP 401 or 403 | Use the right local key and sign in again after a backend restart. Keep keys consistent across services. The sensor cannot sign in or run simulations. |
| Socket disconnected | Check the URL and `/health`. Use the same host throughout. Sign in again if needed. The browser fetches recent history on connection. |
| Delivery failed or degraded | Check the sensor terminal and MongoDB readiness. Four delivery attempts use one ID. After exhaustion failures are printed and there is no disk queue. Repeat curl after recovery for a new observation. |
| Mongo or port error | Check `.demo/mongo/mongod.log` and free ports 27018, 4000, 8000 and 8765. Supply `--mongod "C:\Program Files\MongoDB\Server\8.2\bin\mongod.exe"` if auto-discovery fails. Use a short checkout path if Windows rejects long package paths. |
| Invalid checkpoint | Keep the original signing key and matching libraries. The service refuses incompatible artifacts. Preserve the old state for review and use a separate clean state directory for a new baseline. |
| Docker unavailable | Use the tested native path. Do not delete volumes to troubleshoot startup. |

## Compare random scenarios

Sign in as admin and open **Red Team → Random Scenarios**. Pick **Mixed**, leave **Events** at **8** and click **Generate Batch**. Stay on the panel until completion. Each group of eight includes seven threat profiles and a normal baseline in shuffled order. Select one profile and 20 events to compare variations. The next run replaces the comparison table. Saved events remain in demo history and can affect dashboard metrics and policy learning. Stop finishes the current event. Retry reuses the unconfirmed ID.

Compare **Generated profile** with **Detected as**. The dashboard sends fictional flow statistics with an unknown category. The classifier and rules can disagree with the intended scenario. Expand **Why?** to inspect weighted risk points, separate from model confidence. These examples demonstrate scoring, not real-world detection accuracy. Actions are proposals only.
