# Live monitoring on Windows

From the inner repository folder containing `scripts` and `frontend`, use the environment prepared in [the setup guide](FINAL_DEMO.md). If an older launcher is running, stop it with Ctrl+C in its own terminal first. Start the dashboard with the passive monitor in VS Code PowerShell.

```powershell
.\.demo\verify-env\Scripts\python.exe -X utf8 scripts\run_demo.py --live
```

Open [the dashboard](http://127.0.0.1:4000), sign in locally with the viewer or admin key and choose **Live Monitor**. The **Alerts** page links to the live evidence. Simulation batches remain under **Red Team** for admins. The original overview and AI metrics exclude this independent feed. The monitor starts with the launcher and stops with it. This does not install a background service at Windows startup.

To keep monitoring independently across dashboard restarts, run the launcher without `--live` and use a separate terminal for the following command. Only one monitor can publish at once.

```powershell
.\.demo\verify-env\Scripts\python.exe -X utf8 scripts\live_monitor.py
```

Ctrl+C stops the standalone monitor. Add `--check` to the standalone command to inspect permissions without publishing. A stale heartbeat after eight seconds means the last snapshot may be outdated. An unavailable source means missing coverage. Defender log readability alone does not prove antivirus protection is active. Failed sign-in events depend on Windows auditing and existing Security log access. The application does not change those settings.

## What generates an alert

| Observation | Rule priority out of 100 |
|---|---:|
| Microsoft Defender detection, event 1116 | 95 |
| 12 or more destination ports between two hosts in 60 seconds | 80 |
| 20 or more destinations on one TCP port other than 80 or 443 from one source in 60 seconds | 75 |
| 5 or more failed sign-ins from one reported origin in 120 seconds, event 4625 | 75 |
| 50 or more connections from one source to one service in 60 seconds | 55 |

These are fixed review priorities. A Defender alert can already have been remediated. Check Windows Security protection history before drawing conclusions. Missing sign-in origins are grouped together and can produce false positives. Browsers, proxies, backups and administration tools can also cause bursts.

The first TCP snapshot is a baseline. Every 250 milliseconds the sensor checks new non-loopback IPv4 and IPv6 sockets in SYN or established states. Direction is inferred from listeners and socket state. Brief attempts, blocked packets, UDP, payloads and activity before startup may be missed. Windows events are checked approximately every ten seconds using overlapping 150-second queries, limited to 1,000 matching entries per channel per poll. Truncation or downtime can lose events.

The monitor makes no external requests, sends no probes and takes no containment actions. It retains up to 100 recent alert groups in `.demo/live/snapshot.json`, including peer IPs when available. Repeated signals are grouped by source, rule and peer for one minute. The latest snapshot remains after shutdown and is replaced on a new session. Keep this local file private. Both dashboard roles can read it through the authenticated API. Live observations never enter the simulation database, DQN or training pipeline.

## Multi-dataset evaluation

[Read the field evaluation guide](FIELD_MODEL.md) for the additional model, its performance, and setup instructions. The **Multi-dataset validation** section shows the comparison. Look for **Evaluation only** before assuming scores trigger alerts.

## Live machine learning

The live monitor loads a locally fitted version of the existing logistic regression, decision tree, random forest and SVM voting ensemble. The simulation model and its original feature set stay separate. The live version uses 12 features from the current and preceding 60 seconds of TCP observations. They describe connection volume, distinct destinations and services, concentration and broad port groups. IP addresses group events in memory and never enter the feature vector. The model receives no labels, packet contents, future durations or simulated history.

A model-only signal has priority 65/100. If a TCP rule already fired, its priority is retained and the model score is included in the evidence. Scores are uncalibrated. The monitor publishes status about once per second. If weights, dependency versions or inference fail, the dashboard shows ML unavailable and the independent rules continue. Only load trusted project-built joblib files. The digest in the local report checks accidental mismatch, not authenticity.

See [live model evaluation](LIVE_ML.md) for results on both test captures, including the low recall on capture 53.

## Original baseline validation

[CTU capture 47 flow metadata](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-47/detailed-bidirectional-flow-labels/capture20110816.binetflow) from Sebastian Garcia, [Malware Capture Facility Project](https://stratosphereips.org), CTU Prague. The local file is ignored by Git. The evaluator verifies its SHA-256 against the evaluated copy. Use Python 3.11 with the project dependencies. The download is optional if the file already exists.

```powershell
curl.exe -fsS -o .demo/ctu47.binetflow https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-47/detailed-bidirectional-flow-labels/capture20110816.binetflow
.\.demo\verify-env\Scripts\python.exe -X utf8 scripts\validate_live.py
.\.demo\verify-env\Scripts\python.exe -X utf8 scripts\test_live.py
```

The offline evaluator writes [the aggregate report](../backend/ctu47-results.json). Restart the dashboard server to reload it. The evaluator never transmits flows or updates runtime state.

Of 558,919 records, 128,193 TCP flows with numeric destination ports provided chronological window context. Only 4,600 From-Botnet and 2,726 From-Normal labels were scored. Labels were excluded from model inputs and rule decisions. Other flows contributed context without being assumed benign. Metrics count flows before grouping. The ensemble was trained on the project's synthetic generator and evaluated with one connection per row, average bytes per packet, measured duration, endpoints and training-median entropy. No CTU records were used to fit it.

| Detector | True positives | False positives | True negatives | Missed | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| TCP rules | 3963 | 121 | 2605 | 637 | 97.04% | 86.15% | 91.27% |
| Existing ensemble | 0 | 0 | 2726 | 4600 | undefined | 0% | 0% |

This single historical capture is dominated by spam attempts. Botnet-source labels are a proxy for malicious activity. The replay has more complete visibility than socket polling. It evaluates network rules and an offline model baseline only. It does not measure real endpoint detection rates, sign-in rules, Defender accuracy or risk calibration. The simulation model's synthetic accuracy is unsuitable as a live performance claim.
