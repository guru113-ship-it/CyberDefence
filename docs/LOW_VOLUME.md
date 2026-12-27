# Low-volume evaluation

Restart the [Windows launcher](LIVE_MONITOR.md) with `--live`. Open Live Monitor and expand Multi-dataset validation. Select CTU 53 or another capture. The monitor scores live sockets and displays separate counts for low-volume, correlated and hybrid review. These are experimental results. Windows alerts, the original live detector, and Red Team simulation still use their existing independent paths.

## CTU 53

The previous model found 2 of 361 positives with 4 false positives. The new CatBoost classifier by itself found 47 with 3 false positives. Correlating earlier evidence with later observations increased that to 352 with 4 false positives, leaving 9 missed. On the 50 low-volume positives alone, the previous model found 2 and the updated classifier found 41. The 97.51% full-capture recall is not the 82% low-volume recall.

## Hybrid review

These are per-flow measurements, before grouping. Counts compare the original field classifier and the new detector on identical rows. The hybrid result combines the recalibrated model, recent evidence, and port and host spread rules. It is separate from the existing production of alerts.

| Replay | Accuracy | Recall | Precision | Missed | Old model FP | Hybrid FP | Hybrid low-volume recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| 47 | 94.53% | 91.48% | 99.79% | 392 | 8 | 9 | 96.31% |
| 53 | 99.62% | 97.51% | 98.88% | 9 | 4 | 4 | 82.00% |
| UNSW-late | 97.58% | 96.55% | 75.38% | 117 | 997 | 1068 | 99.56% |
| CIC-Friday | 96.05% | 100.00% | 94.39% | 4 | 446 | 7607 | 98.12% |
| CIC-Scan | 95.69% | 94.04% | 99.81% | 9471 | 9 | 283 | 93.50% |
| 47-poll | 66.99% | 46.35% | 99.39% | 1514 | 1 | 8 | 91.38% |
| 53-poll | 99.54% | 97.77% | 99.15% | 8 | 1 | 3 | 84.00% |
| 54 | 92.50% | 89.93% | 99.95% | 3271 | 29 | 13 | 96.36% |
| 54-poll | 91.55% | 90.18% | 99.97% | 3168 | 3 | 10 | 96.25% |

False positives did not fall everywhere. CTU 53 stayed at four for hybrid review. CIC Friday DDoS produced many benign flows that matched the spread heuristic. The standalone CatBoost model had only three false positives on that replay. Review is not enabled for independent alerts. No test capture was used for fitting or numerical calibration. Results were inspected during development, including before later changes to correlation and rule design. Treat these as development benchmarks. A new independent deployment evaluation is still necessary.

## Method

* The new 43-feature model adds rolling 15-minute counts, timing variability, quiet gaps, peer reuse, and service mix. Raw addresses are limited to grouping. Low volume means at most ten connections per source and destination port in the trailing minute. An individual source can move between volume levels.
* Training used 57,513 observations, including 250 ms sampled variants of training captures. These are augmented observations and are not all independent. Low-volume rows receive more sampling weight. CTU 45, its sampled replay, the middle UNSW segment and CIC Thursday calibrate thresholds. The UNSW time splits have 900-second gaps, so the late test is smaller than in the earlier report. The frozen previous model is rescored on those rows.
* Four tree models were fitted. Selection weighted low-volume and overall mean calibration F1 equally. Per-regime false positive rates were capped at 0.5% on calibration data. The selected CatBoost model uses 0.58 for sparse rows and 0.99 for others.
* Correlated review retains the low-rate cutoff. A second search maximized mean calibration F2 with a 1% false positive budget per calibration source. It selected 0.40 for higher-volume web and 0.95 for other higher-volume rows. It can also flag subsequent flows after repeated sparse positives on the same source and service in five minutes. At least two thirds of those sparse observations must be positive. Three hits suffice when there are at least three recent peers. Otherwise twelve are needed. Dense flows cannot renew sparse evidence and no earlier decision is revised.
* Hybrid review adds the existing non-web host spread signal and a wider port spread check that excludes the current dynamic port. The comparison does not include Defender, failed sign-ins or the original simulation classifier.
* CTU 54 was added for this round and kept outside training and calibration. All CTU polling estimates count only flows visible at a simulated 250 ms interval. For example CTU 47 polling identified 1,308 of 2,822 visible positive flows out of 4,600 positives overall. CIC time resolution and endpoint visibility differ from a real Windows socket table.

## Reproduction

The [field guide](FIELD_MODEL.md) lists dependencies and commands. Run `fetch_captures.ps1` to include CTU 54. After training, run `scripts/stream_evidence.py` and `scripts/calibrate_evidence.py` in order. They replay all history before selecting labeled rows for scoring. Never reuse stale stream caches after changing weights. The local [.json report](../backend/field-validation.json) contains the fitted thresholds, benchmark results and confusion counts. The original model files remain available under `scripts/field-v1.joblib` and `backend/field-v1.json`.
