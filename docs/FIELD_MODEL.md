# Multi-dataset monitor

## Run

From the inner repository with the [existing demo dependencies](FINAL_DEMO.md), stop any old launcher with Ctrl+C in its terminal and run the following.

```powershell
.\.demo\verify-env\Scripts\python.exe -X utf8 scripts\run_demo.py --live
```

Open [the dashboard](http://127.0.0.1:4000) and choose **Live Monitor → Multi-dataset validation**. The new model runs in **evaluation only** mode. The live alert list still uses the original ensemble, TCP rules and available Windows event channels. Red Team continues to use the separate simulation engine. No traffic is sent to dataset addresses and the monitor never blocks traffic.

## Current version

See [low-volume validation](LOW_VOLUME.md) for the latest scores and training instructions. The sections below describe the first version. The previous weights and metrics remain available for matched comparisons.

## Original results and limits

The 22,910 training examples came from CTU captures 46, 48, 50, 51 and 52, the early portion of UNSW-NB15 file 3 and CIC-IDS2017 Wednesday. The original 23 socket features measure counts and timing over 5, 60 and 300 seconds plus service groups. Raw IPs, exact timestamps, process IDs, labels and completed flow durations are excluded from the feature vector. Flow keys and durations are used for duplicate removal. Only labeled rows are scored. Unlabeled CTU traffic contributes window history. Class and family caps limit repetitive records, with seed 42.

Threshold selection used CTU 45, the middle UNSW period and CIC Thursday morning. Each threshold had to keep false positives at or below 1% of normal calibration rows in each source. Random forest scored highest on mean calibration F1 at 0.6794 and used threshold 0.84. CatBoost, XGBoost, LightGBM and the four-classifier vote were also benchmarked. Live explanations require tree support. Input and output scores are uncalibrated. SHAP explains the largest signed contributions to the latest batch's highest flagged score. It does not determine intent.

| Full TCP replay | Model accuracy | Model recall | Model or rules accuracy | Model or rules recall |
|---|---:|---:|---:|---:|
| CTU 47 | 74.65% | 59.80% | 92.63% | 91.07% |
| CTU 53 | 89.32% | 0.55% | 82.76% | 0.55% |
| UNSW late | 96.28% | 74.11% | 83.69% | 74.76% |
| CIC Friday DDoS | 99.75% | 99.97% | 83.05% | 99.97% |
| CIC Friday scan | 29.75% | 0.004% | 98.49% | 99.68% |

The additional model cannot independently raise an alert unless accuracy, recall and precision exceed 90% and the false positive rate is at most 1% for every model and model-or-rules test, including sampled CTU tests, with offline p95 inference below 2 seconds. These conditions failed. The model-or-rules rows include the new model and TCP rules, excluding the old ensemble. The latter continues to operate separately. Recorded offline latency measures single-row prediction including anomaly inference, excluding monitoring, UI and explanations.

The UNSW split uses time boundaries at the 60th and 80th percentiles with 300-second exclusion gaps and clean windows. The CIC data use coarse daytime timestamps. Ties use deterministic socket ordering, which can change apparent bursts. Shared hosts, lab environments and timing make these retrospective flow tests imperfect proxies for deployment. Observations can be missed between polls. The sampled CTU tests use only visible flows, so omitted positives do not appear in their recall denominator. On CTU 47, the forest caught 336 of 2,822 estimated visible positive flows out of 4,600 total. Performance on another Windows endpoint remains unverified.

The [original two-source run](../backend/field-cross-source.json) excluded CIC completely and detected only one CIC DDoS flow. The [three-source boosted comparison](../backend/field-boosted.json) and [selected forest](../backend/field-validation.json) use earlier CIC days during training and calibration. Test rows were excluded from fitting and threshold selection. Several test sets were reviewed during development, so new independent deployments are needed before any production claims.

## Operational evidence

An Isolation Forest and bottleneck neural autoencoder learn from normal training rows only. A joint anomaly requires both scores above their respective maximum 99.5th percentile across normal calibration subsets. These findings are for review. After 100 observations, the dashboard compares the latest 500 feature means with normal training data and lists up to three features shifted over one standard deviation with a 0.1 scale floor. This simple drift indicator is not a labeled accuracy estimate.

System context includes observed connection lifetime, machine-wide byte rates, UDP socket count, processes with remote sockets, busiest process count, CPU and RAM pressure. Pressure requires at least 30 consecutive samples at or above 95% CPU or RAM usage. DNS event 3008 counts cover up to 1,000 entries over 150 seconds if the channel is readable and enabled. No names or queries are retained. These counters do not enter model training. This PC reported the DNS channel disabled and Security log unavailable. No permissions were changed.

## Reproduction

Use Python 3.11 and the base project dependencies. The current workspace already has the optional wheel folders and trusted weights. For a clean environment, run these commands in PowerShell. Never load third-party joblib files. The local manifest catches accidental mismatches, not malicious changes to both files.

```powershell
$py = ".\.demo\verify-env\Scripts\python.exe"
& $py -m pip install --target .demo/ml-deps --no-deps --only-binary=:all: -r requirements-field.txt
& $py -m pip install --target .demo/shap-deps --no-deps --only-binary=:all: -r requirements-explain.txt
.\scripts\fetch_captures.ps1
& $py scripts\fetch_field.py
& $py -X utf8 scripts\train_field.py
& $py -X utf8 scripts\stream_evidence.py
& $py -X utf8 scripts\calibrate_evidence.py
& $py -X utf8 scripts\test_field.py
```

Training verifies downloaded flow files, creates local feature caches and replaces only the candidate weights and field report. The optional `--cached` flag is for verified, unchanged inputs only. Restart the launcher after training. The original live ensemble and simulation weights remain independent.

Sources include Sebastian Garcia's [CTU Malware Capture Facility](https://stratosphereips.org), [UNSW-NB15 file 3 mirror](https://github.com/jamshaid120/UNSW_NB15-Complete-dataset) and the [CIC-IDS2017 labeled flows mirror](https://huggingface.co/datasets/Mireu-Lab/CIC-IDS). File hashes are recorded in `scripts/ctu-sources.json` and `scripts/field_data.py`. The inspected ToN-IoT export lacked timestamps and was excluded.
