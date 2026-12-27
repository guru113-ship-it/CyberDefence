# Live TCP ensemble evaluation

[Start the Windows monitor](LIVE_MONITOR.md) and open **Live Monitor → External validation**. The dashboard shows the live model status and the number of new connections scored and flagged. Existing sockets form a baseline. Start a new session after rebuilding the weights. Simulations still use their own original model.

## What improved

Full chronological TCP replay on separate test captures from Sebastian Garcia's [Malware Capture Facility Project](https://stratosphereips.org), CTU Prague. Each labeled flow counts once before dashboard grouping. The original simulation ensemble on capture 47 missed all 4,600 positive rows. The live model caught 4,198 with 16 false alarms. Results varied sharply by capture.

| CTU | Detector | Accuracy | Positive recall | False positives | Missed |
|---|---|---:|---:|---:|---:|
| 47 | TCP rules | 89.65% | 86.15% | 121 | 637 |
| 47 | Live model | 94.29% | 91.26% | 16 | 402 |
| 47 | Rules or model | 94.09% | 93.57% | 137 | 296 |
| 53 | TCP rules | 82.81% | 0% | 223 | 361 |
| 53 | Live model | 89.23% | 0.28% | 6 | 360 |
| 53 | Rules or model | 82.67% | 0.28% | 229 | 360 |

**The second capture exposes a serious blind spot.** Of the 361 botnet-labeled flows, 354 targeted TCP port 80. A high proportion of normal traffic makes accuracy look good even when almost every positive is missed. No claim of general malware coverage follows from these tests. The combined mode preserves existing rules and can add false alarms. No alert authorizes automatic containment.

## What polling changes

In an approximate sensitivity analysis a flow must overlap the next polling tick to be visible. The replay rebuilds history only from visible flows. The combined detector caught 1,288 of 4,600 positive flows at one second and 2,023 at 250 ms on capture 47. It caught one of 361 at both intervals on capture 53. The monitor now aims for 250 ms between samples. Actual scheduling, TCP state visibility, endpoint direction, grouping and an already active baseline can differ. These estimates do not represent a Windows endpoint trial.

## Reproduce

The [source manifest](../scripts/ctu-sources.json) identifies all eight CTU flow files and their local checksums. No external executable models or packet payloads are needed. Raw files are kept under the ignored `.demo` folder. Run from the inner project directory. Fetching is optional if the files are already present. Training replaces the local live weights and [report](../backend/live-validation.json).

```powershell
.\scripts\fetch_captures.ps1
.\.demo\verify-env\Scripts\python.exe -X utf8 scripts\train_live.py
.\.demo\verify-env\Scripts\python.exe -X utf8 scripts\test_live_ml.py
```

The model learns from captures 46, 48, 50, 51 and 52. Sampling with seed 42 caps each class at 2,000 examples per capture. Of 9,380 fitting rows, 2,978 were botnet-labeled. The original ensemble architecture uses a standardized input and a weighted soft vote with double weight for the random forest. The score cutoff of 0.79 is the lowest hundredth from 0.75 through 0.99 with at most 0.5% false positives on capture 45. Captures 47 and 53 were excluded from fitting and threshold choice. Capture 47 was previously used as a baseline. The sampling interval was adjusted after reviewing replay results.

Only TCP rows labeled From-Botnet or From-Normal count toward classification metrics. Other TCP flows provide unlabeled window context. The source labels describe machines in a historical dataset and do not prove intent for individual flows. Hosts and behavior can recur across recordings from the same lab. Independent modern endpoint data would be needed to establish current real-world performance.
