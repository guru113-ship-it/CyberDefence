"""Offline fitting and capture-level evaluation. No dashboard writes except the final report."""
import csv
import hashlib
import io
import json

import joblib
import numpy as np
import sklearn

from live_rules import FlowWindow
from live_model import POLL_SECONDS, REPORT, ROOT, SCHEMA, WEIGHTS
from validate_live import metrics, MLDetector

TRAIN = (46, 48, 50, 51, 52)
CALIBRATE = (45,)
TEST = (47, 53)
MANIFEST = ROOT / "scripts/ctu-sources.json"


def read_capture(path, interval=None):
    # Relative seconds suffice for each single-date capture. Reset history between captures.
    rows = []
    with path.open(encoding="ascii", newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        if header[0] != "StartTime" or header[-1] != "Label":
            raise ValueError(f"Invalid flow table {path}")
        for row in reader:
            if len(row) != 15 or row[2] != "tcp" or not row[7].isdigit():
                continue
            h, m, s = row[0].split()[1].split(":")
            t = int(h)*3600 + int(m)*60 + float(s)
            if interval:
                # Sensitivity check, ideal fixed-interval polls. Not a Windows trace.
                tick = (int(t/interval)+1)*interval
                if t + float(row[1]) < tick:
                    continue
                t = tick
            label = 1 if row[-1].startswith("flow=From-Botnet-") else (
                0 if row[-1].startswith("flow=From-Normal-") else -1)
            rows.append((t, row[3], row[6], int(row[7]), label))
    rows.sort(key=lambda row: row[0])
    window = FlowWindow()
    features, labels, rules = [], [], []
    for now, src, dst, port, label in rows:
        signal = window.add(now, src, dst, port)
        if label >= 0:
            features.append(window.features(src, dst, port))
            labels.append(label)
            rules.append(bool(signal))
    return np.asarray(features), np.asarray(labels), np.asarray(rules)


def score(y, preds):
    result = metrics(y, preds)
    result["accuracy"] = round((result["tn"] + result["tp"])/len(y), 5)
    return result


def choose_threshold(y, probs):
    # Prefer precision for additional alerts. Never choose using test outcomes.
    if not (y == 0).any():
        raise ValueError("No calibration negatives")
    return next((float(n/100) for n in range(75, 100)
                 if (probs[y == 0] >= n/100).mean() <= 0.005), 1.01)


def evaluate(model, threshold, dataset):
    x, y, rules = dataset
    predicted = model.predict_proba(x)[:,1] >= threshold
    return dict(botnet=int(y.sum()), normal=int(len(y)-y.sum()), rules=score(y,rules),
                model=score(y,predicted), combined=score(y,rules | predicted))


def train():
    if len(set(TRAIN+CALIBRATE+TEST)) != len(TRAIN+CALIBRATE+TEST):
        raise ValueError("Overlapping captures")
    sources = json.loads(MANIFEST.read_text())
    report = dict(schema=SCHEMA, poll_seconds=POLL_SECONDS, sklearn=sklearn.__version__, training={}, tests={}, calibration={})
    datasets = {}
    for capture in TRAIN+CALIBRATE+TEST:
        path = ROOT / f".demo/ctu{capture}.binetflow"
        with path.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        if digest != sources[str(capture)]["sha256"]:
            raise ValueError(f"Capture {capture} missing or changed")
        x, y, rules = read_capture(path)
        datasets[capture] = x,y,rules
        print("Capture", capture, "botnet", y.sum(), "normal", len(y)-y.sum(), flush=True)
        if capture in TRAIN:
            report["training"][capture] = dict(botnet=int(y.sum()), normal=int(len(y)-y.sum()))
    # Cap each class per capture for bounded SVM fitting and less dominance by one event.
    rng = np.random.default_rng(42)
    parts = []
    for capture in TRAIN:
        x,y,_ = datasets[capture]
        for label in (0,1):
            indices = np.flatnonzero(y == label)
            indices = rng.choice(indices, min(len(indices), 2000), replace=False)
            parts.extend(zip(x[indices], y[indices]))
    x, y = map(np.asarray, zip(*parts))
    report.update(fitted=len(y), positives=int(y.sum()))
    model = MLDetector().fit_live(x, y)
    cx, cy, _ = datasets[CALIBRATE[0]]
    threshold = choose_threshold(cy, model.predict_proba(cx)[:,1])
    report["threshold"] = threshold
    report["calibration"][CALIBRATE[0]] = evaluate(model, threshold, datasets[CALIBRATE[0]])
    for capture in TEST:
        result = evaluate(model, threshold, datasets[capture])
        result["poll_estimate"] = evaluate(model, threshold, read_capture(
            ROOT / f".demo/ctu{capture}.binetflow", interval=1))
        result["live_poll_estimate"] = evaluate(model, threshold, read_capture(
            ROOT / f".demo/ctu{capture}.binetflow", interval=POLL_SECONDS))
        report["tests"][capture] = result
        print(capture, result["model"], result["combined"])
    buffer = io.BytesIO()
    joblib.dump(model, buffer, compress=3)
    report["weights_sha256"] = hashlib.sha256(buffer.getvalue()).hexdigest()
    temp = WEIGHTS.with_suffix(".tmp")
    temp.write_bytes(buffer.getvalue())
    temp.replace(WEIGHTS)
    temp = REPORT.with_suffix(".tmp")
    temp.write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")
    temp.replace(REPORT)
    print("Training examples", len(y), "threshold", threshold)


if __name__ == "__main__":
    train()
