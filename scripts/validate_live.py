"""Offline evaluation on CTU flow summaries. Never ingest the capture into the dashboard."""
import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from live_rules import FlowWindow

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))
from modules.ml_detector import MLDetector

URL = "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-47/detailed-bidirectional-flow-labels/capture20110816.binetflow"
SHA = "801800eeda9a5a44868b1e3e492f93dc6d52b5d14566c1d8431c9e85d0d2adaa"


def metrics(labels, predictions):
    tn, fp, fn, tp = np.bincount(np.array(labels)*2 + np.array(predictions, dtype=int), minlength=4).tolist()
    def ratio(a, b):
        return round(a / b, 5) if b else None
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, precision=ratio(tp, tp+fp), recall=ratio(tp, tp+fn),
                f1=ratio(2*tp, 2*tp+fp+fn), false_positive_rate=ratio(fp, fp+tn))


def evaluate(path):
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    if digest != SHA:
        raise ValueError("Expected the original unmodified CTU capture 47 flow table.")
    flows = []
    total = 0
    with path.open(newline="", encoding="ascii") as handle:
        for row in csv.DictReader(handle):
            total += 1
            if row["Proto"] != "tcp" or not row["Dport"].isdigit():
                continue
            stamp = datetime.strptime(row["StartTime"], "%Y/%m/%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
            flows.append((stamp.timestamp(), row))
    detector = MLDetector()
    detector.train()
    window = FlowWindow()
    labels, rules, vectors = [], [], []
    for now, row in sorted(flows, key=lambda item: item[0]):
        src, dst, port = row["SrcAddr"], row["DstAddr"], int(row["Dport"])
        signal = window.add(now, src, dst, port)
        label = row["Label"]
        if not label.startswith(("flow=From-Botnet-", "flow=From-Normal-")):
            continue
        labels.append(int(label.startswith("flow=From-Botnet-")))
        rules.append(bool(signal))
        sample = dict(src_ip=src, dst_ip=dst, dst_port=port, src_port=int(row["Sport"]),
                      protocol="TCP", duration=float(row["Dur"]), connection_count=1,
                      packet_size=round(int(row["TotBytes"])/int(row["TotPkts"])),
                      payload_entropy=detector.medians["payload_entropy"])
        features = detector.build_feature_payload(sample)
        vectors.append(detector._vector_from_feature_payload(features))
    if len(set(labels)) != 2:
        raise ValueError("Both labeled classes required")
    # Batch the same binary ensemble. No scan override applies with one connection per row.
    scaled = detector.scaler.transform(np.array(vectors, dtype=np.float32))
    predictions = detector.ensemble.predict(scaled)
    return dict(dataset="CTU capture 47", url=URL, sha256=digest, rows=total, tcp=len(flows),
                evaluated=len(labels), botnet=sum(labels), normal=len(labels)-sum(labels),
                rules=metrics(labels, rules), ensemble=metrics(labels, predictions))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, nargs="?", default=ROOT / ".demo/ctu47.binetflow")
    result = evaluate(parser.parse_args().file)
    report = json.dumps(result, indent=2) + "\n"
    (ROOT / "backend/ctu47-results.json").write_text(report, encoding="utf8")
    print(report)
