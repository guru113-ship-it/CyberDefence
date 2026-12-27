"""Second live opinion. Uses only causal socket features, never payloads or identities."""
import hashlib
import io
import json
import math
import sys
from collections import Counter, deque
from pathlib import Path
from functools import lru_cache
from slow_history import SlowHistory, EXTRA
from evidence_window import EvidenceWindow, review_flags, hybrid_review

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "backend/field-validation.json"
ARTIFACT = ROOT / "scripts/field-model.joblib"
DEPS = ROOT / ".demo/ml-deps"
if DEPS.is_dir() and str(DEPS) not in sys.path:
    sys.path.insert(0, str(DEPS))

SHAP = ROOT / ".demo/shap-deps"
if SHAP.is_dir() and str(SHAP) not in sys.path:
    sys.path.insert(0,str(SHAP))

FEATURES = ["source volume", "service volume", "hosts per service", "repeated connection",
            "ports per host", "host volume", "service share", "host diversity", "repeat share",
            "web service", "system port", "dynamic port", "5s burst", "5s repeats",
            "previous connection gap", "previous peer gap", "5min source volume",
            "5min peer volume", "5min service volume", "mail service", "remote access",
            "name service", "file service"] + EXTRA


class History:
    def __init__(self):
        self.slow = SlowHistory()
        self.short = deque()
        self.long = deque()
        self.count = Counter()
        self.last = {}

    def update(self, t, src, dst, p, base):
        pair = (src, dst, p)
        for q, span in ((self.short, 5), (self.long, 300)):
            while q and q[0][0] <= t-span:
                _, keys = q.popleft()
                for k in keys:
                    self.count[k] -= 1
                    if not self.count[k]:
                        del self.count[k]
                        self.last.pop(k, None)
            keys = [(span, src), (span, pair)]
            if span == 300:
                keys.append((span, src, p))
            q.append((t, keys))
            self.count.update(keys)
        gaps = []
        for key in [(300, src), (300, pair)]:
            gaps.append(min(300, max(0, t-self.last.get(key,t-300))))
            self.last[key] = t
        values = [self.count[5,src], self.count[5,pair], *gaps,
                  self.count[300,src], self.count[300,pair], self.count[300,src,p]]
        return (*base, *map(math.log1p,values), int(p in (25,465,587,110,143,993,995)),
                int(p in (22,23,3389,5900)), int(p in (53,853)), int(p in (21,139,445)),
                *self.slow.update(t,src,dst,p,base))


def load_field():
    import joblib
    import sklearn
    info = json.loads(REPORT.read_text(encoding="utf8"))
    content = ARTIFACT.read_bytes()
    if (info["features"] != FEATURES or info["sklearn"] != sklearn.__version__
            or hashlib.sha256(content).hexdigest() != info["sha256"]):
        raise ValueError("Field weights and project manifest mismatch")
    return joblib.load(io.BytesIO(content)), info


def anomaly_scores(bundle, x):
    import numpy as np
    z = bundle["scale"].transform(x)
    err = np.mean((bundle["auto"].predict(z)-z)**2,axis=1)
    return -bundle["forest"].score_samples(x), err


@lru_cache(maxsize=1)
def forest_explainer(tree):
    import shap
    return shap.TreeExplainer(tree)


def explain(tree, x):
    """TreeSHAP on positive class probabilities (forest) or raw margins (boosting)."""
    import numpy as np
    family = type(tree).__module__.split(".")[0]
    if family == "xgboost":
        import xgboost
        vals = tree.get_booster().predict(xgboost.DMatrix(x, nthread=1),pred_contribs=True)
    elif family == "lightgbm":
        vals = tree.booster_.predict(x,pred_contrib=True,num_threads=1)
    elif family == "catboost":
        import catboost
        vals = tree.get_feature_importance(catboost.Pool(x),type="ShapValues",thread_count=1)
    elif family == "sklearn":
        attributions = forest_explainer(tree).shap_values(x)[:,:,1]
        vals = np.column_stack([attributions,np.zeros(len(x))])
    else:
        return []
    return [[f"{FEATURES[k]} {row[k]:+.2f}" for k in np.argsort(-abs(row[:-1]))[:3]] for row in vals]


def sparse_mask(x):
    # The second feature is log(1 + source-to-service connections in 60 seconds).
    return x[:,1] < math.log1p(10.5)


def decide(x, probabilities, info):
    import numpy as np
    return probabilities >= np.where(sparse_mask(x),info["sparse_threshold"],info["threshold"])


class FieldScorer:
    """Never suppress an existing Windows alert. Keep unqualified predictions separate."""
    def __init__(self):
        from collections import deque
        self.bundle, self.info = load_field()
        if self.info["winner"]=="Random forest":
            forest_explainer(self.bundle["tree"])
        self.history = History()
        self.recent = deque(maxlen=500)
        self.memory = EvidenceWindow()
        self.status = dict(mode="alerts" if self.info["eligible"] else "evaluation",
                           name=self.info["winner"], scored=0, flagged=0, anomalies=0, sparse=0, sparse_flags=0)

    def score(self, vectors, stream=None):
        import numpy as np
        import time
        start = time.perf_counter()
        x = np.asarray(vectors,dtype=np.float32)
        tree = self.bundle["tree"]
        prob = tree.predict_proba(x)[:,1]
        iso, err = anomaly_scores(self.bundle,x)
        a,b = self.info["anomaly_bounds"]
        unusual = (iso>a) & (err>b)
        flags = decide(x,prob,self.info)
        self.recent.extend(x)
        s = self.status
        policy = self.info.get("policy")
        if policy and stream is not None:
            low = sparse_mask(x)
            votes = [self.memory.update(t,key,quiet,p >= self.info["sparse_threshold"])
                     for (t,key),quiet,p in zip(stream,low,prob)]
            review = review_flags(x,prob,low,np.array(votes),self.info,policy)
            s["hybrid"] = s.get("hybrid",0)+int(hybrid_review(x,review).sum())
            s["review"] = s.get("review",0) + int(review.sum())
        s["sparse"] += int(sparse_mask(x).sum())
        s["sparse_flags"] += int((flags & sparse_mask(x)).sum())
        s["scored"] += len(x)
        s["flagged"] += int(flags.sum())
        s["anomalies"] += int(unusual.sum())
        s["last_score"] = round(float(prob[-1]),4)
        if flags.any():
            idx = int(np.where(flags,prob,-1).argmax())
            s["explanation"] = explain(tree,x[idx:idx+1])[0]
            s["explained_score"] = round(float(prob[idx]),4)
        if len(self.recent)>=100:
            reference = self.info["baseline"]
            delta = abs(np.mean(self.recent,axis=0)-reference["mean"])/np.maximum(reference["std"],0.1)
            s["drift"] = [FEATURES[k] for k in np.argsort(-delta)[:3] if delta[k]>1]
        s["batch_ms"] = round((time.perf_counter()-start)*1000,2)
        return flags, unusual, prob
