"""Benchmark the multi-source detector without changing the simulation model."""
import hashlib
import io
import json
import time
from pathlib import Path
from field_model import REPORT, ARTIFACT, FEATURES, anomaly_scores, explain, sparse_mask, decide
from field_data import CACHE, TRAIN, CAL, TEST, prepare
from train_live import score
import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits
from lightgbm import LGBMClassifier
from xgboost import XGBClassifier
from catboost import CatBoostClassifier


def dataset(name):
    with np.load(CACHE/(name+".npz"),allow_pickle=False) as d:
        return d["x"], (d["groups"]!="Normal").astype(int), d["groups"], d["rules"]


def training():
    rng = np.random.default_rng(42)
    parts, counts = [], {}
    for name in TRAIN + [k+"-poll" for k in TRAIN if k.isdigit()]:
        x,y,groups,_ = dataset(name)
        # Bound each capture and give rare labeled families space.
        picked = []
        for group in np.unique(groups):
            idx = np.flatnonzero(groups==group)
            limit = 1400 if group not in ("Normal","Botnet") else 6500
            if name.endswith("-poll"):
                limit = 2800
            # Preserve low-frequency events when downsampling high-volume families.
            sparse = sparse_mask(x[idx])
            weights = np.where(sparse,3.,1.)
            picked.extend(rng.choice(idx,min(len(idx),limit),replace=False,p=weights/weights.sum()))
        parts.append((x[picked],y[picked]))
        counts[name] = {"rows":len(picked),"positive":int(y[picked].sum())}
    return (*[np.concatenate(v) for v in zip(*parts)],counts)


def cutoff(pairs):
    # Maximize mean F1 while bounding false positives separately for each source.
    best = (-1,1.01)
    for t in np.arange(5,101)/100:
        scores = []
        for y,p in pairs:
            if (y==0).any() and (p[y==0]>=t).mean() > .005:
                break
            if y.any():
                scores.append(score(y,p>=t)["f1"] or 0)
        else:
            if not scores:
                continue
            best = max(best,(float(np.mean(scores)),float(t)))
    return best


def profile(x):
    return {"mean":x.mean(axis=0).tolist(),"std":x.std(axis=0).tolist()}


def train():
    if len(set(TRAIN+CAL+TEST))!=len(TRAIN+CAL+TEST):
        raise ValueError("Sources overlap")
    x,y,counts = training()
    print("Fitting",len(x),counts,flush=True)
    report = dict(features=FEATURES, sklearn=sklearn.__version__, training=counts, calibration={},
                  benchmark={}, tests={}, baseline=profile(x[y==0]))
    models = {
        "XGBoost": XGBClassifier(n_estimators=180,max_depth=6,n_jobs=2,random_state=42),
        "LightGBM": LGBMClassifier(n_estimators=120,verbosity=-1,n_jobs=2,random_state=42),
        "CatBoost": CatBoostClassifier(iterations=220,depth=7,thread_count=2,random_seed=42,
                                       allow_writing_files=False,verbose=False),
        "Random forest":RandomForestClassifier(n_estimators=120,min_samples_leaf=4,max_depth=16,n_jobs=1,random_state=42),
    }
    for tree in models.values():
        tree.fit(x,y)
    cal_names = CAL+["45-poll"]
    cal = [dataset(k) for k in cal_names]
    for name,tree in models.items():
        pairs = [(cy,tree.predict_proba(cx)[:,1]) for cx,cy,_,_ in cal]
        masks = [sparse_mask(cx) for cx,_,_,_ in cal]
        low,lo = cutoff([(y0[m],p[m]) for (y0,p),m in zip(pairs,masks)])
        high,hi = cutoff([(y0[~m],p[~m]) for (y0,p),m in zip(pairs,masks)])
        limits = dict(threshold=hi,sparse_threshold=lo)
        results = {key:score(cy,decide(d[0],p,limits)) for key,d,(cy,p) in zip(cal_names,cal,pairs)}
        avg = float(np.mean([v["f1"] or 0 for v in results.values()]))
        report["benchmark"][name] = dict(mean_f1=avg,low_f1=low,high_f1=high,
            selection=.5*avg+.5*low, sources=results, **limits)
        print(name,avg,lo,hi,flush=True)
    # TreeSHAP support is required for live explanations.
    winner = max(["XGBoost","LightGBM","CatBoost","Random forest"],key=lambda n:report["benchmark"][n]["selection"])
    tree = models[winner]
    threshold = report["benchmark"][winner]["threshold"]
    report.update(winner=winner,threshold=threshold,sparse_threshold=report["benchmark"][winner]["sparse_threshold"])
    normal = x[y==0]
    scale = StandardScaler().fit(normal)
    z = scale.transform(normal)
    bundle = dict(tree=tree,scale=scale,
        forest=IsolationForest(n_estimators=80,random_state=42).fit(normal),
        auto=MLPRegressor(hidden_layer_sizes=(16,5,16),early_stopping=True,max_iter=600,
                          random_state=42).fit(z,z))
    tails = [anomaly_scores(bundle,cx[cy==0]) for cx,cy,_,_ in cal]
    bounds = [float(max(np.quantile(v,.995) for v in col)) for col in zip(*tails)]
    report["anomaly_bounds"] = bounds
    print("Selected",winner,threshold,flush=True)
    reference = cal[0][0][:1]
    explain(tree,reference)
    timings = []
    for _ in range(30):
        start = time.perf_counter()
        tree.predict_proba(reference)
        anomaly_scores(bundle,reference)
        timings.append((time.perf_counter()-start)*1000)
    report["p95_ms"] = round(float(np.percentile(timings,95)),3)
    prior = json.loads((REPORT.parent / "field-v1.json").read_text(encoding="utf8"))
    old_weights = Path(__file__).resolve().parents[1]/"scripts/field-v1.joblib"
    if hashlib.sha256(old_weights.read_bytes()).hexdigest()!=prior["sha256"]:
        raise ValueError("Previous weights mismatch")
    old_tree = joblib.load(old_weights)["tree"]
    for name in TEST+["47-poll","53-poll","54","54-poll"]:
        tx,ty,groups,rules = dataset(name)
        pred = decide(tx,tree.predict_proba(tx)[:,1],report)
        iso,err = anomaly_scores(bundle,tx)
        anomaly = (iso>bounds[0]) & (err>bounds[1])
        detail = {}
        for label in np.unique(groups):
            if label!="Normal":
                mask = groups==label
                detail[str(label)] = dict(total=int(mask.sum()),detected=int(pred[mask].sum()))
        # Use the same replay rows for both models, even where split boundaries changed.
        old = old_tree.predict_proba(tx[:,:len(prior["features"])])[:,1] >= prior["threshold"]
        sparse = sparse_mask(tx)
        review = pred | (tx[:,4] >= np.log(32.99))
        result = dict(model=score(ty,pred),combined=score(ty,pred|rules), anomaly=score(ty,anomaly),
                      previous=score(ty,old),review=score(ty,review),
                      sparse=score(ty[sparse],pred[sparse]) if sparse.any() else None,
                      prior_sparse=score(ty[sparse],old[sparse]) if sparse.any() else None,
                      families=detail, rules=score(ty,rules))
        report["tests"][name] = result
        print(name,result["model"],flush=True)
    # Predefined safety gate. No changes to the original alert policy if any source fails.
    report["eligible"] = all(all(m["accuracy"]>.9 and (m["recall"] or 0)>.9 and
        (m["precision"] or 0)>.9 and m["false_positive_rate"]<=.01
        for m in (r["model"],r["combined"])) for r in report["tests"].values()) and report["p95_ms"]<2000
    buf = io.BytesIO()
    joblib.dump(bundle,buf,compress=3)
    report["sha256"] = hashlib.sha256(buf.getvalue()).hexdigest()
    for target,data in ((ARTIFACT,buf.getvalue()),(REPORT,(json.dumps(report,indent=2)+"\n").encode())):
        tmp = target.with_suffix(".tmp")
        tmp.write_bytes(data)
        tmp.replace(target)


if __name__=="__main__":
    import sys
    if "--cached" not in sys.argv:
        prepare()
    with threadpool_limits(limits=2):
        train()
