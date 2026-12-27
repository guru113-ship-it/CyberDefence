"""Calibrate causal alert candidates exclusively on development captures."""
import json
import numpy as np
from field_model import REPORT,load_field,sparse_mask
from field_data import CACHE,CAL
from evidence_window import EvidenceWindow,review_flags,hybrid_review,wide_spread
from train_live import score


def view(k,tree,info):
    with np.load(CACHE/(k+".npz")) as f:
        x,y = f["x"], (f["groups"]!="Normal").astype(int)
    frame = np.load(CACHE/(k+".stream.npy"))
    visible = frame[:,2]>0
    p = frame[visible,4]
    if not np.allclose(p,tree.predict_proba(x)[:,1],atol=1e-7):
        raise ValueError("Replay inputs changed")
    low = sparse_mask(x)
    memory=EvidenceWindow()
    votes=np.array([memory.update(t,src,count<np.log(11.5),prob>=info["sparse_threshold"])
                    for t,src,_,count,prob in frame])[visible]
    return y,low,p,votes,x


def predict(data,info,choice):
    y,low,p,votes,x=data
    return review_flags(x,p,low,votes,info,choice)


def run():
    bundle,info = load_field()
    tree = bundle["tree"]
    cal = {k:view(k,tree,info) for k in CAL+["45-poll"]}
    # Use two service regimes, because the same threshold for every destination
    # can over-alert on ordinary web browsing and miss unusual service bursts.
    # Cache counts per regime so model selection never needs test rows.
    choices = [.2,.4,.6,.75,.85,.90,.95,.975,.99,1.]
    best = None
    for single in [5,8,12,1000000]:
        for multi in [3,5,8,12]:
            if multi>single:
                continue
            stats = {}
            for k,data in cal.items():
                y,low,p,votes,x = data
                stats[k]={}
                for threshold in choices:
                    pred = predict(data,info,dict(web=threshold,other=threshold,single=single,multiple=multi))
                    stats[k][threshold]=[tuple(np.bincount(y[mask & pred],minlength=2))
                                         for mask in (x[:,9]>0,x[:,9]==0)]
            for web in choices:
                for other in choices:
                    values=[]
                    for k,data in cal.items():
                        pos=data[0].sum()
                        fp,tp = np.add(stats[k][web][0],stats[k][other][1])
                        if fp/(len(data[0])-pos)>.01:
                            break
                        values.append(5*tp/(4*pos+tp+fp))
                    else:
                        objective=float(np.mean(values))
                        if best is None or objective>best[0]:
                            best=objective,dict(web=web,other=other,single=single,multiple=multi)
    if best is None:
        raise RuntimeError("No review settings passed the calibration budget")
    avg,choice=best
    print("Calibration",avg,choice,flush=True)
    info["policy"]=choice
    info["policy_calibration"]={k:score(d[0],predict(d,info,choice)) for k,d in cal.items()}
    for k,r in info["tests"].items():
        d=view(k,tree,info)
        y,low=d[:2]
        pred=predict(d,info,choice)
        r["correlated"]=score(y,pred)
        r["correlated_spread"]=score(y,pred|wide_spread(d[4]))
        hybrid = hybrid_review(d[4],pred)
        r["hybrid"]=score(y,hybrid)
        r["hybrid_sparse"]=score(y[low],hybrid[low]) if low.any() else None
        r["correlated_sparse"]=score(y[low],pred[low]) if low.any() else None
        print(k,r["correlated"]["tp"],r["correlated"]["fp"],r["correlated"]["recall"],flush=True)
    info["hybrid_pass"] = all(row["hybrid"]["accuracy"]>.90 and (row["hybrid"]["recall"] or 0)>.90
                               for row in info["tests"].values())
    tmp=REPORT.with_suffix(".tmp")
    tmp.write_text(json.dumps(info,indent=2)+"\n",encoding="utf8")
    tmp.replace(REPORT)


if __name__=="__main__":
    run()
