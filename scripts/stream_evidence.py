"""Causal, unlabeled context for the independently calibrated review score."""
import csv
import json
import sys
import numpy as np
from field_model import ROOT,History,load_field
from field_data import CACHE,check,rows_csv,EXTERNAL
from live_rules import FlowWindow


def context(name,rows,tree):
    # Include *every* flow in scoring and context, including unlabelled traffic.
    # Ephemeral source/service indices are for joining recent events, never model inputs.
    mapping = {}
    ordered = sorted(rows,key=lambda r:r[:5])
    w,hist = FlowWindow(),History()
    frame = np.empty((len(ordered),5))
    batch = []
    for i,(t,src,_,dst,port,group) in enumerate(ordered):
        w.add(t,src,dst,port)
        vector = hist.update(t,src,dst,port,w.features(src,dst,port))
        key = mapping.setdefault((src,port),len(mapping))
        frame[i,:4] = t,key,bool(group),vector[1]
        batch.append(vector)
        if len(batch)==8192 or i==len(ordered)-1:
            frame[i+1-len(batch):i+1,4] = tree.predict_proba(np.asarray(batch,dtype=np.float32))[:,1]
            batch = []
    np.save(CACHE/(name+".stream.npy"),frame)
    print(name,len(frame),flush=True)


def prepare(mode):
    tree = load_field()[0]["tree"]
    sources = json.loads((ROOT/"scripts/ctu-sources.json").read_text())
    if mode=="ctu":
        for name in ("45","53","47","54"):
            path = check(f"ctu{name}.binetflow",sources[name]["sha256"])
            for dt in [0,.25]:
                with path.open(encoding="ascii",newline="") as f:
                    context(name+("-poll" if dt else ""),rows_csv(csv.reader(f),"ctu",dt),tree)
    if mode=="unsw":
        with check("nb15.csv",EXTERNAL["nb15.csv"][1]).open(encoding="latin1",newline="") as f:
            rows=sorted(rows_csv(csv.reader(f),"unsw"),key=lambda r:r[0])
        a,b = [rows[int(len(rows)*q)][0] for q in (.6,.8)]
        for name,start,end in [("middle",a+900,b),("late",b+900,float("inf"))]:
            context("UNSW-"+name,(r for r in rows if start<=r[0]<end),tree)
    if mode=="cic":
        # CIC and UNSW have no unlabeled context. Reconstruct only group IDs and timestamps.
        import io,zipfile
        with zipfile.ZipFile(check("cic-flows.zip",EXTERNAL["cic-flows.zip"][1])) as z:
            for name,member in [("Thursday","Thursday-WorkingHours-Morning-WebAttacks"),
                                 ("Friday","Friday-WorkingHours-Afternoon-DDos"),
                                 ("Scan","Friday-WorkingHours-Afternoon-PortScan")]:
                with z.open(f"TrafficLabelling /{member}.pcap_ISCX.csv") as f:
                    rows=sorted(rows_csv(csv.reader(io.TextIOWrapper(f,encoding="latin1")),"cic"),key=lambda r:r[:5])
                k = "CIC-"+name
                mapping={}
                with np.load(CACHE/(k+".npz")) as data:
                    x = data["x"]
                    assert len(rows)==len(x) and all(r[-1] for r in rows)
                    frame=np.asarray([(t,mapping.setdefault((s,p),len(mapping)),1) for t,s,_,d,p,g in rows])
                    frame=np.column_stack([frame,x[:,1],tree.predict_proba(x)[:,1]])
                    np.save(CACHE/(k+".stream.npy"),frame)
                print(k,len(frame),flush=True)


if __name__=="__main__":
    for mode in sys.argv[1:] or ["ctu","unsw","cic"]:
        prepare(mode)
