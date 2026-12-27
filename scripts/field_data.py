"""Read local flow tables. Keep the original event start and use no future fields."""
import csv
import hashlib
import io
import json
import zipfile
from pathlib import Path

import numpy as np

from field_model import ROOT, History
from live_rules import FlowWindow

EXTERNAL = {
    "nb15.csv": ("https://media.githubusercontent.com/media/jamshaid120/UNSW_NB15-Complete-dataset/main/UNSW-NB15_3.csv",
                 "ae990a96c3dfcd425ce2801aadb1727a34d5e0ae6d8215dbcdae60dedfaef640"),
    "cic-flows.zip": ("https://huggingface.co/datasets/Mireu-Lab/CIC-IDS/resolve/main/ZIP/GeneratedLabelledFlows.zip",
                      "7bdbef286f8893f31c6db12105fa097fa5c2dcc6733179037a08129d150ea27a")}
CACHE = ROOT / ".demo/field-v2"
TRAIN = ["46","48","50","51","52","UNSW-early","CIC-Wednesday"]
CAL = ["45","UNSW-middle","CIC-Thursday"]
TEST = ["47","53","UNSW-late","CIC-Friday","CIC-Scan"]


def check(name, sha):
    path = ROOT / ".demo" / name
    with path.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != sha:
            raise ValueError(f"Hash mismatch for {name}")
    return path


def rows_csv(reader, kind, interval=0):
    seen = set()
    for r in reader:
        if kind == "ctu":
            if len(r)!=15 or r[2]!="tcp" or not r[7].isdigit():
                continue
            h,m,s = r[0].split()[1].split(":")
            t = int(h)*3600+int(m)*60+float(s)
            src, sport, dst, port, label, dur = r[3],r[4],r[6],int(r[7]),r[-1],float(r[1])
            group = "Botnet" if label.startswith("flow=From-Botnet-") else (
                "Normal" if label.startswith("flow=From-Normal-") else "")
        elif kind=="unsw":
            if len(r)!=49 or r[4]!="tcp" or not r[3].isdigit():
                continue
            t, src, sport, dst, port, dur = int(r[28]),r[0],r[1],r[2],int(r[3]),float(r[6])
            group = (r[47].strip().title().replace("Backdoors","Backdoor") or "Other") if r[48]=="1" else "Normal"
        else:
            if len(r)<9 or r[5]!="6" or not r[4].isdigit():
                continue
            h,m,*sec = r[6].split()[1].split(":")
            # The CIC files use a 12-hour daytime clock with no AM/PM.
            hour = int(h)
            t = (hour+12 if 1<=hour<=6 else hour)*3600 + int(m)*60 + (int(sec[0]) if sec else 0)
            src,sport,dst,port,dur = r[1],r[2],r[3],int(r[4]),int(r[7])/1e6
            group = "Normal" if r[-1].strip()=="BENIGN" else r[-1].strip()
        if not 0 < port <= 65535:
            continue
        # Exclude duplicate records. Never use labels in deduplication or as features.
        key = (t,src,sport,dst,port,dur)
        if key in seen:
            continue
        seen.add(key)
        if interval:
            tick = (int(t/interval)+1)*interval
            if t+dur < tick:
                continue
            t = tick
        yield t,src,sport,dst,port,group


def replay(rows):
    history, window = History(), FlowWindow()
    x, groups, rules = [], [], []
    # Stable, deterministic tie handling without consulting labels.
    for t,src,_,dst,port,group in sorted(rows,key=lambda row:row[:5]):
        signal = window.add(t,src,dst,port)
        vector = history.update(t,src,dst,port,window.features(src,dst,port))
        if group:
            x.append(vector)
            groups.append(group)
            rules.append(bool(signal))
    return np.asarray(x,dtype=np.float32),np.asarray(groups),np.asarray(rules)


def save(name, rows):
    x,groups,rules = replay(rows)
    print(name,len(x),int((groups!="Normal").sum()),flush=True)
    np.savez(CACHE/(name+".npz"), x=x, groups=groups, rules=rules)


def prepare():
    CACHE.mkdir(exist_ok=True)
    sources = json.loads(Path(__file__).with_name("ctu-sources.json").read_text())
    for name in TRAIN+CAL+TEST+["54"]:
        if name.isdigit():
            path = check(f"ctu{name}.binetflow",sources[name]["sha256"])
            for interval in [0,0.25]:
                with path.open(encoding="ascii",newline="") as f:
                    save(name+("-poll" if interval else ""), rows_csv(csv.reader(f),"ctu",interval))
    with check("nb15.csv",EXTERNAL["nb15.csv"][1]).open(encoding="latin1",newline="") as f:
        rows = sorted(rows_csv(csv.reader(f),"unsw"),key=lambda r:r[0])
    a,b = [rows[int(len(rows)*q)][0] for q in (.6,.8)]
    for name,start,end in [("early",0,a),("middle",a+900,b),("late",b+900,float("inf"))]:
        save("UNSW-"+name, (r for r in rows if start<=r[0]<end))
    del rows
    prepare_cic()


def prepare_cic():
    with zipfile.ZipFile(check("cic-flows.zip",EXTERNAL["cic-flows.zip"][1])) as archive:
        for name,member in [("Wednesday","Wednesday-workingHours"),
                            ("Thursday","Thursday-WorkingHours-Morning-WebAttacks"),
                            ("Friday","Friday-WorkingHours-Afternoon-DDos"),
                            ("Scan","Friday-WorkingHours-Afternoon-PortScan")]:
            with archive.open(f"TrafficLabelling /{member}.pcap_ISCX.csv") as f:
                reader = csv.reader(io.TextIOWrapper(f,encoding="latin1"))
                save("CIC-"+name,rows_csv(reader,"cic"))


if __name__=="__main__":
    prepare()
