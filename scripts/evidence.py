"""Correlate a demo runtime ID with its Mongo record and authenticated relay history."""
import argparse
from pathlib import Path

from dotenv import dotenv_values
from pymongo import MongoClient
import httpx

parser = argparse.ArgumentParser()
parser.add_argument("event_id")
args = parser.parse_args()
key = dotenv_values(Path(__file__).resolve().parents[1] / ".demo.env")["VIEWER_KEY"]
with MongoClient("127.0.0.1", 27018, serverSelectionTimeoutMS=2000) as mongo:
    rows = mongo.cyberdefense.runtime_events
    query = {"runtime_event_id": args.event_id}
    count = rows.count_documents(query)
    if count != 1:
        raise SystemExit(f"Expected exactly one Mongo record, got {count}")
    doc = rows.find_one(query)
    for field in ("runtime_event_id","sensor_event_id","observed_at","provenance","protocol",
                  "src_ip","src_port","dst_ip","dst_port","connection_count","duration","imputed_features",
                  "attack_type","is_attack","severity","proposed_action","outcome","system_state"):
        print(field, doc.get(field))
    print("risk", doc.get("risk",{}).get("level"))
    print("command applied", doc.get("containment",{}).get("command_applied"))
with httpx.Client(base_url="http://127.0.0.1:4000", trust_env=False) as client:
    client.post("/api/session",json={"key":key}).raise_for_status()
    items = client.get("/api/history?limit=500").raise_for_status().json()["items"]
    matches = [i for i in items if i["event"]["event_id"] == args.event_id]
    print("Matching rows in last 500 relay records",len(matches))
    client.delete("/api/session")
