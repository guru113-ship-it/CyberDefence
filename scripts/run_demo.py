"""Run only the local demo database, FastAPI and built dashboard. Ctrl+C to stop."""
import argparse
import httpx
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

from dotenv import dotenv_values
from pymongo import MongoClient
from pymongo.errors import AutoReconnect, PyMongoError

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mongod", help="Path to installed mongod executable")
    parser.add_argument("--check", action="store_true", help="Verify the private stack, then stop")
    parser.add_argument("--live", action="store_true", help="Also start passive monitoring on Windows")
    args = parser.parse_args()
    os.chdir(ROOT)
    keys = dotenv_values(".demo.env")
    if not all(keys.get(k) for k in ("ADMIN_KEY", "VIEWER_KEY", "SENSOR_KEY", "ARTIFACT_KEY")):
        sys.exit("Run python scripts/setup_demo.py first.")
    if not Path("frontend/build/index.html").exists():
        sys.exit("Build the dashboard first with npm --prefix frontend run build.")
    candidates = sorted(Path(os.environ.get("ProgramFiles", "C:/Program Files")).glob("MongoDB/Server/*/bin/mongod.exe"))
    mongo = args.mongod or shutil.which("mongod") or (str(candidates[-1]) if candidates else None)
    if not mongo or not shutil.which("node"):
        sys.exit("Install MongoDB Community and Node.js, or supply --mongod PATH.")
    for port in (27018, 4000, 8000):
        with socket.socket() as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                sys.exit(f"Port {port} is already in use. No existing service was stopped.")
    config = dict(os.environ, DEMO_MODE="1", MONGO_URI="mongodb://127.0.0.1:27018/cyberdefense",
                  AI_SERVICE_URL="http://127.0.0.1:8000", PORT="4000", BIND_HOST="127.0.0.1",
                  STATE_DIR=str(ROOT / ".demo/state"), UI_DIR=str(ROOT / "frontend/build"))
    db = subprocess.Popen([mongo, "--bind_ip", "127.0.0.1", "--port", "27018", "--dbpath", ".demo/mongo",
                           "--logpath", ".demo/mongo/mongod.log", "--logappend"],
                          **({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name=="nt" else {}))
    client = MongoClient("127.0.0.1", 27018, serverSelectionTimeoutMS=1000)
    apps = []
    try:
        for _ in range(45):
            if db.poll() is not None:
                sys.exit("Demo MongoDB exited. Check .demo/mongo/mongod.log.")
            try:
                if client.admin.command("serverStatus")["pid"] == db.pid:
                    break
            except PyMongoError:
                time.sleep(0.2)
        else:
            sys.exit("Demo database failed readiness.")
        apps.append(subprocess.Popen([sys.executable, "-X", "utf8", "-m", "uvicorn", "main:app",
            "--app-dir", "ai-service", "--host", "127.0.0.1", "--port", "8000", "--no-access-log"], env=config))
        apps.append(subprocess.Popen(["node", "backend/server.js"], env=config))
        print("Dashboard http://127.0.0.1:4000 · wait for /health to report ready. Ctrl+C to stop.", flush=True)
        if args.check:
            with httpx.Client(base_url="http://127.0.0.1:4000", trust_env=False) as web:
                for _ in range(90):
                    if any(p.poll() is not None for p in apps):
                        sys.exit("A service stopped during startup.")
                    try:
                        if web.get("/health").status_code == 200:
                            break
                    except httpx.HTTPError:
                        pass
                    time.sleep(1)
                else:
                    sys.exit("Service readiness timed out")
                web.get("/").raise_for_status()
                web.post("/api/session", json={"key": keys["VIEWER_KEY"]}).raise_for_status()
                web.get("/api/history").raise_for_status()
                web.get("/api/overview/summary").raise_for_status()
                web.delete("/api/session").raise_for_status()
                print("Dashboard, database, model, viewer session and summary OK.")
                return
        if args.live:
            apps.append(subprocess.Popen([sys.executable, "-X", "utf8", "scripts/live_monitor.py"]))
        while all(p.poll() is None for p in [db, *apps]):
            time.sleep(1)
        sys.exit("A service stopped. Check the messages above.")
    except KeyboardInterrupt:
        print("Stopping the local demo.")
    finally:
        for proc in apps:
            if proc.poll() is None:
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    proc.wait()
        try:
            if db.poll() is None and client.admin.command("serverStatus")["pid"] == db.pid:
                client.admin.command("shutdown", force=True)
        except AutoReconnect:
            pass
        client.close()
        if db.poll() is None:
            db.wait(timeout=30)


if __name__ == "__main__":
    main()
