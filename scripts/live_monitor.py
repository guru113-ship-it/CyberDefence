"""Independent, passive Windows monitor. No simulation, network requests or enforcement."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import time

import psutil
from live_model import load_model, POLL_SECONDS
from live_rules import FlowWindow, LogonWindow
from field_model import FieldScorer

HERE = Path(__file__).resolve().parent
STATE = HERE.parent / ".demo/live"
STATUSES = {psutil.CONN_SYN_SENT, psutil.CONN_SYN_RECV, psutil.CONN_ESTABLISHED}


def tcp_snapshot():
    rows = psutil.net_connections(kind="tcp")
    listeners = {(r.laddr.ip, r.laddr.port) for r in rows if r.status == psutil.CONN_LISTEN}
    flows = set()
    for row in rows:
        if row.status not in STATUSES or not row.raddr or not row.laddr:
            continue
        local, remote = row.laddr, row.raddr
        address = ipaddress.ip_address(remote.ip)
        if address.is_loopback or (getattr(address, "ipv4_mapped", None) and address.ipv4_mapped.is_loopback):
            continue
        inbound = row.status == psutil.CONN_SYN_RECV or (row.status != psutil.CONN_SYN_SENT and
            any((host, local.port) in listeners for host in (local.ip, "0.0.0.0", "::")))
        src, dst = (remote, local) if inbound else (local, remote)
        flows.add((src.ip, src.port, dst.ip, dst.port, inbound))
    return flows


def event_snapshot():
    try:
        data = subprocess.check_output(["powershell.exe", "-NoProfile", "-NonInteractive",
            "-File", str(HERE / "windows_signals.ps1")], timeout=12,
            creationflags=subprocess.CREATE_NO_WINDOW, stderr=subprocess.DEVNULL)
        return json.loads(data)
    except (OSError, subprocess.SubprocessError, ValueError):
        return {name: {"status": "unavailable", "events": []} for name in ("defender", "logons")}


class Monitor:
    def __init__(self, enable_model=False):
        self.model = None
        self.threshold = None
        if enable_model:
            try:
                self.model, self.threshold = load_model()
            except Exception as exc:
                print("Live ML unavailable, rules remain active.", type(exc).__name__, flush=True)
        self.field = None
        self.first_seen = {}
        self.last_io = None
        self.busy = 0
        if enable_model:
            try:
                self.field = FieldScorer()
            except Exception as exc:
                print("Field detector unavailable.", type(exc).__name__, flush=True)
        self.flows = FlowWindow()
        self.logons = LogonWindow()
        self.seen = {}
        self.previous = None
        self.start = time.time()
        self.state = dict(field=self.field.status if self.field else {"mode":"unavailable"},started=self.start, tcp="starting", defender="starting", logons="starting",
                          connections=None, observed=0, alerts=[], scored=0, flagged=0,
                          ml="ready" if self.model is not None else "unavailable", threshold=self.threshold)

    def alert(self, stamp, source, peer, signal):
        title, score, reason = signal
        alerts = self.state["alerts"]
        # Coalesce repeated evidence for the same peer and rule for one minute.
        for item in alerts:
            if (item["source"], item["peer"], item["title"]) == (source, peer, title) and 0 <= stamp-item["first"] < 60:
                item.update(time=stamp, reason=reason, hits=item["hits"]+1)
                break
        else:
            alerts.append(dict(first=stamp, time=stamp, source=source, peer=peer, title=title,
                               score=score, reason=reason, hits=1))
        alerts.sort(key=lambda item: item["time"], reverse=True)
        del alerts[100:]

    def sample(self):
        try:
            current = tcp_snapshot()
        except (psutil.Error, OSError):
            self.state.update(tcp="unavailable", connections=None)
            self.previous = None
            return
        self.state.update(tcp="reading", connections=len(current))
        stamp = time.monotonic()
        self.first_seen = {flow:self.first_seen.get(flow,stamp) for flow in current}
        self.state["longest_seconds"] = round(stamp-min(self.first_seen.values(),default=stamp),1)
        if self.previous is not None:
            now = time.time()
            batch, vectors, stream = [], [], []
            for src, _, dst, port, inbound in sorted(current - self.previous):
                self.state["observed"] += 1
                signal = self.flows.add(now, src, dst, port)
                batch.append((self.flows.features(src, dst, port), inbound, src if inbound else dst, port, signal))
                if self.field:
                    stream.append((now,(src,port)))
                    vectors.append(self.field.history.update(now, src, dst, port, batch[-1][0]))
            if batch:
                self.assess(now, batch)
                if self.field:
                    try:
                        flags, unusual, scores = self.field.score(vectors,stream)
                        if self.field.info["eligible"]:
                            for (_, inbound, peer, port, rule), flag, outlier, value in zip(batch,flags,unusual,scores):
                                if flag and not rule:
                                    self.alert(now,"Field TCP",peer,("Suspicious TCP pattern",
                                        75 if outlier else 65,f"TCP {port} · model {value:.3f}"))
                    except Exception as exc:
                        print("Field scoring failed.",type(exc).__name__,flush=True)
                        self.state["field"] = {"mode":"unavailable"}
                        self.field = None
        self.previous = current

    def assess(self, now, batch):
        scores = [None] * len(batch)
        if self.model is not None:
            try:
                scores = self.model.predict_proba([item[0] for item in batch])[:, 1]
                self.state["scored"] += len(batch)
            except Exception as exc:
                self.model = None
                self.state["ml"] = "unavailable"
                print("Live inference failed. Continuing with rules.", type(exc).__name__, flush=True)
        for (_, inbound, peer, port, signal), score in zip(batch, scores):
            if score is not None and score >= self.threshold:
                self.state["flagged"] += 1
                evidence = f"Model score {score:.3f} on TCP {port} over a 60s window"
                if signal:
                    signal = (signal[0], signal[1], signal[2] + " · " + evidence)
                else:
                    signal = ("Suspicious TCP pattern", 65, evidence)
            if signal:
                self.alert(now, "Inbound TCP" if inbound else "Outbound TCP", peer, signal)

    def system_stats(self):
        # Context only. No process names, DNS names, command lines or payloads.
        try:
            cpu,ram = psutil.cpu_percent(),psutil.virtual_memory().percent
            now = time.monotonic()
            net = psutil.net_io_counters()
            stats = dict(cpu=cpu,ram=ram)
            if net and self.last_io:
                before,prev = self.last_io
                seconds = max(now-before,0.01)
                stats.update(rx=max(0,round((net.bytes_recv-prev.bytes_recv)/seconds)),
                             tx=max(0,round((net.bytes_sent-prev.bytes_sent)/seconds)))
            self.last_io = (now,net) if net else None
            self.busy = self.busy+1 if max(cpu,ram)>=95 else 0
            stats["pressure"] = self.busy>=30
            self.state["system"] = stats
            sockets = psutil.net_connections(kind="inet")
            owners = {}
            for row in sockets:
                if row.raddr and row.pid and not ipaddress.ip_address(row.raddr.ip).is_loopback:
                    owners[row.pid] = owners.get(row.pid,0)+1
            stats.update(udp=sum(r.type==2 for r in sockets),processes=len(owners),
                         busiest=max(owners.values(),default=0))
        except (psutil.Error, OSError, ValueError):
            self.state["system"] = {}

    def windows(self, result):
        self.state["dns"] = result.get("dns",{"status":"unavailable"})
        now = time.time()
        self.seen = {k: t for k, t in self.seen.items() if now-t < 180}
        for name in ("defender", "logons"):
            self.state[name] = result[name]["status"]
            for record in result[name]["events"]:
                stamp = record["time"]/1000
                key = (name, record["id"], stamp)
                if stamp < self.start or key in self.seen:
                    continue
                self.seen[key] = stamp
                if name == "defender":
                    self.alert(stamp, "Defender 1116", "Local system", ("Defender threat detection",
                        95, "Check Windows Security protection history for remediation status"))
                else:
                    try:
                        peer = str(ipaddress.ip_address(record["peer"]))
                    except (ValueError, KeyError):
                        peer = "Local or unknown"
                    signal = self.logons.add(stamp, peer)
                    if signal:
                        self.alert(stamp, "Security 4625", peer, signal)

    def save(self, running):
        self.state.update(updated=time.time(), running=running)
        temp = STATE / "snapshot.tmp"
        temp.write_text(json.dumps(self.state), encoding="utf8")
        for attempt in range(5):
            try:
                temp.replace(STATE / "snapshot.json")
                return
            except PermissionError:
                time.sleep(0.05)
        raise RuntimeError("Cannot publish local monitoring state")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check source access without publishing")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("This monitor requires Windows")
    monitor = Monitor(enable_model=True)
    if args.check:
        monitor.sample()
        monitor.windows(event_snapshot())
        print({key: monitor.state[key] for key in ("tcp", "defender", "logons", "ml", "threshold", "field")})
        return
    import msvcrt
    STATE.mkdir(parents=True, exist_ok=True)
    with (STATE / "monitor.lock").open("a+b") as lock, ThreadPoolExecutor(max_workers=1) as pool:
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            parser.error("Another monitor is already running or the state directory is locked")
        print("Passive live monitoring started. Ctrl+C to stop.", flush=True)
        future = None
        next_read = next_publish = 0
        try:
            while True:
                tick = time.monotonic()
                monitor.sample()
                if future and future.done():
                    monitor.windows(future.result())
                    future = None
                if future is None and time.monotonic() >= next_read:
                    future = pool.submit(event_snapshot)
                    next_read = time.monotonic()+10
                if tick >= next_publish:
                    monitor.system_stats()
                    monitor.save(True)
                    next_publish = tick + 1
                time.sleep(max(0.05, tick + POLL_SECONDS - time.monotonic()))
        except KeyboardInterrupt:
            pass
        finally:
            monitor.save(False)


if __name__ == "__main__":
    main()
