"""Streaming rules shared by the read-only endpoint monitor and offline replay."""
import math
from collections import Counter, deque


class FlowWindow:
    def __init__(self):
        self.rows = deque()
        self.pairs = Counter()
        self.ports = Counter()
        self.targets = Counter()
        self.sources = Counter()
        self.services = Counter()
        self.hosts = Counter()

    def add(self, now, src, dst, port):
        # Refcounts let us expire one connection without losing shared endpoints.
        while self.rows and self.rows[0][0] <= now - 60:
            _, s, d, p = self.rows.popleft()
            for table, group in ((self.sources, s), (self.services, (s,p)), (self.hosts, (s,d))):
                table[group] -= 1
                if not table[group]:
                    del table[group]
            key = (s, d, p)
            self.pairs[key] -= 1
            if not self.pairs[key]:
                del self.pairs[key]
                for counter, k in ((self.ports, (s, d)), (self.targets, (s, p))):
                    counter[k] -= 1
                    if not counter[k]:
                        del counter[k]
        self.rows.append((now, src, dst, port))
        self.sources[src] += 1
        self.services[src, port] += 1
        self.hosts[src, dst] += 1
        key = (src, dst, port)
        if not self.pairs[key]:
            self.ports[src, dst] += 1
            self.targets[src, port] += 1
        self.pairs[key] += 1
        ports, targets, attempts = self.ports[src, dst], self.targets[src, port], self.pairs[key]
        if ports >= 12:
            return "Unusual port spread", 80, f"{ports} destination ports on one host in 60s"
        if targets >= 20 and port not in (80, 443):
            return "Unusual host spread", 75, f"{targets} hosts on TCP {port} in 60s"
        if attempts >= 50:
            return "Connection burst", 55, f"{attempts} connections to one service in 60s"
        return None

    def features(self, src, dst, port):
        """Call immediately after add. Addresses are grouping keys only."""
        total = self.sources[src]
        service = self.services[src, port]
        targets = self.targets[src, port]
        pair = self.pairs[src, dst, port]
        counts = (total, service, targets, pair, self.ports[src, dst], self.hosts[src, dst])
        return (*map(math.log1p, counts), service/total, targets/service, pair/total,
                int(port in (80, 443)), int(port < 1024), int(port >= 49152))


class LogonWindow:
    def __init__(self):
        self.failures = deque()
        self.counts = Counter()

    def add(self, now, origin):
        while self.failures and self.failures[0][0] <= now - 120:
            _, old = self.failures.popleft()
            self.counts[old] -= 1
            if not self.counts[old]:
                del self.counts[old]
        self.failures.append((now, origin))
        self.counts[origin] += 1
        if self.counts[origin] >= 5:
            return "Repeated failed sign-ins", 75, f"{self.counts[origin]} Windows logon failures in 120s"
