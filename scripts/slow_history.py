"""Rolling source statistics for low-rate TCP activity. Never encode endpoint identity."""
from collections import Counter, deque
from math import log1p, sqrt

EXTRA = ["15m contacts","15m different hosts","15m service diversity","15m new peer share",
         "15m one-off peer share","15m repeated peer share","15m current service share",
         "15m peer frequency","15m plain web share","15m TLS share","15m active seconds",
         "15m occupied minutes","15m time coverage","15m connection gap mean",
         "15m gap variation","15m quiet gap share","15m simultaneous share",
         "15m reconnect gap","15m current peer port diversity","15m weak burst share"]


class Source:
    def __init__(self):
        self.events = deque()
        self.peers, self.services, self.portpairs = Counter(), Counter(), Counter()
        self.seconds, self.minutes = Counter(), Counter()
        self.distinct, self.last = Counter(), {}
        self.single = self.double = self.quiet = self.zero = self.weak = 0
        self.total = self.squares = 0.

    def gap(self, dt, sign):
        self.total += sign * dt
        self.squares += sign * dt * dt
        self.quiet += sign * (dt>=5)
        self.zero += sign * (dt<0.05)

    def change(self,t,d,p,sign):
        old = self.peers[d]
        self.single += (old+sign==1)-(old==1)
        self.double += (old+sign==2)-(old==2)
        before = self.portpairs[d,p]
        self.distinct[d] += (before+sign>0)-(before>0)
        if not self.distinct[d]:
            del self.distinct[d]
        for table,key in ((self.peers,d),(self.services,p),(self.portpairs,(d,p)),
                          (self.seconds,int(t)),(self.minutes,int(t//60))):
            table[key] += sign
            if not table[key]:
                del table[key]
        if d not in self.peers:
            self.last.pop(d,None)

    def expire(self):
        t,d,p,weak = self.events.popleft()
        self.change(t,d,p,-1)
        self.weak -= weak
        if self.events:
            self.gap(self.events[0][0]-t,-1)
        if len(self.events)<2:
            self.total = self.squares = 0.

    def add(self,t,d,p,weak):
        if self.events:
            self.gap(t-self.events[-1][0],1)
        prev = t-self.last.get(d,t-900)
        self.last[d] = t
        self.change(t,d,p,1)
        self.weak += weak
        self.events.append((t,d,p,weak))
        n,hosts = len(self.events),len(self.peers)
        k = max(1,n-1)
        mean = max(0,self.total/k)
        variation = sqrt(max(0,self.squares/k-mean*mean))/(mean+.1)
        return (log1p(n),log1p(hosts),log1p(len(self.services)),hosts/n,
                self.single/hosts,self.double/hosts,self.services[p]/n,self.peers[d]/n,
                self.services[80]/n,self.services[443]/n,log1p(len(self.seconds)),
                log1p(len(self.minutes)),log1p(t-self.events[0][0]),log1p(mean),
                log1p(variation),self.quiet/k,self.zero/k,log1p(prev),
                log1p(self.distinct[d]),self.weak/n)


class SlowHistory:
    def __init__(self):
        self.queue = deque()
        self.sources = {}

    def update(self,t,src,dst,p,base):
        while self.queue and self.queue[0][0]<=t-900:
            _,key = self.queue.popleft()
            source = self.sources[key]
            source.expire()
            if not source.events:
                del self.sources[key]
        if src not in self.sources:
            self.sources[src] = Source()
        self.queue.append((t,src))
        return self.sources[src].add(t,dst,p,base[0]<=log1p(10))
