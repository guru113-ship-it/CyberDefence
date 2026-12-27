"""Collect repeated low-volume evidence without marking any earlier flow retroactively."""
from collections import Counter, deque
from math import log1p


class EvidenceWindow:
    def __init__(self):
        self.rows = deque()
        self.total = Counter()
        self.hits = Counter()

    def update(self,t,key,low,hit):
        while self.rows and self.rows[0][0]<=t-300:
            _,k,flag = self.rows.popleft()
            self.total[k]-=1
            self.hits[k]-=flag
            if not self.total[k]:
                del self.total[k],self.hits[k]
        if low:
            self.rows.append((t,key,int(hit)))
            self.total[key]+=1
            self.hits[key]+=int(hit)
        # Require a majority across independent sparse observations.
        return self.hits[key] if 3*self.hits[key]>=2*self.total[key] else 0


def wide_spread(x):
    # Do not treat the usual dynamic response port range as a service scan.
    return (x[:,4]>=log1p(31.5)) & (x[:,11]==0)


def review_flags(x,p,low,votes,model,policy):
    import numpy as np
    high = np.where(x[:,9]>0,policy["web"],policy["other"])
    # One server can generate many similar sessions. Require more corroboration
    # when the source has not recently contacted multiple peers on the service.
    broad = x[:,2]>=log1p(2.5)
    required = np.where(broad,policy["multiple"],policy["single"])
    return (p>=np.where(low,model["sparse_threshold"],high)) | (votes>=required)


def hybrid_review(x, correlated):
    # Preserve existing non-web host spread while removing the noisy generic
    # one-service connection burst. Port spread excludes dynamic reply ports.
    fanout = (x[:,2]>=log1p(19.5)) & (x[:,9]==0)
    return correlated | wide_spread(x) | fanout
