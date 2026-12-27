"""Versioned local checkpoints. Verify authenticity before deserializing any bytes."""
import hashlib
import hmac
import os
import pickle
from pathlib import Path

import sklearn
import torch
import numpy

from modules.ml_detector import FEATURE_NAMES
from rl_agent import FEATURE_NAMES as STATE, RL_ACTIONS

SCHEMA = (1, sklearn.__version__, str(torch.__version__), numpy.__version__,
          tuple(FEATURE_NAMES), tuple(STATE), tuple(RL_ACTIONS))


class Checkpoint:
    def __init__(self, directory):
        self.path = Path(directory) / "models.bin"
        self.key = os.getenv("ARTIFACT_KEY", "").encode()
        self.status = "new"
        self.loaded = False

    def restore(self, detector, agent):
        if len(self.key) < 32:
            self.status = "missing signing key"
            return
        if not self.path.exists():
            return
        try:
            blob = self.path.read_bytes()
            if not hmac.compare_digest(blob[:32], hmac.digest(self.key, blob[32:], hashlib.sha256)):
                raise ValueError("Signature mismatch")
            schema, model, policy = pickle.loads(blob[32:])
            if schema != SCHEMA:
                raise ValueError("Incompatible schema")
            detector.__dict__.update(model.__dict__)
            agent.__dict__.update(policy.__dict__)
            self.loaded = True
            self.status = "loaded"
        except Exception:
            self.status = "invalid checkpoint"

    def save(self, detector, agent):
        if self.status in {"invalid checkpoint", "missing signing key"} or len(self.key) < 32:
            return
        try:
            blob = pickle.dumps((SCHEMA, detector, agent), protocol=5)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_bytes(hmac.digest(self.key, blob, hashlib.sha256) + blob)
            tmp.replace(self.path)
            self.status = "saved"
        except Exception:
            self.status = "save failed"
