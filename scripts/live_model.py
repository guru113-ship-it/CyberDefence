"""Local live-only weights. Only use project-built weights with the trusted project manifest."""
import hashlib
import io
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEIGHTS = ROOT / "scripts/live-ensemble.joblib"
REPORT = ROOT / "backend/live-validation.json"
POLL_SECONDS = 0.25
SCHEMA = "socket-window-60-v1"


def load_model():
    import joblib
    import sklearn
    meta = json.loads(REPORT.read_text(encoding="utf8"))
    if meta["schema"] != SCHEMA or meta["sklearn"] != sklearn.__version__:
        raise ValueError("Live feature schema or sklearn version changed")
    data = WEIGHTS.read_bytes()
    if hashlib.sha256(data).hexdigest() != meta["weights_sha256"]:
        raise ValueError("Live model integrity check failed")
    model = joblib.load(io.BytesIO(data))
    if model.n_features_in_ != 12 or list(model.classes_) != [0, 1]:
        raise ValueError("Incompatible live model")
    return model, meta["threshold"]
