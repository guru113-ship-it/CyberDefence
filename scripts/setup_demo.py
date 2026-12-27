"""Create local role keys once. No credentials on stdout."""
from pathlib import Path
import secrets

root = Path(__file__).resolve().parents[1]
keys = root / ".demo.env"
if not keys.exists():
    with keys.open("x", encoding="ascii") as f:
        for name in ("ADMIN_KEY", "VIEWER_KEY", "SENSOR_KEY", "ARTIFACT_KEY"):
            f.write(f"{name}={secrets.token_urlsafe(32)}\n")
    keys.chmod(0o600)
    print("Created private .demo.env. Keep it with the trusted demo installation.")
else:
    print("Preserving existing .demo.env")
(root / ".demo" / "mongo").mkdir(parents=True, exist_ok=True)
