"""User Trust Scorer — Dynamic Zero Trust scoring per user based on behavior."""
import random
from datetime import datetime
from typing import Dict, Optional, Any

RISK_ACTIONS = {"sudo", "delete", "export", "admin_login", "bulk_download", "schema_change"}
SAFE_ACTIONS = {"view", "read", "search", "login", "logout", "profile_update"}

class UserTrustScorer:
    def __init__(self):
        self._scores: Dict[str, Dict] = {}
        self.total_violations = 0
        self._seed()

    def _seed(self):
        for uid in ["admin", "user_042", "user_107", "svc_account", "backup_user"]:
            self._scores[uid] = {
                "user_id": uid,
                "trust_score": random.uniform(0.4, 0.95),
                "risk_level": "medium",
                "events": [],
                "violations": random.randint(0, 5),
                "last_seen": datetime.utcnow().isoformat(),
            }

    def evaluate(self, activity: Dict) -> Dict:
        uid = activity.get("user_id", "unknown")
        action = activity.get("action", "view")

        if uid not in self._scores:
            self._scores[uid] = {
                "user_id": uid, "trust_score": 0.7, "risk_level": "medium",
                "events": [], "violations": 0, "last_seen": None
            }

        user = self._scores[uid]
        delta = -0.08 if action in RISK_ACTIONS else +0.02
        user["trust_score"] = max(0.0, min(1.0, user["trust_score"] + delta))
        user["last_seen"] = datetime.utcnow().isoformat()

        if action in RISK_ACTIONS:
            user["violations"] += 1
            self.total_violations += 1

        score = user["trust_score"]
        user["risk_level"] = "critical" if score < 0.3 else "high" if score < 0.5 else "medium" if score < 0.75 else "low"
        user["events"].append({"action": action, "ts": datetime.utcnow().isoformat()})
        user["events"] = user["events"][-20:]  # Keep last 20

        return dict(user)

    def get_score(self, uid: str) -> Optional[Dict]:
        return self._scores.get(uid)

    def get_all_scores(self) -> list:
        return list(self._scores.values())
