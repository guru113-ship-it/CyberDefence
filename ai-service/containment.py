"""Proposal-only deployment. Never import an OS executor or restore legacy sessions."""
import os


class ContainmentManager:
    def __init__(self, **kwargs):
        if os.getenv("DEMO_MODE", "1").lower() not in {"1", "true", "yes"}:
            raise RuntimeError("Only demo mode is supported in this build")

    def start(self):
        pass

    def stop(self):
        pass

    def active_sessions(self):
        return {"sessions": []}

    def execute_containment(self, **kwargs):
        raise RuntimeError("Enforcement is disabled in this build")
