# Axiom Defense

A local SOC demonstration with a React 3D network dashboard, Express and Socket.IO, FastAPI, MongoDB, a scikit-learn ensemble and a rule-assisted PyTorch DQN.

Start with the **[Windows final-demo runbook](docs/FINAL_DEMO.md)**. For architecture, verification evidence, test commands and limits, see the [project guide](docs/PROJECT_GUIDE.md).

The active build only proposes responses. It cannot enforce firewall actions. The Windows sensor observes TCP connection metadata for a dedicated local HTTP target. Real traffic, the synthetic incident fixture and synthetic model evaluation are separate demonstrations.

Use the native launcher on port 4000 or the alternative Compose dashboard on port 3000. Generate private keys locally with `python scripts/setup_demo.py`. Keep `.demo.env` private. Do not use legacy bridge, attack or cleanup scripts for the demo.



