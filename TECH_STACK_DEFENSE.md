# ALMCE Axiom Defense: Technical Stack Defense Guide

## How the current repository maps to the architecture slide

This repository is a local evaluation and demo deployment of the ALMCE Axiom Defense platform. In this implementation, the presentation layer is a React.js frontend in `frontend/`, with visualization driven by `react-force-graph-3d`, `three`, `recharts`, and the `d3` package listed in `frontend/package.json`. In practice, the live digital twin view is implemented in `frontend/src/components/NetworkGraph.jsx`, while the operational dashboard and websocket-fed panels are wired through `frontend/src/App.jsx` and `frontend/src/hooks/useSocket.js`.

The control plane is split between Node.js and Python. The Node.js service in `backend/server.js` acts as the dashboard relay and websocket broadcaster on port `4000`, normalizing runtime events and pushing them to the UI over Socket.IO. The Python service in `ai-service/main.py` is the real-time decision engine on port `8000`; it owns topology upload, threat graph enrichment, simulation intake, RL evaluation, containment orchestration, and XAI response generation. In a production cloud framing, this FastAPI service is the component that would sit behind an API gateway or service mesh, while the Node.js layer would serve as the event fan-out and dashboard aggregation tier.

For data services, the current local stack concretely uses MongoDB and Redis through `docker-compose.yml`. MongoDB is the durable runtime event store for simulation and defense decisions, while Redis is provisioned for broader backend coordination. PostgreSQL appears on the architecture slide as an enterprise-grade option for structured audit or policy data, but it is not the active datastore in this local checkout. That distinction is acceptable in Q&A: the slide represents the platform target architecture, while this repository is the working local defense environment optimized for rapid demo execution.

For cyber telemetry, the live VM path is preserved through Scapy-based sensors rather than a full Snort or Suricata deployment. The Ubuntu-side forwarder in `endpoint_sensor.py` sniffs rapid SYN activity and posts a normalized payload into `POST /api/v1/simulation/trigger`. That means Scapy is currently standing in for IDS-grade packet detection in the local lab, while the ingestion route and containment logic are built so the same downstream control flow could accept alerts from Snort, Suricata, or a managed sensor fabric in production.

For AI and decisioning, the actively wired reinforcement-learning logic is in `ai-service/rl_agent.py`. The main class is `TopologyAwareRLAgent`, and its core decision path is:

- `TopologyAwareRLAgent.build_state(...)`
- `TopologyAwareRLAgent.select_action(...)`
- `TopologyAwareRLAgent.calculate_reward(...)`
- `TopologyAwareRLAgent.evaluate_transition(...)`

That file is the live policy engine used by `ai-service/main.py` inside `POST /api/v1/simulation/trigger`. If asked about DQN specifically, this repository also contains `ai-service/modules/rl_engine.py`, which implements an older but explicit Q-Learning plus DQN-style engine with `ReplayBuffer`, `QNetwork`, and `RLDefenseEngine`. In other words: the current zero-hour deployment is actively using the topology-aware Q-learning path in `ai-service/rl_agent.py`, while the codebase still contains a DQN-oriented module that aligns with the broader architecture narrative and can be referenced as the deeper RL evolution path.

For ML frameworks, the local `ai-service` requirements currently include `scikit-learn`, `numpy`, `FastAPI`, `pymongo`, and `scapy`. TensorFlow and PyTorch are not actively wired into this checkout today. The clean Q&A answer is that the slide reflects the full design envelope, but this local repository uses a lighter inference and control loop for demo reliability and fast iteration.

Finally, on deployment and cloud posture: the repository is concretely containerized with Docker Compose in `docker-compose.yml`, not Kubernetes. That is the correct answer for the local evaluation environment. If asked why Kubernetes, AWS, or Azure appear on the slide, the defensible explanation is that they represent the intended production scaling and orchestration posture, while the current repo is the portable lab-grade version designed to run on a developer workstation with MongoDB, Redis, the FastAPI AI engine, the Node.js relay, and the React dashboard fully coordinated.
