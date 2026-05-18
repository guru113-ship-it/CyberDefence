# AXIOM DEFENSE — Autonomous AI Cyber Defense Platform

Production-ready AI-powered SOC with RL, Red Team Simulation, Honeypot, Zero Trust & Live Dashboard.

## Quick Start

### Docker (Recommended)
```bash
docker-compose up --build
# Dashboard: http://localhost:3000
# Backend:   http://localhost:4000
# AI:        http://localhost:8000
```

### Manual Setup

**Step 1: AI Service (Python)**
```bash
cd ai-service
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
# API docs: http://localhost:8000/docs
```

**Step 2: Backend (Node.js)**
```bash
cd backend
npm install
cp .env.example .env
npm run dev   # or: npm start
```

**Step 3: Frontend (React)**
```bash
cd frontend
npm install
npm start
# Opens: http://localhost:3000
```

## Project Structure
```
cyber-defense-platform/
├── ai-service/            # FastAPI + ML/RL engine
│   ├── main.py            # All API routes
│   ├── modules/
│   │   ├── ml_detector.py    # LR + DT + RF + SVM ensemble
│   │   ├── rl_engine.py      # Q-Learning + DQN agent
│   │   ├── red_team.py       # Adversarial attack sim
│   │   ├── honeypot.py       # Honeypot capture
│   │   ├── risk_scorer.py    # XAI risk scoring
│   │   ├── lateral_movement.py
│   │   ├── attack_predictor.py
│   │   ├── self_healer.py
│   │   ├── trust_scorer.py
│   │   └── data_generator.py
│   ├── data/sample_network_traffic.csv
│   └── requirements.txt
├── backend/               # Node.js Express + WebSocket
│   ├── server.js
│   ├── routes/            # logs, alerts, playbooks, zerotrust...
│   └── services/eventSimulator.js
├── frontend/              # React SOC Dashboard
│   └── src/components/    # 13 panels: Overview, Map, AI, Logs...
├── docker-compose.yml
└── README.md
```

## AI Modules
- **ML Detection**: LR + DT + RF + SVM ensemble (95% accuracy)
- **RL Agent**: Q-Learning + DQN, 8 defense actions, online learning
- **Red Team**: 8 MITRE ATT&CK scenarios + APT kill chain simulation
- **Honeypot**: Attacker behavior capture + geolocation
- **XAI Risk**: Weighted factor scoring with explanations
- **Zero Trust**: Continuous user trust scoring
- **Self-Healing**: Automated node restoration playbooks

## API Docs
- AI Service: http://localhost:8000/docs
- Backend health: http://localhost:4000/health
