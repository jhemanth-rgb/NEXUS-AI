# NEXUS AI

**AI Agent Security & Resilience Platform**

## Repository Structure

```text
NEXUS-AI/
├── frontend/          # React + TypeScript + Vite UI
├── backend/           # Python + FastAPI + NetworkX API & engine
│   ├── app/
│   │   ├── api/       # API routers and endpoints
│   │   ├── core/      # Configuration and core utilities
│   │   ├── models/    # Pydantic schemas and domain models
│   │   └── services/  # Graph and resilience analysis services
│   └── tests/         # Pytest test suite
├── sample_systems/    # Reference multi-agent system topologies
├── benchmark/         # Evaluation and benchmark harnesses
├── research/          # Research notes and experiments
├── docs/              # Architecture and technical documentation
└── docker/            # Containerization and deployment configs
```

## Tech Stack

- **Frontend:** React, TypeScript, Vite, Tailwind CSS, `@xyflow/react`, Recharts, Framer Motion, Lucide React, React Router
- **Backend:** Python 3.14, FastAPI, Uvicorn, NetworkX, Pydantic, Pytest

## Setup & Execution

### Frontend

```bash
cd frontend
npm install
npm run dev
npm run build
```

### Backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest
```
