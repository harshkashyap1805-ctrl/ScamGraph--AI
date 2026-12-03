# ScamGraph AI — Cyber Fraud Detection & Intelligence Mapping System

> **Safety notice:** This system is for defensive analysis only. Never share
> personal data in reports. Phone numbers are partially masked on all public
> views. The scanner **never** visits or executes submitted URLs.

---

## Architecture Overview

```
┌─────────────────────────┐        ┌──────────────────────────┐
│  React 18 + Vite        │  HTTP  │  Spring Boot 3 (Java 17) │
│  React Router           │◄──────►│  JWT Auth / BCrypt       │
│  Cytoscape.js (graph)   │        │  Smile NLP / ML          │
│  Chart.js (dashboard)   │        │  Spring Data JPA         │
└─────────────────────────┘        └───────────┬──────────────┘
                                               │
                                   ┌───────────▼──────────────┐
                                   │  PostgreSQL (Flyway)      │
                                   │  H2 (tests)              │
                                   └──────────────────────────┘
```

## Features

| # | Feature | Description |
|---|---------|-------------|
| 1 | Message Scam Detector | SMS/WhatsApp text → label + confidence |
| 2 | URL Security Scanner | Lexical analysis, no live URL fetching |
| 3 | Risk Score 0–100 | Bands: Low / Medium / High / Critical |
| 4 | Smart Explanation | Human-readable reasons for the score |
| 5 | Indicator Extraction | URLs, domains, phones, UPI IDs via regex |
| 6 | Fraud Relationship Mapping | Shared-indicator graph + cluster detection |
| 7 | Community Reporting | Duplicate detection, responsible disclosure |
| 8 | Security Dashboard | Totals, top domains, trends, largest clusters |
| 9 | Demo Mode | 40 seeded reports forming 4–5 visible clusters |

---

## Quick Start (Docker Compose — recommended)

```bash
# 1. Clone
git clone https://github.com/your-org/scamgraph-ai.git
cd scamgraph-ai

# 2. Start everything
docker compose up --build

# 3. Open
#   Frontend  → http://localhost:5173
#   Backend   → http://localhost:8080
#   API docs  → http://localhost:8080/swagger-ui.html
```

Default demo credentials (seeded at startup):

| Role  | Email                   | Password      |
|-------|-------------------------|---------------|
| ADMIN | admin@scamgraph.ai      | Admin@123     |
| USER  | demo@scamgraph.ai       | Demo@123      |

---

## Local Development (without Docker)

### Prerequisites

- Java 17+, Maven 3.9+
- Node 20+, pnpm (or npm)
- PostgreSQL 15+ running locally

### Backend

```bash
cd backend

# Use H2 (no Postgres needed) — test profile
./mvnw spring-boot:run -Dspring-boot.run.profiles=dev

# Or point at a real Postgres
export SPRING_DATASOURCE_URL=jdbc:postgresql://localhost:5432/scamgraph
export SPRING_DATASOURCE_USERNAME=scamgraph
export SPRING_DATASOURCE_PASSWORD=scamgraph
./mvnw spring-boot:run
```

### Frontend

```bash
cd frontend
npm install
npm run dev        # → http://localhost:5173
```

### Run Tests

```bash
# Backend
cd backend && ./mvnw test

# Frontend
cd frontend && npm test
```

---

## Environment Variables (backend)

| Variable | Default | Description |
|----------|---------|-------------|
| `SPRING_DATASOURCE_URL` | H2 (dev) | JDBC URL |
| `SPRING_DATASOURCE_USERNAME` | `sa` | DB user |
| `SPRING_DATASOURCE_PASSWORD` | *(empty)* | DB password |
| `JWT_SECRET` | auto-generated | 256-bit HMAC secret |
| `JWT_EXPIRY_MS` | `86400000` | Token TTL (ms) |
| `MODEL_DIR` | `./models` | Directory for trained ML models |

---

## Project Structure

```
scamgraph-ai/
├── backend/                  # Spring Boot application
│   ├── src/main/java/com/scamgraph/
│   │   ├── auth/             # JWT, security config, user entity
│   │   ├── detection/        # ML models, detectors, feature extraction
│   │   ├── graph/            # Relationship mapper, cluster finder
│   │   ├── report/           # Community report domain
│   │   ├── dashboard/        # Aggregate stats
│   │   └── common/           # Shared utilities, exceptions
│   └── src/main/resources/
│       ├── db/migration/     # Flyway SQL scripts
│       └── seed/             # messages.csv, urls.csv, reports.json
├── frontend/                 # React 18 + Vite SPA
│   └── src/
│       ├── components/       # Shared UI components
│       ├── pages/            # Route-level page components
│       ├── api/              # Axios client + endpoint wrappers
│       ├── context/          # Auth context
│       └── utils/            # Helpers
├── docs/
│   ├── API.md                # REST API reference
│   └── ARCHITECTURE.md       # Detailed design decisions
├── Dockerfile.backend
├── Dockerfile.frontend
└── docker-compose.yml
```

---

## API Quick Reference

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/auth/register` | — | Register user |
| POST | `/api/auth/login` | — | Login → JWT |
| POST | `/api/detect/message` | USER | Analyze SMS/WhatsApp text |
| POST | `/api/detect/url` | USER | Analyze URL |
| POST | `/api/reports` | USER | Submit community report |
| GET | `/api/reports` | USER | List reports (paginated) |
| GET | `/api/graph/nodes` | USER | All graph nodes |
| GET | `/api/graph/edges` | USER | All graph edges |
| GET | `/api/graph/clusters` | USER | Fraud clusters |
| GET | `/api/dashboard/stats` | USER | Aggregated statistics |
| GET | `/api/admin/users` | ADMIN | User management |

---

## Contributing / Responsible Use

This tool is designed for **defensive cybersecurity research** only.
- Do not submit real personal information belonging to others.
- Partial phone masking (`+91-98XXX-XX789`) is enforced server-side.
- URLs are **never** fetched or executed by the backend.
