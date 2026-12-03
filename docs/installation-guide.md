# ScamGraph AI — Complete Installation Guide

## Prerequisites Checklist

Before starting, install these tools:

| Tool | Version | Download |
|------|---------|----------|
| JDK | 21 LTS | https://adoptium.net/temurin/releases/?version=21 |
| Apache Maven | 3.9+ | https://maven.apache.org/download.cgi |
| Node.js | 20 LTS | https://nodejs.org/en |
| Python | 3.11 | https://www.python.org/downloads/ |
| PostgreSQL | 16 | https://www.postgresql.org/download/windows/ |
| Git | Latest | https://git-scm.com/ |

---

## Step 1: Database Setup

```sql
-- Open pgAdmin or psql terminal
CREATE DATABASE scamgraph_db;
\c scamgraph_db

-- Run schema (creates all 9 tables)
\i database/schema.sql

-- Run demo data (creates 3 linked incidents for the graph demo)
\i database/seed_demo.sql
```

**Expected output:**
```
Reports created: 3
Indicators created: 7
Relationships created: 2
Clusters created: 1
```

---

## Step 2: Python ML Service

```bash
cd ml-service

# Create virtual environment (recommended)
python -m venv venv
venv\Scripts\activate      # Windows
# source venv/bin/activate   # macOS/Linux

# Install dependencies
pip install -r requirements.txt

# Download NLTK data (one-time)
python -c "import nltk; nltk.download('stopwords'); nltk.download('wordnet'); nltk.download('punkt'); nltk.download('punkt_tab')"

# Train models (uses synthetic data if no dataset found)
python -m training.train_message_model
python -m training.train_url_model

# Start the service
python -m app.main
```

**Expected output:**
```
INFO: ScamGraph ML Microservice starting...
INFO: Message classification model loaded successfully.
INFO: URL classification model loaded successfully.
INFO: ML models loaded. Service ready.
INFO: Uvicorn running on http://0.0.0.0:8000
```

**Test it:**
```bash
curl http://localhost:8000/health
# → {"status":"UP","service":"ScamGraph ML Microservice",...}
```

---

## Step 3: Spring Boot Backend

```bash
cd backend

# Compile and run
mvn spring-boot:run

# Or build first then run
mvn clean package -DskipTests
java -jar target/scamgraph-backend-1.0.0.jar
```

**Expected output:**
```
╔══════════════════════════════════════════════════════╗
║         ScamGraph AI Backend Started                 ║
║   AI-Powered Cyber Fraud Detection System            ║
║   API available at: http://localhost:8080            ║
╚══════════════════════════════════════════════════════╝
```

**Test it:**
```bash
curl http://localhost:8080/api/health
# → {"status":"UP","service":"ScamGraph AI Backend",...}
```

---

## Step 4: React Frontend

```bash
cd frontend

# Install dependencies
npm install

# Start development server
npm run dev
# → Open http://localhost:3000
```

---

## Step 5: Run the Demo

1. Open http://localhost:3000
2. Register or login with: `admin@scamgraph.local / Admin@123`
3. Go to **AI Analyzer** → Click "Load Demo Message" → Click Analyze
4. Go to **URL Scanner** → Click "Sample 1" (phishing URL) → Scan
5. Go to **Fraud Graph** → See the connected incidents from seed data
6. Click any node → See relationship details in the panel

---

## Docker Compose (All Services at Once)

```bash
# Build and start everything
docker compose up --build

# Stop everything
docker compose down

# Stop and delete all data
docker compose down -v
```

---

## Common Errors and Fixes

| Error | Cause | Fix |
|-------|-------|-----|
| `Connection refused: 5432` | PostgreSQL not running | Start PostgreSQL service |
| `Connection refused: 8000` | ML service not started | Run `python -m app.main` in ml-service/ |
| `401 Unauthorized` | JWT token expired | Login again |
| `ddl-auto: validate` fails | Schema not created | Run database/schema.sql first |
| `BCrypt error` | Old Spring Security version | Ensure Spring Boot 3.2+ |
| CORS error in browser | Backend CORS config | Check `app.cors.allowed-origins` in application.yml |
| `NoClassDefFoundError: Lombok` | Lombok annotation processor missing | Add Lombok to Maven annotation processors in IDE |

---

## Changing from Development to Production

1. Change `ddl-auto: validate` (already set)
2. Set `app.jwt.secret` to a 256+ bit random string
3. Change PostgreSQL password from `scamgraph123`
4. Set `logging.level.com.scamgraph: INFO` (not DEBUG)
5. Build React for production: `npm run build`
6. Use Nginx to serve the React build
7. Use Docker Compose with proper environment variables
