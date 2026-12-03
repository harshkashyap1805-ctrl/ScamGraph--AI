"""
main.py — FastAPI application entry point for the ScamGraph ML Microservice.

HOW TO RUN:
    cd ml-service
    pip install -r requirements.txt
    python -m app.main

The service starts on port 8000.
Test it at: http://localhost:8000/docs  (Swagger UI — auto-generated!)

IMPORTANT: Run the training scripts FIRST to create the .pkl model files:
    python -m training.train_message_model
    python -m training.train_url_model

If models don't exist, the service uses rule-based fallbacks (explained in code).
"""

import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers import message_analysis, url_scanner
from app.models.message_classifier import MessageClassifier
from app.models.url_classifier import UrlClassifier

# ── Configure logging ────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger(__name__)

# ── Global model instances (loaded once at startup) ──────────────
# We load models here and store them on app.state so all routes share them.
# Loading models on every request would be very slow (100ms+ each time).
message_classifier = MessageClassifier()
url_classifier = UrlClassifier()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Lifespan context manager — code before 'yield' runs at startup,
    code after 'yield' runs at shutdown.

    We load the trained ML models here so they are ready when requests arrive.
    """
    logger.info("=" * 60)
    logger.info("ScamGraph ML Microservice starting...")

    # Load models from disk (or use rule-based fallback if not found)
    message_classifier.load_model()
    url_classifier.load_model()

    # Store on app state so routers can access them
    app.state.message_classifier = message_classifier
    app.state.url_classifier = url_classifier

    logger.info("ML models loaded. Service ready.")
    logger.info("=" * 60)

    yield  # Service runs here

    logger.info("ML Microservice shutting down.")


# ── Create FastAPI application ───────────────────────────────────
app = FastAPI(
    title="ScamGraph AI — ML Microservice",
    description="""
    AI-powered fraud detection microservice.
    
    Provides two main capabilities:
    1. **Message Analysis** — NLP-based detection of scam SMS, emails, and messages
    2. **URL Scanning** — Feature-based detection of phishing URLs
    
    ⚠️ This service never visits submitted URLs. Only the URL string is analyzed.
    """,
    version="1.0.0",
    lifespan=lifespan
)

# ── CORS — allow calls from Spring Boot backend ──────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8080"],  # Spring Boot
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)

# ── Include routers ──────────────────────────────────────────────
app.include_router(
    message_analysis.router,
    prefix="/api/ml",
    tags=["Message Analysis"]
)
app.include_router(
    url_scanner.router,
    prefix="/api/ml",
    tags=["URL Scanner"]
)


# ── Health check ─────────────────────────────────────────────────
@app.get("/health", tags=["Health"])
def health_check():
    return {
        "status": "UP",
        "service": "ScamGraph ML Microservice",
        "version": "1.0.0",
        "message_model_loaded": message_classifier.is_loaded,
        "url_model_loaded": url_classifier.is_loaded
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
