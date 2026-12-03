"""
url_scanner.py — FastAPI router for POST /api/ml/scan-url
"""

import logging
from fastapi import APIRouter, Request, HTTPException

from app.schemas.url_schema import UrlScanRequest, UrlScanResponse

logger = logging.getLogger(__name__)

router = APIRouter()


@router.post(
    "/scan-url",
    response_model=UrlScanResponse,
    summary="Scan a URL for phishing indicators",
    description="""
    Analyzes a URL string for phishing indicators using structural features.
    
    **IMPORTANT SECURITY NOTE:**
    This endpoint NEVER visits the submitted URL.
    Analysis is based solely on the URL string structure.
    
    **Features analyzed:**
    - URL length and structure
    - Presence of IP address instead of domain
    - Subdomain depth
    - Suspicious keywords in path
    - TLD risk profile
    - URL shortener detection
    - Protocol (HTTP vs HTTPS)
    """
)
async def scan_url(
    request_body: UrlScanRequest,
    request: Request
):
    logger.info(f"URL scan request: {request_body.url[:100]}...")

    try:
        classifier = request.app.state.url_classifier
        result = classifier.analyze(request_body.url)

        return UrlScanResponse(
            original_url=result["original_url"],
            domain=result.get("domain"),
            subdomain=result.get("subdomain"),
            tld=result.get("tld"),
            risk_score=result["risk_score"],
            risk_level=result["risk_level"],
            ml_prediction=result["ml_prediction"],
            ml_confidence=result["ml_confidence"],
            model_used=result["model_used"],
            url_features=result["url_features"],
            risk_reasons=result["risk_reasons"]
        )

    except Exception as e:
        logger.error(f"URL scan failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"URL scan failed: {str(e)}")
