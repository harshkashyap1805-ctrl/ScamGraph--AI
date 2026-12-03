"""
message_analysis.py — FastAPI router for POST /api/ml/analyze-message

This is what Spring Boot calls when a user submits a message for analysis.
"""

import logging
from fastapi import APIRouter, Request, HTTPException

from app.schemas.message_schema import MessageAnalysisRequest, MessageAnalysisResponse, PatternDetection

logger = logging.getLogger(__name__)

router = APIRouter()


@router.post(
    "/analyze-message",
    response_model=MessageAnalysisResponse,
    summary="Analyze a message for scam indicators",
    description="""
    Performs NLP-based analysis on a submitted message text.
    
    **What it does:**
    - Preprocesses the text (clean, tokenize, normalize)
    - Runs the ML classifier (Random Forest or rule-based fallback)
    - Detects known scam patterns (urgency, OTP requests, impersonation)
    - Extracts indicators (URLs, domains, phone numbers, emails)
    - Returns a risk score (0-100) with explanations
    
    **What it does NOT do:**
    - Visit any URLs in the message
    - Store the message permanently (storage is handled by Spring Boot)
    - Make definitive fraud determinations
    """
)
async def analyze_message(
    request_body: MessageAnalysisRequest,
    request: Request
):
    """
    Analyze a text message for scam indicators.

    Called by Spring Boot's MLMicroserviceClient.
    """
    logger.info(f"Message analysis request (length: {len(request_body.content)} chars)")

    try:
        # Get the classifier from app state (loaded at startup)
        classifier = request.app.state.message_classifier

        # Run analysis
        result = classifier.analyze(request_body.content)

        # Build response
        patterns = [
            PatternDetection(
                pattern_code=p["pattern_code"],
                pattern_name=p["pattern_name"],
                description=p["description"],
                confidence=p["confidence"]
            )
            for p in result["detected_patterns"]
        ]

        return MessageAnalysisResponse(
            risk_score=result["risk_score"],
            risk_level=result["risk_level"],
            ml_prediction=result["ml_prediction"],
            ml_confidence=result["ml_confidence"],
            model_used=result["model_used"],
            detected_patterns=patterns,
            risk_reasons=result["risk_reasons"],
            extracted_indicators=result["extracted_indicators"]
        )

    except Exception as e:
        logger.error(f"Message analysis failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail=f"Analysis failed: {str(e)}"
        )
