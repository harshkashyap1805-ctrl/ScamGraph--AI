"""
Pydantic schemas for message analysis request/response.

Pydantic is FastAPI's data validation library.
When a request arrives, FastAPI automatically:
1. Parses the JSON body
2. Validates each field against these schemas
3. Returns 422 Unprocessable Entity if validation fails

This is equivalent to @Valid + DTOs in Spring Boot.
"""

from pydantic import BaseModel, Field, field_validator
from typing import Optional, List


class MessageAnalysisRequest(BaseModel):
    """
    Request body for POST /api/ml/analyze-message

    Example:
    {
        "content": "URGENT: Your HDFC account will be blocked. Click here to verify: http://fake.com/hdfc",
        "report_type": "SMS"
    }
    """
    content: str = Field(
        ...,                            # Required field
        min_length=1,
        max_length=10000,
        description="The message text to analyze"
    )
    report_type: Optional[str] = Field(
        default="SMS",
        description="Type: SMS, EMAIL, WHATSAPP, OTHER"
    )

    @field_validator('content')
    @classmethod
    def content_must_not_be_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError('Content cannot be empty or just whitespace')
        return v.strip()


class PatternDetection(BaseModel):
    """A single detected scam pattern."""
    pattern_code: str           # e.g., "URGENCY_LANGUAGE"
    pattern_name: str           # e.g., "Urgency Language"
    description: str            # e.g., "Contains urgent action demand"
    confidence: float           # 0.0 to 1.0


class MessageAnalysisResponse(BaseModel):
    """
    Response body for POST /api/ml/analyze-message

    Example:
    {
        "risk_score": 87.5,
        "risk_level": "CRITICAL",
        "ml_prediction": "SCAM",
        "ml_confidence": 0.93,
        "model_used": "random_forest_v1.0",
        "detected_patterns": [...],
        "risk_reasons": ["Contains urgent action demand", "Requests OTP code"],
        "extracted_indicators": {
            "urls": ["http://fake.com/hdfc"],
            "domains": ["fake.com"],
            "phones": [],
            "emails": []
        },
        "disclaimer": "This is an ML prediction, not a confirmed fraud verdict."
    }
    """
    risk_score: float = Field(ge=0.0, le=100.0)
    risk_level: str                 # LOW, MEDIUM, HIGH, CRITICAL
    ml_prediction: str              # SCAM, HAM, UNCERTAIN
    ml_confidence: float = Field(ge=0.0, le=1.0)
    model_used: str
    detected_patterns: List[PatternDetection]
    risk_reasons: List[str]
    extracted_indicators: dict
    disclaimer: str = "This is an ML prediction based on message patterns. It is not a confirmed fraud verdict. Human review is required before taking action."
    is_ml_prediction: bool = True   # Clearly flags this as ML output, not human-verified
