"""
Pydantic schemas for URL scanner request/response.
"""

from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict, Any
import re


class UrlScanRequest(BaseModel):
    """
    Request body for POST /api/ml/scan-url

    SECURITY: We NEVER visit this URL. Only the string is analyzed.
    """
    url: str = Field(..., min_length=1, max_length=2000, description="URL to scan (string analysis only)")

    @field_validator('url')
    @classmethod
    def url_must_be_string(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError('URL cannot be empty')
        # Basic format check — just verify it looks like a URL
        if not (v.startswith('http://') or v.startswith('https://') or
                v.startswith('www.') or '.' in v):
            raise ValueError('URL does not appear to be a valid URL format')
        return v


class UrlFeatures(BaseModel):
    """All extracted URL features used by the ML model."""
    url_length: int
    domain_length: int
    num_dots: int
    num_hyphens: int
    num_underscores: int
    num_slashes: int
    num_at_symbols: int
    num_question_marks: int
    num_equal_signs: int
    num_ampersands: int
    num_digits_in_domain: int
    digit_ratio: float
    has_ip_address: bool
    has_https: bool
    has_www: bool
    subdomain_depth: int
    path_length: int
    num_suspicious_keywords: int
    uses_url_shortener: bool
    tld_risk_score: float          # 0.0 (safe) to 1.0 (risky)
    has_unusual_characters: bool
    entropy: float                  # Shannon entropy — high entropy = suspicious


class UrlScanResponse(BaseModel):
    """
    Response body for POST /api/ml/scan-url
    """
    original_url: str
    domain: Optional[str]
    subdomain: Optional[str]
    tld: Optional[str]
    risk_score: float = Field(ge=0.0, le=100.0)
    risk_level: str
    ml_prediction: str              # PHISHING, LEGITIMATE, UNCERTAIN
    ml_confidence: float = Field(ge=0.0, le=1.0)
    model_used: str
    url_features: Dict[str, Any]
    risk_reasons: List[str]
    disclaimer: str = "URL analysis is based on structural features only. The URL was NOT visited. This is not a definitive verdict."
    is_ml_prediction: bool = True
