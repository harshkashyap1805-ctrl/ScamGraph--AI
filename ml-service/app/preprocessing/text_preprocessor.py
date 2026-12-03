"""
text_preprocessor.py — Cleans and normalizes text for NLP analysis.

Steps:
1. Lowercase
2. Remove special characters (keep letters, numbers, spaces)
3. Remove extra whitespace
4. Tokenize (split into words)
5. Remove stopwords (common words like "the", "is", "at")
6. Lemmatize (reduce words to base form: "clicking" → "click")
7. Rejoin into clean string for TF-IDF

WHY PREPROCESSING MATTERS:
"URGENT! Click HERE to VERIFY!!!" and "urgent click here verify"
represent the same concept. Without preprocessing, the ML model
treats them as completely different inputs.

TF-IDF (Term Frequency-Inverse Document Frequency):
Converts text to numbers. Words that appear often in scam messages
but rarely in normal messages get high scores.
"""

import re
import logging
from typing import List, Tuple

logger = logging.getLogger(__name__)

# Try to import NLTK — if not available, use simple fallbacks
try:
    import nltk
    from nltk.corpus import stopwords
    from nltk.stem import WordNetLemmatizer
    from nltk.tokenize import word_tokenize

    # Download required NLTK data files (only downloads if not already present)
    nltk.download('stopwords', quiet=True)
    nltk.download('wordnet', quiet=True)
    nltk.download('punkt', quiet=True)
    nltk.download('punkt_tab', quiet=True)

    NLTK_AVAILABLE = True
    STOP_WORDS = set(stopwords.words('english'))
    lemmatizer = WordNetLemmatizer()
    logger.info("NLTK loaded successfully.")
except ImportError:
    NLTK_AVAILABLE = False
    STOP_WORDS = {'a', 'an', 'the', 'is', 'are', 'was', 'were', 'be', 'been',
                  'being', 'have', 'has', 'had', 'do', 'does', 'did', 'will',
                  'would', 'could', 'should', 'may', 'might', 'shall', 'can',
                  'to', 'of', 'in', 'for', 'on', 'with', 'at', 'by', 'from'}
    logger.warning("NLTK not available. Using simple fallback preprocessing.")


def preprocess_text(text: str) -> str:
    """
    Clean and normalize text for ML processing.

    Args:
        text: raw message text

    Returns:
        preprocessed string ready for TF-IDF vectorization
    """
    if not text:
        return ""

    # Step 1: Lowercase
    text = text.lower()

    # Step 2: Remove URLs (we extract them separately — don't let them confuse the model)
    text = re.sub(r'http[s]?://\S+', ' url_token ', text)
    text = re.sub(r'www\.\S+', ' url_token ', text)

    # Step 3: Remove email addresses
    text = re.sub(r'\S+@\S+', ' email_token ', text)

    # Step 4: Normalize phone numbers
    text = re.sub(r'[\+]?[0-9]{10,13}', ' phone_token ', text)

    # Step 5: Remove special characters but keep spaces
    text = re.sub(r'[^a-zA-Z0-9\s]', ' ', text)

    # Step 6: Remove extra whitespace
    text = re.sub(r'\s+', ' ', text).strip()

    if NLTK_AVAILABLE:
        try:
            # Step 7: Tokenize
            tokens = word_tokenize(text)
            # Step 8: Remove stopwords and lemmatize
            tokens = [
                lemmatizer.lemmatize(token)
                for token in tokens
                if token not in STOP_WORDS and len(token) > 1
            ]
            return ' '.join(tokens)
        except Exception:
            pass  # Fall through to simple version

    # Simple fallback: just split on whitespace and remove stopwords
    tokens = [w for w in text.split() if w not in STOP_WORDS and len(w) > 1]
    return ' '.join(tokens)


# ── Scam pattern detection ────────────────────────────────────────
# These are hand-crafted patterns based on known scam message characteristics.
# They complement the ML model by providing explainable rule-based detections.
# IMPORTANT: These are heuristics, not definitive rules.

SCAM_PATTERNS = {
    "URGENCY_LANGUAGE": {
        "name": "Urgency Language",
        "keywords": [
            "urgent", "immediate", "immediately", "expire", "expires", "expired",
            "last chance", "act now", "hurry", "limited time", "deadline",
            "account blocked", "account suspended", "account will be",
            "within 24 hours", "within 48 hours", "today only"
        ],
        "description": "Contains urgent language designed to pressure quick action"
    },
    "OTP_REQUEST": {
        "name": "OTP/PIN Request",
        "keywords": [
            "otp", "one time password", "one-time password", "pin",
            "verification code", "security code", "confirm code",
            "enter code", "share the code", "do not share"
        ],
        "description": "Requests OTP or PIN code (legitimate services never ask for this via SMS)"
    },
    "IMPERSONATION_BANK": {
        "name": "Bank/Financial Impersonation",
        "keywords": [
            "bank", "hdfc", "sbi", "icici", "axis", "kotak", "pnb",
            "credit card", "debit card", "net banking", "account",
            "kyc", "know your customer", "atm", "transaction"
        ],
        "description": "Impersonates a bank or financial institution"
    },
    "IMPERSONATION_GOVT": {
        "name": "Government/Authority Impersonation",
        "keywords": [
            "government", "income tax", "police", "court", "legal notice",
            "arrest", "warrant", "customs", "irs", "cbdt", "uidai", "aadhar"
        ],
        "description": "Impersonates government authority to intimidate"
    },
    "PAYMENT_DEMAND": {
        "name": "Payment/Money Request",
        "keywords": [
            "pay", "payment", "transfer", "send money", "wire transfer",
            "rupees", "rs.", "upi", "paytm", "gpay", "phonepe",
            "wallet", "cash prize", "lottery", "won", "winner",
            "claim reward", "free gift"
        ],
        "description": "Contains payment demand or financial incentive"
    },
    "CREDENTIAL_HARVEST": {
        "name": "Credential Harvesting",
        "keywords": [
            "login", "password", "username", "user id", "verify",
            "update your", "confirm your", "re-enter", "click link",
            "tap here", "click here", "visit"
        ],
        "description": "Attempts to harvest login credentials or personal information"
    },
    "SUSPICIOUS_URL": {
        "name": "Suspicious URL Present",
        "keywords": ["http://", "https://", "bit.ly", "tinyurl", "t.co", "goo.gl"],
        "description": "Contains a URL (manual inspection recommended)"
    }
}


def detect_scam_patterns(text: str) -> List[dict]:
    """
    Check text against known scam patterns.

    Returns:
        List of detected patterns with confidence scores
    """
    text_lower = text.lower()
    detected = []

    for pattern_code, pattern_info in SCAM_PATTERNS.items():
        matched_keywords = [
            kw for kw in pattern_info["keywords"]
            if kw in text_lower
        ]
        if matched_keywords:
            # Confidence scales with number of matched keywords (capped at 1.0)
            confidence = min(1.0, len(matched_keywords) * 0.3)
            detected.append({
                "pattern_code": pattern_code,
                "pattern_name": pattern_info["name"],
                "description": pattern_info["description"],
                "confidence": round(confidence, 2),
                "matched_keywords": matched_keywords[:3]  # top 3 matches
            })

    return detected


def extract_indicators_from_text(text: str) -> dict:
    """
    Extract URLs, domains, phone numbers, and email addresses from text.
    These become ThreatIndicators in the database for graph building.
    """
    # URL extraction
    urls = re.findall(r'http[s]?://[^\s<>"{}|\\^`\[\]]+', text)
    urls += re.findall(r'www\.[^\s<>"{}|\\^`\[\]]+', text)

    # Domain extraction from URLs
    domains = []
    for url in urls:
        match = re.search(r'(?:https?://)?(?:www\.)?([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', url)
        if match:
            domains.append(match.group(1).lower())

    # Phone number extraction (Indian and international formats)
    phones = re.findall(r'(?:\+?91[-\s]?)?[6-9]\d{9}', text)
    phones += re.findall(r'\+\d{1,3}[-\s]?\d{6,12}', text)
    # Normalize: remove spaces and dashes
    phones = [re.sub(r'[\s-]', '', p) for p in phones]

    # Email extraction
    emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', text)

    return {
        "urls": list(set(urls)),
        "domains": list(set(domains)),
        "phones": list(set(phones)),
        "emails": [e.lower() for e in set(emails)]
    }
