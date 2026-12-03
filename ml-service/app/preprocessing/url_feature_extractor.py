"""
url_feature_extractor.py — Extracts numeric features from URL strings.

WHY URL FEATURES?
ML models work with numbers, not raw text. We convert a URL string
into ~20 numeric features that the model uses for classification.

The features capture patterns that distinguish phishing URLs from legitimate ones:
- Legitimate: https://www.hdfc bank.com/login  → short, real domain, HTTPS
- Phishing:   http://192.168.1.1/hdfc-verify   → IP address, no HTTPS, long path

IMPORTANT: We NEVER send HTTP requests to these URLs.
All features are extracted from the URL string itself.
"""

import re
import math
import logging
from urllib.parse import urlparse
from typing import Dict, Any, Tuple, Optional

logger = logging.getLogger(__name__)

# URL shortener domains — their presence suggests the real URL is hidden
URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
    'buff.ly', 'rebrand.ly', 'short.link', 'tiny.cc', 'clck.ru'
}

# Suspicious keywords often found in phishing paths/parameters
SUSPICIOUS_KEYWORDS = [
    'secure', 'account', 'update', 'confirm', 'verify', 'login', 'signin',
    'bank', 'payment', 'paypal', 'ebay', 'amazon', 'apple', 'microsoft',
    'google', 'otp', 'kyc', 'reward', 'prize', 'winner', 'lottery',
    'claim', 'urgent', 'limited', 'expire', 'blocked', 'suspended',
    'credential', 'password', 'submit', 'form', 'free', 'bonus'
]

# TLD risk scores — some TLDs are more frequently abused
# 0.0 = low risk, 1.0 = high risk
TLD_RISK_SCORES = {
    '.com': 0.1, '.org': 0.1, '.edu': 0.05, '.gov': 0.05, '.net': 0.15,
    '.io': 0.2, '.co': 0.25, '.info': 0.4, '.biz': 0.4, '.xyz': 0.5,
    '.tk': 0.7, '.ml': 0.6, '.ga': 0.6, '.cf': 0.65, '.gq': 0.7,
    '.top': 0.5, '.click': 0.55, '.link': 0.4, '.site': 0.35,
    '.online': 0.35, '.store': 0.3, '.shop': 0.3
}


def extract_domain_parts(url: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Extract domain, subdomain, and TLD from a URL.

    Returns:
        (domain, subdomain, tld)
        e.g., "http://secure.fakehdfcbank.com/login" → ("fakehdfcbank.com", "secure", ".com")
    """
    try:
        # Ensure URL has a scheme for urlparse to work correctly
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url

        parsed = urlparse(url)
        hostname = parsed.netloc.lower()

        # Remove port if present (e.g., example.com:8080)
        hostname = hostname.split(':')[0]

        if not hostname:
            return None, None, None

        parts = hostname.split('.')

        if len(parts) >= 2:
            tld = '.' + parts[-1]
            domain = parts[-2] + tld
            subdomain = '.'.join(parts[:-2]) if len(parts) > 2 else None
            return domain, subdomain, tld

        return hostname, None, None
    except Exception as e:
        logger.debug(f"Could not parse URL domain: {e}")
        return None, None, None


def calculate_shannon_entropy(text: str) -> float:
    """
    Calculate Shannon entropy of a string.
    High entropy = random-looking strings often found in phishing URLs.
    Low entropy = readable human-written URLs.

    Example:
        "loginpage"  → entropy ≈ 2.9 (normal)
        "a3f9x2k7m1" → entropy ≈ 3.3 (suspicious)
    """
    if not text:
        return 0.0
    freq = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1
    entropy = -sum(
        (count / len(text)) * math.log2(count / len(text))
        for count in freq.values()
    )
    return round(entropy, 4)


def extract_url_features(url: str) -> Dict[str, Any]:
    """
    Extract all numeric features from a URL string.

    Args:
        url: the URL string to analyze

    Returns:
        Dictionary of features (all numbers or booleans)
    """
    # Ensure scheme for parsing
    url_for_parse = url if url.startswith(('http://', 'https://')) else 'http://' + url

    try:
        parsed = urlparse(url_for_parse)
    except Exception:
        parsed = None

    hostname = (parsed.netloc or '').lower().split(':')[0] if parsed else ''
    path = (parsed.path or '') if parsed else ''
    query = (parsed.query or '') if parsed else ''
    full_url_lower = url.lower()

    domain, subdomain, tld = extract_domain_parts(url)

    # ── Basic length features ─────────────────────────────────────
    url_length = len(url)
    domain_length = len(domain) if domain else 0
    path_length = len(path)

    # ── Character count features ──────────────────────────────────
    num_dots = url.count('.')
    num_hyphens = url.count('-')
    num_underscores = url.count('_')
    num_slashes = url.count('/')
    num_at_symbols = url.count('@')    # @symbol in URL is a phishing trick
    num_question_marks = url.count('?')
    num_equal_signs = url.count('=')
    num_ampersands = url.count('&')

    # ── Digit features ────────────────────────────────────────────
    digits_in_domain = sum(1 for c in hostname if c.isdigit())
    total_chars = max(len(url), 1)
    digit_ratio = round(sum(1 for c in url if c.isdigit()) / total_chars, 4)

    # ── Boolean features ──────────────────────────────────────────
    # IP address in URL — very suspicious (legitimate banks use domain names)
    has_ip = bool(re.search(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', hostname))

    has_https = url.startswith('https://')
    has_www = 'www.' in full_url_lower

    # Unusual characters that shouldn't appear in legitimate URLs
    has_unusual = bool(re.search(r'[%@;!~`\'^]', url))

    # Count subdomain depth (e.g., "a.b.c.example.com" = depth 3)
    subdomain_depth = len(subdomain.split('.')) if subdomain else 0

    # ── Keyword features ─────────────────────────────────────────
    num_suspicious = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in full_url_lower)

    # ── URL shortener detection ───────────────────────────────────
    uses_shortener = domain in URL_SHORTENERS if domain else False

    # ── TLD risk score ────────────────────────────────────────────
    tld_risk = TLD_RISK_SCORES.get(tld, 0.2) if tld else 0.2

    # ── Entropy of domain (high = suspicious random-looking domain) ─
    entropy = calculate_shannon_entropy(hostname)

    return {
        "url_length": url_length,
        "domain_length": domain_length,
        "num_dots": num_dots,
        "num_hyphens": num_hyphens,
        "num_underscores": num_underscores,
        "num_slashes": num_slashes,
        "num_at_symbols": num_at_symbols,
        "num_question_marks": num_question_marks,
        "num_equal_signs": num_equal_signs,
        "num_ampersands": num_ampersands,
        "num_digits_in_domain": digits_in_domain,
        "digit_ratio": digit_ratio,
        "has_ip_address": has_ip,
        "has_https": has_https,
        "has_www": has_www,
        "subdomain_depth": subdomain_depth,
        "path_length": path_length,
        "num_suspicious_keywords": num_suspicious,
        "uses_url_shortener": uses_shortener,
        "tld_risk_score": tld_risk,
        "has_unusual_characters": has_unusual,
        "entropy": entropy
    }
