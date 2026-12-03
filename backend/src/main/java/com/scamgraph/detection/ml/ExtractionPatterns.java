package com.scamgraph.detection.ml;

import java.util.Set;
import java.util.regex.Pattern;

/**
 * Centralised regex patterns used by IndicatorExtractionService.
 *
 * <p>All patterns are pre-compiled as static constants so they are
 * initialised once at class-load time and shared across all calls.
 * Methods that use them are pure (no side-effects, no I/O) and are
 * therefore easy to unit-test.</p>
 */
public final class ExtractionPatterns {

    private ExtractionPatterns() {}

    // ── URL ──────────────────────────────────────────────────────────────────
    /**
     * Matches http/https URLs including path, query-string and fragment.
     * Deliberately permissive: we want recall over precision here because
     * false-negatives (missed URLs) are worse than false-positives
     * (non-URL strings we can discard later).
     *
     * Handles:
     *  - http:// and https://
     *  - bare domains with www
     *  - IP addresses (v4)
     *  - optional port
     *  - path segments, query params, fragments
     *  - common URL-shortener patterns (bit.ly/xxx, tinyurl.com/xxx)
     *  - Punycode / IDN domains (xn--)
     */
    public static final Pattern URL = Pattern.compile(
        "(?i)\\b(https?://[^\\s<>\"'\\[\\]{}|\\\\^`]+)" +
        "|(?i)\\b(www\\.[a-z0-9\\-]{2,}\\.[a-z]{2,}(?:/[^\\s<>\"']*)?)",
        Pattern.CASE_INSENSITIVE
    );

    // ── Domain (extracted from a URL string) ─────────────────────────────────
    /**
     * Captures the host portion (including optional port) from a full URL.
     * Group 1 = scheme+authority; Group 2 = host.
     */
    public static final Pattern DOMAIN_FROM_URL = Pattern.compile(
        "(?i)https?://([^/?#\\s]+)"
    );

    // ── Standalone domain reference inside text (not in a URL) ───────────────
    /**
     * Matches bare domain/IP references that don't have a scheme prefix.
     * e.g. "visit secure-login.in for details"
     */
    public static final Pattern BARE_DOMAIN = Pattern.compile(
        "(?<![/@])\\b([a-z0-9](?:[a-z0-9\\-]{0,61}[a-z0-9])?" +
        "(?:\\.[a-z0-9](?:[a-z0-9\\-]{0,61}[a-z0-9])?)*" +
        "\\.(?:com|net|org|in|io|co|info|biz|xyz|tk|ml|ga|cf|gq|pw|" +
        "online|site|web|click|link|live|top|club|store|shop|app|" +
        "bank|secure|gov|edu|ac|uk|us|au|ca|de|fr|br|ru|cn|jp))\\b",
        Pattern.CASE_INSENSITIVE
    );

    // ── Indian mobile phone numbers ──────────────────────────────────────────
    /**
     * Matches Indian mobile numbers in various formats:
     *  - +91-9876543210  / +91 98765 43210
     *  - 0091-9876543210
     *  - 09876543210
     *  - 9876543210      (bare 10 digits, starts 6-9)
     *  - 98765-43210     (hyphen in middle)
     *
     * Pattern has two alternatives:
     *   Alt 1 — with explicit country-code prefix (+91/0091)
     *   Alt 2 — bare 10-digit number (must be preceded by non-digit)
     *
     * Indian mobiles start with 6, 7, 8, or 9.
     */
    public static final Pattern PHONE_INDIA = Pattern.compile(
        // Alt 1: explicit +91 / 0091 prefix
        "(?:\\+91|0091)[\\s\\-]?([6-9]\\d{4}[\\s\\-]?\\d{5})" +
        // Alt 2: leading 0 (STD trunk prefix) + 10 digits
        "|(?<![\\d])0([6-9]\\d{4}[\\s\\-]?\\d{5})(?![\\d])" +
        // Alt 3: bare 10 digits, not preceded or followed by another digit
        "|(?<![\\d])([6-9]\\d{4}[\\s\\-]?\\d{5})(?![\\d])"
    );

    /**
     * Wider E.164 international pattern for non-Indian numbers.
     * Matches +1-800-555-0123, +44 7911 123456, etc.
     * Requires the + prefix to disambiguate from random digit sequences.
     */
    public static final Pattern PHONE_INTERNATIONAL = Pattern.compile(
        "\\+(?!91)([1-9]\\d{0,2})[\\s\\-]?(?:\\(?\\d{1,4}\\)?[\\s\\-]?){2,4}\\d{2,4}(?![\\d])"
    );

    // ── UPI ID ───────────────────────────────────────────────────────────────
    /**
     * UPI VPA format: localpart@handle
     *
     * Local part: alphanumeric, dots, hyphens, underscores (3–256 chars)
     * Handle    : alphanumeric PSP handles registered with NPCI
     *             e.g. okaxis, okicici, okhdfcbank, paytm, ybl, upi, ...
     *
     * Full VPA regex follows the NPCI VPA specification.
     */
    public static final Pattern UPI_ID = Pattern.compile(
        "(?i)\\b([a-z0-9][a-z0-9._\\-]{2,255})" +
        "@(okaxis|okicici|okhdfcbank|oksbi|paytm|ybl|ibl|axl|" +
        "upi|apl|abfspay|airtel|aubank|barodampay|centralbank|" +
        "citi|cmsidfc|cnrb|cosb|dbs|dcb|dlb|eazypay|equitas|" +
        "esselpayx|fbl|federal|finobank|hdfcbank|hsbc|icici|" +
        "idbi|idfc|ikwik|idfcbank|imobile|indus|jkb|jsb|juspay|" +
        "karb|kotak|kvb|lime|lvb|mahb|myicici|nsdl|obc|postbank|" +
        "ptaxis|pthdfc|ptsbi|rbl|sbi|sc|scbl|shriramhfl|sib|" +
        "timecosmos|tjsb|ubi|uboi|uco|unionbank|utbi|utkofbank|" +
        "vijb|waaxis|wahdfcbank|waobc|yapl|yesbank)\\b"
    );

    // ── IPv4 address ─────────────────────────────────────────────────────────
    /**
     * Matches bare IPv4 addresses (not inside a valid domain).
     * Also detects IP-in-URL (host part is an IP rather than a hostname).
     */
    public static final Pattern IPV4 = Pattern.compile(
        "(?<![.\\d])" +
        "((?:(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}" +
        "(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?))" +
        "(?![.\\d])"
    );

    // ── Shortened URL domains ─────────────────────────────────────────────────
    /**
     * Well-known URL shortener domains.
     * Used to flag "shortened URL" in the Smart Explanation.
     */
    public static final Set<String> SHORTENER_DOMAINS = Set.of(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
        "is.gd", "buff.ly", "adf.ly", "short.io", "tiny.cc",
        "rb.gy", "cutt.ly", "shorturl.at", "smarturl.it",
        "bl.ink", "tiny.pl", "clck.ru", "bc.vc", "u.to",
        "v.gd", "s.id", "bitly.com", "trib.al", "tr.im"
    );

    // ── Suspicious TLDs ───────────────────────────────────────────────────────
    /**
     * TLDs disproportionately used in phishing / free-hosting abuse.
     */
    public static final Set<String> SUSPICIOUS_TLDS = Set.of(
        "tk", "ml", "ga", "cf", "gq",        // Freenom free TLDs
        "pw", "top", "click", "link",         // common abuse
        "xyz", "online", "site", "live",      // over-represented in scams
        "loan", "win", "racing", "review",
        "trade", "stream", "download",
        "accountant", "science", "faith",
        "party", "date", "men", "work"
    );

    // ── Brand impersonation keywords ──────────────────────────────────────────
    /**
     * Common brand names that appear in fraudulent domains/text.
     * Used for the "brand impersonation" explanation.
     */
    public static final Set<String> BRAND_KEYWORDS = Set.of(
        "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "boi", "canara",
        "paytm", "phonepe", "googlepay", "gpay", "bhim", "upi",
        "amazon", "flipkart", "myntra", "snapdeal",
        "irctc", "uidai", "aadhar", "aadhaar",
        "income", "incometax", "gst", "epfo",
        "whatsapp", "telegram", "instagram", "facebook",
        "apple", "microsoft", "google", "netflix",
        "jio", "airtel", "bsnl", "vodafone", "vi",
        "ola", "uber", "swiggy", "zomato",
        "lottery", "prize", "reward", "winner", "refund"
    );
}
