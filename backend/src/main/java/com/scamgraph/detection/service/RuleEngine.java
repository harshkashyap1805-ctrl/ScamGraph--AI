package com.scamgraph.detection.service;

import com.scamgraph.detection.dto.ExtractedIndicators;
import com.scamgraph.detection.ml.UrlFeatureExtractor;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.regex.Pattern;

/**
 * Evaluates a fixed catalogue of rule-based signals against text and/or URL
 * features and returns an ordered {@link List}&lt;{@link RuleSignal}&gt;.
 *
 * <p>Each signal has a name, weight (contribution to the rule score, 0–100),
 * and severity.  Signals are purely lexical — no live network calls.</p>
 *
 * <h3>Rule catalogue</h3>
 * <ul>
 *   <li><b>TEXT rules</b> (applied to raw message text)</li>
 *   <li><b>URL rules</b>  (applied to URL feature vectors)</li>
 *   <li><b>INDICATOR rules</b> (applied to extracted indicator sets)</li>
 * </ul>
 */
@Service
public class RuleEngine {

    // ── Urgency / pressure phrases ────────────────────────────────────────────
    private static final Pattern URGENCY = Pattern.compile(
        "(?i)\\b(urgent|immediately|right now|last chance|act now|expire[sd]?|" +
        "within \\d+ hours?|blocked|suspended|deactivated|arrested|freeze|frozen|" +
        "penalty|deadline|today only|limited time|don'?t ignore|warning|alert)\\b"
    );

    // ── Prize / lottery bait ─────────────────────────────────────────────────
    private static final Pattern PRIZE = Pattern.compile(
        "(?i)\\b(won|winner|congratulations|prize|lottery|lucky draw|reward|" +
        "selected|cashback|free|gift|bonus|lucky number|claim now|bumper prize)\\b"
    );

    // ── Credential / OTP solicitation ────────────────────────────────────────
    private static final Pattern CREDENTIAL_ASK = Pattern.compile(
        "(?i)\\b(share your (otp|pin|password|cvv)|enter otp|" +
        "verify (your )?(account|identity|kyc|details)|" +
        "submit (your )?(aadhar|pan|bank|card|details)|" +
        "provide (your )?(password|credentials|account number))\\b"
    );

    // ── Money request / transfer ─────────────────────────────────────────────
    private static final Pattern MONEY_REQUEST = Pattern.compile(
        "(?i)\\b(pay (rs\\.?|₹|inr)?\\s*\\d|transfer|send money|" +
        "deposit|registration fee|processing fee|advance fee|" +
        "pay to claim|payment required|pay now)\\b"
    );

    // ── Impersonation of authority ────────────────────────────────────────────
    private static final Pattern AUTHORITY = Pattern.compile(
        "(?i)\\b(cbi|rbi|income tax|court|police|cyber crime|" +
        "government|ministry|trai|epfo|uidai|sebi|nabard|" +
        "legal notice|arrest|case registered|fir|summons)\\b"
    );

    // ── Personal data request ─────────────────────────────────────────────────
    private static final Pattern PERSONAL_DATA = Pattern.compile(
        "(?i)\\b(aadhar|aadhaar|pan card|passport|dob|date of birth|" +
        "bank account number|ifsc|atm (pin|card number)|" +
        "credit card|debit card number|cvv|card expiry)\\b"
    );

    // ── KYC manipulation ─────────────────────────────────────────────────────
    private static final Pattern KYC = Pattern.compile(
        "(?i)\\b(kyc|know your customer|kyc (pending|update|expire|" +
        "incomplete|verification|required)|update (your )?(kyc|documents))\\b"
    );

    // ── Package / result ─────────────────────────────────────────────────────

    public record RuleSignal(String name, int weight, Reason.Severity severity,
                             String explanationText) {}

    // ── API ───────────────────────────────────────────────────────────────────

    /**
     * Evaluate text-based rule signals against raw message text.
     */
    public List<RuleSignal> evaluateText(String text) {
        if (text == null || text.isBlank()) return List.of();
        List<RuleSignal> signals = new ArrayList<>();

        if (URGENCY.matcher(text).find())
            signals.add(new RuleSignal("URGENCY_LANGUAGE", 20,
                Reason.Severity.HIGH,
                "Contains urgency or threat language designed to pressure the recipient"));

        if (PRIZE.matcher(text).find())
            signals.add(new RuleSignal("PRIZE_BAIT", 18,
                Reason.Severity.HIGH,
                "Uses prize/lottery/cashback bait — a classic social-engineering tactic"));

        if (CREDENTIAL_ASK.matcher(text).find())
            signals.add(new RuleSignal("CREDENTIAL_SOLICITATION", 25,
                Reason.Severity.CRITICAL,
                "Explicitly asks for OTP, PIN, password or sensitive credentials"));

        if (MONEY_REQUEST.matcher(text).find())
            signals.add(new RuleSignal("MONEY_REQUEST", 22,
                Reason.Severity.HIGH,
                "Requests a payment or money transfer — often a fraud precursor"));

        if (AUTHORITY.matcher(text).find())
            signals.add(new RuleSignal("AUTHORITY_IMPERSONATION", 20,
                Reason.Severity.HIGH,
                "Impersonates government, law enforcement or regulatory authority"));

        if (PERSONAL_DATA.matcher(text).find())
            signals.add(new RuleSignal("PERSONAL_DATA_REQUEST", 18,
                Reason.Severity.HIGH,
                "Asks for sensitive personal identifiers (Aadhaar, PAN, card details)"));

        if (KYC.matcher(text).find())
            signals.add(new RuleSignal("KYC_MANIPULATION", 15,
                Reason.Severity.MEDIUM,
                "Falsely claims KYC is pending or expired to harvest data"));

        return signals;
    }

    /**
     * Evaluate URL-based rule signals against a pre-computed feature vector.
     *
     * @param features output of {@link UrlFeatureExtractor#extract(String)}
     * @param url      original URL string (for brand-keyword check context)
     */
    public List<RuleSignal> evaluateUrl(double[] features, String url) {
        List<RuleSignal> signals = new ArrayList<>();
        if (features == null || features.length < UrlFeatureExtractor.FEATURE_COUNT)
            return signals;

        // f[6]: IP host
        if (features[6] == 1.0)
            signals.add(new RuleSignal("IP_AS_HOST", 25,
                Reason.Severity.CRITICAL,
                "URL uses a raw IP address as host — bypasses domain trust entirely"));

        // f[10]: suspicious TLD
        if (features[10] == 1.0)
            signals.add(new RuleSignal("SUSPICIOUS_TLD", 20,
                Reason.Severity.HIGH,
                "Domain uses a free/abused TLD (tk, ml, cf, gq, xyz, etc.)"));

        // f[11]: shortened domain
        if (features[11] == 1.0)
            signals.add(new RuleSignal("SHORTENED_URL", 15,
                Reason.Severity.MEDIUM,
                "URL is from a known shortener service — the real destination is hidden"));

        // f[12]: brand keyword
        if (features[12] == 1.0)
            signals.add(new RuleSignal("BRAND_IMPERSONATION", 22,
                Reason.Severity.HIGH,
                "Domain or path contains a known brand name (SBI, HDFC, Paytm, etc.) "
                + "suggesting impersonation"));

        // f[7] = 0: HTTP not HTTPS
        if (features[7] == 0.0)
            signals.add(new RuleSignal("NO_HTTPS", 10,
                Reason.Severity.MEDIUM,
                "URL uses plain HTTP — no transport-layer encryption"));

        // f[5]: @ symbol
        if (features[5] == 1.0)
            signals.add(new RuleSignal("AT_IN_URL", 20,
                Reason.Severity.HIGH,
                "'@' in URL tricks browsers into treating left side as credentials"));

        // f[8]: non-standard port
        if (features[8] == 1.0)
            signals.add(new RuleSignal("NON_STD_PORT", 10,
                Reason.Severity.MEDIUM,
                "URL contains a non-standard port number"));

        // f[9]: deep subdomain
        if (features[9] > 2)
            signals.add(new RuleSignal("DEEP_SUBDOMAIN", 12,
                Reason.Severity.MEDIUM,
                "URL has deeply nested subdomains (" + (int) features[9]
                + " levels) — often used to fake legitimate-looking URLs"));

        // f[0]: very long URL
        if (features[0] > 100)
            signals.add(new RuleSignal("LONG_URL", 8,
                Reason.Severity.LOW,
                "URL is unusually long (" + (int) features[0] + " chars) — may be obfuscating path"));

        // f[4]: high digit ratio
        if (features[4] > 0.3)
            signals.add(new RuleSignal("HIGH_DIGIT_RATIO", 8,
                Reason.Severity.LOW,
                "URL contains many digits (" + Math.round(features[4] * 100)
                + "%) — typical of randomly generated scam domains"));

        return signals;
    }

    /**
     * Evaluate indicator-based rule signals.
     *
     * @param indicators extracted from the text/URL
     */
    public List<RuleSignal> evaluateIndicators(ExtractedIndicators indicators) {
        if (indicators == null) return List.of();
        List<RuleSignal> signals = new ArrayList<>();

        if (!indicators.ips().isEmpty())
            signals.add(new RuleSignal("BARE_IP_ADDRESS", 15,
                Reason.Severity.HIGH,
                "Raw IP address (" + indicators.ips().get(0) + ") detected in content"));

        if (!indicators.upiIds().isEmpty())
            signals.add(new RuleSignal("UPI_ID_PRESENT", 10,
                Reason.Severity.MEDIUM,
                "UPI payment ID detected — verify before sending any money"));

        if (!indicators.shortenedDomains().isEmpty())
            signals.add(new RuleSignal("SHORTENED_DOMAIN_IN_TEXT", 12,
                Reason.Severity.MEDIUM,
                "Shortened URL domain (" + indicators.shortenedDomains().get(0)
                + ") found — real destination concealed"));

        // Multiple domains in a single message is a phishing cluster signal
        if (indicators.domains().size() > 2)
            signals.add(new RuleSignal("MULTIPLE_DOMAINS", 10,
                Reason.Severity.MEDIUM,
                "Message contains " + indicators.domains().size()
                + " different domains — unusual for legitimate communication"));

        return signals;
    }

    /**
     * Compute the total rule score (0–100) from a list of signals.
     * Signals are additive but capped at 100.
     */
    public int computeRuleScore(List<RuleSignal> signals) {
        int total = 0;
        for (RuleSignal s : signals) total += s.weight();
        return Math.min(100, total);
    }
}
