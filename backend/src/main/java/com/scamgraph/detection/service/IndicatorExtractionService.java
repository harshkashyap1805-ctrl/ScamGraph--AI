package com.scamgraph.detection.service;

import com.scamgraph.detection.dto.ExtractedIndicators;
import com.scamgraph.detection.ml.ExtractionPatterns;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.regex.Matcher;

/**
 * Stateless service that extracts cyber-fraud indicators from raw text.
 *
 * <h2>Design principles</h2>
 * <ul>
 *   <li>All extraction methods are <em>pure</em> (no DB, no I/O) so that
 *       they can be unit-tested without Spring context.</li>
 *   <li>Results are de-duplicated and normalised before being returned.</li>
 *   <li>No live URL fetching ever occurs — the service only analyses
 *       the lexical content of the submitted text.</li>
 * </ul>
 *
 * <h2>Extraction order</h2>
 * <ol>
 *   <li>Extract full URLs first.</li>
 *   <li>Derive domains from those URLs.</li>
 *   <li>Also scan text for bare domain references.</li>
 *   <li>Extract IPv4 addresses (also captured from URL hosts).</li>
 *   <li>Extract phone numbers (Indian mobile + international E.164).</li>
 *   <li>Extract UPI VPAs.</li>
 *   <li>Flag shortened-URL domains as a separate sub-list.</li>
 * </ol>
 */
@Service
public class IndicatorExtractionService {

    // ─────────────────────────────────────────────────────────────────────────
    // Public API
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Main entry-point: extract all indicator types from {@code text}.
     *
     * @param text raw message or URL string; may be null or blank
     * @return {@link ExtractedIndicators} with de-duplicated, normalised values
     */
    public ExtractedIndicators extract(String text) {
        if (text == null || text.isBlank()) {
            return empty();
        }

        List<String> urls    = extractUrls(text);
        List<String> domains = extractDomains(text, urls);
        List<String> ips     = extractIps(text, urls);
        List<String> phones  = extractPhones(text);
        List<String> upiIds  = extractUpiIds(text);
        List<String> shortened = flagShortenedDomains(domains);

        return new ExtractedIndicators(urls, domains, phones, upiIds, ips, shortened);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // URL extraction
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Extract and normalise URLs from {@code text}.
     *
     * <p>Normalisation steps:
     * <ol>
     *   <li>Lowercase the scheme and host.</li>
     *   <li>Strip trailing punctuation that is unlikely to be part of the URL
     *       (commas, periods, closing parentheses/brackets).</li>
     *   <li>Prepend {@code http://} to bare {@code www.} references.</li>
     *   <li>De-duplicate preserving first-occurrence order.</li>
     * </ol>
     * </p>
     */
    public List<String> extractUrls(String text) {
        if (text == null || text.isBlank()) return List.of();

        LinkedHashSet<String> seen = new LinkedHashSet<>();
        Matcher m = ExtractionPatterns.URL.matcher(text);
        while (m.find()) {
            String raw = m.group(1) != null ? m.group(1) : m.group(2);
            if (raw == null) continue;
            String normalised = normaliseUrl(raw);
            if (!normalised.isBlank()) seen.add(normalised);
        }
        return List.copyOf(seen);
    }

    /**
     * Normalise a single URL string:
     * strip trailing punctuation, lowercase scheme+host, canonicalise www refs.
     */
    public String normaliseUrl(String raw) {
        if (raw == null) return "";
        // Strip surrounding whitespace
        String u = raw.strip();
        // Strip trailing punctuation that often trails a URL in prose
        u = u.replaceAll("[.,;:!?)>\\]]+$", "");
        // www.foo.com → http://www.foo.com
        if (u.toLowerCase().startsWith("www.")) {
            u = "http://" + u;
        }
        // Lowercase scheme and host only (path/query are case-sensitive)
        int slashSlash = u.indexOf("://");
        if (slashSlash >= 0) {
            int pathStart = u.indexOf('/', slashSlash + 3);
            if (pathStart < 0) {
                u = u.toLowerCase();
            } else {
                u = u.substring(0, pathStart).toLowerCase() + u.substring(pathStart);
            }
        }
        return u;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Domain extraction
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Extract and normalise domain names.
     *
     * <p>Sources:
     * <ul>
     *   <li>Host portions of extracted URLs.</li>
     *   <li>Bare domain references in the text (e.g. "visit secure-login.in").</li>
     * </ul>
     * Normalisation: lowercase, strip {@code www.} prefix, strip port suffix.</p>
     */
    public List<String> extractDomains(String text, List<String> urls) {
        LinkedHashSet<String> seen = new LinkedHashSet<>();

        // 1. From URL host parts
        for (String url : urls) {
            String host = extractHost(url);
            if (host != null && !host.isBlank()) {
                seen.add(normaliseDomain(host));
            }
        }

        // 2. Bare domain references in text (not already captured via URL)
        if (text != null && !text.isBlank()) {
            Matcher m = ExtractionPatterns.BARE_DOMAIN.matcher(text);
            while (m.find()) {
                String d = normaliseDomain(m.group(1));
                if (!d.isBlank()) seen.add(d);
            }
        }

        return List.copyOf(seen);
    }

    /**
     * Extract the host (and optional port) from a full URL string.
     * Returns null if the URL cannot be parsed.
     */
    public String extractHost(String url) {
        if (url == null) return null;
        Matcher m = ExtractionPatterns.DOMAIN_FROM_URL.matcher(url);
        return m.find() ? m.group(1) : null;
    }

    /**
     * Normalise a domain string:
     * lowercase, strip port, strip leading {@code www.}.
     */
    public String normaliseDomain(String raw) {
        if (raw == null) return "";
        String d = raw.strip().toLowerCase();
        // Remove port
        int colon = d.lastIndexOf(':');
        if (colon > 0) d = d.substring(0, colon);
        // Strip www.
        if (d.startsWith("www.")) d = d.substring(4);
        return d;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // IP address extraction
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Extract IPv4 addresses from text and URL hosts.
     * IP-in-URL (host is an IP, not a hostname) is a strong phishing signal.
     */
    public List<String> extractIps(String text, List<String> urls) {
        LinkedHashSet<String> seen = new LinkedHashSet<>();

        // IPs from URL hosts
        for (String url : urls) {
            String host = extractHost(url);
            if (host != null) {
                Matcher m = ExtractionPatterns.IPV4.matcher(host);
                if (m.find()) seen.add(m.group(1));
            }
        }

        // IPs anywhere in text
        if (text != null) {
            Matcher m = ExtractionPatterns.IPV4.matcher(text);
            while (m.find()) seen.add(m.group(1));
        }

        return List.copyOf(seen);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Phone number extraction
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Extract phone numbers and normalise them to E.164.
     *
     * <p>Indian mobiles are detected first (10-digit, starting 6-9).
     * International numbers (with {@code +} prefix, excluding +91) follow.</p>
     *
     * <p>E.164 format: {@code +<country-code><subscriber-number>}
     * with no spaces, hyphens, or parentheses.</p>
     */
    public List<String> extractPhones(String text) {
        if (text == null || text.isBlank()) return List.of();

        LinkedHashSet<String> seen = new LinkedHashSet<>();

        // Indian mobile numbers — pattern has 3 alternatives with groups 1/2/3
        Matcher indMatcher = ExtractionPatterns.PHONE_INDIA.matcher(text);
        while (indMatcher.find()) {
            // Pick whichever capturing group matched
            String digits = indMatcher.group(1) != null ? indMatcher.group(1)
                          : indMatcher.group(2) != null ? indMatcher.group(2)
                          : indMatcher.group(3);
            if (digits != null) {
                String e164 = normaliseIndianPhone(digits);
                if (e164 != null) seen.add(e164);
            }
        }

        // International (non-Indian) numbers
        Matcher intlMatcher = ExtractionPatterns.PHONE_INTERNATIONAL.matcher(text);
        while (intlMatcher.find()) {
            String e164 = normaliseInternationalPhone(intlMatcher.group(0));
            if (e164 != null) seen.add(e164);
        }

        return List.copyOf(seen);
    }

    /**
     * Normalise an Indian phone digit-string to E.164 ({@code +91XXXXXXXXXX}).
     *
     * <p>Callers (from {@link #extractPhones}) pass the already-captured digit group
     * from the pattern — which may still contain a separating hyphen in the middle
     * (e.g. {@code "98765-43210"}).  This method strips that separator and validates
     * the result.</p>
     *
     * @param raw 10-digit subscriber number, optionally with a single embedded hyphen
     * @return E.164 string or null if not a valid Indian mobile
     */
    public String normaliseIndianPhone(String raw) {
        if (raw == null) return null;
        // Strip separator characters (hyphen/space sometimes present in the group)
        String digits = raw.replaceAll("[^\\d]", "");

        if (digits.length() == 10 && digits.matches("[6-9]\\d{9}")) {
            return "+91" + digits;
        }
        return null;
    }

    /**
     * Normalise an international phone to E.164 by stripping non-digit chars
     * (preserving the leading {@code +}).
     * Returns null if the result is fewer than 7 or more than 15 digits.
     */
    public String normaliseInternationalPhone(String raw) {
        if (raw == null) return null;
        String stripped = "+" + raw.replaceAll("[^\\d]", "");
        // E.164: 1–3 digit country code + max 12 subscriber digits = 15 digits max
        int len = stripped.length() - 1; // exclude the '+'
        if (len < 7 || len > 15) return null;
        return stripped;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // UPI ID extraction
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Extract UPI VPAs (Virtual Payment Addresses) from text.
     * Returns lowercased, de-duplicated list.
     */
    public List<String> extractUpiIds(String text) {
        if (text == null || text.isBlank()) return List.of();

        LinkedHashSet<String> seen = new LinkedHashSet<>();
        Matcher m = ExtractionPatterns.UPI_ID.matcher(text);
        while (m.find()) {
            seen.add(m.group(0).toLowerCase());
        }
        return List.copyOf(seen);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Shortened URL detection
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Returns the subset of {@code domains} that are known URL shorteners.
     */
    public List<String> flagShortenedDomains(List<String> domains) {
        if (domains == null || domains.isEmpty()) return List.of();
        return domains.stream()
            .filter(ExtractionPatterns.SHORTENER_DOMAINS::contains)
            .toList();
    }

    /**
     * Returns {@code true} if the given domain is a known URL shortener.
     */
    public boolean isShortenedDomain(String domain) {
        return domain != null && ExtractionPatterns.SHORTENER_DOMAINS.contains(domain.toLowerCase());
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────────────────────

    private static ExtractedIndicators empty() {
        return new ExtractedIndicators(
            List.of(), List.of(), List.of(), List.of(), List.of(), List.of());
    }
}
