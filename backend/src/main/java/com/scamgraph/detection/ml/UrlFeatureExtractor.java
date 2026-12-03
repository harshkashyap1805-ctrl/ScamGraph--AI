package com.scamgraph.detection.ml;

import java.util.*;

/**
 * Extracts a fixed 15-dimensional numeric feature vector from a URL string.
 *
 * <p>No live fetching occurs — only lexical / structural analysis.</p>
 *
 * <h3>Feature index map</h3>
 * <pre>
 *  0  urlLength          total character count of the URL
 *  1  domainLength       character count of the host/domain part
 *  2  dotCount           number of dots in the full URL
 *  3  hyphenCount        number of hyphens in the host
 *  4  digitRatio         fraction of digits in the URL (0.0–1.0)
 *  5  atSymbol           1.0 if '@' appears in URL (credential phish)
 *  6  hasIpHost          1.0 if the host is an IPv4 address
 *  7  isHttps            1.0 if scheme is https
 *  8  hasPort            1.0 if a non-standard port is present
 *  9  subdomainDepth     number of labels in the host - 2 (≥0)
 * 10  suspiciousTld      1.0 if TLD is in the suspicious-TLD list
 * 11  shortenedDomain    1.0 if host is a known URL shortener
 * 12  brandKeyword       1.0 if host or path contains a brand keyword
 * 13  pathDepth          number of path segments (slashes after the host)
 * 14  specialCharCount   count of special chars (% ! = & ; ~ |) in full URL
 * </pre>
 *
 * <p>All methods are pure static — no state, fully unit-testable.</p>
 */
public final class UrlFeatureExtractor {

    public static final int FEATURE_COUNT = 15;

    /** Feature names in index order (for logging / explanation). */
    public static final String[] FEATURE_NAMES = {
        "urlLength", "domainLength", "dotCount", "hyphenCount",
        "digitRatio", "atSymbol", "hasIpHost", "isHttps",
        "hasPort", "subdomainDepth", "suspiciousTld", "shortenedDomain",
        "brandKeyword", "pathDepth", "specialCharCount"
    };

    private static final java.util.regex.Pattern IP_HOST = java.util.regex.Pattern.compile(
        "^((?:(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?))(?::\\d+)?$"
    );
    private static final java.util.regex.Pattern NON_STD_PORT = java.util.regex.Pattern.compile(
        ":(\\d+)(?:/|$)"
    );

    private UrlFeatureExtractor() {}

    /**
     * Extract features from a URL string.
     *
     * @param url raw URL string (may or may not have a scheme)
     * @return double array of length {@link #FEATURE_COUNT}
     */
    public static double[] extract(String url) {
        double[] f = new double[FEATURE_COUNT];
        if (url == null || url.isBlank()) return f;

        String u = url.strip();

        // ── Canonicalise ──────────────────────────────────────────────────────
        String lower     = u.toLowerCase();
        boolean isHttps  = lower.startsWith("https://");
        boolean hasScheme= lower.startsWith("http://") || isHttps;
        String withScheme= hasScheme ? u : "http://" + u;

        String host = extractHost(withScheme);
        String path = extractPath(withScheme);

        // ── 0: urlLength ──────────────────────────────────────────────────────
        f[0] = u.length();

        // ── 1: domainLength ───────────────────────────────────────────────────
        f[1] = host != null ? host.length() : 0;

        // ── 2: dotCount ───────────────────────────────────────────────────────
        f[2] = countChar(lower, '.');

        // ── 3: hyphenCount (host only) ────────────────────────────────────────
        f[3] = host != null ? countChar(host, '-') : 0;

        // ── 4: digitRatio ─────────────────────────────────────────────────────
        f[4] = digitRatio(lower);

        // ── 5: atSymbol ───────────────────────────────────────────────────────
        f[5] = lower.contains("@") ? 1.0 : 0.0;

        // ── 6: hasIpHost ──────────────────────────────────────────────────────
        f[6] = isIpHost(host) ? 1.0 : 0.0;

        // ── 7: isHttps ────────────────────────────────────────────────────────
        f[7] = isHttps ? 1.0 : 0.0;

        // ── 8: hasPort ────────────────────────────────────────────────────────
        f[8] = hasNonStdPort(withScheme, isHttps) ? 1.0 : 0.0;

        // ── 9: subdomainDepth ─────────────────────────────────────────────────
        f[9] = subdomainDepth(host);

        // ── 10: suspiciousTld ─────────────────────────────────────────────────
        f[10] = hasSuspiciousTld(host) ? 1.0 : 0.0;

        // ── 11: shortenedDomain ───────────────────────────────────────────────
        f[11] = isShortenedDomain(host) ? 1.0 : 0.0;

        // ── 12: brandKeyword ──────────────────────────────────────────────────
        f[12] = hasBrandKeyword(host, path) ? 1.0 : 0.0;

        // ── 13: pathDepth ─────────────────────────────────────────────────────
        f[13] = pathDepth(path);

        // ── 14: specialCharCount ──────────────────────────────────────────────
        f[14] = countSpecialChars(lower);

        return f;
    }

    /**
     * Convert the numeric feature array into a human-readable {@code Map}
     * keyed by feature name.
     */
    public static Map<String, Object> asMap(double[] features) {
        Map<String, Object> m = new LinkedHashMap<>(FEATURE_COUNT * 2);
        for (int i = 0; i < FEATURE_NAMES.length && i < features.length; i++) {
            // Binary flags as boolean, counts as int, ratios as rounded double
            if (i == 4) m.put(FEATURE_NAMES[i], Math.round(features[i] * 100) / 100.0);
            else if (i >= 5 && i <= 12) m.put(FEATURE_NAMES[i], features[i] == 1.0);
            else m.put(FEATURE_NAMES[i], (int) features[i]);
        }
        return m;
    }

    // ── Explanation generation ────────────────────────────────────────────────

    /**
     * Generate human-readable explanation strings from a feature vector.
     */
    public static List<String> explain(double[] f) {
        List<String> reasons = new ArrayList<>();
        if (f[0] > 75)   reasons.add("Unusually long URL (" + (int)f[0] + " chars)");
        if (f[2] > 4)    reasons.add("Excessive dots in URL (" + (int)f[2] + ")");
        if (f[3] > 2)    reasons.add("Multiple hyphens in domain");
        if (f[4] > 0.3)  reasons.add("High digit ratio in URL (" + Math.round(f[4]*100) + "%)");
        if (f[5] == 1.0) reasons.add("'@' symbol in URL (credential theft signal)");
        if (f[6] == 1.0) reasons.add("IP address used as host (bypasses domain trust)");
        if (f[7] == 0.0) reasons.add("HTTP (not HTTPS) — unencrypted connection");
        if (f[8] == 1.0) reasons.add("Non-standard port in URL");
        if (f[9] > 2)    reasons.add("Deep subdomain nesting (" + (int)f[9] + " levels)");
        if (f[10] == 1.0)reasons.add("Suspicious TLD (free/abused domain)");
        if (f[11] == 1.0)reasons.add("Shortened URL — destination hidden");
        if (f[12] == 1.0)reasons.add("Brand name impersonation in URL");
        if (f[13] > 5)   reasons.add("Deep path structure (" + (int)f[13] + " segments)");
        if (f[14] > 5)   reasons.add("Many special characters in URL");
        return reasons;
    }

    // ── Pure helper methods (all public for unit testing) ─────────────────────

    public static String extractHost(String url) {
        if (url == null) return null;
        // Strip scheme
        int start = url.indexOf("://");
        if (start < 0) return null;
        String rest = url.substring(start + 3);
        // Strip path/query/fragment
        int end = rest.length();
        for (char c : new char[]{'/', '?', '#'}) {
            int idx = rest.indexOf(c);
            if (idx >= 0 && idx < end) end = idx;
        }
        return rest.substring(0, end).toLowerCase();
    }

    public static String extractPath(String url) {
        if (url == null) return "";
        int start = url.indexOf("://");
        if (start < 0) return "";
        String rest = url.substring(start + 3);
        int slash = rest.indexOf('/');
        return slash >= 0 ? rest.substring(slash) : "";
    }

    public static boolean isIpHost(String host) {
        if (host == null) return false;
        // Strip port
        String h = host.replaceAll(":\\d+$", "");
        return IP_HOST.matcher(h).matches();
    }

    public static double digitRatio(String s) {
        if (s == null || s.isEmpty()) return 0.0;
        long digits = s.chars().filter(Character::isDigit).count();
        return (double) digits / s.length();
    }

    public static int countChar(String s, char c) {
        int count = 0;
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) == c) count++;
        return count;
    }

    public static int countSpecialChars(String s) {
        int count = 0;
        for (char c : s.toCharArray()) {
            if ("%;=&;~|!".indexOf(c) >= 0) count++;
        }
        return count;
    }

    public static boolean hasNonStdPort(String url, boolean https) {
        int schemeEnd = url.indexOf("://");
        if (schemeEnd < 0) return false;
        String afterScheme = url.substring(schemeEnd + 3);
        int slashIdx = afterScheme.indexOf('/');
        String hostPort = slashIdx >= 0 ? afterScheme.substring(0, slashIdx) : afterScheme;
        java.util.regex.Matcher m = NON_STD_PORT.matcher(hostPort + "/");
        if (!m.find()) return false;
        int port = Integer.parseInt(m.group(1));
        return !(port == 80 || port == 443 || port == 8080 || port == 8443);
    }

    public static int subdomainDepth(String host) {
        if (host == null) return 0;
        // Strip port
        String h = host.replaceAll(":\\d+$", "");
        // isIpHost has no subdomains
        if (isIpHost(h)) return 0;
        String[] parts = h.split("\\.");
        return Math.max(0, parts.length - 2);
    }

    public static boolean hasSuspiciousTld(String host) {
        if (host == null) return false;
        String h = host.replaceAll(":\\d+$", "").toLowerCase();
        int lastDot = h.lastIndexOf('.');
        if (lastDot < 0) return false;
        String tld = h.substring(lastDot + 1);
        return ExtractionPatterns.SUSPICIOUS_TLDS.contains(tld);
    }

    public static boolean isShortenedDomain(String host) {
        if (host == null) return false;
        String h = host.replaceAll(":\\d+$", "").toLowerCase();
        // Strip www.
        if (h.startsWith("www.")) h = h.substring(4);
        return ExtractionPatterns.SHORTENER_DOMAINS.contains(h);
    }

    public static boolean hasBrandKeyword(String host, String path) {
        String combined = ((host != null ? host : "") + "/" + (path != null ? path : ""))
            .toLowerCase();
        for (String brand : ExtractionPatterns.BRAND_KEYWORDS) {
            if (combined.contains(brand)) return true;
        }
        return false;
    }

    public static int pathDepth(String path) {
        if (path == null || path.isBlank()) return 0;
        int count = 0;
        for (char c : path.toCharArray()) if (c == '/') count++;
        return Math.max(0, count - 1); // leading slash doesn't count
    }
}
