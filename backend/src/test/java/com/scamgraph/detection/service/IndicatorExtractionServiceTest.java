package com.scamgraph.detection.service;

import com.scamgraph.detection.dto.ExtractedIndicators;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Unit tests for {@link IndicatorExtractionService}.
 *
 * No Spring context — the service is instantiated directly because
 * all methods are pure (no I/O, no DB).
 */
@DisplayName("IndicatorExtractionService")
class IndicatorExtractionServiceTest {

    private IndicatorExtractionService svc;

    @BeforeEach
    void setUp() {
        svc = new IndicatorExtractionService();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // extract() — top-level integration across all indicator types
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("extract()")
    class ExtractTests {

        @Test
        @DisplayName("null input returns empty result")
        void nullInput() {
            ExtractedIndicators result = svc.extract(null);
            assertThat(result.isEmpty()).isTrue();
        }

        @Test
        @DisplayName("blank input returns empty result")
        void blankInput() {
            ExtractedIndicators result = svc.extract("   ");
            assertThat(result.isEmpty()).isTrue();
        }

        @Test
        @DisplayName("real scam SMS extracts all indicator types")
        void realScamSms() {
            String text = "URGENT: Your SBI account is blocked! "
                + "Verify NOW at http://sbi-secure-login.tk/verify?ref=1234 "
                + "or call +91-9876543210. "
                + "Pay ₹499 to verify@paytm.";

            ExtractedIndicators result = svc.extract(text);

            assertThat(result.urls())
                .containsExactly("http://sbi-secure-login.tk/verify?ref=1234");
            assertThat(result.domains())
                .contains("sbi-secure-login.tk");
            assertThat(result.phones())
                .containsExactly("+919876543210");
            assertThat(result.upiIds())
                .containsExactly("verify@paytm");
        }

        @Test
        @DisplayName("text with shortened URL flags the shortener domain")
        void shortenedUrl() {
            String text = "Win a prize! Click http://bit.ly/win1k now!";
            ExtractedIndicators result = svc.extract(text);

            assertThat(result.domains()).contains("bit.ly");
            assertThat(result.shortenedDomains()).containsExactly("bit.ly");
        }

        @Test
        @DisplayName("IP-in-URL is extracted as both domain-less and in ips list")
        void ipInUrl() {
            String text = "Login at http://185.220.101.5/phish";
            ExtractedIndicators result = svc.extract(text);

            assertThat(result.ips()).containsExactly("185.220.101.5");
            assertThat(result.urls()).containsExactly("http://185.220.101.5/phish");
        }

        @Test
        @DisplayName("de-duplicates the same URL appearing twice")
        void deduplicatesUrls() {
            String text = "Click http://evil.tk/page or http://evil.tk/page again";
            ExtractedIndicators result = svc.extract(text);
            assertThat(result.urls()).hasSize(1);
            assertThat(result.domains()).hasSize(1);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // URL extraction
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("extractUrls()")
    class UrlTests {

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {" ", "\t"})
        @DisplayName("null/blank/whitespace returns empty list")
        void emptyInputs(String text) {
            assertThat(svc.extractUrls(text)).isEmpty();
        }

        @Test
        @DisplayName("extracts http URL")
        void httpUrl() {
            assertThat(svc.extractUrls("Visit http://example.com/page"))
                .containsExactly("http://example.com/page");
        }

        @Test
        @DisplayName("extracts https URL")
        void httpsUrl() {
            assertThat(svc.extractUrls("Go to https://secure.example.com/login?id=1"))
                .containsExactly("https://secure.example.com/login?id=1");
        }

        @Test
        @DisplayName("extracts bare www URL and prepends http://")
        void wwwUrl() {
            List<String> urls = svc.extractUrls("see www.bank-verify.tk for details");
            assertThat(urls).containsExactly("http://www.bank-verify.tk");
        }

        @Test
        @DisplayName("strips trailing period from URL in prose")
        void stripsTrailingPeriod() {
            List<String> urls = svc.extractUrls("Visit http://evil.ml/p.");
            assertThat(urls).containsExactly("http://evil.ml/p");
        }

        @Test
        @DisplayName("strips trailing closing parenthesis")
        void stripsTrailingParen() {
            List<String> urls = svc.extractUrls("(see http://evil.ml/page)");
            assertThat(urls).containsExactly("http://evil.ml/page");
        }

        @Test
        @DisplayName("extracts multiple distinct URLs in order")
        void multipleUrls() {
            String text = "First http://a.com then https://b.org/p";
            assertThat(svc.extractUrls(text))
                .containsExactly("http://a.com", "https://b.org/p");
        }

        @Test
        @DisplayName("URL with port is preserved")
        void urlWithPort() {
            List<String> urls = svc.extractUrls("http://192.168.1.1:8080/admin");
            assertThat(urls).containsExactly("http://192.168.1.1:8080/admin");
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // normaliseUrl()
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("normaliseUrl()")
    class NormaliseUrlTests {

        @ParameterizedTest(name = "[{index}] \"{0}\" -> \"{1}\"")
        @CsvSource({
            "HTTP://EXAMPLE.COM/Path,     http://example.com/Path",
            "www.FOO.COM,                 http://www.foo.com",
            "https://X.com/page.,         https://x.com/page",
            "https://X.com/page;,         https://x.com/page",
            "https://X.com/page!,         https://x.com/page",
        })
        void normalises(String input, String expected) {
            assertThat(svc.normaliseUrl(input.trim())).isEqualTo(expected.trim());
        }

        @Test
        @DisplayName("null returns empty string")
        void nullInput() {
            assertThat(svc.normaliseUrl(null)).isEqualTo("");
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Domain extraction
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("extractDomains()")
    class DomainTests {

        @Test
        @DisplayName("extracts domain from http URL")
        void fromHttpUrl() {
            List<String> domains = svc.extractDomains(
                "see http://sbi-verify.tk/page", List.of("http://sbi-verify.tk/page"));
            assertThat(domains).containsExactly("sbi-verify.tk");
        }

        @Test
        @DisplayName("strips www. prefix")
        void stripsWww() {
            List<String> domains = svc.extractDomains(
                "http://www.example.com", List.of("http://www.example.com"));
            assertThat(domains).containsExactly("example.com");
        }

        @Test
        @DisplayName("strips port from domain")
        void stripsPort() {
            List<String> domains = svc.extractDomains(
                "http://evil.com:9090/x", List.of("http://evil.com:9090/x"));
            assertThat(domains).containsExactly("evil.com");
        }

        @Test
        @DisplayName("extracts bare domain reference in text")
        void bareDomainInText() {
            List<String> domains = svc.extractDomains(
                "Contact support at hdfc-netbanking.com immediately", List.of());
            assertThat(domains).contains("hdfc-netbanking.com");
        }

        @Test
        @DisplayName("does not duplicate domain from URL and bare reference")
        void noDuplicateAcrossSources() {
            String text = "Visit http://evil.tk for deals at evil.tk too";
            List<String> urls = svc.extractUrls(text);
            List<String> domains = svc.extractDomains(text, urls);
            assertThat(domains).containsExactly("evil.tk");
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // normaliseDomain()
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("normaliseDomain()")
    class NormaliseDomainTests {

        @ParameterizedTest(name = "[{index}] \"{0}\" -> \"{1}\"")
        @CsvSource({
            "WWW.Example.COM,     example.com",
            "www.Example.COM,     example.com",
            "Example.COM,         example.com",
            "EXAMPLE.COM:443,     example.com",
            "sub.EXAMPLE.COM:80,  sub.example.com",
        })
        void normalises(String input, String expected) {
            assertThat(svc.normaliseDomain(input.trim())).isEqualTo(expected.trim());
        }

        @Test
        @DisplayName("null returns empty string")
        void nullReturnsEmpty() {
            assertThat(svc.normaliseDomain(null)).isEqualTo("");
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // IP address extraction
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("extractIps()")
    class IpTests {

        @Test
        @DisplayName("extracts IPv4 from URL host")
        void fromUrlHost() {
            List<String> ips = svc.extractIps(
                "http://185.220.101.5/phish", List.of("http://185.220.101.5/phish"));
            assertThat(ips).containsExactly("185.220.101.5");
        }

        @Test
        @DisplayName("extracts bare IPv4 from text")
        void bareIpInText() {
            List<String> ips = svc.extractIps("server at 10.0.0.1 is down", List.of());
            assertThat(ips).containsExactly("10.0.0.1");
        }

        @Test
        @DisplayName("does not match non-IP digit sequences")
        void nonIpDigits() {
            // 999.999.999.999 — invalid octets
            List<String> ips = svc.extractIps("code 999.999.999.999 invalid", List.of());
            assertThat(ips).isEmpty();
        }

        @Test
        @DisplayName("extracts 0.0.0.0 (edge boundary)")
        void zeroIp() {
            List<String> ips = svc.extractIps("ip is 0.0.0.0 test", List.of());
            assertThat(ips).containsExactly("0.0.0.0");
        }

        @Test
        @DisplayName("extracts 255.255.255.255 (max boundary)")
        void maxIp() {
            List<String> ips = svc.extractIps("ip is 255.255.255.255", List.of());
            assertThat(ips).containsExactly("255.255.255.255");
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Phone number extraction
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("extractPhones()")
    class PhoneTests {

        @ParameterizedTest(name = "Indian: \"{0}\" -> \"+91{1}\"")
        @CsvSource({
            "+91-9876543210, 9876543210",
            "+91 98765 43210, 9876543210",
            "9876543210, 9876543210",
            "09876543210, 9876543210",
            "0091-9876543210, 9876543210",
            "+919876543210, 9876543210",
        })
        @DisplayName("extracts Indian mobile in various formats")
        void indianFormats(String input, String digits) {
            List<String> phones = svc.extractPhones("Call " + input + " now");
            assertThat(phones).containsExactly("+91" + digits);
        }

        @Test
        @DisplayName("extracts international number with + prefix")
        void internationalNumber() {
            List<String> phones = svc.extractPhones("Call +1-800-555-0123 for support");
            assertThat(phones).isNotEmpty();
            assertThat(phones.get(0)).startsWith("+1");
        }

        @Test
        @DisplayName("does not capture random 10-digit numbers that start with 1-5")
        void skipNonMobile() {
            // Indian mobiles must start with 6-9
            List<String> phones = svc.extractPhones("code 1234567890 is not a phone");
            // Should not be in the Indian list (starts with 1)
            assertThat(phones).noneMatch(p -> p.equals("+911234567890"));
        }

        @ParameterizedTest
        @NullAndEmptySource
        @DisplayName("null/empty input returns empty list")
        void nullOrEmpty(String text) {
            assertThat(svc.extractPhones(text)).isEmpty();
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // normaliseIndianPhone()
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("normaliseIndianPhone()")
    class NormaliseIndianPhoneTests {

        // normaliseIndianPhone() receives the already-captured subscriber group
        // (10 digits, possibly with an embedded hyphen/space), not the full raw match.
        @ParameterizedTest(name = "[{index}] \"{0}\" -> \"{1}\"")
        @CsvSource({
            "9876543210,   +919876543210",   // bare 10 digits
            "98765-43210,  +919876543210",   // hyphen in middle
            "98765 43210,  +919876543210",   // space in middle
        })
        void normalises(String input, String expected) {
            assertThat(svc.normaliseIndianPhone(input.trim()))
                .isEqualTo(expected.trim());
        }

        @Test
        @DisplayName("returns null for non-Indian mobile (starts with 5)")
        void notMobile() {
            assertThat(svc.normaliseIndianPhone("5876543210")).isNull();
        }

        @Test
        @DisplayName("returns null for null input")
        void nullInput() {
            assertThat(svc.normaliseIndianPhone(null)).isNull();
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // normaliseInternationalPhone()
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("normaliseInternationalPhone()")
    class NormaliseInternationalPhoneTests {

        @ParameterizedTest(name = "[{index}] \"{0}\" -> \"{1}\"")
        @CsvSource({
            "+1-800-555-0123, +18005550123",
            "+44 7911 123456, +447911123456",
            "+65-6123-4567,   +6561234567",
        })
        void normalises(String input, String expected) {
            assertThat(svc.normaliseInternationalPhone(input.trim()))
                .isEqualTo(expected.trim());
        }

        @Test
        @DisplayName("returns null for too-short number")
        void tooShort() {
            assertThat(svc.normaliseInternationalPhone("+1234")).isNull();
        }

        @Test
        @DisplayName("returns null for null input")
        void nullInput() {
            assertThat(svc.normaliseInternationalPhone(null)).isNull();
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // UPI ID extraction
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("extractUpiIds()")
    class UpiTests {

        @ParameterizedTest(name = "UPI: \"{0}\"")
        @ValueSource(strings = {
            "pay to user123@paytm",
            "send to alice.bob@okaxis",
            "transfer to rahul_1234@ybl",
            "upi: merchant@okhdfcbank",
            "id is abc.def-ghi@icici",
        })
        @DisplayName("extracts valid UPI VPA formats")
        void extractsUpi(String text) {
            assertThat(svc.extractUpiIds(text)).isNotEmpty();
        }

        @Test
        @DisplayName("extracts multiple UPI IDs from one text")
        void multipleUpiIds() {
            String text = "pay alice@paytm or bob@ybl for the item";
            assertThat(svc.extractUpiIds(text)).hasSize(2);
        }

        @Test
        @DisplayName("does not extract plain email addresses (non-UPI handle)")
        void noPlainEmail() {
            String text = "contact support@gmail.com for help";
            // gmail.com is not a registered UPI PSP handle
            assertThat(svc.extractUpiIds(text)).isEmpty();
        }

        @ParameterizedTest
        @NullAndEmptySource
        @DisplayName("null/empty returns empty list")
        void nullOrEmpty(String text) {
            assertThat(svc.extractUpiIds(text)).isEmpty();
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Shortened URL detection
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("flagShortenedDomains() / isShortenedDomain()")
    class ShortenerTests {

        @ParameterizedTest(name = "shortener: \"{0}\"")
        @ValueSource(strings = {
            "bit.ly", "tinyurl.com", "t.co", "goo.gl",
            "ow.ly", "is.gd", "rb.gy", "cutt.ly",
        })
        @DisplayName("known shorteners are flagged")
        void knownShorteners(String domain) {
            assertThat(svc.isShortenedDomain(domain)).isTrue();
        }

        @ParameterizedTest(name = "not shortener: \"{0}\"")
        @ValueSource(strings = {
            "example.com", "google.com", "sbi.co.in", "amazon.in",
        })
        @DisplayName("non-shortener domains are not flagged")
        void nonShorteners(String domain) {
            assertThat(svc.isShortenedDomain(domain)).isFalse();
        }

        @Test
        @DisplayName("flagShortenedDomains returns only shortener subset")
        void subsetOnly() {
            List<String> domains = List.of("evil.tk", "bit.ly", "example.com", "t.co");
            List<String> flagged = svc.flagShortenedDomains(domains);
            assertThat(flagged).containsExactlyInAnyOrder("bit.ly", "t.co");
        }

        @Test
        @DisplayName("null input returns empty")
        void nullInput() {
            assertThat(svc.flagShortenedDomains(null)).isEmpty();
        }

        @Test
        @DisplayName("isShortenedDomain is case-insensitive")
        void caseInsensitive() {
            assertThat(svc.isShortenedDomain("BIT.LY")).isTrue();
        }
    }
}
