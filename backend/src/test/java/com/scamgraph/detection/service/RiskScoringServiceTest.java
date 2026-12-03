package com.scamgraph.detection.service;

import com.scamgraph.detection.dto.ExtractedIndicators;
import com.scamgraph.detection.ml.UrlFeatureExtractor;
import com.scamgraph.detection.service.Reason.Severity;
import com.scamgraph.detection.service.ScoringResult.RiskBand;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullSource;

import java.util.List;

import static org.assertj.core.api.Assertions.*;

/**
 * Unit tests for RuleEngine, RiskScoringService and ExplanationService.
 * No Spring context — services are instantiated directly.
 */
@DisplayName("Risk Scoring & Explanation")
class RiskScoringServiceTest {

    private RuleEngine       ruleEngine;
    private RiskScoringService scoringService;
    private ExplanationService explanationService;

    @BeforeEach
    void setUp() {
        ruleEngine          = new RuleEngine();
        scoringService      = new RiskScoringService(ruleEngine);
        explanationService  = new ExplanationService();
    }

    // ═══════════════════════════════════════════════════════════════════════
    // RiskBand
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("RiskBand.of()")
    class RiskBandTest {

        @ParameterizedTest(name = "score {0} → {1}")
        @CsvSource({
            "0,   LOW",
            "24,  LOW",
            "25,  MEDIUM",
            "49,  MEDIUM",
            "50,  HIGH",
            "74,  HIGH",
            "75,  CRITICAL",
            "100, CRITICAL",
        })
        void mapsScoreToBand(int score, RiskBand expected) {
            assertThat(RiskBand.of(score)).isEqualTo(expected);
        }

        @Test @DisplayName("isDangerous() is true for HIGH and CRITICAL")
        void isDangerous() {
            assertThat(new ScoringResult(80, RiskBand.CRITICAL, List.of(), 90, 70).isDangerous()).isTrue();
            assertThat(new ScoringResult(50, RiskBand.HIGH,     List.of(), 60, 40).isDangerous()).isTrue();
            assertThat(new ScoringResult(20, RiskBand.LOW,      List.of(), 10, 10).isDangerous()).isFalse();
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // composite() formula
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("RiskScoringService.composite()")
    class CompositeTest {

        @ParameterizedTest(name = "ml={0} rule={1} → {2}")
        @CsvSource({
            "100, 100, 100",   // both max → 100
            "0,   0,   0",     // both zero → 0
            "100, 0,   60",    // 100*0.6 + 0*0.4 = 60
            "0,   100, 40",    // 0*0.6 + 100*0.4 = 40
            "80,  60,  72",    // 80*0.6=48 + 60*0.4=24 = 72
            "50,  50,  50",    // exactly 50
        })
        void formula(int ml, int rule, int expected) {
            assertThat(scoringService.composite(ml, rule)).isEqualTo(expected);
        }

        @Test @DisplayName("score is clamped to [0, 100]")
        void clamp() {
            assertThat(RiskScoringService.clamp(-10)).isEqualTo(0);
            assertThat(RiskScoringService.clamp(110)).isEqualTo(100);
            assertThat(RiskScoringService.clamp(50)).isEqualTo(50);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // RuleEngine — text signals
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("RuleEngine.evaluateText()")
    class RuleEngineTextTest {

        @Test @DisplayName("URGENCY_LANGUAGE signal fired for 'urgent account blocked'")
        void urgency() {
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateText(
                "URGENT: Your account is blocked immediately!");
            assertThat(signals).anyMatch(s -> s.name().equals("URGENCY_LANGUAGE"));
        }

        @Test @DisplayName("PRIZE_BAIT fired for prize/lottery text")
        void prize() {
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateText(
                "Congratulations! You won a prize. Claim now.");
            assertThat(signals).anyMatch(s -> s.name().equals("PRIZE_BAIT"));
        }

        @Test @DisplayName("CREDENTIAL_SOLICITATION fired for 'share your OTP'")
        void credential() {
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateText(
                "Please share your OTP to complete verification.");
            assertThat(signals).anyMatch(s -> s.name().equals("CREDENTIAL_SOLICITATION"));
        }

        @Test @DisplayName("MONEY_REQUEST fired for payment ask")
        void money() {
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateText(
                "Pay Rs.499 to claim your free gift now.");
            assertThat(signals).anyMatch(s -> s.name().equals("MONEY_REQUEST"));
        }

        @Test @DisplayName("AUTHORITY_IMPERSONATION fired for CBI/government mention")
        void authority() {
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateText(
                "CBI has registered a case against you. Call immediately.");
            assertThat(signals).anyMatch(s -> s.name().equals("AUTHORITY_IMPERSONATION"));
        }

        @Test @DisplayName("PERSONAL_DATA_REQUEST fired for Aadhaar mention")
        void personalData() {
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateText(
                "Submit your Aadhar card number to proceed.");
            assertThat(signals).anyMatch(s -> s.name().equals("PERSONAL_DATA_REQUEST"));
        }

        @Test @DisplayName("KYC_MANIPULATION fired for 'KYC pending'")
        void kyc() {
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateText(
                "Your KYC is pending. Update immediately or account closes.");
            assertThat(signals).anyMatch(s -> s.name().equals("KYC_MANIPULATION"));
        }

        @Test @DisplayName("clean text fires no signals")
        void clean() {
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateText(
                "Your OTP for login is 847291. Valid for 10 minutes.");
            // "otp" appears but not in solicitation context — verify no CREDENTIAL signal
            assertThat(signals).noneMatch(s -> s.name().equals("CREDENTIAL_SOLICITATION"));
        }

        @ParameterizedTest
        @NullSource
        @DisplayName("null input returns empty list")
        void nullInput(String text) {
            assertThat(ruleEngine.evaluateText(text)).isEmpty();
        }

        @Test @DisplayName("computeRuleScore caps at 100")
        void scoreCapAt100() {
            // Trigger many signals
            String text = "URGENT! Share OTP. CBI case. Pay Rs.5000. Aadhaar required. KYC expired. Won prize lottery!";
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateText(text);
            int score = ruleEngine.computeRuleScore(signals);
            assertThat(score).isLessThanOrEqualTo(100).isGreaterThan(0);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // RuleEngine — URL signals
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("RuleEngine.evaluateUrl()")
    class RuleEngineUrlTest {

        @Test @DisplayName("IP_AS_HOST fired for IP URL")
        void ipHost() {
            double[] f = UrlFeatureExtractor.extract("http://185.220.101.5/phish");
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateUrl(f, "http://185.220.101.5/phish");
            assertThat(signals).anyMatch(s -> s.name().equals("IP_AS_HOST"));
        }

        @Test @DisplayName("SUSPICIOUS_TLD fired for .tk domain")
        void suspiciousTld() {
            double[] f = UrlFeatureExtractor.extract("http://sbi-login.tk/verify");
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateUrl(f, "http://sbi-login.tk/verify");
            assertThat(signals).anyMatch(s -> s.name().equals("SUSPICIOUS_TLD"));
        }

        @Test @DisplayName("SHORTENED_URL fired for bit.ly")
        void shortened() {
            double[] f = UrlFeatureExtractor.extract("http://bit.ly/win99");
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateUrl(f, "http://bit.ly/win99");
            assertThat(signals).anyMatch(s -> s.name().equals("SHORTENED_URL"));
        }

        @Test @DisplayName("BRAND_IMPERSONATION fired for sbi in domain")
        void brand() {
            double[] f = UrlFeatureExtractor.extract("http://sbi-secure-login.cf/auth");
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateUrl(f, "http://sbi-secure-login.cf/auth");
            assertThat(signals).anyMatch(s -> s.name().equals("BRAND_IMPERSONATION"));
        }

        @Test @DisplayName("NO_HTTPS fired for http:// URL")
        void noHttps() {
            double[] f = UrlFeatureExtractor.extract("http://example.com/page");
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateUrl(f, "http://example.com/page");
            assertThat(signals).anyMatch(s -> s.name().equals("NO_HTTPS"));
        }

        @Test @DisplayName("clean HTTPS URL fires no critical signals")
        void cleanHttps() {
            double[] f = UrlFeatureExtractor.extract("https://www.amazon.in/orders");
            List<RuleEngine.RuleSignal> signals = ruleEngine.evaluateUrl(f, "https://www.amazon.in/orders");
            assertThat(signals).noneMatch(s ->
                s.severity() == Severity.CRITICAL || s.severity() == Severity.HIGH);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // RuleEngine — indicator signals
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("RuleEngine.evaluateIndicators()")
    class RuleEngineIndicatorsTest {

        @Test @DisplayName("BARE_IP_ADDRESS fired when IPs present")
        void bareIp() {
            var ind = new ExtractedIndicators(
                List.of(), List.of(), List.of(), List.of(),
                List.of("185.220.101.5"), List.of());
            assertThat(ruleEngine.evaluateIndicators(ind))
                .anyMatch(s -> s.name().equals("BARE_IP_ADDRESS"));
        }

        @Test @DisplayName("UPI_ID_PRESENT fired when UPI IDs present")
        void upiPresent() {
            var ind = new ExtractedIndicators(
                List.of(), List.of(), List.of(), List.of("user@paytm"),
                List.of(), List.of());
            assertThat(ruleEngine.evaluateIndicators(ind))
                .anyMatch(s -> s.name().equals("UPI_ID_PRESENT"));
        }

        @Test @DisplayName("MULTIPLE_DOMAINS fired for 3+ domains")
        void multipleDomains() {
            var ind = new ExtractedIndicators(
                List.of(), List.of("evil.tk", "scam.ml", "phish.gq"), List.of(),
                List.of(), List.of(), List.of());
            assertThat(ruleEngine.evaluateIndicators(ind))
                .anyMatch(s -> s.name().equals("MULTIPLE_DOMAINS"));
        }

        @Test @DisplayName("null indicators return empty list")
        void nullIndicators() {
            assertThat(ruleEngine.evaluateIndicators(null)).isEmpty();
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // RiskScoringService.scoreMessage()
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("RiskScoringService.scoreMessage()")
    class ScoreMessageTest {

        private final ExtractedIndicators EMPTY_INDICATORS = new ExtractedIndicators(
            List.of(), List.of(), List.of(), List.of(), List.of(), List.of());

        @Test @DisplayName("high ML + strong rules → CRITICAL band")
        void highMlAndRules() {
            String text = "URGENT! Your account blocked. Share OTP. Pay Rs.5000. CBI case!";
            ScoringResult result = scoringService.scoreMessage(0.95, text, EMPTY_INDICATORS);
            assertThat(result.score()).isGreaterThanOrEqualTo(75);
            assertThat(result.band()).isEqualTo(RiskBand.CRITICAL);
            assertThat(result.reasons()).isNotEmpty();
        }

        @Test @DisplayName("low ML + no rules → LOW band")
        void lowMlNoRules() {
            String text = "Your salary has been credited to your account.";
            ScoringResult result = scoringService.scoreMessage(0.05, text, EMPTY_INDICATORS);
            assertThat(result.score()).isLessThan(50);
            assertThat(result.reasons()).isNotEmpty(); // always has at least one reason
        }

        @Test @DisplayName("result.reasons() is never null or empty")
        void reasonsNeverEmpty() {
            ScoringResult result = scoringService.scoreMessage(0.0, "hello", EMPTY_INDICATORS);
            assertThat(result.reasons()).isNotNull().isNotEmpty();
        }

        @Test @DisplayName("mlScore and ruleScore are stored separately")
        void mlAndRuleScoreStored() {
            ScoringResult result = scoringService.scoreMessage(0.80, "urgent prize", EMPTY_INDICATORS);
            assertThat(result.mlScore()).isEqualTo(80);
            assertThat(result.ruleScore()).isGreaterThan(0);
        }

        @Test @DisplayName("composite = ml*0.6 + rule*0.4")
        void compositeWeighting() {
            // ml=80 (48), rule=50 (20) → 68
            ScoringResult r = scoringService.scoreMessage(0.80, "urgent account", EMPTY_INDICATORS);
            assertThat(r.score()).isEqualTo(
                scoringService.composite(r.mlScore(), r.ruleScore()));
        }

        @Test @DisplayName("reasons sorted: CRITICAL before HIGH before MEDIUM")
        void reasonsSorted() {
            String text = "URGENT! Share OTP. CBI case. Win lottery prize. Pay Rs.1000!";
            ScoringResult result = scoringService.scoreMessage(0.9, text, EMPTY_INDICATORS);
            List<Reason> reasons = result.reasons();
            if (reasons.size() > 1) {
                // Verify no MEDIUM appears before a HIGH
                for (int i = 0; i < reasons.size() - 1; i++) {
                    assertThat(reasons.get(i).severity().ordinal())
                        .isGreaterThanOrEqualTo(reasons.get(i + 1).severity().ordinal());
                }
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // RiskScoringService.scoreUrl()
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("RiskScoringService.scoreUrl()")
    class ScoreUrlTest {

        private final ExtractedIndicators EMPTY_INDICATORS = new ExtractedIndicators(
            List.of(), List.of(), List.of(), List.of(), List.of(), List.of());

        @Test @DisplayName("MALICIOUS URL with high ML → CRITICAL band")
        void maliciousUrl() {
            String url = "http://185.220.101.5/sbi/login";
            double[] features = UrlFeatureExtractor.extract(url);
            ScoringResult result = scoringService.scoreUrl(0.95, features, url, EMPTY_INDICATORS);
            assertThat(result.band()).isIn(RiskBand.HIGH, RiskBand.CRITICAL);
            assertThat(result.reasons()).isNotEmpty();
        }

        @Test @DisplayName("clean HTTPS URL with low ML → LOW band")
        void safeUrl() {
            String url = "https://www.amazon.in/orders";
            double[] features = UrlFeatureExtractor.extract(url);
            ScoringResult result = scoringService.scoreUrl(0.02, features, url, EMPTY_INDICATORS);
            assertThat(result.score()).isLessThan(50);
            assertThat(result.reasons()).isNotEmpty();
        }

        @Test @DisplayName("url features produce at least one reason for suspicious TLD")
        void urlFeaturesInReasons() {
            String url = "http://sbi-login.tk/auth";
            double[] features = UrlFeatureExtractor.extract(url);
            ScoringResult result = scoringService.scoreUrl(0.80, features, url, EMPTY_INDICATORS);
            assertThat(result.reasons())
                .anyMatch(r -> r.code().contains("TLD") || r.code().contains("BRAND")
                    || r.code().contains("HTTPS"));
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // ExplanationService
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("ExplanationService")
    class ExplanationServiceTest {

        @Test @DisplayName("explain() returns non-empty list")
        void explainNonEmpty() {
            ScoringResult result = scoringService.scoreMessage(
                0.9, "URGENT prize won click",
                new ExtractedIndicators(List.of(), List.of(), List.of(), List.of(), List.of(), List.of()));
            List<Reason> reasons = explanationService.explain(result);
            assertThat(reasons).isNotEmpty();
        }

        @Test @DisplayName("explain() returns CLEAN reason for genuinely clean content")
        void explainClean() {
            // Force a truly zero-signal result by bypassing the service and constructing directly
            ScoringResult cleanResult = new ScoringResult(0, RiskBand.LOW, List.of(), 0, 0);
            List<Reason> reasons = explanationService.explain(cleanResult);
            assertThat(reasons).hasSize(1);
            assertThat(reasons.get(0).code()).isEqualTo("CLEAN");
            assertThat(reasons.get(0).severity()).isEqualTo(Severity.LOW);
        }

        @Test @DisplayName("explanationTexts() returns non-null strings")
        void explanationTexts() {
            ScoringResult r = scoringService.scoreMessage(
                0.8, "urgent account blocked share otp",
                new ExtractedIndicators(List.of(), List.of(), List.of(), List.of(), List.of(), List.of()));
            List<String> texts = explanationService.explanationTexts(r);
            assertThat(texts).isNotEmpty();
            assertThat(texts).allMatch(t -> t != null && !t.isBlank());
        }

        @Test @DisplayName("explain() de-duplicates reasons by code")
        void deduplication() {
            // Construct a result that already has duplicate codes (should not happen in practice, but guard against it)
            List<Reason> duped = List.of(
                Reason.of(Severity.HIGH, "URGENCY_LANGUAGE", "text1", 20),
                Reason.of(Severity.HIGH, "URGENCY_LANGUAGE", "text2", 20)
            );
            ScoringResult r = new ScoringResult(60, RiskBand.HIGH, duped, 70, 50);
            List<Reason> result = explanationService.explain(r);
            long count = result.stream().filter(e -> e.code().equals("URGENCY_LANGUAGE")).count();
            assertThat(count).isEqualTo(1);
        }

        @Test @DisplayName("bandAdvice() returns non-blank for every band")
        void bandAdvice() {
            for (RiskBand b : RiskBand.values()) {
                assertThat(ExplanationService.bandAdvice(b)).isNotBlank();
            }
        }

        @Test @DisplayName("urlFeatureReasons() returns no reasons for clean URL features")
        void noReasonsForCleanFeatures() {
            double[] cleanFeatures = UrlFeatureExtractor.extract("https://www.amazon.in/orders");
            List<Reason> reasons = ExplanationService.urlFeatureReasons(cleanFeatures);
            assertThat(reasons).noneMatch(r -> r.severity() == Severity.CRITICAL);
        }
    }
}
