package com.scamgraph.detection.ml;

import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.*;

import static org.assertj.core.api.Assertions.*;

/**
 * Unit tests for the ML package.  No Spring context needed —
 * all classes under test are pure Java.
 */
@DisplayName("ML Package")
class MlPackageTest {

    // ═══════════════════════════════════════════════════════════════════════
    // TextVectorizer
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("TextVectorizer")
    class TextVectorizerTest {

        @Test @DisplayName("tokenise: null/blank returns empty list")
        void tokeniseNullBlank() {
            assertThat(TextVectorizer.tokenise(null)).isEmpty();
            assertThat(TextVectorizer.tokenise("   ")).isEmpty();
        }

        @Test @DisplayName("tokenise: lowercases and strips stop words")
        void tokeniseLowercaseStopWords() {
            List<String> tokens = TextVectorizer.tokenise("The Quick Brown Fox");
            assertThat(tokens).doesNotContain("the", "The");
            assertThat(tokens).contains("quick", "brown", "fox");
        }

        @Test @DisplayName("tokenise: replaces URLs with __url__ token")
        void tokeniseUrlReplacement() {
            List<String> tokens = TextVectorizer.tokenise(
                "Click http://evil.tk/page to claim prize");
            assertThat(tokens).contains("__url__");
            assertThat(tokens).noneMatch(t -> t.contains("http"));
        }

        @Test @DisplayName("tokenise: replaces Indian phone with __phone__ token")
        void tokenisePhoneReplacement() {
            List<String> tokens = TextVectorizer.tokenise("Call 9876543210 now");
            assertThat(tokens).contains("__phone__");
        }

        @Test @DisplayName("tokenise: replaces UPI ID with __upi__ token")
        void tokeniseUpiReplacement() {
            List<String> tokens = TextVectorizer.tokenise("Pay to user@paytm now");
            assertThat(tokens).contains("__upi__");
        }

        @Test @DisplayName("buildVocabulary: respects minDf")
        void buildVocabularyMinDf() {
            List<List<String>> docs = List.of(
                List.of("urgent", "click", "bank"),
                List.of("urgent", "verify", "account"),
                List.of("account", "bank", "login")
            );
            // minDf=2: "urgent","bank","account" appear >=2 times; "click","verify","login" only 1
            Map<String, Integer> vocab = TextVectorizer.buildVocabulary(docs, 2, 0);
            assertThat(vocab).containsKey("urgent");
            assertThat(vocab).containsKey("bank");
            assertThat(vocab).doesNotContainKey("click");
        }

        @Test @DisplayName("buildVocabulary: respects maxFeatures")
        void buildVocabularyMaxFeatures() {
            List<List<String>> docs = List.of(
                List.of("a", "b", "c", "d", "e"),
                List.of("a", "b", "c", "d", "e")
            );
            Map<String, Integer> vocab = TextVectorizer.buildVocabulary(docs, 1, 3);
            assertThat(vocab).hasSize(3);
        }

        @Test @DisplayName("tfidfVector: zero vector for empty tokens")
        void tfidfVectorEmpty() {
            Map<String, Integer> vocab = Map.of("urgent", 0, "bank", 1);
            double[] idf = {1.5, 1.5};
            double[] vec = TextVectorizer.tfidfVector(List.of(), vocab, idf);
            assertThat(vec).containsExactly(0.0, 0.0);
        }

        @Test @DisplayName("tfidfVector: known terms have non-zero weights")
        void tfidfVectorNonZero() {
            Map<String, Integer> vocab = Map.of("urgent", 0, "bank", 1);
            double[] idf = {2.0, 1.5};
            double[] vec = TextVectorizer.tfidfVector(List.of("urgent", "urgent", "bank"), vocab, idf);
            assertThat(vec[0]).isGreaterThan(0.0);  // urgent has weight
            assertThat(vec[1]).isGreaterThan(0.0);  // bank has weight
        }

        @Test @DisplayName("computeIdf: higher IDF for rarer terms")
        void computeIdf() {
            Map<String, Integer> vocab = new LinkedHashMap<>();
            vocab.put("common", 0);
            vocab.put("rare", 1);
            List<List<String>> docs = List.of(
                List.of("common", "rare"),
                List.of("common"),
                List.of("common")
            );
            double[] idf = TextVectorizer.computeIdf(docs, vocab);
            // "common" appears in 3/3 docs; "rare" in 1/3 — rare should have higher IDF
            assertThat(idf[1]).isGreaterThan(idf[0]);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // NaiveBayesClassifier
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("NaiveBayesClassifier")
    class NaiveBayesClassifierTest {

        private NaiveBayesClassifier nb;

        @BeforeEach
        void setUp() {
            nb = new NaiveBayesClassifier();
            List<String> texts = List.of(
                "urgent account blocked click verify now",
                "congratulations winner prize lottery claim",
                "bank blocked kyc update immediately click",
                "won lottery prize call number claim reward",
                "your statement is ready login securely view",
                "otp valid ten minutes do not share anyone",
                "account balance credited salary payment",
                "transaction confirmed order shipped delivery",
                "click win lottery claim http://evil.tk prize",
                "urgent verify account blocked suspicious login"
            );
            List<String> labels = List.of(
                "SCAM","SCAM","SCAM","SCAM","SCAM",
                "LEGITIMATE","LEGITIMATE","LEGITIMATE","SCAM","SCAM"
            );
            nb.train(texts, labels, 1, 100);
        }

        @Test @DisplayName("isTrained() returns true after training")
        void isTrained() {
            assertThat(nb.isTrained()).isTrue();
        }

        @Test @DisplayName("predict: scam text classified as SCAM")
        void predictScam() {
            NaiveBayesClassifier.Prediction p =
                nb.predict("urgent account blocked verify click now prize");
            assertThat(p.label()).isEqualTo("SCAM");
            assertThat(p.probability()).isGreaterThan(0.5);
        }

        @Test @DisplayName("predict: legitimate text has high probability")
        void predictLegitimate() {
            NaiveBayesClassifier.Prediction p =
                nb.predict("your salary credited account balance payment");
            assertThat(p.probability()).isGreaterThan(0.5);
        }

        @Test @DisplayName("predict: probabilities sum to 1.0")
        void probabilitiesSumToOne() {
            NaiveBayesClassifier.Prediction p = nb.predict("test text");
            double sum = Arrays.stream(p.classProbabilities()).sum();
            assertThat(sum).isCloseTo(1.0, within(1e-9));
        }

        @Test @DisplayName("predict: throws when model not trained")
        void predictUntrainedThrows() {
            NaiveBayesClassifier untrained = new NaiveBayesClassifier();
            assertThatThrownBy(() -> untrained.predict("test"))
                .isInstanceOf(IllegalStateException.class);
        }

        @Test @DisplayName("evaluate: returns all required metric keys")
        void evaluateMetricKeys() {
            Map<String, Double> m = nb.evaluate(
                List.of("urgent prize claim"), List.of("SCAM"), "SCAM");
            assertThat(m).containsKeys("accuracy", "precision", "recall", "f1");
        }

        @Test @DisplayName("train: throws on mismatched lengths")
        void trainMismatch() {
            NaiveBayesClassifier nb2 = new NaiveBayesClassifier();
            assertThatThrownBy(() ->
                nb2.train(List.of("text1"), List.of("SCAM", "LEGITIMATE"), 1, 0))
                .isInstanceOf(IllegalArgumentException.class);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // UrlFeatureExtractor
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("UrlFeatureExtractor")
    class UrlFeatureExtractorTest {

        @Test @DisplayName("extract: null/blank returns zero vector")
        void extractNull() {
            double[] f = UrlFeatureExtractor.extract(null);
            assertThat(f).hasSize(UrlFeatureExtractor.FEATURE_COUNT);
            for (double v : f) assertThat(v).isEqualTo(0.0);
        }

        @Test @DisplayName("feature vector has correct size")
        void featureSize() {
            double[] f = UrlFeatureExtractor.extract("http://example.com/page");
            assertThat(f).hasSize(UrlFeatureExtractor.FEATURE_COUNT);
        }

        @Test @DisplayName("isHttps flag: http=0, https=1")
        void httpsFlag() {
            double[] http  = UrlFeatureExtractor.extract("http://example.com");
            double[] https = UrlFeatureExtractor.extract("https://example.com");
            assertThat(http[7]).isEqualTo(0.0);   // feature 7 = isHttps
            assertThat(https[7]).isEqualTo(1.0);
        }

        @Test @DisplayName("IP host flag detected")
        void ipHostFlag() {
            double[] f = UrlFeatureExtractor.extract("http://185.220.101.5/phish");
            assertThat(f[6]).isEqualTo(1.0);   // hasIpHost
        }

        @Test @DisplayName("non-IP host: IP flag is 0")
        void nonIpHost() {
            double[] f = UrlFeatureExtractor.extract("http://sbi.co.in/login");
            assertThat(f[6]).isEqualTo(0.0);
        }

        @ParameterizedTest(name = "suspiciousTld: {0}")
        @ValueSource(strings = {
            "http://evil.tk/page",
            "http://phish.ml/login",
            "http://scam.gq/win",
            "http://fraud.cf/claim",
        })
        @DisplayName("suspicious TLD flag set for abused TLDs")
        void suspiciousTld(String url) {
            double[] f = UrlFeatureExtractor.extract(url);
            assertThat(f[10]).isEqualTo(1.0);   // suspiciousTld
        }

        @Test @DisplayName("shortened domain flag for bit.ly")
        void shortenedDomain() {
            double[] f = UrlFeatureExtractor.extract("http://bit.ly/win99");
            assertThat(f[11]).isEqualTo(1.0);   // shortenedDomain
        }

        @Test @DisplayName("brand keyword flag: sbi in domain")
        void brandKeyword() {
            double[] f = UrlFeatureExtractor.extract("http://sbi-login.tk/auth");
            assertThat(f[12]).isEqualTo(1.0);   // brandKeyword
        }

        @Test @DisplayName("non-standard port flag")
        void nonStdPort() {
            double[] f = UrlFeatureExtractor.extract("http://evil.com:9090/x");
            assertThat(f[8]).isEqualTo(1.0);   // hasPort
        }

        @Test @DisplayName("standard HTTPS port 443 not flagged")
        void standardPort() {
            double[] f = UrlFeatureExtractor.extract("https://example.com:443/page");
            assertThat(f[8]).isEqualTo(0.0);
        }

        @Test @DisplayName("@ symbol in URL is flagged")
        void atSymbol() {
            double[] f = UrlFeatureExtractor.extract("http://evil.com@192.168.1.1/page");
            assertThat(f[5]).isEqualTo(1.0);
        }

        @ParameterizedTest(name = "subdomain depth: {0} → {1}")
        @CsvSource({
            "http://evil.tk,                  0",
            "http://sub.evil.tk,              1",
            "http://a.b.evil.tk,              2",
            "http://a.b.c.evil.tk,            3",
        })
        void subdomainDepth(String url, int expected) {
            double[] f = UrlFeatureExtractor.extract(url);
            assertThat(f[9]).isEqualTo(expected);
        }

        @Test @DisplayName("asMap returns correct feature names")
        void asMap() {
            double[] f = UrlFeatureExtractor.extract("http://example.com");
            Map<String, Object> m = UrlFeatureExtractor.asMap(f);
            assertThat(m).containsKeys("urlLength", "isHttps", "hasIpHost",
                "suspiciousTld", "brandKeyword");
        }

        @Test @DisplayName("explain: generates reason for IP host")
        void explain() {
            double[] f = UrlFeatureExtractor.extract("http://185.220.101.5/phish");
            List<String> reasons = UrlFeatureExtractor.explain(f);
            assertThat(reasons).anyMatch(r -> r.contains("IP address"));
        }

        @Test @DisplayName("explain: generates reason for HTTP (not HTTPS)")
        void explainHttp() {
            double[] f = UrlFeatureExtractor.extract("http://evil.tk/scam");
            List<String> reasons = UrlFeatureExtractor.explain(f);
            assertThat(reasons).anyMatch(r -> r.contains("HTTPS"));
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // RandomForestClassifier
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("RandomForestClassifier")
    class RandomForestClassifierTest {

        private RandomForestClassifier rf;
        private double[][] X;
        private String[]   y;

        @BeforeEach
        void setUp() {
            // Minimal synthetic dataset: MALICIOUS = high feature 6 (IP host) + low feature 7 (not HTTPS)
            // SAFE = low feature 6 + high feature 7
            X = new double[][] {
                {50, 10, 3, 1, 0.1, 0, 1, 0, 0, 0, 1, 0, 0, 1, 2},  // MALICIOUS
                {55, 12, 4, 2, 0.2, 0, 1, 0, 0, 0, 1, 0, 1, 2, 3},  // MALICIOUS
                {60, 15, 5, 3, 0.3, 1, 1, 0, 1, 0, 1, 0, 1, 3, 4},  // MALICIOUS
                {45, 11, 3, 1, 0.1, 0, 1, 0, 0, 0, 1, 1, 0, 1, 1},  // MALICIOUS
                {52, 13, 4, 2, 0.2, 0, 1, 0, 0, 1, 1, 0, 1, 2, 2},  // MALICIOUS
                {30, 10, 2, 0, 0.0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0},  // SAFE
                {28, 12, 2, 0, 0.0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0},  // SAFE
                {25, 10, 1, 0, 0.0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0},  // SAFE
                {32, 11, 2, 1, 0.0, 0, 0, 1, 0, 1, 0, 0, 0, 1, 1},  // SAFE
                {27, 13, 2, 0, 0.0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0},  // SAFE
            };
            y = new String[]{"MALICIOUS","MALICIOUS","MALICIOUS","MALICIOUS","MALICIOUS",
                             "SAFE","SAFE","SAFE","SAFE","SAFE"};

            rf = new RandomForestClassifier(10, 5, 2, 0.0, 42L);
            rf.train(X, y);
        }

        @Test @DisplayName("isTrained() returns true after training")
        void isTrained() {
            assertThat(rf.isTrained()).isTrue();
        }

        @Test @DisplayName("predict: MALICIOUS pattern classified correctly")
        void predictMalicious() {
            // IP host, suspicious TLD, not HTTPS
            double[] x = {55, 12, 4, 2, 0.2, 0, 1, 0, 0, 0, 1, 0, 1, 2, 3};
            RandomForestClassifier.Prediction p = rf.predict(x);
            assertThat(p.label()).isEqualTo("MALICIOUS");
        }

        @Test @DisplayName("predict: SAFE pattern classified correctly")
        void predictSafe() {
            // HTTPS, no IP, no suspicious TLD
            double[] x = {28, 12, 2, 0, 0.0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0};
            RandomForestClassifier.Prediction p = rf.predict(x);
            assertThat(p.label()).isEqualTo("SAFE");
        }

        @Test @DisplayName("predict: probabilities sum to 1.0")
        void probabilitiesSum() {
            double[] x = X[0];
            RandomForestClassifier.Prediction p = rf.predict(x);
            double sum = Arrays.stream(p.classProbabilities()).sum();
            assertThat(sum).isCloseTo(1.0, within(1e-9));
        }

        @Test @DisplayName("predict: throws when untrained")
        void untrainedThrows() {
            RandomForestClassifier rf2 = new RandomForestClassifier();
            assertThatThrownBy(() -> rf2.predict(X[0]))
                .isInstanceOf(IllegalStateException.class);
        }

        @Test @DisplayName("evaluate: returns all metric keys")
        void evaluateMetrics() {
            Map<String, Double> m = rf.evaluate(X, y, "MALICIOUS");
            assertThat(m).containsKeys("accuracy", "precision", "recall", "f1");
        }

        @Test @DisplayName("evaluate: accuracy above 0.7 on training data")
        void evaluateAccuracy() {
            Map<String, Double> m = rf.evaluate(X, y, "MALICIOUS");
            assertThat(m.get("accuracy")).isGreaterThan(0.7);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // MessageClassifier facade
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("MessageClassifier")
    class MessageClassifierTest {

        private MessageClassifier clf;

        @BeforeEach
        void setUp() {
            NaiveBayesClassifier nb = new NaiveBayesClassifier();
            nb.train(
                List.of("urgent prize win claim", "otp valid do not share",
                        "account blocked verify", "salary credited payment"),
                List.of("SCAM","LEGITIMATE","SCAM","LEGITIMATE"),
                1, 50
            );
            clf = new MessageClassifier(nb);
        }

        @Test @DisplayName("isReady() returns true after training")
        void isReady() {
            assertThat(clf.isReady()).isTrue();
        }

        @Test @DisplayName("classify returns non-null result")
        void classifyNonNull() {
            assertThat(clf.classify("urgent prize click")).isNotNull();
        }

        @Test @DisplayName("riskScore: SCAM with 0.9 probability → score ~90")
        void riskScoreScam() {
            MessageClassifier.Result r = new MessageClassifier.Result("SCAM", 0.9);
            assertThat(r.riskScore()).isEqualTo(90);
        }

        @Test @DisplayName("riskScore: LEGITIMATE with 0.95 probability → low score")
        void riskScoreLegitimate() {
            MessageClassifier.Result r = new MessageClassifier.Result("LEGITIMATE", 0.95);
            assertThat(r.riskScore()).isLessThanOrEqualTo(40);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // UrlClassifier facade
    // ═══════════════════════════════════════════════════════════════════════

    @Nested @DisplayName("UrlClassifier")
    class UrlClassifierTest {

        private UrlClassifier clf;

        @BeforeEach
        void setUp() {
            RandomForestClassifier rf = new RandomForestClassifier(5, 4, 2, 0.0, 1L);
            double[][] X = {
                UrlFeatureExtractor.extract("http://185.220.101.5/phish"),
                UrlFeatureExtractor.extract("http://sbi-login.tk/verify"),
                UrlFeatureExtractor.extract("http://bit.ly/scam"),
                UrlFeatureExtractor.extract("https://www.sbi.co.in/personal"),
                UrlFeatureExtractor.extract("https://www.amazon.in/orders"),
                UrlFeatureExtractor.extract("https://incometax.gov.in/home"),
            };
            String[] y = {"MALICIOUS","MALICIOUS","MALICIOUS","SAFE","SAFE","SAFE"};
            rf.train(X, y);
            clf = new UrlClassifier(rf);
        }

        @Test @DisplayName("classify returns non-null result with explanations")
        void classifyNonNull() {
            UrlClassifier.Result r = clf.classify("http://sbi-login.tk/phish");
            assertThat(r).isNotNull();
            assertThat(r.features()).hasSize(UrlFeatureExtractor.FEATURE_COUNT);
            assertThat(r.explanations()).isNotNull();
        }

        @Test @DisplayName("riskScore: MALICIOUS 0.9 → score ~90")
        void riskScoreMalicious() {
            UrlClassifier.Result r = new UrlClassifier.Result(
                "MALICIOUS", 0.9, new double[0], List.of());
            assertThat(r.riskScore()).isEqualTo(90);
        }
    }
}
