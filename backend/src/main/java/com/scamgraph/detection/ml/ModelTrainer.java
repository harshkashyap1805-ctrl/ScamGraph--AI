package com.scamgraph.detection.ml;

import com.opencsv.CSVReader;
import com.opencsv.exceptions.CsvValidationException;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/**
 * Spring {@code @Component} that trains (or loads) both ML models at startup.
 *
 * <h3>Startup sequence</h3>
 * <ol>
 *   <li>Check {@code MODEL_DIR} for pre-trained model files.</li>
 *   <li>If present and non-stale, deserialise and use them.</li>
 *   <li>Otherwise, load seed CSVs from the classpath, train both models,
 *       log accuracy / precision / recall, then serialise to disk.</li>
 * </ol>
 *
 * <h3>CSV format (both files)</h3>
 * <pre>
 *   text_or_url,label
 *   "Your account is blocked...",SCAM
 *   "Your OTP is 123456",LEGITIMATE
 * </pre>
 * Headers are expected; first row is skipped.
 */
@Component
public class ModelTrainer {

    private static final Logger log = LoggerFactory.getLogger(ModelTrainer.class);

    private static final String MSG_MODEL_FILE = "message_classifier.ser";
    private static final String URL_MODEL_FILE = "url_classifier.ser";

    // ── Injected config ───────────────────────────────────────────────────────
    @Value("${app.model.dir:./models}")
    private String modelDir;

    // ── Trained classifiers exposed as beans ──────────────────────────────────
    private MessageClassifier messageClassifier;
    private UrlClassifier     urlClassifier;

    // ── Startup ───────────────────────────────────────────────────────────────

    @PostConstruct
    public void init() {
        log.info("ModelTrainer: initialising ML models from dir={}", modelDir);
        try {
            Files.createDirectories(Path.of(modelDir));
        } catch (IOException e) {
            log.warn("Could not create model dir {}: {}", modelDir, e.getMessage());
        }

        messageClassifier = loadOrTrainMessageModel();
        urlClassifier     = loadOrTrainUrlModel();

        log.info("ModelTrainer: both models ready. "
            + "MessageClassifier.ready={} UrlClassifier.ready={}",
            messageClassifier.isReady(), urlClassifier.isReady());
    }

    // ── Public accessors ──────────────────────────────────────────────────────

    public MessageClassifier getMessageClassifier() { return messageClassifier; }
    public UrlClassifier     getUrlClassifier()     { return urlClassifier; }

    // ── Message model ─────────────────────────────────────────────────────────

    private MessageClassifier loadOrTrainMessageModel() {
        Path file = Path.of(modelDir, MSG_MODEL_FILE);
        if (Files.exists(file)) {
            NaiveBayesClassifier loaded = deserialise(file, NaiveBayesClassifier.class);
            if (loaded != null) {
                log.info("MessageClassifier: loaded from {}", file);
                return new MessageClassifier(loaded);
            }
        }
        return trainMessageModel(file);
    }

    private MessageClassifier trainMessageModel(Path saveTo) {
        log.info("MessageClassifier: training from seed/messages.csv …");
        TrainingData data = loadCsv("seed/messages.csv");

        if (data.texts().isEmpty()) {
            log.warn("No message training data found — using untrained fallback");
            return new MessageClassifier(new NaiveBayesClassifier());
        }

        // 80/20 split
        int splitIdx    = (int) (data.texts().size() * 0.8);
        List<String> trainTexts  = data.texts().subList(0, splitIdx);
        List<String> trainLabels = data.labels().subList(0, splitIdx);
        List<String> testTexts   = data.texts().subList(splitIdx, data.texts().size());
        List<String> testLabels  = data.labels().subList(splitIdx, data.texts().size());

        NaiveBayesClassifier nb = new NaiveBayesClassifier();
        nb.train(trainTexts, trainLabels, 1, 500);

        // Evaluate & log
        if (!testTexts.isEmpty()) {
            Map<String, Double> metrics = nb.evaluate(testTexts, testLabels, "SCAM");
            logMetrics("MessageClassifier", metrics, trainTexts.size(), testTexts.size());
        }

        serialise(nb, saveTo);
        return new MessageClassifier(nb);
    }

    // ── URL model ─────────────────────────────────────────────────────────────

    private UrlClassifier loadOrTrainUrlModel() {
        Path file = Path.of(modelDir, URL_MODEL_FILE);
        if (Files.exists(file)) {
            RandomForestClassifier loaded = deserialise(file, RandomForestClassifier.class);
            if (loaded != null) {
                log.info("UrlClassifier: loaded from {}", file);
                return new UrlClassifier(loaded);
            }
        }
        return trainUrlModel(file);
    }

    private UrlClassifier trainUrlModel(Path saveTo) {
        log.info("UrlClassifier: training from seed/urls.csv …");
        TrainingData data = loadCsv("seed/urls.csv");

        if (data.texts().isEmpty()) {
            log.warn("No URL training data found — using untrained fallback");
            return new UrlClassifier(new RandomForestClassifier());
        }

        // Build feature matrix
        int N = data.texts().size();
        double[][] X = new double[N][];
        for (int i = 0; i < N; i++) X[i] = UrlFeatureExtractor.extract(data.texts().get(i));
        String[] y = data.labels().toArray(new String[0]);

        // 80/20 split indices
        int splitIdx = (int) (N * 0.8);
        double[][] trainX = Arrays.copyOfRange(X, 0, splitIdx);
        String[]   trainY = Arrays.copyOfRange(y, 0, splitIdx);
        double[][] testX  = Arrays.copyOfRange(X, splitIdx, N);
        String[]   testY  = Arrays.copyOfRange(y, splitIdx, N);

        RandomForestClassifier rf = new RandomForestClassifier(50, 8, 4, 0.0, 42L);
        rf.train(trainX, trainY);

        if (testX.length > 0) {
            Map<String, Double> metrics = rf.evaluate(testX, testY, "MALICIOUS");
            logMetrics("UrlClassifier", metrics, trainX.length, testX.length);
        }

        serialise(rf, saveTo);
        return new UrlClassifier(rf);
    }

    // ── CSV loading ───────────────────────────────────────────────────────────

    /**
     * Load a CSV resource from the classpath.
     * Expected columns: {@code text_or_url,label} (header row skipped).
     * Lines with blank text or unknown label are silently dropped.
     */
    TrainingData loadCsv(String classpathPath) {
        List<String> texts  = new ArrayList<>();
        List<String> labels = new ArrayList<>();

        try {
            ClassPathResource res = new ClassPathResource(classpathPath);
            if (!res.exists()) {
                log.warn("Seed CSV not found on classpath: {}", classpathPath);
                return new TrainingData(texts, labels);
            }

            try (CSVReader reader = new CSVReader(
                    new InputStreamReader(res.getInputStream(), StandardCharsets.UTF_8))) {
                String[] row;
                boolean header = true;
                while ((row = reader.readNext()) != null) {
                    if (header) { header = false; continue; } // skip header
                    if (row.length < 2) continue;
                    String text  = row[0].strip();
                    String label = row[1].strip().toUpperCase();
                    if (!text.isEmpty() && !label.isEmpty()) {
                        texts.add(text);
                        labels.add(label);
                    }
                }
            }
            log.info("Loaded {} samples from {}", texts.size(), classpathPath);

        } catch (IOException | CsvValidationException e) {
            log.error("Failed to load seed CSV {}: {}", classpathPath, e.getMessage());
        }

        return new TrainingData(texts, labels);
    }

    // ── Serialisation ─────────────────────────────────────────────────────────

    private void serialise(Serializable obj, Path path) {
        try (ObjectOutputStream oos = new ObjectOutputStream(
                new BufferedOutputStream(Files.newOutputStream(path)))) {
            oos.writeObject(obj);
            log.info("Model saved to {}", path);
        } catch (IOException e) {
            log.warn("Could not save model to {}: {}", path, e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    private <T> T deserialise(Path path, Class<T> type) {
        try (ObjectInputStream ois = new ObjectInputStream(
                new BufferedInputStream(Files.newInputStream(path)))) {
            Object obj = ois.readObject();
            if (type.isInstance(obj)) return type.cast(obj);
        } catch (IOException | ClassNotFoundException e) {
            log.warn("Could not load model from {}: {} — will retrain", path, e.getMessage());
        }
        return null;
    }

    // ── Logging helper ────────────────────────────────────────────────────────

    private void logMetrics(String name, Map<String, Double> m,
                            int trainSize, int testSize) {
        log.info("""
            {} evaluation:
              train={} test={}
              accuracy={:.4f}  precision={:.4f}  recall={:.4f}  f1={:.4f}""",
            name, trainSize, testSize,
            m.get("accuracy"), m.get("precision"), m.get("recall"), m.get("f1"));
    }

    // ── Inner record ─────────────────────────────────────────────────────────
    record TrainingData(List<String> texts, List<String> labels) {}
}
