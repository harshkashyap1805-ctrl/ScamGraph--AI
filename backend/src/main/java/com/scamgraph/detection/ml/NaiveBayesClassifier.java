package com.scamgraph.detection.ml;

import java.io.Serializable;
import java.util.*;

/**
 * Multinomial Naïve Bayes classifier with TF-IDF feature representation.
 *
 * <p>Trained on labelled text examples (SCAM / LEGITIMATE).
 * Uses log-probabilities internally to prevent numeric underflow.</p>
 *
 * <h3>Smoothing</h3>
 * Laplace (add-α) smoothing with α = 1.0 is applied to handle
 * unseen vocabulary terms at prediction time.
 *
 * <p>This class is {@link Serializable} so the trained model can be
 * persisted to disk and reloaded without re-training.</p>
 */
public class NaiveBayesClassifier implements Serializable {

    private static final long serialVersionUID = 1L;
    private static final double ALPHA = 1.0;   // Laplace smoothing

    // ── Model parameters (learned during training) ────────────────────────────
    /** Class labels in label-index order */
    private String[] classes;
    /** log P(class) for each class */
    private double[] logPrior;
    /** log P(feature_i | class_j) — shape [numClasses][vocabSize] */
    private double[][] logLikelihood;
    /** Vocabulary: token → feature index */
    private Map<String, Integer> vocab;
    /** IDF weights aligned with vocab */
    private double[] idf;
    /** Whether the model has been trained */
    private boolean trained = false;

    // ── Classification result ─────────────────────────────────────────────────

    public record Prediction(String label, double probability, double[] classProbabilities,
                             String[] classNames) {}

    // ── Training ──────────────────────────────────────────────────────────────

    /**
     * Train the classifier.
     *
     * @param texts  training texts
     * @param labels corresponding labels (must be same length as texts)
     * @param minDf  minimum document-frequency for vocabulary inclusion
     * @param maxFeatures maximum vocabulary size
     */
    public void train(List<String> texts, List<String> labels, int minDf, int maxFeatures) {
        if (texts.size() != labels.size() || texts.isEmpty()) {
            throw new IllegalArgumentException("texts and labels must be non-empty and same length");
        }

        // 1. Tokenise corpus
        List<List<String>> tokenised = new ArrayList<>(texts.size());
        for (String t : texts) tokenised.add(TextVectorizer.tokenise(t));

        // 2. Build vocabulary
        vocab = TextVectorizer.buildVocabulary(tokenised, minDf, maxFeatures);
        idf   = TextVectorizer.computeIdf(tokenised, vocab);

        // 3. Discover unique classes
        Set<String> classSet = new LinkedHashSet<>(labels);
        classes = classSet.toArray(new String[0]);
        int C = classes.length;
        int V = vocab.size();

        // 4. Class index map
        Map<String, Integer> classIndex = new HashMap<>();
        for (int i = 0; i < C; i++) classIndex.put(classes[i], i);

        // 5. Compute log-prior from class frequencies
        int[] classCount = new int[C];
        for (String l : labels) classCount[classIndex.get(l)]++;
        logPrior = new double[C];
        for (int i = 0; i < C; i++) {
            logPrior[i] = Math.log((double) classCount[i] / labels.size());
        }

        // 6. Accumulate TF-IDF feature sums per class (sum of term weights)
        double[][] featureSum = new double[C][V];
        double[] classTotal   = new double[C];

        for (int d = 0; d < texts.size(); d++) {
            int ci = classIndex.get(labels.get(d));
            double[] vec = TextVectorizer.tfidfVector(tokenised.get(d), vocab, idf);
            for (int j = 0; j < V; j++) {
                featureSum[ci][j] += vec[j];
                classTotal[ci]   += vec[j];
            }
        }

        // 7. Compute log-likelihood with Laplace smoothing
        logLikelihood = new double[C][V];
        for (int i = 0; i < C; i++) {
            double denom = classTotal[i] + ALPHA * V;
            for (int j = 0; j < V; j++) {
                logLikelihood[i][j] = Math.log((featureSum[i][j] + ALPHA) / denom);
            }
        }

        trained = true;
    }

    // ── Prediction ────────────────────────────────────────────────────────────

    /**
     * Classify a single text.
     *
     * @return {@link Prediction} with the winning label and softmax probability
     * @throws IllegalStateException if the model has not been trained
     */
    public Prediction predict(String text) {
        ensureTrained();
        int C = classes.length;
        List<String> tokens = TextVectorizer.tokenise(text);
        double[] vec = TextVectorizer.tfidfVector(tokens, vocab, idf);

        // Log-scores for each class
        double[] logScore = new double[C];
        for (int i = 0; i < C; i++) {
            logScore[i] = logPrior[i];
            for (int j = 0; j < vec.length; j++) {
                if (vec[j] > 0) logScore[i] += vec[j] * logLikelihood[i][j];
            }
        }

        // Softmax to convert log-scores to probabilities
        double[] probs = softmax(logScore);

        // Find winning class
        int best = 0;
        for (int i = 1; i < C; i++) if (probs[i] > probs[best]) best = i;

        return new Prediction(classes[best], probs[best], probs, classes);
    }

    // ── Evaluation helpers ────────────────────────────────────────────────────

    /**
     * Evaluate the model on a held-out test set.
     *
     * @return map with keys: accuracy, precision, recall, f1 (all 0.0–1.0)
     */
    public Map<String, Double> evaluate(List<String> texts, List<String> trueLabels,
                                        String positiveClass) {
        ensureTrained();
        int tp = 0, fp = 0, fn = 0, correct = 0;
        for (int i = 0; i < texts.size(); i++) {
            String pred  = predict(texts.get(i)).label();
            String truth = trueLabels.get(i);
            if (pred.equals(truth)) correct++;
            if (pred.equals(positiveClass) && truth.equals(positiveClass)) tp++;
            if (pred.equals(positiveClass) && !truth.equals(positiveClass)) fp++;
            if (!pred.equals(positiveClass) && truth.equals(positiveClass)) fn++;
        }
        double accuracy  = (double) correct / texts.size();
        double precision = (tp + fp) == 0 ? 0.0 : (double) tp / (tp + fp);
        double recall    = (tp + fn) == 0 ? 0.0 : (double) tp / (tp + fn);
        double f1        = (precision + recall) == 0 ? 0.0
                         : 2 * precision * recall / (precision + recall);
        return Map.of("accuracy", accuracy, "precision", precision,
                      "recall", recall,     "f1", f1);
    }

    // ── Accessors ─────────────────────────────────────────────────────────────

    public boolean isTrained()           { return trained; }
    public String[] getClasses()         { return Arrays.copyOf(classes, classes.length); }
    public Map<String, Integer> getVocab(){ return Collections.unmodifiableMap(vocab); }

    // ── Private helpers ───────────────────────────────────────────────────────

    private static double[] softmax(double[] logScores) {
        double max = Arrays.stream(logScores).max().orElse(0.0);
        double sum = 0.0;
        double[] exp = new double[logScores.length];
        for (int i = 0; i < logScores.length; i++) {
            exp[i] = Math.exp(logScores[i] - max);
            sum   += exp[i];
        }
        for (int i = 0; i < exp.length; i++) exp[i] /= sum;
        return exp;
    }

    private void ensureTrained() {
        if (!trained) throw new IllegalStateException("Model has not been trained yet");
    }
}
