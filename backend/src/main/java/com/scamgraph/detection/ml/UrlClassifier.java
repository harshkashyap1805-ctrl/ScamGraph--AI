package com.scamgraph.detection.ml;

import java.util.List;

/**
 * High-level facade over {@link RandomForestClassifier} for URL safety.
 *
 * <p>Accepts a raw URL string, extracts features via {@link UrlFeatureExtractor},
 * and returns a classification result with explanation strings.</p>
 */
public class UrlClassifier {

    public record Result(String label, double probability, double[] features,
                         List<String> explanations) {
        /** Risk score 0-100. */
        public int riskScore() {
            if ("MALICIOUS".equalsIgnoreCase(label)) {
                return (int) Math.round(probability * 100);
            }
            return (int) Math.round((1.0 - probability) * 30);  // cap 30 for SAFE
        }
    }

    private final RandomForestClassifier model;

    public UrlClassifier(RandomForestClassifier model) {
        this.model = model;
    }

    /**
     * Classify a URL string.
     *
     * @param url raw URL (not fetched — lexical analysis only)
     * @return {@link Result} with label (MALICIOUS | SAFE), probability, features, explanations
     */
    public Result classify(String url) {
        double[] features = UrlFeatureExtractor.extract(url);
        RandomForestClassifier.Prediction p = model.predict(features);
        List<String> explanations = UrlFeatureExtractor.explain(features);
        return new Result(p.label(), p.probability(), features, explanations);
    }

    public RandomForestClassifier getModel() { return model; }

    public boolean isReady() { return model.isTrained(); }
}
