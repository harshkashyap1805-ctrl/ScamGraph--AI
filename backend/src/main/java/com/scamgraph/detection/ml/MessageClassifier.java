package com.scamgraph.detection.ml;

/**
 * High-level facade over {@link NaiveBayesClassifier} for SMS/WhatsApp text.
 *
 * <p>This class holds a trained model instance and exposes a simple
 * {@link #classify(String)} method.  It is intentionally stateless except
 * for the wrapped model, so it can be used as a Spring {@code @Component}.</p>
 */
public class MessageClassifier {

    public record Result(String label, double probability) {
        /** Risk score 0-100 derived from class probability and label. */
        public int riskScore() {
            if ("SCAM".equalsIgnoreCase(label)) {
                return (int) Math.round(probability * 100);
            }
            // LEGITIMATE: invert — high certainty = low risk
            return (int) Math.round((1.0 - probability) * 40);  // cap at 40 for legitimate
        }
    }

    private final NaiveBayesClassifier model;

    public MessageClassifier(NaiveBayesClassifier model) {
        this.model = model;
    }

    /**
     * Classify a single SMS/WhatsApp message text.
     *
     * @param text raw message text
     * @return {@link Result} with label (SCAM | LEGITIMATE) and probability
     */
    public Result classify(String text) {
        NaiveBayesClassifier.Prediction p = model.predict(text);
        return new Result(p.label(), p.probability());
    }

    public NaiveBayesClassifier getModel() { return model; }

    public boolean isReady() { return model.isTrained(); }
}
