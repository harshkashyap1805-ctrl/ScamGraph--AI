package com.scamgraph.detection.ml;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests ModelTrainer.loadCsv() and the train-or-load round-trip.
 * Does NOT start Spring — only verifies the CSV loading + training logic.
 */
class ModelTrainerTest {

    @Test
    void loadCsv_loadsSeedMessages() {
        ModelTrainer trainer = new ModelTrainer();
        ModelTrainer.TrainingData data = trainer.loadCsv("seed/messages.csv");
        assertThat(data.texts()).hasSizeGreaterThanOrEqualTo(100);
        assertThat(data.labels()).hasSameSizeAs(data.texts());
        assertThat(data.labels()).containsAnyOf("SCAM", "LEGITIMATE");
    }

    @Test
    void loadCsv_loadsSeedUrls() {
        ModelTrainer trainer = new ModelTrainer();
        ModelTrainer.TrainingData data = trainer.loadCsv("seed/urls.csv");
        assertThat(data.texts()).hasSizeGreaterThanOrEqualTo(50);
        assertThat(data.labels()).containsAnyOf("MALICIOUS", "SAFE");
    }

    @Test
    void loadCsv_missingFile_returnsEmpty() {
        ModelTrainer trainer = new ModelTrainer();
        ModelTrainer.TrainingData data = trainer.loadCsv("seed/nonexistent.csv");
        assertThat(data.texts()).isEmpty();
        assertThat(data.labels()).isEmpty();
    }

    @Test
    void serialiseAndDeserialise_roundTrip(@TempDir Path tmpDir) throws Exception {
        // Train a small NB model
        NaiveBayesClassifier nb = new NaiveBayesClassifier();
        nb.train(
            java.util.List.of("urgent account blocked", "otp valid share"),
            java.util.List.of("SCAM", "LEGITIMATE"),
            1, 20
        );

        // Serialise via ModelTrainer (uses ObjectOutputStream)
        ModelTrainer trainer = new ModelTrainer();
        // Access private serialise via reflection to keep test isolated
        Path file = tmpDir.resolve("test_nb.ser");
        java.lang.reflect.Method ser = ModelTrainer.class
            .getDeclaredMethod("serialise", java.io.Serializable.class, Path.class);
        ser.setAccessible(true);
        ser.invoke(trainer, nb, file);

        // Deserialise
        java.lang.reflect.Method deser = ModelTrainer.class
            .getDeclaredMethod("deserialise", Path.class, Class.class);
        deser.setAccessible(true);
        NaiveBayesClassifier loaded = (NaiveBayesClassifier)
            deser.invoke(trainer, file, NaiveBayesClassifier.class);

        assertThat(loaded).isNotNull();
        assertThat(loaded.isTrained()).isTrue();
        // Verify model still works after round-trip
        NaiveBayesClassifier.Prediction p = loaded.predict("urgent account blocked");
        assertThat(p.label()).isIn("SCAM", "LEGITIMATE");
    }
}
