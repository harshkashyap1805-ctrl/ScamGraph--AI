package com.scamgraph.detection.ml;

import java.util.*;

/**
 * Tokenizer and TF-IDF vectoriser used by {@link MessageClassifier}.
 *
 * <p>All methods are pure static — no state, fully unit-testable.</p>
 *
 * <h3>Pipeline</h3>
 * <ol>
 *   <li>Lowercase</li>
 *   <li>Strip URLs (replace with token {@code __URL__})</li>
 *   <li>Strip phone numbers (replace with {@code __PHONE__})</li>
 *   <li>Keep alphanumerics and spaces; remove other punctuation</li>
 *   <li>Split on whitespace</li>
 *   <li>Remove stop-words</li>
 *   <li>No stemming (keeps recall; stemming hurts short SMS texts)</li>
 * </ol>
 */
public final class TextVectorizer {

    private TextVectorizer() {}

    // ── Stop words (English + common SMS filler) ──────────────────────────────
    private static final Set<String> STOP_WORDS = Set.of(
        "a","an","the","is","it","in","of","to","and","or","for","on","at","by",
        "this","that","with","from","as","are","was","be","has","have","had",
        "do","does","did","will","would","can","could","may","might","shall","should",
        "not","no","yes","ok","okay","hi","hello","dear","sir","madam",
        "i","you","we","he","she","they","me","him","her","us","them","my","your",
        "our","their","its","here","there","now","then","just","also","very",
        "so","if","but","up","out","all","been","more","than","what","which",
        "who","when","where","how","about","after","before","between","into",
        "through","during","without","while","although","because","since","until"
    );

    /**
     * Tokenise raw text into a de-stopped list of tokens suitable for TF-IDF.
     */
    public static List<String> tokenise(String text) {
        if (text == null || text.isBlank()) return Collections.emptyList();

        String s = text.toLowerCase();

        // Replace URLs with a semantic token
        s = s.replaceAll("https?://\\S+|www\\.\\S+", " __url__ ");

        // Replace phone-like sequences
        s = s.replaceAll("(?:\\+91|\\b0)?[6-9]\\d{9}\\b", " __phone__ ");
        s = s.replaceAll("\\+?\\d[\\s\\-]?\\(?\\d{3,4}\\)?[\\s\\-]?\\d{3,4}[\\s\\-]?\\d{4}", " __phone__ ");

        // Replace UPI IDs
        s = s.replaceAll("[a-z0-9._\\-]{3,}@[a-z]+", " __upi__ ");

        // Replace amounts (₹1000, Rs.500, $99)
        s = s.replaceAll("[₹$]\\s*\\d+|rs\\.?\\s*\\d+", " __amount__ ");

        // Keep alphanumeric; replace everything else with space
        s = s.replaceAll("[^a-z0-9_ ]", " ");

        // Split
        String[] raw = s.split("\\s+");

        List<String> tokens = new ArrayList<>(raw.length);
        for (String t : raw) {
            if (!t.isBlank() && !STOP_WORDS.contains(t) && t.length() > 1) {
                tokens.add(t);
            }
        }
        return tokens;
    }

    /**
     * Build a vocabulary (token → index) from a corpus of tokenised documents.
     * Tokens appearing fewer than {@code minDf} times are discarded.
     *
     * @param docs    list of tokenised documents
     * @param minDf   minimum document frequency (default 2 for small corpora)
     * @param maxFeatures maximum vocabulary size (0 = unlimited)
     */
    public static Map<String, Integer> buildVocabulary(
            List<List<String>> docs, int minDf, int maxFeatures) {

        // Document frequency count
        Map<String, Integer> df = new HashMap<>();
        for (List<String> doc : docs) {
            Set<String> seen = new HashSet<>(doc);
            for (String t : seen) df.merge(t, 1, Integer::sum);
        }

        // Rank by df descending, keep top-N
        List<Map.Entry<String, Integer>> sorted = df.entrySet().stream()
            .filter(e -> e.getValue() >= minDf)
            .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
            .toList();

        int limit = (maxFeatures > 0) ? Math.min(maxFeatures, sorted.size()) : sorted.size();
        Map<String, Integer> vocab = new LinkedHashMap<>(limit * 2);
        for (int i = 0; i < limit; i++) {
            vocab.put(sorted.get(i).getKey(), i);
        }
        return vocab;
    }

    /**
     * Compute TF-IDF vector for a single document given a vocabulary and
     * the pre-computed IDF weights.
     *
     * @param tokens tokenised document
     * @param vocab  vocabulary (token → feature index)
     * @param idf    IDF weights indexed by feature index
     * @return dense TF-IDF vector of length {@code vocab.size()}
     */
    public static double[] tfidfVector(
            List<String> tokens, Map<String, Integer> vocab, double[] idf) {

        int n = vocab.size();
        double[] vec = new double[n];
        if (tokens.isEmpty()) return vec;

        // Term frequency (raw counts)
        Map<String, Integer> tf = new HashMap<>();
        for (String t : tokens) if (vocab.containsKey(t)) tf.merge(t, 1, Integer::sum);

        double docLen = tokens.size();
        for (Map.Entry<String, Integer> e : tf.entrySet()) {
            Integer idx = vocab.get(e.getKey());
            if (idx != null) {
                double tfScore = e.getValue() / docLen;      // relative TF
                vec[idx] = tfScore * idf[idx];
            }
        }
        return vec;
    }

    /**
     * Compute IDF weights for each vocabulary term across the corpus.
     *
     * @param docs  tokenised corpus
     * @param vocab vocabulary
     * @return IDF weight array aligned with {@code vocab}
     */
    public static double[] computeIdf(List<List<String>> docs, Map<String, Integer> vocab) {
        int N = docs.size();
        double[] idf = new double[vocab.size()];
        // Document frequency per term
        int[] df = new int[vocab.size()];
        for (List<String> doc : docs) {
            Set<String> seen = new HashSet<>(doc);
            for (String t : seen) {
                Integer idx = vocab.get(t);
                if (idx != null) df[idx]++;
            }
        }
        for (int i = 0; i < idf.length; i++) {
            idf[i] = Math.log((N + 1.0) / (df[i] + 1.0)) + 1.0;  // smooth IDF
        }
        return idf;
    }
}
