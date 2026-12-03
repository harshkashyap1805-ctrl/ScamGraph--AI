package com.scamgraph.detection.ml;

import java.io.Serializable;
import java.util.*;

/**
 * Random Forest classifier for URL safety prediction.
 *
 * <p>Implements a pure-Java Random Forest using binary decision trees
 * (CART) with the Gini impurity criterion.  No external ML library is
 * required — the implementation is self-contained and serialisable.</p>
 *
 * <h3>Hyper-parameters</h3>
 * <ul>
 *   <li>{@code numTrees}      — ensemble size (default 50)</li>
 *   <li>{@code maxDepth}      — max tree depth (default 8)</li>
 *   <li>{@code minSamples}    — min samples to split a node (default 4)</li>
 *   <li>{@code featureFraction} — fraction of features per split (default √F/F)</li>
 * </ul>
 *
 * <p>Bagging: each tree is trained on a bootstrap sample (sample-with-replacement
 * of the full training set).</p>
 */
public class RandomForestClassifier implements Serializable {

    private static final long serialVersionUID = 1L;

    // ── Configuration ─────────────────────────────────────────────────────────
    private final int numTrees;
    private final int maxDepth;
    private final int minSamples;
    private final double featureFraction;

    // ── Model state ───────────────────────────────────────────────────────────
    private List<DecisionTree> trees;
    private String[] classes;
    private boolean trained = false;
    private final Random rng;

    public record Prediction(String label, double probability,
                             double[] classProbabilities, String[] classNames) {}

    // ── Constructors ──────────────────────────────────────────────────────────

    public RandomForestClassifier() {
        this(50, 8, 4, 0.0, 42L);
    }

    public RandomForestClassifier(int numTrees, int maxDepth, int minSamples,
                                   double featureFraction, long seed) {
        this.numTrees        = numTrees;
        this.maxDepth        = maxDepth;
        this.minSamples      = minSamples;
        this.featureFraction = featureFraction;
        this.rng             = new Random(seed);
    }

    // ── Training ──────────────────────────────────────────────────────────────

    public void train(double[][] X, String[] y) {
        if (X.length != y.length || X.length == 0) {
            throw new IllegalArgumentException("X and y must be non-empty and same length");
        }

        // Map classes
        Set<String> classSet = new LinkedHashSet<>();
        Collections.addAll(classSet, y);
        classes = classSet.toArray(new String[0]);

        int F = X[0].length;
        int numFeatures = featureFraction > 0
            ? (int) Math.max(1, featureFraction * F)
            : (int) Math.max(1, Math.sqrt(F));   // default: sqrt(F)

        trees = new ArrayList<>(numTrees);
        for (int t = 0; t < numTrees; t++) {
            // Bootstrap sample
            int N = X.length;
            int[] idx = new int[N];
            for (int i = 0; i < N; i++) idx[i] = rng.nextInt(N);

            double[][] Xb = new double[N][];
            String[]   yb = new String[N];
            for (int i = 0; i < N; i++) { Xb[i] = X[idx[i]]; yb[i] = y[idx[i]]; }

            DecisionTree tree = new DecisionTree(maxDepth, minSamples, numFeatures,
                                                 new Random(rng.nextLong()), classes);
            tree.fit(Xb, yb);
            trees.add(tree);
        }
        trained = true;
    }

    // ── Prediction ────────────────────────────────────────────────────────────

    public Prediction predict(double[] x) {
        ensureTrained();
        int C = classes.length;
        double[] votes = new double[C];

        Map<String, Integer> classIndex = new HashMap<>();
        for (int i = 0; i < C; i++) classIndex.put(classes[i], i);

        for (DecisionTree tree : trees) {
            String vote = tree.predict(x);
            votes[classIndex.get(vote)]++;
        }

        // Normalise to probabilities
        for (int i = 0; i < C; i++) votes[i] /= numTrees;

        int best = 0;
        for (int i = 1; i < C; i++) if (votes[i] > votes[best]) best = i;

        return new Prediction(classes[best], votes[best], votes, classes);
    }

    /** Evaluate on a test set. Returns accuracy, precision, recall, f1. */
    public Map<String, Double> evaluate(double[][] X, String[] y, String positiveClass) {
        ensureTrained();
        int tp = 0, fp = 0, fn = 0, correct = 0;
        for (int i = 0; i < X.length; i++) {
            String pred  = predict(X[i]).label();
            String truth = y[i];
            if (pred.equals(truth))                                      correct++;
            if (pred.equals(positiveClass) && truth.equals(positiveClass)) tp++;
            if (pred.equals(positiveClass) && !truth.equals(positiveClass)) fp++;
            if (!pred.equals(positiveClass) && truth.equals(positiveClass)) fn++;
        }
        double acc  = (double) correct / X.length;
        double prec = (tp + fp) == 0 ? 0.0 : (double) tp / (tp + fp);
        double rec  = (tp + fn) == 0 ? 0.0 : (double) tp / (tp + fn);
        double f1   = (prec + rec) == 0 ? 0.0 : 2 * prec * rec / (prec + rec);
        return Map.of("accuracy", acc, "precision", prec, "recall", rec, "f1", f1);
    }

    public boolean isTrained()    { return trained; }
    public String[] getClasses()  { return Arrays.copyOf(classes, classes.length); }

    private void ensureTrained() {
        if (!trained) throw new IllegalStateException("Model has not been trained");
    }

    // ══════════════════════════════════════════════════════════════════════════
    // Inner class: single CART Decision Tree
    // ══════════════════════════════════════════════════════════════════════════

    private static class DecisionTree implements Serializable {
        private static final long serialVersionUID = 1L;

        private final int maxDepth;
        private final int minSamples;
        private final int numFeatures;
        private final Random rng;
        private final String[] allClasses;
        private Node root;

        DecisionTree(int maxDepth, int minSamples, int numFeatures,
                     Random rng, String[] allClasses) {
            this.maxDepth    = maxDepth;
            this.minSamples  = minSamples;
            this.numFeatures = numFeatures;
            this.rng         = rng;
            this.allClasses  = allClasses;
        }

        void fit(double[][] X, String[] y) {
            root = buildNode(X, y, 0);
        }

        String predict(double[] x) {
            Node node = root;
            while (!node.isLeaf) {
                node = x[node.featureIdx] <= node.threshold ? node.left : node.right;
            }
            return node.label;
        }

        private Node buildNode(double[][] X, String[] y, int depth) {
            // Stopping criteria
            if (depth >= maxDepth || X.length < minSamples || isPure(y)) {
                return new Node(majorityClass(y));
            }

            int F = X[0].length;
            // Random feature subset
            int[] features = randomSubset(F, numFeatures);

            double bestGini = Double.MAX_VALUE;
            int bestFeat    = -1;
            double bestThresh = 0.0;

            for (int fi : features) {
                // Find best split on this feature
                double[] vals = uniqueSorted(X, fi);
                for (int vi = 0; vi < vals.length - 1; vi++) {
                    double thresh = (vals[vi] + vals[vi + 1]) / 2.0;
                    double gini   = giniSplit(X, y, fi, thresh);
                    if (gini < bestGini) {
                        bestGini = gini; bestFeat = fi; bestThresh = thresh;
                    }
                }
            }

            if (bestFeat < 0) return new Node(majorityClass(y));

            // Partition
            List<double[]> lX = new ArrayList<>(), rX = new ArrayList<>();
            List<String>   lY = new ArrayList<>(), rY = new ArrayList<>();
            for (int i = 0; i < X.length; i++) {
                if (X[i][bestFeat] <= bestThresh) { lX.add(X[i]); lY.add(y[i]); }
                else                              { rX.add(X[i]); rY.add(y[i]); }
            }
            if (lX.isEmpty() || rX.isEmpty()) return new Node(majorityClass(y));

            Node node    = new Node(bestFeat, bestThresh);
            node.left    = buildNode(lX.toArray(new double[0][]), lY.toArray(new String[0]), depth + 1);
            node.right   = buildNode(rX.toArray(new double[0][]), rY.toArray(new String[0]), depth + 1);
            return node;
        }

        private double giniSplit(double[][] X, String[] y, int fi, double thresh) {
            int nL = 0, nR = 0;
            Map<String, Integer> cL = new HashMap<>(), cR = new HashMap<>();
            for (int i = 0; i < X.length; i++) {
                if (X[i][fi] <= thresh) { nL++; cL.merge(y[i], 1, Integer::sum); }
                else                   { nR++; cR.merge(y[i], 1, Integer::sum); }
            }
            int N = X.length;
            return ((double) nL / N) * gini(cL, nL) + ((double) nR / N) * gini(cR, nR);
        }

        private double gini(Map<String, Integer> counts, int total) {
            double g = 1.0;
            for (int c : counts.values()) g -= Math.pow((double) c / total, 2);
            return g;
        }

        private boolean isPure(String[] y) {
            String first = y[0];
            for (String s : y) if (!s.equals(first)) return false;
            return true;
        }

        private String majorityClass(String[] y) {
            Map<String, Integer> counts = new HashMap<>();
            for (String s : y) counts.merge(s, 1, Integer::sum);
            // Tie-break by allClasses order for determinism
            String best = allClasses[0];
            int    max  = -1;
            for (String cls : allClasses) {
                int c = counts.getOrDefault(cls, 0);
                if (c > max) { max = c; best = cls; }
            }
            return best;
        }

        private int[] randomSubset(int total, int k) {
            int[] idx = new int[total];
            for (int i = 0; i < total; i++) idx[i] = i;
            // Fisher-Yates partial shuffle
            for (int i = 0; i < k; i++) {
                int j = i + rng.nextInt(total - i);
                int tmp = idx[i]; idx[i] = idx[j]; idx[j] = tmp;
            }
            return Arrays.copyOf(idx, k);
        }

        private double[] uniqueSorted(double[][] X, int fi) {
            TreeSet<Double> set = new TreeSet<>();
            for (double[] row : X) set.add(row[fi]);
            double[] arr = new double[set.size()];
            int i = 0;
            for (double v : set) arr[i++] = v;
            return arr;
        }
    }

    // ── Node ──────────────────────────────────────────────────────────────────

    private static class Node implements Serializable {
        private static final long serialVersionUID = 1L;
        boolean isLeaf;
        String  label;        // leaf only
        int     featureIdx;   // internal only
        double  threshold;    // internal only
        Node    left, right;  // internal only

        Node(String leafLabel) { this.isLeaf = true; this.label = leafLabel; }
        Node(int fi, double t) { this.isLeaf = false; this.featureIdx = fi; this.threshold = t; }
    }
}
