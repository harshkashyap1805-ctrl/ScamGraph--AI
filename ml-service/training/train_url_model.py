"""
train_url_model.py — Train the phishing URL classifier.

DATASETS:
1. REAL: Mendeley Phishing URL Dataset
   URL: https://data.mendeley.com/datasets/gdx3pkwp47/2
   Contains: 11,430 URLs (phishing + legitimate + defacement)

2. REAL: Kaggle Phishing URL Detection
   URL: https://www.kaggle.com/datasets/shashwatwork/phishing-dataset-for-machine-learning
   Columns: URL + label (1=phishing, 0=legitimate)

3. SYNTHETIC FALLBACK: Generated URLs for demonstration (see below)

HOW TO RUN:
    cd ml-service
    python -m training.train_url_model

OUTPUT:
    trained_models/url_model.pkl
"""

import os
import sys
import logging
import joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, confusion_matrix, classification_report
)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from app.preprocessing.url_feature_extractor import extract_url_features

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

DATASET_DIR = os.path.join(os.path.dirname(__file__), '..', 'datasets')
MODEL_DIR = os.path.join(os.path.dirname(__file__), '..', 'trained_models')
os.makedirs(MODEL_DIR, exist_ok=True)

FEATURE_COLUMNS = [
    "url_length", "domain_length", "num_dots", "num_hyphens",
    "num_underscores", "num_slashes", "num_at_symbols", "num_question_marks",
    "num_equal_signs", "num_ampersands", "num_digits_in_domain", "digit_ratio",
    "has_ip_address", "has_https", "has_www", "subdomain_depth",
    "path_length", "num_suspicious_keywords", "uses_url_shortener",
    "tld_risk_score", "has_unusual_characters", "entropy"
]


def load_url_dataset() -> pd.DataFrame:
    """Load URL dataset — tries real datasets, falls back to synthetic."""

    # Kaggle phishing dataset
    kaggle_path = os.path.join(DATASET_DIR, 'phishing_urls.csv')
    if os.path.exists(kaggle_path):
        logger.info(f"Loading URL dataset from {kaggle_path}")
        df = pd.read_csv(kaggle_path)
        # Normalize column names
        if 'url' in df.columns and 'label' in df.columns:
            df['label_binary'] = df['label'].apply(
                lambda x: 1 if str(x).lower() in ['phishing', '1', 'bad'] else 0
            )
            return df[['url', 'label_binary']].dropna()

    logger.warning(
        "No URL dataset found. Using synthetic data.\n"
        "LIMITATION: Synthetic URLs do not represent real phishing patterns.\n"
        "Download datasets from Kaggle or Mendeley for real training."
    )
    return _create_synthetic_url_dataset()


def _create_synthetic_url_dataset() -> pd.DataFrame:
    """
    ⚠️ SYNTHETIC DATA — for pipeline demonstration only.
    These are manually constructed URLs, not real phishing examples.
    """
    phishing_urls = [
        "http://192.168.1.1/hdfc-verify/login.php",
        "http://fakehdfcbank.ml/secure/account-verify",
        "http://www.sbi-kyc-update.tk/update.html",
        "http://bit.ly/hdfc-urgent-verify",
        "http://secure.paypal.com.fake.ml/signin",
        "http://amazon.in.deals.free.tk/claim-prize",
        "http://192.0.2.1/netbanking/icici/login",
        "http://paytm-cashback.xyz/claim?ref=urgent",
        "http://www.gov-income-tax-refund.tk/apply",
        "http://netflix.com.subscription.info/renew",
        "http://sbi-online-banking.ml/account/verify",
        "http://free-recharge.tk/airtel/claim-now",
        "http://uidai-aadhar-update.cf/update-kyc",
        "http://phonepe-verify-account.gq/otp",
        "http://hdfcbank-reward.info/redeem?code=WIN50K",
    ]

    legitimate_urls = [
        "https://www.hdfcbank.com/netbanking",
        "https://onlinesbi.com/personal/login.htm",
        "https://www.amazon.in/account/order-history",
        "https://www.irctc.co.in/nget/train-search",
        "https://accounts.google.com/signin",
        "https://www.flipkart.com/account/orders",
        "https://www.paytm.com/pay",
        "https://uidai.gov.in/aadhar-services",
        "https://www.incometax.gov.in/efiling",
        "https://www.netflix.com/in/login",
        "https://mail.google.com/mail/u/0/",
        "https://www.linkedin.com/in/username",
        "https://github.com/user/repository",
        "https://stackoverflow.com/questions",
        "https://www.indiapost.gov.in/VAS/Pages/Default.aspx",
    ]

    urls = phishing_urls + legitimate_urls
    labels = [1] * len(phishing_urls) + [0] * len(legitimate_urls)
    return pd.DataFrame({'url': urls, 'label_binary': labels})


def extract_features_for_all_urls(df: pd.DataFrame) -> np.ndarray:
    """Extract features for all URLs and return as numpy array."""
    logger.info(f"Extracting features for {len(df)} URLs...")
    features_list = []

    for url in df['url']:
        try:
            feats = extract_url_features(str(url))
            row = [float(feats.get(col, 0)) for col in FEATURE_COLUMNS]
            features_list.append(row)
        except Exception:
            features_list.append([0.0] * len(FEATURE_COLUMNS))

    return np.array(features_list)


def train_and_evaluate(X: np.ndarray, y: np.ndarray):
    """Train URL classifier and print evaluation metrics."""

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=100,
        class_weight='balanced',
        random_state=42,
        n_jobs=-1
    )
    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)

    print("\n" + "="*60)
    print("URL CLASSIFIER EVALUATION RESULTS")
    print("="*60)
    print(f"Accuracy:  {accuracy_score(y_test, y_pred):.4f} ({accuracy_score(y_test, y_pred):.1%})")
    print(f"Precision: {precision_score(y_test, y_pred, zero_division=0):.4f}")
    print(f"Recall:    {recall_score(y_test, y_pred, zero_division=0):.4f}")
    print(f"F1-Score:  {f1_score(y_test, y_pred, zero_division=0):.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred,
          target_names=['Legitimate', 'Phishing'], zero_division=0))

    # Feature importance
    importances = model.feature_importances_
    top_features = sorted(zip(FEATURE_COLUMNS, importances), key=lambda x: -x[1])[:5]
    print("\nTop 5 Most Important Features:")
    for feat, imp in top_features:
        print(f"  {feat:35s}: {imp:.4f}")
    print("="*60)

    if len(y) < 100:
        print("\n⚠️  WARNING: Synthetic dataset — metrics are not meaningful.")

    return model


if __name__ == "__main__":
    logger.info("Starting URL classifier training...")
    df = load_url_dataset()
    X = extract_features_for_all_urls(df)
    y = df['label_binary'].values
    model = train_and_evaluate(X, y)

    model_path = os.path.join(MODEL_DIR, 'url_model.pkl')
    joblib.dump(model, model_path)
    logger.info(f"URL model saved: {model_path}")
    print(f"\n✅ URL model saved to trained_models/url_model.pkl")
