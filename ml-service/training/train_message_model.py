"""
train_message_model.py — Train the SMS/message scam classifier.

DATASETS:
1. REAL: UCI SMS Spam Collection Dataset
   Download: https://archive.ics.uci.edu/ml/datasets/SMS+Spam+Collection
   File: SMSSpamCollection (tab-separated: label\tmessage)
   - 5574 messages, 747 spam (13.4%), 4827 ham (86.6%)
   - Labels: "spam" = scam, "ham" = legitimate

2. REAL: Kaggle SMS Spam Dataset
   URL: https://www.kaggle.com/datasets/uciml/sms-spam-collection-dataset
   File: spam.csv (columns: v1=label, v2=message)

3. SYNTHETIC FALLBACK (used if neither dataset is found):
   This script generates a small synthetic dataset for demonstration.
   IMPORTANT LIMITATION: Synthetic data does NOT represent real-world
   patterns accurately. Models trained on it will have poor generalization.
   For real deployment, use the UCI or Kaggle datasets above.

HOW TO RUN:
    cd ml-service
    python -m training.train_message_model

OUTPUT:
    trained_models/message_model.pkl     ← Trained Random Forest
    trained_models/tfidf_vectorizer.pkl  ← Fitted TF-IDF transformer
    
EXPECTED METRICS (with UCI SMS dataset, ~5500 samples):
    Accuracy:  ~97-98%
    Precision: ~95-97%
    Recall:    ~90-95%
    F1-Score:  ~93-96%
"""

import os
import sys
import logging
import joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.naive_bayes import MultinomialNB
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, confusion_matrix, classification_report
)
from sklearn.pipeline import Pipeline

# Add parent directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from app.preprocessing.text_preprocessor import preprocess_text

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

# Paths
DATASET_DIR = os.path.join(os.path.dirname(__file__), '..', 'datasets')
MODEL_DIR = os.path.join(os.path.dirname(__file__), '..', 'trained_models')
os.makedirs(MODEL_DIR, exist_ok=True)


def load_dataset() -> pd.DataFrame:
    """
    Load the SMS spam dataset.
    Tries multiple file formats in priority order.
    Falls back to synthetic data if nothing is found.
    """

    # Option 1: UCI SMSSpamCollection (tab-separated, no header)
    uci_path = os.path.join(DATASET_DIR, 'SMSSpamCollection')
    if os.path.exists(uci_path):
        logger.info(f"Loading UCI SMS Spam Collection from {uci_path}")
        df = pd.read_csv(uci_path, sep='\t', header=None, names=['label', 'message'],
                         encoding='latin-1')
        df['label_binary'] = (df['label'] == 'spam').astype(int)
        logger.info(f"Loaded {len(df)} messages: {df['label_binary'].sum()} spam, "
                    f"{len(df) - df['label_binary'].sum()} ham")
        return df

    # Option 2: Kaggle spam.csv format
    kaggle_path = os.path.join(DATASET_DIR, 'spam.csv')
    if os.path.exists(kaggle_path):
        logger.info(f"Loading Kaggle SMS dataset from {kaggle_path}")
        df = pd.read_csv(kaggle_path, encoding='latin-1')
        df = df.rename(columns={'v1': 'label', 'v2': 'message'})
        df = df[['label', 'message']].dropna()
        df['label_binary'] = (df['label'] == 'spam').astype(int)
        return df

    # Option 3: Synthetic fallback dataset
    logger.warning(
        "No dataset found in datasets/ directory!\n"
        "Using SYNTHETIC demonstration data.\n"
        "LIMITATION: This model will not generalize well to real data.\n"
        "Download the UCI SMS Spam Collection dataset for production use.\n"
        "URL: https://archive.ics.uci.edu/ml/datasets/SMS+Spam+Collection"
    )
    return _create_synthetic_dataset()


def _create_synthetic_dataset() -> pd.DataFrame:
    """
    Creates a small synthetic dataset for demonstration.

    ⚠️ LIMITATION WARNING ⚠️
    This is NOT a real training dataset. It contains hand-crafted examples
    to demonstrate the pipeline. A real model needs thousands of real examples.
    """
    scam_messages = [
        "URGENT: Your account will be blocked! Click here to verify: http://fake-bank.com/verify",
        "Congratulations! You've won Rs.50,000. Send OTP to claim prize immediately",
        "Your KYC is incomplete. Update now or account suspended: http://sbi-kyc.xyz/update",
        "Dear customer, your debit card blocked. Call 9999999999 to unblock NOW",
        "Income Tax refund Rs.15,420 pending. Enter Aadhaar at http://itax-refund.tk",
        "ALERT: Unusual login detected. Verify identity: http://hdfc-secure.ml/login",
        "Free Netflix for 1 year! Click: bit.ly/netlfix-free-india confirm your account",
        "Your UPI account has unusual activity. OTP: verify at http://phonepe-verify.com",
        "Paytm: Rs.2000 cashback credited! Click to claim http://paytm-cb.info/claim now",
        "NOTICE: Legal action pending against you. Pay Rs.5000 to avoid arrest. Call now",
        "Amazon: Your order delivered but returned. Refund initiated verify bank http://amzn.tk",
        "Your HDFC credit limit increased. Confirm by sharing last 4 digits of card urgently",
        "Job offer! Earn Rs.10,000/day working from home. Reply YES to get started today",
        "Your Aadhar linked mobile number is about to be blocked. Update at http://uidai.ml",
        "SBI: Your account debited Rs.9999. If not done by you call 1800xxxx immediately",
        "WINNER! Lucky draw prize Rs.1 Lakh. Send OTP 847291 to claim. Expires today!",
        "VERIFY NOW: http://192.168.1.1/hdfc-verify or your account will be locked in 2 hours",
        "Get pre-approved loan Rs.2 lakh in 10 mins! No documents needed. Click http://loanxyz.tk",
        "Your Netflix subscription expired. Update payment at http://netflix-india.ml/renew",
        "Congratulations from Google Team! You've been selected for Rs.25,000 gift. Reply OTP"
    ]

    legitimate_messages = [
        "Hi, are you free for lunch tomorrow?",
        "Your OTP for internet banking is 847291. Valid for 10 minutes. Do not share with anyone.",
        "Meeting rescheduled to 3 PM. Please confirm attendance.",
        "Your HDFC Bank statement for October is ready. View at netbanking.hdfcbank.com",
        "Amazon.in: Order #123456 shipped. Expected delivery: Thu, Nov 7",
        "Happy Birthday! Wishing you all the best on your special day",
        "Reminder: Your appointment is tomorrow at 10 AM at City Hospital",
        "Your Swiggy order is out for delivery. ETA: 15 minutes",
        "Call me when you get a chance, need to discuss the project",
        "IRCTC: PNR 1234567890 ticket booked. Train 12345 on 15/12. Seat B2 34",
        "Your salary has been credited to your account",
        "Class cancelled today due to faculty meeting. Next class Monday",
        "Mom, I'll be late tonight. Don't wait for me for dinner.",
        "Flipkart: Your return has been approved. Refund of Rs.1499 in 5-7 days",
        "Water will be shut off for maintenance from 10 AM to 2 PM tomorrow",
        "Your Ola ride is confirmed. Driver Ramesh, KA-01-AB-1234, 4 mins away",
        "BSNL: Your bill for November is Rs.299. Pay by 15th to avoid disconnection",
        "Have you seen the new Marvel movie? Let's plan this weekend",
        "Project report submission deadline extended to December 15th",
        "Your blood test results are ready. Please collect from the lab."
    ]

    messages = scam_messages + legitimate_messages
    labels = [1] * len(scam_messages) + [0] * len(legitimate_messages)

    df = pd.DataFrame({
        'message': messages,
        'label': ['spam' if l == 1 else 'ham' for l in labels],
        'label_binary': labels
    })

    logger.info(f"Created synthetic dataset: {len(df)} messages ({sum(labels)} scam, {len(labels)-sum(labels)} legitimate)")
    return df


def preprocess_dataset(df: pd.DataFrame) -> pd.DataFrame:
    """Clean and preprocess all messages."""
    logger.info("Preprocessing messages...")
    df = df.copy()
    df['message_clean'] = df['message'].apply(preprocess_text)
    # Remove empty after preprocessing
    df = df[df['message_clean'].str.len() > 0]
    logger.info(f"After preprocessing: {len(df)} messages")
    return df


def train_and_evaluate(df: pd.DataFrame):
    """
    Train the Random Forest classifier and evaluate it.

    TRAIN/TEST SPLIT:
    80% training, 20% testing.
    stratify=y ensures both sets have the same spam/ham ratio.
    """
    X = df['message_clean'].values
    y = df['label_binary'].values

    # Split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )
    logger.info(f"Train set: {len(X_train)} | Test set: {len(X_test)}")

    # ── TF-IDF Vectorizer ────────────────────────────────────────
    # max_features=5000: keep only 5000 most informative words
    # ngram_range=(1,2): use single words AND word pairs
    # min_df=2: ignore words that appear in fewer than 2 documents
    tfidf = TfidfVectorizer(
        max_features=5000,
        ngram_range=(1, 2),
        min_df=2,
        sublinear_tf=True  # apply log to term frequencies
    )

    X_train_tfidf = tfidf.fit_transform(X_train)
    X_test_tfidf = tfidf.transform(X_test)

    # ── Random Forest Classifier ─────────────────────────────────
    # n_estimators=100: 100 decision trees (more = better accuracy but slower)
    # class_weight='balanced': handles imbalanced dataset (more ham than spam)
    rf_model = RandomForestClassifier(
        n_estimators=100,
        class_weight='balanced',
        random_state=42,
        n_jobs=-1  # use all CPU cores
    )
    rf_model.fit(X_train_tfidf, y_train)

    # ── Evaluation ───────────────────────────────────────────────
    y_pred = rf_model.predict(X_test_tfidf)

    print("\n" + "="*60)
    print("MESSAGE CLASSIFIER EVALUATION RESULTS")
    print("="*60)
    print(f"Accuracy:  {accuracy_score(y_test, y_pred):.4f} ({accuracy_score(y_test, y_pred):.1%})")
    print(f"Precision: {precision_score(y_test, y_pred, zero_division=0):.4f}")
    print(f"Recall:    {recall_score(y_test, y_pred, zero_division=0):.4f}")
    print(f"F1-Score:  {f1_score(y_test, y_pred, zero_division=0):.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Ham (Legit)', 'Spam (Scam)'], zero_division=0))
    print("Confusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print(f"             Predicted Ham  Predicted Spam")
    print(f"Actual Ham:       {cm[0][0]:4d}          {cm[0][1]:4d}")
    print(f"Actual Spam:      {cm[1][0]:4d}          {cm[1][1]:4d}")
    print("="*60)

    if len(df) < 100:
        print("\n⚠️  WARNING: Dataset is very small (synthetic data).")
        print("   These metrics are NOT representative of real-world performance.")
        print("   Download the UCI SMS Spam Collection for meaningful results.")

    return rf_model, tfidf


def save_models(model, tfidf):
    """Save trained models to disk using joblib."""
    model_path = os.path.join(MODEL_DIR, 'message_model.pkl')
    tfidf_path = os.path.join(MODEL_DIR, 'tfidf_vectorizer.pkl')

    joblib.dump(model, model_path)
    joblib.dump(tfidf, tfidf_path)

    logger.info(f"Model saved: {model_path}")
    logger.info(f"TF-IDF saved: {tfidf_path}")
    print(f"\n✅ Models saved to trained_models/")


if __name__ == "__main__":
    logger.info("Starting message classifier training...")
    df = load_dataset()
    df = preprocess_dataset(df)
    model, tfidf = train_and_evaluate(df)
    save_models(model, tfidf)
    logger.info("Training complete!")
