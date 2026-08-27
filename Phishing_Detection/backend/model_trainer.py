import os
import re
import json
import joblib
import pandas as pd
import numpy as np
from urllib.parse import urlparse

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, accuracy_score, precision_score, recall_score, confusion_matrix

import dataset_generator

# Directory setup
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = os.path.join(BASE_DIR, "models")
os.makedirs(MODELS_DIR, exist_ok=True)

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "update", "account", "billing", "signin",
    "banking", "password", "reset", "support", "online", "free", "claim",
    "refund", "webscr", "confirm", "portal", "security"
]

def extract_lexical_features(url):
    """
    Extracts lexical features from a URL.
    Returns a dict of features.
    Must be kept in sync with inference feature extraction.
    """
    # Parse URL
    try:
        parsed = urlparse(url)
        hostname = parsed.netloc or ""
        path = parsed.path or ""
        query = parsed.query or ""
    except Exception:
        hostname = ""
        path = ""
        query = ""
        
    url_len = len(url)
    host_len = len(hostname)
    path_len = len(path)
    query_len = len(query)
    
    dot_count = url.count(".")
    hyphen_count = url.count("-")
    subdomain_count = max(0, hostname.count(".") - 1) if hostname else 0
    
    # Digit ratio
    digits = sum(c.isdigit() for c in url)
    digit_ratio = digits / url_len if url_len > 0 else 0.0
    
    # Presence flags
    has_at = 1 if "@" in url else 0
    
    # IP address presence check
    ip_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
    # remove port if present
    clean_host = hostname.split(":")[0] if ":" in hostname else hostname
    is_ip = 1 if re.match(ip_pattern, clean_host) else 0
    
    # Count suspicious keywords in url
    kw_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url.lower())
    
    # Symbol counts
    symbol_count = url.count("?") + url.count("=") + url.count("&") + url.count("_") + url.count("%")
    
    return {
        "url_length": url_len,
        "hostname_length": host_len,
        "path_length": path_len,
        "query_length": query_len,
        "dot_count": dot_count,
        "hyphen_count": hyphen_count,
        "subdomain_count": subdomain_count,
        "digit_ratio": digit_ratio,
        "has_at": has_at,
        "is_ip": is_ip,
        "keyword_count": kw_count,
        "symbol_count": symbol_count
    }

def train_email_model():
    print("--- Training Email Classifier ---")
    csv_path = os.path.join(MODELS_DIR, "email_dataset.csv")
    if not os.path.exists(csv_path):
        print("Email dataset not found. Generating...")
        dataset_generator.generate_email_dataset()
        
    df = pd.read_csv(csv_path)
    
    # Vectorizer
    vectorizer = TfidfVectorizer(stop_words='english', max_features=3000, ngram_range=(1, 2))
    X = vectorizer.fit_transform(df['text'])
    y = df['label']
    
    X_train, X_val, y_train, y_val = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    # Model
    model = MultinomialNB(alpha=0.1)
    model.fit(X_train, y_train)
    
    # Evaluate
    preds = model.predict(X_val)
    acc = accuracy_score(y_val, preds)
    prec = precision_score(y_val, preds)
    rec = recall_score(y_val, preds)
    cm = confusion_matrix(y_val, preds).tolist()
    
    print(f"Accuracy: {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall: {rec:.4f}")
    
    # Save binaries
    joblib.dump(model, os.path.join(MODELS_DIR, "email_model.joblib"))
    joblib.dump(vectorizer, os.path.join(MODELS_DIR, "email_vectorizer.joblib"))
    
    metrics = {
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "confusion_matrix": cm,
        "samples": len(df)
    }
    return metrics

def train_url_model():
    print("--- Training URL Classifier ---")
    csv_path = os.path.join(MODELS_DIR, "url_dataset.csv")
    if not os.path.exists(csv_path):
        print("URL dataset not found. Generating...")
        dataset_generator.generate_url_dataset()
        
    df = pd.read_csv(csv_path)
    
    # Extract features for all rows
    print("Extracting lexical features...")
    feature_list = []
    for url in df['url']:
        feature_list.append(extract_lexical_features(url))
        
    features_df = pd.DataFrame(feature_list)
    feature_names = list(features_df.columns)
    
    X = features_df.values
    y = df['label'].values
    
    X_train, X_val, y_train, y_val = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    # Scaler
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_val_scaled = scaler.transform(X_val)
    
    # Model
    model = RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42)
    model.fit(X_train_scaled, y_train)
    
    # Evaluate
    preds = model.predict(X_val_scaled)
    acc = accuracy_score(y_val, preds)
    prec = precision_score(y_val, preds)
    rec = recall_score(y_val, preds)
    cm = confusion_matrix(y_val, preds).tolist()
    
    # Feature Importances
    importances = model.feature_importances_
    feature_importance_dict = dict(zip(feature_names, importances.tolist()))
    
    print(f"Accuracy: {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall: {rec:.4f}")
    
    # Save binaries
    joblib.dump(model, os.path.join(MODELS_DIR, "url_model.joblib"))
    joblib.dump(scaler, os.path.join(MODELS_DIR, "url_scaler.joblib"))
    
    metrics = {
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "confusion_matrix": cm,
        "feature_importances": feature_importance_dict,
        "samples": len(df)
    }
    return metrics

def main():
    email_metrics = train_email_model()
    url_metrics = train_url_model()
    
    summary = {
        "email_model": email_metrics,
        "url_model": url_metrics
    }
    
    metrics_path = os.path.join(MODELS_DIR, "model_metrics.json")
    with open(metrics_path, "w") as f:
        json.dump(summary, f, indent=4)
        
    print(f"All models trained and saved. Metrics saved at {metrics_path}")

if __name__ == "__main__":
    main()
