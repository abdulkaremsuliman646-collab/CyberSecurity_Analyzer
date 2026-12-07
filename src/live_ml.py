import os
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from url_feature_extractor import extract_url_features

LIVE_MODEL_PATH = "models/live_url_model.joblib"


def url_to_feature_row(url):
    f = extract_url_features(url)
    clean_url = f["url"]
    hostname = f["hostname"] or ""

    return {
        "url_length": f["url_length"],
        "hostname_length": len(hostname),
        "digit_count": f["digit_count"],
        "digit_ratio": f["digit_ratio"],
        "dot_count": f["dot_count"],
        "hyphen_count": f["hyphen_count"],
        "slash_count": clean_url.count('/'),
        "qm_count": clean_url.count('?'),
        "eq_count": clean_url.count('='),
        "has_at_symbol": int(f["has_at_symbol"]),
        "uses_https": int(f["uses_https"]),
        "has_ip": int(f["has_ip"]),
        "subdomain_count": f["subdomain_count"],
        "suspicious_keywords_count": f["suspicious_keywords_count"],
    }


def build_feature_matrix(urls):
    rows = []
    for url in urls:
        row = url_to_feature_row(url)
        rows.append(row)  
    return pd.DataFrame(rows)


def train_live_model(
    train_path="data/Training.parquet",
    test_path="data/Testing.parquet",
    model_path=LIVE_MODEL_PATH
):
    train_df = pd.read_parquet(train_path)
    test_df = pd.read_parquet(test_path)

    X_train = build_feature_matrix(train_df["url"])
    y_train = (train_df["status"] == "phishing").astype(int)

    X_test = build_feature_matrix(test_df["url"])
    y_test = (test_df["status"] == "phishing").astype(int)

    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    metrics = {
        "accuracy": accuracy_score(y_test, y_pred),
        "precision": precision_score(y_test, y_pred),
        "recall": recall_score(y_test, y_pred),
        "f1_score": f1_score(y_test, y_pred),
    }

    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    joblib.dump(model, model_path, compress=3)
    return model, metrics

def predict_url_ml(url, model_path=LIVE_MODEL_PATH):
    if not os.path.exists(model_path):
        return None
    model = joblib.load(model_path)
    X = build_feature_matrix([url])
    return float(model.predict_proba(X)[0][1])

if __name__ == "__main__":
    print("Training Live URL ML Model on real URLs...")
    _, metrics = train_live_model()
    print(f"Accuracy  : {metrics['accuracy'] * 100:.2f}%")
    print(f"Precision : {metrics['precision'] * 100:.2f}%")
    print(f"Recall    : {metrics['recall'] * 100:.2f}%")
    print(f"F1-Score  : {metrics['f1_score'] * 100:.2f}%")
    print(f"Saved to  : {LIVE_MODEL_PATH}")