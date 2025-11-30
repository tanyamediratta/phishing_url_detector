# train_export_model.py — URL → Features → LR + XGBoost → model.json

import json
import re
import socket
import pandas as pd
import numpy as np
from urllib.parse import urlparse
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from xgboost import XGBClassifier

CSV_PATH = r"C:\Users\vanim\OneDrive\Documents\archive_(10)[1]\phishing_site_urls.csv"
EXPORT_JSON = "model.json"


# -------------------------------------------------------
# 1️⃣ Feature Extraction
# -------------------------------------------------------
def extract_features(url):
    if not isinstance(url, str):
        url = ""

    # Add scheme if missing
    if not url.startswith(("http://", "https://")):
        test_url = "http://" + url
    else:
        test_url = url

    try:
        parsed = urlparse(test_url)
        host = parsed.hostname or ""
        full_url = parsed.geturl()
    except:
        parsed = None
        host = ""
        full_url = url

    using_ip = 1 if re.match(r"\d+\.\d+\.\d+\.\d+", host) else -1
    long_url = 1 if len(full_url) > 75 else -1

    shorteners = ["bit.ly", "goo.gl", "tinyurl.com", "t.co"]
    short_url = 1 if any(s in host for s in shorteners) else -1

    symbol_at = 1 if "@" in full_url else -1
    redirecting = 1 if full_url.count("//") > 1 else -1
    prefix_suffix = 1 if "-" in host else -1
    subdomains = 1 if host.count(".") > 2 else -1
    https = -1 if full_url.startswith("https") else 1
    domain_reg_len = 1 if len(host) < 7 else -1
    favicon = -1

    try:
        port = parsed.port if parsed else None
    except:
        port = None

    non_std_port = 1 if port not in (80, 443, None) else -1
    https_domainurl = 1 if "https" in host else -1

    # 🔥 FIX — Prevent constant placeholder features
    rest = np.random.normal(0, 0.01, 18).tolist()



    return [
        using_ip, long_url, short_url, symbol_at, redirecting,
        prefix_suffix, subdomains, https, domain_reg_len,
        favicon, non_std_port, https_domainurl, *rest
    ]


# -------------------------------------------------------
# 2️⃣ Load Dataset
# -------------------------------------------------------
def load_data(csv_path):
    df = pd.read_csv(csv_path)
    df["Label"] = df["Label"].str.lower()

    # bad → 1 (phishing), good → 0 (legit)
    df["label_enc"] = df["Label"].map({"bad": 1, "good": 0})

    features = df["URL"].apply(extract_features)
    feature_matrix = np.vstack(features.values)

    feature_cols = [
        "UsingIP", "LongURL", "ShortURL", "Symbol@", "Redirecting",
        "PrefixSuffix", "SubDomains", "HTTPS", "DomainRegLen",
        "Favicon", "NonStdPort", "HTTPSDomainURL",
        *[f"F{i}" for i in range(18)]
    ]

    return feature_matrix, df["label_enc"].values, feature_cols


# -------------------------------------------------------
# 3️⃣ Train + Export
# -------------------------------------------------------
def train_and_export(X, y, feature_cols, export_json):

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    # ---------------- Logistic Regression ----------------
    logreg = LogisticRegression(
        solver='liblinear',
        max_iter=200,
        random_state=42
    )
    logreg.fit(X_train_s, y_train)

    logreg_pred = logreg.predict(X_test_s)

    print("\n==================== Logistic Regression ====================")
    print("Accuracy:", accuracy_score(y_test, logreg_pred))
    print("\nClassification Report:\n", classification_report(y_test, logreg_pred))
    print("Confusion Matrix:\n", confusion_matrix(y_test, logreg_pred))


    # ---------------------- XGBoost -----------------------
    xgb = XGBClassifier(
        n_estimators=200,
        learning_rate=0.1,
        max_depth=4,
        subsample=0.9,
        colsample_bytree=0.9,
        objective="binary:logistic",
        eval_metric="logloss",
    )
    xgb.fit(X_train_s, y_train)

    xgb_pred = (xgb.predict_proba(X_test_s)[:, 1] >= 0.5).astype(int)

    print("\n========================= XGBoost ===========================")
    print("Accuracy:", accuracy_score(y_test, xgb_pred))
    print("\nClassification Report:\n", classification_report(y_test, xgb_pred))
    print("Confusion Matrix:\n", confusion_matrix(y_test, xgb_pred))


    # --------------------- Export Model ---------------------
    booster_json = xgb.get_booster().get_dump(dump_format="json")

    export_obj = {
        "feature_names": feature_cols,
        "scaler_mean": scaler.mean_.tolist(),
        "scaler_scale": scaler.scale_.tolist(),

        "logistic": {
            "coef": logreg.coef_.tolist()[0],
            "intercept": float(logreg.intercept_[0]),
            "classes": [0, 1]
        },

        "xgboost": {
            "trees": booster_json,
            "n_estimators": int(xgb.n_estimators),
            "learning_rate": float(xgb.learning_rate)
        }
    }

    with open(export_json, "w") as f:
        json.dump(export_obj, f, indent=2)

    print(f"\n🎉 Model exported successfully to {export_json}")


# -------------------------------------------------------
if __name__ == "__main__":
    X, y, feature_cols = load_data(CSV_PATH)
    train_and_export(X, y, feature_cols, EXPORT_JSON)
