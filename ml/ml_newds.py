# ================================================================
# train_export_model.py
# Improved Logistic Regression (30 real features)
# ================================================================

import json
import re
import math
from collections import Counter
from urllib.parse import urlparse, parse_qs

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

CSV_PATH = r"C:\Users\vanim\OneDrive\Documents\archive_(10)[1]\phishing_site_urls.csv"
EXPORT_JSON = "model.json"


# ================================================================
# 1️⃣ HELPER: Shannon Entropy
# ================================================================
def shannon_entropy(s):
    if not s:
        return 0
    counts = Counter(s)
    total = len(s)
    return -sum((count/total) * math.log2(count/total) for count in counts.values())


# ================================================================
# 2️⃣ FEATURE EXTRACTION (12 + 18 = 30 FEATURES)
# ================================================================
def extract_features(url):

    if not isinstance(url, str):
        url = ""

    # Add scheme
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    try:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        path = parsed.path or ""
        full_url = parsed.geturl()
    except:
        parsed = None
        host = ""
        path = ""
        full_url = url

    # ---- Original 12 basic phishing features ----
    using_ip        = 1 if re.match(r"\d+\.\d+\.\d+\.\d+", host) else -1
    long_url        = 1 if len(full_url) > 75 else -1
    short_url       = 1 if any(s in host for s in ["bit.ly","goo.gl","tinyurl.com","t.co"]) else -1
    symbol_at       = 1 if "@" in full_url else -1
    redirecting     = 1 if full_url.count("//") > 1 else -1
    prefix_suffix   = 1 if "-" in host else -1
    subdomains      = 1 if host.count(".") > 2 else -1
    https           = -1 if full_url.startswith("https") else 1
    domain_reg_len  = 1 if len(host) < 7 else -1
    favicon         = -1

    try:
        port = parsed.port
    except:
        port = None

    non_std_port    = 1 if port not in (80,443,None) else -1
    https_domainurl = 1 if "https" in host else -1

    # ---- 18 NEW REAL FEATURES ----
    url_length      = len(full_url)
    hostname_length = len(host)
    path_length     = len(path)

    digit_count     = sum(c.isdigit() for c in full_url)
    special_count   = sum(c in "@-_=+?%&/" for c in full_url)

    query_str = parsed.query if parsed else ""
    query_params = len(parse_qs(query_str))
    entropy         = shannon_entropy(full_url)

    num_dots        = full_url.count(".")
    num_hyphens     = full_url.count("-")

    # TLD suspicious?
    suspicious_tlds = ["tk","ml","ga","cf","gq"]
    tld = host.split(".")[-1] if "." in host else ""
    tld_suspicious  = 1 if tld in suspicious_tlds else -1

    domain_tokens   = len(host.split("."))
    path_tokens     = len([p for p in path.split("/") if p.strip()])

    hex_encoded     = 1 if "%" in full_url else -1
    sensitive_flag  = 1 if any(w in full_url.lower() 
                        for w in ["login","bank","verify","secure","signin"]) else -1

    long_domain_flag = 1 if len(host) > 30 else -1
    unusual_port_flag = 1 if port not in (80,443,None) else -1

    multi_slash     = 1 if full_url.count("//") > 1 else -1
    suspect_subdir  = 1 if "/~" in path else -1
    digit_ratio = digit_count / url_length if url_length else 0
    special_ratio = special_count / url_length if url_length else 0

    ends_with_file = 1 if any(path.endswith(ext) 
                       for ext in [".php",".html",".htm",".asp",".aspx",".cfm"]) else -1

    ip_in_path = 1 if re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", path) else -1

    sensitive_count = sum(w in full_url.lower() 
                       for w in ["login","secure","verify","account","bank","auth","password","update"])
    new_features = [
        url_length, hostname_length, path_length,
        digit_count, special_count,
        query_params, entropy,
        num_dots, num_hyphens,
        tld_suspicious, domain_tokens, path_tokens,
        hex_encoded, sensitive_flag, long_domain_flag,
        unusual_port_flag, multi_slash, suspect_subdir,
        digit_ratio, special_ratio,
        ends_with_file, ip_in_path,
        sensitive_count
    ]

    return [
        using_ip, long_url, short_url, symbol_at, redirecting,
        prefix_suffix, subdomains, https, domain_reg_len,
        favicon, non_std_port, https_domainurl,
        *new_features
    ]


# ================================================================
# 3️⃣ LOAD + CLEAN DATA
# ================================================================
def load_data(csv_path):
    df = pd.read_csv(csv_path)

    df = df.drop_duplicates(subset=["URL"])
    df = df.dropna()

    df["Label"] = df["Label"].str.lower()
    df["label_enc"] = df["Label"].map({"bad": 1, "good": 0})

    features = df["URL"].apply(extract_features)
    X = np.vstack(features.values)
    y = df["label_enc"].values

    # List of 30 feature names
    feature_cols = [
        "UsingIP","LongURL","ShortURL","Symbol@","Redirecting",
        "PrefixSuffix","SubDomains","HTTPS","DomainRegLen",
        "Favicon","NonStdPort","HTTPSDomainURL",

        "URL_Length","Host_Length","Path_Length",
        "Digit_Count","Special_Count",
        "Query_Params","Entropy",
        "Dot_Count","Hyphen_Count",
        "Suspicious_TLD","Domain_Tokens","Path_Tokens",
        "Hex_Encoded","Sensitive_Word","Long_Domain",
        "Unusual_Port","Multi_Slash","Suspect_Subdir",

        # PHASE 2 ADVANCED FEATURES
        "Digit_Ratio","Special_Ratio",
        "Ends_With_File","IP_In_Path",
        "Sensitive_Count"
    ]


    return X, y, feature_cols


# ================================================================
# 4️⃣ TRAIN + EXPORT MODEL
# ================================================================
def train_and_export(X, y, feature_cols, export_json):

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s  = scaler.transform(X_test)

    # Logistic Regression with improved hyperparameters
    logreg = LogisticRegression(
        solver="liblinear",
        penalty="l2",
        C=3.0,
        class_weight={0: 1.0, 1: 3.0},
        max_iter=500,
        random_state=42
    )

    logreg.fit(X_train_s, y_train)
    y_pred = logreg.predict(X_test_s)

    print("\n=============== LOGISTIC REGRESSION RESULTS ===============")
    print("Accuracy:", accuracy_score(y_test, y_pred))
    print("\nClassification Report:\n", classification_report(y_test, y_pred))
    print("Confusion Matrix:\n", confusion_matrix(y_test, y_pred))

    # Export lightweight model for Chrome Extension
    export_obj = {
        "feature_names": feature_cols,
        "scaler_mean": scaler.mean_.tolist(),
        "scaler_scale": scaler.scale_.tolist(),

        "logistic": {
            "coef": logreg.coef_.tolist()[0],
            "intercept": float(logreg.intercept_[0]),
            "classes": [0, 1]
        }
    }

    with open(export_json, "w") as f:
        json.dump(export_obj, f, indent=2)

    print(f"\n🎉 Model exported to {export_json}")


# ================================================================
# MAIN
# ================================================================
if __name__ == "__main__":
    X, y, feature_cols = load_data(CSV_PATH)
    train_and_export(X, y, feature_cols, EXPORT_JSON)
