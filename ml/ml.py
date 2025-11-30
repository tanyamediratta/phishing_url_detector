# train_export_model.py — Logistic Regression + XGBoost

import json
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from xgboost import XGBClassifier


CSV_PATH = r"C:\Users\vanim\Downloads\archive (2)\phishing.csv"
EXPORT_JSON = "model.json"


def load_data(csv_path):
    df = pd.read_csv(csv_path)

    # Remove 'Index' column if present
    if "Index" in df.columns:
        df = df.drop(columns=["Index"])

    feature_cols = [c for c in df.columns if c != "class"]

    X = df[feature_cols].astype(float)

    # Flip labels correctly: -1 → phishing(1), 1 → legit(0)
    y = df["class"].replace({-1: 1, 1: 0}).astype(int)

    return X, y, feature_cols



def train_and_export(X, y, feature_cols, export_json):

    # Train-test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )

    # Scaling
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    # -----------------------------------------------------
    # 1️⃣ Train Logistic Regression
    # -----------------------------------------------------
    logreg = LogisticRegression(
        solver='liblinear',
        max_iter=200,
        random_state=42
    )
    logreg.fit(X_train_s, y_train)

    logreg_pred = logreg.predict(X_test_s)

    print("\n===== Logistic Regression =====")
    print("Accuracy:", accuracy_score(y_test, logreg_pred))
    print("Report:\n", classification_report(y_test, logreg_pred))
    print("Confusion Matrix:\n", confusion_matrix(y_test, logreg_pred))

    # -----------------------------------------------------
    # 2️⃣ Train XGBoost
    # -----------------------------------------------------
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

    print("\n===== XGBoost =====")
    print("Accuracy:", accuracy_score(y_test, xgb_pred))
    print("Report:\n", classification_report(y_test, xgb_pred))
    print("Confusion Matrix:\n", confusion_matrix(y_test, xgb_pred))

    # Dump XGBoost trees to JSON
    booster_json = xgb.get_booster().get_dump(dump_format="json")

    # -----------------------------------------------------
    # 3️⃣ Export EVERYTHING into one model.json
    # -----------------------------------------------------
    export_obj = {
        "feature_names": feature_cols,
        "scaler_mean": scaler.mean_.tolist(),
        "scaler_scale": scaler.scale_.tolist(),

        # Logistic Regression
        "logistic": {
            "coef": logreg.coef_.tolist()[0],
            "intercept": float(logreg.intercept_[0]),
            "classes": [int(c) for c in logreg.classes_.tolist()]
        },

        # XGBoost model
        "xgboost": {
            "trees": booster_json,
            "n_estimators": int(xgb.n_estimators),
            "learning_rate": float(xgb.learning_rate)
        }
    }

    with open(export_json, "w") as f:
        json.dump(export_obj, f, indent=2)

    print(f"\nModel exported to {export_json}")



if __name__ == "__main__":
    X, y, feature_cols = load_data(CSV_PATH)
    train_and_export(X, y, feature_cols, EXPORT_JSON)
