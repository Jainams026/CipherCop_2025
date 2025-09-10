# scripts/predict_new_apk.py
# Updated to handle list/dict outputs and robust error handling

import sys
import os
import subprocess
import pandas as pd
import xgboost as xgb

# Paths (adjust as needed)
ANALYZER_SCRIPT = '../analyzer/forensic_apk_analyzer.py'
OUTPUT_DIR = '../data/reports/'
MODEL_PATH = '../models/xgboost_model.json'

def run_analyzer(apk_path):
    """Run the forensic analyzer to generate JSON report."""
    report_filename = os.path.join(OUTPUT_DIR, f"{os.path.splitext(os.path.basename(apk_path))[0]}_forensic_report.json")
    if not os.path.exists(OUTPUT_DIR):
        os.makedirs(OUTPUT_DIR)

    analyzer_abs = os.path.abspath(ANALYZER_SCRIPT)
    apk_abs = os.path.abspath(apk_path)
    output_abs = os.path.abspath(OUTPUT_DIR)

    if not os.path.exists(analyzer_abs):
        raise FileNotFoundError(f"Analyzer script not found at {analyzer_abs}")

    print(f"[*] Running analyzer: {analyzer_abs}")
    subprocess.run(['python', analyzer_abs, apk_abs, '-o', output_abs], check=True)
    return report_filename

def extract_features(report_path):
    """Extract features from JSON report using feature_extractor.py"""
    sys.path.append(os.path.dirname(__file__))
    try:
        from feature_extractor import extract_features_from_json
    except ImportError as e:
        raise ImportError(f"Could not import feature_extractor: {e}")

    features = extract_features_from_json(report_path)

    # Handle list/dict output
    if isinstance(features, list):
        if len(features) == 0:
            raise ValueError(f"No features extracted from {report_path}")
        features_dict = features[0]
    elif isinstance(features, dict):
        features_dict = features
    else:
        raise TypeError(f"Unexpected features type: {type(features)}")

    return features_dict

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python predict_new_apk.py path/to/new.apk")
        sys.exit(1)

    apk_path = sys.argv[1]
    if not os.path.exists(apk_path):
        print(f"[!] APK file does not exist: {apk_path}")
        sys.exit(1)

    print(f"[*] Scanning new APK: {apk_path}")

    # Step 1: Generate forensic report
    try:
        report_path = run_analyzer(apk_path)
        print(f"[+] Report generated: {report_path}")
    except Exception as e:
        print(f"[!] Analyzer failed: {e}")
        sys.exit(1)

    # Step 2: Extract features
    try:
        features_dict = extract_features(report_path)
        print(f"[+] Features extracted: {list(features_dict.keys())}")
    except Exception as e:
        print(f"[!] Feature extraction failed: {e}")
        sys.exit(1)

    # Step 3: Load model and predict
    try:
        model = xgb.XGBClassifier()
        model.load_model(MODEL_PATH)
    except Exception as e:
        print(f"[!] Failed to load model: {e}")
        sys.exit(1)

    try:
        X_new = pd.DataFrame([features_dict])
        pred = model.predict(X_new)[0]
        prob = model.predict_proba(X_new)[0][1]  # probability of "Fake" (kept for potential use, but not printed)
        label = 'Fake / High-Risk' if pred == 1 else 'Genuine / Beginning'
        print(f"\n[+] AI Prediction: {label}")
        if pred == 1:
            print("[!] Flagged for review: Suspicious banking APK detected.")
    except Exception as e:
        print(f"[!] Prediction failed: {e}")
        sys.exit(1)