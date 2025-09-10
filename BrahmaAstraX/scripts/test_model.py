# test_model.py
import sys
import pandas as pd
import xgboost as xgb
from feature_extractor import extract_features_from_json
from sklearn.metrics import classification_report

def load_features(path):
    if path.endswith('.csv'):
        df = pd.read_csv(path)
    elif path.endswith('.json'):
        features = extract_features_from_json(path)
        # handle dict or list
        if isinstance(features, dict):
            df = pd.DataFrame([features])
        elif isinstance(features, list):
            df = pd.DataFrame(features)
        else:
            raise ValueError(f"Unknown feature type: {type(features)}")
    else:
        raise ValueError("Unsupported file format. Use CSV or JSON.")
    return df

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python test_model.py path/to/features.csv_or_json")
        sys.exit(1)

    features_path = sys.argv[1]
    X_test = load_features(features_path)

    # Extract labels if present
    has_labels = 'label' in X_test.columns
    if has_labels:
        y_test = X_test['label']
        X_test = X_test.drop('label', axis=1)

    # Load model
    model = xgb.XGBClassifier()
    model.load_model('../models/xgboost_model.json')

    # Predict
    preds = model.predict(X_test)
    probs = model.predict_proba(X_test)[:, 1]  # probability of fake (kept for potential use, but not printed)

    print("Predictions:")
    for i, pred in enumerate(preds):
        label = 'Fake' if pred == 1 else 'Genuine'
        print(f"Sample {i+1}: {label}")

    if has_labels:
        print("\nClassification Report:")
        print(classification_report(y_test, preds))