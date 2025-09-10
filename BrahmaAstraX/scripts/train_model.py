# train_model.py
# Train an XGBoost model from JSON reports

import os
import glob
import pandas as pd
import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

from feature_extractor import extract_features_from_json

def collect_features_from_jsons():
    """
    Collects features from all JSON reports in data/reports/
    Handles extract_features_from_json returning dict or list of dicts
    """
    # Project root = parent of scripts folder
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    reports_dir = os.path.join(project_root, 'data', 'reports')

    if not os.path.exists(reports_dir):
        raise ValueError(f"Reports directory not found: {reports_dir}")

    json_files = glob.glob(os.path.join(reports_dir, '*.json'))
    if not json_files:
        raise ValueError(f"No JSON reports found in {reports_dir}")

    data = []
    for json_path in json_files:
        features = extract_features_from_json(json_path)
        filename = os.path.basename(json_path).lower()

        # Assign label
        if 'original' in filename:
            label = 0
        elif 'fake' in filename:
            label = 1
        else:
            print(f"Skipping {json_path} - unknown label")
            continue

        # Handle dict or list of dicts
        if isinstance(features, dict):
            features['label'] = label
            data.append(features)
        elif isinstance(features, list):
            for f in features:
                if isinstance(f, dict):
                    f['label'] = label
                    data.append(f)
        else:
            print(f"Skipping {json_path} - invalid features type: {type(features)}")

    if not data:
        raise ValueError("No valid features found for training")

    df = pd.DataFrame(data)
    print(f"Collected {len(df)} samples from JSON reports")
    return df

if __name__ == '__main__':
    df = collect_features_from_jsons()
    X = df.drop('label', axis=1)
    y = df['label']

    # Split dataset
    if len(df) < 5:
        print("Small dataset; using all samples for training (no test split)")
        X_train, y_train = X, y
        X_test, y_test = None, None
    else:
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    # Train XGBoost
    model = xgb.XGBClassifier(
        objective='binary:logistic',
        eval_metric='logloss',
        use_label_encoder=False
    )
    model.fit(X_train, y_train)

    # Save model
    models_dir = os.path.join(os.path.dirname(__file__), '../models')
    os.makedirs(models_dir, exist_ok=True)
    model_path = os.path.join(models_dir, 'xgboost_model.json')
    model.save_model(model_path)
    print(f"Model saved to {model_path}")

    # Evaluate
    if X_test is not None:
        preds = model.predict(X_test)
        acc = accuracy_score(y_test, preds)
        print(f"Test Accuracy: {acc * 100:.2f}%")
    else:
        print("No test set for evaluation due to small dataset")
