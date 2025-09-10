# scripts/evaluate_model_accuracy.py
# Updated to use KFold instead of default StratifiedKFold for small datasets to avoid ValueError when n_splits > class members.

import pandas as pd
import xgboost as xgb
from sklearn.model_selection import train_test_split, cross_val_score, KFold
from sklearn.metrics import accuracy_score, classification_report
import os
import glob
import sys
from feature_extractor import extract_features_from_json

def collect_features_from_jsons(reports_dir='../data/reports/'):
    """
    Collects features from all JSON reports in the directory.
    Assigns label: 0 if 'original' in filename, 1 if 'fake' in filename.
    Handles if features is a list by taking the first dict.
    """
    json_files = glob.glob(os.path.join(reports_dir, '*.json'))
    if not json_files:
        raise ValueError(f"No JSON reports found in {reports_dir}")
    
    data = []
    for json_path in json_files:
        features = extract_features_from_json(json_path)
        
        # Handle if features is a list
        if isinstance(features, list):
            if len(features) == 0:
                print(f"Warning: Empty features list from {json_path}. Skipping.")
                continue
            features = features[0]  # Take first dict; assume single feature set per report
        
        if not isinstance(features, dict):
            print(f"Warning: Invalid features type {type(features)} from {json_path}. Skipping.")
            continue
        
        filename = os.path.basename(json_path).lower()
        if 'original' in filename:
            label = 0  # Genuine
        elif 'fake' in filename:
            label = 1  # Fake
        else:
            print(f"Warning: Skipping {json_path} - unclear label from filename.")
            continue
        
        features['label'] = label
        data.append(features)
    
    if not data:
        raise ValueError("No valid labeled JSON reports found.")
    
    df = pd.DataFrame(data)
    print(f"Collected {len(df)} samples from JSON reports.")
    return df

if __name__ == '__main__':
    # Collect all data
    df = collect_features_from_jsons()
    
    if len(df) < 2:
        print("Insufficient data for accuracy evaluation (need at least 2 samples).")
        sys.exit(1)
    
    X = df.drop('label', axis=1)
    y = df['label']
    
    # For small datasets, use cross-validation with KFold (non-stratified) to avoid errors
    if len(df) < 10:
        print("Small dataset; using cross-validation for accuracy estimate.")
        model = xgb.XGBClassifier(objective='binary:logistic', eval_metric='logloss', use_label_encoder=False)
        cv = KFold(n_splits=2 if len(df) == 2 else 3, shuffle=True, random_state=42)
        cv_scores = cross_val_score(model, X, y, cv=cv, scoring='accuracy')
        print(f"Cross-Validation Accuracy Scores: {cv_scores}")
        print(f"Mean CV Accuracy: {cv_scores.mean() * 100:.2f}%")
    else:
        # For larger datasets, use train-test split (could add StratifiedKFold here if desired)
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
        model = xgb.XGBClassifier(objective='binary:logistic', eval_metric='logloss', use_label_encoder=False)
        model.fit(X_train, y_train)
        
        preds = model.predict(X_test)
        acc = accuracy_score(y_test, preds)
        print(f"Test Accuracy: {acc * 100:.2f}%")
        print("\nClassification Report:")
        print(classification_report(y_test, preds))