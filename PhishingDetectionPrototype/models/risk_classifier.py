# /models/risk_classifier.py

import pandas as pd
import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
import pickle
import os

def train_model():
    """
    Trains an XGBoost classifier on the phishing dataset and saves it.
    """
    print("Starting model training...")

    # Load the dataset
    try:
        df = pd.read_csv('dataset_phishing.csv')
    except FileNotFoundError:
        print("Error: dataset_phishing.csv not found. Make sure it's in the root directory.")
        return

    # Prepare the data
    # Drop the 'url' column as it's not a direct feature for the model
    X = df.drop(['url', 'status'], axis=1)
    y = df['status'].apply(lambda x: 1 if x == 'phishing' else 0) # Convert status to binary

    # Split the data into training and testing sets
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    # Initialize and train the XGBoost classifier
    print("Training XGBoost model...")
    xgb_classifier = xgb.XGBClassifier(
        objective='binary:logistic',
        eval_metric='logloss',
        use_label_encoder=False,
        n_estimators=100,
        learning_rate=0.1,
        max_depth=5,
        subsample=0.8,
        colsample_bytree=0.8,
        gamma=0.1
    )
    xgb_classifier.fit(X_train, y_train)

    # Make predictions and evaluate the model
    print("Evaluating model performance...")
    y_pred = xgb_classifier.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"Model Accuracy: {accuracy * 100:.2f}%")
    print("\nClassification Report:\n", classification_report(y_test, y_pred))

    # Save the trained model
    model_path = os.path.join(os.path.dirname(__file__), 'xgboost_model.pkl')
    with open(model_path, 'wb') as file:
        pickle.dump(xgb_classifier, file)
    print(f"Model saved successfully to {model_path}")

if __name__ == '__main__':
    train_model()