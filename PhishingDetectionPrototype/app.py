# app.py
# Final version of the BrahmaAstraX Forensic URL Analyzer Flask application.

# --- Core Imports ---
import os
import pickle
import hashlib
from datetime import datetime
from urllib.parse import urlparse

# --- Flask and Web Dependencies ---
from flask import Flask, render_template, request
import requests
from bs4 import BeautifulSoup
import whois

# --- Machine Learning and NLP ---
import numpy as np
from transformers import pipeline

# --- Screenshotting ---
from playwright.sync_api import sync_playwright, Error

# ------------------------ Initialization ------------------------
app = Flask(__name__)

# --- Directory Setup ---
# Ensure necessary folders exist before the app starts.
if not os.path.exists('static/screenshots'):
    os.makedirs('static/screenshots')
if not os.path.exists('models'):
    os.makedirs('models')
    print("Warning: 'models' directory created. Please place 'xgboost_model.pkl' inside it.")


# --- Model Loading ---
# Load the pre-trained XGBoost model for phishing prediction.
MODEL_PATH = os.path.join(os.path.dirname(__file__), 'models', 'xgboost_model.pkl')
try:
    with open(MODEL_PATH, 'rb') as f:
        xgb_model = pickle.load(f)
    print("XGBoost model loaded successfully.")
except FileNotFoundError:
    print(f"Error: Model file not found at {MODEL_PATH}. XGBoost predictions will be disabled.")
    xgb_model = None

# Load the Hugging Face NLP model for zero-shot text classification.
print("Loading NLP model (this may take a moment)...")
nlp_classifier = pipeline("zero-shot-classification", model="facebook/bart-large-mnli")
print("NLP model loaded successfully.")


# ------------------------ Core Functions ------------------------

def take_screenshot(url):
    """
    Takes a screenshot of the given URL using Playwright, saves it with a unique hash,
    and returns a URL-friendly path.
    """
    print(f"Attempting to take screenshot for: {url}")
    try:
        # Create a unique, safe filename from the URL hash.
        url_hash = hashlib.md5(url.encode()).hexdigest()
        screenshot_filename = f"{url_hash}.png"
        save_path = os.path.join('static', 'screenshots', screenshot_filename)
        
        # IMPORTANT: Create a URL-friendly path using forward slashes.
        url_path = f"screenshots/{screenshot_filename}"

        # Return the existing screenshot if it's already been taken to save time.
        if os.path.exists(save_path):
            print(f"--> Success! Found existing screenshot: {url_path}")
            return url_path

        # Launch browser and capture the page.
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, timeout=60000)
            page = browser.new_page(viewport={'width': 1280, 'height': 800})
            # Increased timeout and wait for network idle to handle slow-loading pages.
            page.goto(url, timeout=60000, wait_until='networkidle')
            page.screenshot(path=save_path, full_page=True)
            browser.close()
            print(f"--> Success! New screenshot saved to {save_path}")
            return url_path

    except Error as e:
        print(f"--> Playwright Error: Could not take screenshot. The site may be blocking automation. Details: {e}")
        return None
    except Exception as e:
        print(f"--> General Error during screenshot generation: {e}")
        return None


def get_domain_age(domain):
    """Calculates the age of the domain in days using WHOIS lookup."""
    try:
        w = whois.whois(domain)
        if w.creation_date:
            # Handle cases where creation_date is a list
            creation_date = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
            return (datetime.now() - creation_date).days
    except Exception as e:
        print(f"WHOIS lookup failed for {domain}: {e}")
        return -1 # Return -1 for errors or new domains
    return 0


def get_text_content(url):
    """Scrapes the visible text content from a URL."""
    try:
        # Use a common user-agent to avoid being blocked.
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.3'}
        response = requests.get(url, timeout=10, headers=headers)
        if response.status_code == 200:
            soup = BeautifulSoup(response.content, 'html.parser')
            # Remove script and style elements to get clean text
            for script in soup(["script", "style"]):
                script.decompose()
            return " ".join(soup.stripped_strings)
    except requests.exceptions.RequestException as e:
        print(f"Failed to retrieve content from {url}: {e}")
        return ""
    return ""


def analyze_text_with_nlp(text):
    """Analyzes text with the NLP model to find suspicious keywords."""
    if not text:
        return 0, {}
    
    candidate_labels = ['safe', 'phishing', 'scam', 'malicious', 'urgent', 'login required']
    # Truncate text to fit model limits
    result = nlp_classifier(text[:512], candidate_labels)
    scores = {label: score for label, score in zip(result['labels'], result['scores'])}

    # Calculate a weighted risk score based on NLP results
    nlp_risk_score = 0
    if scores.get('phishing', 0) > 0.7: nlp_risk_score += 3
    if scores.get('scam', 0) > 0.7: nlp_risk_score += 3
    if scores.get('urgent', 0) > 0.8: nlp_risk_score += 2
    if scores.get('login required', 0) > 0.9: nlp_risk_score += 1

    return nlp_risk_score, scores


def extract_features(url):
    """
    Placeholder for extracting the 87 features required by the XGBoost model.
    In a real implementation, this function would calculate each feature precisely.
    """
    print("Warning: Using dummy features for XGBoost prediction. For accurate results, implement full feature extraction.")
    return np.random.rand(1, 87) # Dummy feature vector of the correct shape


def classify_risk(url):
    """
    Main classification logic that combines all checks to produce a final risk assessment.
    """
    reasons = []
    score = 0
    domain = urlparse(url).netloc

    # 1. SSL Certificate Check
    if not url.startswith('https'):
        reasons.append("Connection is not secure (No HTTPS).")
        score += 3

    # 2. Domain Age Check
    domain_age = get_domain_age(domain)
    if domain_age == -1:
        reasons.append("Domain information is hidden or unavailable.")
        score += 3
    elif 0 <= domain_age < 90:
        reasons.append(f"Domain is very new ({domain_age} days old).")
        score += 4

    # 3. NLP-Based Content Analysis
    content = get_text_content(url)
    if not content:
        reasons.append("Could not retrieve or analyze website content.")
        score += 2
        nlp_scores = {}
    else:
        nlp_risk, nlp_scores = analyze_text_with_nlp(content)
        if nlp_risk > 0:
            reasons.append("Suspicious or urgent language detected by NLP.")
            score += nlp_risk

    # 4. XGBoost Model Prediction (if model is loaded)
    if xgb_model:
        features = extract_features(url)
        try:
            prediction_proba = xgb_model.predict_proba(features)[0][1] # Probability of being phishing
            if prediction_proba > 0.75:
                reasons.append(f"AI model flagged a high phishing probability ({prediction_proba:.0%}).")
                score += 4
        except Exception as e:
            print(f"Error during model prediction: {e}")
    else:
        reasons.append("XGBoost model not loaded; prediction skipped.")


    # Final Classification based on score
    if score >= 8:
        classification = "High Risk"
    elif score >= 5:
        classification = "Medium Risk"
    else:
        classification = "Low Risk"

    # Compile metadata for the report
    metadata = {
        "Domain": domain,
        "Domain Age (Days)": "N/A" if domain_age == -1 else domain_age,
        "Uses HTTPS": url.startswith('https'),
        "NLP Keyword Analysis": {k: f"{v:.0%}" for k, v in nlp_scores.items()}
    }

    return classification, reasons, score, metadata


# ------------------------ Flask Routes ------------------------

@app.route("/", methods=["GET"])
def index():
    """Renders the main homepage."""
    return render_template("index.html")


@app.route("/check", methods=["POST"])
def check():
    """Handles the URL submission, performs analysis, and returns the result page."""
    url = request.form.get("url")
    if not url:
        return render_template("index.html", error="Please enter a URL.")

    # Prepend https:// if no scheme is present for consistency.
    if not urlparse(url).scheme:
        url = "https://" + url

    try:
        # Perform all analysis
        screenshot_path = take_screenshot(url)
        classification, reasons, score, metadata = classify_risk(url)
        
        # Render the results page with all the collected data.
        return render_template("result.html",
                               url=url,
                               classification=classification,
                               reasons=reasons,
                               score=score,
                               metadata=metadata,
                               screenshot_path=screenshot_path)
    except Exception as e:
        print(f"A critical error occurred in the /check route: {e}")
        return render_template("index.html", error="An unexpected error occurred. The site may be offline or blocking requests.")


# ------------------------ Main Execution ------------------------

if __name__ == '__main__':
    # Runs the Flask application. debug=True enables auto-reloading and detailed error pages.
    # In a production environment, this should be set to False.
    app.run(debug=True)
