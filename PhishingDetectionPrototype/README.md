# Spot the Fake: AI-Powered Detection of Fraudulent Websites

## Overview
This is a full prototype for detecting phishing websites and domains. Built with Flask for the web interface, it uses WHOIS for domain checks, simple NLP for suspicious text, URL pattern analysis, and an optional ML classifier for risk scoring. Explainability is built-in, showing why a site is flagged (e.g., "Likely phishing due to new domain and urgent keywords").

Key Features:
- Real-time URL scanning.
- Risk classification: Low/Medium/High (with alerts).
- NLP: Detects suspicious language (e.g., "login", "urgent").
- Domain age check via WHOIS.
- URL format validation.
- Optional: UI similarity via computer vision (OpenCV + Selenium).
- Optional: Supervised ML classifier using scikit-learn on mock phishing data.
- Web prototype; extensible to Chrome extension or mobile app.

## Installation
1. Clone or create the folder structure.
2. `pip install -r requirements.txt`
3. For UI similarity: Download ChromeDriver and set path in app.py.
4. Train ML model: `python models/risk_classifier.py` (generates classifier.pkl).
5. Run: `python app.py`
6. Open: http://127.0.0.1:5000/

## Usage
- Input a URL (e.g., https://www.phishtank.com for demo data, or a fake like http://example-phish.com).
- Output: Classification, risk score, reasons (e.g., "High Risk - Likely Phishing: No HTTPS, suspicious keywords").
- For apps: Prototype is web-focused; extend with APK metadata parsing.

## ML Enhancement
- Uses mock CSV data in data/phishing_dataset.csv.
- Trains logistic regression; predicts based on features like keyword count, domain age.
- Explainable via feature importances.

## Limitations
- Relies on public data; no real-time malware scan.
- ML is basic (train on real datasets like PhishTank for production).
- UI similarity requires browser automation—slow for demo.

## Tests
Run `python -m pytest tests/` to verify functions.

## Future Work
- Integrate Torch for advanced NLP/CV.
- Browser extension using this logic.
- Mobile app scanner for APKs.

Built for hackathon: Quick setup, demo-ready, insightful outputs on phishing risks.