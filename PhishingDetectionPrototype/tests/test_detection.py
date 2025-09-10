# Basic unit tests for detection functions
# Run: python -m pytest tests/test_detection.py

import pytest
from app import check_ssl, check_domain_age, nlp_suspicious_text, check_url_format

def test_check_ssl():
    assert check_ssl('https://example.com') == True
    assert check_ssl('http://example.com') == False

def test_check_domain_age():
    # Mock test - actual WHOIS varies
    assert isinstance(check_domain_age('google.com'), bool)

def test_nlp_suspicious_text():
    text = "Enter your login password urgent"
    assert nlp_suspicious_text(text) == True
    text = "Hello world"
    assert nlp_suspicious_text(text) == False

def test_check_url_format():
    assert check_url_format('https://example.com') == True
    assert check_url_format('http://192.168.1.1/long/path/very/long') == False