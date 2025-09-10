# scripts/feature_extractor.py
# Updated to handle cases where the JSON report root is a list (e.g., [dict]) instead of a dict.
# Assumes if list, take the first element as the report dict. If not, skip or error.

import json
import sys
import pandas as pd
import os

def extract_features_from_json(report_path):
    """
    Extracts ML features from a forensic APK report JSON.
    Handles if root is a list by taking the first dict.
    Ensures all features are int, float, or bool.
    """
    # Check file extension
    if not report_path.endswith('.json'):
        raise ValueError(f"Input file must be a JSON file, got: {report_path}")
    
    # Check if file exists
    if not os.path.exists(report_path):
        raise FileNotFoundError(f"Report file not found: {report_path}")
    
    try:
        with open(report_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        raise ValueError(f"Failed to parse JSON file {report_path}: {e}")
    
    # Handle if data is a list (take first dict)
    if isinstance(data, list):
        if len(data) == 0:
            raise ValueError(f"Empty list in JSON {report_path}")
        if isinstance(data[0], dict):
            report = data[0]
        else:
            raise ValueError(f"First element in list is not a dict in {report_path}")
    elif isinstance(data, dict):
        report = data
    else:
        raise ValueError(f"Unexpected root type {type(data)} in {report_path}")
    
    features = {}
    
    # File metadata features
    file_metadata = report.get('file_metadata', {})
    features['file_size_bytes'] = int(file_metadata.get('file_size_bytes', 0))
    
    # App identity features
    app_identity = report.get('app_identity', {})
    features['min_sdk_version'] = int(app_identity.get('min_sdk_version', 0))
    features['target_sdk_version'] = int(app_identity.get('target_sdk_version', 0))
    
    # Certificate features
    cert = report.get('certificate_analysis', {})
    features['self_signed_cert'] = 1 if cert.get('is_self_signed', False) else 0
    features['cert_validity_days'] = 0
    if 'valid_from_utc' in cert and 'valid_to_utc' in cert:
        try:
            from_date = pd.to_datetime(cert['valid_from_utc'])
            to_date = pd.to_datetime(cert['valid_to_utc'])
            features['cert_validity_days'] = int((to_date - from_date).days)
        except:
            pass
    
    # Manifest features
    manifest = report.get('manifest_analysis', {})
    permissions = manifest.get('permissions', {})
    features['permission_count'] = int(permissions.get('count', 0))
    
    suspicious_perms = permissions.get('suspicious_permissions', {})
    features['high_risk_permissions'] = int(len(suspicious_perms.get('HIGH_RISK', {})))
    features['medium_risk_permissions'] = int(len(suspicious_perms.get('MEDIUM_RISK', {})))
    
    components = manifest.get('components', {})
    features['activity_count'] = int(components.get('counts', {}).get('activities', 0))
    features['service_count'] = int(components.get('counts', {}).get('services', 0))
    features['receiver_count'] = int(components.get('counts', {}).get('receivers', 0))
    features['provider_count'] = int(components.get('counts', {}).get('providers', 0))
    
    exported = components.get('exported_components', {})
    features['exported_components_count'] = int(sum(len(exported.get(k, [])) for k in exported))
    
    # Code analysis features
    code = report.get('code_analysis', {})
    network = code.get('network', {})
    features['hardcoded_urls_count'] = int(len(network.get('hardcoded_urls', [])))
    features['hardcoded_ips_count'] = int(len(network.get('hardcoded_ips', [])))
    features['geolocated_ips_count'] = int(len(network.get('geolocated_ips', {})))
    
    features['trackers_detected_count'] = int(len(code.get('trackers_detected', [])))
    
    suspicious_apis = code.get('suspicious_api_calls', {})
    features['suspicious_api_calls_count'] = int(sum(len(suspicious_apis.get(k, [])) for k in suspicious_apis))
    
    # Resource features
    resources = report.get('resource_analysis', {})
    features['native_libraries_count'] = int(len(resources.get('native_libraries', [])) if isinstance(resources.get('native_libraries'), list) else 0)
    
    # Debug: Print feature types
    print(f"Features extracted from {report_path}:")
    for k, v in features.items():
        print(f"  {k}: {v} (type: {type(v)})")
    
    return features

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python feature_extractor.py path/to/report.json")
        sys.exit(1)
    
    report_path = sys.argv[1]
    try:
        features = extract_features_from_json(report_path)
        print(json.dumps(features, indent=4))
        
        # Save to CSV for inspection
        df = pd.DataFrame([features])
        output_csv = report_path.replace('.json', '_features.csv')
        df.to_csv(output_csv, index=False)
        print(f"Features saved to: {output_csv}")
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)