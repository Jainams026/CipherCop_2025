import argparse
import hashlib
import json
import os
import re
import base64
import requests
from datetime import datetime

# Androguard can be noisy, so let's quiet it down if needed.
import logging
logging.basicConfig(level=logging.WARNING)

from androguard.misc import AnalyzeAPK
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes

# --- Configuration & Signatures ---

# A curated dictionary of suspicious permissions with risk levels and descriptions.
SUSPICIOUS_PERMISSIONS = {
    'HIGH_RISK': {
        'android.permission.INSTALL_PACKAGES': 'Allows an application to install new or updated packages.',
        'android.permission.WRITE_SETTINGS': 'Allows an application to read or write the system settings.',
        'android.permission.SYSTEM_ALERT_WINDOW': 'Allows an app to create windows shown on top of all other apps (can be used for phishing).',
        'android.permission.BIND_DEVICE_ADMIN': 'Must be required by device administration receiver, to ensure that only the system can interact with it.',
        'android.permission.SEND_SMS': 'Allows an application to send SMS messages.',
        'android.permission.CALL_PHONE': 'Allows an application to initiate a phone call without going through the Dialer user interface.',
        'android.permission.READ_CONTACTS': 'Allows an application to read the user\'s contacts data.',
        'android.permission.WRITE_EXTERNAL_STORAGE': 'Allows an application to write to external storage.',
        'android.permission.ACCESS_FINE_LOCATION': 'Allows an app to get precise location.',
        'android.permission.RECORD_AUDIO': 'Allows an application to record audio.',
        'android.permission.CAMERA': 'Required to be able to access the camera device.'
    },
    'MEDIUM_RISK': {
        'android.permission.GET_ACCOUNTS': 'Allows access to the list of accounts in the Accounts Service.',
        'android.permission.READ_PHONE_STATE': 'Allows read only access to phone state, including the phone number of the device.',
        'android.permission.READ_CALL_LOG': 'Allows an application to read the user\'s call log.',
        'android.permission.RECEIVE_BOOT_COMPLETED': 'Allows an application to receive the ACTION_BOOT_COMPLETED that is broadcast after the system finishes booting.',
        'android.permission.INTERNET': 'Allows applications to open network sockets.'
    }
}

# Signatures for known tracker/ad libraries found in class names.
TRACKER_SIGNATURES = {
    "Google Analytics": "com.google.android.gms.analytics",
    "Firebase": "com.google.firebase",
    "Google AdMob": "com.google.android.gms.ads",
    "Facebook Ads": "com.facebook.ads",
    "Flurry": "com.flurry.android",
    "Adjust": "com.adjust.sdk",
    "AppsFlyer": "com.appsflyer.sdk",
    "Unity Ads": "com.unity3d.ads"
}

# Signatures for suspicious or sensitive API calls.
SUSPICIOUS_API_CALLS = {
    'Reflection': [b'Ljava/lang/reflect/Method;->invoke'],
    'Dynamic Code Loading': [b'Ldalvik/system/DexClassLoader;-><init>'],
    'Command Execution': [b'Ljava/lang/Runtime;->exec'],
    'Device Identifiers': [b'Landroid/telephony/TelephonyManager;->getDeviceId', b'Landroid/telephony/TelephonyManager;->getSubscriberId'],
    'SMS': [b'Landroid/telephony/SmsManager;->sendTextMessage'],
    'Crypto': [b'Ljavax/crypto/Cipher;->getInstance']
}

# --- Helper function for IP Geolocation ---
def geolocate_ip(ip_str):
    """Fetches geolocation data for a given IP address using the ipinfo.io API."""
    try:
        response = requests.get(f"https://ipinfo.io/{ip_str}/json", timeout=5)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.RequestException as e:
        return {"error": f"Geolocation request failed: {e}"}

# --- Main Analysis Class ---

class ForensicAPKAnalyzer:
    """Encapsulates all static analysis logic for an APK file."""

    def __init__(self, apk_path):
        """Initializes the analyzer with the path to the APK."""
        print(f"[*] Initializing analysis for: {os.path.basename(apk_path)}")
        self.apk_path = apk_path
        self.report = {}
        self.a, self.d, self.dx = None, None, None
        self.is_valid = self._load_apk()

    def _load_apk(self):
        """Loads and validates the APK file using Androguard."""
        try:
            self.a, self.d, self.dx = AnalyzeAPK(self.apk_path)
            return self.a.is_valid_APK()
        except Exception as e:
            print(f"[!] Critical Error: Could not process APK file. It might be corrupt or protected. Error: {e}")
            return False

    def run_full_analysis(self):
        """Executes all analysis modules and returns the final report."""
        if not self.is_valid:
            return {"error": "Invalid or corrupt APK file provided."}

        print("[*] Starting full static analysis...")
        try:
            self.analyze_file_metadata()
            self.analyze_app_identity()
            self.analyze_certificate()
            self.analyze_manifest()
            self.analyze_code()
            self.analyze_resources()
            print("[+] Analysis complete.")
        except Exception as e:
            print(f"[!] An unexpected error occurred during analysis: {e}")
            self.report['analysis_error'] = str(e)
        return self.report

    def analyze_file_metadata(self):
        """Calculates file hashes and basic file properties."""
        print("  [-] Analyzing file metadata...")
        file_hashes = {}
        try:
            with open(self.apk_path, 'rb') as f:
                file_data = f.read()
                file_hashes['md5'] = hashlib.md5(file_data).hexdigest()
                file_hashes['sha1'] = hashlib.sha1(file_data).hexdigest()
                file_hashes['sha256'] = hashlib.sha256(file_data).hexdigest()
        except IOError as e:
            file_hashes['error'] = str(e)

        self.report['file_metadata'] = {
            'file_name': os.path.basename(self.apk_path),
            'file_size_bytes': os.path.getsize(self.apk_path),
            'analysis_timestamp_utc': datetime.utcnow().isoformat(),
            'hashes': file_hashes
        }

    def analyze_app_identity(self):
        """Extracts basic application identity information from the manifest."""
        print("  [-] Extracting application identity...")
        self.report['app_identity'] = {
            'package_name': self.a.get_package(),
            'app_label': self.a.get_app_name(),
            'version_code': self.a.get_androidversion_code(),
            'version_name': self.a.get_androidversion_name(),
            'min_sdk_version': self.a.get_min_sdk_version(),
            'target_sdk_version': self.a.get_target_sdk_version(),
            'main_activity': self.a.get_main_activity()
        }

    def analyze_certificate(self):
        """Extracts and analyzes the APK's signing certificate."""
        print("  [-] Analyzing signing certificate...")
        cert_report = {}
        try:
            certs = self.a.get_certificates_der_v2() or self.a.get_certificates_der()
            if not certs:
                raise ValueError("No certificate data found in APK.")
            
            cert = x509.load_der_x509_certificate(certs[0], default_backend())
            cert_report = {
                'is_self_signed': cert.issuer == cert.subject,
                'fingerprint_sha256': cert.fingerprint(hashes.SHA256()).hex(),
                'issuer': cert.issuer.rfc4514_string(),
                'subject': cert.subject.rfc4514_string(),
                'valid_from_utc': cert.not_valid_before_utc.isoformat(),
                'valid_to_utc': cert.not_valid_after_utc.isoformat(),
                'serial_number': cert.serial_number
            }
        except Exception as e:
            cert_report['error'] = f"Could not parse certificate: {e}"
        self.report['certificate_analysis'] = cert_report

    def analyze_manifest(self):
        """Performs a deep analysis of AndroidManifest.xml."""
        print("  [-] Performing deep analysis of AndroidManifest.xml...")
        permissions = self.a.get_permissions()
        suspicious_found = {}
        for risk, perms in SUSPICIOUS_PERMISSIONS.items():
            found = {p: desc for p, desc in perms.items() if p in permissions}
            if found:
                suspicious_found[risk] = found

        all_components = {
            'activities': self.a.get_activities(),
            'services': self.a.get_services(),
            'receivers': self.a.get_receivers(),
            'providers': self.a.get_providers()
        }
        
        exported_components = {}
        manifest_report = {
            'permissions': { 'count': len(permissions), 'list': permissions, 'suspicious_permissions': suspicious_found },
            'components': { 'counts': {ctype: len(clist) for ctype, clist in all_components.items()}, 'all_components': all_components, }
        }

        try:
            manifest_root = self.a.get_android_manifest_xml()
            if manifest_root is None:
                raise ValueError("Could not parse AndroidManifest.xml.")

            ANDROID_NS = '{http://schemas.android.com/apk/res/android}'
            component_tags = {'activities': 'activity', 'services': 'service', 'receivers': 'receiver', 'providers': 'provider'}

            for comp_type, tag_name in component_tags.items():
                exported_list = []
                for tag in manifest_root.findall(f'application/{tag_name}'):
                    if tag.get(f'{ANDROID_NS}exported') == 'true':
                        component_name = tag.get(f'{ANDROID_NS}name')
                        if component_name:
                            exported_list.append(component_name)
                if exported_list:
                    exported_components[comp_type] = exported_list
            
            manifest_report['components']['exported_components'] = exported_components
        except Exception as e:
            manifest_report['components']['error'] = f'Failed to parse manifest for exported components: {e}'

        self.report['manifest_analysis'] = manifest_report

    def analyze_code(self):
        """Analyzes the Dalvik bytecode (classes.dex)."""
        print("  [-] Analyzing application bytecode...")
        all_strings = [s.get_value() for s in self.dx.get_strings_analysis().values() if s.get_value()]
        
        # --- Enhanced network analysis ---
        url_pattern = re.compile(r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+')
        ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
        
        found_urls = sorted(list(set(url_pattern.findall(str(all_strings)))))
        # Filter out private/local IPs to focus on public servers
        found_ips = sorted(list(set(ip for s in all_strings for ip in ip_pattern.findall(s)
                                     if not ip.startswith(('0.', '127.', '192.168.', '10.')))))
        
        print(f"  [-] Found {len(found_ips)} unique public IPs. Geolocating...")
        geolocated_ips = {ip: geolocate_ip(ip) for ip in found_ips}
        # --- End of network analysis ---

        found_trackers = []
        class_names = [c.name for c in self.dx.get_classes()]
        for tracker_name, signature in TRACKER_SIGNATURES.items():
            if any(signature in cls.replace('/', '.') for cls in class_names):
                found_trackers.append(tracker_name)

        api_findings = {}
        for category, signatures in SUSPICIOUS_API_CALLS.items():
            found_in_category = []
            for sig_bytes in signatures:
                sig_str = sig_bytes.decode('utf-8', 'ignore')
                try:
                    class_name, method_info = sig_str.split('->', 1)
                    method_name = method_info.split('(')[0]
                except ValueError:
                    continue

                methods_found = self.dx.find_methods(classname=f"^{re.escape(class_name)}$", methodname=f"^{re.escape(method_name)}$")
                for method_analysis in methods_found:
                    if method_analysis.get_xref_from():
                        if sig_str not in found_in_category:
                            found_in_category.append(sig_str)
                        break
            
            if found_in_category:
                api_findings[category] = found_in_category
        
        self.report['code_analysis'] = {
            'network': {
                'hardcoded_urls': found_urls,
                'hardcoded_ips': found_ips,
                'geolocated_ips': geolocated_ips
            },
            'trackers_detected': sorted(found_trackers),
            'suspicious_api_calls': api_findings
        }

    def analyze_resources(self):
        """Analyzes files within the APK, such as native libraries."""
        print("  [-] Analyzing embedded resources...")
        # --- FIXED: Added try-except block to handle missing native libraries ---
        try:
            native_libs = self.a.get_native_libraries()
        except AttributeError:
            native_libs = "Could not retrieve native libraries (common in some APKs)."
        
        self.report['resource_analysis'] = {
            'native_libraries': native_libs
        }

def main():
    """Main function to parse arguments and run the analyzer."""
    parser = argparse.ArgumentParser(
        description="Forensic APK Analyzer (V3 - Final, Robust Version): A deep static analysis tool for Android applications.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    # nargs='+' enables batch processing of multiple files
    parser.add_argument("apk_paths", nargs='+', help="One or more full paths to the .apk files to analyze.")
    parser.add_argument("-o", "--output_dir", help="Optional: Directory to save the JSON report files.", default=".")
    
    args = parser.parse_args()
    
    # Create output directory if it doesn't exist
    if not os.path.isdir(args.output_dir):
        print(f"[+] Creating output directory: {args.output_dir}")
        os.makedirs(args.output_dir)

    # Loop to process each APK file provided
    for apk_path in args.apk_paths:
        print(f"\n{'='*60}\n[*] Processing: {os.path.basename(apk_path)}\n{'='*60}")
        if not os.path.exists(apk_path):
            print(f"[!] Error: The file '{apk_path}' does not exist. Skipping.")
            continue

        analyzer = ForensicAPKAnalyzer(apk_path)
        analysis_report = analyzer.run_full_analysis()

        if 'error' in analysis_report or 'analysis_error' in analysis_report:
            print(f"\n[!] Analysis failed for {os.path.basename(apk_path)}. See report for details.")
        
        if not analysis_report:
            print(f"\n[!] Analysis produced an empty report for {os.path.basename(apk_path)}. The APK might be invalid.")
            continue

        output_filename = os.path.join(args.output_dir, f"{os.path.splitext(os.path.basename(apk_path))[0]}_forensic_report.json")
        
        print(f"\n[+] Writing analysis report to: {output_filename}")
        try:
            with open(output_filename, 'w', encoding='utf-8') as f:
                json.dump(analysis_report, f, indent=4)
            print("[+] Done.")
        except Exception as e:
            print(f"[!] Error writing report to file: {e}")

if __name__ == '__main__':
    main()