"""
Mobile App Security Analyzer
=============================
Analyzes Android APK and iOS IPA files for security threats.

Features:
- APK decompilation and analysis
- IPA extraction and inspection
- Manifest permission analysis
- Malicious code detection
- Suspicious API detection
- Privacy risk assessment
- Encrypted APK handling

Author: Security Tool
Date: 2026
"""

import os
import sys
import json
import zipfile
import hashlib
import re
import struct
import tempfile
import shutil
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple, Optional
from collections import defaultdict

try:
    import xml.etree.ElementTree as ET
except ImportError:
    ET = None

# Import APK decryptor
try:
    from apk_decryptor import APKDecryptor, AXMLParser
    DECRYPTOR_AVAILABLE = True
except ImportError:
    DECRYPTOR_AVAILABLE = False


class AndroidPermissionRisk:
    """Android permission risk classifications"""
    
    DANGEROUS_PERMISSIONS = {
        # High Risk - Direct user data access
        'android.permission.READ_SMS': ('critical', 'Can read all SMS messages'),
        'android.permission.SEND_SMS': ('critical', 'Can send SMS (premium rate fraud)'),
        'android.permission.RECEIVE_SMS': ('critical', 'Can intercept incoming SMS'),
        'android.permission.READ_CALL_LOG': ('critical', 'Can read call history'),
        'android.permission.READ_CONTACTS': ('high', 'Can access all contacts'),
        'android.permission.WRITE_CONTACTS': ('high', 'Can modify contacts'),
        'android.permission.RECORD_AUDIO': ('critical', 'Can record audio/calls'),
        'android.permission.CAMERA': ('high', 'Can access camera'),
        'android.permission.READ_EXTERNAL_STORAGE': ('medium', 'Can read files'),
        'android.permission.WRITE_EXTERNAL_STORAGE': ('medium', 'Can write files'),
        'android.permission.ACCESS_FINE_LOCATION': ('high', 'Precise GPS location'),
        'android.permission.ACCESS_COARSE_LOCATION': ('medium', 'Approximate location'),
        'android.permission.ACCESS_BACKGROUND_LOCATION': ('critical', 'Background location tracking'),
        
        # Financial/Banking risks
        'android.permission.READ_PHONE_STATE': ('high', 'Can read device identifiers'),
        'android.permission.READ_PHONE_NUMBERS': ('high', 'Can read phone numbers'),
        'android.permission.CALL_PHONE': ('high', 'Can make calls without user'),
        'android.permission.PROCESS_OUTGOING_CALLS': ('critical', 'Can intercept outgoing calls'),
        
        # System-level risks
        'android.permission.SYSTEM_ALERT_WINDOW': ('critical', 'Can draw over other apps (overlay attacks)'),
        'android.permission.BIND_ACCESSIBILITY_SERVICE': ('critical', 'Full screen access (keylogger risk)'),
        'android.permission.BIND_DEVICE_ADMIN': ('critical', 'Device admin (ransomware risk)'),
        'android.permission.REQUEST_INSTALL_PACKAGES': ('critical', 'Can install other apps'),
        'android.permission.WRITE_SETTINGS': ('high', 'Can modify system settings'),
        'android.permission.CHANGE_WIFI_STATE': ('medium', 'Can modify WiFi'),
        'android.permission.BLUETOOTH_ADMIN': ('medium', 'Bluetooth control'),
        
        # Network risks
        'android.permission.INTERNET': ('low', 'Network access'),
        'android.permission.ACCESS_NETWORK_STATE': ('low', 'Network state info'),
        'android.permission.ACCESS_WIFI_STATE': ('low', 'WiFi state info'),
        
        # Boot/Background
        'android.permission.RECEIVE_BOOT_COMPLETED': ('medium', 'Starts on boot'),
        'android.permission.FOREGROUND_SERVICE': ('low', 'Background services'),
        'android.permission.WAKE_LOCK': ('low', 'Keep device awake'),
        
        # Account access
        'android.permission.GET_ACCOUNTS': ('high', 'Access to accounts'),
        'android.permission.MANAGE_ACCOUNTS': ('critical', 'Manage accounts'),
        'android.permission.USE_CREDENTIALS': ('critical', 'Use account credentials'),
        
        # VPN related permissions
        'android.permission.BIND_VPN_SERVICE': ('high', 'VPN Service - routes all traffic'),
        'android.permission.CONTROL_VPN': ('high', 'Can control VPN connections'),
    }
    
    SUSPICIOUS_PERMISSION_COMBOS = [
        (['READ_SMS', 'SEND_SMS', 'INTERNET'], 'SMS Trojan behavior'),
        (['RECORD_AUDIO', 'INTERNET'], 'Audio surveillance'),
        (['CAMERA', 'RECORD_AUDIO', 'INTERNET'], 'Full surveillance capability'),
        (['ACCESS_FINE_LOCATION', 'INTERNET'], 'Location tracking'),
        (['READ_CONTACTS', 'INTERNET'], 'Contact harvesting'),
        (['SYSTEM_ALERT_WINDOW', 'INTERNET'], 'Phishing overlay capability'),
        (['BIND_ACCESSIBILITY_SERVICE', 'INTERNET'], 'Keylogger/Screen capture'),
        (['READ_SMS', 'RECEIVE_SMS', 'READ_CONTACTS'], 'Banking trojan indicators'),
        (['BIND_DEVICE_ADMIN', 'WRITE_EXTERNAL_STORAGE'], 'Ransomware indicators'),
        (['BIND_VPN_SERVICE', 'INTERNET'], 'VPN Application - monitors all traffic'),
        # 2026 Fraud APK patterns
        (['BIND_ACCESSIBILITY_SERVICE', 'READ_SMS', 'RECEIVE_SMS'], '🚨 2026 FRAUD: Accessibility + SMS = OTP theft'),
        (['BIND_ACCESSIBILITY_SERVICE', 'SYSTEM_ALERT_WINDOW'], '🚨 2026 FRAUD: Keylogger + Overlay attack'),
        (['BIND_ACCESSIBILITY_SERVICE', 'READ_CONTACTS', 'SEND_SMS'], '🚨 2026 FRAUD: Contact harvesting + Spam spread'),
        (['SYSTEM_ALERT_WINDOW', 'READ_SMS', 'INTERNET'], '🚨 BANKING TROJAN: Phishing overlay + OTP theft'),
        (['REQUEST_INSTALL_PACKAGES', 'INTERNET'], '🚨 MALWARE LOADER: Can install additional malware'),
        (['BIND_DEVICE_ADMIN', 'BIND_ACCESSIBILITY_SERVICE'], '🚨 EXTREME RISK: Device admin + Full control'),
        (['READ_SMS', 'RECEIVE_SMS', 'BIND_NOTIFICATION_LISTENER_SERVICE'], '🚨 2026 FRAUD: OTP interception + Hidden alerts'),
        (['READ_CONTACTS', 'SEND_SMS', 'INTERNET'], '🚨 WORM: Contact harvesting + Self-spreading'),
    ]
    
    # 2026 Fraud-specific permissions - CRITICAL RED FLAGS
    FRAUD_2026_PERMISSIONS = {
        'android.permission.BIND_ACCESSIBILITY_SERVICE': (
            'EXTREME', 
            '🚨 ACCESSIBILITY SERVICE - Can read ALL screen content, capture keystrokes, perform autonomous actions. MOST DANGEROUS permission for 2026 fraud!'
        ),
        'android.permission.BIND_NOTIFICATION_LISTENER_SERVICE': (
            'EXTREME',
            '🚨 NOTIFICATION ACCESS - Can read AND HIDE banking alerts, keeping victim unaware of fraud'
        ),
        'android.permission.SYSTEM_ALERT_WINDOW': (
            'EXTREME',
            '🚨 OVERLAY PERMISSION - Can draw FAKE login screens over banking apps to steal credentials'
        ),
        'android.permission.REQUEST_INSTALL_PACKAGES': (
            'EXTREME',
            '🚨 SILENT INSTALL - Can download and install secondary malware without user knowledge'
        ),
        'android.permission.BIND_DEVICE_ADMIN': (
            'EXTREME',
            '🚨 DEVICE ADMIN - Makes app nearly IMPOSSIBLE to uninstall, can lock/wipe device remotely'
        ),
        'android.permission.WRITE_SECURE_SETTINGS': (
            'EXTREME',
            '🚨 SECURE SETTINGS - Can modify critical security settings'
        ),
    }


class IOSPrivacyRisk:
    """iOS privacy risk classifications"""
    
    PRIVACY_KEYS = {
        'NSCameraUsageDescription': ('high', 'Camera access'),
        'NSMicrophoneUsageDescription': ('high', 'Microphone access'),
        'NSLocationWhenInUseUsageDescription': ('medium', 'Location when in use'),
        'NSLocationAlwaysUsageDescription': ('critical', 'Always-on location'),
        'NSContactsUsageDescription': ('high', 'Contacts access'),
        'NSCalendarsUsageDescription': ('medium', 'Calendar access'),
        'NSRemindersUsageDescription': ('low', 'Reminders access'),
        'NSPhotoLibraryUsageDescription': ('medium', 'Photo library access'),
        'NSPhotoLibraryAddUsageDescription': ('low', 'Add to photos'),
        'NSHealthShareUsageDescription': ('high', 'Health data read'),
        'NSHealthUpdateUsageDescription': ('high', 'Health data write'),
        'NSMotionUsageDescription': ('medium', 'Motion/fitness data'),
        'NSBluetoothPeripheralUsageDescription': ('medium', 'Bluetooth access'),
        'NSAppleMusicUsageDescription': ('low', 'Apple Music access'),
        'NSSpeechRecognitionUsageDescription': ('high', 'Speech recognition'),
        'NSFaceIDUsageDescription': ('medium', 'Face ID usage'),
        'NSSiriUsageDescription': ('medium', 'Siri access'),
        'NSHomeKitUsageDescription': ('medium', 'HomeKit access'),
    }


class MobileAppAnalyzer:
    """Analyzes mobile applications for security threats"""
    
    def __init__(self):
        self.android_risks = AndroidPermissionRisk()
        self.ios_risks = IOSPrivacyRisk()
        
        # Suspicious patterns in code
        self.suspicious_patterns = {
            # Obfuscation indicators
            'obfuscation': [
                (rb'proguard', 'ProGuard obfuscation'),
                (rb'dexguard', 'DexGuard obfuscation'),
                (rb'allatori', 'Allatori obfuscation'),
            ],
            
            # Malicious behaviors
            'malware': [
                (rb'su\s*\x00|/system/bin/su|/system/xbin/su', 'Root check/exploit'),
                (rb'Superuser\.apk|SuperSU', 'Root management'),
                (rb'com\.noshufou\.android\.su', 'SuperUser package'),
                (rb'com\.thirdparty\.superuser', 'Third-party root'),
                (rb'eu\.chainfire\.supersu', 'SuperSU package'),
                (rb'com\.koushikdutta\.superuser', 'Koush SuperUser'),
                (rb'/data/local/tmp', 'Temp execution path'),
                (rb'Runtime\.getRuntime\(\)\.exec', 'Command execution'),
                (rb'ProcessBuilder', 'Process creation'),
                (rb'DexClassLoader|PathClassLoader', 'Dynamic code loading'),
                (rb'dalvik\.system\.DexFile', 'DEX manipulation'),
                (rb'java\.lang\.reflect', 'Reflection usage'),
            ],
            
            # Data exfiltration
            'exfiltration': [
                (rb'getDeviceId|getSubscriberId|getSimSerialNumber', 'Device ID harvesting'),
                (rb'getAccounts|AccountManager', 'Account access'),
                (rb'ContentResolver.*sms|content://sms', 'SMS access'),
                (rb'ContactsContract|content://contacts', 'Contacts access'),
                (rb'CallLog|content://call_log', 'Call log access'),
                (rb'TelephonyManager', 'Telephony access'),
                (rb'getInstalledPackages|getInstalledApplications', 'App enumeration'),
            ],
            
            # Network suspicious
            'network': [
                (rb'http://[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', 'Hardcoded IP address'),
                (rb'\.onion', 'Tor hidden service'),
                (rb'base64|Base64', 'Base64 encoding (data hiding)'),
                (rb'Cipher\.getInstance|AES|DES|RSA', 'Cryptographic operations'),
                (rb'keystore|KeyStore', 'Key storage access'),
            ],
            
            # Banking trojan indicators
            'banking': [
                (rb'accessibility', 'Accessibility service (overlay/keylog)'),
                (rb'MediaProjection|screenshot', 'Screen capture'),
                (rb'ClipboardManager|clipboard', 'Clipboard access'),
                (rb'KeyEvent|dispatchKeyEvent', 'Key event capture'),
                (rb'WindowManager.*FLAG_SECURE', 'Secure window bypass'),
                (rb'sms.*otp|otp.*sms|verification.*code', 'OTP interception'),
                (rb'NotificationListenerService', '🚨 Notification listener - can hide bank alerts'),
                (rb'performGlobalAction|performAction', '🚨 Autonomous click/swipe actions'),
                (rb'dispatchGesture|GestureDescription', '🚨 Automated gestures'),
                (rb'AccessibilityNodeInfo|findAccessibilityNodeInfos', '🚨 Screen scraping'),
                (rb'getWindowContent|onAccessibilityEvent', '🚨 Accessibility event capture'),
            ],
            
            # 2026 Festive Greeting Scam indicators
            'greeting_scam': [
                (rb'happy.*new.*year|new.*year.*2026|HNY.*2026', '🚨 FESTIVE SCAM: New Year greeting malware'),
                (rb'diwali.*wish|happy.*diwali', '🚨 FESTIVE SCAM: Diwali greeting malware'),
                (rb'christmas.*wish|merry.*christmas', '🚨 FESTIVE SCAM: Christmas greeting malware'),
                (rb'eid.*mubarak|ramadan.*wish', '🚨 FESTIVE SCAM: Eid/Ramadan greeting malware'),
                (rb'birthday.*wish|anniversary.*wish', '🚨 SOCIAL SCAM: Birthday/Anniversary malware'),
                (rb'wedding.*invitation|marriage.*card', '🚨 SOCIAL SCAM: Wedding invitation malware'),
                (rb'pm.*kisan|pm-kisan|pmkisan', '🚨 GOVT SCAM: PM-KISAN scheme fraud'),
                (rb'aadhar.*update|kyc.*update|pan.*update', '🚨 KYC SCAM: Fake document update'),
                (rb'bank.*reward|cashback.*offer|lucky.*draw', '🚨 REWARD SCAM: Fake reward/cashback'),
                (rb'electricity.*bill|bijli.*bill', '🚨 UTILITY SCAM: Fake electricity bill'),
                (rb'traffic.*challan|e-challan|echallan', '🚨 GOVT SCAM: Fake traffic challan'),
                (rb'epfo.*claim|pf.*withdraw', '🚨 FINANCIAL SCAM: Fake PF/EPFO'),
                (rb'courier.*delivery|package.*delivery', '🚨 DELIVERY SCAM: Fake courier notification'),
            ],
            
            # iOS specific
            'ios_suspicious': [
                (rb'jailbreak|cydia|substrate', 'Jailbreak detection/exploitation'),
                (rb'/Applications/Cydia\.app', 'Cydia check'),
                (rb'/Library/MobileSubstrate', 'MobileSubstrate'),
                (rb'/bin/bash|/usr/sbin/sshd', 'Shell access'),
                (rb'ptrace|PT_DENY_ATTACH', 'Anti-debugging'),
                (rb'_dyld_image_count|dlopen|dlsym', 'Dynamic library loading'),
            ],
            
            # VPN Detection patterns
            'vpn': [
                (rb'VpnService|android\.net\.VpnService', 'VPN Service implementation'),
                (rb'BIND_VPN_SERVICE', 'VPN Service binding'),
                (rb'vpn|VPN', 'VPN reference'),
                (rb'tun0|tun1|ppp0', 'VPN tunnel interface'),
                (rb'OpenVPN|openvpn', 'OpenVPN protocol'),
                (rb'WireGuard|wireguard', 'WireGuard protocol'),
                (rb'IKEv2|ikev2|IPSec|ipsec', 'IPSec/IKEv2 protocol'),
                (rb'L2TP|l2tp|PPTP|pptp', 'L2TP/PPTP protocol'),
                (rb'Shadowsocks|shadowsocks|ss-local', 'Shadowsocks proxy'),
                (rb'v2ray|V2Ray|vmess|VMESS', 'V2Ray protocol'),
                (rb'trojan|Trojan-GFW', 'Trojan protocol'),
                (rb'socks5|SOCKS5|socks4', 'SOCKS proxy'),
                (rb'proxy\.pac|\.pac file', 'PAC proxy configuration'),
                (rb'NetworkExtension|NEVPNManager', 'iOS VPN framework'),
                (rb'NEPacketTunnelProvider', 'iOS packet tunnel'),
                (rb'NETunnelProviderManager', 'iOS tunnel provider'),
            ],
        }
        
        # Known VPN app package names
        self.vpn_packages = [
            'com.nordvpn.android',
            'com.expressvpn.vpn',
            'com.surfshark.vpnclient.android',
            'com.cyberghostvpn.android',
            'com.privateinternetaccess.android',
            'com.pia.vpn',
            'com.hidemyass.hidemyassprovpn',
            'com.protonvpn.android',
            'com.windscribe.vpn',
            'com.tunnelbear.android',
            'com.hotspotshield.free.vpn.android',
            'com.anchorfree.hotspotshield.free.vpn',
            'com.speedify.speedifyandroid',
            'com.ipvanish.android',
            'com.kape.vpn.phone',
            'com.vyprvpn.Vyprvpn',
            'com.turbovpn.free.proxy',
            'com.fast.free.unblock.thunder.vpn',
            'com.free.vpn.super.hotspot.open.vpnmaster',
            'com.dragonvpn.android',
            'com.ultrasurf.android.ultrasurf',
            'com.psiphon3',
            'com.psiphon3.subscription',
            'org.psiphone',
            'com.cloudflare.onedotonedotonedotone',
            'com.cloudflare.cloudflare',
            'free.vpn.unblock.proxy.turbovpn',
            'com.secure.vpn.android',
            'com.opera.vpn',
            'com.betternet.vpn',
            'com.zenmate.android',
            'io.github.nicemango.freevpn',
        ]
        
        # Known malicious package names
        self.malicious_packages = [
            'com.android.providers.downloadsui',  # Fake Downloads
            'com.android.update.manager',  # Fake Update
            'com.android.security.patch',  # Fake Security
            'com.whatsapp.update',  # Fake WhatsApp
            'com.facebook.lite.update',  # Fake Facebook
            'com.google.android.apps.update',  # Fake Google
        ]
        
        # Fraud APK patterns from real 2026 samples
        self.fraud_package_patterns = [
            # Real fraud APK patterns found in decompiled samples
            (r'com\.(cristal|bristral|tristal|mistral)', 'Wedding invitation scam pattern'),
            (r'comnsbd\.[A-Z]{5,}', 'Obfuscated dropper pattern'),
            (r'com\.(dqvem|qsxqbmno)\.[a-z]{8,}', 'Random package name - trojan pattern'),
            (r'com\.rahulll?[a-z]+\.[a-z]{10,}', 'Indian scam APK pattern'),
            (r'com\.azurexpro\.nativeworker', 'SMS stealer pattern'),
            (r'np\.protect\.assets', 'ShellApplication packer'),
            (r'com\.system\.myapplication', 'Generic malware pattern'),
            (r'com\.verify\.led', 'VPN hijacker pattern'),
            (r'p[0-9]+chw\.[a-z]+', 'Obfuscated loader pattern'),
            (r'pajmtd\.[a-z0-9]+', 'Random activity pattern'),
        ]
        
        # Fraud app name patterns (Hindi/regional language scams)
        self.fraud_app_names = [
            'शादी का निमंत्रण',  # Wedding invitation
            'कृषि एवं किसान कल्याण',  # Agriculture ministry
            'ΡNВ Pensiοո',  # Fake PNB with unicode
            'М Parіvahan',  # Fake Parivahan with unicode
            'PM-KISAN',
            'e-Challan',
            'EPFO Claim',
            'Bank Update',
            'KYC Update',
        ]
        
        # Suspicious class names found in real fraud APKs
        self.fraud_class_patterns = [
            'ReceiveSms',  # SMS receiver
            'DynamicInstallDropSession',  # Dropper
            'VpnController',  # VPN hijacker
            'InstallResultReceiver',  # Install monitor
            'ShellApplication',  # Packer shell
            'secondpageofgreed',  # Scam UI
        ]
        
        # Phone numbers used in SMS fraud (example patterns)
        self.fraud_phone_patterns = [
            r'\+91[0-9]{10}',  # Indian numbers
            r'DESTINATION_NUMBER',  # Hardcoded destination
        ]
        
        # Suspicious URLs/domains
        self.suspicious_domains = [
            rb'\.ru/', rb'\.cn/', rb'\.tk/', rb'\.pw/',
            rb'bit\.ly', rb'goo\.gl', rb'tinyurl',
            rb'pastebin\.com', rb'hastebin\.com',
        ]
    
    def analyze_apk(self, apk_path: str) -> dict:
        """Analyze an Android APK file"""
        result = {
            'file_path': apk_path,
            'file_name': os.path.basename(apk_path),
            'file_type': 'Android APK',
            'file_size': os.path.getsize(apk_path),
            'scan_time': datetime.now().isoformat(),
            'hashes': self._calculate_hashes(apk_path),
            'is_malware': False,
            'risk_score': 0,
            'risk_level': 'clean',
            'package_info': {},
            'permissions': [],
            'permission_risks': [],
            'components': {},
            'suspicious_findings': [],
            'recommendations': [],
            'encrypted': False,
            'decrypted': False
        }
        
        try:
            with zipfile.ZipFile(apk_path, 'r') as apk:
                # List all files in APK
                file_list = apk.namelist()
                result['file_count'] = len(file_list)
                
                # Check for encryption first
                encrypted_files = []
                for info in apk.infolist():
                    if info.flag_bits & 0x1:  # Encrypted flag
                        encrypted_files.append(info.filename)
                
                if encrypted_files:
                    result['encrypted'] = True
                    result['suspicious_findings'].append({
                        'type': 'encrypted_apk',
                        'severity': 'high',
                        'description': f'APK contains {len(encrypted_files)} encrypted files'
                    })
                    result['risk_score'] += 20
                    
                    # Try to decrypt using APKDecryptor
                    if DECRYPTOR_AVAILABLE:
                        decryptor = APKDecryptor()
                        temp_dir = tempfile.mkdtemp()
                        try:
                            success, msg, info = decryptor.extract_apk(apk_path, temp_dir)
                            if success:
                                result['decrypted'] = True
                                result['suspicious_findings'].append({
                                    'type': 'decryption_success',
                                    'severity': 'info',
                                    'description': f'APK decrypted successfully. Password: {info.get("password_found", "N/A")}'
                                })
                                # Re-analyze from extracted content
                                manifest_path = os.path.join(temp_dir, 'AndroidManifest.xml')
                                if os.path.exists(manifest_path):
                                    with open(manifest_path, 'rb') as f:
                                        manifest_data = f.read()
                                    self._analyze_android_manifest(manifest_data, result)
                                
                                # Analyze extracted DEX files
                                for f in os.listdir(temp_dir):
                                    if f.endswith('.dex'):
                                        with open(os.path.join(temp_dir, f), 'rb') as df:
                                            self._analyze_dex_content(df.read(), result)
                            else:
                                result['suspicious_findings'].append({
                                    'type': 'decryption_failed',
                                    'severity': 'medium',
                                    'description': f'Could not decrypt APK: {msg}'
                                })
                        finally:
                            shutil.rmtree(temp_dir, ignore_errors=True)
                    else:
                        result['suspicious_findings'].append({
                            'type': 'analysis_error',
                            'severity': 'info',
                            'description': 'APK is encrypted. Install apk_decryptor.py for decryption support.'
                        })
                
                # Analyze AndroidManifest.xml (if not encrypted or already analyzed)
                if 'AndroidManifest.xml' in file_list and not result.get('decrypted'):
                    try:
                        manifest_data = apk.read('AndroidManifest.xml')
                        self._analyze_android_manifest(manifest_data, result)
                    except RuntimeError as e:
                        if 'password' in str(e).lower() or 'encrypted' in str(e).lower():
                            result['encrypted'] = True
                            # Try decryption with AXMLParser if we have binary data
                            if DECRYPTOR_AVAILABLE:
                                try:
                                    # Read raw data without decryption
                                    with open(apk_path, 'rb') as f:
                                        apk_data = f.read()
                                    # Look for manifest in raw data
                                    manifest_offset = apk_data.find(b'AndroidManifest.xml')
                                    if manifest_offset > 0:
                                        result['suspicious_findings'].append({
                                            'type': 'analysis_error',
                                            'severity': 'medium',
                                            'description': f'AndroidManifest.xml is encrypted, password required'
                                        })
                                except:
                                    pass
                        else:
                            raise
                
                # Check for native libraries
                native_libs = [f for f in file_list if f.startswith('lib/') and f.endswith('.so')]
                result['native_libraries'] = len(native_libs)
                if native_libs:
                    result['suspicious_findings'].append({
                        'type': 'native_code',
                        'severity': 'medium',
                        'description': f'Contains {len(native_libs)} native libraries (harder to analyze)'
                    })
                    result['risk_score'] += 10
                
                # Check for multiple DEX files (potential code hiding)
                dex_files = [f for f in file_list if f.endswith('.dex')]
                if len(dex_files) > 1:
                    result['suspicious_findings'].append({
                        'type': 'multi_dex',
                        'severity': 'low',
                        'description': f'Multiple DEX files ({len(dex_files)}) - may hide code'
                    })
                    result['risk_score'] += 5
                
                # Analyze DEX for suspicious patterns (if not encrypted)
                if not result.get('encrypted') or result.get('decrypted'):
                    for dex_file in dex_files[:3]:  # Check first 3 DEX files
                        try:
                            dex_data = apk.read(dex_file)
                            self._analyze_dex_content(dex_data, result)
                        except:
                            pass
                
                # Check assets for suspicious files
                suspicious_assets = [f for f in file_list if 
                    f.startswith('assets/') and 
                    (f.endswith('.dex') or f.endswith('.jar') or 
                     f.endswith('.apk') or f.endswith('.so'))]
                
                if suspicious_assets:
                    result['suspicious_findings'].append({
                        'type': 'hidden_executables',
                        'severity': 'high',
                        'description': f'Hidden executables in assets: {suspicious_assets[:3]}'
                    })
                    result['risk_score'] += 30
                
                # Check for encrypted/packed content
                for f in file_list[:50]:
                    if 'encrypt' in f.lower() or 'pack' in f.lower() or 'protect' in f.lower():
                        result['suspicious_findings'].append({
                            'type': 'packer_indicator',
                            'severity': 'medium',
                            'description': f'Possible packer/protection: {f}'
                        })
                        result['risk_score'] += 15
                        break
        
        except zipfile.BadZipFile:
            result['suspicious_findings'].append({
                'type': 'invalid_apk',
                'severity': 'critical',
                'description': 'Invalid or corrupted APK file'
            })
            result['risk_score'] += 50
        except Exception as e:
            result['suspicious_findings'].append({
                'type': 'analysis_error',
                'severity': 'info',
                'description': f'Error analyzing APK: {str(e)}'
            })
        
        # Check for malicious package name
        pkg_name = result.get('package_info', {}).get('package', '')
        for mal_pkg in self.malicious_packages:
            if mal_pkg in pkg_name:
                result['suspicious_findings'].append({
                    'type': 'malicious_package',
                    'severity': 'critical',
                    'description': f'Known malicious package pattern: {mal_pkg}'
                })
                result['risk_score'] += 50
                result['is_malware'] = True
        
        # Check for REAL FRAUD APK patterns (from 2026 samples)
        for pattern, description in self.fraud_package_patterns:
            if re.search(pattern, pkg_name, re.IGNORECASE):
                result['suspicious_findings'].append({
                    'type': 'fraud_apk_pattern',
                    'severity': 'critical',
                    'description': f'🚨 REAL FRAUD PATTERN: {description}'
                })
                result['risk_score'] += 40
                result['is_malware'] = True
                result['is_fraud_2026'] = True
                break
        
        # Check for VPN application
        result['is_vpn'] = False
        for vpn_pkg in self.vpn_packages:
            if vpn_pkg in pkg_name or pkg_name in vpn_pkg:
                result['is_vpn'] = True
                result['suspicious_findings'].append({
                    'type': 'vpn_app',
                    'severity': 'info',
                    'description': f'🔒 VPN Application detected: {vpn_pkg}'
                })
                break
        
        # Check for VPN indicators in permissions
        if 'android.permission.BIND_VPN_SERVICE' in result.get('permissions', []):
            result['is_vpn'] = True
            result['suspicious_findings'].append({
                'type': 'vpn_service',
                'severity': 'medium',
                'description': '🔒 App implements VPN Service - can route/monitor all network traffic'
            })
            result['risk_score'] += 15
        
        # 2026 FRAUD APK DETECTION
        result['is_fraud_2026'] = False
        result['fraud_indicators'] = []
        
        permissions_set = set(result.get('permissions', []))
        
        # Check for EXTREME risk 2026 fraud permissions
        extreme_risk_count = 0
        for perm, (severity, desc) in self.android_risks.FRAUD_2026_PERMISSIONS.items():
            if perm in permissions_set:
                extreme_risk_count += 1
                result['fraud_indicators'].append({
                    'permission': perm.split('.')[-1],
                    'severity': severity,
                    'description': desc
                })
                result['risk_score'] += 25  # Each extreme permission adds 25
        
        if extreme_risk_count >= 2:
            result['is_fraud_2026'] = True
            result['suspicious_findings'].append({
                'type': '2026_fraud_apk',
                'severity': 'critical',
                'description': f'🚨 2026 FRAUD APK DETECTED: {extreme_risk_count} extreme-risk permissions found!'
            })
        
        # Check for Accessibility Service abuse (most critical for 2026)
        if 'android.permission.BIND_ACCESSIBILITY_SERVICE' in permissions_set:
            result['is_fraud_2026'] = True
            result['suspicious_findings'].append({
                'type': 'accessibility_abuse',
                'severity': 'critical', 
                'description': '🚨 ACCESSIBILITY SERVICE: This app can read EVERYTHING on screen, capture passwords, and perform actions WITHOUT your consent!'
            })
            result['risk_score'] += 35
            
            # Even more dangerous if combined with SMS
            if 'android.permission.READ_SMS' in permissions_set or 'android.permission.RECEIVE_SMS' in permissions_set:
                result['suspicious_findings'].append({
                    'type': 'otp_theft',
                    'severity': 'critical',
                    'description': '🚨 OTP THEFT CAPABILITY: Accessibility + SMS = Can intercept ALL banking OTPs!'
                })
                result['risk_score'] += 20
        
        # Check for overlay/phishing attack capability
        if 'android.permission.SYSTEM_ALERT_WINDOW' in permissions_set:
            if 'android.permission.INTERNET' in permissions_set:
                result['suspicious_findings'].append({
                    'type': 'overlay_phishing',
                    'severity': 'critical',
                    'description': '🚨 OVERLAY ATTACK: Can display FAKE login screens over your banking apps!'
                })
                result['is_fraud_2026'] = True
                result['risk_score'] += 25
        
        # Check for notification hiding capability
        if 'android.permission.BIND_NOTIFICATION_LISTENER_SERVICE' in permissions_set:
            result['suspicious_findings'].append({
                'type': 'notification_theft',
                'severity': 'critical',
                'description': '🚨 NOTIFICATION ACCESS: Can READ and HIDE your banking transaction alerts!'
            })
            result['is_fraud_2026'] = True
            result['risk_score'] += 20
        
        # Check for silent malware installer
        if 'android.permission.REQUEST_INSTALL_PACKAGES' in permissions_set:
            result['suspicious_findings'].append({
                'type': 'malware_loader',
                'severity': 'critical',
                'description': '🚨 MALWARE LOADER: Can silently download and install ADDITIONAL malware!'
            })
            result['is_fraud_2026'] = True
            result['risk_score'] += 20
        
        # Check for device admin (ransomware/persistence)
        if 'android.permission.BIND_DEVICE_ADMIN' in permissions_set:
            result['suspicious_findings'].append({
                'type': 'device_admin_abuse',
                'severity': 'critical',
                'description': '🚨 DEVICE ADMIN: Makes app IMPOSSIBLE to uninstall, can LOCK your device!'
            })
            result['is_fraud_2026'] = True
            result['risk_score'] += 30
        
        # Check for contact harvesting + SMS sending (worm behavior)
        if ('android.permission.READ_CONTACTS' in permissions_set and 
            'android.permission.SEND_SMS' in permissions_set):
            result['suspicious_findings'].append({
                'type': 'worm_behavior',
                'severity': 'critical',
                'description': '🚨 WORM CAPABILITY: Can read contacts and SPREAD itself via SMS to your friends/family!'
            })
            result['is_fraud_2026'] = True
            result['risk_score'] += 25
        
        # Determine final risk level
        result['risk_score'] = min(100, result['risk_score'])
        if result['risk_score'] >= 70:
            result['risk_level'] = 'critical'
            result['is_malware'] = True
        elif result['risk_score'] >= 50:
            result['risk_level'] = 'high'
        elif result['risk_score'] >= 30:
            result['risk_level'] = 'medium'
        elif result['risk_score'] >= 10:
            result['risk_level'] = 'low'
        else:
            result['risk_level'] = 'clean'
        
        # Generate recommendations
        self._generate_recommendations(result)
        
        return result
    
    def _analyze_android_manifest(self, manifest_data: bytes, result: dict):
        """Analyze Android manifest for permissions and components"""
        # Try to find readable strings in binary manifest
        # This is simplified - real analysis would use AXML parser
        
        # Extract permissions
        perm_pattern = rb'android\.permission\.([A-Z_]+)'
        permissions = set(re.findall(perm_pattern, manifest_data))
        
        for perm in permissions:
            perm_name = f'android.permission.{perm.decode()}'
            result['permissions'].append(perm_name)
            
            if perm_name in self.android_risks.DANGEROUS_PERMISSIONS:
                severity, description = self.android_risks.DANGEROUS_PERMISSIONS[perm_name]
                result['permission_risks'].append({
                    'permission': perm_name,
                    'severity': severity,
                    'description': description
                })
                
                # Add to risk score based on severity
                if severity == 'critical':
                    result['risk_score'] += 15
                elif severity == 'high':
                    result['risk_score'] += 10
                elif severity == 'medium':
                    result['risk_score'] += 5
        
        # Check for suspicious permission combinations
        perm_set = set(p.decode() for p in permissions)
        for combo, description in self.android_risks.SUSPICIOUS_PERMISSION_COMBOS:
            if all(p in perm_set for p in combo):
                result['suspicious_findings'].append({
                    'type': 'dangerous_permission_combo',
                    'severity': 'high',
                    'description': f'{description}: {", ".join(combo)}'
                })
                result['risk_score'] += 20
        
        # Try to extract package name
        pkg_pattern = rb'([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+)'
        packages = re.findall(pkg_pattern, manifest_data)
        if packages:
            # Filter to likely package names
            for pkg in packages[:10]:
                pkg_str = pkg.decode()
                if pkg_str.startswith('com.') or pkg_str.startswith('org.') or pkg_str.startswith('net.'):
                    result['package_info']['package'] = pkg_str
                    break
        
        # Check for debuggable flag
        if b'debuggable' in manifest_data:
            if b'true' in manifest_data[manifest_data.find(b'debuggable'):manifest_data.find(b'debuggable')+50]:
                result['suspicious_findings'].append({
                    'type': 'debuggable',
                    'severity': 'high',
                    'description': 'App is debuggable - security risk'
                })
                result['risk_score'] += 15
        
        # Check for backup enabled
        if b'allowBackup' in manifest_data:
            result['suspicious_findings'].append({
                'type': 'backup_enabled',
                'severity': 'low',
                'description': 'Backup may be enabled - data extraction risk'
            })
            result['risk_score'] += 5
    
    def _analyze_dex_content(self, dex_data: bytes, result: dict):
        """Analyze DEX content for suspicious patterns"""
        for category, patterns in self.suspicious_patterns.items():
            if category == 'ios_suspicious':
                continue
            
            # Special handling for VPN detection
            if category == 'vpn':
                for pattern, description in patterns:
                    if re.search(pattern, dex_data, re.IGNORECASE):
                        result['is_vpn'] = True
                        # Only add first VPN finding to avoid duplicates
                        vpn_already_found = any(f.get('type') == 'vpn_pattern' for f in result['suspicious_findings'])
                        if not vpn_already_found:
                            result['suspicious_findings'].append({
                                'type': 'vpn_pattern',
                                'severity': 'info',
                                'description': f'🔒 VPN functionality detected: {description}'
                            })
                continue
            
            for pattern, description in patterns:
                if re.search(pattern, dex_data, re.IGNORECASE):
                    severity = 'high' if category in ['malware', 'banking', 'greeting_scam'] else 'medium'
                    result['suspicious_findings'].append({
                        'type': f'{category}_pattern',
                        'severity': severity,
                        'description': description
                    })
                    result['risk_score'] += 15 if severity == 'high' else 8
        
        # Check for suspicious domains
        for domain_pattern in self.suspicious_domains:
            if re.search(domain_pattern, dex_data, re.IGNORECASE):
                result['suspicious_findings'].append({
                    'type': 'suspicious_domain',
                    'severity': 'medium',
                    'description': f'Suspicious domain pattern detected'
                })
                result['risk_score'] += 10
                break
        
        # === REAL FRAUD APK DETECTION (from decompiled samples) ===
        
        # Check for SMS forwarding to hardcoded numbers (real fraud pattern)
        sms_forward_patterns = [
            (rb'sendTextMessage.*\+91[0-9]{10}', '🚨 SMS FORWARD: Sends SMS to hardcoded Indian number!'),
            (rb'DESTINATION_NUMBER.*\+91', '🚨 SMS THEFT: Hardcoded destination for stolen SMS!'),
            (rb'SmsManager.*sendTextMessage', '🚨 SMS SENDING: App can send SMS without user consent!'),
            (rb'smsManager\.sendTextMessage', '🚨 SMS SENDING: Programmatic SMS sending detected!'),
        ]
        for pattern, description in sms_forward_patterns:
            if re.search(pattern, dex_data, re.IGNORECASE):
                result['suspicious_findings'].append({
                    'type': 'sms_forwarding',
                    'severity': 'critical',
                    'description': description
                })
                result['risk_score'] += 30
                result['is_malware'] = True
                result['is_fraud_2026'] = True
        
        # Check for fraud class names found in real samples
        for fraud_class in self.fraud_class_patterns:
            if fraud_class.encode() in dex_data:
                result['suspicious_findings'].append({
                    'type': 'fraud_class',
                    'severity': 'critical',
                    'description': f'🚨 FRAUD CLASS DETECTED: {fraud_class} (from real malware samples)'
                })
                result['risk_score'] += 25
                result['is_fraud_2026'] = True
        
        # Check for package install/dropper behavior
        dropper_patterns = [
            (rb'PackageInstaller|PackageManager.*install', '🚨 DROPPER: Can install additional APKs!'),
            (rb'ACTION_INSTALL_COMPLETE|PACKAGE_INSTALLED', '🚨 INSTALL MONITOR: Watches package installations!'),
            (rb'getPackageArchiveInfo|installPackage', '🚨 APK INSTALLER: Programmatic APK installation!'),
            (rb'SESSION_API_PACKAGE_INSTALLED', '🚨 DROPPER: Package installer session API used!'),
        ]
        for pattern, description in dropper_patterns:
            if re.search(pattern, dex_data, re.IGNORECASE):
                result['suspicious_findings'].append({
                    'type': 'dropper_behavior',
                    'severity': 'critical',
                    'description': description
                })
                result['risk_score'] += 25
                result['is_malware'] = True
        
        # Check for np.protect.assets.ShellApplication (packer used by real fraud APKs)
        if b'np.protect.assets' in dex_data or b'ShellApplication' in dex_data:
            result['suspicious_findings'].append({
                'type': 'known_packer',
                'severity': 'critical',
                'description': '🚨 MALWARE PACKER: np.protect.assets ShellApplication detected (known fraud APK packer)!'
            })
            result['risk_score'] += 35
            result['is_malware'] = True
            result['is_fraud_2026'] = True
        
        # Check for Telegram bot tokens (C2 communication)
        if re.search(rb'[0-9]{9,10}:[A-Za-z0-9_-]{35}', dex_data):
            result['suspicious_findings'].append({
                'type': 'telegram_bot',
                'severity': 'critical',
                'description': '🚨 C2 COMMUNICATION: Telegram bot token detected (used for data exfiltration)!'
            })
            result['risk_score'] += 25
            result['is_malware'] = True
    
    def analyze_ipa(self, ipa_path: str) -> dict:
        """Analyze an iOS IPA file"""
        result = {
            'file_path': ipa_path,
            'file_name': os.path.basename(ipa_path),
            'file_type': 'iOS IPA',
            'file_size': os.path.getsize(ipa_path),
            'scan_time': datetime.now().isoformat(),
            'hashes': self._calculate_hashes(ipa_path),
            'is_malware': False,
            'risk_score': 0,
            'risk_level': 'clean',
            'app_info': {},
            'privacy_permissions': [],
            'url_schemes': [],
            'suspicious_findings': [],
            'recommendations': []
        }
        
        try:
            with zipfile.ZipFile(ipa_path, 'r') as ipa:
                file_list = ipa.namelist()
                result['file_count'] = len(file_list)
                
                # Find the .app bundle
                app_dirs = [f for f in file_list if '.app/' in f]
                if not app_dirs:
                    result['suspicious_findings'].append({
                        'type': 'invalid_ipa',
                        'severity': 'high',
                        'description': 'No .app bundle found - invalid IPA'
                    })
                    result['risk_score'] += 30
                    return result
                
                # Find Info.plist
                plist_files = [f for f in file_list if f.endswith('Info.plist') and 'Payload/' in f]
                
                for plist_file in plist_files[:1]:
                    try:
                        plist_data = ipa.read(plist_file)
                        self._analyze_ios_plist(plist_data, result)
                    except:
                        pass
                
                # Check for suspicious embedded frameworks
                frameworks = [f for f in file_list if '.framework/' in f]
                suspicious_fw = [f for f in frameworks if any(s in f.lower() for s in 
                    ['substrate', 'cycript', 'frida', 'inject'])]
                
                if suspicious_fw:
                    result['suspicious_findings'].append({
                        'type': 'suspicious_framework',
                        'severity': 'critical',
                        'description': f'Suspicious frameworks: {suspicious_fw[:3]}'
                    })
                    result['risk_score'] += 40
                
                # Check binary for suspicious patterns
                binary_files = [f for f in file_list if 
                    f.endswith('.app/' + f.split('.app/')[-1].split('/')[0].replace('.app', '')) or
                    (not '.' in f.split('/')[-1] and 'Payload/' in f and f.count('/') == 2)]
                
                for binary in binary_files[:1]:
                    try:
                        binary_data = ipa.read(binary)
                        self._analyze_ios_binary(binary_data, result)
                    except:
                        pass
                
                # Check for VPN-related frameworks
                vpn_frameworks = [f for f in file_list if any(vpn in f.lower() for vpn in 
                    ['networkextension', 'vpn', 'tunnel', 'openvpn', 'wireguard'])]
                if vpn_frameworks:
                    result['is_vpn'] = True
                    result['suspicious_findings'].append({
                        'type': 'vpn_framework',
                        'severity': 'info',
                        'description': f'🔒 VPN Framework detected: {vpn_frameworks[0]}'
                    })
        
        except zipfile.BadZipFile:
            result['suspicious_findings'].append({
                'type': 'invalid_ipa',
                'severity': 'critical',
                'description': 'Invalid or corrupted IPA file'
            })
            result['risk_score'] += 50
        except Exception as e:
            result['suspicious_findings'].append({
                'type': 'analysis_error',
                'severity': 'info',
                'description': f'Error analyzing IPA: {str(e)}'
            })
        
        # Determine final risk level
        result['risk_score'] = min(100, result['risk_score'])
        if result['risk_score'] >= 70:
            result['risk_level'] = 'critical'
            result['is_malware'] = True
        elif result['risk_score'] >= 50:
            result['risk_level'] = 'high'
        elif result['risk_score'] >= 30:
            result['risk_level'] = 'medium'
        elif result['risk_score'] >= 10:
            result['risk_level'] = 'low'
        else:
            result['risk_level'] = 'clean'
        
        self._generate_recommendations(result)
        
        return result
    
    def _analyze_ios_plist(self, plist_data: bytes, result: dict):
        """Analyze iOS Info.plist for privacy permissions"""
        # Simple string-based analysis (real analysis would use plistlib)
        for key, (severity, description) in self.ios_risks.PRIVACY_KEYS.items():
            if key.encode() in plist_data:
                result['privacy_permissions'].append({
                    'key': key,
                    'severity': severity,
                    'description': description
                })
                
                if severity == 'critical':
                    result['risk_score'] += 15
                elif severity == 'high':
                    result['risk_score'] += 10
                elif severity == 'medium':
                    result['risk_score'] += 5
        
        # Check for URL schemes
        if b'CFBundleURLSchemes' in plist_data:
            result['suspicious_findings'].append({
                'type': 'url_schemes',
                'severity': 'low',
                'description': 'App registers URL schemes'
            })
        
        # Check for background modes
        if b'UIBackgroundModes' in plist_data:
            result['suspicious_findings'].append({
                'type': 'background_modes',
                'severity': 'medium',
                'description': 'App requests background execution'
            })
            result['risk_score'] += 10
        
        # Extract bundle identifier
        bundle_match = re.search(rb'CFBundleIdentifier.*?<string>([^<]+)</string>', plist_data, re.DOTALL)
        if bundle_match:
            result['app_info']['bundle_id'] = bundle_match.group(1).decode()
    
    def _analyze_ios_binary(self, binary_data: bytes, result: dict):
        """Analyze iOS binary for suspicious patterns"""
        for pattern, description in self.suspicious_patterns.get('ios_suspicious', []):
            if re.search(pattern, binary_data, re.IGNORECASE):
                result['suspicious_findings'].append({
                    'type': 'ios_suspicious_pattern',
                    'severity': 'high',
                    'description': description
                })
                result['risk_score'] += 20
        
        # Check for common malicious patterns
        for category in ['malware', 'network']:
            for pattern, description in self.suspicious_patterns.get(category, []):
                if re.search(pattern, binary_data, re.IGNORECASE):
                    result['suspicious_findings'].append({
                        'type': f'{category}_pattern',
                        'severity': 'medium',
                        'description': description
                    })
                    result['risk_score'] += 10
    
    def _calculate_hashes(self, file_path: str) -> dict:
        """Calculate file hashes"""
        hashes = {'md5': '', 'sha1': '', 'sha256': ''}
        try:
            md5 = hashlib.md5()
            sha1 = hashlib.sha1()
            sha256 = hashlib.sha256()
            
            with open(file_path, 'rb') as f:
                while chunk := f.read(8192):
                    md5.update(chunk)
                    sha1.update(chunk)
                    sha256.update(chunk)
            
            hashes['md5'] = md5.hexdigest()
            hashes['sha1'] = sha1.hexdigest()
            hashes['sha256'] = sha256.hexdigest()
        except:
            pass
        return hashes
    
    def _generate_recommendations(self, result: dict):
        """Generate security recommendations based on findings"""
        
        # 2026 Fraud APK specific recommendations
        if result.get('is_fraud_2026'):
            result['recommendations'].append("⛔ CRITICAL: This is a 2026 FRAUD APK - DELETE IMMEDIATELY!")
            result['recommendations'].append("🚨 DO NOT grant Accessibility permissions to ANY unknown app")
            result['recommendations'].append("🔐 If installed, factory reset your device immediately")
            result['recommendations'].append("🏦 Contact your bank if you entered any credentials")
            result['recommendations'].append("👮 Report this APK to cybercrime.gov.in")
            return
        
        if result['risk_level'] == 'critical':
            result['recommendations'].append("⛔ DO NOT INSTALL - High malware risk detected")
            result['recommendations'].append("🗑️ Delete this file immediately")
            result['recommendations'].append("🔍 Report to security team if from official source")
        
        elif result['risk_level'] == 'high':
            result['recommendations'].append("⚠️ Exercise extreme caution before installing")
            result['recommendations'].append("🔍 Verify the source of this application")
            result['recommendations'].append("📱 Consider using official app store instead")
        
        elif result['risk_level'] == 'medium':
            result['recommendations'].append("⚡ Review permissions before installing")
            result['recommendations'].append("🔐 Monitor app behavior after installation")
        
        # Add specific recommendations based on findings
        for finding in result.get('suspicious_findings', []):
            desc = finding.get('description', '')
            if 'accessibility' in desc.lower():
                result['recommendations'].append("🚨 NEVER grant Accessibility permission to unknown apps!")
            if 'overlay' in desc.lower() or 'SYSTEM_ALERT_WINDOW' in desc:
                result['recommendations'].append("⚠️ This app can show fake screens - beware of phishing!")
            if 'SMS' in desc or 'OTP' in desc:
                result['recommendations'].append("📱 This app can access SMS/OTP - potential fraud risk")
            if 'location' in desc.lower():
                result['recommendations'].append("📍 This app tracks location - privacy concern")
            if 'camera' in desc.lower() or 'audio' in desc.lower():
                result['recommendations'].append("🎥 This app can record - potential surveillance")
    
    def analyze_mobile_app(self, file_path: str) -> dict:
        """Analyze any mobile app file (APK or IPA) or decompiled folder"""
        
        # Check if it's a decompiled APK folder
        if os.path.isdir(file_path):
            return self.analyze_decompiled_apk(file_path)
        
        ext = os.path.splitext(file_path)[1].lower()
        
        if ext == '.apk':
            return self.analyze_apk(file_path)
        elif ext == '.ipa':
            return self.analyze_ipa(file_path)
        else:
            return {
                'file_path': file_path,
                'error': 'Unsupported file type. Only .apk and .ipa files are supported.'
            }
    
    def analyze_decompiled_apk(self, folder_path: str) -> dict:
        """Analyze a decompiled APK folder (from jadx or apktool)"""
        result = {
            'file_path': folder_path,
            'file_name': os.path.basename(folder_path),
            'file_type': 'Decompiled APK Folder',
            'file_size': 0,
            'scan_time': datetime.now().isoformat(),
            'hashes': {'md5': 'N/A (folder)', 'sha1': 'N/A (folder)', 'sha256': 'N/A (folder)'},
            'is_malware': False,
            'is_vpn': False,
            'is_fraud_2026': False,
            'fraud_indicators': [],
            'risk_score': 0,
            'risk_level': 'clean',
            'package_info': {},
            'permissions': [],
            'permission_risks': [],
            'components': {},
            'suspicious_findings': [],
            'recommendations': []
        }
        
        try:
            # Calculate total folder size
            total_size = 0
            for dirpath, dirnames, filenames in os.walk(folder_path):
                for f in filenames:
                    fp = os.path.join(dirpath, f)
                    total_size += os.path.getsize(fp)
            result['file_size'] = total_size
            
            # Look for AndroidManifest.xml
            manifest_paths = [
                os.path.join(folder_path, 'AndroidManifest.xml'),
                os.path.join(folder_path, 'resources', 'AndroidManifest.xml'),
            ]
            
            manifest_content = None
            for mp in manifest_paths:
                if os.path.exists(mp):
                    with open(mp, 'r', encoding='utf-8', errors='ignore') as f:
                        manifest_content = f.read()
                    break
            
            if manifest_content:
                self._analyze_manifest_text(manifest_content, result)
            
            # Scan source files for suspicious patterns
            source_dirs = [
                os.path.join(folder_path, 'sources'),
                os.path.join(folder_path, 'smali'),
                os.path.join(folder_path, 'java'),
            ]
            
            files_scanned = 0
            for src_dir in source_dirs:
                if os.path.exists(src_dir):
                    for root, dirs, files in os.walk(src_dir):
                        for file in files:
                            if files_scanned > 500:  # Limit for performance
                                break
                            if file.endswith(('.java', '.kt', '.smali')):
                                file_path = os.path.join(root, file)
                                self._scan_source_file(file_path, result)
                                files_scanned += 1
            
            result['files_scanned'] = files_scanned
            
        except Exception as e:
            result['suspicious_findings'].append({
                'type': 'analysis_error',
                'severity': 'info',
                'description': f'Error analyzing folder: {str(e)}'
            })
        
        # Apply 2026 fraud detection
        self._detect_2026_fraud(result)
        
        # Determine final risk level
        result['risk_score'] = min(100, result['risk_score'])
        if result['risk_score'] >= 70:
            result['risk_level'] = 'critical'
            result['is_malware'] = True
        elif result['risk_score'] >= 50:
            result['risk_level'] = 'high'
        elif result['risk_score'] >= 30:
            result['risk_level'] = 'medium'
        elif result['risk_score'] >= 10:
            result['risk_level'] = 'low'
        else:
            result['risk_level'] = 'clean'
        
        self._generate_recommendations(result)
        return result
    
    def _analyze_manifest_text(self, manifest_content: str, result: dict):
        """Analyze AndroidManifest.xml text content"""
        # Extract package name
        pkg_match = re.search(r'package="([^"]+)"', manifest_content)
        if pkg_match:
            result['package_info']['package'] = pkg_match.group(1)
        
        # Extract all permissions
        perm_pattern = r'android:name="(android\.permission\.[A-Z_]+)"'
        permissions = set(re.findall(perm_pattern, manifest_content))
        
        for perm in permissions:
            result['permissions'].append(perm)
            if perm in self.android_risks.DANGEROUS_PERMISSIONS:
                severity, desc = self.android_risks.DANGEROUS_PERMISSIONS[perm]
                result['permission_risks'].append({
                    'permission': perm,
                    'severity': severity,
                    'description': desc
                })
                if severity == 'critical':
                    result['risk_score'] += 20
                elif severity == 'high':
                    result['risk_score'] += 10
                else:
                    result['risk_score'] += 5
        
        # Check for accessibility service
        if 'BIND_ACCESSIBILITY_SERVICE' in manifest_content:
            result['suspicious_findings'].append({
                'type': 'accessibility_service',
                'severity': 'critical',
                'description': '🚨 ACCESSIBILITY SERVICE declared in manifest!'
            })
            result['risk_score'] += 30
        
        # Check for device admin
        if 'BIND_DEVICE_ADMIN' in manifest_content or 'DeviceAdminReceiver' in manifest_content:
            result['suspicious_findings'].append({
                'type': 'device_admin',
                'severity': 'critical',
                'description': '🚨 DEVICE ADMIN declared - can control device!'
            })
            result['risk_score'] += 25
        
        # Check for notification listener
        if 'BIND_NOTIFICATION_LISTENER_SERVICE' in manifest_content:
            result['suspicious_findings'].append({
                'type': 'notification_listener',
                'severity': 'critical',
                'description': '🚨 NOTIFICATION LISTENER - can read/hide notifications!'
            })
            result['risk_score'] += 20
    
    def _scan_source_file(self, file_path: str, result: dict):
        """Scan a source file for suspicious patterns"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Check for 2026 fraud patterns
            for category in ['banking', 'greeting_scam', 'malware', 'exfiltration']:
                for pattern, description in self.suspicious_patterns.get(category, []):
                    try:
                        if re.search(pattern, content.encode(), re.IGNORECASE):
                            # Avoid duplicates
                            if not any(f['description'] == description for f in result['suspicious_findings']):
                                severity = 'critical' if '🚨' in description else 'high' if 'SCAM' in description else 'medium'
                                result['suspicious_findings'].append({
                                    'type': category,
                                    'severity': severity,
                                    'description': description,
                                    'file': os.path.basename(file_path)
                                })
                                result['risk_score'] += 15 if severity == 'critical' else 10
                    except:
                        pass
        except:
            pass
    
    def _detect_2026_fraud(self, result: dict):
        """Apply 2026 fraud detection logic"""
        permissions_set = set(result.get('permissions', []))
        
        # Check for EXTREME risk permissions
        extreme_count = 0
        for perm, (severity, desc) in self.android_risks.FRAUD_2026_PERMISSIONS.items():
            if perm in permissions_set:
                extreme_count += 1
                result['fraud_indicators'].append({
                    'permission': perm.split('.')[-1],
                    'severity': severity,
                    'description': desc
                })
        
        if extreme_count >= 2:
            result['is_fraud_2026'] = True
            result['risk_score'] += 30
        
        # Check for accessibility + SMS combo
        if ('android.permission.BIND_ACCESSIBILITY_SERVICE' in permissions_set and
            ('android.permission.READ_SMS' in permissions_set or 
             'android.permission.RECEIVE_SMS' in permissions_set)):
            result['is_fraud_2026'] = True
            result['suspicious_findings'].append({
                'type': '2026_fraud',
                'severity': 'critical',
                'description': '🚨 2026 FRAUD PATTERN: Accessibility + SMS = OTP theft capability!'
            })
            result['risk_score'] += 25
        
        # Check for greeting scam patterns in findings
        for finding in result.get('suspicious_findings', []):
            if 'FESTIVE SCAM' in finding.get('description', '') or 'SOCIAL SCAM' in finding.get('description', ''):
                result['is_fraud_2026'] = True
                break
    
    def print_analysis_report(self, result: dict):
        """Print a formatted analysis report"""
        risk_emoji = {
            'critical': '🔴',
            'high': '🟠',
            'medium': '🟡',
            'low': '🟢',
            'clean': '⚪'
        }
        
        print(f"\n{'='*70}")
        print(f"  MOBILE APP SECURITY ANALYSIS REPORT")
        print(f"{'='*70}")
        print(f"\n  File: {result.get('file_name', 'Unknown')}")
        print(f"  Type: {result.get('file_type', 'Unknown')}")
        print(f"  Size: {result.get('file_size', 0):,} bytes")
        print(f"  Scan Time: {result.get('scan_time', 'Unknown')}")
        
        print(f"\n{'─'*70}")
        print(f"  RISK ASSESSMENT")
        print(f"{'─'*70}")
        print(f"  Risk Level: {risk_emoji.get(result.get('risk_level', 'clean'), '❓')} {result.get('risk_level', 'unknown').upper()}")
        print(f"  Risk Score: {result.get('risk_score', 0)}/100")
        print(f"  Is Malware: {'🚨 YES' if result.get('is_malware') else '✅ No'}")
        print(f"  Is VPN App: {'🔒 YES' if result.get('is_vpn') else '❌ No'}")
        
        # 2026 Fraud APK Detection
        if result.get('is_fraud_2026'):
            print(f"\n{'─'*70}")
            print(f"  🚨🚨🚨 2026 FRAUD APK ALERT 🚨🚨🚨")
            print(f"{'─'*70}")
            print(f"  ⚠️  THIS APP EXHIBITS 2026 FRAUD PATTERNS!")
            print(f"  ⚠️  DO NOT INSTALL - LIKELY BANKING MALWARE!")
            print(f"")
            if result.get('fraud_indicators'):
                print(f"  EXTREME RISK PERMISSIONS DETECTED:")
                for indicator in result['fraud_indicators']:
                    print(f"  🚨 {indicator['permission']}")
                    print(f"     {indicator['description']}")
            print(f"")
            print(f"  ⛔ DELETE THIS FILE IMMEDIATELY ⛔")
        
        print(f"\n{'─'*70}")
        print(f"  FILE HASHES")
        print(f"{'─'*70}")
        hashes = result.get('hashes', {})
        print(f"  MD5:    {hashes.get('md5', 'N/A')}")
        print(f"  SHA1:   {hashes.get('sha1', 'N/A')}")
        print(f"  SHA256: {hashes.get('sha256', 'N/A')}")
        
        # Permissions (Android)
        if result.get('permission_risks'):
            print(f"\n{'─'*70}")
            print(f"  DANGEROUS PERMISSIONS ({len(result['permission_risks'])})")
            print(f"{'─'*70}")
            for perm in result['permission_risks'][:15]:
                severity_icon = '🔴' if perm['severity'] == 'critical' else '🟠' if perm['severity'] == 'high' else '🟡'
                print(f"  {severity_icon} {perm['permission'].split('.')[-1]}")
                print(f"      {perm['description']}")
        
        # Privacy (iOS)
        if result.get('privacy_permissions'):
            print(f"\n{'─'*70}")
            print(f"  PRIVACY PERMISSIONS ({len(result['privacy_permissions'])})")
            print(f"{'─'*70}")
            for perm in result['privacy_permissions']:
                severity_icon = '🔴' if perm['severity'] == 'critical' else '🟠' if perm['severity'] == 'high' else '🟡'
                print(f"  {severity_icon} {perm['key']}")
                print(f"      {perm['description']}")
        
        # Suspicious findings
        if result.get('suspicious_findings'):
            print(f"\n{'─'*70}")
            print(f"  SUSPICIOUS FINDINGS ({len(result['suspicious_findings'])})")
            print(f"{'─'*70}")
            for finding in result['suspicious_findings']:
                severity_icon = '🔴' if finding['severity'] == 'critical' else '🟠' if finding['severity'] == 'high' else '🟡' if finding['severity'] == 'medium' else '🟢'
                print(f"  {severity_icon} [{finding['type'].upper()}]")
                print(f"      {finding['description']}")
        
        # Recommendations
        if result.get('recommendations'):
            print(f"\n{'─'*70}")
            print(f"  RECOMMENDATIONS")
            print(f"{'─'*70}")
            for rec in result['recommendations']:
                print(f"  {rec}")
        
        print(f"\n{'='*70}")
        print(f"  END OF REPORT")
        print(f"{'='*70}\n")


def main():
    """Main entry point for mobile app analysis"""
    analyzer = MobileAppAnalyzer()
    
    if len(sys.argv) > 1:
        file_path = sys.argv[1]
        if os.path.isfile(file_path) or os.path.isdir(file_path):
            result = analyzer.analyze_mobile_app(file_path)
            analyzer.print_analysis_report(result)
            
            # Save JSON report
            report_dir = 'scan_reports'
            os.makedirs(report_dir, exist_ok=True)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            json_path = os.path.join(report_dir, f"mobile_app_report_{timestamp}.json")
            with open(json_path, 'w') as f:
                json.dump(result, f, indent=2)
            print(f"[+] Report saved: {json_path}")
        else:
            print(f"[!] File/Folder not found: {file_path}")
    else:
        print("""
Mobile App Security Analyzer (2026 Fraud Detection)
====================================================

Usage: python mobile_app_analyzer.py <file.apk|file.ipa|decompiled_folder>

Examples:
  python mobile_app_analyzer.py suspicious_app.apk
  python mobile_app_analyzer.py game.ipa
  python mobile_app_analyzer.py "all fraud apk/wedding"

Supports:
  - Android APK files
  - iOS IPA files
  - Decompiled APK folders (from jadx/apktool)

2026 Fraud Detection:
  🚨 Accessibility Service abuse
  🚨 OTP interception via SMS
  🚨 Overlay/Phishing attacks
  🚨 Notification hijacking
  🚨 Silent malware installation
  🚨 Festive greeting scams (New Year, Diwali, etc.)
        """)


if __name__ == "__main__":
    main()
