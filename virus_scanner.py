"""
Advanced Virus & Malware Detection System
==========================================
A comprehensive security scanner with:
- Real-time USB monitoring and auto-scan
- File/Folder manual scanning
- YARA rule-based detection
- Hash-based malware detection
- Heuristic analysis
- Detailed threat reports

Author: Security Tool
Date: 2026
"""

import os
import sys
import hashlib
import json
import time
import threading
import ctypes
import struct
import re
import shutil
from datetime import datetime
from pathlib import Path
from collections import defaultdict
import winreg
import subprocess

# Try to import optional dependencies
try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False
    print("[!] YARA not installed. Install with: pip install yara-python")

try:
    import win32api
    import win32con
    import win32file
    import win32gui
    WIN32_AVAILABLE = True
except ImportError:
    WIN32_AVAILABLE = False
    print("[!] pywin32 not installed. Install with: pip install pywin32")

# Import mobile app analyzer
try:
    from mobile_app_analyzer import MobileAppAnalyzer
    MOBILE_ANALYZER_AVAILABLE = True
except ImportError:
    MOBILE_ANALYZER_AVAILABLE = False


class MalwareSignatures:
    """Known malware signatures and patterns"""
    
    # Known malicious file hashes (MD5, SHA1, SHA256)
    KNOWN_MALWARE_HASHES = {
        # Example known malware hashes - in production, this would be a large database
        "44d88612fea8a8f36de82e1278abb02f": "EICAR Test File",
        "3395856ce81f2b7382dee72602f798b642f14140": "EICAR Test File",
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR Test File",
    }
    
    # Suspicious file extensions
    DANGEROUS_EXTENSIONS = {
        '.exe', '.dll', '.scr', '.bat', '.cmd', '.com', '.pif', '.vbs', '.vbe',
        '.js', '.jse', '.ws', '.wsf', '.wsc', '.wsh', '.ps1', '.psm1', '.psd1',
        '.msi', '.msp', '.mst', '.jar', '.hta', '.cpl', '.msc', '.inf', '.reg',
        '.lnk', '.url', '.iso', '.img', '.vhd', '.vhdx'
    }
    
    # Suspicious patterns in file content
    SUSPICIOUS_PATTERNS = [
        (rb'CreateRemoteThread', 'Process Injection'),
        (rb'VirtualAllocEx', 'Memory Manipulation'),
        (rb'WriteProcessMemory', 'Process Memory Write'),
        (rb'LoadLibraryA|LoadLibraryW', 'Dynamic Library Loading'),
        (rb'GetProcAddress', 'API Resolution'),
        (rb'cmd\.exe|powershell\.exe', 'Shell Execution'),
        (rb'HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER', 'Registry Access'),
        (rb'\\\\\.\\\\PhysicalDrive', 'Direct Disk Access'),
        (rb'WScript\.Shell', 'Script Shell Object'),
        (rb'Scripting\.FileSystemObject', 'File System Access'),
        (rb'ADODB\.Stream', 'Data Stream Object'),
        (rb'Shell\.Application', 'Shell Application'),
        (rb'eval\s*\(|exec\s*\(', 'Dynamic Code Execution'),
        (rb'base64_decode|atob\s*\(', 'Base64 Decoding'),
        (rb'fromCharCode', 'Character Code Conversion'),
        (rb'<script.*?>.*?</script>', 'Embedded Script'),
        (rb'ActiveXObject', 'ActiveX Object Creation'),
        (rb'downloadfile|wget|curl', 'File Download'),
        (rb'netsh\s+firewall|netsh\s+advfirewall', 'Firewall Manipulation'),
        (rb'schtasks|at\s+\d+:', 'Scheduled Task Creation'),
        (rb'reg\s+add|reg\s+delete', 'Registry Modification'),
        (rb'net\s+user|net\s+localgroup', 'User Account Manipulation'),
        (rb'mimikatz|sekurlsa|lsadump', 'Credential Theft Tool'),
        (rb'keylog|GetAsyncKeyState|GetKeyState', 'Keylogger Behavior'),
        (rb'screenshot|PrintWindow|BitBlt', 'Screen Capture'),
        (rb'bitcoin|ethereum|monero|wallet', 'Cryptocurrency Reference'),
        (rb'ransom|encrypt.*files|decrypt.*pay', 'Ransomware Indicator'),
    ]
    
    # VPN-related patterns for detection
    VPN_PATTERNS = [
        (rb'openvpn|OpenVPN', 'OpenVPN Protocol'),
        (rb'wireguard|WireGuard', 'WireGuard Protocol'),
        (rb'ipsec|IPSec', 'IPSec Protocol'),
        (rb'l2tp|L2TP', 'L2TP Protocol'),
        (rb'pptp|PPTP', 'PPTP Protocol'),
        (rb'ikev2|IKEv2', 'IKEv2 Protocol'),
        (rb'shadowsocks|Shadowsocks', 'Shadowsocks Proxy'),
        (rb'v2ray|V2Ray', 'V2Ray Proxy'),
        (rb'trojan-gfw', 'Trojan-GFW Protocol'),
        (rb'nordvpn|NordVPN', 'NordVPN'),
        (rb'expressvpn|ExpressVPN', 'ExpressVPN'),
        (rb'surfshark|Surfshark', 'Surfshark VPN'),
        (rb'cyberghost|CyberGhost', 'CyberGhost VPN'),
        (rb'privateinternetaccess|PIA', 'Private Internet Access'),
        (rb'protonvpn|ProtonVPN', 'ProtonVPN'),
        (rb'tunnelbear|TunnelBear', 'TunnelBear VPN'),
        (rb'windscribe|Windscribe', 'Windscribe VPN'),
        (rb'hotspotshield|HotspotShield', 'Hotspot Shield VPN'),
        (rb'vpn_service|vpnservice', 'VPN Service'),
        (rb'TunnelingService', 'Tunneling Service'),
        (rb'tap-windows|TAP-Windows', 'TAP Virtual Adapter'),
        (rb'tun0|tun1|tap0|tap1', 'VPN Tunnel Interface'),
        (rb'RasMan|RasAuto', 'Windows RAS VPN Service'),
    ]
    
    # Known VPN software executables
    VPN_EXECUTABLES = [
        'openvpn.exe', 'openvpn-gui.exe',
        'nordvpn.exe', 'nordvpn-service.exe',
        'expressvpn.exe', 'expressvpnd.exe',
        'surfshark.exe', 'surfshark-service.exe',
        'cyberghost.exe', 'cyberghostVPN.exe',
        'pia-client.exe', 'pia-daemon.exe',
        'protonvpn.exe', 'protonvpn-service.exe',
        'tunnelbear.exe', 'tunnelbear-service.exe',
        'windscribe.exe', 'windscribeservice.exe',
        'hotspotshield.exe', 'hsswd.exe',
        'mullvad-vpn.exe', 'mullvad-daemon.exe',
        'ivpn.exe', 'ivpn-service.exe',
        'wireguard.exe', 'wg.exe',
        'shadowsocks.exe', 'ss-local.exe',
        'v2ray.exe', 'v2rayN.exe',
        'clash.exe', 'clash-core.exe',
        'psiphon.exe', 'psiphon3.exe',
        'ultrasurf.exe', 'freegate.exe',
        'softether-vpn.exe', 'vpnclient.exe',
        'zerotier-one.exe', 'tailscale.exe',
    ]
    
    # Suspicious file names
    SUSPICIOUS_FILENAMES = [
        r'svchost\.exe$(?<!\\system32\\svchost\.exe)',
        r'csrss\.exe$(?<!\\system32\\csrss\.exe)',
        r'lsass\.exe$(?<!\\system32\\lsass\.exe)',
        r'services\.exe$(?<!\\system32\\services\.exe)',
        r'.*\.exe\..*',  # Double extension
        r'.*\s+\.exe$',  # Space before extension
        r'crack|keygen|patch|activat|serial',
        r'invoice.*\.exe|payment.*\.exe|receipt.*\.exe',
    ]


class FileAnalyzer:
    """Analyzes individual files for threats"""
    
    def __init__(self, signatures: MalwareSignatures):
        self.signatures = signatures
        self.yara_rules = None
        if YARA_AVAILABLE:
            self._compile_yara_rules()
    
    def _compile_yara_rules(self):
        """Compile YARA rules for malware detection"""
        yara_rules_source = '''
rule Suspicious_PE_Header {
    meta:
        description = "Detects suspicious PE file characteristics"
        severity = "medium"
    strings:
        $mz = "MZ"
        $pe = "PE"
    condition:
        $mz at 0 and $pe
}

rule Potential_Keylogger {
    meta:
        description = "Detects potential keylogger behavior"
        severity = "high"
    strings:
        $a1 = "GetAsyncKeyState" ascii wide
        $a2 = "GetKeyState" ascii wide
        $a3 = "SetWindowsHookEx" ascii wide
        $a4 = "GetKeyboardState" ascii wide
    condition:
        2 of them
}

rule Potential_Ransomware {
    meta:
        description = "Detects potential ransomware indicators"
        severity = "critical"
    strings:
        $r1 = "CryptEncrypt" ascii wide
        $r2 = "CryptDecrypt" ascii wide
        $r3 = "bitcoin" ascii wide nocase
        $r4 = "ransom" ascii wide nocase
        $r5 = ".encrypted" ascii wide
        $r6 = "pay" ascii wide nocase
    condition:
        3 of them
}

rule Suspicious_Script {
    meta:
        description = "Detects suspicious script content"
        severity = "medium"
    strings:
        $s1 = "WScript.Shell" ascii wide nocase
        $s2 = "Scripting.FileSystemObject" ascii wide nocase
        $s3 = "powershell" ascii wide nocase
        $s4 = "cmd.exe" ascii wide nocase
        $s5 = "eval(" ascii wide
        $s6 = "exec(" ascii wide
    condition:
        2 of them
}

rule Potential_Backdoor {
    meta:
        description = "Detects potential backdoor indicators"
        severity = "high"
    strings:
        $b1 = "reverse shell" ascii wide nocase
        $b2 = "bind shell" ascii wide nocase
        $b3 = "meterpreter" ascii wide nocase
        $b4 = "nc.exe" ascii wide
        $b5 = "netcat" ascii wide nocase
    condition:
        any of them
}

rule Obfuscated_Code {
    meta:
        description = "Detects obfuscated/encoded code"
        severity = "medium"
    strings:
        $o2 = "fromCharCode" ascii wide
        $o3 = "String.fromCharCode" ascii wide
        $o4 = "unescape" ascii wide
        $o5 = "decodeURIComponent" ascii wide
        $o6 = "base64_decode" ascii wide nocase
    condition:
        2 of them
}
'''
        try:
            self.yara_rules = yara.compile(source=yara_rules_source)
        except Exception as e:
            print(f"[!] Error compiling YARA rules: {e}")
            self.yara_rules = None
    
    def calculate_hashes(self, file_path: str) -> dict:
        """Calculate MD5, SHA1, and SHA256 hashes of a file"""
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
        except Exception as e:
            pass
        return hashes
    
    def check_known_malware(self, hashes: dict) -> tuple:
        """Check if file hash matches known malware"""
        for hash_type, hash_value in hashes.items():
            if hash_value in self.signatures.KNOWN_MALWARE_HASHES:
                return True, self.signatures.KNOWN_MALWARE_HASHES[hash_value]
        return False, None
    
    def analyze_file_content(self, file_path: str) -> list:
        """Analyze file content for suspicious patterns"""
        findings = []
        try:
            with open(file_path, 'rb') as f:
                content = f.read(1024 * 1024)  # Read first 1MB
            
            for pattern, description in self.signatures.SUSPICIOUS_PATTERNS:
                if re.search(pattern, content, re.IGNORECASE):
                    findings.append({
                        'type': 'suspicious_pattern',
                        'description': description,
                        'severity': 'medium'
                    })
        except Exception as e:
            pass
        return findings
    
    def run_yara_scan(self, file_path: str) -> list:
        """Run YARA rules against a file"""
        findings = []
        if self.yara_rules:
            try:
                matches = self.yara_rules.match(file_path)
                for match in matches:
                    severity = match.meta.get('severity', 'medium')
                    findings.append({
                        'type': 'yara_match',
                        'rule': match.rule,
                        'description': match.meta.get('description', 'Unknown'),
                        'severity': severity
                    })
            except Exception as e:
                pass
        return findings
    
    def check_pe_anomalies(self, file_path: str) -> list:
        """Check for PE file anomalies"""
        findings = []
        try:
            with open(file_path, 'rb') as f:
                header = f.read(2)
                if header == b'MZ':
                    f.seek(0)
                    content = f.read(4096)
                    
                    # Check for packed executables
                    if b'UPX' in content:
                        findings.append({
                            'type': 'packer',
                            'description': 'File is packed with UPX',
                            'severity': 'low'
                        })
                    
                    # Check for suspicious section names
                    suspicious_sections = [b'.nsp', b'.vmp', b'.themida', b'.aspack']
                    for section in suspicious_sections:
                        if section in content:
                            findings.append({
                                'type': 'suspicious_section',
                                'description': f'Suspicious section: {section.decode()}',
                                'severity': 'medium'
                            })
        except Exception as e:
            pass
        return findings
    
    def detect_vpn(self, file_path: str) -> dict:
        """Detect if a file is VPN-related software"""
        vpn_info = {
            'is_vpn': False,
            'vpn_type': None,
            'vpn_patterns_found': [],
            'confidence': 'none'
        }
        
        try:
            filename = os.path.basename(file_path).lower()
            
            # Check if filename matches known VPN executables
            for vpn_exe in self.signatures.VPN_EXECUTABLES:
                if vpn_exe.lower() in filename:
                    vpn_info['is_vpn'] = True
                    vpn_info['vpn_type'] = vpn_exe.replace('.exe', '').replace('-', ' ').title()
                    vpn_info['confidence'] = 'high'
                    return vpn_info
            
            # Check file content for VPN patterns
            with open(file_path, 'rb') as f:
                content = f.read(1024 * 1024)  # Read first 1MB
            
            for pattern, description in self.signatures.VPN_PATTERNS:
                if re.search(pattern, content, re.IGNORECASE):
                    vpn_info['vpn_patterns_found'].append(description)
            
            if len(vpn_info['vpn_patterns_found']) >= 3:
                vpn_info['is_vpn'] = True
                vpn_info['vpn_type'] = vpn_info['vpn_patterns_found'][0]
                vpn_info['confidence'] = 'high'
            elif len(vpn_info['vpn_patterns_found']) >= 1:
                vpn_info['is_vpn'] = True
                vpn_info['vpn_type'] = vpn_info['vpn_patterns_found'][0]
                vpn_info['confidence'] = 'medium'
                
        except Exception as e:
            pass
        
        return vpn_info
    
    def analyze_file(self, file_path: str) -> dict:
        """Complete analysis of a single file"""
        result = {
            'file_path': file_path,
            'file_name': os.path.basename(file_path),
            'file_size': 0,
            'scan_time': datetime.now().isoformat(),
            'hashes': {},
            'is_malware': False,
            'is_vpn': False,
            'vpn_info': None,
            'malware_name': None,
            'risk_score': 0,
            'risk_level': 'clean',
            'findings': []
        }
        
        try:
            # Basic file info
            result['file_size'] = os.path.getsize(file_path)
            
            # Calculate hashes
            result['hashes'] = self.calculate_hashes(file_path)
            
            # VPN Detection
            vpn_info = self.detect_vpn(file_path)
            result['is_vpn'] = vpn_info['is_vpn']
            result['vpn_info'] = vpn_info
            if vpn_info['is_vpn']:
                result['findings'].append({
                    'type': 'vpn_detected',
                    'description': f"VPN software detected: {vpn_info['vpn_type']} (Confidence: {vpn_info['confidence']})",
                    'severity': 'info'
                })
            
            # Check known malware
            is_known, malware_name = self.check_known_malware(result['hashes'])
            if is_known:
                result['is_malware'] = True
                result['malware_name'] = malware_name
                result['risk_score'] = 100
                result['risk_level'] = 'critical'
                result['findings'].append({
                    'type': 'known_malware',
                    'description': f'Known malware: {malware_name}',
                    'severity': 'critical'
                })
                return result
            
            # Check file extension
            ext = os.path.splitext(file_path)[1].lower()
            if ext in self.signatures.DANGEROUS_EXTENSIONS:
                result['findings'].append({
                    'type': 'dangerous_extension',
                    'description': f'Potentially dangerous file extension: {ext}',
                    'severity': 'low'
                })
                result['risk_score'] += 10
            
            # Check suspicious filename patterns
            filename = os.path.basename(file_path).lower()
            for pattern in self.signatures.SUSPICIOUS_FILENAMES:
                if re.search(pattern, filename, re.IGNORECASE):
                    result['findings'].append({
                        'type': 'suspicious_filename',
                        'description': f'Suspicious filename pattern detected',
                        'severity': 'medium'
                    })
                    result['risk_score'] += 20
                    break
            
            # Content analysis
            content_findings = self.analyze_file_content(file_path)
            result['findings'].extend(content_findings)
            result['risk_score'] += len(content_findings) * 15
            
            # YARA scan
            yara_findings = self.run_yara_scan(file_path)
            result['findings'].extend(yara_findings)
            for finding in yara_findings:
                if finding['severity'] == 'critical':
                    result['risk_score'] += 40
                elif finding['severity'] == 'high':
                    result['risk_score'] += 30
                else:
                    result['risk_score'] += 20
            
            # PE analysis
            pe_findings = self.check_pe_anomalies(file_path)
            result['findings'].extend(pe_findings)
            result['risk_score'] += len(pe_findings) * 10
            
            # Determine risk level
            if result['risk_score'] >= 80:
                result['risk_level'] = 'critical'
                result['is_malware'] = True
            elif result['risk_score'] >= 60:
                result['risk_level'] = 'high'
            elif result['risk_score'] >= 40:
                result['risk_level'] = 'medium'
            elif result['risk_score'] >= 20:
                result['risk_level'] = 'low'
            else:
                result['risk_level'] = 'clean'
            
            result['risk_score'] = min(100, result['risk_score'])
            
        except Exception as e:
            result['findings'].append({
                'type': 'error',
                'description': f'Error analyzing file: {str(e)}',
                'severity': 'info'
            })
        
        return result


class SystemScanner:
    """Scans system directories for threats"""
    
    def __init__(self, file_analyzer: FileAnalyzer):
        self.file_analyzer = file_analyzer
        self.scan_results = []
        self.is_scanning = False
        self.files_scanned = 0
        self.threats_found = 0
    
    def scan_directory(self, directory: str, recursive: bool = True, 
                       progress_callback=None, max_files: int = None) -> list:
        """Scan a directory for threats"""
        self.scan_results = []
        self.is_scanning = True
        self.files_scanned = 0
        self.threats_found = 0
        
        try:
            if recursive:
                for root, dirs, files in os.walk(directory):
                    # Skip system directories
                    dirs[:] = [d for d in dirs if d not in [
                        'Windows', '$Recycle.Bin', 'System Volume Information',
                        'ProgramData', 'Recovery'
                    ]]
                    
                    for file in files:
                        if not self.is_scanning:
                            break
                        if max_files and self.files_scanned >= max_files:
                            break
                        
                        file_path = os.path.join(root, file)
                        self._scan_file(file_path, progress_callback)
                    
                    if not self.is_scanning:
                        break
                    if max_files and self.files_scanned >= max_files:
                        break
            else:
                for item in os.listdir(directory):
                    if not self.is_scanning:
                        break
                    
                    file_path = os.path.join(directory, item)
                    if os.path.isfile(file_path):
                        self._scan_file(file_path, progress_callback)
        
        except PermissionError:
            pass
        except Exception as e:
            print(f"[!] Error scanning directory: {e}")
        
        self.is_scanning = False
        return self.scan_results
    
    def _scan_file(self, file_path: str, progress_callback=None):
        """Scan a single file"""
        try:
            result = self.file_analyzer.analyze_file(file_path)
            self.files_scanned += 1
            
            if result['risk_score'] > 0:
                self.scan_results.append(result)
                if result['is_malware']:
                    self.threats_found += 1
            
            if progress_callback:
                progress_callback(self.files_scanned, file_path, result)
        
        except Exception as e:
            pass
    
    def scan_file(self, file_path: str) -> dict:
        """Scan a single file and return result"""
        return self.file_analyzer.analyze_file(file_path)
    
    def stop_scan(self):
        """Stop current scan"""
        self.is_scanning = False


class USBMonitor:
    """Monitors USB devices and auto-scans on insertion"""
    
    def __init__(self, scanner: SystemScanner, on_usb_detected=None, on_scan_complete=None):
        self.scanner = scanner
        self.on_usb_detected = on_usb_detected
        self.on_scan_complete = on_scan_complete
        self.monitoring = False
        self.known_drives = set()
        self.monitor_thread = None
    
    def get_removable_drives(self) -> set:
        """Get list of removable drives"""
        drives = set()
        if WIN32_AVAILABLE:
            try:
                drive_bits = win32api.GetLogicalDrives()
                for letter in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ':
                    if drive_bits & 1:
                        drive = f"{letter}:\\"
                        try:
                            drive_type = win32file.GetDriveType(drive)
                            if drive_type == win32file.DRIVE_REMOVABLE:
                                drives.add(drive)
                        except:
                            pass
                    drive_bits >>= 1
            except:
                pass
        else:
            # Fallback method without win32api
            for letter in 'DEFGHIJKLMNOPQRSTUVWXYZ':
                drive = f"{letter}:\\"
                if os.path.exists(drive):
                    try:
                        # Check if it might be removable (heuristic)
                        drives.add(drive)
                    except:
                        pass
        return drives
    
    def start_monitoring(self):
        """Start USB monitoring"""
        self.monitoring = True
        self.known_drives = self.get_removable_drives()
        
        def monitor_loop():
            while self.monitoring:
                current_drives = self.get_removable_drives()
                new_drives = current_drives - self.known_drives
                
                for drive in new_drives:
                    print(f"\n[+] USB device detected: {drive}")
                    if self.on_usb_detected:
                        self.on_usb_detected(drive)
                    
                    # Auto-scan the USB
                    self._auto_scan_usb(drive)
                
                self.known_drives = current_drives
                time.sleep(2)
        
        self.monitor_thread = threading.Thread(target=monitor_loop, daemon=True)
        self.monitor_thread.start()
        print("[*] USB monitoring started...")
    
    def _auto_scan_usb(self, drive: str):
        """Auto-scan a newly inserted USB"""
        print(f"[*] Starting automatic scan of {drive}")
        
        def progress(count, file, result):
            if result['risk_score'] > 0:
                print(f"    [{result['risk_level'].upper()}] {os.path.basename(file)}")
        
        results = self.scanner.scan_directory(drive, recursive=True, 
                                              progress_callback=progress,
                                              max_files=1000)
        
        if self.on_scan_complete:
            self.on_scan_complete(drive, results)
        
        return results
    
    def stop_monitoring(self):
        """Stop USB monitoring"""
        self.monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        print("[*] USB monitoring stopped.")


class ReportGenerator:
    """Generates scan reports"""
    
    def __init__(self, output_dir: str = None):
        self.output_dir = output_dir or os.path.join(os.getcwd(), 'scan_reports')
        os.makedirs(self.output_dir, exist_ok=True)
    
    def generate_report(self, scan_results: list, scan_target: str, 
                       report_name: str = None) -> str:
        """Generate a comprehensive scan report"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        report_name = report_name or f"scan_report_{timestamp}"
        
        # Summary statistics
        total_files = len(scan_results)
        critical_threats = sum(1 for r in scan_results if r['risk_level'] == 'critical')
        high_threats = sum(1 for r in scan_results if r['risk_level'] == 'high')
        medium_threats = sum(1 for r in scan_results if r['risk_level'] == 'medium')
        low_threats = sum(1 for r in scan_results if r['risk_level'] == 'low')
        clean_files = sum(1 for r in scan_results if r['risk_level'] == 'clean')
        
        # Generate text report
        report_content = f"""
{'='*80}
                    VIRUS & MALWARE SCAN REPORT
{'='*80}

Scan Target: {scan_target}
Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
Report Generated: {datetime.now().isoformat()}

{'='*80}
                         SUMMARY
{'='*80}

Total Files with Findings: {total_files}

Threat Levels:
  🔴 CRITICAL: {critical_threats}
  🟠 HIGH:     {high_threats}
  🟡 MEDIUM:   {medium_threats}
  🟢 LOW:      {low_threats}
  ⚪ CLEAN:    {clean_files}

{'='*80}
                    DETAILED FINDINGS
{'='*80}
"""
        
        # Sort by risk score (highest first)
        sorted_results = sorted(scan_results, key=lambda x: x['risk_score'], reverse=True)
        
        for result in sorted_results:
            if result['risk_score'] > 0:
                report_content += f"""
{'─'*80}
File: {result['file_name']}
Path: {result['file_path']}
Size: {result['file_size']:,} bytes
Risk Level: {result['risk_level'].upper()}
Risk Score: {result['risk_score']}/100

Hashes:
  MD5:    {result['hashes'].get('md5', 'N/A')}
  SHA1:   {result['hashes'].get('sha1', 'N/A')}
  SHA256: {result['hashes'].get('sha256', 'N/A')}

Findings:
"""
                for finding in result['findings']:
                    report_content += f"  [{finding['severity'].upper()}] {finding['type']}: {finding['description']}\n"
        
        report_content += f"""
{'='*80}
                      RECOMMENDATIONS
{'='*80}

"""
        if critical_threats > 0:
            report_content += """⚠️  CRITICAL THREATS DETECTED!
- Immediately isolate affected files
- Do not execute any flagged files
- Consider running a full system scan with updated antivirus
- Report to your IT security team if in a corporate environment

"""
        elif high_threats > 0:
            report_content += """⚠️  HIGH-RISK FILES DETECTED!
- Review flagged files carefully before use
- Consider submitting suspicious files to VirusTotal
- Monitor system behavior for anomalies

"""
        else:
            report_content += """✅ No critical or high-risk threats detected.
- Continue regular security practices
- Keep your security software updated
- Be cautious with files from unknown sources

"""
        
        report_content += f"""
{'='*80}
                       END OF REPORT
{'='*80}
"""
        
        # Save text report
        txt_path = os.path.join(self.output_dir, f"{report_name}.txt")
        with open(txt_path, 'w', encoding='utf-8') as f:
            f.write(report_content)
        
        # Save JSON report
        json_path = os.path.join(self.output_dir, f"{report_name}.json")
        json_data = {
            'scan_target': scan_target,
            'scan_time': datetime.now().isoformat(),
            'summary': {
                'total_files': total_files,
                'critical': critical_threats,
                'high': high_threats,
                'medium': medium_threats,
                'low': low_threats,
                'clean': clean_files
            },
            'results': sorted_results
        }
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(json_data, f, indent=2)
        
        # Generate HTML report
        html_path = self._generate_html_report(json_data, report_name)
        
        print(f"\n[+] Reports generated:")
        print(f"    Text:  {txt_path}")
        print(f"    JSON:  {json_path}")
        print(f"    HTML:  {html_path}")
        
        return txt_path
    
    def _generate_html_report(self, data: dict, report_name: str) -> str:
        """Generate HTML report"""
        html_path = os.path.join(self.output_dir, f"{report_name}.html")
        
        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Virus Scan Report - {data['scan_time']}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #1a1a2e; color: #eee; line-height: 1.6; }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        header {{ background: linear-gradient(135deg, #16213e 0%, #0f3460 100%); padding: 30px; border-radius: 10px; margin-bottom: 20px; }}
        h1 {{ color: #e94560; margin-bottom: 10px; }}
        .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; margin: 20px 0; }}
        .stat-card {{ background: #16213e; padding: 20px; border-radius: 8px; text-align: center; }}
        .stat-card.critical {{ border-left: 4px solid #e94560; }}
        .stat-card.high {{ border-left: 4px solid #ff6b35; }}
        .stat-card.medium {{ border-left: 4px solid #f5a623; }}
        .stat-card.low {{ border-left: 4px solid #4cd137; }}
        .stat-card.clean {{ border-left: 4px solid #00a8ff; }}
        .stat-number {{ font-size: 2.5em; font-weight: bold; }}
        .stat-label {{ color: #888; }}
        .findings {{ margin-top: 30px; }}
        .finding-card {{ background: #16213e; border-radius: 8px; margin-bottom: 15px; overflow: hidden; }}
        .finding-header {{ padding: 15px; cursor: pointer; display: flex; justify-content: space-between; align-items: center; }}
        .finding-header.critical {{ background: rgba(233, 69, 96, 0.2); border-left: 4px solid #e94560; }}
        .finding-header.high {{ background: rgba(255, 107, 53, 0.2); border-left: 4px solid #ff6b35; }}
        .finding-header.medium {{ background: rgba(245, 166, 35, 0.2); border-left: 4px solid #f5a623; }}
        .finding-header.low {{ background: rgba(76, 209, 55, 0.2); border-left: 4px solid #4cd137; }}
        .finding-body {{ padding: 15px; border-top: 1px solid #333; display: none; }}
        .finding-body.active {{ display: block; }}
        .badge {{ padding: 4px 12px; border-radius: 20px; font-size: 0.8em; font-weight: bold; }}
        .badge.critical {{ background: #e94560; }}
        .badge.high {{ background: #ff6b35; }}
        .badge.medium {{ background: #f5a623; color: #000; }}
        .badge.low {{ background: #4cd137; color: #000; }}
        .hash {{ font-family: 'Consolas', monospace; font-size: 0.85em; background: #0a0a0a; padding: 10px; border-radius: 4px; margin: 10px 0; word-break: break-all; }}
        .finding-item {{ padding: 8px; margin: 5px 0; background: #0a0a0a; border-radius: 4px; }}
        .risk-bar {{ height: 8px; background: #333; border-radius: 4px; overflow: hidden; margin-top: 5px; }}
        .risk-fill {{ height: 100%; transition: width 0.3s; }}
        footer {{ text-align: center; margin-top: 40px; padding: 20px; color: #666; }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🛡️ Virus & Malware Scan Report</h1>
            <p><strong>Scan Target:</strong> {data['scan_target']}</p>
            <p><strong>Scan Time:</strong> {data['scan_time']}</p>
        </header>
        
        <div class="summary">
            <div class="stat-card critical">
                <div class="stat-number" style="color: #e94560;">{data['summary']['critical']}</div>
                <div class="stat-label">CRITICAL</div>
            </div>
            <div class="stat-card high">
                <div class="stat-number" style="color: #ff6b35;">{data['summary']['high']}</div>
                <div class="stat-label">HIGH</div>
            </div>
            <div class="stat-card medium">
                <div class="stat-number" style="color: #f5a623;">{data['summary']['medium']}</div>
                <div class="stat-label">MEDIUM</div>
            </div>
            <div class="stat-card low">
                <div class="stat-number" style="color: #4cd137;">{data['summary']['low']}</div>
                <div class="stat-label">LOW</div>
            </div>
            <div class="stat-card clean">
                <div class="stat-number" style="color: #00a8ff;">{data['summary']['total_files']}</div>
                <div class="stat-label">TOTAL FILES</div>
            </div>
        </div>
        
        <div class="findings">
            <h2>📋 Detailed Findings</h2>
"""
        
        for result in data['results']:
            if result['risk_score'] > 0:
                risk_color = {
                    'critical': '#e94560',
                    'high': '#ff6b35',
                    'medium': '#f5a623',
                    'low': '#4cd137'
                }.get(result['risk_level'], '#00a8ff')
                
                html_content += f"""
            <div class="finding-card">
                <div class="finding-header {result['risk_level']}" onclick="this.nextElementSibling.classList.toggle('active')">
                    <div>
                        <strong>{result['file_name']}</strong>
                        <div style="font-size: 0.85em; color: #888;">{result['file_path']}</div>
                    </div>
                    <div>
                        <span class="badge {result['risk_level']}">{result['risk_level'].upper()}</span>
                        <span style="margin-left: 10px;">Score: {result['risk_score']}/100</span>
                    </div>
                </div>
                <div class="finding-body">
                    <p><strong>File Size:</strong> {result['file_size']:,} bytes</p>
                    <div class="hash">
                        <strong>MD5:</strong> {result['hashes'].get('md5', 'N/A')}<br>
                        <strong>SHA1:</strong> {result['hashes'].get('sha1', 'N/A')}<br>
                        <strong>SHA256:</strong> {result['hashes'].get('sha256', 'N/A')}
                    </div>
                    <div class="risk-bar">
                        <div class="risk-fill" style="width: {result['risk_score']}%; background: {risk_color};"></div>
                    </div>
                    <h4 style="margin-top: 15px;">Findings:</h4>
"""
                for finding in result['findings']:
                    html_content += f"""
                    <div class="finding-item">
                        <span class="badge {finding['severity']}">{finding['severity'].upper()}</span>
                        <strong>{finding['type']}:</strong> {finding['description']}
                    </div>
"""
                html_content += """
                </div>
            </div>
"""
        
        html_content += """
        </div>
        
        <footer>
            <p>Generated by Virus & Malware Detection System</p>
            <p>© 2026 Security Scanner</p>
        </footer>
    </div>
    
    <script>
        // Auto-expand critical findings
        document.querySelectorAll('.finding-header.critical').forEach(el => {
            el.nextElementSibling.classList.add('active');
        });
    </script>
</body>
</html>
"""
        
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return html_path


class VirusScannerApp:
    """Main application class"""
    
    def __init__(self):
        self.signatures = MalwareSignatures()
        self.file_analyzer = FileAnalyzer(self.signatures)
        self.scanner = SystemScanner(self.file_analyzer)
        self.usb_monitor = USBMonitor(
            self.scanner,
            on_usb_detected=self._on_usb_detected,
            on_scan_complete=self._on_scan_complete
        )
        self.report_generator = ReportGenerator()
    
    def _on_usb_detected(self, drive: str):
        """Callback when USB is detected"""
        print(f"\n{'='*60}")
        print(f"  🔌 USB DEVICE DETECTED: {drive}")
        print(f"{'='*60}")
    
    def _on_scan_complete(self, drive: str, results: list):
        """Callback when USB scan is complete"""
        threats = [r for r in results if r['is_malware']]
        print(f"\n{'='*60}")
        print(f"  ✅ USB SCAN COMPLETE: {drive}")
        print(f"  Files with findings: {len(results)}")
        print(f"  Threats detected: {len(threats)}")
        print(f"{'='*60}")
        
        if results:
            self.report_generator.generate_report(results, drive)
    
    def scan_file(self, file_path: str):
        """Scan a single file"""
        print(f"\n[*] Scanning file: {file_path}")
        result = self.scanner.scan_file(file_path)
        self._print_single_result(result)
        self.report_generator.generate_report([result], file_path)
        return result
    
    def scan_folder(self, folder_path: str, recursive: bool = True):
        """Scan a folder"""
        print(f"\n[*] Scanning folder: {folder_path}")
        print(f"    Recursive: {recursive}")
        print(f"    This may take a while...\n")
        
        def progress(count, file, result):
            status = "🔴" if result['risk_level'] == 'critical' else \
                     "🟠" if result['risk_level'] == 'high' else \
                     "🟡" if result['risk_level'] == 'medium' else \
                     "🟢" if result['risk_level'] == 'low' else "⚪"
            print(f"  [{count:5d}] {status} {os.path.basename(file)[:50]}")
        
        results = self.scanner.scan_directory(folder_path, recursive, progress)
        
        print(f"\n[*] Scan complete!")
        print(f"    Files scanned: {self.scanner.files_scanned}")
        print(f"    Files with findings: {len(results)}")
        print(f"    Threats detected: {self.scanner.threats_found}")
        
        if results:
            self.report_generator.generate_report(results, folder_path)
        
        return results
    
    def _print_single_result(self, result: dict):
        """Print a single scan result"""
        risk_emoji = {
            'critical': '🔴',
            'high': '🟠',
            'medium': '🟡',
            'low': '🟢',
            'clean': '⚪'
        }
        
        print(f"\n{'─'*60}")
        print(f"  File: {result['file_name']}")
        print(f"  Path: {result['file_path']}")
        print(f"  Size: {result['file_size']:,} bytes")
        print(f"  Risk: {risk_emoji.get(result['risk_level'], '❓')} {result['risk_level'].upper()} ({result['risk_score']}/100)")
        print(f"\n  Hashes:")
        print(f"    MD5:    {result['hashes'].get('md5', 'N/A')}")
        print(f"    SHA1:   {result['hashes'].get('sha1', 'N/A')}")
        print(f"    SHA256: {result['hashes'].get('sha256', 'N/A')}")
        
        if result['findings']:
            print(f"\n  Findings:")
            for finding in result['findings']:
                print(f"    [{finding['severity'].upper():8}] {finding['description']}")
        print(f"{'─'*60}")
    
    def _scan_mobile_app(self, file_path: str):
        """Scan a mobile app (APK or IPA)"""
        if MOBILE_ANALYZER_AVAILABLE:
            analyzer = MobileAppAnalyzer()
            result = analyzer.analyze_mobile_app(file_path)
            analyzer.print_analysis_report(result)
            
            # Save report
            report_dir = self.report_generator.output_dir
            os.makedirs(report_dir, exist_ok=True)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            json_path = os.path.join(report_dir, f"mobile_app_report_{timestamp}.json")
            with open(json_path, 'w') as f:
                json.dump(result, f, indent=2)
            print(f"  [+] Report saved: {json_path}")
        else:
            print("  [!] Mobile app analyzer not available!")
    
    def _scan_for_vpn(self):
        """Scan system for VPN software"""
        print("\n" + "="*60)
        print("  🔒 VPN SOFTWARE DETECTION SCAN")
        print("="*60)
        
        vpn_found = []
        
        # Common VPN installation paths
        vpn_paths = [
            os.path.expandvars(r'%ProgramFiles%'),
            os.path.expandvars(r'%ProgramFiles(x86)%'),
            os.path.expandvars(r'%LOCALAPPDATA%'),
            os.path.expandvars(r'%APPDATA%'),
        ]
        
        # VPN folder names to look for
        vpn_folders = [
            'NordVPN', 'ExpressVPN', 'Surfshark', 'CyberGhost',
            'Private Internet Access', 'ProtonVPN', 'TunnelBear',
            'Windscribe', 'Hotspot Shield', 'Mullvad VPN', 'IVPN',
            'WireGuard', 'OpenVPN', 'SoftEther VPN', 'OpenVPN Connect',
            'Psiphon', 'Ultrasurf', 'ZeroTier', 'Tailscale', 'Cloudflare WARP',
            'Cisco AnyConnect', 'GlobalProtect', 'FortiClient', 'Pulse Secure',
            'F5 VPN', 'Citrix Secure Access', 'Juniper VPN', 'SonicWall VPN',
        ]
        
        print("  [*] Scanning for VPN software installations...")
        
        for base_path in vpn_paths:
            if not os.path.exists(base_path):
                continue
            try:
                for folder in os.listdir(base_path):
                    folder_lower = folder.lower()
                    for vpn in vpn_folders:
                        if vpn.lower() in folder_lower:
                            full_path = os.path.join(base_path, folder)
                            vpn_found.append({
                                'name': vpn,
                                'path': full_path,
                                'type': 'installation'
                            })
            except PermissionError:
                continue
            except Exception:
                continue
        
        # Check running processes for VPN
        print("  [*] Checking running processes...")
        try:
            import subprocess
            result = subprocess.run(['tasklist', '/FO', 'CSV'], capture_output=True, text=True)
            processes = result.stdout.lower()
            
            for vpn_exe in MalwareSignatures.VPN_EXECUTABLES:
                if vpn_exe.lower() in processes:
                    vpn_found.append({
                        'name': vpn_exe.replace('.exe', '').title(),
                        'path': 'Running Process',
                        'type': 'process'
                    })
        except Exception as e:
            pass
        
        # Check Windows VPN connections
        print("  [*] Checking Windows VPN connections...")
        try:
            import subprocess
            result = subprocess.run(['rasdial'], capture_output=True, text=True)
            if 'connected' in result.stdout.lower():
                vpn_found.append({
                    'name': 'Windows VPN Connection',
                    'path': 'Active Connection',
                    'type': 'connection'
                })
        except Exception:
            pass
        
        # Check network adapters for VPN
        print("  [*] Checking network adapters...")
        try:
            import subprocess
            result = subprocess.run(['ipconfig', '/all'], capture_output=True, text=True)
            output = result.stdout.lower()
            
            vpn_adapter_keywords = ['tap-', 'tun', 'vpn', 'wireguard', 'openvpn', 'wintun']
            for keyword in vpn_adapter_keywords:
                if keyword in output:
                    vpn_found.append({
                        'name': f'VPN Adapter ({keyword.upper()})',
                        'path': 'Network Adapter',
                        'type': 'adapter'
                    })
                    break
        except Exception:
            pass
        
        # Print results
        print("\n" + "-"*60)
        if vpn_found:
            print(f"  🔒 FOUND {len(vpn_found)} VPN SOFTWARE/CONNECTION(S):")
            print("-"*60)
            
            seen = set()
            for vpn in vpn_found:
                key = (vpn['name'].lower(), vpn['type'])
                if key not in seen:
                    seen.add(key)
                    type_icon = {'installation': '📦', 'process': '⚙️', 'connection': '🌐', 'adapter': '🔌'}.get(vpn['type'], '•')
                    print(f"  {type_icon} {vpn['name']}")
                    print(f"      Type: {vpn['type'].title()}")
                    print(f"      Path: {vpn['path']}")
                    print()
        else:
            print("  ✅ No VPN software detected on this system.")
        
        print("="*60 + "\n")
    
    def start_usb_monitoring(self):
        """Start USB monitoring"""
        self.usb_monitor.start_monitoring()
    
    def stop_usb_monitoring(self):
        """Stop USB monitoring"""
        self.usb_monitor.stop_monitoring()
    
    def interactive_menu(self):
        """Run interactive menu"""
        print("""
╔══════════════════════════════════════════════════════════════╗
║         🛡️  VIRUS & MALWARE DETECTION SYSTEM  🛡️            ║
║                                                              ║
║  Advanced threat detection with:                             ║
║  • Hash-based malware detection                              ║
║  • YARA rule scanning                                        ║
║  • Heuristic analysis                                        ║
║  • Real-time USB monitoring                                  ║
║  • Android APK & iOS IPA analysis                            ║
║  • Comprehensive reporting                                   ║
╚══════════════════════════════════════════════════════════════╝
        """)
        
        while True:
            print("\n" + "="*50)
            print("  MAIN MENU")
            print("="*50)
            print("  1. Scan a specific FILE")
            print("  2. Scan a FOLDER")
            print("  3. Start USB AUTO-MONITORING")
            print("  4. Stop USB monitoring")
            print("  5. Quick scan current directory")
            print("  6. Full system scan (C:\\)")
            print("  7. View last scan report")
            print("  8. Help & Information")
            print("  ─────────────────────────────────────────────")
            print("  9. 📱 Scan Android APK file")
            print("  10. 🍎 Scan iOS IPA file")
            print("  11. 🔒 Scan for VPN software")
            print("  ─────────────────────────────────────────────")
            print("  0. Exit")
            print("="*50)
            
            try:
                choice = input("\n  Enter choice [0-11]: ").strip()
                
                if choice == '1':
                    file_path = input("  Enter file path: ").strip().strip('"')
                    if os.path.isfile(file_path):
                        self.scan_file(file_path)
                    else:
                        print("  [!] File not found!")
                
                elif choice == '2':
                    folder_path = input("  Enter folder path: ").strip().strip('"')
                    if os.path.isdir(folder_path):
                        recursive = input("  Scan subfolders? (y/n): ").lower() == 'y'
                        self.scan_folder(folder_path, recursive)
                    else:
                        print("  [!] Folder not found!")
                
                elif choice == '3':
                    self.start_usb_monitoring()
                    print("  [*] USB monitoring active. Insert a USB device to auto-scan.")
                    print("  [*] Press Enter to continue using the menu...")
                    input()
                
                elif choice == '4':
                    self.stop_usb_monitoring()
                
                elif choice == '5':
                    self.scan_folder(os.getcwd(), recursive=False)
                
                elif choice == '6':
                    print("  [!] Full system scan can take a long time!")
                    confirm = input("  Continue? (y/n): ").lower()
                    if confirm == 'y':
                        self.scan_folder("C:\\", recursive=True)
                
                elif choice == '7':
                    reports_dir = self.report_generator.output_dir
                    if os.path.exists(reports_dir):
                        reports = sorted(os.listdir(reports_dir), reverse=True)
                        if reports:
                            latest = os.path.join(reports_dir, reports[0])
                            print(f"\n  Latest report: {latest}")
                            if latest.endswith('.html'):
                                os.startfile(latest)
                        else:
                            print("  [!] No reports found!")
                    else:
                        print("  [!] No reports found!")
                
                elif choice == '8':
                    self._show_help()
                
                elif choice == '9':
                    # Scan Android APK
                    if MOBILE_ANALYZER_AVAILABLE:
                        apk_path = input("  Enter APK file path: ").strip().strip('"')
                        if os.path.isfile(apk_path) and apk_path.lower().endswith('.apk'):
                            self._scan_mobile_app(apk_path)
                        else:
                            print("  [!] Invalid APK file path!")
                    else:
                        print("  [!] Mobile analyzer not available!")
                
                elif choice == '10':
                    # Scan iOS IPA
                    if MOBILE_ANALYZER_AVAILABLE:
                        ipa_path = input("  Enter IPA file path: ").strip().strip('"')
                        if os.path.isfile(ipa_path) and ipa_path.lower().endswith('.ipa'):
                            self._scan_mobile_app(ipa_path)
                        else:
                            print("  [!] Invalid IPA file path!")
                    else:
                        print("  [!] Mobile analyzer not available!")
                
                elif choice == '11':
                    # Scan for VPN software
                    self._scan_for_vpn()
                
                elif choice == '0':
                    self.stop_usb_monitoring()
                    print("\n  Goodbye! Stay safe! 🛡️\n")
                    break
                
                else:
                    print("  [!] Invalid choice!")
            
            except KeyboardInterrupt:
                print("\n  [!] Interrupted by user")
                continue
            except Exception as e:
                print(f"  [!] Error: {e}")
    
    def _show_help(self):
        """Show help information"""
        print("""
╔══════════════════════════════════════════════════════════════╗
║                    HELP & INFORMATION                        ║
╠══════════════════════════════════════════════════════════════╣
║                                                              ║
║  FILE SCANNING:                                              ║
║  - Select option 1 and enter the full path to any file       ║
║  - Supports all file types                                   ║
║  - Calculates hashes and checks against known malware        ║
║                                                              ║
║  FOLDER SCANNING:                                            ║
║  - Select option 2 and enter folder path                     ║
║  - Can scan recursively or just the folder                   ║
║  - Skips system directories automatically                    ║
║                                                              ║
║  USB MONITORING:                                             ║
║  - Automatically detects USB insertions                      ║
║  - Scans USB contents immediately                            ║
║  - Generates report for each USB scanned                     ║
║                                                              ║
║  📱 MOBILE APP SCANNING:                                     ║
║  - Option 9: Scan Android APK files                          ║
║  - Option 10: Scan iOS IPA files                             ║
║  - Analyzes permissions, privacy risks, malicious code       ║
║  - Detects banking trojans, spyware, ransomware              ║
║                                                              ║
║  RISK LEVELS:                                                ║
║  🔴 CRITICAL - Known malware or very high risk               ║
║  🟠 HIGH     - Likely malicious                              ║
║  🟡 MEDIUM   - Suspicious, review carefully                  ║
║  🟢 LOW      - Minor concerns                                ║
║  ⚪ CLEAN    - No issues detected                            ║
║                                                              ║
║  REPORTS:                                                    ║
║  - Generated in ./scan_reports/ folder                       ║
║  - Available in TXT, JSON, and HTML formats                  ║
║  - HTML reports can be opened in browser                     ║
║                                                              ║
║  DEPENDENCIES:                                               ║
║  - pip install yara-python (for YARA scanning)               ║
║  - pip install pywin32 (for USB monitoring)                  ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
        """)


def main():
    """Main entry point"""
    app = VirusScannerApp()
    
    # Check command line arguments
    if len(sys.argv) > 1:
        arg = sys.argv[1]
        
        if arg == '--usb' or arg == '-u':
            print("[*] Starting USB monitoring mode...")
            app.start_usb_monitoring()
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                app.stop_usb_monitoring()
        
        elif arg == '--help' or arg == '-h':
            print("""
Usage: python virus_scanner.py [OPTIONS] [PATH]

Options:
  --usb, -u          Start USB monitoring mode
  --scan, -s PATH    Scan a specific file or folder
  --help, -h         Show this help message

Examples:
  python virus_scanner.py                    # Interactive mode
  python virus_scanner.py --usb              # USB monitoring
  python virus_scanner.py --scan C:\\folder   # Scan folder
  python virus_scanner.py --scan file.exe    # Scan file
            """)
        
        elif arg == '--scan' or arg == '-s':
            if len(sys.argv) > 2:
                target = sys.argv[2]
                if os.path.isfile(target):
                    app.scan_file(target)
                elif os.path.isdir(target):
                    app.scan_folder(target)
                else:
                    print(f"[!] Path not found: {target}")
            else:
                print("[!] Please specify a file or folder to scan")
        
        elif os.path.exists(arg):
            # Direct path provided
            if os.path.isfile(arg):
                app.scan_file(arg)
            else:
                app.scan_folder(arg)
        
        else:
            print(f"[!] Unknown argument: {arg}")
            print("    Use --help for usage information")
    else:
        # Interactive mode
        app.interactive_menu()


if __name__ == "__main__":
    main()
