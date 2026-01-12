# 🛡️ USB Virus & Malware Detection System

A comprehensive Windows security scanner that detects viruses, malware, and other threats on your system. Features real-time USB monitoring, file/folder scanning, **Android APK & iOS IPA analysis**, and detailed threat reports.

![Python Version](https://img.shields.io/badge/Python-3.8+-blue.svg)
![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)

## ✨ Features

### 🔍 Multi-Layer Threat Detection
- **Hash-Based Detection**: Compares file hashes (MD5, SHA1, SHA256) against known malware databases
- **YARA Rule Scanning**: Advanced pattern matching for threat identification
- **Heuristic Analysis**: Behavioral pattern detection for zero-day threats
- **PE File Analysis**: Examines executable file structures for anomalies

### 📱 Mobile App Security Analysis
- **Android APK Scanning**: Analyzes permissions, decompiles code, detects malware patterns
- **iOS IPA Scanning**: Examines privacy permissions, binary analysis, jailbreak detection
- **Permission Risk Assessment**: Identifies dangerous permission combinations
- **Malware Pattern Detection**: Banking trojans, spyware, ransomware, keyloggers

### 💾 USB Monitoring
- **Auto-Detection**: Automatically detects when USB devices are inserted
- **Instant Scanning**: Immediately scans USB contents upon insertion
- **Background Monitoring**: Runs quietly in the background

### 📊 Comprehensive Reporting
- **Multiple Formats**: Reports in TXT, JSON, and HTML
- **Risk Scoring**: 0-100 risk score for each file
- **Threat Classification**: Critical, High, Medium, Low, Clean
- **Detailed Findings**: Complete breakdown of detected threats

### 🖥️ User Interfaces
- **GUI Application**: Modern dark-themed graphical interface
- **Command Line**: Full CLI support for automation and scripting

## 📦 Installation

### Prerequisites
- Python 3.8 or higher
- Windows OS (7/8/10/11)

### Quick Install

```powershell
# Clone or download the project
cd "E:\USB DETECTION"

# Install dependencies (optional but recommended)
pip install -r requirements.txt

# For YARA support (if pip fails, try manual installation)
pip install yara-python

# For USB monitoring
pip install pywin32
python -m pywin32_postinstall -install
```

### Dependencies

| Package | Purpose | Required |
|---------|---------|----------|
| `yara-python` | YARA rule scanning | Optional |
| `pywin32` | USB monitoring | Optional |

> **Note**: The scanner works without these dependencies but with reduced functionality.

## 🚀 Usage

### GUI Mode (Recommended)

```powershell
python virus_scanner_gui.py
```

The graphical interface provides:
- 📄 Scan File - Select a specific file to scan
- 📁 Scan Folder - Scan an entire directory
- 💾 Scan USB Drive - Manually scan removable drives
- 🔄 USB Monitor - Toggle automatic USB scanning
- 📤 Export Report - Generate detailed reports

### Command Line Mode

```powershell
# Interactive menu
python virus_scanner.py

# Scan a specific file
python virus_scanner.py --scan "C:\path\to\file.exe"

# Scan a folder
python virus_scanner.py --scan "C:\path\to\folder"

# Start USB monitoring mode
python virus_scanner.py --usb

# Show help
python virus_scanner.py --help
```

### Mobile App Scanning

```powershell
# Scan Android APK
python mobile_app_analyzer.py "suspicious_app.apk"

# Scan iOS IPA
python mobile_app_analyzer.py "game.ipa"
```

Or use the GUI:
- Click "📱 Scan Android APK" for APK files
- Click "🍎 Scan iOS IPA" for IPA files

### Examples

```powershell
# Scan a suspicious download
python virus_scanner.py --scan "C:\Users\Downloads\setup.exe"

# Scan entire USB drive
python virus_scanner.py --scan "E:\"

# Run continuous USB monitoring
python virus_scanner.py --usb

# Scan an APK from the command line
python mobile_app_analyzer.py "Downloads\app.apk"
```

## 📋 Risk Levels

| Level | Score | Description |
|-------|-------|-------------|
| 🔴 **Critical** | 80-100 | Known malware or extremely suspicious |
| 🟠 **High** | 60-79 | Likely malicious, quarantine recommended |
| 🟡 **Medium** | 40-59 | Suspicious behavior detected |
| 🟢 **Low** | 20-39 | Minor concerns, review advised |
| ⚪ **Clean** | 0-19 | No significant threats detected |

## 🔎 Detection Capabilities

### File Types Analyzed
- Executables (`.exe`, `.dll`, `.scr`)
- Scripts (`.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`)
- Documents with macros
- Archives (content analysis)
- Any file type for hash matching

### Threat Categories Detected
- Known malware (via hash matching)
- Ransomware indicators
- Keyloggers
- Backdoors and RATs
- Obfuscated/packed code
- Process injection techniques
- Credential theft tools
- Suspicious scripts

## 📁 Output Files

Reports are saved to `./scan_reports/` directory:

```
scan_reports/
├── scan_report_20260101_120000.txt   # Human-readable text report
├── scan_report_20260101_120000.json  # Machine-readable JSON data
└── scan_report_20260101_120000.html  # Interactive HTML dashboard
```

## 🛠️ Configuration

### Adding Custom YARA Rules

Edit the `_compile_yara_rules` method in `virus_scanner.py` to add custom YARA rules:

```python
yara_rules_source = '''
rule My_Custom_Rule {
    meta:
        description = "Custom threat detection"
        severity = "high"
    strings:
        $pattern = "malicious_string"
    condition:
        $pattern
}
'''
```

### Adding Custom Hash Signatures

Add known malware hashes to `MalwareSignatures.KNOWN_MALWARE_HASHES`:

```python
KNOWN_MALWARE_HASHES = {
    "hash_value": "Malware Name",
    # Add more hashes here
}
```

## ⚠️ Disclaimer

This tool is designed for educational and security research purposes. It provides an additional layer of security but should **not** replace professional antivirus software.

**Limitations:**
- Hash database is limited (extend with your own signatures)
- No real-time file system monitoring (only USB insertion)
- May produce false positives
- Not a replacement for enterprise security solutions

## 🤝 Contributing

Contributions are welcome! Areas for improvement:
- Expand malware hash database
- Add more YARA rules
- Improve heuristic detection
- Add network traffic analysis
- Integrate with VirusTotal API

## 📄 License

MIT License - Feel free to use and modify for your security needs.

## 🔗 Related Resources

- [YARA Documentation](https://yara.readthedocs.io/)
- [VirusTotal](https://www.virustotal.com/)
- [Malware Bazaar](https://bazaar.abuse.ch/)
- [MITRE ATT&CK](https://attack.mitre.org/)

---

**Stay Safe! 🛡️**
