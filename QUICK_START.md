# 🚀 QUICK START GUIDE

## ✨ Your Virus & Malware Detection System is Ready!

### 📋 What You Have

✅ **virus_scanner.py** - Command-line scanner
✅ **virus_scanner_gui.py** - Graphical interface (RECOMMENDED)
✅ **launcher.bat** - Easy Windows launcher
✅ **Dependencies installed** (yara-python, pywin32)
✅ **Test files created** in `test_files/` folder

---

## 🎯 3 Ways to Use the Scanner

### Method 1: Easy Launcher (RECOMMENDED)
```
Double-click: launcher.bat
```
Choose from menu:
1. GUI (best for beginners)
2. CLI (command line)
3. USB Monitoring
4. Install Dependencies

### Method 2: Direct GUI Launch
```powershell
python virus_scanner_gui.py
```

### Method 3: Command Line
```powershell
# Interactive menu
python virus_scanner.py

# Scan a file
python virus_scanner.py --scan "C:\path\to\file.exe"

# Scan a folder
python virus_scanner.py --scan "C:\path\to\folder"

# USB monitoring mode
python virus_scanner.py --usb
```

---

## 🎮 GUI Features

### Main Actions:
- **📄 Scan File** - Select any file to scan
- **📁 Scan Folder** - Scan entire directories
- **💾 Scan USB Drive** - Choose drive to scan
- **🔄 Start USB Monitor** - Auto-scan USB when inserted
- **📤 Export Report** - Generate detailed reports

### What You'll See:
- ⚪ Clean - No threats
- 🟢 Low - Minor concerns
- 🟡 Medium - Suspicious
- 🟠 High - Likely malicious
- 🔴 Critical - Known malware

---

## 🧪 Test the Scanner

We've created test files for you in `test_files/`:

```powershell
# Scan test files
python virus_scanner.py --scan test_files
```

Or in GUI: Click "Scan Folder" → Select "test_files"

Expected results:
- ✅ eicar_test.txt → Should show findings (safe test file)
- ✅ suspicious_script.bat → Will detect suspicious patterns
- ✅ suspicious_keylogger.txt → Will detect keylogger APIs
- ✅ clean_file.txt → Should be clean

---

## 📊 Reports Location

All scan reports are saved in:
```
E:\USB DETECTION\scan_reports\
```

Report formats:
- `.txt` - Human-readable text
- `.json` - Machine-readable data
- `.html` - Interactive web dashboard (opens automatically)

---

## 🔥 Common Use Cases

### Scan a Downloaded File
```powershell
python virus_scanner.py --scan "C:\Users\YourName\Downloads\setup.exe"
```

### Scan Your USB Drive
1. Insert USB drive
2. Run: `python virus_scanner.py --usb`
3. Scanner auto-detects and scans

### Scan Your Downloads Folder
```powershell
python virus_scanner.py --scan "C:\Users\YourName\Downloads"
```

### Monitor All USB Insertions
```powershell
python virus_scanner.py --usb
# Leave running - will auto-scan any USB inserted
```

---

## ⚙️ USB Auto-Monitoring Setup

To auto-scan every USB device inserted:

1. **Method 1** - Via GUI:
   - Launch: `python virus_scanner_gui.py`
   - Click: "🔄 Start USB Monitor"
   - Status shows: "🟢 USB Monitor: Active"
   - Insert any USB → Automatic scan starts!

2. **Method 2** - Via CLI:
   ```powershell
   python virus_scanner.py --usb
   ```
   Leave running in background
   Insert USB → See automatic scan results

---

## 🎯 What Gets Detected?

✅ Known malware (via hash matching)
✅ Ransomware indicators
✅ Keyloggers
✅ Backdoors & RATs
✅ Process injection code
✅ Suspicious scripts (PowerShell, batch)
✅ Obfuscated code
✅ Credential theft tools
✅ Cryptominers
✅ Packed executables

---

## 📝 Tips

💡 **False Positives**: Security tools may flag safe files. Review the findings.

💡 **Scan Speed**: Large folders take time. Use non-recursive for faster scans.

💡 **USB Safety**: Always scan USB drives from unknown sources.

💡 **Regular Scans**: Scan your Downloads folder regularly.

💡 **Reports**: Keep scan reports for security audit trails.

---

## 🆘 Need Help?

Check the main README.md for:
- Detailed documentation
- Configuration options
- Adding custom YARA rules
- Extending malware signatures

---

## ✅ Verification

The scanner is working if you see:
- ✅ YARA indicator in GUI (green checkmark)
- ✅ Test files scan shows findings
- ✅ Reports generated in `scan_reports/`
- ✅ HTML report opens in browser

**Status**: Your scanner is fully operational! 🎉

---

**Stay Safe! 🛡️**
