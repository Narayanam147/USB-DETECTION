@echo off
title Virus & Malware Detection System
color 0A
cls

REM ============================================================
REM Check if Python is installed
REM ============================================================
python --version >nul 2>&1
if errorlevel 1 (
    goto :INSTALL_PYTHON
) else (
    goto :MAIN_MENU
)

:INSTALL_PYTHON
cls
echo.
echo  ========================================================
echo  =         PYTHON NOT DETECTED ON THIS SYSTEM          =
echo  ========================================================
echo.
echo  Python is required to run this software.
echo.
echo  Would you like to download and install Python automatically?
echo.
echo  1. Yes, install Python automatically
echo  2. No, I will install it manually
echo  0. Exit
echo.
set /p pychoice="  Enter choice [0-2]: "

if "%pychoice%"=="1" (
    goto :AUTO_INSTALL_PYTHON
) else if "%pychoice%"=="2" (
    echo.
    echo  Please install Python from: https://www.python.org/downloads/
    echo  Make sure to check "Add Python to PATH" during installation!
    echo.
    echo  After installing Python, run this launcher again.
    echo.
    pause
    exit
) else if "%pychoice%"=="0" (
    exit
) else (
    goto :INSTALL_PYTHON
)

:AUTO_INSTALL_PYTHON
cls
echo.
echo  ========================================================
echo  =           DOWNLOADING PYTHON INSTALLER              =
echo  ========================================================
echo.
echo  [1/4] Downloading Python 3.12 installer...
echo.

REM Create temp folder if not exists
if not exist "%TEMP%\python_install" mkdir "%TEMP%\python_install"

REM Download Python using PowerShell
powershell -Command "& {[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -Uri 'https://www.python.org/ftp/python/3.12.0/python-3.12.0-amd64.exe' -OutFile '%TEMP%\python_install\python_installer.exe'}"

if not exist "%TEMP%\python_install\python_installer.exe" (
    echo.
    echo  ERROR: Failed to download Python installer!
    echo  Please download manually from: https://www.python.org/downloads/
    echo.
    pause
    exit
)

echo  [2/4] Installing Python (this may take a few minutes)...
echo        Please wait and DO NOT close this window...
echo.

REM Install Python silently with PATH
"%TEMP%\python_install\python_installer.exe" /quiet InstallAllUsers=0 PrependPath=1 Include_test=0 Include_pip=1

REM Wait for installation to complete
timeout /t 30 /nobreak >nul

echo  [3/4] Refreshing environment variables...
echo.

REM Refresh PATH
set "PATH=%LOCALAPPDATA%\Programs\Python\Python312\;%LOCALAPPDATA%\Programs\Python\Python312\Scripts\;%PATH%"

REM Verify Python installation
python --version >nul 2>&1
if errorlevel 1 (
    echo.
    echo  WARNING: Python installed but PATH not updated yet.
    echo  Please RESTART your computer and run this launcher again.
    echo.
    pause
    exit
)

echo  [4/4] Python installed successfully!
echo.
echo  Cleaning up temporary files...
del "%TEMP%\python_install\python_installer.exe" >nul 2>&1
rmdir "%TEMP%\python_install" >nul 2>&1

echo.
echo  ========================================================
echo  =           PYTHON INSTALLATION COMPLETE!             =
echo  ========================================================
echo.
timeout /t 3 >nul
goto :INSTALL_DEPENDENCIES

:INSTALL_DEPENDENCIES
cls
echo.
echo  ========================================================
echo  =           INSTALLING REQUIRED PACKAGES              =
echo  ========================================================
echo.
echo  Installing: yara-python, pywin32...
echo.

python -m pip install --upgrade pip >nul 2>&1
pip install yara-python pywin32

echo.
echo  Running post-install setup for pywin32...
python -m pywin32_postinstall -install >nul 2>&1

echo.
echo  ========================================================
echo  =              ALL DEPENDENCIES INSTALLED!            =
echo  ========================================================
echo.
echo  Press any key to continue to main menu...
pause >nul
goto :MAIN_MENU

:MAIN_MENU
cls
echo.
echo  ========================================================
echo  =      VIRUS ^& MALWARE DETECTION SYSTEM               =
echo  =      with Android APK ^& iOS IPA Analysis            =
echo  ========================================================
echo.
echo  1. Launch GUI (Graphical Interface)
echo  2. Launch CLI (Command Line Interface)
echo  3. Start USB Monitoring Mode
echo  4. Scan Android APK File
echo  5. Scan iOS IPA File
echo  6. Decrypt Protected APK
echo  7. Install/Update Dependencies
echo  0. Exit
echo.
set /p choice="  Enter choice [0-7]: "

if "%choice%"=="1" (
    echo.
    echo  Starting GUI...
    python virus_scanner_gui.py
    if errorlevel 1 goto :MISSING_DEPS
) else if "%choice%"=="2" (
    echo.
    echo  Starting CLI...
    python virus_scanner.py
    if errorlevel 1 goto :MISSING_DEPS
) else if "%choice%"=="3" (
    echo.
    echo  Starting USB Monitoring...
    echo  Press Ctrl+C to stop
    python virus_scanner.py --usb
) else if "%choice%"=="4" (
    echo.
    set /p apkpath="  Enter APK file path: "
    python mobile_app_analyzer.py "%apkpath%"
    pause
) else if "%choice%"=="5" (
    echo.
    set /p ipapath="  Enter IPA file path: "
    python mobile_app_analyzer.py "%ipapath%"
    pause
) else if "%choice%"=="6" (
    echo.
    set /p apkpath="  Enter encrypted APK file path: "
    python apk_decryptor.py analyze "%apkpath%"
    pause
) else if "%choice%"=="7" (
    goto :INSTALL_DEPENDENCIES
) else if "%choice%"=="0" (
    exit
) else (
    echo.
    echo  Invalid choice!
    timeout /t 2 >nul
    goto :MAIN_MENU
)
goto :MAIN_MENU

:MISSING_DEPS
echo.
echo  ========================================================
echo  =           MISSING DEPENDENCIES DETECTED             =
echo  ========================================================
echo.
echo  Some required packages are not installed.
echo.
set /p installdeps="  Would you like to install them now? (Y/N): "
if /i "%installdeps%"=="Y" (
    goto :INSTALL_DEPENDENCIES
) else (
    goto :MAIN_MENU
)
