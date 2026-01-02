@echo off
title USB Detection Software - First Time Setup
color 0B
cls

echo.
echo  ========================================================
echo  =     USB DETECTION SOFTWARE - FIRST TIME SETUP       =
echo  =                                                      =
echo  =   This will install all required components:         =
echo  =   - Python (if not installed)                        =
echo  =   - Required Python packages                         =
echo  ========================================================
echo.
echo  Press any key to begin installation...
pause >nul

REM ============================================================
REM Step 1: Check if Python is installed
REM ============================================================
cls
echo.
echo  [STEP 1/3] Checking for Python installation...
echo.

python --version >nul 2>&1
if errorlevel 1 (
    echo  [!] Python is NOT installed on this system.
    echo.
    goto :INSTALL_PYTHON
) else (
    for /f "tokens=2" %%i in ('python --version 2^>^&1') do set PYVER=%%i
    echo  [OK] Python %PYVER% is already installed!
    echo.
    goto :INSTALL_PACKAGES
)

:INSTALL_PYTHON
echo  ========================================================
echo  =              INSTALLING PYTHON                       =
echo  ========================================================
echo.
echo  Downloading Python 3.12 (64-bit)...
echo  This may take a few minutes depending on your internet speed.
echo.

REM Create temp folder
if not exist "%TEMP%\usb_detection_setup" mkdir "%TEMP%\usb_detection_setup"

REM Download Python using PowerShell with progress
powershell -Command "& { $ProgressPreference = 'Continue'; [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Write-Host 'Downloading from python.org...'; Invoke-WebRequest -Uri 'https://www.python.org/ftp/python/3.12.0/python-3.12.0-amd64.exe' -OutFile '%TEMP%\usb_detection_setup\python_installer.exe' -UseBasicParsing }"

if not exist "%TEMP%\usb_detection_setup\python_installer.exe" (
    echo.
    echo  [ERROR] Failed to download Python!
    echo.
    echo  Please check your internet connection and try again.
    echo  Or download Python manually from: https://www.python.org/downloads/
    echo.
    echo  IMPORTANT: When installing manually, check "Add Python to PATH"!
    echo.
    pause
    exit /b 1
)

echo.
echo  Download complete! Installing Python...
echo.
echo  *** IMPORTANT: Please wait, do not close this window ***
echo.

REM Install Python with these options:
REM   - PrependPath=1 : Add to PATH
REM   - Include_pip=1 : Include pip
REM   - InstallAllUsers=0 : Install for current user only (no admin needed)
start /wait "" "%TEMP%\usb_detection_setup\python_installer.exe" /passive PrependPath=1 Include_pip=1 Include_test=0 InstallAllUsers=0

REM Wait a moment for installation to finalize
timeout /t 5 /nobreak >nul

REM Update PATH for current session
set "PATH=%LOCALAPPDATA%\Programs\Python\Python312\;%LOCALAPPDATA%\Programs\Python\Python312\Scripts\;%PATH%"

REM Verify installation
python --version >nul 2>&1
if errorlevel 1 (
    echo.
    echo  [WARNING] Python was installed but PATH is not updated yet.
    echo.
    echo  Please CLOSE this window and run INSTALL.bat again.
    echo  If the issue persists, restart your computer.
    echo.
    pause
    exit /b 1
)

echo.
echo  [OK] Python installed successfully!
echo.

REM Cleanup installer
del "%TEMP%\usb_detection_setup\python_installer.exe" >nul 2>&1
rmdir "%TEMP%\usb_detection_setup" >nul 2>&1

:INSTALL_PACKAGES
cls
echo.
echo  [STEP 2/3] Installing required Python packages...
echo.
echo  ========================================================
echo  =            INSTALLING DEPENDENCIES                   =
echo  ========================================================
echo.

echo  Upgrading pip...
python -m pip install --upgrade pip

echo.
echo  Installing yara-python (malware detection engine)...
pip install yara-python

echo.
echo  Installing pywin32 (Windows integration)...
pip install pywin32

echo.
echo  Running pywin32 post-install setup...
python -m pywin32_postinstall -install >nul 2>&1

echo.
echo  [OK] All packages installed!
echo.

:VERIFY
cls
echo.
echo  [STEP 3/3] Verifying installation...
echo.
echo  ========================================================
echo  =              VERIFYING INSTALLATION                  =
echo  ========================================================
echo.

python -c "import yara; print('  [OK] yara-python: v' + yara.YARA_VERSION)" 2>nul || echo   [FAIL] yara-python not installed
python -c "import win32api; print('  [OK] pywin32: installed')" 2>nul || echo   [FAIL] pywin32 not installed
python -c "import tkinter; print('  [OK] tkinter: installed')" 2>nul || echo   [FAIL] tkinter not installed

echo.
echo  ========================================================
echo  =           INSTALLATION COMPLETE!                     =
echo  ========================================================
echo.
echo  You can now run the software using:
echo.
echo    - Double-click: launcher.bat  (recommended)
echo    - Or run: python virus_scanner_gui.py
echo.
echo  ========================================================
echo.
set /p launch="  Would you like to launch the software now? (Y/N): "
if /i "%launch%"=="Y" (
    start "" launcher.bat
)
exit /b 0
