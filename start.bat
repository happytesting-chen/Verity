@echo off
title IoT PenTest Tool - AI Security Auditor
color 0A

echo.
echo  ============================================
echo    IoT PenTest Tool - AI Security Auditor
echo    Powered by Python + Ollama (RTX 4060)
echo  ============================================
echo.

REM Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python not found. Install from https://python.org
    pause
    exit /b 1
)

REM Install dependencies
echo [*] Installing Python dependencies...
pip install -r requirements.txt --quiet

REM Check nmap
nmap --version >nul 2>&1
if errorlevel 1 (
    echo [WARN] nmap not found. Install from https://nmap.org for full scanning.
    echo        Basic socket scanning will be used as fallback.
    echo.
)

REM Check Ollama
ollama --version >nul 2>&1
if errorlevel 1 (
    echo [WARN] Ollama not found. Install from https://ollama.ai for AI analysis.
    echo        Rule-based analysis will be used as fallback.
    echo.
) else (
    echo [*] Checking Ollama models...
    ollama list | findstr "llama3\|mistral\|phi3" >nul 2>&1
    if errorlevel 1 (
        echo [*] Pulling llama3 model for AI analysis (uses your RTX 4060)...
        ollama pull llama3
    ) else (
        echo [OK] AI model ready
    )
    REM Start Ollama in background if not running
    tasklist | findstr "ollama" >nul 2>&1
    if errorlevel 1 (
        echo [*] Starting Ollama service...
        start /min ollama serve
        timeout /t 3 /nobreak >nul
    )
)

echo.
echo [*] Starting IoT PenTest backend...
echo [*] Open browser at: http://localhost:5000
echo.

REM Open browser after short delay
start /min cmd /c "timeout /t 2 /nobreak >nul && start http://localhost:5000"

REM Start Flask server
cd backend
python app.py

pause
