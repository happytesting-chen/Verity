#!/usr/bin/env bash
set -euo pipefail

echo ""
echo " ============================================"
echo "   IoT PenTest Tool - AI Security Auditor"
echo "   Powered by Python + Ollama (RTX 4060)"
echo " ============================================"
echo ""

# Check Python
if ! python3 --version &>/dev/null; then
    echo "[ERROR] Python not found. Install with: sudo apt install python3"
    exit 1
fi

# Install dependencies
echo "[*] Installing Python dependencies..."
pip3 install -r requirements.txt --quiet

# Check nmap
if ! nmap --version &>/dev/null; then
    echo "[WARN] nmap not found. Install with: sudo apt install nmap"
    echo "       Basic socket scanning will be used as fallback."
    echo ""
fi

# Check Ollama
if ! ollama --version &>/dev/null; then
    echo "[WARN] Ollama not found. Install from https://ollama.ai for AI analysis."
    echo "       Rule-based analysis will be used as fallback."
    echo ""
else
    echo "[*] Checking Ollama models..."
    if ! ollama list | grep -qE "llama3|mistral|phi3"; then
        echo "[*] Pulling llama3 model for AI analysis (uses your RTX 4060)..."
        ollama pull llama3
    else
        echo "[OK] AI model ready"
    fi

    # Start Ollama in background if not running
    if ! pgrep -x ollama &>/dev/null; then
        echo "[*] Starting Ollama service..."
        ollama serve &>/dev/null &
        sleep 3
    fi
fi

echo ""
echo "[*] Starting IoT PenTest backend..."
echo "[*] Open browser at: http://localhost:5000"
echo ""

# Open browser after short delay
(sleep 2 && xdg-open http://localhost:5000 &>/dev/null) &

# Start Flask server
cd backend
python3 app.py