#!/bin/bash
set -e
cd "$(dirname "$0")"
export PORT="${PORT:-5001}"

echo "=========================================="
echo " Starting Source Code Analyzer            "
echo "=========================================="

echo "[1/3] Setting up backend environment..."
cd backend
if [ ! -d ".venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv .venv
    echo "Installing backend dependencies (first time only)..."
    .venv/bin/python -m pip install -r requirements.txt
fi
cd ..

echo "[2/3] Building frontend..."
cd frontend
if [ ! -d "node_modules" ]; then
    echo "Installing frontend dependencies (first time only)..."
    npm install
fi
npm run build
cd ..

echo "[3/3] Starting backend server..."
cd backend
# Start the configured local inference service when the desktop app is closed.
if .venv/bin/python -c 'from src import config; from urllib.parse import urlparse; import sys; u=urlparse(config.CLOUD_API_URL); sys.exit(0 if u.hostname in ("127.0.0.1","localhost") and u.port==11434 else 1)'; then
    if ! curl --fail --silent --max-time 2 http://127.0.0.1:11434/api/tags >/dev/null; then
        if command -v ollama >/dev/null; then
            mkdir -p data
            ollama serve >data/ollama.log 2>&1 &
            for attempt in {1..10}; do
                if curl --fail --silent --max-time 2 http://127.0.0.1:11434/api/tags >/dev/null; then break; fi
                sleep 1
            done
        else
            echo "Ollama is unavailable. Install/start it for AI proposals; manual editing remains available."
        fi
    fi
fi
echo "The app will be accessible at http://localhost:$PORT"
.venv/bin/python app.py
