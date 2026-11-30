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
echo "The app will be accessible at http://localhost:$PORT"
.venv/bin/python app.py
