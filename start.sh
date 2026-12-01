#!/bin/bash
set -e
cd "$(dirname "$0")"
export PORT="${PORT:-5001}"

if [ ! -d backend/.venv ]; then
    python3 -m venv backend/.venv
    backend/.venv/bin/python -m pip install -r backend/requirements.txt
fi
if [ ! -d frontend/node_modules ]; then
    npm ci --prefix frontend
fi
if [[ " $* " != *" --dev "* ]]; then
    npm run build --prefix frontend
fi
backend/.venv/bin/python backend/scripts/start_local.py "$@"
