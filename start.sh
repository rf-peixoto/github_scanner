#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$APP_DIR"

if [[ ! -d .venv ]]; then
  python3 -m venv .venv
fi

source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

if [[ -z "${GITHUB_TOKEN:-}" ]]; then
  echo "[!] GITHUB_TOKEN is not set in the environment."
  echo "    export GITHUB_TOKEN='ghp_xxx'"
  exit 1
fi

python3 app.py
