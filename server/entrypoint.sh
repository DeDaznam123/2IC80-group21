#!/usr/bin/env bash
set -euo pipefail

echo "[*] Starting Flask backend"
gunicorn --bind 127.0.0.1:5000 --workers 2 --access-logfile - app:app &

echo "[*] Starting Nginx"
exec nginx -g "daemon off;"
