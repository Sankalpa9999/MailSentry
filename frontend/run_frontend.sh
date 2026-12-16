#!/usr/bin/env bash
cd "$(dirname "$0")"
echo "Starting MailSentry frontend at http://127.0.0.1:3000"
echo "Backend URL is configured in config.js (default http://127.0.0.1:8000)"
python3 -m http.server 3000
