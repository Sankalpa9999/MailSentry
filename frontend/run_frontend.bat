@echo off
cd /d "%~dp0"
echo Starting MailSentry frontend at http://127.0.0.1:3000
echo Backend URL is configured in config.js (default http://127.0.0.1:8000)
echo Keep this window open while using the frontend.
python -m http.server 3000
pause
