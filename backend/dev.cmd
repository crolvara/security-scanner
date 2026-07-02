@echo off
REM Стартира backend dev сървъра (uvicorn с auto-reload) на http://127.0.0.1:8000
REM Използване:  dev            (двоен клик или от cmd/PowerShell) — без execution policy
cd /d "%~dp0"
".venv\Scripts\python.exe" -m uvicorn app.main:app --reload
