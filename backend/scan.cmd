@echo off
REM Пряк път за CLI скан. Предава всички аргументи към scan_cli.py.
REM Използване:  scan https://api.example.com [--fail-under 80] [--json] [--jwt <token>]
cd /d "%~dp0"
".venv\Scripts\python.exe" "scan_cli.py" %*
exit /b %ERRORLEVEL%
