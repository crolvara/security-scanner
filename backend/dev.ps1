# Стартира backend dev сървъра (uvicorn с auto-reload) на http://127.0.0.1:8000
# Използване:  .\dev.ps1        (от папка backend или с пълен път — работи отвсякъде)
Set-Location $PSScriptRoot
& ".\.venv\Scripts\python.exe" -m uvicorn app.main:app --reload
