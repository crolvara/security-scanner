# Пряк път за CLI скан. Предава всички аргументи към scan_cli.py.
# Използване:
#   .\scan.ps1 https://api.example.com
#   .\scan.ps1 https://api.example.com --fail-under 80
#   .\scan.ps1 https://api.example.com --json
#   .\scan.ps1 https://api.example.com --jwt "eyJhbGci..."
Set-Location $PSScriptRoot
& ".\.venv\Scripts\python.exe" "scan_cli.py" @args
exit $LASTEXITCODE
