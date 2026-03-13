param(
    [string]$Url = "http://127.0.0.1:5000"
)

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

python -m pip install -r requirements.txt
Start-Process $Url
python app.py
