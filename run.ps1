# Ejecutar la aplicación desde el entorno virtual local
Set-Location -Path $PSScriptRoot
if (Test-Path .\.venv\Scripts\Activate.ps1) {
    & .\.venv\Scripts\Activate.ps1
}
python -m pip install -r requirements.txt
python app.py
