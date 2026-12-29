@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  python -m venv .venv || goto erreur
)
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt || goto erreur
".venv\Scripts\python.exe" -B app.py --demo --open
if not errorlevel 1 exit /b 0
:erreur
echo Echec du demarrage. Consultez le guide d'installation.
pause
exit /b 1
