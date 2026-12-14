@echo off
setlocal
cd /d "%~dp0"
set "PYTHONPATH=%~dp0src"
set "PYTHONDONTWRITEBYTECODE=1"
set "EXSOFTWARE_TOKEN="
set "PY=python"
if exist "%~dp0.venv\Scripts\python.exe" set "PY=%~dp0.venv\Scripts\python.exe"
"%PY%" -P -c "from importlib.metadata import version; import fastapi, uvicorn, psutil, multipart; assert version('capstone') == '5.0.9'; version('pefile'); version('pyelftools')" >nul 2>&1
if errorlevel 1 (
  echo Install the workstation dependencies using docs\FUNCTION_LAB.md and retry.
  pause
  exit /b 1
)
echo Select Function Lab in the sidebar. Keep this console open while reviewing files.
"%PY%" -P -m exsoftware serve --port 0
if errorlevel 1 pause
endlocal
