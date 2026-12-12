@echo off
call "%~dp0CheckRuntime.cmd"
if errorlevel 1 (
    pause
    exit /b 1
)
"%~dp0runtime\python.exe" -I -B "%~dp0DesktopShortcut.py" %*
if errorlevel 1 (
    pause
    exit /b 1
)
