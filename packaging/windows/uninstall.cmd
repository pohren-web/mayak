@echo off
rem Right-click this file and choose "Run as administrator".
rem Add -RemoveData to also delete the database and logs.
net session >nul 2>&1
if errorlevel 1 (
  echo Uninstalling needs administrator rights.
  echo Right-click uninstall.cmd and choose "Run as administrator".
  pause
  exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1" %*
pause
