@echo off
rem Right-click this file and choose "Run as administrator".
rem Extra arguments are passed through, e.g.:  install.cmd -Mode live -Port 8080
net session >nul 2>&1
if errorlevel 1 (
  echo This installer needs administrator rights.
  echo Right-click install.cmd and choose "Run as administrator".
  pause
  exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
pause
