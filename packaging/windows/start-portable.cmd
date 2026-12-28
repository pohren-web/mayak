@echo off
rem Try Mayak without installing anything: demo mode, data kept in .\data
rem next to this file. Close the window (or press Ctrl+C) to stop it.
rem Needs no administrator rights. Open http://localhost:3000  (admin / admin)
setlocal
if "%PORT%"=="" set "PORT=3000"
"%~dp0mayak.exe" serve --provider mock --seed-demo --data-dir "%~dp0data"
if errorlevel 1 pause
endlocal
