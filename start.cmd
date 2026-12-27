@echo off
setlocal
cd /d "%~dp0"
title Simultaneous Project Tracker
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js was not found on PATH. Install Node.js 22.5 or newer and run this file again.
  pause
  exit /b 1
)
start "" /b cmd /c "timeout /t 1 /nobreak >nul & start http://localhost:4173"
node server.mjs
if errorlevel 1 pause
endlocal
