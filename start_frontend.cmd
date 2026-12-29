@echo off
REM ContractGuard - frontend (Next.js). Run on Windows (PowerShell/CMD).
cd /d "%~dp0frontend"
if not exist node_modules (
  echo Installing frontend deps...
  call npm install --no-audit --no-fund
)
call npm run dev -- -p 3000
