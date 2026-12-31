@echo off
setlocal
title Kavosh Server Triage - KIRP
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
set "KAVOSH_ENTRY=%~dp0Collect.ps1"
call "%~dp0Update.cmd" -CheckPolicy
if errorlevel 1 exit /b %errorlevel%
"%PS%" -NoProfile -File "%~dp0Collect.ps1" -Interactive
set "RC=%errorlevel%"
if "%RC%"=="3" echo Scanner review needed. Inspect 09_Scan and Coverage.csv.
if "%RC%"=="2" echo Collection has gaps. Inspect Coverage.csv and collection.log.
if not "%RC%"=="0" if not "%RC%"=="2" if not "%RC%"=="3" if not "%RC%"=="4" echo Collection stopped. Review errors and policy. Exit code: %RC%
echo Press any key to continue . . .
pause >nul
exit /b %RC%
