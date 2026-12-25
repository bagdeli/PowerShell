@echo off
setlocal
title KIRP - Windows Server Evidence Collector
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
"%PS%" -NoProfile -File "%~dp0Collect.ps1"
set "RC=%errorlevel%"
if "%RC%"=="3" echo Scanner review needed. Inspect 09_Scan and Coverage.csv.
if "%RC%"=="2" echo Collection has gaps. Inspect Coverage.csv and collection.log.
if not "%RC%"=="0" if not "%RC%"=="2" if not "%RC%"=="3" echo Collection stopped. Review errors and policy. Exit code: %RC%
pause
exit /b %RC%
