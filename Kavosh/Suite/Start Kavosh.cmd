@echo off
setlocal
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
set "KAVOSH_ENTRY=%~dp0Invoke-Kavosh.ps1"
call "%~dp0Update.cmd" -CheckPolicy
if errorlevel 1 exit /b %errorlevel%
"%PS%" -NoProfile -NoLogo -File "%~dp0Invoke-Kavosh.ps1"
set "RC=%errorlevel%"
if "%RC%"=="0" exit /b 0
if "%RC%"=="1" echo Operation failed. Review the messages above.
if "%RC%"=="2" echo Coverage is incomplete. See the saved reports.
if "%RC%"=="3" echo Review the findings and coverage before drawing conclusions.
echo Press any key to continue . . .
pause >nul
exit /b %RC%
