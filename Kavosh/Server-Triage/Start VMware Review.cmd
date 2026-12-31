@echo off
setlocal
set "PS=%ProgramFiles%\PowerShell\7\pwsh.exe"
if defined ProgramW6432 set "PS=%ProgramW6432%\PowerShell\7\pwsh.exe"
if not exist "%PS%" set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" if not exist "%ProgramW6432%\PowerShell\7\pwsh.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
"%PS%" -NoProfile -File "%~dp0Review-VMware.ps1" %*
set "RC=%errorlevel%"
if "%RC%"=="2" echo Coverage is incomplete. Check the report before drawing conclusions.
if not "%RC%"=="0" if not "%RC%"=="2" echo Review could not finish. Check the error above.
echo Press any key to continue . . .
pause >nul
exit /b %RC%
