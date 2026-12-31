@echo off
setlocal
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
set "KAVOSH_ENTRY=%~dp0TrustTools.ps1"
call "%~dp0Update.cmd" -CheckPolicy
if errorlevel 1 exit /b %errorlevel%
"%PS%" -NoProfile -NoLogo -File "%~dp0TrustTools.ps1" -Action Review
set "RC=%errorlevel%"
if not "%RC%"=="0" echo Review incomplete. Check the messages above.
echo Press any key to continue . . .
pause >nul
exit /b %RC%
