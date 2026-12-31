@echo off
setlocal
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
set "KAVOSH_ENTRY=%~dp0Invoke-Kavosh.ps1"
call "%~dp0Update.cmd" -CheckPolicy
if errorlevel 1 exit /b 1
"%PS%" -NoProfile -NoLogo -File "%~dp0Invoke-Kavosh.ps1" -Action Watch
pause
exit /b
