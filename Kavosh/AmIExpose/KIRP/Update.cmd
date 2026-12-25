@echo off
setlocal
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
echo Checking the official bagdeli/PowerShell GitHub releases...
"%PS%" -NoLogo -NoProfile -File "%~dp0Update-Kavosh.ps1" -Action Check
if errorlevel 1 goto failed
choice /C YN /N /M "Install a newer version in a separate folder if available? [Y/N] "
if errorlevel 2 exit /b 0
if not errorlevel 1 exit /b 0
"%PS%" -NoLogo -NoProfile -File "%~dp0Update-Kavosh.ps1" -Action Install
if errorlevel 1 goto failed
pause
exit /b 0
:failed
echo Update failed. Review the error above. Your current copy is unchanged.
pause
exit /b 1
