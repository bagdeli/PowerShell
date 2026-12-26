@echo off
setlocal
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
echo 1. Check and update Kavosh in a separate folder
echo 2. Set up or refresh ClamAV and save verification automatically (trusted PC)
echo 3. Get Microsoft Process Explorer x64 and its license
echo 4. Install optional RSAT through Windows servicing
echo 5. Show prerequisites
echo 6. Open Microsoft Process Explorer for image signature review
echo Q. Exit
"%SystemRoot%\System32\choice.exe" /C 123456Q /N /M "Choose [1-6/Q] "
if errorlevel 8 goto failed
if errorlevel 7 exit /b 0
if errorlevel 6 (set "TASK=OpenProcessExplorer" & goto perform)
if errorlevel 5 (set "TASK=ShowPrerequisites") else if errorlevel 4 (set "TASK=RSAT") else if errorlevel 3 (set "TASK=ProcessExplorer") else if errorlevel 2 (set "TASK=ClamAV") else if errorlevel 1 (goto release) else (exit /b 0)
if /I "%TASK%"=="ShowPrerequisites" goto perform
"%SystemRoot%\System32\choice.exe" /C YN /N /M "Proceed with %TASK% on this machine? [Y/N] "
if errorlevel 3 goto failed
if errorlevel 2 exit /b 0
if not errorlevel 1 exit /b 0
:perform
"%PS%" -NoLogo -NoProfile -File "%~dp0Update-Kavosh.ps1" -Action %TASK%
if errorlevel 1 goto failed
echo Press any key to continue . . .
pause >nul
exit /b 0
:release
echo Checking the official bagdeli/PowerShell GitHub releases...
"%PS%" -NoLogo -NoProfile -File "%~dp0Update-Kavosh.ps1" -Action Check
if errorlevel 1 goto failed
"%SystemRoot%\System32\choice.exe" /C YN /N /M "Install a newer version in a separate folder if available? [Y/N] "
if errorlevel 3 goto failed
if errorlevel 2 exit /b 0
if not errorlevel 1 exit /b 0
"%PS%" -NoLogo -NoProfile -File "%~dp0Update-Kavosh.ps1" -Action Install
if errorlevel 1 goto failed
echo Press any key to continue . . .
pause >nul
exit /b 0
:failed
echo Update failed. Review the error above. Your current copy is unchanged.
echo Press any key to continue . . .
pause >nul
exit /b 1
