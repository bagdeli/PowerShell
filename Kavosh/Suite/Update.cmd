@echo off
setlocal
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
if /I "%~1"=="-FromSuite" goto menu
"%PS%" -NoProfile -NoLogo -File "%~dp0Invoke-Kavosh.ps1" -Action Update
exit /b %errorlevel%
:menu
echo 1. Check and update Kavosh in a separate folder
echo 2. Set up or refresh ClamAV and save verification automatically (trusted PC)
echo 3. Get Microsoft Process Explorer x64 and its license
echo 4. Update Microsoft Defender signatures
echo 5. Show prerequisites
echo 6. Open Microsoft Process Explorer for image signature review
echo 7. Download Microsoft Safety Scanner, Defender intelligence and Autorunsc x64
echo 8. Open Microsoft Safety Scanner after collection (can remove threats)
echo 9. Check ESXi and vCenter prerequisites
echo C. Download and verify Microsoft trusted and disallowed lists for offline use
echo R. Install optional RSAT through Windows servicing
echo Z. Export a private offline ZIP with the current CA snapshot
echo Q. Exit
"%SystemRoot%\System32\choice.exe" /C 123456789CRZQ /N /M "Choose [1-9/C/R/Z/Q] "
if errorlevel 14 goto failed
if errorlevel 13 exit /b 0
if errorlevel 12 goto exportkit
if errorlevel 11 (set "TASK=RSAT" & goto confirm)
if errorlevel 10 goto trust
if errorlevel 9 goto vmcheck
if errorlevel 8 (set "STEP=SafetyScanner" & goto tools)
if errorlevel 7 (set "STEP=Prepare" & goto tools)
if errorlevel 6 (set "TASK=OpenProcessExplorer" & goto perform)
if errorlevel 5 (set "TASK=ShowPrerequisites") else if errorlevel 4 (set "TASK=Defender") else if errorlevel 3 (set "TASK=ProcessExplorer") else if errorlevel 2 (set "TASK=ClamAV") else if errorlevel 1 (goto release) else (exit /b 0)
:confirm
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
:exportkit
"%PS%" -NoLogo -NoProfile -File "%~dp0Export-TrustKit.ps1"
if errorlevel 1 goto failed
echo Press any key to continue . . .
pause >nul
exit /b 0
:trust
"%PS%" -NoLogo -NoProfile -File "%~dp0TrustTools.ps1" -Action Prepare
if errorlevel 1 goto failed
echo Press any key to continue . . .
pause >nul
exit /b 0
:vmcheck
call "%~dp0Start VMware Review.cmd" -CheckPrerequisites
exit /b %errorlevel%
:tools
"%PS%" -NoLogo -NoProfile -File "%~dp0ScannerTools.ps1" -Action %STEP%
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
