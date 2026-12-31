@echo off
setlocal DisableDelayedExpansion
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
if /I "%~1"=="-CheckPolicy" goto policy
set "KAVOSH_ENTRY=%~dp0Invoke-Kavosh.ps1"
if /I "%~1"=="-FromSuite" set "KAVOSH_ENTRY=%~dp0Update-Kavosh.ps1"
call :policy
if errorlevel 1 exit /b %errorlevel%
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
echo For authorization errors, check Get-ExecutionPolicy -List in Windows PowerShell.
echo For connection errors, check the proxy and access to api.github.com and github.com.
echo For a signature or checksum mismatch, stop and verify the source with IT.
echo Press any key to continue . . .
pause >nul
exit /b 1

:policy
rem Built-in policy inspection only. No script is loaded or policy changed here.
"%PS%" -NoLogo -NoProfile -NonInteractive -Command ^
 "$ErrorActionPreference='Stop'; $env:PSModulePath=$PSHOME+'\Modules'; $p=Get-ExecutionPolicy; $file=$env:KAVOSH_ENTRY; $code=0;" ^
 "if($p -eq 'Restricted'){$code=10} elseif($p -in 'AllSigned','RemoteSigned' -and (Test-Path -LiteralPath $file -PathType Leaf)){" ^
 "$blocked=($p -eq 'AllSigned'); if(!$blocked){$blocked=[bool]((Get-Content -LiteralPath $file -Stream Zone.Identifier -ErrorAction SilentlyContinue) -match '^\s*ZoneId\s*=\s*[34]\s*$')};" ^
 "if($blocked -and !(Select-String -LiteralPath $file -SimpleMatch '# SIG # Begin signature block' -Quiet)){if($p -eq 'AllSigned'){$code=11}else{$code=12}}};" ^
 "if(!$code){exit 0}; $scope='Default'; foreach($s in 'MachinePolicy','UserPolicy','Process','CurrentUser','LocalMachine'){if((Get-ExecutionPolicy -Scope $s) -ne 'Undefined'){$scope=$s;break}};" ^
 "Write-Host ('[Kavosh] Windows PowerShell policy: '+$p+' / scope: '+$scope); if($scope -in 'MachinePolicy','UserPolicy'){Write-Host 'Group Policy controls this setting. Ask IT to review Turn on Script Execution. Local changes cannot override it.'}elseif($code -eq 10 -and $scope -ne 'Process'){Write-Host 'On an unmanaged PC, ask the owner to review CurrentUser policy for approved local scripts. RemoteSigned still checks downloaded files.'};" ^
 "try{$dir=[IO.Directory]::CreateDirectory((Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Kavosh\Diagnostics')); if(($dir.Attributes -band 1024) -or ($dir.Parent.Attributes -band 1024)){throw 'Link'};" ^
 "$t=[datetime]::UtcNow; $path=Join-Path $dir.FullName ('Kavosh-'+$t.ToString('yyyyMMddTHHmmssfffZ')+'-'+[guid]::NewGuid().ToString('N')+'.log'); $stamp=$t.ToString('o')+' | pid='+$PID;" ^
 "$w=[IO.StreamWriter]::new([IO.File]::Open($path,'CreateNew','Write','None')); try{$w.WriteLine($stamp+' | ERROR | ExecutionPolicy | policy='+$p+' scope='+$scope); $w.WriteLine($stamp+' | END | Run | ms=0 | exit='+$code)}finally{$w.Dispose()}; Write-Host ('Support log: '+$path)}catch{Write-Host 'Could not save the policy log. Keep the error code shown below.'}; exit $code"
set "POLICY_RC=%errorlevel%"
if "%POLICY_RC%"=="0" exit /b 0
if "%POLICY_RC%"=="10" goto restricted
if "%POLICY_RC%"=="11" goto signed
if "%POLICY_RC%"=="12" goto internet
echo [Kavosh] Unable to check Windows PowerShell policy. Check PowerShell availability and application control with IT.
goto policyHelp
:restricted
echo [Kavosh 10] Script execution is disabled. The script did not start.
echo Ask IT to approve this package and a policy that permits reviewed scripts on this computer.
echo If the scope is Process, close the restricted session and retry from an approved Windows session.
goto policyHelp
:signed
echo [Kavosh 11] This policy requires signed scripts. This file is unsigned.
echo Request an approved copy signed by a trusted publisher from IT. Unblocking the ZIP will not satisfy AllSigned.
goto policyHelp
:internet
echo [Kavosh 12] Windows marked this unsigned script as downloaded from the Internet.
echo Verify the ZIP source and SHA-256 first. If your organization approves it, open ZIP Properties,
echo select Unblock if available, then Apply. Extract again into a new local folder and retry.
:policyHelp
echo Check in Windows PowerShell: Get-ExecutionPolicy -List
echo Manual download: https://github.com/bagdeli/PowerShell/releases/latest
echo Downloading the ZIP does not change policy. No security setting was changed.
echo Press any key to continue . . .
pause >nul
exit /b %POLICY_RC%
