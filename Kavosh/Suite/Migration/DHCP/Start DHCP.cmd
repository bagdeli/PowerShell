@echo off
setlocal DisableDelayedExpansion
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
"%PS%" -NoLogo -NoProfile -NonInteractive -Command "if($PSVersionTable.PSVersion -lt [version]'5.1' -or ![Environment]::Is64BitProcess){Write-Host ('Detected Windows PowerShell '+$PSVersionTable.PSVersion+' / '+([IntPtr]::Size*8)+' bit');$os=Get-WmiObject Win32_OperatingSystem -ErrorAction SilentlyContinue;if($os.ProductType -in 2,3){if($os.Version -like '6.3.*'){Write-Host 'Server 2012 R2 x64 needs Win8.1AndW2K12R2-KB3191564-x64.msu'}elseif($os.Version -like '6.2.*'){Write-Host 'Server 2012 x64 needs W2K12-KB3191565-x64.msu'}else{Write-Host 'Server 2016 or later includes Windows PowerShell 5.1. Check Windows servicing and the 64-bit host.'}};exit 51};exit 0"
if not errorlevel 1 goto runtimeOK
echo [Kavosh] Windows PowerShell 5.1 x64 is required. PowerShell 7 is a separate program.
echo On a connected PC use Kavosh 50, select the matching WMF 5.1 package, then copy Prerequisites\WMF51.
echo Microsoft download and prerequisites: https://www.microsoft.com/en-us/download/details.aspx?id=54616
echo Ask IT to verify OS, .NET and role compatibility. Install only the matching signed update in a maintenance window.
echo Restart if required. Reopen this launcher. No changes were made.
echo Press any key to return . . .
pause >nul
exit /b 51
:runtimeOK
if /I "%~1"=="-CheckPolicy" goto policy
set "KAVOSH_ENTRY=%~dp0Invoke-DhcpMigration.ps1"
call :policy
if errorlevel 1 exit /b %errorlevel%
"%PS%" -NoProfile -NoLogo -File "%~dp0Invoke-DhcpMigration.ps1"
if errorlevel 1 (
 echo Could not start DHCP migration. Check policy, local storage and tool files.
 echo Press any key to continue . . .
 pause >nul
 exit /b 1
)
exit /b 0

:policy
rem Built-in policy inspection only. No script is loaded or policy changed here.
"%PS%" -NoLogo -NoProfile -NonInteractive -Command ^
 "$ErrorActionPreference='Stop'; $env:PSModulePath=$PSHOME+'\Modules'; $p=Get-ExecutionPolicy; $file=$env:KAVOSH_ENTRY; $code=0;" ^
 "if($p -eq 'Restricted'){$code=10} elseif($p -in 'AllSigned','RemoteSigned' -and (Test-Path -LiteralPath $file -PathType Leaf)){" ^
 "$blocked=($p -eq 'AllSigned'); if(!$blocked){$blocked=[bool]((Get-Content -LiteralPath $file -Stream Zone.Identifier -ErrorAction SilentlyContinue) -match '^\s*ZoneId\s*=\s*[34]\s*$')};" ^
 "if($blocked -and !(Select-String -LiteralPath $file -SimpleMatch '# SIG # Begin signature block' -Quiet)){if($p -eq 'AllSigned'){$code=11}else{$code=12}}};" ^
 "if(!$code){exit 0}; $scope='Default'; foreach($s in 'MachinePolicy','UserPolicy','Process','CurrentUser','LocalMachine'){if((Get-ExecutionPolicy -Scope $s) -ne 'Undefined'){$scope=$s;break}};" ^
 "Write-Host ('[Kavosh] Windows PowerShell policy: '+$p+' / scope: '+$scope); if($scope -in 'MachinePolicy','UserPolicy'){Write-Host 'Group Policy controls this setting. Ask IT to review Turn on Script Execution. Local changes cannot override it.'}elseif($code -eq 10 -and $scope -ne 'Process'){Write-Host 'On an unmanaged PC, ask the owner to review CurrentUser policy for approved local scripts. RemoteSigned still checks downloaded files.'};" ^
 "try{$dir=[io.directoryinfo]::new([io.path]::GetDirectoryName($file)); for($d=$dir;$d;$d=$d.Parent){if($d.Attributes -band 1024){throw 'Link'}}; foreach($part in 'Logs','Policy'){$dir=$dir.CreateSubdirectory($part);if($dir.Attributes -band 1024){throw 'Link'}};" ^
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
