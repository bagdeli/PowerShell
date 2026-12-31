#requires -Version 5.1
param([Parameter(Mandatory=$true)]$Build)
$ErrorActionPreference='Stop'
$root="$Build\KavoshSuite-4.2.0"
$src="$Build\components\source\Kavosh"
$cmd="$env:SystemRoot\System32\cmd.exe"
$work=Join-Path $env:TEMP ('Kavosh policy '+[guid]::NewGuid().ToString('N'))
[void][io.directory]::CreateDirectory($work)
$old=$env:PSExecutionPolicyPreference
$entry=$env:KAVOSH_ENTRY
$count=0
function Check-Launcher($file,$policy,$rc,$pattern,$options=''){
 $env:PSExecutionPolicyPreference=$policy
 $arg='"'+$file+'"'+$options
 $lines=@(' ')|& $cmd /d /c $arg
 $result=$LASTEXITCODE
 $body=$lines -join ' '
 if($result -ne $rc -or $body -notmatch $pattern -or $body -match 'Checking the official|running scripts is disabled|[\u0600-\u06FF]'){throw "Unexpected policy response $result for $file $body"}
 if($rc){
  $log=($lines|Where-Object {$_ -like 'Support log: *'}|Select-Object -First 1) -replace '^Support log: ',''
  $text=Get-Content -LiteralPath $log -Raw
  if($text -notmatch "policy=$policy scope=Process" -or $text -notmatch "exit=$rc" -or $text -match 'Users\\'){throw 'Invalid policy log'}
 }
 $script:count++
}
try{
 if(@(Get-ExecutionPolicy -List|Where-Object {$_.Scope -in 'MachinePolicy','UserPolicy' -and $_.ExecutionPolicy -ne 'Undefined'}).Count){throw 'Use an unmanaged test machine. Group Policy takes precedence.'}
 foreach($file in "$root\Update.cmd","$root\Start Kavosh.cmd","$root\Show Status.cmd","$src\Server-Triage\Update.cmd","$src\Domain-Doctor\Update.cmd","$src\Server-Triage\Run.cmd","$src\Domain-Doctor\Start Domain Doctor.cmd"){
  Check-Launcher $file Restricted 10 'Script execution is disabled'
 }
 Check-Launcher "$root\Update.cmd" AllSigned 11 'trusted publisher'
 $env:KAVOSH_ENTRY="$work\input.ps1"
 Set-Content -LiteralPath $env:KAVOSH_ENTRY -Value "throw 'Policy check must never run this file'"
 Set-Content -LiteralPath $env:KAVOSH_ENTRY -Stream Zone.Identifier -Value '[ZoneTransfer]','ZoneId=3'
 Check-Launcher "$root\Update.cmd" RemoteSigned 12 'Verify the ZIP' ' -CheckPolicy'
 if((Get-Content -LiteralPath $env:KAVOSH_ENTRY -Stream Zone.Identifier) -notcontains 'ZoneId=3'){throw 'Zone changed'}
 $env:KAVOSH_ENTRY="$root\Invoke-Kavosh.ps1"
 Check-Launcher "$root\Update.cmd" RemoteSigned 0 '^$' ' -CheckPolicy'
}finally{
 $env:PSExecutionPolicyPreference=$old
 $env:KAVOSH_ENTRY=$entry
}
"PASS $count launch policy checks on $($PSVersionTable.PSVersion)"
