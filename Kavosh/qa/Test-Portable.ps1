#requires -Version 5.1
param([Parameter(Mandatory=$true)]$Build)
$ErrorActionPreference='Stop'
$root="$Build\KavoshSuite-4.2.0"
. "$root\Modules\Portable.ps1"
$exe=(Get-Process -Id $PID).Path
$count=0
function Confirm-Portable($value,$label){if(!$value){throw "Portable test failed $label"};$script:count++}
foreach($bad in '../file','bin/../x','x/CON.exe','x:ads','\\server\item','Results/record.txt','reports/private.html','a/./b','a//b'){
 $caught=$false
 try{Test-FieldPath $bad}catch{$caught=$true}
 Confirm-Portable $caught 'path constraints'
}
$work=Join-Path $env:TEMP ('Portable QA '+[guid]::NewGuid().ToString('N'))
[void][io.directory]::CreateDirectory($work)
Read-TransferIndex $root Package.csv "$work\Program"
Confirm-Portable (Test-Path -LiteralPath "$work\Program\Start Offline.cmd") 'copied launchers'
'personal'|Set-Content "$work\Program\private.txt"
Read-TransferIndex "$work\Program" Package.csv "$work\Copy"
Confirm-Portable (!(Test-Path -LiteralPath "$work\Copy\private.txt")) 'unlisted file excluded'
$launcher="$work\Copy\Invoke-Kavosh.ps1"
$out=@('0','7','5','B','Q')|& $exe -NoProfile -File $launcher
$code=$LASTEXITCODE
$body=$out -join ' '
Confirm-Portable ($code -eq 0 -and $body.Contains('Use Start Offline.cmd')) 'missing kit'
Confirm-Portable (([regex]::Matches($body,'Kavosh \| Main menu')).Count -eq 3) 'return from error and update menu'
Confirm-Portable (([regex]::Matches($body,'Kavosh \| Updates and offline tools')).Count -eq 2) 'return after successful action'
'throw "Simulated download error"'|Set-Content "$work\Copy\ScannerTools.ps1"
'throw "Simulated process explorer error"'|Set-Content "$work\Copy\Update-Kavosh.ps1"
$out=@('7','3','B')|& $exe -NoProfile -File $launcher -Action Update
$body=$out -join ' '
Confirm-Portable ($body.Contains('Simulated download error') -and $body.Contains('Update operation failed.')) 'download error'
Confirm-Portable (([regex]::Matches($body,'Kavosh \| Updates and offline tools')).Count -eq 3) 'retry after error'
$caught=$false
try{Read-TransferIndex "$work\Copy" Package.csv}catch{$caught=$true}
Confirm-Portable $caught 'tamper refused'
"PASS $count portable checks on $($PSVersionTable.PSVersion)"
