#requires -Version 5.1
param([Parameter(Mandatory=$true)]$Build)
$ErrorActionPreference='Stop'
$root="$Build\KavoshSuite-4.9.0"
. "$root\Modules\Portable.ps1"
$exe=(Get-Process -Id $PID).Path
$count=0
function Confirm-Portable($value,$label){if(!$value){throw "Portable test failed $label"};$script:count++}
foreach($bad in '../file','bin/../x','x/CON.exe','x:ads','\\server\item','Results/record.txt','reports/private.html','Report/Certificates/trust.html','Backups/private.xml','a/./b','a//b'){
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
Confirm-Portable (@(Get-ChildItem "$work\Copy\Logs\Updates\*.log").Count -ge 1) 'update history beside launcher'
Confirm-Portable (@(Get-ChildItem "$work\Copy\Logs\Runs\*.log").Count -ge 1) 'diagnostics beside launcher'
$job="$work\Jobs\20261231-010203-aabbcc"
$dest="$work\Program"
function Get-LocalKavoshRoot {"$work\Jobs"}
function Get-KavoshTrustFolder {"$work\Private"}
Read-TransferIndex $root Package.csv "$job\Ready"
foreach($n in 'Offline/Files.csv','Offline/ClamAV/clamscan.exe','Optional/Microsoft/msert.exe','Optional/Microsoft/mpam-fe.exe','Optional/Microsoft/autorunsc64.exe','Optional/Microsoft/Eula.txt','Optional/Microsoft/autorunsc64.exe.json','Optional/Microsoft/msert.exe.json','Optional/Microsoft/mpam-fe.exe.json'){
 [void][io.directory]::CreateDirectory([io.path]::GetDirectoryName("$job\Ready\$n"))
 [io.file]::WriteAllText("$job\Ready\$n",'fixture')
}
@(Get-ChildItem "$job\Ready" -File -Recurse)|ForEach-Object {
 [pscustomobject]@{Path=$_.FullName.Substring($job.Length+7).Replace('\','/');SHA256=(Get-FileHash -LiteralPath $_.FullName).Hash}
}|Export-Csv "$job\Ready\Field.csv" -NoTypeInformation
[void][io.directory]::CreateDirectory("$job\Approval")
$hash=(Get-FileHash "$job\Ready\Field.csv").Hash
[io.file]::WriteAllText("$job\Approval\Kavosh-Approval.txt",$hash)
Import-LocalKit $dest
Confirm-Portable ((Get-ApprovedCache $dest) -eq "$dest\Ready") 'import without download'
Confirm-Portable ((Get-FieldCode $hash) -match '^[A-F0-9]{6}(-[A-F0-9]{6}){3}$') 'display code'
Confirm-Portable (!(Test-Path "$dest\Approval")) 'approval stays independent'
function Get-RemoteMarker($Url){'unchanged'}
function Write-RunEvent {}
$prior=@{Markers=@{'autorunsc64.exe'='unchanged';'mpam-fe.exe'='unchanged';'msert.exe'='unchanged'}}
$markers=@{}
Sync-MicrosoftFiles "$work\Output" "$dest\Ready" $prior $markers
Confirm-Portable ($markers.Count -eq 3 -and (Test-Path "$work\Output\Optional\Microsoft\mpam-fe.exe")) 'current files reused'
[io.file]::WriteAllText("$job\Ready\Offline\Files.csv",'bad')
$caught=$false
try{Import-LocalKit $dest}catch{$caught=$true}
Confirm-Portable ($caught -and (Get-ApprovedCache $dest) -eq "$dest\Ready") 'bad update preserves current kit'
[io.file]::WriteAllText("$dest\Ready\Offline\Files.csv",'tamper')
$caught=$false
try{Get-ApprovedCache $dest}catch{$caught=$true}
Confirm-Portable $caught 'cache tamper rejected'
"PASS $count portable checks on $($PSVersionTable.PSVersion)"
