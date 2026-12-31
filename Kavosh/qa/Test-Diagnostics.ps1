#requires -Version 5.1
param([Parameter(Mandatory=$true)]$Build)
$ErrorActionPreference='Stop'
$root="$Build\KavoshSuite-5.0.1"
$exe=(Get-Process -Id $PID).Path
$count=0
function Confirm-Trace($value,$label){if(!$value){throw "Trace failure $label"};$script:count++}
. "$root\Diagnostics.ps1"
$testDir=[io.directory]::CreateDirectory((Join-Path $env:TEMP ('TraceTest-'+[guid]::NewGuid().ToString('N')))).FullName
function Get-TraceFolder {$testDir}
$prior=$env:KAVOSH_SUPPORT_RUN
try{
 Start-RunTrace
 $first=$script:TraceFile
 $id=$env:KAVOSH_SUPPORT_RUN
 Confirm-Trace (Test-Path -LiteralPath $first) 'created'
 Confirm-Trace ((Get-Content $first -Raw) -match 'START \| Run .*suite=5.0.1') 'metadata'
 $Profile='Quick';$Days=1;$LogBudgetMB=32;$Mode='Evidence';$Engine='Auto';$ImageScan='Off';$OnlineUpdates=$false
 $ChannelHours='CUSTOM-secret=9'
 Write-RunEvent INFO Plan
 Write-RunEvent START 'secret-host.internal'
 try{throw 'secret-user secret-token 192.0.2.3 C:\private\data'}catch{Write-RunEvent ERROR DomainEngine $_ -Ms 123}
 $body=Get-Content $first -Raw
 Confirm-Trace ($body -notmatch 'secret|192\.0\.2\.3|private') 'privacy'
 Confirm-Trace ($body -match 'overrides=True' -and $body -match 'profile=Quick') 'plan'
 Confirm-Trace ($body -match 'ERROR \| DomainEngine .*ms=123 .*HRESULT=.*line=') 'failure detail'
 Confirm-Trace ($body -match 'START \| Other') 'unknown step'
 Confirm-Trace ((Show-RunStatus 6>&1|Out-String) -match 'Possibly active') 'live reader'
 Start-RunTrace -Child
 Confirm-Trace ($first -eq $script:TraceFile) 'child joins'
 Write-RunEvent START 'Resultant Set of Policy'
 Write-RunEvent PARTIAL 'Resultant Set of Policy' -Ms 12
 Write-RunEvent END Run -Ms 23 -Code 2
 Confirm-Trace ((Show-RunStatus 6>&1|Out-String) -match 'Partial \| Kavosh-') 'partial status'
 Start-RunTrace
 Confirm-Trace ($first -ne $script:TraceFile) 'isolation'
 $env:KAVOSH_SUPPORT_RUN='..\outside'
 Start-RunTrace -Child
 Confirm-Trace (!$script:TraceFile) 'invalid child identifier'
 $env:KAVOSH_SUPPORT_RUN=$prior
 $out=& $exe -NoProfile -File "$root\Invoke-Kavosh.ps1" -Action Domain -ChannelHours 'private-customer=invalid' 2>&1
 $rc=$LASTEXITCODE
 $line=$out|Where-Object {$_ -like 'Support log: *'}|Select-Object -First 1
 Confirm-Trace ($rc -eq 1 -and $line) 'controlled failure'
 $path=($line -replace '^Support log: ','').Trim()
 $text=Get-Content -LiteralPath $path -Raw
 Confirm-Trace ($text -match 'ERROR \| Options' -and $text -match 'END \| Run .*exit=1' -and $text -notmatch 'private-customer') 'failure and exit'
 $out=& $exe -NoProfile -File "$root\Invoke-Kavosh.ps1" -Action Trust
 $rc=$LASTEXITCODE
 $line=$out|Where-Object {$_ -like 'Support log: *'}|Select-Object -First 1
 $text=Get-Content -LiteralPath ($line -replace '^Support log: ','') -Raw
 Confirm-Trace ($rc -in 0,2 -and $text -match 'START \| Trust.Review' -and $text -match "END \| Run .*exit=$rc") 'real child exit'
 Confirm-Trace ($text -notmatch [regex]::Escape($env:COMPUTERNAME) -and $text -notmatch 'C:\\Users\\') 'child privacy'
 "PASS $count diagnostics checks on $($PSVersionTable.PSVersion)"
}finally{$env:KAVOSH_SUPPORT_RUN=$prior}
exit 0
