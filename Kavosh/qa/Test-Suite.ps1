#requires -Version 5.1
param([Parameter(Mandatory=$true)]$Build)
$ErrorActionPreference='Stop'
$root="$Build\KavoshSuite-4.2.0"
. "$root\Modules\Suite.ps1"
$exe=(Get-Process -Id $PID).Path
$count=0
function Confirm-Suite($value,$label){if(!$value){throw "Suite test failed $label"};$script:count++}
foreach($test in @(@(1,'10.0','Host',$true),@(1,'6.3','Host',$false),@(3,'6.2','Host',$true),@(2,'10.0','Combined',$true),@(3,'6.3','Combined',$false),@(0,'10.0','Host',$false))){
 $ok=$true
 try{Assert-SuitePlatform @{ProductType=$test[0];Version=$test[1]} $test[2]}catch{$ok=$false}
 Confirm-Suite ($ok -eq $test[3]) 'platform'
}
$work=Join-Path $env:TEMP ('SuiteQA-'+[guid]::NewGuid().ToString('N'))
[void][io.directory]::CreateDirectory("$work\Host")
[void][io.directory]::CreateDirectory("$work\Domain\EXAMPLE_01")
$h=@{Tool='KIRP';StartUtc='2026-01-01';Computer=$env:COMPUTERNAME;SuiteCase=(Split-Path $work -Leaf);Case='Host';SecurityTimelineCompleteAndNonempty=$true;Archive=@{Clears=1;Entries=@(@{Channel='Security';HistoryHours=2})};Maintenance=@{State='ERROR';Trust=@{Errors=@()}}}
$d=@{System=@{Computer=$env:COMPUTERNAME};Summary=@{LimitedEvidence=$true};PolicyErrors=@(@{GPO='<script>unsafe</script>';RecordID=123})}
$h|ConvertTo-Json -Depth 8|Set-Content "$work\Host\Summary.json" -Encoding UTF8
$d|ConvertTo-Json -Depth 8|Set-Content "$work\Domain\EXAMPLE_01\findings.json" -Encoding UTF8
foreach($ext in '.html','.fa.html'){
 'SIMULATED EXAMPLE'|Set-Content "$work\Host\Report$ext"
 'SIMULATED EXAMPLE'|Set-Content "$work\Domain\EXAMPLE_01\GPO-Report$ext"
}
$r=Publish-SuiteCase $root $work Combined Quick 1 32 2 0
Confirm-Suite ($r.Code -eq 3) 'review'
$case=Get-Content "$work\Case.json" -Raw|ConvertFrom-Json
Confirm-Suite ($case.Components.Count -eq 2 -and $case.Components[1].Limited) 'two modules'
Confirm-Suite ($null -eq $case.HostMetrics.Pending -and $case.HostMetrics.SecurityHistoryHours -eq 2) 'unknown updates and retention'
foreach($ext in '.html','.fa.html'){
 $page=[io.file]::ReadAllText("$work\Overview$ext")
 Confirm-Suite ($page -match '&lt;script&gt;' -and $page -notmatch '<script>' -and $page.Contains("Domain/EXAMPLE_01/GPO-Report$ext") -and $page.Contains("Host/Report$ext")) 'escaping and links'
 Confirm-Suite (($ext -eq '.fa.html') -eq ($page -match '[\u0600-\u06ff]')) 'language'
}
& $exe -NoProfile -File "$root\Verify.ps1" -CasePath $work -ExpectedHash $r.Hash|Out-Null
Confirm-Suite ($LASTEXITCODE -eq 0) 'verify'
$d.System.Computer='another-machine.invalid'
$d|ConvertTo-Json -Depth 8|Set-Content "$work\Domain\EXAMPLE_01\findings.json" -Encoding UTF8
Confirm-Suite ((Read-SuiteComponent $work Domain 0).State -eq 'Incomplete') 'identity mismatch'
& $exe -NoProfile -File "$root\Verify.ps1" -CasePath $work -ExpectedHash $r.Hash|Out-Null
Confirm-Suite ($LASTEXITCODE -eq 1) 'changed file'
Confirm-Suite ((Read-SuiteComponent "$work\missing" Host 1).State -eq 'Incomplete') 'missing data'
& $exe -NoProfile -File "$root\Invoke-Kavosh.ps1" -Action Check | Out-Host
Confirm-Suite ($LASTEXITCODE -eq 0) 'local readiness'
"PASS $count suite checks on $($PSVersionTable.PSVersion)"
exit 0
