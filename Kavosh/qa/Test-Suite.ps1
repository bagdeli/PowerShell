#requires -Version 5.1
param([Parameter(Mandatory=$true)]$Build)
$ErrorActionPreference='Stop'
$root="$Build\KavoshSuite-5.0.1"
. "$root\Modules\Suite.ps1"
$exe=(Get-Process -Id $PID).Path
$count=0
function Confirm-Suite($value,$label){if(!$value){throw "Suite test failed $label"};$script:count++}
$samples=@(foreach($service in 'Running','Stopped','Unknown'){[pscustomobject]@{Name='<test>';State=$service;StartMode='Manual'}})
$fixture=@{Summary=@{ProtectionEvidence=@{Services=$samples}};Rows=@{};Totals=@{}}
foreach($fa in $true,$false){
 $sample=(Format-CaseEvidence $fixture $fa $true) -join ''
 foreach($tone in 'good','bad','warn'){
  Confirm-Suite ($sample -match "class='pill $tone'>[^<]+<bdi>1</bdi>") "service totals $tone"
 }
 Confirm-Suite ($sample.Contains("href='#view-evidence-1-2'") -and $sample.Contains("id='view-evidence-1-2'") -and !$sample.Contains('<test>')) 'row navigation and safe text'
}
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
& {
 function Read-Host($prompt){if(!$answers.Count){throw 'Unexpected prompt'};$answers.Dequeue()}
 $answers=New-Object Collections.Queue
 foreach($a in '0','366','','Q','1','','Y'){$answers.Enqueue($a)}
 $plan=Read-ForensicPlan $true $false
 Confirm-Suite ($plan.Days -eq 30 -and $plan.Budget -eq 2048 -and $plan.Mode -eq 'Quick' -and !$answers.Count) 'default offline with validation'
 foreach($a in '','S','','Y'){$answers.Enqueue($a)}
 $plan=Read-ForensicPlan $true $false
 Confirm-Suite ($plan.Days -eq 30 -and $plan.Profile -eq 'Deep' -and $plan.Mode -eq 'Quick' -and $plan.Budget -eq 4096) 'balanced all channels targeted scan'
 foreach($a in '365','D','8192','y','Y'){$answers.Enqueue($a)}
 $plan=Read-ForensicPlan $true $true
 Confirm-Suite ($plan.Days -eq 365 -and $plan.Mode -eq 'Deep' -and $plan.Budget -eq 8192 -and $plan.Catalog) 'deep with CAB'
 foreach($a in '45','','Y'){$answers.Enqueue($a)}
 $plan=Read-ForensicPlan $false $false
 Confirm-Suite ($plan.Days -eq 45 -and $plan.Mode -eq 'Evidence' -and $plan.Profile -eq 'Deep') 'evidence without kit'
 foreach($a in '30','Q','','','Y'){$answers.Enqueue($a)}
 $plan=Read-ForensicPlan $true $true
 Confirm-Suite ($plan.Catalog -and !$answers.Count) 'default to local CAB'
 foreach($a in '30','Q','','n','Y'){$answers.Enqueue($a)}
 $plan=Read-ForensicPlan $true $true
 Confirm-Suite (!$plan.Catalog) 'opt out of CAB'
 $answers.Enqueue('B')
 Confirm-Suite (!(Read-ForensicPlan $true $false)) 'cancel'
}
$blocked=& $exe -NoProfile -NonInteractive -File "$root\Invoke-Kavosh.ps1" -Action Patches
Confirm-Suite ($LASTEXITCODE -eq 1 -and ($blocked -join ' ') -match 'Missing offline catalog') 'no silent fallback if catalog missing'
$blocked=& $exe -NoProfile -NonInteractive -File "$root\Invoke-Kavosh.ps1" -Action Forensic -OnlineUpdates
Confirm-Suite ($LASTEXITCODE -eq 1 -and ($blocked -join ' ') -match 'local sources only') 'offline guard'
$h.Archive.Entries[0].FromUtc='2026-01-01T00:00:00Z'
$h.Archive.Entries[0].OldestAvailableUtc='2026-01-30T00:00:00Z'
$h.Archive.Entries[0].SavedFromUtc='2026-01-29T00:00:00Z'
$h.SecurityTimelineCompleteAndNonempty=$false
$h.Maintenance.State='OfflineCatalog'
$h.Maintenance.Pending=@(@{KB='KB1234567'})
$h.NotableEvents=@(@{EventID=1116;Action='Threat detected';RecordID=123;LatestUtc='2026-01-30';Channel='<script>bad</script>';Count=2})
$h|ConvertTo-Json -Depth 8|Set-Content "$work\Host\Summary.json" -Encoding UTF8
$forDir="$work\F"
[void][io.directory]::CreateDirectory($forDir)
Copy-Item -LiteralPath "$work\Host" -Destination "$forDir\Host" -Recurse
$h.SuiteCase='F'
[void][io.directory]::CreateDirectory("$forDir\Host\09_Scan")
[void][io.directory]::CreateDirectory("$forDir\Host\08_Timeline")
@('C:\example\<script>.exe: Simulated.Signal FOUND','Scanned files: 321','Infected files: 1')|Set-Content "$forDir\Host\09_Scan\0001-ClamAV.out.log" -Encoding UTF8
$h.ScannerRuns=@(@{Engine='ClamAV';Log='0001-ClamAV.out.log';State='PARTIAL'})
@('"EventID","RecordID","Target","UTC","LogonType"','"4625","119","test-login","2026-01-30","3"')|Set-Content "$forDir\Host\08_Timeline\Security.csv" -Encoding UTF8
$h|ConvertTo-Json -Depth 8|Set-Content "$forDir\Host\Summary.json" -Encoding UTF8
$r=Publish-SuiteCase $root $forDir Host Deep 30 4096 0 $null -Forensic
$fc=Get-Content "$forDir\Case.json" -Raw|ConvertFrom-Json
Confirm-Suite ($fc.OfflineForensics -and $fc.EventWindow.LaterStart -eq 1 -and $fc.EventWindow.Shortened -eq 1 -and $fc.HostMetrics.Pending -eq 1 -and $fc.Components.Count -eq 1) 'actual forensic coverage'
foreach($ext in '.html','.fa.html'){
 $page=[io.file]::ReadAllText("$forDir\Overview$ext")
 Confirm-Suite ($page.Contains('Simulated.Signal') -and $page.Contains('>321<') -and $page.Contains('test-login') -and $page.Contains('4625 / 119') -and $page.Contains('&lt;script&gt;.exe')) 'inline scanner findings and failed logons'
 Confirm-Suite ($page -match 'RecordID 123' -and $page -notmatch '<script>' -and $page -match '&lt;script&gt;' -and ($ext -eq '.fa.html') -eq ($page -match '[\u0600-\u06ff]')) 'forensic views'
}
& {
 . "$root\Modules\Maintenance.ps1"
 $OfflineOnly=$true;$OnlineUpdates=$false
 [void][io.directory]::CreateDirectory("$work\Catalog")
 $OfflineCatalog="$work\Catalog\wsusscn2.cab"
 [io.file]::WriteAllText($OfflineCatalog,'test')
 [io.file]::WriteAllText("$OfflineCatalog.json",'{"SHA256":"bad"}')
 function Log {}
 function Mark {}
 function Start-Job {throw 'Unexpected registration'}
 $maintenance=New-MaintenanceState
 Invoke-PatchCheck
 Confirm-Suite ($maintenance.State -eq 'ERROR' -and $maintenance.Detail -match 'inventory mismatch') 'mismatched CAB rejected'
 $metadata=@{SHA256=(Get-FileHash $OfflineCatalog).Hash;RetrievedUtc=[datetime]::UtcNow.ToString('o')}
 [io.file]::WriteAllText("$OfflineCatalog.json",($metadata|ConvertTo-Json))
 $root=$work
 [void][io.directory]::CreateDirectory("$root\05_Software")
 function Start-Job($ArgumentList,$ScriptBlock){
  function New-Object($ComObject){
   switch($ComObject){
    'Microsoft.Update.Session' {
     $s=[pscustomobject]@{ClientApplicationID=''}
     $s|Add-Member ScriptMethod CreateUpdateSearcher {
      $search=[pscustomobject]@{Online=$true;ServiceID='';ServerSelection=0;IncludePotentiallySupersededUpdates=$false}
      $search|Add-Member ScriptMethod Search {
       if($this.Online -or $this.ServerSelection -ne 3 -or $this.ServiceID -ne 'mock-service'){throw 'Incorrect offline source'}
       if($testFailure){throw 'Simulated search failure'}
       $rows=@(@{KBArticleIDs=@('1234567');Title='Example';Identity=@{UpdateID='example';RevisionNumber=2};BrowseOnly=$false;IsHidden=$false;SupersededUpdateIDs=@('older','missing');BundledUpdates=@(@{KBArticleIDs=@('1111111');Identity=@{UpdateID='part'}})})
       if($this.IncludePotentiallySupersededUpdates){
        $rows+=@{KBArticleIDs=@('2222222');Identity=@{UpdateID='older'};SupersededUpdateIDs=@('oldest')}
        $rows+=@{KBArticleIDs=@('3333333');Identity=@{UpdateID='oldest'}}
        $rows+=@{KBArticleIDs=@('9999999');Identity=@{UpdateID='unrelated'}}
       }
       @{ResultCode=2;Warnings=@();Updates=$rows}
      }
      $search
     }
     return $s
    }
    'Microsoft.Update.ServiceManager' {
     $s=[pscustomobject]@{}
     $s|Add-Member ScriptMethod AddScanPackageService {
      if($args[1] -ne $OfflineCatalog -or $args[2] -ne 0){throw 'Incorrect package or flags'}
      @{ServiceID='mock-service'}
     }
     $s|Add-Member ScriptMethod RemoveService {if($args[0] -eq 'mock-service'){$script:released=$true}}
     return $s
    }
    'Microsoft.Update.SystemInfo' {return @{RebootRequired=$false}}
    default {throw 'Unexpected COM object'}
   }
  }
  [pscustomobject]@{Rows=@(& $ScriptBlock @ArgumentList);State='Completed'}
 }
 function Wait-Job($job,$Timeout){$job}
 $example=Convert-PatchRow @{Identity=@{UpdateID='first'};KBArticleIDs=@('1000001');IsHidden=$false;BrowseOnly=$false}
 $model=@{Pending=@($example);State='OfflineCatalog'}
 foreach($flag in 'Hidden','Optional','Superseded'){
  $example.$flag=$true
  Set-PatchDecisions $model @() $true
  Confirm-Suite ($example.Decision -in 'Policy','Review') "no automatic selection for $flag"
  $example.$flag=$false
 }
 $model.Reboot=$true
 Set-PatchDecisions $model @() $true
 Confirm-Suite ($example.Decision -eq 'Rescan') 'restart pending'
 $model.Reboot=$false
 $example.ReplacedIDs='first'
 Set-PatchDecisions $model @() $true
 Confirm-Suite ($example.Decision -eq 'Review') 'cyclic replacement cannot approve install'
 $model.State='PARTIAL'
 Set-PatchDecisions $model @() $false
 Confirm-Suite ($example.Decision -eq 'Unknown') 'no recommendation from partial scan'
 function Receive-Job($job){$job.Rows}
 function Remove-Job($job,[switch]$Force){}
 foreach($testFailure in $false,$true){
  $script:released=$false
  $maintenance=New-MaintenanceState
  Invoke-PatchCheck
  $status=Invoke-OfflinePatchReview $OfflineCatalog $root ([pscustomobject]@{Version='10.0';Caption='Windows <demo>'})
  $page=[io.file]::ReadAllText("$root\Patches.fa.html")
  Confirm-Suite ($page.Contains('&lt;demo&gt;') -and (Test-Path "$root\Patches.en.html") -and (Test-Path "$root\Patches.json")) 'bilingual patch review'
  if(!$testFailure){
   Confirm-Suite ($status -eq 3 -and $page.Contains('Search.aspx?q=KB1234567')) 'link for applicable KB'
   Confirm-Suite ($maintenance.Pending.Count -eq 1 -and $maintenance.Pending[0].Decision -eq 'Review') 'primary result only'
   Confirm-Suite ($page.Contains('KB2222222') -and $page.Contains('KB3333333') -and !$page.Contains('KB9999999')) 'only explicit chains'
   Confirm-Suite ($maintenance.Pending[0].IncludesKB -eq 'KB1111111' -and $maintenance.Pending[0].UnmappedIDs -eq 1) 'bundle and unmapped IDs'
   Confirm-Suite (@(Import-Csv "$root\05_Software\Updates-Relations.csv").Count -eq 4) 'relationship evidence'
  }else{
   Confirm-Suite ($status -eq 1 -and $page.Contains('ERROR')) 'unknown coverage on error'
  }
  Confirm-Suite $script:released "release temporary catalog service on failure=$testFailure"
  if($testFailure){Confirm-Suite ($maintenance.State -eq 'ERROR') 'no silent fallback to cache'}
  else{Confirm-Suite ($maintenance.State -eq 'OfflineCatalog' -and $maintenance.Pending[0].KB -eq 'KB1234567') 'offline WUA metadata'}
 }
}
& {
 function Get-LogUtc {return ''}
 function Snapshot {}
 function Start-LogArchive {}
 function Export-LocalEventArchive {}
 function Complete-LogArchive {return @{Entries=@()}}
 $counts=@{};$extraLogs=@{}
 . "$root\Modules\Events.ps1"
 $rec=[pscustomobject]@{Id=1116;RecordId=47;TimeCreated=[datetime]::UtcNow;ProviderName='Other'}
 $rec|Add-Member ScriptMethod ToXml {'<Event><EventData><Data Name="Threat Name">test</Data><Data Name="SubjectUserName">demo</Data><Data Name="TargetUserName">account</Data></EventData></Event>'}
 $sys='Microsoft-Windows-Sysmon/Operational'
 $rec.Id=25
 Confirm-Suite ($null -eq (DecodeEvent $rec $sys)) 'wrong Sysmon provider'
 $rec.ProviderName='Microsoft-Windows-Sysmon'
 Confirm-Suite ((DecodeEvent $rec $sys).Indicator -eq 'Process tampering') 'tampering'
 Confirm-Suite ((Get-EventLead @{Image='C:\Tools\AnyDesk.exe'} $sys 1 $rec.ProviderName) -like 'Remote support*') 'remote support'
 Confirm-Suite (!(Get-EventLead @{Image='C:\Tools\other.exe'} $sys 1 $rec.ProviderName)) 'ordinary process'
 Confirm-Suite ((Get-EventLead @{AttributeLDAPDisplayName='msDS-KeyCredentialLink'} Security 5136 Microsoft-Windows-Security-Auditing) -like 'Sensitive*') 'directory changes'
 $rec.Id=1116;$rec.ProviderName='Other'
 $chan='Microsoft-Windows-Windows Defender/Operational'
 Confirm-Suite ($null -eq (DecodeEvent $rec $chan)) 'provider mismatch'
 $rec.ProviderName='Microsoft-Windows-Windows Defender'
 $hit=DecodeEvent $rec $chan
 Confirm-Suite ($hit.Threat -eq 'test' -and $hit.Action -eq 'Threat detected') 'defender details'
 $rec.TimeCreated=$rec.TimeCreated.AddHours(-2);$rec.RecordId=44
 [void](DecodeEvent $rec $chan)
 Confirm-Suite ($observations["$chan/1116"].Count -eq 2 -and $observations["$chan/1116"].RecordID -eq 47) 'latest by UTC'
 foreach($eventID in 1117,1118,1119,5001,5007,5013){
  $rec.Id=$eventID
  Confirm-Suite ((DecodeEvent $rec $chan).Action -ne 'Threat detected' -and $observations["$chan/$eventID"].Count -eq 1) "distinct Defender event $eventID"
 }
 $rec.Id=4720
 [void](DecodeEvent $rec Security)
 Confirm-Suite ($observations['Security/4720'].Actor -eq 'demo' -and $observations['Security/4720'].Target -eq 'account') 'actor and target'
 $rec.Id=4616
 Confirm-Suite ((DecodeEvent $rec Security).Action -eq 'System time changed') 'clock review'
}
& {
 . "$root\Modules\Portable.ps1"
 function Write-RunEvent {}
 function Get-RemoteMarker {'https://example.test/fixture|"tag"|7'}
 function Get-AuthenticodeSignature {return @{Status=$verdict;SignerCertificate=@{Subject='CN=Test, O=Microsoft Corporation, C=US'}}}
 function Receive-KavoshCatalog($Url,$Marker,$File){
  $script:downloads++
  [io.file]::WriteAllText($File,'example')
 }
 $script:downloads=0
 $verdict='Valid'
 $dir=[io.directory]::CreateDirectory("$work\CabTests").FullName
 Save-SecurityCatalog $dir
 $snapshot=Get-Content "$dir\Catalog\wsusscn2.cab.json" -Raw|ConvertFrom-Json
 $snapshot.RetrievedUtc='2025-01-01T00:00:00Z'
 $snapshot|ConvertTo-Json|Set-Content "$dir\Catalog\wsusscn2.cab.json" -Encoding UTF8
 Save-SecurityCatalog $dir
 $refreshed=Get-Content "$dir\Catalog\wsusscn2.cab.json" -Raw|ConvertFrom-Json
 Confirm-Suite (([datetimeoffset]$refreshed.RetrievedUtc).Year -eq 2025 -and [datetimeoffset]$refreshed.LastVerifiedUtc -gt [datetimeoffset]::UtcNow.AddMinutes(-2)) 'verified separately from retrieval'
 Confirm-Suite ($script:downloads -eq 1) 'unchanged CAB reused'
 $verdict='NotTrusted'
 $failed=$false
 try{Save-SecurityCatalog $dir}catch{$failed=$true}
 Confirm-Suite ($failed -and (Get-Content "$dir\Catalog\wsusscn2.cab" -Raw) -eq 'example') 'reject invalid signature and keep previous'
}
$d.System.Computer='another-machine.invalid'
$d|ConvertTo-Json -Depth 8|Set-Content "$work\Domain\EXAMPLE_01\findings.json" -Encoding UTF8
Confirm-Suite ((Read-SuiteComponent $work Domain 0).State -eq 'Incomplete') 'identity mismatch'
& $exe -NoProfile -File "$root\Verify.ps1" -CasePath $work -ExpectedHash $r.Hash|Out-Null
Confirm-Suite ($LASTEXITCODE -eq 1) 'changed file'
Confirm-Suite ((Read-SuiteComponent "$work\missing" Host 1).State -eq 'Incomplete') 'missing data'
& $exe -NoProfile -File "$root\Invoke-Kavosh.ps1" -Action Check | Out-Host
Confirm-Suite ($LASTEXITCODE -eq 0) 'local readiness'
. "$root\Migration\DHCP\ReportFolder.ps1"
$ready=@(Get-ReportHistory $root|Where-Object Group -eq 'Readiness')
Confirm-Suite ($ready.Count -ge 1 -and (Test-Path -LiteralPath "$($ready[0].Path)\Readiness.fa.html")) 'readiness history'
$library=Join-Path $env:TEMP ('Report QA '+[guid]::NewGuid().ToString('N'))
[void][io.directory]::CreateDirectory($library)
$script:opened=@()
function Open-ReportDirectory($Path){$script:opened+=$Path}
foreach($type in 'Offline','Forensics','Windows','Combined','Domain','VMware','Certificates','DHCP','VMwareTools','Tools','Updates'){
 $path=New-ReportFolder $library $type
 Confirm-Suite ($path.StartsWith("$library\Report\$type\")) "report grouping $type"
 Show-ReportFolder $path
 Confirm-Suite ($path -notin $script:opened) 'empty folder suppressed'
 [io.file]::WriteAllText("$path\Report.fa.html",'test')
 Show-ReportFolder $path -Incomplete
 Confirm-Suite ($script:opened[-1] -eq $path) 'open current result'
}
Save-CheckReport $library Tools {'<test>'}
Confirm-Suite ([io.file]::ReadAllText("$($script:opened[-1])\Tools.fa.html").Contains('&lt;test&gt;')) 'escaped findings'
Confirm-Suite (@(Get-ReportHistory $library).Count -eq 12) 'separate results'
$bad=$false
try{New-ReportFolder $library Tools '..\fake'}catch{$bad=$true}
Confirm-Suite $bad 'invalid id'
function Open-ReportDirectory($Path){throw 'No desktop'}
$msg=(Show-ReportFolder $path 6>&1|ForEach-Object {[string]$_}) -join [Environment]::NewLine
Confirm-Suite ($msg.Contains($path)) 'desktop failure retains path'
"PASS $count suite checks on $($PSVersionTable.PSVersion)"
exit 0
