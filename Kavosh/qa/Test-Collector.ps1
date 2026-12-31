#requires -Version 5.1
# Synthetic render and scan simulation only. Do not execute Collect.ps1 or any engine.
[CmdletBinding()]
param([string]$ExampleFolder)
$ErrorActionPreference='Stop'
$base=Join-Path (Split-Path -Parent $PSScriptRoot) 'Server-Triage'
$leaf='Kavosh-render-'+[guid]::NewGuid().ToString('N')
$parent=(Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName.TrimEnd('\')
$root=(New-Item -Path (Join-Path $parent $leaf) -ItemType Directory).FullName
$nTests=0
function Assert-Render($Condition,$Label){
    if(-not $Condition){throw "FAILED $Label"}
    $script:nTests++
}
try {
    $utf=New-Object Text.UTF8Encoding($true)
    $log=Join-Path $root 'collection.log'
    $status=New-Object Collections.ArrayList
    $notes=New-Object Collections.ArrayList
    $roles=New-Object Collections.ArrayList
    $runs=New-Object Collections.ArrayList
    $leads=New-Object Collections.ArrayList
    $preview=New-Object Collections.ArrayList
    $features=@(); $apps=@(); $services=@(); $hot=@(); $counts=@{'Security / 4624 / Logon success'=3}
    $activity=@{}
    $machine='QA-01'; $brand='Kavosh'; $caseId='synthetic'; $os=@{Caption='QA <sample>';Version='10';BuildNumber='1'}
    $principal=@{Identity=@{Name='EXAMPLE\qa'}}
    $toolVersion=([IO.File]::ReadAllText("$base\Tool.json")|ConvertFrom-Json).Version
    $started=[datetime]::UtcNow; $from=$started.AddDays(-1).ToString('o'); $to=$started.ToString('o'); $Days=1
    $Mode='Evidence'; $Engine='Auto'; $scanReview=0; $exitStatus=0
    $scanDir=(New-Item -Path "$root\09_Scan" -ItemType Directory).FullName
    . "$base\LogArchive.ps1"
    . "$base\ImageAudit.ps1"
    foreach($part in 'Core','Scan','Maintenance','Report'){. "$base\Modules\$part.ps1"}
    $securityView=New-SecurityView
    foreach($seq in 8,9,2){
        Add-SecurityObservation ([pscustomobject]@{Channel='Security';EventID=4624;LogonType='2';Target='fixture';UTC='2026-01-02T00:00:00Z';RecordID=$seq;TargetSID='S-1-5-21-99'})
    }
    $probe=Get-SecuritySummary
    Assert-Render ($probe.Accounts[0].RecordID -eq 9 -and $probe.Interactive[0].RecordID -eq 9 -and $probe.Accounts.Count -eq 1) 'Unordered logins with matching timestamps'
    $securityView=New-SecurityView
    foreach($row in @('2026-01-01T23:59:59Z','2026-01-02T00:00:00Z','2026-01-02T09:00:00Z')){
        Add-SelectedRecord ([pscustomobject]@{UTC=$row;EventID=4624;Channel='Security';LogonType='10'})
    }
    Assert-Render ($activity.Count -eq 2 -and $activity['2026-01-02'].Selected -eq 2) 'Midnight UTC bucket boundary'
    Assert-Render ($activity['2026-01-02'].RemoteInteractive -eq 2 -and $activity['2026-01-02'].SuccessfulLogons -eq 2) 'Remote interactive as subset'
    function Invoke-WatchedScanner($FilePath,$ArgumentList,$RedirectStandardOutput,$RedirectStandardError,$Label,$TargetCount){
        [IO.File]::WriteAllText($RedirectStandardOutput,$script:sample)
        [IO.File]::WriteAllText($RedirectStandardError,'')
        [pscustomobject]@{ExitCode=$script:fakeExit;Stopped=$script:simulatedStop}
    }
    function Get-CimInstance {throw 'No live providers in this test.'}
    Invoke-Triage
    Assert-Render ($runs.Count -eq 0 -and $notes[0] -match 'General scanning was not requested') 'Evidence mode skips general scanning'
    Snapshot '09_Scan/Test' {[pscustomobject]@{Name='Synthetic'}}
    Assert-Render ($status[0].State -eq 'OK' -and $status[0].Rows -eq 1) 'Snapshot row count'
    Mark 'Optional' SKIP 0 'Fixture'
    Mark 'Empty' EMPTY 0 'Fixture'
    Publish
    $summary=[IO.File]::ReadAllText("$root\Summary.json") | ConvertFrom-Json
    Assert-Render ($summary.Version -eq $toolVersion -and $summary.EventCounts[0].Count -eq 3) 'Version and event count'
    Assert-Render ($summary.DayTotalsMatch -and $summary.SelectedRecords -eq 3 -and $summary.DailyActivity.Count -eq 2) 'JSON totals reconcile'
    Assert-Render (@(Import-Csv -LiteralPath "$root\DailyActivity.csv").Count -eq 2) 'CSV day count matches'
    Assert-Render ('SECURITY_LIMIT' -in $summary.Review.Code) 'Missing security timeline is visible'
    Assert-Render ($summary.Skipped -eq 1 -and $summary.Empty -eq 1 -and $summary.FailedOrPartial -eq 0) 'Coverage categories'
    Assert-Render ([IO.File]::ReadAllText("$root\Report.html").Contains('QA &lt;sample&gt;')) 'HTML escapes evidence'
    Assert-Render ([IO.File]::ReadAllText("$root\Forensic.txt").Contains('Synthetic')) 'Snapshot in text'
    $Mode='Quick'; $Engine='Both'; $fakeExe=Join-Path $base 'simulated.exe'
    $fakeExit=1; $sample='Detection (simulated)'
    Invoke-Scanner 'ClamAV' $fakeExe @($root)
    Assert-Render ($runs[0].State -eq 'REVIEW' -and $scanReview -eq 1) 'ClamAV detection never marked OK'
    $fakeExit=2; $sample='Indeterminate result'
    Invoke-Scanner 'Defender' $fakeExe @($root)
    Assert-Render ($runs[1].State -eq 'PARTIAL' -and $scanReview -eq 2) 'Defender 2 requires review'
    $fakeExit=0; $sample='Scanned files: 0'
    Invoke-Scanner 'ClamAV' $fakeExe @($root)
    Assert-Render ($runs[2].State -eq 'PARTIAL') 'Zero files cannot pass'
    $exitStatus=3
    Publish
    $after=[IO.File]::ReadAllText("$root\Summary.json") | ConvertFrom-Json
    Assert-Render ($after.PlannedExitCode -eq 3 -and $after.ScannerRuns.Count -eq 3 -and $after.ScannerReviews -eq 2 -and $after.FailedOrPartial -eq 2) 'Combined gaps and review'
    Assert-Render ([IO.File]::ReadAllText("$root\Report.html").Contains('0002-Defender.err.log')) 'Engine stderr linked by name'
    $originalBase=$base
    $base=$root
    [void][IO.Directory]::CreateDirectory("$root\Offline")
    [IO.File]::WriteAllText("$root\Offline\Files.csv",'sample')
    $OfflineHash='0'*64; $rejected=$false
    try{Resolve-Clam}catch{$rejected=$_.Exception.Message -like '*independently supplied digest*'}
    Assert-Render $rejected 'Unapproved offline inventory rejected before engine use'
    $base=$originalBase
    $activity=@{}; $counts=@{}
    Publish
    $none=[IO.File]::ReadAllText("$root\Summary.json") | ConvertFrom-Json
    Assert-Render ($none.SelectedRecords -eq 0 -and $none.DailyActivity.Count -eq 0) 'No events do not produce invented daily values'
    $caseId='SYNTHETIC-DEMO-01';$machine='EXAMPLE-SRV01';$brand="Kavosh Etela'at Radin Parsian"
    $os=@{Caption='Windows Server 2022 (simulated)';Version='10.0';BuildNumber='20348'}
    $started=([datetime]'2026-12-15T00:00:00Z').ToUniversalTime()
    $Days=14; $from=$started.AddDays(-14).ToString('o'); $to=$started.ToString('o')
    $Mode='Evidence';$Engine='Auto';$scanReview=0;$exitStatus=2
    $runs.Clear();$notes.Clear();$status.Clear()
    $noteText='Synthetic example only. No live server was accessed. All counts and identities are simulated.'
    Note $noteText
    Role 'File server' 'Simulated role'
    $dailyTargets=@(38,51,43,76,45,34,32,50,59,46,57,92,71,55)
    $errorsByDay=@(1,2,4,11,1,1,1,3,6,2,1,28,5,4)
    $total=0
    $fixtureRows=New-Object Collections.ArrayList
    $csvFlags=@{}
    if($PSVersionTable.PSVersion.Major -lt 6){$csvFlags.NoTypeInformation=$true}
    for($i=0;$i -lt 14;$i++){
        for($j=0;$j -lt $dailyTargets[$i];$j++){
            $id=if($j -lt $errorsByDay[$i]){4625}else{4624}
            $label=if($id -eq 4625){'Logon failed'}else{'Logon success'}
            $utc=$started.AddDays($i-14).AddMinutes($j*11).ToString('o')
            $record=[pscustomobject]@{UTC=$utc;Channel='Security';EventID=$id;RecordID=(1000+$total);Action=$label;Subject='';LogonType='10';Target='alex';Domain='EXAMPLE';SourceAddress='192.0.2.17'}
            if($i -eq 13 -and $j -in 50,51){
                $record.EventID=if($j -eq 50){4720}else{4726};$id=$record.EventID
                $record.Action=if($j -eq 50){'User created'}else{'User deleted'};$label=$record.Action
                $record.Subject='ops-demo';$record.Target='temporary-demo';$record.SourceAddress='';$record.LogonType=''
            }
            if($i -eq 13 -and $j -eq 52){
                $record.EventID=$id=4698;$record.Action=$label='Task created';$record.Subject='ops-demo'
                $record.Target=$record.SourceAddress=$record.LogonType=''
                $record | Add-Member NoteProperty Object '\Example\Backup'
            }
            if($j -eq 35 -and $id -eq 4624){$record.LogonType='3'}
            Add-SecurityObservation $record
            Add-SelectedRecord $record
            [void]$fixtureRows.Add($record)
            $counts["Security / $id / $label"]++;$total++
            if($i -eq 13 -and $j -ge ($dailyTargets[$i]-8)){[void]$preview.Insert(0,$record)}
        }
    }
    foreach($source in '01_System/Context','01_System/OS','01_System/Hardware','02_Volatile/Processes','03_Identity/Profiles','04_Security/Firewall','05_Software/Services','06_Roles/Signals'){Mark $source OK 1 'Synthetic observation'}
    Mark '07_Events/Security' OK 749 'Synthetic observation'
    Mark '07_Events/System' OK 23 'Synthetic observation'
    Mark '08_Timeline/Security' OK $total 'Selected records'
    Mark '07_Events/Application' ERROR 0 'Simulated read error'
    Mark '04_Security/TPM' SKIP 0 'Simulated skip'
    Mark '04_Security/Detections' EMPTY 0 'No objects in sample'
    [void][IO.Directory]::CreateDirectory("$root\08_Timeline")
    $fixtureRows | Sort-Object UTC -Descending | Export-Csv -LiteralPath "$root\08_Timeline\Security.csv" -Encoding UTF8 @csvFlags
    $archive=[pscustomobject]@{
        Saved=2;EventRecords=772;StoredBytes=315000;Limited=1;Skipped=0;Clears=0;Created=1;Deleted=1
        Audit=@(foreach($a in $fixtureRows|Where-Object EventID -in 4720,4726){
            [pscustomobject]@{UTC=$a.UTC;Host=$machine;Channel='Security';RecordID=$a.RecordID;EventID=$a.EventID;Action=$a.Action;Actor=$a.Subject;ActorDomain='EXAMPLE';LogonID='0x123';Target=$a.Target;TargetDomain='EXAMPLE';Outcome='Audit success'}
        })
        Entries=@(
            [pscustomobject]@{Host=$machine;Channel='Security';State='OK';Format='EVTX';Records=749;HistoryHours=360;OldestAvailableUtc='2026-11-29T23:59:00Z';NewestAvailableUtc='2026-12-14T23:59:00Z';FromUtc=$from;ToUtc=$to;SavedFromUtc=$from;Bytes=295000;Detail='Simulated archive.'}
            [pscustomobject]@{Host=$machine;Channel='System';State='OK';Format='EVTX';Records=23;Bytes=20000;FromUtc=$from;ToUtc=$to;SavedFromUtc=$from;Detail='Simulated archive.'}
            [pscustomobject]@{Host=$machine;Channel='Application';State='ERROR';Format='EVTX';Records=0;Bytes=0;FromUtc=$from;ToUtc=$to;Detail='Simulated access error.'}
        )
    }
    $imageResult=[pscustomobject]@{Depth='Quick';State='PARTIAL';Targets=72;Associations=99;Detections=0;Unconfirmed=3;Scanner='ClamAV (simulated)';Exit=0;Detail='Three associations lack readable files.'}
    function Get-ScheduledTaskInfo($InputObject){
        if($InputObject.TaskName -eq 'Unavailable'){throw 'Simulated denial'}
        [pscustomobject]@{LastTaskResult=267011;LastRunTime=[datetime]'1899-12-30';NumberOfMissedRuns=1}
    }
    $task=[pscustomobject]@{TaskPath='\Example\';TaskName='Backup';Settings=@{Enabled=$true;Hidden=$true};Principal=@{UserId='EXAMPLE\svc'};Actions=@(@{Execute='C:\Temp\backup.exe';Arguments='SECRET_TEST'})}
    $sampleTask=Read-TaskReview $task
    Assert-Render ($sampleTask.Flags -match 'CheckPath' -and !$sampleTask.LastRunUtc -and $sampleTask.Result -eq '0x00041303' -and $sampleTask.Flags -notmatch 'CheckResult') 'Never run task and path review'
    [void]$securityView.Tasks.Add($sampleTask)
    $task.TaskName='Unavailable'
    Assert-Render ((Read-TaskReview $task).Flags -match 'InfoUnavailable') 'Runtime access denied'
    $fw=@(@{Name='Domain';Enabled=$true});$rdp=@{fDenyTSConnections=0}
    $maintenance=New-MaintenanceState
    $maintenance.State='Cached';$maintenance.Source='Local cache (simulated)';$maintenance.OS=$os.Caption
    $maintenance.CheckedUtc=$to;$maintenance.Build=$os.Version;$maintenance.Reboot=$true
    $fakeUpdate=@{Title='Example cumulative update (simulated)';KBArticleIDs=@('0000001','KB0000002','ignored"><svg>');Identity=@{UpdateID='example';RevisionNumber=4};MsrcSeverity='Important';BrowseOnly=$false;IsHidden=$false;IsDownloaded=$false}
    $maintenance.Pending=@(Convert-PatchRow $fakeUpdate)
    Assert-Render ($maintenance.Pending[0].KB -eq 'KB0000001, KB0000002' -and !$maintenance.Pending[0].Catalog.Contains('svg')) 'Only numeric KB identifiers are linked'
    $maintenance.Verification=@(Compare-KBState '0000001,KB0000003,0000004' $maintenance.Pending @('KB0000003') $true $true)
    Assert-Render ($maintenance.Verification[0].Result -eq 'Still offered' -and $maintenance.Verification[1].Result -like '*restart pending' -and $maintenance.Verification[2].Result -like '*unconfirmed') 'Pending, restart and supersedence uncertainty'
    Assert-Render ((Compare-KBState '1234567' @() @() $false $false).Result -eq 'Unknown') 'Cache or failed search cannot prove installation'
    $smb=@{EnableSMB1Protocol=$true};$rdp=$null
    $localUsers=@(@{Name='guest-demo';SID='S-1-5-21-99-501';Disabled=$false})
    Test-ProtectionSettings
    Assert-Render ($maintenance.Review.Count -eq 3) 'Task path, active guest and SMBv1 review'
    $rdp=@{fDenyTSConnections=0}
    [void]$maintenance.Members.Add([pscustomobject]@{Group='Administrators';GroupSid='S-1-5-32-544';Account='EXAMPLE\ops-demo'})
    Publish -Simulated
    $demo=[IO.File]::ReadAllText("$root\Summary.json")|ConvertFrom-Json
    $page=[IO.File]::ReadAllText("$root\Report.html")
    $fa=[IO.File]::ReadAllText("$root\Report.fa.html")
    Assert-Render ($fa.Contains('lang="fa" dir="rtl"') -and $fa.Contains('ورودهای ناموفق') -and $fa.Contains('بررسی کمبود شواهد')) 'Persian direction and triage guidance'
    Assert-Render ($fa.Contains("$total رکورد در 14 روز") -and $fa.Contains('70 رخداد منتخب')) 'Persian activity and failure counts'
    Assert-Render ($fa.Contains("href='Report.html'") -and $page.Contains("href='Report.fa.html'")) 'Language navigation both ways'
    Assert-Render ($fa.Contains('پوشش به‌روزرسانی ویندوز') -and $page.Contains('https://www.catalog.update.microsoft.com/Search.aspx?q=KB0000001') -and $fa.Contains('guest-demo')) 'Both maintenance panels and approved links'
    $v=$demo.SecurityReview
    Assert-Render ($v.Accounts[0].RecordID -eq 1748 -and $v.Interactive.Count -eq 30 -and $v.Accounts[0].Occurrences -eq $v.Totals.Interactive) 'Latest per user and bounded history'
    Assert-Render ($v.Failed.Count -eq 30 -and $v.Totals.Failed -eq 70 -and $v.Other[0].LogonType -eq '3') 'Logon classes separated'
    Assert-Render ($v.TaskEvents[0].Subject -eq 'ops-demo' -and $fa.Contains('وظایف زمان‌بندی‌شده') -and $page.Contains('backup.exe') -and !$page.Contains('SECRET_TEST') -and $v.Controls.Count -eq 2) 'Bilingual tasks and controls'
    $sourceLogo=[Convert]::ToBase64String([IO.File]::ReadAllBytes("$base\assets\Kavosh.svg"))
    Assert-Render ($fa.Contains($sourceLogo) -and $page.Contains($sourceLogo)) 'Same company SVG in both views'
    Assert-Render ($fa.Contains('ops-demo') -and $page.Contains('temporary-demo') -and $fa.Contains('ClamAV (simulated)')) 'Actor, target and image summary'
    Assert-Render ($demo.SelectedRecords -eq ($dailyTargets|Measure-Object -Sum).Sum -and $demo.DayTotalsMatch) 'Independent daily reference totals'
    Assert-Render (($demo.DailyActivity | Measure-Object FailedLogons -Sum).Sum -eq ($errorsByDay | Measure-Object -Sum).Sum) 'Failed logons by day'
    Assert-Render ($demo.Simulated -and $page.Contains('SIMULATED EXAMPLE') -and $page.Contains("$total records across 14 dates")) 'Example is marked synthetic, HTML and JSON agree'
    $audit=& "$base\Test-KavoshReport.ps1" -Path $root -FullTimeline
    Assert-Render ($audit.Consistent -and $audit.TimelineRecounted -and $LASTEXITCODE -eq 0) "Full timeline reconciliation $($audit.Differences)"
    try{
        [IO.File]::WriteAllText("$root\Report.fa.html",$fa.Replace("<b>$total</b>",'<b>750</b>'))
        $audit=& "$base\Test-KavoshReport.ps1" -Path $root
        Assert-Render (-not $audit.Consistent -and $LASTEXITCODE -eq 2 -and 'Report.fa.html card 1' -in $audit.Differences) 'A changed Persian metric is rejected'
    }finally{[IO.File]::WriteAllText("$root\Report.fa.html",$fa)}
    $badRows=Import-Csv -LiteralPath "$root\08_Timeline\Security.csv" -Encoding UTF8
    $badRows[0].EventID='4625'
    $badRows | Export-Csv -LiteralPath "$root\08_Timeline\Security.csv" -Encoding UTF8 @csvFlags
    $audit=& "$base\Test-KavoshReport.ps1" -Path $root -FullTimeline
    Assert-Render (-not $audit.Consistent -and $LASTEXITCODE -eq 2) 'Same row count with a changed event is detected'
    if($ExampleFolder){
        $dest=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ExampleFolder)
        [void][IO.Directory]::CreateDirectory($dest)
        [IO.File]::WriteAllText((Join-Path $dest 'Example-Report.html'),$page.Replace("href='Report.fa.html'","href='Example-Report.fa.html'").Replace("`r`n","`n"))
        [IO.File]::WriteAllText((Join-Path $dest 'Example-Report.fa.html'),$fa.Replace("href='Report.html'","href='Example-Report.html'").Replace("`r`n","`n"))
    }
    $fakeExit=0
    $sample="Scanned files: 12"+[environment]::NewLine+"Infected files: 0"
    Invoke-Scanner 'ClamAV' $fakeExe @($root)
    Assert-Render ($runs[-1].State -eq 'OK' -and $runs[-1].Scanned -eq 12 -and $runs[-1].Infected -eq 0) 'Valid ClamAV summary'
    $sample='Missing summary'
    Invoke-Scanner 'ClamAV' $fakeExe @($root)
    Assert-Render ($runs[-1].State -eq 'PARTIAL') 'Missing scanner summary'
    $fixtures=Join-Path $root 'audit-qa'
    [void][io.directory]::CreateDirectory("$fixtures\05_Software")
    [void][io.directory]::CreateDirectory("$fixtures\04_Security")
    '{"Date":"2026-01-01T00:00:00Z","Title":"Test (KB1234567)","Operation":1,"ResultCode":2}'|Set-Content "$fixtures\05_Software\UpdateHistory.txt"
    '{"Name":"WinDefend","State":"Stopped"}'|Set-Content "$fixtures\05_Software\Services.txt"
    '{"Tool":"MSRT","State":"No log"}'|Set-Content "$fixtures\04_Security\MicrosoftScannerLogs.txt"
    $a=Get-ProtectionEvidence $fixtures
    Assert-Render ($a.History[0].KB -eq 'KB1234567' -and $a.History[0].HotFixRecord -eq 'Unconfirmed' -and $a.History[0].Result -eq 'Succeeded') 'History separate from installed inventory'
    Assert-Render ($a.Services[0].State -eq 'Stopped' -and $a.ScannerLogs[0].State -eq 'No log') 'No false negative for missing scanner logs'
    $script:simulatedStop=$true
    $fakeExit=-1;$sample='simulated FOUND'
    $beforeReview=$scanReview
    Invoke-Scanner 'ClamAV' $fakeExe @($root)
    Assert-Render ($runs[-1].State -eq 'PARTIAL' -and $scanReview -gt $beforeReview) 'Cancelled scans preserve earlier detections and never pass'
    Write-Output "PASS $nTests collector checks on PowerShell $($PSVersionTable.PSVersion)"
}finally{
    $own=Get-Item -LiteralPath $root -Force
    if($own.Parent.FullName.TrimEnd('\') -eq $parent -and $own.Name -eq $leaf -and -not ($own.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        Remove-Item -LiteralPath $own.FullName -Recurse -Force
    }
}
