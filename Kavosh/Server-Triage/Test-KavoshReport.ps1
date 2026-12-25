#requires -Version 5.1
# Offline semantic checks for a trusted, static copy of a schema 2 report.
# Use the independent case digest in Verify.ps1 first for Server Triage.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Path,[switch]$FullTimeline)
$ErrorActionPreference='Stop'
$root=(Get-Item -LiteralPath $Path -Force)
if(-not $root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)){
    throw 'Select a local, regular report folder.'
}
$dir=$root.FullName
$problems=New-Object Collections.ArrayList
$tested=0
function Confirm-ReportValue([string]$Name,$Actual,$Expected){
    $script:tested++
    if($null -eq $Actual -or $null -eq $Expected -or [string]$Actual -cne [string]$Expected){
        [void]$problems.Add($Name)
    }
}
function Confirm-ReportPages([string]$Stem,[array]$Metrics) {
    $reference=$null
    $digest=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    foreach($suffix in '.html','.fa.html'){
        $itemName=$Stem+$suffix
        $candidate=Join-Path $dir $itemName
        if(-not (Test-Path -LiteralPath $candidate -PathType Leaf)){
            Confirm-ReportValue "$itemName present" $false $true
            continue
        }
        if((Get-Item -LiteralPath $candidate -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked input is not supported.'}
        $page=[IO.File]::ReadAllText($candidate)
        $fa=$suffix -eq '.fa.html'
        $other=if($fa){$Stem+'.html'}else{$Stem+'.fa.html'}
        $marker=if($fa){'lang="fa" dir="rtl"'}else{'lang="en" dir="ltr"'}
        Confirm-ReportValue "$itemName language" ($page.Contains($marker) -and $page.Contains("href='$other'")) $true
        Confirm-ReportValue "$itemName JSON digest" ($page.Contains("name='kavosh-json-sha256' content='$digest'")) $true
        $cards=[regex]::Matches($page,"<a class='stat [^']*' href='#[^']*'><b>([^<]*)</b>")
        Confirm-ReportValue "$itemName card count" $cards.Count $Metrics.Count
        for($i=0;$i -lt [Math]::Min($cards.Count,$Metrics.Count);$i++){
            $value=$cards[$i].Groups[1].Value
            if($fa -and $i -eq 5 -and $server -and $value -ceq 'خاموش'){$value='Off'}
            Confirm-ReportValue "$itemName card $($i+1)" $value $Metrics[$i]
        }
        $counts=@([regex]::Matches($page,'<span class=[''"]count[''"]>(\d+)</span>') | ForEach-Object {$_.Groups[1].Value})
        Confirm-ReportValue "$itemName tables present" ($counts.Count -gt 0) $true
        if($fa){Confirm-ReportValue 'Panel counts agree across languages' ($counts -join ',') $reference}else{$reference=$counts -join ','}
    }
}
function Read-ReportCsv([string]$Name){
    $item=Get-Item -LiteralPath (Join-Path $dir $Name) -Force
    if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked input is not supported.'}
    Import-Csv -LiteralPath $item.FullName -Encoding UTF8
}
function Count-Status($Rows,$Field,$Value){
    @($Rows | Where-Object { $_.$Field -eq $Value }).Count
}
$server=Test-Path -LiteralPath "$dir\Summary.json" -PathType Leaf
$domain=Test-Path -LiteralPath "$dir\findings.json" -PathType Leaf
if($server -eq $domain){throw 'Select one report containing exactly one supported JSON summary.'}
$name=if($server){'Summary.json'}else{'findings.json'}
$file=Get-Item -LiteralPath "$dir\$name" -Force
if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked input is not supported.'}
$d=[IO.File]::ReadAllText($file.FullName) | ConvertFrom-Json
if($d.Schema -ne 2){throw 'This check requires report schema 2.'}
if($server){
    if($d.Tool -ne 'KIRP'){throw 'Invalid server summary.'}
    $label='Kavosh Server Triage'
    $coverage=@(Read-ReportCsv 'Coverage.csv')
    Confirm-ReportValue 'Source rows' $d.SourceRows $coverage.Count
    Confirm-ReportValue 'OK sources' $d.SuccessfulSources (Count-Status $coverage State OK)
    Confirm-ReportValue 'Skipped sources' $d.Skipped (Count-Status $coverage State SKIP)
    Confirm-ReportValue 'Empty sources' $d.Empty (Count-Status $coverage State EMPTY)
    $gaps=@($coverage | Where-Object State -in 'PARTIAL','ERROR').Count
    Confirm-ReportValue 'Gaps' $d.FailedOrPartial $gaps
    $sumByEvent=[long]($d.EventCounts | Measure-Object Count -Sum).Sum
    $sumByDay=[long]($d.DailyActivity | Measure-Object Selected -Sum).Sum
    $timelineRows=@($coverage|Where-Object Source -like '08_Timeline/*')
    $sumByStream=[long]($timelineRows|Measure-Object Rows -Sum).Sum
    Confirm-ReportValue 'Event totals' $d.SelectedRecords $sumByEvent
    Confirm-ReportValue 'Daily totals' $d.SelectedRecords $sumByDay
    Confirm-ReportValue 'Timeline coverage' $d.SelectedRecords $sumByStream
    $dates=@{}
    if($d.DailyActivity.Count){
        $daily=@(Read-ReportCsv 'DailyActivity.csv')
        Confirm-ReportValue 'Daily CSV row count' $daily.Count $d.DailyActivity.Count
        foreach($row in $daily){$dates.Add($row.DateUtc,$row)}
        foreach($day in $d.DailyActivity){
            $entry=$dates[$day.DateUtc]
            foreach($key in 'Selected','SuccessfulLogons','FailedLogons','RemoteInteractive','RdpAuthEvents','Reconnects','AuditClears','ServiceEvents'){
                Confirm-ReportValue "Daily CSV $($day.DateUtc) $key" $entry.$key $day.$key
            }
        }
    }
    $review=@(Read-ReportCsv 'Review.csv')
    Confirm-ReportValue 'Review codes' ($review.Code -join '|') ($d.Review.Code -join '|')
    if($FullTimeline){
        $fromTimeline=@{}; $byType=@{}
        foreach($source in $timelineRows){
            if($source.Source -notmatch '^08_Timeline/[a-zA-Z0-9_-]+$'){throw 'Unexpected timeline source.'}
            $lines=0
            $relative=$source.Source+'.csv'
            if($source.State -eq 'EMPTY' -and -not (Test-Path -LiteralPath "$dir\$relative")){continue}
            Read-ReportCsv $relative | ForEach-Object {
                $date=$_.UTC.Substring(0,10)
                if(-not $fromTimeline.ContainsKey($date)){$fromTimeline[$date]=@{Selected=0;FailedLogons=0;SuccessfulLogons=0;RemoteInteractive=0}}
                $bucket=$fromTimeline[$date]
                $bucket.Selected++
                if($_.Channel -eq 'Security'){
                    if($_.EventID -eq '4625'){$bucket.FailedLogons++}
                    if($_.EventID -eq '4624'){$bucket.SuccessfulLogons++;if($_.LogonType -eq '10'){$bucket.RemoteInteractive++}}
                }
                $byType["$($_.Channel) / $($_.EventID) / $($_.Action)"]++
                $lines++
            }
            Confirm-ReportValue $relative $lines $source.Rows
        }
        Confirm-ReportValue 'Timeline dates' $fromTimeline.Count $dates.Count
        Confirm-ReportValue 'Timeline event types' $byType.Count $d.EventCounts.Count
        foreach($type in $d.EventCounts){Confirm-ReportValue 'Timeline event amount' $byType[$type.Event] $type.Count}
        foreach($entry in $dates.GetEnumerator()){
            foreach($key in 'Selected','SuccessfulLogons','FailedLogons','RemoteInteractive'){
                Confirm-ReportValue "Timeline $($entry.Key) $key" $fromTimeline[$entry.Key].$key $entry.Value.$key
            }
        }
    }
    $scans=if($d.Mode -eq 'Evidence'){'Off'}else{$d.ScannerRuns.Count}
    Confirm-ReportPages 'Report' @($d.SelectedRecords,"$($d.SuccessfulSources) / $($d.SourceRows)",$d.FailedOrPartial,$d.Skipped,$d.Empty,$scans)
}else{
    if($FullTimeline){throw 'FullTimeline applies only to Server Triage.'}
    if($d.Tool -ne 'Kavosh Domain Doctor'){throw 'Invalid domain summary.'}
    $label=$d.Tool
    $s=$d.Summary
    Confirm-ReportValue 'Controllers' $s.Controllers $d.Controllers.Count
    Confirm-ReportValue 'Verified LDAP' $s.VerifiedLDAP (Count-Status $d.Controllers LDAP PASS)
    Confirm-ReportValue 'Replication failures' $s.FailedPairs (Count-Status $d.Replication Status FAIL)
    Confirm-ReportValue 'Membership differences' $s.MembershipDifferences (Count-Status $d.Membership Status DIFFERENT)
    Confirm-ReportValue 'Unknown checks' $s.Unknown (Count-Status $d.Checks Status UNKNOWN)
    Confirm-ReportValue 'Failed checks' $s.FailedChecks (Count-Status $d.Checks Status FAIL)
    Confirm-ReportValue 'Skipped checks' $s.Skipped (Count-Status $d.Checks Status SKIP)
    Confirm-ReportValue 'Warnings' $s.Warnings (Count-Status $d.Findings Severity Warning)
    Confirm-ReportValue 'Critical' $s.Critical (Count-Status $d.Findings Severity Critical)
    Confirm-ReportValue 'Partial logs' $s.PartialLogs (Count-Status $d.EventLogs Status PARTIAL)
    Confirm-ReportValue 'Drive warnings' $s.DriveWarnings (Count-Status $d.Drives Status WARN)
    Confirm-ReportValue 'Partial stages' $s.PartialStages (Count-Status $d.Stages Status Partial)
    foreach($table in 'Checks','Findings','Controllers','Replication','Membership','Policies','Accounts','Gpos','ExpectedGroups','Stages','EventSummary'){
        if(-not $d.$table.Count){continue}
        $rows=@(Read-ReportCsv "tables\$table.csv")
        Confirm-ReportValue "$table CSV row count" $rows.Count $d.$table.Count
        if($table -eq 'ExpectedGroups'){
            for($i=0;$i -lt $rows.Count;$i++){
                foreach($col in 'Account','DC','Direct','Primary','Effective','Policy'){
                    Confirm-ReportValue "ExpectedGroups row $($i+1) $col" ([string]$rows[$i].$col) ([string]$d.ExpectedGroups[$i].$col)
                }
            }
        }
    }
    $ldap=if($s.Controllers){"$($s.VerifiedLDAP) / $($s.Controllers)"}else{'&mdash;'}
    $pairs=if($d.Replication.Count){$s.FailedPairs}else{'&mdash;'}
    $members=if($d.Membership.Count){$s.MembershipDifferences}else{'&mdash;'}
    Confirm-ReportPages 'GPO-Report' @($s.Critical,$s.Warnings,$ldap,$pairs,$members,$s.Unknown)
}
[pscustomobject][ordered]@{
    Tool=$label;Checks=$tested;Consistent=($problems.Count -eq 0);Differences=@($problems)
    TimelineRecounted=[bool]$FullTimeline
    Scope='Internal consistency only. Verify authenticity, source coverage and system state separately.'
}
if($problems.Count){exit 2}
exit 0
