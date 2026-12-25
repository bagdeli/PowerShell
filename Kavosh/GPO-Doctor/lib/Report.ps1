function Format-Cell($Value,[string]$Column) {
    $text=[string]$Value
    if([string]::IsNullOrWhiteSpace($text)){return '&mdash;'}
    $safe=HtmlText $text
    if($Column -notlike 'DC / *' -and $Column -notin 'Status','State','Result','Severity','Replication','InitialSync','LDAP','GC','SYSVOL','NETLOGON','Content','Scope','Locked','Enabled','PasswordExpired','Health'){return $safe}
    $tone=switch -Regex ($text){
        '^(PASS|Applied|Ready|MATCH|Running|Complete|READ|Present)$' {'good';break}
        '^(Critical|FAIL|DIFFERENT|Not ready|Absent)$' {'bad';break}
        '^(WARN|Warning|BLOCKED|Denied.*|DISABLED|Stopped)$' {'warn';break}
        '^(Unknown|UNDECIDED|PARTIAL|SKIP|SINGLE)$' {'unknown';break}
        default {''}
    }
    if(-not $tone -and $text -match '^\d+$'){return $safe}
    return "<span class='tag $tone'>$safe</span>"
}
function New-MembershipMatrix($Rows,$Accounts) {
    $servers=@($Accounts|Where-Object {$_.DC}|ForEach-Object DC|Sort-Object -Unique)
    if(-not $servers.Count){return}
    foreach($row in $Rows){
        $record=[ordered]@{Account=$row.Account;Kind=$row.Kind;Group=$row.Group;Status=$row.Status}
        $yes=@($row.Present -split ',\s*')
        $no=@($row.Absent -split ',\s*')
        $unknown=@($row.Unknown -split ',\s*')
        foreach($server in $servers){
            $record["DC / $server"]=if($server -in $yes){'Present'}elseif($server -in $no){'Absent'}elseif($server -in $unknown){'Unknown'}else{'Outside scope'}
        }
        [pscustomobject]$record
    }
}

function New-TablePanel($Id,$Title,$Rows,[string[]]$Columns,$Hint='', [switch]$Open) {
    $items=@($Rows|Where-Object {$null -ne $_})
    $b=[Text.StringBuilder]::new()
    $toggle=if($Open -and $items.Count){' open'}else{''}
    [void]$b.Append("<details class='panel' id='$Id'$toggle><summary>$(HtmlText $Title) <span class='count'>$($items.Count)</span></summary>")
    if($Hint){[void]$b.Append("<p>$(HtmlText $Hint)</p>")}
    if(-not $items.Count){[void]$b.Append("<p>No records available for this run.</p></details>");return $b.ToString()}
    if(-not $Columns){$Columns=@($items[0].PSObject.Properties.Name)}
    [void]$b.Append("<div class='scroll' tabindex='0'><table><thead><tr>")
    foreach($col in $Columns){
        $heading=if($col -like 'DC / *'){$col.Substring(5)}else{$col -creplace '([a-z])([A-Z])','$1 $2' -replace '\bUtc\b','UTC' -replace '\bPct\b','%'}
        [void]$b.Append("<th scope='col'>$(HtmlText $heading)</th>")
    }
    [void]$b.Append('</tr></thead><tbody>')
    foreach($item in $items){
        [void]$b.Append('<tr>')
        foreach($col in $Columns){
            $size=if($col -in 'Message','Detail','Value','Evidence','Evaluation','Group','Partition','DN','GPO','Subject','Before','Now'){" class='wide'"}else{''}
            [void]$b.Append("<td$size>$(Format-Cell $item.$col $col)</td>")
        }
        [void]$b.Append('</tr>')
    }
    [void]$b.Append('</tbody></table></div></details>')
    $b.ToString()
}
function New-Stat($Label,$Number,$Link,$Mark,$Count,$Total){
    $width=if($Total -gt 0){[math]::Min(100,[math]::Round(100*$Count/$Total))}else{0}
    "<a class='stat $Mark' href='#$Link'><b>$Number</b>$Label<div class='bar'><i style='width:$width%'></i></div></a>"
}

function Export-DataTables($Folder) {
    $csvOptions=@{Encoding='UTF8'}
    if($PSVersionTable.PSVersion.Major -lt 6){$csvOptions.NoTypeInformation=$true}
    foreach($key in 'Checks','Findings','ExpectedGroups','Controllers','Replication','Membership','Policies','Accounts','EventSummary','Changes','Actions','Gpos','Targeting','DirectoryHealth','Services','Resources','Volumes','Stages'){
        $rows=$script:Data[$key]
        if(-not $rows.Count){continue}
        $rows | ForEach-Object {
            $record=[ordered]@{}
            foreach($property in $_.PSObject.Properties){
                if($key -eq 'Accounts' -and $property.Name -in 'Direct','Effective'){continue}
                $v=[string]$property.Value
                if($v -match '^\s*[=+\-@]'){$v="'"+$v}
                $record[$property.Name]=$v
            }
            [pscustomobject]$record
        } | Export-Csv -LiteralPath (Join-Path $Folder "$key.csv") @csvOptions
    }
}

function Export-Report {
    $ErrorActionPreference='Stop'
    $d=$script:Data
    $d['Schema']=1
    $sortOrder=@{Critical=0;Warning=1;Info=2}
    $findings=@($d.Findings|Sort-Object @{Expression={$sortOrder[$_.Severity]}},Code,Title)
    $crit=@($findings|Where-Object Severity -eq Critical).Count
    $warn=@($findings|Where-Object Severity -eq Warning).Count
    $notRead=@($d.Checks|Where-Object Status -eq UNKNOWN)
    $skips=@($d.Checks|Where-Object Status -eq SKIP)
    $fail=@($d.Checks|Where-Object Status -eq FAIL).Count
    $diff=@($d.Membership|Where-Object Status -eq DIFFERENT)
    $links=@($d.Replication|Where-Object Status -eq FAIL)
    $dcCount=$d.Controllers.Count
    $verified=@($d.Controllers|Where-Object LDAP -eq PASS).Count
    $partialLogs=@($d.EventLogs | Where-Object Status -eq PARTIAL).Count
    $unknownLogs=@($d.EventLogs | Where-Object Status -eq UNKNOWN).Count
    $skippedLogs=@($d.EventLogs | Where-Object Status -eq SKIP).Count
    $driveWarnings=@($d.Drives | Where-Object Status -eq WARN).Count
    $driveUnknown=@($d.Drives | Where-Object Status -eq UNKNOWN).Count
    $partialStages=@($d.Stages | Where-Object Status -eq Partial).Count
    $limited=$notRead.Count -or $partialLogs -or $unknownLogs -or $skippedLogs -or $driveUnknown -or $partialStages
    $pc=$d.System.Computer
    if(-not $pc){$pc='Imported capture'}
    $scope=if($d.Mode -eq 'Simulated example'){'SIMULATED EXAMPLE'}elseif($ReplayPath){'Offline review'}elseif($limited){'Partial coverage'}else{'Live diagnosis'}
    $verdict=if($crit -or $fail){'Investigate failed checks'}elseif($warn -or $driveWarnings -or @($d.Checks|Where-Object Status -eq WARN).Count){'Review the warnings'}elseif($limited -or $ReplayPath){'Evidence is incomplete'}else{'No failures in the collected checks'}
    $d['Summary']=[ordered]@{Verdict=$verdict;Controllers=$dcCount;VerifiedLDAP=$verified;FailedPairs=$links.Count;MembershipDifferences=$diff.Count;Critical=$crit;Warnings=$warn;Unknown=$notRead.Count;Skipped=$skips.Count;FailedChecks=$fail;PartialLogs=$partialLogs;UnknownLogs=$unknownLogs;SkippedLogs=$skippedLogs;PartialStages=$partialStages;DriveWarnings=$driveWarnings;UnknownDrives=$driveUnknown}
    $script:ReportPath=Join-Path $script:ReportDir 'GPO-Report.html'
    $d | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $script:ReportDir 'findings.json') -Encoding UTF8
    $assets=Join-Path $script:ToolRoot 'assets'
    $logo=[Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $assets 'Kavosh.svg')))
    $css=Get-Content -LiteralPath (Join-Path $assets 'report.css') -Raw -Encoding UTF8
    $js=Get-Content -LiteralPath (Join-Path $assets 'report.js') -Raw -Encoding UTF8
    $brand="<img src='data:image/svg+xml;base64,$logo' alt='Kavosh'>"
    $numbers=@(
        New-Stat 'Critical findings' $crit 'findings' $(if($crit){'alert'}) $crit $findings.Count
        New-Stat 'Warnings' $warn 'findings' $(if($warn){'caution'}) $warn $findings.Count
        New-Stat 'Verified LDAP endpoints' $(if($dcCount){"$verified / $dcCount"}else{'&mdash;'}) 'controllers' '' $verified $dcCount
        New-Stat 'Failed replication pairs' $(if($d.Replication.Count){$links.Count}else{'&mdash;'}) 'replication' $(if($links.Count){'alert'}) $links.Count $d.Replication.Count
        New-Stat 'Membership differences' $(if($d.Membership.Count){$diff.Count}else{'&mdash;'}) 'membership' $(if($diff.Count){'alert'}) $diff.Count $d.Membership.Count
        New-Stat 'Unknown checks' $notRead.Count 'coverage' $(if($notRead.Count){'caution'}) $notRead.Count $d.Checks.Count
    ) -join ''
    $cards=foreach($f in $findings){
        "<article class='row'>$(Format-Cell $f.Severity Severity)<div><h3>$(HtmlText $f.Title)</h3><code>$(HtmlText $f.Code)</code><p>$(HtmlText $f.Detail)</p><p class='action'><strong>Next step</strong> &nbsp; $(HtmlText $f.Fix)</p></div></article>"
    }
    $priorities=foreach($f in @($findings|Where-Object Severity -ne Info|Group-Object Code|Sort-Object @{Expression={$sortOrder[$_.Group[0].Severity]}},@{Expression={$_.Count};Descending=$true}|Select-Object -First 4)){
        $sample=$f.Group[0]
        "<li><strong>$(HtmlText $sample.Title)</strong> $(if($f.Count -gt 1){"($($f.Count))"})<br><span class='note'>$(HtmlText $sample.Fix)</span></li>"
    }
    $sys=foreach($field in $d.System.Keys){[pscustomobject]@{Property=$field;Value=$d.System[$field]}}
    $controllerCols='DC','Domain','Site','Mode','LDAP','InitialSync','GC','ClockSeconds','SYSVOL','NETLOGON','Replication','Inbound','ConnectionFailures','Queue','FSMO','PortFailures','LatencyMs'
    $accountCols='Account','DC','Status','EffectiveCount','DirectCount','Identity','Enabled','Locked','PasswordExpired','PasswordSetUtc','PasswordExpiryUtc','AccountExpiryUtc','PrimaryGroup','SID','ObjectGuid','DN','ObservedUtc','Detail'
    $notes=if($d.Mode -eq 'Simulated example'){'Synthetic illustration only. This report uses invented servers, groups and events. It describes no live system.'}elseif($ReplayPath){'This is a historical review. The collection time belongs to the source files. No live directory, session or server state was checked.'}else{'This is a point-in-time assessment. Unknown and skipped checks limit the conclusion. Historical events may have recovered.'}
    $membershipRows=@($d.Membership|Sort-Object @{Expression={if($_.Status -eq 'DIFFERENT'){0}elseif($_.Status -eq 'PARTIAL'){1}else{2}}},Account,Kind,Group)
    $matrix=@(New-MembershipMatrix $membershipRows $d.Accounts)
    $detailed=if($matrix.Count){New-TablePanel 'matrix' 'Controller membership matrix' $matrix @() 'Differences appear first. Present and absent refer to the visible group set for this exact account. Outside scope denotes a different account domain.' -Open}
    $html=@"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>$(HtmlText $pc) | Kavosh Domain Doctor</title><style>$css</style></head><body>
<header><div class="wrap top"><div class="brand">$brand<div><strong>$(HtmlText $Company)</strong><small>Kavosh Domain Doctor &nbsp; / &nbsp; Version $ToolVersion</small></div></div>
<div class="stamp"><b>$(HtmlText $scope)</b><br>Report generated $(HtmlText (Get-UtcString $d.GeneratedUtc))<br>Confidential &middot; Internal IT use</div></div></header>
<div class="hero"><div class="wrap titlebar"><div><div class="over">Domain health report</div><h1>$(HtmlText $pc)</h1><p>$(HtmlText $d.System.Domain) &nbsp; / &nbsp; $(HtmlText $d.System.Windows) &nbsp; / &nbsp; $(HtmlText $d.System.'Console user')</p></div><button id="print">Print full report</button></div></div>
<nav><div class="wrap nav"><a href="#overview">Overview</a><a href="#findings">Findings</a><a href="#controllers">Controllers</a><a href="#replication">Replication</a><a href="#membership">Membership</a><a href="#policy">Group Policy</a><a href="#host">Host &amp; network</a><a href="#logs">Events</a><a href="#coverage">Coverage</a><a href="#actions">Actions</a></div></nav>
<main class="wrap" id="overview">
<div class="stats">$numbers</div>
<div class="pair"><div class="focus"><h2>$(HtmlText $verdict)</h2><p class="note">$fail failed checks &middot; $crit critical findings &middot; $warn warnings</p><ol>$($priorities -join '')</ol></div>
<div class="band"><div class="label">Scope and interpretation</div><h2>$($notRead.Count) unknown &middot; $($skips.Count) skipped</h2><p>$notes</p><p>Event logs &middot; $partialLogs partial / $unknownLogs unknown / $skippedLogs skipped. Drive actions &middot; $driveWarnings warnings / $driveUnknown unknown. Partial stages &middot; $partialStages.</p><br>
<p>Membership compares the same account on each controller in its home domain. A failed read is unknown. A single readable copy cannot prove agreement between servers.</p><br>
<p>Replication is read from the destination for each incoming partner and partition. A dash means no observation. <a href="#coverage">Inspect coverage</a></p></div></div>
<div class="toolbar"><input id="search" type="search" aria-label="Search all tables and findings" placeholder="Search a controller, user, group, event ID or policy">
<select id="level" aria-label="Status filter"><option value="">All statuses</option><option value="bad">Failures and differences</option><option value="warn">Warnings and exclusions</option><option value="unknown">Incomplete or skipped</option><option value="good">Successful observations</option></select>
<button id="clear">Clear</button><button id="open">Expand all</button><button id="close">Collapse all</button><span class="note" id="n" aria-live="polite">All observations</span></div>
<section data-group><details id="findings" class="panel" open><summary>Findings and next steps <span class="count">$($findings.Count)</span></summary>
$(if($cards){$cards -join ''}else{'<p>No finding was generated. See the observations and coverage below.</p>'})</details>
$(New-TablePanel 'investigate' 'Checks requiring review' @($d.Checks | Where-Object Status -in 'WARN','FAIL') @() '' -Open)
$(New-TablePanel 'drift' 'Changes from the selected baseline' $d.Changes @() 'Differences reflect changes in visibility as well as changes in state. Only populated with a baseline.')
</section>
<section data-group id="controllers"><h2 class="section-title">Domain controllers</h2>
$(New-TablePanel 'dc-table' 'Readiness and services' $d.Controllers $controllerCols 'Clock is an estimated offset in seconds. Latency is elapsed LDAP request time, including initial binding where applicable. Initial sync is independent of ongoing replication.' -Open)
$(New-TablePanel 'roles' 'Reported FSMO role owners' $d.Roles @() 'Only observed owners in queried domains are listed.')
$(New-TablePanel 'replication' 'Inbound replication by partner and partition' $d.Replication @() 'Each row is a directed relationship. Confirm timing against site-link schedules. A queue is a snapshot, not a backlog trend.' -Open)
$(New-TablePanel 'dcevents' 'Controller logs, connection errors and DFSR state' $d.DirectoryHealth @() 'Recent warnings and errors are historical evidence. Check for subsequent recovery and review skipped logs.')
</section>
<section data-group id="membership"><h2 class="section-title">Identity and membership</h2>
$detailed
$(New-TablePanel 'expected' 'Expected group membership' $d.ExpectedGroups @() 'For an exact test use -ExpectedUserGroup or -ExpectedComputerGroup. Effective security, primary group, direct links and recorded policy state are separate observations.' -Open)
$(New-TablePanel 'account' 'Account state on each controller' $d.Accounts $accountCols 'Effective memberships are computed security SIDs. Direct counts are visible memberOf links and exclude the primary group. Compare identities before interpreting differences.' -Open)
$(New-TablePanel 'differences' 'Group identifiers and controller lists' $membershipRows @() 'Effective groups use SID keys. Direct links use distinguished names and may also reflect a renamed group. An unreadable controller is never counted as absent.')
$(New-TablePanel 'rsop-groups' 'Directory membership versus policy snapshot' $d.Groups @() 'RSoP reflects the recorded policy context. Well-known and session SIDs can differ from current AD group membership.')
</section>
<section data-group id="policy"><h2 class="section-title">Group Policy</h2>
$(New-TablePanel 'gpos' 'Recorded Group Policy results' $d.Gpos @() 'Invalid XML entries are kept for evidence. A false FilterAllowed flag alone cannot establish WMI denial.' -Open)
$(New-TablePanel 'policy-copies' 'Policy versions and file comparisons' $d.Policies @() 'AD and gpt.ini are read per controller. Content compares Registry.pol, scripts.ini, psscripts.ini, GptTmpl.inf and preference XML, where available.')
$(New-TablePanel 'targeting' 'Item-level targeting' $d.Targeting @() 'PASS means that evaluated conditions matched. Check scope, apply-once history and extension results separately. Intended exclusions are possible.' -Open)
$(New-TablePanel 'extensions' 'Client-side extensions' $d.Extensions @() 'Times are taken directly from the native RSoP XML. These can predate the current scan.')
$(New-TablePanel 'drive-maps' 'Drive map actions recorded by policy' $d.Drives @() 'Read action and precedence together. A successful delete and a successful update can both appear for one letter.')
$(New-TablePanel 'session' 'Connections visible to this process' $d.SessionDrives @() 'UAC, service sessions and alternate user identities affect visibility. These are separate from policy history.')
</section>
<section data-group id="host"><h2 class="section-title">Host and network</h2>
$(New-TablePanel 'identity' 'Computer and session details' $sys @('Property','Value') '' -Open)
$(New-TablePanel 'interfaces' 'Network adapters and DNS configuration' $d.Interfaces @() '' -Open)
$(New-TablePanel 'check-table' 'All health checks' $d.Checks @() 'Includes domain locator, time, trust, name resolution, service state and coverage information.')
$(New-TablePanel 'resources' 'Operating systems and memory' $d.Resources)
$(New-TablePanel 'volumes' 'Local and controller volumes' $d.Volumes)
$(New-TablePanel 'services' 'Service state and startup mode' $d.Services)
$(New-TablePanel 'updates' 'Recently recorded Windows hotfixes' $d.Updates)
$(New-TablePanel 'certificates' 'Machine certificate dates' $d.Certificates @() 'Certificate dates alone do not establish which certificate is bound to a service.')
</section>
<section data-group id="logs"><h2 class="section-title">Windows events</h2>
$(New-TablePanel 'event-summary' 'Event groups by provider and ID' $d.EventSummary @() 'Counts refer to retained evidence and can be limited by log retention and collection caps.' -Open)
$(New-TablePanel 'events' 'Local event details' $d.Events @() 'Original event messages and operating system text are retained in the source language.')
$(New-TablePanel 'channels' 'Event channel coverage' $d.EventLogs)
</section>
<section data-group id="coverage"><h2 class="section-title">Coverage and audit trail</h2>
$(New-TablePanel 'gaps' 'Unknown or omitted checks' @($notRead+$skips) @() 'Unknown means the evidence was insufficient. Skipped checks were omitted by role, request or tool availability.' -Open)
$(New-TablePanel 'stages' 'Collection stages' $d.Stages @() 'Complete refers to execution. Check results may still contain failures.')
$(New-TablePanel 'actions' 'Confirmed repair actions' $d.Actions @() 'A successful command does not confirm recovery. Collect a new report to verify any change.' -Open)
</section></main>
<footer class="wrap subtle"><div class="brand">$brand<strong>$(HtmlText $Company)</strong></div><div><a href="$CompanyUrl">$(HtmlText $CompanyUrl)</a> &nbsp; &middot; &nbsp; <a href="mailto:$CompanyMail">$(HtmlText $CompanyMail)</a></div></footer>
<script>$js</script></body></html>
"@
    Set-Content -LiteralPath $script:ReportPath -Value $html -Encoding UTF8
    $folder=Join-Path $script:ReportDir 'tables'
    [void][IO.Directory]::CreateDirectory($folder)
    Export-DataTables $folder
}
