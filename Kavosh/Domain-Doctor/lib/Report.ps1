function Format-Cell($Value,[string]$Column) {
    $text=[string]$Value
    if([string]::IsNullOrWhiteSpace($text)){return '&mdash;'}
    $safe=HtmlText $text
    if($Column -notlike 'DC / *' -and $Column -notin 'Status','State','Result','Severity','Replication','InitialSync','LDAP','GC','SYSVOL','NETLOGON','Content','Scope','Locked','Enabled','PasswordExpired','Health','Direct','Effective','Primary','Policy'){return $safe}
    $safe=HtmlText (Get-ReportState $text)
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
    if(-not $items.Count){[void]$b.Append("<p>$(Select-Caption 'No records available for this run.' 'رکوردی برای این اجرا در دسترس نیست.')</p></details>");return $b.ToString()}
    if(-not $Columns){$Columns=@($items[0].PSObject.Properties.Name)}
    [void]$b.Append("<div class='scroll' tabindex='0'><table><thead><tr>")
    foreach($col in $Columns){
        $heading=if($col -like 'DC / *'){$col.Substring(5)}else{$col -creplace '([a-z])([A-Z])','$1 $2' -replace '\bUtc\b','UTC' -replace '\bPct\b','%'}
        [void]$b.Append("<th scope='col'>$(HtmlText (Get-ColumnCaption $col $heading))</th>")
    }
    [void]$b.Append('</tr></thead><tbody>')
    foreach($item in $items){
        [void]$b.Append('<tr>')
        foreach($col in $Columns){
            $size=if($col -in 'Message','Detail','Value','Evidence','Evaluation','Group','Partition','DN','GPO','Subject','Before','Now'){" class='wide'"}else{''}
            if($inPersian -and $col -eq 'NextStep' -and $Id -in 'policy-errors','policy-breakdown'){
                $advice=switch -Wildcard ($item.NextStep){
                    'Already exists*' {'وجود شیء قبلی، تکرار آیتم و تفاوت Create و Update را بررسی کنید.'}
                    'Access denied*' {'مجوز خواندن سیاست و دسترسی هویت اجراکننده به مقصد را بررسی کنید.'}
                    'Check the exact*' {'مسیر و نسخهٔ فایل در SYSVOL را بررسی کنید.'}
                    'Check name*' {'نام‌یابی و دسترسی به اشتراک را با هویت مربوط بررسی کنید.'}
                    'Check the referenced*' {'فایل سیاست، دسترسی SYSVOL و همانندسازی را بررسی کنید.'}
                    'Check domain*' {'اتصال به کنترل‌کنندهٔ دامنه را در زمان اعمال سیاست بررسی کنید.'}
                    'Inspect this*' {'آیتم، شرط هدف‌گیری و هویت اجراکننده را بررسی کنید.'}
                    default {'افزونه و پیام اصلی را در همان چرخه بررسی کنید.'}
                }
                [void]$b.Append("<td>$advice</td>")
                continue
            }
            [void]$b.Append("<td$size dir='auto'>$(Format-Cell $item.$col $col)</td>")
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
    foreach($key in 'Checks','Findings','ExpectedGroups','Controllers','Replication','Membership','Policies','Accounts','EventSummary','Changes','Actions','Gpos','PolicyBreakdown','PolicyErrors','PolicyTrace','Targeting','DirectoryHealth','Services','Resources','Volumes','Stages','EventLogs','Events','Groups','Extensions','Drives','SessionDrives','Interfaces','Updates','Certificates','Roles'){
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
    $d['Schema']=2
    $d['Tool']='Kavosh Domain Doctor'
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
    $states=[ordered]@{PASS=0;WARN=0;FAIL=0;UNKNOWN=0;SKIP=0;INFO=0}
    foreach($check in $d.Checks){
        $key=[string]$check.Status
        if($states.Contains($key)){$states[$key]++}else{$states.UNKNOWN++}
    }
    $serverIssues=@($d.Controllers | Where-Object { 'FAIL' -in @($_.Replication,$_.LDAP,$_.InitialSync,$_.SYSVOL,$_.NETLOGON) }).Count
    $limited=$limited -or -not $d.Checks.Count -or ($dcCount -gt $verified) -or $states.UNKNOWN -or $skips.Count
    $pc=$d.System.Computer
    if(-not $pc){$pc='Imported capture'}
    $scope=if($d.Mode -eq 'Simulated example'){'SIMULATED EXAMPLE'}elseif($ReplayPath){'Offline review'}elseif($limited){'Partial coverage'}else{'Live diagnosis'}
    $verdict=if($crit -or $fail -or $serverIssues -or $links.Count -or $diff.Count){'Investigate failed checks'}elseif($warn -or $driveWarnings -or @($d.Checks|Where-Object Status -eq WARN).Count){'Review the warnings'}elseif($limited -or $ReplayPath){'Evidence is incomplete'}else{'No failures in the collected checks'}
    $d['Summary']=[ordered]@{Verdict=$verdict;CheckCounts=$states;ControllerFailures=$serverIssues;LimitedEvidence=[bool]$limited;Controllers=$dcCount;VerifiedLDAP=$verified;FailedPairs=$links.Count;MembershipDifferences=$diff.Count;Critical=$crit;Warnings=$warn;Unknown=$notRead.Count;Skipped=$skips.Count;FailedChecks=$fail;PartialLogs=$partialLogs;UnknownLogs=$unknownLogs;SkippedLogs=$skippedLogs;PartialStages=$partialStages;DriveWarnings=$driveWarnings;UnknownDrives=$driveUnknown}
    $script:ReportPath=Join-Path $script:ReportDir 'GPO-Report.html'
    $d | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $script:ReportDir 'findings.json') -Encoding UTF8
    $jsonHash=(Get-FileHash -LiteralPath (Join-Path $script:ReportDir 'findings.json') -Algorithm SHA256).Hash
    $assets=Join-Path $script:ToolRoot 'assets'
    $logo=[Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $assets 'Kavosh.svg')))
    $css=Get-Content -LiteralPath (Join-Path $assets 'report.css') -Raw -Encoding UTF8
    $js=Get-Content -LiteralPath (Join-Path $assets 'report.js') -Raw -Encoding UTF8
    $js=$js.Replace("`r`n","`n")
    $algo=[Security.Cryptography.SHA256]::Create()
    try{$jsHash=[Convert]::ToBase64String($algo.ComputeHash([Text.Encoding]::UTF8.GetBytes($js)))}finally{$algo.Dispose()}
    $brand="<img src='data:image/svg+xml;base64,$logo' alt='Kavosh'>"
    . (Join-Path $assets 'ReportLanguage.ps1')
    $languageFile=if(Test-Path -LiteralPath "$assets\domain-fa.json"){'domain-fa.json'}else{'fa.json'}
    $translations=[IO.File]::ReadAllText((Join-Path $assets $languageFile)) | ConvertFrom-Json
    foreach($inPersian in $false,$true){
    $language=Select-Caption 'en' 'fa'
    $direction=Select-Caption 'ltr' 'rtl'
    $scopeFa=switch($scope){
        'SIMULATED EXAMPLE' {'نمونهٔ شبیه‌سازی‌شده · SIMULATED EXAMPLE'}
        'Offline review' {'بازخوانی آفلاین'}
        'Partial coverage' {'پوشش ناقص'}
        default {'بررسی زنده'}
    }
    $verdictFa=switch($verdict){
        'Investigate failed checks' {'بررسی‌های ناموفق را پیگیری کنید'}
        'Review the warnings' {'هشدارها را بررسی کنید'}
        'Evidence is incomplete' {'شواهد کامل نیست'}
        default {'در بررسی‌های انجام‌شده خطایی ثبت نشد'}
    }
    $distribution=New-Object Text.StringBuilder
    $legend=New-Object Text.StringBuilder
    $index=0
    foreach($item in $states.GetEnumerator()){
        if($item.Value){
            [void]$distribution.Append("<i class='g$index' style='flex:$($item.Value)'></i>")
            [void]$legend.Append("<span><i class='g$index'></i>$($item.Value) $(HtmlText (Get-ReportState $item.Key))</span>")
        }
        $index++
    }
    $serverRows=foreach($dc in @($d.Controllers | Sort-Object @{Expression={if($_.Replication -eq 'FAIL'){0}elseif($_.LDAP -ne 'PASS'){1}else{2}}},DC | Select-Object -First 8)){
        "<tr><td>$(HtmlText $dc.DC)</td><td>$(Format-Cell $dc.LDAP LDAP)</td><td>$(Format-Cell $dc.SYSVOL SYSVOL)</td><td>$(Format-Cell $dc.NETLOGON NETLOGON)</td><td>$(Format-Cell $dc.Replication Replication)</td></tr>"
    }
    $quick=if($serverRows){
        "<div class='scroll mini' tabindex='0'><table aria-label='$(Select-Caption 'Controller overview' 'نمای کنترل‌کننده‌ها')'><thead><tr><th>$(Select-Caption 'Controller' 'کنترل‌کننده')</th><th>LDAP</th><th>SYSVOL</th><th>Netlogon</th><th>$(Select-Caption 'Replication' 'همانندسازی')</th></tr></thead><tbody>$($serverRows -join '')</tbody></table></div>"
    }else{"<p>$(Select-Caption 'No controller observations. See' 'مشاهده‌ای از کنترل‌کننده‌ها در دسترس نیست.') <a href='#coverage'>$(Select-Caption 'coverage' 'پوشش بررسی‌ها')</a>$(Select-Caption ' for missing data.' ' را ببینید.')</p>"}
    $label=if($dcCount -gt 8){$(Select-Caption "First 8 of $dcCount controllers" "۸ کنترل‌کنندهٔ اول از $dcCount کنترل‌کننده")}else{$(Select-Caption 'Controller overview' 'نمای کنترل‌کننده‌ها')}
    $checkBar=if($d.Checks.Count){"<div class='strip' aria-hidden='true'>$distribution</div><div class='legend'>$legend</div>"}else{"<p>$(Select-Caption 'No diagnostic checks recorded.' 'هیچ بررسی تشخیصی ثبت نشده است.')</p>"}
    $numbers=@(
        New-Stat $(Select-Caption 'Critical findings' 'یافته‌های بحرانی') $crit 'findings' $(if($crit){'alert'}) $crit $findings.Count
        New-Stat $(Select-Caption 'Warnings' 'هشدارها') $warn 'findings' $(if($warn){'caution'}) $warn $findings.Count
        New-Stat $(Select-Caption 'Verified LDAP endpoints' 'کنترل‌کننده‌های تأییدشده با LDAP') $(if($dcCount){"$verified / $dcCount"}else{'&mdash;'}) 'controllers' '' $verified $dcCount
        New-Stat $(Select-Caption 'Failed replication pairs' 'ارتباط‌های ناموفق همانندسازی') $(if($d.Replication.Count){$links.Count}else{'&mdash;'}) 'replication' $(if($links.Count){'alert'}) $links.Count $d.Replication.Count
        New-Stat $(Select-Caption 'Membership differences' 'اختلاف‌های عضویت') $(if($d.Membership.Count){$diff.Count}else{'&mdash;'}) 'membership' $(if($diff.Count){'alert'}) $diff.Count $d.Membership.Count
        New-Stat $(Select-Caption 'Unknown checks' 'بررسی‌های نامعلوم') $notRead.Count 'coverage' $(if($notRead.Count){'caution'}) $notRead.Count $d.Checks.Count
    ) -join ''
    $cards=foreach($f in $findings){
        "<article class='row'>$(Format-Cell $f.Severity Severity)<div><h3>$(HtmlText (Get-ReviewCaption $f Title))</h3><code>$(HtmlText $f.Code)</code><p dir='auto'>$(HtmlText $f.Detail)</p><p class='action'><strong>$(Select-Caption 'Next step' 'گام بعدی')</strong> &nbsp; $(HtmlText (Get-ReviewCaption $f Fix))</p></div></article>"
    }
    $priorities=foreach($f in @($findings|Where-Object Severity -ne Info|Group-Object Code|Sort-Object @{Expression={$sortOrder[$_.Group[0].Severity]}},@{Expression={$_.Count};Descending=$true}|Select-Object -First 4)){
        $sample=$f.Group[0]
        "<li><strong>$(HtmlText (Get-ReviewCaption $sample Title)) $(if($f.Count -gt 1){"($($f.Count))"})</strong><br><span class='note'>$(HtmlText (Get-ReviewCaption $sample Fix))</span></li>"
    }
    if(-not $priorities){
        $priorities=@(foreach($row in @($d.Checks | Where-Object Status -in 'FAIL','WARN','UNKNOWN','SKIP' | Select-Object -First 3)){
            "<li><strong>$(HtmlText $row.Area) / $(HtmlText $row.Check)</strong><span class='note'>$(HtmlText (Get-ReportState $row.Status)) &middot; $(HtmlText $row.Value)</span></li>"
        })
        if(-not $priorities){$priorities=@("<li><strong>$(Select-Caption 'Validate the evidence window' 'زمان شواهد را بررسی کنید')</strong><span class='note'>$(Select-Caption 'Compare the source timestamps with the incident before drawing conclusions. Inspect coverage for omitted evidence.' 'زمان ثبت داده‌ها را با زمان رخداد تطبیق دهید و برای یافتن شواهد ازدست‌رفته، پوشش را بررسی کنید.')</span></li>")}
    }
    $sys=foreach($field in $d.System.Keys){[pscustomobject]@{Property=$field;Value=$d.System[$field]}}
    $controllerCols='DC','Domain','Site','Mode','LDAP','InitialSync','GC','ClockSeconds','SYSVOL','NETLOGON','Replication','Inbound','ConnectionFailures','Queue','FSMO','PortFailures','LatencyMs'
    $accountCols='Account','DC','Status','EffectiveCount','DirectCount','Identity','Enabled','Locked','PasswordExpired','PasswordSetUtc','PasswordExpiryUtc','AccountExpiryUtc','PrimaryGroup','SID','ObjectGuid','DN','ObservedUtc','Detail'
    $notes=if($d.Mode -eq 'Simulated example'){$(Select-Caption 'Synthetic illustration only. This report uses invented servers, groups and events. It describes no live system.' 'این گزارش آموزشی است. سرورها، گروه‌ها و رخدادها ساختگی‌اند و به هیچ سامانهٔ واقعی مربوط نیستند.')}elseif($ReplayPath){$(Select-Caption 'This is a historical review. The collection time belongs to the source files. No live directory, session or server state was checked.' 'این گزارش بازخوانی داده‌های گذشته است. زمان گردآوری متعلق به فایل‌های اصلی است. وضعیت فعلی دایرکتوری، نشست‌ها و سرورها بررسی نشده است.')}else{$(Select-Caption 'This is a point-in-time assessment. Unknown and skipped checks limit the conclusion. Historical events may have recovered.' 'این گزارش وضعیت زمان بررسی را نشان می‌دهد. موارد نامعلوم و بررسی‌نشده نتیجه‌گیری را محدود می‌کنند. ممکن است مشکل ثبت‌شده در گذشته اکنون برطرف شده باشد.')}
    $membershipRows=@($d.Membership|Sort-Object @{Expression={if($_.Status -eq 'DIFFERENT'){0}elseif($_.Status -eq 'PARTIAL'){1}else{2}}},Account,Kind,Group)
    $matrix=@(New-MembershipMatrix $membershipRows $d.Accounts)
    $detailed=if($matrix.Count){New-TablePanel 'matrix' $(Select-Caption 'Controller membership matrix' 'ماتریس عضویت در کنترل‌کننده‌ها') $matrix @() $(Select-Caption 'Differences appear first. Present and absent refer to the visible group set for this exact account. Outside scope denotes a different account domain.' 'اختلاف‌ها ابتدا نمایش داده می‌شوند. عضویت و نبود عضویت فقط به گروه‌های قابل مشاهدهٔ همین حساب مربوط است. خارج از دامنه به دامنهٔ دیگری برای حساب اشاره دارد.') -Open}
    $html=@"
<!doctype html>
<html lang="$language" dir="$direction"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name='kavosh-json-sha256' content='$jsonHash'>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-$jsHash'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>$(HtmlText $pc) | Kavosh Domain Doctor</title><style>$css</style></head><body>
<header><div class="wrap top"><div class="brand">$brand<div><strong>Kavosh Domain Doctor</strong><small>$(HtmlText $Company) &middot; v$ToolVersion</small></div></div>
<div class="stamp"><b>$(Select-Caption "$(HtmlText $scope)" "$(HtmlText $scopeFa)")</b><br>$(HtmlText (Get-UtcString $d.GeneratedUtc)) &middot; $(Select-Caption 'Confidential' 'محرمانه')</div></div></header>
<div class="hero"><div class="wrap titlebar"><div><div class="over">$(Select-Caption 'Domain health report' 'گزارش سلامت دامنه')</div><h1>$(HtmlText $pc)</h1><p>$(HtmlText $d.System.Domain) &nbsp; / &nbsp; $(HtmlText $d.System.Windows) &nbsp; / &nbsp; $(HtmlText $d.System.'Console user')</p></div><div class="tools">$(New-LanguageLink 'GPO-Report.html')<button id="print">$(Select-Caption 'Print full report' 'چاپ گزارش کامل')</button></div></div></div>
<nav><div class="wrap nav"><a href="#overview">$(Select-Caption 'Overview' 'نمای کلی')</a><a href="#findings">$(Select-Caption 'Findings' 'یافته‌ها')</a><a href="#controllers">$(Select-Caption 'Controllers' 'کنترل‌کننده‌ها')</a><a href="#replication">$(Select-Caption 'Replication' 'همانندسازی')</a><a href="#membership">$(Select-Caption 'Membership' 'عضویت')</a><a href="#policy">$(Select-Caption 'Group Policy' 'سیاست گروهی')</a><a href="#host">$(Select-Caption 'Host &amp; network' 'میزبان و شبکه')</a><a href="#logs">$(Select-Caption 'Events' 'رخدادها')</a><a href="#archive">$(Select-Caption 'Log archive' 'آرشیو لاگ')</a><a href="#coverage">$(Select-Caption 'Coverage' 'پوشش')</a><a href="#actions">$(Select-Caption 'Actions' 'اقدام‌ها')</a></div></nav>
<main class="wrap" id="overview">
<div class="stats">$numbers</div>
$(New-ArchiveSummary $d.Archive $d.ImageScan)
<div class="pair"><div class="focus"><div class="label">$(Select-Caption 'Review priorities' 'اولویت‌های بررسی')</div><h2>$(Select-Caption "$(HtmlText $verdict)" "$(HtmlText $verdictFa)")</h2><p class="note">$(Select-Caption "$fail failed checks &middot; $crit critical findings &middot; $warn warnings" "$fail بررسی ناموفق &middot; $crit یافتهٔ بحرانی &middot; $warn هشدار")</p><ol>$($priorities -join '')</ol></div>
<div class="band"><div class="label">$label</div><h2>$(Select-Caption "$verified of $dcCount verified via LDAP" "تأیید $verified از $dcCount کنترل‌کننده با LDAP")</h2>$quick
<div style="margin-top:16px" class="label">$(Select-Caption "Diagnostic checks &middot; $($d.Checks.Count)" "بررسی‌های تشخیصی &middot; $($d.Checks.Count)")</div>$checkBar
<p style="margin-top:12px"><a href="#archive">$(Select-Caption 'Log archive' 'آرشیو لاگ')</a><a href="#coverage">$(Select-Caption 'Inspect coverage' 'جزئیات پوشش')</a>$(Select-Caption " &middot; $partialStages partial stages &middot; $driveWarnings drive warnings" " &middot; $partialStages مرحلهٔ ناقص &middot; $driveWarnings هشدار درایو")</p></div></div>
<p class="note" style="margin-top:12px">$notes</p>
<div class="toolbar"><input id="search" type="search" aria-label="$(Select-Caption 'Search all tables and findings' 'جست‌وجو در همهٔ جدول‌ها و یافته‌ها')" placeholder="$(Select-Caption 'Search a controller, user, group, event ID or policy' 'جست‌وجوی کنترل‌کننده، کاربر، گروه، شناسهٔ رخداد یا سیاست')">
<select id="level" aria-label="$(Select-Caption 'Status filter' 'فیلتر وضعیت')"><option value="">$(Select-Caption 'All statuses' 'همهٔ وضعیت‌ها')</option><option value="bad">$(Select-Caption 'Failures and differences' 'خطاها و اختلاف‌ها')</option><option value="warn">$(Select-Caption 'Warnings and exclusions' 'هشدارها و استثناها')</option><option value="unknown">$(Select-Caption 'Incomplete or skipped' 'ناقص یا بررسی‌نشده')</option><option value="good">$(Select-Caption 'Successful observations' 'مشاهدات موفق')</option></select>
<button id="clear">$(Select-Caption 'Clear' 'پاک کردن')</button><button id="open">$(Select-Caption 'Expand all' 'باز کردن همه')</button><button id="close">$(Select-Caption 'Collapse all' 'بستن همه')</button><span class="note" id="n" aria-live="polite">$(Select-Caption 'All observations' 'همهٔ مشاهدات')</span></div>
<section data-group><details id="findings" class="panel" open><summary>$(Select-Caption 'Findings and next steps ' 'یافته‌ها و گام‌های بعدی ')<span class="count">$($findings.Count)</span></summary>
$(if($cards){$cards -join ''}else{"<p>$(Select-Caption 'No finding was generated. See the observations and coverage below.' 'یافته‌ای ثبت نشد. مشاهدات و پوشش بررسی‌ها را در ادامه ببینید.')</p>"})</details>
$(New-TablePanel 'investigate' $(Select-Caption 'Checks requiring review' 'بررسی‌های نیازمند پیگیری') @($d.Checks | Where-Object Status -in 'WARN','FAIL') @() '' -Open)
$(New-TablePanel 'drift' $(Select-Caption 'Changes from the selected baseline' 'تغییرات نسبت به گزارش مبنا') $d.Changes @() $(Select-Caption 'Differences reflect changes in visibility as well as changes in state. Only populated with a baseline.' 'تغییر ممکن است از تفاوت دسترسی یا تغییر وضعیت ناشی شود. این جدول فقط با گزارش مبنا تکمیل می‌شود.'))
</section>
<section data-group id="controllers"><h2 class="section-title">$(Select-Caption 'Domain controllers' 'کنترل‌کننده‌های دامنه')</h2>
$(New-TablePanel 'dc-table' $(Select-Caption 'Readiness and services' 'آمادگی و سرویس‌ها') $d.Controllers $controllerCols $(Select-Caption 'Clock is an estimated offset in seconds. Latency is elapsed LDAP request time, including initial binding where applicable. Initial sync is independent of ongoing replication.' 'اختلاف ساعت برآوردی و بر حسب ثانیه است. تأخیر، مدت درخواست LDAP و در صورت لزوم اتصال اولیه را شامل می‌شود. همگام‌سازی اولیه از همانندسازی مداوم مستقل است.') -Open)
$(New-TablePanel 'roles' $(Select-Caption 'Reported FSMO role owners' 'دارندگان گزارش‌شدهٔ نقش‌های FSMO') $d.Roles @() $(Select-Caption 'Only observed owners in queried domains are listed.' 'فقط دارندگان مشاهده‌شده در دامنه‌های بررسی‌شده نمایش داده می‌شوند.'))
$(New-TablePanel 'replication' $(Select-Caption 'Inbound replication by partner and partition' 'همانندسازی ورودی به تفکیک شریک و پارتیشن') $d.Replication @() $(Select-Caption 'Each row is a directed relationship. Confirm timing against site-link schedules. A queue is a snapshot, not a backlog trend.' 'هر ردیف یک ارتباط جهت‌دار است. زمان‌ها را با برنامهٔ ارتباط سایت‌ها بسنجید. اندازهٔ صف یک مشاهدهٔ لحظه‌ای است و روند انباشت را نشان نمی‌دهد.') -Open)
$(New-TablePanel 'dcevents' $(Select-Caption 'Controller logs, connection errors and DFSR state' 'لاگ‌های کنترل‌کننده، خطاهای اتصال و وضعیت DFSR') $d.DirectoryHealth @() $(Select-Caption 'Recent warnings and errors are historical evidence. Check for subsequent recovery and review skipped logs.' 'هشدارها و خطاها سابقهٔ گذشته‌اند. بازیابی‌های بعدی و لاگ‌های بررسی‌نشده را نیز ببینید.'))
</section>
<section data-group id="membership"><h2 class="section-title">$(Select-Caption 'Identity and membership' 'هویت و عضویت')</h2>
$detailed
$(New-TablePanel 'expected' $(Select-Caption 'Expected group membership' 'عضویت در گروه‌های مورد انتظار') $d.ExpectedGroups @() $(Select-Caption 'For an exact test use -ExpectedUserGroup or -ExpectedComputerGroup. Effective security, primary group, direct links and recorded policy state are separate observations.' 'برای آزمون دقیق از ‎-ExpectedUserGroup یا ‎-ExpectedComputerGroup استفاده کنید. عضویت امنیتی مؤثر، گروه اصلی، عضویت مستقیم و وضعیت ثبت‌شدهٔ سیاست چهار مشاهدهٔ جداگانه‌اند.') -Open)
$(New-TablePanel 'account' $(Select-Caption 'Account state on each controller' 'وضعیت حساب روی هر کنترل‌کننده') $d.Accounts $accountCols $(Select-Caption 'Effective memberships are computed security SIDs. Direct counts are visible memberOf links and exclude the primary group. Compare identities before interpreting differences.' 'عضویت مؤثر بر اساس شناسه‌های امنیتی محاسبه می‌شود. تعداد مستقیم بر اساس پیوندهای قابل مشاهدهٔ memberOf است و گروه اصلی را شامل نمی‌شود. ابتدا هویت‌ها را تطبیق دهید.') -Open)
$(New-TablePanel 'differences' $(Select-Caption 'Group identifiers and controller lists' 'شناسه‌های گروه و فهرست کنترل‌کننده‌ها') $membershipRows @() $(Select-Caption 'Effective groups use SID keys. Direct links use distinguished names and may also reflect a renamed group. An unreadable controller is never counted as absent.' 'گروه‌های مؤثر با SID و عضویت مستقیم با DN سنجیده می‌شوند. تغییر نام گروه می‌تواند تفاوت ایجاد کند. کنترل‌کنندهٔ غیرقابل خواندن در شمار فاقد عضویت نمی‌آید.'))
$(New-TablePanel 'rsop-groups' $(Select-Caption 'Directory membership versus policy snapshot' 'مقایسهٔ عضویت دایرکتوری با نتیجهٔ ثبت‌شدهٔ سیاست') $d.Groups @() $(Select-Caption 'RSoP reflects the recorded policy context. Well-known and session SIDs can differ from current AD group membership.' 'گزارش RSoP وضعیت هنگام پردازش سیاست را نشان می‌دهد. شناسه‌های شناخته‌شده و شناسه‌های نشست می‌توانند با عضویت کنونی AD متفاوت باشند.'))
</section>
<section data-group id="policy"><h2 class="section-title">$(Select-Caption 'Group Policy' 'سیاست گروهی')</h2>
$(New-TablePanel 'policy-breakdown' $(Select-Caption 'Affected components and latest evidence' 'بخش‌های درگیر و آخرین شواهد') $d.PolicyBreakdown @() $(Select-Caption 'Counts are observations per source. Code 183 indicates an existing object. Check conflicting Create actions before any change.' 'شمار هر منبع جداست. کد ۱۸۳ یعنی شیء از قبل وجود دارد. پیش از تغییر، عملیات Create و موارد تکراری را بررسی کنید.') -Open)
$(New-TablePanel 'policy-errors' $(Select-Caption 'Policy errors and warnings' 'خطاها و هشدارهای سیاست گروهی') $d.PolicyErrors @() $(Select-Caption 'Use Activity to locate the complete saved cycle in PolicyTrace.csv. Blank GPO means no reliable attribution. Native gpresult times may predate this window.' 'برای دیدن چرخهٔ ذخیره‌شده، شناسهٔ فعالیت را در PolicyTrace.csv جست‌وجو کنید. نام خالی یعنی سیاست معینی قابل تشخیص نیست. زمان gpresult ممکن است قدیمی‌تر از بازه باشد.') -Open)
$(New-TablePanel 'policy-trace' $(Select-Caption 'Processing history' 'تاریخچهٔ پردازش سیاست‌ها') @($d.PolicyTrace | Select-Object -Last 100) @() $(Select-Caption 'Up to 100 rows shown. All retained trace rows are in tables/PolicyTrace.csv. Check log archive coverage.' 'حداکثر ۱۰۰ ردیف نمایش داده می‌شود. تمام ردیف‌های استخراج‌شده در tables/PolicyTrace.csv هستند. پوشش آرشیو را بررسی کنید.'))
$(New-TablePanel 'gpos' $(Select-Caption 'Recorded Group Policy results' 'نتایج ثبت‌شدهٔ سیاست گروهی') $d.Gpos @() $(Select-Caption 'Invalid XML entries are kept for evidence. A false FilterAllowed flag alone cannot establish WMI denial.' 'ردیف‌های نامعتبر XML برای استناد حفظ شده‌اند. مقدار منفی FilterAllowed به‌تنهایی رد شدن توسط WMI را اثبات نمی‌کند.') -Open)
$(New-TablePanel 'policy-copies' $(Select-Caption 'Policy versions and file comparisons' 'نسخه‌های سیاست و مقایسهٔ فایل‌ها') $d.Policies @() $(Select-Caption 'AD and gpt.ini are read per controller. Content compares Registry.pol, scripts.ini, psscripts.ini, GptTmpl.inf and preference XML, where available.' 'AD و gpt.ini از هر کنترل‌کننده خوانده می‌شوند. محتوای Registry.pol، scripts.ini، psscripts.ini، GptTmpl.inf و XML تنظیمات ترجیحی در صورت دسترسی مقایسه می‌شود.'))
$(New-TablePanel 'targeting' $(Select-Caption 'Item-level targeting' 'بررسی شرط‌های هر مورد') $d.Targeting @() $(Select-Caption 'PASS means that evaluated conditions matched. Check scope, apply-once history and extension results separately. Intended exclusions are possible.' 'وضعیت PASS یعنی شروط ارزیابی‌شده برقرارند. دامنهٔ اعمال، سابقهٔ اجرای یک‌باره و نتیجهٔ افزونه‌ها را جداگانه بررسی کنید. استثناها می‌توانند عمدی باشند.') -Open)
$(New-TablePanel 'extensions' $(Select-Caption 'Client-side extensions' 'افزونه‌های سمت کاربر و رایانه') $d.Extensions @() $(Select-Caption 'Times are taken directly from the native RSoP XML. These can predate the current scan.' 'زمان‌ها عیناً از XML مربوط به RSoP گرفته شده‌اند و ممکن است پیش از بررسی کنونی باشند.'))
$(New-TablePanel 'drive-maps' $(Select-Caption 'Drive map actions recorded by policy' 'عملیات اتصال درایو ثبت‌شده در سیاست') $d.Drives @() $(Select-Caption 'Read action and precedence together. A successful delete and a successful update can both appear for one letter.' 'عملیات و ترتیب اعمال را با هم بخوانید. حذف موفق و به‌روزرسانی موفق ممکن است هر دو برای یک حرف درایو ثبت شوند.'))
$(New-TablePanel 'session' $(Select-Caption 'Connections visible to this process' 'اتصال‌های قابل مشاهده برای این فرایند') $d.SessionDrives @() $(Select-Caption 'UAC, service sessions and alternate user identities affect visibility. These are separate from policy history.' 'سطح دسترسی UAC، نشست‌های سرویس و هویت اجرا بر دید فرایند اثر دارند. سابقهٔ سیاست را جداگانه ببینید.'))
</section>
<section data-group id="host"><h2 class="section-title">$(Select-Caption 'Host and network' 'میزبان و شبکه')</h2>
$(New-TablePanel 'identity' $(Select-Caption 'Computer and session details' 'مشخصات رایانه و نشست') $sys @('Property','Value') '' -Open)
$(New-TablePanel 'interfaces' $(Select-Caption 'Network adapters and DNS configuration' 'رابط‌های شبکه و پیکربندی DNS') $d.Interfaces @() '' -Open)
$(New-TablePanel 'check-table' $(Select-Caption 'All health checks' 'تمام بررسی‌های سلامت') $d.Checks @() $(Select-Caption 'Includes domain locator, time, trust, name resolution, service state and coverage information.' 'شامل یافتن دامنه، زمان، رابطهٔ اعتماد، نام‌یابی، وضعیت سرویس‌ها و پوشش بررسی‌ها است.'))
$(New-TablePanel 'resources' $(Select-Caption 'Operating systems and memory' 'سیستم‌عامل و حافظه') $d.Resources)
$(New-TablePanel 'volumes' $(Select-Caption 'Local and controller volumes' 'فضای ذخیره‌سازی محلی و کنترل‌کننده‌ها') $d.Volumes)
$(New-TablePanel 'services' $(Select-Caption 'Service state and startup mode' 'وضعیت سرویس‌ها و نحوهٔ راه‌اندازی') $d.Services)
$(New-TablePanel 'updates' $(Select-Caption 'Recently recorded Windows hotfixes' 'اصلاحیه‌های اخیر ثبت‌شدهٔ ویندوز') $d.Updates)
$(New-TablePanel 'certificates' $(Select-Caption 'Machine certificate dates' 'تاریخ گواهی‌های رایانه') $d.Certificates @() $(Select-Caption 'Certificate dates alone do not establish which certificate is bound to a service.' 'از روی تاریخ به‌تنهایی نمی‌توان مشخص کرد سرویس از کدام گواهی استفاده می‌کند.'))
</section>
<section data-group id="logs"><h2 class="section-title">$(Select-Caption 'Windows events' 'رخدادهای ویندوز')</h2>
$(New-TablePanel 'audit' $(Select-Caption 'Log clearing and account activity' 'پاک شدن لاگ و تغییرات حساب‌ها') $d.Archive.Audit @('UTC','Host','EventID','Action','Outcome','Actor','ActorDomain','ActorSID','LogonID','Target','TargetDomain','TargetSID','MemberSID','PreviousName','NewName','Channel','RecordID','Provider') $(Select-Caption 'The actor is the recorded security principal. Confirm session and SID before attributing an action. This view is bounded. Review Audit-Security.csv and Audit-System.csv for all extracted rows.' 'عامل، هویت ثبت‌شده در رخداد است. پیش از انتساب به یک شخص، شناسه و نشست را تطبیق دهید. فهرست کامل رکوردهای استخراج‌شده در فایل‌های Audit-Security.csv و Audit-System.csv است.') -Open)
$(New-TablePanel 'archive' $(Select-Caption 'Archive files, dates and retention' 'فایل‌های آرشیو و پوشش زمانی') $d.Archive.Entries @('Host','Channel','State','Records','HistoryHours','OldestAvailableUtc','NewestAvailableUtc','FromUtc','ToUtc','SavedFromUtc','FirstSavedUtc','LastSavedUtc','Format','File','Bytes','RawBytes','Detail','SHA256','RawSHA256') $(Select-Caption 'UTC. Visible history is measured on the live source. SavedFromUtc is the export filter start. Compare the ZIP inventory with Archive.json. Unknown timestamps are not zero.' 'زمان‌ها به وقت UTC است. گستره از اولین و آخرین رکورد قابل مشاهده در منبع به دست می‌آید. آغاز فیلتر ذخیره، تاریخ اولین رکورد نیست. فهرست ZIP را با Archive.json تطبیق دهید. زمان نامشخص را صفر فرض نکنید.'))
$(New-TablePanel 'image-scan' $(Select-Caption 'Process image inspection' 'بررسی فایل‌های پردازش') $d.ImageScan @('Depth','State','Targets','Associations','Detections','Unconfirmed','Scanner','PreparedUTC','Stale','Exit','Detail') $(Select-Caption 'See Images/ProcessImages.csv for PID, file and SHA-256. Counts of associations include shared modules. A disk scan cannot verify running memory. An empty table means no completed run was reported.' 'در فایل Images/ProcessImages.csv شناسهٔ پردازش، مسیر و هش ثبت شده است. ماژول مشترک ممکن است به چند پردازش مربوط باشد. اسکن فایل وضعیت حافظه را اثبات نمی‌کند. جدول خالی یعنی اجرای تکمیل‌شده‌ای گزارش نشده است.'))
$(New-TablePanel 'signatures' $(Select-Caption 'Image signatures' 'امضای فایل‌های پردازش') $d.ImageScan.Signatures @('Result','Path','Issuer','SHA256','Detail') $(Select-Caption 'Issuer shows the signing subject. A valid signature does not establish safety. Match files to processes in ProcessImages.csv.' 'ستون ناشر، هویت امضاکننده را نشان می‌دهد. امضای معتبر سلامت فایل را تضمین نمی‌کند. برای تطبیق پردازش و فایل به ProcessImages.csv مراجعه کنید.'))
$(New-TablePanel 'event-summary' $(Select-Caption 'Event groups by provider and ID' 'رخدادها به تفکیک ارائه‌دهنده و شناسه') $d.EventSummary @() $(Select-Caption 'Counts refer to retained evidence and can be limited by log retention and collection caps.' 'شمارش به شواهد موجود محدود است. مدت نگهداری لاگ و سقف گردآوری می‌توانند آن را کاهش دهند.') -Open)
$(New-TablePanel 'events' $(Select-Caption 'Local event details' 'جزئیات رخدادهای محلی') $d.Events @() $(Select-Caption 'Original event messages and operating system text are retained in the source language.' 'پیام رخداد و متن سیستم‌عامل برای حفظ دقت به زبان اصلی نگه داشته شده‌اند.'))
$(New-TablePanel 'channels' $(Select-Caption 'Event channel coverage' 'پوشش کانال‌های رخداد') $d.EventLogs)
</section>
<section data-group id="coverage"><h2 class="section-title">$(Select-Caption 'Coverage and audit trail' 'پوشش بررسی‌ها و سوابق اجرا')</h2>
<p class="note">$(Select-Caption "Log samples &middot; $partialLogs partial / $unknownLogs unknown / $skippedLogs skipped. Drive actions &middot; $driveWarnings warnings / $driveUnknown unknown. A single readable copy cannot prove agreement across controllers." "نمونه‌های لاگ &middot; ناقص $partialLogs / نامعلوم $unknownLogs / بررسی‌نشده $skippedLogs. عملیات درایو &middot; هشدار $driveWarnings / نامعلوم $driveUnknown. خواندن یک نسخه برای اثبات یکسان بودن همهٔ کنترل‌کننده‌ها کافی نیست.")</p>
$(New-TablePanel 'gaps' $(Select-Caption 'Unknown or omitted checks' 'بررسی‌های نامعلوم یا کنارگذاشته‌شده') @($notRead+$skips) @() $(Select-Caption 'Unknown means the evidence was insufficient. Skipped checks were omitted by role, request or tool availability.' 'نامعلوم یعنی شواهد کافی نیست. برخی بررسی‌ها به دلیل نقش، درخواست کاربر یا در دسترس نبودن ابزار انجام نشده‌اند.') -Open)
$(New-TablePanel 'stages' $(Select-Caption 'Collection stages' 'مراحل گردآوری') $d.Stages @() $(Select-Caption 'Complete refers to execution. Check results may still contain failures.' 'وضعیت کامل به اجرای مرحله مربوط است. نتیجهٔ بررسی‌ها همچنان ممکن است خطا داشته باشد.'))
$(New-TablePanel 'actions' $(Select-Caption 'Confirmed repair actions' 'اقدام‌های اصلاحی تأییدشده') $d.Actions @() $(Select-Caption 'A successful command does not confirm recovery. Collect a new report to verify any change.' 'موفقیت دستور، رفع مشکل را تأیید نمی‌کند. برای سنجش تغییر، گزارش تازه بگیرید.') -Open)
</section></main>
<footer class="wrap subtle"><div class="brand">$brand<strong>$(HtmlText $Company)</strong></div><div><a href="$CompanyUrl">$(HtmlText $CompanyUrl)</a> &nbsp; &middot; &nbsp; <a href="mailto:$CompanyMail">$(HtmlText $CompanyMail)</a></div></footer>
<script>$js</script></body></html>
"@
    $script:PersianReportPath=Join-Path $script:ReportDir 'GPO-Report.fa.html'
    $pagePath=Select-Caption $script:ReportPath $script:PersianReportPath
    Set-Content -LiteralPath $pagePath -Value $html -Encoding UTF8
    }
    $folder=Join-Path $script:ReportDir 'tables'
    [void][IO.Directory]::CreateDirectory($folder)
    Export-DataTables $folder
}
