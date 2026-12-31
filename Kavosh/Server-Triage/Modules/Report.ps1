# Kavosh Server Triage | KIRP 2.8.0
function EncodeHtml($value){[Net.WebUtility]::HtmlEncode([string]$value)}

function Grid($Id,$Title,$Items,$Columns,$Hint,[switch]$Open){
 $rows=@($Items|Where-Object {$null -ne $_})
 $toggle=if($Open -and $rows.Count){' open'}else{''}
 $html.WriteLine("<details class='panel' id='$Id'$toggle><summary>$(EncodeHtml $Title) <span class='count'>$(if($Id -in 'update-state','catalog-info'){Select-Caption 'Source' 'منبع'}else{$rows.Count})</span></summary>")
 if($Hint){$html.WriteLine('<p>'+(EncodeHtml $Hint)+'</p>')}
 if(!$rows.Count){$html.WriteLine("<p>$(Select-Caption 'No observations available for this run.' 'مشاهده‌ای برای این اجرا در دسترس نیست.')</p></details>");return}
 $html.WriteLine("<div class='scroll' tabindex='0'><table><thead><tr>")
 foreach($col in $Columns){$html.WriteLine("<th scope='col'>"+(EncodeHtml (Get-ColumnCaption $col ($col -creplace '([a-z])([A-Z])','$1 $2')))+'</th>')}
 $html.WriteLine('</tr></thead><tbody>')
 foreach($item in $rows){
  $html.WriteLine('<tr>')
  foreach($col in $Columns){
   $cell=EncodeHtml $item.$col
   if($inPersian -and $Id -eq 'updates' -and $col -eq 'Decision'){
    $cell=switch($item.Decision){
     Candidate {'نامزد بررسی پیش‌نیازها'}
     Policy {'سیاست سازمان و وضعیت اختیاری بررسی شود'}
     Rescan {'بازبینی پس از راه‌اندازی مجدد'}
     Review {'بررسی تداخل یا شناسه'}
     default {'نامشخص'}
    }
   }
   if($Id -eq 'updates' -and $col -eq 'Catalog'){
    $cell=@(foreach($kb in ($item.KB -split ', ')){
     if($kb -cmatch '^KB[0-9]{4,10}$'){"<a target='_blank' rel='noopener noreferrer' href='https://www.catalog.update.microsoft.com/Search.aspx?q=$kb'>$kb</a>"}
    }) -join ' | '
   }
   if($inPersian -and $Id -eq 'verification' -and $col -eq 'Result'){
    $cell=switch($item.Result){
     'Still offered' {'همچنان پیشنهاد می‌شود'}
     'Installed record' {'سابقهٔ نصب موجود است'}
     'Installed record, restart pending' {'سابقهٔ نصب موجود است و سیستم نیاز به راه‌اندازی مجدد دارد'}
     'Not offered, installation unconfirmed' {'پیشنهاد نشده، نصب تأیید نشد'}
     default {'نامشخص'}
    }
   }
   if($Id -eq 'config' -and $col -eq 'NextStep'){$cell=EncodeHtml $advice[$item.NextStep]}
   if($Id -eq 'review' -and $col -in 'Title','NextStep'){$cell=EncodeHtml (Get-ReviewCaption $item $col)}
   if($Id -eq 'review' -and $col -eq 'Evidence' -and $inPersian){$cell=EncodeHtml $reviewFacts[$item.Code]}
   if($col -in 'State','Priority'){
    $cell=EncodeHtml (Get-ReportState $item.$col)
    $tone=switch -CaseSensitive ([string]$item.$col){
     'OK' {'good'} 'REVIEW' {'bad'} 'ERROR' {'bad'} 'High' {'bad'} 'PARTIAL' {'warn'} 'Review' {'warn'}
     'SKIP' {'unknown'} 'EMPTY' {'unknown'} default {''}
    }
    $cell="<span class='tag $tone'>$cell</span>"
   }
   $size=if($col -in 'Detail','Evidence','NextStep','Source','Event'){" class='wide'"}else{''}
   $direction='auto'
   if($col -match 'UTC$|^StartTime$'){$direction='ltr';$size=" class='stampcell'"}
   elseif($col -in 'Path','Object','SHA256','Log','ErrorLog','ActivityLog','Channel'){$direction='ltr';$size=" class='pathcell'"}
   $html.WriteLine("<td$size dir='$direction'>$cell</td>")
  }
  $html.WriteLine('</tr>')
 }
 $html.WriteLine('</tbody></table></div></details>')
}
function New-ReviewItem($Priority,$Code,$Title,$Evidence,$NextStep){
 [pscustomobject][ordered]@{Priority=$Priority;Code=$Code;Title=$Title;Evidence=$Evidence;NextStep=$NextStep}
}
function New-ServerStat($Label,$Value,$Link,$Tone,$Count,$Total){
 $width=if($Total -gt 0){[math]::Min(100,[math]::Round(100*$Count/$Total))}else{0}
 $bar=if($Total -gt 0){"<div class='bar'><i style='width:$width%'></i></div>"}
 "<a class='stat $Tone' href='#$Link'><b>$(EncodeHtml $Value)</b>$(EncodeHtml $Label)$bar</a>"
}
function Get-ProtectionEvidence($RootDir){
 function rowsFrom($relative){
  $file=Join-Path $RootDir $relative
  if([io.file]::Exists($file)){
   foreach($line in [io.file]::ReadLines($file)){
    if($line.Trim()){try{$line|ConvertFrom-Json -ErrorAction Stop}catch{$issues.Add($relative)}}
   }
  }
 }
 function stamp($v){
  if($v -is [datetime]){return $v.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')}
  if([string]$v -match '^/Date\((-?\d+)'){return ([datetime]'1970-01-01').AddMilliseconds([long]$Matches[1]).ToString('yyyy-MM-dd HH:mm:ss')}
  return [string]$v
 }
 $issues=[collections.generic.list[string]]::new()
 $build=rowsFrom '01_System\Build.txt'|Select-Object -First 1
 $version=if($build.CurrentBuild -and $null -ne $build.UBR){"$($build.CurrentBuild).$($build.UBR)"}
 $hotfixes=@(rowsFrom '05_Software\Hotfixes.txt'|Select-Object HotFixID,Description,InstalledBy,@{n='InstalledOn';e={if($_.InstalledOn.DateTime){$_.InstalledOn.DateTime}else{stamp $_.InstalledOn}}})
 $history=@(rowsFrom '05_Software\UpdateHistory.txt'|Select-Object -First 100|ForEach-Object {
  $kb=if($_.Title -match '\bKB[0-9]{4,10}\b'){$Matches[0]}else{''}
  $action=switch([int]$_.Operation){1{'Install'} 2{'Uninstall'} default{'Unknown'}}
  $result=switch([int]$_.ResultCode){2{'Succeeded'} 3{'With errors'} 4{'Failed'} 5{'Aborted'} default{'Unknown'}}
  [pscustomobject]@{UTC=stamp $_.Date;KB=$kb;Title=$_.Title;Operation=$action;Result=$result;HResult=$_.HResult;HotFixRecord=if($kb -and $kb -in $hotfixes.HotFixID){'Listed'}else{'Unconfirmed'}}
 })
 $services=@(rowsFrom '05_Software\Services.txt'|Where-Object Name -in 'WinDefend','WdNisSvc','Sense','MsMpSvc'|Select-Object Name,State,StartMode)
 $defender=@(rowsFrom '04_Security\Defender.txt'|Select-Object AMProductVersion,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureVersion,IsTamperProtected,@{n='SignatureUTC';e={stamp $_.AntivirusSignatureLastUpdated}},@{n='QuickScanUTC';e={stamp $_.QuickScanEndTime}},@{n='FullScanUTC';e={stamp $_.FullScanEndTime}})
 $detections=@(rowsFrom '04_Security\Detections.txt'|Select-Object -First 100|ForEach-Object {
  [pscustomobject]@{UTC=stamp $_.InitialDetectionTime;ThreatID=$_.ThreatID;ActionSuccess=$_.ActionSuccess;Process=$_.ProcessName;Resources=$_.Resources -join ' | '}
 })
 $tools=@(rowsFrom '04_Security\MicrosoftScannerLogs.txt')
 [pscustomobject]@{Endpoint=@(rowsFrom '04_Security\Endpoint.txt');Build=$version;Hotfixes=$hotfixes;History=$history;Services=$services;Defender=$defender;Detections=$detections;ScannerLogs=$tools;ParseIssues=@($issues|Sort-Object -Unique)}
}
function Publish([switch]$Simulated) {
 $csv=@{Encoding='UTF8'}
 if($PSVersionTable.PSVersion.Major -lt 6){$csv.NoTypeInformation=$true}
 $status | Export-Csv -LiteralPath (Join-Path $root 'Coverage.csv') @csv
 $summary=@(foreach($key in ($counts.Keys | Sort-Object)){[pscustomobject]@{Event=$key;Count=$counts[$key]}})
 $daily=@($activity.Values | Sort-Object DateUtc)
 if($daily.Count){$daily | Export-Csv -LiteralPath "$root\DailyActivity.csv" @csv}
 $selected=[long]($summary|Measure-Object -Property Count -Sum).Sum
 $decoded=[long]($daily|Measure-Object -Property Selected -Sum).Sum
 $cleared=[long]($daily|Measure-Object -Property AuditClears -Sum).Sum
 $failed=[long]($daily|Measure-Object -Property FailedLogons -Sum).Sum
 $ok=@($status | Where-Object State -eq OK).Count
 $gaps=@($status | Where-Object {$_.State -in 'ERROR','PARTIAL'}).Count
 $skipped=@($status | Where-Object State -eq SKIP).Count
 $empty=@($status | Where-Object State -eq EMPTY).Count
 $security=@($status | Where-Object {$_.Source -eq '08_Timeline/Security' -and $_.State -eq 'OK'}).Count -gt 0
 if($archive){
  $secLog=$archive.Entries|Where-Object Channel -eq 'Security'|Select-Object -First 1
  if(!$secLog -or $secLog.State -ne 'OK' -or !$secLog.OldestAvailableUtc -or $secLog.OldestAvailableUtc -gt $secLog.FromUtc){$security=$false}
 }
 $signals=@(if($indicators){$indicators.Values|Sort-Object LatestUtc -Descending})
 if($signals.Count){$signals|Export-Csv -LiteralPath "$root\08_Timeline\Indicators.csv" @csv}
 $review=@(
  if($signals.Count){New-ReviewItem Review INDICATORS 'Correlate forensic signals' "$($signals.Count) rule and source groups." 'Check the referenced EVTX record and authorized change history. Signals are not proof of intrusion.'}
  if($scanReview){
   New-ReviewItem High SCAN_REVIEW 'Review scanner output' "$scanReview runs need attention. See 09_Scan/Runs.csv and 09_Scan/Images when present." 'Check both logs for each run. Separate a detection from a scan error before deciding on containment.'
  }
  if($cleared){
   New-ReviewItem High LOG_CLEAR 'Validate recorded log clearing' "$cleared selected records for Security 1102 or System 104." 'Confirm the channel, UTC and record ID against change records and an independent log source.'
  }
  if(!$security){
   New-ReviewItem Review SECURITY_LIMIT 'Security timeline is limited' 'No complete, nonempty Security timeline was recorded.' 'Read Coverage.csv and the original EVTX. Logon totals may be missing or partial.'
  }
  if($gaps){
   New-ReviewItem Review EVIDENCE_GAP 'Resolve evidence gaps' "Coverage.csv shows $gaps incomplete source checks." 'Review the affected sources before relying on counts. Preserve the existing case if you collect again.'
  }
  if($leads.Count){
   New-ReviewItem Review PATH_REVIEW 'Check unusual paths' "$($leads.Count) paths in 09_Scan/ReviewLeads.txt." 'Compare file identity and ownership with approved applications. A path alone is insufficient.'
  }
  if($failed){
   New-ReviewItem Info FAILED_LOGONS 'Correlate unsuccessful logons' "$failed selected Security 4625 records." 'Compare account, status, logon type and source against expected traffic and subsequent successful logons.'
  }
  if($skipped -or $empty){
   New-ReviewItem Info LIMITED_SOURCES 'Account for missing observations' "$skipped skipped and $empty empty sources." 'Confirm role applicability, event retention and audit settings before interpreting absence.'
  }
  if(!$gaps -and !$scanReview -and !$cleared -and $security){
   New-ReviewItem Info CHECK_SCOPE 'Check the collection window' "$selected selected records across $($daily.Count) observed UTC dates." 'Compare the requested window with retention and the host clock. Confirm the manifest on a trusted workstation.'
  }
 )
 $review | Export-Csv -LiteralPath "$root\Review.csv" @csv
 $heading="$machine | $($os.Caption) | $($os.Version) build $($os.BuildNumber)"
 $period="Requested event window (UTC): $from to $to. Snapshots taken after window end."
 $warning='Counts refer to selected records only. Missing logs, audit settings, retention and clock offset can affect results. No automated compromise verdict.'
 $protection=Get-ProtectionEvidence $root
 $securityReport=Get-SecuritySummary
 $summaryData=[ordered]@{
  ProtectionEvidence=$protection
  Indicators=$signals
  NotableEvents=@(if($observations){$observations.Values|Sort-Object LatestUtc -Descending})
  Maintenance=$maintenance;Archive=$archive;ImageScan=$imageResult
  Tool='KIRP';Computer=$machine;SuiteCase=$SuiteCase;DisplayName='Kavosh Server Triage';Version=$toolVersion;Schema=2;Case=$caseId;Mode=$Mode;EnginePreference=$Engine;Simulated=[bool]$Simulated
  StartUtc=$started.ToString('o');FromUtc=$from;ToUtc=$to;Days=$Days
  FailedOrPartial=$gaps;Skipped=$skipped;Empty=$empty;SuccessfulSources=$ok;SourceRows=$status.Count
  ScannerReviews=$scanReview;ScannerRuns=@($runs);EventCounts=$summary;Notes=@($notes)
  SecurityReview=$securityReport;SelectedRecords=$selected;DailyActivity=$daily;DayTotalsMatch=($selected -eq $decoded);SecurityTimelineCompleteAndNonempty=$security;Review=$review
  PlannedExitCode=$exitStatus;Limitations=$warning
 }
 [IO.File]::WriteAllText((Join-Path $root 'Summary.json'),(ConvertTo-Json -InputObject $summaryData -Depth 6),$utf)
 $jsonHash=Digest (Join-Path $root 'Summary.json')
 $assets=Join-Path $base 'assets'
 $css=[IO.File]::ReadAllText("$assets\report.css")
 $js=[IO.File]::ReadAllText("$assets\report.js").Replace("`r`n","`n")
 $logo=[Convert]::ToBase64String([IO.File]::ReadAllBytes("$assets\Kavosh.svg"))
 $sha=[Security.Cryptography.SHA256]::Create()
 try{$jsHash=[Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($js)))}finally{$sha.Dispose()}
 . (Join-Path $assets 'ReportLanguage.ps1')
 $translations=[IO.File]::ReadAllText((Join-Path $assets 'fa.json')) | ConvertFrom-Json
 foreach($inPersian in $false,$true){
 $language=Select-Caption 'en' 'fa'
 $direction=Select-Caption 'ltr' 'rtl'
 $reviewFacts=@{
   SCAN_REVIEW="$scanReview اجرا نیاز به بررسی دارد. فایل Runs.csv و پوشهٔ Images را در 09_Scan ببینید."
   LOG_CLEAR="$cleared رخداد منتخب با شناسهٔ 1102 در Security یا 104 در System ثبت شده است."
   SECURITY_LIMIT='خط زمانی کامل و غیرخالی از کانال Security ثبت نشده است.'
   EVIDENCE_GAP="در Coverage.csv تعداد $gaps بررسی ناقص ثبت شده است."
   PATH_REVIEW="در 09_Scan/ReviewLeads.txt تعداد $($leads.Count) مسیر ثبت شده است."
   FAILED_LOGONS="$failed رخداد منتخب با شناسهٔ 4625 در کانال Security ثبت شده است."
   LIMITED_SOURCES="$skipped منبع بررسی نشده و $empty منبع خالی است."
   CHECK_SCOPE="$selected رکورد منتخب در $($daily.Count) روز به وقت UTC ثبت شده است."
 }
 $stamp=if($simulated){$(Select-Caption 'SIMULATED EXAMPLE' 'نمونهٔ شبیه‌سازی‌شده · SIMULATED EXAMPLE')}else{$(Select-Caption 'Confidential evidence' 'شواهد محرمانه')}
 $label=if($scanReview){$(Select-Caption 'Scanner review required' 'نتیجهٔ اسکن را بررسی کنید')}elseif($gaps -or !$security){$(Select-Caption 'Evidence requires review' 'شواهد نیاز به بررسی دارند')}elseif($cleared){$(Select-Caption 'Review log history' 'سابقهٔ لاگ‌ها را بررسی کنید')}else{$(Select-Caption 'Verify scope and integrity' 'دامنه و صحت گردآوری را تأیید کنید')}
 $scanValue=if($Mode -eq 'Evidence'){$(Select-Caption 'Off' 'خاموش')}else{$runs.Count}
 $metrics=@(
  New-ServerStat $(Select-Caption 'Selected events' 'رخدادهای منتخب') $selected 'counts' '' 0 0
  New-ServerStat $(Select-Caption 'Sources marked OK' 'منابع با وضعیت موفق') "$ok / $($status.Count)" 'coverage' '' $ok $status.Count
  New-ServerStat $(Select-Caption 'Failed or partial' 'ناموفق یا ناقص') $gaps 'coverage' $(if($gaps){'alert'}) $gaps $status.Count
  New-ServerStat $(Select-Caption 'Skipped sources' 'منابع بررسی‌نشده') $skipped 'coverage' $(if($skipped){'caution'}) $skipped $status.Count
  New-ServerStat $(Select-Caption 'Empty sources' 'منابع خالی') $empty 'coverage' $(if($empty){'caution'}) $empty $status.Count
  New-ServerStat $(Select-Caption 'General scans' 'اسکن‌های عمومی') $scanValue 'scans' $(if($scanReview){'alert'}) 0 0
 ) -join ''
 $priority=foreach($item in ($review | Select-Object -First 3)){
  "<li><strong>$(EncodeHtml (Get-ReviewCaption $item Title))</strong><span class='note'>$(EncodeHtml (Select-Caption $item.Evidence $reviewFacts[$item.Code])) $(EncodeHtml (Get-ReviewCaption $item NextStep))</span></li>"
 }
 $plot=@($daily | Select-Object -Last 21)
 $chart=if($plot.Count){
  $max=($plot|Measure-Object -Property Selected -Maximum).Maximum
  $bars=foreach($day in $plot){
   $ht=[math]::Max(2,[math]::Round(100*$day.Selected/$max))
   $pct=[math]::Round(100*$day.FailedLogons/$day.Selected)
   $tip=EncodeHtml $(Select-Caption "$($day.DateUtc) UTC - $($day.Selected) selected, $($day.FailedLogons) failed logons" "$($day.DateUtc) UTC - منتخب $($day.Selected)، ورود ناموفق $($day.FailedLogons)")
   "<span role='img' title='$tip' aria-label='$tip' style='height:$ht%'><b style='height:$pct%'></b></span>"
  }
  "<div class='sparks'>$($bars -join '')</div><div class='ends'><span>$(EncodeHtml $plot[0].DateUtc)</span><span>$(Select-Caption "Peak $max" "اوج $max")</span><span>$(EncodeHtml $plot[-1].DateUtc)</span></div><div class='legend'><span><i class='g0'></i>$(Select-Caption 'Other selected events' 'سایر رخدادهای منتخب')</span><span><i class='g2'></i>$(Select-Caption 'Failed logons' 'ورودهای ناموفق')</span></div><p style='margin-top:12px'>$(Select-Caption "Latest $($plot.Count) dates with selected records. Dates without observations are omitted. " "آخرین $($plot.Count) روز دارای رکورد منتخب. روزهای بدون مشاهده نمایش داده نمی‌شوند. ")<a href='#daily'>$(Select-Caption 'View all dates' 'نمایش همهٔ تاریخ‌ها')</a></p>"
 }else{"<p>$(Select-Caption 'No selected events to plot. Check the original logs and source coverage.' 'رخداد منتخبی برای رسم نمودار وجود ندارد. اصل لاگ‌ها و پوشش منابع را بررسی کنید.')</p>"}
 $html=Writer (Join-Path $root (Select-Caption 'Report.html' 'Report.fa.html'))
 try{
 $html.WriteLine(@"
<!doctype html>
<html lang="$language" dir="$direction"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name='kavosh-json-sha256' content='$jsonHash'>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-$jsHash'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>$(EncodeHtml $machine) | Kavosh Server Triage</title><style>$css</style></head><body>
<header><div class="wrap top"><div class="brand"><img src="data:image/svg+xml;base64,$logo" alt="Kavosh"><div><strong>Kavosh Server Triage</strong><small>$(EncodeHtml $brand) &middot; v$toolVersion</small></div></div>
<div class="stamp"><b>$stamp</b><br>$(EncodeHtml $caseId)</div></div></header>
<div class="hero"><div class="wrap titlebar"><div><div class="over">$(Select-Caption "Windows Server &nbsp; / &nbsp; $(EncodeHtml $Mode) mode" "ویندوز سرور &nbsp; / &nbsp; حالت $(EncodeHtml $Mode)")</div><h1>$(EncodeHtml $machine)</h1><p>$(Select-Caption "$(EncodeHtml $os.Caption) &nbsp; / &nbsp; Build $(EncodeHtml $os.BuildNumber) &nbsp; / &nbsp; $Days days requested" "$(EncodeHtml $os.Caption) &nbsp; / &nbsp; ساخت $(EncodeHtml $os.BuildNumber) &nbsp; / &nbsp; بازهٔ درخواستی $Days روز")</p></div><div class="tools">$(New-LanguageLink 'Report.html')<button id="print">$(Select-Caption 'Print full report' 'چاپ گزارش کامل')</button></div></div></div>
<nav><div class="wrap nav"><a href="#overview">$(Select-Caption 'Overview' 'نمای کلی')</a><a href="#review">$(Select-Caption 'Review' 'پیگیری')</a><a href="#updates">$(Select-Caption 'Updates' 'وصله‌ها')</a><a href="#access">$(Select-Caption 'Access' 'دسترسی‌ها')</a><a href="#accounts">$(Select-Caption 'Logons' 'ورودها')</a><a href="#tasks">$(Select-Caption 'Scheduled tasks' 'وظایف زمان‌بندی‌شده')</a><a href="#daily">$(Select-Caption 'Activity' 'فعالیت')</a><a href="#counts">$(Select-Caption 'Event counts' 'شمار رخدادها')</a><a href="#latest">$(Select-Caption 'Recent records' 'آخرین رکوردها')</a><a href="#scans">$(Select-Caption 'Scanners' 'اسکنرها')</a><a href="#roles">$(Select-Caption 'Server roles' 'نقش‌های سرور')</a><a href="#archive">$(Select-Caption 'Log archive' 'آرشیو لاگ')</a><a href="#coverage">$(Select-Caption 'Coverage' 'پوشش')</a></div></nav>
<main id="overview" class="wrap"><div class="stats">$metrics</div>
$(New-ArchiveSummary $archive $imageResult)
<div class="pair"><div class="focus"><div class="label">$(Select-Caption 'Review priorities' 'اولویت‌های بررسی')</div><h2>$label</h2><p>$(Select-Caption "$($review.Count) review items &middot; Scanner reviews $scanReview" "$($review.Count) مورد برای پیگیری &middot; $scanReview اسکن نیازمند بررسی")</p><ol>$($priority -join '')</ol></div>
<div class="band"><div class="label">$(Select-Caption 'Selected activity &middot; UTC' 'فعالیت منتخب &middot; UTC')</div><h2>$(Select-Caption "$selected records across $($daily.Count) dates" "$selected رکورد در $($daily.Count) روز")</h2>$chart</div></div>
<p class="note" style="margin-top:12px">$(Select-Caption "$(EncodeHtml $period) $(EncodeHtml $warning)" "بازهٔ درخواستی از <bdi>$(EncodeHtml $from)</bdi> تا <bdi>$(EncodeHtml $to)</bdi> به وقت UTC است. وضعیت لحظه‌ای پس از این بازه ثبت شد. شمارش فقط رکوردهای منتخب را در بر می‌گیرد. کمبود لاگ، تنظیمات ممیزی، نگهداری و اختلاف ساعت بر نتیجه اثر می‌گذارند. این ابزار دربارهٔ نفوذ حکم قطعی نمی‌دهد.")</p>
<div class="toolbar"><input id="search" type="search" aria-label="$(Select-Caption 'Search all tables' 'جست‌وجو در تمام جدول‌ها')" placeholder="$(Select-Caption 'Search a source, event ID, channel, account or action' 'جست‌وجوی منبع، شناسهٔ رخداد، کانال، حساب یا عملیات')">
<select id="level" aria-label="$(Select-Caption 'Status filter' 'فیلتر وضعیت')"><option value="">$(Select-Caption 'All statuses' 'همهٔ وضعیت‌ها')</option><option value="bad">$(Select-Caption 'High priority and errors' 'اولویت بالا و خطاها')</option><option value="warn">$(Select-Caption 'Review and partial' 'نیازمند بررسی و ناقص')</option><option value="unknown">$(Select-Caption 'Skipped or empty' 'بررسی‌نشده یا خالی')</option><option value="good">$(Select-Caption 'Successful operations' 'عملیات موفق')</option></select>
<button id="clear">$(Select-Caption 'Clear' 'پاک کردن')</button><button id="open">$(Select-Caption 'Expand all' 'باز کردن همه')</button><button id="close">$(Select-Caption 'Collapse all' 'بستن همه')</button><span class="note" id="n" aria-live="polite">$(Select-Caption 'All observations' 'همهٔ مشاهدات')</span></div>
<section data-group>
"@)
 Grid 'review' $(Select-Caption 'Evidence and next steps' 'شواهد و گام‌های بعدی') $review @('Priority','Title','Evidence','NextStep','Code') $(Select-Caption 'Review the source records and the collection window before acting.' 'پیش از اقدام، اصل رکوردها و بازهٔ گردآوری را بررسی کنید.') -Open
 $advice=@{
  Detection=Select-Caption 'Check the original detection, affected file and remediation outcome in Detections.txt.' 'تشخیص اصلی، فایل درگیر و نتیجهٔ اقدام را در Detections.txt بررسی کنید.'
  Grant=Select-Caption 'Confirm the actor and approval for this group grant. Check current membership and later removals.' 'عامل و مجوز افزودن عضو را با تغییرات بعدی و عضویت فعلی تطبیق دهید.'
  Firewall=Select-Caption 'Check the active network and restore approved firewall policy.' 'پروفایل فعال و سیاست مصوب دیوارهٔ آتش را بررسی کنید.'
  Protection=Select-Caption 'Confirm the approved antivirus is active.' 'فعال بودن آنتی‌ویروس مورد تأیید را بررسی کنید.'
  Definitions=Select-Caption 'Check signature age and update on an approved connection.' 'عمر امضاها را بررسی و از منبع مجاز به‌روز کنید.'
  SMB=Select-Caption 'Check dependencies before retiring SMBv1.' 'پیش از غیرفعال‌سازی SMBv1 وابستگی‌ها را بررسی کنید.'
  NLA=Select-Caption 'Check effective RDP policy and require NLA where supported.' 'سیاست مؤثر RDP و الزام NLA را در دستگاه‌های سازگار بررسی کنید.'
  Launch=Select-Caption 'Verify file origin, signature, permissions and change approval.' 'منبع فایل، امضا، مجوزها و تأیید تغییر را بررسی کنید.'
  Account=Select-Caption 'Confirm account ownership, password policy and business need.' 'مالک حساب، نیاز به دسترسی و سیاست رمز را بررسی کنید.'
  WMI=Select-Caption 'Match the WMI consumer to its filter and approved management software.' 'مصرف‌کنندهٔ WMI را با فیلتر و نرم‌افزار مدیریتی مجاز تطبیق دهید.'
  Exclusion=Select-Caption 'Verify the exception owner, scope and expiration.' 'مالک استثنا، محدوده و تاریخ انقضا را بررسی کنید.'
 }
 if($maintenance){
  $hint=Select-Caption 'Use the configured service first. Verify KB, OS, architecture, applicability and prerequisites before manual installation. Reboot when required, then repeat online with the KB numbers. An empty list cannot establish full coverage.' 'ابتدا از سرویس به‌روزرسانی سازمان استفاده کنید. پیش از نصب دستی، شمارهٔ KB، نسخه، معماری و پیش‌نیازها را تطبیق دهید. در صورت نیاز راه‌اندازی مجدد کنید و بررسی آنلاین را با شماره‌های KB تکرار کنید. فهرست خالی به معنی پوشش کامل نیست.'
  if($maintenance.Legacy){$hint+=Select-Caption ' Server 2012 / R2 standard ESU ended on 2026-10-13. Plan migration.' ' دورهٔ عادی ESU سرور ۲۰۱۲ و R2 در ۱۳ اکتبر ۲۰۲۶ پایان یافت. برای مهاجرت برنامه‌ریزی کنید.'}
  if($maintenance.CatalogRetrievedUtc){$hint=Select-Caption 'Offline Microsoft security metadata. Retrieval time is not a publication date. An empty list cannot establish full coverage.' 'این کاتالوگ فقط اطلاعات امنیتی مایکروسافت را دارد. تاریخ دریافت، تاریخ انتشار نیست. فهرست خالی به معنی پوشش کامل نیست.'}
  Write-TrustTables $maintenance.Trust
  $offered=if($maintenance.State -in 'OK','OfflineCatalog','Cached'){@($maintenance.Pending|Where-Object {$_}).Count}else{Select-Caption 'Unknown' 'نامشخص'}
  $html.WriteLine("<h2>$(Select-Caption 'Updates offered in this search' 'تعداد وصله‌های پیشنهادی این جست‌وجو') · $offered</h2>")
  Grid 'update-state' $(Select-Caption 'Search scope and catalog' 'پوشش به‌روزرسانی ویندوز و منبع جست‌وجو') ([pscustomobject]$maintenance) @('State','Source','CheckedUtc','OS','Build','Reboot') $hint -Open
  Grid 'catalog-info' $(Select-Caption 'Catalog identity and search diagnostics' 'مشخصات کاتالوگ و جزئیات جست‌وجو') ([pscustomobject]$maintenance) @('CatalogRetrievedUtc','CatalogVerifiedUtc','CatalogSHA256','Detail') ''
  Grid 'history-kb' $(Select-Caption 'Update history · latest 100' 'تاریخچهٔ وصله‌ها · حداکثر ۱۰۰ ردیف اخیر') $protection.History @('UTC','KB','Title','Operation','Result','HotFixRecord') $(Select-Caption 'History is separate from updates currently offered. HotFixRecord cross-checks the partial local hotfix inventory.' 'تاریخچه را با پیشنهادهای فعلی جمع نکنید. ستون آخر تطبیق با فهرست محدود محلی HotFix است.') -Open
  Grid 'local-kb' $(Select-Caption 'Local hotfix inventory' 'فهرست محلی وصله‌ها') $protection.Hotfixes @('HotFixID','Description','InstalledOn','InstalledBy') ''
  Grid 'updates' $(Select-Caption 'Applicable software updates' 'به‌روزرسانی‌های قابل اعمال') $maintenance.Pending @('KB','Title','Catalog','Decision','Severity','Reason','SupersedesKB','IncludesKB','UnmappedIDs','Category','Optional','Hidden','Downloaded','LastRevisionUtc','Revision','UpdateID') $(Select-Caption 'SupersedesKB lists older updates in this chain. IncludesKB lists bundled components. UnmappedIDs have no confirmed KB. Rescan after installing the parent. KB links open the Microsoft Update Catalog. Optional and hidden items require review. The date describes metadata revision. A cached result may be stale.' 'SupersedesKB وصله‌های جایگزین‌شده و IncludesKB اجزای داخل بسته را نشان می‌دهد. UnmappedIDs تعداد شناسه‌های فاقد شمارهٔ قطعی است. پس از نصب بستهٔ اصلی دوباره بررسی کنید. پیوند KB کاتالوگ مایکروسافت را باز می‌کند. موارد اختیاری و پنهان را بررسی کنید. تاریخ مربوط به بازبینی اطلاعات بسته است. نتایج محلی ممکن است قدیمی باشند.') -Open
  Grid 'verification' $(Select-Caption 'Post-installation check' 'بررسی پس از نصب') $maintenance.Verification @('KB','Result','Offered','InstalledRecord') $(Select-Caption 'An update can disappear through supersedence or policy changes. Confirm installation independently.' 'جایگزینی بسته یا تغییر سیاست ممکن است باعث حذف آن از پیشنهادها شود. ثبت نصب را جداگانه بررسی کنید.') -Open
  Grid 'config' $(Select-Caption 'Configuration and persistence review' 'بررسی تنظیمات و ماندگاری دسترسی') $maintenance.Review @('State','Area','Item','Value','NextStep') $(Select-Caption 'Review leads against approved changes. Legitimate management software can produce these observations.' 'موارد را با تغییرات مجاز تطبیق دهید. نرم‌افزارهای مدیریتی معتبر هم ممکن است این نشانه‌ها را ایجاد کنند.') -Open
  Grid 'access' $(Select-Caption 'Local administrative and remote access' 'دسترسی مدیریتی و راه‌دور محلی') $maintenance.Members @('Group','Account','GroupSid') $(Select-Caption 'Direct local members only. Check group changes, account creation and recent logons. Review domain and nested access separately.' 'فقط اعضای مستقیم محلی. تغییر گروه، ساخت حساب و ورود اخیر را بررسی کنید. دسترسی دامنه و گروه‌های تو‌در‌تو را جدا بررسی کنید.')
 }
 $points=@(foreach($text in $notes){[pscustomobject]@{Observation=$text}})
 Grid 'observations' $(Select-Caption 'Collection notes' 'یادداشت‌های گردآوری') $points @('Observation') '' -Open
 Grid 'audit' $(Select-Caption 'Log clearing and account activity' 'پاک شدن لاگ و تغییرات حساب‌ها') $archive.Audit @('UTC','Host','EventID','Action','Outcome','Actor','ActorDomain','ActorSID','LogonID','Target','TargetDomain','TargetSID','MemberSID','PreviousName','NewName','Channel','RecordID','Provider') $(Select-Caption 'The actor is the recorded security principal. Confirm session and SID before attributing an action. This view is bounded. Review Audit-Security.csv and Audit-System.csv for all extracted rows.' 'عامل، هویت ثبت‌شده در رخداد است. پیش از انتساب به یک شخص، شناسه و نشست را تطبیق دهید. فهرست کامل رکوردهای استخراج‌شده در فایل‌های Audit-Security.csv و Audit-System.csv است.') -Open
 Grid 'log-capacity' $(Select-Caption 'Log capacity and retention' 'ظرفیت و نگهداری لاگ‌ها') $archive.Entries @('Channel','Enabled','CapacityMiB','FileMiB','AvailableRecords','RetentionMode','HistoryHours') $(Select-Caption 'Configured maximum and on-disk file size in MiB. Allocated bytes do not measure retained time.' 'سقف تنظیم شده و اندازه فایل بر حسب MiB. حجم فایل به تنهایی نشان دهنده مدت نگهداری لاگ نیست.') -Open
 Grid 'archive' $(Select-Caption 'Archive files, dates and retention' 'فایل‌های آرشیو و پوشش زمانی') $archive.Entries @('Host','Channel','State','Records','HistoryHours','OldestAvailableUtc','NewestAvailableUtc','FromUtc','ToUtc','SavedFromUtc','FirstSavedUtc','LastSavedUtc','Format','File','Bytes','RawBytes','Detail','SHA256','RawSHA256') $(Select-Caption 'UTC. Visible history is measured on the live source. SavedFromUtc is the export filter start. Compare the ZIP inventory with Archive.json. Unknown timestamps are not zero.' 'زمان‌ها به وقت UTC است. گستره از اولین و آخرین رکورد قابل مشاهده در منبع به دست می‌آید. آغاز فیلتر ذخیره، تاریخ اولین رکورد نیست. فهرست ZIP را با Archive.json تطبیق دهید. زمان نامشخص را صفر فرض نکنید.')
 Grid 'image-scan' $(Select-Caption 'Process image inspection' 'بررسی فایل‌های پردازش') $imageResult @('Depth','State','Targets','Associations','Detections','Unconfirmed','Scanner','PreparedUTC','Stale','Exit','Detail') $(Select-Caption 'See Images/ProcessImages.csv for PID, file and SHA-256. Counts of associations include shared modules. A disk scan cannot verify running memory. An empty table means no completed run was reported.' 'در فایل Images/ProcessImages.csv شناسهٔ پردازش، مسیر و هش ثبت شده است. ماژول مشترک ممکن است به چند پردازش مربوط باشد. اسکن فایل وضعیت حافظه را اثبات نمی‌کند. جدول خالی یعنی اجرای تکمیل‌شده‌ای گزارش نشده است.')
 Grid 'signatures' $(Select-Caption 'Image signatures' 'امضای فایل‌های پردازش') $imageResult.Signatures @('Result','Path','Issuer','SHA256','Detail') $(Select-Caption 'Issuer shows the signing subject. A valid signature does not establish safety. Match files to processes in ProcessImages.csv.' 'ستون ناشر، هویت امضاکننده را نشان می‌دهد. امضای معتبر سلامت فایل را تضمین نمی‌کند. برای تطبیق پردازش و فایل به ProcessImages.csv مراجعه کنید.')
 $tot=$securityReport.Totals
 Grid 'accounts' $(Select-Caption 'Last interactive logon by account' 'آخرین ورود تعاملی هر حساب') $securityReport.Accounts @('UTC','Domain','Target','SourceAddress','Workstation','LogonType','Occurrences','RecordID','TargetSID') $(Select-Caption 'Latest observed 4624 per named account, grouped by SID when available. All times UTC. Check Security retention and audit coverage.' 'آخرین رخداد ۴۶۲۴ هر حساب نام‌دار در بازهٔ موجود، بر اساس SID در صورت دسترسی. همهٔ زمان‌ها UTC هستند. پوشش و زمان نگهداری Security را بررسی کنید.') -Open
 $loginCols=@('UTC','Domain','Target','LogonType','SourceAddress','Workstation','Auth','TargetLogonId','RecordID')
 Grid 'interactive' $(Select-Caption 'Interactive logons' 'ورودهای تعاملی') $securityReport.Interactive $loginCols $(Select-Caption "Latest 30 of $($tot.Interactive). 2 local, 10 remote, 11 cached, 12 cached remote. Check session events before attribution." "حداکثر ۳۰ مورد از $($tot.Interactive) ورود. ۲ محلی، ۱۰ راه‌دور، ۱۱ کش‌شده، ۱۲ راه‌دور کش‌شده. رخدادهای نشست را هم بررسی کنید.")
 Grid 'failed' $(Select-Caption 'Failed logons' 'تلاش‌های ناموفق ورود') $securityReport.Failed @('UTC','Domain','Target','LogonType','SourceAddress','Workstation','Status','SubStatus','Auth','RecordID') $(Select-Caption "Latest 30 of $($tot.Failed) events (4625). Check status codes and source against approved services." "حداکثر ۳۰ مورد از $($tot.Failed) رخداد ۴۶۲۵. کد خطا و مبدأ را با سرویس‌های مجاز تطبیق دهید.")
 Grid 'other-logons' $(Select-Caption 'Other successful logons' 'سایر ورودهای موفق') $securityReport.Other $loginCols $(Select-Caption "Latest 30 of $($tot.Other). Includes network (3), batch (4), service (5), unlock (7) and unknown types." "حداکثر ۳۰ مورد از $($tot.Other) ورود شامل شبکه (۳)، اجرای دسته‌ای (۴)، سرویس (۵)، بازکردن قفل (۷) و نوع نامشخص.")
 Grid 'tasks' $(Select-Caption 'Scheduled tasks' 'وظایف زمان‌بندی‌شده') $securityReport.Tasks @('Path','Flags','State','Enabled','Hidden','Account','RunLevel','Executable','Triggers','LastRunUtc','NextRunUtc','Result','Missed','Error') $(Select-Caption 'Current snapshot. Review flagged paths, missed runs, result codes or missing information first. Flags alone do not prove compromise. Arguments remain in Tasks.txt.' 'تصویر زمان گردآوری. ابتدا مسیرهای علامت‌خورده، اجراهای ازدست‌رفته، کد نتیجه و اطلاعات ناقص را بررسی کنید. علامت به‌تنهایی نشانهٔ قطعی نفوذ نیست. آرگومان‌ها در Tasks.txt نگهداری می‌شوند.')
 $changeCols=@('UTC','EventID','Action','SubjectDomain','Subject','Object','SubjectSID','RecordID')
 Grid 'task-events' $(Select-Caption 'Scheduled task history' 'تاریخچهٔ تغییر وظایف') $securityReport.TaskEvents $changeCols $(Select-Caption "Latest 30 of $($tot.TaskEvents). 4698 creation, 4699 deletion, 4700 enable, 4701 disable, 4702 update. Requires auditing." "حداکثر ۳۰ مورد از $($tot.TaskEvents) رخداد. ۴۶۹۸ ایجاد، ۴۶۹۹ حذف، ۴۷۰۰ فعال‌سازی، ۴۷۰۱ غیرفعال‌سازی، ۴۷۰۲ ویرایش. وابسته به ثبت رخدادهای ممیزی.")
 Grid 'changes' $(Select-Caption 'Services, groups, audit policy and lockouts' 'سرویس‌ها، گروه‌ها، سیاست ممیزی و قفل حساب') $securityReport.Changes ($changeCols+@('Channel','Domain','Target','MemberSID')) $(Select-Caption "Latest 30 of $($tot.Changes). Security and System may record the same service installation." "حداکثر ۳۰ مورد از $($tot.Changes) رخداد. نصب یک سرویس ممکن است در هر دو کانال Security و System ثبت شود.")
 Grid 'controls' $(Select-Caption 'Protection settings' 'تنظیمات حفاظتی') $securityReport.Controls @('Area','Property','Value') $(Select-Caption 'RDP fDenyTSConnections = 0 permits connections locally. Verify effective access separately. Missing data is unknown.' 'مقدار صفر برای fDenyTSConnections مجوز محلی اتصال RDP است. دسترسی مؤثر را جدا بررسی کنید. دادهٔ غایب به معنی وضعیت نامعلوم است.')
 Grid 'daily' $(Select-Caption 'Daily event activity' 'فعالیت روزانه') $daily @('DateUtc','Selected','SuccessfulLogons','FailedLogons','RemoteInteractive','RdpAuthEvents','Reconnects','AuditClears','ServiceEvents') $(Select-Caption 'Selected includes all decoded records. Remote interactive logons are a subset of successful logons. Categories can overlap. A zero is limited to the collected records.' 'مجموع منتخب شامل تمام رکوردهای خوانده‌شده است. ورود تعاملی از راه دور زیرمجموعهٔ ورودهای موفق است. دسته‌ها ممکن است هم‌پوشانی داشته باشند. صفر فقط به داده‌های گردآوری‌شده مربوط می‌شود.')
 Grid 'signals' $(Select-Caption 'Forensic signals requiring context' 'نشانه‌های فارنزیک نیازمند بررسی') $signals @('Rule','Count','LatestUtc','Channel','EventID','RecordID') $(Select-Caption 'Match the latest record with original EVTX and authorized actions. Missing telemetry can hide activity.' 'شناسه آخرین رکورد را با لاگ اصلی و تغییرات مجاز تطبیق دهید. رخدادها اثبات نفوذ نیستند و کمبود داده می‌تواند فعالیت را پنهان کند.') -Open
 Grid 'counts' $(Select-Caption 'Selected records by event' 'شمار رکوردهای منتخب به تفکیک رخداد') $summary @('Event','Count') $(Select-Caption 'See 07_Events for the exported logs and 08_Timeline for the selected rows.' 'لاگ‌های صادرشده در 07_Events و ردیف‌های منتخب در 08_Timeline ذخیره شده‌اند.') -Open
 Grid 'latest' $(Select-Caption 'Recent records by channel' 'تازه‌ترین رکوردهای هر کانال') $preview @('UTC','Channel','RecordID','EventID','Action','Subject','Target','SourceAddress','LogonType','Domain','LogonID','SessionName') $(Select-Caption 'At most eight selected rows per channel. Correlate by host, UTC, channel and record ID.' 'حداکثر هشت ردیف منتخب از هر کانال. رکوردها را با میزبان، زمان UTC، کانال و شناسهٔ رکورد تطبیق دهید.')
 $html.WriteLine("<h2>$(Select-Caption 'Microsoft antimalware' 'ضدبدافزار مایکروسافت')</h2>")
 Grid 'endpoint' $(Select-Caption 'Endpoint products and real-time evidence' 'محصولات حفاظتی و شواهد حفاظت بلادرنگ') $protection.Endpoint @('Product','Version','Service','State','RealTime','Definitions','AgeHours','Health','VendorFirewall','ServerFileAV','Evidence') $(Select-Caption 'Service and registration do not prove real-time protection. Age is from local provider time. Check compatibility before changing Defender.' 'ثبت محصول یا اجرای سرویس، حفاظت بلادرنگ را تأیید نمی‌کند. عمر امضا برحسب ساعت از زمان محلی ارائه‌دهنده است. پیش از تغییر Defender سازگاری را بررسی کنید.') -Open
 Grid 'ms-service' $(Select-Caption 'Microsoft services' 'سرویس‌های مایکروسافت') $protection.Services @('Name','State','StartMode') $(Select-Caption 'Status at collection time. Missing evidence cannot establish protection.' 'این وضعیت زمان جمع‌آوری است. نبود داده، حفاظت را تأیید نمی‌کند.') -Open
 Grid 'ms-status' $(Select-Caption 'Defender and intelligence' 'وضعیت Defender و امضاها') $protection.Defender @('AMProductVersion','AntivirusEnabled','RealTimeProtectionEnabled','IsTamperProtected','AntivirusSignatureVersion','SignatureUTC','QuickScanUTC','FullScanUTC') '' -Open
 Grid 'ms-threats' $(Select-Caption 'Defender detections · up to 100' 'تشخیص‌های Defender · حداکثر ۱۰۰ ردیف') $protection.Detections @('UTC','ThreatID','ActionSuccess','Process','Resources') '' -Open
 Grid 'ms-tools' $(Select-Caption 'Safety Scanner and MSRT' 'گزیدهٔ لاگ Safety Scanner و MSRT') $protection.ScannerLogs @('Tool','State','ModifiedUTC','Log','Detail') $(Select-Caption 'Existing excerpts may predate this run. No automatic launch or remediation.' 'گزیدهٔ لاگ موجود ممکن است به اجرای پیشین مربوط باشد. اجرا یا پاک‌سازی خودکار انجام نشده است.') -Open
 Grid 'scans' $(Select-Caption 'Scanner runs' 'اجراهای اسکنر') $runs @('Engine','Target','State','Exit','Result','Seconds','Scanned','Infected','MaxQuietSeconds','PeakSampleMiB','ActivityLog','Log','ErrorLog','Note') $(Select-Caption "Requested engine $Engine. Evidence mode skips the general scan. See process images separately. Check activity, output and errors under 09_Scan. Blank counters are unknown. Quiet time measures unchanged CPU and output." "موتور درخواستی $Engine است. در حالت Evidence اسکن عمومی انجام نمی‌شود. نتیجهٔ پردازش‌ها جداست. لاگ‌های فعالیت، خروجی و خطا را در 09_Scan بخوانید. شمارندهٔ خالی یعنی نامشخص. زمان سکون بر اساس تغییر نکردن CPU و خروجی است.")
 Grid 'leads' $(Select-Caption 'Review leads' 'موارد نیازمند پیگیری') $leads @('Type','Name','Evidence') $(Select-Caption 'An unusual path alone cannot establish malicious activity.' 'غیرمعمول بودن مسیر به‌تنهایی نشانهٔ قطعی فعالیت مخرب نیست.')
 Grid 'roles' $(Select-Caption 'Roles and service signals' 'نقش‌ها و نشانه‌های سرویس‌ها') $roles @('Role','Evidence') $(Select-Caption "$($features.Count) features, $($services.Count) services, $($apps.Count) software entries, $($hot.Count) QFE entries observed. Validate the coverage of each source." "تعداد قابلیت‌ها $($features.Count)، سرویس‌ها $($services.Count)، نرم‌افزارها $($apps.Count) و اصلاحیه‌های QFE برابر $($hot.Count) است. پوشش هر منبع را جداگانه بررسی کنید.")
 Grid 'coverage' $(Select-Caption 'Collection coverage' 'پوشش گردآوری') $status @('Source','State','Rows','Detail') $(Select-Caption 'Rows measures archived records for EVTX, targets for scans and selected records for timelines. Verify file contents with the independently recorded manifest digest.' 'تعداد ردیف‌ها برای EVTX به رکوردهای آرشیوشده، برای اسکن به هدف‌ها و برای خط زمانی به رکوردهای منتخب اشاره دارد. فایل‌ها را با هش مستقلی که از فهرست ثبت کرده‌اید تطبیق دهید.') -Open
 $html.WriteLine("</section><footer class='subtle'><strong>Kavosh Server Triage</strong><span>$(Select-Caption 'Independent verification required' 'صحت فایل‌ها را مستقل بررسی کنید') &middot; Manifest.csv &middot; Verify.ps1</span></footer></main>")
 $html.WriteLine("<script>$js</script></body></html>")
 }finally{$html.Dispose()}
 }
 $txt=Writer (Join-Path $root 'Forensic.txt')
 try{
 foreach($line in $brand,"KIRP $toolVersion | $Mode | Scans $($runs.Count) | Reviews $scanReview",$caseId,$heading,$period,$warning,"Operator: $($principal.Identity.Name)","Report UTC: $([datetime]::UtcNow.ToString('o'))",'','REVIEW POINTS'){$txt.WriteLine([string]$line)}
 foreach($line in $notes){$txt.WriteLine($line)}
 foreach($line in $review){$txt.WriteLine("$($line.Priority) | $($line.Code) | $($line.Evidence) | $($line.NextStep)")}
 $txt.WriteLine('SELECTED EVENTS | count')
 foreach($item in $summary){$txt.WriteLine("$($item.Event) | $($item.Count)")}
 $txt.WriteLine('Investigate by UTC, channel and record ID. Logon type 2 = interactive, 3 = network, 10 = remote interactive. RDP 1149 alone does not confirm desktop use.')
 $txt.WriteLine('COVERAGE | State | Rows | Detail')
 foreach($item in $status){$txt.WriteLine("$($item.Source) | $($item.State) | $($item.Rows) | $($item.Detail)")}
 $txt.WriteLine('SNAPSHOTS AND TIMELINES | Native output may be localized. EVTX files listed by size only.')
 foreach($file in (Get-ChildItem -LiteralPath $root -Directory | Get-ChildItem -File | Sort-Object FullName)){
  $txt.WriteLine("`r`n===== $($file.Directory.Name)/$($file.Name) | $($file.Length) bytes =====")
  if($file.Extension -in '.txt','.csv'){foreach($line in [IO.File]::ReadLines($file.FullName)){$txt.WriteLine($line)}}
 }
 }finally{$txt.Dispose()}
}

function Write-TrustTables($trust){
 if(!$trust){return}
 $notice=Select-Caption 'Compare signed list content with the offline snapshot. Check preparation time before drawing conclusions. A newer local list must be preserved.' 'محتوای فهرست‌ها با مرجع آفلاین مقایسه شده است. تاریخ آماده‌سازی را بررسی کنید. نسخهٔ جدیدتر محلی باید حفظ شود.'
 if($trust.Errors.Count){$notice+=' '+($trust.Errors -join ' | ')}
 Grid 'trust-lists' $(Select-Caption 'Windows certificate trust lists' 'فهرست‌های اعتماد ویندوز') $trust.Lists @('Source','State','LocalUtc','LocalEntries','ReferenceUtc','ReferenceEntries','PreparedUtc','LastSyncUtc') $notice -Open
 Grid 'trust-policy' $(Select-Caption 'Trust update policy' 'سیاست به‌روزرسانی اعتماد') $trust.Settings @('Property','Value') $(Select-Caption 'DisableRootAutoUpdate = 1 or EnableDisallowedCertAutoUpdate = 0 can prevent refresh. Unset means no explicit value was read.' 'مقدار ۱ برای DisableRootAutoUpdate یا صفر برای EnableDisallowedCertAutoUpdate می‌تواند مانع به‌روزرسانی شود. Unset یعنی مقدار صریح خوانده نشده است.')
 $hits=@($trust.Certificates|Where-Object {$_.State -in 'Conflict','BlockMatch'})
 $cols=@('Source','State','Subject','Issuer','ExpiresUtc','Expired','Thumbprint','SHA256')
 Grid 'trust-conflicts' $(Select-Caption 'Block matches to investigate' 'تطبیق‌های نیازمند بررسی با فهرست مسدود') $hits $cols $(Select-Caption "Local Disallowed and exact matches against the supplementary SST ($($trust.SstCount) certificates). Missing data limits coverage. CTL identifiers and SST certificates are different sets." "تطبیق دقیق با مخزن مسدود محلی و فایل تکمیلی SST با $($trust.SstCount) گواهی. دادهٔ ناقص پوشش بررسی را محدود می‌کند. شناسه‌های CTL و گواهی‌های SST دو مجموعهٔ متفاوت‌اند.") -Open
 Grid 'trust-certs' $(Select-Caption 'Machine certificates' 'گواهی‌های رایانه') $trust.Certificates $cols $(Select-Caption 'Unlisted can include enterprise and Microsoft roots. Listing alone does not establish effective trust. No chain or live revocation checks.' 'ریشه‌های سازمانی و مایکروسافت ممکن است در فهرست نباشند. عضویت به تنهایی اعتماد مؤثر را ثابت نمی‌کند. زنجیره و ابطال آنلاین بررسی نشده‌اند.')
}
