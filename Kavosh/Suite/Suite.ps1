function Get-LocalLinkCount {
 try{
  return @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()|Where-Object {$_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback'}).Count
 }catch{return $null}
}
function Read-ForensicPlan([bool]$Kit,[bool]$Catalog){
 Write-Host 'Offline forensics | Live Windows. Preserve evidence first. No remote queries, installation or cleanup.'
 Write-Host 'For guaranteed isolation use an isolated host. Windows services may still use the network.'
 while($true){
  $n=Read-Host 'Days of event history, 1-365 [30, B = back]'
  if($null -eq $n -or $n -eq 'B'){return}
  if(!$n){$n='30'}
  if($n -match '^[0-9]{1,3}$' -and [int]$n -ge 1 -and [int]$n -le 365){break}
  Write-Host 'Enter a whole number from 1 to 365.'
 }
 $pick='E'
 if($Kit){
  do{
   $pick=Read-Host 'Q priority logs + targeted ClamAV, D all channels + fixed drives and modules, E all channels without antivirus [Q, B = back]'
   if($null -eq $pick -or $pick -eq 'B'){return}
   if(!$pick){$pick='Q'}
  }until($pick -in 'Q','D','E')
 }else{Write-Host 'No prepared kit. Collecting all local channels without antivirus. CA reference may be unavailable.'}
 $limit=if($pick -eq 'Q'){2048}else{4096}
 while($true){
  $v=Read-Host "Compressed event archive budget in MiB, 16-32768 [$limit, B = back]"
  if($null -eq $v -or $v -eq 'B'){return}
  if(!$v){break}
  if($v -match '^[0-9]{1,5}$' -and [int]$v -ge 16 -and [int]$v -le 32768){$limit=[int]$v;break}
  Write-Host 'Enter a whole number from 16 to 32768.'
 }
 $use=$false
 if($Catalog){
  $answer=Read-Host 'Use Microsoft offline CAB after log export? WUA temporarily registers a scan service and can use substantial memory [y/N/B]'
  if($null -eq $answer -or $answer -eq 'B'){return}
  $use=$answer -eq 'Y'
 }else{Write-Host 'Patch source: local Windows Update cache. Prepare an optional security catalog with 7 > W on a connected PC.'}
 $scope=if($pick -eq 'Q'){'Quick'}else{'Deep'}
 $scan=if($pick -eq 'E'){'Evidence'}else{$scope}
 Write-Host "Local host | $n days | $scope channels | ZIP limit $limit MiB | mode $scan | CAB $use"
 if((Read-Host 'Collect sensitive records on this authorized host? [Y/N]') -ne 'Y'){return}
 [pscustomobject]@{Days=[int]$n;Profile=$scope;Mode=$scan;Budget=$limit;Catalog=$use}
}
function Assert-SuitePlatform($OS,$Action){
 $v=$OS.Version -as [version]
 if(!$v -or $OS.ProductType -notin 1,2,3){throw 'Unknown Windows platform. Check local WMI.'}
 if($OS.ProductType -eq 1 -and $v -lt [version]'10.0'){throw 'Windows 10 or later is required.'}
 if($OS.ProductType -ne 1 -and $v -lt [version]'6.2'){throw 'Windows Server 2012 or later is required.'}
 if($Action -ne 'Host' -and $v -lt [version]'10.0'){throw 'Domain checks require Windows Server 2016 or later. Choose Host for this server.'}
}
function Test-SuiteFiles($Base){
 if($script:TraceFile){Write-RunEvent START Check.Inventory}
 $rows=@(Import-Csv -LiteralPath "$Base\Package.csv")
 $seen=@{}
 foreach($row in $rows){
  if($row.Path -notmatch '^(?:[a-z0-9_-]+/)*[a-z0-9_-][a-z0-9_. -]*$' -or $seen.ContainsKey($row.Path)){throw 'Invalid package inventory.'}
  $seen[$row.Path]=$true
  if((Get-FileHash -LiteralPath "$Base\$($row.Path)").Hash -ne $row.SHA256){throw "Changed package file $($row.Path)"}
 }
 foreach($name in 'Invoke-Kavosh.ps1','Collect.ps1','Invoke-KavoshDomainDoctor.ps1','Modules/Suite.ps1','Modules/Portable.ps1','Modules/Menu.ps1','Migration/DHCP/Invoke-DhcpMigration.ps1','Prepare Offline.cmd','Start Offline.cmd','Update-Kavosh.ps1','TrustTools.ps1'){
  if(!$seen[$name]){throw "Missing inventory entry $name"}
 }
 if([version]([io.file]::ReadAllText("$Base\Tool.json")|ConvertFrom-Json).Version -ge [version]'4.5.1' -and !$seen['Migration/DHCP/ReportFolder.ps1']){throw 'Missing report library.'}
 Write-Host "Matched $($rows.Count) packaged files. Keep the release digest independently."
 if($script:TraceFile){Write-RunEvent START Check.Platform}
 $os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15
 Write-Host "$($os.Caption) | PowerShell $($PSVersionTable.PSVersion) | 64-bit process $([Environment]::Is64BitProcess)"
 foreach($action in 'Host','Domain'){try{Assert-SuitePlatform $os $action;Write-Host "$action platform supported"}catch{Write-Warning $_.Exception.Message}}
 . "$Base\Modules\Trust.ps1"
 if($script:TraceFile){Write-RunEvent START Check.Trust}
 $folder=Get-TrustFolder "$Base\Optional\Trust"
 if($folder){$ctl=Read-TrustBundle $folder;Write-Host "CA snapshot verified, prepared $($ctl.PreparedUtc)"}else{Write-Host 'No CA snapshot. Use Update.cmd C on a connected PC.'}
 if($script:TraceFile){Write-RunEvent START Check.Tools}
 & "$Base\Update-Kavosh.ps1" -Action Prerequisites | Format-Table | Out-String -Width 200
}
function New-SuiteCase($Base,$Admin,$Id=[guid]::NewGuid().ToString('N')){
 $parent=if($Admin){"$Base\Results"}else{"$env:LOCALAPPDATA\Kavosh\Cases"}
 if($parent -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new($parent.Substring(0,1)).DriveType -ne 'Fixed'){throw 'Use a private local fixed drive.'}
 $dir=[IO.Directory]::CreateDirectory($parent)
 for($p=$dir;$p;$p=$p.Parent){if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked case paths are not supported.'}}
 $path=(New-Item -ItemType Directory -Path (Join-Path $parent $Id)).FullName
 $sid=if($Admin){'S-1-5-32-544'}else{[Security.Principal.WindowsIdentity]::GetCurrent().User.Value}
 & "$env:SystemRoot\System32\icacls.exe" $path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' ("*"+$sid+':(OI)(CI)F')|Out-Null
 if($LASTEXITCODE){throw 'Could not restrict case permissions. Use local NTFS.'}
 return $path
}
function Read-SuiteComponent($Folder,$Name,$ExitCode){
 $record=[ordered]@{Component=$Name;ExitCode=$ExitCode;State='Incomplete';Path='';Message='';Data=$null}
 try{
  if($Name -eq 'Host'){$rel='Host';$file='Summary.json';$page='Report'}
  else{
   $dirs=@(Get-ChildItem -LiteralPath "$Folder\Domain" -Directory -ErrorAction Stop)
   if($dirs.Count -ne 1 -or $dirs[0].Name -notmatch '^[\p{L}\d_.-]+$'){throw 'Expected one domain capture.'}
   $rel='Domain/'+$dirs[0].Name;$file='findings.json';$page='GPO-Report'
  }
  $data=[IO.File]::ReadAllText("$Folder\$rel\$file")|ConvertFrom-Json
  if($Name -eq 'Host'){
   if($data.Tool -ne 'KIRP' -or $data.Simulated -or !$data.StartUtc -or $data.Case -ne 'Host' -or $data.Computer -ne $env:COMPUTERNAME -or $data.SuiteCase -ne (Split-Path $Folder -Leaf)){throw 'Unexpected host capture.'}
   $review=@($data.NotableEvents|Where-Object EventID -in 1116,1118,1119,5001,5013,104).Count -or $data.ScannerReviews -or $data.Archive.Clears -or @($data.Maintenance.Trust.Certificates|Where-Object State -in 'Conflict','BlockMatch').Count
   $gap=$data.FailedOrPartial -or !$data.Archive -or $data.Maintenance.Trust.Errors.Count -or !$data.SecurityTimelineCompleteAndNonempty
  }else{
   if(!$data.Summary -or $data.System.Computer -ne $env:COMPUTERNAME -or $data.Mode -like '*Simulated*'){throw 'Domain capture identity mismatch.'}
   $review=$data.Summary.FailedChecks -or $data.Summary.Critical -or $data.PolicyErrors.Count -or $data.Summary.Warnings -or $data.Summary.ControllerFailures -or $data.Summary.MembershipDifferences -or $data.Summary.FailedPairs
   $gap=$data.Summary.LimitedEvidence
  }
  foreach($suffix in '.html','.fa.html'){if(!(Test-Path -LiteralPath "$Folder\$rel\$page$suffix" -PathType Leaf)){throw 'Missing bilingual report.'}}
  $record.Path="$rel/$page"
  $record.Data=$data
  $record.State=if($ExitCode -notin 0,2,3){'Incomplete'}elseif($review -or $ExitCode -eq 3){'Review'}elseif($gap -or $ExitCode -eq 2){'Partial'}else{'Collected'}
  $record['Limited']=[bool]($gap -or $ExitCode -notin 0,3)
 }catch{$record.Message=$_.Exception.Message;$record['Limited']=$true}
 [pscustomobject]$record
}
function Publish-SuiteCase($Base,$Folder,$Action,$Profile,$Days,$Budget,$HostCode,$DomainCode,[switch]$Forensic,$Before,$After){
 $ErrorActionPreference='Stop'
 $parts=@(
  if($Action -ne 'Domain'){Read-SuiteComponent $Folder Host $HostCode}
  if($Action -ne 'Host'){Read-SuiteComponent $Folder Domain $DomainCode}
 )
 $h=($parts|Where-Object Component -eq Host).Data
 $d=($parts|Where-Object Component -eq Domain).Data
 $sec=$h.Archive.Entries|Where-Object Channel -eq Security|Select-Object -First 1
 $code=if(!@($parts|Where-Object Path).Count){1}elseif($parts.State -contains 'Review'){3}elseif($parts.Limited -contains $true){2}else{0}
 $m=[ordered]@{
  SupportLog=([IO.Path]::GetFileName([string]$script:TraceFile));Product='KavoshSuite';Version='4.5.1';Case=(Split-Path $Folder -Leaf);Computer=$env:COMPUTERNAME
  CompletedUtc=[datetime]::UtcNow.ToString('o');Action=$Action;Profile=$Profile;RequestedDays=$Days;BudgetMiBPerArchive=$Budget
  ActiveInterfaces=if($Forensic){[ordered]@{Before=$Before;After=$After}}else{$null}
  OfflineForensics=[bool]$Forensic
  EventWindow=if($h){[ordered]@{
   FromUtc=$h.Archive.FromUtc;ToUtc=$h.Archive.ToUtc;StoredBytes=$h.Archive.StoredBytes;Saved=$h.Archive.Saved
   SecurityState=$sec.State;SecuritySavedFrom=$sec.FirstSavedUtc;SecuritySavedTo=$sec.LastSavedUtc;SecurityRecords=$sec.Records
   SecurityTimeline=[bool]$h.SecurityTimelineCompleteAndNonempty
   Shortened=@($h.Archive.Entries|Where-Object {$_.SavedFromUtc -and $_.SavedFromUtc -gt $_.FromUtc}).Count
   LaterStart=@($h.Archive.Entries|Where-Object {$_.OldestAvailableUtc -and $_.OldestAvailableUtc -gt $_.FromUtc}).Count
  }}else{$null}
  NotableEvents=@($h.NotableEvents|Where-Object {$_})
  ExitCode=$code;Components=@($parts|Select-Object Component,State,Limited,ExitCode,Path,Message)
  HostMetrics=if($h){[ordered]@{
   Gaps=$h.FailedOrPartial;Skipped=$h.Skipped;Selected=$h.SelectedRecords;SecurityHistoryHours=$sec.HistoryHours
   SecurityFrom=$sec.OldestAvailableUtc;SecurityTo=$sec.NewestAvailableUtc;Clears=$h.Archive.Clears;Created=$h.Archive.Created;Deleted=$h.Archive.Deleted
   Interactive=$h.SecurityReview.Totals.Interactive;Failed=$h.SecurityReview.Totals.Failed;TaskChanges=$h.SecurityReview.Totals.TaskEvents
   Trust=@($h.Maintenance.Trust.Lists|Select-Object Source,State,LocalUtc,ReferenceUtc);Updates=$h.Maintenance.State
   CatalogRetrievedUtc=$h.Maintenance.CatalogRetrievedUtc;ScanMode=$h.Mode
   Pending=if($h.Maintenance.State -in 'Cached','OK','OfflineCatalog'){@($h.Maintenance.Pending|Where-Object {$_}).Count}else{$null};
  }}else{$null};
  DomainMetrics=if($d){$d.Summary}else{$null};
  PolicyObservations=if($d){@($d.PolicyErrors|Where-Object {$_}).Count}else{$null};
  PolicyExamples=@($d.PolicyErrors|Where-Object {$_}|Select-Object -First 8 Source,GPO,Extension,Code,EventID,RecordID)
 }
 $m|ConvertTo-Json -Depth 7|Set-Content -LiteralPath "$Folder\Case.json" -Encoding UTF8
 $logo=[Convert]::ToBase64String([IO.File]::ReadAllBytes("$Base\assets\Kavosh.svg"))
 function esc($s){[Net.WebUtility]::HtmlEncode([string]$s)}
 function tr($en,$fa){if($persian){$fa}else{$en}}
 function metric($label,$value){
  if($null -eq $value -or [string]$value -eq ''){$value=tr 'Unknown' 'نامشخص'}
  "<div><dt>$(esc $label)</dt><dd><bdi>$(esc $value)</bdi></dd></div>"
 }
 foreach($persian in $false,$true){
  $lang=tr en fa;$dir=tr ltr rtl;$ext=tr '.html' '.fa.html'
  $body=@(foreach($p in $parts){
   $title=if($p.Component -eq 'Host'){tr 'Windows and trust' 'ویندوز و اعتماد'}else{tr 'Domain and Group Policy' 'دامنه و سیاست گروهی'}
   $status=switch($p.State){'Review'{tr 'Review findings' 'بررسی یافته‌ها'}'Collected'{tr 'Collected' 'گردآوری شد'}'Partial'{tr 'Partial' 'ناقص'}default{tr 'Unavailable' 'در دسترس نیست'}}
   "<section><h2>$title</h2><strong class='$($p.State)'>$status</strong>"
   if($p.Limited){"<p>$(tr 'Coverage is incomplete. Check individual sources.' 'پوشش ناقص است. وضعیت هر منبع را بررسی کنید.')</p>"}
   if(!$p.Path){"<p>$(esc $p.Message)</p></section>";continue}
   "<dl>"
   if($p.Component -eq 'Host'){
    $x=$m.HostMetrics
    metric (tr 'Sources with gaps' 'منابع ناقص') $x.Gaps
    metric (tr 'Skipped sources' 'منابع ردشده') $x.Skipped
    metric (tr 'Security history (hours)' 'سابقهٔ امنیتی به ساعت') $x.SecurityHistoryHours
    metric (tr 'Interactive logons' 'ورودهای تعاملی') $x.Interactive
    metric (tr 'Failed logons' 'ورود ناموفق') $x.Failed
    metric (tr 'Log clears' 'پاک‌شدن لاگ') $x.Clears
    metric (tr 'Account creation events' 'رخداد ساخت حساب') $x.Created
    metric (tr 'Account deletion events' 'رخداد حذف حساب') $x.Deleted
    metric (tr 'Scheduled task events' 'رخداد وظایف زمان‌بندی‌شده') $x.TaskChanges
    metric (tr 'Update source status' 'وضعیت بررسی وصله‌ها') $x.Updates
    metric (tr 'Updates offered' 'به‌روزرسانی‌های پیشنهادی') $x.Pending
    foreach($ctl in $x.Trust){metric $ctl.Source $ctl.State}
   }else{
    $x=$m.DomainMetrics
    metric (tr 'Failed checks' 'بررسی ناموفق') $x.FailedChecks
    metric (tr 'Warnings' 'هشدارها') $x.Warnings
    metric (tr 'Unknown checks' 'بررسی نامشخص') $x.Unknown
    metric (tr 'Controller failures' 'کنترلرهای دارای خطا') $x.ControllerFailures
    metric (tr 'Membership differences' 'اختلاف عضویت') $x.MembershipDifferences
    metric (tr 'Policy observations' 'موارد سیاست گروهی') $m.PolicyObservations
   }
   '</dl>'
   if($p.Component -eq 'Domain' -and $m.PolicyExamples.Count){
    "<p>$(tr 'Up to eight observations. Check timestamps and RecordID in the full report.' 'حداکثر هشت مورد. زمان و شناسهٔ رکورد را در گزارش کامل بررسی کنید.')</p>"
    foreach($e in $m.PolicyExamples){"<p class='trace' dir='ltr'>$(esc (@($e.Source,$e.GPO,$e.Extension,$e.Code,$e.EventID,$e.RecordID) -join ' · '))</p>"}
   }
   "<a href='$(esc ($p.Path+$ext))'>$(tr 'Open detailed report' 'مشاهدهٔ گزارش کامل')</a></section>"
  })
  $title=tr 'Assessment overview' 'خلاصهٔ بررسی'
  if($Forensic){
   $title=tr 'Offline forensic review' 'بررسی فارنزیک آفلاین'
   if($h){
    $w=$m.EventWindow
    $body+=@(
     "<section><h2>$(tr 'Event coverage in UTC' 'پوشش زمانی رخدادها به وقت UTC')</h2>"
     "<p>$(tr 'Requested interval' 'بازهٔ درخواستی') <bdi>$(esc $w.FromUtc) — $(esc $w.ToUtc)</bdi></p>"
     "<p>$(tr 'Local data only. Interface counts are snapshots and cannot prove isolation.' 'منابع بررسی محلی‌اند. شمار رابط‌های فعال وضعیت لحظه‌ای است و جداسازی شبکه را اثبات نمی‌کند.')</p>"
     if(!$w.SecurityTimeline){"<p class='Review'>$(tr 'Security coverage is incomplete or empty. Check retention, export limits and audit settings.' 'پوشش لاگ امنیتی ناقص یا خالی است. نگهداری لاگ، محدودیت آرشیو و سیاست ثبت رخداد را بررسی کنید.')</p>"}
     '<dl>'
     metric (tr 'Active interfaces before collection' 'رابط‌های فعال پیش از گردآوری') $Before
     metric (tr 'Active interfaces after collection' 'رابط‌های فعال پس از گردآوری') $After
     metric (tr 'First saved Security record' 'اولین رخداد امنیتی ذخیره‌شده') $w.SecuritySavedFrom
     metric (tr 'Last saved Security record' 'آخرین رخداد امنیتی ذخیره‌شده') $w.SecuritySavedTo
     metric (tr 'Saved Security records' 'رخدادهای امنیتی ذخیره‌شده') $w.SecurityRecords
     metric (tr 'Channels with later first record' 'کانال‌های با شروع دیرتر') $w.LaterStart
     metric (tr 'Windows shortened to fit' 'بازه‌های کوتاه‌شده به علت حجم') $w.Shortened
     metric (tr 'Archived sources' 'منابع آرشیوشده') $w.Saved
     if($m.HostMetrics.CatalogRetrievedUtc){metric (tr 'Catalog retrieved UTC' 'زمان دریافت کاتالوگ') $m.HostMetrics.CatalogRetrievedUtc}
     '</dl>'
     "<p>$(tr 'The day range applies to events. Processes and settings describe collection time. A short history alone does not establish log clearing.' 'بازهٔ روزها مربوط به رخدادهاست. پردازش‌ها و تنظیمات مربوط به زمان گردآوری هستند. کوتاه بودن سابقه به‌تنهایی پاک شدن لاگ را اثبات نمی‌کند.')</p></section>"
     "<section><h2>$(tr 'Events to review' 'رخدادهای نیازمند بررسی')</h2>"
     "<p>$(tr 'Latest observed record per event type. Correlate with the timeline and original EVTX. An action event alone does not establish remediation.' 'آخرین رکورد مشاهده‌شده برای هر نوع رخداد را با خط زمانی و فایل اصلی EVTX تطبیق دهید. ثبت اقدام به‌تنهایی رفع تهدید را اثبات نمی‌کند.')</p>"
     if(!$m.NotableEvents.Count){tr 'No matching records in the decoded data.' 'در داده‌های خوانده‌شده مورد منطبق یافت نشد.'}
     $names=@{1116='شناسایی تهدید';1117='ثبت اقدام دفاعی';1118='شکست اقدام دفاعی';1119='شکست بحرانی اقدام';5001='غیرفعال شدن حفاظت لحظه‌ای';5007='تغییر تنظیمات';5013='مسدود شدن تغییر توسط حفاظت در برابر دستکاری';4616='تغییر ساعت سیستم';4719='تغییر سیاست ممیزی';1102='پاک شدن لاگ امنیتی';104='پاک شدن لاگ';4720='ایجاد حساب';4726='حذف حساب';4697='نصب سرویس';7045='نصب سرویس';4698='ساخت وظیفه';4702='تغییر وظیفه';4732='افزودن عضو گروه محلی'}
     foreach($event in $m.NotableEvents){
      $label=tr $event.Action $names[[int]$event.EventID]
      "<p><strong>$(esc $label) × $(esc $event.Count)</strong><br><bdi>$(esc $event.Channel) · ID $(esc $event.EventID) · RecordID $(esc $event.RecordID) · $(esc $event.LatestUtc)</bdi></p>"
      if($event.Actor -or $event.ActorSID -or $event.Target){
       "<p>$(tr 'Recorded account / SID / target' 'حساب ثبت‌شده، شناسه و هدف') <bdi>$(esc (@($event.Actor,$event.ActorSID,$event.Target) -join ' · '))</bdi></p>"
      }
     }
     '</section>'
    )
   }
  }
  $note=tr 'Counts cover collected records only. Archives can overlap. Cached updates may be outdated. Preserve the complete case folder.' 'شمارش به رکوردهای گردآوری‌شده محدود است. آرشیوها ممکن است هم‌پوشانی داشته باشند. اطلاعات محلی وصله‌ها ممکن است قدیمی باشد. کل پوشهٔ پرونده را نگه دارید.'
  $page=@"
<!doctype html><html lang="$lang" dir="$dir"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'">
<title>$title | Kavosh</title><style>
body{background:#eff4f7;color:#19354a;font:16px/1.65 Tahoma,Arial;margin:auto;max-width:1080px;padding:4vw}header{background:#102e48;color:white;padding:2rem;border-radius:20px}img{background:white;border-radius:12px;padding:8px;vertical-align:middle;margin-inline-end:12px}section{margin:18px 0;padding:24px;background:white;border-radius:18px;border:1px solid #d5e0e7}h2{display:inline;margin-inline-end:18px}strong{color:#056052}.Incomplete,.Review{color:#a73521}.Partial{color:#8f5100}dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}dl div{padding:14px;background:#f3f7fa;border-radius:12px}dt{font-size:14px}dd{font-size:21px;margin:0;font-weight:bold}a{display:inline-block;background:#08675f;color:white;padding:8px 18px;border-radius:8px;text-decoration:none}.trace{font-family:monospace}p,dd{overflow-wrap:anywhere}
</style></head><body><header><img width="58" alt="Kavosh" src="data:image/svg+xml;base64,$logo"> Kavosh Windows Suite 4.5.1<h1>$title</h1>
<p dir="ltr">$(esc $m.Computer) · $Profile · $Days $(tr 'days' 'روز') · $(esc $m.CompletedUtc)</p></header>
$($body -join [Environment]::NewLine)<footer>$note</footer></body></html>
"@
  [IO.File]::WriteAllText("$Folder\Overview$ext",$page,[Text.Encoding]::UTF8)
 }
 if($script:TraceFile){Write-RunEvent START CaseManifest}
 $files=@(Get-ChildItem -LiteralPath $Folder -Recurse -File -Force|Sort-Object FullName)
 $files|ForEach-Object {
  if($_.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Evidence link rejected.'}
  [pscustomobject]@{Path=$_.FullName.Substring($Folder.Length+1);Bytes=$_.Length;SHA256=(Get-FileHash -LiteralPath $_.FullName).Hash}
 }|Export-Csv -LiteralPath "$Folder\Manifest.csv" -NoTypeInformation -Encoding UTF8
 $hash=(Get-FileHash -LiteralPath "$Folder\Manifest.csv").Hash
 [IO.File]::WriteAllText("$Folder\Manifest.sha256",$hash)
 [pscustomobject]@{Hash=$hash;Code=$code}
}
