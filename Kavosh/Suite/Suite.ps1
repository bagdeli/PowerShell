function Get-LocalLinkCount {
 try{
  return @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()|Where-Object {$_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback'}).Count
 }catch{return $null}
}
function Read-ForensicPlan([bool]$Kit,[bool]$Catalog){
 Write-Host 'Existing Sysmon logs only. No installation. Sysinternals terms for standalone Sysmon https://learn.microsoft.com/sysinternals/license-terms'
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
   $pick=Read-Host 'Q priority logs + targeted ClamAV, S all channels + targeted ClamAV, D all channels + fixed drives and modules, E all channels without antivirus [Q, B = back]'
   if($null -eq $pick -or $pick -eq 'B'){return}
   if(!$pick){$pick='Q'}
  }until($pick -in 'Q','S','D','E')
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
  $answer=Read-Host 'Use Microsoft offline CAB after log export? WUA temporarily registers a scan service and can use substantial memory [Y/n/B]'
  if($null -eq $answer -or $answer -eq 'B'){return}
  $use=$answer -in '','Y'
  if($answer -notin '','Y','N'){throw 'Invalid patch source. Choose Y, N or B.'}
 }else{Write-Host 'No CAB. Evidence only with cached patch data. This cannot confirm patch coverage. Prepare with 9 or 7 > W.'}
 $scope=if($pick -eq 'Q'){'Quick'}else{'Deep'}
 $scan=if($pick -eq 'E'){'Evidence'}elseif($pick -eq 'S'){'Quick'}else{$scope}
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
function Test-SuiteFiles($Base,[switch]$InventoryOnly){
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
 if([version]([io.file]::ReadAllText("$Base\Tool.json")|ConvertFrom-Json).Version -ge [version]'4.7.0' -and !$seen['Modules/DirectoryHealth.ps1']){throw 'Missing directory health module.'}
 if([version]([io.file]::ReadAllText("$Base\Tool.json")|ConvertFrom-Json).Version -ge [version]'4.6.0' -and (!$seen['Modules/PatchOps.ps1'] -or !$seen['Modules/Dashboard.ps1'])){throw 'Missing patch or dashboard module.'}
 if([version]([io.file]::ReadAllText("$Base\Tool.json")|ConvertFrom-Json).Version -ge [version]'5.2.0' -and (!$seen['Modules/IncidentReview.ps1'] -or !$seen['Modules/Downloads.ps1'])){throw 'Missing incident or download module.'}
 Write-Host "Matched $($rows.Count) packaged files. Keep the release digest independently."
 if($InventoryOnly){return}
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
   $review=$data.Indicators.Count -or @($data.NotableEvents|Where-Object EventID -in 1116,1118,1119,5001,5013,104).Count -or $data.ScannerReviews -or $data.Archive.Clears -or @($data.Maintenance.Trust.Certificates|Where-Object State -in 'Conflict','BlockMatch').Count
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
function Read-CaseEvidence($Folder,$summary){
 $root=Join-Path $Folder Host
 $buckets=@{};$counts=@{};$groups=@{};$warnings=@()
 foreach($kind in 'Interactive','Failures','Sessions','Changes','Tasks','Processes','Signals'){
  $buckets[$kind]=[collections.arraylist]::new();$counts[$kind]=0
 }
 $channels=@('Security','System','Microsoft-Windows-TerminalServices-LocalSessionManager_Operational','Microsoft-Windows-TerminalServices-RemoteConnectionManager_Operational')
 foreach($channel in $channels){
  $csv="$root\08_Timeline\$channel.csv"
  if(![io.file]::Exists($csv)){continue}
  try{
   Import-Csv -LiteralPath $csv -Encoding UTF8 -ErrorAction Stop|ForEach-Object {
    $e=$_;$id=[string]$e.EventID
    $kind=if($channel -like '*TerminalServices*'){'Sessions'}
     elseif($channel -eq 'System'){'Changes'}
     elseif($id -eq '4625'){'Failures'}
     elseif($id -eq '4624' -and $e.LogonType -in '2','10','11','12'){'Interactive'}
     elseif($id -in '4698','4699','4700','4701','4702'){'Tasks'}
     elseif($id -eq '4688'){'Processes'}
     elseif($id -in '1100','1101','1102','4697','4719','4720','4722','4724','4726','4728','4729','4732','4733','4740','4756','4757','4890','4891','4892','5136','5137','5141'){'Changes'}
     elseif($e.Indicator){'Signals'}
    if($kind){
     $counts[$kind]++
     $key="$kind/$channel"
     if(!$groups.ContainsKey($key)){$groups[$key]=0}
     if($groups[$key] -lt 150){
      $groups[$key]++
      $actor=(@($e.SubjectDomain,$e.Subject)|Where-Object {$_ -and $_ -ne '-'}) -join '\'
      $user=(@($e.Domain,$e.Target)|Where-Object {$_ -and $_ -ne '-'}) -join '\'
      $details=(@($e.Object,$e.MemberSID,$e.ClearedChannel,$e.Attribute,$e.Indicator)|Where-Object {$_}) -join ' / '
      [void]$buckets[$kind].Add([pscustomobject]@{
       OriginalEvent=$e;UTC=$e.UTC;Account=$user;Actor=$actor;Object=$details;Source=$e.SourceAddress;Type=$e.LogonType
       Reason=(@($e.Status,$e.SubStatus)|Where-Object {$_}) -join ' / ';Session=$e.SessionID
       Event="$id / $($e.RecordID)";Action=$e.Action;Channel=$e.Channel;Auth=$e.Auth
      })
     }
    }
   }
  }catch{$warnings+=$channel}
 }
 $matchesFound=@();$scanRows=@();$scannerWarnings=@()
 foreach($run in $summary.ScannerRuns){
  if(!$run){continue}
  $scanned=$run.Scanned;$infected=$run.Infected
  if($run.Log -match '\A\d{4,}-ClamAV\.out\.log\z'){
   $path="$root\09_Scan\$($run.Log)"
   try{
    foreach($line in [io.file]::ReadLines($path)){
     if($line -match '^Scanned files:\s*(\d+)\s*$'){$scanned=$Matches[1]}
     if($line -match '^Infected files:\s*(\d+)\s*$'){$infected=$Matches[1]}
     if($matchesFound.Count -lt 100 -and $line -match '^(.+): (.+) FOUND$'){$matchesFound+=[pscustomobject]@{Signature=$Matches[2];File=$Matches[1];Log=$run.Log}}
    }
   }catch{$warnings+='ClamAV'}
   if($run.ErrorLog -match '\A\d{4,}-ClamAV\.err\.log\z'){
    try{
     foreach($line in [io.file]::ReadLines("$root\09_Scan\$($run.ErrorLog)")){
      if($line.Trim()){$scannerWarnings+=[pscustomobject]@{Log=$run.ErrorLog;Detail=$line}}
      if($scannerWarnings.Count -ge 100){break}
     }
    }catch{$warnings+='ClamAV stderr'}
   }
  }
  $scanRows+=[pscustomobject]@{Engine=$run.Engine;State=$run.State;Seconds=$run.Seconds;Scanned=$scanned;Infected=$infected;Result=$run.Result}
 }
 $gaps=@();$images=@();$imageRows=@()
 try{
  if([io.file]::Exists("$root\Coverage.csv")){$gaps=@(Import-Csv -LiteralPath "$root\Coverage.csv" -Encoding UTF8|Where-Object State -in 'ERROR','PARTIAL')}
  if([io.file]::Exists("$root\09_Scan\Images\ProcessImages.csv")){
   $imageRows=@(Import-Csv -LiteralPath "$root\09_Scan\Images\ProcessImages.csv" -Encoding UTF8|Select-Object -First 250)
   $images=@(Import-Csv -LiteralPath "$root\09_Scan\Images\ProcessImages.csv" -Encoding UTF8|Where-Object Result -ne 'No detection reported'|Select-Object -First 100)}
 }catch{$warnings+='Coverage / Images'}
 [pscustomobject]@{Rows=$buckets;Totals=$counts;Detections=$matchesFound;ScannerWarnings=$scannerWarnings;Scans=$scanRows;Gaps=$gaps;Images=$images;ImageRows=$imageRows;Warnings=$warnings;Summary=$summary}
}
function Format-CaseEvidence($Evidence,[bool]$Fa,[bool]$HostReport=$false){
 function lang($en,$local){if($Fa){$local}else{$en}}
 function safe($v){if($null -eq $v -or [string]$v -eq ''){return '—'};[Net.WebUtility]::HtmlEncode([string]$v)}
 $seq=@{n=0}
 function verdict($r,$key){
  if($key -eq 'Area Property Value'){
   if($r.Area -eq 'Firewall' -and $r.Property -like '*.Enabled'){
    switch([string]$r.Value){True{return 'good'} False{return 'bad'} default{return 'warn'}}
   }
   if($r.Property -eq 'fDenyTSConnections' -and [string]$r.Value -eq '0'){return 'warn'}
   return 'info'
  }
  if($key -eq 'Name State StartMode'){
   switch($r.State){Running{return 'good'} Stopped{return 'bad'} default{return 'warn'}}
  }
  if($key -like 'Product Version *'){
   if($r.State -eq 'Stopped' -or $r.RealTime -in 'Disabled','False','Off'){return 'bad'}
   if($r.State -eq 'Running' -and $r.RealTime -in 'True','Enabled','On' -and [string]$r.AgeHours -match '^[0-9]+(\.[0-9]+)?$' -and [double]$r.AgeHours -le 72 -and $r.Health -notmatch 'Error|Warn|Disabled|Passive'){return 'good'}
   return 'warn'
  }
  if($key -like 'AMProductVersion *'){
   if([string]$r.RealTimeProtectionEnabled -eq 'False' -or [string]$r.AntivirusEnabled -eq 'False'){return 'bad'}
   if("$($r.RealTimeProtectionEnabled)/$($r.AntivirusEnabled)/$($r.IsTamperProtected)" -eq 'True/True/True'){return 'good'}
   return 'warn'
  }
  if($key -like 'Signature File*' -or $key -like '*Type Reason Event'){return 'bad'}
  if($key -like 'UTC ThreatID*' -or $key -like 'Log Detail*' -or $key -like 'Rule Count*' -or $key -like 'KB Title*'){return 'warn'}
  if($key -like 'Engine State*'){
   if([string]$r.Infected -match '^[1-9][0-9]*$' -or $r.State -eq 'Review'){return 'bad'}
   if($r.State -eq 'OK' -and [string]$r.Infected -eq '0' -and [string]$r.Scanned -match '^[1-9][0-9]*$'){return 'good'}
   return 'warn'
  }
  if($key -like 'Process ProcessID*'){
   if($r.Result -eq 'No detection reported'){return 'good'}
   if($r.Result -match '^Detected|^Threat detected'){return 'bad'}
   return 'warn'
  }
  if($key -match '^(Channel State|Source State|Tool Log|UTC KB|KB Result)'){
   if($r.State -in 'Failed','Error' -or $r.Result -in 'Failed','Aborted'){return 'bad'}
   if($r.State -in 'OK','Saved' -or $r.Result -eq 'Succeeded'){return 'good'}
   return 'warn'
  }
  return 'info'
 }
 function block($label,$items,$fields,$total=-1,$open=$false){
  $arr=@($items|Where-Object {$_ -ne $null})
  if(!$arr.Count){return}
  $seq.n++;$group="evidence-$($seq.n)"
  $tally=[ordered]@{bad=0;warn=0;good=0;info=0}
  $tones=@(foreach($item in $arr){$tone=verdict $item $fields;$tally[$tone]++;$tone})
  $tags=@{bad=lang 'Adverse' 'منفی';warn=lang 'Review' 'بررسی';good=lang 'Positive' 'مثبت';info=lang 'Records' 'رکورد'}
  if($fields -eq 'Name State StartMode'){$tags.bad=lang 'Stopped' 'متوقف';$tags.good=lang 'Running' 'فعال'}
  if($fields -like 'Process ProcessID*'){$tags.good=lang 'No detection' 'بدون تشخیص'}
  if($fields -like 'Engine State*'){$tags.bad=lang 'Finding' 'یافتهٔ اسکن'}
  if($fields -like 'UTC KB*'){$tags.good=lang 'Succeeded' 'موفق'}
  if($fields -like 'Channel State*'){$tags.good=lang 'Collected' 'گردآوری شد'}
  if($fields -like 'Signature File*'){$tags.bad=lang 'Flagged' 'علامت‌خورده'}
  $badges=foreach($tone in $tally.Keys){
   if($tally[$tone]){"<span class='pill $tone'>$($tags[$tone]) <bdi>$($tally[$tone])</bdi></span>"}
  }
  if($total -gt $arr.Count){$badges=@($badges)+"<span class='pill info'>$(lang 'Shown' 'نمایش') <bdi>$($arr.Count) / $total</bdi></span>"}
  $expanded=if($open){' open'}else{''}
  "<details id='$group'$expanded><summary>$label $($badges -join ' ')</summary><div class='ledger' tabindex='0'><table><thead><tr><th>$(lang 'Details' 'جزئیات')</th>"
  foreach($col in $fields.Split(' ')){
   $title=if($Fa -and $names[$col]){$names[$col]}else{$col}
   "<th scope='col'>$title</th>"
  }
  '</tr></thead><tbody>'
  $rowIndex=0
  foreach($item in $arr){
   $tone=$tones[$rowIndex];$rowIndex++;$rid="$group-$rowIndex"
   "<tr class='source' id='row-$rid'><td><a class='pill $tone' href='#view-$rid'>$($tags[$tone]) ↗ <bdi>$rowIndex</bdi></a></td>"
   foreach($col in $fields.Split(' ')){
    $unit=if($col -in 'UTC','FirstSavedUtc','LastSavedUtc','LatestUtc'){'time'}elseif($col -in 'Detail','File','Object','Channel','Signature'){'long'}else{'field'}
    $caption=if($Fa -and $names[$col]){$names[$col]}else{$col}
    $value=safe $item.$col
    if($col -in 'KB','HotFixID' -and $value -cmatch '\AKB\d{4,10}\z'){$value="<a rel='noreferrer noopener' target='_blank' href='https://www.catalog.update.microsoft.com/Search.aspx?q=$value'>$value</a>"}
    if($Fa -and $col -in 'Result','HotFixRecord','Operation','State','StartMode'){
     $terms=@{'Install'='نصب';'Uninstall'='حذف';'Succeeded'='موفق';'Stopped'='متوقف';'Running'='در حال اجرا';'Manual'='دستی';'Listed'='ثبت شده';'Unconfirmed'='تأیید نشده';'No log'='لاگ موجود نیست';'Detection reported'='شناسایی ثبت شد';'PARTIAL'='ناقص';'Failed'='ناموفق'}
     if($terms[$value]){$value=$terms[$value]}
    }
    "<td data-label='$caption' class='$unit'><bdi dir='auto'>$value</bdi></td>"
   }
   $record=if($item.OriginalEvent){$item.OriginalEvent}else{$item}
   $ncol=1+$fields.Split(' ').Count
   "</tr><tr class='record' id='view-$rid'><td colspan='$ncol'><article><a href='#row-$rid'>$(lang 'Back to row' 'بازگشت به ردیف') $rowIndex</a> <strong>$label</strong><dl>"
   foreach($prop in $record.psobject.Properties){
    if($prop.MemberType -ne 'NoteProperty' -or ($item.OriginalEvent -and $prop.Name -notin ('UTC Channel RecordID EventID Action Subject SubjectSID TargetSID SubjectDomain Target Domain SourceAddress Port Workstation LogonType Auth TargetLogonId SubjectLogonId ClearedChannel SessionID LogonID SessionName Provider PreviousTime NewTime Threat Status SubStatus Object MemberSID Attribute Indicator' -split ' '))){continue}
    $key=safe $prop.Name
    $v=if($prop.Value -is [array]){safe ($prop.Value -join ' · ')}else{safe $prop.Value}
    "<div><dt>$key</dt><dd dir='auto'>$v</dd></div>"
   }
   if($HostReport){"</dl><a href='Host/Report$(if($Fa){'.fa'}).html'>$(lang 'Full host report' 'گزارش کامل سیستم')</a></article></td></tr>"}else{'</dl></article></td></tr>'}
  }
  '</tbody></table></div></details>'
 }
 $names=@{Product='محصول';Version='نسخه';Service='سرویس';RealTime='حفاظت بلادرنگ';Definitions='نسخهٔ امضا';AgeHours='سن امضا به ساعت';Health='وضعیت محصول';Evidence='شاهد';CapacityMiB='سقف تنظیم‌شده MiB';FileMiB='اندازه فایل MiB';AvailableRecords='رکوردهای منبع';RetentionMode='نگهداری';Enabled='فعال';StartUTC='شروع UTC';Bytes='بایت';Name='نام';StartMode='حالت شروع';Tool='ابزار';ModifiedUTC='زمان تغییر UTC';Title='نام وصله';Operation='عملیات';HotFixRecord='تطبیق با HotFix';Severity='شدت';Decision='تصمیم';SupersedesKB='جایگزین';IncludesKB='شامل';InstalledOn='تاریخ نصب';InstalledBy='نصب توسط';Description='شرح';Area='حوزه';Property='ویژگی';Value='مقدار';Account='حساب';Actor='عامل ثبت‌شده';Object='موضوع یا مسیر';Source='منبع';Type='نوع ورود';Reason='وضعیت و زیرکد';Session='نشست';Event='رخداد / رکورد';Action='عملیات';Channel='کانال';Auth='احراز هویت';Engine='اسکنر';State='وضعیت';Seconds='ثانیه';Scanned='فایل اسکن‌شده';Infected='گزارش آلودگی';Result='نتیجه';Signature='نام شناسایی';File='فایل';Log='لاگ';Detail='جزئیات';Process='پردازش';ProcessID='شناسه';Path='مسیر';Records='رکورد';FirstSavedUtc='اولین رکورد ذخیره‌شده';LastSavedUtc='آخرین رکورد ذخیره‌شده';Count='تعداد';Rule='نشانه';LatestUtc='آخرین زمان';UTC='زمان UTC'}
 $s=$Evidence.Summary
 "<section class='investigation'><h2>$(lang 'Forensic evidence' 'شواهد فارنزیک')</h2>"
 "<p class='key'>$(lang 'Select a row for captured details. Colors describe the displayed observations only.' 'برای دیدن جزئیات ثبت‌شده، ردیف را انتخاب کنید. رنگ‌ها مربوط به ردیف‌های نمایش‌داده‌شده‌اند.') <span class='pill bad'>$(lang 'Stopped or adverse' 'متوقف یا منفی')</span><span class='pill warn'>$(lang 'Review or unknown' 'نیازمند بررسی یا نامشخص')</span><span class='pill good'>$(lang 'Positive observation' 'نتیجهٔ مثبت')</span><span class='pill info'>$(lang 'Count only' 'صرفاً آماری')</span></p>"
 if($Evidence.Warnings.Count){"<p class='Review'>$(lang 'Unreadable sources' 'منابع خوانده‌نشده') $(safe ($Evidence.Warnings -join ', '))</p>"}
 if($Evidence.Detections.Count -or $s.ScannerReviews){"<p class='alert'>$(lang 'Scanner findings require verification. Do not run flagged files. Check the original log and publisher.' 'یافتهٔ اسکنر نیازمند بررسی است. فایل علامت‌خورده را اجرا نکنید. لاگ اصلی و ناشر فایل را بررسی کنید.')</p>"}
 block (lang 'Flagged files · up to 100' 'فایل‌های علامت‌خورده · حداکثر ۱۰۰ مورد') $Evidence.Detections 'Signature File Log' -1 $true
 block (lang 'Antivirus results' 'نتیجهٔ آنتی‌ویروس') $Evidence.Scans 'Engine State Scanned Infected Seconds Result' -1 $true
 block (lang 'Scanner warnings · first 100' 'هشدارهای اسکنر · ۱۰۰ مورد نخست') $Evidence.ScannerWarnings 'Log Detail'
 if($s.ImageScan){"<p>$(lang 'Process images · targets / detections / unconfirmed associations' 'تصاویر پردازش · هدف‌ها / شناسایی‌ها / ارتباط‌های تأییدنشده') <bdi dir='ltr'><span class='pill info'>$(safe $s.ImageScan.Targets)</span> / <span class='pill $(if($s.ImageScan.Detections -gt 0){'bad'}else{'info'})'>$(safe $s.ImageScan.Detections)</span> / <span class='pill $(if($s.ImageScan.Unconfirmed -gt 0){'warn'}else{'info'})'>$(safe $s.ImageScan.Unconfirmed)</span></bdi></p>"}
 block (lang 'Image exceptions · up to 100' 'استثناهای بررسی پردازش · حداکثر ۱۰۰ مورد') $Evidence.Images 'Process ProcessID Result Path Detail'
 block (lang 'Image evidence · first 250 associations' 'شواهد فایل پردازش‌ها · ۲۵۰ ارتباط نخست') $Evidence.ImageRows 'Process ProcessID Type StartUTC Path Bytes ModifiedUTC SHA256 Result'
 if($s.ImageScan){"<p>$(lang 'A shared image may have many PIDs. Missing paths remain unverified. See ProcessImages.csv for all associations. Disk scans do not verify process memory.' 'هر فایل ممکن است با چند شناسه پردازش مرتبط باشد. مسیرهای ناخوانا تأیید نشده‌اند. تمام ارتباط‌ها در ProcessImages.csv ثبت شده‌اند. اسکن فایل وضعیت حافظه را تأیید نمی‌کند.')</p>"}
 block (lang 'Incomplete checks' 'بررسی‌های ناقص') $Evidence.Gaps 'Source State Detail'
 block (lang 'Security signals' 'نشانه‌های امنیتی') $s.Indicators 'Rule Count Channel EventID RecordID LatestUtc'
 $p=$s.ProtectionEvidence;$m=$s.Maintenance
 $offered=if($m.State -in 'OK','OfflineCatalog','Cached'){@($m.Pending|Where-Object {$_}).Count}else{lang 'Unknown' 'نامشخص'}
 $build=if($p.Build){$p.Build}else{$m.Build}
 $win=$p.Services|Where-Object Name -eq WinDefend|Select-Object -First 1
 $service=if($win){$win.State}else{lang 'Unknown' 'نامشخص'}
 $defRuns=@($s.ScannerRuns|Where-Object Engine -eq Defender)
 $defStatus=if($defRuns.Count){$defRuns.Count}else{lang 'No recorded run' 'اجرایی ثبت نشده'}
 $other=@($p.Endpoint|Where-Object {$_.Vendor -and $_.Vendor -ne 'Microsoft'})
 if($other.Count){
  "<p><strong>$(safe (($other.Product|Sort-Object -Unique) -join ', '))</strong> · $(lang 'Third-party product evidence. Check the designated primary antivirus, Defender mode and management policy together.' 'محصول امنیتی دیگر مشاهده شد. آنتی‌ویروس اصلی، حالت Defender و سیاست مدیریتی را در کنار هم بررسی کنید.')</p>"
 }
 block (lang 'Endpoint products and real-time evidence' 'محصولات امنیتی و شواهد حفاظت بلادرنگ') $p.Endpoint 'Product Version Service State RealTime Definitions AgeHours Health VendorFirewall ServerFileAV Evidence' -1 $true
 if($p.Endpoint.Count){"<p>$(lang 'Registration or service state alone cannot confirm protection. Signature age is based on the local timestamp. Check the vendor console when unknown.' 'اجرای سرویس یا ثبت محصول به تنهایی حفاظت را تأیید نمی‌کند. عمر امضا بر اساس زمان محلی است. در وضعیت نامشخص کنسول سازنده را بررسی کنید.')</p>"}
 "<h2 id='protection'>$(lang 'Microsoft antimalware' 'ضدبدافزار مایکروسافت')</h2>"
 "<dl><div><dt>WinDefend</dt><dd class='$(switch($service){Running{'good'} Stopped{'bad'} default{'warn'}})'>$(safe $service)</dd></div><div><dt>$(lang 'Defender scans in this run' 'اسکن Defender در این اجرا')</dt><dd>$defStatus</dd></div><div><dt>$(lang 'Defender event records' 'رخدادهای ثبت‌شدهٔ Defender')</dt><dd>$(safe ($s.Archive.Entries|Where-Object Channel -eq 'Microsoft-Windows-Windows Defender/Operational').Records)</dd></div></dl>"
 if($other.Count -and (!$p.Defender.Count -or $service -eq 'Stopped')){"<p>$(lang 'Defender status alone cannot establish a protection gap when another product is present.' 'با وجود محصول دیگر، از وضعیت Defender به‌تنهایی نمی‌توان نبود حفاظت را نتیجه گرفت.')</p>"}
 elseif(!$p.Defender.Count -or $service -eq 'Stopped'){"<p class='alert'>$(lang 'Protection status requires verification. Missing detections cannot establish a clean system.' 'وضعیت حفاظت نیاز به بررسی دارد. نبود رکورد تشخیص، پاک بودن سیستم را ثابت نمی‌کند.')</p>"}
 block (lang 'Protection services' 'سرویس‌های حفاظتی') $p.Services 'Name State StartMode' -1 $true
 block (lang 'Engine and protection' 'موتور و حفاظت') $p.Defender 'AMProductVersion AntivirusEnabled RealTimeProtectionEnabled IsTamperProtected' -1 $true
 block (lang 'Intelligence and last scans' 'نسخهٔ امضا و آخرین اسکن‌ها') $p.Defender 'AntivirusSignatureVersion SignatureUTC QuickScanUTC FullScanUTC' -1 $true
 block (lang 'Detection history · up to 100' 'تاریخچهٔ تشخیص · حداکثر ۱۰۰ ردیف') $p.Detections 'UTC ThreatID ActionSuccess Process Resources' -1 $true
 if(!$p.ScannerLogs.Count){"<p>$(lang 'No Safety Scanner or MSRT log evidence in this report.' 'در این گزارش شواهدی از لاگ Safety Scanner یا MSRT وجود ندارد.')</p>"}
 else{
  block (lang 'Existing tools · log excerpts' 'ابزارهای مایکروسافت · گزیدهٔ لاگ موجود') $p.ScannerLogs 'Tool Log ModifiedUTC State Detail' -1 $true
  "<p>$(lang 'Log excerpts may cover earlier runs. File modification time is not a scan result.' 'گزیدهٔ لاگ ممکن است به اجرای قبلی مربوط باشد. زمان تغییر فایل زمان تأیید نتیجه نیست.')</p>"
 }
 block (lang 'Security controls' 'وضعیت تنظیمات امنیتی') $s.SecurityReview.Controls 'Area Property Value'
 "<h2 id='patches'>$(lang 'Windows updates' 'وصله‌های ویندوز')</h2>"
 "<dl><div><dt>$(lang 'Offered in this search' 'پیشنهاد این جست‌وجو')</dt><dd>$offered</dd></div><div><dt>$(lang 'OS build' 'بیلد سیستم')</dt><dd dir='ltr'>$(safe $build)</dd></div><div><dt>$(lang 'Source' 'منبع')</dt><dd>$(safe $m.State)</dd></div></dl>"
 "<p><bdi>$(safe $m.OS)</bdi> · UTC <bdi>$(safe $m.CheckedUtc)</bdi></p>"
 if($offered -eq 0){"<p>$(lang 'No updates offered by this source. Other products and updates may be outside its scope.' 'این منبع وصله‌ای پیشنهاد نکرده است. پوشش کامل سایر محصولات و وصله‌ها تأیید نشده است.')</p>"}
 if(!$m.Verification.Count){"<p>$(lang 'No separate KB verification recorded.' 'بررسی مستقل وضعیت نصب KBها ثبت نشده است.')</p>"}
 block (lang 'Offered updates' 'وصله‌های پیشنهادی') $m.Pending 'KB Title Severity Decision SupersedesKB IncludesKB' -1 $true
 block (lang 'Independent KB check' 'بررسی مستقل وصله') $m.Verification 'KB Result InstalledRecord Offered'
 block (lang 'Windows Update history · latest 100' 'تاریخچهٔ Windows Update · حداکثر ۱۰۰ ردیف اخیر') $p.History 'UTC KB Title Operation Result HotFixRecord' -1 $true
 "<p>$(lang 'History is not proof of current installation. HotFixRecord refers to a separate local inventory that may omit packages.' 'تاریخچهٔ نصب، وضعیت فعلی را تضمین نمی‌کند. ستون تطبیق به فهرست محلی HotFix اشاره دارد که ممکن است برخی بسته‌ها در آن نباشند.')</p>"
 block (lang 'Local hotfix inventory' 'فهرست محلی وصله‌ها') $p.Hotfixes 'HotFixID Description InstalledOn InstalledBy'
 if($p.ParseIssues.Count){"<p class='alert'>$(safe ($p.ParseIssues -join ', '))</p>"}
 "<h2>$(lang 'Access and changes · UTC' 'ورودها و تغییرات · UTC')</h2>"
 $sec=$s.Archive.Entries|Where-Object Channel -eq Security|Select-Object -First 1
 if($sec){"<p>Security · $(safe $sec.Records) $(lang 'saved events' 'رخداد ذخیره‌شده') · <bdi dir='ltr'>$(safe $sec.FirstSavedUtc) — $(safe $sec.LastSavedUtc)</bdi></p>"}
 if(!$s.SecurityTimelineCompleteAndNonempty){"<p class='alert'>$(lang 'Security history incomplete. Missing time does not establish log clearing.' 'سابقهٔ Security ناقص است. کوتاه بودن سابقه به‌تنهایی پاک شدن لاگ را ثابت نمی‌کند.')</p>"}
 "<p>$(lang 'Up to 150 newest selected rows per category. Counts refer to decoded records. A dash means unavailable. RDP authentication alone does not confirm a session.' 'حداکثر ۱۵۰ ردیف جدید هر گروه از رخدادهای خوانده‌شده نمایش داده می‌شود. خط تیره یعنی نامشخص. احراز هویت RDP به‌تنهایی ورود موفق به نشست را ثابت نمی‌کند.')</p>"
 $sets=@(
 'Failures|Failed logons|ورودهای ناموفق|UTC Account Source Type Reason Event'
 'Interactive|Interactive logons|ورودهای تعاملی|UTC Account Source Type Auth Event'
 'Sessions|RDP and session activity|احراز هویت راه دور و نشست‌ها|UTC Account Source Action Session Event Channel'
 'Changes|Service, audit and identity changes|تغییر سرویس، ممیزی و هویت|UTC Actor Account Object Action Event Channel'
 'Tasks|Scheduled task history|تاریخچهٔ وظایف زمان‌بندی‌شده|UTC Actor Object Action Event'
 'Processes|Recorded process starts|اجرای پردازش‌های ثبت‌شده|UTC Actor Object Event'
 'Signals|Other signals|سایر نشانه‌ها|UTC Actor Object Event'
 )
 foreach($spec in $sets){
  $a=$spec.Split('|');$k=$a[0]
  $items=@($Evidence.Rows[$k]|Sort-Object UTC -Descending|Select-Object -First 150)
  block (lang $a[1] $a[2]) $items $a[3] $Evidence.Totals[$k] ($k -in 'Failures','Interactive')
 }
 block (lang 'Log capacity and retention' 'ظرفیت و نگهداری لاگ‌ها') $s.Archive.Entries 'Channel Enabled CapacityMiB FileMiB AvailableRecords RetentionMode HistoryHours'
 block (lang 'Log coverage by channel' 'پوشش هر کانال لاگ') $s.Archive.Entries 'Channel State Records FirstSavedUtc LastSavedUtc'
 block (lang 'Event totals' 'شمار رخدادها') $s.EventCounts 'Event Count'
 '</section>'
}
function Publish-SuiteCase($Base,$Folder,$Action,$Profile,$Days,$Budget,$HostCode,$DomainCode,[switch]$Forensic,$Before,$After){
 $ErrorActionPreference='Stop'
 $parts=@(
  if($Action -ne 'Domain'){Read-SuiteComponent $Folder Host $HostCode}
  if($Action -ne 'Host'){Read-SuiteComponent $Folder Domain $DomainCode}
 )
 $h=($parts|Where-Object Component -eq Host).Data
 $d=($parts|Where-Object Component -eq Domain).Data
 $caseEvidence=if($h){Read-CaseEvidence $Folder $h}
 $sec=$h.Archive.Entries|Where-Object Channel -eq Security|Select-Object -First 1
 $code=if(!@($parts|Where-Object Path).Count){1}elseif($parts.State -contains 'Review'){3}elseif($parts.Limited -contains $true){2}else{0}
 $m=[ordered]@{
  SupportLog=([IO.Path]::GetFileName([string]$script:TraceFile));Product='KavoshSuite';Version='5.2.0';Case=(Split-Path $Folder -Leaf);Computer=$env:COMPUTERNAME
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
  Indicators=@($h.Indicators|Where-Object {$_})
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
 function metric($label,$value,$tone='info'){
  if($tone -ne 'info' -and [string]$value -eq '0'){$tone='info'}
  if($null -eq $value -or [string]$value -eq ''){$value=tr 'Unknown' 'نامشخص'}
  "<div><dt>$(esc $label)</dt><dd><a class='metric $tone' href='$(esc ($p.Path+$ext))'><bdi>$(esc $value)</bdi> ↗</a></dd></div>"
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
    metric (tr 'Sources with gaps' 'منابع ناقص') $x.Gaps 'warn'
    metric (tr 'Skipped sources' 'منابع ردشده') $x.Skipped 'warn'
    metric (tr 'Security history (hours)' 'سابقهٔ امنیتی به ساعت') $x.SecurityHistoryHours
    metric (tr 'Interactive logons' 'ورودهای تعاملی') $x.Interactive
    metric (tr 'Failed logons' 'ورود ناموفق') $x.Failed 'bad'
    metric (tr 'Log clears' 'پاک‌شدن لاگ') $x.Clears 'bad'
    metric (tr 'Account creation events' 'رخداد ساخت حساب') $x.Created
    metric (tr 'Account deletion events' 'رخداد حذف حساب') $x.Deleted
    metric (tr 'Scheduled task events' 'رخداد وظایف زمان‌بندی‌شده') $x.TaskChanges
    metric (tr 'Update source status' 'وضعیت بررسی وصله‌ها') $x.Updates
    metric (tr 'Updates offered' 'به‌روزرسانی‌های پیشنهادی') $x.Pending 'warn'
    foreach($ctl in $x.Trust){metric $ctl.Source $ctl.State}
   }else{
    $x=$m.DomainMetrics
    metric (tr 'Failed checks' 'بررسی ناموفق') $x.FailedChecks 'bad'
    metric (tr 'Warnings' 'هشدارها') $x.Warnings 'warn'
    metric (tr 'Unknown checks' 'بررسی نامشخص') $x.Unknown 'warn'
    metric (tr 'Controller failures' 'کنترلرهای دارای خطا') $x.ControllerFailures 'bad'
    metric (tr 'Membership differences' 'اختلاف عضویت') $x.MembershipDifferences 'warn'
    metric (tr 'Policy observations' 'موارد سیاست گروهی') $m.PolicyObservations 'warn'
   }
   '</dl>'
   if($p.Component -eq 'Domain' -and $m.PolicyExamples.Count){
    "<p>$(tr 'Up to eight observations. Check timestamps and RecordID in the full report.' 'حداکثر هشت مورد. زمان و شناسهٔ رکورد را در گزارش کامل بررسی کنید.')</p>"
    foreach($e in $m.PolicyExamples){"<p class='trace' dir='ltr'>$(esc (@($e.Source,$e.GPO,$e.Extension,$e.Code,$e.EventID,$e.RecordID) -join ' · '))</p>"}
   }
   "<a href='$(esc ($p.Path+$ext))'>$(tr 'Open detailed report' 'مشاهدهٔ گزارش کامل')</a></section>"
  })
  if($caseEvidence){
   $jump="<a href='Host/Report$ext'>$(tr 'Open full host report' 'مشاهدهٔ گزارش کامل سیستم')</a>"
   $body=@($jump)+@(Format-CaseEvidence $caseEvidence $persian ([bool]($parts|Where-Object {$_.Component -eq 'Host' -and $_.Path})))+$body
  }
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
     foreach($signal in $m.Indicators){"<p><bdi>$(esc $signal.Rule) × $(esc $signal.Count) · $(esc $signal.Channel) · ID $(esc $signal.EventID) · RecordID $(esc $signal.RecordID) · $(esc $signal.LatestUtc)</bdi></p>"}
     if(!$m.NotableEvents.Count -and !$m.Indicators.Count){tr 'No matching records in the decoded data.' 'در داده‌های خوانده‌شده مورد منطبق یافت نشد.'}
     $names=@{1121='مسدودسازی رفتار پرخطر';1122='ممیزی رفتار پرخطر';1123='محافظت پوشه';1116='شناسایی تهدید';1117='ثبت اقدام دفاعی';1118='شکست اقدام دفاعی';1119='شکست بحرانی اقدام';5001='غیرفعال شدن حفاظت لحظه‌ای';5007='تغییر تنظیمات';5013='مسدود شدن تغییر توسط حفاظت در برابر دستکاری';4616='تغییر ساعت سیستم';4719='تغییر سیاست ممیزی';1102='پاک شدن لاگ امنیتی';104='پاک شدن لاگ';4720='ایجاد حساب';4726='حذف حساب';4697='نصب سرویس';7045='نصب سرویس';4698='ساخت وظیفه';4702='تغییر وظیفه';4732='افزودن عضو گروه محلی'}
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
h2,summary{font-family:Tahoma,"Segoe UI",sans-serif;font-weight:800;line-height:1.65}h2{display:block;font-size:24px;margin:16px 0 12px;border-inline-start:5px solid #0c8279;padding-inline-start:12px}details{margin:15px 0;background:#fff;border:1px solid #cfdee6;border-radius:12px;min-width:0}summary{padding:14px 16px;cursor:pointer;background:#eaf3f7;color:#10334c;font-size:19px;border-radius:11px}.investigation .pill{display:inline-flex;align-items:center;gap:6px;margin:3px 4px;padding:4px 10px;border:1px solid transparent;border-radius:10px;font:700 14px/1.6 Tahoma;white-space:nowrap}.pill bdi{direction:ltr;font-size:16px}.investigation .bad,.bad{background:#ffe3e6;color:#a01228;border-color:#f4b8be}.investigation .warn,.warn{background:#fff1be;color:#784700;border-color:#ebcb65}.investigation .good,.good{background:#d9f6e8;color:#006243;border-color:#96ddbc}.investigation .info,.info{background:#e2eaf3;color:#334e68}.source{position:relative}.source .pill:after{content:'';position:absolute;inset:0;cursor:pointer}.source a:not(.pill){position:relative;z-index:1}.source:focus-within,.source:target{outline:2px solid #1464a3;outline-offset:-3px}.source,.record{scroll-margin-top:64px}.ledger .record{display:none}.ledger .record:target{display:table-row;background:#e3eef6}.record article{position:sticky;inset-inline-start:0;width:min(84vw,930px);max-width:100%;padding:8px;box-sizing:border-box}.record dt{direction:ltr;text-align:left;overflow-wrap:anywhere}.record dd{font-size:14px;font-weight:400}.ledger .source:nth-child(4n+3){background:#f1f6fa}.ledger .source:hover{background:#d7eaf9}.ledger .source td:first-child{white-space:nowrap}.ledger .source .pill:hover{text-decoration:underline}.investigation strong{color:#19354a}.investigation .key{font-size:14px;line-height:2}.metric{display:block;padding:3px 6px;margin:0;text-decoration:underline;text-underline-offset:4px}.metric:hover{outline:2px solid #1974ac}.ledger{max-width:100%;max-height:490px;overflow:auto;border-radius:0 0 12px 12px}.ledger table{border-spacing:0;width:100%;text-align:start;font-size:14px;line-height:1.65;direction:inherit;font-variant-numeric:tabular-nums}.ledger th,.ledger td{text-align:start;vertical-align:top;padding:11px 14px;border-bottom:1px solid #d4e1e6;overflow-wrap:anywhere}.ledger th{position:sticky;top:0;z-index:2;background:#123752;color:white;white-space:nowrap;font-size:15px}.ledger td{min-width:115px}.ledger .time{min-width:226px}.ledger .long{min-width:265px}.ledger bdi{display:block;text-align:start}.ledger tr:nth-child(even){background:#f1f6fa}.ledger tr:hover{background:#daf3ee}.alert{background:#fff1df;border-inline-start:5px solid #bd4927;padding:15px;color:#852e11;font-weight:bold}section{min-width:0;max-width:100%;box-sizing:border-box}dl div{min-width:0}dt{font-weight:bold}dd{font-size:17px}a{margin-block:8px}@media(max-width:600px){section,header{padding:12px}h2{font-size:21px}summary{font-size:17px}dl{grid-template-columns:1fr}}@media print{.ledger{max-height:none;overflow:visible}.ledger table{table-layout:fixed;font-size:8pt}.ledger th,.ledger td{min-width:0!important;padding:3px;white-space:normal;position:static}.ledger tr{break-inside:avoid}}
@media screen and (max-width:700px){.ledger table,.ledger tbody,.ledger tr{display:block}.ledger thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}.ledger td,.ledger td.long,.ledger td.time{display:grid;grid-template-columns:34% minmax(0,1fr);gap:9px;min-width:0;padding:9px 12px}.ledger td:before{content:attr(data-label);font-weight:700;color:#19566a}.ledger tr{border-bottom:3px solid #8db7bd}}
</style></head><body><header><img width="58" alt="Kavosh" src="data:image/svg+xml;base64,$logo"> Kavosh Windows Suite 5.2.0<h1>$title</h1>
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

function Assert-PatchFiles($Cab){
 foreach($path in $Cab,"$Cab.json"){
  if(![io.file]::Exists($path)){throw 'Missing offline catalog or verification file. On a connected PC choose 9 or 7 > W. Copy the complete Catalog folder beside Start Kavosh.cmd.'}
 }
}
function Invoke-OfflinePatchReview($OfflineCatalog,$root,$os){
 $OfflineOnly=$true
 $OnlineUpdates=$false
 $VerifyKB=''
 $hot=@()
 $maintenance=New-MaintenanceState
 function Log($Text){Write-Host $Text}
 function Mark($Area,$State,$Count,$Detail){Write-Host "$Area | $State | $Count | $Detail"}
 [void][io.directory]::CreateDirectory("$root\05_Software")
 Write-Host 'Using Windows Update Agent offline. A temporary scan service is registered. No patches are downloaded or installed.'
 Invoke-PatchCheck
 if(Get-Command Get-PatchHealth -CommandType Function -ErrorAction SilentlyContinue){
  try{
   $maintenance.Health=Get-PatchHealth
   Write-HealthReport $root $maintenance.Health
   Save-PatchContext $root $maintenance
  }catch{
   $maintenance.ContextError='Health, comparison or request export incomplete.'
   Write-Warning $maintenance.ContextError
  }
 }
 $maintenance|ConvertTo-Json -Depth 7|Set-Content -LiteralPath "$root\Patches.json" -Encoding UTF8
 Write-PatchPages $root $maintenance
 if($maintenance.State -ne 'OfflineCatalog'){
  Write-Warning 'Incomplete check. Missing update count is unknown. Check Windows Update Agent and refresh with 7 > W.'
  if($maintenance.State -eq 'ERROR'){return 1}
  return 2
 }
 Write-Host "Applicable security catalog entries: $($maintenance.Pending.Count). Review KB links in Patches.en.html or Patches.fa.html."
 if($maintenance.ContextError -or ($maintenance.Pending.Count -and !$maintenance.ExpandedSearch)){return 2}
 if($maintenance.Pending.Count -or $maintenance.Reboot -or $maintenance.Health.Restart -or $maintenance.Health.Status -eq 'Block'){return 3}
 return 0
}
function Write-PatchPages($Path,$Data){
 function Escape-Patch($v){[net.webutility]::HtmlEncode([string]$v)}
 foreach($lang in 'fa','en'){
  function Label($English,$Persian){if($lang -eq 'fa'){$Persian}else{$English}}
  $dir=Label ltr rtl
  $title=Label 'Offline security updates' 'بررسی آفلاین وصله‌های امنیتی'
  $complete=$Data.State -eq 'OfflineCatalog'
  $restart=if($Data.Reboot -or $Data.Health.Restart){Label 'Restart pending. Rescan after restart.' 'راه‌اندازی مجدد لازم است. سپس دوباره بررسی کنید.'}elseif($null -eq $Data.Reboot){Label 'Restart status unknown' 'وضعیت راه‌اندازی مجدد نامشخص است'}else{Label 'No pending restart reported by WUA' 'سرویس به‌روزرسانی نیاز به راه‌اندازی مجدد گزارش نکرد.'}
  $summary=if(!$complete){Label 'Incomplete scan. Coverage unknown.' 'بررسی ناقص است. تعداد وصله‌های مورد نیاز مشخص نیست.'}
   elseif(!$Data.Pending.Count){Label 'No applicable missing updates found in this catalog.' 'در این کاتالوگ وصلهٔ نصب‌نشدهٔ قابل اعمال یافت نشد.'}
   else{(Label 'Applicable updates to review' 'به‌روزرسانی‌های قابل اعمال برای بازبینی')+' · '+$Data.Pending.Count}
  $color=if(!$complete){'#982f1c'}else{'#126356'}
  $page=@(
   "<!doctype html><html lang='$lang' dir='$dir'><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'><title>$title</title>"
   "<style>body{font:16px/1.8 Tahoma,Arial;background:#edf3f7;color:#152f45;margin:4%}header,section{background:white;border-radius:16px;padding:24px;margin-bottom:20px;overflow:auto}h2{color:$color}table{width:100%;border-collapse:collapse}td,th{padding:10px;text-align:start;border-bottom:1px solid #d5e0ea}th{background:#e5f2f3}a{color:#075b96}code{overflow-wrap:anywhere}</style>"
   "<header>Kavosh &middot; $(Escape-Patch $env:COMPUTERNAME)<h1>$title</h1><h2>$summary</h2>"
   "<h3>$restart</h3>"
   if($Data.Health){"<p><a href='Health.$lang.html'>$(Label 'Readiness' 'سلامت سیستم')</a> · $(Escape-Patch $Data.Health.Status) · $(Escape-Patch $Data.Health.Edition) · $(Escape-Patch $Data.Health.Architecture) · $(Escape-Patch $Data.Health.Build).$(Escape-Patch $Data.Health.Revision)</p>"}
   if($Data.ContextError){"<p>$(Label 'Health or export incomplete' 'اطلاعات سلامت یا خروجی انتقال ناقص است.')</p>"}
   if([io.file]::Exists("$Path\UpdateRequest.json")){"<p>$(Label 'Transfer UpdateRequest.json to the connected PC. Choose K, then verify the resulting pack on this server with V.' 'فایل UpdateRequest.json را به رایانهٔ متصل منتقل کنید و K را اجرا کنید. در همین سرور بستهٔ برگشتی را با V بررسی کنید.')</p>"}
   if($Data.PreviousUtc){
    "<h3>$(Label 'Compared with previous scan' 'مقایسه با بررسی پیشین') · $(Escape-Patch $Data.PreviousUtc)</h3>"
    "<table><tr><th>KB</th><th>$(Label 'Change' 'تغییر')</th><th>$(Label 'Catalog changed' 'تغییر مرجع')</th></tr>"
    foreach($c in $Data.Comparison){
     $txt=switch($c.Change){
      'Newly offered' {Label 'Newly offered' 'پیشنهاد جدید'}
      'Still offered' {Label 'Still offered' 'هنوز پیشنهاد می‌شود'}
      'KB record present' {Label 'KB record present' 'سابقهٔ نصب این KB موجود است'}
      default {Label 'No longer offered. Installation unconfirmed.' 'دیگر پیشنهاد نشده است. نصب تأیید نشد.'}
     }
     "<tr><td>$(Escape-Patch $c.KB)</td><td>$txt</td><td>$(Escape-Patch $c.CatalogChanged)</td></tr>"
    }
    '</table>'
   }
   "<p>$(Label 'Last online verification UTC' 'آخرین تأیید آنلاین به وقت جهانی') · $(Escape-Patch $Data.CatalogVerifiedUtc)</p>"
   "<p dir='ltr'>$(Escape-Patch $Data.OS) &middot; $(Escape-Patch $Data.Build) &middot; $(Escape-Patch $Data.State)</p>"
   "<p>$(Label 'Catalog retrieved UTC' 'دریافت کاتالوگ به وقت جهانی') <bdi>$(Escape-Patch $Data.CatalogRetrievedUtc)</bdi><br>$(Label 'Scan UTC' 'زمان بررسی به وقت جهانی') <bdi>$(Escape-Patch $Data.CheckedUtc)</bdi></p>"
   "<code dir='ltr'>SHA-256 $(Escape-Patch $Data.CatalogSHA256)</code>"
   "<p dir='ltr'>$(Escape-Patch $Data.Detail)</p></header><section>"
   if(!$complete){"<p>$(Label 'Check the Windows Update service and refresh the catalog with 7 > W. Do not treat partial results as a complete list.' 'سرویس Windows Update را بررسی و کاتالوگ را با ۷ و سپس W به‌روز کنید. فهرست ناقص مبنای تأیید سلامت نیست.')</p>"}
   "<p>$(Label 'Open each KB on a connected computer. Match product, version and architecture. Review optional and hidden entries. Install approved packages, restart if necessary and repeat P.' 'پیوند هر KB را روی رایانهٔ متصل باز کنید. محصول، نسخه و معماری را تطبیق دهید و موارد اختیاری و پنهان را بازبینی کنید. پس از نصب بسته‌های تأییدشده و راه‌اندازی مجدد در صورت نیاز، دوباره P را اجرا کنید.')</p>"
   if($Data.Pending.Count -and !$Data.ExpandedSearch){"<p>$(Label 'Expanded search unavailable. Replacement mapping is limited.' 'جست‌وجوی تکمیلی در دسترس نبود. ارتباط جایگزینی‌ها ناقص است.')</p>"}
   "<p>$(Label 'Replaces lists older updates on the same update chain. Includes lists bundled components. After successful installation rescan before obtaining those older entries separately. Blank cells mean no mapped KB. Review Updates-Relations.csv for IDs and chain depth.' 'ستون جایگزین، وصله‌های قدیمی‌تر همان زنجیره را نشان می‌دهد. ستون شامل، اجزای داخل بسته را نشان می‌دهد. پس از نصب موفق بستهٔ اصلی و پیش از دریافت جداگانهٔ این موارد دوباره بررسی کنید. خانهٔ خالی یعنی ارتباطی به شمارهٔ KB مشخص پیدا نشده است. شناسه‌ها و عمق زنجیره در Updates-Relations.csv ثبت می‌شوند.')</p>"
   "<table><tr><th>Microsoft Update Catalog</th><th>$(Label 'Action' 'اقدام')</th><th>$(Label 'Replaces' 'جایگزین این وصله‌ها')</th><th>$(Label 'Includes' 'شامل این وصله‌ها')</th><th>$(Label 'IDs without KB' 'شناسه‌های بدون KB')</th><th>$(Label 'Update' 'به‌روزرسانی')</th><th>$(Label 'Severity' 'شدت')</th><th>$(Label 'Optional / hidden' 'اختیاری / پنهان')</th></tr>"
   foreach($row in $Data.Pending){
    $links=@(foreach($kb in $row.KB -split ', '){
     if($kb -cmatch '^KB[0-9]{4,10}$'){"<a href='https://www.catalog.update.microsoft.com/Search.aspx?q=$kb' target='_blank' rel='noopener noreferrer'>$kb</a>"}
    })
    if(!$links.Count){$links=@(Label 'No KB provided' 'فاقد شناسهٔ KB')}
    $action=switch($row.Decision){
     Candidate {Label 'Candidate. Verify prerequisites first.' 'نامزد نصب، ابتدا پیش‌نیازها بررسی شوند.'}
     Policy {Label 'Check policy and optional status' 'سیاست سازمان و وضعیت اختیاری بررسی شود'}
     Rescan {Label 'Restart pending. Rescan after restart' 'راه‌اندازی مجدد در انتظار است. سپس بازبینی شود'}
     Review {Label 'Review missing or conflicting metadata' 'اطلاعات ناقص یا متناقض را بررسی کنید'}
     default {Label 'Unknown' 'نامشخص'}
    }
    "<tr><td>$($links -join '<br>')</td><td>$action</td><td dir='ltr'>$(Escape-Patch $row.SupersedesKB)</td><td dir='ltr'>$(Escape-Patch $row.IncludesKB)</td><td>$(Escape-Patch $row.UnmappedIDs)</td><td dir='ltr'>$(Escape-Patch $row.Title)<br><small>$(Escape-Patch $row.UpdateID)</small></td><td>$(Escape-Patch $row.Severity)</td><td>$(Escape-Patch $row.Optional) / $(Escape-Patch $row.Hidden)</td></tr>"
   }
   "</table><p>$(Label 'Coverage is limited to this Microsoft security catalog. No installation was performed.' 'پوشش محدود به همین کاتالوگ امنیتی مایکروسافت است. نصبی انجام نشد.')</p></section></html>"
  )
  [io.file]::WriteAllText("$Path\Patches.$lang.html",($page -join [environment]::NewLine))
 }
}
