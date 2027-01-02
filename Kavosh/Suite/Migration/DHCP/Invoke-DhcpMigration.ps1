#requires -Version 5.1
[CmdletBinding()]
param([ValidateSet('Menu','Check','Backup')][string]$Action='Menu')
$ErrorActionPreference='Stop'
$script:DataRoot=$PSScriptRoot
. "$PSScriptRoot\ReportFolder.ps1"
$script:Library=$PSScriptRoot
$top=[io.path]::GetDirectoryName([io.path]::GetDirectoryName($PSScriptRoot))
if((Split-Path $PSScriptRoot -Leaf) -eq 'DHCP' -and (Split-Path (Split-Path $PSScriptRoot -Parent) -Leaf) -eq 'Migration' -and (Test-Path -LiteralPath "$top\Invoke-Kavosh.ps1")){$script:Library=$top}
. "$PSScriptRoot\State.ps1"
. "$PSScriptRoot\Transfer.ps1"
function Write-Operation($Message){
 $line=[datetime]::UtcNow.ToString('o')+' | '+$Message
 if($script:Trace){[io.file]::AppendAllText($script:Trace,$line+[environment]::NewLine)}
 Write-Host $Message
}
function Save-View($Folder,$Name,$State,$Set=$null,$Plan=$null,$Result=$null){
 $rows=if($Result){@($Result.Scopes)}elseif($Set){@($Set.Index.Scopes)}else{@()}
 function esc($value){[net.webutility]::HtmlEncode([string]$value)}
 $logo=[convert]::ToBase64String([io.file]::ReadAllBytes("$PSScriptRoot\Kavosh.svg"))
 $blocks=@($State.Conflicts)
 if($Plan){$blocks=@($Plan.Blockers)}
 $notes=@(if($Plan){$Plan.Review}else{$State.Review})
 if($Result){$blocks=@($Result.Health);$notes=@($Result.Review)}
 if($Set -and $Set.Index.Warnings.Count){$notes+='Backup reported warnings. Check Index.json before use.'}
 foreach($fa in $false,$true){
  function tr($a,$b){if($fa){$b}else{$a}}
  $suffix=tr '.html' '.fa.html'
  $dir=tr 'ltr' 'rtl'
  $lang=tr 'en' 'fa'
  $title=tr 'DHCP migration' 'انتقال سرویس DHCP'
  $head=if($Result){
   if($Result.Differences.Count -or $blocks.Count -or $Result.ImportWarnings){tr 'Review differences before client traffic' 'پیش از اتصال کاربران، تفاوت‌ها را بررسی کنید'}
   else{tr 'Compared items match. Test a client before cutover.' 'موارد مقایسه‌شده برابرند. پیش از تحویل، کلاینت را آزمایش کنید.'}
  }elseif($blocks.Count){tr 'Migration blocked' 'مانع انتقال وجود دارد'}
  elseif($Set -and !$Plan){tr 'Backup files verified' 'فایل‌های پشتیبان تأیید شدند'}
  else{tr 'Review required before cutover' 'پیش از انتقال بازبینی کنید'}
  $color=if($blocks.Count -or ($Result -and ($Result.Differences.Count -or $Result.ImportWarnings))){'#a53619'}else{'#096759'}
  $body=@(
   "<h2>$(esc $head)</h2>"
   "<p>$(tr 'Host' 'میزبان') <bdi>$(esc $State.Computer) · $(esc $State.OS) · $(esc $State.CheckedUTC)</bdi></p>"
   "<p>$(tr 'Service / startup / AD' 'سرویس، شروع به کار و مجوز دامنه') <bdi>$(esc $State.Service) / $(esc $State.StartMode) / $(esc $State.Authorization)</bdi></p>"
   "<p>$(tr 'Local static IPv4' 'آدرس ثابت محلی') <bdi>$(esc ($State.StaticIPv4 -join ', '))</bdi></p>"
   "<p>$(tr 'DHCP role / management tools / admin' 'نقش DHCP، ابزار مدیریت و دسترسی مدیر') <bdi>$($State.RoleInstalled) / $($State.Module) / $($State.Administrator)</bdi></p>"
   "<p>$(tr 'Free MiB / pending restart' 'فضای آزاد به مگابایت و نیاز به راه‌اندازی مجدد') <bdi>$($State.FreeMiB) / $($State.PendingRestart)</bdi></p>"
   if($fa -and $blocks.Count){"<p>تا رفع موانع ادامه ندهید. نقش و ابزار مدیریت روی ویندوز سرور، دسترسی مدیر، سرویس فعال، آدرس ثابت و اتصال کارت شبکه را بررسی کنید. مقصد باید مستقل و فاقد محدوده باشد.</p>"}
   if($Set){"<p>$(tr 'Source backup' 'پشتیبان مبدأ') <bdi>$(esc $Set.Server.Computer) · $(esc $Set.Index.Kind) · $(esc $Set.Index.CapturedUTC)</bdi></p>"}
   if($Plan){"<p>$(tr 'Requested mode / include leases' 'حالت انتخابی و انتقال اجاره‌ها') <bdi>$(esc $Plan.Mode) / $(esc $Plan.IncludeLeases)</bdi></p>"}
   if($Result){"<p>$(tr 'Observed differences / import warnings' 'تفاوت‌ها و هشدارهای بازیابی') <bdi>$($Result.Differences.Count) / $([int]$Result.ImportWarnings)</bdi></p>"}
   if($blocks.Count){"<h3>$(tr 'Blockers' 'موانع انتقال')</h3>";foreach($b in $blocks){"<p dir='ltr'>$(esc $b)</p>"}}
   "<h3>$(tr 'Scope inventory' 'فهرست محدوده‌های آدرس')</h3>"
   "<table><tr><th>$(tr 'Scope' 'محدوده')</th><th>$(tr 'Name / state' 'نام و وضعیت')</th><th>$(tr 'Leases' 'اجاره')</th><th>$(tr 'Reservations' 'رزرو')</th><th>$(tr 'Exclusions' 'استثنا')</th><th>$(tr 'Options' 'گزینه')</th></tr>"
   $list=if($Result -or !$Set){$State.Scopes}else{$Set.Server.Scopes}
   foreach($scope in $list){
    if($Plan -and !$Result -and $scope.Id -notin $Plan.Selected){continue}
    $r=$rows|Where-Object Id -eq $scope.Id|Select-Object -First 1
    "<tr><td dir='ltr'>$(esc $scope.Id)</td><td>$(esc $scope.Name) · $(esc $scope.State)</td>"
    foreach($k in 'Leases','Reservations','Exclusions','Options'){if($r){"<td>$(esc $r.$k)</td>"}else{'<td>—</td>'}}
    '</tr>'
   }
   '</table>'
   if($State.Capacity.Count){
    "<h3>$(tr 'IPv4 capacity' 'ظرفیت محدوده‌های IPv4')</h3>"
    foreach($c in $State.Capacity){"<p>$(esc $c.ScopeId) | $(tr 'In use' 'در حال استفاده') $(esc $c.InUse) | $(tr 'Free' 'آزاد') $(esc $c.Free) | $(tr 'Reserved' 'رزروشده') $(esc $c.Reserved)</p>"}
   }
   if($State.Events.Count){
    "<h3>$(tr 'Recent System events (sample)' 'نمونهٔ رخدادهای اخیر سیستم')</h3>"
    foreach($e in $State.Events){"<p dir='ltr'>$(esc $e.Utc) | $(esc $e.ProviderName) | ID $(esc $e.Id) | #$(esc $e.RecordId)</p>"}
   }
   if($Result.Differences.Count){
    "<h3>$(tr 'First 50 differences. See Comparison.json for all rows.' '۵۰ تفاوت اول، جزئیات کامل در Comparison.json')</h3>"
    foreach($item in $Result.Differences|Select-Object -First 50){"<p dir='ltr'>$(esc $item.Result) · $(esc $item.Item)</p>"}
   }
   "<h3>$(tr 'Review before switching clients' 'بازبینی پیش از جابه‌جایی کاربران')</h3>"
   "<p>$(tr 'Confirm isolation of the old server, authorization, bindings, DNS identity, relay addresses and a real lease renewal on each VLAN. No client connectivity test is implied.' 'جداسازی مبدأ، مجوز دامنه، اتصال کارت شبکه، حساب DNS و آدرس Relay را کنترل کنید و تمدید واقعی آدرس را در هر VLAN بیازمایید. این گزارش اتصال کاربران را تأیید نمی‌کند.')</p>"
   foreach($n in $notes){"<p dir='ltr'>$(esc $n)</p>"}
   "<p>$(tr 'Counts are based on exported XML. A dash means not measured. Keep this report private.' 'تعدادها از XML خروجی خوانده شده‌اند. خط تیره یعنی اندازه‌گیری نشده است. گزارش را محرمانه نگه دارید.')</p>"
  )
  $html="<!doctype html><html lang='$lang' dir='$dir'><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'><meta http-equiv='Content-Security-Policy' content=""default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'""><title>$title</title><style>body{font:16px/1.65 Tahoma,Arial;background:#edf3f7;color:#15304a;margin:auto;max-width:1060px;padding:3vw}header{background:#102e48;color:white;border-radius:16px;padding:22px;font-size:23px}img{background:white;border-radius:12px;padding:6px;vertical-align:middle}main{background:white;border-radius:16px;padding:22px;margin-top:18px;overflow:auto}h2{color:$color}table{border-collapse:collapse;width:100%}td,th{padding:9px;text-align:start;border-bottom:1px solid #dae5ef}th{background:#ebf4f4}p{overflow-wrap:anywhere}</style><header><img width='48' src='data:image/svg+xml;base64,$logo' alt='Kavosh'> $title · 1.1.0 · $(esc $Name)</header><main>$($body -join [environment]::NewLine)</main></html>"
  [io.file]::WriteAllText("$Folder\$Name$suffix",$html,[text.utf8encoding]::new($false))
 }
 Write-Operation "Reports: $Folder\$Name.html and $Name.fa.html"
}
function Select-Backup([switch]$Recovery){
 $sets=@(Get-ChildItem -LiteralPath $script:Store -Directory|Where-Object {
  if($Recovery){$_.Name -match '^Before(Import|Rollback)-'}else{$_.Name -match '^(Backup|Final)-'}
 }|Sort-Object LastWriteTimeUtc -Descending)
 if(!$sets.Count){throw "No matching backups. Copy the complete backup subfolder into $script:Store"}
 for($i=0;$i -lt $sets.Count;$i++){Write-Host " $($i+1)   $($sets[$i].Name)"}
 $answer=Read-Host 'Select backup number [Enter = Back]'
 if(!$answer){return}
 if($answer -notmatch '^[1-9][0-9]{0,5}$' -or [int]$answer -gt $sets.Count){throw 'Invalid backup number.'}
 $set=Test-BackupSet $sets[([int]$answer-1)].FullName
 Write-Host "Backup from $($set.Server.Computer) | $($set.Index.CapturedUTC) | check code $($set.Receipt)"
 if((Read-Host 'Does this code match your independent source record? [Y/N]') -ne 'Y'){throw 'Backup not approved.'}
 return $set
}
function Select-Plan($Set,$State){
 $scopes=@($Set.Server.Scopes)
 for($i=0;$i -lt $scopes.Count;$i++){
  $item=$scopes[$i];$r=$Set.Index.Scopes|Where-Object Id -eq $item.Id|Select-Object -First 1
  Write-Host (" {0}  {1} {2} {3} | {4} leases | {5} reservations" -f ($i+1),$item.Id,$item.Name,$item.State,$r.Leases,$r.Reservations)
 }
 Write-Host ' 1  All IPv4 and IPv6 settings, scopes, reservations and leases'
 Write-Host ' 2  All configuration and reservations without leases (lab only)'
 Write-Host ' 3  Selected scopes with leases and family-wide server settings'
 Write-Host ' 4  Server configuration only, no scopes or leases'
 $choice=Read-Host 'Restore or compare which data? [Enter = Back]'
 if(!$choice){return}
 if($choice -notmatch '^[1-4]$'){throw 'Invalid mode.'}
 $mode=@('Full','Configuration','Selected','Server')[[int]$choice-1]
 $ids=@()
 if($mode -eq 'Selected'){
  $n=Read-Host 'Scope numbers separated by commas [Enter = Back]'
  if(!$n){return}
  foreach($text in $n.Split(',')){
   if($text.Trim() -notmatch '^[1-9][0-9]{0,5}$' -or [int]$text -gt $scopes.Count){throw 'Invalid scope number.'}
   $ids+=$scopes[([int]$text-1)].Id
  }
 }
 New-DhcpPlan $Set $State $mode $ids
}
function Show-DhcpMenu {
 Write-Host "Kavosh | DHCP migration 1.1.0 | LOCAL host $env:COMPUTERNAME" -ForegroundColor Cyan
 Write-Host @'
 BOTH SERVERS
  10 (1)  Check role, service, static IP, AD and scope health [Read + AD lookup]
 SOURCE
  20 (2)  Back up live settings, scopes, reservations, leases and database [Files]
  21 (F)  Capture final backup after you isolate clients [Does not stop DHCP]
 DESTINATION
  30 (3)  Install local DHCP Server role and management tools [Change]
  31 (4)  Choose a backup and preview import conflicts and scope selection [Read]
  32 (5)  Save recovery point, import into empty DHCP and compare [Change]
  33 (6)  Compare local DHCP with a backup and list differences [Read]
 RECOVERY
  40 (7)  Replace this host's DHCP database from its recovery point [Change]
  ?  Transfer instructions and cutover checks    B or Enter  Back
'@
 $choice=Read-Host 'Choose a two-digit action, ? help, Enter or B back'
 $aliases=@{'10'='1';'20'='2';'21'='F';'30'='3';'31'='4';'32'='5';'33'='6';'40'='7'}
 if($choice -and $aliases[$choice]){return $aliases[$choice]}
 return $choice
}
function Invoke-DhcpStep($Key){
 $folder=New-ReportFolder $script:Library DHCP
 $script:ActiveReport=$folder
 $state=Get-LocalDhcp
 Write-Data "$folder\Health.json" $state
 Save-View $folder Health $state
 Write-Operation "$($state.Computer) | $($state.OS) | DHCP $($state.Service) | AD $($state.Authorization) | $($state.Scopes.Count) scopes"
 foreach($m in $state.Conflicts){Write-Host "BLOCK: $m" -ForegroundColor Yellow}
 foreach($m in $state.Review){Write-Host "CHECK: $m"}
 if(!$state.Administrator -or ![Environment]::Is64BitProcess){
  if($Key -eq '1'){Write-Host 'Limited health report. Run elevated for full inventory.';return}
  throw '64-bit PowerShell and administrator rights required.'
 }
 $script:OwnerAdmin=$true
 $stamp=[datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)
 $script:Trace="$(New-PrivateFolder $script:DataRoot Logs)\$stamp.log"

 Write-Operation "Action $Key on $($state.Computer). Log: $script:Trace"
 foreach($item in @($state.Conflicts)+@($state.Review)){[io.file]::AppendAllText($script:Trace,"Health: $item"+[Environment]::NewLine)}
 if($Key -eq '1'){return}
 if(!$state.Server){throw 'Use Windows Server 2012 or later.'}
 if($Key -eq '3'){
  if($state.PendingRestart -or ($state.RoleInstalled -and $state.Module)){throw 'Role and tools already present or restart pending. See health report.'}
  if((Read-Host "Confirm isolated destination. Type INSTALL $env:COMPUTERNAME to install the role and tools") -cne "INSTALL $env:COMPUTERNAME"){return}
 if($script:DisplayJob){$script:DisplayJob.State.Stage='DHCP role setup'}
  $install=Install-WindowsFeature DHCP -IncludeManagementTools -ErrorAction Stop
  Write-Operation "Installation success: $($install.Success). Restart required: $($install.RestartNeeded). Repeat health check."
  return
 }
 if(!$state.CanCapture){throw 'DHCP inventory unavailable. Resolve health blockers and retry.'}
 $script:Store=New-PrivateFolder $script:DataRoot Backups
 if($Key -in '2','F'){
  $kind='Backup'
  if($Key -eq 'F'){
   if($state.Conflicts.Count){throw 'Resolve health blockers first.'}
   if((Read-Host 'Confirm DHCP requests and renewals are blocked, service running. Type ISOLATED') -cne 'ISOLATED'){return}
   $kind='Final'
  }
 if($script:DisplayJob){$script:DisplayJob.State.Stage='DHCP backup'}
  $set=Save-DhcpSet $state $kind
  Save-View $folder $kind $state $set
  return
 }
 if($script:DisplayJob){$script:DisplayJob.State.Stage='DHCP backup selection'}
 $set=Select-Backup -Recovery:($Key -eq '7')
 if(!$set){return}
 if($Key -eq '7'){
  if($set.Index.Kind -notin 'BeforeImport','BeforeRollback' -or $state.MachineGuid -ne $set.Server.MachineGuid -or $state.Computer -ne $set.Server.Computer -or $state.Conflicts.Count -or $set.Index.Warnings.Count){throw 'Recovery requires a clean local recovery point and healthy standalone service.'}
  if((Read-Host 'Isolate clients. Later leases may be lost and service interrupted. Type ISOLATED') -cne 'ISOLATED'){return}
  if((Read-Host "Type ROLLBACK $env:COMPUTERNAME to replace the DHCP database") -cne "ROLLBACK $env:COMPUTERNAME"){return}
 if($script:DisplayJob){$script:DisplayJob.State.Stage='DHCP rollback'}
  $saved=Save-DhcpSet $state BeforeRollback
  if($saved.Index.Warnings.Count -or (Test-BackupSet $set.Path).Receipt -cne $set.Receipt){throw 'Safety check failed. No rollback started.'}
  Write-Operation "Restoring native backup. Keep clients isolated. Safety copy: $($saved.Path)"
  Restore-DhcpServer -Path "$($set.Path)\Native" -Force -Confirm:$false -WarningAction Stop
  $plan=New-DhcpPlan $set $state Full @()
 }else{
  $plan=Select-Plan $set $state
  if(!$plan){return}
  Write-Operation "$($plan.From) -> $($plan.To) | $($plan.Mode) | Leases: $($plan.IncludeLeases) | Scopes: $($plan.Selected -join ', ')"
  Write-Data "$folder\Plan.json" $plan
  if($Key -ne '6'){
   foreach($msg in $plan.Blockers){Write-Operation "BLOCK: $msg"}
   foreach($msg in $plan.Review){Write-Operation "CHECK: $msg"}
   Save-View $folder Preview $state $set $plan
   if($Key -eq '4'){Write-Operation 'Preview only. Use 5 and repeat the selection to apply.';return}
  }
 }
 if($script:DisplayJob){$script:DisplayJob.State.Stage='DHCP restore or comparison'}
 $result=if($Key -eq '5'){Invoke-DhcpRestore $set $plan $folder}else{Invoke-DhcpCompare $set $plan $folder}
 if($result){
  Save-View $folder Comparison (Get-Data "$folder\After.json") $set $plan $result
  Write-Operation "Differences: $($result.Differences.Count). Review warnings, AD, DNS and relay settings. Test an isolated client before cutover."
 }else{Write-Operation 'Cancelled.'}
}
if($MyInvocation.InvocationName -eq '.'){return}
$script:DisplayJob=$null
$dhcpDisplay=($script:Library -eq $top -and [io.file]::Exists("$top\Diagnostics.ps1"))
if($dhcpDisplay){. "$top\Diagnostics.ps1"}
while($true){
 $script:Trace=$null
 $script:ActiveReport=$null
 $script:Failed=$false
 $key=switch($Action){Check{'1'} Backup{'2'} Menu{Show-DhcpMenu}}
 if(!$key -or $key -in 'Q','B'){break}
 if($key -eq '?'){
  Write-Host @'
 1. Use a private local NTFS copy. Check both servers with 1. Prepare target with 3.
 2. Use 2 for rehearsal. Freeze client traffic before F. Keep the service running.
 3. Transfer only the complete Final-* folder into Backups beside this script.
    Compare the check code with the source record. Keep the source isolated.
 4. Preview with 4. Import with 5 on an isolated empty destination. Recheck with 6.
 5. Confirm AD authorization, DNS credentials, bindings, options, VLANs and relays.
    Test a reservation, renewal and a new lease. Never run two independent pools.
 6. If import fails, keep traffic blocked. Review Logs and Report\DHCP before using 7.
'@
  continue
 }
 if($key -notmatch '^[1-7F]$'){Write-Host 'Invalid choice. Use ? for help.';continue}
 try{
  if($dhcpDisplay){Start-KavoshDisplay 'DHCP health' $null}
  Invoke-DhcpStep $key;Write-Operation 'Operation ended.'}
 catch{
  $script:Failed=$true
  $message="Failed: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber)). Check health and access. Keep affected clients isolated after any restore attempt."
  try{Write-Operation $message}catch{Write-Host $message}
  if($Action -ne 'Menu'){exit 1}
 }
 finally{if($dhcpDisplay){Stop-KavoshDisplay};if($script:ActiveReport){Show-ReportFolder $script:ActiveReport -Incomplete:$script:Failed}}
 if($Action -ne 'Menu'){break}
}
