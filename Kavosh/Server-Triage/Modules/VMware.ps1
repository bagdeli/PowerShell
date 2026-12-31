# Local parsing only. Never use a value from a log as a command or a path.
function New-VMObservation($Time,$Source,$Ref,$Kind,$Action,$Outcome,$Actor,$Address,$Target,$Link){
 $stamp=[datetimeoffset]::MinValue
 if(!$Time -or ![datetimeoffset]::TryParse([string]$Time,[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$stamp)){return}
 $when=$stamp.UtcDateTime
 if($when -lt $fromUtc -or $when -gt $toUtc){return}
 [pscustomobject][ordered]@{
  UTC=$when.ToString('o');Source=$Source;RecordID=[string]$Ref;Kind=$Kind
  Action=$Action;Outcome=$Outcome;Actor=$Actor;SourceAddress=$Address;Target=$Target;SessionID=$Link
 }
}
function Convert-HostLine([string]$Line,$Source,$Ref){
 if($Line -notmatch '^(?<time>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?)\s'){return}
 $time=$Matches.time
 $actor='';$ip='';$target='';$link='';$outcome='Observed';$kind='Access'
 if($Line -match '\bsshd(?:-session)?\[(\d+)\]'){$link='sshd/'+$Matches[1]}
 if($Line -match '\buser=([^\]]+?)(?:\s+\w+=|\])'){$actor=$Matches[1]}
 if($Line -match '\bopID=([^\]\s]+)'){$link=$Matches[1]}
 if($Line -match '\bsub=Vmsvc\.vm:([^\]]+?\.vmx)(?:\s|\])'){$target=$Matches[1]}
 if($Source -eq 'auth.log' -and $link -like 'sshd/*' -and $Line -match '\b(Accepted|Failed)\s+(\S+) for (?:invalid user )?(.+?) from (\S+) port \d+'){
  $kind=if($Matches[1] -eq 'Accepted'){'Login'}else{'Failure'}
  $outcome=$Matches[1];$action='SSH / '+$Matches[2];$actor=$Matches[3];$ip=$Matches[4]
 }elseif($Source -eq 'auth.log' -and $Line -match 'session (opened|closed) for user (\S+)'){
  $action='Session '+$Matches[1];$actor=$Matches[2]
 }elseif($Source -eq 'shell.log' -and $Line -match '\b(?:shell|login)\[(\d+)\].*?\b(?:Login|Session opened) (?:for |by )?(?:user )?(\S+)'){
  $link='shell/'+$Matches[1];$actor=$Matches[2];$action='Shell session'
 }elseif($Source -in 'hostd.log','vpxa.log' -and $Line -match '\bUser (.+)@([^\s@]+) logged (in|out)(?:\s|$|:)'){
  $actor=$Matches[1];$ip=$Matches[2];$action='Management session / '+$Matches[3]
  if($Matches[3] -eq 'in'){
   $kind='Login';$outcome='Success'
   if($Line -match '\blogged in as (.{1,140})'){$action='Management / '+$Matches[1]}
  }
 }elseif($Source -in 'hostd.log','vpxa.log' -and $Line -match 'Task (Created|Completed|Failed)\s*:\s*(haTask-(.*?)-vim\.(VirtualMachine|vm\.Snapshot|Folder|HostSystem|VirtualDiskManager|Datastore|AuthorizationManager)\.([A-Za-z0-9_]+)-\d+)(?:\s+Status\s+(\w+))?'){
  $kind='Operation';$outcome=$Matches[1];$link=$Matches[2]
  if(!$target -and $Matches[3]){$target='MoRef '+$Matches[3]}
  $action=$Matches[4]+'.'+$Matches[5]
  if($Matches[6]){$outcome+=' / '+$Matches[6]}
 }elseif($Source -in 'hostd.log','vpxa.log' -and $Line -match 'Event \d+\s*:\s*(.+?)(?:\s+(was|is|has been))?\s+(powered off|powered on|suspended|reset|removed|deleted|reconfigured|renamed|migrated|cloned)\b'){
  $kind='Operation';$target=$Matches[1];$action=$Matches[3]
 }else{return}
 New-VMObservation $time $Source $Ref $kind $action $outcome $actor $ip $target $link
}
function Convert-CenterEvent($Event,$type=$Event.GetType().Name){
 $actor=$Event.UserName;$ip=$Event.IpAddress;$target=$Event.Vm.Name
 $link=$Event.ChainId;$action=$type;$state='Observed'
 if($type -eq 'UserLoginSessionEvent'){$kind='Login';$state='Success';$action=if($Event.UserAgent){"vCenter / $($Event.UserAgent)"}else{'vCenter session'}}
 elseif($type -match 'BadUsernameSessionEvent|InvalidLogin|LoginFailed|SessionLoginFailed'){$kind='Failure';$state='Failed'}
 elseif($type -match 'UserLogoutSessionEvent|SessionTerminated'){$kind='Access'}
 elseif($type -eq 'TaskEvent'){
  $action=[string]$Event.Info.DescriptionId
  if(!$target){$target=$Event.Info.EntityName}
  if(!$actor){$actor=$Event.Info.Reason.UserName}
  if($action -notmatch 'VirtualMachine|Snapshot|[.]VM|VirtualDisk|Datastore|Authorization|Permission|HostSystem|registerVM|createVM'){return}
  $state=[string]$Event.Info.State;$kind='Operation'
 }elseif($type -match '^(Vm|DrsVm|Host|Permission|Authorization|Account|Role|Datastore|VirtualDisk|ScheduledTask)' -or $Event.EventTypeId -match 'snapshot|permission|virtualmachine'){
  $kind='Operation'
  if(!$target){$target=$Event.Host.Name}
  if($Event.EventTypeId){$action=$Event.EventTypeId}
  if($type -match 'Fail|Error|Denied'){$state='Failure'}
 }else{return}
 New-VMObservation ($Event.CreatedTime.ToUniversalTime().ToString('o')) 'vCenter' $Event.Key $kind $action $state $actor $ip $target $link
}
function Read-HostEvidence($Path,$Limit){
 $source='';$n=0;$seen=@{};$closed=@{}
 foreach($s in 'auth.log','hostd.log','vpxa.log','shell.log'){$seen[$s]=0}
 foreach($line in [IO.File]::ReadLines($Path)){
  $n++
  if($line -match '^KAVOSH_BEGIN (auth\.log|hostd\.log|vpxa\.log|shell\.log)$'){$source=$Matches[1];continue}
  if($line -match '^KAVOSH_END (\d+)$'){
   if($source){$closed[$source]=$Matches[1]}
   $source='';continue
  }
  if(!$source){continue}
  $seen[$source]++
  $row=Convert-HostLine $line $source $n
  if($row){[void]$records.Add($row)}
 }
 foreach($s in $seen.Keys){
  $state=if($closed[$s] -ne '0'){'ERROR'}elseif($seen[$s] -ge $Limit){'PARTIAL'}elseif(!$seen[$s]){'EMPTY'}else{'OK'}
  Add-VMCoverage $s $state $seen[$s] 'Current readable file only. Line limit applies. Rotated logs excluded.'
 }
}
function Add-VMCoverage($Source,$State,$Count,$Detail){
 [void]$coverage.Add([pscustomobject]@{Source=$Source;State=$State;Rows=$Count;Detail=$Detail})
 Write-Host "$Source | $State | $Count | $Detail"
}
function Assert-VMEndpoint([string]$Name){
 if(!$Name -or $Name.Length -gt 253 -or $Name -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$' -or [Uri]::CheckHostName($Name) -notin 'Dns','IPv4'){throw 'Use an IPv4 address or DNS host name without a URL, port or options.'}
}
function Get-HostEvidence {
 Assert-VMEndpoint $ESXi
 if($SSHUser -notmatch '^[A-Za-z0-9_][A-Za-z0-9_@.\\-]{0,127}$'){throw 'Enter a valid SSH account name.'}
 $ssh="$env:windir\System32\OpenSSH\ssh.exe"
 if(!(Test-Path -LiteralPath $ssh -PathType Leaf)){throw 'Windows OpenSSH Client is missing. Run the prerequisites check.'}
 $path=Join-Path $root 'ESXi.txt'
 $remote='for f in auth.log hostd.log vpxa.log shell.log; do echo KAVOSH_BEGIN $f; if test -r /var/log/$f; then tail -n LIMIT /var/log/$f; else tail -n LIMIT /var/run/log/$f; fi; rc=$?; echo KAVOSH_END $rc; done'
 $remote=$remote.Replace('LIMIT',[string]$limit)
 Write-Host 'Verify any first-use host key fingerprint with the administrator. Decline an unexpected key. Enter any password only in OpenSSH.'
 $opts=@('-F','NUL','-T','-o','StrictHostKeyChecking=ask','-o','ConnectTimeout=15','-o','NumberOfPasswordPrompts=1','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=2','-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-p',"$SSHPort",'-l',$SSHUser,$ESXi,$remote)
 $w=Writer $path
 $old=[Console]::OutputEncoding
 try{
  [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
  & $ssh @opts | ForEach-Object {$w.WriteLine($_)}
  $rc=$LASTEXITCODE
 }finally{$w.Dispose();[Console]::OutputEncoding=$old}
 Read-HostEvidence $path $limit
 if($rc){throw "OpenSSH exit $rc. Confirm SSH access and the host key. No retry performed."}
}
function Get-CenterEvidence {
 Assert-VMEndpoint $vCenter
 if(!(Get-Module -ListAvailable VMware.VimAutomation.Core)){throw 'PowerCLI Core is missing in this shell. Run the prerequisites check.'}
 Import-Module VMware.VimAutomation.Core -ErrorAction Stop
 $old=(Get-PowerCLIConfiguration -Scope Session).InvalidCertificateAction
 $server=$null;$count=0;$w=$null
 try{
  Set-PowerCLIConfiguration -Scope Session -InvalidCertificateAction Fail -Confirm:$false | Out-Null
  if([string](Get-PowerCLIConfiguration -Scope Session).InvalidCertificateAction -ne 'Fail'){throw 'Strict certificate validation unavailable.'}
  $name=Read-Host 'vCenter account (user@domain)'
  if(!$name){throw 'No vCenter account supplied.'}
  $cred=New-Object System.Management.Automation.PSCredential($name,(Read-Host 'vCenter password' -AsSecureString))
  $server=Connect-VIServer -Server $vCenter -Port $VCPort -Protocol https -Credential $cred -NotDefault -ErrorAction Stop
  if(!$server.IsConnected -or $server.ExtensionData.Content.About.ApiType -ne 'VirtualCenter'){throw 'The endpoint is not a connected vCenter service.'}
  $w=Writer (Join-Path $root 'vCenter.jsonl')
  $end=$toUtc;$seen=@{};$truncated=$false
  while($end -gt $fromUtc){
   $begin=$end.AddHours(-1)
   if($begin -lt $fromUtc){$begin=$fromUtc}
   $batch=@(Get-VIEvent -Server $server -Start $begin.ToLocalTime() -Finish $end.ToLocalTime() -ErrorAction Stop | Select-Object -First ($limit-$count+1))
   foreach($e in $batch){
    $id=[string]$e.Key
    if($seen.ContainsKey($id)){continue}
    if($count -ge $limit){$truncated=$true;break}
    $seen[$id]=$true;$count++
    $row=Convert-CenterEvent $e
    if($row){[void]$records.Add($row)}
    $entry=[ordered]@{UTC=$e.CreatedTime.ToUniversalTime().ToString('o');Key=$id;Type=$e.GetType().Name;User=$e.UserName;IP=$e.IpAddress;VM=$e.Vm.Name;Host=$e.Host.Name;Chain=$e.ChainId;Message=$e.FullFormattedMessage;Observation=$row}
    $w.WriteLine((ConvertTo-Json -InputObject $entry -Depth 5 -Compress))
   }
   if($truncated -or ($count -ge $limit -and $begin -gt $fromUtc)){$truncated=$true;break}
   $end=$begin
  }
  $state=if($truncated){'PARTIAL'}elseif(!$count){'EMPTY'}else{'OK'}
  Add-VMCoverage 'vCenter' $state $count 'Visible events only. Subject to retention, privileges and the event cap.'
 }finally{
  if($w){$w.Dispose()}
  if($server){Disconnect-VIServer -Server $server -Confirm:$false -ErrorAction SilentlyContinue}
  if(!$old){$old='Unset'}
  Set-PowerCLIConfiguration -Scope Session -InvalidCertificateAction $old -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
  $cred=$null
 }
}
function Publish-VMReport {
 $sorted=@($records | Sort-Object UTC -Descending)
 $logins=@($sorted|Where-Object Kind -eq Login)
 $failed=@($sorted|Where-Object Kind -eq Failure)
 $ops=@($sorted|Where-Object Kind -eq Operation)
 $other=@($sorted|Where-Object Kind -eq Access)
 $latest=@($logins|Where-Object Actor|Group-Object Source,Actor|ForEach-Object {$_.Group[0]}|Sort-Object UTC -Descending)
 $summary=[ordered]@{
  Tool='Kavosh VMware Review';Version=$version;ESXi=$ESXi;vCenter=$vCenter
  FromUtc=$fromUtc.ToString('o');ToUtc=$toUtc.ToString('o');Limit=$limit;Coverage=@($coverage)
  Logins=$logins.Count;Failures=$failed.Count;Operations=$ops.Count;SessionChanges=$other.Count
  LastByAccount=$latest;Simulated=[bool]$simulated
 }
 [IO.File]::WriteAllText("$root\Summary.json",(ConvertTo-Json -InputObject $summary -Depth 6),$utf)
 foreach($table in 'Timeline','LastByAccount','Operations','Coverage'){
  $items=switch($table){'Timeline'{$sorted} 'LastByAccount'{$latest} 'Operations'{$ops} 'Coverage'{$coverage}}
  if(!$items){continue}
  $items | ForEach-Object {
   $row=[ordered]@{}
   foreach($p in $_.PSObject.Properties){
    $v=[string]$p.Value
    if($v -match '^\s*[=+@-]'){$v="'"+$v}
    $row[$p.Name]=$v
   }
   [pscustomobject]$row
  } | Export-Csv -LiteralPath "$root\$table.csv" -NoTypeInformation -Encoding UTF8
 }
 $assets="$base\assets"
 . "$assets\ReportLanguage.ps1"
 $translations=[IO.File]::ReadAllText("$assets\fa.json")|ConvertFrom-Json
 $logo=[Convert]::ToBase64String([IO.File]::ReadAllBytes("$assets\Kavosh.svg"))
 $css=[IO.File]::ReadAllText("$assets\report.css")
 $js=[IO.File]::ReadAllText("$assets\report.js")
 $sha=[Security.Cryptography.SHA256]::Create()
 try{$hash=[Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($js)))}finally{$sha.Dispose()}
 foreach($inPersian in $false,$true){
  $lang=Select-Caption en fa
  $dir=Select-Caption ltr rtl
  $alt=Select-Caption 'VMware.fa.html' 'VMware.html'
  $stamp=if($simulated){'SIMULATED EXAMPLE'}else{Select-Caption 'Confidential evidence' 'شواهد محرمانه'}
  $title=Select-Caption 'VMware access and activity' 'ورودها و فعالیت‌های VMware'
  $stats=@(
   New-ServerStat $(Select-Caption 'Successful logins' 'ورود موفق') $logins.Count 'logins' '' 0 0
   New-ServerStat $(Select-Caption 'Login failures' 'ورود ناموفق') $failed.Count 'failed' 'caution' 0 0
   New-ServerStat $(Select-Caption 'Operation records' 'رکورد عملیات') $ops.Count 'ops' '' 0 0
   New-ServerStat $(Select-Caption 'Incomplete sources' 'منابع ناقص') @($coverage|Where-Object State -in 'ERROR','PARTIAL').Count 'coverage' 'alert' 0 0
  ) -join ''
  $html=Writer (Join-Path $root (Select-Caption 'VMware.html' 'VMware.fa.html'))
  try{
   $html.WriteLine(@"
<!doctype html><html lang="$lang" dir="$dir"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-$hash'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'">
<title>Kavosh | $title</title><style>$css</style></head><body>
<div class="hero"><div class="wrap titlebar"><div><div class="over">Kavosh Server Triage $version / $stamp</div><h1>$title</h1>
<p dir="ltr">ESXi $(EncodeHtml $ESXi) · vCenter $(EncodeHtml $vCenter)</p><p dir="ltr">$($summary.FromUtc) — $($summary.ToUtc)</p>
<a style="color:inherit" href="$alt">$(Select-Caption 'فارسی' 'English')</a> <button id="print">$(Select-Caption 'Print' 'چاپ')</button></div><img width="112" alt="Kavosh" src="data:image/svg+xml;base64,$logo"></div></div>
<main id="overview" class="wrap"><div class="stats">$stats</div>
<p>$(Select-Caption 'All times UTC. Verify clock alignment, retention and permissions. A service account may represent a broker. Created is a request, not proof of completion. See Timeline.csv for all selected records.' 'زمان‌ها به وقت UTC هستند. ساعت میزبان‌ها، مدت نگهداری و مجوزها را بررسی کنید. حساب واسط لزوماً هویت شخص را نشان نمی‌دهد. Created فقط درخواست انجام کار است. تمام رکوردهای منتخب در Timeline.csv قرار دارند.')</p>
<div class="toolbar"><input id="search" type="search" placeholder="$(Select-Caption 'Search displayed records' 'جست‌وجو در رکوردهای نمایشی')">
<select id="level"><option value="">$(Select-Caption 'All' 'همه')</option><option value="bad">$(Select-Caption 'Errors' 'خطاها')</option></select>
<button id="clear">$(Select-Caption 'Clear' 'پاک کردن')</button><button id="open">$(Select-Caption 'Expand' 'باز کردن')</button><button id="close">$(Select-Caption 'Collapse' 'بستن')</button><span id="n"></span></div><section data-group>
"@)
   $cols=@('UTC','Source','Actor','SourceAddress','Action','Outcome','Target','SessionID','RecordID')
   $hint=Select-Caption 'Newest 200 displayed. Session ID holds the source task, session or event chain ID. References are source-specific.' '۲۰۰ مورد آخر نمایش داده می‌شود. ستون شناسه شامل شمارهٔ نشست، عملیات یا زنجیرهٔ رخداد در همان منبع است.'
   Grid 'coverage' $(Select-Caption 'Source coverage' 'پوشش منابع') $coverage @('Source','State','Rows','Detail') $(Select-Caption 'ESXi current files only. Older rotations and inaccessible events may be missing.' 'فقط فایل جاری ESXi خوانده شد. رخدادهای بایگانی یا فاقد دسترسی ممکن است غایب باشند.') -Open
   Grid 'latest' $(Select-Caption 'Last successful login per account and source' 'آخرین ورود موفق هر حساب در هر منبع') @($latest|Select-Object -First 200) $cols $hint -Open
   Grid 'ops' $(Select-Caption 'VM operations and management changes' 'عملیات ماشین مجازی و تغییرات مدیریتی') @($ops|Select-Object -First 200) $cols $hint -Open
   Grid 'logins' $(Select-Caption 'Recent successful logins' 'ورودهای موفق اخیر') @($logins|Select-Object -First 200) $cols $hint
   Grid 'failed' $(Select-Caption 'Failed authentication' 'تلاش‌های ناموفق ورود') @($failed|Select-Object -First 200) $cols $hint
   Grid 'sessions' $(Select-Caption 'Other session records' 'سایر رخدادهای نشست') @($other|Select-Object -First 200) $cols $hint
   $html.WriteLine("</section></main><script>$js</script></body></html>")
  }finally{$html.Dispose()}
 }
 Get-ChildItem -LiteralPath $root -File | Where-Object Name -ne 'Manifest.csv' | ForEach-Object {
  [pscustomobject]@{File=$_.Name;Bytes=$_.Length;SHA256=(Get-FileHash -LiteralPath $_.FullName).Hash}
 }|Export-Csv -LiteralPath "$root\Manifest.csv" -Encoding UTF8 -NoTypeInformation
 Write-Host "Reports: $root"
 Write-Host "Manifest SHA-256: $((Get-FileHash -LiteralPath "$root\Manifest.csv").Hash)"
}
