# Authorized event review. Only the fixed reader below runs on a selected host.
function New-Incident {
 [pscustomobject]@{Rows=[collections.generic.list[object]]::new();Coverage=[collections.generic.list[object]]::new()}
}
function Add-Observation($Case,$Category,$Machine,$State,$Item,$Details,$At='',$Record=''){
 $Case.Rows.Add([pscustomobject][ordered]@{Category=$Category;Computer=$Machine;State=$State;UTC=[string]$At;Record=[string]$Record;Item=[string]$Item;Details=[string]$Details})
}
function Add-Source($Case,$Machine,$Name,$State,$Detail){
 $Case.Coverage.Add([pscustomobject]@{Computer=$Machine;Source=$Name;State=$State;Details=[string]$Detail})
}
function Export-CaseRows($Items,$File){
 $csvOptions=@{Encoding='UTF8'};if($PSVersionTable.PSVersion.Major -lt 6){$csvOptions.NoTypeInformation=$true}
 if(!$Items.Count){return}
 $Items|ForEach-Object {
  $safe=[ordered]@{}
  foreach($field in $_.psobject.Properties){
   $v=[string]$field.Value
   if($v -match '^\s*[=+@-]|^[\t\r\n]'){$v="'"+$v}
   $safe[$field.Name]=$v
  }
  [pscustomobject]$safe
 }|Export-Csv -LiteralPath $File @csvOptions
}
function Save-Incident($Case,$Folder,$Kind,$Computer){
 $csvOptions=@{Encoding='UTF8'};if($PSVersionTable.PSVersion.Major -lt 6){$csvOptions.NoTypeInformation=$true}
 $ErrorActionPreference='Stop'
 $rows=$Case.Rows.ToArray();$sources=$Case.Coverage.ToArray()
 $unknown=@($sources|Where-Object State -in 'Unknown','Partial').Count+@($rows|Where-Object State -eq Unknown).Count
 $review=@($rows|Where-Object State -in 'Review','Detection').Count
 $status=if($unknown){'Partial'}elseif($review){'Review'}else{'Collected'}
 $meta=[ordered]@{Computer=$Computer;Type=$Kind;UTC=[datetime]::UtcNow.ToString('o');Status=$status;Unknown=$unknown;Review=$review;Observations=$rows.Count;Sources=$sources}
 $meta|ConvertTo-Json -Depth 5|Set-Content -LiteralPath "$Folder\Review.json" -Encoding UTF8
 Export-CaseRows $rows "$Folder\Observations.csv"
 Export-CaseRows $sources "$Folder\Sources.csv"
 function encodeValue($v){if([string]$v -eq ''){return '—'};[Net.WebUtility]::HtmlEncode([string]$v)}
 foreach($fa in $false,$true){
  function localText($en,$ir){if($fa){$ir}else{$en}}
  $lang=localText en fa;$dir=localText ltr rtl
  $title=switch($Kind){
   SavedReview {localText 'Saved security event review' 'بازخوانی رخدادهای امنیتی آرشیو'}
   SignIns {localText 'Sign-in investigation' 'بررسی ورود و فعالیت نشست'}
   DirectoryAudit {localText 'Directory and policy audit' 'ممیزی ساختار و دسترسی‌های دامنه'}
   NetworkApps {localText 'Network applications and image checks' 'برنامه‌های شبکه و اعتبار فایل‌ها'}
  }
  $note=switch($Kind){
   SavedReview {localText 'Archive only. Up to 100 recent matching sign-ins. Incomplete time coverage and missing session boundaries are possible. Verify against EVTX.' 'بازخوانی آفلاین تا ۱۰۰ ورود اخیر از رخدادهای منتخب. بازهٔ زمانی و مرز نشست ممکن است ناقص باشد. نتیجه را با لاگ اصلی تطبیق دهید.'}
   SignIns {localText 'Match on host, time and logon ID. A matching SID on another host is a lead, not a shared session. File access cannot prove creation. Sysmon 11 includes overwrites.' 'شناسهٔ نشست فقط در همان میزبان و بازه بررسی می‌شود. تطابق شناسهٔ حساب در میزبان دیگر یک سرنخ است. دسترسی به فایل، ایجاد آن را اثبات نمی‌کند. رویداد ۱۱ شامل بازنویسی هم می‌شود.'}
   DirectoryAudit {localText 'OU snapshot and linked policies. Access entries do not prove effective access. Change history is domain-wide on selected DCs only. Check SACLs, audit policy and retention before drawing conclusions.' 'تصویر وضعیت واحد سازمانی و سیاست‌های مرتبط. مجوز ثبت‌شده لزوماً دسترسی مؤثر نیست. تغییرات مربوط به کل دامنه در کنترلرهای منتخب است. تنظیم ممیزی، ثبت تغییر اشیا و نگهداری لاگ را بررسی کنید.'}
   NetworkApps {localText 'Point-in-time TCP and UDP observations. A bound socket is not evidence of remote access. Valid signatures do not establish safety. Scans examine disk files only.' 'تصویر لحظه‌ای ارتباطات. وجود پورت باز اثبات دسترسی از بیرون نیست. امضای معتبر به‌تنهایی ایمنی فایل را تضمین نمی‌کند. اسکن فقط فایل روی دیسک را بررسی می‌کند.'}
  }
  $captions=@{Category='گروه';Computer='میزبان';State='وضعیت';Record='رکورد';Item='مشاهده';Details='جزئیات';Source='منبع';Review='بازبینی';Detection='تشخیص';Unknown='نامشخص';Partial='ناقص';Context='شاهد';Verified='امضای معتبر';Collected='گردآوری شد';Empty='بدون رکورد';'Recent sign-ins'='ورودهای اخیر';'Session activity'='فعالیت نشست';'Other hosts'='میزبان‌های دیگر';'Permission changes'='تغییرات دسترسی';'Group Policy'='سیاست گروهی';'OU permissions'='مجوزهای واحد سازمانی';'Directory structure'='ساختار دامنه';'Network applications'='برنامه‌های شبکه';'Antimalware'='ضدبدافزار';'Group changes'='تغییرات گروه‌ها';'Access differences'='تفاوت مجوزها با نوبت پیشین'}
  function cap($v){if($fa -and $captions[$v]){$captions[$v]}else{encodeValue $v}}
  $html=@(
   "<!doctype html><html lang='$lang' dir='$dir'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><meta http-equiv='Content-Security-Policy' content=""default-src 'none';style-src 'unsafe-inline';base-uri 'none'""><title>$title</title>"
   '<style>body{background:#eef3f7;font:16px/1.75 Tahoma,Arial;color:#163246;max-width:1400px;margin:auto;padding:3%}header{background:#10334c;color:white;padding:24px;border-radius:16px}h1{font-size:26px}a{display:inline-block;padding:5px 12px;margin:4px;border-radius:8px;color:#164266;background:#e2effb}details{margin:16px 0;background:white;border-radius:14px;padding:14px}summary{font-size:19px;font-weight:bold;cursor:pointer}section{overflow:auto;max-height:65vh}table{width:100%;border-collapse:collapse;font-size:14px}th{background:#184662;color:white;position:sticky;top:0}td,th{padding:10px;text-align:start;border-bottom:1px solid #cbd8df;min-width:95px;overflow-wrap:anywhere}td:last-child{min-width:310px}td:nth-last-child(2){min-width:150px}tr:target{outline:3px solid #2681ba;outline-offset:-3px}tr{scroll-margin-top:58px}tr:hover{background:#f0f7ff}.Review,.Partial,.Unknown{background:#fff0c2;color:#804900}.Detection{color:#97152a;background:#ffe2e4}.Verified{background:#d8f4e8;color:#065633}.State{font-weight:bold}@media print{section{max-height:none;overflow:visible}td,th,td:last-child,td:nth-last-child(2){min-width:0;font-size:8pt;padding:3px}table{table-layout:fixed}}</style>'
   "<header>KAVOSH · $(encodeValue $Computer) · $($meta.UTC)<h1>$title</h1>$(cap $status) · $(localText 'Rows' 'ردیف') $($rows.Count) · $(localText 'Coverage gaps and unknown rows' 'کمبود شواهد و ردیف نامشخص') $unknown</header><p>$note</p>"
   "<p>$(localText 'First 250 rows per group. See Observations.csv and Sources.csv for all collected rows. Missing evidence is inconclusive.' 'تا ۲۵۰ ردیف در هر بخش. همه ردیف‌های جمع‌آوری‌شده در Observations.csv و Sources.csv هستند. نبود شواهد به معنی نبود رخداد نیست.')</p>"
   $groups=@([pscustomobject]@{Name='Source';Group=$sources})+@($rows|Group-Object Category)
   $n=0
   foreach($g in $groups){
    $n++;$idx=0
    $fields=if($n -eq 1){'Computer','Source','State','Details'}else{'Computer','State','UTC','Record','Item','Details'}
    "<details open id='s$n'><summary>$(cap $g.Name) · $($g.Group.Count)"
    foreach($flag in 'Detection','Review','Partial','Unknown','Verified','Context','Collected','Empty'){
     $matchesForFlag=@($g.Group|Where-Object State -eq $flag)
     if($matchesForFlag.Count){
      $position=$g.Group.IndexOf($matchesForFlag[0])
      if($position -lt 250){"<a class='$flag' href='#s$n-$position'>$(cap $flag) $($matchesForFlag.Count)</a>"}else{"<span class='$flag'>$(cap $flag) $($matchesForFlag.Count) · CSV</span>"}
     }
    }
    '</summary><section><table><thead><tr>'
    foreach($f in $fields){"<th>$(cap $f)</th>"}
    '</tr></thead><tbody>'
    foreach($r in ($g.Group|Select-Object -First 250)){
     "<tr id='s$n-$idx'>";$idx++
     foreach($f in $fields){
      if($f -eq 'State'){"<td class='State $(encodeValue $r.State)'>$(cap $r.State)</td>"}
      else{"<td><bdi dir='auto'>$(encodeValue $r.$f)</bdi></td>"}
     }
     '</tr>'
    }
    '</tbody></table></section></details>'
   }
   '</html>'
  )
  $html|Set-Content -LiteralPath "$Folder\Review.$lang.html" -Encoding UTF8
 }
 $manifest=@(Get-ChildItem -LiteralPath $Folder -Recurse -File |Where-Object Name -ne 'Manifest.csv')
 $manifest|ForEach-Object {[pscustomobject]@{File=$_.FullName.Substring($Folder.Length+1);SHA256=(Get-FileHash -LiteralPath $_.FullName).Hash}}|Export-Csv -LiteralPath "$Folder\Manifest.csv" @csvOptions
 Write-Host "$Kind | $status | $($rows.Count) observations | $unknown gaps | $review for review"
 if($unknown){return 2};if($review){return 3};return 0
}
$script:AuditReader={
 param($Kind,$From,$Until,$Limit)
 $ErrorActionPreference='Stop'
 $log='Security'
 $ids=switch($Kind){
  'Logons' {4624;4625}
  'Session' {4608;4624;4634;4647;4657;4663;4670;4672;4688;4697;4698;4702;4720;4726;4728;4732;4756;5145;1102}
  'Directory' {1102;4670;4704;4705;4719;4720;4722;4725;4726;4728;4729;4732;4733;4739;4756;4757;5136;5137;5139;5141}
  'Sysmon' {$log='Microsoft-Windows-Sysmon/Operational';1;3;11}
  'Defender' {$log='Microsoft-Windows-Windows Defender/Operational';1116;1117;1118;1119;5001;5007}
  default {throw 'Unsupported event review.'}
 }
 $filter=@{LogName=$log;Id=[int[]]$ids;StartTime=[datetime]$From;EndTime=[datetime]$Until}
 $keys='SubjectUserName SubjectDomainName SubjectUserSid SubjectLogonId TargetLogonId TargetUserName TargetDomainName TargetUserSid TargetSid LogonType IpAddress IpPort WorkstationName AuthenticationPackageName MemberName MemberSid ObjectType ObjectName ObjectDN ObjectClass AttributeLDAPDisplayName OpCorrelationID OperationType ClassName AccessMask PrivilegeList ProcessName NewProcessName ServiceName TaskName ShareName RelativeTargetName User LogonId ProcessGuid Image TargetFilename DestinationIp DestinationPort Status SubStatus' -split ' '
 $count=0;$missed=0
 try{
  Get-WinEvent -FilterHashtable $filter -MaxEvents ($Limit+1) -ErrorAction Stop|ForEach-Object {
   $count++
   if($count -le $Limit){
    try{
     $event=[xml]$_.ToXml()
     $data=@{}
     foreach($v in $event.Event.EventData.Data){
      $k=[string]$v.Name
      if($k -in $keys -or $k -in 'Threat Name','Action Name','Path','Error Code'){
       $value=[string]$v.InnerText
       if($value.Length -gt 1200){$value=$value.Substring(0,1200)+'...'}
       $data[$k]=($value -replace '[\x00-\x1f\u202a-\u202e\u2066-\u2069]',' ')
      }
     }
     [pscustomobject]@{Kind=$Kind;Node=$env:COMPUTERNAME;Time=$_.TimeCreated.ToUniversalTime().ToString('o');Id=$_.Id;Record=$_.RecordId;Fields=[pscustomobject]$data}
    }catch{$missed++}
    finally{$_.Dispose()}
   }
  }
 }catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}
 $first=$null
 try{$first=(Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated.ToUniversalTime()}catch{}
 [pscustomobject]@{Kind='Coverage';Count=$count;Lost=$missed;First=$first;Channel=$log}
}
function Read-AuditWindow($Case,$Node,$Kind,[datetime]$From,[datetime]$Until,[int]$Limit=10000){
 $ErrorActionPreference='Stop'
 $fromUtc=$From.ToUniversalTime();$untilUtc=$Until.ToUniversalTime()
 $meta=$null;$session=$null
 $label="$Kind / $($fromUtc.ToString('o')) - $($untilUtc.ToString('o'))"
 Write-Host "Reading $Node | $label | at most $Limit records"
 try{
  if($Node -eq $env:COMPUTERNAME){
   $batch=@(& $script:AuditReader $Kind $fromUtc $untilUtc $Limit)
  }else{
   if(!(Test-DCName $Node) -or !$Case.Approved -or $Node -notin $Case.Approved){throw 'Host was not approved.'}
   $options=New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 90000
   $session=New-PSSession -ComputerName $Node -Authentication Kerberos -SessionOption $options -ErrorAction Stop
   $batch=@(Invoke-Command -Session $session -ScriptBlock $script:AuditReader -ArgumentList $Kind,$fromUtc,$untilUtc,$Limit -ErrorAction Stop)
  }
  $meta=$batch|Where-Object Kind -eq Coverage|Select-Object -Last 1
  if(!$meta){throw 'Source did not provide a receipt.'}
  $state=if($meta.Count -gt $Limit -or $meta.Lost -or !$meta.First -or $meta.First -gt $fromUtc){'Partial'}elseif(!$meta.Count){'Empty'}else{'Collected'}
  $oldest=if($meta.First){$meta.First.ToUniversalTime().ToString('o')}else{'Unknown'}
  Add-Source $Case $Node $label $state "$($meta.Channel) | newest $([math]::Min([int]$meta.Count,$Limit)) | limit $Limit | truncated $($meta.Count -gt $Limit) | unreadable $($meta.Lost) | oldest UTC $oldest"
  foreach($entry in $batch){
   if($entry.Kind -eq $Kind){
    if($entry.Node -ne $Node.Split('.')[0]){throw 'Host identity mismatch.'}
    $entry.Node=$Node;$entry
   }
  }
 }catch{Add-Source $Case $Node $label Unknown $_.Exception.Message;Write-Warning "Cannot read $Kind on $Node. See Sources.csv."}
 finally{if($session){Remove-PSSession $session -ErrorAction SilentlyContinue}}
}
function Read-ApprovedHosts($Candidates){
 $all=@($Candidates|Where-Object {Test-DCName $_}|Sort-Object -Unique)
 if(!$all.Count){Write-Host 'No eligible hosts in this scope.';return}
 for($i=0;$i -lt $all.Count;$i++){Write-Host (' {0}  {1}' -f ($i+1),$all[$i])}
 $a=Read-Host 'Authorized host numbers, comma separated, up to 20 (Enter skips)'
 if(!$a){return}
  $pick=@($(foreach($part in $a.Split(',')){
  if($part.Trim() -notmatch '^\d{1,6}$' -or [int]$part -lt 1 -or [int]$part -gt $all.Count){throw 'Invalid host selection.'}
  $all[[int]$part-1]
 })|Sort-Object -Unique)
 if($pick.Count -gt 20){throw 'Select up to 20 hosts per run.'}
 Write-Host "Read Windows event logs via Kerberos using the current account: $($pick -join ', ')"
 if((Read-Host 'Authorized to read these specific hosts? [y/N]') -eq 'y'){return $pick}
}
function Get-ApprovedOU {
 $dn=Read-Host 'OU distinguished name in the joined domain (Enter cancels)'
 if(!$dn){return}
 Import-Module ActiveDirectory -ErrorAction Stop
 $domain=Get-ADDomain -Current LocalComputer -ErrorAction Stop
 if(!$dn.StartsWith('OU=',[StringComparison]::OrdinalIgnoreCase) -or !$dn.EndsWith(','+$domain.DistinguishedName,[StringComparison]::OrdinalIgnoreCase)){throw 'Use a specific OU in the joined domain.'}
 $unit=Get-ADOrganizationalUnit -Server $domain.DNSRoot -Identity $dn -ErrorAction Stop
 if(!$unit.DistinguishedName.Equals($dn,[StringComparison]::OrdinalIgnoreCase)){throw 'Check the OU distinguished name.'}
 [pscustomobject]@{DN=$unit.DistinguishedName;Domain=$domain.DNSRoot;ID=$unit.ObjectGUID}
}
function Test-InvestigationID($a,$b){
 if(!$a -or !$b -or $a -notmatch '^0x[0-9a-f]{1,16}$' -or $b -notmatch '^0x[0-9a-f]{1,16}$'){return $false}
 $key=[Convert]::ToUInt64($a.Substring(2),16)
 return ($key -notin 0,996,997,998,999 -and $key -eq [Convert]::ToUInt64($b.Substring(2),16))
}
function Get-UserLabel($f){
 "$($f.TargetDomainName)\$($f.TargetUserName)"
}
function Add-LoginRows($Case,$events){
 $i=0
 foreach($e in $events){
  $i++;$f=$e.Fields
  $state=if($e.Id -eq 4625){'Review'}else{'Context'}
  $burst=''
  if($e.Id -eq 4624 -and $f.IpAddress -and $f.IpAddress -notin '-','::1','127.0.0.1' -and $f.TargetUserName){
   $lower=[datetimeoffset]::Parse($e.Time).AddMinutes(-10)
   $failed=@($events|Where-Object {$_.Id -eq 4625 -and $_.Time -lt $e.Time -and [datetimeoffset]::Parse($_.Time) -ge $lower -and $_.Fields.IpAddress -eq $f.IpAddress -and $_.Fields.TargetUserName -eq $f.TargetUserName -and $_.Fields.TargetDomainName -eq $f.TargetDomainName})
   if($failed.Count -ge 5){$state='Review';$burst="Review: $($failed.Count) failures in prior 10 min in displayed sample | "}
  }
  $desc="$($burst)Type $($f.LogonType) | $($f.IpAddress) | $($f.WorkstationName) | $($f.AuthenticationPackageName) | $($f.TargetLogonId) | $($f.Status) $($f.SubStatus)"
  Add-Observation $Case 'Recent sign-ins' $e.Node $state "$i. $(Get-UserLabel $f)" $desc $e.Time "$($e.Id) / $($e.Record)"
 }
}
function Add-SessionTimeline($Case,$Login,$Events){
 $f=$Login.Fields;$key=$f.TargetLogonId;$sid=$f.TargetUserSid
 if($Login.Id -ne 4624 -or !(Test-InvestigationID $key $key)){
  Add-Source $Case $Login.Node Session Unknown 'No usable successful logon ID. A failed attempt did not establish a session.';return
 }
 if(@($Case.Coverage|Where-Object {$_.Computer -eq $Login.Node -and $_.Source -like 'Session / *' -and ($_.State -eq 'Unknown' -or $_.Details -match 'truncated True|unreadable [1-9]')}).Count){
  Add-Source $Case $Login.Node Session Partial 'Security boundaries uncertain. Narrow the time window. No events attributed.';return
 }
 $guids=@{};$matched=0
 $start=[datetimeoffset]::Parse($Login.Time)
 foreach($e in ($Events|Where-Object Node -eq $Login.Node|Sort-Object Time,Record)){
  $when=[datetimeoffset]::Parse($e.Time)
  if($when -lt $start -or ($e.Record -eq $Login.Record -and $e.Kind -ne 'Sysmon')){continue}
  $p=$e.Fields
  if($e.Kind -eq 'Sysmon'){
   if($e.Id -eq 1 -and (Test-InvestigationID $key $p.LogonId) -and $p.ProcessGuid -and $p.ProcessGuid -ne [guid]::Empty.ToString('B')){
    $guids[$p.ProcessGuid]=$true
    $label="Process started | $($p.Image)"
   }elseif($p.ProcessGuid -and $guids[$p.ProcessGuid] -and $e.Id -in 3,11){
    $label=if($e.Id -eq 11){"File created or overwritten | $($p.TargetFilename)"}else{"Network event | $($p.DestinationIp) / $($p.DestinationPort)"}
   }else{continue}
   $detail="Sysmon | process GUID $($p.ProcessGuid) | $($p.Image)"
  }else{
   if($e.Id -eq 1102){Add-Source $Case $e.Node 'Session boundary' Partial 'Security log was cleared.';break}
   if($e.Record -le $Login.Record){continue}
   if($e.Id -eq 4608 -or ($e.Id -eq 4624 -and (Test-InvestigationID $key $p.TargetLogonId))){
    Add-Source $Case $e.Node 'Session boundary' Partial "Stopped at $($e.Id) / $($e.Record)";break
   }
   if($e.Id -eq 4634 -and (Test-InvestigationID $key $p.TargetLogonId)){Add-Source $Case $e.Node 'Session end' Collected $e.Time;break}
   if(!(Test-InvestigationID $key $p.SubjectLogonId)){continue}
   if($sid -and $p.SubjectUserSid -and $p.SubjectUserSid -ne $sid){continue}
   $label=switch($e.Id){
    4663 {"Object access | $($p.ObjectType) | $($p.ObjectName) | mask $($p.AccessMask)"}
    4688 {"Process creation | $($p.NewProcessName)"}
    5145 {"Share access check | $($p.ShareName) | $($p.RelativeTargetName)"}
    4672 {'Special privileges assigned'}
    4647 {'Logoff initiated'}
    4697 {"Service installed | $($p.ServiceName)"}
    4698 {"Scheduled task created | $($p.TaskName)"}
    4702 {"Scheduled task changed | $($p.TaskName)"}
    default {"Security $($e.Id) | $($p.TargetUserName) | $($p.ObjectName)"}
   }
   $detail="Security | subject logon $key | $($p.SubjectUserName) | $($p.ProcessName)"
  }
  $matched++
  Add-Observation $Case 'Session activity' $e.Node Context $label $detail $e.Time "$($e.Id) / $($e.Record)"
 }
 Add-Source $Case $Login.Node 'Session correlation' $(if($matched){'Collected'}else{'Empty'}) "$matched matching observations. Subject context does not establish intent."
}
function Get-RecentSignIns($Case,$Days){
 $now=[datetime]::UtcNow
 $events=@(Read-AuditWindow $Case $env:COMPUTERNAME Logons $now.AddDays(-$Days) $now 5000)
 $events=@($events|Where-Object {$_.Fields.LogonType -in '2','3','7','8','9','10','11','12','13' -and $_.Fields.TargetUserName -notmatch '\$$|^(DWM|UMFD)-\d+$'}|Select-Object -First 100)
 Add-LoginRows $Case $events
 Add-Source $Case $env:COMPUTERNAME 'Display scope' Context 'Up to 100 recent interactive, remote, network and unlock events from the newest 5000. Machine and desktop service names excluded.'
 $events
}
function Find-RelatedSignIns($Case,$Login,$Events){
 $sid=$Login.Fields.TargetUserSid
 if($sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$'){return}
 foreach($e in $Events){
  if($e.Id -ne 4624 -or $sid -ne $e.Fields.TargetUserSid -or $e.Node.Split('.')[0] -eq $Login.Node.Split('.')[0]){continue}
  Add-Observation $Case 'Other hosts' $e.Node Context (Get-UserLabel $e.Fields) "Same SID only | type $($e.Fields.LogonType) | $($e.Fields.IpAddress) | separate logon $($e.Fields.TargetLogonId)" $e.Time "4624 / $($e.Record)"
 }
}
function Show-SignInReview($Case,$Days){
 $list=@(Get-RecentSignIns $Case $Days)
 if(!$list.Count){Write-Host 'No matching recent sign-ins returned. Review coverage.';return}
 Write-Host 'UTC | event 4624 success / 4625 failure | type 2 console, 3 network, 10 Remote Desktop'
 for($i=0;$i -lt $list.Count;$i++){
  $e=$list[$i];$f=$e.Fields
  if($e.Id -eq 4624 -and $Case.Rows[$i].State -eq 'Review'){Write-Host 'Review: success after repeated failures from the same source.' -ForegroundColor Yellow}
  Write-Host ('{0,3}  {1}  {2}  type {3}  {4}  {5}' -f ($i+1),$e.Time,$e.Id,$f.LogonType,(Get-UserLabel $f),$f.IpAddress)
 }
 do{$v=Read-Host 'Row to analyze, or Enter to save list only'}until(!$v -or ($v -match '^\d{1,3}$' -and [int]$v -in 1..$list.Count))
 if(!$v){return}
 $sel=$list[[int]$v-1];$start=[datetimeoffset]::Parse($sel.Time).UtcDateTime
 Add-Source $Case $sel.Node 'Selected sign-in' Context "Row $v | $($sel.Id) / $($sel.Record) | UTC $($sel.Time)"
 if($sel.Id -eq 4625){
  $f=$sel.Fields
  $related=@($list|Where-Object {$_.Id -eq 4624 -and $_.Time -ge $sel.Time -and $_.Fields.TargetUserName -eq $f.TargetUserName -and $_.Fields.TargetDomainName -eq $f.TargetDomainName -and $_.Fields.IpAddress -eq $f.IpAddress -and $f.IpAddress -notin $null,'','-'})
  foreach($e in $related){Add-Observation $Case 'Session activity' $e.Node Context 'Later success in displayed sample' 'Same name, domain and source only. No shared session established.' $e.Time "4624 / $($e.Record)"}
  Add-Source $Case $sel.Node 'Failed attempt' Context 'No established session. Select a successful row to investigate activities.'
  return
 }
 do{$n=Read-Host 'Follow-up window in minutes, 1-1440 [60]'}until(!$n -or ($n -match '^\d{1,4}$' -and [int]$n -in 1..1440))
 if(!$n){$n=60}
 $stop=$start.AddMinutes([int]$n);if($stop -gt [datetime]::UtcNow){$stop=[datetime]::UtcNow}
 $audit=@(Read-AuditWindow $Case $sel.Node Session $start $stop 25000)
 $sys=@(Read-AuditWindow $Case $sel.Node Sysmon $start $stop 25000)
 Add-SessionTimeline $Case $sel ($audit+$sys)
 if((Read-Host 'Search matching SID in sign-in logs of approved OU servers? Requires RSAT + Kerberos [y/N]') -ne 'y'){return}
 if($sel.Fields.TargetUserSid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$'){Add-Source $Case $sel.Node SID Unknown 'No comparable account SID.';return}
 $scope=Get-ApprovedOU
 if(!$scope){return}
 $machines=Get-ADComputer -Server $scope.Domain -SearchBase $scope.DN -SearchScope Subtree -Filter 'Enabled -eq $true -and OperatingSystem -like "*Server*"' -Properties DNSHostName,OperatingSystem
 $candidates=@($machines|Where-Object {$_.DNSHostName -eq ($_.SamAccountName.TrimEnd('$')+'.'+$scope.Domain) -and $_.DNSHostName.Split('.')[0] -ne $env:COMPUTERNAME}|ForEach-Object DNSHostName)
 $Case|Add-Member -MemberType NoteProperty -Name Approved -Value @(Read-ApprovedHosts $candidates)
 $follow=@(foreach($node in $Case.Approved){
  $others=@(Read-AuditWindow $Case $node Logons $start $stop)
  Find-RelatedSignIns $Case $sel $others
  $others|Where-Object {$_.Id -eq 4624 -and $_.Fields.TargetUserSid -eq $sel.Fields.TargetUserSid}
 })
 if(!$follow.Count){return}
 $follow=@($follow|Sort-Object Time -Descending|Select-Object -First 50)
 for($i=0;$i -lt $follow.Count;$i++){
  $entry=$follow[$i]
  Write-Host (' {0}  {1} | {2} | record {3}' -f ($i+1),$entry.Node,$entry.Time,$entry.Record)
 }
 $pick=Read-Host 'Authorized row for additional Security and Sysmon review within this window (Enter skips)'
 if(!$pick){return}
 if($pick -notmatch '^\d{1,2}$' -or [int]$pick -notin 1..$follow.Count){throw 'Invalid remote row.'}
 $other=$follow[[int]$pick-1]
 $at=[datetimeoffset]::Parse($other.Time).UtcDateTime
 Add-Source $Case $other.Node 'Selected remote sign-in' Context "Independent session | $($other.Record) at $($other.Time)"
 $a=@(Read-AuditWindow $Case $other.Node Session $at $stop 25000)
 $b=@(Read-AuditWindow $Case $other.Node Sysmon $at $stop 25000)
 Add-SessionTimeline $Case $other ($a+$b)
}
function Add-DirectoryChanges($Case,$Events){
 foreach($e in $Events){
  $p=$e.Fields;$actor="$($p.SubjectDomainName)\$($p.SubjectUserName)"
  $category='Permission changes';$state='Review'
  $name=switch([int]$e.Id){
   {$_ -in 4728,4732,4756} {'Group member added'}
   {$_ -in 4729,4733,4757} {'Group member removed'}
   4704 {'User right assigned'}
   4705 {'User right removed'}
   4670 {'Object permissions changed'}
   4719 {'Audit policy changed'}
   4739 {'Domain policy changed'}
   4720 {'Account created'}
   4722 {'Account enabled'}
   4725 {'Account disabled'}
   4726 {'Account deleted'}
   1102 {'Security log cleared'}
   5136 {'Directory attribute changed'}
   5137 {'Directory object created'}
   5139 {'Directory object moved'}
   5141 {'Directory object deleted'}
  }
  if(!$name){continue}
  if($e.Id -in 4728,4732,4756,4729,4733,4757){
   $category='Group changes'
   $detail="$($p.TargetUserName) | $($p.TargetSid) | member $($p.MemberName) / $($p.MemberSid)"
   if($p.TargetSid -match '^S-1-5-(32-(544|548|549|550|551)|21-\d+-\d+-\d+-(512|518|519|520))$'){$name="Priority group | $name"}
  }elseif($e.Id -in 5136,5137,5139,5141){
   $attr=$p.AttributeLDAPDisplayName
   if($p.ObjectClass -eq 'groupPolicyContainer' -or $attr -in 'gPLink','gPOptions' -or $p.ObjectDN -like 'CN=*,CN=Policies,CN=System,*'){$category='Group Policy'}
   elseif($attr -notin 'nTSecurityDescriptor','member','userRights','adminCount','userAccountControl' -and $e.Id -eq 5136){continue}
   $operation=switch($p.OperationType){'%%14674'{'Value added'} '%%14675'{'Value deleted'} default{$p.OperationType}}
   $detail="$($p.ObjectDN) | $attr | $operation | $($p.OpCorrelationID)"
  }else{$detail="$($p.TargetUserName) | $($p.TargetSid) | $($p.ObjectName) | $($p.PrivilegeList)"}
  Add-Observation $Case $category $e.Node $state $name "Actor $actor | $detail" $e.Time "$($e.Id) / $($e.Record)"
 }
}
function Save-PermissionSnapshot($Case,$Scope,$Folder,$Root){
 if(@($Case.Coverage|Where-Object State -in 'Unknown','Partial').Count){
  Add-Source $Case $Scope.Domain 'Permission comparison' Partial 'An incomplete snapshot cannot establish removals. Previous snapshots retained.'
  return
 }
 $rows=@($Case.Rows|Where-Object Category -in 'Group Policy','OU permissions'|Select-Object Category,Item,Details)
 $id=[string]$Scope.ID
 if(!$id){throw 'Missing OU identity.'}
 $current=[ordered]@{Schema=1;OU=$id;Domain=$Scope.Domain;DN=$Scope.DN;UTC=[datetime]::UtcNow.ToString('o');Entries=$rows}
 $current|ConvertTo-Json -Depth 5|Set-Content -LiteralPath "$Folder\Access.json" -Encoding UTF8
 $previous=$null
 foreach($candidate in (Get-ReportHistory $Root -All|Where-Object Group -eq 'DirectoryAudit')){
  $source="$($candidate.Path)\Access.json"
  if($candidate.Path -eq $Folder -or ![io.file]::Exists($source)){continue}
  try{
   $file=Get-Item -LiteralPath $source -Force
   if($file.Attributes -band [IO.FileAttributes]::ReparsePoint -or $file.Length -gt 16MB){continue}
   $prior=[io.file]::ReadAllText($source)|ConvertFrom-Json
   if($prior.Schema -ne 1 -or $prior.OU -ne $id -or $prior.Domain -ne $Scope.Domain -or !$prior.Entries.Count){continue}
   $manifest=Get-Item -LiteralPath "$($candidate.Path)\Manifest.csv" -Force -ErrorAction Stop
   if($manifest.Attributes -band [io.fileattributes]::ReparsePoint -or $manifest.Length -gt 1MB){continue}
   $expected=@(Import-Csv -LiteralPath $manifest.FullName|Where-Object File -eq 'Access.json')
   if($expected.Count -ne 1 -or $expected[0].SHA256 -ne (Get-FileHash -LiteralPath $source).Hash){continue}
   $previous=$prior;break
  }catch{continue}
 }
 if(!$previous){Add-Source $Case $Scope.Domain 'Permission comparison' Context 'First usable snapshot. Repeat on the same PC and OU to compare.';return}
 $diff=@(Compare-Object @($previous.Entries) $rows -Property Category,Item,Details -CaseSensitive)
 foreach($change in $diff){
  $direction=if($change.SideIndicator -eq '=>'){'New observation'}else{'No longer observed'}
  Add-Observation $Case 'Access differences' $Scope.Domain Review "$direction | $($change.Category) | $($change.Item)" $change.Details
 }
 Add-Source $Case $Scope.Domain 'Permission comparison' Collected "$($previous.UTC) to $($current.UTC) | $($diff.Count) differences. Snapshot deltas include renames and link changes. Not proof of grant time or actor."
}
function Get-DirectoryAudit($Case,$Scope,$Days,$Folder,$Root){
 $server=$Scope.Domain;$dn=$Scope.DN
 $units=@(Get-ADOrganizationalUnit -Server $server -SearchBase $dn -SearchScope Subtree -Filter * -Properties whenChanged -ErrorAction Stop)
 $totals=@{}
 Get-ADObject -Server $server -SearchBase $dn -SearchScope Subtree -LDAPFilter '(|(objectClass=user)(objectClass=group)(objectClass=computer))' -ErrorAction Stop|ForEach-Object {$totals[$_.ObjectClass]++}
 Add-Source $Case $server 'Selected OU and children' Collected "$dn | $($units.Count) OUs | users $([int]$totals.user) | groups $([int]$totals.group) | computers $([int]$totals.computer)"
 foreach($ou in $units){
  Add-Observation $Case 'Directory structure' $server Context $ou.DistinguishedName 'OU last modification, not an access grant date' $ou.whenChanged.ToUniversalTime().ToString('o')
 }
 try{
  $obj=Get-ADOrganizationalUnit -Identity $dn -Server $server -Properties nTSecurityDescriptor -ErrorAction Stop
  $rules=@($obj.nTSecurityDescriptor.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))
  if(!$rules.Count){throw 'No readable permission entries.'}
  foreach($ace in $rules){
   $rights=[string]$ace.ActiveDirectoryRights
   $state=if($ace.AccessControlType -eq 'Allow' -and $rights -match 'GenericAll|GenericWrite|WriteDacl|WriteOwner|WriteProperty|ExtendedRight|CreateChild|DeleteChild|DeleteTree'){'Review'}else{'Context'}
   Add-Observation $Case 'OU permissions' $server $state $ace.IdentityReference.Value "$($ace.AccessControlType) | $rights | inherited $($ace.IsInherited) | $($ace.InheritanceType) | property $($ace.ObjectType) | class $($ace.InheritedObjectType)"
  }
  Add-Source $Case $server 'Selected OU DACL only' Collected "$dn | $($rules.Count) entries. Check group nesting and deny rules separately."
 }catch{Add-Source $Case $server 'OU DACL' Unknown $_.Exception.Message}
 try{
  Import-Module GroupPolicy -ErrorAction Stop
  $inherit=Get-GPInheritance -Target $dn -Domain $server -ErrorAction Stop
  $seen=@{}
  foreach($link in (@($inherit.GpoLinks)+@($inherit.InheritedGpoLinks))){
   if(!$link -or !$link.GpoId){continue}
   $key=[string]$link.GpoId
   Add-Observation $Case 'Group Policy' $server Context $link.DisplayName "$key | $($link.Target) | enabled $($link.Enabled) | enforced $($link.Enforced) | order $($link.Order)"
   if($seen[$key]){continue};$seen[$key]=1
   try{
    foreach($perm in Get-GPPermission -Guid $link.GpoId -Domain $server -All -ErrorAction Stop){
     $state=if($perm.Permission -in 'GpoEdit','GpoEditDeleteModifySecurity','GpoCustom'){'Review'}else{'Context'}
     Add-Observation $Case 'Group Policy' $server $state $link.DisplayName "$key | $($perm.Trustee.Domain)\$($perm.Trustee.Name) | $($perm.Permission) | inherited $($perm.Inherited)"
    }
   }catch{Add-Source $Case $server "GPO $key" Unknown $_.Exception.Message}
  }
  Add-Source $Case $server 'GPO links' Collected "$($seen.Count) policies | inheritance blocked $($inherit.GpoInheritanceBlocked)"
 }catch{Add-Source $Case $server 'GPO links' Unknown $_.Exception.Message}
 try{Save-PermissionSnapshot $Case $Scope $Folder $Root}catch{Add-Source $Case $server 'Permission comparison' Unknown $_.Exception.Message}
 $dcs=@(Get-ADDomainController -Filter * -Server $server -ErrorAction Stop|ForEach-Object HostName)
 Write-Host 'Select domain controllers for domain-wide changes. Unselected DC logs are not covered.'
 $Case|Add-Member -MemberType NoteProperty -Name Approved -Value @(Read-ApprovedHosts $dcs)
 Add-Source $Case $server 'Domain controller coverage' $(if($Case.Approved.Count -lt $dcs.Count -or !$dcs.Count){'Partial'}else{'Collected'}) "$($Case.Approved.Count) / $($dcs.Count) selected. Security logs are not replicated."
 $now=[datetime]::UtcNow
 foreach($node in $Case.Approved){
  $changes=@(Read-AuditWindow $Case $node Directory $now.AddDays(-$Days) $now 25000)
  Add-DirectoryChanges $Case $changes
 }
}
function Add-NetworkRows($Case,$Images,$Connections,$Scanned,$When){
 $imagesById=@{};$byHash=@{}
 foreach($item in $Images){if($item.Type -eq 'Image'){$imagesById[[string]$item.ProcessID]=$item}}
 foreach($s in $Scanned){if($s.SHA256 -and $s.Type -eq 'Image'){$byHash[$s.SHA256]=$s}}
 foreach($c in $Connections){
  $owner=[string]$c.OwningProcess;$image=$imagesById[$owner]
  $state='Unknown';$av='Not checked';$sig='No matching process'
  if($image -and $image.StartUTC -and [datetimeoffset]::Parse($image.StartUTC) -le $When){
   $sig=$image.Result
   if($image.SHA256 -and $sig -eq 'Valid'){$state='Verified'}elseif($sig -in 'NotSigned','HashMismatch','NotTrusted'){$state='Review'}
   if($image.SHA256 -and $byHash.ContainsKey($image.SHA256)){
    $match=$byHash[$image.SHA256]
    $av="$($match.Result) $($match.Detail)"
    if($match.Result -eq 'Detection'){$state='Detection'}elseif($match.Result -ne 'No detection reported'){$state='Unknown'}
   }
  }else{$image=$null}
  $socket="$($c.Protocol) $($c.State) | [$($c.LocalAddress)]:$($c.LocalPort)"
  if($c.Protocol -eq 'TCP'){$socket+=" - [$($c.RemoteAddress)]:$($c.RemotePort)"}
  $detail="$socket | $($image.Path) | signature $sig | $($image.Signer) | SHA256 $($image.SHA256) | ClamAV $av"
  Add-Observation $Case 'Network applications' $env:COMPUTERNAME $state "PID $owner $($image.Process)" $detail $When.ToString('o') $image.StartUTC
 }
}
function Get-NetworkReview($Case,$Root,$Folder,$Days,$Profile,$Scan,$ApprovalFile){
 $ErrorActionPreference='Stop'
 . "$Root\LogArchive.ps1"
 . "$Root\ImageAudit.ps1"
 $when=[datetimeoffset]::UtcNow
 $connections=@(foreach($proto in 'TCP','UDP'){
  try{
   $ports=if($proto -eq 'TCP'){Get-NetTCPConnection -ErrorAction Stop|Where-Object State -in 'Established','Listen','SynSent','SynReceived'}else{Get-NetUDPEndpoint -ErrorAction Stop}
   foreach($socket in $ports){$socket|Select-Object @{n='Protocol';e={$proto}},LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess}
   Add-Source $Case $env:COMPUTERNAME $proto Collected "$(@($ports).Count) endpoints at snapshot"
  }catch{Add-Source $Case $env:COMPUTERNAME $proto Unknown $_.Exception.Message}
 })
 Write-Host 'Hashing and verifying local image files. Windows trust services can check revocation.'
 $images=@(Get-ProcessFiles $Profile)
 $signed=Invoke-SignatureReview $images $Folder "Sign$Profile"
 Add-Source $Case $env:COMPUTERNAME Authenticode $(if($signed.State -eq 'OK'){'Collected'}else{'Partial'}) "$($signed.Targets) files, $($signed.Unconfirmed) unconfirmed associations. ProcessImages.csv includes all signatures."
 $scanned=@()
 if($Scan){
  try{
   $kit=if(Test-Path -LiteralPath "$Root\Ready\Field.csv"){"$Root\Ready"}else{$Root}
   $hash=Confirm-FieldKit $kit $ApprovalFile
   $result=Invoke-ImageAudit $kit "$Folder\Antimalware" $Profile $hash
   $scanned=@(Import-Csv -LiteralPath "$Folder\Antimalware\ProcessImages.csv" -Encoding UTF8)
   Add-Source $Case $env:COMPUTERNAME ClamAV $(if($result.State -eq 'OK'){'Collected'}elseif($result.State -eq 'REVIEW'){'Review'}else{'Partial'}) "$($result.Scanner) | prepared $($result.PreparedUTC) | stale $($result.Stale) | $($result.Targets) files | $($result.Detections) flagged associations, $($result.Unconfirmed) unconfirmed"
   foreach($r in $scanned|Where-Object Result -eq 'Detection'){
    Add-Observation $Case Antimalware $env:COMPUTERNAME Detection $r.Path "$($r.Detail) | $($r.SHA256) | $($r.Process) / $($r.ProcessID)"
   }
  }catch{Add-Source $Case $env:COMPUTERNAME ClamAV Unknown $_.Exception.Message}
 }else{Add-Source $Case $env:COMPUTERNAME ClamAV Context 'Not requested. Signatures are not malware scans.'}
 Add-NetworkRows $Case $images $connections $scanned $when
 $now=[datetime]::UtcNow
 foreach($e in Read-AuditWindow $Case $env:COMPUTERNAME Defender $now.AddDays(-$Days) $now 2000){
  $p=$e.Fields;$state=if($e.Id -eq 1116){'Detection'}elseif($e.Id -in 1118,1119,5001){'Review'}else{'Context'}
  Add-Observation $Case Antimalware $e.Node $state "Defender history $($e.Id) | $($p.'Threat Name')" "$($p.Path) | $($p.'Action Name') | $($p.'Error Code')" $e.Time $e.Record
 }
}
function Read-SavedSecurity($Case,$File,$Computer){
 if($File -notmatch '^[a-z]:\\' -or [io.path]::GetFileName($File) -ne 'Security.csv'){throw 'Use a local Security.csv exported by Kavosh under Host\08_Timeline.'}
 $source=Get-Item -LiteralPath $File -Force -ErrorAction Stop
 Assert-PortableRoot $source.Directory.FullName
 if($source.Attributes -band [io.fileattributes]::ReparsePoint -or $source.Length -gt 512MB){throw 'Use an unlinked Security.csv up to 512 MiB.'}
 $hash=(Get-FileHash -LiteralPath $File).Hash
 $bad=0;$count=0;$truncated=$false
 $rows=@(Import-Csv -LiteralPath $File -Encoding UTF8 -ErrorAction Stop|Select-Object -First 200001|ForEach-Object {
  $r=$_
  $count++
  if($count -gt 200000){$truncated=$true}
  elseif($r.Channel -eq 'Security' -and $r.EventID -match '^\d{1,5}$' -and $r.RecordID -match '^\d{1,18}$' -and $r.UTC -match '(Z|[+-]\d\d:\d\d)$'){
   try{
    $t=[datetimeoffset]::Parse($r.UTC).UtcDateTime.ToString('o')
    $fields=[pscustomobject]@{TargetUserName=$r.Target;TargetDomainName=$r.Domain;TargetUserSid=$r.TargetSID;TargetSid=$r.TargetSID;TargetLogonId=$r.TargetLogonId;SubjectUserName=$r.Subject;SubjectDomainName=$r.SubjectDomain;SubjectUserSid=$r.SubjectSID;SubjectLogonId=$r.SubjectLogonId;LogonType=$r.LogonType;IpAddress=$r.SourceAddress;WorkstationName=$r.Workstation;AuthenticationPackageName=$r.Auth;ObjectName=$r.Object;ObjectDN=$r.Object;NewProcessName=$r.Object;ServiceName=$r.Object;TaskName=$r.Object;MemberSid=$r.MemberSID;Status=$r.Status;SubStatus=$r.SubStatus;AttributeLDAPDisplayName=$r.Attribute}
    [pscustomobject]@{Kind='Security';Node=$Computer;Time=$t;Id=[int]$r.EventID;Record=[long]$r.RecordID;Fields=$fields}
   }catch{$bad++}
  }else{$bad++}
 })
 if((Get-FileHash -LiteralPath $File).Hash -ne $hash){throw 'Evidence changed during review.'}
 Add-Source $Case $Computer 'Saved Security.csv' Partial "SHA256 $hash | read $($rows.Count) | skipped $bad | capped $truncated | selected exported events only. No Sysmon, live checks or remote requests. Session boundaries may be absent."
 return $rows
}
function Show-SavedReview($Case,$File){
 $rows=@(Read-SavedSecurity $Case $File 'Archive')
 $list=@($rows|Where-Object {$_.Id -in 4624,4625 -and $_.Fields.LogonType -in '2','3','7','8','9','10','11','12','13' -and $_.Fields.TargetUserName -notmatch '\$$|^(DWM|UMFD)-\d+$'}|Sort-Object Time -Descending|Select-Object -First 100)
 Add-LoginRows $Case $list
 Add-DirectoryChanges $Case ($rows|Where-Object Id -in 1102,4670,4704,4705,4719,4720,4722,4725,4726,4728,4729,4732,4733,4739,4756,4757,5136,5137,5139,5141)
 for($i=0;$i -lt $list.Count;$i++){
  $e=$list[$i]
  $account=(Get-UserLabel $e.Fields) -replace '[\x00-\x1f\u202a-\u202e\u2066-\u2069]',' '
  Write-Host ('{0,3} {1}  {2}  {3}' -f ($i+1),$e.Time,$e.Id,$account)
 }
 if(!$list.Count){Write-Host 'No matching exported sign-ins.';return}
 $n=Read-Host 'Successful row to review the next hour, or Enter to save list only'
 if(!$n){return}
 if($n -notmatch '^\d{1,3}$' -or [int]$n -notin 1..$list.Count){throw 'Invalid row.'}
 $sel=$list[[int]$n-1]
 Add-Source $Case Archive 'Selected sign-in' Context "Row $n | $($sel.Id) / $($sel.Record)"
 $end=[datetimeoffset]::Parse($sel.Time).AddHours(1).UtcDateTime.ToString('o')
 $window=@($rows|Where-Object {$_.Id -in 4608,4624,4634,4647,4657,4663,4670,4672,4688,4697,4698,4702,4720,4726,4728,4732,4756,5145,1102 -and $_.Time -ge $sel.Time -and $_.Time -le $end})
 Add-SessionTimeline $Case $sel $window
}
