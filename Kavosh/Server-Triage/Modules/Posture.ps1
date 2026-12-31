# Passive local inventory. Never change protection or request an update.
function Get-DefinitionAge($Value,$At){
 if(!$Value){return $null}
 try{
  if([string]$Value -match '^\d{14}\.\d{6}[+-]\d{3}$'){$Value=[Management.ManagementDateTimeConverter]::ToDateTime($Value)}
  $when=([datetime]$Value).ToUniversalTime()
  if($when.Year -lt 2000){return $null}
  [math]::Round(($At.ToUniversalTime()-$when).TotalHours,2)
 }catch{return $null}
}
function Resolve-EndpointInventory($Apps,$Services,$Def,$Product,$Features,$Registered,$At){
 $vendors=[ordered]@{
  ESET=@('^ESET (Server Security|File Security|Endpoint (Antivirus|Security)|NOD32|Internet Security|Smart Security|Security Ultimate)','ekrn')
  Sophos=@('^Sophos (Endpoint|Anti-Virus|Intercept)','SophosFileScanner')
  Kaspersky=@('^Kaspersky (Endpoint Security|Security for Windows Server|Anti-Virus)','AVP')
  Bitdefender=@('Bitdefender (Endpoint Security|Antivirus)','EPProtectedService')
  'Trend Micro'=@('Trend Micro (Apex One|OfficeScan|Worry-Free)','ntrtscan')
  Symantec=@('Symantec Endpoint Protection','SepMasterService')
  Trellix=@('(Trellix|McAfee) Endpoint Security Threat Prevention','mfetp')
  SentinelOne=@('Sentinel Agent|SentinelOne Agent','SentinelAgent')
  CrowdStrike=@('CrowdStrike Windows Sensor','CSFalconService')
  'F-Secure / WithSecure'=@('(F-Secure|WithSecure) (Server Security|Elements Agent|Client Security)','fshoster')
 }
 foreach($name in $vendors.Keys){
  $rule=$vendors[$name]
  $app=$Apps|Where-Object DisplayName -match $rule[0]|Select-Object -First 1
  $svc=$Services|Where-Object Name -eq $rule[1]|Select-Object -First 1
  if(!$app -and !$svc -and !($name -eq 'ESET' -and $Product)){continue}
  $fw='Unknown';$fileServer='Unknown';$rt='Unknown';$db=$null;$age=$null;$status='Inventory only';$src='Installed software / service'
  $label=if($app){$app.DisplayName}else{$name}
  $v=$app.DisplayVersion
  if($name -eq 'ESET'){
   $status='Provider unavailable'
   if($Product){
    $src='ESET WMI';$db=$Product.VirusDBVersion;$age=Get-DefinitionAge $Product.VirusDBLastUpdate $At
    $status=switch([string]$Product.StatusCode){'0'{'OK'} '1'{'Warning'} '2'{'Error'} default{'Unknown'}}
    if($Product.FullName){$label=$Product.FullName}
    if($Product.Version){$v=$Product.Version}
   }
   $f=$Features|Where-Object Name -eq CLIENT_FILE_AV|Select-Object -First 1
   $fw=switch([string]($Features|Where-Object Name -eq CLIENT_NET_FW|Select-Object -First 1).Status){'2'{'Enabled'} '1'{'Disabled'} '0'{'Inactive'} default{'Unknown'}}
   $fileServer=switch([string]($Features|Where-Object Name -eq SERVER_FILE_AV|Select-Object -First 1).Status){'2'{'Enabled'} '1'{'Disabled'} '0'{'Inactive'} default{'Unknown'}}
   $rt=switch([string]$f.Status){'2'{'Enabled'} '1'{'Disabled'} '0'{'Inactive'} default{'Unknown'}}
  }
  [pscustomobject]@{Vendor=$name;Product=$label;VendorFirewall=$fw;ServerFileAV=$fileServer;Version=$v;Service=$svc.Name;State=$svc.State;RealTime=$rt;Definitions=$db;AgeHours=$age;Health=$status;Evidence=$src}
 }
 foreach($item in $Registered){
  [pscustomobject]@{Vendor='Windows Security Center';Product=$item.displayName;Version='';Service='';State='Registered';RealTime='Unknown';Definitions='';AgeHours=$null;Health='Registration only';Evidence='SecurityCenter2'}
 }
 $svc=$Services|Where-Object Name -eq WinDefend|Select-Object -First 1
 $rt=if($null -eq $Def.RealTimeProtectionEnabled){'Unknown'}elseif($Def.RealTimeProtectionEnabled){'Enabled'}else{'Disabled'}
 [pscustomobject]@{Vendor='Microsoft';Product='Microsoft Defender';Version=$Def.AMProductVersion;Service='WinDefend';State=$svc.State;RealTime=$rt;Definitions=$Def.AntivirusSignatureVersion;AgeHours=Get-DefinitionAge $Def.AntivirusSignatureLastUpdated $At;Health=$Def.AMRunningMode;Evidence='Defender / service'}
}
function Get-EndpointEvidence($Apps,$Services,$Def){
 $registered=@();$product=$null;$features=@()
 try{$registered=@(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -OperationTimeoutSec 5 -ErrorAction Stop|Select-Object displayName)}catch{}
 if(($Services|Where-Object Name -eq ekrn) -or ($Apps|Where-Object DisplayName -like 'ESET*')){
  try{$product=Get-CimInstance -Namespace root\ESET -ClassName ESET_Product -OperationTimeoutSec 8 -ErrorAction Stop}catch{}
  try{$features=@(Get-CimInstance -Namespace root\ESET -ClassName ESET_Features -OperationTimeoutSec 8 -ErrorAction Stop)}catch{}
 }
 Resolve-EndpointInventory $Apps $Services $Def $product $features $registered ([datetime]::UtcNow)
}
function Get-PolicyRows($Scope,$Values,$Limits){
 foreach($key in $Limits.Keys){
  $v=$Values[$key];$range=$Limits[$key]
  $state=if($null -eq $v -or [string]$v -notmatch '^-?\d+$'){'Unknown'}elseif($key -eq 'LockoutDuration' -and [long]$v -in 0,-1){'Pass'}elseif([long]$v -lt $range[0] -or [long]$v -gt $range[1]){'Review'}else{'Pass'}
  [pscustomobject]@{Scope=$Scope;Check=$key;Observed=$v;Expected=$range[2];State=$state}
 }
}
function Convert-DomainLimits($Policy){
 $map=@{MinimumPasswordLength=$Policy.MinPasswordLength;PasswordHistorySize=$Policy.PasswordHistoryCount;LockoutBadCount=$Policy.LockoutThreshold}
 if($null -ne $Policy.ComplexityEnabled){$map.PasswordComplexity=[int]$Policy.ComplexityEnabled}
 if($null -ne $Policy.ReversibleEncryptionEnabled){$map.ClearTextPassword=[int]$Policy.ReversibleEncryptionEnabled}
 if($null -ne $Policy.MinPasswordAge){$map.MinimumPasswordAge=[int]$Policy.MinPasswordAge.TotalDays}
 if($null -ne $Policy.LockoutDuration){$map.LockoutDuration=[int]$Policy.LockoutDuration.TotalMinutes}
 if($null -ne $Policy.LockoutObservationWindow){$map.ResetLockoutCount=[int]$Policy.LockoutObservationWindow.TotalMinutes}
 return $map
}
function Get-ComplianceRows($Folder,$Deep,$Network,$Products){
 $limits=[ordered]@{MinimumPasswordLength=@(14,999,'>= 14');PasswordHistorySize=@(24,999,'>= 24');LockoutBadCount=@(1,10,'1-10');PasswordComplexity=@(1,1,'Enabled');ClearTextPassword=@(0,0,'Disabled')}
 if($Deep){
  $limits.MinimumPasswordAge=@(1,999,'>= 1 day')
  $limits.LockoutDuration=@(15,99999,'>= 15 min or manual unlock')
  $limits.ResetLockoutCount=@(15,99999,'>= 15 min')
 }
 function checkRow($scope,$key,$actual,$expected,$state){
  [pscustomobject]@{Scope=$scope;Check=$key;Observed=$actual;Expected=$expected;State=$state}
 }
 $cs=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 10 -ErrorAction Stop
 if($cs.DomainRole -lt 4){
  $cfg=Join-Path $Folder ('policy-'+[guid]::NewGuid().ToString('N')+'.inf')
  $map=@{}
  try{
   & "$env:SystemRoot\System32\secedit.exe" /export /cfg $cfg /areas SECURITYPOLICY /quiet | Out-Null
   if($LASTEXITCODE -ne 0 -or ![io.file]::Exists($cfg)){throw 'Local security policy unavailable'}
   foreach($line in [io.file]::ReadLines($cfg)){
    if($line -match '^\s*(\w+)\s*=\s*(-?\d+)\s*$'){$map[$Matches[1]]=[int]$Matches[2]}
   }
  }catch{checkRow Local 'Policy export' $_.Exception.Message 'Administrator access' Unknown}
  finally{if([io.file]::Exists($cfg)){[io.file]::Delete($cfg)}}
  Get-PolicyRows Local $map $limits
  checkRow Local MaximumPasswordAge $map.MaximumPasswordAge 'Days, compare to approved policy' Info
 }else{checkRow Local 'DC account policy' 'Domain controller' 'Domain account policy applies' NA}
 if(!$cs.PartOfDomain){checkRow Domain Membership 'Workgroup' 'Not applicable' NA}
 elseif(!$Network){checkRow Domain Policy 'Not queried' 'Choose G for authorized AD checks' Unknown}
 else{
  try{
   Import-Module ActiveDirectory -ErrorAction Stop
   $policy=Get-ADDefaultDomainPasswordPolicy -Identity $cs.Domain -Server $cs.Domain -ErrorAction Stop
   Get-PolicyRows 'Domain default' (Convert-DomainLimits $policy) $limits
   checkRow Domain MaximumPasswordAge $policy.MaxPasswordAge 'Compare to approved policy' Info
   if($Deep){
    if($env:USERDNSDOMAIN -eq $cs.Domain){
     try{
      $user=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
      $effective=Get-ADUserResultantPasswordPolicy -Identity $user -Server $cs.Domain -ErrorAction Stop
      if($effective){Get-PolicyRows 'Current domain user' (Convert-DomainLimits $effective) $limits}
      else{checkRow Domain 'Current user' 'No resultant PSO returned' 'Check default policy and assignment' Info}
     }catch{checkRow Domain 'Current user' 'Resultant policy unavailable' 'Verify account scope' Unknown}
    }
    $sets=@(Get-ADFineGrainedPasswordPolicy -Filter * -Server $cs.Domain -ErrorAction Stop)
    checkRow Domain 'Fine-grained policies' $sets.Count 'Evaluate precedence per user' Info
    foreach($set in $sets){
     Get-PolicyRows ("PSO "+$set.Name+" #"+$set.Precedence) (Convert-DomainLimits $set) $limits
     checkRow $set.Name 'Assigned principals' @($set.AppliesTo).Count 'Direct assignments only' Info
    }
   }
  }catch{checkRow Domain 'AD policy' $_.Exception.Message 'RSAT, AD access and connectivity' Unknown}
 }
 $active=@($Products|Where-Object {$_.RealTime -eq 'Enabled' -and $_.State -eq 'Running'})
 checkRow Endpoint 'Confirmed active real-time engines' $active.Count 'One primary engine. Check vendor coexistence policy' $(if($active.Count -gt 1){'Review'}elseif(!$active.Count){'Unknown'}else{'Pass'})
 foreach($av in $Products){
  if($av.Vendor -eq 'Windows Security Center'){checkRow Registration $av.Product 'Registered' 'Confirm live status in vendor console' Info;continue}
  if($av.Vendor -notin 'Microsoft','ESET'){
   checkRow $av.Product 'Real-time protection' 'Unverified' 'Confirm primary product and vendor policy' Unknown
  }
  if($av.Vendor -eq 'Microsoft' -and $active.Count -and $av.RealTime -ne 'Enabled'){
   checkRow Defender Coexistence "$($av.State) / $($av.Health)" 'Check OS, onboarding and approved passive or disabled mode' Info
   if($av.State -ne 'Running'){continue}
  }
  $age=$av.AgeHours
  checkRow $av.Product 'Intelligence age (hours)' $age '0-72 h, local timestamp' $(if($null -eq $age -or $age -lt 0){'Unknown'}elseif($age -gt 72){'Review'}else{'Pass'})
  if($av.Vendor -eq 'ESET'){
   checkRow ESET 'Vendor firewall' $av.VendorFirewall 'Confirm effective firewall coverage separately' Info
   checkRow ESET 'Server file protection' $av.ServerFileAV 'Verify applicability to server role' Info
   checkRow ESET 'Real-time file protection' $av.RealTime 'Enabled when primary' $(if($av.RealTime -eq 'Enabled' -and $av.State -eq 'Running'){'Pass'}elseif($av.RealTime -eq 'Unknown'){'Unknown'}else{'Review'})
  }
  if($av.Health -in 'Warning','Error'){checkRow $av.Product 'Provider health' $av.Health 'OK' Review}
 }
 if($Deep){
  foreach($channel in 'Security','System','Application'){
   try{
    $log=Get-WinEvent -ListLog $channel -ErrorAction Stop
    $max=[math]::Round($log.MaximumSizeInBytes/1MB,2)
    $oldest=Get-WinEvent -LogName $channel -Oldest -MaxEvents 1 -ErrorAction Stop
    $days=[math]::Round(((Get-Date)-$oldest.TimeCreated).TotalDays,2)
    checkRow Logs $channel "Capacity $max MiB / oldest $days days / $($log.LogMode)" 'Enabled and at least 30 days visible' $(if(!$log.IsEnabled -or $days -lt 30){'Review'}else{'Pass'})
   }catch{checkRow Logs $channel 'Unavailable' 'Check retention' Unknown}
  }
  try{foreach($p in Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop){checkRow Firewall $p.Name $p.Enabled 'Enabled or approved alternative' $(if([string]$p.Enabled -eq 'True'){'Pass'}else{'Review'})}}catch{checkRow Firewall Profiles 'Unavailable' 'Verify effective policy' Unknown}
  try{$s=Get-SmbServerConfiguration -ErrorAction Stop;checkRow SMB SMBv1 $s.EnableSMB1Protocol 'Disabled' $(if($null -eq $s.EnableSMB1Protocol){'Unknown'}elseif($s.EnableSMB1Protocol){'Review'}else{'Pass'})}catch{checkRow SMB SMBv1 'Unavailable' 'Disabled' Unknown}
  if($cs.DomainRole -lt 4){try{foreach($u in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True AND Disabled=False' -ErrorAction Stop){
   if(!$u.PasswordRequired -or !$u.PasswordExpires){checkRow 'Local account' $u.Name "Required=$($u.PasswordRequired) Expires=$($u.PasswordExpires)" 'Verify approved exceptions' Review}
  }}catch{checkRow Local Accounts 'Unavailable' 'Verify account flags' Unknown}}
 }
}
function Save-ComplianceReport($Folder,$Rows,$Products,$Profile,$Network){
 $review=@($Rows|Where-Object State -eq Review).Count
 $gaps=@($Rows|Where-Object State -eq Unknown).Count
 $status=if($gaps){'Partial'}elseif($review){'Review'}else{'Collected'}
 $data=[ordered]@{Computer=$env:COMPUTERNAME;UTC=[datetime]::UtcNow.ToString('o');Profile=$Profile;DomainRequested=$Network;Status=$status;Review=$review;Unknown=$gaps;Baseline='Kavosh screening 1';Checks=$Rows;Endpoint=$Products}
 $data|ConvertTo-Json -Depth 6|Set-Content -LiteralPath "$Folder\Compliance.json" -Encoding UTF8
 $csvOptions=@{Encoding='UTF8'}
 if($PSVersionTable.PSVersion.Major -lt 6){$csvOptions.NoTypeInformation=$true}
 $Rows|Export-Csv -LiteralPath "$Folder\Checks.csv" @csvOptions
 function enc($s){if($null -eq $s -or [string]$s -eq ''){return '—'};[Net.WebUtility]::HtmlEncode([string]$s)}
 foreach($fa in $false,$true){
  $lang='en';$dir='ltr';$title='Security configuration review'
  $notice='Kavosh screening thresholds, not certification. Compare with your approved policy. Domain rules may vary per account. Password contents are never accessed. Timestamps do not prove the latest vendor release.'
  $columns='Scope|Control|Observed|Reference|State'
  if($fa){
   $lang='fa';$dir='rtl';$title='ارزیابی انطباق تنظیمات امنیتی'
   $notice='این آستانه‌های پیشنهادی کاوش را با سیاست مصوب سازمان تطبیق دهید. نتیجه گواهی انطباق نیست. سیاست مؤثر ممکن است برای هر حساب متفاوت باشد. محتوای گذرواژه خوانده نشده است. تاریخ محلی دریافت امضا آخرین نسخهٔ منتشرشده را اثبات نمی‌کند.'
   $columns='دامنهٔ بررسی|کنترل|مقدار مشاهده‌شده|مرجع پیشنهادی|وضعیت'
  }
  $head='<th>'+($columns.Replace('|','</th><th>'))+'</th>'
  $summaryBadges=foreach($state in 'Review','Unknown','Pass'){
   $hits=@($Rows|Where-Object State -eq $state).Count
   if(!$hits){continue}
   $caption=if($fa){@{Review='مغایرت با مرجع';Unknown='نامشخص';Pass='مطابق مرجع'}[$state]}else{$state}
   "<a class='$state' href='#first-$state'>$caption <bdi>$hits</bdi></a>"
  }
  $seen=@{}
  $body=foreach($r in $Rows){
   $anchor=''
   if(!$seen[$r.State]){$anchor=" id='first-$(enc $r.State)'";$seen[$r.State]=$true}
   "<tr$anchor class='$(enc $r.State)'><td>$(enc $r.Scope)</td><td>$(enc $r.Check)</td><td>$(enc $r.Observed)</td><td>$(enc $r.Expected)</td><td>$(enc $r.State)</td></tr>"
  }
  $cards=foreach($a in $Products){"<article><b>$(enc $a.Product) · $(enc $a.Version)</b><br>$(enc $a.Evidence) · $(enc $a.Service) $(enc $a.State) · Real-time $(enc $a.RealTime) · $(enc $a.Health)<br>Definitions $(enc $a.Definitions) · $(enc $a.AgeHours) h</article>"}
  @"
<!doctype html><html lang="$lang" dir="$dir"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'"><title>$title</title>
<style>body{background:#eff4f7;color:#183448;font:16px/1.8 Tahoma,Arial;margin:3% auto;width:94%;max-width:1260px}header,article{padding:20px;background:white;border-radius:14px;margin:12px 0}header,th{background:#10364d;color:white}article,td{direction:ltr;text-align:left;overflow-wrap:anywhere}div{overflow:auto}table{width:100%;border-collapse:collapse;background:white}td,th{padding:12px;border-bottom:1px solid #d2dfe7;min-width:115px}header a{display:inline-block;padding:4px 12px;margin:4px;border-radius:10px;font-weight:bold}header .Pass{background:#d9f6e8;color:#006243}.Review{background:#ffe3e6;color:#9a1324}.Unknown{color:#784700}tr:target{outline:3px solid #1464a3;outline-offset:-3px}.Unknown{background:#fff4cc}.Pass td:last-child{color:#006854;font-weight:700}</style>
<header>KAVOSH · $(enc $data.Computer) · $Profile · $(enc $data.UTC)<h1>$title</h1>$($summaryBadges -join ' ') · $status</header><p>$notice</p><div><table><thead><tr>$head</tr></thead><tbody>$($body -join '')</tbody></table></div><h2>Endpoint protection</h2>$($cards -join '')</html>
"@|Set-Content -LiteralPath "$Folder\Compliance.$lang.html" -Encoding UTF8
 }
 Write-Host "Compliance | $status | Review $review | Unknown $gaps"
 if($gaps){return 2};if($review){return 3};return 0
}
function Invoke-ComplianceReview($Folder,$Profile,$Network){
 $apps=@(foreach($path in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'){Get-ItemProperty -Path $path -ErrorAction SilentlyContinue|Select-Object DisplayName,DisplayVersion})
 $services=@(Get-CimInstance Win32_Service -OperationTimeoutSec 15)
 $defender=try{Get-MpComputerStatus -ErrorAction Stop}catch{$null}
 $products=@(Get-EndpointEvidence $apps $services $defender)
 $rows=@(Get-ComplianceRows $Folder ($Profile -eq 'Deep') $Network $products)
 Save-ComplianceReport $Folder $rows $products $Profile $Network
}
