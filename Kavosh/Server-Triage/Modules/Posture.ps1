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
function New-Control($area,$name,$actual,$target,$state,$ref,$evidence){
 [pscustomobject]@{Scope=$area;Check=$name;Observed=$actual;Expected=$target;State=$state;Reference=$ref;Evidence=$evidence}
}
function Get-ExplicitPolicyChecks {
 $rules=@'
UAC|HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableLUA|1|CCE-36869-6
UAC|HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|PromptOnSecureDesktop|1|CCE-36866-2
UAC|HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|ConsentPromptBehaviorUser|0|CCE-36864-7
UAC|HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableSecureUIAPaths|1|CCE-37057-7
AutoPlay|HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoDriveTypeAutoRun|255|CCE-36875-3
SMB|HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters|RequireSecuritySignature|1|CCE-36325-9
SMB|HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters|RequireSecuritySignature|1|CCE-37864-6
SMB|HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters|EnablePlainTextPassword|0|CCE-37863-8
SMB|HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation|AllowInsecureGuestAuth|0|AZ-WIN-00171
SMB|HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters|RestrictNullSessAccess|1|CCE-36021-4
Network|HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|EveryoneIncludesAnonymous|0|CCE-36148-5
Network|HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|LimitBlankPasswordUse|1|CCE-37615-2
Network|HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient|EnableMulticast|0|AZ-WIN-00145
Network|HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|LmCompatibilityLevel|5|CCE-36173-3
WinRM|HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client|AllowBasic|0|CCE-36254-1
WinRM|HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service|AllowBasic|0|AZ-WIN-73599
WinRM|HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client|AllowUnencryptedTraffic|0|CCE-38223-4
WinRM|HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service|AllowUnencryptedTraffic|0|AZ-WIN-73601
RDP|HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|UserAuthentication|1|AZ-WIN-00149
Logging|HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit|ProcessCreationIncludeCmdLine_Enabled|1|CCE-36925-6
Logging|HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockLogging|1|AZ-WIN-73591
'@
 foreach($line in $rules.Split([char]10)){
  $area,$path,$key,$target,$id=$line.Trim().Split('|')
  $actual=$null
  try{$actual=Get-ItemPropertyValue -LiteralPath $path -Name $key -ErrorAction Stop}catch{}
  $state=if($actual -isnot [int] -and $actual -isnot [long]){'Unknown'}elseif($actual -eq [int]$target){'Pass'}else{'Review'}
  if($path -like '*WinRM*'){$area+=' '+($path.Split('\')[-1])}
  if($key -eq 'RequireSecuritySignature'){$area+=' '+($path.Split('\')[-2])}
  New-Control $area $key $actual $target $state "MS 2025 / $id" $path
 }
}
function Get-AuditChecks($Lines,[bool]$DC){
 $rules=@('15|Logon|3|CCE-38036-0','17|Account lockout|2,3|CCE-37133-6','1b|Special logon|1,3|CCE-36266-5','35|User account management|3|CCE-37856-2','37|Security groups|1,3|CCE-38034-5','12|System integrity|3|CCE-37132-8','27|Other object access|3|AZ-WIN-00113','28|Sensitive privilege use|3|CCE-36267-3','2f|Audit policy change|1|CCE-38028-7','3f|Credential validation|3|CCE-37741-6')
 if($DC){$rules+='42|Kerberos authentication|3|AZ-WIN-00004';$rules+='40|Kerberos tickets|2|AZ-WIN-00005'}
 $names=@('No Auditing','Success','Failure','Success and Failure')
 $map=@{}
 foreach($line in $Lines){
  if($line -match '\{0cce92([a-f0-9]{2})-69ae-11d9-bed3-505054503030\}"?[,;]"?([^,;"]*)"?[,;]"?"?(?:[,;]"?([0-3])"?)?\s*$'){
   $code=$Matches[1];$mode=$Matches[2]
   if($Matches[3]){$mode=$names[[int]$Matches[3]]}
   $map[$code]=$mode
  }
 }
 foreach($rule in $rules){
  $code,$title,$allowed,$id=$rule.Split('|')
  $valid=@(foreach($v in $allowed.Split(',')){$names[[int]$v]})
  $value=$map[$code]
  $state=if($value -notin $names){'Unknown'}elseif($value -in $valid){'Pass'}else{'Review'}
  New-Control 'Advanced audit' $title $value ($valid -join ' / ') $state "MS 2025 / $id" "auditpol /get /category:* /r · 0CCE92$code"
 }
}
function Get-LogSnapshot([bool]$Deep){
 $channels=@('Security','System','Application')
 if($Deep){
  foreach($name in 'PowerShell','TaskScheduler','WMI-Activity','WinRM','TerminalServices-LocalSessionManager','TerminalServices-RemoteConnectionManager','GroupPolicy','WindowsUpdateClient','Windows Defender'){
   $channels+="Microsoft-Windows-$name/Operational"
  }
  foreach($id in 'NTDS','DNS','DFSR','Sysmon','Sysmon64'){
   if(Get-Service -Name $id -ErrorAction SilentlyContinue){$channels+=@{NTDS='Directory Service';DNS='DNS Server';DFSR='DFS Replication';Sysmon='Microsoft-Windows-Sysmon/Operational';Sysmon64='Microsoft-Windows-Sysmon/Operational'}[$id]}
  }
 }
 $i=0
 foreach($channel in ($channels|Select-Object -Unique)){
  $i++;Write-Progress -Activity 'Checking local event logs' -Status $channel -PercentComplete (100*$i/$channels.Count)
  $r=[ordered]@{Channel=$channel;Enabled=$null;CapacityBytes=$null;FileBytes=$null;Records=$null;Mode=$null;Full=$null;OldestUTC=$null;NewestUTC=$null;CheckedUTC=$null;Error=$null}
  try{
   $cfg=Get-WinEvent -ListLog $channel -ErrorAction Stop
   $r.Enabled=$cfg.IsEnabled;$r.CapacityBytes=$cfg.MaximumSizeInBytes;$r.Mode=[string]$cfg.LogMode
   $info=[System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogInformation($channel,[System.Diagnostics.Eventing.Reader.PathType]::LogName)
   $r.FileBytes=$info.FileSize;$r.Records=$info.RecordCount;$r.Full=$info.IsLogFull
   if($r.Records -gt 0){
    foreach($side in 'Oldest','Newest'){
     try{
      $entry=Get-WinEvent -LogName $channel -Oldest:($side -eq 'Oldest') -MaxEvents 1 -ErrorAction Stop
      $r[$side+'UTC']=$entry.TimeCreated.ToUniversalTime().ToString('o')
      $entry.Dispose()
     }catch{$r.Error+=" $side unavailable ($($_.Exception.GetType().Name))"}
    }
   }
  }catch{$r.Error+=" Metadata unavailable ($($_.Exception.GetType().Name))"}
  $r.CheckedUTC=[datetime]::UtcNow.ToString('o')
  [pscustomobject]$r
 }
 Write-Progress -Activity 'Checking local event logs' -Completed
}
function Get-LogControls($Logs,[int]$Days){
 foreach($l in $Logs){
  $name=$l.Channel;$scope="Log / $name";$src="Event Log / $name"
  $cap=@{Security=192;System=32;Application=32}[$name]
  $base='Kavosh 5.1';$ms='MS 2025 / EventLogService'
  if($l.Error){New-Control $scope 'Read access' $l.Error 'Verify channel availability and read rights' Unknown $base $src}
  if($null -eq $l.Enabled -and $l.Error -and !$l.OldestUTC){continue}
  if($l.PSObject.Properties['SavedRecords']){
   New-Control $scope 'Historical export' "$($l.SavedRecords) records / $($l.ExportBytes) bytes" 'Source size, count, maximum and mode not captured' Unknown $base $l.ArchiveState
  }else{
  New-Control $scope 'Enabled' $l.Enabled 'True' $(if($null -eq $l.Enabled){'Unknown'}elseif($l.Enabled){'Pass'}else{'Review'}) $base $src
  $max=if($l.CapacityBytes -gt 0){[math]::Round($l.CapacityBytes/1MB,3)}
  $file=if($null -ne $l.FileBytes){[math]::Round($l.FileBytes/1MB,3)}
  $state=if(!$max){'Unknown'}elseif(!$cap){'Info'}elseif($l.CapacityBytes -lt ($cap*1MB)){'Review'}else{'Pass'}
  New-Control $scope 'Maximum MiB' $max $(if($cap){">= $cap MiB"}else{'Set by workload'}) $state $(if($cap){$ms}else{$base}) $src
  New-Control $scope 'File MiB' $file 'Allocated on disk' $(if($null -eq $file){'Unknown'}else{'Info'}) $base $src
  New-Control $scope 'Records' $l.Records 'Source log' $(if($null -eq $l.Records){'Unknown'}elseif($l.Records -eq 0 -and $cap){'Review'}else{'Info'}) $base $src
  New-Control $scope 'Mode / Full' "$($l.Mode) / $($l.Full)" 'Check overwrite and archive policy' $(if($l.Full){'Review'}elseif(!$l.Mode -or $null -eq $l.Full){'Unknown'}else{'Info'}) $base $src
  }
  $span=$null;$lag=$null;$state='Unknown'
  if($l.OldestUTC -and $l.NewestUTC){
   try{
    $first=[datetimeoffset]::Parse($l.OldestUTC);$last=[datetimeoffset]::Parse($l.NewestUTC);$at=if($l.CheckedUTC){[datetimeoffset]::Parse($l.CheckedUTC)}
    if($first -le $last -and (!$at -or $last -le $at)){
     $span=($last-$first).TotalHours;if($at){$lag=($at-$last).TotalHours}
     $state=if($span -ge 24*$Days){'Pass'}elseif($cap){'Review'}else{'Info'}
    }
   }catch{}
  }
  $range="$($l.OldestUTC) / $($l.NewestUTC)"
  New-Control $scope 'Span hours' $(if($null -ne $span){[math]::Floor($span*1000)/1000}) ">= $Days d local" $state $base $range
  if(!$l.CheckedUTC){continue}
  New-Control $scope 'Latest age hours' $(if($null -ne $lag){[math]::Round($lag,3)}) 'Review >24h on core logs' $(if($null -eq $lag){'Unknown'}elseif($cap -and $lag -gt 24){'Review'}else{'Info'}) $base $l.CheckedUTC
 }
 New-Control 'Retention' 'Enterprise audit history' 'Local evidence only' 'Verify 90 days including central archives' Unknown 'CIS v8.1 / 8.10' 'Confirm retention and gaps in the central archive'
}
function Get-AdditionalControls($Rows){
 foreach($r in $Rows){
  if($r.Check -eq 'MinimumPasswordLength'){
   $n=$r.Observed
   $state=if([string]$n -notmatch '^\d+$'){'Unknown'}elseif([int]$n -lt 8){'Review'}elseif([int]$n -lt 15){'Unknown'}else{'Pass'}
   New-Control $r.Scope 'Password length by factor' $n '15 single factor / 8 only with MFA' $state 'NIST 800-63B-4 / Password verifiers' 'Verify MFA on all paths and any external password filter'
  }
  if($r.Check -eq 'PasswordComplexity'){
   New-Control $r.Scope 'Composition rules' $r.Observed 'No mandatory composition rules' $(if([string]$r.Observed -eq '1'){'Review'}elseif([string]$r.Observed -eq '0'){'Pass'}else{'Unknown'}) 'NIST 800-63B-4 / Password verifiers' 'Compare Windows policy and verifier requirements separately'
  }
 }
}
function Get-FirewallChecks($Profiles){
 foreach($p in $Profiles){
  foreach($test in 'Enabled|True','LogAllowed|True','LogBlocked|True','LogMaxSizeKilobytes|16384','DefaultInboundAction|Block'){
   $key,$want=$test.Split('|');$v=$p.$key
   $state=if([string]$v -in '','NotConfigured','Unknown'){'Unknown'}elseif($key -eq 'LogMaxSizeKilobytes'){
    if([string]$v -notmatch '^\d+$'){'Unknown'}elseif([long]$v -ge 16384){'Pass'}else{'Review'}
   }elseif([string]$v -eq $want){'Pass'}else{'Review'}
   if($key -eq 'LogMaxSizeKilobytes'){$want='>= 16384 KiB'}
   New-Control "Firewall / $($p.Name)" $key $v $want $state 'MS 2025 / Firewall' 'ActiveStore. Confirm any approved alternative.'
  }
 }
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
  Get-ExplicitPolicyChecks
  $lines=@()
  try{$lines=@(& "$env:SystemRoot\System32\auditpol.exe" /get '/category:*' /r 2>$null);if($LASTEXITCODE){$lines=@()}}catch{$lines=@()}
  Get-AuditChecks $lines ($cs.DomainRole -ge 4)
  try{
   $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
   if(!$profiles.Count){throw 'No profiles'}
   Get-FirewallChecks $profiles
  }catch{checkRow Firewall Profiles 'Unavailable' 'Verify effective policy' Unknown}
  try{$s=Get-SmbServerConfiguration -ErrorAction Stop;checkRow SMB SMBv1 $s.EnableSMB1Protocol 'Disabled' $(if($null -eq $s.EnableSMB1Protocol){'Unknown'}elseif($s.EnableSMB1Protocol){'Review'}else{'Pass'})}catch{checkRow SMB SMBv1 'Unavailable' 'Disabled' Unknown}
  if($cs.DomainRole -lt 4){try{foreach($u in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True AND Disabled=False' -ErrorAction Stop){
   if(!$u.PasswordRequired -or !$u.PasswordExpires){checkRow 'Local account' $u.Name "Required=$($u.PasswordRequired) Expires=$($u.PasswordExpires)" 'Verify approved exceptions' Review}
  }}catch{checkRow Local Accounts 'Unavailable' 'Verify account flags' Unknown}}
 }
}
function Save-ComplianceReport($Folder,$Rows,$Products,$Profile,$Network,$Logs=@(),[int]$Days=30,$SystemLabel=$env:COMPUTERNAME,$Platform=''){
 $more=@(Get-AdditionalControls $Rows)
 if($Logs.Count){$more+=@(Get-LogControls $Logs $Days)}
 $Rows=@(foreach($r in (@($Rows)+$more)){
  if($r.Reference){$r}else{New-Control $r.Scope $r.Check $r.Observed $r.Expected $r.State 'Kavosh 5.1' 'Screening criteria'}
 })

 $review=@($Rows|Where-Object State -eq Review).Count
 $gaps=@($Rows|Where-Object State -eq Unknown).Count
 $status=if($gaps){'Partial'}elseif($review){'Review'}else{'Collected'}
 $data=[ordered]@{Computer=$SystemLabel;Platform=$Platform;LogDays=$Days;LogSources=$Logs;UTC=[datetime]::UtcNow.ToString('o');Profile=$Profile;DomainRequested=$Network;Status=$status;Review=$review;Unknown=$gaps;Baseline='Kavosh 5.1 / MS 2025 / CIS 8.1 / NIST 800-63B-4';Checks=$Rows;Endpoint=$Products}
 $data|ConvertTo-Json -Depth 6|Set-Content -LiteralPath "$Folder\Compliance.json" -Encoding UTF8
 $csvOptions=@{Encoding='UTF8'}
 if($PSVersionTable.PSVersion.Major -lt 6){$csvOptions.NoTypeInformation=$true}
 if($Logs.Count){$Logs|Export-Csv -LiteralPath "$Folder\LogSources.csv" @csvOptions}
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
  function label($en,$local){if($fa){$local}else{$en}}
  $title=if($Profile -eq 'Deep'){label 'Comprehensive compliance review' 'گزارش جامع انطباق امنیتی'}else{$title}
  if($Profile -eq 'Archive review'){$title=label 'Historical compliance review' 'بررسی انطباق بر اساس آرشیو'}
  $head+='<th>'+(label 'Reference / evidence' 'مرجع و شواهد')+'</th>'
  $refLinks="<a href='https://learn.microsoft.com/en-us/azure/osconfig/server2025machineconfigdoc'>Microsoft · Server 2025</a> · <a href='https://www.cisecurity.org/controls/v8-1'>CIS Controls v8.1</a> · <a href='https://pages.nist.gov/800-63-4/sp800-63b.html'>NIST SP 800-63B-4</a>"
  $context=label 'Selected controls. MS 2025 is a comparison on other platforms. Missing explicit policies stay unknown. Windows and NIST composition criteria differ. Counts refer to checks, not unique issues.' 'کنترل‌های منتخب. معیار سرور ۲۰۲۵ در نسخه‌های دیگر فقط برای مقایسه است. سیاست ثبت‌نشده نامشخص می‌ماند. معیار پیچیدگی ویندوز و NIST متفاوت است. شمارش‌ها مربوط به کنترل‌ها هستند و ممکن است یک موضوع چند بار ارزیابی شود.'
  $priorities=foreach($r in $Rows){
   if($r.State -ne 'Review'){continue}
   $position=$Rows.IndexOf($r)
   "<li><a href='#check-$position'>$(enc $r.Scope) · $(enc $r.Check)</a> · <bdi>$(enc $r.Observed)</bdi> ← <bdi>$(enc $r.Expected)</bdi></li>"
  }
  $overview=foreach($group in ($Rows|Group-Object {($_.Reference -split ' / ')[0]})){
   $g=$group.Group
   $idx=$Rows.IndexOf($g[0])
   "<a href='#check-$idx'>$(enc $group.Name) <span class='Review'>$(label 'Review' 'مغایرت') $(@($g|Where-Object State -eq Review).Count)</span> <span class='Unknown'>$(label 'Unknown' 'نامشخص') $(@($g|Where-Object State -eq Unknown).Count)</span> <span class='Pass'>$(label 'Pass' 'مطابق') $(@($g|Where-Object State -eq Pass).Count)</span> · $(label 'Total' 'کل') $($g.Count)</a>"
  }
  $logPanel=if($Logs.Count){
   "<h2>$(label 'Log size and time coverage' 'اندازه و پوشش زمانی لاگ‌ها') · $Days $(label 'days' 'روز')</h2>"
   "<p>$(label 'UTC endpoints show visible span only. Gaps, central archives and continuous collection are unverified. File allocation is not utilization. CIS 8.10 is assessed separately.' 'فاصلهٔ نخستین تا آخرین رکورد به وقت UTC پیوستگی را اثبات نمی‌کند. حجم فایل معادل فضای مصرف‌شده نیست. آرشیو مرکزی و نگهداری ۹۰روزهٔ CIS جداگانه نیاز به تأیید دارند.')</p>"
   $titles=label 'Channel|Maximum MiB|File MiB|Source records|Oldest UTC|Newest UTC|Span hours|Mode' 'کانال|سقف MiB|فایل MiB|رکورد منبع|اولین UTC|آخرین UTC|ساعت سابقه|روش نگهداری'
   "<div><table><thead><tr><th>$($titles.Replace('|','</th><th>'))</th></tr></thead><tbody>"
   foreach($log in $Logs){
    $set=@($Rows|Where-Object Scope -eq "Log / $($log.Channel)")
    $span=$set|Where-Object Check -eq 'Span hours'
    $cap=$set|Where-Object Check -eq 'Maximum MiB'
    $file=$set|Where-Object Check -eq 'File MiB'
    $idx=$Rows.IndexOf($set[0])
    "<tr><td><a href='#check-$idx'>$(enc $log.Channel)</a></td><td class='$(enc $cap.State)'>$(enc $cap.Observed)</td><td>$(enc $file.Observed)</td><td>$(enc $log.Records)</td><td>$(enc $log.OldestUTC)</td><td>$(enc $log.NewestUTC)</td><td class='$(enc $span.State)'>$(enc $span.Observed)</td><td>$(enc $log.Mode)</td></tr>"
   }
   '</tbody></table></div>'
  }
  $labels=@{Pass='مطابق';Review='مغایرت';Unknown='نامشخص';Info='اطلاعات';NA='نامرتبط'}
  $seen=@{};$idx=-1
  $body=foreach($r in $Rows){
   $idx++;$anchor=''
   if(!$seen[$r.State]){$anchor="<span id='first-$(enc $r.State)'></span>";$seen[$r.State]=$true}
   $flag=if($fa){$labels[$r.State]}else{$r.State}
   "<tr id='check-$idx' class='$(enc $r.State)'><td>$anchor$(enc $r.Scope)</td><td>$(enc $r.Check)</td><td>$(enc $r.Observed)</td><td>$(enc $r.Expected)</td><td>$(enc $flag)</td><td>$(enc $r.Reference)<br><small>$(enc $r.Evidence)</small></td></tr>"
  }
  $cards=foreach($a in $Products){"<article><b>$(enc $a.Product) · $(enc $a.Version)</b><br>$(enc $a.Evidence) · $(enc $a.Service) $(enc $a.State) · Real-time $(enc $a.RealTime) · $(enc $a.Health)<br>Definitions $(enc $a.Definitions) · $(enc $a.AgeHours) h</article>"}
  @"
<!doctype html><html lang="$lang" dir="$dir"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'"><title>$title</title>
<style>body{background:#eff4f7;color:#183448;font:16px/1.8 Tahoma,Arial;margin:3% auto;width:94%;max-width:1260px}header,article{padding:20px;background:white;border-radius:14px;margin:12px 0}header,th{background:#10364d;color:white}article,td{direction:ltr;text-align:left;overflow-wrap:anywhere}div{overflow:auto}table{width:100%;border-collapse:collapse;background:white}td,th{padding:12px;border-bottom:1px solid #d2dfe7;min-width:115px}header a{display:inline-block;padding:4px 12px;margin:4px;border-radius:10px;font-weight:bold}header .Pass{background:#d9f6e8;color:#006243}.Review{background:#ffe3e6;color:#9a1324}.Unknown{color:#784700}tr:target{outline:3px solid #1464a3;outline-offset:-3px}.Unknown{background:#fff4cc}.Pass td:last-child{color:#006854;font-weight:700}details{background:white;border-radius:14px;padding:18px;margin-block:18px;overflow-wrap:anywhere}summary{font-weight:bold;font-size:20px;cursor:pointer}li{padding-block:4px}nav{display:flex;flex-wrap:wrap;gap:8px}nav a{padding:12px;background:white;border-radius:10px;text-decoration:none}nav span,.Pass{padding:5px;border-radius:6px}.Pass{color:#006243;background:#e3f8ee}td.Pass{font-weight:bold}a{color:#124c74}th{position:sticky;top:0}td{max-width:320px}tr,span{scroll-margin-top:90px}tr:has(:target){outline:3px solid #1464a3}small{font-size:13px}div{max-height:72vh} @media print{div{max-height:none;overflow:visible}table{font-size:8pt;table-layout:fixed}td,th{min-width:0;padding:3px;overflow-wrap:anywhere}tr{break-inside:avoid}}</style>
<header>KAVOSH · $(enc $data.Computer) · $Profile · $(enc $data.UTC)<h1>$title</h1><p>$(enc $Platform) · $(label 'Domain requested' 'درخواست بررسی دامنه') $(enc $Network)</p>$($summaryBadges -join ' ') · $status</header><p>$notice</p><p>$context</p><p dir="ltr">$refLinks</p><nav>$($overview -join ' ')</nav><details open><summary>$(label 'Items to review · observed / target' 'موارد نیازمند بازبینی · مشاهده و مرجع') ($review)</summary><ol>$($priorities -join '')</ol></details>$($logPanel -join '')<h2>$(label 'All checks' 'تمام کنترل‌ها')</h2><div><table><thead><tr>$head</tr></thead><tbody>$($body -join '')</tbody></table></div><h2>$(label 'Endpoint protection' 'حفاظت سیستم')</h2>$($cards -join '')</html>
"@|Set-Content -LiteralPath "$Folder\Compliance.$lang.html" -Encoding UTF8
 }
 Write-Host "Compliance | $status | Review $review | Unknown $gaps"
 if($gaps){return 2};if($review){return 3};return 0
}
function Invoke-ComplianceReview($Folder,$Profile,$Network,[int]$Days=30){
 $apps=@(foreach($path in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'){Get-ItemProperty -Path $path -ErrorAction SilentlyContinue|Select-Object DisplayName,DisplayVersion})
 $services=@(Get-CimInstance Win32_Service -OperationTimeoutSec 15)
 $defender=try{Get-MpComputerStatus -ErrorAction Stop}catch{$null}
 $products=@(Get-EndpointEvidence $apps $services $defender)
 $rows=@(Get-ComplianceRows $Folder ($Profile -eq 'Deep') $Network $products)
 $platform=try{$os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop -OperationTimeoutSec 10;"$($os.Caption) / $($os.Version)"}catch{'Platform unknown'}
 $logs=@(Get-LogSnapshot ($Profile -eq 'Deep'))
 Save-ComplianceReport $Folder $rows $products $Profile $Network $logs $Days $env:COMPUTERNAME $platform
}
