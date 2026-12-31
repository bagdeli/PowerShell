# Windows Update applicability. Never install updates or alter the selected service.
function Convert-PatchRow($u){
 $kb=@(foreach($n in $u.KBArticleIDs){if($n -match '^(KB)?([0-9]{4,10})$'){'KB'+$Matches[2]}})
 [pscustomobject]@{
  KB=$kb -join ', ';Title=$u.Title;Severity=$u.MsrcSeverity;Category=(@($u.Categories | ForEach-Object Name) -join ', ')
  Optional=$u.BrowseOnly;Hidden=$u.IsHidden;Downloaded=$u.IsDownloaded;RebootBehavior=$u.InstallationBehavior.RebootBehavior
  Revision=$u.Identity.RevisionNumber;UpdateID=$u.Identity.UpdateID
  Catalog=(@(foreach($id in $kb){"https://www.catalog.update.microsoft.com/Search.aspx?q=$id"}) -join ' ')
  LastRevisionUtc=if($u.LastDeploymentChangeTime){$u.LastDeploymentChangeTime.ToUniversalTime().ToString('o')}
 }
}
function Compare-KBState($Requested,$Pending,$Installed,$Success,$Restart){
 foreach($id in @($Requested -split '[, ]+'|Where-Object {$_}|ForEach-Object {$_ -replace '^KB',''}|Sort-Object -Unique)){
  if($id -notmatch '^(KB)?([0-9]{4,10})$'){throw 'Use comma-separated KB numbers.'}
  $kb='KB'+$Matches[2]
  $offered=@($Pending|Where-Object {$kb -in ($_.KB -split ', ')}).Count
  $seen=$kb -in $Installed
  $outcome=if($offered){'Still offered'}elseif($seen -and $Restart){'Installed record, restart pending'}elseif($seen){'Installed record'}elseif(!$Success){'Unknown'}else{'Not offered, installation unconfirmed'}
  [pscustomobject]@{KB=$kb;Result=$outcome;Offered=$offered;InstalledRecord=$seen}
 }
}
function Invoke-PatchCheck {
 $live=[bool]$OnlineUpdates
 $maintenance.Source=if($OfflineCatalog){'Microsoft offline security catalog'}elseif($live){'Configured Windows Update / WSUS'}else{'Local cache only'}
 $maintenance.CheckedUtc=[datetime]::UtcNow.ToString('o')
 $maintenance.OS=$os.Caption;$maintenance.Build=$os.Version
 $maintenance.Legacy=([version]$os.Version -lt [version]'10.0')
 $installed=@($hot|ForEach-Object HotFixID)
 $success=$false;$job=$null
 try{
  Log "Checking applicable software updates ($($maintenance.Source)). No updates will be installed."
  if($OfflineCatalog){
   if($live -or !$OfflineOnly -or $OfflineCatalog -notmatch '^[a-z]:\\.+\\Catalog\\wsusscn2\.cab$' -or [io.driveinfo]::new($OfflineCatalog.Substring(0,1)).DriveType -ne 'Fixed'){throw 'Expected a local Microsoft scan package.'}
   $cab=Get-Item -LiteralPath $OfflineCatalog -Force -ErrorAction Stop
   for($dir=$cab.Directory;$dir;$dir=$dir.Parent){if($dir.Attributes -band [io.fileattributes]::ReparsePoint){throw 'Linked catalog folder refused.'}}
   $sidecar=Get-Item -LiteralPath "$OfflineCatalog.json" -Force -ErrorAction Stop
   if((($cab.Attributes -bor $sidecar.Attributes) -band [io.fileattributes]::ReparsePoint) -or $sidecar.Length -gt 8192){throw 'Invalid catalog metadata path.'}
   $mark=[io.file]::ReadAllText($sidecar.FullName)|ConvertFrom-Json
   $digest=(Get-FileHash -LiteralPath $cab.FullName -ErrorAction Stop).Hash
   if(!$digest -or $digest -ne $mark.SHA256){throw 'Catalog inventory mismatch. Refresh using 7 > W.'}
   $fetched=([datetimeoffset]$mark.RetrievedUtc).UtcDateTime
   $age=([datetime]::UtcNow-$fetched).TotalDays
   $maintenance.CatalogRetrievedUtc=$fetched.ToString('o')
   $maintenance.CatalogSHA256=$digest
   if($age -gt 30 -or $age -lt -1){Mark 'Catalog age' PARTIAL 1 'Check the clock or refresh the offline catalog. Retrieval time is not the publication date.'}
  }
  $code=(Get-Command Convert-PatchRow -CommandType Function).Definition
  $job=Start-Job -ArgumentList $live,([bool]$VerifyKB),$code,([string]$OfflineCatalog) -ScriptBlock {
   param($online,$verify,$converter,$package)
   $ErrorActionPreference='Stop'
   $convert=[scriptblock]::Create($converter)
   $session=New-Object -ComObject Microsoft.Update.Session
   $session.ClientApplicationID='Kavosh Server Triage'
   $search=$session.CreateUpdateSearcher()
   $svc=$null
   try{
   if($package){
    $manager=New-Object -ComObject Microsoft.Update.ServiceManager
    $svc=$manager.AddScanPackageService('Kavosh offline security scan',$package,0)
    $search.ServerSelection=3
    $search.ServiceID=[string]$svc.ServiceID
   }
   $search.Online=$online
   $result=$search.Search("IsInstalled=0 and Type='Software'")
   foreach($item in $result.Updates){& $convert $item}
   $ids=@();$check='No installed lookup requested'
   if($verify){
    try{
     $search.Online=$false
     $have=$search.Search("IsInstalled=1 and Type='Software'")
     $check="Installed search result $($have.ResultCode)"
     foreach($u in $have.Updates){foreach($n in $u.KBArticleIDs){if($n -match '^\d+$'){$ids+=('KB'+$n)}}}
    }catch{$check=$_.Exception.Message}
   }
   [pscustomobject]@{SearchCode=[int]$result.ResultCode;Restart=(New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired;IDs=$ids;InstalledQuery=$check;Warnings=(@($result.Warnings|ForEach-Object Message) -join ' | ')}
   }finally{
    if($svc){[void]$manager.RemoveService([string]$svc.ServiceID)}
   }
  }
  $timeout=if($OfflineCatalog){1800}else{300}
  if($OfflineCatalog){Write-Host 'Checking the local Microsoft catalog. This can take up to 30 minutes.'}
  if(!(Wait-Job $job -Timeout $timeout)){throw "Windows Update timed out after $timeout seconds. Check available memory and service status."}
  $items=@(Receive-Job $job -ErrorAction Stop)
  $meta=$items|Where-Object SearchCode|Select-Object -First 1
  $maintenance.Pending=@($items|Where-Object UpdateID|Select-Object KB,Title,Severity,Category,Optional,Hidden,Downloaded,RebootBehavior,Revision,UpdateID,Catalog,LastRevisionUtc)
  if(!$meta){throw 'Windows Update returned no search status.'}
  $maintenance.Reboot=$meta.Restart
  $maintenance.Detail="Result $($meta.SearchCode). $($meta.InstalledQuery). $($meta.Warnings)"
  $installed+=@($meta.IDs)
  $success=$meta.SearchCode -eq 2
  if($VerifyKB -and $meta.InstalledQuery -ne 'Installed search result 2'){$success=$false}
  $maintenance.State=if(!$success){'PARTIAL'}elseif($OfflineCatalog){'OfflineCatalog'}elseif(!$live){'Cached'}else{'OK'}
  $state=if($success){'OK'}else{'PARTIAL'}
  Mark 'Windows Update' $state $maintenance.Pending.Count "$($maintenance.Source). $($maintenance.Detail)"
 }catch{
  $maintenance.State='ERROR';$maintenance.Detail=$_.Exception.Message
  Mark 'Windows Update' ERROR 0 $maintenance.Detail
 }finally{if($job){Remove-Job $job -Force -ErrorAction SilentlyContinue}}
 $maintenance.Verification=@(Compare-KBState $VerifyKB $maintenance.Pending $installed ($success -and $live) $maintenance.Reboot)
 foreach($key in 'Pending','Verification'){
  if($maintenance[$key].Count){$maintenance[$key] | Export-Csv -LiteralPath "$root\05_Software\Updates-$key.csv" -NoTypeInformation -Encoding UTF8}
 }
}
function Add-MaintenanceReview($Area,$Item,$Value,$Advice){
 [void]$maintenance.Review.Add([pscustomobject][ordered]@{Area=$Area;Item=$Item;Value=$Value;State='REVIEW';NextStep=$Advice})
}
function Test-ProtectionSettings {
 foreach($finding in $threats){
  Add-MaintenanceReview Defender ('Threat ID '+$finding.ThreatID) "$($finding.InitialDetectionTime) / ActionSuccess=$($finding.ActionSuccess)" 'Detection'
 }
 foreach($change in $securityView.Changes.Values){
  if($change.Channel -eq 'Security' -and $change.EventID -eq 4732 -and $change.TargetSID -in 'S-1-5-32-544','S-1-5-32-555','S-1-5-32-580'){
   Add-MaintenanceReview Membership $change.Target "$($change.MemberSID) / $($change.UTC) / Record $($change.RecordID)" 'Grant'
  }
 }
 foreach($p in $fw){
  if([string]$p.Enabled -eq 'False'){Add-MaintenanceReview Firewall $p.Name 'Disabled' 'Firewall'}
 }
 if($def -and $def.RealTimeProtectionEnabled -eq $false){Add-MaintenanceReview Defender 'Real-time protection' 'Off' 'Protection'}
 if($def -and (!$def.AntivirusSignatureLastUpdated -or $def.AntivirusSignatureLastUpdated -lt (Get-Date).AddHours(-72))){Add-MaintenanceReview Defender 'Intelligence' $def.AntivirusSignatureLastUpdated 'Definitions'}
 if($smb -and $smb.EnableSMB1Protocol -eq $true){Add-MaintenanceReview SMB 'SMBv1' 'Enabled' 'SMB'}
 if($rdp -and $null -ne $rdp.fDenyTSConnections -and $rdp.fDenyTSConnections -eq 0){
  $nla=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
  if($nla.UserAuthentication -ne 1){Add-MaintenanceReview RDP 'NLA (local)' $nla.UserAuthentication 'NLA'}
 }
 foreach($t in $securityView.Tasks){
  if($t.Flags -match 'CheckPath'){Add-MaintenanceReview Task $t.Path $t.Executable 'Launch'}
 }
 foreach($svc in $services){
  if($svc.PathName -match '(?i)\\(Temp|Users|Downloads|AppData|Public|Recycle[.]Bin)\\'){Add-MaintenanceReview Service $svc.Name $svc.StartName 'Launch'}
 }
 foreach($a in $localUsers){
  if(!$a.Disabled -and ($a.PasswordRequired -eq $false -or $a.SID -match '-501$')){Add-MaintenanceReview Account $a.Name $a.SID 'Account'}
 }
 foreach($s in $startupApps){
  if($s.Command -match '(?i)\\(Temp|Downloads|Public|AppData)\\|%(TEMP|APPDATA)%'){Add-MaintenanceReview Startup $s.Name $s.Location 'Launch'}
 }
}
function Read-AccessReview {
 Snapshot '04_Security/AccessGroups' {
  foreach($rid in 544,555,580){
   $path="$root\03_Identity\Group-$rid.txt"
   if(!(Test-Path -LiteralPath $path)){continue}
   foreach($line in (Get-Content -LiteralPath $path -Encoding UTF8)){
    if(!$line){continue}
    $group=@{544='Administrators';555='Remote Desktop Users';580='Remote Management Users'}[$rid]
    $member=[pscustomobject]@{Group=$group;Account=$line;GroupSid="S-1-5-32-$rid"}
    [void]$maintenance.Members.Add($member);$member
   }
  }
 }
 Snapshot '04_Security/WmiSubscriptions' {
  foreach($class in '__EventFilter','CommandLineEventConsumer','ActiveScriptEventConsumer','__FilterToConsumerBinding'){
   foreach($obj in (Get-CimInstance -Namespace root/subscription -ClassName $class -ErrorAction Stop)){
    if($class -in 'CommandLineEventConsumer','ActiveScriptEventConsumer'){Add-MaintenanceReview WMI $obj.Name $class 'WMI'}
    $obj|Select-Object @{n='Class';e={$class}},Name,Query,ExecutablePath,CommandLineTemplate,Consumer,Filter
   }
  }
 }
 if(Get-Command Get-MpPreference -ErrorAction SilentlyContinue){
  Snapshot '04_Security/DefenderExclusions' {
   $prefs=Get-MpPreference -ErrorAction Stop
   foreach($field in 'ExclusionPath','ExclusionExtension','ExclusionProcess'){
    foreach($v in $prefs.$field){
     if(!$v){continue}
     Add-MaintenanceReview Defender $field $v 'Exclusion'
     [pscustomobject]@{Type=$field;Value=$v}
    }
   }
  }
 }else{Mark 'Defender exclusions' SKIP 0 'Defender cmdlets unavailable.'}
 Test-ProtectionSettings
 if($maintenance.Review.Count){$maintenance.Review | Export-Csv -LiteralPath "$root\04_Security\ConfigurationReview.csv" -Encoding UTF8 -NoTypeInformation}
}
function New-MaintenanceState {
 return [ordered]@{State='Unknown';Pending=@();Verification=@();Review=New-Object Collections.ArrayList;Members=New-Object Collections.ArrayList}
}
function Confirm-MicrosoftTool($path){
 $file=Get-Item -LiteralPath $path -Force -ErrorAction Stop
 if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked executable refused.'}
 for($p=$file.Directory;$p;$p=$p.Parent){
  if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked directory refused.'}
 }
 $sig=Get-AuthenticodeSignature -LiteralPath $path
 if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation,'){throw "Microsoft signature unavailable or invalid for $path"}
 $v=$file.VersionInfo
 $ok=switch($file.Name){
  'autorunsc64.exe' {$v.ProductName -eq 'Sysinternals autoruns' -and $v.OriginalFilename -eq 'autoruns.exe'}
  'msert.exe' {$v.OriginalFilename -eq 'MSERT.exe' -and $v.ProductName -eq 'Microsoft Malware Protection'}
  'mpam-fe.exe' {$v.OriginalFilename -eq 'mpam-fe.exe' -and $v.ProductName -eq 'Microsoft Malware Protection'}
 }
 if(!$ok){throw "Unexpected Microsoft product: $path"}
 return $v.ProductVersion
}
function Invoke-StartupInventory {
 $exe="$base\Optional\Microsoft\autorunsc64.exe"
 if(!(Test-Path -LiteralPath $exe)){Mark 'Autorunsc' SKIP 0 'Optional tool absent. Use Update.cmd option 7.';return}
 $version=Confirm-MicrosoftTool $exe
 $accepted=Get-ItemProperty 'HKCU:\Software\Sysinternals\Autoruns' -ErrorAction SilentlyContinue
 if(!$accepted.EulaAccepted -and !$Interactive){Mark 'Autorunsc' SKIP 0 'Review the Sysinternals license interactively before unattended use.';return}
 Log 'Collecting startup inventory. Review the Sysinternals license if prompted. No VirusTotal lookup requested.'
 $csvPath="$scanDir\Autoruns.csv"
 $proc=Start-Process -FilePath $exe -WorkingDirectory (Split-Path -Parent $exe) -ArgumentList '-a * -c -h -s' -RedirectStandardOutput $csvPath -RedirectStandardError "$scanDir\Autoruns.err.log" -PassThru
 if(!$proc.WaitForExit(300000)){try{$proc.Kill()}catch{};throw 'Autorunsc timed out.'}
 $proc.WaitForExit()
 if($proc.ExitCode -ne 0 -or !(Get-Item -LiteralPath $csvPath).Length){throw "Autorunsc produced no confirmed inventory. Exit $($proc.ExitCode)."}
 $total=0
 Import-Csv -LiteralPath $csvPath | ForEach-Object {
  $total++
  if($_.'Image Path' -match '(?i)\\(Temp|Downloads|Public|AppData)\\' -or $_.Signer -match '^\(Not verified\)'){
   Add-MaintenanceReview Autorunsc $_.Entry $_.'Image Path' 'Launch'
  }
 }
 if(!$total){throw 'Autorunsc inventory was empty.'}
 $state=if((Get-Item -LiteralPath "$scanDir\Autoruns.err.log").Length){'PARTIAL'}else{'OK'}
 Mark 'Autorunsc' $state $total "Version $version. See 09_Scan/Autoruns.csv and Autoruns.err.log."
}
