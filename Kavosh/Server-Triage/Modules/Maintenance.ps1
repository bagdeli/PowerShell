# Windows Update applicability. Never install updates or alter the selected service.
function Convert-PatchRow($u){
 $kb=@(foreach($n in $u.KBArticleIDs){if($n -match '^(KB)?([0-9]{4,10})$'){'KB'+$Matches[2]}})
 $linksOK=$true
 $replaced=@();$parts=@()
 try{
  $replaced=@(foreach($id in $u.SupersededUpdateIDs){if($id){[string]$id}})
  $parts=@(foreach($child in $u.BundledUpdates){
   $partKB=@(foreach($n in $child.KBArticleIDs){if($n -match '^(KB)?([0-9]{4,10})$'){'KB'+$Matches[2]}})
   if($child.Identity.UpdateID){[string]$child.Identity.UpdateID+'|'+($partKB -join ', ')}
  })
 }catch{$linksOK=$false}
 [pscustomobject]@{
  ReplacedIDs=$replaced -join ';';BundleIDs=$parts -join ';';MetadataRead=$linksOK;Superseded=$u.IsSuperseded
  KB=$kb -join ', ';Title=$u.Title;Severity=$u.MsrcSeverity;Category=(@($u.Categories | ForEach-Object Name) -join ', ')
  MaxDownloadBytes=$u.MaxDownloadSize
  Optional=$u.BrowseOnly;Hidden=$u.IsHidden;Downloaded=$u.IsDownloaded;RebootBehavior=$u.InstallationBehavior.RebootBehavior
  Revision=$u.Identity.RevisionNumber;UpdateID=$u.Identity.UpdateID
  Catalog=(@(foreach($id in $kb){"https://www.catalog.update.microsoft.com/Search.aspx?q=$id"}) -join ' ')
  LastRevisionUtc=if($u.LastDeploymentChangeTime){$u.LastDeploymentChangeTime.ToUniversalTime().ToString('o')}
 }
}
function Set-PatchDecisions($Data,$Extra,[bool]$Expanded){
 # The standard WUA result is authoritative. Never promote expanded-only records to install candidates.
 $lookup=@{}
 $primary=@{}
 foreach($row in @($Extra)+@($Data.Pending)){
  if($row.UpdateID){$lookup[[string]$row.UpdateID]=$row}
 }
 foreach($row in $Data.Pending){if($row.UpdateID){$primary[[string]$row.UpdateID]=$true}}
 $edges=New-Object 'System.Collections.Generic.List[object]'
 $collision=@{}
 foreach($row in $Data.Pending){
  $queue=New-Object Collections.Queue
  foreach($id in ($row.ReplacedIDs -split ';')){if($id){$queue.Enqueue(@{Id=$id;Via=$row.UpdateID;Depth=1})}}
  $seen=@{}
  $graph=@{}
  $graph[$row.UpdateID]=@($row.ReplacedIDs -split ';'|Where-Object {$_})
  while($queue.Count){
   $entry=$queue.Dequeue()
   $id=$entry.Id
   if($id -eq $row.UpdateID){$collision[$id]=$true;continue}
   if($seen[$id]){continue}
   $seen[$id]=$true
   $older=$lookup[$id]
   $graph[$id]=@($older.ReplacedIDs -split ';'|Where-Object {$_})
   if($older -and !$older.MetadataRead){$collision[$row.UpdateID]=$true}
   if($primary[$id]){$collision[$id]=$true;$collision[$row.UpdateID]=$true}
   $edges.Add([pscustomobject]@{ParentID=$row.UpdateID;ParentKB=$row.KB;Relation='Supersedes';RelatedID=$id;RelatedKB=$older.KB;ViaID=$entry.Via;Depth=$entry.Depth;AlsoOffered=[bool]$primary[$id]})
   foreach($next in ($older.ReplacedIDs -split ';')){
    if($next -and !$seen[$next]){$queue.Enqueue(@{Id=$next;Via=$id;Depth=($entry.Depth+1)})}
   }
  }
  # Remove nodes with no incoming edges. A remaining node means a reachable cycle.
  $degree=@{}
  foreach($node in $graph.Keys){$degree[$node]=0}
  foreach($node in $graph.Keys){foreach($to in $graph[$node]){$degree[$to]++}}
  foreach($node in $degree.Keys){if(!$degree[$node]){$queue.Enqueue($node)}}
  $visited=0
  while($queue.Count){
   $node=$queue.Dequeue()
   $visited++
   foreach($to in $graph[$node]){$degree[$to]--;if(!$degree[$to]){$queue.Enqueue($to)}}
  }
  if($visited -ne $degree.Count){$collision[$row.UpdateID]=$true}
  foreach($part in ($row.BundleIDs -split ';')){
   if(!$part){continue}
   $pair=$part.Split('|')
   $id=$pair[0]
   if(!$id -or $id -eq $row.UpdateID){continue}
   $kb=if($pair[1]){$pair[1]}else{$lookup[$id].KB}
   if($primary[$id]){$collision[$id]=$true;$collision[$row.UpdateID]=$true}
   $edges.Add([pscustomobject]@{ParentID=$row.UpdateID;ParentKB=$row.KB;Relation='Bundles';RelatedID=$id;RelatedKB=$kb;ViaID=$row.UpdateID;Depth=1;AlsoOffered=[bool]$primary[$id]})
  }
 }
 $Data.Relations=$edges.ToArray()
 $Data.ExpandedSearch=$Expanded
 foreach($row in $Data.Pending){
  $related=@($edges|Where-Object ParentID -eq $row.UpdateID)
  $unknown=@($related|Where-Object {!$_.RelatedKB}).Count
  $decision=if($Data.State -notin 'OfflineCatalog','OK'){'Unknown'}
   elseif(!$row.UpdateID -or !$row.KB -or !$row.MetadataRead -or $row.Superseded -or $collision[$row.UpdateID]){'Review'}
   elseif($row.Hidden -or $row.Optional -or $null -eq $row.Hidden -or $null -eq $row.Optional){'Policy'}
   elseif($Data.Reboot){'Rescan'}
   elseif(!$Expanded -or $unknown -or $null -eq $Data.Reboot){'Review'}
   else{'Candidate'}
  $old=@($related|Where-Object Relation -eq 'Supersedes'|ForEach-Object RelatedKB|Where-Object {$_}|Sort-Object -Unique)
  $bundles=@($related|Where-Object Relation -eq 'Bundles'|ForEach-Object RelatedKB|Where-Object {$_}|Sort-Object -Unique)
  $row|Add-Member -Force -NotePropertyMembers @{
   Decision=$decision;SupersedesKB=$old -join ' | ';IncludesKB=$bundles -join ' | '
   UnmappedIDs=$unknown
   Reason=if($collision[$row.UpdateID]){'Conflicting or cyclic metadata'}elseif(!$Expanded){'Replacement search unavailable'}elseif($unknown){'Unmapped update identifiers'}elseif($decision -eq 'Candidate'){'Confirm package prerequisites first'}else{$decision}
  }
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
   if($mark.LastVerifiedUtc){
    $verified=([datetimeoffset]$mark.LastVerifiedUtc).UtcDateTime
    if($verified -lt $fetched -or $verified -gt [datetime]::UtcNow.AddMinutes(10)){throw 'Invalid catalog verification time.'}
    $maintenance.CatalogVerifiedUtc=$verified.ToString('o')
    $age=([datetime]::UtcNow-$verified).TotalDays
   }
   $maintenance.CatalogSHA256=$digest
   if($age -gt 30 -or $age -lt -0.007){$maintenance.CatalogAgeWarning=$true;Mark 'Catalog age' PARTIAL 1 'Check the clock or refresh the offline catalog. Retrieval time is not the publication date.'}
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
   $criteria="IsInstalled=0 and Type='Software'"
   $search.IncludePotentiallySupersededUpdates=$false
   $result=$search.Search($criteria)
   foreach($item in $result.Updates){& $convert $item}
   $expanded=$false
   if($package -and $result.ResultCode -eq 2 -and $result.Updates.Count){
    try{
     $search.IncludePotentiallySupersededUpdates=$true
     $all=$search.Search($criteria)
     if($all.ResultCode -eq 2 -and !$all.Warnings.Count){
      foreach($item in $all.Updates){
       $extra=& $convert $item
       $extra|Add-Member NoteProperty ExpandedOnly $true
       $extra
      }
      $expanded=$true
     }
    }catch{$expanded=$false}
    finally{$search.IncludePotentiallySupersededUpdates=$false}
   }
   $ids=@();$check='No installed lookup requested'
   if($verify){
    try{
     $search.Online=$false
     $have=$search.Search("IsInstalled=1 and Type='Software'")
     $check="Installed search result $($have.ResultCode)"
     foreach($u in $have.Updates){foreach($n in $u.KBArticleIDs){if($n -match '^\d+$'){$ids+=('KB'+$n)}}}
    }catch{$check=$_.Exception.Message}
   }
   [pscustomobject]@{Expanded=$expanded;SearchCode=[int]$result.ResultCode;Restart=(New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired;IDs=$ids;InstalledQuery=$check;Warnings=(@($result.Warnings|ForEach-Object Message) -join ' | ')}
   }finally{
    if($svc){[void]$manager.RemoveService([string]$svc.ServiceID)}
   }
  }
  $timeout=if($OfflineCatalog){1800}else{300}
  if($OfflineCatalog){Write-Host 'Checking the local Microsoft catalog. This can take up to 30 minutes.'}
  if(!(Wait-Job $job -Timeout $timeout)){throw "Windows Update timed out after $timeout seconds. Check available memory and service status."}
  $items=@(Receive-Job $job -ErrorAction Stop)
  $meta=$items|Where-Object SearchCode|Select-Object -First 1
  $maintenance.Pending=@($items|Where-Object {$_.UpdateID -and !$_.ExpandedOnly}|Select-Object KB,Title,Severity,Category,Optional,Hidden,Downloaded,RebootBehavior,Revision,UpdateID,Catalog,LastRevisionUtc,ReplacedIDs,BundleIDs,MetadataRead,Superseded,MaxDownloadBytes)
  if(!$meta){throw 'Windows Update returned no search status.'}
  $maintenance.Reboot=$meta.Restart
  $maintenance.Detail="Result $($meta.SearchCode). $($meta.InstalledQuery). $($meta.Warnings)"
  $installed+=@($meta.IDs)
  $success=$meta.SearchCode -eq 2 -and !$maintenance.CatalogAgeWarning -and !$meta.Warnings
  if($VerifyKB -and $meta.InstalledQuery -ne 'Installed search result 2'){$success=$false}
  $maintenance.State=if(!$success){'PARTIAL'}elseif($OfflineCatalog){'OfflineCatalog'}elseif(!$live){'Cached'}else{'OK'}
  $extras=@(if($meta.Expanded){$items|Where-Object ExpandedOnly})
  Set-PatchDecisions $maintenance $extras ([bool]$meta.Expanded)
  $state=if($success){'OK'}else{'PARTIAL'}
  Mark 'Windows Update' $state $maintenance.Pending.Count "$($maintenance.Source). $($maintenance.Detail)"
 }catch{
  $maintenance.State='ERROR';$maintenance.Detail=$_.Exception.Message
  Mark 'Windows Update' ERROR 0 $maintenance.Detail
 }finally{if($job){Remove-Job $job -Force -ErrorAction SilentlyContinue}}
 $maintenance.Verification=@(Compare-KBState $VerifyKB $maintenance.Pending $installed ($success -and $live) $maintenance.Reboot)
 foreach($key in 'Pending','Verification','Relations'){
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
