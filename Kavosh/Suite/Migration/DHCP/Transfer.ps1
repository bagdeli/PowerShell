function Write-Data($Path,$Value){
 [io.file]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 9),[text.utf8encoding]::new($true))
}
function Get-Data($Path){[io.file]::ReadAllText($Path)|ConvertFrom-Json}
function Test-LocalFolder($Path){
 if($Path -notmatch '^[A-Za-z]:\\' -or [io.driveinfo]::new($Path.Substring(0,1)).DriveType -ne 'Fixed'){throw 'Copy this application and Backups to a private local fixed disk.'}
 for($p=Get-Item -LiteralPath $Path -Force;$p;$p=$p.Parent){
  if($p -isnot [io.directoryinfo] -or ($p.Attributes -band [io.fileattributes]::ReparsePoint)){throw 'Use a local directory without links.'}
 }
}
function New-PrivateFolder($Parent,$Name){
 Test-LocalFolder $Parent
 $p=[io.directory]::CreateDirectory((Join-Path $Parent $Name))
 Test-LocalFolder $p.FullName
 if($script:OwnerAdmin){
  & "$env:SystemRoot\System32\icacls.exe" $p.FullName /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
  if($LASTEXITCODE){throw 'Private folder ACL failed. Use local NTFS.'}
 }
 return $p.FullName
}
function Get-BackupFiles($Folder){
 Test-LocalFolder $Folder
 foreach($file in Get-ChildItem -LiteralPath $Folder -Force){
  if($file.Attributes -band [io.fileattributes]::ReparsePoint){throw 'Linked backup entries are not supported.'}
  if($file.PSIsContainer){Get-BackupFiles $file.FullName}else{$file}
 }
}
function Get-Inventory($Folder){
 foreach($file in Get-BackupFiles $Folder|Sort-Object FullName){
  $rel=$file.FullName.Substring($Folder.Length+1)
  if($rel -eq 'Manifest.csv'){continue}
  [pscustomobject]@{Path=$rel;Bytes=$file.Length;SHA256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash}
 }
}
function Get-Receipt($Dir){
 $hex=(Get-FileHash -LiteralPath "$Dir\Manifest.csv" -Algorithm SHA256).Hash
 $hex.Substring(0,24) -replace '(.{6})(?=.)','$1-'
}
function Test-BackupSet($Folder){
 $ErrorActionPreference='Stop'
 $actual=@(Get-Inventory $Folder)
 $code=Get-Receipt $Folder
 $rows=@(Import-Csv -LiteralPath "$Folder\Manifest.csv" -Encoding UTF8)
 if($actual.Count -ne $rows.Count){throw 'Backup file count mismatch.'}
 $seen=@{}
 foreach($r in $rows){
  if(!$r.Path -or $seen.ContainsKey($r.Path)){throw 'Invalid manifest.'}
  $seen[$r.Path]=$r
 }
 foreach($a in $actual){
  $e=$seen[$a.Path]
  if(!$e -or $e.SHA256 -ne $a.SHA256 -or [long]$e.Bytes -ne $a.Bytes){throw 'A backup entry is missing or changed.'}
 }
 if(!$seen['Server.json'] -or !$seen['DHCP.xml'] -or !$seen['Index.json'] -or !@($actual|Where-Object {$_.Path -like 'Native\*' -and $_.Bytes -gt 0}).Count){throw 'Incomplete backup components.'}
 $state=Get-Data "$Folder\Server.json"
 $index=Get-Data "$Folder\Index.json"
 if($index.Schema -ne 1 -or $index.Kind -notin 'Backup','BeforeImport','BeforeRollback','Final' -or !$state.MachineGuid -or !$state.Computer){throw 'Unknown migration schema.'}
 $model=Read-DhcpXml "$Folder\DHCP.xml"
 Assert-ScopeInventory $state @(Get-ScopeIndex $model)
 if($code -cne (Get-Receipt $Folder)){throw 'Manifest changed during verification.'}
 [pscustomobject]@{Path=$Folder;XmlHash=$seen['DHCP.xml'].SHA256;Server=$state;Index=$index;Receipt=$code;Xml=$model}
}
function Save-DhcpSet($State,$Kind){
 if(!$State.CanCapture -or !$State.Administrator -or $State.FreeMiB -lt 512){throw 'A running DHCP service, readable scopes, local administrator and free space are required.'}
 $token=[datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)
 $dir=New-PrivateFolder $script:Store "Pending-$token"
 $native=New-PrivateFolder $dir Native
 Write-Operation "Capturing all configuration and IPv4/IPv6 leases ($Kind)"
 $warnings=@()
 Export-DhcpServer -File "$dir\DHCP.xml" -Leases -ErrorAction Stop -WarningVariable +warnings
 $doc=Read-DhcpXml "$dir\DHCP.xml"
 $scopes=@(Get-ScopeIndex $doc)
 Assert-ScopeInventory $State $scopes
 Write-Operation 'Saving a separate Windows DHCP database backup'
 Backup-DhcpServer -Path $native -ErrorAction Stop -WarningVariable +warnings
 Write-Data "$dir\Server.json" $State
 Write-Data "$dir\Index.json" ([ordered]@{Schema=1;Kind=$Kind;Version='1.0.0';CapturedUTC=[datetime]::UtcNow.ToString('o');Scopes=$scopes;Warnings=@($warnings|ForEach-Object {[string]$_})})
 $inventory=@(Get-Inventory $dir)
 $inventory|Export-Csv -LiteralPath "$dir\Manifest.csv" -NoTypeInformation -Encoding UTF8
 $set=Test-BackupSet $dir
 $dest="$script:Store\$Kind-$($State.Computer)-$token"
 [io.directory]::Move($dir,$dest)
 $set.Path=$dest
 Write-Operation "Verified backup $dest"
 Write-Host "Keep this code separately for the destination: $($set.Receipt)" -ForegroundColor Cyan
 Write-Host 'Keep the entire backup private. Store it encrypted and never upload it to GitHub.'
 if($warnings.Count){Write-Warning 'Windows reported warnings. Review Index.json before relying on this backup.'}
 return $set
}
function New-DhcpPlan($Set,$Target,[string]$Mode,$Ids){
 if($Mode -notin 'Full','Configuration','Selected','Server'){throw 'Unknown restore mode.'}
 $source=$Set.Server
 $problems=New-Object Collections.ArrayList
 foreach($msg in @($source.Conflicts)+@($Target.Conflicts)){if($msg){[void]$problems.Add([string]$msg)}}
 if(!$source.CanCapture -or !$Target.CanCapture){[void]$problems.Add('Incomplete live inventory.')}
 if($source.MachineGuid -eq $Target.MachineGuid -or $source.Computer -eq $Target.Computer){[void]$problems.Add('Source and destination identities must be different.')}
 if([version]$source.Version -gt [version]$Target.Version){[void]$problems.Add('Destination OS is older than source.')}
 if(@($source.Failover).Count -or @($Target.Failover).Count){[void]$problems.Add('Failover requires a separate partner migration.')}
 if($Target.Scopes.Count){[void]$problems.Add('Destination already has scopes. No merge or overwrite is permitted.')}
 if($Set.Index.Warnings.Count){[void]$problems.Add('Backup has Windows warnings. Review and create a clean backup.')}
 if($Set.Index.Kind -in 'BeforeImport','BeforeRollback'){[void]$problems.Add('Recovery points cannot be used for migration.')}
 $all=@($source.Scopes|ForEach-Object Id)
 $chosen=@($all)
 if($Mode -eq 'Selected'){
  $chosen=@($Ids|Sort-Object -Unique)
  if(!$chosen.Count -or @($chosen|Where-Object {$_ -notin $all}).Count){throw 'Choose at least one valid scope. No automatic fallback to full restore.'}
 }elseif($Mode -eq 'Server'){$chosen=@()}
 $v4=@($chosen|Where-Object {$_ -notmatch ':'})
 $v6=@($chosen|Where-Object {$_ -match ':'})
 if($v6.Count -and !@($Target.Bindings6|Where-Object BindingState).Count){[void]$problems.Add('No enabled IPv6 binding on the destination.')}
 $review=@($Target.Review)+@($source.Review)
 if($source.Domain -ne $Target.Domain){$review+='Domain changed. Review authorization, DNS credentials and policies.'}
 if(@($source.StaticIPv4|Where-Object {$_ -in $Target.StaticIPv4}).Count){$review+='Shared server IP detected. Confirm exclusive ownership before connecting clients.'}
 $review+='Server-wide settings can change even with selected scopes. Review options, DNS, interface bindings and relay destinations.'
 if($Mode -in 'Configuration','Server'){$review+='Leases are excluded. Never serve a live pool without reconciling outstanding leases.'}
 if($Set.Index.Kind -ne 'Final'){$review+='Live backup. Never use as a final lease snapshot without checking for later allocations.'}
 $review+='Check both DHCP relay paths and all VLANs. Host addresses and router configuration are not imported.'
 [pscustomobject]@{Mode=$Mode;From=$source.Computer;To=$Target.Computer;IncludeLeases=$Mode -in 'Full','Selected';V4=$v4;V6=$v6;Selected=$chosen;Blockers=@($problems);Review=$review;Receipt=$Set.Receipt}
}
function Get-ImportArguments($Plan,$File,$Safety){
 if($Plan.Blockers.Count){throw 'Import blocked by preflight.'}
 $options=@{File=$File;BackupPath=$Safety;ErrorAction='Stop';Force=$true;Confirm=$false}
 switch($Plan.Mode){
  Full {$options.Leases=$true}
  Configuration {}
  Server {$options.ServerConfigOnly=$true}
  Selected {
   if(!$Plan.V4.Count -and !$Plan.V6.Count){throw 'Empty scope selection.'}
   if($Plan.V4.Count){$options.ScopeId=[ipaddress[]]$Plan.V4}
   if($Plan.V6.Count){$options.Prefix=[ipaddress[]]$Plan.V6}
   $options.Leases=$true
  }
  default{throw 'Invalid import plan.'}
 }
 return $options
}
function Get-DhcpRows($Xml,$Plan){
 # Compare each scope and its exported groups separately. Preserve option ordering.
 foreach($family in 'IPv4','IPv6'){
  if($Plan.Mode -eq 'Selected' -and (($family -eq 'IPv4' -and !$Plan.V4.Count) -or ($family -eq 'IPv6' -and !$Plan.V6.Count))){continue}
  $node=$Xml.DocumentElement.SelectSingleNode("./*[local-name()='$family']")
  if(!$node){continue}
  foreach($group in $node.SelectNodes('./*')){
   if($group.LocalName -ne 'Scopes'){
    [pscustomobject]@{Key="$family/server/$($group.LocalName)";Value=$group.OuterXml}
    continue
   }
   if($Plan.Mode -eq 'Server'){continue}
   foreach($scope in $group.SelectNodes("./*[local-name()='Scope']")){
    $ip=$scope.SelectSingleNode("./*[translate(local-name(),'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')='scopeid' or local-name()='Prefix']")
    $key=([ipaddress]$ip.InnerText).ToString()
    if($Plan.Mode -eq 'Selected' -and $key -notin $Plan.Selected){continue}
    foreach($part in $scope.SelectNodes('./*')){
     $section=$part.LocalName
     if(!$Plan.IncludeLeases -and $section -eq 'Leases'){continue}
     if($section -in 'Leases','Reservations','ExclusionRanges','OptionValues','Policies'){
      foreach($child in $part.SelectNodes('./*')){
       $id=$child.SelectSingleNode("./*[local-name()='IPAddress' or local-name()='IpAddress' or local-name()='StartRange' or local-name()='OptionId' or local-name()='Name']")
       [pscustomobject]@{Key="$family/$key/$section/$($id.InnerText)";Value=$child.OuterXml}
      }
     }else{[pscustomobject]@{Key="$family/$key/$section";Value=$part.OuterXml}}
    }
   }
  }
 }
}
function Compare-DhcpXml($Before,$After,$Plan){
 $maps=@(@{},@{})
 $i=0
 foreach($doc in $Before,$After){
  $m=$maps[$i]
  Get-DhcpRows $doc $Plan | ForEach-Object {
   if(!$m.ContainsKey($_.Key)){$m[$_.Key]=New-Object 'System.Collections.Generic.List[string]'}
   $m[$_.Key].Add($_.Value)
  }
  $i++
 }
 foreach($key in @(@($maps[0].Keys)+@($maps[1].Keys)|Sort-Object -Unique)){
  $old=$maps[0][$key];$new=$maps[1][$key]
  if($null -eq $old){$status='Additional'}
  elseif($null -eq $new){$status='Missing'}
  elseif($old.Count -ne $new.Count -or (($old|Sort-Object -CaseSensitive) -join [char]0) -cne (($new|Sort-Object -CaseSensitive) -join [char]0)){$status='Changed'}
  else{continue}
  [pscustomobject]@{Item=$key;Result=$status;SourceCount=$old.Count;TargetCount=$new.Count}
 }
}
function Invoke-DhcpCompare($Set,$Plan,$Folder){
 $file="$Folder\After.xml"
 Export-DhcpServer -File $file -Leases -ErrorAction Stop -WarningAction Stop
 $after=Read-DhcpXml $file
 $state=Get-LocalDhcp
 $scopes=@(Get-ScopeIndex $after)
 Assert-ScopeInventory $state $scopes
 Write-Data "$Folder\After.json" $state
 $diff=@(Compare-DhcpXml $Set.Xml $after $Plan)
 $wanted=($Plan.Selected|Sort-Object) -join ','
 $found=($scopes.Id|Sort-Object) -join ','
 if($wanted -ne $found){$diff+=[pscustomobject]@{Item='Scope list';Result='Changed';SourceCount=$Plan.Selected.Count;TargetCount=$scopes.Count}}
 $result=[pscustomobject]@{Source=$Set.Server.Computer;Destination=$state.Computer;CheckedUTC=[datetime]::UtcNow.ToString('o');Differences=$diff;Health=$state.Conflicts;Review=$state.Review;Scopes=$scopes}
 Write-Data "$Folder\Comparison.json" $result
 if($diff.Count){$diff|Export-Csv "$Folder\Differences.csv" -NoTypeInformation -Encoding UTF8}
 return $result
}
function Invoke-DhcpRestore($Set,$Plan,$Folder){
 if($Plan.Blockers.Count){throw 'Import blocked.'}
 if((Read-Host 'Confirm client traffic is isolated, the source cannot issue leases and global settings may change. Type ISOLATED') -cne 'ISOLATED'){return}
 if((Read-Host "Type RESTORE $env:COMPUTERNAME to change this DHCP server") -cne "RESTORE $env:COMPUTERNAME"){return}
 $target=Get-LocalDhcp
 $approved=New-DhcpPlan $Set $target $Plan.Mode $Plan.Selected
 if($approved.Blockers.Count -or $approved.To -ne $Plan.To){throw 'Readiness changed. Run preview again.'}
 $saved=Save-DhcpSet $target BeforeImport
 if($saved.Index.Warnings.Count){throw 'Destination safety backup reported warnings. No import started.'}
 $safety=New-PrivateFolder $Folder 'WindowsBackup'
 $private="$Folder\Import.xml"
 [io.file]::Copy("$($Set.Path)\DHCP.xml",$private,$false)
 if((Get-FileHash -LiteralPath $private).Hash -ne $Set.XmlHash){throw 'Import file changed after approval.'}
 $options=Get-ImportArguments $approved $private $safety
 $check=Get-LocalDhcp
 if($check.Scopes.Count -or $check.Conflicts.Count -or !$check.CanCapture -or $check.MachineGuid -ne $target.MachineGuid){throw 'Destination readiness changed. Import cancelled.'}
 Write-Operation "Starting import. Recovery point $($saved.Path)"
 try{
  $warn=@()
  Import-DhcpServer @options -WarningVariable +warn
  Write-Data "$Folder\ImportWarnings.json" @($warn|ForEach-Object {[string]$_})
  $result=Invoke-DhcpCompare $Set $approved $Folder
  $result|Add-Member NoteProperty ImportWarnings $warn.Count
  Write-Data "$Folder\Comparison.json" $result
  return $result
 }catch{
  Write-Operation "Import or verification failed. Keep clients isolated. Check $($saved.Path) before recovery."
  throw
 }
}
