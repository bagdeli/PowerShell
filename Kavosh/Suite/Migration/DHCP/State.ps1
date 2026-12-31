# Windows PowerShell 5.1. All providers address the local host.
function Get-LocalDhcp {
 $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
 $machine=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
 $admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
 $issues=New-Object Collections.ArrayList
 $notes=New-Object Collections.ArrayList
 $svc=Get-CimInstance Win32_Service -Filter "Name='DHCPServer'"
 $server=$os.ProductType -in 2,3 -and [version]$os.Version -ge [version]'6.2'
 $guid=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
 $dns=if($machine.PartOfDomain){"$env:COMPUTERNAME.$($machine.Domain)"}else{$env:COMPUTERNAME}
 $free=[io.driveinfo]::new($script:DataRoot.Substring(0,1)).AvailableFreeSpace
 $restart=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
 $s=[ordered]@{
  Computer=$env:COMPUTERNAME;MachineGuid=$guid;Fqdn=$dns;Domain=$machine.Domain;Joined=[bool]$machine.PartOfDomain
  CheckedUTC=[datetime]::UtcNow.ToString('o');OS=$os.Caption;Version=$os.Version;Build=$os.BuildNumber
  Server=$server;Administrator=$admin;Service=$svc.State;StartMode=$svc.StartMode;FreeMiB=[math]::Floor($free/1MB)
  PendingRestart=$restart;RoleInstalled=[bool]$svc;Module=$false;StaticIPv4=@();Addresses=@();Bindings4=@();Bindings6=@()
  Failover=@();Scopes=@();Conflicts=$issues;Review=$notes;Authorization='Not applicable';CanCapture=$false
  Settings=$null;Database=$null;Audit=$null;Filters=$null;DnsIdentity=$null;Capacity=@();Events=@()
 }
 if(!$server){[void]$issues.Add('Run locally on Windows Server 2012 or later. This machine is not a supported DHCP host.')}
 if(!$admin -or ![Environment]::Is64BitProcess){[void]$issues.Add('Open a 64-bit administrator console.')}
 if(!$guid){[void]$issues.Add('Cannot establish machine identity.')}
 if(!$svc){[void]$issues.Add('DHCP Server role is absent. Install only on the intended destination.')}
 elseif($svc.State -ne 'Running'){[void]$issues.Add('DHCPServer is not running. Inspect the service and event logs.')}
 if($restart){[void]$issues.Add('Windows reports a pending restart. Complete maintenance and check again.')}
 if($free -lt 512MB){[void]$issues.Add('Less than 512 MiB free on the working drive.')}
 if(!$server){return [pscustomobject]$s}
 try{
  $addr=@(Get-NetIPAddress -ErrorAction Stop|Where-Object {$_.AddressState -eq 'Preferred' -and $_.IPAddress -notmatch '^(127\.|169\.254\.|::1$|fe80:)'})
  $s.Addresses=@($addr|Select-Object InterfaceAlias,IPAddress,PrefixLength,PrefixOrigin)
  $s.StaticIPv4=@($addr|Where-Object {$_.AddressFamily -eq 'IPv4' -and $_.PrefixOrigin -eq 'Manual'}|ForEach-Object IPAddress)
  if(!$s.StaticIPv4.Count){[void]$issues.Add('No preferred static IPv4 address. Confirm the network plan.')}
 }catch{[void]$issues.Add('Local address inventory failed.')}
 try{
  Import-Module DhcpServer -ErrorAction Stop
  foreach($cmd in 'Export-DhcpServer','Backup-DhcpServer','Import-DhcpServer','Restore-DhcpServer','Get-DhcpServerv4Scope','Get-DhcpServerv6Scope','Get-DhcpServerv4Failover'){
   [void](Get-Command $cmd -Module DhcpServer -ErrorAction Stop)
  }
  $s.Module=$true
 }catch{[void]$issues.Add('DHCP management tools are unavailable. Use the role installation option on the destination.')}
 if(!$admin -or !$s.Module -or $svc.State -ne 'Running'){return [pscustomobject]$s}
 try{
  $s.Failover=@(Get-DhcpServerv4Failover -ErrorAction Stop|Select-Object Name,PartnerServer,Mode,State,ScopeId)
  if($s.Failover.Count){[void]$issues.Add('Failover relationship found. Use a partner-aware migration. Standalone import is blocked.')}
 }catch{[void]$issues.Add('Failover status could not be established.')}
 if(Get-Service ClusSvc -ErrorAction SilentlyContinue){[void]$issues.Add('Cluster service present. Check clustered ownership outside the standalone workflow.')}
 try{
  $s.Bindings4=@(Get-DhcpServerv4Binding -ErrorAction Stop|Select-Object InterfaceAlias,BindingState,@{n='Address';e={[string]$_.IPAddress}})
  $s.Bindings6=@(Get-DhcpServerv6Binding -ErrorAction Stop|Select-Object InterfaceAlias,BindingState)
  $bound=@($s.Bindings4|Where-Object {$_.BindingState -and $_.Address -in $s.StaticIPv4})
  if(!$bound.Count){[void]$issues.Add('No enabled IPv4 binding matches a static address.')}
 }catch{[void]$issues.Add('DHCP network bindings could not be read.')}
 try{
  $v4=@(Get-DhcpServerv4Scope -ErrorAction Stop)
  $v6=@(Get-DhcpServerv6Scope -ErrorAction Stop)
  $s.Scopes=@(
   foreach($v in $v4){[pscustomobject]@{Family=4;Id=[string]$v.ScopeId;Name=$v.Name;State=[string]$v.State;Start=[string]$v.StartRange;End=[string]$v.EndRange;Mask=[string]$v.SubnetMask;Duration=[string]$v.LeaseDuration}}
   foreach($v in $v6){[pscustomobject]@{Family=6;Id=[string]$v.Prefix;Name=$v.Name;State=[string]$v.State;Start='';End='';Mask='';Duration=[string]$v.ValidLifeTime}}
  )
  $s.CanCapture=$true
 }catch{[void]$issues.Add('Cannot enumerate all IPv4 and IPv6 scopes. Check DHCP permissions.')}
 try{
  $s.Database=Get-DhcpServerDatabase -ErrorAction Stop|Select-Object FileName,BackupPath,BackupInterval,CleanupInterval,LoggingEnabled
  $s.Settings=Get-DhcpServerSetting -ErrorAction Stop|Select-Object IsDomainJoined,IsAuthorized,ConflictDetectionAttempts,DynamicBootp,RestoreStatus,NapEnabled,ActivatePolicies
  $s.Audit=Get-DhcpServerAuditLog -ErrorAction Stop|Select-Object Enable,Path,MaxMBFileSize,MinMBDiskSpace
  $s.Filters=Get-DhcpServerv4FilterList -ErrorAction Stop|Select-Object Allow,Deny
 }catch{[void]$notes.Add('Some database, filter, audit or server settings were unavailable.')}
 try{
  $account=Get-DhcpServerDnsCredential -ErrorAction Stop
  $s.DnsIdentity=@($account|Select-Object DomainName,UserName)
  if($account.UserName){[void]$notes.Add('Re-enter the DNS update credential on the destination. Secrets are not exported.')}
 }catch{[void]$notes.Add('Verify the DNS update identity manually. No password is captured.')}
 if($machine.PartOfDomain){
  try{
   $registered=@(Get-DhcpServerInDC -ErrorAction Stop)
   $s.Authorization=if(@($registered|Where-Object {$_.DnsName -eq $dns -and [string]$_.IPAddress -in $s.StaticIPv4}).Count){'Registered'}else{'Not registered'}
   if($s.Authorization -ne 'Registered'){[void]$notes.Add('Confirm AD authorization of the new FQDN and static IP before client cutover.')}
  }catch{$s.Authorization='Unknown';[void]$notes.Add('AD authorization could not be verified. Check directory access.')}
 }
 try{
  if($v4.Count){$s.Capacity=@(Get-DhcpServerv4ScopeStatistics -ErrorAction Stop|Select-Object @{n='ScopeId';e={[string]$_.ScopeId}},InUse,Free,PercentageInUse,Reserved)}
  if(@($s.Capacity|Where-Object PercentageInUse -ge 90).Count){[void]$notes.Add('At least one IPv4 scope is 90 percent full or more.')}
 }catch{[void]$notes.Add('Scope utilization unavailable.')}
 try{
  $s.Events=@(Get-WinEvent -FilterHashtable @{LogName='System';Level=1,2,3;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 2000 -ErrorAction Stop|Where-Object ProviderName -match 'DHCPServer|DHCP-Server'|Select-Object -First 30 Id,RecordId,ProviderName,@{n='Utc';e={$_.TimeCreated.ToUniversalTime().ToString('o')}})
  if($s.Events.Count){[void]$notes.Add('Recent DHCP warnings or errors in sampled System events. Review record IDs.')}
 }catch{[void]$notes.Add('No readable matching System event sample.')}
 [pscustomobject]$s
}
function Read-DhcpXml($Path){
 $settings=New-Object System.Xml.XmlReaderSettings
 $settings.DtdProcessing='Prohibit';$settings.XmlResolver=$null
 $doc=New-Object xml
 $doc.XmlResolver=$null
 $reader=[xml.xmlreader]::Create($Path,$settings)
 try{$doc.Load($reader)}finally{$reader.Dispose()}
 if($doc.DocumentElement.LocalName -ne 'DHCPServer'){throw 'Unexpected DHCP XML root.'}
 if(!$doc.DocumentElement.SelectSingleNode("./*[local-name()='IPv4' or local-name()='IPv6']")){throw 'Missing DHCP protocol data.'}
 return $doc
}
function Get-ScopeIndex($Doc){
 $seen=@{}
 foreach($family in 'IPv4','IPv6'){
  $node=$Doc.DocumentElement.SelectSingleNode("./*[local-name()='$family']")
  if(!$node){continue}
  foreach($scope in $node.SelectNodes("./*[local-name()='Scopes']/*[local-name()='Scope']")){
   $field=if($family -eq 'IPv4'){'ScopeId'}else{'Prefix'}
   $id=$scope.SelectSingleNode("./*[translate(local-name(),'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')='$($field.ToLowerInvariant())']")
   $key=([ipaddress]$id.InnerText).ToString()
   if(!$id -or $seen.ContainsKey($key)){throw 'Invalid or duplicate scope in export.'}
   $seen[$key]=$true
   [pscustomobject]@{Family=$family;Id=$key;Leases=$scope.SelectNodes(".//*[local-name()='Lease']").Count;Reservations=$scope.SelectNodes(".//*[local-name()='Reservation']").Count;Exclusions=$scope.SelectNodes(".//*[local-name()='ExclusionRange']").Count;Options=$scope.SelectNodes(".//*[local-name()='OptionValue']").Count;Policies=$scope.SelectNodes(".//*[local-name()='Policy']").Count}
  }
 }
}
function Assert-ScopeInventory($State,$Index){
 $expected=@($State.Scopes|ForEach-Object {([ipaddress]$_.Id).ToString()}|Sort-Object)
 $actual=@($Index|ForEach-Object Id|Sort-Object)
 if(($expected -join ',') -ne ($actual -join ',')){throw 'The XML scope list differs from the live server. Keep the export for review and retry.'}
}
