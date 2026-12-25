# Export before decoding. Timeline rows are newest first within each channel.
$channels=@('Security','System','Application','Setup','Windows PowerShell',
 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational',
 'Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-WinRM/Operational',
 'Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-WMI-Activity/Operational',
 'Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-Sysmon/Operational',
 'Microsoft-Windows-SMBServer/Operational','Microsoft-Windows-WindowsUpdateClient/Operational',
 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall')+$extraLogs
$labels=@{
 1102='Audit log cleared';4624='Logon success';4625='Logon failed';4634='Logoff';4647='User logoff';4648='Explicit credentials';4672='Special privileges';4688='Process creation';4697='Service installed';4698='Task created';4702='Task updated';4719='Audit policy changed';4720='User created';4722='Account enabled';4724='Password reset attempt';4726='User deleted';4728='Global group addition';4732='Local group addition';4756='Universal group addition';4740='Account locked';4768='Kerberos TGT';4769='Kerberos service ticket';4771='Kerberos pre-auth failed';4776='Credential validation';4778='Session reconnect';4779='Session disconnect';5140='Share access'
}
$rdpLabels=@{21='Session logon';22='Shell started';23='Session logoff';24='Session disconnected';25='Session reconnected'}
function Pick($map,[string[]]$keys){foreach($key in $keys){if($map[$key] -and $map[$key] -ne '-'){return $map[$key]}};return ''}
function DecodeEvent($record,$channel){
 $id=[int]$record.Id;$action=$null
 if($channel -eq 'Security'){$action=$labels[$id]}
 elseif($channel -eq 'System'){
  if($id -eq 7045 -and $record.ProviderName -eq 'Service Control Manager'){$action='Service installed'}
  if($id -eq 104 -and $record.ProviderName -eq 'Microsoft-Windows-Eventlog'){$action='Log cleared'}
 }elseif($channel -like '*LocalSessionManager/*'){$action=$rdpLabels[$id]}
 elseif($channel -like '*RemoteConnectionManager/*' -and $id -eq 1149){$action='RDP authentication event'}
 if(!$action){return}
 $xml=[xml]$record.ToXml();$map=@{}
 foreach($node in $xml.SelectNodes("//*[local-name()='EventData']/*[@Name]")){$map[$node.GetAttribute('Name')]=$node.InnerText}
 foreach($node in $xml.SelectNodes("//*[local-name()='UserData']/*/*")){$map[$node.LocalName]=$node.InnerText}
 $key=$channel+' / '+$id+' / '+$action;$counts[$key]++
 [pscustomobject]@{
  UTC=$record.TimeCreated.ToUniversalTime().ToString('o');Channel=$channel;RecordID=$record.RecordId;EventID=$id;Action=$action
  Subject=$map.SubjectUserName;SubjectDomain=$map.SubjectDomainName;Target=Pick $map @('TargetUserName','User','Param1','AccountName');Domain=Pick $map @('TargetDomainName','AccountDomain','Param2')
  SourceAddress=Pick $map @('IpAddress','Address','Param3','ClientAddress');Port=$map.IpPort;Workstation=Pick $map @('WorkstationName','Workstation','ClientName')
  LogonType=$map.LogonType;Auth=$map.AuthenticationPackageName;TargetLogonId=$map.TargetLogonId;SubjectLogonId=$map.SubjectLogonId;SessionID=$map.SessionID;LogonID=$map.LogonID;SessionName=$map.SessionName;Provider=$record.ProviderName
  Status=$map.Status;SubStatus=$map.SubStatus;Object=Pick $map @('NewProcessName','ServiceName','TaskName','ShareName','ProcessName');MemberSID=$map.MemberSid
 }
}
$fmt='yyyy-MM-ddTHH:mm:ss.fffZ'
$from=$since.ToString($fmt,[cultureinfo]::InvariantCulture);$to=$started.ToString($fmt,[cultureinfo]::InvariantCulture)
$filter="*[System[TimeCreated[@SystemTime >= '$from' and @SystemTime <= '$to']]]"
$sessionLog=[System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
$available=@($sessionLog.GetLogNames())
Snapshot '07_Events/Channels' {$available | Sort-Object}
foreach($channel in $channels){
 $slug=$channel -replace '[^a-zA-Z0-9_-]','_';$source='07_Events/'+$slug
 if($available -notcontains $channel){
  $level='SKIP';if($channel -in 'Security','System','Application'){$level='ERROR'}
  Mark $source $level 0 'Channel not listed. Check installation or access.';continue
 }
 $ev=Join-Path $root ($source+'.evtx')
 try{
  $sessionLog.ExportLog($channel,[System.Diagnostics.Eventing.Reader.PathType]::LogName,$filter,$ev)
  Mark $source OK 1 "EVTX export: $channel (may be empty)"
 }catch{Mark $source ERROR 0 ('Cannot export channel; check access, availability and disk space. '+$_.Exception.Message);continue}
 if($channel -notmatch '^(Security|System|Microsoft-Windows-TerminalServices-)'){continue}
 $n=0;$reader=$null;$timeline='08_Timeline/'+$slug
 try{
  $q=New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($ev,[System.Diagnostics.Eventing.Reader.PathType]::FilePath)
  $q.ReverseDirection=$true
  $reader=New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q)
  & {
   while($null -ne ($rec=$reader.ReadEvent())){
    try{DecodeEvent $rec $channel}finally{$rec.Dispose()}
   }
  } | ForEach-Object {
   if($n -lt 8){[void]$preview.Add($_)};$n++;$_
  } | Export-Csv -LiteralPath (Join-Path $root ($timeline+'.csv')) -NoTypeInformation -Encoding UTF8
  if($n){Mark $timeline OK $n}else{Mark $timeline EMPTY 0 'No selected records in export'}
 }catch{Mark $timeline PARTIAL $n $_.Exception.Message}finally{if($reader){$reader.Dispose()}}
}
if($counts['Security / 1102 / Audit log cleared']){Note 'Security log clearing recorded. Correlate event 1102 with change records and off-host logs.'}
