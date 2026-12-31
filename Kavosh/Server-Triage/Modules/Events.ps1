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
if($SuiteCase){$channels+=@('Microsoft-Windows-GroupPolicy/Operational','Microsoft-Windows-User Profile Service/Operational','Microsoft-Windows-DNS-Client/Operational','Microsoft-Windows-User Device Registration/Admin','Microsoft-Windows-SMBClient/Connectivity')}
$observations=@{}
$defenderLabels=@{1116='Threat detected';1117='Action taken';1118='Action failed';1119='Critical action failure';5001='Real-time protection disabled';5007='Configuration changed';5013='Tamper protection blocked change'}
$labels=@{
 4616='System time changed';1102='Audit log cleared';4624='Logon success';4625='Logon failed';4634='Logoff';4647='User logoff';4648='Explicit credentials';4672='Special privileges';4688='Process creation';4697='Service installed';4698='Task created';4699='Task deleted';4700='Task enabled';4701='Task disabled';4729='Global group removal';4733='Local group removal';4757='Universal group removal';4702='Task updated';4719='Audit policy changed';4720='User created';4722='Account enabled';4724='Password reset attempt';4726='User deleted';4728='Global group addition';4732='Local group addition';4756='Universal group addition';4740='Account locked';4768='Kerberos TGT';4769='Kerberos service ticket';4771='Kerberos pre-auth failed';4776='Credential validation';4778='Session reconnect';4779='Session disconnect';5140='Share access'
}
$rdpLabels=@{21='Session logon';22='Shell started';23='Session logoff';24='Session disconnected';25='Session reconnected'}
function Pick($map,[string[]]$keys){foreach($key in $keys){if($map[$key] -and $map[$key] -ne '-'){return $map[$key]}};return ''}
function DecodeEvent($record,$channel){
 $id=[int]$record.Id;$action=$null
 if($channel -eq 'Security'){$action=$labels[$id]}
 elseif($channel -eq 'Microsoft-Windows-Windows Defender/Operational' -and $record.ProviderName -eq 'Microsoft-Windows-Windows Defender'){$action=$defenderLabels[$id]}
 elseif($channel -eq 'System'){
  if($id -eq 7045 -and $record.ProviderName -eq 'Service Control Manager'){$action='Service installed'}
  if($id -eq 104 -and $record.ProviderName -eq 'Microsoft-Windows-Eventlog'){$action='Log cleared'}
 }elseif($channel -like '*LocalSessionManager/*'){$action=$rdpLabels[$id]}
 elseif($channel -like '*RemoteConnectionManager/*' -and $id -eq 1149){$action='RDP authentication event'}
 if(!$action){return}
 $xml=[xml]$record.ToXml();$map=@{}
 foreach($node in $xml.SelectNodes("//*[local-name()='EventData']/*[@Name]")){$map[$node.GetAttribute('Name')]=$node.InnerText}
 foreach($node in $xml.SelectNodes("//*[local-name()='UserData']/*/*")){$map[$node.LocalName]=$node.InnerText}
 if(!$map.SubjectUserSid -and $id -eq 104){
  $sidNode=$xml.SelectSingleNode("/*/*[local-name()='System']/*[local-name()='Security']")
  if($sidNode){$map.SubjectUserSid=$sidNode.GetAttribute('UserID')}
 }
 $when=$record.TimeCreated.ToUniversalTime().ToString('o')
 if(($channel -eq 'Security' -and $id -in 1102,4616,4719,4720,4726,4697,4698,4702,4732) -or $channel -eq 'Microsoft-Windows-Windows Defender/Operational' -or ($channel -eq 'System' -and $id -in 104,7045)){
  $k="$channel/$id"
  if(!$observations.ContainsKey($k)){$observations[$k]=[pscustomobject]@{Channel=$channel;EventID=$id;Action=$action;Count=0;LatestUtc=$when;RecordID=$record.RecordId;Actor=$null;ActorSID=$null;Target=$null}}
  $o=$observations[$k];$o.Count++
  if($when -gt $o.LatestUtc -or ($when -eq $o.LatestUtc -and $record.RecordId -ge $o.RecordID)){
   $o.LatestUtc=$when;$o.RecordID=$record.RecordId
   $o.Actor=$map.SubjectUserName;$o.ActorSID=$map.SubjectUserSid
   $o.Target=Pick $map @('TargetUserName','Channel','TaskName','ServiceName','Threat Name')
  }
 }
 $key=$channel+' / '+$id+' / '+$action;$counts[$key]++
 [pscustomobject]@{
  UTC=$when;Channel=$channel;RecordID=$record.RecordId;EventID=$id;Action=$action
  Subject=$map.SubjectUserName;SubjectSID=$map.SubjectUserSid;TargetSID=Pick $map @('TargetUserSid','TargetSid');SubjectDomain=$map.SubjectDomainName;Target=Pick $map @('TargetUserName','User','Param1','AccountName');Domain=Pick $map @('TargetDomainName','AccountDomain','Param2')
  SourceAddress=Pick $map @('IpAddress','Address','Param3','ClientAddress');Port=$map.IpPort;Workstation=Pick $map @('WorkstationName','Workstation','ClientName')
  LogonType=$map.LogonType;Auth=$map.AuthenticationPackageName;TargetLogonId=$map.TargetLogonId;SubjectLogonId=$map.SubjectLogonId;ClearedChannel=$map.Channel;SessionID=$map.SessionID;LogonID=$map.LogonID;SessionName=$map.SessionName;Provider=$record.ProviderName
  PreviousTime=$map.PreviousTime;NewTime=$map.NewTime;Threat=$map['Threat Name'];Status=$map.Status;SubStatus=$map.SubStatus;Object=Pick $map @('NewProcessName','ServiceName','TaskName','ShareName','ProcessName');MemberSID=$map.MemberSid
 }
}
function Export-ServerTimeline($ev,$channel){
 if($channel -notmatch '^(Security$|System$|Microsoft-Windows-TerminalServices-|Microsoft-Windows-Windows Defender/Operational$)'){return}
 $slug=$channel -replace '[^a-zA-Z0-9_-]','_'
 $n=0;$reader=$null;$timeline='08_Timeline/'+$slug
 try{
  $q=New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($ev,[System.Diagnostics.Eventing.Reader.PathType]::FilePath)
  $q.ReverseDirection=$true
  $reader=New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q)
  & {
   while($null -ne ($rec=$reader.ReadEvent())){
    try{
     if($filterExportWindow -and (!$rec.TimeCreated -or $rec.TimeCreated.ToUniversalTime() -lt $windowFloor -or $rec.TimeCreated.ToUniversalTime() -gt $windowCeiling)){continue}
     DecodeEvent $rec $channel
    }finally{$rec.Dispose()}
   }
  } | ForEach-Object {
   Add-SelectedRecord $_
   Add-SecurityObservation $_
   if($n -lt 8){[void]$preview.Add($_)};$n++;$_
  } | Export-Csv -LiteralPath (Join-Path $root ($timeline+'.csv')) -NoTypeInformation -Encoding UTF8
  if($n){Mark $timeline OK $n}else{Mark $timeline EMPTY 0 'No selected records in export'}
 }catch{Mark $timeline PARTIAL $n $_.Exception.Message}finally{if($reader){$reader.Dispose()}}
}
$from=Get-LogUtc $since;$to=Get-LogUtc $started
$sessionLog=[System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
Snapshot '07_Events/Channels' {$sessionLog.GetLogNames() | Sort-Object}
Start-LogArchive (Join-Path $root '07_Events') $since $started $LogBudgetMB $ChannelHours $CollectionProfile
try{
 Export-LocalEventArchive $channels {
  param($file,$logName)
  Export-ServerTimeline $file $logName
  Save-AuditRows $file $logName
 } $sessionLog
}finally{
 $archive=Complete-LogArchive
 foreach($entry in $archive.Entries){
  $source='07_Events/'+($entry.Channel -replace '[^a-zA-Z0-9_-]','_')
  Mark $source $entry.State $entry.Records "$($entry.File) $($entry.Detail)"
 }
 $sec=$archive.Entries|Where-Object Channel -eq 'Security'|Select-Object -First 1
 if($sec.OldestAvailableUtc -and $sec.OldestAvailableUtc -gt $sec.FromUtc){
  Mark 'Security retention' PARTIAL $sec.Records "Oldest visible $($sec.OldestAvailableUtc), newest $($sec.NewestAvailableUtc). Span $($sec.HistoryHours) hours. Requested $($sec.FromUtc)."
 }
}
if($counts['Security / 1102 / Audit log cleared']){Note 'Security log clearing recorded. Correlate event 1102 with change records and off-host logs.'}
