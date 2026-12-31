function Log([string]$Text){
 $line=[datetime]::UtcNow.ToString('o')+' '+$Text
 [IO.File]::AppendAllText($log,$line+[Environment]::NewLine,$utf)
 Write-Host $line
}
function Mark($Source,$State,$Rows,$Info=''){
 if($script:TraceFile -and $State -in 'PARTIAL','ERROR','REVIEW' -and $Source -notlike '07_Events/*'){Write-RunEvent $State $Source}
 [void]$status.Add([pscustomobject]@{Source=$Source;State=$State;Rows=$Rows;Detail=[string]$Info})
 Log "$State | $Source | $Rows | $Info"
}
function Note($text){[void]$notes.Add($text)}
function Digest($path){
 $algo=[Security.Cryptography.SHA256]::Create(); $stream=[IO.File]::OpenRead($path)
 try{return ([BitConverter]::ToString($algo.ComputeHash($stream))).Replace('-','')}finally{$stream.Dispose();$algo.Dispose()}
}
function Writer($path){New-Object IO.StreamWriter($path,$false,$utf)}
function Snapshot([string]$Source,[scriptblock]$Query){
 $n=0;$w=$null
 if($script:TraceFile){$timer=[Diagnostics.Stopwatch]::StartNew();Write-RunEvent START $Source}
 try{
  $w=Writer (Join-Path $root ($Source+'.txt'))
  & $Query | ForEach-Object {
   if($_ -is [string]){$w.WriteLine($_)}else{$w.WriteLine((ConvertTo-Json -InputObject $_ -Depth 5 -Compress))}
   $n++
  }
  $w.Dispose();$w=$null
  if($script:TraceFile){Write-RunEvent DONE $Source -Ms $timer.ElapsedMilliseconds}
  if($n){Mark $Source OK $n}else{Mark $Source EMPTY 0 'No objects returned'}
 }catch{
  if($script:TraceFile){Write-RunEvent ERROR $Source $_ -Ms $timer.ElapsedMilliseconds}
  $detail=$_.Exception.Message
  if($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.Exception -is [UnauthorizedAccessException]){$detail='Permission denied. Review administrator rights and source permissions. '+$detail}
  $state='ERROR';if($n){$state='PARTIAL'};Mark $Source $state $n $detail
 }finally{if($w){$w.Dispose()}}
}
function Native($Source,$Exe,[string[]]$Options){
 Snapshot $Source {
  & (Join-Path "$env:SystemRoot\System32" $Exe) @Options
  if($LASTEXITCODE -ne 0){throw "$Exe exit $LASTEXITCODE"}
 }
}
function Registry($Source,$Key,$Properties){
 Snapshot $Source {Get-ItemProperty -LiteralPath $Key | Select-Object -Property $Properties}
}
function Role($Name,$Evidence){[void]$roles.Add([pscustomobject]@{Role=$Name;Evidence=$Evidence});Log "Role: $Name | $Evidence"}
function Add-SelectedRecord($Record){
 $date=$Record.UTC.Substring(0,10)
 if(!$activity.ContainsKey($date)){
  $activity[$date]=[pscustomobject][ordered]@{
   DateUtc=$date;Selected=0;SuccessfulLogons=0;FailedLogons=0;RemoteInteractive=0
   RdpAuthEvents=0;Reconnects=0;AuditClears=0;ServiceEvents=0
  }
 }
 $bucket=$activity[$date]
 $bucket.Selected++
 if($Record.Channel -eq 'Security'){
  switch([int]$Record.EventID){
   4624 {$bucket.SuccessfulLogons++;if($Record.LogonType -eq '10'){$bucket.RemoteInteractive++}}
   4625 {$bucket.FailedLogons++}
   4778 {$bucket.Reconnects++}
   1102 {$bucket.AuditClears++}
   4697 {$bucket.ServiceEvents++}
  }
 }elseif($Record.Channel -eq 'System'){
  if($Record.EventID -eq 104){$bucket.AuditClears++}
  if($Record.EventID -eq 7045){$bucket.ServiceEvents++}
 }elseif($Record.Channel -like '*RemoteConnectionManager/*' -and $Record.EventID -eq 1149){$bucket.RdpAuthEvents++}
}

function New-SecurityView {
 $v=@{Totals=@{};Tasks=New-Object Collections.ArrayList;Accounts=@{}}
 foreach($name in 'Interactive','Other','Failed','TaskEvents','Changes'){
  $v[$name]=New-Object Collections.SortedList ([StringComparer]::Ordinal)
  $v.Totals[$name]=0
 }
 return $v
}
function Add-SecurityObservation($r){
 if($r.Channel -eq 'Security'){
  if($r.EventID -eq 4624){
   $bucket=if($r.LogonType -in '2','10','11','12'){'Interactive'}else{'Other'}
  }elseif($r.EventID -eq 4625){$bucket='Failed'}
  elseif($r.EventID -in 4698,4699,4700,4701,4702){$bucket='TaskEvents'}
  elseif($r.EventID -in 4697,4719,4728,4732,4756,4729,4733,4757,4740){$bucket='Changes'}
  else{return}
 }elseif($r.Channel -eq 'System' -and $r.EventID -eq 7045){$bucket='Changes'}
 else{return}
 $securityView.Totals[$bucket]++
 $key='{0}/{1:D20}/{2}' -f $r.UTC,[long]$r.RecordID,$r.Channel
 $list=$securityView[$bucket]
 if($list.Count -lt 30 -or [string]::CompareOrdinal($key,$list.GetKey(0)) -gt 0){
  $list[$key]=$r
  if($list.Count -gt 30){$list.RemoveAt(0)}
 }
 if($bucket -eq 'Interactive' -and $r.Target -and $r.Target -ne '-'){
  $identity=if($r.TargetSID -and $r.TargetSID -notin '-','S-1-0-0'){$r.TargetSID}else{"$($r.Domain)\$($r.Target)"}
  $entry=$securityView.Accounts[$identity]
  if(!$entry){$entry=@{Count=0;Key=''};$securityView.Accounts[$identity]=$entry}
  $entry.Count++
  if([string]::CompareOrdinal($key,$entry.Key) -gt 0){$entry.Key=$key;$entry.Row=$r}
 }
}
function Convert-TaskUtc($d){
 if($d -and ([datetime]$d).Year -gt 1900){([datetime]$d).ToUniversalTime().ToString('o')}
}
function Read-TaskReview($task){
 $info=$null;$errorText='';$last=$null;$next=$null;$result=$null
 try{
  $info=Get-ScheduledTaskInfo -InputObject $task -ErrorAction Stop
  if(!$info){throw 'Missing runtime information'}
  if($null -ne $info.LastTaskResult){$result='0x{0:X8}' -f ([long]$info.LastTaskResult -band 4294967295L)}
  if($result -ne '0x00041303'){$last=Convert-TaskUtc $info.LastRunTime}
  $next=Convert-TaskUtc $info.NextRunTime
 }catch{$errorText=$_.Exception.Message}
 $exe=($task.Actions | ForEach-Object {if($_.Execute){$_.Execute}elseif($_.ClassId){$_.ClassId}}) -join ' | '
 $flags=@(
  if($errorText){'InfoUnavailable'}
  if($exe -match '[\\/](Temp|Downloads|AppData)[\\/]|%TEMP%|%TMP%|%APPDATA%|%LOCALAPPDATA%'){'CheckPath'}
  if($info.NumberOfMissedRuns -gt 0){'MissedRuns'}
  if($result -and $result -ne '0x00000000' -and $result -notmatch '^0x0004130[0-8]$'){'CheckResult'}
 )
 [pscustomobject]@{
  Path=$task.TaskPath+$task.TaskName;State=[string]$task.State;Enabled=$task.Settings.Enabled;Hidden=$task.Settings.Hidden
  Account=if($task.Principal.UserId){$task.Principal.UserId}else{$task.Principal.GroupId}
  RunLevel=[string]$task.Principal.RunLevel;Executable=$exe
  Triggers=($task.Triggers | ForEach-Object {$_.CimClass.CimClassName -replace '^MSFT_Task',''}) -join ', '
  LastRunUtc=$last;NextRunUtc=$next;Result=$result;Missed=$info.NumberOfMissedRuns;Flags=$flags -join ', ';Error=$errorText
 }
}
function Get-SecuritySummary {
 $data=[ordered]@{Totals=$securityView.Totals}
 foreach($name in 'Interactive','Other','Failed','TaskEvents','Changes'){
  $rows=@($securityView[$name].Values)
  [array]::Reverse($rows)
  $data[$name]=@($rows | Select-Object UTC,Channel,RecordID,EventID,Action,Subject,SubjectDomain,SubjectSID,Target,Domain,TargetSID,SourceAddress,Workstation,LogonType,Auth,TargetLogonId,Status,SubStatus,MemberSID,Object)
 }
 $data.Accounts=@($securityView.Accounts.Values | Sort-Object Key -Descending | ForEach-Object {
  $num=$_.Count
  $_.Row | Select-Object UTC,Domain,Target,TargetSID,SourceAddress,Workstation,LogonType,RecordID,@{n='Occurrences';e={$num}}
 })
 $data.Tasks=@($securityView.Tasks | Sort-Object @{Expression={[bool]$_.Flags};Descending=$true},@{Expression='LastRunUtc';Descending=$true},Path)
 $data.Controls=@(
  if($def){
   foreach($field in 'AntivirusEnabled','RealTimeProtectionEnabled','IsTamperProtected','AntivirusSignatureVersion'){
    [pscustomobject]@{Area='Defender';Property=$field;Value=$def.$field}
   }
  }
  foreach($p in $fw){[pscustomobject]@{Area='Firewall';Property=$p.Name+'.Enabled';Value=[string]$p.Enabled}}
  if($rdp){[pscustomobject]@{Area='RDP';Property='fDenyTSConnections';Value=$rdp.fDenyTSConnections}}
 )
 return $data
}
