# Only pass forest inventory to this fixed block. No caller-supplied commands or credentials.
function Test-DCName([string]$Name){
 return ($Name.Length -le 253 -and $Name -match '\A(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+\z')
}
function New-DCRow($Source,$Target,$Check,$State,$Detail){
 [pscustomobject]@{UTC=[datetime]::UtcNow.ToString('o');Source=$Source;Target=$Target;Check=$Check;State=$State;Detail=[string]$Detail}
}
$directoryProbe={
 param($origin,$nodes,$pdc,$client)
 $ErrorActionPreference='Stop'
 function emit($test,$status,$info){
  [pscustomobject]@{UTC=[datetime]::UtcNow.ToString('o');Source=$origin;Target=$dest;Check=$test;State=$status;Detail=[string]$info}
 }
 function native($tool,$options,$limit=30){
  $p=[diagnostics.process]::new()
  try{
   $p.StartInfo.FileName=Join-Path ([Environment]::SystemDirectory) "$tool.exe"
   $p.StartInfo.Arguments=$options
   $p.StartInfo.UseShellExecute=$false;$p.StartInfo.CreateNoWindow=$true
   $p.StartInfo.RedirectStandardOutput=$true;$p.StartInfo.RedirectStandardError=$true
   [void]$p.Start()
   $a=$p.StandardOutput.ReadToEndAsync();$b=$p.StandardError.ReadToEndAsync()
   if(!$p.WaitForExit($limit*1000)){$p.Kill();throw 'Timed out'}
   $msg=$a.Result+$b.Result
   $state=if($p.ExitCode){'Review'}elseif(!$msg.Trim()){'Unknown'}else{'Captured'}
   emit "$tool $options" $state ("Exit "+$p.ExitCode+" "+$msg)
  }catch{emit "$tool $options" Unknown $_.Exception.Message}finally{$p.Dispose()}
 }
 $dest=$origin
 $hostInfo=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 10
 $actual="$($hostInfo.DNSHostName).$($hostInfo.Domain)"
 if(!$client){
  if($actual -ne $origin -or $hostInfo.DomainRole -lt 4){throw 'DC identity mismatch'}
  emit Identity Pass $actual
  try{
   $migration=Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\DFSR\Parameters\SysVols\Migrating SysVols' -Name 'Local State'
   emit 'SYSVOL local migration' $(if($migration -in 0,1,2,3){'Context'}else{'Review'}) "Local state $migration (0 Start, 1 Prepared, 2 Redirected, 3 Eliminated)"
  }catch{$migration=$null;emit 'SYSVOL local migration' Unknown $_.Exception.Message}
  foreach($service in 'NTDS','Netlogon','KDC','W32Time','DFSR','NtFrs'){
   try{
    $svc=Get-CimInstance Win32_Service -Filter "Name='$service'" -OperationTimeoutSec 10
    $state=if($svc.State -eq 'Running'){'Pass'}elseif(($service -eq 'NtFrs' -and ($null -eq $migration -or $migration -eq 3)) -or ($service -eq 'DFSR' -and (!$migration))){'Context'}else{'Review'}
    emit $service $state $(if($svc){"$($svc.State) / $($svc.StartMode)"}else{'Absent'})
   }catch{emit $service Unknown $_.Exception.Message}
  }
  try{
   $shares=@(Get-CimInstance Win32_Share -OperationTimeoutSec 10 | Where-Object Name -in 'SYSVOL','NETLOGON')
   foreach($s in 'SYSVOL','NETLOGON'){emit $s $(if($s -in $shares.Name){'Pass'}else{'Review'}) ($shares | Where-Object Name -eq $s).Path}
  }catch{emit Shares Unknown $_.Exception.Message}
  try{
   $folder=Get-CimInstance -Namespace root\MicrosoftDFS -ClassName DfsrReplicatedFolderInfo -Filter "ReplicatedFolderName='SYSVOL Share'" -OperationTimeoutSec 10
   if($null -eq $folder.State -and $null -ne $migration -and $migration -eq 0){emit 'DFSR SYSVOL' Context 'FRS phase'}
   elseif($null -eq $folder.State){throw 'No DFSR SYSVOL instance. Verify FRS or migration phase.'}
   else{emit 'DFSR SYSVOL' $(if($folder.State -eq 4){'Pass'}else{'Review'}) "State $($folder.State) (4 = Normal)"}
  }catch{emit 'DFSR SYSVOL' Unknown $_.Exception.Message}
  foreach($log in 'DFS Replication','File Replication Service','Directory Service'){
   try{
    $meta=Get-WinEvent -ListLog $log
    if(!$meta.IsEnabled -or !$meta.RecordCount){emit $log Context 'Disabled or empty';continue}
    $f=@{LogName=$log;StartTime=(Get-Date).AddDays(-1);Level=1,2,3}
    try{$events=@(Get-WinEvent -FilterHashtable $f -MaxEvents 50)}
    catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw};$events=@()}
    $detail=foreach($e in $events){"$($e.TimeCreated.ToUniversalTime().ToString('o')) #$($e.RecordId) ID $($e.Id) $($e.Message)"}
    emit $log $(if($events.Count){'Review'}else{'Captured'}) ("24h warnings/errors, newest 50. "+($detail -join [char]10))
   }catch{emit $log Unknown $_.Exception.Message}
  }
  if($pdc){native dfsrmig '/GetGlobalState';native dfsrmig '/GetMigrationState' 90}
  native dcdiag '/test:Advertising /test:Replications /test:SysVolCheck /test:NetLogons /test:FrsEvent /test:DFSREvent /test:KccEvent /test:Services' 120
  native repadmin '/showrepl localhost /csv' 60
  native w32tm '/query /status'
 }else{
  emit Identity Captured $actual
  if($hostInfo.DomainRole -in 1,3){
   try{emit SecureChannel $(if(Test-ComputerSecureChannel){'Pass'}else{'Review'}) $hostInfo.Domain}
   catch{emit SecureChannel Unknown $_.Exception.Message}
  }
 }
 foreach($domainName in @($nodes.Domain | Sort-Object -Unique)){
  $dest=$domainName
  try{
   $srv=@(Resolve-DnsName "_ldap._tcp.dc._msdcs.$domainName" -Type SRV -DnsOnly -QuickTimeout | Where-Object NameTarget | ForEach-Object {$_.NameTarget.TrimEnd('.')})
   $unexpected=@($srv|Where-Object {$_ -notin $nodes.Name})
   $missing=@($nodes|Where-Object {$_.Domain -eq $domainName -and $_.Name -notin $srv})
   emit 'LDAP SRV' $(if($unexpected.Count -or $missing.Count -or !$srv.Count){'Review'}else{'Pass'}) "Answers $($srv -join ', ') / outside inventory $($unexpected -join ', ') / missing $($missing.Name -join ', ')"
  }catch{emit 'LDAP SRV' Unknown $_.Exception.Message}
 }
 foreach($node in $nodes){
  $dest=$node.Name
  if(!$client -and $dest -eq $origin){continue}
  native ping "-n 1 -w 1200 $dest" 6
  native nslookup "-timeout=2 -retry=1 $dest." 8
  try{
   $ip=@(Resolve-DnsName "$dest." -DnsOnly -QuickTimeout|Where-Object IPAddress)
   emit DNS $(if($ip.Count){'Pass'}else{'Review'}) ($ip.IPAddress -join ', ')
  }catch{emit DNS Unknown $_.Exception.Message}
  foreach($port in 88,389,445,135){
   $socket=[net.sockets.tcpclient]::new()
   try{
    $task=$socket.ConnectAsync($dest,$port)
    if(!$task.Wait(2000)){throw 'Timeout'}
    emit "TCP $port" Pass $socket.Client.RemoteEndPoint
   }catch{emit "TCP $port" Review $_.Exception.GetBaseException().Message}finally{$socket.Dispose()}
  }
  if($client){
   try{
    $entry=[DirectoryServices.DirectoryEntry]::new("LDAP://$dest/RootDSE")
    $identity=[string]$entry.Properties['dnsHostName'].Value
    $sync=[string]$entry.Properties['isSynchronized'].Value
    emit 'LDAP RootDSE' $(if($identity -eq $dest -and $sync -eq 'TRUE'){'Pass'}else{'Review'}) "$identity synchronized=$sync"
   }catch{emit 'LDAP RootDSE' Unknown $_.Exception.Message}finally{if($entry){$entry.Dispose()}}
   if($hostInfo.DomainRole -in 1,3 -and $hostInfo.Domain -eq $node.Domain){
    try{emit 'Member trust to DC' $(if(Test-ComputerSecureChannel -Server $dest){'Pass'}else{'Review'}) $dest}
    catch{emit 'Member trust to DC' Unknown $_.Exception.Message}
   }
   native w32tm "/stripchart /computer:$dest /samples:1 /dataonly" 10
  }
  emit PathComplete Captured 'Path attempted'
 }
 emit SourceComplete Captured $actual
}
function Complete-DCPaths($rows,$sources,$nodes){
 $done=@{}
 foreach($r in $rows){if($r.Check -eq 'PathComplete'){$done["$($r.Source)>$($r.Target)"]=1}}
 foreach($src in $sources){
  foreach($node in $nodes){
   if($src -ne $node.Name -and !$done["$src>$($node.Name)"]){
    $rows.Add((New-DCRow $src $node.Name Path Unknown 'No complete probe from this source. Check Kerberos, WinRM, firewall and permissions.'))
   }
  }
 }
}
function Save-DCReview($base,$path,$rows,$nodes){
 $unknown=@($rows|Where-Object State -eq Unknown).Count
 $review=@($rows|Where-Object State -eq Review).Count
 $state=if($unknown -or !$nodes.Count){'Partial'}elseif($review){'Review'}else{'Collected'}
 $expected=$nodes.Count*$nodes.Count
 $completed=@($rows|Where-Object Check -eq PathComplete).Count
 $meta=[ordered]@{Computer=$env:COMPUTERNAME;Status=$state;Unknown=$unknown;Review=$review;Controllers=@($nodes);ExpectedPaths=$expected;CompletedPaths=$completed}
 $meta|ConvertTo-Json -Depth 5|Set-Content "$path\DirectoryHealth.json" -Encoding UTF8
 ConvertTo-Json -Depth 5 -InputObject @($rows.ToArray())|Set-Content "$path\Evidence.json" -Encoding UTF8
 $rows|Select-Object UTC,Source,Target,Check,State|Export-Csv "$path\Checks.csv" -NoTypeInformation -Encoding UTF8
 $logo=[Convert]::ToBase64String([IO.File]::ReadAllBytes("$base\assets\Kavosh.svg"))
 $body=foreach($r in ($rows|Sort-Object @{Expression={switch($_.State){Review{0} Unknown{1} default{2}}}},Source,Target,Check)){
  $cells=foreach($v in $r.Source,$r.Target,$r.Check,$r.State,$r.UTC){"<td>$([net.webutility]::HtmlEncode([string]$v))</td>"}
  "<tr class='$($r.State)'>$($cells -join '')<td><pre>$([net.webutility]::HtmlEncode($r.Detail))</pre></td></tr>"
 }
 foreach($lang in 'en','fa'){
  $dir='ltr';$title='Active Directory health';$cols='Source|Destination|Test|State|Time UTC|Evidence'
  $note='Completed paths include failed tests. Unknown means missing evidence. Captured requires manual review of native output. ICMP may be blocked. TCP is not authentication. Check FRS or DFSR against PDC migration state. Event samples cover up to 50 warnings or errors per log over 24 hours.'
  $stats="DCs $($nodes.Count) | Paths $completed / $expected | Review $review | Unknown $unknown"
  if($lang -eq 'fa'){
   $dir='rtl';$title='سلامت اکتیو دایرکتوری';$cols='مبدأ|مقصد|آزمون|وضعیت|زمان جهانی|شواهد'
   $stats="کنترلرها $($nodes.Count) · مسیرهای بررسی‌شده $completed از $expected · نیازمند بررسی $review · نامشخص $unknown"
   $note='تکمیل آزمون مسیر به معنی موفقیت ارتباط نیست. Unknown یعنی شواهد ناکافی و Captured یعنی خروجی دستور نیازمند بازبینی است. پینگ ممکن است مسدود باشد. اتصال TCP احراز هویت را تأیید نمی‌کند. وضعیت FRS و DFSR را با مرحلهٔ مهاجرت روی PDC تطبیق دهید. از هر لاگ حداکثر ۵۰ هشدار یا خطای ۲۴ ساعت اخیر نمایش داده می‌شود.'
  }
  $header='<th>'+($cols.Replace('|','</th><th>'))+'</th>'
  @"
<!doctype html><html lang="$lang" dir="$dir"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';img-src data:"><title>$title</title>
<style>body{background:#edf3fa;color:#192f45;font:15px/1.65 Tahoma,Arial;margin:3%}header{background:#123957;color:white;padding:2em;border-radius:16px}table{background:white;border-collapse:collapse;width:100%}th{position:sticky;top:0;background:#12675f;color:white}td,th{padding:10px;border-bottom:1px solid #dfe7ed;text-align:start}td,pre{direction:ltr;overflow-wrap:anywhere;max-width:36vw}pre{white-space:pre-wrap;max-height:17em;overflow:auto}.Review{background:#ffe5cf}.Unknown{background:#fff6ce}</style>
<header><img width="54" src="data:image/svg+xml;base64,$logo" alt="Kavosh"><h1>$title · $state</h1>$stats</header>
<p>$note</p><p>Microsoft Windows / RSAT · Windows license terms · <a href="Checks.csv">CSV</a> · <a href="Evidence.json">JSON</a></p>
<table><thead><tr>$header</tr></thead><tbody>$($body -join '')</tbody></table></html>
"@ | Set-Content "$path\DirectoryHealth.$lang.html" -Encoding UTF8
 }
 Write-Host "AD $state | DCs $($nodes.Count) | Paths $completed/$expected | Review $review | Unknown $unknown"
 if($state -eq 'Partial'){return 2};if($review){return 3};return 0
}
function Invoke-DirectoryHealth($base,$path){
 $rows=[Collections.Generic.List[object]]::new()
 $nodes=@();$client="Client-$env:COMPUTERNAME"
 Enter-RunStep DCInventory
 try{
  $joined=[DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
  $forest=$joined.Forest
  foreach($domain in $forest.Domains){
   try{
    if(!(Test-DCName $domain.Name)){throw 'Invalid DNS domain'}
    $master=''
    try{$master=$domain.PdcRoleOwner.Name}catch{$rows.Add((New-DCRow $client $domain.Name PDC Unknown $_.Exception.Message))}
    $controllers=@($domain.DomainControllers)
    if(!$controllers.Count){throw 'Empty DC inventory'}
    foreach($dc in $controllers){
     try{
      $name=$dc.Name
      if(!(Test-DCName $name) -or $name -in $nodes.Name){throw 'Invalid or duplicate controller name'}
      $nodes+=[pscustomobject]@{Name=$name;Domain=$domain.Name;PDC=($master -eq $name)}
      $rows.Add((New-DCRow $client $name Site Captured $dc.SiteName))
      $neighbors=@($dc.GetAllReplicationNeighbors())
      if(!$neighbors.Count){$rows.Add((New-DCRow $client $name Replication $(if($controllers.Count -gt 1 -or $forest.Domains.Count -gt 1){'Review'}else{'Context'}) 'No inbound neighbors'));continue}
      foreach($n in $neighbors){
       $age=([datetime]::Now-$n.LastSuccessfulSync).TotalHours
       $s=if($n.LastSyncResult -or $n.ConsecutiveFailureCount -or $age -gt 24 -or $age -lt 0){'Review'}else{'Pass'}
       $rows.Add((New-DCRow $client $name 'Inbound replication' $s "$($n.SourceServer) / $($n.PartitionName) / result=$($n.LastSyncResult) failures=$($n.ConsecutiveFailureCount) lastUTC=$($n.LastSuccessfulSync.ToUniversalTime().ToString('o'))"))
      }
     }catch{$rows.Add((New-DCRow $client $dc.Name 'DC inventory / replication' Unknown $_.Exception.Message))}
    }
    if($master -notin $nodes.Name){$rows.Add((New-DCRow $client $domain.Name 'PDC coverage' Unknown 'No migration query target'))}
   }catch{$rows.Add((New-DCRow $client $domain.Name Discovery Unknown $_.Exception.Message))}
  }
  if(!$nodes.Count){throw 'No controllers discovered'}
 }catch{$rows.Add((New-DCRow $client Forest Discovery Unknown $_.Exception.Message))}
 $sources=@($client)+@($nodes|ForEach-Object Name)
 if($nodes.Count){
  Write-Host "Discovered $($nodes.Count) DCs. Testing $($nodes.Count*$nodes.Count) directed paths including client checks."
  $local=[Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
  $sourceIndex=0
  foreach($src in $sources){
   $sourceIndex++
   if($script:DisplayJob){$script:DisplayJob.State.Units="Source $sourceIndex of $($sources.Count)"}
   Enter-RunStep DCProbe
   Write-Host "Checking source $src"
   $job=$null
   try{
    $params=@($src,$nodes,($src -in @($nodes|Where-Object PDC|ForEach-Object Name)),($src -eq $client))
    if($src -in $client,"$($local.HostName).$($local.DomainName)"){
     $job=Start-Job -ScriptBlock $directoryProbe -ArgumentList $params
    }else{
     $option=New-PSSessionOption -OpenTimeout 12000 -OperationTimeout 60000
     $job=Invoke-Command -ComputerName $src -Authentication Kerberos -SessionOption $option -AsJob -ScriptBlock $directoryProbe -ArgumentList $params
    }
    if(!(Wait-Job $job -Timeout (390+45*$nodes.Count))){throw 'Source deadline exceeded'}
    $data=@(Receive-Job $job -ErrorAction Stop)
    if(!($data|Where-Object {$_.Check -eq 'SourceComplete' -and $_.Source -eq $src})){throw 'Incomplete source response'}
    foreach($r in $data){
     if($r.Source -ne $src -or $r.State -notin 'Unknown','Pass','Review','Context','Captured'){throw 'Invalid probe response'}
     $rows.Add(($r|Select-Object UTC,Source,Target,Check,State,Detail))
    }
   }catch{$rows.Add((New-DCRow $src $src Probe Unknown $_.Exception.Message))}
   finally{if($job){Remove-Job $job -Force -ErrorAction SilentlyContinue}}
  }
 }
 Complete-DCPaths $rows $sources $nodes
 if($script:DisplayJob){$script:DisplayJob.State.Units=''}
 Enter-RunStep DCReport
 Save-DCReview $base $path $rows $nodes
}
