# Scanner integration. All collection is completed before launching scanners.
function Resolve-Clam {
 $dir="$base\Offline"; $index="$dir\Files.csv"
 if(!(Test-Path -LiteralPath $index -PathType Leaf)){throw 'No completed Offline kit. Run Prepare-Offline.ps1 on a clean workstation.'}
 if(!$OfflineHash){throw 'Supply -OfflineHash from the separate trusted Files.csv receipt. ClamAV was not started.'}
 if((Digest $index) -ne $OfflineHash){throw 'Offline inventory does not match the independently supplied digest.'}
 $listed=@{}
 foreach($row in (Import-Csv -LiteralPath $index)){
  if($listed.ContainsKey($row.Path) -or $row.SHA256 -notmatch '^[a-f0-9]{64}$'){throw 'Invalid Offline inventory.'}
  $listed[$row.Path]=$row.SHA256
 }
 $pending=New-Object Collections.Stack;$pending.Push((Get-Item -LiteralPath $dir -Force))
 while($pending.Count){
  $obj=$pending.Pop()
  if($obj.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Links are forbidden in Offline.'}
  if($obj.PSIsContainer){foreach($node in (Get-ChildItem -LiteralPath $obj.FullName -Force)){$pending.Push($node)};continue}
  if($obj.FullName -eq $index){continue}
  $rel=$obj.FullName.Substring($dir.Length+1)
  if(!$listed.ContainsKey($rel) -or (Digest $obj.FullName) -ne $listed[$rel]){throw "Unexpected or modified file: $rel"}
  $listed.Remove($rel)
 }
 if($listed.Count){throw 'Missing Offline files.'}
 if((Digest $index) -ne $OfflineHash){throw 'Offline inventory changed during verification.'}
 $meta=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText("$dir\Source.json"))
 $age=([datetime]::UtcNow-([datetimeoffset]::Parse($meta.PreparedUTC)).UtcDateTime).TotalHours
 if($age -gt 72 -or $age -lt -1){Mark 'ClamAV kit age' PARTIAL 0 'Kit older than 72 hours or clock mismatch. Refresh on clean workstation.'}
 $exe="$dir\ClamAV\clamscan.exe"
 if(!(Test-Path -LiteralPath $exe -PathType Leaf)){throw 'Missing clamscan.exe.'}
 Mark 'ClamAV kit' OK 1 "Prepared $($meta.PreparedUTC) | $($meta.Scanner) | Inventory SHA256 $(Digest $index)"
 Copy-Item -LiteralPath "$dir\Source.json" -Destination "$scanDir\Source.json"
 return $exe
}
function Resolve-Defender {
 $platform="$env:ProgramData\Microsoft\Windows Defender\Platform"
 $paths=@()
 if(Test-Path -LiteralPath $platform){$paths=@(Get-ChildItem -LiteralPath $platform -Directory | Sort-Object LastWriteTimeUtc -Descending | ForEach-Object {Join-Path $_.FullName 'MpCmdRun.exe'})}
 $paths+="$env:ProgramFiles\Windows Defender\MpCmdRun.exe"
 foreach($candidate in $paths){
  if(!(Test-Path -LiteralPath $candidate -PathType Leaf)){continue}
  $sig=Get-AuthenticodeSignature -LiteralPath $candidate
  if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation,'){throw "Cannot validate Microsoft signature: $candidate"}
  if(!$def.AntivirusEnabled){throw 'Defender Antivirus disabled or status unavailable.'}
  if(!$def.AntivirusSignatureLastUpdated -or $def.AntivirusSignatureLastUpdated -lt (Get-Date).AddHours(-72)){Mark 'Defender intelligence' PARTIAL 0 'Signature age exceeds 72 hours or is unknown.'}
  Mark 'Defender engine' OK 1 "$candidate | $($def.AMProductVersion) | Signatures $($def.AntivirusSignatureVersion)"
  return $candidate
 }
 throw 'No Defender command-line scanner installed.'
}
function Get-Targets {
 if($Mode -eq 'Deep'){
  foreach($drive in [IO.DriveInfo]::GetDrives()){
   if($drive.DriveType -ne 'Fixed'){continue}
   if(!$drive.IsReady){Mark $drive.Name PARTIAL 0 'Fixed drive not ready';continue}
   $drive.RootDirectory.FullName
  }
  return
 }
 $list=@("$env:SystemRoot\Temp","$env:SystemRoot\System32\Tasks","$env:SystemRoot\System32\drivers","$env:SystemRoot\SysWOW64\Tasks","$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup","$env:SystemDrive\inetpub\wwwroot","$env:SystemDrive\Users\Public","$env:SystemDrive\Temp")
 try{foreach($p in (Get-CimInstance Win32_UserProfile -Filter 'Special=False')){
  foreach($sub in 'Downloads','Desktop','AppData\Local\Temp','AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'){$list+=($p.LocalPath+'\'+$sub)}
 }}catch{Mark 'Profile targets' PARTIAL 0 $_.Exception.Message}
 if(Test-Path -LiteralPath "$base\QuickPaths.txt"){$list+=@(Get-Content -LiteralPath "$base\QuickPaths.txt" -Encoding UTF8 | Where-Object {$_ -match '^\s*[^#\s]'})}
 foreach($entry in ($list | Sort-Object -Unique)){
  try{
   $path=$entry.Trim()
   if($path -notmatch '^[a-z]:\\[^\\]' -or $path.Substring(2) -match '[:*?"<>|]' -or $path -match '(^|\\)\.{1,2}(\\|$)' -or (New-Object IO.DriveInfo ($path.Substring(0,1))).DriveType -ne 'Fixed'){throw 'Expected non-root absolute fixed-drive folder.'}
   $path=[IO.Path]::GetFullPath($path).TrimEnd('\')
   if($path.Length -lt 4){throw 'Root not permitted in Quick.'}
   $part=$path.Substring(0,2)
   foreach($segment in $path.Substring(3).Split('\')){
    $part+='\'+$segment
    $item=Get-Item -LiteralPath $part -Force
    if(!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw "Not a regular directory: $part"}
   }
   $path
  }catch [System.Management.Automation.ItemNotFoundException]{Mark "Target $entry" SKIP 0 'Folder not present'}catch{Mark "Target $entry" PARTIAL 0 $_.Exception.Message}
 }
}
function Invoke-Scanner($name,$exe,$targets){
 $ordinal=$runs.Count+1
 $stem=('{0:D4}-{1}' -f $ordinal,$name)
 $stdout="$scanDir\$stem.out.log";$stderr="$scanDir\$stem.err.log"
 $begin=[datetime]::UtcNow;$code=$null;$state='ERROR';$result='Could not complete';$detail=''
 try{
  if($name -eq 'ClamAV'){
   $params='--recursive=yes --infected --follow-dir-symlinks=0 --follow-file-symlinks=0 --cross-fs=no --database="'+$base+'\Offline\ClamAV\database" --file-list="'+$scanDir+'\Targets.txt"'
  }else{
   $argPath=$targets[0];if($argPath.EndsWith('\')){$argPath+='.'}
   $params='-Scan -ScanType 3 -DisableRemediation -File "'+$argPath+'"'
  }
  Log "Starting $name | $targets"
  $proc=Start-Process -FilePath $exe -WorkingDirectory (Split-Path -Parent $exe) -ArgumentList $params -NoNewWindow -Wait -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
  $code=$proc.ExitCode
  if($null -eq $code){throw 'No exit status returned.'}
  if($code -eq 0){$state='OK';$result='Completed; inspect output'}
  elseif($name -eq 'ClamAV' -and $code -eq 1){$state='REVIEW';$result='Detection reported';$script:scanReview++}
  elseif($name -eq 'Defender' -and $code -eq 2){$state='PARTIAL';$result='Threat or scan failure';$script:scanReview++}
  else{$result='Scanner error'}
  if((Get-Item -LiteralPath $stderr).Length -gt 0 -or (Select-String -LiteralPath $stdout -Pattern 'Total errors:\s*[1-9]|^Total files:\s*0\s*$|^Scanned files:\s*0\s*$| ERROR$' -Quiet)){
   if($state -in 'OK','REVIEW'){$state='PARTIAL'};$detail='Review stderr, errors or zero coverage.'
  }
 }catch{$detail=$_.Exception.Message;$state='ERROR'}
 $label=$targets -join '; ';if($name -eq 'ClamAV'){$label="Targets.txt ($($targets.Count) folders)"}
 [void]$runs.Add([pscustomobject]@{Engine=$name;Target=$label;State=$state;Exit=$code;Result=$result;StartUTC=$begin.ToString('o');Seconds=[int]([datetime]::UtcNow-$begin).TotalSeconds;Log="$stem.out.log";ErrorLog="$stem.err.log";Note=$detail})
 Mark "Scan/$stem" $state $targets.Count "$result | Exit $code | $detail"
}
function Invoke-Triage {
 if($Mode -eq 'Evidence'){Note 'Evidence only: no malware scanner requested.';return}
 Note 'Scanner results require review. Defender exit 2 can indicate an error or an unresolved detection. Never infer absence of malware from exit 0.'
 Snapshot '09_Scan/WmiPersistence' {foreach($class in '__EventFilter','CommandLineEventConsumer','ActiveScriptEventConsumer','__FilterToConsumerBinding'){Get-CimInstance -Namespace root/subscription -ClassName $class | Select-Object @{n='Class';e={$_.CimClass.CimClassName}},Name,Query,ExecutablePath,CommandLineTemplate,Consumer,Filter}}
 Snapshot '09_Scan/ReviewLeads' {
  foreach($s in $services){if($s.PathName -match '(?i)\\(Temp|Users|Downloads|AppData|Public|Recycle[.]Bin)\\'){
   $lead=[pscustomobject]@{Type='Service in unusual path';Name=$s.Name;Evidence=$s.PathName};[void]$leads.Add($lead);$lead
  }}
  foreach($p in (Get-CimInstance Win32_Process)){
   if($p.ExecutablePath -match '(?i)\\(Temp|Downloads|Public|Desktop)\\'){
    $sha='Unreadable';try{if($p.ExecutablePath -match '^[a-z]:\\' -and (New-Object IO.DriveInfo ($p.ExecutablePath.Substring(0,1))).DriveType -eq 'Fixed'){$sha=Digest $p.ExecutablePath}}catch{$sha=$_.Exception.Message}
    $lead=[pscustomobject]@{Type='Process in unusual path';Name=$p.Name;Evidence="$($p.ExecutablePath) | PID $($p.ProcessId) | SHA256 $sha"};[void]$leads.Add($lead);$lead
   }
  }
 }
 $targets=@(Get-Targets | Sort-Object -Unique)
 if(!$targets.Count){throw 'No eligible targets.'}
 [IO.File]::WriteAllLines("$scanDir\Targets.txt",[string[]]$targets,(New-Object Text.UTF8Encoding($false)))
 Mark 'Scan plan' OK $targets.Count $Mode
 if($Engine -in 'ClamAV','Both' -or ($Engine -eq 'Auto' -and (Test-Path -LiteralPath "$base\Offline"))){
  try{$clam=Resolve-Clam;Invoke-Scanner 'ClamAV' $clam $targets}catch{Mark 'ClamAV' ERROR 0 $_.Exception.Message}
 }
 if($Engine -in 'Defender','Both','Auto'){
  try{$mp=Resolve-Defender;foreach($target in $targets){Invoke-Scanner 'Defender' $mp @($target)}}catch{Mark 'Defender' ERROR 0 $_.Exception.Message}
 }
 if(!$runs.Count){throw 'No scanner ran. Evidence collection only.'}
 $runs | Export-Csv -LiteralPath "$scanDir\Runs.csv" -NoTypeInformation -Encoding UTF8
 if($scanReview){Note 'PRIORITY: scanner output requires investigation. See 09_Scan and original scanner logs.'}
}
