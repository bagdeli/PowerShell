# Windows suite. Only use fresh private staging folders and the approved package inventory.
function Get-LocalKavoshRoot {
 $app=[Environment]::GetFolderPath('LocalApplicationData')
 if(!$app -or !(Test-LocalVolume $app)){throw 'A fixed local user profile is required for preparation. Use a connected Windows workstation.'}
 $dir=[IO.Directory]::CreateDirectory("$app\Kavosh\Kits")
 for($p=$dir;$p;$p=$p.Parent){if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Use a local user profile without links.'}}
 $dir.FullName
}
function Test-LocalVolume([string]$Path){
 return ($Path -match '^[A-Za-z]:\\' -and [io.driveinfo]::new($Path.Substring(0,1)).DriveType -eq 'Fixed')
}
function Test-FieldPath([string]$Relative){
 if($Relative.Length -gt 200 -or $Relative -notmatch '^[a-z0-9_][a-z0-9_ ./+-]*$' -or
    $Relative -match '(/\.|[. ]/|//|[. /]$|(^|/)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|/|$))' -or
    $Relative -match '^(Results|reports?|Backups?|Approval)/'){throw 'Invalid portable inventory path.'}
}
function Read-TransferIndex($Source,$Index,[string]$Destination){
 $ErrorActionPreference='Stop'
 $path=Join-Path $Source $Index
 $indexHash=(Get-FileHash -LiteralPath $path).Hash
 $rows=@(Import-Csv -LiteralPath $path -Encoding UTF8)
 if(!$rows.Count -or $rows.Count -gt 10000){throw 'Unexpected inventory size.'}
 $seen=@{}
 $verified=0
 try{
 foreach($row in $rows){
  if($script:DisplayJob){$script:DisplayJob.State.Files="Verified $verified/$($rows.Count) files"}
  $n=$row.Path
  Test-FieldPath $n
  if($n -eq $Index -or $seen.ContainsKey($n) -or $row.SHA256 -notmatch '^[a-f0-9]{64}$'){throw 'Invalid transfer inventory.'}
  $seen[$n]=$true
  $file=Get-Item -LiteralPath "$Source\$n" -Force
  if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw "Expected a regular file $n"}
  for($p=$file.Directory;$p -and $p.FullName.Length -ge $Source.Length;$p=$p.Parent){
   if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked input folder refused.'}
  }
  $check=$file.FullName
  if($Destination){
   $check="$Destination\$n"
   [void][io.directory]::CreateDirectory([io.path]::GetDirectoryName($check))
   [io.file]::Copy($file.FullName,$check,$false)
  }
  if((Get-FileHash -LiteralPath $check).Hash -ne $row.SHA256){throw "Transfer verification failed for $n"}
  $verified++
 }
 }finally{if($script:DisplayJob){$script:DisplayJob.State.Files=$null}
 }
 foreach($n in 'Invoke-Kavosh.ps1','Start Kavosh.cmd','Tool.json','Update-Kavosh.ps1','ScannerTools.ps1','Modules/Portable.ps1'){
  if(!$seen[$n]){throw "Missing program file $n"}
 }
 if($Index -eq 'Field.csv'){
  foreach($n in 'Package.csv','Offline/Files.csv','Offline/ClamAV/clamscan.exe','Optional/Microsoft/msert.exe','Optional/Microsoft/mpam-fe.exe','Optional/Microsoft/autorunsc64.exe'){
   if(!$seen[$n]){throw "Missing kit file $n"}
  }
 }
 if($Destination){
  [io.file]::Copy($path,"$Destination\$Index",$false)
  if((Get-FileHash -LiteralPath "$Destination\$Index").Hash -ne $indexHash){throw 'Transfer inventory changed.'}
 }
}
function Get-LocalSuite($Source){
 if(Test-LocalVolume $Source){return $Source}
 $homeDir=Get-LocalKavoshRoot
 $idx=if(Test-Path -LiteralPath "$Source\Field.csv"){'Field.csv'}else{'Package.csv'}
 $key=(Get-FileHash -LiteralPath "$Source\$idx").Hash.Substring(0,16)
 $local="$homeDir\Local-$key"
 if(Test-Path -LiteralPath $local){
  if((Get-FileHash -LiteralPath "$local\$idx").Hash -ne (Get-FileHash -LiteralPath "$Source\$idx").Hash){throw 'Local inventory changed. Use a fresh private folder.'}
  Read-TransferIndex $local $idx
 }else{
  Write-Host "Copying and verifying the program on a local disk. Destination $local"
  $temp=New-Item -ItemType Directory -Path "$homeDir\Copy-$([guid]::NewGuid().ToString('N'))"
  Read-TransferIndex $Source $idx $temp.FullName
  [io.directory]::Move($temp.FullName,$local)
 }
 Write-Host "Using local copy $local"
 if($idx -eq 'Package.csv'){Write-Host 'Only program files are staged from a plain release. Choose Prepare Offline on a connected PC to include tools.'}
 return $local
}
function Assert-PortableRoot($Root){
 if($Root -notmatch '^[A-Za-z]:\\' -or [io.driveinfo]::new($Root.Substring(0,1)).DriveType -notin 'Fixed','Removable'){throw 'Extract the suite on a writable local drive or USB drive.'}
 for($p=Get-Item -LiteralPath $Root -Force;$p;$p=$p.Parent){
  if($p -isnot [io.directoryinfo] -or ($p.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Use a local folder without links.'}
 }
}
function Get-FieldCode($Hash){
 return ($Hash.Substring(0,24) -replace '(.{6})(?=.)','$1-')
}
function Get-ApprovedCache($Root){
 $path="$Root\Ready"
 if(!(Test-Path -LiteralPath "$path\Field.csv")){return}
 Assert-PortableRoot $path
 $hash=(Get-FileHash -LiteralPath "$path\Field.csv").Hash
 $record=Join-Path (Get-KavoshTrustFolder) "Field-$hash.txt"
 if(![io.file]::Exists($record) -or [io.file]::ReadAllText($record).Trim() -ne $hash){return}
 Read-TransferIndex $path Field.csv
 if((Get-FileHash -LiteralPath "$path\Field.csv").Hash -ne $hash){throw 'Cache changed.'}
 return $path
}
function Get-RemoteMarker($Url){
 try{
  $r=[Net.HttpWebRequest]::Create($Url)
  $r.Method='HEAD'
  $r.Timeout=20000
  $r.Headers['Cache-Control']='no-cache'
  $response=$r.GetResponse()
  try{
   $tag=$response.Headers['ETag']
   if($response.ResponseUri.Scheme -eq 'https' -and [int]$response.StatusCode -eq 200 -and $tag -cmatch '^"[^"]+"$' -and $response.ContentLength -gt 0){
    return "$($response.ResponseUri.GetLeftPart([UriPartial]::Path))|$tag|$($response.ContentLength)"
   }
  }finally{$response.Close()}
 }catch{Write-Host 'No reliable remote marker. A verified download is required.'}
}
function Sync-MicrosoftFiles($Tools,$Cache,$Prior,$Markers,[switch]$Explorer,[string[]]$Selected){
 $links=[ordered]@{
  'autorunsc64.exe'='https://download.sysinternals.com/files/Autoruns.zip'
  'msert.exe'='https://go.microsoft.com/fwlink/?LinkID=212732'
  'mpam-fe.exe'='https://go.microsoft.com/fwlink/?LinkID=121721&arch=x64'
 }
 if($Explorer){$links=@{'procexp64.exe'='https://download.sysinternals.com/files/ProcessExplorer.zip'}}
 foreach($n in $links.Keys){
  $label='Refresh.'+$n
  Write-RunEvent START $label
  $keep=$Selected.Count -and $(if($Explorer){'ProcessExplorer' -notin $Selected}else{$n -notin $Selected})
  if($keep -and !$Cache){throw "No approved copy of $n. Select it for download."}
  if($keep){Write-Host "Not checking for $n updates. Using previously approved bytes."}
  $before=if($keep){$Prior.Markers.$n}else{Get-RemoteMarker $links[$n]}
  if($keep -or ($Cache -and $before -and $before -ceq $Prior.Markers.$n)){
   $folder='Microsoft'
   $files=@($n,"$n.json")
   if($Explorer){
    $folder=(Get-ChildItem -LiteralPath "$Cache\Optional" -Directory -Filter 'ProcessExplorer-*').Name
    $files=@($n,'Eula.txt')
   }elseif($n -eq 'autorunsc64.exe'){$files+='Eula.txt'}
   [void][io.directory]::CreateDirectory("$Tools\Optional\$folder")
   foreach($file in $files){[io.file]::Copy("$Cache\Optional\$folder\$file","$Tools\Optional\$folder\$file")}
   $Markers[$n]=$before
   Write-Host "Using verified copy of $n. Skipped downloads do not establish freshness."
   Write-RunEvent SKIP $label
  }else{
   if($Explorer){& "$Tools\Update-Kavosh.ps1" -Action ProcessExplorer | Out-Host}
   else{& "$Tools\ScannerTools.ps1" -Action Prepare -Only $n}
   Write-RunEvent DONE $label
   if($before -and $before -ceq (Get-RemoteMarker $links[$n])){$Markers[$n]=$before}
  }
 }
}
function Publish-PortableFolder($Root,$Job,[switch]$Fresh){
 $ErrorActionPreference='Stop'
 Assert-PortableRoot $Root
 $source="$Job\Ready"
 $hash=[io.file]::ReadAllText("$Job\Approval\Kavosh-Approval.txt").Trim()
 if($hash -notmatch '^[a-f0-9]{64}$' -or $hash -ne (Get-FileHash -LiteralPath "$source\Field.csv").Hash){throw 'Preparation receipt does not match the stored kit.'}
 $temp="$Root\Incoming-$([guid]::NewGuid().ToString('N'))"
 $target="$Root\Ready"
 if((Test-Path -LiteralPath "$Root\Field.csv") -or (Test-Path -LiteralPath "$Root\Results") -or (Test-Path -LiteralPath "$Root\Ready\Results")){
  throw 'Prepare from a clean top-level application folder. Keep case data private.'
 }
 if($Fresh -and [io.path]::GetPathRoot($source) -eq [io.path]::GetPathRoot($Root)){
  [io.directory]::Move($source,$temp)
 }else{
  [void][io.directory]::CreateDirectory($temp)
  Read-TransferIndex $source Field.csv $temp
 }
 if((Get-FileHash -LiteralPath "$temp\Field.csv").Hash -ne $hash){throw 'Copied inventory changed.'}
 $receipt=Join-Path (Get-KavoshTrustFolder) "Field-$hash.txt"
 [void][io.directory]::CreateDirectory((Split-Path $receipt -Parent))
 Assert-PortableRoot (Split-Path $receipt -Parent)
 if(![io.file]::Exists($receipt)){
  $f=[io.file]::Open($receipt,'CreateNew','Write','None')
  try{$bytes=[text.encoding]::ASCII.GetBytes($hash);$f.Write($bytes,0,$bytes.Length)}finally{$f.Dispose()}
 }
 if([io.file]::ReadAllText($receipt).Trim() -ne $hash){throw 'Invalid local trust record.'}
 $backup=$null
 if(Test-Path -LiteralPath $target){
  Assert-PortableRoot $target
  if(!(Test-Path -LiteralPath "$target\Field.csv") -or (Test-Path -LiteralPath "$target\Results") -or (Test-Path -LiteralPath "$target\Report") -or (Test-Path -LiteralPath "$target\Migration\DHCP\Backups")){throw 'Ready contains other data. Keep evidence private. Extract a clean suite folder.'}
  $parent=Split-Path $Root -Parent
  if(!$parent){throw 'Use an application subfolder, not the drive root.'}
  $backup="$parent\Kavosh-Previous-$([guid]::NewGuid().ToString('N'))"
  [io.directory]::Move($target,$backup)
 }
 try{[io.directory]::Move($temp,$target)}
 catch{if($backup -and !(Test-Path -LiteralPath $target)){[io.directory]::Move($backup,$target)};throw}
 if($backup){Write-Host "Previous kit kept at $backup. Outside the application folder."}
 try{
  $history=New-LogFolder $Root Updates
  if(Test-Path -LiteralPath "$target\Field.json"){[io.file]::Copy("$target\Field.json","$history\Inventory-$([guid]::NewGuid().ToString('N')).json")}
 }catch{Write-Warning 'Inventory history unavailable. See Ready\Field.json.'}
 Write-Host "READY | Transfer this complete application folder: $Root" -ForegroundColor Green
 Write-Host 'Keep a separate trusted record of this comparison code for first use on the server:'
 Write-Host (Get-FieldCode $hash) -ForegroundColor Cyan
 Write-Host 'Run Start Offline.cmd at the top level. Never transfer private cases or previous reports.'
}
function Import-LocalKit($Root){
 $last=Get-ChildItem -LiteralPath (Get-LocalKavoshRoot) -Directory | Where-Object {
  $_.Name -match '^\d{8}-\d{6}-[a-f0-9]{6}$' -and (Test-Path -LiteralPath "$($_.FullName)\Ready\Field.csv") -and (Test-Path -LiteralPath "$($_.FullName)\Approval\Kavosh-Approval.txt")
 }|Sort-Object Name -Descending|Select-Object -First 1
 if(!$last){throw 'No finished preparation found for this account. Wait for READY or use option 9.'}
 Write-Host "Importing completed local job $($last.Name). No network freshness check."
 Publish-PortableFolder $Root $last.FullName
}
function Complete-FieldKit($Program,$Tools,$Job,$Markers,$ReleaseHash){
 $ErrorActionPreference='Stop'
 . "$Tools\LogArchive.ps1"
 . "$Tools\ImageAudit.ps1"
 . "$Tools\Modules\Maintenance.ps1"
 . "$Tools\Modules\Trust.ps1"
 Read-TransferIndex $Program 'Package.csv'
 $receipt=Resolve-KavoshReceipt $Tools ''
 $clam=Get-VerifiedClam $Tools $receipt
 if($clam.Stale){throw 'ClamAV data is stale. Refresh before packaging.'}
 $microsoft="$Tools\Optional\Microsoft"
 $versions=[ordered]@{}
 foreach($name in 'autorunsc64.exe','msert.exe','mpam-fe.exe'){
  $file="$microsoft\$name"
  $versions[$name]=Confirm-MicrosoftTool $file
  $meta=Get-Content -LiteralPath "$file.json" -Raw|ConvertFrom-Json
  if($meta.Name -ne $name -or $meta.SHA256 -ne (Get-FileHash -LiteralPath $file).Hash){throw "Changed Microsoft file $name"}
 }
 $pe=@(Get-ChildItem -LiteralPath "$Tools\Optional" -Directory -Filter 'ProcessExplorer-*')
 if($pe.Count -ne 1){throw 'Expected one Process Explorer release.'}
 $exe=Get-Item -LiteralPath "$($pe[0].FullName)\procexp64.exe"
 $sig=Get-AuthenticodeSignature -LiteralPath $exe.FullName
 if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation,' -or $exe.VersionInfo.ProductName -ne 'Process Explorer' -or
    $pe[0].Name -ne ('ProcessExplorer-'+$exe.VersionInfo.ProductVersion+'-'+(Get-FileHash -LiteralPath $exe.FullName).Hash.Substring(0,12))){throw 'Process Explorer validation failed.'}
 $trust=Get-TrustFolder "$Tools\Optional\Trust"
 $lists=Read-TrustBundle $trust
 $optional="$Program\Optional"
 [void][io.directory]::CreateDirectory("$optional\Trust")
 [void][io.directory]::CreateDirectory("$optional\Microsoft")
 [void][io.directory]::CreateDirectory("$optional\$($pe[0].Name)")
 foreach($name in 'autorunsc64.exe','msert.exe','mpam-fe.exe','autorunsc64.exe.json','mpam-fe.exe.json','msert.exe.json','Eula.txt'){
  if($Tools -eq "$Job\Work"){[io.file]::Move("$microsoft\$name","$optional\Microsoft\$name")}else{[io.file]::Copy("$microsoft\$name","$optional\Microsoft\$name")}
 }
 foreach($name in 'procexp64.exe','Eula.txt'){[io.file]::Copy("$($pe[0].FullName)\$name","$optional\$($pe[0].Name)\$name")}
 Copy-Item -LiteralPath $trust -Destination "$optional\Trust" -Recurse
 if($Tools -eq "$Job\Work"){[io.directory]::Move("$Tools\Offline","$Program\Offline")}
 else{Copy-Item -LiteralPath "$Tools\Offline" -Destination "$Program\Offline" -Recurse}
 $copied=Get-VerifiedClam $Program $receipt
 if($copied.Stale){throw 'Stale ClamAV kit.'}
 foreach($n in 'autorunsc64.exe','msert.exe','mpam-fe.exe'){
  if((Get-FileHash -LiteralPath "$optional\Microsoft\$n").Hash -ne (Get-Content -LiteralPath "$optional\Microsoft\$n.json" -Raw|ConvertFrom-Json).SHA256){throw 'Microsoft transfer mismatch.'}
 }
 $tool=Get-Content -LiteralPath "$Program\Tool.json" -Raw | ConvertFrom-Json
 $info=[ordered]@{Markers=$Markers;ReleaseSHA256=$ReleaseHash;Version=$tool.Version;PreparedUTC=[datetime]::UtcNow.ToString('o');ClamAV=$clam.Version;DatabasePreparedUtc=$clam.Prepared;Microsoft=$versions;ProcessExplorer=$exe.VersionInfo.ProductVersion;TrustPreparedUtc=$lists.PreparedUtc}
 $info|ConvertTo-Json -Depth 4|Set-Content -LiteralPath "$Program\Field.json" -Encoding UTF8
 $files=@(Get-ChildItem -LiteralPath $Program -Force -Recurse -File)
 $files | ForEach-Object {
  $n=$_.FullName.Substring($Program.Length+1).Replace('\','/')
  Test-FieldPath $n
  if($_.Attributes -band [IO.FileAttributes]::ReparsePoint -or $n -match '\.(log|evtx|sha256)$'){throw "Unexpected private file $n"}
  [pscustomobject]@{Path=$n;SHA256=(Get-FileHash -LiteralPath $_.FullName).Hash}
 }|Export-Csv -LiteralPath "$Program\Field.csv" -NoTypeInformation -Encoding UTF8
 Read-TransferIndex $Program 'Field.csv'
 $digest=(Get-FileHash -LiteralPath "$Program\Field.csv").Hash
 [void][io.directory]::CreateDirectory("$Job\Approval")
 [io.file]::WriteAllText("$Job\Approval\Kavosh-Approval.txt",$digest)
 [io.directory]::Move($Program,"$Job\Ready")
}
function New-FieldKit($Source,[string[]]$Selected){
 if(!$Selected.Count){$Selected=@('Release','Catalog','ProcessExplorer','autorunsc64.exe','msert.exe','mpam-fe.exe','TrustLists','ClamAV')}
 $ErrorActionPreference='Stop'
 Assert-PortableRoot $Source
 if(Test-Path -LiteralPath "$Source\Field.csv"){throw 'Prepare from the top-level application folder.'}
 if((Test-Path -LiteralPath "$Source\Report") -or (Test-Path -LiteralPath "$Source\Migration\DHCP\Backups") -or (Test-Path -LiteralPath "$Source\Migration\DHCP\Reports")){
  Write-Warning 'Private reports or DHCP data may be present. Transfer only a clean kit without private reports or backups.'
 }
 if((Test-Path -LiteralPath "$Source\Results") -or (Test-Path -LiteralPath "$Source\Ready\Results")){throw 'This copy contains case evidence. Prepare from a clean application folder.'}
 . "$Source\ImageAudit.ps1"
 $cache=$null
 $prior=$null
 $markers=@{}
 try{
  $cache=Get-ApprovedCache $Source
  if($cache){
   . "$Source\LogArchive.ps1"
   $oldPin=(Import-Csv -LiteralPath "$cache\Field.csv"|Where-Object Path -eq 'Offline/Files.csv').SHA256
   [void](Get-VerifiedClam $cache $oldPin)
   [void](Save-KavoshReceipt $oldPin)
   $prior=[io.file]::ReadAllText("$cache\Field.json")|ConvertFrom-Json
  }
 }catch{$cache=$null;Write-Warning 'Cannot verify previous cache. Unchecked tools will not be downloaded.'}
 if(!$cache -and @('Release','ProcessExplorer','autorunsc64.exe','msert.exe','mpam-fe.exe','TrustLists','ClamAV'|Where-Object {$_ -notin $Selected}).Count){throw 'The approved cache is unavailable. Use the full kit on its preparation PC. No unchecked downloads were started.'}
 if($cache -and 'ClamAV' -notin $Selected -and (Get-VerifiedClam $cache $oldPin).Stale){throw 'Saved ClamAV definitions are too old. Select ClamAV before refreshing Ready.'}
 $markers['Requested']=$Selected
 $store=Get-LocalKavoshRoot
 if(![Environment]::Is64BitProcess -or [IO.DriveInfo]::new($store.Substring(0,1)).AvailableFreeSpace -lt 6GB){throw 'Use 64-bit Windows with at least 6 GiB free in the local profile.'}
 $job=(New-Item -ItemType Directory -Path "$store\$([datetime]::UtcNow.ToString('yyyyMMdd-HHmmss'))-$([guid]::NewGuid().ToString('N').Substring(0,6))").FullName
 $tools="$job\Work"
 Write-Host "Final application folder: $Source"
 Write-Host 'Using temporary local storage until verification succeeds.'
 Write-Host 'Ignore intermediate work paths. Wait for READY before moving this application folder.'
 Write-Host 'Large downloads can take several minutes per file. Keep this window open.'
 Write-Host 'Checking requested components only. No installation or scan of this computer.'
 Write-Host 'Microsoft terms: https://learn.microsoft.com/en-us/sysinternals/license-terms'
 [void][io.directory]::CreateDirectory($tools)
 Read-TransferIndex $Source 'Package.csv' $tools
 $tasks=[ordered]@{
  Catalog={if('Catalog' -in $Selected){Save-SecurityCatalog $Source}else{Write-Host 'Catalog unchanged.'}}
  Release={
   if('Release' -notin $Selected){
    if($prior.Version -notmatch '^\d+\.\d+\.\d+$' -or $prior.ReleaseSHA256 -notmatch '^[0-9a-f]{64}$'){throw 'Invalid cached release metadata.'}
    Read-TransferIndex $cache Package.csv "$job\KavoshSuite-$($prior.Version)"
    $markers['Suite']=$prior.ReleaseSHA256
    Write-Host "Release $($prior.Version) kept. No GitHub check."
    return
   }
   $current=& "$tools\Update-Kavosh.ps1" -Action Check
   if(!$current.SHA256 -or [version]$current.Available -lt [version]$current.Installed -or ($prior -and [version]$current.Available -lt [version]$prior.Version)){throw 'Missing release metadata or older version. Check GitHub.'}
   if($cache -and $current.SHA256 -and $current.SHA256 -eq $prior.ReleaseSHA256 -and $current.Available -eq $prior.Version){
    Read-TransferIndex $cache Package.csv "$job\KavoshSuite-$($current.Available)"
    Write-Host "Current suite $($current.Available) matches GitHub. Reusing verified files."
    Write-RunEvent SKIP Release
   }else{
    & "$tools\Update-Kavosh.ps1" -Action Install -FreshCopy -OutputRoot $job -ExpectedSha256 $current.SHA256 | Out-Host
   }
   $markers['Suite']=$current.SHA256
  }
  ProcessExplorer={Sync-MicrosoftFiles $tools $cache $prior $markers -Explorer -Selected $Selected}
  MicrosoftTools={Sync-MicrosoftFiles $tools $cache $prior $markers -Selected $Selected}
  TrustLists={
   if('TrustLists' -notin $Selected){Copy-ApprovedPart $cache $tools 'Optional/Trust';return}
   try{& "$tools\TrustTools.ps1" -Action Prepare}
   finally{
    foreach($log in Get-ChildItem -LiteralPath "$tools\Optional\Trust" -File -Filter '*.log' -ErrorAction SilentlyContinue){
     $folder=New-LogFolder $Source Trust
     [io.file]::Copy($log.FullName,"$folder\$($log.Name)",$false)
    }
   }
  }
  ClamAV={if('ClamAV' -notin $Selected){Copy-ApprovedPart $cache $tools 'Offline';return};& "$tools\Prepare-Offline.ps1" -SuitePreparation -ReuseFrom $cache}
 }
 $failed=@()
 $i=0
 foreach($step in $tasks.Keys){
  $i++
  if($script:DisplayJob){$script:DisplayJob.State.Units="Kit step $i of 7"}
  Write-Host "[$i/7] $step" -ForegroundColor Cyan
  Write-RunEvent START $step
  try{
   & $tasks[$step]
   Write-RunEvent DONE $step
   [io.file]::WriteAllText("$job\$step.ok",[datetime]::UtcNow.ToString('o'))
  }catch{
   Write-RunEvent ERROR $step $_
   $failed+=$step
   Write-Warning "$step failed. $($_.Exception.Message)"
  }
 }
 if($failed.Count){throw "Incomplete downloads: $($failed -join ', '). Freshness not confirmed. No new kit issued. Check connectivity, clock, disk space and vendor limits. Previous kits remain available."}
 $packages=@(Get-ChildItem -LiteralPath $job -Directory -Filter 'KavoshSuite-*')
 if($packages.Count -ne 1){throw 'Expected one verified release folder.'}
 Write-Host '[7/7] Validating and assembling a private offline kit...'
 if($script:DisplayJob){$script:DisplayJob.State.Units='Kit step 7 of 7'}
 Write-RunEvent START Assemble
 Complete-FieldKit $packages[0].FullName $tools $job $markers $markers.Suite
 Publish-PortableFolder $Source $job -Fresh
 if(Test-Path -LiteralPath "$job\Ready\Field.csv"){
  # Only discard generated staging files after promotion. Never touch imported or previous kits.
  try{
   $staged="$job\Ready"
   Assert-PortableRoot $staged
   $expected=[io.file]::ReadAllText("$job\Approval\Kavosh-Approval.txt")
   if((Get-FileHash -LiteralPath "$staged\Field.csv").Hash -ne $expected -or (Get-FileHash -LiteralPath "$Source\Ready\Field.csv").Hash -ne $expected){throw 'Changed staging manifest.'}
   $entries=@(Import-Csv -LiteralPath "$staged\Field.csv")
   foreach($entry in $entries){
    Test-FieldPath $entry.Path
    $path=[io.path]::GetFullPath("$staged\$($entry.Path)")
    if(!$path.StartsWith("$staged\",[StringComparison]::OrdinalIgnoreCase)){throw 'Invalid staging path.'}
    Assert-PortableRoot ([io.path]::GetDirectoryName($path))
    if((Get-Item -LiteralPath $path -Force).Attributes -band [io.fileattributes]::ReparsePoint){throw 'Linked staging file.'}
    [io.file]::Delete($path)
   }
   [io.file]::Delete("$staged\Field.csv")
  }catch{Write-Warning 'Some temporary staging files remain in the local profile.'}
 }
 if($script:DisplayJob){$script:DisplayJob.State.Units=''}
 Write-RunEvent DONE Assemble
}
function Confirm-FieldKit($Source,[string]$ApprovalFile){
 $ErrorActionPreference='Stop'
 if(!(Test-Path -LiteralPath "$Source\Field.csv" -PathType Leaf)){throw 'Use Start Offline.cmd from the Ready folder created by Prepare Offline.cmd.'}
 $hash=(Get-FileHash -LiteralPath "$Source\Field.csv").Hash
 $confirmed=$false
 $saved=Join-Path (Get-KavoshTrustFolder) "Field-$hash.txt"
 if(!$ApprovalFile -and (Test-Path -LiteralPath $saved -PathType Leaf)){$ApprovalFile=$saved}
 if(!$ApprovalFile){
  if($script:TraceFile){Write-RunEvent START Input}
  Write-Host "Kit code: $(Get-FieldCode $hash)"
  $answer=Read-Host 'Does this match the separate code from the trusted preparation PC? [Y = exact match / F = file / Enter = cancel]'
  if($answer -eq 'Y'){$confirmed=$true}
  elseif($answer -ne 'F'){throw 'Approval cancelled. No scan started.'}
 }
 if(!$ApprovalFile -and !$confirmed){
  Write-Host 'First use. Select Kavosh-Approval.txt received separately from the authorized preparation PC.'
  try{
   Add-Type -AssemblyName System.Windows.Forms
   $pick=New-Object Windows.Forms.OpenFileDialog
   $pick.Title='Select the separately delivered Kavosh approval file'
   $pick.Filter='Kavosh approval|Kavosh-Approval.txt|Text|*.txt'
   try{if($pick.ShowDialog() -eq 'OK'){$ApprovalFile=$pick.FileName}}finally{$pick.Dispose()}
  }catch{Write-Host 'File picker unavailable.'}
  if(!$ApprovalFile){$ApprovalFile=Read-Host 'Path to the trusted approval file [Enter to cancel]'}
 }
 if(!$confirmed){
 if(!$ApprovalFile){throw 'Approval cancelled. No scan started.'}
 $file=Get-Item -LiteralPath $ApprovalFile.Trim('"') -Force
 if($file.Length -gt 128 -or $file.FullName.StartsWith($Source.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or [io.file]::ReadAllText($file.FullName).Trim() -ne $hash){throw 'Missing, misplaced or mismatched approval. Obtain the correct receipt separately.'}
 }
 if($script:TraceFile){Write-RunEvent START Kit.Verify}
 Write-Host 'Checking the approved kit before scanning...'
 Read-TransferIndex $Source 'Field.csv'
 $pin=(Import-Csv -LiteralPath "$Source\Field.csv"|Where-Object Path -eq 'Offline/Files.csv').SHA256
 if(!$pin -or (Get-FileHash -LiteralPath "$Source\Field.csv").Hash -ne $hash){throw 'Kit changed during validation.'}
 $clam=Get-VerifiedClam $Source $pin
 if($clam.Stale){Write-Warning 'ClamAV was prepared more than 72 hours ago or the clock differs. Refresh the kit.'}
 [void](Save-KavoshReceipt $pin)
 if(!(Test-Path -LiteralPath $saved)){[io.file]::WriteAllText($saved,$hash)}
 return $pin
}
function Receive-KavoshCatalog([string]$Url,[string]$Marker,[string]$File){
 if(!$Marker){
  Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $File -MaximumRedirection 0 -TimeoutSec 3600
  return
 }
 $meta=$Marker.Split('|')
 $size=[long]$meta[-1]
 if($size -lt 1 -or $size -gt 4GB){throw 'Unexpected catalog size.'}
 $stream=[io.file]::Open($File,'CreateNew','Write','None')
 try{
  $block=New-Object byte[] 262144
  $failures=0
  while($stream.Position -lt $size){
   $pos=$stream.Position
   $end=[math]::Min([long]($size-1),[long]($pos+16MB-1))
   $r=[net.httpwebrequest]::Create($Url)
   $r.AllowAutoRedirect=$false
   $r.Timeout=90000
   $r.ReadWriteTimeout=90000
   $r.AddRange([long]$pos,[long]$end)
   $response=$null
   try{
    $response=$r.GetResponse()
    if($response.Headers['ETag'] -cne $meta[-2]){throw 'Catalog changed. Retry W.'}
    if([int]$response.StatusCode -eq 206){
     if($response.Headers['Content-Range'] -cne "bytes $pos-$end/$size"){throw 'Unexpected catalog range.'}
    }elseif($pos -eq 0 -and [int]$response.StatusCode -eq 200){$end=$size-1}
    else{throw 'Cannot resume catalog download. Retry W.'}
    if($response.ContentLength -ne ($end-$pos+1)){throw 'Unexpected transfer length.'}
    $inputStream=$response.GetResponseStream()
    while($stream.Position -le $end){
     $read=$inputStream.Read($block,0,$block.Length)
     if(!$read -or $stream.Position+$read -gt $end+1){throw 'Incomplete catalog response.'}
     $stream.Write($block,0,$read)
     if($script:DisplayJob){$script:DisplayJob.State.Units="Catalog $([math]::Floor(100*$stream.Position/$size))% | $([math]::Floor($stream.Position/1MB)) MiB"}
    }
    $failures=0
    Write-Host ('Microsoft offline catalog {0:P0}' -f ($stream.Position/$size))
   }catch{
    $failures++
    if($failures -ge 3){throw}
    Write-Host 'Catalog transfer interrupted. Retrying from the last received byte.'
    Start-Sleep -Seconds 2
   }finally{if($response){$response.Close()}}
  }
 }finally{$stream.Dispose();if($script:DisplayJob){$script:DisplayJob.State.Units=''}}
}
function Save-SecurityCatalog($Root){
 $ErrorActionPreference='Stop'
 Assert-PortableRoot $Root
 if(Test-Path -LiteralPath "$Root\Field.csv"){throw 'Run W from the top-level connected application folder.'}
 $url='https://catalog.s.download.windowsupdate.com/microsoftupdate/v6/wsusscan/wsusscn2.cab'
 $dir=[io.directory]::CreateDirectory("$Root\Catalog").FullName
 Assert-PortableRoot $dir
 $cab="$dir\wsusscn2.cab"
 $record="$cab.json"
 $temp="$dir\$([guid]::NewGuid().ToString('N')).cab"
 $ProgressPreference='SilentlyContinue'
 foreach($path in $cab,$record){
  if((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [io.fileattributes]::ReparsePoint)){throw 'Linked catalog path refused.'}
 }
 $before=Get-RemoteMarker $url
 if($before -and [io.file]::Exists($cab) -and [io.file]::Exists($record)){
  $old=$null
  try{$old=[io.file]::ReadAllText($record)|ConvertFrom-Json}catch{}
  if($old.Marker -ceq $before -and (Get-FileHash -LiteralPath $cab).Hash -eq $old.SHA256){
   $sign=Get-AuthenticodeSignature -LiteralPath $cab
   if($sign.Status -eq 'Valid' -and $sign.SignerCertificate.Subject -match 'O=Microsoft Corporation,'){
    if([datetimeoffset]$old.RetrievedUtc -gt [datetimeoffset]::UtcNow){throw 'Catalog retrieval time is in the future. Check the clock.'}
    $old|Add-Member NoteProperty LastVerifiedUtc ([datetime]::UtcNow.ToString('o')) -Force
    $refresh="$temp.json"
    try{
     [io.file]::WriteAllText($refresh,($old|ConvertTo-Json))
     [io.file]::Replace($refresh,$record,"$refresh.old")
    }finally{foreach($path in $refresh,"$refresh.old"){if([io.file]::Exists($path)){[io.file]::Delete($path)}}}
    Write-RunEvent SKIP Catalog
    Write-Host "Microsoft catalog matches. Reusing verified $cab"
    return
   }
  }
 }
 try{
  Write-RunEvent START Catalog
  Write-Host 'Downloading Microsoft offline security metadata. This can take several minutes. No patches are installed.'
  Receive-KavoshCatalog $url $before $temp
  Write-RunEvent START Catalog.Verify
  $sign=Get-AuthenticodeSignature -LiteralPath $temp
  if($sign.Status -ne 'Valid' -or $sign.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation,'){throw 'Microsoft catalog signature validation failed.'}
  $after=Get-RemoteMarker $url
  if($before -and $after -and $before -cne $after){throw 'Catalog changed during download. Retry.'}
  $marker=if($before -and $before -ceq $after){$before}
  if($marker -and (Get-Item -LiteralPath $temp).Length -ne [long]($marker.Split('|')[-1])){throw 'Catalog length mismatch.'}
  $hash=(Get-FileHash -LiteralPath $temp).Hash
  $data=[ordered]@{Source=$url;RetrievedUtc=[datetime]::UtcNow.ToString('o');LastVerifiedUtc=[datetime]::UtcNow.ToString('o');Marker=$marker;SHA256=$hash;Signer=$sign.SignerCertificate.Subject}
  [io.file]::WriteAllText("$temp.json",($data|ConvertTo-Json))
  foreach($suffix in '', '.json'){
   if([io.file]::Exists($cab+$suffix)){[io.file]::Replace($temp+$suffix,$cab+$suffix,($temp+$suffix+'.previous'))}
   else{[io.file]::Move($temp+$suffix,$cab+$suffix)}
  }
  Write-RunEvent DONE Catalog
  Write-Host "Verified $cab. Keep Catalog beside Start Kavosh.cmd. Use P for patches only, 0 for Quick or F for forensics."
 }finally{
  foreach($part in $temp,"$temp.json","$temp.previous","$temp.json.previous"){if([io.file]::Exists($part)){[io.file]::Delete($part)}}
 }
}
function Show-KavoshUpdates($Base,$Root=$Base){
 $ErrorActionPreference='Stop'
 while($true){
  if($script:DisplayJob){$script:DisplayJob.State.Paused=$true;$script:DisplayJob.State.Units=''}
  $route=Read-KavoshPage Updates $Root
  if($script:DisplayJob){$script:DisplayJob.State.Paused=$false}
  if($route){Write-RunEvent START Tools.Prepare;Write-RunEvent START ('Update.'+$route.Action)}
  if(!$route){return}
  $answer=$route.Key
  try{
   if($answer -eq 'S'){$selected=@(Read-DownloadChoices $Root);if($selected.Count){Start-DownloadSelection $Root $selected};continue}
   if($answer -eq 'W'){Save-SecurityCatalog $Root;continue}
   if($answer -notin 'A','I','1','2','3','4','5','6','7','8','9','C','R','Z'){Write-Host 'Invalid choice.';continue}
   if($answer -in '4','R' -and (Read-Host 'Change this computer using Windows servicing? [Y/N]') -ne 'Y'){continue}
   if($answer -in '2','3','7','C' -and (Test-Path -LiteralPath "$Base\Field.csv")){
    Write-Host 'This is a prepared kit. Use A on the preparation PC to create a fresh kit without changing the existing one.'
    continue
   }
   if(Test-Path -LiteralPath "$Root\Ready\Field.csv"){
    if($answer -in '2','3','7','C'){
     $parts=switch($answer){'2'{'ClamAV'} '3'{'ProcessExplorer'} '7'{'autorunsc64.exe';'msert.exe';'mpam-fe.exe'} 'C'{'TrustLists'}}
     Start-DownloadSelection $Root @($parts)
     continue
    }
    if($answer -in '5','6','8','Z'){
     . "$Root\ImageAudit.ps1"
     . "$Root\LogArchive.ps1"
     $prepared=Get-LocalSuite "$Root\Ready"
     [void](Confirm-FieldKit $prepared '')
     if($answer -eq '5'){Save-CheckReport $Root Tools {& "$prepared\Update-Kavosh.ps1" -Action ShowPrerequisites | Out-String -Width 200}}
     if($answer -eq '6'){& "$prepared\Update-Kavosh.ps1" -Action OpenProcessExplorer}
     if($answer -eq '8'){& "$prepared\ScannerTools.ps1" -Action SafetyScanner}
     if($answer -eq 'Z'){& "$prepared\Export-TrustKit.ps1"}
     continue
    }
   }
   switch($answer){
    'A' {New-FieldKit $Root}
    'I' {Import-LocalKit $Root}
    '1' {
     $status=@{}
     Save-CheckReport $Root Updates {
      $status.Info=& "$Base\Update-Kavosh.ps1" -Action Check
      $status.Info|Format-List|Out-String -Width 200
     }
     $info=$status.Info
     if($info.UpdateAvailable -and (Read-Host 'Refresh the complete kit in this folder? [Y/N]') -eq 'Y'){New-FieldKit $Root}
    }
    '2' {& "$Base\Update-Kavosh.ps1" -Action ClamAV}
    '3' {& "$Base\Update-Kavosh.ps1" -Action ProcessExplorer | Out-Host}
    '4' {& "$Base\Update-Kavosh.ps1" -Action Defender | Out-Host}
    '5' {Save-CheckReport $Root Tools {& "$Base\Update-Kavosh.ps1" -Action ShowPrerequisites | Out-String -Width 200}}
    '6' {& "$Base\Update-Kavosh.ps1" -Action OpenProcessExplorer}
    '7' {& "$Base\ScannerTools.ps1" -Action Prepare}
    '8' {& "$Base\ScannerTools.ps1" -Action SafetyScanner}
    '9' {& "$Base\Start VMware Review.cmd" -CheckPrerequisites}
    'C' {& "$Base\TrustTools.ps1" -Action Prepare}
    'R' {& "$Base\Update-Kavosh.ps1" -Action RSAT}
    'Z' {& "$Base\Export-TrustKit.ps1"}
   }
  }catch{
   Write-RunEvent ERROR Update $_
   Write-Host "Update operation failed. $($_.Exception.Message)" -ForegroundColor Yellow
   Write-Host 'You can retry, choose A for a clean local kit or press B to go back.'
  }
 }
}
