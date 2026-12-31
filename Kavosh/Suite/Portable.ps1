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
    $Relative -match '^(Results|reports|Backup|Approval)/'){throw 'Invalid portable inventory path.'}
}
function Read-TransferIndex($Source,$Index,[string]$Destination){
 $ErrorActionPreference='Stop'
 $path=Join-Path $Source $Index
 $indexHash=(Get-FileHash -LiteralPath $path).Hash
 $rows=@(Import-Csv -LiteralPath $path -Encoding UTF8)
 if(!$rows.Count -or $rows.Count -gt 10000){throw 'Unexpected inventory size.'}
 $seen=@{}
 foreach($row in $rows){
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
function Complete-FieldKit($Program,$Tools,$Job){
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
 $info=[ordered]@{Version=$tool.Version;PreparedUTC=[datetime]::UtcNow.ToString('o');ClamAV=$clam.Version;DatabasePreparedUtc=$clam.Prepared;Microsoft=$versions;ProcessExplorer=$exe.VersionInfo.ProductVersion;TrustPreparedUtc=$lists.PreparedUtc}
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
 Write-Host "READY | Copy this entire folder to the server: $Job\Ready" -ForegroundColor Green
 Write-Host "Send the approval file separately through a trusted channel: $Job\Approval\Kavosh-Approval.txt"
 Write-Host 'On the server run Start Offline.cmd. No incident records or previous scans are included.'
 Write-Host 'Only transfer Ready. Keep Work and approval records on this preparation PC.'
}
function New-FieldKit($Source){
 $ErrorActionPreference='Stop'
 $store=Get-LocalKavoshRoot
 if(![Environment]::Is64BitProcess -or [IO.DriveInfo]::new($store.Substring(0,1)).AvailableFreeSpace -lt 6GB){throw 'Use 64-bit Windows with at least 6 GiB free in the local profile.'}
 $job=(New-Item -ItemType Directory -Path "$store\$([datetime]::UtcNow.ToString('yyyyMMdd-HHmmss'))-$([guid]::NewGuid().ToString('N').Substring(0,6))").FullName
 $tools="$job\Work"
 Write-Host "Private local workspace: $job"
 Write-Host 'Large downloads can take several minutes per file. Keep this window open.'
 Write-Host 'Downloading the suite, Microsoft utilities, CTLs and ClamAV. No installation or scan of this computer.'
 Write-Host 'Microsoft terms: https://learn.microsoft.com/en-us/sysinternals/license-terms'
 [void][io.directory]::CreateDirectory($tools)
 Read-TransferIndex $Source 'Package.csv' $tools
 $tasks=[ordered]@{
  Release={& "$tools\Update-Kavosh.ps1" -Action Install -FreshCopy -OutputRoot $job | Out-Host}
  ProcessExplorer={& "$tools\Update-Kavosh.ps1" -Action ProcessExplorer | Out-Host}
  MicrosoftTools={& "$tools\ScannerTools.ps1" -Action Prepare}
  TrustLists={& "$tools\TrustTools.ps1" -Action Prepare}
  ClamAV={& "$tools\Update-Kavosh.ps1" -Action ClamAV}
 }
 $failed=@()
 $i=0
 foreach($step in $tasks.Keys){
  $i++
  Write-Host "[$i/6] $step" -ForegroundColor Cyan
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
 if($failed.Count){throw "Incomplete downloads: $($failed -join ', '). No Ready folder issued. Check connectivity, clock, disk space and vendor limits. Previous kits remain available."}
 $packages=@(Get-ChildItem -LiteralPath $job -Directory -Filter 'KavoshSuite-*')
 if($packages.Count -ne 1){throw 'Expected one verified release folder.'}
 Write-Host '[6/6] Validating and assembling a private offline kit...'
 Write-RunEvent START Assemble
 Complete-FieldKit $packages[0].FullName $tools $job
 Write-RunEvent DONE Assemble

}
function Confirm-FieldKit($Source,[string]$ApprovalFile){
 $ErrorActionPreference='Stop'
 if(!(Test-Path -LiteralPath "$Source\Field.csv" -PathType Leaf)){throw 'Use Start Offline.cmd from the Ready folder created by Prepare Offline.cmd.'}
 $hash=(Get-FileHash -LiteralPath "$Source\Field.csv").Hash
 $saved=Join-Path (Get-KavoshTrustFolder) "Field-$hash.txt"
 if(!$ApprovalFile -and (Test-Path -LiteralPath $saved -PathType Leaf)){$ApprovalFile=$saved}
 if(!$ApprovalFile){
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
 if(!$ApprovalFile){throw 'Approval cancelled. No scan started.'}
 $file=Get-Item -LiteralPath $ApprovalFile.Trim('"') -Force
 if($file.Length -gt 128 -or $file.FullName.StartsWith($Source.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or [io.file]::ReadAllText($file.FullName).Trim() -ne $hash){throw 'Missing, misplaced or mismatched approval. Obtain the correct receipt separately.'}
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
function Show-KavoshUpdates($Base){
 $ErrorActionPreference='Stop'
 while($true){
  Write-Host ''
  Write-Host 'Kavosh | Updates and offline tools' -ForegroundColor Cyan
  Write-Host 'A  Prepare ALL portable tools and the latest suite in one local Ready folder'
  Write-Host '1  Check / install a new suite copy      2  Refresh ClamAV'
  Write-Host '3  Download Process Explorer            4  Update local Defender signatures'
  Write-Host '5  Show prerequisites                   6  Open Process Explorer'
  Write-Host '7  Download Microsoft scanners          8  Open Safety Scanner'
  Write-Host '9  VMware requirements                  C  Download trusted and disallowed lists'
  Write-Host 'R  Install optional RSAT locally        Z  Export CA-only ZIP'
  Write-Host 'B  Back to previous menu                Q  Leave updates'
  $answer=Read-Host 'Choose A, 1-9, C, R or Z [Enter = Back]'
  if(!$answer -or $answer -in 'B','Q'){return}
  try{
   if($answer -notin 'A','1','2','3','4','5','6','7','8','9','C','R','Z'){Write-Host 'Invalid choice.';continue}
   if($answer -in '4','R' -and (Read-Host 'Change this computer using Windows servicing? [Y/N]') -ne 'Y'){continue}
   if($answer -in '2','3','7','C' -and (Test-Path -LiteralPath "$Base\Field.csv")){
    Write-Host 'This is a prepared kit. Use A on the preparation PC to create a fresh kit without changing the existing one.'
    continue
   }
   switch($answer){
    'A' {New-FieldKit $Base}
    '1' {
     $info=& "$Base\Update-Kavosh.ps1" -Action Check
     $info|Format-List|Out-Host
     if($info.UpdateAvailable -and (Read-Host 'Install separately in the local Kits folder? [Y/N]') -eq 'Y'){
      & "$Base\Update-Kavosh.ps1" -Action Install -OutputRoot (Get-LocalKavoshRoot) | Out-Host
     }
    }
    '2' {& "$Base\Update-Kavosh.ps1" -Action ClamAV}
    '3' {& "$Base\Update-Kavosh.ps1" -Action ProcessExplorer | Out-Host}
    '4' {& "$Base\Update-Kavosh.ps1" -Action Defender | Out-Host}
    '5' {& "$Base\Update-Kavosh.ps1" -Action ShowPrerequisites | Out-Host}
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
