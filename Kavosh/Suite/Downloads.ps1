function Get-DownloadChoices {
 [ordered]@{
  Release='Kavosh release from GitHub'
  Catalog='Microsoft offline patch catalog'
  ProcessExplorer='Process Explorer x64'
  'autorunsc64.exe'='Autorunsc x64'
  'msert.exe'='Microsoft Safety Scanner x64'
  'mpam-fe.exe'='Microsoft Defender intelligence x64'
  TrustLists='Trusted and disallowed root lists'
  ClamAV='ClamAV engine and signatures'
  WMF2012='WMF 5.1 for Server 2012 x64 only (KB3191565)'
  WMF2012R2='WMF 5.1 for Server 2012 R2 x64 only (KB3191564)'
 }
}
function Read-DownloadChoices($Root){
 $items=Get-DownloadChoices
 $keys=@($items.Keys);$on=@{}
 foreach($key in $keys){$on[$key]=$key -notlike 'WMF*'}
 $prior=$null
 try{$prior=[io.file]::ReadAllText("$Root\Ready\Field.json")|ConvertFrom-Json}catch{}
 Write-Host 'Use numbers to toggle checkboxes. Unchecked items do not contact their download source.'
 Write-Host 'Full Ready needs all core tools. With a trusted Ready, unchecked files are reused after verification.'
 Write-Host 'Without Ready, a partial set is stored separately and is not a complete kit. Installers are never run.'
 if($prior){Write-Host "Last kit (verify before reuse): $($prior.Version) / $($prior.PreparedUTC) / ClamAV prepared $($prior.DatabasePreparedUtc)"}
 while($true){
  for($i=0;$i -lt $keys.Count;$i++){
   $key=$keys[$i];$mark=if($on[$key]){'X'}else{' '}
   Write-Host (' {0,2} [{1}] {2}' -f ($i+1),$mark,$items[$key])
  }
  $answer=Read-Host 'Toggle numbers (e.g. 6,8), A standard kit, N none, S start, B back'
  if(!$answer -or $answer -eq 'B'){return}
  if($answer -eq 'S'){
   $selected=@($keys|Where-Object {$on[$_]})
   if($selected.Count){return $selected}
   Write-Host 'Select at least one item.';continue
  }
  if($answer -in 'N','A'){foreach($key in $keys){$on[$key]=$answer -eq 'A' -and $key -notlike 'WMF*'};continue}
  if($answer -notmatch '^\s*(10|[1-9])(\s*,\s*(10|[1-9]))*\s*$'){Write-Host 'Use numbers 1-10.';continue}
  foreach($token in ($answer.Split(',')|Select-Object -Unique)){$key=$keys[[int]$token-1];$on[$key]=!$on[$key]}
 }
}
function Test-WmfFile($Path,$Bytes){
 $f=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
 if($f.Attributes -band [IO.FileAttributes]::ReparsePoint -or $f.Length -ne $Bytes){throw 'Unexpected WMF file type or length.'}
 $sig=Get-AuthenticodeSignature -LiteralPath $Path
 if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation,'){throw 'Microsoft signature could not be verified. Use the official download center and contact IT.'}
}
function Save-WmfPackage($Root,[ValidateSet('WMF2012','WMF2012R2')]$Target){
 $ErrorActionPreference='Stop'
 Assert-PortableRoot $Root
 $name='W2K12-KB3191565-x64.msu';$bytes=21585220
 if($Target -eq 'WMF2012R2'){$name='Win8.1AndW2K12R2-KB3191564-x64.msu';$bytes=19878906}
 $dir=$Root
 foreach($n in 'Prerequisites','WMF51'){$dir=Join-Path $dir $n;[void][io.directory]::CreateDirectory($dir);Assert-PortableRoot $dir}
 $url="https://download.microsoft.com/download/6/f/5/6f5ff66c-6775-42b0-86c4-47d41f2da187/$name"
 $file="$dir\$name"
 if(!(Test-Path -LiteralPath $file)){
  $temp="$dir\$([guid]::NewGuid().ToString('N')).msu"
  try{
   Write-Host "Downloading $name. This does not install WMF."
   if($PSVersionTable.PSEdition -eq 'Desktop'){[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12}
   Invoke-WebRequest -Uri $url -UseBasicParsing -OutFile $temp -MaximumRedirection 0 -TimeoutSec 180
   Test-WmfFile $temp $bytes
   [IO.File]::Move($temp,$file)
  }finally{if([io.file]::Exists($temp)){[io.file]::Delete($temp)}}
 }
 Test-WmfFile $file $bytes
 $hash=(Get-FileHash -LiteralPath $file).Hash
 Write-Host "Verified $file | SHA256 $hash"
 Write-Host 'Check OS and role compatibility with IT before manual installation. Reboot may be required.'
}
function Copy-ApprovedPart($Cache,$Tools,$Part){
 if(!$Cache){throw "No approved cache for $Part. Select it for download on the preparation PC."}
 $rows=@(Import-Csv -LiteralPath "$Cache\Field.csv"|Where-Object {$_.Path.StartsWith($Part+'/',[StringComparison]::OrdinalIgnoreCase)})
 if(!$rows.Count){throw "No saved data for $Part."}
 foreach($row in $rows){
  Test-FieldPath $row.Path
  $source=Get-Item -LiteralPath "$Cache\$($row.Path)" -Force
  Assert-PortableRoot $source.Directory.FullName
  if($source.Attributes -band [io.fileattributes]::ReparsePoint){throw 'Linked cache file refused.'}
  $dest="$Tools\$($row.Path)"
  [void][io.directory]::CreateDirectory([io.path]::GetDirectoryName($dest))
  [io.file]::Copy($source.FullName,$dest,$false)
  if((Get-FileHash -LiteralPath $dest).Hash -ne $row.SHA256){throw "Changed cached file in $Part."}
 }
 Write-Host "Skipped download. Reused verified $Part without checking for updates."
}
function Start-DownloadSelection($Root,[string[]]$Selected){
 $ErrorActionPreference='Stop'
 if(!$Selected.Count){return}
 if(Test-Path -LiteralPath "$Root\Field.csv"){throw 'Select the top-level Kavosh folder, not Ready.'}
 Assert-PortableRoot $Root
 $failed=@()
 foreach($target in 'WMF2012','WMF2012R2'){
  if($target -in $Selected){
   try{Save-WmfPackage $Root $target}catch{$failed+=$target;Write-Warning "$target unavailable. $($_.Exception.Message) See https://www.microsoft.com/en-us/download/details.aspx?id=54616"}
  }
 }
 $keys=@((Get-DownloadChoices).Keys|Where-Object {$_ -notlike 'WMF*' -and $_ -ne 'Catalog'})
 $parts=@($keys|Where-Object {$_ -in $Selected})
 if($parts.Count -and ($parts.Count -eq $keys.Count -or (Test-Path -LiteralPath "$Root\Ready\Field.csv"))){
  New-FieldKit $Root $Selected
 }else{
  if('Catalog' -in $Selected){Save-SecurityCatalog $Root}
  if($parts.Count){
   $raw="$Root\Downloads"
   [void][io.directory]::CreateDirectory($raw);Assert-PortableRoot $raw
   $dir=Join-Path $raw ([guid]::NewGuid().ToString('N'))
   [void][io.directory]::CreateDirectory($dir)
   Write-Host "Individual downloads only. Ready is unchanged. Folder: $dir"
   Read-TransferIndex $Root Package.csv $dir
   foreach($part in $parts){
    try{
     switch($part){
      Release {& "$dir\Update-Kavosh.ps1" -Action Install -FreshCopy -OutputRoot $dir|Out-Host}
      ClamAV {& "$dir\Prepare-Offline.ps1" -SuitePreparation|Out-Host}
      TrustLists {& "$dir\TrustTools.ps1" -Action Prepare|Out-Host}
      ProcessExplorer {& "$dir\Update-Kavosh.ps1" -Action ProcessExplorer|Out-Host}
      default {& "$dir\ScannerTools.ps1" -Action Prepare -Only $part|Out-Host}
     }
    }catch{$failed+=$part;Write-Warning "$part failed. $($_.Exception.Message)"}
   }
  }
 }
 if($failed.Count){throw "Some selected downloads failed: $($failed -join ', '). No installer was run."}
}
