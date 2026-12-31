#requires -Version 5.1
# Run on a clean, connected Windows x64 workstation only. No elevation needed.
[CmdletBinding()]
param([switch]$SuitePreparation,[string]$ReuseFrom,[switch]$IncludeMicrosoftTools,[switch]$Refresh,[ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if(-not [Environment]::Is64BitProcess -or $PSScriptRoot -notmatch '^[A-Za-z]:\\' -or
   [IO.DriveInfo]::new($PSScriptRoot.Substring(0,1)).DriveType -ne 'Fixed'){throw 'Use a local fixed drive and 64-bit Windows PowerShell.'}
for($p=Get-Item -LiteralPath $PSScriptRoot; $p; $p=$p.Parent){
 if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Use a local directory without links.'}
}
$kit=Join-Path $PSScriptRoot 'Offline'
if(Test-Path -LiteralPath "$PSScriptRoot\Results"){throw 'Prepare on a clean workstation using a separate copy without Results.'}
if(Test-Path -LiteralPath $kit){
 if(!$Refresh){throw 'Existing kit. Use -Refresh on a clean maintenance copy.'}
 if(((Get-Item -LiteralPath $kit -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    !(Test-Path -LiteralPath "$kit\Files.csv" -PathType Leaf) -or !(Test-Path -LiteralPath "$kit\Source.json" -PathType Leaf)){
    throw 'Existing Offline is not a regular kit. No changes made.'
 }
}
$leaf='.kirp-'+[guid]::NewGuid().ToString('N')
$work=(New-Item -Path (Join-Path $PSScriptRoot $leaf) -ItemType Directory).FullName
$stage=Join-Path $work 'stage'
$previousTls=[Net.ServicePointManager]::SecurityProtocol
try{
 if($PSVersionTable.PSEdition -eq 'Desktop'){[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12}
 $rel=Invoke-RestMethod 'https://api.github.com/repos/Cisco-Talos/clamav/releases/latest' -Headers @{'User-Agent'='KIRP-Offline-Builder'} -TimeoutSec 30 -MaximumRedirection 0
 $asset=@($rel.assets | Where-Object {$_.name -match '^clamav-[0-9.]+\.win\.x64\.zip$'})
 if($asset.Count -ne 1 -or $asset[0].digest -notmatch '^sha256:[a-f0-9]{64}$'){throw 'No unique x64 ZIP with GitHub SHA-256. Check Cisco release manually.'}
 if($ExpectedSha256 -and ('sha256:'+$ExpectedSha256) -ne $asset[0].digest){throw 'ClamAV digest differs from approved release.'}
 $url=$asset[0].browser_download_url
 if($url -notmatch '^https://github.com/Cisco-Talos/clamav/releases/download/clamav-[0-9.]+/clamav-[0-9.]+\.win\.x64\.zip$'){throw 'Unexpected download URL.'}
 $bin=$null
 if($ReuseFrom){
  . "$PSScriptRoot\LogArchive.ps1"
  . "$PSScriptRoot\ImageAudit.ps1"
  $prior=Get-VerifiedClam $ReuseFrom ''
  $old=[io.file]::ReadAllText("$ReuseFrom\Offline\Source.json")|ConvertFrom-Json
  if($old.Digest -eq $asset[0].digest -and $old.Release -ceq $url){
   Copy-Item -LiteralPath "$ReuseFrom\Offline" -Destination "$work\Offline" -Recurse
   [void](Get-VerifiedClam $work $prior.Receipt)
   $bin="$work\Offline\ClamAV"
   Write-Host 'ClamAV engine matches GitHub. Reusing verified files and checking database updates.'
  }
 }
 if(!$bin){
 Write-Host "Downloading $url"; $zip="$work\release.zip"
 Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip -TimeoutSec 1200
 if((Get-Item -LiteralPath $zip).Length -ne $asset[0].size -or ('sha256:'+(Get-FileHash -LiteralPath $zip).Hash) -ne $asset[0].digest){throw 'ClamAV release digest mismatch.'}
 Expand-Archive -LiteralPath $zip -DestinationPath "$work\unpacked"
 $exe=@(Get-ChildItem -LiteralPath "$work\unpacked" -Filter clamscan.exe -File -Recurse)
 if($exe.Count -ne 1){throw 'Unexpected release layout.'}
 $bin=$exe[0].DirectoryName
 }
 $db="$bin\database";[void][IO.Directory]::CreateDirectory($db)
 [IO.File]::WriteAllText("$work\fresh.conf","DatabaseMirror database.clamav.net`r`n")
 Push-Location -LiteralPath $bin
 try{
  & "$bin\freshclam.exe" "--config-file=$work\fresh.conf" "--datadir=$db"
  if($LASTEXITCODE -notin 0,1){throw "FreshClam failed: $LASTEXITCODE. Check connectivity and rate limits."}
  foreach($dbName in 'daily','main'){if(!(Test-Path "$db\$dbName.c[lv]d")){throw "Missing $dbName database."}}
  $version=& "$bin\clamscan.exe" "--database=$db" '--version'
  if($LASTEXITCODE){throw 'ClamAV version check failed.'}
  & "$bin\clamscan.exe" "--database=$db" "$work\fresh.conf"
  if($LASTEXITCODE){throw 'ClamAV database smoke test failed.'}
 }finally{Pop-Location}
 [void][IO.Directory]::CreateDirectory($stage)
 Copy-Item -LiteralPath $bin -Destination "$stage\ClamAV" -Recurse
 if($IncludeMicrosoftTools){
  foreach($pair in @{'msert.exe'=212732;'mpam-fe.exe'=121721}.GetEnumerator()){
   $out=Join-Path $stage $pair.Key
   Invoke-WebRequest -UseBasicParsing -Uri ('https://go.microsoft.com/fwlink/?LinkID='+$pair.Value+'&arch=x64') -OutFile $out
   $sign=Get-AuthenticodeSignature -LiteralPath $out
   if($sign.Status -ne 'Valid' -or $sign.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation,'){throw "Invalid Microsoft signature: $out"}
  }
 }
 [pscustomobject]@{PreparedUTC=[datetime]::UtcNow.ToString('o');Release=$url;Digest=$asset[0].digest;Scanner=($version -join ' ')} | ConvertTo-Json | Set-Content -LiteralPath "$stage\Source.json" -Encoding UTF8
 Get-ChildItem -LiteralPath $stage -File -Recurse -Force | ForEach-Object {
  [pscustomobject]@{Path=$_.FullName.Substring($stage.Length+1);SHA256=(Get-FileHash -LiteralPath $_.FullName).Hash}
 } | Export-Csv -LiteralPath "$work\Files.csv" -Encoding UTF8 -NoTypeInformation
 Copy-Item -LiteralPath "$work\Files.csv" -Destination "$stage\Files.csv"
 $receipt=(Get-FileHash -LiteralPath "$stage\Files.csv").Hash
 . "$PSScriptRoot\ImageAudit.ps1"
 $savedReceipt=Save-KavoshReceipt $receipt
 $backup=$null
 if(Test-Path -LiteralPath $kit){
  if(!$Refresh){throw 'Unexpected kit during preparation.'}
  $backup=Join-Path $PSScriptRoot ('Offline.previous-'+[guid]::NewGuid().ToString('N'))
  [IO.Directory]::Move($kit,$backup)
  Write-Host "Previous kit retained at $backup"
 }
 try{[IO.Directory]::Move($stage,$kit)}
 catch{if($backup -and !(Test-Path -LiteralPath $kit)){[IO.Directory]::Move($backup,$kit)};throw}
 Write-Host "ClamAV ready: $kit"
 if(!$SuitePreparation){
 Write-Host "Trusted preparation record saved automatically: $savedReceipt"
 Write-Host 'For another PC, deliver this record separately to %LOCALAPPDATA%\Kavosh\Trust for the account running the tool.'
 }
}finally{
 [Net.ServicePointManager]::SecurityProtocol=$previousTls
 $check=Get-Item -LiteralPath $work -Force
 if($check.Name -eq $leaf -and $check.Parent.FullName -eq $PSScriptRoot -and !($check.Attributes -band [IO.FileAttributes]::ReparsePoint)){
  Remove-Item -LiteralPath $check.FullName -Recurse -Force
 }
}
