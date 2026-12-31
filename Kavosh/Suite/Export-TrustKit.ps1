#requires -Version 5.1
# Private offline transfer. Never recurse through working directories.
$ErrorActionPreference='Stop'
if($env:KAVOSH_SUPPORT_RUN -and (Test-Path -LiteralPath "$PSScriptRoot\Diagnostics.ps1")){
 . "$PSScriptRoot\Diagnostics.ps1"
 Start-RunTrace -Child
}
try{
if($script:TraceFile){Write-RunEvent START ExportKit}

$base=$PSScriptRoot
. "$base\Modules\Suite.ps1"
. "$base\Modules\Trust.ps1"
Test-SuiteFiles $base
$source=Get-TrustFolder "$base\Optional\Trust"
if(!$source){throw 'Use Update.cmd C first.'}
$snapshot=Read-TrustBundle $source
$stamp=Split-Path $source -Leaf
$meta=Get-Content -LiteralPath "$base\Tool.json" -Raw|ConvertFrom-Json
$prefix="KavoshSuite-$($meta.Version)"
$zipPath="$base\$prefix-Trust-$stamp.zip"
if(Test-Path -LiteralPath $zipPath){throw 'Archive already exists. Move it before exporting again.'}
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.IO.Compression
$pending=$zipPath+'.'+[guid]::NewGuid().ToString('N')+'.partial'
$zip=[io.compression.zipfile]::Open($pending,[io.compression.ziparchivemode]::Create)
try{
 $files=@((Import-Csv -LiteralPath "$base\Package.csv").Path)+@('Package.csv')
 foreach($item in Get-ChildItem -LiteralPath $source -Force){
  $files+="Optional/Trust/$stamp/$($item.Name)"
 }
 foreach($name in $files){
  if($name -notmatch '^(?:[a-z0-9_-]+/)*[a-z0-9_-][a-z0-9_. -]*$' -or $name -match '^(Results|Offline|reports|Backup)/'){throw 'Invalid kit member.'}
  [void][io.compression.zipfileextensions]::CreateEntryFromFile($zip,"$base\$name","$prefix/$name")
 }
}finally{$zip.Dispose()}
[io.file]::Move($pending,$zipPath)
Write-Host "Private Windows suite and CA reference only. Excludes results, antivirus tools and private receipts."
Write-Host "Transfer $zipPath"
Write-Host "SHA-256 $((Get-FileHash -LiteralPath $zipPath).Hash)"
}catch{
 if($script:TraceFile){Write-RunEvent ERROR ExportKit $_}
 throw
}
