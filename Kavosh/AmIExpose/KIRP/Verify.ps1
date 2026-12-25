#requires -Version 3.0
# Kavosh Etela'at Radin Parsian | Verify a static case on a trusted Windows workstation.
param([Parameter(Mandatory=$true)][string]$CasePath,[Parameter(Mandatory=$true)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedHash)
$ErrorActionPreference='Stop'
try{
 . "$PSScriptRoot\Modules\Core.ps1"
 $folder=Get-Item -LiteralPath $CasePath -Force
 if(!$folder.PSIsContainer -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Expected a plain case directory.'}
 $prefix=$folder.FullName.TrimEnd('\')+'\'
 $actual=@{};$dirs=New-Object Collections.Stack;$dirs.Push($folder)
 while($dirs.Count){
  foreach($entry in (Get-ChildItem -LiteralPath ($dirs.Pop().FullName) -Force)){
   if($entry.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Link rejected: $entry"}
   if($entry.PSIsContainer){$dirs.Push($entry)}else{$actual.Add($entry.FullName.Substring($prefix.Length),$entry)}
  }
 }
 if(!$actual.ContainsKey('Manifest.csv') -or !$actual.ContainsKey('Manifest.sha256')){throw 'Missing manifest or digest.'}
 $mf=$actual['Manifest.csv'].FullName
 if((Digest $mf) -ne $ExpectedHash -or [IO.File]::ReadAllText($actual['Manifest.sha256'].FullName).Trim() -ne $ExpectedHash){throw 'Manifest digest mismatch.'}
 $actual.Remove('Manifest.csv');$actual.Remove('Manifest.sha256');$verified=0
 foreach($row in (Import-Csv -LiteralPath $mf -Encoding UTF8)){
  $file=$actual[$row.Path]
  if(!$file -or $file.Length -ne [long]$row.Bytes -or (Digest $file.FullName) -ne $row.SHA256){throw "Missing, duplicate or changed file: $($row.Path)"}
  $actual.Remove($row.Path);$verified++
 }
 if(!$verified -or $actual.Count){throw 'Empty manifest or unexpected files.'}
 Write-Host "Verified $verified files against the supplied digest.";exit 0
}catch{Write-Host ('Verification failed: '+$_.Exception.Message) -ForegroundColor Red;exit 1}
