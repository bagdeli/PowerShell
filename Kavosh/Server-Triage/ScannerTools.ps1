#requires -Version 5.1
[CmdletBinding()]
param([ValidateSet('autorunsc64.exe','msert.exe','mpam-fe.exe')][string[]]$Only,[ValidateSet('Prepare','SafetyScanner')][string]$Action='Prepare')
$ErrorActionPreference='Stop'
if($env:KAVOSH_SUPPORT_RUN -and (Test-Path -LiteralPath "$PSScriptRoot\Diagnostics.ps1")){
 . "$PSScriptRoot\Diagnostics.ps1"
 Start-RunTrace -Child
}
try{
if($script:TraceFile){Write-RunEvent START ('Tools.'+$Action)}

$ProgressPreference='SilentlyContinue'
. "$PSScriptRoot\Modules\Maintenance.ps1"
$dest=Join-Path $PSScriptRoot 'Optional\Microsoft'
if($PSScriptRoot -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new($PSScriptRoot.Substring(0,1)).DriveType -ne 'Fixed'){throw 'This download needs a local fixed drive. Run Prepare Offline.cmd on a connected PC, then copy Ready to the server.'}
for($p=[IO.Directory]::CreateDirectory($dest);$p;$p=$p.Parent){
 if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Use an unlinked tool directory.'}
}
if($Action -eq 'SafetyScanner'){
 $exe="$dest\msert.exe"
 $version=Confirm-MicrosoftTool $exe
 $age=([datetime]::UtcNow-(Get-Item -LiteralPath $exe).LastWriteTimeUtc).TotalDays
 if($age -ge 10 -or $age -lt 0){throw 'Refresh Safety Scanner with option 7 first.'}
 Write-Host "Microsoft Safety Scanner $version can remove threats and change evidence."
 Write-Host 'Finish evidence collection first. Review the license and choose a scan in the Microsoft window.'
 if((Read-Host 'Launch Microsoft Safety Scanner? [y/N]') -ne 'y'){return}
 Start-Process -FilePath $exe -WorkingDirectory $dest -Wait
 Write-Host "Check the Microsoft scan result and $env:SystemRoot\debug\msert.log"
 return
}
$links=[ordered]@{
 'autorunsc64.exe'='https://download.sysinternals.com/files/Autoruns.zip'
 'msert.exe'='https://go.microsoft.com/fwlink/?LinkID=212732'
 'mpam-fe.exe'='https://go.microsoft.com/fwlink/?LinkID=121721&arch=x64'
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$old=[Net.ServicePointManager]::SecurityProtocol
$failed=0
try{
 if($PSVersionTable.PSEdition -eq 'Desktop'){[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12}
 foreach($name in $links.Keys){
  if($Only -and $name -notin $Only){continue}
  $work=Join-Path $dest ([guid]::NewGuid().ToString('N'))
  [void][IO.Directory]::CreateDirectory($work)
  try{
   $url=$links[$name]
   Write-Host "Downloading $name from Microsoft..."
   $target=Join-Path $work $name
   if($name -eq 'autorunsc64.exe'){
    $zip="$work\Autoruns.zip"
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip -TimeoutSec 180 -MaximumRedirection 0
    $archive=[IO.Compression.ZipFile]::OpenRead($zip)
    try{
     foreach($part in 'autorunsc64.exe','Eula.txt'){
      $member=$archive.GetEntry($part)
      if(!$member -or !$member.Length -or $member.Length -gt 32MB){throw 'Unexpected Autoruns archive.'}
      [IO.Compression.ZipFileExtensions]::ExtractToFile($member,"$work\$part")
     }
    }finally{$archive.Dispose()}
   }else{Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $target -TimeoutSec 1200}
   $version=Confirm-MicrosoftTool $target
   $hash=(Get-FileHash -LiteralPath $target).Hash
   $record=[pscustomobject]@{Name=$name;Version=$version;Source=$url;SHA256=$hash;DownloadedUtc=[datetime]::UtcNow.ToString('o')}
   $record | ConvertTo-Json | Set-Content -LiteralPath "$target.json" -Encoding UTF8
   foreach($file in Get-ChildItem -LiteralPath $work -File | Where-Object Extension -ne '.zip'){
    $final=Join-Path $dest $file.Name
    if(Test-Path -LiteralPath $final){
     if((Get-Item -LiteralPath $final -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Refusing linked destination.'}
     [IO.File]::Replace($file.FullName,$final,"$work\previous.bak")
     Remove-Item -LiteralPath "$work\previous.bak" -Force
    }else{[IO.File]::Move($file.FullName,$final)}
   }
   Write-Host "Verified $name $version | $hash"
  }catch{$failed++;Write-Warning "$name failed. $($_.Exception.Message)"}
  finally{
   foreach($part in 'Autoruns.zip','Eula.txt',$name,($name+'.json')){
    $tmp=Join-Path $work $part
    if(Test-Path -LiteralPath $tmp -PathType Leaf){Remove-Item -LiteralPath $tmp -Force}
   }
   [IO.Directory]::Delete($work)
  }
 }
}finally{[Net.ServicePointManager]::SecurityProtocol=$old}
Write-Host "Location: $dest"
Write-Host 'No installation performed. Use option 4 on supported systems for Defender intelligence. Use option 2 for ClamAV.'
if($failed){throw "$failed Microsoft downloads failed. Review messages above."}
}catch{
 if($script:TraceFile){Write-RunEvent ERROR ('Tools.'+$Action) $_}
 throw
}
