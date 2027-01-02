# Shared by the suite and the standalone DHCP wizard. Never execute report content.
function Test-ReportDirectory([string]$Path){
 if($Path -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new($Path.Substring(0,1)).DriveType -ne 'Fixed'){return $false}
 for($d=[IO.DirectoryInfo]::new($Path);$d;$d=$d.Parent){
  if(!$d.Exists -or ($d.Attributes -band [IO.FileAttributes]::ReparsePoint)){return $false}
 }
 return $true
}
function New-ReportFolder($Root,[ValidateSet('Windows','SavedReview','SignIns','DirectoryAudit','NetworkApps','Compliance','ActiveDirectory','Combined','Domain','Offline','Forensics','Certificates','VMware','Readiness','Tools','VMwareTools','Updates','Patches','Dashboard','Health','Pack','VerifyPack','DHCP')]$Group,[string]$Id,[switch]$Reserve){
 if(!$Id){$Id=[datetime]::UtcNow.ToString('yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,10)}
 if($Id -notmatch '^([a-f0-9]{32}|\d{8}-\d{6}-[a-f0-9]{10})$'){throw 'Invalid report ID.'}
 if(!(Test-ReportDirectory $Root)){throw 'Use a writable private application folder on a local fixed drive without links.'}
 $parent=$Root
 foreach($part in 'Report',$Group){
  $parent=Join-Path $parent $part
  [void][io.directory]::CreateDirectory($parent)
  if(!(Test-ReportDirectory $parent)){throw 'Linked report directory refused.'}
 }
 $path=Join-Path $parent $Id
 if(Test-Path -LiteralPath $path){throw 'Report folder already exists. Retry with a new run.'}
 Write-Host "Report destination: $path" -ForegroundColor Cyan
 if($Reserve){return $path}
 [void](New-Item -Path $path -ItemType Directory -ErrorAction Stop)
 if(!(Test-ReportDirectory $path)){throw 'Invalid report directory.'}
 $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
 $admin=([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
 $sid=$identity.User.Value
 $grants=@('*S-1-5-18:(OI)(CI)F',("*"+$sid+':(OI)(CI)F'))
 if($admin){$grants+='*S-1-5-32-544:(OI)(CI)F'}
 & "$env:SystemRoot\System32\icacls.exe" $path /inheritance:r /grant:r @grants|Out-Null
 if($LASTEXITCODE){throw 'Could not protect this report. Use a private writable NTFS folder.'}
 return $path
}
function Open-ReportDirectory($Path){
 if(!(Test-ReportDirectory $Path)){throw 'Folder unavailable or linked. Check permissions.'}
 if(![Environment]::UserInteractive -or [Console]::IsOutputRedirected -or [Console]::IsInputRedirected -or ![Environment]::GetFolderPath('Windows') -or !(Test-Path -LiteralPath "$env:SystemRoot\explorer.exe")){
  Write-Host 'Automatic opening requires an interactive Windows desktop. Use the printed path.'
  return
 }
 Start-Process -FilePath "$env:SystemRoot\explorer.exe" -ArgumentList ('"'+$Path+'"') -ErrorAction Stop
}
function Show-ReportFolder($Folder,[switch]$Incomplete,[switch]$NoOpen){
 try{
  if(!$Folder){Write-Host 'No report was created for this run.';return}
  if(!(Test-ReportDirectory $Folder)){Write-Host "Report path unavailable. Check access: $Folder" -ForegroundColor Yellow;return}
  $files=@(Get-ChildItem -LiteralPath $Folder -File -ErrorAction Stop|Where-Object {$_.Extension -in '.html','.txt' -and $_.Length -gt 0}|Sort-Object LastWriteTimeUtc -Descending)
  if(!$files.Count -and !@(Get-ChildItem -LiteralPath $Folder -Force -ErrorAction Stop).Count){Write-Host "No report was created. Empty folder: $Folder";return}
  $label=if($Incomplete -or !$files.Count){'Partial output - check warnings'}else{'Report folder'}
  Write-Host "[$label] $Folder" -ForegroundColor Cyan
  foreach($file in $files){Write-Host "  $($file.Name)"}
  if(!$NoOpen){Open-ReportDirectory $Folder}
 }catch{Write-Host "Could not open the folder. Use File Explorer: $Folder" -ForegroundColor Yellow}
}
function Get-ReportHistory($Root,[switch]$All){
 $parent="$Root\Report"

 if(!(Test-ReportDirectory $parent)){return}
 $rows=@(foreach($category in Get-ChildItem -LiteralPath $parent -Directory -ErrorAction SilentlyContinue){
  if($category.Name -eq 'Dashboard'){continue}
  if(!(Test-ReportDirectory $category.FullName)){continue}
  foreach($run in Get-ChildItem -LiteralPath $category.FullName -Directory -ErrorAction SilentlyContinue){
   if(!(Test-ReportDirectory $run.FullName)){continue}
   $file=Get-ChildItem -LiteralPath $run.FullName -File -ErrorAction SilentlyContinue|Where-Object {$_.Extension -in '.html','.txt' -and $_.Length}|Sort-Object LastWriteTimeUtc -Descending|Select-Object -First 1
   if(!$file -and $category.Name -eq 'Certificates'){
    foreach($nested in Get-ChildItem -LiteralPath $run.FullName -Directory -ErrorAction SilentlyContinue){
     if((Test-ReportDirectory $nested.FullName) -and [io.file]::Exists("$($nested.FullName)\Trust.fa.html")){
      [pscustomobject]@{Path=$nested.FullName;Group=$category.Name;Time=[io.file]::GetLastWriteTime("$($nested.FullName)\Trust.fa.html")}
     }
    }
   }
   if($file){[pscustomobject]@{Path=$run.FullName;Group=$category.Name;Time=$file.LastWriteTime}}
  }
 })
 if($All){$rows|Sort-Object Time -Descending}else{$rows|Sort-Object Time -Descending|Select-Object -First 15}
}
function Show-ReportHistory($Root){
 $parent="$Root\Report"
 Write-Host "Report library: $parent" -ForegroundColor Cyan
 if(!(Test-ReportDirectory $parent)){Write-Host 'No accessible Report library yet. Check access or run an assessment.';return}
 $list=@(Get-ReportHistory $Root)
 for($i=0;$i -lt $list.Count;$i++){Write-Host ('  {0,2}  {1:yyyy-MM-dd HH:mm:ss}  {2}  {3}' -f ($i+1),$list[$i].Time,$list[$i].Group,(Split-Path $list[$i].Path -Leaf))}
 if(!$list.Count){Write-Host 'No readable completed reports. Use the same account and elevation as the original run.'}
 else{Write-Host "Latest accessible report: $($list[0].Path)"}
 $choice=Read-Host 'Open number, A for all report folders or Enter to return'
 if($choice -eq 'A'){Open-ReportDirectory $parent}
 elseif($choice -match '^[1-9][0-9]?$' -and [int]$choice -le $list.Count){Show-ReportFolder $list[[int]$choice-1].Path}
 elseif($choice){Write-Host 'Invalid report number.'}
}
function Save-CheckReport($Root,$Group,[scriptblock]$Check){
 $folder=New-ReportFolder $Root $Group
 $done=$false
 $lines=New-Object 'System.Collections.Generic.List[string]'
 try{
  & $Check 6>&1 3>&1 |ForEach-Object {
   $line=[string]$_
   $lines.Add($line)
   Write-Host $line
  }
  $done=$true
 }finally{
  $state=if($done){'Finished - review the findings below'}else{'Incomplete - check the support log'}
  $title="Kavosh | $Group | $([datetime]::UtcNow.ToString('o')) | $state"
  $body=(@($title)+$lines.ToArray()) -join [Environment]::NewLine
  [io.file]::WriteAllText("$folder\$Group.txt",$body,[Text.UTF8Encoding]::new($true))
  foreach($lang in 'en','fa'){
   $heading=if($lang -eq 'en'){'Check results'}elseif($done){'نتیجهٔ بررسی، موارد ثبت‌شده را مرور کنید'}else{'بررسی ناقص است، گزارش پشتیبانی را بررسی کنید'}
   $encoded=[Net.WebUtility]::HtmlEncode($body)
   [io.file]::WriteAllText("$folder\$Group.$lang.html","<!doctype html><html lang='$lang'><meta charset='utf-8'><title>Kavosh $Group</title><style>body{font:16px Tahoma;background:#eef4fa;color:#102e48;max-width:1000px;margin:4% auto}pre{padding:24px;background:white;white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.6}</style><h2 dir='auto'>$heading</h2><pre dir='ltr'>$encoded</pre></html>")
  }
  Show-ReportFolder $folder -Incomplete:(!$done)
 }
}
