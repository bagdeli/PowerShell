#requires -Version 3.0
# Prepared by Kavosh Etela'at Radin Parsian | KIRP 2.2.0
[CmdletBinding()]
param([Alias('Profile')][ValidateSet('Quick','Deep')][string]$CollectionProfile='Deep',
    [ValidateRange(16,32768)][int]$LogBudgetMB=512,
    [ValidatePattern('^[^"\r\n]*$')][string]$ChannelHours='',
    [ValidateSet('Off','Quick','Deep')][string]$ImageScan='Off',
    [switch]$Interactive,
    [ValidateRange(1,3650)][int]$Days=30,[ValidateSet('Evidence','Quick','Deep')][string]$Mode='Evidence',[ValidateSet('Auto','Defender','ClamAV','Both')][string]$Engine='Auto',[ValidatePattern('^[0-9a-fA-F]{64}$')][string]$OfflineHash,[switch]$Elevated)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$base=$PSScriptRoot
$me=$MyInvocation.MyCommand.Path
. "$base\LogArchive.ps1"
. "$base\ImageAudit.ps1"
if($CollectionProfile -eq 'Quick' -and !$PSBoundParameters.ContainsKey('Days')){$Days=1}
try {
 if($env:OS -ne 'Windows_NT' -or ![Environment]::Is64BitProcess){throw 'Use Run.cmd on 64-bit Windows Server.'}
 if($base -notmatch '^[A-Za-z]:\\' -or (New-Object IO.DriveInfo ($base.Substring(0,1))).DriveType -ne 'Fixed'){throw 'Extract the package to a local fixed drive.'}
 $principal=New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
 if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
  if($Elevated){throw 'Administrator privileges were not granted.'}
  Write-Host 'Administrator privileges required. Approve the Windows UAC prompt.'
  $extra=if($OfflineHash){' -OfflineHash '+$OfflineHash}else{''}
  if($Interactive){$extra+=' -Interactive'}
  $extra+=' -Profile '+$CollectionProfile+' -ImageScan '+$ImageScan+' -LogBudgetMB '+$LogBudgetMB
  if($ChannelHours){$extra+=' -ChannelHours "'+$ChannelHours+'"'}
  try{$child=Start-Process -FilePath (Get-Process -Id $PID).Path -Verb RunAs -ArgumentList ('-NoProfile -File "{0}" -Days {1} -Mode {2} -Engine {3} -Elevated{4}' -f $me,$Days,$Mode,$Engine,$extra) -PassThru -Wait}
  catch{throw ('Elevation cancelled or unavailable. Run from an elevated Windows PowerShell console. '+$_.Exception.Message)}
  exit $child.ExitCode
 }
 foreach($moduleName in 'Core','Inventory','Roles','Events','Scan','Report'){
  if(!(Test-Path -LiteralPath "$base\Modules\$moduleName.ps1" -PathType Leaf)){throw "Missing module: $moduleName. Extract the entire package."}
 }
 foreach($asset in 'report.css','report.js','Kavosh.svg','ReportLanguage.ps1','fa.json'){
  if(!(Test-Path -LiteralPath "$base\assets\$asset" -PathType Leaf)){throw "Missing report asset: $asset"}
 }
 $os=Get-CimInstance Win32_OperatingSystem
 if($os.ProductType -eq 1 -or [version]$os.Version -lt [version]'6.2'){throw 'Requires Windows Server 2012 or newer.'}
 if($Interactive){
  $plan=Read-CollectionPlan $Days $LogBudgetMB 3650 -ServerTool
  if(!$plan){Write-Host 'Cancelled.';exit 0}
  $CollectionProfile=$plan.Profile;$LogBudgetMB=$plan.Budget;$ChannelHours=$plan.Hours
 $ImageScan=$plan.Images;if($plan.Pin){$OfflineHash=$plan.Pin}
  $Days=$plan.Days;$Mode=$plan.Mode;$Engine=$plan.Engine
 }
 [void](Get-LogSelections $ChannelHours ([datetime]::UtcNow))
 $archive=$null;$imageResult=$null
 $toolVersion='2.2.0'
 $machine=$env:COMPUTERNAME
 $started=[DateTime]::UtcNow
 $since=$started.AddDays(-$Days)
 $caseId=$machine+'_'+$started.ToString('yyyyMMddTHHmmssZ')+'_'+[Guid]::NewGuid().ToString('N').Substring(0,10)
 $parent=Join-Path $base 'Results'
 if(!(Test-Path -LiteralPath $parent)){[void][IO.Directory]::CreateDirectory($parent)}
 if((Get-Item -LiteralPath $parent -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Results must not be a link.'}
 $root=Join-Path $parent $caseId
 [void][IO.Directory]::CreateDirectory($root)
 & "$env:SystemRoot\System32\icacls.exe" $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
 if($LASTEXITCODE){throw 'Could not restrict evidence folder. Use a private NTFS directory.'}
 $log=Join-Path $root 'collection.log'
 $brand="Kavosh Etela'at Radin Parsian"
 $status=New-Object Collections.ArrayList
 $notes=New-Object Collections.ArrayList
 $roles=New-Object Collections.ArrayList
 $activity=@{}; $counts=@{}; $preview=New-Object Collections.ArrayList
 $utf=New-Object Text.UTF8Encoding($true)
 foreach($d in '01_System','02_Volatile','03_Identity','04_Security','05_Software','06_Roles','07_Events','08_Timeline','09_Scan'){
  [void][IO.Directory]::CreateDirectory((Join-Path $root $d))
 }
 . "$base\Modules\Core.ps1"
 Log "START $brand | KIRP $toolVersion | $caseId | Operator: $($principal.Identity.Name) | PS $($PSVersionTable.PSVersion) | timeline since $($since.ToString('o'))"
 Write-Host "Evidence directory: $root"
 foreach($moduleName in 'Inventory','Roles','Events'){
  try{. "$base\Modules\$moduleName.ps1"}catch{Mark "Module/$moduleName" PARTIAL 0 ('Module stopped: '+$_.Exception.Message)}
 }
 $runs=New-Object Collections.ArrayList
 $leads=New-Object Collections.ArrayList
 $scanReview=0
 $scanDir=Join-Path $root '09_Scan'
 Log "Mode: $Mode | Engine preference: $Engine"
 try{. "$base\Modules\Scan.ps1"; Invoke-Triage}catch{Mark 'Scan' ERROR 0 $_.Exception.Message}
 if($ImageScan -ne 'Off'){
  try{
   $imageResult=Invoke-ImageAudit $base (Join-Path $scanDir 'Images') $ImageScan $OfflineHash
   if($imageResult.State -eq 'REVIEW'){$scanReview++}
   Mark 'ProcessImages' $imageResult.State $imageResult.Targets $imageResult.Detail
  }catch{Mark 'ProcessImages' ERROR 0 $_.Exception.Message}
 }
 . "$base\Modules\Report.ps1"
 $byType=[long]($counts.Values | Measure-Object -Sum).Sum
 $byDay=[long]($activity.Values | Measure-Object -Property Selected -Sum).Sum
 $bySource=[long]($status | Where-Object Source -like '08_Timeline/*' | Measure-Object -Property Rows -Sum).Sum
 if($byType -ne $byDay -or $byType -ne $bySource){
  Mark 'Timeline reconciliation' PARTIAL 0 "Decoded $byType / daily $byDay / streamed $bySource. Inspect exports for partial rows."
 }
 $issues=@($status | Where-Object {$_.State -in 'ERROR','PARTIAL'}).Count
 $exitStatus=if($scanReview){3}elseif($issues){2}else{0}
 Publish
 Log "END | Errors or partial sources: $issues | Hashing files next."
 $mf=Join-Path $root 'Manifest.csv'
 $files=@(Get-ChildItem -LiteralPath $root -File -Recurse -Force)
 $files | Sort-Object FullName | ForEach-Object {
  [pscustomobject]@{Path=$_.FullName.Substring($root.Length+1);Bytes=$_.Length;SHA256=Digest $_.FullName}
 } | Export-Csv -LiteralPath $mf -NoTypeInformation -Encoding UTF8
 $hash=Digest $mf
 [IO.File]::WriteAllText("$root\Manifest.sha256",$hash)
 Write-Host "Reports ready: $root" -ForegroundColor Cyan
 Write-Host "Record this manifest SHA-256 independently: $hash"
 if($scanReview){Write-Host "Scanner review required. Check 09_Scan and Coverage.csv. Gaps: $issues" -ForegroundColor Yellow;exit 3}
 if($issues){Write-Host 'Collection finished with gaps. See Report.html, Report.fa.html and collection.log.' -ForegroundColor Yellow;exit 2}
 exit 0
} catch {
 $message='Collection stopped: '+$_.Exception.Message+' '+$_.InvocationInfo.PositionMessage
 Write-Host $message -ForegroundColor Red
 if($log){try{Add-Content -LiteralPath $log -Value $message -Encoding UTF8}catch{}}
 exit 1
}
