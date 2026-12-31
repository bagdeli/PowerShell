#requires -Version 3.0
# Prepared by Kavosh Etela'at Radin Parsian | KIRP 2.8.0
[CmdletBinding()]
param([Alias('Profile')][ValidateSet('Quick','Deep')][string]$CollectionProfile='Deep',
    [ValidateRange(16,32768)][int]$LogBudgetMB=512,
    [ValidatePattern('^[^"\r\n]*$')][string]$ChannelHours='',
    [ValidateSet('Off','Quick','Deep','SignQuick','SignDeep')][string]$ImageScan='Off',
    [ValidatePattern('^[0-9a-f]{32}$')][string]$SuiteCase,[ValidateSet('Windows','Combined','Offline','Forensics')][string]$SuiteReportGroup,[switch]$SuiteFromReady,[switch]$Interactive,[switch]$CheckPlatform,[switch]$OfflineOnly,[switch]$OnlineUpdates,[string]$OfflineCatalog,
    [ValidatePattern('^(KB)?[0-9]{4,10}(,(KB)?[0-9]{4,10})*$')][string]$VerifyKB,
    [ValidateRange(1,3650)][int]$Days=30,[ValidateSet('Evidence','Quick','Deep')][string]$Mode='Evidence',[ValidateSet('Auto','Defender','ClamAV','Both')][string]$Engine='Auto',[ValidatePattern('^[0-9a-fA-F]{64}$')][string]$OfflineHash,[switch]$Elevated)
$ErrorActionPreference='Stop'
if($env:KAVOSH_SUPPORT_RUN -and (Test-Path -LiteralPath "$PSScriptRoot\Diagnostics.ps1")){
 . "$PSScriptRoot\Diagnostics.ps1"
 Start-RunTrace -Child
}

$ProgressPreference='SilentlyContinue'
$base=$PSScriptRoot
if($OfflineCatalog -and (!$SuiteCase -or !$OfflineOnly)){throw 'Use the offline forensic workflow for a local catalog.'}
if($OfflineOnly -and ($OnlineUpdates -or $Interactive -or ($Mode -ne 'Evidence' -and $Engine -ne 'ClamAV') -or $ImageScan -like 'Sign*')){throw 'Incompatible offline scan options.'}
$me=$MyInvocation.MyCommand.Path
$log=$null
# Run before loading the collection modules, opening UAC or creating a case.
function Get-TriagePlatformStatus($OperatingSystem) {
 if($OperatingSystem.ProductType -eq 1){return 'Client'}
 if($OperatingSystem.ProductType -notin 2,3){return 'Unknown'}
 $version=$OperatingSystem.Version -as [version]
 if(!$version){return 'Unknown'}
 if($version -lt [version]'6.2'){return 'OldServer'}
 return 'Supported'
}
if($CollectionProfile -eq 'Quick' -and !$PSBoundParameters.ContainsKey('Days')){$Days=1}
try {
 if($env:OS -ne 'Windows_NT' -or ![Environment]::Is64BitOperatingSystem){
  Write-Host '[KIRP 4] This collector requires 64-bit Windows Server 2012 or later. No collection started.' -ForegroundColor Yellow
  exit 4
 }
 try{$os=Get-CimInstance -ClassName Win32_OperatingSystem -OperationTimeoutSec 15 -ErrorAction Stop}
 catch{
  Write-Host '[KIRP 1] Windows edition could not be determined. Check local CIM/WMI access. No collection started.' -ForegroundColor Red
  Write-Host $_.Exception.Message
  exit 1
 }
 $platform=Get-TriagePlatformStatus $os
 if($SuiteCase){
  if(![Environment]::Is64BitProcess -or !([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Start the suite in an elevated 64-bit console.'}
  if($platform -eq 'Client' -and [version]$os.Version -ge [version]'10.0'){$platform='Supported'}
 }
 Write-Host "Kavosh Server Triage | $($os.Caption) | $($os.Version)"
 if($platform -eq 'Unknown'){
  Write-Host '[KIRP 1] Windows returned incomplete or unknown platform information. No collection started.' -ForegroundColor Red
  exit 1
 }
 if($platform -ne 'Supported'){
  if($platform -eq 'Client'){
   Write-Host '[KIRP 4] Windows client detected. This version only collects on Windows Server 2012 or later (64-bit).' -ForegroundColor Yellow
  }else{
   Write-Host '[KIRP 4] This Windows Server version is too old. Use 64-bit Windows Server 2012 or later.' -ForegroundColor Yellow
  }
  Write-Host 'Run the tool on the target server. Administrator rights cannot change OS compatibility.'
  Write-Host 'No data collected. No report created.'
  exit 4
 }
 if(![Environment]::Is64BitProcess){throw 'Start Run.cmd to use 64-bit Windows PowerShell on this server.'}
 if($CheckPlatform){
  Write-Host '[KIRP 0] OS and process architecture supported. Platform check only. No collection started.' -ForegroundColor Green
  exit 0
 }
 if($base -notmatch '^[A-Za-z]:\\' -or (New-Object IO.DriveInfo ($base.Substring(0,1))).DriveType -ne 'Fixed'){throw 'Extract the package to a local fixed drive.'}
 $principal=New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
 if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
  if($Elevated){throw 'Administrator privileges were not granted.'}
  Write-Host 'Administrator privileges required. Approve the Windows UAC prompt.'
  $extra=if($OfflineHash){' -OfflineHash '+$OfflineHash}else{''}
  if($Interactive){$extra+=' -Interactive'}
  if($OnlineUpdates){$extra+=' -OnlineUpdates'}
  if($VerifyKB){$extra+=' -VerifyKB '+$VerifyKB}
  $extra+=' -Profile '+$CollectionProfile+' -ImageScan '+$ImageScan+' -LogBudgetMB '+$LogBudgetMB
  if($ChannelHours){$extra+=' -ChannelHours "'+$ChannelHours+'"'}
  try{$child=Start-Process -FilePath (Get-Process -Id $PID).Path -Verb RunAs -ArgumentList ('-NoProfile -File "{0}" -Days {1} -Mode {2} -Engine {3} -Elevated{4}' -f $me,$Days,$Mode,$Engine,$extra) -PassThru -Wait}
  catch{throw ('Elevation cancelled or unavailable. Run from an elevated Windows PowerShell console. '+$_.Exception.Message)}
  exit $child.ExitCode
 }
 foreach($moduleName in 'Core','Maintenance','Trust','Inventory','Roles','Events','Scan','Report'){
  if(!(Test-Path -LiteralPath "$base\Modules\$moduleName.ps1" -PathType Leaf)){throw "Missing module: $moduleName. Extract the entire package."}
 }
 foreach($asset in 'report.css','report.js','Kavosh.svg','ReportLanguage.ps1','fa.json'){
  if(!(Test-Path -LiteralPath "$base\assets\$asset" -PathType Leaf)){throw "Missing report asset: $asset"}
 }
 . "$base\LogArchive.ps1"
 . "$base\ImageAudit.ps1"
 if($Interactive){
  Write-Host 'Windows updates: check the configured update service (Windows Update or WSUS). No installation.'
  if(!$OnlineUpdates){$OnlineUpdates=(Read-Host 'Check online for current applicable updates? [y/N, Enter = local cache]') -eq 'y'}
  if($OnlineUpdates -and !$VerifyKB){
   do{
    $kbInput=([string](Read-Host 'Recheck installed KB numbers, comma separated [Enter = no previous list]')).Trim().Replace(' ','')
    $validKB=!$kbInput -or $kbInput -match '^(KB)?[0-9]{4,10}(,(KB)?[0-9]{4,10})*$'
    if(!$validKB){Write-Host 'Use KB numbers only, separated by commas.'}
   }until($validKB)
   if($kbInput){$VerifyKB=$kbInput}
  }
 }
 if($Interactive){
  Write-Host 'For both antivirus engines choose Q or D for the additional scan, then B. Autorunsc runs with general scans if installed.'
  $plan=Read-CollectionPlan $Days $LogBudgetMB 3650 -ServerTool -Approved $OfflineHash
  if(!$plan){Write-Host 'Cancelled.';exit 0}
  $CollectionProfile=$plan.Profile;$LogBudgetMB=$plan.Budget;$ChannelHours=$plan.Hours
 $ImageScan=$plan.Images;if($plan.Pin){$OfflineHash=$plan.Pin}
  $Days=$plan.Days;$Mode=$plan.Mode;$Engine=$plan.Engine
 }
 [void](Get-LogSelections $ChannelHours ([datetime]::UtcNow))
 $archive=$null;$imageResult=$null
 $toolVersion='2.8.0'
 $machine=$env:COMPUTERNAME
 $started=[DateTime]::UtcNow
 $since=$started.AddDays(-$Days)
 $caseId=$machine+'_'+$started.ToString('yyyyMMddTHHmmssZ')+'_'+[Guid]::NewGuid().ToString('N').Substring(0,10)
 $parent=Join-Path $base 'Results'
 if($SuiteCase){
  if($SuiteReportGroup){
   $top=$base
   if($SuiteFromReady){
    if((Split-Path $base -Leaf) -ne 'Ready'){throw 'Invalid kit root.'}
    $top=Split-Path $base -Parent
   }
   $parent="$top\Report\$SuiteReportGroup"
   for($d=Get-Item -LiteralPath $parent -Force -ErrorAction Stop;$d;$d=$d.Parent){
    if($d.Attributes -band [io.fileattributes]::ReparsePoint){throw 'Linked report location.'}
   }
  }
  $parent=Join-Path $parent $SuiteCase
  if(!(Test-Path -LiteralPath $parent -PathType Container)){throw 'Suite case not initialized.'}
  $caseId='Host'
 }
 if(!(Test-Path -LiteralPath $parent)){[void][IO.Directory]::CreateDirectory($parent)}
 if((Get-Item -LiteralPath $parent -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Results must not be a link.'}
 $root=Join-Path $parent $caseId
 if(Test-Path -LiteralPath $root){throw 'Existing evidence directory refused. Start a new case.'}
 [void](New-Item -ItemType Directory -Path $root -ErrorAction Stop)
 $evidenceReader=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
 & "$env:SystemRoot\System32\icacls.exe" $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' ("*"+$evidenceReader+':(OI)(CI)RX') | Out-Null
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
 . "$base\Modules\Posture.ps1"
 . "$base\Modules\Maintenance.ps1"
 $maintenance=New-MaintenanceState
 $securityView=New-SecurityView
 Log "START $brand | KIRP $toolVersion | $caseId | Operator: $($principal.Identity.Name) | PS $($PSVersionTable.PSVersion) | timeline since $($since.ToString('o'))"
 Write-Host "Evidence directory: $root"
 foreach($moduleName in 'Inventory','Roles','Events'){
  if($script:TraceFile){Write-RunEvent START $moduleName}
  try{. "$base\Modules\$moduleName.ps1"}catch{if($script:TraceFile){Write-RunEvent ERROR $moduleName $_};Mark "Module/$moduleName" PARTIAL 0 ('Module stopped: '+$_.Exception.Message)}
 }
 $runs=New-Object Collections.ArrayList
 $leads=New-Object Collections.ArrayList
 $scanReview=0
 $scanDir=Join-Path $root '09_Scan'
 if($Mode -ne 'Evidence' -and !$OfflineOnly){
  try{Invoke-StartupInventory}catch{Mark 'Autorunsc' PARTIAL 0 $_.Exception.Message}
 }
 try{
  . "$base\Modules\Trust.ps1"
 if($script:TraceFile){Write-RunEvent START TrustInventory}
  $maintenance.Trust=Get-TrustReview "$base\Optional\Trust" "$root\04_Security"
  $t=$maintenance.Trust
  $coverage=if($t.Errors.Count -or @($t.Lists|Where-Object State -ne 'Match').Count){'PARTIAL'}else{'OK'}
  Mark 'Trust lists' $coverage $t.Certificates.Count (($t.Lists.State + $t.Errors) -join ' | ')
 }catch{Mark 'Trust lists' PARTIAL 0 $_.Exception.Message}
 if($script:TraceFile){Write-RunEvent START AccessReview}
 try{Read-AccessReview}catch{Mark 'Access review' PARTIAL 0 $_.Exception.Message}
 if($script:TraceFile){Write-RunEvent START PatchCheck}
 try{Invoke-PatchCheck}catch{Mark 'Update assessment' PARTIAL 0 $_.Exception.Message}
 Log "Mode: $Mode | Engine preference: $Engine"
 if($script:TraceFile){Write-RunEvent START Antivirus}
 try{. "$base\Modules\Scan.ps1"; Invoke-Triage}catch{Mark 'Scan' ERROR 0 $_.Exception.Message}
 if($script:ScanStopped -and $ImageScan -in 'Quick','Deep'){Mark 'ProcessImages' PARTIAL 0 'Skipped after operator stopped ClamAV.'}
 elseif($ImageScan -ne 'Off'){
  try{
 if($script:TraceFile){Write-RunEvent START Images}
   $imageResult=Invoke-ImageAudit $base (Join-Path $scanDir 'Images') $ImageScan $OfflineHash
   if($imageResult.State -eq 'REVIEW'){$scanReview++}
   Mark 'ProcessImages' $imageResult.State $imageResult.Targets $imageResult.Detail
  }catch{Mark 'ProcessImages' ERROR 0 $_.Exception.Message}
 }
 if($script:TraceFile){Write-RunEvent START HostReport}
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
 if($script:TraceFile){Write-RunEvent START HostManifest}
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
 if($script:TraceFile){Write-RunEvent ERROR HostEngine $_}
 $message='Collection stopped: '+$_.Exception.Message+' '+$_.InvocationInfo.PositionMessage
 Write-Host $message -ForegroundColor Red
 if($log){try{Add-Content -LiteralPath $log -Value $message -Encoding UTF8}catch{}}
 exit 1
}
