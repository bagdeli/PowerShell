#requires -Version 5.1
# Kavosh Windows Suite 5.2.0
[CmdletBinding()]
param(
 [ValidateSet('Menu','SavedReview','SignIns','DirectoryAudit','NetworkApps','Compliance','Watch','ActiveDirectory','Check','Host','Combined','Domain','Trust','VMware','Update','Status','Prepare','Offline','Forensic','Migration','Reports','Patches','Health','Pack','VerifyPack','Dashboard')][string]$Action='Menu',
 [ValidateSet('Quick','Deep')][string]$Profile='Quick',
 [ValidateRange(1,365)][int]$Days,
 [ValidateRange(16,32768)][int]$LogBudgetMB=512,
 [ValidatePattern('^[^"\r\n]*$')][string]$ChannelHours,
 [ValidateSet('Off','Quick','Deep','SignQuick','SignDeep')][string]$ImageScan='Off',
 [ValidateSet('Evidence','Quick','Deep')][string]$Mode='Evidence',
 [ValidateSet('Auto','Defender','ClamAV','Both')][string]$Engine='Auto',
 [string]$RequestFile,[string]$PackFolder,[string]$ApprovalFile,[switch]$Follow,[ValidatePattern('^\d{8}T\d{9}Z-[a-f0-9]{32}$')][string]$ResumeId,
 [switch]$IncludeDomain,[switch]$UseCatalog,[switch]$ResumeMenu,[switch]$OnlineUpdates,
 [ValidatePattern('^(KB)?[0-9]{4,10}(,(KB)?[0-9]{4,10})*$')][string]$VerifyKB
)
$ErrorActionPreference='Stop'
$base=$PSScriptRoot
$reportGroup=@{Host='Windows';Combined='Combined';Domain='Domain';Offline='Offline';Forensic='Forensics';Patches='Patches';Health='Health';VerifyPack='VerifyPack';Pack='Pack'}[$Action]
$reportPath=$null
$stagedCase=$null
$delegated=$false
. "$base\Migration\DHCP\ReportFolder.ps1"
if($Action -eq 'Reports'){Show-ReportHistory $base;exit 0}
$exe=(Get-Process -Id $PID).Path
. "$base\Diagnostics.ps1"
$priorRun=$env:KAVOSH_SUPPORT_RUN
$script:TraceFile=$null
$script:ExitStatus=1
$script:CurrentStep='Menu'
function Enter-RunStep($Name){
 $script:CurrentStep=$Name
 Write-RunEvent START $Name
}
try{
 if($Action -eq 'Watch'){Show-ScannerActivity;exit 0}
 if($Action -eq 'Status'){Show-RunStatus -Follow:$Follow;exit 0}
 if($Follow){throw 'Use -Follow with -Action Status.'}
$menu=$Action -eq 'Menu' -or $ResumeMenu
Write-Host 'Kavosh Windows Suite 5.2.0' -ForegroundColor Cyan
. "$base\Modules\Menu.ps1"
if($Action -eq 'Migration'){Show-ServiceMigration $base;exit 0}
if($Action -eq 'Menu'){
 while($true){
  $route=Read-KavoshPage Home $base
  if(!$route){exit 0}
  $selected=$route.Action
  try{
   & $PSCommandPath -Action $selected -ResumeMenu
   if($LASTEXITCODE -eq 1){Write-Host 'This operation failed. Select another option or 8 for support logs.' -ForegroundColor Yellow}
   if($LASTEXITCODE -eq 2){Write-Host 'Coverage incomplete. Check saved reports.' -ForegroundColor Yellow}
   if($LASTEXITCODE -eq 3){Write-Host 'Review findings and coverage.' -ForegroundColor Yellow}
  }catch{Write-Host "Operation stopped. $($_.Exception.Message)" -ForegroundColor Yellow}
 }
}
$logGroup=if($Action -in 'Update','Prepare'){'Updates'}else{'Runs'}
Start-RunTrace -ResumeId $ResumeId
Start-KavoshDisplay $Action $script:TraceFile
Enter-RunStep $Action
. "$base\Modules\Suite.ps1"
. "$base\Modules\Portable.ps1"
. "$base\Modules\Downloads.ps1"
. "$base\Modules\PatchOps.ps1"
. "$base\Modules\Dashboard.ps1"
if($Action -in 'SavedReview','SignIns','DirectoryAudit','NetworkApps'){
 Test-SuiteFiles $base -InventoryOnly
 . "$base\Modules\DirectoryHealth.ps1"
 . "$base\Modules\IncidentReview.ps1"
 $scope=$null;$scan=$false
 if($Action -eq 'SavedReview'){
  $saved=(Read-Host 'Local path to Host\08_Timeline\Security.csv (Enter cancels)').Trim('"')
  if(!$saved){$script:ExitStatus=0;exit 0}
 }
 $admin=([security.principal.windowsprincipal][security.principal.windowsidentity]::GetCurrent()).IsInRole([security.principal.windowsbuiltinrole]::Administrator)
 if(!$admin -and $Action -ne 'SavedReview'){Write-Warning 'Access can be incomplete. Use an authorized elevated console for Security logs and protected processes.'}
 if($Action -eq 'DirectoryAudit'){
  Write-Host 'Read an authorized OU and its policy links with the current domain account. RSAT is required.'
  $scope=Get-ApprovedOU
  if(!$scope){$script:ExitStatus=0;exit 0}
 }
 if(!$Days){$Days=if($Action -eq 'SignIns'){1}else{7}}
 if($menu -and $Action -ne 'SavedReview'){
  do{$n=Read-Host "History in days, 1-365 [$Days] or B back"}until(!$n -or $n -eq 'B' -or ($n -match '^\d{1,3}$' -and [int]$n -in 1..365))
  if($n -eq 'B'){$script:ExitStatus=0;exit 0}
  if($n){$Days=[int]$n}
 }
 if($Action -eq 'NetworkApps'){
  $scan=$Mode -ne 'Evidence'
  if($menu){
   Write-Host 'Windows may contact certificate services. ClamAV requires approved Ready. No automatic cleanup.'
   do{$v=Read-Host '1 signatures + Defender history, 2 add ClamAV images, 3 add loaded modules [1], B back'}until($v -in '1','2','3','B','' -or $null -eq $v)
   if($v -eq 'B'){$script:ExitStatus=0;exit 0}
   $scan=$v -in '2','3';$Profile=if($v -eq '3'){'Deep'}else{'Quick'}
  }
 }
 $reportPath=New-ReportFolder $base $Action
 $incident=New-Incident
 try{
  switch($Action){
   SavedReview {Show-SavedReview $incident $saved}
   SignIns {Show-SignInReview $incident $Days}
   DirectoryAudit {Get-DirectoryAudit $incident $scope $Days $reportPath $base}
   NetworkApps {Get-NetworkReview $incident $base $reportPath $Days $Profile $scan $ApprovalFile}
  }
 }catch{
  Add-Source $incident $env:COMPUTERNAME $Action Unknown $_.Exception.Message
  Write-Warning "Incomplete $Action. See Sources.csv."
 }
 $script:ExitStatus=Save-Incident $incident $reportPath $Action $(if($Action -eq 'SavedReview'){'Archive'}else{$env:COMPUTERNAME})
 exit $script:ExitStatus
}
if($Action -eq 'Compliance'){
 Test-SuiteFiles $base -InventoryOnly
 . "$base\Modules\Posture.ps1"
 Write-Host 'Read-only screening. Local policy export needs administrator rights. No password values are collected.'
 Write-Host 'Suggested thresholds only. Domain queries require Microsoft RSAT and authorized network access.'
 if($menu){
  do{$choice=Read-Host '1 (Q) local Quick, 2 (D) local Deep, 3 (G) Deep with domain policies, B back [1]'}until($choice -in '1','2','3','Q','D','G','B','' -or $null -eq $choice)
  if($choice -in '1','2','3'){$choice=@{'1'='Q';'2'='D';'3'='G'}[$choice]}
  if($choice -eq 'B'){$script:ExitStatus=0;exit 0}
  $Profile=if($choice -in 'G','D'){'Deep'}else{'Quick'}
  $IncludeDomain=$choice -eq 'G'
  do{$answer=Read-Host 'Local log history target in days, 1-365 [30], B back'}until($answer -in 'B','' -or ($answer -match '^\d{1,3}$' -and [int]$answer -in 1..365))
  if($answer -eq 'B'){$script:ExitStatus=0;exit 0}
  if($answer){$Days=[int]$answer}
 }
 $reportPath=New-ReportFolder $base Compliance
 $script:ExitStatus=Invoke-ComplianceReview $reportPath $Profile ([bool]$IncludeDomain) $(if($Days){$Days}else{30})
 exit $script:ExitStatus
}
if($Action -eq 'ActiveDirectory'){
 Assert-SuitePlatform (Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15) $Action
 if(![Environment]::Is64BitProcess){throw 'Use a 64-bit console.'}
 Test-SuiteFiles $base -InventoryOnly
 . "$base\Modules\DirectoryHealth.ps1"
 Write-Host 'Forest-wide read-only diagnostics. Use an authorized domain account. Kerberos WinRM is required on each remote DC.'
 Write-Host 'Tests every ordered DC pair. Large forests can take significant time. Results contain private infrastructure data.'
 Write-Host 'Microsoft Windows and RSAT tools use applicable Windows license terms. No Microsoft binaries bundled. Tools menu 7 > R for RSAT.'
 if($menu){Write-RunEvent START Input}
 if($menu -and (Read-Host 'Run on this host and all discovered forest DCs? [y/N]') -ne 'y'){$script:ExitStatus=0;exit 0}
 $reportPath=New-ReportFolder $base ActiveDirectory
 $script:ExitStatus=Invoke-DirectoryHealth $base $reportPath
 exit $script:ExitStatus
}
if($Action -eq 'Dashboard'){New-KavoshDashboard $base -Open;$script:ExitStatus=0;exit 0}
if($Action -in 'Pack','VerifyPack','Health'){
 if($Action -eq 'Pack' -and !$RequestFile){$RequestFile=(Read-Host 'Path to UpdateRequest.json from P (Enter cancels)').Trim('"');if(!$RequestFile){exit 0}}
 if($Action -eq 'VerifyPack' -and !$PackFolder){$PackFolder=(Read-Host 'Path to OfflineUpdatePack (Enter cancels)').Trim('"');if(!$PackFolder){exit 0}}
 $reportPath=New-ReportFolder $base $Action
 if($Action -eq 'Health'){
  if($menu){
   $answer=Read-Host 'Q servicing checks or D full DISM scan and SFC verification (administrator, may take time) [Q]'
   if($answer -notin '','Q','D'){throw 'Choose Q or D.'}
   if($answer -eq 'D'){$Profile='Deep'}
  }
  $health=Get-PatchHealth -Deep -Full:($Profile -eq 'Deep') -Folder $reportPath
  Write-HealthReport $reportPath $health
  $script:ExitStatus=if($health.Status -eq 'Clear'){0}else{2}
 }elseif($Action -eq 'Pack'){
  $script:ExitStatus=New-UpdatePack $RequestFile $reportPath
 }else{
  $script:ExitStatus=Test-UpdatePack $PackFolder $reportPath $base
 }
 exit $script:ExitStatus
}
$forensic=$Action -eq 'Forensic'
$cab="$PSScriptRoot\Catalog\wsusscn2.cab"
if($UseCatalog -and $Action -notin 'Forensic','Offline','Patches'){throw 'UseCatalog requires an offline workflow.'}
if($Action -eq 'Patches'){
 if($OnlineUpdates -or $VerifyKB){throw 'Patches only uses the offline catalog. No online queries or installed-KB lookup.'}
 Assert-PatchFiles $cab
}
if($forensic -and (Test-Path -LiteralPath $cab -PathType Leaf)){$UseCatalog=$true}
if(!$forensic -and $Days -gt 90){throw 'Use Forensic for more than 90 days.'}
if($forensic){
 if($OnlineUpdates -or $ChannelHours -or $VerifyKB -or $Engine -notin 'Auto','ClamAV' -or $ImageScan -ne 'Off'){throw 'Forensic uses local sources only. Choose Days, Profile, Mode, LogBudgetMB and optional UseCatalog.'}
 Assert-PortableRoot $base
 foreach($child in 'Catalog','Ready'){
  $path=Join-Path $base $child
  if(Test-Path -LiteralPath $path){Assert-PortableRoot $path}
 }
 if($ApprovalFile -and !(Test-LocalVolume $ApprovalFile)){throw 'Use a receipt on a local fixed disk.'}
 if(!$Days){$Days=30}
 if(!$PSBoundParameters.ContainsKey('LogBudgetMB')){$LogBudgetMB=4096}
 if(Test-Path -LiteralPath "$base\Ready\Field.csv"){$base="$base\Ready"}
 $hasKit=Test-Path -LiteralPath "$base\Field.csv" -PathType Leaf
}
if($Action -eq 'Prepare'){
 if($menu){$selected=@(Read-DownloadChoices $base);if($selected.Count){Start-DownloadSelection $base $selected}}
 else{New-FieldKit $base}
 $script:ExitStatus=0
 exit 0
}
if($Action -in 'Host','Domain','Combined','Check','Trust' -and (Test-Path -LiteralPath "$base\Ready\Field.csv")){
 . "$PSScriptRoot\LogArchive.ps1"
 . "$PSScriptRoot\ImageAudit.ps1"
 Enter-RunStep VerifyKit
 $base=Get-LocalSuite "$base\Ready"
 [void](Confirm-FieldKit $base $ApprovalFile)
 Enter-RunStep $Action
}elseif($Action -notin 'Status','Check','Trust','VMware','Offline','Forensic','Patches'){
 $base=Get-LocalSuite $base
}
$offlineQuick=$Action -eq 'Offline'
if($offlineQuick){
 if(Test-Path -LiteralPath "$base\Ready\Field.csv"){$base="$base\Ready"}
 if(!(Test-Path -LiteralPath "$base\Field.csv")){throw 'Use Start Offline.cmd after option 9 finishes. To import a previous job choose 7 then I.'}
 if($OnlineUpdates -or $VerifyKB -or $ChannelHours){throw 'Offline Quick uses only its local 24-hour plan.'}
 Assert-PatchFiles $cab
 $UseCatalog=$true
 $Profile='Quick';$Days=1;$Mode='Quick';$Engine='ClamAV';$ImageScan='Quick'
}
switch($Action){
 'Check'{Save-CheckReport $PSScriptRoot Readiness {Test-SuiteFiles $base};$script:ExitStatus=0;exit 0}
 'Update'{Show-KavoshUpdates $base $PSScriptRoot;$script:ExitStatus=0;exit $script:ExitStatus}
 'Trust'{
  $reportPath=New-ReportFolder $PSScriptRoot Certificates
  & $exe -NoProfile -File "$base\TrustTools.ps1" -Action Review -OutputFolder $reportPath
  $trustCode=$LASTEXITCODE
  $single=@(Get-ChildItem -LiteralPath $reportPath -Directory)
  if($single.Count -eq 1 -and ![io.file]::Exists("$reportPath\Trust.fa.html")){$reportPath=$single[0].FullName}

  $script:ExitStatus=$trustCode;exit $script:ExitStatus}
 'VMware'{& "$base\Start VMware Review.cmd" -Interactive;$script:ExitStatus=$LASTEXITCODE;exit $script:ExitStatus}
}
Enter-RunStep Platform
$os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15
Assert-SuitePlatform $os $(if($offlineQuick -or $forensic -or $Action -eq 'Patches'){'Host'}else{$Action})
Write-Host "Target $env:COMPUTERNAME | $($os.Caption) | $Action"
if(![Environment]::Is64BitProcess){throw 'Use Start Kavosh.cmd or a 64-bit console.'}
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(!$admin -and $Action -ne 'Domain'){
 if(!$menu -and !$offlineQuick){Write-RunEvent ERROR NeedsAdmin;throw 'Run in a 64-bit administrator console.'}
 if(!$offlineQuick -and !$forensic -and (Read-Host 'Administrator access is required. Continue with administrator access? [y/N]') -ne 'y'){Write-RunEvent CANCEL Elevation;$script:ExitStatus=0;exit 0}
 Enter-RunStep Elevation
 $resume=if($script:TraceFile){' -ResumeId '+$env:KAVOSH_SUPPORT_RUN}else{''}
 if($ApprovalFile){throw 'Run elevated when supplying an approval path.'}
 $entry=Join-Path $PSScriptRoot 'Invoke-Kavosh.ps1'
 $p=Start-Process -FilePath $exe -ArgumentList ('-NoProfile -File "' + $entry + '" -ResumeMenu -Action '+$Action+$resume) -Verb RunAs -Wait -PassThru
 $delegated=$true
 if($resume){
  $returned="$PSScriptRoot\Report\$reportGroup\$($env:KAVOSH_SUPPORT_RUN.Split('-')[-1])"
  if([io.directory]::Exists($returned)){Show-ReportFolder $returned -NoOpen -Incomplete:($p.ExitCode -in 1,2)}
  else{Write-Host "Check the elevated session for completion. Report location if saved: $returned"}
 }
 $script:ExitStatus=$p.ExitCode;exit $script:ExitStatus
}
if($Action -eq 'Patches'){
 Enter-RunStep PatchCheck
 $id=if($ResumeId){$ResumeId.Split('-')[-1]}else{[guid]::NewGuid().ToString('N')}
 $reportPath=New-ReportFolder $PSScriptRoot Patches $id
 . "$PSScriptRoot\Modules\Maintenance.ps1"
 $outcome=Invoke-OfflinePatchReview $cab $reportPath $os
 $script:ExitStatus=$outcome
 exit $script:ExitStatus
}
Enter-RunStep Options
if(!$Days){$Days=if($Profile -eq 'Quick'){1}else{7}}
. "$PSScriptRoot\LogArchive.ps1"
. "$PSScriptRoot\ImageAudit.ps1"
$pin=''
if($forensic){
 if($menu){
  $choicePlan=Read-ForensicPlan $hasKit (Test-Path -LiteralPath $cab -PathType Leaf)
  if(!$choicePlan){Write-RunEvent CANCEL Forensic;$script:ExitStatus=0;exit 0}
  $Profile=$choicePlan.Profile;$Days=$choicePlan.Days;$Mode=$choicePlan.Mode
  $LogBudgetMB=$choicePlan.Budget;$UseCatalog=$choicePlan.Catalog
 }
 $linksBefore=Get-LocalLinkCount
 if($linksBefore -ne 0){Write-Warning 'Network isolation cannot be confirmed. Use an isolated host when network silence is required. No adapters will be changed.'}
 if($UseCatalog){
  Assert-PatchFiles $cab
  if(!(Test-LocalVolume $cab) -or !(Test-Path -LiteralPath $cab -PathType Leaf)){throw 'Copy the full folder including Catalog to a fixed local disk. Prepare with 7 > W.'}
  Assert-PortableRoot (Split-Path $cab -Parent)
 }
 if(!$hasKit -and $Mode -ne 'Evidence'){throw 'Use Evidence mode or prepare a complete kit with 9 on a connected PC.'}
 $base=Get-LocalSuite $base
 if($hasKit){
  Enter-RunStep VerifyKit
  $pin=Confirm-FieldKit $base $ApprovalFile
  if([version]([io.file]::ReadAllText("$base\Tool.json")|ConvertFrom-Json).Version -lt [version]'4.4.0'){throw 'This kit predates Forensic. Refresh with 9 on the connected PC. For evidence only use a clean 5.2.0 release.'}
 }else{Read-TransferIndex $base Package.csv}
 if([version]([io.file]::ReadAllText("$base\Tool.json")|ConvertFrom-Json).Version -lt [version]'4.7.0'){Write-Warning 'Older Ready kit. Extended forensic signals unavailable. Refresh with 9 on a connected PC.'}
 $Engine='ClamAV'
 $ImageScan=if($Mode -eq 'Evidence'){'Off'}else{$Mode}
 $Action='Host'
 Write-Host "Offline forensics | $Days days | $Profile | $Mode | ZIP $LogBudgetMB MiB | offline CAB $UseCatalog"
}elseif($offlineQuick){
 Enter-RunStep VerifyKit
 $base=Get-LocalSuite $base
 $pin=Confirm-FieldKit $base $ApprovalFile
 if([version]([io.file]::ReadAllText("$base\Tool.json")|ConvertFrom-Json).Version -lt [version]'4.4.0'){throw 'This kit cannot use an offline catalog. Refresh with 9 or run P for patches only.'}
 $Action='Host'
 Write-Host 'Offline Quick | 24 hours | Microsoft offline security catalog | ClamAV targeted scan and process files. No downloads or installation.'
}elseif($menu){
 if($Action -eq 'Combined'){Write-Host 'Two independent log archives. The selected ZIP budget applies to each.'}
 if($Action -ne 'Domain'){$OnlineUpdates=(Read-Host 'Query Windows Update or WSUS? [y/N, default local cache]') -eq 'y'}
 $plan=Read-CollectionPlan 7 $LogBudgetMB 90 -ServerTool:($Action -ne 'Domain') -KitRoot $base
 if(!$plan){exit 0}
 $Days=$plan.Days;$ChannelHours=$plan.Hours;$Profile=$plan.Profile;$LogBudgetMB=$plan.Budget
 $ImageScan=$plan.Images;$Mode=$plan.Mode;$Engine=$plan.Engine;$pin=$plan.Pin
}
if($Action -eq 'Domain' -and ($Mode -ne 'Evidence' -or $OnlineUpdates -or $VerifyKB)){throw 'Use Combined or Host for antivirus or Windows Update options.'}
[void](Get-LogSelections $ChannelHours ([datetime]::UtcNow))
Write-RunEvent INFO Plan
if([version]([io.file]::ReadAllText("$base\Tool.json")|ConvertFrom-Json).Version -lt [version]'5.2.0'){Write-Warning 'Older Ready engine. Refresh with 9 on a connected PC for endpoint and log capacity evidence.'}
if([version]([io.file]::ReadAllText("$base\Tool.json")|ConvertFrom-Json).Version -lt [version]'4.8.0'){
 Write-Warning 'Older engine. Live scanner details and S/Y cancellation require a fresh 4.8.0 kit. Run 9 on the connected PC.'
}
Enter-RunStep CaseFolder
if($Action -ne 'Domain' -and [version]([io.file]::ReadAllText("$base\Tool.json")|ConvertFrom-Json).Version -lt [version]'4.6.0'){
 Write-Warning 'Older kit. For replacement and bundle details run P from the 5.2.0 launcher or refresh the kit with 9.'
}
$caseId=if($ResumeId){$ResumeId.Split('-')[-1]}else{[datetime]::UtcNow.ToString('yyyyMMddHHmmss')+[guid]::NewGuid().ToString('N').Substring(0,18)}
$legacy=$Action -ne 'Domain' -and [version]([io.file]::ReadAllText("$base\Tool.json")|ConvertFrom-Json).Version -lt [version]'4.5.1'
$reportPath=New-ReportFolder $PSScriptRoot $reportGroup $caseId -Reserve:$legacy
$case=$reportPath
if($legacy){
 $stagedCase=New-SuiteCase $base $admin $caseId
 $case=$stagedCase
}
Write-Host "Case directory $case"
$shared=@('-Profile',$Profile,'-LogBudgetMB',$LogBudgetMB)
if($ChannelHours){$shared+=@('-ChannelHours',$ChannelHours)}
$images=@('-ImageScan',$ImageScan)
if($pin){$images+=@('-OfflineHash',$pin)}
$hostCode=$null;$domainCode=$null
if($Action -ne 'Domain'){
 $opts=$shared+$images+@('-Days',$Days,'-SuiteCase',(Split-Path $case -Leaf),'-Mode',$Mode,'-Engine',$Engine)
 if(!$legacy){
  $opts+=@('-SuiteReportGroup',$reportGroup)
  if($base -ne $PSScriptRoot){$opts+='-SuiteFromReady'}
 }
 if($offlineQuick -or $forensic){$opts+='-OfflineOnly'}
 if($UseCatalog){$opts+=@('-OfflineCatalog',$cab)}
 if($OnlineUpdates){$opts+='-OnlineUpdates'}
 if($VerifyKB){$opts+=@('-VerifyKB',$VerifyKB)}
 Enter-RunStep HostEngine
 $engineClock=[Diagnostics.Stopwatch]::StartNew()
 & $exe -NoProfile -NonInteractive -File "$base\Collect.ps1" @opts
 $hostCode=$LASTEXITCODE
 Write-RunEvent RETURN HostEngine -Ms $engineClock.ElapsedMilliseconds -Code $hostCode
}
if($Action -ne 'Host'){
 $opts=$shared+@('-EventDays',$Days,'-NoPrompt','-NoMenu','-NoOpen','-OutputRoot',"$case\Domain")
 if($Action -eq 'Domain'){$opts+=$images}
 if($Profile -eq 'Quick'){$opts+=@('-SkipRemoteHealth','-SkipContentCheck','-SkipDcDiag')}
 Enter-RunStep DomainEngine
 $engineClock=[Diagnostics.Stopwatch]::StartNew()
 & $exe -NoProfile -NonInteractive -File "$base\Invoke-KavoshDomainDoctor.ps1" @opts
 $domainCode=$LASTEXITCODE
 Write-RunEvent RETURN DomainEngine -Ms $engineClock.ElapsedMilliseconds -Code $domainCode
}
Enter-RunStep CaseReport
if($forensic){$linksAfter=Get-LocalLinkCount}
$result=Publish-SuiteCase $base $case $Action $Profile $Days $LogBudgetMB $hostCode $domainCode -Forensic:$forensic -Before $linksBefore -After $linksAfter
Write-Host "Overview.html and Overview.fa.html generated."
Write-Host "Save this case manifest SHA-256 separately $($result.Hash)"
$script:ExitStatus=$result.Code
exit $script:ExitStatus
}catch{
 if(!$script:TraceFile -and $Action -ne 'Status'){Start-RunTrace}
 Write-RunEvent ERROR $script:CurrentStep $_
 Write-Host "Operation stopped during $script:CurrentStep. $($_.Exception.Message)" -ForegroundColor Red
 $script:ExitStatus=1
 exit 1
}finally{
 if($script:TraceFile){
  $end=if(!$script:TraceOwner){'RETURN'}else{'END'}
  Write-RunEvent $end Run -Ms $script:TraceClock.ElapsedMilliseconds -Code $script:ExitStatus
  try{
   $dir=New-LogFolder $PSScriptRoot $logGroup
   $name=Split-Path $script:TraceFile -Leaf
   if($ResumeId){$name='Admin-'+$name}
   [io.file]::Copy($script:TraceFile,"$dir\$name",$false)
   Write-Host "Saved log: $dir\$name"
  }catch{Write-Warning "Cannot copy log to this folder. Original log: $script:TraceFile"}
 }
 if($stagedCase){
  try{[io.directory]::Move($stagedCase,$reportPath)}
  catch{Write-Warning 'Could not move the legacy case. Its original location is shown below.';$reportPath=$stagedCase}
 }
 if($reportPath -and (Get-Command New-KavoshDashboard -ErrorAction SilentlyContinue)){
  if($script:DisplayJob){$script:DisplayJob.State.Units='Refreshing dashboard'}
  try{New-KavoshDashboard $PSScriptRoot}catch{Write-Warning 'Dashboard refresh failed. Use D to retry. Original reports are unchanged.'}
 }
 if($reportPath){Show-ReportFolder $reportPath -Incomplete:($script:ExitStatus -in 1,2)}
 elseif($reportGroup -and !$delegated){Write-Host 'No report was created for this run.'}
 Stop-KavoshDisplay
 $env:KAVOSH_SUPPORT_RUN=$priorRun
}
