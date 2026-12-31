#requires -Version 5.1
# Kavosh Windows Suite 4.3.0
[CmdletBinding()]
param(
 [ValidateSet('Menu','Check','Host','Combined','Domain','Trust','VMware','Update','Status','Prepare','Offline')][string]$Action='Menu',
 [ValidateSet('Quick','Deep')][string]$Profile='Quick',
 [ValidateRange(1,90)][int]$Days,
 [ValidateRange(16,32768)][int]$LogBudgetMB=512,
 [ValidatePattern('^[^"\r\n]*$')][string]$ChannelHours,
 [ValidateSet('Off','Quick','Deep','SignQuick','SignDeep')][string]$ImageScan='Off',
 [ValidateSet('Evidence','Quick','Deep')][string]$Mode='Evidence',
 [ValidateSet('Auto','Defender','ClamAV','Both')][string]$Engine='Auto',
 [string]$ApprovalFile,[switch]$Follow,[ValidatePattern('^\d{8}T\d{9}Z-[a-f0-9]{32}$')][string]$ResumeId,
 [switch]$ResumeMenu,[switch]$OnlineUpdates,
 [ValidatePattern('^(KB)?[0-9]{4,10}(,(KB)?[0-9]{4,10})*$')][string]$VerifyKB
)
$ErrorActionPreference='Stop'
$base=$PSScriptRoot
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
 if($Action -eq 'Status'){Show-RunStatus -Follow:$Follow;exit 0}
 if($Follow){throw 'Use -Follow with -Action Status.'}
$menu=$Action -eq 'Menu' -or $ResumeMenu
Write-Host 'Kavosh Windows Suite 4.3.0' -ForegroundColor Cyan
if($Action -eq 'Menu'){
 while($true){
  Write-Host ''
  Write-Host 'Kavosh | Main menu' -ForegroundColor Cyan
  Write-Host '0  Offline Quick on this computer (uses the prepared kit in this folder)'
  Write-Host '1  Local Windows assessment and CA review (client or server)'
  Write-Host '2  Combined Windows + domain and GPO assessment (uses internal network)'
  Write-Host '3  Domain, GPO and membership only (uses internal network)'
  Write-Host '4  Offline CA review only'
  Write-Host '5  ESXi and vCenter review'
  Write-Host '6  Local readiness and package check'
  Write-Host '7  Updates and optional tools'
  Write-Host '8  Show recent support logs'
  Write-Host '9  Check and refresh offline tools in this folder (connected PC)'
  $choice=Read-Host 'Choose 0-9 or Q to exit [6]'
  if($null -eq $choice -or $choice -eq 'Q'){exit 0}
  if(!$choice){$choice='6'}
  if($choice -notmatch '^[0-9]$'){Write-Host 'Invalid choice.';continue}
  $selected=@('Offline','Host','Combined','Domain','Trust','VMware','Check','Update','Status','Prepare')[[int]$choice]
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
Enter-RunStep $Action
. "$base\Modules\Suite.ps1"
. "$base\Modules\Portable.ps1"
if($Action -eq 'Prepare'){
 New-FieldKit $base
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
}elseif($Action -notin 'Status','Check','Trust','VMware','Offline'){
 $base=Get-LocalSuite $base
}
$offlineQuick=$Action -eq 'Offline'
if($offlineQuick){
 if(Test-Path -LiteralPath "$base\Ready\Field.csv"){$base="$base\Ready"}
 if(!(Test-Path -LiteralPath "$base\Field.csv")){throw 'Use Start Offline.cmd after option 9 finishes. To import a previous job choose 7 then I.'}
 if($OnlineUpdates -or $VerifyKB -or $ChannelHours){throw 'Offline Quick uses only its local 24-hour plan.'}
 $Profile='Quick';$Days=1;$Mode='Quick';$Engine='ClamAV';$ImageScan='Quick'
}
switch($Action){
 'Check'{Test-SuiteFiles $base;$script:ExitStatus=0;exit 0}
 'Update'{Show-KavoshUpdates $base $PSScriptRoot;$script:ExitStatus=0;exit $script:ExitStatus}
 'Trust'{& $exe -NoProfile -File "$base\TrustTools.ps1" -Action Review;$script:ExitStatus=$LASTEXITCODE;exit $script:ExitStatus}
 'VMware'{& "$base\Start VMware Review.cmd" -Interactive;$script:ExitStatus=$LASTEXITCODE;exit $script:ExitStatus}
}
Enter-RunStep Platform
$os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15
Assert-SuitePlatform $os $(if($offlineQuick){'Host'}else{$Action})
Write-Host "Target $env:COMPUTERNAME | $($os.Caption) | $Action"
if(![Environment]::Is64BitProcess){throw 'Use Start Kavosh.cmd or a 64-bit console.'}
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(!$admin -and $Action -ne 'Domain'){
 if(!$menu -and !$offlineQuick){Write-RunEvent ERROR NeedsAdmin;throw 'Run in a 64-bit administrator console.'}
 if(!$offlineQuick -and (Read-Host 'Administrator access is required. Continue with administrator access? [y/N]') -ne 'y'){Write-RunEvent CANCEL Elevation;$script:ExitStatus=0;exit 0}
 Enter-RunStep Elevation
 $resume=if($script:TraceFile){' -ResumeId '+$env:KAVOSH_SUPPORT_RUN}else{''}
 if($ApprovalFile){throw 'Run elevated when supplying an approval path.'}
 $entry=Join-Path $PSScriptRoot 'Invoke-Kavosh.ps1'
 $p=Start-Process -FilePath $exe -ArgumentList ('-NoProfile -File "' + $entry + '" -ResumeMenu -Action '+$Action+$resume) -Verb RunAs -Wait -PassThru
 $script:ExitStatus=$p.ExitCode;exit $script:ExitStatus
}
Enter-RunStep Options
if(!$Days){$Days=if($Profile -eq 'Quick'){1}else{7}}
. "$PSScriptRoot\LogArchive.ps1"
. "$PSScriptRoot\ImageAudit.ps1"
$pin=''
if($offlineQuick){
 Enter-RunStep VerifyKit
 $base=Get-LocalSuite $base
 $pin=Confirm-FieldKit $base $ApprovalFile
 $Action='Host'
 Write-Host 'Offline Quick | 24 hours | cached patch data | ClamAV targeted scan and process files. No downloads or installation.'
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
Enter-RunStep CaseFolder
$case=New-SuiteCase $base $admin
Write-Host "Case directory $case"
$shared=@('-Profile',$Profile,'-LogBudgetMB',$LogBudgetMB)
if($ChannelHours){$shared+=@('-ChannelHours',$ChannelHours)}
$images=@('-ImageScan',$ImageScan)
if($pin){$images+=@('-OfflineHash',$pin)}
$hostCode=$null;$domainCode=$null
if($Action -ne 'Domain'){
 $opts=$shared+$images+@('-Days',$Days,'-SuiteCase',(Split-Path $case -Leaf),'-Mode',$Mode,'-Engine',$Engine)
 if($offlineQuick){$opts+='-OfflineOnly'}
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
$result=Publish-SuiteCase $base $case $Action $Profile $Days $LogBudgetMB $hostCode $domainCode
Write-Host "Open $case\Overview.html or Overview.fa.html"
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
 $env:KAVOSH_SUPPORT_RUN=$priorRun
}
