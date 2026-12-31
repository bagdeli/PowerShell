#requires -Version 5.1
# Kavosh Windows Suite 4.1.1
[CmdletBinding()]
param(
 [ValidateSet('Menu','Check','Host','Combined','Domain','Trust','VMware','Update','Status')][string]$Action='Menu',
 [ValidateSet('Quick','Deep')][string]$Profile='Quick',
 [ValidateRange(1,90)][int]$Days,
 [ValidateRange(16,32768)][int]$LogBudgetMB=512,
 [ValidatePattern('^[^"\r\n]*$')][string]$ChannelHours,
 [ValidateSet('Off','Quick','Deep','SignQuick','SignDeep')][string]$ImageScan='Off',
 [ValidateSet('Evidence','Quick','Deep')][string]$Mode='Evidence',
 [ValidateSet('Auto','Defender','ClamAV','Both')][string]$Engine='Auto',
 [switch]$Follow,[ValidatePattern('^\d{8}T\d{9}Z-[a-f0-9]{32}$')][string]$ResumeId,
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
Write-Host 'Kavosh Windows Suite 4.1.1' -ForegroundColor Cyan
if($Action -eq 'Menu'){
 Write-Host '1  Local Windows assessment and CA review (client or server)'
 Write-Host '2  Combined Windows + domain and GPO assessment (uses internal network)'
 Write-Host '3  Domain, GPO and membership only (uses internal network)'
 Write-Host '4  Offline CA review only'
 Write-Host '5  ESXi and vCenter review'
 Write-Host '6  Local readiness and package check'
 Write-Host '7  Updates and optional tools'
 Write-Host '8  Show recent support logs and last recorded activity'
 do{$choice=(Read-Host 'Choose 1-8 or Q to exit [6]').Trim()}until($choice -in '','1','2','3','4','5','6','7','8','Q')
 if($choice -eq 'Q'){exit 0}
 if($choice -eq '8'){Show-RunStatus;exit 0}
 if(!$choice){$choice='6'}
 $Action=@('Host','Combined','Domain','Trust','VMware','Check','Update')[[int]$choice-1]
}
Start-RunTrace -ResumeId $ResumeId
Enter-RunStep $Action
. "$base\Modules\Suite.ps1"
switch($Action){
 'Check'{Test-SuiteFiles $base;$script:ExitStatus=0;exit 0}
 'Update'{& "$base\Update.cmd" -FromSuite;$script:ExitStatus=$LASTEXITCODE;exit $script:ExitStatus}
 'Trust'{& $exe -NoProfile -File "$base\TrustTools.ps1" -Action Review;$script:ExitStatus=$LASTEXITCODE;exit $script:ExitStatus}
 'VMware'{& "$base\Start VMware Review.cmd" -Interactive;$script:ExitStatus=$LASTEXITCODE;exit $script:ExitStatus}
}
Enter-RunStep Platform
$os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15
Assert-SuitePlatform $os $Action
Write-Host "Target $env:COMPUTERNAME | $($os.Caption) | $Action"
if(![Environment]::Is64BitProcess){throw 'Use Start Kavosh.cmd or a 64-bit console.'}
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(!$admin -and $Action -ne 'Domain'){
 if(!$menu){Write-RunEvent ERROR NeedsAdmin;throw 'Run in a 64-bit administrator console.'}
 if((Read-Host 'Administrator access is required. Continue with administrator access? [y/N]') -ne 'y'){Write-RunEvent CANCEL Elevation;$script:ExitStatus=0;exit 0}
 Enter-RunStep Elevation
 $resume=if($script:TraceFile){' -ResumeId '+$env:KAVOSH_SUPPORT_RUN}else{''}
 $p=Start-Process -FilePath $exe -ArgumentList ('-NoProfile -File "' + $PSCommandPath + '" -ResumeMenu -Action '+$Action+$resume) -Verb RunAs -Wait -PassThru
 $script:ExitStatus=$p.ExitCode;exit $script:ExitStatus
}
Enter-RunStep Options
if(!$Days){$Days=if($Profile -eq 'Quick'){1}else{7}}
. "$base\LogArchive.ps1"
. "$base\ImageAudit.ps1"
$pin=''
if($menu){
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
  Write-Host "Support log: $script:TraceFile"
 }
 $env:KAVOSH_SUPPORT_RUN=$priorRun
}
