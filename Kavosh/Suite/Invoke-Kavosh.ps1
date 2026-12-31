#requires -Version 5.1
# Kavosh Windows Suite 4.0.0
[CmdletBinding()]
param(
 [ValidateSet('Menu','Check','Host','Combined','Domain','Trust','VMware','Update')][string]$Action='Menu',
 [ValidateSet('Quick','Deep')][string]$Profile='Quick',
 [ValidateRange(1,90)][int]$Days,
 [ValidateRange(16,32768)][int]$LogBudgetMB=512,
 [ValidatePattern('^[^"\r\n]*$')][string]$ChannelHours,
 [ValidateSet('Off','Quick','Deep','SignQuick','SignDeep')][string]$ImageScan='Off',
 [ValidateSet('Evidence','Quick','Deep')][string]$Mode='Evidence',
 [ValidateSet('Auto','Defender','ClamAV','Both')][string]$Engine='Auto',
 [switch]$ResumeMenu,[switch]$OnlineUpdates,
 [ValidatePattern('^(KB)?[0-9]{4,10}(,(KB)?[0-9]{4,10})*$')][string]$VerifyKB
)
$ErrorActionPreference='Stop'
$base=$PSScriptRoot
$exe=(Get-Process -Id $PID).Path
. "$base\Modules\Suite.ps1"
$menu=$Action -eq 'Menu' -or $ResumeMenu
Write-Host 'Kavosh Windows Suite 4.0.0' -ForegroundColor Cyan
if($Action -eq 'Menu'){
 Write-Host '1  Local Windows assessment and CA review (client or server)'
 Write-Host '2  Combined Windows + domain and GPO assessment (uses internal network)'
 Write-Host '3  Domain, GPO and membership only (uses internal network)'
 Write-Host '4  Offline CA review only'
 Write-Host '5  ESXi and vCenter review'
 Write-Host '6  Local readiness and package check'
 Write-Host '7  Updates and optional tools'
 do{$choice=(Read-Host 'Choose 1-7 or Q to exit [6]').Trim()}until($choice -in '','1','2','3','4','5','6','7','Q')
 if($choice -eq 'Q'){exit 0}
 if(!$choice){$choice='6'}
 $Action=@('Host','Combined','Domain','Trust','VMware','Check','Update')[[int]$choice-1]
}
switch($Action){
 'Check'{Test-SuiteFiles $base;exit 0}
 'Update'{& "$base\Update.cmd";exit $LASTEXITCODE}
 'Trust'{& $exe -NoProfile -File "$base\TrustTools.ps1" -Action Review;exit $LASTEXITCODE}
 'VMware'{& "$base\Start VMware Review.cmd" -Interactive;exit $LASTEXITCODE}
}
$os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15
Assert-SuitePlatform $os $Action
Write-Host "Target $env:COMPUTERNAME | $($os.Caption) | $Action"
if(![Environment]::Is64BitProcess){throw 'Use Start Kavosh.cmd or a 64-bit console.'}
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(!$admin -and $Action -ne 'Domain'){
 if(!$menu){throw 'Run in a 64-bit administrator console.'}
 if((Read-Host 'Administrator access is required. Continue with administrator access? [y/N]') -ne 'y'){exit 0}
 $p=Start-Process -FilePath $exe -ArgumentList ('-NoProfile -File "' + $PSCommandPath + '" -ResumeMenu -Action '+$Action) -Verb RunAs -Wait -PassThru
 exit $p.ExitCode
}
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
 & $exe -NoProfile -NonInteractive -File "$base\Collect.ps1" @opts
 $hostCode=$LASTEXITCODE
}
if($Action -ne 'Host'){
 $opts=$shared+@('-EventDays',$Days,'-NoPrompt','-NoMenu','-NoOpen','-OutputRoot',"$case\Domain")
 if($Action -eq 'Domain'){$opts+=$images}
 if($Profile -eq 'Quick'){$opts+=@('-SkipRemoteHealth','-SkipContentCheck','-SkipDcDiag')}
 & $exe -NoProfile -NonInteractive -File "$base\Invoke-KavoshDomainDoctor.ps1" @opts
 $domainCode=$LASTEXITCODE
}
$result=Publish-SuiteCase $base $case $Action $Profile $Days $LogBudgetMB $hostCode $domainCode
Write-Host "Open $case\Overview.html or Overview.fa.html"
Write-Host "Save this case manifest SHA-256 separately $($result.Hash)"
exit $result.Code
