param($Build)
$ErrorActionPreference='Stop'
$root="$Build\KavoshSuite-5.0.1"
. "$root\Modules\Posture.ps1"
$at=[datetime]::UtcNow
$svc=[pscustomobject]@{Name='ekrn';State='Running'}
$agent=[pscustomobject]@{DisplayName='ESET Management Agent'}
if(@(Resolve-EndpointInventory $agent @() $null $null @() @() $at).Count -ne 1){throw 'Management agent misclassified'}
$list=@(Resolve-EndpointInventory $agent $svc $null $null @() @() $at)
if($list[0].RealTime -ne 'Unknown' -or $null -ne $list[0].AgeHours){throw 'Unsupported assertion'}
$prod=[pscustomobject]@{FullName='ESET Server Security';StatusCode=0;VirusDBLastUpdate=$at.AddHours(-80)}
$features=[pscustomobject]@{Name='CLIENT_FILE_AV';Status=2}
$list=@(Resolve-EndpointInventory @() $svc $null $prod $features @() $at)
if($list[0].RealTime -ne 'Enabled' -or $list[0].AgeHours -ne 80){throw 'Provider data'}
function Get-CimInstance {[pscustomobject]@{PartOfDomain=$false;DomainRole=4}}
$rows=@(Get-ComplianceRows $env:TEMP $false $false $list)
if(!($rows|Where-Object State -eq 'Review')){throw 'Old signatures'}
$limits=[ordered]@{MinimumPasswordLength=@(14,999,'14');LockoutBadCount=@(1,10,'1-10');PasswordHistorySize=@(24,999,'24')}
$policy=@(Get-PolicyRows Local @{MinimumPasswordLength=3;LockoutBadCount=0} $limits)
if(($policy.State -join '/') -ne 'Review/Review/Unknown'){throw 'Password rules'}
$path=Join-Path $env:TEMP ([guid]::NewGuid().ToString())
[void][io.directory]::CreateDirectory($path)
if((Save-ComplianceReport $path $policy $list Quick $false) -ne 2){throw 'Gap status'}
if(!(Test-Path "$path\Compliance.fa.html") -or !(Test-Path "$path\Compliance.en.html")){throw 'Missing report'}
if(!([io.file]::ReadAllText("$path\Compliance.fa.html").Contains('LockoutBadCount</td><td>0</td>'))){throw 'Zero hidden'}
'PASS endpoint inventory, missing provider, age and policy checks'
