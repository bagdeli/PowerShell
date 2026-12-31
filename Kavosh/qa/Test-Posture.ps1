param($Build)
$ErrorActionPreference='Stop'
$root="$Build\KavoshSuite-5.1.0"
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
$log=[pscustomobject]@{Channel='Security';Enabled=$true;CapacityBytes=192MB;FileBytes=10MB;Mode='Circular';Full=$false;Records=12;OldestUTC=$at.AddDays(-30).ToString('o');NewestUTC=$at.ToString('o');CheckedUTC=$at.ToString('o')}
function Verify-LogState($key,$target){
 $match=@(Get-LogControls @($log) 30|Where-Object Check -eq $key)
 if($match.Count -ne 1 -or $match[0].State -ne $target){throw "Unexpected $key $($match.State)"}
}
Verify-LogState 'Span hours' Pass
Verify-LogState 'Maximum MiB' Pass
$log.CapacityBytes=192MB-1;$log.OldestUTC=$at.AddDays(-30).AddSeconds(1).ToString('o')
Verify-LogState 'Maximum MiB' Review
Verify-LogState 'Span hours' Review
$log.NewestUTC=$at.AddHours(3).ToString('o')
Verify-LogState 'Span hours' Unknown
$log.NewestUTC=$at.AddDays(-2).ToString('o')
Verify-LogState 'Latest age hours' Review
$log.Full=$true
Verify-LogState 'Mode / Full' Review
$a=@(Get-AuditChecks @('x,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,','x,{0cce9217-69ae-11d9-bed3-505054503030},Success,','x,{0cce9235-69ae-11d9-bed3-505054503030},untranslated,') $true)
if($a.Count -ne 12 -or $a[0].State -ne 'Pass' -or $a[1].State -ne 'Review' -or $a[3].State -ne 'Unknown'){throw 'Audit policy parsing'}
function Get-ItemPropertyValue {param($LiteralPath,$Name,$ErrorAction) if($Name -eq 'EnableLUA'){1}elseif($Name -eq 'EnableMulticast'){1}}
$regs=@(Get-ExplicitPolicyChecks)
if($regs.Count -ne 21 -or $regs[0].State -ne 'Pass' -or $regs[1].State -ne 'Unknown' -or $regs[12].State -ne 'Review'){throw 'Explicit checks'}
$fw=@(Get-FirewallChecks @([pscustomobject]@{Name='Domain';Enabled='True';LogMaxSizeKilobytes=16383;LogBlocked='NotConfigured'}))
if($fw[0].State -ne 'Pass' -or $fw[2].State -ne 'Unknown' -or $fw[3].State -ne 'Review'){throw 'Firewall criteria'}
$null=Save-ComplianceReport $path ($policy+$regs+$fw+$a) $list Deep $false @($log) 90
$report=[io.file]::ReadAllText("$path\Compliance.en.html")
if(!$report.Contains('90 days') -or !$report.Contains('CIS v8.1') -or !$report.Contains('NIST 800-63B-4') -or !(Test-Path "$path\LogSources.csv")){throw 'Deep report'}
foreach($m in [regex]::Matches($report,"href='#([^']+)'")){if(!$report.Contains("id='$($m.Groups[1].Value)'")){throw 'Broken link'}}
'PASS endpoint inventory, missing provider, age and policy checks'
