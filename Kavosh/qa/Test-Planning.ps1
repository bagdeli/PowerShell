#requires -Version 5.1
param([Parameter(Mandatory=$true)]$Build)
$ErrorActionPreference='Stop'
$root="$Build\KavoshSuite-4.6.0"
. "$root\Modules\Maintenance.ps1"
. "$root\Modules\Suite.ps1"
. "$root\Modules\PatchOps.ps1"
. "$root\Modules\Dashboard.ps1"
. "$root\Migration\DHCP\ReportFolder.ps1"
$count=0
function Confirm-Planning($ok,$label){if(!$ok){throw "Planning check failed: $label"};$script:count++}
function Expect-Failure($Block){$bad=$false;try{& $Block|Out-Null}catch{$bad=$true};Confirm-Planning $bad 'expected rejection'}
$work=[io.directory]::CreateDirectory("$env:TEMP\KavoshPlan$([guid]::NewGuid().ToString('N'))").FullName
$id=[guid]::NewGuid().ToString('D')
function Example-Row($Key,$Older){
 Convert-PatchRow @{Identity=@{UpdateID=$Key;RevisionNumber=5};KBArticleIDs=@('1000001');BrowseOnly=$false;IsHidden=$false;SupersededUpdateIDs=$Older}
}
$a=Example-Row $id @('b')
$b=Example-Row 'b' @('c')
$c=Example-Row 'c' @('b')
$model=New-MaintenanceState
$model.State='OfflineCatalog';$model.Pending=@($a);$model.Reboot=$false
Set-PatchDecisions $model @($b,$c) $true
Confirm-Planning ($a.Decision -eq 'Review') 'indirect loop'
$c.ReplacedIDs=''
Set-PatchDecisions $model @($b,$c) $false
Confirm-Planning ($a.Decision -eq 'Review') 'expanded search failure'
Set-PatchDecisions $model @() $true
Confirm-Planning ($a.Decision -eq 'Review') 'missing older IDs'
$a.ReplacedIDs='b;c'
Set-PatchDecisions $model @($b,$c) $true
Confirm-Planning ($a.Decision -eq 'Candidate') 'converging graph is not a loop'
$h=[pscustomobject]@{HostKey='fixture';Computer='<demo>';Edition='Server';Architecture='x64';Build='26100';Revision=123;Restart=$false;Status='Clear';InstalledKB=@();Checks=@(@{Check='Sample';Status='Clear';Detail='Safe'})}
$model.Health=$h;$model.CheckedUtc='2025-01-02T00:00:00Z';$model.CatalogSHA256='new'
$prior=[pscustomobject]@{Health=$h;CheckedUtc='2025-01-01T00:00:00Z';State='OfflineCatalog';CatalogSHA256='old';Pending=@((Example-Row 'old' @()))}
$changes=@(Compare-PatchRuns $prior $model)
Confirm-Planning ($changes.Count -eq 2 -and $changes.Change -contains 'Newly offered' -and $changes.Change -contains 'No longer offered - installation unconfirmed') 'comparison without proof'
$h.InstalledKB=@('KB1000001')
Confirm-Planning (@(Compare-PatchRuns $prior $model).Change -contains 'KB record present') 'installed evidence'
$prior.Health=$h.PSObject.Copy();$prior.Health.HostKey='other'
Expect-Failure {Compare-PatchRuns $prior $model}
$prior.Health=$h
$first=New-ReportFolder $work Patches
$prior|ConvertTo-Json -Depth 7|Set-Content "$first\Patches.json" -Encoding UTF8
$path=New-ReportFolder $work Patches
Save-PatchContext $path $model
Confirm-Planning ((Test-Path "$path\Comparison.csv") -and $model.PreviousUtc) 'automatic comparison'
$model|ConvertTo-Json -Depth 7|Set-Content "$path\Patches.json" -Encoding UTF8
Write-PatchPages $path $model
$req="$path\UpdateRequest.json"
$request=Read-PackageRequest $req
Confirm-Planning ($request.Items.Count -eq 1 -and !(Get-Content $req -Raw).Contains('fixture')) 'private request'
$empty=New-MaintenanceState
$empty.Reboot=$true;$empty.State='OfflineCatalog'
Write-PatchPages $first $empty
Confirm-Planning ((Get-Content "$first\Patches.en.html" -Raw).Contains('Restart pending')) 'restart despite empty result'
New-KavoshDashboard $work
New-KavoshDashboard $work
$dash=(Get-ChildItem "$work\Report\Dashboard" -Recurse -Filter Dashboard.fa.html)[0]
$page=[io.file]::ReadAllText($dash.FullName)
Confirm-Planning ($page.Contains('&lt;demo&gt;') -and $page.Contains('Patches.fa.html') -and !$page.Contains('<demo>')) 'dashboard escaping'
Confirm-Planning (@(Get-ReportHistory $work -All).Count -eq 2) 'history excludes dashboard'
$name='windows11.0-kb1000001-x64_example.msu'
$source="$work\sample.dat"
[io.file]::WriteAllText($source,'fixture')
$digest=[convert]::ToBase64String([security.cryptography.sha256]::Create().ComputeHash([io.file]::ReadAllBytes($source)))
$text=@"
downloadInformation[0].updateID ='$id';
downloadInformation[0].files[0] = new Object();
downloadInformation[0].files[0].fileName = '$name';
downloadInformation[0].files[0].url = 'https://catalog.sf.dl.delivery.mp.microsoft.com/$name';
downloadInformation[0].files[0].sha256 = '$digest';
"@
$file=Convert-CatalogDialog $text $a x64
Confirm-Planning ($file.Role -eq 'Target' -and $file.KB -eq $a.KB) 'resolve exact ID'
Expect-Failure {Convert-CatalogDialog $text $a arm64}
Expect-Failure {Convert-CatalogDialog ($text.Replace('microsoft.com','microsoft.com.example.org')) $a x64}
Expect-Failure {Convert-CatalogDialog ($text.Replace('https:','http:')) $a x64}
Expect-Failure {Convert-CatalogDialog ($text.Replace($id,'other')) $a x64}
Expect-Failure {Convert-CatalogDialog ($text.Replace($digest,'AAAA')) $a x64}
Expect-Failure {Convert-CatalogDialog ($text.Replace('kb1000001','kb9999999')) $a x64}
$pack=New-ReportFolder $work Pack
$verify=New-ReportFolder $work VerifyPack
function Get-PatchHealth {return $h}
function Get-AuthenticodeSignature {return @{Status=$script:trust;SignerCertificate=@{Subject='CN=Test, O=Microsoft Corporation, C=US'}}}
function Resolve-MicrosoftFiles($Item,$Architecture){Convert-CatalogDialog $text $Item $Architecture}
function Read-Host {return 'Y'}
function Invoke-WebRequest($Uri,$OutFile,[switch]$UseBasicParsing,$MaximumRedirection,$TimeoutSec,$ErrorAction){[io.file]::Copy($source,$OutFile)}
$script:trust='NotTrusted'
Expect-Failure {Confirm-UpdateFile $source $file.SHA256 -Online}
$script:trust='Valid'
Confirm-Planning ((New-UpdatePack $req $pack) -eq 0) 'mock download'
$kit="$pack\OfflineUpdatePack"
Confirm-Planning ((Test-UpdatePack $kit $verify $work) -eq 0) 'verified pack'
$h.Revision=124
Expect-Failure {Test-UpdatePack $kit $verify $work}
$h.Revision=123
[io.file]::AppendAllText("$kit\$name",'bad')
Expect-Failure {Test-UpdatePack $kit $verify $work}
"PASS $count planning checks on $($PSVersionTable.PSVersion)"
