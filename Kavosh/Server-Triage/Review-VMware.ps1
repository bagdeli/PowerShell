#requires -Version 5.1
[CmdletBinding()]
param(
 [string]$ESXi,[string]$SSHUser,[ValidateRange(1,65535)][int]$SSHPort=22,
 [string]$vCenter,[ValidateRange(1,65535)][int]$VCPort=443,
 [ValidateRange(1,720)][int]$Hours=24,[ValidateSet('Quick','Deep')][string]$Profile='Quick',
 [switch]$CheckPrerequisites,[switch]$Interactive
)
$ErrorActionPreference='Stop'
if($env:KAVOSH_SUPPORT_RUN -and (Test-Path -LiteralPath "$PSScriptRoot\Diagnostics.ps1")){
 . "$PSScriptRoot\Diagnostics.ps1"
 Start-RunTrace -Child
}
try{

$base=$PSScriptRoot
$hasLibrary=Test-Path -LiteralPath "$base\Migration\DHCP\ReportFolder.ps1"
if($hasLibrary){. "$base\Migration\DHCP\ReportFolder.ps1"}
$version=([IO.File]::ReadAllText("$base\Tool.json")|ConvertFrom-Json).Version
Write-Host "Kavosh Server Triage $version | VMware review"
$hasSSH=Test-Path -LiteralPath "$env:windir\System32\OpenSSH\ssh.exe" -PathType Leaf
$core=Get-Module -ListAvailable VMware.VimAutomation.Core | Sort-Object Version -Descending|Select-Object -First 1
Write-Host "Windows OpenSSH Client: $hasSSH | PowerShell $($PSVersionTable.PSVersion) | PowerCLI Core: $($core.Version)"
if(!$hasSSH){Write-Host 'For ESXi, install OpenSSH Client only on a supported management PC. See README.md.'}
if(!$core){Write-Host 'For vCenter, use PowerShell 7.4+ and the official VCF.PowerCLI package. See README.md.'}
function Save-VMRequirements {
 if($hasLibrary){
  Save-CheckReport $base VMwareTools {
   "Windows OpenSSH Client: $hasSSH"
   "PowerShell: $($PSVersionTable.PSVersion)"
   "VMware.VimAutomation.Core: $($core.Version)"
   if(!$hasSSH){'ESXi requires OpenSSH Client.'}
   if(!$core){'vCenter requires PowerCLI.'}
   'No host connection performed.'
  }
 }
}
if($CheckPrerequisites){
 Save-VMRequirements
 Write-Host 'OpenSSH Client: https://learn.microsoft.com/windows-server/administration/openssh/openssh_install_firstuse'
 Write-Host 'PowerCLI: https://developer.broadcom.com/powercli/installation-guide'
 Write-Host 'No installation or host connection performed.'
 return
}
if($Interactive -or (!$ESXi -and !$vCenter)){
 Write-Host '1. ESXi via SSH    2. vCenter via HTTPS    3. Both    4. Prerequisites    Q. Exit'
 $choice=Read-Host 'Choose [1]'
 if($choice -eq '4'){Save-VMRequirements;return}
 if($choice -eq 'Q'){Write-Host 'Cancelled. No report created.';return}
 if($choice -notin '','1','2','3'){throw 'Invalid selection.'}
 if($choice -in '','1','3'){
  $ESXi=(Read-Host 'ESXi host name or IPv4').Trim()
  if(!$ESXi){throw 'ESXi host required.'}
 }
 if($choice -in '2','3'){
  $vCenter=(Read-Host 'vCenter DNS name matching the server certificate').Trim()
  if(!$vCenter){throw 'vCenter name required.'}
 }
 $inputHours=Read-Host 'Hours to review (1-720) [24]'
 if($inputHours){$Hours=[int]$inputHours}
 $depth=Read-Host 'Q Quick (5,000) or D Deep (50,000) records per source file or vCenter [Q]'
 if($depth -notin '','Q','D'){throw 'Invalid depth.'}
 if($depth -eq 'D'){$Profile='Deep'}
 Write-Host 'Current log tails can contain private commands and data outside the report window.'
 if((Read-Host 'Read authorized sources and save private evidence locally? [Y/n]') -notin '','Y'){return}
}
if($ESXi -and !$SSHUser){$SSHUser=Read-Host 'Authorized ESXi SSH account'}
. "$base\Modules\Core.ps1"
. "$base\Modules\Report.ps1"
. "$base\Modules\VMware.ps1"
$simulated=$false
$limit=if($Profile -eq 'Quick'){5000}else{50000}
$toUtc=[datetime]::UtcNow
$fromUtc=$toUtc.AddHours(-$Hours)
$utf=New-Object Text.UTF8Encoding($true)
$root=if($hasLibrary){New-ReportFolder $base VMware}else{Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) ("Kavosh\VMware\"+$toUtc.ToString('yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))}
[void][IO.Directory]::CreateDirectory($root)
$records=New-Object Collections.ArrayList
$coverage=New-Object Collections.ArrayList
if($ESXi){
 if($script:TraceFile){Write-RunEvent START ESXi}
 try{Get-HostEvidence}catch{if($script:TraceFile){Write-RunEvent ERROR ESXi $_};Add-VMCoverage 'ESXi SSH' ERROR 0 $_.Exception.Message}
}
if($vCenter){
 if($script:TraceFile){Write-RunEvent START vCenter}
 try{Get-CenterEvidence}catch{if($script:TraceFile){Write-RunEvent ERROR vCenter $_};Add-VMCoverage 'vCenter' ERROR 0 $_.Exception.Message}
}
if($script:TraceFile){Write-RunEvent START VMwareReport}
Publish-VMReport
if($hasLibrary){Show-ReportFolder $root -Incomplete:([bool]@($coverage|Where-Object State -in 'PARTIAL','ERROR').Count)}
if(@($coverage|Where-Object State -in 'PARTIAL','ERROR').Count){exit 2}
}catch{
 if($hasLibrary){Show-ReportFolder $root -Incomplete}
 if($script:TraceFile){Write-RunEvent ERROR VMware $_}
 throw
}
