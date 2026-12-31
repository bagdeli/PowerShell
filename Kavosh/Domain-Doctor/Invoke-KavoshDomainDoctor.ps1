#requires -Version 5.1
<#
.SYNOPSIS
    Kavosh Domain Doctor. Read-only domain and endpoint assessment with an optional repair menu.
.DESCRIPTION
    Windows 10 and later or Windows Server 2016 and later, including Server Core.
    Reports are self-contained. No module, package or feature is installed by this script.
    Use -ReplayPath to re-evaluate a report without domain access.
.EXAMPLE
    .\Invoke-KavoshDomainDoctor.ps1 -NoPrompt -NoOpen
.EXAMPLE
    .\Invoke-KavoshDomainDoctor.ps1 -UserName CONTOSO\alex -GpoName 'Drive*' -NoMenu
#>
[CmdletBinding()]
param(
    [string]$GpoName,
    [string]$UserName,
    [string]$ExpectedUserGroup,
    [string]$ExpectedComputerGroup,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$OutputRoot,
    [string]$ReplayPath,
    [string]$CompareWith,
    [ValidateSet('Quick','Deep')][string]$Profile='Deep',
    [ValidateRange(16,32768)][int]$LogBudgetMB=256,
    [ValidatePattern('^[^"\r\n]*$')][string]$ChannelHours='',
    [ValidateSet('Off','Quick','Deep','SignQuick','SignDeep')][string]$ImageScan='Off',
    [switch]$Interactive,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$OfflineHash,
    [ValidateRange(1,90)][int]$EventDays=3,
    [ValidateRange(1,43200)][int]$MaxReplicationMinutes=240,
    [ValidateRange(3,120)][int]$TimeoutSeconds=15,
    [switch]$SkipRemoteHealth,
    [switch]$SkipContentCheck,
    [switch]$SkipDcDiag,
    [switch]$AskForTarget,
    [switch]$NoPrompt,
    [switch]$NoMenu,
    [switch]$NoOpen
)
$ErrorActionPreference='Stop'
if($env:KAVOSH_SUPPORT_RUN -and (Test-Path -LiteralPath "$PSScriptRoot\Diagnostics.ps1")){
 . "$PSScriptRoot\Diagnostics.ps1"
 Start-RunTrace -Child
}

$script:ToolRoot=$PSScriptRoot
$ToolVersion='3.4.0'
$Company="Kavosh Etela'at Radin Parsian"
$CompanyUrl='https://kavosh.info'
$CompanyMail='info@kavosh.info'
foreach($module in 'Core','HostHealth','Directory','Controllers','PolicyResults','PolicyCopies','Report','Repairs','Archive'){
    . (Join-Path $script:ToolRoot "lib\$module.ps1")
}

. "$PSScriptRoot\LogArchive.ps1"
. "$PSScriptRoot\ImageAudit.ps1"
function Invoke-Diagnosis {
    $oldActions=@($script:Data.Actions | Where-Object {$_})
    New-DiagnosticState
    foreach($a in $oldActions){Add-Row Actions $a}
    $label=if($ReplayPath){'Review'}else{$env:COMPUTERNAME}
    $dest=Join-Path $OutputRoot ('{0}_{1:yyyyMMdd_HHmmss_fff}_{2}' -f $label,(Get-Date),([guid]::NewGuid().ToString('N').Substring(0,6)))
    $script:ReportDir=[IO.Directory]::CreateDirectory($dest).FullName
    try {
        if($ReplayPath){
            Invoke-Stage 'Stored evidence' {Read-PreviousRun $ReplayPath}
        }else{
            $collectEnd=[DateTime]::UtcNow
            $script:LogStore=$null
            Invoke-Stage 'Native log archive' {
                Start-LogArchive (Join-Path $script:ReportDir 'LogArchive') $collectEnd.AddDays(-$EventDays) $collectEnd $LogBudgetMB $ChannelHours $Profile
                $primary='Security','System','Application','Microsoft-Windows-GroupPolicy/Operational','Microsoft-Windows-SMBClient/Connectivity','Microsoft-Windows-User Profile Service/Operational','Microsoft-Windows-WindowsUpdateClient/Operational','Microsoft-Windows-DNS-Client/Operational','Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-User Device Registration/Admin'
                Export-LocalEventArchive $primary {param($file,$logName) Read-PolicyTrace $file $logName; Save-AuditRows $file $logName}
            }
            $script:ComputerSystem=$null
            $script:Data.System['Computer']=$env:COMPUTERNAME
            $script:Data.System['PowerShell']=$PSVersionTable.PSVersion.ToString()
            $script:Data.System['Local administrator']=Test-IsAdmin
            $script:Data.System['Directory credentials']=if($Credential){'Supplied for LDAP, directory APIs and remote CIM. Native tools and SMB use the process identity.'}else{'Process identity'}
            $script:Data.System['Local event window']="$EventDays days"
            $script:Data.System['Replication age threshold']="$MaxReplicationMinutes minutes"
            $script:Data.System['GPO filter']=if($GpoName){$GpoName}else{'All visible policies in computer domain'}
            $script:CoreOS=(Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' InstallationType) -match 'Core|Nano'
            Invoke-Stage 'Windows identity and role' {
                $script:ComputerSystem=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec $TimeoutSeconds
                $cs=$script:ComputerSystem
                if($null -eq $cs.DomainRole -or [int]$cs.DomainRole -notin 0,1,2,3,4,5){throw 'Windows did not return a recognized domain role.'}
                $script:Role=[int]$cs.DomainRole
                $script:OnDC=$script:Role -in 4,5
                $script:Data.System['Role']=Get-RoleLabel $script:Role
                $script:Data.System['Server Core']=$script:CoreOS
                $script:Data.System['Domain']=$cs.Domain
                if(-not $script:TargetUser){$script:TargetUser=$cs.UserName}
                if(-not $script:TargetUser -and $env:USERDOMAIN -and $env:USERDOMAIN -ne $env:COMPUTERNAME -and $env:USERNAME -notlike '*$'){$script:TargetUser="$env:USERDOMAIN\$env:USERNAME"}
                $script:Data.System['Console user']=$script:TargetUser
                $script:Data.System['Logon server (process)']=$env:LOGONSERVER
                if(-not (Test-IsAdmin)){Add-Finding Warning NOT_ELEVATED 'Some local checks need elevation' 'The process is not elevated.' 'Run as a local administrator on the affected host when permitted. Domain administrator membership is not required for every check.'}
            }
            Invoke-Stage 'Built-in providers' {Read-PlatformReadiness}
            Invoke-Stage 'System and restart state' {Invoke-SystemChecks}
            Invoke-Stage 'Resources, profiles and services' {Read-HostHealth}
            Invoke-Stage 'Devices, storage and update configuration' {Read-WindowsReliability}
            Invoke-Stage 'Session, SMB and certificates' {Read-SessionHealth}
            Invoke-Stage 'Interfaces, DC locators and DNS' {Read-NetworkHealth}
            if($script:ComputerSystem.PartOfDomain){
                Invoke-Stage 'Time, site and secure channel' {Read-DomainTrust}
                Invoke-Stage 'Directory and controllers' {Invoke-DirectoryInventory}
            }elseif($script:ComputerSystem){
                Add-Check Domain 'Membership' SKIP 'Workgroup computer. Domain-specific checks are not applicable.'
                Add-Finding Info NOT_DOMAIN_JOINED 'The host is not joined to an AD domain' $env:COMPUTERNAME 'Confirm whether domain membership is intended for this device.'
            }else{Add-CoverageGap Domain 'Membership' 'Host role could not be determined.'}
            Invoke-Stage 'Resultant Set of Policy' {Invoke-GpResult}
            if($script:Context){
                Invoke-Stage 'Policy membership comparison' {Compare-PolicyGroups}
                foreach($kind in 'User','Computer'){
                    $expected=if($kind -eq 'User'){$ExpectedUserGroup}else{$ExpectedComputerGroup}
                    if($expected){
                        $home=$script:DomainSets.Values|Where-Object {$_.Targets.ContainsKey($kind)}|Select-Object -First 1
                        if($home){Invoke-Stage "Expected group / $kind" {Compare-ExpectedGroup $kind $expected $home}}
                        else{Add-CoverageGap 'Expected membership' $kind 'The appropriate domain could not be established.'}
                    }
                }
                if($SkipContentCheck){Add-Check GPO 'Configuration file comparison' SKIP 'Omitted by request. Version checks remain active.'}
                Invoke-Stage 'Policy copies and targeting' {Invoke-PolicyInventory $script:Context}
            }
            Invoke-Stage 'Windows event channels' {Read-LocalEvents}
            if($ImageScan -ne 'Off'){
                Invoke-Stage 'Process image inspection' {
                    $script:Data['ImageScan']=Invoke-ImageAudit $script:ToolRoot (Join-Path $script:ReportDir 'Images') $ImageScan $OfflineHash
                    $state=switch($script:Data.ImageScan.State){'OK'{'PASS'} 'REVIEW'{'FAIL'} default{'UNKNOWN'}}
                    Add-Check 'Images' $script:Data.ImageScan.Scanner $state "$($script:Data.ImageScan.State) / $($script:Data.ImageScan.Targets) targets. See Images folder."
                    if($state -eq 'FAIL'){Add-Finding Critical IMAGE_REVIEW 'Process image scan requires review' 'See Images/ProcessImages.csv and both engine logs.' 'Confirm file identity, scan coverage and engine results before acting.'}
                }
            }
        }
        Invoke-Stage 'Policy failure details' {Resolve-PolicyErrors}
        Invoke-Stage 'Event interpretation' {Summarize-Events}
        if($CompareWith){Invoke-Stage 'Baseline changes' {Get-HistoricalDelta $CompareWith}}
    } finally {
        foreach($client in $script:Clients.Values){try{$client.Dispose()}catch{}}
        $script:Clients=@{}
        if(!$ReplayPath -and $script:LogStore){
            Invoke-Stage 'Finalize archive' {
                $script:Data['Archive']=Complete-LogArchive
                $index=$script:Data.Archive
                $state=if($index.Limited -or !$index.Sources){'UNKNOWN'}else{'INFO'}
                Add-Check Archive 'Raw logs' $state "$($index.Saved) files, $($index.EventRecords) records, $($index.Limited) archive gaps, $($index.Skipped) skipped."
                $sec=$index.Entries|Where-Object Channel -eq 'Security'|Select-Object -First 1
                if(!$sec -or $sec.State -ne 'OK' -or !$sec.OldestAvailableUtc -or $sec.OldestAvailableUtc -gt $sec.FromUtc){
                    Add-Check Archive 'Security history' UNKNOWN "Visible from $($sec.OldestAvailableUtc) to $($sec.NewestAvailableUtc). Span $($sec.HistoryHours) hours."
                }
                if($index.Clears){Add-Finding Warning AUDIT_CLEAR 'Log clearing was recorded' "$($index.Clears) recorded clear events." 'Compare actor identity, channel and timestamps with maintenance records and independent logs.'}
            }
        }
        $script:Data.System['Assessment duration (seconds)']=[math]::Round(((Get-Date)-$script:RunStart).TotalSeconds,1)
        if($script:TraceFile){Write-RunEvent START DomainReport}
        Export-Report
    }
    Write-Host "HTML report: $script:ReportPath" -ForegroundColor Green
    Write-Host "Persian HTML: $script:PersianReportPath" -ForegroundColor Green
    if(-not $NoOpen -and -not $script:CoreOS -and [Environment]::UserInteractive){
        try{Start-Process -FilePath $script:ReportPath}catch{Write-Warning 'No interactive HTML viewer. Open the saved file on a workstation.'}
    }
}

if($env:OS -ne 'Windows_NT'){throw 'This tool requires Windows.'}
if($ReplayPath){
    $ReplayPath=(Resolve-Path -LiteralPath $ReplayPath).ProviderPath
    if(-not (Test-Path -LiteralPath (Join-Path $ReplayPath 'findings.json')) -and -not (Test-Path -LiteralPath (Join-Path $ReplayPath 'gpresult.xml')) -and -not (Test-Path -LiteralPath (Join-Path $ReplayPath 'gpresult-user.xml')) -and -not (Test-Path -LiteralPath (Join-Path $ReplayPath 'gpresult-computer.xml'))){throw 'Select a report folder with findings.json or a gpresult XML file.'}
    $NoMenu=$true; $NoPrompt=$true
}
Write-Host "Kavosh Domain Doctor $ToolVersion | $Company" -ForegroundColor Cyan
if(-not $NoPrompt -and -not $Credential -and -not (Test-IsAdmin) -and [Environment]::UserInteractive){
    if((Read-Host 'Restart with local administrator rights for fuller coverage? [y/N]') -eq 'y'){
        $argsForElevation=@('-NoProfile','-File',('"'+$PSCommandPath+'"'))
        foreach($item in $PSBoundParameters.GetEnumerator()){
            if($item.Key -notin 'GpoName','UserName','ExpectedUserGroup','ExpectedComputerGroup','OutputRoot','CompareWith','Profile','LogBudgetMB','ChannelHours','Interactive','ImageScan','OfflineHash','EventDays','MaxReplicationMinutes','TimeoutSeconds','SkipRemoteHealth','SkipContentCheck','SkipDcDiag','AskForTarget','NoMenu','NoOpen'){continue}
            if($item.Value -is [switch]){if($item.Value){$argsForElevation+=('-'+$item.Key)};continue}
            $v=[string]$item.Value
            if($v -match '["\r\n]'){throw 'Unsupported elevation argument.'}
            $argsForElevation+=@('-'+$item.Key,('"'+($v -replace '(\\+)$','$1$1')+'"'))
        }
        try{$child=Start-Process (Get-Process -Id $PID).Path -Verb RunAs -ArgumentList $argsForElevation -Wait -PassThru -ErrorAction Stop;exit $child.ExitCode}
        catch{Write-Warning 'Elevation unavailable, continuing with current access.'}
    }
}
if(!$ReplayPath){
 if($Interactive -and !$NoPrompt){
  $plan=Read-CollectionPlan $EventDays $LogBudgetMB 90 -Approved $OfflineHash
  if(!$plan){Write-Host 'Cancelled.';exit 0}
  $Profile=$plan.Profile;$LogBudgetMB=$plan.Budget;$ChannelHours=$plan.Hours
 $ImageScan=$plan.Images;if($plan.Pin){$OfflineHash=$plan.Pin}
  $EventDays=$plan.Days
 }elseif($Profile -eq 'Quick' -and !$PSBoundParameters.ContainsKey('EventDays')){$EventDays=1}
 [void](Get-LogSelections $ChannelHours ([datetime]::UtcNow))
}
if(-not $OutputRoot){
    $OutputRoot=if($env:LOCALAPPDATA){Join-Path $env:LOCALAPPDATA 'Kavosh\DomainDoctor\Reports'}else{Join-Path $env:TEMP 'Kavosh\DomainDoctor\Reports'}
}
$OutputRoot=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
$script:Data=$null
if($AskForTarget -and -not $NoPrompt){Request-DiagnosticTarget}
try{Invoke-Diagnosis}catch{if($script:TraceFile){Write-RunEvent ERROR DomainEngine $_};throw}
if(-not $NoMenu -and -not $NoPrompt -and [Environment]::UserInteractive){Show-Menu}
