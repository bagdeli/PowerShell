#requires -Version 5.1
# Independent, optional offline RSAT servicing. Never called by the diagnostic engine.
[CmdletBinding()]
param([string]$ApprovedSignerThumbprint,[switch]$VerifyOnly)
$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -ne 'Desktop'){throw 'Use the built-in Windows PowerShell for offline Windows servicing.'}
if(-not ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'An elevated administrator must run this separate tool.'}
if([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess){throw 'Use native 64-bit Windows PowerShell.'}
$os=Get-CimInstance Win32_OperatingSystem
$server=$os.ProductType -ne 1
if($os.ProductType -eq 2){throw 'This optional installer is disabled on domain controllers.'}
if(-not $server -and [int]$os.BuildNumber -lt 17763){throw 'This client predates the Windows RSAT capability. Use the built-in diagnostics.'}
$family=if($server){'Server'}else{'Client'}
$folder=Join-Path $PSScriptRoot "$family-$($os.BuildNumber)-$env:PROCESSOR_ARCHITECTURE"
$source=Join-Path $folder 'Source'
$catalog=Join-Path $folder 'Source.cat'
$drive=[IO.Path]::GetPathRoot($folder)
if($drive -notmatch '^[A-Za-z]:\\$' -or [IO.DriveInfo]::new($drive).DriveType -ne 'Fixed'){throw 'Only a local fixed drive can be used.'}
if(-not (Test-Path -LiteralPath $catalog -PathType Leaf) -or -not (Test-Path -LiteralPath $source -PathType Container)){
    throw "No approved local media for this OS. Expected $source and a signed Source.cat in $folder. No change was made."
}
if($ApprovedSignerThumbprint -notmatch '^[a-f0-9]{40}$'){throw 'Supply the catalog signer thumbprint obtained independently from your administrator.'}
function Confirm-LocalSource {
    $parent=Get-Item -LiteralPath $source -Force
    while($parent){
        if($parent.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked directories are not allowed.'}
        $parent=$parent.Parent
    }
    if((Get-Item -LiteralPath $catalog -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked catalogs are not allowed.'}
    $todo=New-Object Collections.Stack
    $todo.Push($source)
    $cabCount=0
    while($todo.Count){
        foreach($file in Get-ChildItem -LiteralPath $todo.Pop() -Force){
            if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked content in the source is not allowed.'}
            if($file.PSIsContainer){$todo.Push($file.FullName)}
            elseif($file.Extension -eq '.cab'){$cabCount++}
        }
    }
    if(-not $cabCount){throw 'The signed local repository must contain Windows servicing CAB files.'}
    $signature=Get-AuthenticodeSignature -LiteralPath $catalog
    if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $ApprovedSignerThumbprint){throw 'Catalog signer is untrusted or differs from the approved signer.'}
    $validation=Test-FileCatalog -Path $source -CatalogFilePath $catalog -Detailed
    if($validation.Status -ne 'Valid' -or $validation.HashAlgorithm -ne 'SHA256'){throw 'Source contents or SHA-256 catalog validation failed.'}
    Write-Host "Verified $cabCount CAB files, approved signer $($signature.SignerCertificate.Subject)."
}
Confirm-LocalSource
$feature=$null
if($server){
    $role=Get-WindowsFeature -Name RSAT-ADDS-Tools
    if($role.Installed){Write-Host 'AD DS tools already installed.'; return}
    $feature=[string]$role.AdditionalInfo.InstallName
    if(-not $feature -or $feature -notmatch '^[a-z0-9.-]+$'){throw 'No unambiguous servicing identifier for AD DS administration tools on this server.'}
    $lookup=Get-WindowsOptionalFeature -Online -FeatureName $feature
    if($lookup.FeatureName -ne $feature){throw 'Unable to verify the server feature identity.'}
}else{
    $feature='Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0'
    $capability=Get-WindowsCapability -Online -Name $feature -LimitAccess
    if($capability.State -eq 'Installed'){Write-Host 'AD DS tools already installed.'; return}
    if($capability.Name -ne $feature){throw 'RSAT capability unavailable on this Windows edition.'}
}
Write-Host "Windows target: $($os.Caption) build $($os.BuildNumber). Optional tools: $feature. Local media: $source"
if($VerifyOnly){Write-Host 'Verification only. No installation.';return}
if((Read-Host 'This will install optional AD administration tools. Type INSTALL to confirm') -cne 'INSTALL'){Write-Host 'Cancelled.';return}
Confirm-LocalSource
if($server){
    $result=Enable-WindowsOptionalFeature -Online -FeatureName $feature -All -Source $source -LimitAccess -NoRestart
}else{
    $result=Add-WindowsCapability -Online -Name $feature -Source $source -LimitAccess
}
Write-Host "Windows servicing returned. Restart needed: $($result.RestartNeeded). No reboot was requested."
if(-not (Test-Path -LiteralPath (Join-Path ([Environment]::SystemDirectory) 'dcdiag.exe'))){Write-Warning 'DCDiag was not found after servicing. Review Windows servicing status before relying on this optional check.'}
