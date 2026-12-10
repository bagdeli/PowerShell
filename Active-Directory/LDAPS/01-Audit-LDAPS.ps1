#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([string]$ReportDirectory="$env:LOCALAPPDATA\LDAPS-Audit")
$ErrorActionPreference='Stop'
Import-Module ActiveDirectory
$dc=Get-ADDomainController -Identity $env:COMPUTERNAME
New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null
$report=Join-Path $ReportDirectory ("LDAPS-Audit-"+(Get-Date -Format yyyyMMdd-HHmmss)+".txt")
Start-Transcript -Path $report
try{
 Get-CimInstance Win32_OperatingSystem | Format-List Caption,Version,BuildNumber
 $dc | Format-List HostName,IPv4Address,Domain,Forest,Site,IsGlobalCatalog
 Get-ADDomain | Format-List DNSRoot,DistinguishedName,DomainMode
 Get-ADForest | Format-List Name,ForestMode
 Get-ADDomainController -Filter * | Format-Table HostName,IPv4Address,Site
 Get-ChildItem Cert:\LocalMachine\My | Format-List Subject,Issuer,Thumbprint,NotAfter,HasPrivateKey,DnsNameList,EnhancedKeyUsageList
 $ntds='HKLM:\SOFTWARE\Microsoft\Cryptography\Services\NTDS\SystemCertificates\My\Certificates'
 if(Test-Path $ntds){Get-ChildItem $ntds}
 Get-NetTCPConnection -LocalPort 389,636,3268,3269 -State Listen -ErrorAction SilentlyContinue
 Get-WinEvent -FilterHashtable @{LogName='Directory Service';Id=1220} -MaxEvents 5 -ErrorAction SilentlyContinue | Format-List TimeCreated,Message
 Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Schannel'} -MaxEvents 10 -ErrorAction SilentlyContinue | Format-List TimeCreated,Id,Message
 $ports=@(636);if($dc.IsGlobalCatalog){$ports+=3269}
 & "$PSScriptRoot\06-Test-LDAPS.ps1" -ServerName $dc.HostName -Port $ports -ReportDirectory $ReportDirectory | Format-List
}finally{Stop-Transcript}
