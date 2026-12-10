#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param([Parameter(Mandatory)][string]$CAName,[Parameter(Mandatory)][string]$BackupDirectory,[Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
Import-Module ActiveDirectory
$dc=Get-ADDomainController -Identity $env:COMPUTERNAME
$name=$dc.HostName
if($dc.IsReadOnly){throw 'Writable DC required'}
if($CAName -notmatch '^[A-Za-z0-9._-]+$'){throw 'Invalid CA name'}
if(-not (Test-Path $BackupDirectory -PathType Container)){throw 'Offline backup directory must exist'}
$ntds='HKLM:\SOFTWARE\Microsoft\Cryptography\Services\NTDS\SystemCertificates\My\Certificates'
if((Test-Path $ntds) -and @(Get-ChildItem $ntds).Count){throw 'Review existing NTDS certificates first'}
foreach($store in 'My','Root','CA'){
 if(Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object Subject -eq "CN=$CAName"){throw 'CA already exists; review partial deployment rather than rerunning'}
}
if(Get-ChildItem Cert:\LocalMachine\My | Where-Object {$_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) -and $_.DnsNameList.Unicode -contains $name -and $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.1'}){throw 'Existing server certificate requires review'}
if(-not $PSCmdlet.ShouldProcess($name,'Create local CA, trust anchor and LDAPS certificate')){return}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
Start-Transcript -Path (Join-Path $OutputDirectory ("Deploy-"+(Get-Date -Format yyyyMMdd-HHmmss)+".txt"))
try{
 $ca=New-SelfSignedCertificate -Type Custom -Subject "CN=$CAName" -CertStoreLocation Cert:\LocalMachine\My -KeyAlgorithm RSA -KeyLength 4096 -HashAlgorithm SHA256 -KeyExportPolicy Exportable -KeyUsage CertSign,CRLSign -KeyUsageProperty Sign -NotAfter (Get-Date).AddYears(10) -TextExtension @('2.5.29.19={critical}{text}ca=1&pathlength=0')
 & "$PSScriptRoot\07-Backup-RootCA.ps1" -Thumbprint $ca.Thumbprint -BackupDirectory $BackupDirectory
 & "$PSScriptRoot\04-Export-LDAPS-Certificate.ps1" -Thumbprint $ca.Thumbprint -OutputDirectory $OutputDirectory
 Import-Certificate -FilePath (Join-Path $OutputDirectory "$($ca.Thumbprint).cer") -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
 $leaf=New-SelfSignedCertificate -Type Custom -Subject "CN=$name" -DnsName $name -Signer $ca -CertStoreLocation Cert:\LocalMachine\My -Provider 'Microsoft RSA SChannel Cryptographic Provider' -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -KeySpec KeyExchange -KeyUsage DigitalSignature,KeyEncipherment -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddYears(2) -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1','2.5.29.19={critical}{text}ca=0')
 & "$PSScriptRoot\04-Export-LDAPS-Certificate.ps1" -Thumbprint $leaf.Thumbprint -OutputDirectory $OutputDirectory
 $ldf=Join-Path $OutputDirectory 'Refresh-LDAPS.ldf'
 @('dn:','changetype: modify','add: renewServerCertificate','renewServerCertificate: 1','-','') | Set-Content $ldf -Encoding ASCII
 ldifde -i -f $ldf -s $name
 if($LASTEXITCODE -ne 0){throw 'Certificate reload failed'}
 $ports=@(636);if($dc.IsGlobalCatalog){$ports+=3269}
 $results=@(& "$PSScriptRoot\06-Test-LDAPS.ps1" -ServerName $name -Port $ports -ExpectedThumbprint $leaf.Thumbprint -ReportDirectory $OutputDirectory)
 $results | Format-Table
 if($results.Count -ne $ports.Count -or @($results | Where-Object {-not $_.Success}).Count){throw 'Validation failed; inspect report before any further changes'}
 Write-Host 'Local validation passed. Test from the actual application host.'
 Write-Warning 'CA key remains on this machine. Verify offline recovery and arrange secure removal separately.'
}finally{Stop-Transcript}
