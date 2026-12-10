#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param([Parameter(Mandatory)][string]$CertificateFile,[Parameter(Mandatory)][string]$ExpectedThumbprint)
$ErrorActionPreference='Stop'
$c=[System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path $CertificateFile).Path)
if($c.HasPrivateKey -or $c.Thumbprint -ne $ExpectedThumbprint -or $c.NotAfter -le (Get-Date) -or $c.NotBefore -gt (Get-Date)){throw 'Certificate validation failed'}
if($c.Subject -ne $c.Issuer){throw 'Only explicitly trusted self-issued certificates are supported'}
if($PSCmdlet.ShouldProcess($c.Subject,'Install machine-wide trust anchor')){
 Import-Certificate -FilePath $CertificateFile -CertStoreLocation Cert:\LocalMachine\Root
}
