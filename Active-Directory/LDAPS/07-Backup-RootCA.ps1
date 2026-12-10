#Requires -Version 5.1
#Requires -RunAsAdministrator
param([Parameter(Mandatory)][string]$Thumbprint,[Parameter(Mandatory)][string]$BackupDirectory)
$ErrorActionPreference='Stop'
$c=Get-Item "Cert:\LocalMachine\My\$Thumbprint"
$bc=$c.Extensions | Where-Object {$_.Oid.Value -eq '2.5.29.19'}
if(-not $c.HasPrivateKey -or -not $bc -or -not ([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$bc).CertificateAuthority){throw 'CA private key required'}
if(-not (Test-Path $BackupDirectory -PathType Container)){throw 'Backup directory must exist'}
$file=Join-Path $BackupDirectory ("CA-"+$c.Thumbprint+"-"+(Get-Date -Format yyyyMMdd-HHmmss)+".pfx")
$password=Read-Host 'Strong backup password' -AsSecureString
Export-PfxCertificate -Cert $c -FilePath $file -Password $password -NoClobber | Out-Null
$data=Get-PfxData -FilePath $file -Password $password
if($data.EndEntityCertificates.Thumbprint -notcontains $c.Thumbprint){throw 'Backup identity mismatch'}
Write-Host 'Backup created; verify actual key recovery in an isolated environment before removing any key.'
