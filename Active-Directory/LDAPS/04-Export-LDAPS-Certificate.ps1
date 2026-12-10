#Requires -Version 5.1
param([Parameter(Mandatory)][string]$Thumbprint,[ValidateSet('My','Root','CA')][string]$Store='My',[Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
$c=Get-Item "Cert:\LocalMachine\$Store\$Thumbprint"
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$cer=Join-Path $OutputDirectory "$($c.Thumbprint).cer"
$pem=Join-Path $OutputDirectory "$($c.Thumbprint).pem"
Export-Certificate -Cert $c -FilePath $cer -Force | Out-Null
certutil -encode -f $cer $pem
if($LASTEXITCODE -ne 0){throw 'PEM export failed'}
Get-Item $cer,$pem
