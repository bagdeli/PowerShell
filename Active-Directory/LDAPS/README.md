# LDAPS toolkit

Windows AD DS audit, local certificate deployment, public certificate export, explicit trust, TLS/bind/query validation, and CA backup.

| Script | Purpose |
|---|---|
| 01-Audit-LDAPS.ps1 | Local DC inventory and validation |
| 02-Advanced-LDAPS-Audit.ps1 | PKI discovery, replication, SYSVOL, time and cross-DC tests |
| 03-Deploy-LDAPS.ps1 | Optional local CA and server certificate deployment |
| 04-Export-LDAPS-Certificate.ps1 | Export public CER and PEM |
| 05-Configure-LDAPS-Trust.ps1 | Import a verified trust anchor |
| 06-Test-LDAPS.ps1 | TLS 1.2, integrated bind and query, CSV report |
| 07-Backup-RootCA.ps1 | Password-protected CA PFX backup |

Run from the downloaded toolkit directory in elevated Windows PowerShell 5.1 on a DC for administrative operations. PowerShell 7 compatibility depends on installed Windows modules and has not been validated for this revision.

Start with 01 and 02. If LDAPS works, do not deploy another certificate. Prefer an existing managed PKI. The optional local CA workflow is a limited fallback without CRL/OCSP or automated renewal. It creates a machine-wide trust anchor and leaves the signing key on the DC pending verified offline recovery and removal. Review in a lab and obtain change approval before production use. Use -WhatIf on deployment and trust scripts for preview. Do not rerun after partial failure; inspect existing certificates first.

Test script example: `./06-Test-LDAPS.ps1 -ServerName dc.example.test -Port 636,3269`. Use 3269 only for global catalogs. Tests use current Windows credentials, normal hostname/chain validation, and no revocation check in the explicit TLS probe. They do not prove application-specific authentication or network access. The LDAP bind is a separate connection. Verify from the application host with its intended least-privilege account.

Never publish transcripts, CSV reports, certificates, PFX files, passwords, or real infrastructure identifiers. Validate fingerprints via an independent trusted channel before importing trust. No automatic certificate deletion, reboot, firewall or GPO changes. Existing healthy DC certificates should be preserved until a planned migration.

This generalized revision has not been executed against Windows AD DS. Review and test before production.
