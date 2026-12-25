# Optional offline Windows administration tools

**No external package is needed to run Domain Doctor.** The primary diagnostic never starts the installer. Missing DCDiag is reported as an optional skipped check. Directory membership, replication neighbors and controller health use native APIs independently.

The distribution contains no Microsoft installation media and no third-party binaries. Client Features on Demand and server component sources differ by OS family, build, architecture and installed languages. Only use matching Microsoft media obtained and approved by the organization. Store it on a local fixed drive in this folder if optional RSAT administration tools are required.

## Administrator-controlled workflow

1. Prepare a minimal approved Windows servicing source for the intended machine. Place its CAB files and required metadata under `packages\Client-<build>-<architecture>\Source` or `packages\Server-<build>-<architecture>\Source`. An example location is `packages\Client-26100-AMD64\Source`. Paths from another release are not selected.
2. Use a version 2 SHA-256 file catalog covering the complete source. Have the deployment administrator sign it using a trusted organizational code-signing certificate. Put `Source.cat` beside the `Source` directory. Obtain its approved signer thumbprint independently. Restrict changes to the deployment folder to trusted administrators.
3. In an elevated native Windows PowerShell console, run the separate verification command from this folder. Supply the actual approved certificate thumbprint when prompted.

```powershell
$approved = Read-Host 'Approved catalog signer thumbprint'
.\Install-OptionalRsat.ps1 -ApprovedSignerThumbprint $approved -VerifyOnly
```

4. If the correct repository and target are verified, run the same command without `-VerifyOnly`. The administrator must type `INSTALL`. The script rechecks the source immediately before Windows servicing.

Only the AD DS administration capability or the OS-resolved AD DS tools feature is requested. The installer uses a local source and LimitAccess. It never requests a reboot, never runs a package executable and does not download tools. Windows trust validation can consult the machine's configured certificate infrastructure. Windows servicing may use components in its local store.

The optional installer stops on missing media, untrusted signatures, mismatched contents, linked paths, an unknown server feature identity, unsupported client editions and builds, or a domain controller. It is intended for Windows clients with the RSAT capability (build 17763 and later) and member servers that expose a verifiable AD DS tools servicing identifier. The main diagnostic remains independent of this workflow. The installer requires deployment validation with your approved repository before production use.

[Microsoft RSAT](https://learn.microsoft.com/en-us/windows-server/administration/install-remote-server-administration-tools) · [File catalog verification](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/test-filecatalog) · [Local capability sources](https://learn.microsoft.com/en-us/powershell/module/dism/add-windowscapability)
