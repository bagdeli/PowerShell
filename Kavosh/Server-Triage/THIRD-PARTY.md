# Components and rights

## Company artwork

The company supplied the original mark in `assets/Kavosh.svg` for identification in these tools and their reports. The SVG and its embedded copies are excluded from the software MIT grant. Rights in the mark remain with its owner. No trademark license or endorsement is implied. Obtain the owner's permission for other uses or remove the mark when rebranding.

The optional [Microsoft Process Explorer](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer) download action retrieves the original x64 application and license directly from Microsoft for local use. Review the [Sysinternals license](https://learn.microsoft.com/en-us/sysinternals/license-terms). No Sysinternals binary or third-party virus definitions are redistributed. ClamAV and its signature data are obtained separately from [Cisco-Talos](https://github.com/Cisco-Talos/clamav) and [FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html). The optional offline kit stays outside the public package.

The MIT license in this folder covers the Kavosh code and documentation. No rights to third-party products or marks are granted by that license. The Windows operating system, built-in PowerShell, administration components and optional software remain subject to their own terms. Obtain them through authorized sources. These packages contain no Microsoft installation media, antivirus engines, definitions or redistributable runtime.

GitHub hosts the source and versioned Kavosh release files. The updater uses the [GitHub Releases API](https://docs.github.com/en/rest/releases/assets) and does not send reports, credentials or inventories. Online requests expose ordinary connection and HTTP metadata to the service. Organizational proxies and update policies may apply.

Optional [ClamAV](https://github.com/Cisco-Talos/clamav) is an independent GPLv2 program. The user can retrieve its upstream Windows x64 release directly from Cisco Talos. KIRP invokes separate command-line processes. It does not link to libclamav. [FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html) fetches official databases under the publisher's terms and rate limits. Retain the publisher's notices. Do not include an assembled Offline kit in a public release.

Microsoft Defender and any separately downloaded Microsoft utilities are governed by the applicable Microsoft terms. [Update-MpSignature](https://learn.microsoft.com/en-us/powershell/module/defender/update-mpsignature) uses the configured local update policy. Only use the optional connected preparation functions where approved.

Microsoft Autorunsc and Eula.txt are obtained from the [official Sysinternals download](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns). Microsoft Safety Scanner and security intelligence packages are downloaded separately from Microsoft. Review applicable licenses and OS support before use. Tools and definition files are excluded from the release.

The VMware review uses a separately installed Windows OpenSSH Client and Broadcom PowerCLI. Neither is included. Check the [PowerCLI installation guide](https://developer.broadcom.com/powercli/installation-guide) and applicable license terms.

Microsoft Windows CTLs, CAB, SST and certificate files are fetched locally by the operator through Windows certutil. They are excluded from the public source and release archives and are outside the Kavosh license. Follow [Microsoft deployment guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/configure-trusted-roots-disallowed-certificates) for managed internal use.
