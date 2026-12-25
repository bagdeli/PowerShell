# Components and rights

The MIT license in this folder covers the Kavosh code and documentation. No rights to third-party products or marks are granted by that license. The Windows operating system, built-in PowerShell, administration components and optional software remain subject to their own terms. Obtain them through authorized sources. These packages contain no Microsoft installation media, antivirus engines, definitions or redistributable runtime.

GitHub hosts the source and versioned Kavosh release files. The updater uses the [GitHub Releases API](https://docs.github.com/en/rest/releases/assets) and does not send reports, credentials or inventories. Online requests expose ordinary connection and HTTP metadata to the service. Organizational proxies and update policies may apply.

Optional [ClamAV](https://github.com/Cisco-Talos/clamav) is an independent GPLv2 program. The user can retrieve its upstream Windows x64 release directly from Cisco Talos. KIRP invokes separate command-line processes. It does not link to libclamav. [FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html) fetches official databases under the publisher's terms and rate limits. Retain the publisher's notices. Do not include an assembled Offline kit in a public release.

Microsoft Defender and any separately downloaded Microsoft utilities are governed by the applicable Microsoft terms. [Update-MpSignature](https://learn.microsoft.com/en-us/powershell/module/defender/update-mpsignature) uses the configured local update policy. Only use the optional connected preparation functions where approved.
