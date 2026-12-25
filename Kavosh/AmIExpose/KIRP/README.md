# KIRP 2.1.0 | Windows Server live triage
Kavosh Etela'at Radin Parsian • Treat collected evidence as confidential.

برای ثبت شواهد سرور، ابتدا بخش [پیش از اجرا](#before-running) را بخوانید. حالت پیش‌فرض فقط شواهد را جمع‌آوری می‌کند. برای تحلیل پروندهٔ موجود به [راهنمای تحلیل](AGENTS.md) مراجعه کنید.

## Update or inspect prerequisites

برای بررسی به‌روزرسانی روی رایانهٔ مورد اعتماد، `Update.cmd` را اجرا کنید. نصب در پوشهٔ جدید انجام می‌شود. برای بازگشت، نسخهٔ قبلی را از مسیر خود اجرا کنید. [راهنمای فارسی هوش مصنوعی و تفسیر خروجی](AGENTS.md) همراه بسته است.

```powershell
.\Update-Kavosh.ps1 -Action Check
.\Update-Kavosh.ps1 -Action Prerequisites
.\Update-Kavosh.ps1 -Action Install
```

Use Windows PowerShell 5.1 or later for maintenance. Check queries stable `kavosh-vX.Y.Z` releases in the latest 100 releases of [bagdeli/PowerShell](https://github.com/bagdeli/PowerShell/releases). Prerequisites reports local availability only. Install checks package size, GitHub SHA-256, file inventory and identity before creating a new sibling directory. Use `-OutputRoot` for an existing trusted local parent or `-FreshCopy` to install another copy of the current release under a different parent. Older versions and existing targets are refused. Pass an independently approved 64-digit hexadecimal `-ExpectedSha256` for an additional check. Hashes from the same GitHub account are not a publisher signature. The new scripts are not executed. Launch the new copy explicitly after validation. Reports and local configuration stay with the old copy.

### Evidence and optional scanning

```powershell
# Standard collection from an approved, elevated Windows PowerShell console on the server
.\Collect.ps1 -Mode Evidence -Days 7

# Optional maintenance on a clean, connected x64 workstation without Results
.\Update-Kavosh.ps1 -Action ClamAV

# Supply the separately recorded Files.csv digest from that workstation
$approved = Read-Host 'Approved offline inventory SHA-256'
.\Collect.ps1 -Mode Quick -Engine ClamAV -Days 7 -OfflineHash $approved
```

The last command is a separate, authorized server operation after transferring the complete prepared kit. The ClamAV action downloads the current upstream Windows x64 ZIP, checks size and SHA-256, runs FreshClam and a smoke test, then records `Offline/Files.csv` and `Source.json`. A refresh retains the previous kit separately. Do not copy previous kits or Results into deployment media. `-ExpectedSha256` on the ClamAV action pins the upstream ZIP. `-OfflineHash` on Collect pins the prepared kit inventory. Keep both separate from the case digest. `Prepare-Offline.ps1 -IncludeMicrosoftTools` additionally downloads optional Microsoft utilities and checks their signatures. They are never automatically launched.

For Defender, `.\Update-Kavosh.ps1 -Action Defender` requests signature updates on the current system through its configured provider. It changes local state. Schedule separately from evidence handling. Neither update path runs during collection.

`Quick` inspects selected local folders and optional `QuickPaths.txt` entries, one absolute non-root fixed-drive directory per line. Comments start with #. `Deep` selects every ready fixed-drive root and can generate heavy I/O, including reads of evidence storage. Use only after assessing impact. The default engine `Auto` tries ClamAV when an Offline folder exists and also tries Defender. `Both` requests both. The ClamAV path requires the approved inventory hash even in Auto. `Defender` uses a custom scan with remediation disabled. Check original output on every run. A scanner exit code alone is insufficient to establish safety. No exclusions or protection policies are modified by this tool.

`Summary.json` records schema, collection window, engine preference, run details, gap and review counts and planned exit. Confirm completion separately with the digest and observed exit code. Check `09_Scan/Runs.csv`, `Targets.txt`, the original logs and `Coverage.csv` for any scan. `REVIEW` identifies a detection needing review. Defender code 2 can indicate a scan failure or an unresolved threat. An empty target, missing engine, partial source or stale kit limits confidence. Raw event data may be sensitive.

See [license](LICENSE) and [external components](THIRD-PARTY.md).

## Before running
Use only with authorization. This release targets 64-bit Windows Server 2012, 2012 R2, 2016, 2019, 2022 and 2025 with Windows PowerShell 3.0–5.1. Offline validation uses Windows PowerShell 5.1 and PowerShell 7. Full server collection still requires a pilot. Validate on a disposable representative server before production. PowerShell 7 is not the intended host. Evidence collection requires no downloads. Optional maintenance is separate and online. The package is unsigned. Follow your organization's script approval/signing policy. Do not weaken policy.

Coordinate containment first. If disk imaging or memory acquisition is needed, ask the incident lead to set the order. Live collection changes the host: file creation, processes, module loads and audit events. It can overwrite recoverable data. Use dedicated local fixed NTFS storage when possible. No automatic upload, remediation, password dumping, memory capture, disk imaging or log clearing. Windows providers may contact domain infrastructure or start services. Avoid entering high-value domain credentials on a suspect machine.

## Run independently on each server
1. Verify the package hash against a trusted separate record. Extract the entire KIRP folder to a short path such as D:\KIRP. Restrict access to trusted administrators and SYSTEM before elevation. Never launch from inside the ZIP, a network drive or a shared writable location.
2. Check free space and monitor free space, CPU and I/O throughout. There is no output cap. Plan for exported logs plus CSV expansion and a second text copy of the timelines. Busy domain controllers may require many GB. Do not risk filling a production volume. Use a smaller -Days value if authorized.
3. Run Run.cmd and approve UAC. If elevation is unavailable, use an authorized elevated Windows PowerShell console. Server Core: launch from an elevated console directly. Default window: 30 days. Custom example from the extracted directory:

    powershell.exe -NoProfile -File .\Collect.ps1 -Days 7

4. Wait for the manifest digest. Record the displayed SHA-256 independently in the case record. Keep every case separate; do not rerun into an old folder. Exit 0 means no reported error, partial source or scanner review. SKIP and EMPTY are still possible. Exit 2 indicates gaps, 3 takes precedence for scanner review, and 1 is fatal or blocked. If interrupted or no final digest, preserve and label the folder incomplete. Do not repair evidence files.
5. Copy the entire case via an approved encrypted route to access-controlled immutable storage. Use a trusted separate copy of the toolkit on a clean workstation. Replace the placeholder with the independently recorded 64 hex characters:

    powershell.exe -NoProfile -File .\Verify.ps1 -CasePath 'D:\Cases\HOST_case' -ExpectedHash 'REPLACE_WITH_64_HEX_DIGITS'

Verification checks manifest, sidecar, ordinary file names, lengths and content, not ACLs, timestamps, alternate streams or source authenticity. Do not trust a digest obtained only from the transferred bundle. Work on a copy; treat logs as untrusted. Do not open CSV directly in a spreadsheet (formula injection). Files may contain identities, addresses, command arguments, sensitive script content and secrets. Restrict access, encrypt and retain per policy.

## Reading Results\HOST_UTC_random\
- Report.html: offline summary, role signals, event counts, recent examples per channel, review points and coverage. No external content needed.
- Forensic.txt: coverage, snapshots, selected timeline rows and EVTX file sizes. Not a full text rendering of every event. Native OS messages and source values may remain localized. Structured snapshots use PowerShell JSON; older hosts may serialize dates as /Date(milliseconds)/.
- Coverage.csv and collection.log: review all ERROR, PARTIAL, SKIP and EMPTY entries. Missing cmdlets, disabled channels, unavailable hardware or permissions are common. EVTX row count 1 means one export, not one event. An empty cache is not proof of patch compliance. Compare build, UBR, packages and vendor support against https://msrc.microsoft.com/update-guide and applicable baselines.
- 01_System / 02_Volatile: platform, clock, features, processes, sockets and sessions. 03_Identity: profiles, policy, local accounts and selected groups (544 Administrators, 555 Remote Desktop Users, 580 Remote Management Users); ordinary local SAM skipped on DCs.
- 04_Security / 05_Software: protection, firewall, audit, RDP, SMB, certificates, services, drivers, tasks, startup, machine uninstall entries, QFE, packages and cached update information. Not a complete software or vulnerability inventory.
- 06_Roles: installed roles, service signals and conditional DC, DNS, DHCP, IIS, Hyper-V and SMB metadata. Service signals such as SQL or Exchange are not application audits. Collect application logs (including IIS access logs), VPN, EDR, DC and gateway records separately.
- 07_Events: selected channel exports bounded by host UTC at collection start and requested lookback. Retention, access, clock changes or tampering may cause gaps. 08_Timeline: selected Security, System and RDP events newest first within each channel. Merge by UTC on an analysis copy. Preserve channel and RecordID. Some event fields will be blank by design.

## Interpreting access
Correlate Security 4624/4625 with username, domain, IP, workstation, authentication package, status and logon type (2 local interactive, 3 network, 10 remote interactive). Correlate logon IDs only within the same host and boot. Review RDP 1149 with 4624 type 10 and session 21/22/24/25. Neither a username nor an IP identifies a person. Check NAT, gateways and service accounts. Review 4648, 4672, 4697/7045, 4698/4702, 4719, 1102/104 and group changes against approved activity. Validate suspicious records in EVTX and independent centralized logs. No automated attribution or compromise verdict.

## Acceptance test on each target build
Use isolated lab systems, known test logons and a representative role. Check elevation approval and refusal, policy-blocked execution, localization and missing providers. Compare versions, roles and timestamps with native tools. Open exported EVTX in Event Viewer and compare known events to timelines, HTML and text. Check that case ACLs allow only administrators and SYSTEM. Verify an unchanged copy; add, change and remove files on separate disposable copies and require verification failure. Check exit codes, resource usage and output sizes before rollout.
