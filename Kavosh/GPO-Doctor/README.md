# Kavosh Domain Doctor 3.1.0

**Kavosh Etela'at Radin Parsian**
https://kavosh.info · info@kavosh.info

Kavosh Domain Doctor expands GPO Doctor into a portable Windows domain troubleshooting tool. It collects local evidence, checks discovered domain controllers and compares the selected user and the current computer across controllers. The original command and script names remain usable.

برای تشخیص زنده بدون منوی تعمیر از `Report Only.cmd` استفاده کنید. برای بازخوانی آفلاین یک گزارش از `-ReplayPath` استفاده کنید. [راهنمای شروع](#start-here) و [تفسیر فارسی](AGENTS.md) همراه بسته هستند.

## Update or inspect prerequisites

برای بررسی به‌روزرسانی روی رایانهٔ مورد اعتماد، `Update.cmd` را اجرا کنید. نصب در پوشهٔ جدید انجام می‌شود. برای بازگشت، نسخهٔ قبلی را از مسیر خود اجرا کنید. [راهنمای فارسی هوش مصنوعی و تفسیر خروجی](AGENTS.md) همراه بسته است.

```powershell
.\Update-Kavosh.ps1 -Action Check
.\Update-Kavosh.ps1 -Action Prerequisites
.\Update-Kavosh.ps1 -Action Install
```

Use Windows PowerShell 5.1 or later for maintenance. Check queries stable `kavosh-vX.Y.Z` releases in the latest 100 releases of [bagdeli/PowerShell](https://github.com/bagdeli/PowerShell/releases). Prerequisites reports local availability only. Install checks package size, GitHub SHA-256, file inventory and identity before creating a new sibling directory. Use `-OutputRoot` for an existing trusted local parent or `-FreshCopy` to install another copy of the current release under a different parent. Older versions and existing targets are refused. Pass an independently approved 64-digit hexadecimal `-ExpectedSha256` for an additional check. Hashes from the same GitHub account are not a publisher signature. The new scripts are not executed. Launch the new copy explicitly after validation. Reports and local configuration stay with the old copy.

The optional `.\Update-Kavosh.ps1 -Action RSAT -WhatIf` previews AD DS tools installation. Remove `-WhatIf` only for an approved administrator installation through Windows servicing on a supported 64-bit Windows PowerShell 5.1 host. This action is disabled on domain controllers. Existing Windows components receive updates via Windows servicing. For an approved offline medium, see [packages](packages/README.md). No RSAT payload is bundled. See [license](LICENSE) and [external components](THIRD-PARTY.md).

### Report integrity in 3.1

Check the matching host, user and capture time before replay. Different archived RSoP owners and conflicting computer names exclude the affected scope. JSON-only reviews retain saved policy rows as historical data and mark missing XML. Source version, original timestamp, incomplete stages and targeting controller and scope are retained where available. Summary separates partial log samples and drive warnings from counts of checks and findings. The expected group CSV includes both Direct and Effective. Large arrays are omitted only from Accounts CSV. Use the original JSON for lossless evidence.

## Start here

1. Extract the complete folder to a trusted local location. Keep `lib` and `assets` next to the main script.
2. On the affected host, open `Start Domain Doctor.cmd`. Approve local elevation if appropriate. On Server Core, run the script from a PowerShell console.
3. For an unattended diagnostic with the current permissions, use `Report Only.cmd` or the command below. The command-line form avoids the launcher's final pause.
4. Review **Coverage**, **Domain controllers**, **Identity and membership**, and **Findings and next steps** before using any repair action.

```powershell
.\Invoke-KavoshGpoDoctor.ps1 -NoPrompt -NoMenu -NoOpen
```

The launcher selects native Windows PowerShell and respects the configured execution policy. Use the organization's approved script deployment or code signing procedure on systems enforcing signed scripts. No persistent execution policy, Windows feature or firewall rule is changed by diagnosis.

The default location is `%LOCALAPPDATA%\Kavosh\DomainDoctor\Reports`, with the current user's temporary directory as a fallback if LOCALAPPDATA is absent. Each run creates a new folder. Use `-OutputRoot` to select another approved location. Server Core users can open the self-contained HTML on another workstation. The files include sensitive internal identifiers and logs. Restrict access.

## Investigate a group that works only on some controllers

Open `Check Membership.cmd` to enter an account and expected groups interactively. Press Enter to leave a field unchanged, or enter a dash to clear it. This shortcut runs diagnosis without the repair menu. The main menu also offers this workflow as option 15.

```powershell
.\Invoke-KavoshGpoDoctor.ps1 -UserName 'EXAMPLE\alex' `
    -ExpectedUserGroup 'Project Staff' -ExpectedComputerGroup 'Project Devices' `
    -OutputRoot 'C:\GpoDiag' -NoMenu
```

Use the group sAMAccountName in the account's own domain, an exact group SID, or an exact distinguished name. The expected group check reads each controller separately, so a group that cannot be found is distinguished from a readable group with absent membership. To follow a group through a rename use its SID.

- **Account state** shows separate SID, object GUID, primary group, lockout, password and expiry fields for each readable account. Conflicting identities suppress membership comparison.
- **Controller membership matrix** compares visible direct links by DN and effective security membership by SID. Effective membership includes nested security groups, subject to the DC's Global Catalog and domain view. Primary group is shown separately. A direct-link difference can reflect a rename or read permissions.
- **Expected group membership** shows direct, primary, effective and policy-time evidence for the requested group. The policy snapshot can predate an AD change. The tool does not infer a directory error from an intended exclusion.
- **Replication** lists source, destination, naming context, last successful sync, attempt time, result code, consecutive failures and age. Follow the domain partition for a membership problem. Site-link schedules and recent changes matter. A different membership does not establish replication failure by itself.
- **Paths** are computed through the observed inbound domain-partition links from writable sources. Read-only controllers are destinations. Configured reachability and recent successful replication are separate observations. A direct connection between every pair is unnecessary.

## Other examples

```powershell
# Full domain checks and policy comparison restricted to selected GPO names
.\Invoke-KavoshGpoDoctor.ps1 -GpoName 'Drive*' -EventDays 7 -MaxReplicationMinutes 360 -NoMenu

# Explicit directory credential where delegated read permission is available
.\Invoke-KavoshGpoDoctor.ps1 -Credential (Get-Credential) -UserName 'alex@example.test' -NoMenu

# Compare with an earlier report for the same computer, domain and user
.\Invoke-KavoshGpoDoctor.ps1 -CompareWith 'C:\GpoDiag\PreviousRun' -NoMenu -NoOpen

# Read a trusted, local archived capture without contacting domain services
.\Invoke-KavoshGpoDoctor.ps1 -ReplayPath 'C:\GpoDiag\PreviousRun' -NoOpen
```

| Option | Default and behavior |
| --- | --- |
| `-AskForTarget` | Ask for user, expected groups and optional policy filter before collection. Suppressed by `-NoPrompt` and offline mode. |
| `-UserName` | Console user, then interactive process account where available. DOMAIN\user or UPN recommended. A bare name means the computer domain. |
| `-ExpectedUserGroup`, `-ExpectedComputerGroup` | Optional exact membership expectations, one per principal. All visible groups are compared regardless. |
| `-Credential` | Current identity by default. A supplied PSCredential is used for directory APIs and remote CIM. Native Windows utilities, name translation, local checks and SMB use the running identity. No credentials in the report. |
| `-GpoName` | Wildcard filter on policy copy and targeting checks. RSoP and system checks stay complete. |
| `-OutputRoot` | Destination parent folder. Existing reports are left in place. |
| `-EventDays` | 3 days, configurable from 1 to 90. |
| `-MaxReplicationMinutes` | 240 minutes. Review threshold, independent of failure codes. Match it to configured site schedules. |
| `-TimeoutSeconds` | 15 seconds for bounded LDAP and CIM operations. Native tools, RPC, SMB and discovery have separate Windows timeouts. |
| `-CompareWith` | Older findings.json or report directory from the same host, domain and selected user. |
| `-ReplayPath` | Re-evaluate the stored gpresult XML and event records. Carries over stored observations as historical evidence. No live scan or repair menu. |
| `-SkipContentCheck` | Skip comparing selected policy file bytes. AD and gpt.ini checks remain active. |
| `-SkipRemoteHealth` | Omit remote CIM telemetry including controller resources, services, DFSR state and logs. LDAP, replication metadata, SMB and locator checks continue. |
| `-SkipDcDiag` | Omit optional DCDiag. |
| `-NoPrompt` | Suppress elevation and interactive repairs. |
| `-NoMenu` | Disable repair menu. The local elevation question is independent. |
| `-NoOpen` | Leave the report closed. |

## Coverage

| Area | Evidence |
| --- | --- |
| Windows endpoint | Role, OS, boot type, Fast Startup, pending restart and rename, time zone, devices, physical disks, memory, CPU sample, page files, volumes, services, loaded profiles and recent hotfixes |
| Network | Active IP configuration, gateways, DNS suffixes, per-resolver LDAP lookup, host registration, PDC and Kerberos SRV records, domain profile, site, process logon server, locator and time source |
| Trust and identity | Member secure channel and preferred controller checks, signed and sealed LDAP, AD user and computer snapshots, device registration indicators, local machine certificate dates, Microsoft Defender and firewall status where available |
| Controllers | RootDSE identity, initial synchronization, writable or read-only mode, GC readiness, approximate clock spread, FSMO owners, client TCP connectivity, SYSVOL, NETLOGON, DNS answers, services and available resources |
| Replication | Inbound neighbors across naming contexts, pending operations, connection failures, observed domain paths, DFSR SYSVOL state and controller events |
| Group Policy | Applied order, empty and invalid evidence, security filtering, explicit WMI evidence, per-controller GPO flags, directory and SYSVOL version halves, selected file comparisons, security group item targeting, nested AND/OR/NOT, disabled or apply-once items, extension results and drive actions |
| Events | Group Policy, preference processing, Netlogon, user profile, name resolution, time, storage and related logs. Event 1085 is grouped by source and affected extension where present in the message. |
| Output | Offline HTML with embedded Kavosh wordmark, searchable and sortable tables, print layout, findings.json, CSV tables, native gpresult files, available preference traces, optional DCDiag output and confirmed action history |

The interface, report headings, conclusions and guidance are English. Original operating-system strings, log messages and administrator-defined names are retained as evidence in their source language.

## Requirements and access

The target baseline is native Windows PowerShell 5.1 on Windows 10/11 and Windows Server 2016, 2019, 2022 and 2025, including Server Core. The main checks use built-in Windows providers, .NET directory APIs and Windows utilities. There is no PowerShell Gallery, ActiveDirectory module, Python, Node.js, Internet service or RSAT requirement for the core diagnosis. Use native Windows PowerShell for live diagnosis. Offline tests also run on PowerShell 7.

Run with ordinary delegated read access where possible. Local elevation improves computer RSoP, machine trust, events and service coverage. Directory replication metadata and remote WMI over DCOM can require separately delegated access and connectivity. Optional DCDiag uses the current elevated process only if the Windows utility is already installed. No automatic Domain Admin prompt. No automatic installer. See `packages\README.md` for the separate, administrator-controlled local media path.

### Interpreting limitations

- The scan covers controllers discovered for the computer domain and a resolvable user home domain in the same forest. It does not enumerate every trusted forest. Policy copy inventory covers the computer domain. RSoP is collected for available scopes.
- Reads are sequential snapshots. The selected computer and user are queried by name or identity on each DC with referrals disabled. Large memberships use ranged reads. Access controls can hide objects or direct links. Missing tokenGroups, inaccessible controllers and unreadable policy copies are marked unknown. A single observed DC cannot prove inter-server consistency.
- A PASS in targeting is a filter result. It cannot verify current drive access. Other filter types can leave a result undecided. Targeting is parsed for the reference controller's readable preference files. A separate table compares copies. Selected content includes Registry.pol, scripts.ini, psscripts.ini, GptTmpl.inf and preference XML, up to 32 MB per file.
- A local TCP result does not measure controller-to-controller transport. Partner evidence is read from the receiving DC. Remote event reads are bounded samples. A failed read or an omitted check is never evidence of a healthy subsystem.
- On large domains, start with a GPO name filter and tune the replication threshold for the site links. Calculated security memberships require GC availability and can be costly. The tool queries the selected accounts only.
- An unattended run produces a report even when checks fail. Review the JSON summary and stages. A zero process exit alone does not establish domain health.

## Repair controls

Diagnosis writes reports only. There is no forced replication, automatic membership change or silent reboot. The legacy repair menu is separate from collection. Repairs are disabled in offline mode, on domain controllers and when the role is unknown. Every action asks for confirmation. The directory action is limited to a current domain administrator, a single positive computer condition in an applied policy and consistent readable membership and policy evidence. It requires an additional computer-name confirmation. Confirm the business requirement independently. A completed command must be verified with a fresh scan.

## Offline verification

```powershell
.\tests\Test-Offline.ps1
```

No Pester or other test module is required. The tests use protocol-shaped input, synthetic domain snapshots and temporary output. `examples\Example-Report.html` is simulated. It contains no production capture. Physical deployment still requires a pilot on representative Windows clients, member servers, Server Core and domain controllers under the organization's actual policies.

## Design references

- [Microsoft DCDiag](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/dcdiag)
- [Microsoft AD replication troubleshooting](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/troubleshoot/troubleshooting-active-directory-replication-problems)
- [Microsoft replication neighbor API](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectory.domaincontroller.getallreplicationneighbors)
- [Microsoft tokenGroups](https://learn.microsoft.com/en-us/windows/win32/adschema/a-tokengroups)
- [Microsoft Group Policy troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/applying-group-policy-troubleshooting-guidance)
- [Microsoft DFSR and SYSVOL](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/troubleshoot-missing-sysvol-and-netlogon-shares)
- [Paessler PRTG AD replication errors](https://www.paessler.com/manuals/prtg/active_directory_replication_errors_sensor)
- [ManageEngine ADAudit Plus replication history](https://www.manageengine.com/products/active-directory-audit/active-directory-replication-status-tool.html)
