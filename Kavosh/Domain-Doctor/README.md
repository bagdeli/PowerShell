# Kavosh Domain Doctor 3.4.0

**Kavosh Etela'at Radin Parsian**
https://kavosh.info · info@kavosh.info

Kavosh Domain Doctor expands GPO Doctor into a portable Windows domain troubleshooting tool. It collects local evidence, checks discovered domain controllers and compares the selected user and the current computer across controllers. The original command and script names remain usable.

برای تشخیص زنده بدون منوی تعمیر از `Report Only.cmd` استفاده کنید. برای بازخوانی آفلاین یک گزارش از `-ReplayPath` استفاده کنید. [راهنمای شروع](#start-here) و [تفسیر فارسی](AGENTS.md) همراه بسته هستند.

## راهنمای گزارش و آرشیو

هر اجرا از یک مجموعه داده، دو گزارش مستقل می‌سازد. `GPO-Report.html` انگلیسی است و `GPO-Report.fa.html` فارسی و راست‌به‌چپ. برای تغییر زبان، دو فایل را کنار هم نگه دارید. [نمونهٔ فارسی](examples/Example-Report.fa.html) و [نمونهٔ انگلیسی](examples/Example-Report.html) کاملاً ساختگی‌اند. نام میزبان، مسیر، شناسه، زمان UTC، متن ویندوز و شواهد خام برای استناد به زبان منبع باقی می‌مانند. چاپ، فیلترهای صفحه را موقتاً کنار می‌گذارد و همهٔ جدول‌های HTML را باز می‌کند.

با اجرای `Start Domain Doctor.cmd` روش کار را انتخاب کنید. روش سریع با گزینهٔ ۱، یک روز و کانال‌های اولویت‌دار را در نظر می‌گیرد. روش عمیق با گزینهٔ ۲، تمام کانال‌های محلی فهرست‌شده توسط ویندوز را در بازهٔ درخواستی بررسی می‌کند. در گزینهٔ ۳ می‌توانید فهرست کانال‌ها را ببینید، تعداد روز پیش‌فرض، دامنهٔ بررسی، بازه‌های استثنا، بودجهٔ ذخیره و اسکن فایل‌های پردازش را جداگانه تنظیم کنید. پیش از شروع، برنامه تنظیمات را نمایش می‌دهد و تأیید می‌گیرد. با Q در منوی اول انصراف بدهید. اجرای مستقیم اسکریپت با `-Interactive` هم همین منو را دارد.

```powershell
.\Invoke-KavoshDomainDoctor.ps1 -Profile Quick -NoPrompt -NoMenu -NoOpen
.\Invoke-KavoshDomainDoctor.ps1 -Profile Deep -EventDays 7 -LogBudgetMB 512 -ChannelHours 'Security=48;System=all;Application=2026-01-01T00:00:00Z..2026-01-02T00:00:00Z' -NoPrompt -NoMenu -NoOpen
```

در مثال دوم برای Security آخرین ۴۸ ساعت، برای System کل تاریخچهٔ موجود و برای Application بازهٔ مشخص UTC درخواست می‌شود. بازهٔ سفارشی مربوط به آرشیو محلی است. فیلتر مستقل هر کانال در جدول آرشیو درج می‌شود. در حالت سریع هم کانال‌های صریحاً درخواست‌شده به فهرست اضافه می‌شوند. مقدار ساعت از ۱ تا ۸۷۶۰۰ و سقف فایل‌های ZIP از ۱۶ تا ۳۲۷۶۸ مِبی‌بایت قابل تنظیم است. اجرای مستقیم بدون انتخاب پروفایل، عمیق با ۳ روز و بودجهٔ ۲۵۶ مِبی‌بایت است. مجاز بودن جمع‌آوری همهٔ کانال‌ها، از جمله Security، را پیش از اجرا بررسی کنید. گزارش‌ها ممکن است اطلاعات حساس و متن فرمان‌ها را در بر بگیرند. مقصد محلی با دسترسی محدود انتخاب کنید.

### خواندن شواهد

- در `LogArchive`، فهرست `Archive.json` و `Archive.csv` را ببینید. هر ZIP محلی یک EVTX بومی دارد. پیش از تحلیل، روی کپی کاری استخراج کنید. آرشیو از هر فایل ZIP و محتوای بازشدهٔ آن SHA-256 می‌گیرد. هش `Archive.json` را هنگام اجرا از خروجی کنسول در جایی مستقل ثبت کنید.
- `OldestAvailableUtc`، `NewestAvailableUtc` و `HistoryHours` به اولین و آخرین رکوردهای قابل مشاهدهٔ منبع هنگام بررسی اشاره دارند. `FromUtc` و `ToUtc` درخواست کاربر، `SavedFromUtc` شروع فیلتر واقعی و `FirstSavedUtc` و `LastSavedUtc` زمان رکوردهای ذخیره‌شده‌اند. ساعت سیستم، پاک‌سازی، بازنویسی و کم‌فعالیتی بر این اعداد اثر دارند. اگر از سه روز فقط دو ساعت موجود باشد، گزارش آن را برجسته می‌کند. بازهٔ کوتاه به‌تنهایی پاک‌سازی را اثبات نمی‌کند.
- برای کانال محلی، تا ۶۵٪ کل بودجه و حداکثر فضای باقی‌مانده در نظر گرفته می‌شود. اگر ZIP جا نشود، حداکثر ده بار با بازه‌های کوتاه‌تر از انتهای دوره آزموده و وضعیت `PARTIAL` گزارش می‌شود. کمبود دسترسی یا فضا، کانال غایب، خطا و خروجی خالی جداگانه ثبت می‌شوند. کانال غیرفعال روشن نمی‌شود. در صورت رد شدن فیلتر با خطای دادهٔ نامعتبر ویندوز، در صورت امکان کل فایل خوانده و استثنا ثبت می‌شود. برای لاگ‌های بدون امکان تفکیک زمانی، فایل کامل در حد بودجه نگه داشته می‌شود. برای جلوگیری از کاهش پوشش، فضای کافی برای خروجی موقت، فایل‌های CSV و گزارش‌ها در نظر بگیرید. سقف ZIP به کل پوشهٔ گزارش اعمال نمی‌شود.
- `Audit-Security.csv` و `Audit-System.csv` خروجی استخراج رخدادهای حساس از همان EVTX هستند و ممکن است در نبود رخداد خالی باشند. جدول HTML تا ۲۵۰ ردیف اولیه را نمایش می‌دهد و رخدادهای پاک‌سازی و ساخت یا حذف حساب را تا سقف مجموع ۱۰۰۰ ردیف در اولویت می‌گذارد. برای فهرست کامل، CSV و فایل خام را بخوانید. حساب ثبت‌شده، SID و شناسهٔ نشست را با رکوردهای ورود، همان میزبان و زمان تطبیق دهید. نام حساب به تنهایی هویت فرد را تعیین نمی‌کند. داده‌های CSV را به صورت متن وارد کنید و محتوای آن‌ها را به عنوان فرمول اجرا نکنید.

```powershell
.\Test-KavoshArchive.ps1 -Path 'D:\Cases\Example\LogArchive' -ExpectedHash $receipt
```

در این مثال `$receipt` مقدار مستقل ۶۴ کاراکتری است. کد صفر سازگاری دریافت‌کننده با فهرست و هش را تأیید می‌کند. شمار خطاها، موارد کنارگذاشته‌شده و پوشش زمانی را هم بررسی کنید.

### اسکن آفلاین فایل‌های پردازش

برای شروع ساده، گزینهٔ ۱ و سپس S را انتخاب کنید. M ماژول‌ها را هم بررسی می‌کند. این دو گزینه از قابلیت بررسی امضای ویندوز استفاده می‌کنند و به نصب برنامه یا وارد کردن هش نیاز ندارند. Enter در انتخاب نوع بررسی، آن مرحله را رد می‌کند.

برای اسکن آنتی‌ویروس Q یا D، روی رایانهٔ متصل و مورد اعتماد در یک نسخهٔ تمیز ابزار، گزینهٔ ۲ در `Update.cmd` را اجرا کنید. پس از آماده‌سازی موفق، پوشهٔ `Offline` کنار ابزار و رسید اختصاصی `ClamAV-*.sha256` در `%LOCALAPPDATA%\Kavosh\Trust` ساخته می‌شود. در همان حساب رسید خودکار خوانده می‌شود. برای رایانه یا حساب دیگر، پوشهٔ Offline را کنار ابزار و فایل رسید را از مسیر مورد اعتماد جداگانه در پوشهٔ Trust همان حساب قرار دهید. هر دو ابزار با همان کیت و رسید سازگارند. مسیر دقیق رسید هنگام آماده‌سازی نمایش داده می‌شود. مقدار ثابت عمومی وجود ندارد.

اگر کیت یا رسید مطابق در دسترس نباشد، برنامه پیش از تأیید نهایی به‌جای Q یا D بررسی امضای ویندوز را پیشنهاد می‌دهد. Enter در تأیید نهایی برنامهٔ نمایش‌داده‌شده را اجرا می‌کند و N انصراف است. بررسی امضا اسکن بدافزار نیست. اگر فایل‌های کیت دستکاری شده باشند، موتور اجرا نمی‌شود. برای دریافت رسید جدید کیت را دوباره از منبع معتبر آماده کنید. رسید را از روی فایل‌های مقصد نسازید.

Use S or M for Windows signatures. For ClamAV use Update.cmd option 2. A successful build saves an independent record in `%LOCALAPPDATA%\Kavosh\Trust`. Transfer the matching record separately for another account or PC. No manual digest entry is needed. An explicit `-OfflineHash` overrides automatic lookup.

پوشهٔ `Images` حاوی `ProcessImages.csv`، خلاصه و در صورت اجرای موتور، دو لاگ استاندارد است.

برای هر پیوند پردازش و فایل، PID، زمان شروع در صورت دسترسی، مسیر، SHA-256 و نتیجه ثبت می‌شود. فایل یکسان یک بار در فهرست هدف می‌آید. فایل ناخوانا، تغییر فایل، فقدان پاسخ موتور، شناسایی تهدید و خطای موتور را تفکیک کنید. اسکن روی فایل دیسک است و سالم بودن حافظهٔ فرایند را اثبات نمی‌کند. این قابلیت VirusTotal یا سرویس ارسال نمونه را فراخوانی نمی‌کند. برای بررسی تعاملی بیشتر می‌توانید [Process Explorer](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer) را جداگانه از مایکروسافت بگیرید. ابزار آن را خودکار نصب یا اجرا نمی‌کند.

در حالت عمیق، برای کنترل‌کننده‌هایی که بررسی از راه دور آن‌ها مجاز و در دسترس است، رخدادهای Directory Service، DFS Replication، System و در صورت وجود DNS Server از CIM در فایل‌های فشردهٔ JSONL ذخیره می‌شوند. این خروجی فیلدهای منتخب همهٔ سطح‌ها را در بازهٔ `-EventDays` دارد. سقف موقت هر خروجی CIM حداکثر ۲۵۶ مِبی‌بایت یا بودجهٔ باقی‌مانده است. `-SkipRemoteHealth` این خواندن را حذف می‌کند. جدول تشخیصی محدود است و با آرشیو تفاوت دارد. برای EVTX اصلی Security کنترل‌کننده، گردآوری محلی روی همان میزبان را با مجوز مناسب انجام دهید. بازخوانی آفلاین فایل‌های قبلی، آرشیو جدید یا وضعیت زنده تولید نمی‌کند. برای دیدن فایل‌های خام، به پوشهٔ اجرای اصلی مراجعه کنید.

### بررسی تعاملی با Process Explorer

برای استفادهٔ اختیاری از نسخهٔ x64 مایکروسافت در همان دستگاه مجاز، از گزینهٔ ۳ در `Update.cmd` یا `.\Update-Kavosh.ps1 -Action ProcessExplorer` استفاده کنید. در صورت داشتن هش مصوب فایل اجرایی، آن را با `-ExpectedSha256` وارد کنید. برنامه از مایکروسافت دریافت می‌شود و پس از تأیید امضای Microsoft و نام محصول در پوشهٔ محلی `Optional` همراه Eula.txt قرار می‌گیرد. راه‌اندازی و پذیرش مجوز به عهدهٔ کاربر است. برای بررسی دستی، PID و زمان شروع را با جدول پردازش تطبیق دهید و در نمای DLL مسیر فایل‌ها را ببینید. در محیط آفلاین قابلیت‌های برخط از جمله VirusTotal را فعال نکنید.

## Update or inspect prerequisites

برای بررسی به‌روزرسانی روی رایانهٔ مورد اعتماد، `Update.cmd` را اجرا کنید. نصب در پوشهٔ جدید انجام می‌شود. برای بازگشت، نسخهٔ قبلی را از مسیر خود اجرا کنید. [راهنمای فارسی هوش مصنوعی و تفسیر خروجی](AGENTS.md) همراه بسته است.

```powershell
.\Update-Kavosh.ps1 -Action Check
.\Update-Kavosh.ps1 -Action Prerequisites
.\Update-Kavosh.ps1 -Action Install
```

Use Windows PowerShell 5.1 or later for maintenance. Check queries stable `kavosh-vX.Y.Z` releases in the latest 100 releases of [bagdeli/PowerShell](https://github.com/bagdeli/PowerShell/releases). Prerequisites reports local availability only. Install checks package size, GitHub SHA-256, file inventory and identity before creating a new sibling directory. Use `-OutputRoot` for an existing trusted local parent or `-FreshCopy` to install another copy of the current release under a different parent. Older versions and existing targets are refused. Pass an independently approved 64-digit hexadecimal `-ExpectedSha256` for an additional check. Hashes from the same GitHub account are not a publisher signature. The new scripts are not executed. Launch the new copy explicitly after validation. Reports and local configuration stay with the old copy.

The optional `.\Update-Kavosh.ps1 -Action RSAT -WhatIf` previews AD DS tools installation. Remove `-WhatIf` only for an approved administrator installation through Windows servicing on a supported 64-bit Windows PowerShell 5.1 host. This action is disabled on domain controllers. Existing Windows components receive updates via Windows servicing. For an approved offline medium, see [packages](packages/README.md). No RSAT payload is bundled. See [license](LICENSE) and [external components](THIRD-PARTY.md).

### Inspect a report in 3.2

[Open the simulated report file](examples/Example-Report.html) in a browser after downloading the package. The first screen lists review priorities, controller state and the distribution of check results. Up to eight controllers are visible in the overview with failed replication first. Use the complete controller table for all discovered hosts. The JSON includes a RunId, schema version 2, per-status totals and a limited-evidence flag. Local event rows retain RecordID where available. Print includes all detail sections even when a search is active. The report works offline and its embedded script is allowed by a content hash.

```powershell
.\Test-KavoshReport.ps1 -Path 'C:\GpoDiag\PreviousRun'
```

The offline validator checks summary arithmetic, row counts for selected CSV tables and expected membership fields. A consistent report can contain failures. This is a consistency check on a trusted local copy. It does not authenticate the original host. Exit 0 means the checks agree, 2 means a discrepancy and 1 indicates an execution or input error when run with PowerShell -File. Older `Invoke-KavoshGpoDoctor.ps1` callers remain supported.

### Report integrity

Check the matching host, user and capture time before replay. Different archived RSoP owners and conflicting computer names exclude the affected scope. JSON-only reviews retain saved policy rows as historical data and mark missing XML. Source version, original timestamp, incomplete stages and targeting controller and scope are retained where available. Summary separates partial log samples and drive warnings from counts of checks and findings. The expected group CSV includes both Direct and Effective. Large arrays are omitted only from Accounts CSV. Use the original JSON for lossless evidence.

## Start here

1. Extract the complete folder to a trusted local location. Keep `lib` and `assets` next to the main script.
2. On the affected host, open `Start Domain Doctor.cmd`. Approve local elevation if appropriate. On Server Core, run the script from a PowerShell console.
3. For an unattended diagnostic with the current permissions, use `Report Only.cmd` or the command below. The command-line form avoids the launcher's final pause.
4. Review **Coverage**, **Domain controllers**, **Identity and membership**, and **Findings and next steps** before using any repair action.

```powershell
.\Invoke-KavoshDomainDoctor.ps1 -NoPrompt -NoMenu -NoOpen
```

The launcher selects native Windows PowerShell and respects the configured execution policy. Use the organization's approved script deployment or code signing procedure on systems enforcing signed scripts. No persistent execution policy, Windows feature or firewall rule is changed by diagnosis.

The default location is `%LOCALAPPDATA%\Kavosh\DomainDoctor\Reports`, with the current user's temporary directory as a fallback if LOCALAPPDATA is absent. Each run creates a new folder. Use `-OutputRoot` to select another approved location. Server Core users can open the self-contained HTML on another workstation. The files include sensitive internal identifiers and logs. Restrict access.

## Investigate a group that works only on some controllers

Open `Check Membership.cmd` to enter an account and expected groups interactively. Press Enter to leave a field unchanged, or enter a dash to clear it. This shortcut runs diagnosis without the repair menu. The main menu also offers this workflow as option 15.

```powershell
.\Invoke-KavoshDomainDoctor.ps1 -UserName 'EXAMPLE\alex' `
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
.\Invoke-KavoshDomainDoctor.ps1 -GpoName 'Drive*' -EventDays 7 -MaxReplicationMinutes 360 -NoMenu

# Explicit directory credential where delegated read permission is available
.\Invoke-KavoshDomainDoctor.ps1 -Credential (Get-Credential) -UserName 'alex@example.test' -NoMenu

# Compare with an earlier report for the same computer, domain and user
.\Invoke-KavoshDomainDoctor.ps1 -CompareWith 'C:\GpoDiag\PreviousRun' -NoMenu -NoOpen

# Read a trusted, local archived capture without contacting domain services
.\Invoke-KavoshDomainDoctor.ps1 -ReplayPath 'C:\GpoDiag\PreviousRun' -NoOpen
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
| Output | Offline HTML with embedded Kavosh artwork, searchable and sortable tables, print layout, findings.json, CSV tables, native gpresult files, available preference traces, optional DCDiag output and confirmed action history |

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

## بررسی امضای پردازش‌ها از خط فرمان

در منوی Process images، گزینهٔ S فایل‌های اجرایی و M فایل‌های اجرایی و ماژول‌های قابل مشاهده را با Windows Authenticode بررسی می‌کند. در PowerShell از -ImageScan SignQuick یا -ImageScan SignDeep استفاده کنید. در این دو حالت رسید ClamAV لازم نیست. ویندوز ممکن است برای بررسی گواهی به شبکه مراجعه کند. هیچ فایل یا هشی به VirusTotal ارسال نمی‌شود. نتیجهٔ امضا به فایل روی دیسک مربوط است. امضای معتبر، نبود بدافزار یا سلامت حافظه را اثبات نمی‌کند. فایل بدون امضا را بدون بررسی منبع، نسخه و هش بدافزار اعلام نکنید.

در جدول امضا هر مسیر یک بار می‌آید. ProcessImages.csv ارتباط PID با مسیر، SHA256، ناشر و علت خطا را نگه می‌دارد. Unconfirmed تعداد ارتباط‌های فاقد تأیید است و شامل مسیرهای غیرقابل‌خواندن می‌شود. در حالت Deep یک فایل ممکن است به چند پردازش مرتبط باشد.

برای بررسی دستی، Update.cmd گزینهٔ ۳ را روی ایستگاه مورد اعتماد اجرا کنید و پوشهٔ Optional را همراه نسخهٔ مربوط نگه دارید. گزینهٔ ۶ یا P در منوی گردآوری Process Explorer را باز می‌کند. گزینهٔ Options > Verify Image Signatures و ستون Verified Signer را بررسی کنید. نتیجهٔ این پنجره وارد گزارش نمی‌شود. برای اسکن آنتی‌ویروس آفلاین، Q یا D از کیت و رسید خودکار استفاده می‌کند.

Use -ImageScan SignQuick or SignDeep for Windows signature checks. P opens the optional Microsoft GUI. Q and D use ClamAV. Keep Optional and all evidence private.

## بررسی علت خطای GPO

در PolicyBreakdown افزونه، کد و آخرین رکورد را پیدا کنید. برای هر مورد در PolicyErrors منبع، هویت دامنهٔ بررسی، مسیر و نام آیتم را در صورت وجود بخوانید. همهٔ رکوردهای ذخیره‌شدهٔ GroupPolicy/Operational و رکوردهای مرتبط System و Application در tables/PolicyTrace.csv استخراج می‌شوند. در HTML تا ۱۰۰ ردیف تاریخچه نمایش داده می‌شود. با Activity یکسان چرخه را دنبال کنید. سقف ZIP، بازه، سطح دسترسی و وضعیت آرشیو را گزارش کنید. اگر آرشیو ناقص است از جدول Events هم کمک بگیرید.

نتیجهٔ gpresult را برای کاربر و رایانه جدا بخوانید. زمان RSoP ممکن است با رخداد متفاوت باشد. خطای افزونه به‌تنهایی نام GPO را ثابت نمی‌کند. از روی شباهت نام، زمان یا وجود یک GPO فعال، تقصیر را به آن نسبت ندهید. کد ۱۸۳ وجود قبلی شیء را نشان می‌دهد. عملیات Create، شرایط هدف‌گیری، تداخل آیتم‌ها و وضعیت فعلی را بررسی کنید. بدون تأیید علت، سیاست یا شیء موجود را حذف نکنید. برای بررسی مجدد از ReplayPath روی همان پوشه استفاده کنید. گزارش قدیمی بدون PolicyTrace به بررسی دوبارهٔ لاگ اصلی نیاز دارد.

The native XML scopes are identity checked. Extension errors and preference item failures are separate. Review PolicyErrors.csv and correlate Activity with PolicyTrace.csv and retained EVTX. No automatic policy refresh or repair.
