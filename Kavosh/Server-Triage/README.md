# Kavosh Server Triage | KIRP 2.8.0
Kavosh Etela'at Radin Parsian • Treat collected evidence as confidential.

برای ثبت شواهد سرور، ابتدا بخش [پیش از اجرا](#before-running) را بخوانید. حالت پیش‌فرض فقط شواهد را جمع‌آوری می‌کند. برای تحلیل پروندهٔ موجود به [راهنمای تحلیل](AGENTS.md) مراجعه کنید.

برای بررسی ESXi و vCenter روی رایانهٔ مدیریتی، `Start VMware Review.cmd` را باز کنید. راهنمای این بخش در پایان همین سند است.

برای [بررسی آفلاین اعتماد ویندوز](#offline-ctl) از `Start CA Review.cmd` استفاده کنید.

## بررسی سازگاری پیش از اجرا

برای بررسی نوع ویندوز و معماری فرایند، بدون درخواست دسترسی مدیر، اسکن یا ایجاد پرونده، دستور زیر را اجرا کنید.

```powershell
.\Collect.ps1 -CheckPlatform
```

کد خروج `0` در این حالت فقط به معنی سازگاری سیستم‌عامل و فرایند است. در ویندوز کلاینت، از جمله Windows 10 و Windows 11، هر دو اجراکننده پیش از درخواست دسترسی مدیر نام ویندوز و علت توقف را در همان پنجره نمایش می‌دهند. کد `4` یعنی سیستم‌عامل پشتیبانی نمی‌شود. ابزار را روی سرور هدف اجرا کنید. در صورت ناموفق بودن تشخیص نوع ویندوز، کد `1` و پیامی جدا برای بررسی CIM یا WMI نمایش داده می‌شود.

## راهنمای گزارش و آرشیو

هر اجرا از یک مجموعه داده، دو گزارش مستقل می‌سازد. `Report.html` انگلیسی است و `Report.fa.html` فارسی و راست‌به‌چپ. برای تغییر زبان، دو فایل را کنار هم نگه دارید. [نمونهٔ فارسی](examples/Example-Report.fa.html) و [نمونهٔ انگلیسی](examples/Example-Report.html) کاملاً ساختگی‌اند. نام میزبان، مسیر، شناسه، زمان UTC، متن ویندوز و شواهد خام برای استناد به زبان منبع باقی می‌مانند. چاپ، فیلترهای صفحه را موقتاً کنار می‌گذارد و همهٔ جدول‌های HTML را باز می‌کند.

با اجرای `Start Server Triage.cmd` روش کار را انتخاب کنید. روش سریع با گزینهٔ ۱، یک روز و کانال‌های اولویت‌دار را در نظر می‌گیرد. روش عمیق با گزینهٔ ۲، تمام کانال‌های محلی فهرست‌شده توسط ویندوز را در بازهٔ درخواستی بررسی می‌کند. در گزینهٔ ۳ می‌توانید فهرست کانال‌ها را ببینید، تعداد روز پیش‌فرض، دامنهٔ بررسی، بازه‌های استثنا، بودجهٔ ذخیره و اسکن فایل‌های پردازش را جداگانه تنظیم کنید. پیش از شروع، برنامه تنظیمات را نمایش می‌دهد و تأیید می‌گیرد. با Q در منوی اول انصراف بدهید. اجرای مستقیم اسکریپت با `-Interactive` هم همین منو را دارد.

```powershell
.\Collect.ps1 -Profile Quick
.\Collect.ps1 -Profile Deep -Days 7 -LogBudgetMB 512 -ChannelHours 'Security=48;System=all;Application=2026-01-01T00:00:00Z..2026-01-02T00:00:00Z'
```

در مثال دوم برای Security آخرین ۴۸ ساعت، برای System کل تاریخچهٔ موجود و برای Application بازهٔ مشخص UTC درخواست می‌شود. بازهٔ سفارشی مربوط به آرشیو محلی است. فیلتر مستقل هر کانال در جدول آرشیو درج می‌شود. در حالت سریع هم کانال‌های صریحاً درخواست‌شده به فهرست اضافه می‌شوند. مقدار ساعت از ۱ تا ۸۷۶۰۰ و سقف فایل‌های ZIP از ۱۶ تا ۳۲۷۶۸ مِبی‌بایت قابل تنظیم است. اجرای مستقیم بدون انتخاب پروفایل، عمیق با ۳۰ روز و بودجهٔ ۵۱۲ مِبی‌بایت است. مجاز بودن جمع‌آوری همهٔ کانال‌ها، از جمله Security، را پیش از اجرا بررسی کنید. گزارش‌ها ممکن است اطلاعات حساس و متن فرمان‌ها را در بر بگیرند. مقصد محلی با دسترسی محدود انتخاب کنید.

### خواندن شواهد

- در `07_Events`، فهرست `Archive.json` و `Archive.csv` را ببینید. هر ZIP محلی یک EVTX بومی دارد. پیش از تحلیل، روی کپی کاری استخراج کنید. آرشیو از هر فایل ZIP و محتوای بازشدهٔ آن SHA-256 می‌گیرد. هش `Archive.json` را هنگام اجرا از خروجی کنسول در جایی مستقل ثبت کنید.
- `OldestAvailableUtc`، `NewestAvailableUtc` و `HistoryHours` به اولین و آخرین رکوردهای قابل مشاهدهٔ منبع هنگام بررسی اشاره دارند. `FromUtc` و `ToUtc` درخواست کاربر، `SavedFromUtc` شروع فیلتر واقعی و `FirstSavedUtc` و `LastSavedUtc` زمان رکوردهای ذخیره‌شده‌اند. ساعت سیستم، پاک‌سازی، بازنویسی و کم‌فعالیتی بر این اعداد اثر دارند. اگر از سه روز فقط دو ساعت موجود باشد، گزارش آن را برجسته می‌کند. بازهٔ کوتاه به‌تنهایی پاک‌سازی را اثبات نمی‌کند.
- برای کانال محلی، تا ۶۵٪ کل بودجه و حداکثر فضای باقی‌مانده در نظر گرفته می‌شود. اگر ZIP جا نشود، حداکثر ده بار با بازه‌های کوتاه‌تر از انتهای دوره آزموده و وضعیت `PARTIAL` گزارش می‌شود. کمبود دسترسی یا فضا، کانال غایب، خطا و خروجی خالی جداگانه ثبت می‌شوند. کانال غیرفعال روشن نمی‌شود. در صورت رد شدن فیلتر با خطای دادهٔ نامعتبر ویندوز، در صورت امکان کل فایل خوانده و استثنا ثبت می‌شود. برای لاگ‌های بدون امکان تفکیک زمانی، فایل کامل در حد بودجه نگه داشته می‌شود. برای جلوگیری از کاهش پوشش، فضای کافی برای خروجی موقت، فایل‌های CSV و گزارش‌ها در نظر بگیرید. سقف ZIP به کل پوشهٔ گزارش اعمال نمی‌شود.
- `Audit-Security.csv` و `Audit-System.csv` خروجی استخراج رخدادهای حساس از همان EVTX هستند و ممکن است در نبود رخداد خالی باشند. جدول HTML تا ۲۵۰ ردیف اولیه را نمایش می‌دهد و رخدادهای پاک‌سازی و ساخت یا حذف حساب را تا سقف مجموع ۱۰۰۰ ردیف در اولویت می‌گذارد. برای فهرست کامل، CSV و فایل خام را بخوانید. حساب ثبت‌شده، SID و شناسهٔ نشست را با رکوردهای ورود، همان میزبان و زمان تطبیق دهید. نام حساب به تنهایی هویت فرد را تعیین نمی‌کند. داده‌های CSV را به صورت متن وارد کنید و محتوای آن‌ها را به عنوان فرمول اجرا نکنید.

```powershell
.\Test-KavoshArchive.ps1 -Path 'D:\Cases\Example\07_Events' -ExpectedHash $receipt
```

در این مثال `$receipt` مقدار مستقل ۶۴ کاراکتری است. کد صفر سازگاری دریافت‌کننده با فهرست و هش را تأیید می‌کند. شمار خطاها، موارد کنارگذاشته‌شده و پوشش زمانی را هم بررسی کنید.

### اسکن آفلاین فایل‌های پردازش

برای شروع ساده، گزینهٔ ۱ و سپس S را انتخاب کنید. M ماژول‌ها را هم بررسی می‌کند. این دو گزینه از قابلیت بررسی امضای ویندوز استفاده می‌کنند و به نصب برنامه یا وارد کردن هش نیاز ندارند. Enter در انتخاب نوع بررسی، آن مرحله را رد می‌کند.

برای اسکن آنتی‌ویروس Q یا D، روی رایانهٔ متصل و مورد اعتماد در یک نسخهٔ تمیز ابزار، گزینهٔ ۲ در `Update.cmd` را اجرا کنید. پس از آماده‌سازی موفق، پوشهٔ `Offline` کنار ابزار و رسید اختصاصی `ClamAV-*.sha256` در `%LOCALAPPDATA%\Kavosh\Trust` ساخته می‌شود. در همان حساب رسید خودکار خوانده می‌شود. برای رایانه یا حساب دیگر، پوشهٔ Offline را کنار ابزار و فایل رسید را از مسیر مورد اعتماد جداگانه در پوشهٔ Trust همان حساب قرار دهید. هر دو ابزار با همان کیت و رسید سازگارند. مسیر دقیق رسید هنگام آماده‌سازی نمایش داده می‌شود. مقدار ثابت عمومی وجود ندارد.

اگر کیت یا رسید مطابق در دسترس نباشد، برنامه پیش از تأیید نهایی به‌جای Q یا D بررسی امضای ویندوز را پیشنهاد می‌دهد. Enter در تأیید نهایی برنامهٔ نمایش‌داده‌شده را اجرا می‌کند و N انصراف است. بررسی امضا اسکن بدافزار نیست. اگر فایل‌های کیت دستکاری شده باشند، موتور اجرا نمی‌شود. برای دریافت رسید جدید کیت را دوباره از منبع معتبر آماده کنید. رسید را از روی فایل‌های مقصد نسازید.

Use S or M for Windows signatures. For ClamAV use Update.cmd option 2. A successful build saves an independent record in `%LOCALAPPDATA%\Kavosh\Trust`. Transfer the matching record separately for another account or PC. No manual digest entry is needed. An explicit `-OfflineHash` overrides automatic lookup.

پوشهٔ `09_Scan/Images` حاوی `ProcessImages.csv`، خلاصه و در صورت اجرای موتور، دو لاگ استاندارد است.

برای هر پیوند پردازش و فایل، PID، زمان شروع در صورت دسترسی، مسیر، SHA-256 و نتیجه ثبت می‌شود. فایل یکسان یک بار در فهرست هدف می‌آید. فایل ناخوانا، تغییر فایل، فقدان پاسخ موتور، شناسایی تهدید و خطای موتور را تفکیک کنید. اسکن روی فایل دیسک است و سالم بودن حافظهٔ فرایند را اثبات نمی‌کند. این قابلیت VirusTotal یا سرویس ارسال نمونه را فراخوانی نمی‌کند. برای بررسی تعاملی بیشتر می‌توانید [Process Explorer](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer) را جداگانه از مایکروسافت بگیرید. ابزار آن را خودکار نصب یا اجرا نمی‌کند.

گزینهٔ `-Profile` گسترهٔ لاگ را تعیین می‌کند. `-Mode Evidence` اسکن عمومی را خاموش می‌گذارد و `-Mode Quick` یا `-Mode Deep` به ترتیب مسیرهای محدود یا درایوهای ثابت را بررسی می‌کند. `-ImageScan` انتخاب جداگانه است. در صورت شکست اسکن، `Coverage.csv` و لاگ موتور را بخوانید.

## Read and validate a case

`Start Server Triage.cmd` and `Run.cmd` start evidence collection. KIRP remains the package identifier for compatibility. See [the simulated offline example](examples/Example-Report.html). The HTML includes ranked review items, an activity chart, source coverage, searchable and sortable tables, and print mode. Only the embedded script matching its content hash is enabled.

After verifying a case against a trusted external manifest digest, use the semantic validator on a static local copy.

```powershell
.\Test-KavoshReport.ps1 -Path 'D:\Cases\HOST_case' -FullTimeline
```

`Summary.json` schema 2 contains `Review` and daily UTC counts. `Review.csv` contains prioritized evidence references and next steps. `DailyActivity.csv` exists when selected records were decoded. The chart shows up to 21 observed dates. Missing days are omitted. Columns overlap because remote interactive logons are a subset of successful logons. Security 4778 reconnects and RDP 1149 events are separate observations. Service event counts can include two records for one installation.

The validator reconciles the summary with coverage and daily CSV. `-FullTimeline` streams all selected timeline CSV files again and checks dates, event types and selected logon totals. Large captures can take time. Exit 0 means these checks agree, 2 flags discrepancies and 1 indicates an input or execution error when using PowerShell -File. Consistency does not authenticate the source or prove full retention.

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

### Evidence and optional scanning

```powershell
# Standard collection from an approved, elevated Windows PowerShell console on the server
.\Collect.ps1 -Mode Evidence -Days 7

# Optional maintenance on a clean, connected x64 workstation without Results
.\Update-Kavosh.ps1 -Action ClamAV

# The matching preparation record is loaded automatically

.\Collect.ps1 -Mode Quick -Engine ClamAV -Days 7
```

The last command is a separate, authorized server operation after transferring the complete prepared kit. The ClamAV action downloads the current upstream Windows x64 ZIP, checks size and SHA-256, runs FreshClam and a smoke test, then records `Offline/Files.csv` and `Source.json`. A refresh retains the previous kit separately. Do not copy previous kits or Results into deployment media. `-ExpectedSha256` on the ClamAV action pins the upstream ZIP. `-OfflineHash` on Collect pins the prepared kit inventory. Keep both separate from the case digest. `Prepare-Offline.ps1 -IncludeMicrosoftTools` additionally downloads optional Microsoft utilities and checks their signatures. They are never automatically launched.

For Defender, `.\Update-Kavosh.ps1 -Action Defender` requests signature updates on the current system through its configured provider. It changes local state. Schedule separately from evidence handling. Neither update path runs during collection.

`Quick` inspects selected local folders and optional `QuickPaths.txt` entries, one absolute non-root fixed-drive directory per line. Comments start with #. `Deep` selects every ready fixed-drive root and can generate heavy I/O, including reads of evidence storage. Use only after assessing impact. The default engine `Auto` tries ClamAV when an Offline folder exists and also tries Defender. `Both` requests both. The ClamAV path requires the approved inventory hash even in Auto. `Defender` uses a custom scan with remediation disabled. Check original output on every run. A scanner exit code alone is insufficient to establish safety. No exclusions or protection policies are modified by this tool.

`Summary.json` records schema, collection window, engine preference, run details, gap and review counts and planned exit. Confirm completion separately with the digest and observed exit code. Check `09_Scan/Runs.csv`, `Targets.txt`, the original logs and `Coverage.csv` for any scan. `REVIEW` identifies a detection needing review. Defender code 2 can indicate a scan failure or an unresolved threat. An empty target, missing engine, partial source or stale kit limits confidence. Raw event data may be sensitive.

See [license](LICENSE) and [external components](THIRD-PARTY.md).

## Before running
Use `powershell.exe -NoProfile -File .\Collect.ps1 -CheckPlatform` to check only the Windows edition, version and process architecture. This check runs before elevation and creates no evidence directory. Exit 0 for this option only confirms platform compatibility. Exit 4 means an unsupported operating system, including Windows client editions. Exit 1 covers detection failures and other startup errors. Both CMD launchers display the reason before pausing.

Use only with authorization. This release targets 64-bit Windows Server 2012, 2012 R2, 2016, 2019, 2022 and 2025 with Windows PowerShell 3.0–5.1. Offline validation uses Windows PowerShell 5.1 and PowerShell 7. Full server collection still requires a pilot. Validate on a disposable representative server before production. PowerShell 7 is not the intended host. Evidence collection requires no downloads. Optional maintenance is separate and online. The package is unsigned. Follow your organization's script approval/signing policy. Do not weaken policy.

Coordinate containment first. If disk imaging or memory acquisition is needed, ask the incident lead to set the order. Live collection changes the host: file creation, processes, module loads and audit events. It can overwrite recoverable data. Use dedicated local fixed NTFS storage when possible. No automatic upload, remediation, password dumping, memory capture, disk imaging or log clearing. Windows providers may contact domain infrastructure or start services. Avoid entering high-value domain credentials on a suspect machine.

## Run independently on each server
1. Verify the package hash against a trusted separate record. Extract the entire KIRP folder to a short path such as D:\KIRP. Restrict access to trusted administrators and SYSTEM before elevation. Never launch from inside the ZIP, a network drive or a shared writable location.
2. Check free space and monitor free space, CPU and I/O throughout. The compressed archive has a configurable budget. Other evidence needs separate space. Plan for exported logs plus CSV expansion and a second text copy of the timelines. Busy domain controllers may require many GB. Do not risk filling a production volume. Use a smaller -Days value if authorized.
3. Run Run.cmd and approve UAC. If elevation is unavailable, use an authorized elevated Windows PowerShell console. Server Core: launch from an elevated console directly. The menu defaults to Quick for one day. The direct script defaults to Deep for 30 days. Custom example from the extracted directory:

    powershell.exe -NoProfile -File .\Collect.ps1 -Days 7

4. Wait for the manifest digest. Record the displayed SHA-256 independently in the case record. Keep every case separate; do not rerun into an old folder. Exit 0 means no reported error, partial source or scanner review. SKIP and EMPTY are still possible. Exit 2 indicates gaps, 3 takes precedence for scanner review, and 1 is fatal or blocked. If interrupted or no final digest, preserve and label the folder incomplete. Do not repair evidence files.
5. Copy the entire case via an approved encrypted route to access-controlled immutable storage. Use a trusted separate copy of the toolkit on a clean workstation. Replace the placeholder with the independently recorded 64 hex characters:

    powershell.exe -NoProfile -File .\Verify.ps1 -CasePath 'D:\Cases\HOST_case' -ExpectedHash 'REPLACE_WITH_64_HEX_DIGITS'

Verification checks manifest, sidecar, ordinary file names, lengths and content, not ACLs, timestamps, alternate streams or source authenticity. Do not trust a digest obtained only from the transferred bundle. Work on a copy; treat logs as untrusted. Do not open CSV directly in a spreadsheet (formula injection). Files may contain identities, addresses, command arguments, sensitive script content and secrets. Restrict access, encrypt and retain per policy.

## Reading Results\HOST_UTC_random\
- Report.html: offline summary, role signals, event counts, recent examples per channel, review points and coverage. No external content needed.
- Forensic.txt: coverage, snapshots, selected timeline rows and EVTX file sizes. Not a full text rendering of every event. Native OS messages and source values may remain localized. Structured snapshots use PowerShell JSON; older hosts may serialize dates as /Date(milliseconds)/.
- Coverage.csv and collection.log: review all ERROR, PARTIAL, SKIP and EMPTY entries. Missing cmdlets, disabled channels, unavailable hardware or permissions are common. For EVTX, Rows is the native exported record count. An empty cache is not proof of patch compliance. Compare build, UBR, packages and vendor support against https://msrc.microsoft.com/update-guide and applicable baselines.
- 01_System / 02_Volatile: platform, clock, features, processes, sockets and sessions. 03_Identity: profiles, policy, local accounts and selected groups (544 Administrators, 555 Remote Desktop Users, 580 Remote Management Users); ordinary local SAM skipped on DCs.
- 04_Security / 05_Software: protection, firewall, audit, RDP, SMB, certificates, services, drivers, tasks, startup, machine uninstall entries, QFE, packages and cached update information. Not a complete software or vulnerability inventory.
- 06_Roles: installed roles, service signals and conditional DC, DNS, DHCP, IIS, Hyper-V and SMB metadata. Service signals such as SQL or Exchange are not application audits. Collect application logs (including IIS access logs), VPN, EDR, DC and gateway records separately.
- 07_Events contains ZIP files with native EVTX records and the archive index. Check each recorded time window. Retention, access, clock changes or tampering may cause gaps. 08_Timeline: selected Security, System and RDP events newest first within each channel. Merge by UTC on an analysis copy. Preserve channel and RecordID. Some event fields will be blank by design.

## Interpreting access
Correlate Security 4624/4625 with username, domain, IP, workstation, authentication package, status and logon type (2 local interactive, 3 network, 10 remote interactive). Correlate logon IDs only within the same host and boot. Review RDP 1149 with 4624 type 10 and session 21/22/24/25. Neither a username nor an IP identifies a person. Check NAT, gateways and service accounts. Review 4648, 4672, 4697/7045, 4698/4702, 4719, 1102/104 and group changes against approved activity. Validate suspicious records in EVTX and independent centralized logs. No automated attribution or compromise verdict.

## Acceptance test on each target build
Use isolated lab systems, known test logons and a representative role. Check elevation approval and refusal, policy-blocked execution, localization and missing providers. Compare versions, roles and timestamps with native tools. Open exported EVTX in Event Viewer and compare known events to timelines, HTML and text. Check that case ACLs allow only administrators and SYSTEM. Verify an unchanged copy; add, change and remove files on separate disposable copies and require verification failure. Check exit codes, resource usage and output sizes before rollout.

## ورودها، وظایف و وضعیت حفاظتی

در Report.fa.html از «ورودها» به آخرین ورود تعاملی هر حساب و تلاش‌های ناموفق بروید. بخش وظایف، حساب اجرا، زمان‌ها، فایل اجرایی، نتیجه و سابقهٔ تغییر با حساب عامل را جدا نمایش می‌دهد. دادهٔ کامل رخدادهای منتخب در 08_Timeline و اطلاعات خام و حساس وظایف در 05_Software/Tasks.txt است. رسید ClamAV خودکار خوانده می‌شود.

### Security review

Both profiles include current scheduled tasks and all named interactive accounts seen in the selected window. Summary.json → SecurityReview includes the newest 30 events per category plus Totals. Interactive covers 4624 types 2, 10, 11 and 12. Other includes network, service, unlock and unclassified successes. Failed covers 4625. The latest account observation uses SID where available, otherwise domain and name. UTC and record ID determine order. Consult Coverage.csv for incomplete reads, retention and missing runtime data.

TaskEvents covers 4698–4702. Changes includes service installs, audit policy, lockouts and security group membership changes. Controls shows observed Defender, firewall and RDP settings. CheckPath highlights Temp, Downloads and AppData paths. CheckResult requests interpretation of a nonzero result outside 0x41300–0x41308. MissedRuns and InfoUnavailable indicate scheduling gaps and runtime query failures. A blank time may be unavailable or unscheduled. These indicators require verification. Keep raw task arguments private.

Microsoft references include [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), [4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625), [task auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-other-object-access-events) and [scheduler status codes](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-error-and-success-constants).

## بررسی امضای پردازش‌ها از خط فرمان

در منوی Process images، گزینهٔ S فایل‌های اجرایی و M فایل‌های اجرایی و ماژول‌های قابل مشاهده را با Windows Authenticode بررسی می‌کند. در PowerShell از -ImageScan SignQuick یا -ImageScan SignDeep استفاده کنید. در این دو حالت رسید ClamAV لازم نیست. ویندوز ممکن است برای بررسی گواهی به شبکه مراجعه کند. هیچ فایل یا هشی به VirusTotal ارسال نمی‌شود. نتیجهٔ امضا به فایل روی دیسک مربوط است. امضای معتبر، نبود بدافزار یا سلامت حافظه را اثبات نمی‌کند. فایل بدون امضا را بدون بررسی منبع، نسخه و هش بدافزار اعلام نکنید.

در جدول امضا هر مسیر یک بار می‌آید. ProcessImages.csv ارتباط PID با مسیر، SHA256، ناشر و علت خطا را نگه می‌دارد. Unconfirmed تعداد ارتباط‌های فاقد تأیید است و شامل مسیرهای غیرقابل‌خواندن می‌شود. در حالت Deep یک فایل ممکن است به چند پردازش مرتبط باشد.

برای بررسی دستی، Update.cmd گزینهٔ ۳ را روی ایستگاه مورد اعتماد اجرا کنید و پوشهٔ Optional را همراه نسخهٔ مربوط نگه دارید. گزینهٔ ۶ یا P در منوی گردآوری Process Explorer را باز می‌کند. گزینهٔ Options > Verify Image Signatures و ستون Verified Signer را بررسی کنید. نتیجهٔ این پنجره وارد گزارش نمی‌شود. برای اسکن آنتی‌ویروس آفلاین، Q یا D از کیت و رسید خودکار استفاده می‌کند.

Use -ImageScan SignQuick or SignDeep for Windows signature checks. P opens the optional Microsoft GUI. Q and D use ClamAV. Keep Optional and all evidence private.

## بررسی وصله‌ها و دسترسی‌ها در نسخهٔ ۲.۶

برای جست‌وجوی تازه در شروع برنامه به پرسش Windows Update پاسخ Y بدهید. برنامه از سرویس تنظیم‌شدهٔ خود سرور (از جمله WSUS سازمان) می‌پرسد. Enter فقط حافظهٔ محلی را بررسی می‌کند. در نخستین جست‌وجو فهرست KB را خالی بگذارید. این جست‌وجو پچ نصب نمی‌کند و سرویس سازمان را دور نمی‌زند.

۱. در گزارش، ابتدا زمان، منبع، وضعیت جست‌وجو و نیاز به راه‌اندازی مجدد را بخوانید. حالت Cached و وضعیت ERROR یا PARTIAL برای تأیید تازگی کافی نیستند. جست‌وجو پس از ۳۰۰ ثانیه متوقف می‌شود. در صورت خطا دسترسی به منبع و سیاست‌های WSUS را بررسی کنید.
۲. جدول به‌روزرسانی‌ها پیشنهادهای نرم‌افزاری قابل اعمال را نشان می‌دهد. موارد اختیاری و پنهان را با سیاست سازمان تطبیق دهید. پیوند هر KB جست‌وجوی کاتالوگ رسمی Microsoft را باز می‌کند. عنوان، معماری x64، نسخهٔ دقیق ویندوز، پیش‌نیاز نصب و توضیحات همان KB را بررسی کنید. اگر KB ارائه نشد از شناسهٔ UpdateID و منبع سازمان استفاده کنید. در منبع مدیریت‌شده فقط به‌روزرسانی‌هایی دیده می‌شوند که آن منبع ارائه می‌دهد.
۳. پس از تهیهٔ پشتیبان و تأیید تغییر، از سرویس سازمان یا بستهٔ امضاشدهٔ سازگار استفاده کنید. پس از نصب و راه‌اندازی مجدد موردنیاز، دوباره جست‌وجوی آنلاین را اجرا و شماره‌های مرحلهٔ قبل را با ویرگول وارد کنید. فهرست قبلی در 05_Software/Updates-Pending.csv و نتیجهٔ جدید در Updates-Verification.csv همان اجرای جدید است. نبود پیشنهاد به‌تنهایی نصب را ثابت نمی‌کند. جایگزینی بسته، تغییر سیاست یا تغییر دسترسی به سرویس را در نظر بگیرید.
۴. دورهٔ سه‌سالهٔ ESU برای ۲۰۱۲ و ۲۰۱۲ R2 در ۱۳ اکتبر ۲۰۲۶ پایان یافت. برای این سامانه‌ها مهاجرت را در اولویت بگذارید. این گزارش وضعیت تمام نرم‌افزارهای ثالث یا فهرست کامل CVE را تعیین نمی‌کند.

### آماده‌سازی و اسکن

در Update.cmd روی ایستگاه مطمئن و متصل با Windows PowerShell 5.1، گزینهٔ ۷ برای دریافت بسته‌های x64 مایکروسافت و گزینهٔ ۲ برای ساخت کیت ClamAV است. خروجی دانلود مایکروسافت در Optional/Microsoft شامل نسخه، آدرس، زمان و SHA256 است. پیش از اجرا امضای مایکروسافت بررسی می‌شود. پوشهٔ Optional را همراه مجوزها نگه دارید. برای Defender نصب‌شده و سازگار، گزینهٔ ۴ از منبع تنظیم‌شدهٔ دستگاه امضاها را به‌روز می‌کند. بستهٔ mpam-fe.exe فقط دادهٔ امنیتی است. آن را پس از تطبیق محصول و معماری برای به‌روزرسانی آفلاین استفاده کنید. نصب Defender یا به‌روزرسانی پلتفرم با این فایل انجام نمی‌شود.

در پرسش اسکن عمومی، Q برای مسیرهای منتخب و D برای دیسک‌های ثابت است. B هر دو موتور را درخواست می‌کند. پس از آماده‌سازی معتبر کیت، Autorunsc نیز در اسکن عمومی از روی نسخهٔ محلی اجرا می‌شود. اولین بار مجوز Sysinternals را در اجرای تعاملی بررسی کنید. خروجی و خطاها در 09_Scan هستند. هیچ آپلود VirusTotal درخواست نمی‌شود. بررسی امضا ممکن است به سرویس‌های گواهی متصل شود.

Safety Scanner فقط از گزینهٔ ۸ و با تأیید کاربر باز می‌شود. این ابزار می‌تواند شواهد را تغییر دهد. قبل از آن جمع‌آوری را کامل کنید. پیش از هر استفاده دوباره دریافت کنید. اعتبار دانلود حداکثر ده روز است. گزارش مستقل را در %SystemRoot%/debug/msert.log بررسی کنید. سازگاری و مجوز هر ابزار ثالث و نسخهٔ سیستم‌عامل را پیش از اجرا بررسی کنید. عدم دسترسی یا اجرا را نشانهٔ سلامت ندانید.

### Windows Update and local security review

Use -OnlineUpdates to contact the host's configured service. Add -VerifyKB with a comma-separated list from a previous run to compare applicable offers and installed records. A successful search covers software offered by that service only. Legacy or restricted sources can omit important fixes. The default cache can be stale. Review current local administrators, Remote Desktop and Remote Management members alongside recent membership changes. ConfigurationReview.csv includes Defender detections and exclusions, startup paths, service and task indicators, WMI consumers, firewall, SMB and RDP settings when available. Check raw evidence, effective policy and approved exceptions. Neither a suspicious path nor membership alone identifies an intruder.

Sources include [Windows Update search](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-search), [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/), [Server 2012 ESU](https://learn.microsoft.com/en-us/windows-server/get-started/extended-security-updates), [Microsoft Safety Scanner](https://learn.microsoft.com/en-us/defender-endpoint/safety-scanner-download), [Defender intelligence](https://www.microsoft.com/en-us/wdsi/defenderupdates), [Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns) and [FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html).

## بررسی ESXi و vCenter

از روی رایانهٔ مدیریتی ویندوز، `Start VMware Review.cmd` را اجرا کنید. این ورودی روی کلاینت هم کار می‌کند و به گردآوری محلی Windows Server وابسته نیست. گزینهٔ ۱ برای یک ESXi، گزینهٔ ۲ برای یک vCenter، گزینهٔ ۳ برای هر دو و گزینهٔ ۴ برای بررسی پیش‌نیازها است. گزینهٔ ۹ در Update.cmd هم وضعیت پیش‌نیازها و نشانی رسمی آن‌ها را نشان می‌دهد.

- برای ESXi از Windows OpenSSH Client در System32 استفاده می‌شود. در ویندوز سازگار، قابلیت OpenSSH Client را از Optional Features یا منبع مورد تأیید سازمان نصب کنید. سرویس SSH میزبان باید از قبل مجاز و در دسترس باشد. حساب مجاز با دسترسی خواندن لاگ وارد کنید. اثر انگشت اولین اتصال را از مسیر مستقل با مدیر تطبیق دهید. در صورت مغایرت ادامه ندهید. ابزار تنظیم SSH سرور را عوض نمی‌کند.
- برای vCenter از PowerShell 7.4 یا جدیدتر و PowerCLI استفاده کنید. در نصب تازه و پس از بررسی مخزن PowerShell Gallery و شرایط Broadcom، فرمان `Install-Module -Name VCF.PowerCLI -Scope CurrentUser -Repository PSGallery` را در PowerShell 7 اجرا کنید. در صورت وجود VMware.PowerCLI، ابتدا راهنمای مهاجرت رسمی را بخوانید. ابزار بسته‌های موجود را خودکار حذف یا جایگزین نمی‌کند. از نام DNS مطابق گواهی و حساب دارای مجوز مشاهدهٔ رخدادهای موردنیاز استفاده کنید. گواهی نامعتبر رد می‌شود. برای vCenter به SSH نیازی نیست.
- اگر ESXi 6.x با الگوریتم‌های امن فعلی SSH سازگار نبود، از لاگ‌های متمرکز یا vCenter استفاده کنید. سازگاری با همهٔ بیلدها آزمایش نشده است. هیچ گزینه‌ای برای ضعیف کردن بررسی کلید میزبان یا TLS وجود ندارد.

### نمونهٔ اجرا

```powershell
.\Review-VMware.ps1 -CheckPrerequisites
.\Review-VMware.ps1 -ESXi esxi.example.test -SSHUser auditor -vCenter vc.example.test -Hours 24 -Profile Quick
```

برای پورت سفارشی از SSHPort و VCPort استفاده کنید. گذرواژه را در خط فرمان ننویسید. در حالت ترکیبی، خطای یک منبع مانع بررسی منبع دیگر نمی‌شود. نتیجهٔ ناقص با کد ۲ گزارش می‌شود.

### محدودهٔ خروجی

درصد پوشش به زمان نگهداری، مجوز، ساعت دو میزبان و قالب لاگ بستگی دارد. بازهٔ انتخابی از ۱ تا ۷۲۰ ساعت است. Quick تا ۵۰۰۰ خط انتهایی هر فایل جاری و ۵۰۰۰ رخداد قابل مشاهدهٔ vCenter را می‌خواند. Deep سقف هرکدام را به ۵۰۰۰۰ می‌رساند. فایل‌های چرخیده یا فشرده خوانده نمی‌شوند. آخرین ورود فقط آخرین مشاهده در این محدوده است. زمان‌های بدون منطقهٔ زمانی UTC فرض می‌شوند. فایل خام می‌تواند شامل دستورهای خصوصی و رکوردهای خارج از بازه باشد.

خروجی خصوصی در `%LOCALAPPDATA%\Kavosh\VMware` قرار می‌گیرد. VMware.fa.html و VMware.html تا ۲۰۰ ردیف هر بخش را نشان می‌دهند. Timeline.csv، LastByAccount.csv و Operations.csv برای داده‌های منتخب وجود دارند. ESXi.txt متن گردآوری‌شده و vCenter.jsonl فیلدهای منتخب رویدادهای API را نگه می‌دارند. هش Manifest.csv را جدا ثبت کنید. نتایج به مخزن عمومی منتقل نمی‌شوند.

[نمونهٔ فارسی](examples/Example-VMware.fa.html) · [English sample](examples/Example-VMware.html)

### VMware reference

Review one authorized ESXi host over SSH and/or one vCenter through the PowerCLI HTTPS API. The launcher prefers a standard PowerShell 7 installation. It uses Windows PowerShell when that installation is absent. Use the supported PowerCLI host for vCenter. Source record references are local ESXi.txt line numbers or vCenter event keys. Task creation and completion may be separate rows. Review the event chain and original context before attribution.

[Microsoft OpenSSH Client](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse) · [PowerCLI installation](https://developer.broadcom.com/powercli/installation-guide) · [Get-VIEvent](https://developer.broadcom.com/powercli/latest/vmware.vimautomation.core/commands/get-vievent) · [Broadcom ESXi shell auditing](https://knowledge.broadcom.com/external/article/321910/auditing-esxi-shell-logins-and-commands.html)

<a id="offline-ctl"></a>
## بررسی آفلاین اعتماد ویندوز

۱. روی رایانهٔ متصل و مورد اعتماد در Update.cmd گزینهٔ C را انتخاب کنید. معادل آن `Windows PowerShell 5.1` و دستور `.\TrustTools.ps1 -Action Prepare` است. این گزینه با certutil ویندوز فهرست‌ها را از Windows Update می‌گیرد و هر دو CAB را بررسی می‌کند. خروجی و لاگ‌های آماده‌سازی در Optional\Trust قرار می‌گیرند. فقط پوشهٔ تاریخ‌دار کامل جدید همراه برنامه لازم است. پوشه‌های pending آماده نیستند. دریافت را پیش از هر مأموریت تکرار کنید.

۲. برنامه و پوشهٔ تاریخ‌دار را با رسانهٔ کنترل‌شده به دیسک محلی انتقال دهید. Start CA Review.cmd روی کلاینت و سرور با PowerShell 5.1 یا جدیدتر، بدون دریافت اینترنتی، حساب مدیر یا تغییر مخزن اجرا می‌شود. در جمع‌آوری اصلی سرور همین بررسی خودکار است. به‌روز بودن نسبت به زمان دریافت سنجیده می‌شود. مهلت ۳۰ روزه هشدار عملیاتی کاوش است. تاریخ انتشار خود فهرست ممکن است قدیمی‌تر باشد.

۳. مسیر خروجی روی صفحه چاپ می‌شود. در اجرای مستقل، Trust.en.html و Trust.fa.html و Trust.json در LocalAppData\Kavosh\TrustReports قرار دارند. در پروندهٔ سرور، جداول در هر دو گزارش و جزئیات در 04_Security هستند. کد خروج ۲ در بررسی مستقل یعنی پوشش ناقص است. نبود مرجع مانع ثبت موجودی نمی‌شود. مرجع آسیب‌دیده را از رایانهٔ متصل جایگزین کنید. اصالت رسانه مهم است. فایل هش کنار داده‌ها تنها برای تشخیص خرابی است. خود CTLها با امضا و اثر انگشت صادرکنندهٔ Microsoft Certificate List CA 2024 بررسی می‌شوند. تغییر صادرکننده به بازبینی و نسخهٔ جدید کاوش نیاز دارد.

### به‌روزرسانی با تأیید مدیر

برای سیستم مستقل، بعد از مرور گزارش و با مجوز تغییر، PowerShell 64 بیتی مدیر را در پوشهٔ برنامه باز کنید و `.\TrustTools.ps1 -Action Configure` را اجرا کنید. پس از تأیید CONFIGURE یک کپی ثابت در Program Files ساخته و RootDirUrl به آدرس محلی آن تنظیم می‌شود. این کار منبع به‌روزرسانی آینده را تغییر می‌دهد. برای دریافت نسخه‌های بعدی Prepare و انتقال و Configure را تکرار کنید. وضعیت پیشین در Source.json ثبت می‌شود. دستور `.\TrustTools.ps1 -Action Restore` و تأیید RESTORE منبع پیش‌فرض ویندوز را بازمی‌گرداند و ممکن است ارتباط اینترنتی را فعال کند. کش قبلی و پوشه‌های کپی‌شده باقی می‌مانند. این دستور نسخهٔ قدیمی فهرست را بازنمی‌گرداند.

برای دامنه، مدیر دامنه بستهٔ کنترل‌شده را در مسیر محلی ثابت با حق نوشتن محدود به مدیران روی هر مقصد قرار دهد. طبق [راهنمای مایکروسافت](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/configure-trusted-roots-disallowed-certificates) در سیاست Windows AutoUpdate Settings مقدار RootDirURL را به FILE URL همان پوشه، برای نمونه file:///C:/WindowsCTL، هدایت کند. ابتدا در OU آزمایشی بررسی شود. سیاست قبلی و مسیر را برای بازگشت نگه دارید. بدون مجوز، سیاست سازمان را تغییر ندهید. پس از پردازش ویندوز دوباره گزارش بگیرید. تنظیم مسیر به تنهایی نصب را تأیید نمی‌کند. گواهی‌ها را دسته‌جمعی به Root وارد نکنید.

این مسیر آفلاین برای فهرست‌های اعتماد است. برای وصله‌ها در حالت آفلاین فقط کش محلی قابل بررسی است. ابزارهای اختیاری، ارتباط داخلی VMware و سرویس‌های خود ویندوز نیازهای جداگانه دارند.
