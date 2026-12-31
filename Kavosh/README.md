# Kavosh Windows Suite 4.6.0

## راهنمای عملیات و معیارهای پذیرش ۴.۶.۰

| کلید | محل اجرا | خروجی و تصمیم |
|---|---|---|
| H | سرور مقصد | وضعیت سرویس‌ها، فضای سیستم، خطاهای نصب ۳۰ روز گذشته از حداکثر ۱۰۰ سابقه، راه‌اندازی مجدد، وضعیت DISM و شواهد پشتیبان در Report\Health |
| P | همان سرور با دسترسی مدیر | بررسی آفلاین، وضعیت سلامت اولیه، مقایسه با آخرین بررسی سازگار و در صورت وجود مورد واجد شرایط، UpdateRequest.json |
| K | رایانهٔ متصل | بررسی شناسه‌ها در کاتالوگ، ایجاد Plan.fa.html و Plan.csv، دانلود اختیاری و ساخت OfflineUpdatePack در Report\Pack |
| V | همان سرور با همان حساب | تطبیق بسته با کد مستقل، درخواست محلی، میزبان، معماری، نسخه و هش فایل‌ها، گزارش در Report\VerifyPack |
| D | رایانهٔ گزارش‌ها | بازسازی داشبورد فارسی و انگلیسی برای حساب جاری از گزارش‌های قابل دسترسی، جست‌وجو و فیلتر وضعیت |

۱. ابتدا با ۹ یا ۷ و W کاتالوگ را روی رایانهٔ متصل تازه کنید. نسخهٔ تمیز برنامه شامل Catalog را منتقل کنید. روی هدف با H و سپس P بررسی کنید. در H حالت Q پرچم خرابی و حالت D با دسترسی مدیر ScanHealth و SFC /verifyonly را بررسی می‌کند. این حالت‌ها تعمیر انجام نمی‌دهند. فرمان DISM با Online به ویندوز در حال اجرا اشاره می‌کند. نتیجهٔ SFC را با متن خروجی و گزارش CBS کنترل کنید. فضای زیر ۱۰ گیگابایت فقط آستانهٔ هشدار است. بازیابی پشتیبان، مجوز ESU و پیش‌نیازهای محصول را جداگانه تأیید کنید.

۲. اگر راه‌اندازی مجدد در انتظار است، پس از پنجرهٔ مجاز نگهداری P را تکرار کنید. فقط UpdateRequest.json را به رایانهٔ متصل ببرید. فایل شامل شناسه‌ها، KB، معماری و ساخت سیستم است و نام میزبان ندارد. نبود درخواست لزوماً به معنی به‌روز بودن نیست. نتیجهٔ ناقص، وضعیت ناشناختهٔ راه‌اندازی، شناسهٔ نامعتبر، وصلهٔ اختیاری، پنهان، جایگزین‌شده یا چندشماره‌ای را دستی بررسی کنید.

۳. در K مسیر فایل درخواست را بدهید. ارتباط آنلاین با کاتالوگ از طریق شناسهٔ دقیق انجام می‌شود. در صورت تغییر قالب سایت، نبود تطابق یا قالبی غیر از MSU قابل تشخیص، فایل خودکار انتخاب نمی‌شود. نقش فایل‌های همراه و ترتیب بازبینی در سطح هر هدف پیشنهاد می‌شود. ترتیب چند فایل همراه فقط در صورت تشخیص ماه‌های انتشار جداگانه نمایش داده می‌شود. Manual یعنی ترتیب باید دستی تعیین شود. ماه و ترتیب نمایش، وابستگی قطعی یا تأیید نصب نیستند. نسخهٔ مقالهٔ هر KB، وضعیت SSU و پیش‌نیازهای [Checkpoint](https://learn.microsoft.com/windows/deployment/update/catalog-checkpoint-cumulative-updates) را بررسی کنید. موارد Review را به عنوان پیشنهاد قطعی نصب تلقی نکنید.

۴. پس از تأیید دانلود، اعتبار امضای مایکروسافت و تطابق فایل با مشخصات کاتالوگ کنترل می‌شود. اگر کاتالوگ SHA-256 ندارد، شناسهٔ قدیمی فایل فقط برای تطبیق استفاده می‌شود و امضای معتبر همچنان الزامی است. SHA-256 انتقال روی رایانهٔ متصل ثبت می‌شود. پوشهٔ Pending قابل اعتماد نیست. در صورت اعلام مورد حل‌نشده حتی یک بستهٔ دارای فایل معتبر ممکن است کامل نباشد.

۵. فقط پوشهٔ کامل OfflineUpdatePack را به دیسک ثابت محلی مقصد ببرید و کد مقایسه را جداگانه نگه دارید. کد را با خروجی V تطبیق دهید. تأیید V سلامت انتقال را نشان می‌دهد. نصب، ترتیب نهایی، مجوز استفاده و سلامت بازیابی به تأیید مسئول نگهداری نیاز دارند. برنامه هیچ وصله‌ای نصب نمی‌کند و سیستم را راه‌اندازی مجدد نمی‌کند. پس از عملیات، H و P را تکرار کنید. مقایسه با اسکن قبلی همین میزبان و ساخت انجام می‌شود. تغییر کاتالوگ و تفاوت شمارهٔ بازبینی را در Comparison.csv کنترل کنید. ناپدید شدن پیشنهاد شاهد نصب نیست. سابقهٔ KB هم لزوماً بازبینی دقیق یک UpdateID را اثبات نمی‌کند.

فرمان‌های غیرتعاملی اصلی Invoke-Kavosh.ps1 با Action برابر Health، Patches یا Dashboard هستند. Health با Profile برابر Deep بررسی طولانی را فعال می‌کند. برای Pack پارامتر RequestFile و برای VerifyPack پارامتر PackFolder را تعیین کنید. دانلود و تأیید کد همچنان تعاملی است.

## بررسی آفلاین وصله‌های امنیتی ویندوز

روی رایانهٔ متصل، گزینهٔ ۹ همهٔ پیش‌نیازها از جمله کاتالوگ را آماده می‌کند. برای بررسی مستقل وصله‌ها فقط ۷ سپس W لازم است. کاتالوگ امضاشده و فایل مشخصات آن در Catalog ذخیره می‌شوند. اگر دریافت یا تأیید شکست خورد، نسخهٔ قبلی را به‌عنوان نسخهٔ روز معرفی نکنید.

پوشهٔ اصلی را همراه Catalog روی دیسک محلی خصوصی مقصد کپی کنید. از همان سطح Start Kavosh.cmd را با دسترسی مدیر اجرا کنید. کلید P به‌صورت مستقل و بدون Ready یا ضدویروس، با Windows Update Agent محلی بررسی می‌کند. فرمان متناظر Invoke-Kavosh.ps1 -Action Patches است. سرویس اسکن موقت ثبت و پس از جست‌وجو برای حذف آن اقدام می‌شود. هیچ وصله‌ای دانلود یا نصب نمی‌شود. گزارش در Report\Patches شامل Patches.fa.html، Patches.en.html، Patches.json و در صورت وجود رکورد، 05_Software\Updates-Pending.csv است. پیوند KB جست‌وجوی کاتالوگ است. بستهٔ سازگار را روی رایانهٔ متصل انتخاب کنید. پس از نصب تأییدشده و راه‌اندازی مجدد در صورت نیاز، P را تکرار کنید.

۰ از کاتالوگ و Ready استفاده می‌کند. F در صورت وجود کاتالوگ با Enter به صورت پیش‌فرض آن را بررسی می‌کند. در F انتخاب N یا نبود فایل به معنی تکیه بر حافظهٔ محلی است. خروجی P با کد ۰ یعنی هیچ موردی در همین مرجع یافت نشد، ۳ نیاز به بازبینی، ۲ ناقص و ۱ خطاست. خطا، هش نامعتبر، نتیجهٔ ناقص یا تاریخ دریافت بیش از ۳۰ روز را به معنی به‌روز بودن ندانید. نسخهٔ کاتالوگ روی سیستم جدا از شبکه به‌صورت خودکار تغییر نمی‌کند. پوشش به اطلاعات امنیتی منتشرشده در [مرجع مایکروسافت](https://learn.microsoft.com/windows/win32/wua_sdk/using-wua-to-scan-for-updates-offline) محدود است.

### تفسیر پیشنهاد نصب

فقط نتیجهٔ اصلی Windows Update Agent نامزد نصب است. جست‌وجوی دوم آفلاین برای شناسایی وصله‌های قدیمی‌تر به کار می‌رود. شمارهٔ بزرگ‌تر KB یا تاریخ جدیدتر مدرک جایگزینی نیست. مقایسه بر اساس UpdateID انجام می‌شود و ممکن است یک KB برای محصولات و معماری‌های گوناگون شناسه‌های متفاوت داشته باشد.

در Decision مقدار Candidate یعنی نامزد بررسی پیش‌نیازها، Policy یعنی بررسی وضعیت اختیاری یا پنهان، Review یعنی بررسی دستی، Rescan یعنی ارزیابی دوباره پس از راه‌اندازی مجدد و Unknown یعنی اطلاعات ناکافی است. SupersedesKB شماره‌های زنجیرهٔ جایگزینی و IncludesKB اجزای داخل بسته را نشان می‌دهد. شناسه‌های بدون شمارهٔ قابل تطبیق در UnmappedIDs شمارش می‌شوند. در صورت وجود رابطه، Updates-Relations.csv در 05_Software شناسه‌های دقیق و عمق زنجیره را دارد. مقدار ۱ مستقیم و بیش از آن غیرمستقیم است. برای نصب یا حذف یک بسته صرفاً به شمارهٔ KB تکیه نکنید. پس از نصب بستهٔ اصلی و راه‌اندازی مجدد لازم، بررسی را تکرار کنید.

## پیدا کردن گزارش‌ها

از Start Kavosh.cmd در ریشهٔ بسته اجرا کنید. کنار همین فایل، زیر Report و سپس نام بررسی، هر اجرا پوشه‌ای جدا دارد. کلید R در منوی اصلی ۱۵ اجرای قابل خواندن اخیر را بر اساس زمان محلی نشان می‌دهد. با شمارهٔ اجرا پوشهٔ همان گزارش و با A کل کتابخانه را باز کنید. مسیر نهایی به انگلیسی در کنسول چاپ می‌شود. در دسکتاپ تعاملی پوشه خودکار باز می‌شود. در Server Core، اجرای هدایت‌شده به فایل یا محیط بدون Explorer از مسیر چاپ‌شده استفاده کنید.

| کلید | زیرپوشهٔ Report |
|---|---|
| 0 و F | Offline و Forensics |
| 1، 2 و 3 | Windows، Combined و Domain |
| 4 و 5 | Certificates و VMware |
| 6 | Readiness |
| 7 سپس 1، 5 یا 9 | Updates، Tools یا VMwareTools |
| M سپس 1 | DHCP |

در ارزیابی‌های ویندوز، فایل Overview.fa.html را باز کنید. پسوند fa.html برای فارسی است. موارد ناقص را از روی وضعیت داخل گزارش کنترل کنید. اجرای لغوشده ممکن است هیچ گزارش نهایی نداشته باشد. مسیرهای قدیمی به صورت خودکار منتقل نمی‌شوند. برنامه را روی دیسک محلی خصوصی با دسترسی نوشتن اجرا کنید. گزارش‌ها، لاگ‌ها و Backups را با بستهٔ عمومی یا نسخهٔ انتقالی به سرور دیگر کپی نکنید. راستی‌آزمایی و آرشیو را روی کل پوشهٔ همان اجرا انجام دهید. خروجی برنامه‌های خارجی مستقل مانند Process Explorer را خود آن برنامه مدیریت می‌کند.

## منوی خدمات و انتقال DHCP

در Start Kavosh.cmd با M سپس 1 وارد [انتقال DHCP](Suite/Migration/DHCP/README.md) شوید. برای اجرای جداگانه Start DHCP.cmd در همان پوشه را اجرا کنید. بررسی هر دو سرور با 1، نسخهٔ تمرینی با 2 و برداشت نهایی مبدأ پس از جداسازی با F انجام می‌شود. در مقصد ایزوله 4 پیش‌نمایش، 5 ورود و 6 مقایسه است. 7 پایگاه دادهٔ همین میزبان را بازمی‌گرداند. پوشه‌های Backups، Report و Logs خصوصی‌اند. برای پشتیبانی [راهنمای هوش مصنوعی](Suite/Migration/DHCP/AGENTS.md) را بخوانید.

کلیدهای اصلی 0 و F فارنزیک، 1 تا 5 ارزیابی، 6 بررسی آمادگی، 7 به‌روزرسانی، 8 لاگ‌های مجموعه و 9 آماده‌سازی بستهٔ آفلاین هستند. در زیرمنوها ? راهنما و B بازگشت است. خدمات جدید باید در Menu.ps1 با نام، کلید یکتا، اثر و مسیر اجرای مشخص ثبت شوند.


برای فارنزیک بازه‌دار در مقصد F را انتخاب کنید. پیش‌فرض ۳۰ روز است. ۹ کاتالوگ را هم دریافت می‌کند. برای دریافت کاتالوگ به‌تنهایی ۷ و W را اجرا کنید. [راهنمای مرحله‌به‌مرحله](Suite/README.md)

[دریافت بستهٔ یکپارچه](https://github.com/bagdeli/PowerShell/releases/download/kavosh-v4.6.0/KavoshSuite-4.6.0.zip) · [راهنما](Suite/README.md) · [تحلیل و AI](Suite/AGENTS.md)

برای سرور آفلاین، در نسخهٔ تمیز ۹ را انتخاب و پس از READY کل پوشهٔ برنامه را منتقل کنید. کد روی صفحه را برای مقایسه در مقصد جداگانه ثبت کنید. برای انتقال دانلود قبلی 4.2.0 از ۷ و سپس I استفاده کنید.

نسخهٔ جدید، بررسی ویندوز، اعتماد، امنیت، دامنه و GPO را با یک منو و یک پرونده ارائه می‌کند. ZIP را روی دیسک محلی استخراج و `Start Kavosh.cmd` را اجرا کنید. دو پوشهٔ Server-Triage و Domain-Doctor در مخزن، سورس موتورهای تخصصی هستند. برای نصب از ZIP یکپارچه استفاده کنید.

[هش فایل‌های انتشار](https://github.com/bagdeli/PowerShell/releases/download/kavosh-v4.6.0/SHA256SUMS.txt) را کنترل کنید. اگر سیاست سازمان به تأیید مستقل نیاز دارد، هش مصوب را از مسیر دیگری دریافت کنید. فایل‌ها امضای Authenticode ندارند. برای کار در محیط حساس، نسخه را ابتدا در آزمایشگاه و تحت سیاست اجرای همان سازمان اعتبارسنجی کنید.

هر دو ابزار گزارش فارسی و انگلیسی، آرشیو فشردهٔ قابل تأیید، بازهٔ جداگانه برای هر کانال، نمایش گسترهٔ واقعی Security، ثبت عامل و هدف رخدادها و اسکن اختیاری آفلاین فایل‌های پردازش دارند. [گزارش فارسی سرور](Server-Triage/examples/Example-Report.fa.html) و [گزارش فارسی دامنه](Domain-Doctor/examples/Example-Report.fa.html) را کنار نمونهٔ انگلیسی نگه دارید. راهنمای هر ابزار شامل تنظیمات سریع، عمیق و پیشرفته است.

برای دیدن خروجی، [نمونهٔ سرور](Server-Triage/examples/Example-Report.html) و [نمونهٔ دامنه](Domain-Doctor/examples/Example-Report.html) را دانلود و در مرورگر باز کنید. نمونه‌ها ساختگی هستند. در هر دو پوشه، `Test-KavoshReport.ps1` برای ارزیابی سازگاری عددهای گزارش وجود دارد. مهاجرت از نسخه‌های مستقل به این محصول نیازمند یک بار دریافت دستی ZIP جدید است.

## به‌روزرسانی

در پوشهٔ استخراج‌شده `Update.cmd` را اجرا کنید. در PowerShell می‌توانید بررسی نسخه، نصب و مشاهدهٔ پیش‌نیازها را جداگانه انجام دهید.

```powershell
.\Update-Kavosh.ps1 -Action Check
.\Update-Kavosh.ps1 -Action Install
.\Update-Kavosh.ps1 -Action Prerequisites
```

نسخهٔ جدید کنار قبلی ساخته می‌شود. نصب‌کننده هیچ گزارشی را منتقل نمی‌کند. پس از آزمایش، نسخهٔ تازه را از مسیر اعلام‌شده اجرا کنید. برای بازگشت از نسخهٔ قبلی استفاده کنید. در KIRP نگهداری آنلاین روی ایستگاه پاک انجام می‌شود. دریافت ClamAV از Cisco Talos در GitHub و امضاها از FreshClam اختیاری است. به‌روزرسانی Defender و نصب RSAT از سازوکار رسمی Windows انجام می‌شود.

## Development and release

Run from the root of this folder on Windows. The commands below use synthetic inputs. The build directory must be new. Only the top-level suite ZIP and `SHA256SUMS.txt` are release assets. The generated `components/source/Kavosh` contains the approved repository files. Review its diff and contents separately before publishing.

```powershell
.\Domain-Doctor\tests\Test-Offline.ps1
.\qa\Test-Accuracy.ps1
.\qa\Test-Archive.ps1
.\qa\Test-Collector.ps1
$build = Join-Path $env:TEMP ('Kavosh-build-' + [guid]::NewGuid().ToString('N'))
.\qa\Build-Suite.ps1 -Destination $build
.\qa\Test-Suite.ps1 -Build $build
.\qa\Test-Diagnostics.ps1 -Build $build
.\qa\Test-Policy.ps1 -Build $build
.\qa\Test-Portable.ps1 -Build $build
.\qa\Test-Release.ps1 -Build "$build\components"
```

Use Windows PowerShell 5.1 and PowerShell 7 for offline tests. Validate real providers, ACLs, credentials, clocks, output sizes and failure handling on approved lab systems before operational use. The release harness tests the updater against local simulated GitHub responses. It never installs prerequisites. Read the [maintenance guide](AGENTS.md) for the reporting contract and release checklist.

For each release use a stable tag matching `kavosh-vX.Y.Z`. Increment the individual version of any changed package and update `Tool.json`, the script, docs and tests. Preserve the exact assets for unchanged versions. The updater considers stable Kavosh releases among the latest 100 public releases. It verifies the asset size, GitHub SHA-256, optional independent pin, package identity and per-file hashes. It rejects downgrades and existing target directories. Matching a hash supplied by GitHub does not provide an independent publisher signature.

## License

[MIT](LICENSE) applies to the code and documentation for the Kavosh tools in this directory. The company logo in the SVG and embedded reports is excluded. The scope excludes other projects in the parent repository. See the [KIRP notices](Server-Triage/THIRD-PARTY.md) and [Domain Doctor notices](Domain-Doctor/THIRD-PARTY.md). Use only on systems you are authorized to administer.
