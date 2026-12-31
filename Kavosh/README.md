# Kavosh Windows Suite 4.5.0

## منوی خدمات و انتقال DHCP

در Start Kavosh.cmd با M سپس 1 وارد [انتقال DHCP](Suite/Migration/DHCP/README.md) شوید. برای اجرای جداگانه Start DHCP.cmd در همان پوشه را اجرا کنید. بررسی هر دو سرور با 1، نسخهٔ تمرینی با 2 و برداشت نهایی مبدأ پس از جداسازی با F انجام می‌شود. در مقصد ایزوله 4 پیش‌نمایش، 5 ورود و 6 مقایسه است. 7 پایگاه دادهٔ همین میزبان را بازمی‌گرداند. پوشه‌های Backups، Reports و Logs خصوصی‌اند. برای پشتیبانی [راهنمای هوش مصنوعی](Suite/Migration/DHCP/AGENTS.md) را بخوانید.

کلیدهای اصلی 0 و F فارنزیک، 1 تا 5 ارزیابی، 6 بررسی آمادگی، 7 به‌روزرسانی، 8 لاگ‌های مجموعه و 9 آماده‌سازی بستهٔ آفلاین هستند. در زیرمنوها ? راهنما و B بازگشت است. خدمات جدید باید در Menu.ps1 با نام، کلید یکتا، اثر و مسیر اجرای مشخص ثبت شوند.


برای فارنزیک بازه‌دار در مقصد F را انتخاب کنید. پیش‌فرض ۳۰ روز است. برای کاتالوگ امنیتی اختیاری در مبدأ ۷ و W را اجرا کنید. [راهنمای مرحله‌به‌مرحله](Suite/README.md)

[دریافت بستهٔ یکپارچه](https://github.com/bagdeli/PowerShell/releases/download/kavosh-v4.5.0/KavoshSuite-4.5.0.zip) · [راهنما](Suite/README.md) · [تحلیل و AI](Suite/AGENTS.md)

برای سرور آفلاین، در نسخهٔ تمیز ۹ را انتخاب و پس از READY کل پوشهٔ برنامه را منتقل کنید. کد روی صفحه را برای مقایسه در مقصد جداگانه ثبت کنید. برای انتقال دانلود قبلی 4.2.0 از ۷ و سپس I استفاده کنید.

نسخهٔ جدید، بررسی ویندوز، اعتماد، امنیت، دامنه و GPO را با یک منو و یک پرونده ارائه می‌کند. ZIP را روی دیسک محلی استخراج و `Start Kavosh.cmd` را اجرا کنید. دو پوشهٔ Server-Triage و Domain-Doctor در مخزن، سورس موتورهای تخصصی هستند. برای نصب از ZIP یکپارچه استفاده کنید.

[هش فایل‌های انتشار](https://github.com/bagdeli/PowerShell/releases/download/kavosh-v4.5.0/SHA256SUMS.txt) را کنترل کنید. اگر سیاست سازمان به تأیید مستقل نیاز دارد، هش مصوب را از مسیر دیگری دریافت کنید. فایل‌ها امضای Authenticode ندارند. برای کار در محیط حساس، نسخه را ابتدا در آزمایشگاه و تحت سیاست اجرای همان سازمان اعتبارسنجی کنید.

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
