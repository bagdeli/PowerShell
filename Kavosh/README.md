# Kavosh Windows tools

دو ابزار مستقل کاوش برای بررسی رخدادهای Windows Server و عیب‌یابی Active Directory. برای شروع، بستهٔ ابزار مورد نیاز را از [نسخه‌های منتشرشده](https://github.com/bagdeli/PowerShell/releases) دریافت کنید. هر ZIP یک پوشهٔ مستقل دارد. برای استفاده، کد کامل مخزن یا نصب نرم‌افزار جانبی لازم نیست.

| ابزار | راهنمای اجرا | راهنمای تحلیل و AI | دریافت نسخهٔ حاضر |
|---|---|---|---|
| KIRP 2.1.0 | [ثبت و تأیید شواهد سرور](AmIExpose/KIRP/README.md) | [محدودیت‌ها و تفسیر رویداد](AmIExpose/KIRP/AGENTS.md) | [KIRP ZIP](https://github.com/bagdeli/PowerShell/releases/download/kavosh-v1.0.0/KIRP-2.1.0.zip) |
| Domain Doctor 3.1.0 | [دامنه، عضویت و GPO](GPO-Doctor/README.md) | [تحلیل گزارش‌ها](GPO-Doctor/AGENTS.md) | [Domain Doctor ZIP](https://github.com/bagdeli/PowerShell/releases/download/kavosh-v1.0.0/DomainDoctor-3.1.0.zip) |

[هش فایل‌های انتشار](https://github.com/bagdeli/PowerShell/releases/download/kavosh-v1.0.0/SHA256SUMS.txt) را کنترل کنید. اگر سیاست سازمان به تأیید مستقل نیاز دارد، هش مصوب را از مسیر دیگری دریافت کنید. فایل‌ها امضای Authenticode ندارند. برای کار در محیط حساس، نسخه را ابتدا در آزمایشگاه و تحت سیاست اجرای همان سازمان اعتبارسنجی کنید.

## به‌روزرسانی

در پوشهٔ استخراج‌شده `Update.cmd` را اجرا کنید. در PowerShell می‌توانید بررسی نسخه، نصب و مشاهدهٔ پیش‌نیازها را جداگانه انجام دهید.

```powershell
.\Update-Kavosh.ps1 -Action Check
.\Update-Kavosh.ps1 -Action Install
.\Update-Kavosh.ps1 -Action Prerequisites
```

نسخهٔ جدید کنار قبلی ساخته می‌شود. نصب‌کننده هیچ گزارشی را منتقل نمی‌کند. پس از آزمایش، نسخهٔ تازه را از مسیر اعلام‌شده اجرا کنید. برای بازگشت از نسخهٔ قبلی استفاده کنید. در KIRP نگهداری آنلاین روی ایستگاه پاک انجام می‌شود. دریافت ClamAV از Cisco Talos در GitHub و امضاها از FreshClam اختیاری است. به‌روزرسانی Defender و نصب RSAT از سازوکار رسمی Windows انجام می‌شود.

## Development and release

Run from the root of this folder on Windows. The commands below use synthetic inputs. The build directory must be new. Only the two ZIPs and `SHA256SUMS.txt` are release assets. The generated `source/Kavosh` contains the approved repository files. Review its diff and contents separately before publishing.

```powershell
.\GPO-Doctor\tests\Test-Offline.ps1
.\qa\Test-Accuracy.ps1
.\qa\Test-Collector.ps1
$build = Join-Path $env:TEMP ('Kavosh-build-' + [guid]::NewGuid().ToString('N'))
.\qa\Build-Release.ps1 -Destination $build
.\qa\Test-Release.ps1 -Build $build
```

Use Windows PowerShell 5.1 and PowerShell 7 for offline tests. Validate real providers, ACLs, credentials, clocks, output sizes and failure handling on approved lab systems before operational use. The release harness tests the updater against local simulated GitHub responses. It never installs prerequisites. Read the [maintenance guide](AGENTS.md) for the reporting contract and release checklist.

For each release use a stable tag matching `kavosh-vX.Y.Z`. Increment the individual version of any changed package and update `Tool.json`, the script, docs and tests. Preserve the exact assets for unchanged versions. The updater considers stable Kavosh releases among the latest 100 public releases. It verifies the asset size, GitHub SHA-256, optional independent pin, package identity and per-file hashes. It rejects downgrades and existing target directories. Matching a hash supplied by GitHub does not provide an independent publisher signature.

## License

[MIT](LICENSE) applies to the Kavosh tools in this directory. The scope excludes other projects in the parent repository. See the [KIRP notices](AmIExpose/KIRP/THIRD-PARTY.md) and [Domain Doctor notices](GPO-Doctor/THIRD-PARTY.md). Use only on systems you are authorized to administer.
