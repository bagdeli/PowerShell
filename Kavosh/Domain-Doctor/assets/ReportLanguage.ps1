function Select-Caption([string]$English, [string]$Persian) {
    if($inPersian){return $Persian}
    return $English
}
function Get-ColumnCaption([string]$Key,[string]$Original) {
    if($inPersian -and $Key -notlike 'DC / *'){
        $entry=$translations.columns.PSObject.Properties[$Key]
        if($entry){return $entry.Value}
    }
    return $Original
}
function Get-ReportState([string]$Text) {
    if($inPersian -and $Text){
        $entry=$translations.states.PSObject.Properties[$Text]
        if($entry){return "$($entry.Value) ($Text)"}
    }
    return $Text
}
function Get-ReviewCaption($Record,[string]$Field) {
    if($inPersian -and $Record.Code){
        $entry=$translations.review.PSObject.Properties[[string]$Record.Code]
        if($entry -and $entry.Value.$Field){return $entry.Value.$Field}
    }
    return $Record.$Field
}
function New-LanguageLink([string]$EnglishFile) {
    if($inPersian){return "<a class='language' lang='en' hreflang='en' href='$EnglishFile'>English</a>"}
    $name=$EnglishFile.Replace('.html','.fa.html')
    return "<a class='language' lang='fa' hreflang='fa' href='$name'>فارسی</a>"
}
function New-ArchiveSummary($Bundle,$ScanResult) {
    $b=New-Object Text.StringBuilder
    if($Bundle){
        $securityLog=$Bundle.Entries|Where-Object Channel -eq 'Security'|Select-Object -First 1
        $statusText=if($securityLog.OldestAvailableUtc -and $securityLog.NewestAvailableUtc){
            $old=[Net.WebUtility]::HtmlEncode([string]$securityLog.OldestAvailableUtc)
            $new=[Net.WebUtility]::HtmlEncode([string]$securityLog.NewestAvailableUtc)
            $span=[Net.WebUtility]::HtmlEncode([string]$securityLog.HistoryHours)
            if($null -eq $securityLog.HistoryHours){$span='?'}
            Select-Caption "Security · $span h between visible records" "گسترهٔ رکوردهای موجود در Security برابر $span ساعت است"
        }else{
            $old='?';$new='?'
            Select-Caption 'Security · retention unconfirmed' 'گسترهٔ زمانی لاگ Security نامعلوم است'
        }
        $tone=if($securityLog.State -ne 'OK' -or !$securityLog.OldestAvailableUtc -or $securityLog.OldestAvailableUtc -gt $securityLog.FromUtc -or $securityLog.HistoryHours -eq $null){'short'}else{'normal'}
        $size=[Math]::Round($Bundle.StoredBytes/1MB,2)
        $message=Select-Caption "Archive · $($Bundle.Saved) files · $size MiB · $($Bundle.EventRecords) events · $($Bundle.Limited) incomplete or failed · $($Bundle.Skipped) skipped" "آرشیو · $($Bundle.Saved) فایل · $size مگابایت دودویی · $($Bundle.EventRecords) رخداد · $($Bundle.Limited) مورد ناقص یا ناموفق · $($Bundle.Skipped) بررسی‌نشده"
        $audit=Select-Caption "Recorded clears $($Bundle.Clears) · User creation events $($Bundle.Created) · User deletion events $($Bundle.Deleted)" "پاک‌سازی ثبت‌شده $($Bundle.Clears) · رخداد ساخت کاربر $($Bundle.Created) · رخداد حذف کاربر $($Bundle.Deleted)"
        $limit=Select-Caption 'First and last visible records do not guarantee continuous history. A short span alone cannot prove clearing.' 'زمان اولین و آخرین رکورد، پیوستگی لاگ را اثبات نمی‌کند. کوتاه بودن بازه به‌تنهایی دلیل پاک شدن لاگ نیست.'
        [void]$b.Append("<aside class='archive $tone'><div><a href='#archive'><strong>$statusText</strong></a><p><bdi>$old</bdi> — <bdi>$new</bdi></p><p>$limit</p></div><div><a href='#audit'><strong>$audit</strong></a><p>$message</p></div></aside>")
    }
    if($ScanResult){
        $result=[Net.WebUtility]::HtmlEncode((Get-ReportState $ScanResult.State))
        $caption=if($ScanResult.Scanner -eq 'Windows Authenticode'){Select-Caption 'Image signature verification' 'بررسی امضای فایل‌های پردازش'}else{Select-Caption 'Offline process image scan' 'بررسی آفلاین فایل‌های پردازش'}
        [void]$b.Append("<p class='scan-link'><a href='#image-scan'>$caption · $result</a></p>")
    }
    return $b.ToString()
}
