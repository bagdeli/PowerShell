# Rebuild from accessible local evidence only. Keep private summaries isolated by user.
function Get-ReportCard($Run){
 $p=$Run.Path
 $type=$Run.Group
 $system='-';$state='Unrated';$updates='-';$issues='-'
 try{
  if([io.file]::Exists("$p\Case.json")){
   $c=Read-LocalJson "$p\Case.json"
   $system=$c.Computer
   $state=switch($c.ExitCode){0{'Collected'} 2{'Partial'} 3{'Review'} default{'Unknown'}}
   if($null -ne $c.HostMetrics.Pending){$updates=$c.HostMetrics.Pending}
   if($null -ne $c.HostMetrics.Gaps){$issues=$c.HostMetrics.Gaps}
  }elseif([io.file]::Exists("$p\Review.json")){
   $m=Read-LocalJson "$p\Review.json"
   $system=$m.Computer;$state=$m.Status;$issues=$m.Unknown+$m.Review
  }elseif([io.file]::Exists("$p\Compliance.json")){
   $m=Read-LocalJson "$p\Compliance.json"
   $system=$m.Computer;$state=$m.Status;$issues=$m.Unknown+$m.Review
  }elseif([io.file]::Exists("$p\DirectoryHealth.json")){
   $m=Read-LocalJson "$p\DirectoryHealth.json"
   $system=$m.Computer;$state=$m.Status;$issues=$m.Unknown+$m.Review
  }elseif([io.file]::Exists("$p\Patches.json")){
   $m=Read-LocalJson "$p\Patches.json"
   $system=$m.Health.Computer
   $state='Partial'
   if($m.State -eq 'OfflineCatalog'){
    $updates=$m.Pending.Count
    $state=if($m.ContextError -or ($updates -and !$m.ExpandedSearch)){'Partial'}elseif($m.Reboot -or $m.Health.Restart -or $updates -or $m.Health.Status -ne 'Clear'){'Review'}else{'Collected'}
   }
  }elseif([io.file]::Exists("$p\Health.json")){
   $h=Read-LocalJson "$p\Health.json"
   $system=$h.Computer
   if($type -eq 'DHCP'){$state=if($h.Conflicts.Count){'Blocked'}else{'Review'}}
   else{$state=if($h.Status -eq 'Block'){'Blocked'}elseif($h.Status -eq 'Clear'){'Collected'}else{'Review'}}
  }
 }catch{$state='Unknown'}
 [pscustomobject]@{Type=$type;Name=$system;State=$state;Time=$Run.Time;Updates=$updates;Gaps=$issues;Path=$p}
}
function New-KavoshDashboard($Base,[switch]$Open){
 $ErrorActionPreference='Stop'
 $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
 $sha=[security.cryptography.sha256]::Create()
 try{$id=[bitconverter]::ToString($sha.ComputeHash([text.encoding]::UTF8.GetBytes($sid))).Replace('-','').Substring(0,32)}finally{$sha.Dispose()}
 $folder="$Base\Report\Dashboard\$id"
 if(![io.directory]::Exists($folder)){$folder=New-ReportFolder $Base Dashboard $id}
 if(!(Test-ReportDirectory $folder)){throw 'Invalid dashboard location.'}
 $cards=@(Get-ReportHistory $Base -All|ForEach-Object {Get-ReportCard $_})
 $attention=@($cards|Where-Object State -in 'Blocked','Review','Partial','Unknown').Count
 $groups=@($cards.Type|Sort-Object -Unique)
 foreach($lang in 'fa','en'){
  function Say($en,$fa){if($lang -eq 'fa'){$fa}else{$en}}
  $title=Say 'Report library' 'کتابخانهٔ گزارش‌ها'
  $rows=@(foreach($c in $cards){
   $relative=$c.Path.Substring(("$Base\Report").Length+1)
   $url='../../'+(($relative.Split('\')|ForEach-Object {[uri]::EscapeDataString($_)}) -join '/')+'/'
   $names=@('Overview','Review','Compliance','DirectoryHealth','Patches','Comparison','Preview','Final','Backup','Plan','Health','Trust','VMware','Readiness','Tools','VMwareTools','Updates')
   foreach($n in $names){
    $match=@("$n.$lang.html","$n.html")|Where-Object {[io.file]::Exists("$($c.Path)\$_") -and !((Get-Item -LiteralPath "$($c.Path)\$_" -Force).Attributes -band [io.fileattributes]::ReparsePoint)}|Select-Object -First 1
    if($match){$url+=$match;break}
   }
   $label=switch($c.State){
    Collected {Say 'Collected' 'جمع‌آوری شد'}
    Review {Say 'Review' 'بازبینی'}
    Partial {Say 'Partial' 'ناقص'}
    Blocked {Say 'Blocked' 'مانع دارد'}
    Unknown {Say 'Unknown' 'نامشخص'}
    default {Say 'See report' 'مشاهدهٔ گزارش'}
   }
   "<tr data-group='$(Protect-Text $c.Type)' data-state='$($c.State)'><td dir='ltr'>$($c.Time.ToString('yyyy-MM-dd HH:mm'))</td><td><a href='$(Protect-Text $url)'>$(Protect-Text $c.Type)</a></td><td>$(Protect-Text $c.Name)</td><td><b>$label</b></td><td>$(Protect-Text $c.Updates)</td><td>$(Protect-Text $c.Gaps)</td></tr>"
  })
  $options=@(foreach($g in $groups){if($g){"<option>$(Protect-Text $g)</option>"}})
  $html=@"
<!doctype html><html lang="$lang" dir="$(Say ltr rtl)"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'"><title>Kavosh | $title</title>
<style>body{background:#edf3f7;color:#123048;font:15px/1.7 Tahoma,Arial;margin:4% auto;max-width:1180px}header{background:#10334d;color:white;padding:25px;border-radius:20px}h1{margin:.2em 0}main{background:white;margin-top:18px;border-radius:20px;overflow:auto;padding:20px}input,select{padding:10px;border:1px solid #bfd2dc;border-radius:8px;font:inherit;margin:4px}table{width:100%;border-collapse:collapse;white-space:nowrap}td,th{text-align:start;padding:13px;border-bottom:1px solid #dde7ed}th{color:#527083}a,b{color:#08776c}tr[data-state=Blocked] b,tr[data-state=Partial] b,tr[data-state=Unknown] b{color:#ab3026}tr[data-state=Review] b{color:#975400}tr[data-state=Unrated] b{color:#516878}tr:hover{background:#edf8fb}header a{color:#9df1df}</style>
<header>KAVOSH &nbsp; / &nbsp; 5.2.0 &nbsp; · &nbsp; <a href="Dashboard.$(Say fa en).html">$(Say 'فارسی' 'English')</a><h1>$title</h1>$(Say 'Runs' 'اجراها') $($cards.Count) &nbsp; · &nbsp; $(Say 'Review or incomplete' 'نیازمند بازبینی یا ناقص') $attention &nbsp; · &nbsp; $(Get-Date -Format 'yyyy-MM-dd HH:mm')</header>
<main><input id="q" placeholder="$(Say 'Search host or date' 'نام سیستم یا تاریخ')"><select id="group"><option value="">$(Say 'All checks' 'همهٔ بررسی‌ها')</option>$($options -join '')</select>
<select id="status"><option value="">$(Say 'Every status' 'همهٔ وضعیت‌ها')</option><option value="attention">$(Say 'Needs attention' 'نیازمند بررسی')</option><option value="Partial">$(Say 'Partial' 'ناقص')</option><option value="Blocked">$(Say 'Blocked' 'مانع دارد')</option><option value="Unrated">$(Say 'Unrated' 'بدون ارزیابی')</option></select>
<table><thead><tr><th>$(Say 'Local time' 'زمان محلی')</th><th>$(Say 'Open report' 'باز کردن')</th><th>$(Say 'Host' 'سیستم')</th><th>$(Say 'Status' 'وضعیت')</th><th>$(Say 'Offered' 'وصله‌های پیشنهادی')</th><th>$(Say 'Host gaps' 'نواقص جمع‌آوری')</th></tr></thead><tbody>$($rows -join '')</tbody></table>
<p>$(Say 'Only accessible local reports are listed. A dash means no recorded value. Collected does not imply a healthy system.' 'فقط گزارش‌های محلی قابل دسترسی نمایش داده می‌شوند. خط تیره یعنی داده‌ای ثبت نشده است. جمع‌آوری موفق به معنی سلامت سیستم نیست.')</p></main>
<script>function filter(){let [q,g,s]=['q','group','status'].map(id=>document.getElementById(id).value);for(let r of document.querySelectorAll('tbody tr')){let t=r.dataset.state;r.hidden=!(r.innerText.toLowerCase().includes(q.toLowerCase())&&(!g||r.dataset.group===g)&&(!s||(s==='attention'?['Review','Partial','Unknown','Blocked'].includes(t):s===t)))}}document.addEventListener('input',filter)</script></html>
"@
  $target="$folder\Dashboard.$lang.html"
  $temp="$folder\$([guid]::NewGuid().ToString('N')).tmp"
  [io.file]::WriteAllText($temp,$html)
  if([io.file]::Exists($target)){
   if((Get-Item -LiteralPath $target -Force).Attributes -band [io.fileattributes]::ReparsePoint){throw 'Linked dashboard refused.'}
   [io.file]::Replace($temp,$target,"$temp.bak")
   [io.file]::Delete("$temp.bak")
  }else{[io.file]::Move($temp,$target)}
 }
 if($Open){
  Write-Host "Dashboard: $folder\Dashboard.fa.html"
  if([environment]::UserInteractive -and ![Console]::IsOutputRedirected -and ![console]::IsInputRedirected){
   try{Start-Process -FilePath "$folder\Dashboard.fa.html" -ErrorAction Stop}catch{Show-ReportFolder $folder}
  }
 }
}
