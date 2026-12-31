# Windows PowerShell 5.1. No installation, repair, reboot or execution of downloaded content.
function Protect-Text($Value){[Net.WebUtility]::HtmlEncode([string]$Value)}
function Read-LocalJson($Path,[int]$Limit=32MB){
 $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
 if($item.PSIsContainer -or $item.Length -gt $Limit -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid metadata file.'}
 [io.file]::ReadAllText($item.FullName)|ConvertFrom-Json -ErrorAction Stop
}
function Get-PatchHealth([switch]$Deep,[switch]$Full,$Folder){
 $ErrorActionPreference='Stop'
 $os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15
 $ver=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
 $cpu=Get-CimInstance Win32_Processor -OperationTimeoutSec 15|Select-Object -First 1
 $arch=switch([int]$cpu.Architecture){9{'x64'} 12{'arm64'} 0{'x86'} default{'unknown'}}
 $drive=[io.driveinfo]::new($env:SystemDrive)
 $identity=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
 if(!$identity){throw 'Cannot determine computer identity.'}
 $sha=[security.cryptography.sha256]::Create()
 try{$key=[bitconverter]::ToString($sha.ComputeHash([text.encoding]::UTF8.GetBytes("$identity|$env:COMPUTERNAME"))).Replace('-','')}finally{$sha.Dispose()}
 $items=New-Object 'System.Collections.Generic.List[object]'
 function Finding($Check,$Status,$Detail){$items.Add([pscustomobject]@{Check=$Check;Status=$Status;Detail=[string]$Detail})}
 $free=[math]::Round($drive.AvailableFreeSpace/1GB,2)
 Finding 'System drive GiB free' $(if($free -lt 10){'Review'}else{'Observed'}) $free
 $pending=$false
 try{
  $pending=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired
  Finding 'Restart required' $(if($pending){'Block'}else{'Clear'}) $pending
 }catch{$pending=$null;Finding 'Restart required' Unknown 'Check servicing status'}
 foreach($name in 'wuauserv','BITS','TrustedInstaller','CryptSvc'){
  try{
   $svc=Get-CimInstance Win32_Service -Filter "Name='$name'" -OperationTimeoutSec 10
   if(!$svc){throw 'Unavailable'}
   Finding $name $(if($svc.StartMode -eq 'Disabled'){'Review'}else{'Observed'}) "$($svc.State) / $($svc.StartMode)"
  }catch{Finding $name Unknown 'Service inventory unavailable'}
 }
 $wu='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
 try{
  $source='Default'
  if(Test-Path "$wu\AU"){
   $cfg=Get-ItemProperty "$wu\AU"
   if($cfg.UseWUServer -eq 1){$source=if((Get-ItemProperty $wu).WUServer){'WSUS configured'}else{'WSUS URL missing'}}
  }
  Finding 'Update policy' $(if($source -match 'missing'){'Review'}else{'Observed'}) $source
 }catch{Finding 'Update policy' Unknown 'Policy unavailable'}
 try{
  $history=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $history.Online=$false
  $count=[math]::Min(100,[int]$history.GetTotalHistoryCount())
  $failed=@(if($count){$history.QueryHistory(0,$count)|Where-Object {$_.Operation -eq 1 -and $_.ResultCode -in 3,4,5 -and $_.Date -gt (Get-Date).AddDays(-30)}|ForEach-Object {'{0:yyyy-MM-dd} 0x{1:X8}' -f $_.Date,$_.HResult}})
  Finding 'Installation errors / 30 days' $(if($failed.Count){'Review'}else{'Observed'}) "Last $count items. $($failed -join ', ')"
 }catch{Finding 'Update history' Unknown 'History unavailable'}
 $ids=@()
 try{$ids=@(Get-HotFix -ErrorAction Stop|Where-Object HotFixID -match '^KB\d+$'|ForEach-Object HotFixID);Finding 'Hotfix inventory' Observed "$($ids.Count) records. Coverage varies by package."}
 catch{Finding 'Hotfix inventory' Unknown 'Installed KB inventory unavailable'}
 if($Deep){
  try{
   $check=if($Full){'ScanHealth'}else{'CheckHealth'}
   $params=@{Online=$true;ErrorAction='Stop';WarningAction='Stop'}
   $params[$check]=$true
   if($script:TraceFile){Write-RunEvent START Servicing.DISM}
   Write-Host "Checking component store ($check). No repair requested."
   $image=Repair-WindowsImage @params
   Finding "Component store / $check" $(if($image.ImageHealthState -eq 'Healthy'){'Clear'}else{'Block'}) $image.ImageHealthState
  }catch{Finding 'Component store' Unknown 'Run elevated with the DISM module'}
  try{
   $packages=@(Get-WindowsPackage -Online -ErrorAction Stop)
   $waiting=@($packages|Where-Object PackageState -in 'InstallPending','UninstallPending')
   Finding 'Pending servicing packages' $(if($waiting.Count){'Block'}else{'Clear'}) $waiting.Count
   $ssu=@($packages|Where-Object {$_.PackageName -match 'ServicingStack' -and $_.PackageState -eq 'Installed'}|Sort-Object InstallTime -Descending|Select-Object -First 1)
   Finding 'Servicing stack' $(if($ssu.Count){'Observed'}else{'Review'}) $(if($ssu.Count){$ssu[0].PackageName}else{'No separate SSU found. Check combined packages.'})
  }catch{Finding 'Servicing packages' Unknown 'Inventory requires elevated DISM access'}
  if($Full){
   try{
    if(!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Administrator required.'}
    if($script:TraceFile){Write-RunEvent START Servicing.SFC}
    Write-Host 'Verifying protected files using SFC /verifyonly. No repairs.'
    $job=Start-Process -FilePath "$env:SystemRoot\System32\sfc.exe" -ArgumentList '/verifyonly' -WindowStyle Hidden -RedirectStandardOutput "$Folder\SFC.txt" -RedirectStandardError "$Folder\SFC-errors.txt" -PassThru -Wait -ErrorAction Stop
    Finding 'Protected files / SFC' Review "Exit $($job.ExitCode). Review SFC.txt and CBS logs before deployment."
   }catch{Finding 'Protected files / SFC' Unknown 'Run elevated with SFC available.'}
  }
  if(Get-Command Get-WBSummary -ErrorAction SilentlyContinue){
   try{$wb=Get-WBSummary -ErrorAction Stop;Finding 'Windows Server Backup' Review "Last success $($wb.LastSuccessfulBackupTime). Confirm restore test."}catch{Finding 'Windows Server Backup' Unknown 'Backup history unavailable'}
  }else{Finding 'Recovery point' Unknown 'Verify an independent restorable backup before installation.'}
 }
 if([int]$os.BuildNumber -ge 26100){Finding 'Checkpoint updates' Review 'Use K to resolve all associated files. Confirm prerequisites in the KB article.'}
 if([int]$os.BuildNumber -lt 14393){Finding 'Legacy platform' Review 'Confirm lifecycle, ESU entitlement and servicing stack prerequisites.'}
 $status=if(@($items|Where-Object Status -eq 'Block').Count){'Block'}elseif(@($items|Where-Object Status -in 'Review','Unknown').Count){'Review'}else{'Clear'}
 [pscustomobject]@{Computer=$env:COMPUTERNAME;HostKey=$key;Architecture=$arch;OS=$os.Caption;Edition=$ver.EditionID;Build=[string]$os.BuildNumber;Revision=$ver.UBR;CheckedUtc=[datetime]::UtcNow.ToString('o');Restart=$pending;Status=$status;Checks=$items.ToArray();InstalledKB=$ids;Deep=[bool]$Deep}
}
function Write-HealthReport($Folder,$Health){
 $Health|ConvertTo-Json -Depth 6|Set-Content -LiteralPath "$Folder\Health.json" -Encoding UTF8
 $Health.Checks|Export-Csv -LiteralPath "$Folder\Health.csv" -NoTypeInformation -Encoding UTF8
 foreach($lang in 'fa','en'){
  $title=if($lang -eq 'fa'){'سلامت پیش از نصب وصله‌ها'}else{'Servicing readiness'}
  $info=if($lang -eq 'fa'){'موارد Block را رفع کنید. Review نیازمند بررسی و Unknown به معنی نبود شواهد کافی است. بررسی سریع جای آزمون بازیابی یا بررسی کامل فایل‌های سیستم را نمی‌گیرد.'}else{'Resolve blockers before deployment. Review unknown evidence and test your recovery plan. Quick checks do not prove system file integrity.'}
  $rows=@(foreach($c in $Health.Checks){"<tr><td>$(Protect-Text $c.Check)</td><td><b>$(Protect-Text $c.Status)</b></td><td>$(Protect-Text $c.Detail)</td></tr>"})
  $html="<!doctype html><html lang='$lang'><meta charset='utf-8'><title>$title</title><style>body{background:#f2f6fa;font:16px/1.7 Tahoma,Arial;color:#12344b;max-width:1100px;margin:5% auto}table{width:100%;background:white;border-collapse:collapse}td{padding:12px;border-bottom:1px solid #dfe8ed}</style><h1 dir='auto'>$title</h1><p dir='auto'>$info</p><p>$(Protect-Text $Health.Computer) | $(Protect-Text $Health.OS) | $(Protect-Text $Health.Edition) | $($Health.Architecture) | $($Health.Build).$($Health.Revision) | $($Health.CheckedUtc)</p><table>$($rows -join '')</table></html>"
  [io.file]::WriteAllText("$Folder\Health.$lang.html",$html)
 }
 Write-Host "Servicing readiness: $($Health.Status)"
}
function Compare-PatchRuns($Old,$New){
 if(!$New.Health.HostKey -or $Old.Health.HostKey -ne $New.Health.HostKey -or $Old.State -ne 'OfflineCatalog' -or $New.State -ne 'OfflineCatalog' -or $Old.Health.Architecture -ne $New.Health.Architecture -or $Old.Health.Build -ne $New.Health.Build){throw 'Incompatible or incomplete snapshots.'}
 $before=@{};$after=@{}
 foreach($i in $Old.Pending){$before[$i.UpdateID]=$i}
 foreach($i in $New.Pending){$after[$i.UpdateID]=$i}
 foreach($id in @(@($before.Keys)+@($after.Keys)|Sort-Object -Unique)){
  $oldRow=$before[$id];$newRow=$after[$id]
  $record=if($newRow){$newRow}else{$oldRow}
  $observed=@($record.KB -split ', '|Where-Object {$_ -and $_ -in $New.Health.InstalledKB})
  $state=if(!$oldRow){'Newly offered'}elseif($newRow){'Still offered'}elseif($observed.Count){'KB record present'}else{'No longer offered - installation unconfirmed'}
  [pscustomobject]@{KB=$record.KB;UpdateID=$id;Change=$state;OldRevision=$oldRow.Revision;NewRevision=$newRow.Revision;CatalogChanged=$Old.CatalogSHA256 -ne $New.CatalogSHA256}
 }
}
function Get-HostScans($Parent,$HostKey){
 $found=foreach($dir in Get-ChildItem -LiteralPath $Parent -Directory){
  if(!(Test-ReportDirectory $dir.FullName)){continue}
  try{
   $scan=Read-LocalJson "$($dir.FullName)\Patches.json"
   if($scan.Health.HostKey -ne $HostKey -or !$scan.CheckedUtc){continue}
   [pscustomobject]@{Time=[datetimeoffset]$scan.CheckedUtc;Folder=$dir.FullName}
  }catch{continue}
 }
 $found|Sort-Object Time -Descending
}
function Save-PatchContext($Folder,$Data){
 if(!$Data.Health -or $Data.State -ne 'OfflineCatalog'){return}
 $parent=Split-Path $Folder -Parent
 foreach($run in Get-HostScans $parent $Data.Health.HostKey){
  try{
   if($run.Time -ge [datetimeoffset]$Data.CheckedUtc){continue}
   $old=Read-LocalJson "$($run.Folder)\Patches.json"
   $changes=@(Compare-PatchRuns $old $Data)
  }catch{continue}
  $Data.PreviousUtc=$old.CheckedUtc
  $Data.Comparison=$changes
  if($changes.Count){$changes|Export-Csv -LiteralPath "$Folder\Comparison.csv" -NoTypeInformation -Encoding UTF8}
  break
 }
 $list=@(foreach($item in $Data.Pending){
  if($item.UpdateID -match '^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$' -and $item.KB -match '^KB\d{4,10}$' -and $item.Decision -in 'Candidate','Review' -and $item.Hidden -eq $false -and $item.Optional -eq $false -and !$item.Superseded){
   [ordered]@{UpdateID=$item.UpdateID;KB=$item.KB;Revision=$item.Revision;Decision=$item.Decision}
  }
 })
 if(!$list.Count -or $Data.Health.Architecture -notin 'x64','x86','arm64' -or $Data.Reboot -ne $false -or $Data.Health.Restart -ne $false){return}
 $req=[ordered]@{Schema=1;RequestID=[guid]::NewGuid().ToString('N');Architecture=$Data.Health.Architecture;Build=$Data.Health.Build;Items=$list}
 $req|ConvertTo-Json -Depth 5|Set-Content -LiteralPath "$Folder\UpdateRequest.json" -Encoding UTF8
 Write-Host "Copy only $Folder\UpdateRequest.json to the connected PC. Choose K there."
}
function Read-PackageRequest($Path){
 $r=Read-LocalJson $Path 1MB
 if($r.Schema -ne 1 -or $r.RequestID -notmatch '^[a-f0-9]{32}$' -or $r.Architecture -notin 'x64','x86','arm64' -or $r.Build -notmatch '^\d{4,6}$' -or !$r.Items.Count -or $r.Items.Count -gt 300){throw 'Invalid or unsupported request.'}
 $seen=@{}
 foreach($i in $r.Items){
  if($i.UpdateID -isnot [string] -or $i.UpdateID -notmatch '^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$' -or $seen[$i.UpdateID] -or $i.KB -isnot [string] -or $i.KB -cnotmatch '^KB[0-9]{4,10}$' -or $i.Decision -notin 'Candidate','Review'){throw 'Invalid or duplicate request entry.'}
  $seen[$i.UpdateID]=$true
 }
 $r
}
function Convert-CatalogDialog($Text,$Item,$Architecture){
 $guid=[regex]::Escape($Item.UpdateID)
 if($Text -notmatch ("downloadInformation\[0\]\.updateID\s*=\s*'"+$guid+"'")){throw 'Catalog identity mismatch or no direct download.'}
 $map=@{}
 $pattern="downloadInformation\[0\]\.files\[(\d+)\]\.(url|sha256|fileName|digest)\s*=\s*'([^']+)'"
 foreach($m in [regex]::Matches($Text,$pattern)){
  $n=[int]$m.Groups[1].Value
  if(!$map.ContainsKey($n)){$map[$n]=@{}}
  $key=$m.Groups[2].Value
  if($map[$n].ContainsKey($key)){throw 'Ambiguous catalog file.'}
  $map[$n][$key]=$m.Groups[3].Value
 }
 if(!$map.Count -or $map.Count -gt 30 -or [regex]::Matches($Text,'downloadInformation\[0\]\.files\[\d+\]\s*=\s*new Object').Count -ne $map.Count){throw 'Missing or ambiguous file list.'}
 $files=@(foreach($n in 0..($map.Count-1)){
  $file=$map[$n];$url=[uri]$file.url
  if(!$url.IsAbsoluteUri -or $url.Scheme -ne 'https' -or $url.Host -notin 'catalog.sf.dl.delivery.mp.microsoft.com','catalog.s.download.windowsupdate.com','download.windowsupdate.com','catalog.s.dl.delivery.mp.microsoft.com' -or !$url.IsDefaultPort -or $url.UserInfo -or $url.Fragment -or $url.Query){throw 'Unexpected download endpoint.'}
  $name=$file.fileName
  if($name -cne [io.path]::GetFileName($url.AbsolutePath) -or $name -notmatch '^[a-z0-9_.-]{1,165}\.msu$' -or $name -notmatch '-(kb\d{4,10})-(x64|x86|arm64)(?:[-_.])'){throw 'Unsupported package name or format. Review the KB manually.'}
  $kb=$Matches[1].ToUpperInvariant()
  if($Matches[2] -ne $Architecture){throw 'Architecture mismatch.'}
  $hash='';$legacy=''
  if($file.sha256){
   $hash=[bitconverter]::ToString([convert]::FromBase64String($file.sha256)).Replace('-','')
   if($hash.Length -ne 64){throw 'Invalid Microsoft SHA-256.'}
  }else{
   # Legacy identifiers only correlate the selected catalog entry. Microsoft signature is mandatory.
   $legacy=[bitconverter]::ToString([convert]::FromBase64String($file.digest)).Replace('-','')
   if($legacy.Length -ne 40 -or !$name.EndsWith("_$legacy.msu",[StringComparison]::OrdinalIgnoreCase)){throw 'No matching catalog file identity.'}
  }
  [pscustomobject]@{Parent=$Item.KB;UpdateID=$Item.UpdateID;KB=$kb;Role=if($kb -eq $Item.KB){'Target'}else{'Prior file - verify prerequisite'};CatalogIndex=$n;File=$name;Url=$url.AbsoluteUri;SHA256=$hash;LegacyFileID=$legacy}
 })
 if(@($files|Where-Object Role -eq 'Target').Count -ne 1){throw 'No unique matching target package.'}
 $files|Sort-Object @{e={$_.Role -eq 'Target'}},CatalogIndex
}
function Resolve-MicrosoftFiles($Item,$Architecture){
 $payload=ConvertTo-Json -Compress -InputObject @(@{size=0;updateID=$Item.UpdateID;uidInfo=$Item.UpdateID})
 $response=Invoke-WebRequest -UseBasicParsing -Uri 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx' -Method Post -Body @{updateIDs=$payload} -MaximumRedirection 0 -TimeoutSec 45 -ErrorAction Stop
 $files=@(Convert-CatalogDialog $response.Content $Item $Architecture)
 foreach($f in $files){
  $month='';$length=$null
  if($f.Role -eq 'Target'){
   if($response.Content -match "downloadInformation\[0\]\.enTitle\s*=\s*'(\d{4}-\d{2}) "){$month=$Matches[1]}
  }else{
   try{
    $html=Invoke-WebRequest -UseBasicParsing -Uri "https://www.catalog.update.microsoft.com/Search.aspx?q=$($f.KB)" -MaximumRedirection 0 -TimeoutSec 20 -ErrorAction Stop
    $months=@([regex]::Matches($html.Content,("(?im)^\s*(20\d\d-\d\d) [^<\r\n]*\("+$f.KB+"\)"))|ForEach-Object {$_.Groups[1].Value}|Sort-Object -Unique)
    if($months.Count -eq 1){$month=$months[0]}
   }catch{}
  }
  try{
   $head=Invoke-WebRequest -UseBasicParsing -Method Head -Uri $f.Url -MaximumRedirection 0 -TimeoutSec 15 -ErrorAction Stop
   $n=[long]($head.Headers['Content-Length']|Select-Object -First 1)
   if($n -gt 0){$length=$n}
  }catch{}
  $f|Add-Member -NotePropertyMembers @{PublishedMonth=$month;ExpectedBytes=$length;ReviewOrder='Manual'}
 }
 $prior=@($files|Where-Object Role -ne 'Target')
 $target=$files|Where-Object Role -eq 'Target'
 $ordered=$prior.Count -le 1 -or ($target.PublishedMonth -and !@($prior|Where-Object {!$_.PublishedMonth -or $_.PublishedMonth -ge $target.PublishedMonth}).Count -and @($prior.PublishedMonth|Sort-Object -Unique).Count -eq $prior.Count)
 $i=0
 foreach($f in $files|Sort-Object @{e={$_.Role -eq 'Target'}},PublishedMonth,CatalogIndex){
  if($ordered){$i++;$f.ReviewOrder=[string]$i}
  $f
 }
}
function Confirm-UpdateFile($File,$Hash,[switch]$Online){
 $item=Get-Item -LiteralPath $File -Force -ErrorAction Stop
 if($item.PSIsContainer -or ($item.Attributes -band [io.fileattributes]::ReparsePoint) -or $Hash -notmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash -ne $Hash){throw 'Package integrity check failed.'}
 if($Online){
  $sign=Get-AuthenticodeSignature -LiteralPath $File
  if($sign.Status -ne 'Valid' -or $sign.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation,'){throw 'Microsoft signature could not be verified. No package released.'}
 }
}
function Write-PackPlan($Folder,$Rows,$Issues){
 $Rows|Export-Csv -LiteralPath "$Folder\Plan.csv" -NoTypeInformation -Encoding UTF8
 $Issues|Set-Content -LiteralPath "$Folder\Review.txt" -Encoding UTF8
 foreach($lang in 'fa','en'){
  $fa=$lang -eq 'fa'
  $title=if($fa){'برنامهٔ بررسی بسته‌ها'}else{'Package review plan'}
  $info=if($fa){'برای هر هدف، ابتدا پیش‌نیازهای اعلامی در مقالهٔ مایکروسافت را کنترل کنید. اگر چند نقطهٔ کنترل لازم است، به ترتیب زمان انتشار از قدیمی به جدید و سپس هدف را نصب کنید. ترتیب فهرست کاتالوگ تضمین ترتیب نصب نیست. این فهرست تأیید نصب یا دانلود نیست. پس از انتقال با V اعتبارسنجی کنید.'}else{'Check each target KB article for prerequisites. Apply required checkpoints oldest first, then the target. Catalog listing order does not prove installation order. This plan is not download or installation approval. Verify the transferred pack with V.'}
  $body=@(foreach($r in $Rows){
   $role=if(!$fa){$r.Role}elseif($r.Role -eq 'Target'){'هدف'}else{'فایل همراه، پیش‌نیاز بررسی شود'}
   $size=if($r.ExpectedBytes){"$([math]::Round($r.ExpectedBytes/1MB,1)) MiB"}else{'-'}
   "<tr><td>$(Protect-Text $r.Parent)</td><td>$(Protect-Text $r.ReviewOrder)</td><td>$(Protect-Text $role)</td><td>$(Protect-Text $r.PublishedMonth)</td><td><a href='https://www.catalog.update.microsoft.com/Search.aspx?q=$(Protect-Text $r.KB)'>$(Protect-Text $r.KB)</a></td><td>$size</td><td>$(Protect-Text $r.File)</td></tr>"
  })
  $html="<!doctype html><html dir='$(if($fa){'rtl'}else{'ltr'})' lang='$lang'><meta charset='utf-8'><title>Kavosh</title><style>body{font:16px/1.8 Tahoma;margin:4%;color:#16334b}td{padding:10px;border-bottom:1px solid #ccc;overflow-wrap:anywhere}table{width:100%}pre{white-space:pre-wrap;color:#983713}</style><h1>$title</h1><p>$info</p><pre>$(Protect-Text ($Issues -join [environment]::NewLine))</pre><table>$($body -join '')</table></html>"
  $labels=if($fa){'هدف','ترتیب بازبینی','نقش','ماه انتشار','KB','حجم','فایل'}else{'Target','Review order','Role','Month','KB','Size','File'}
  $header='<tr><th>'+($labels -join '</th><th>')+'</th></tr>'
  [io.file]::WriteAllText("$Folder\Plan.$lang.html",$html.Replace('<table>',"<table>$header"))
 }
}
function Confirm-DownloadedPackage($Path,$Entry){
 if($Entry.LegacyFileID){
  if((Get-FileHash -LiteralPath $Path -Algorithm SHA1).Hash -ne $Entry.LegacyFileID){throw 'Catalog file mismatch.'}
  $Entry.SHA256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
 }
 Confirm-UpdateFile $Path $Entry.SHA256 -Online
}
function New-UpdatePack($RequestFile,$Folder){
 $reqHash=(Get-FileHash -LiteralPath $RequestFile).Hash
 $request=Read-PackageRequest $RequestFile
 if($reqHash -ne (Get-FileHash -LiteralPath $RequestFile).Hash){throw 'Request changed during review.'}
 $issues=@()
 $ProgressPreference='SilentlyContinue'
 $lookupIndex=0
 $rows=@(foreach($i in $request.Items){
  $lookupIndex++
  if($script:TraceFile){Write-RunEvent START Pack.Lookup -Number $lookupIndex -Total $request.Items.Count}
  Write-Host "Checking Microsoft Update Catalog for $($i.KB) | $($i.Decision)"
  try{Resolve-MicrosoftFiles $i $request.Architecture}catch{$issues+="$($i.KB) | Review manually | $($_.Exception.Message)";Write-Warning $issues[-1]}
 })
 Write-PackPlan $Folder $rows $issues
 if(!$rows.Count){return 2}
 $unique=@($rows|Sort-Object File -Unique)
 foreach($entry in $unique){
  if(@($rows|Where-Object {$_.File -eq $entry.File -and $_.SHA256 -ne $entry.SHA256}).Count){throw 'Conflicting package hashes.'}
  Write-Host "$($entry.KB) | $($entry.Role) | $($entry.File) | Bytes: $($entry.ExpectedBytes)"
 }
 $known=0L
 foreach($entry in $unique){if($entry.ExpectedBytes){$known+=[long]$entry.ExpectedBytes}}
 if($known -and [io.driveinfo]::new($Folder.Substring(0,1)).AvailableFreeSpace -lt $known){throw 'Insufficient space for known package sizes.'}
 if($script:TraceFile){Write-RunEvent START Input}
 Write-Host 'Only matching MSU files are supported. Downloads can be several GiB. No installation.'
 if((Read-Host "Download $($unique.Count) files for review? [y/N]") -ne 'Y'){Write-Host 'Plan only. No package created.';return 0}
 $downloadIndex=0
 $stage=(New-Item -ItemType Directory -Path "$Folder\Pending" -ErrorAction Stop).FullName
 foreach($entry in $unique){
  $dest=Join-Path $stage $entry.File
  try{
   $downloadIndex++
   if($script:TraceFile){Write-RunEvent START Pack.Download -Number $downloadIndex -Total $unique.Count}
   Write-Host "Downloading and verifying $($entry.File)"
   Invoke-WebRequest -UseBasicParsing -Uri $entry.Url -MaximumRedirection 0 -TimeoutSec 3600 -OutFile $dest -ErrorAction Stop
   if($entry.ExpectedBytes -and (Get-Item -LiteralPath $dest).Length -ne $entry.ExpectedBytes){throw 'Incomplete download.'}
   Confirm-DownloadedPackage $dest $entry
   foreach($aliasRow in $rows|Where-Object File -eq $entry.File){$aliasRow.SHA256=$entry.SHA256}
   $entry|Add-Member NoteProperty Bytes (Get-Item -LiteralPath $dest).Length
  }catch{
   $issues+="$($entry.KB) | $($_.Exception.Message)"
   Write-PackPlan $Folder $rows $issues
   throw 'Download or signature verification failed. Do not transfer Pending.'
  }
 }
 Write-PackPlan $Folder $rows $issues
 $manifest=[ordered]@{Schema=1;RequestSHA256=$reqHash;Files=$unique;Plan=$rows;Unresolved=$issues.Count}
 $manifest|ConvertTo-Json -Depth 6|Set-Content -LiteralPath "$stage\Manifest.json" -Encoding UTF8
 $code=(Get-FileHash -LiteralPath "$stage\Manifest.json").Hash.Substring(0,24)
 [io.directory]::Move($stage,"$Folder\OfflineUpdatePack")
 Write-Host "Transfer only $Folder\OfflineUpdatePack. Keep this verification code separately: $code" -ForegroundColor Cyan
 Write-Host "Unresolved requests: $($issues.Count). Confirm prerequisites manually before installation."
 if($issues.Count){return 2}
 return 0
}
function Test-UpdatePack($PackFolder,$Folder,$Base){
 $pack=Get-Item -LiteralPath $PackFolder -Force -ErrorAction Stop
 if(!$pack.PSIsContainer -or !(Test-ReportDirectory $pack.FullName)){throw 'Copy the pack onto a local fixed drive first.'}
 $path=Join-Path $pack.FullName 'Manifest.json'
 $hash=(Get-FileHash -LiteralPath $path).Hash
 $m=Read-LocalJson $path 8MB
 if((Get-FileHash -LiteralPath $path).Hash -ne $hash){throw 'Pack changed during review.'}
 if($m.Schema -ne 1 -or !$m.Files.Count -or $m.RequestSHA256 -notmatch '^[0-9a-f]{64}$'){throw 'Unrecognized pack.'}
 Write-Host "Compare with the independent code from K: $($hash.Substring(0,24))"
 if((Read-Host 'Exact match? [y/N]') -ne 'Y'){throw 'Pack not approved.'}
 if($script:TraceFile){Write-RunEvent START Pack.Verify}
 $health=Get-PatchHealth
 $library="$Base\Report\Patches"
 if(!(Test-ReportDirectory $library)){throw 'Original local patch scan required.'}
 $local=$null
 $latest=Get-HostScans $library $health.HostKey|Select-Object -First 1
 if($latest){
  $scan=Read-LocalJson "$($latest.Folder)\Patches.json"
  $local="$($latest.Folder)\UpdateRequest.json"
 }
 if(!$local -or ![io.file]::Exists($local) -or (Get-FileHash -LiteralPath $local).Hash -ne $m.RequestSHA256){throw 'Pack does not match the latest P request on this host. Rescan and prepare a new pack.'}
 $request=Read-PackageRequest $local
 if($request.Build -ne $health.Build -or $request.Architecture -ne $health.Architecture -or $scan.Health.Revision -ne $health.Revision){throw 'Host build or architecture changed. Scan again.'}
 $seen=@{}
 foreach($f in $m.Files){
  if($f.File -notmatch '^[a-z0-9_.-]{1,165}\.msu$' -or $seen[$f.File] -or $f.UpdateID -notin $request.Items.UpdateID){throw 'Unexpected file entry.'}
  $seen[$f.File]=$true
  Confirm-UpdateFile (Join-Path $pack.FullName $f.File) $f.SHA256
 }
 if(@(Get-ChildItem -LiteralPath $pack.FullName -Force).Count -ne $seen.Count+1 -or $hash -ne (Get-FileHash -LiteralPath $path).Hash){throw 'Pack changed or contains extra files.'}
 $issues=@("Integrity verified for $($seen.Count) files. Host readiness: $($health.Status). Unresolved requests: $($m.Unresolved).")
 Write-PackPlan $Folder $m.Plan $issues
 Write-HealthReport $Folder $health
 Write-Host $issues[0]
 if($m.Unresolved -or $health.Status -ne 'Clear'){return 2}
 return 0
}
