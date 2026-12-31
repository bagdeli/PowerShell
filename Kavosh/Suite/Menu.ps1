# Code-owned routes. Never load a command name or executable from a backup or report.
function Get-KavoshRoutes([ValidateSet('Home','Updates','Migration')]$Page){
 $rows=switch($Page){
  Home {
   'ASSESSMENT|1|Host|Windows health, security and certificates|Local'
   'ASSESSMENT|2|Combined|Windows, domain and Group Policy|LAN'
   'ASSESSMENT|3|Domain|Domain membership and Group Policy|LAN'
   'ASSESSMENT|A|ActiveDirectory|Forest health - all DCs, FRS, DFSR and peer paths|LAN'
   'ASSESSMENT|4|Trust|Compare trusted and blocked roots with saved lists|Offline'
   'ASSESSMENT|5|VMware|Review ESXi and vCenter logins and VM events|LAN'
   'PATCH MANAGEMENT|P|Patches|Scan, compare and export a patch request|Offline'
   'PATCH MANAGEMENT|H|Health|Check servicing health and restart blockers|Local'
   'PATCH MANAGEMENT|K|Pack|Resolve request and download Microsoft packages|Online'
   'PATCH MANAGEMENT|V|VerifyPack|Verify patch pack against this host and request|Offline'
   'COMPLIANCE|C|Compliance|Security baselines, audit, log retention, AV and passwords - local or domain|Menu'
   'FORENSICS|0|Offline|Quick scan of last 24 hours (requires Ready kit)|Offline'
   'FORENSICS|F|Forensic|Forensics - choose days, logs and scanner depth|Offline'
   'SERVICE MIGRATION|M|Migration|Migrate DHCP - check, back up, restore and verify|Local'
   'REPORTS|D|Dashboard|Build and open bilingual report dashboard|Local'
   'REPORTS|R|Reports|Find and open recent reports by date and type|Read'
   'TOOLS AND SUPPORT|6|Check|Check platform and package|Read'
   'TOOLS AND SUPPORT|7|Update|Updates, catalogs and optional tools|Menu'
   'TOOLS AND SUPPORT|9|Prepare|Prepare app, AV, trust lists and patch catalog|Online'
   'TOOLS AND SUPPORT|L|Watch|Watch local scanner activity without stopping it|Read'
   'TOOLS AND SUPPORT|8|Status|Show recent suite activity and log paths|Read'
  }
  Updates {
   'PORTABLE KIT|A|Prepare|Prepare or refresh the complete kit|Online'
   'PORTABLE KIT|I|Import|Copy last local offline kit into Ready|Local'
   'PORTABLE KIT|1|Release|Check GitHub and offer update if newer|Online'
   'PORTABLE KIT|W|Catalog|Download Microsoft offline update catalog|Online'
   'PORTABLE KIT|C|Trust|Download trusted and blocked root lists|Online'
   'PORTABLE KIT|Z|Export|Export CA-only ZIP|Local'
   'SECURITY TOOLS|2|ClamAV|Download ClamAV engine and definitions|Online'
   'SECURITY TOOLS|3|Explorer|Download Process Explorer|Online'
   'SECURITY TOOLS|7|Scanners|Get Autorunsc, Safety Scanner and Defender data|Online'
   'SECURITY TOOLS|6|OpenExplorer|Open Process Explorer for manual image review|Manual'
   'SECURITY TOOLS|8|OpenScanner|Open Safety Scanner (can remove files)|Change'
   'THIS COMPUTER|4|Defender|Update Defender intelligence|Change'
   'THIS COMPUTER|R|RSAT|Install RSAT through Windows servicing|Change'
   'THIS COMPUTER|5|Requirements|Check installed tools and dependencies|Read'
   'THIS COMPUTER|9|VMware|Check ESXi SSH and vCenter prerequisites|Read'
  }
  Migration {
   'WINDOWS SERVICES|1|DHCP|DHCP - local backup, preview, restore and rollback|Wizard'
  }
 }
 $seen=@{}
 foreach($line in $rows){
  $p=$line.Split('|')
  if($p.Count -ne 5 -or $p[1] -in 'B','Q','?' -or $seen.ContainsKey($p[1])){throw "Invalid $Page menu definition."}
  $seen[$p[1]]=$true
  [pscustomobject]@{Group=$p[0];Key=$p[1];Action=$p[2];Label=$p[3];Impact=$p[4]}
 }
}
function Read-KavoshPage($Page,$Root){
 $title=@{Home='Main menu';Updates='Updates and offline tools';Migration='Service migration'}[$Page]
 $routes=@(Get-KavoshRoutes $Page)
 while($true){
  Write-Host "`nKavosh | $title" -ForegroundColor Cyan
  if($Page -eq 'Home'){
   Write-Host "Reports: $Root\Report  |  R opens report history" -ForegroundColor Cyan
   try{
    $recent=Get-ReportHistory $Root|Select-Object -First 1
    if($recent){Write-Host "Latest accessible report: $($recent.Path)" -ForegroundColor Green}
   }catch{Write-Host 'Report history is unavailable. Check access to Report.'}
   $kit=if((Test-Path -LiteralPath "$Root\Ready\Field.csv") -or (Test-Path -LiteralPath "$Root\Field.csv")){'present'}else{'absent'}
   $cat=if((Test-Path -LiteralPath "$Root\Catalog\wsusscn2.cab") -and (Test-Path -LiteralPath "$Root\Catalog\wsusscn2.cab.json")){'present'}else{'absent'}
   Write-Host "$env:COMPUTERNAME | Kit $kit | Catalog $cat | Files checked at use"
  }
  if($Page -eq 'Updates' -and (Test-Path -LiteralPath "$Root\Ready\Field.csv")){
   Write-Host 'With Ready present, 2, 3, 7 and C refresh the entire kit.' -ForegroundColor Yellow
  }
  $section=''
  foreach($r in $routes){
   if($r.Group -ne $section){$section=$r.Group;Write-Host "  $section" -ForegroundColor DarkCyan}
   $color=if($r.Impact -eq 'Change'){'Yellow'}else{'Gray'}
   Write-Host ('  {0,-2}  {1,-51} [{2}]' -f $r.Key,$r.Label,$r.Impact) -ForegroundColor $color
  }
  $answer=if($Page -eq 'Home'){Read-Host 'Select [6]  |  ? Help  |  Q Exit'}else{Read-Host 'Select  |  ? Help  |  B or Enter Back'}
  if($null -eq $answer -or $answer -in 'Q','B'){return}
  $answer=$answer.Trim()
  if(!$answer){if($Page -eq 'Home'){$answer='6'}else{return}}
  if($answer -eq '?'){
   Write-Host 'Local uses this host. LAN can contact internal systems. Online needs internet.'
   Write-Host 'Change can modify this host. Check the target before confirming.'
   Write-Host '9 prepares all tools. 7 > W refreshes only the catalog. P checks patches offline.'
   Write-Host 'Review support logs with 8. Transfer private evidence only over approved channels.'
   continue
  }
  $row=$routes|Where-Object Key -eq $answer
  if($row){return $row}
  Write-Host 'Invalid selection. Choose a listed key.' -ForegroundColor Yellow
 }
}
function Show-ServiceMigration($Root){
 while($true){
  $r=Read-KavoshPage Migration $Root
  if(!$r){return}
  try{
   switch($r.Action){
    DHCP {
     $entry="$Root\Migration\DHCP\Invoke-DhcpMigration.ps1"
     if(!(Test-Path -LiteralPath $entry)){throw 'Missing DHCP tool. Extract the complete release again.'}
     & $entry
    }
    default{throw 'Service not available.'}
   }
  }catch{Write-Host $_.Exception.Message -ForegroundColor Yellow}
 }
}
