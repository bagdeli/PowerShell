# Code-owned routes. Never load a command name or executable from a backup or report.
function Get-KavoshRoutes([ValidateSet('Home','Updates','Migration')]$Page){
 $rows=switch($Page){
  Home {
   'WINDOWS AND COMPLIANCE|1|Host|Windows health, protection and certificates|Local|10'
   'WINDOWS AND COMPLIANCE|C|Compliance|Compare security settings, audit and retention|Menu|11'
   'WINDOWS AND COMPLIANCE|4|Trust|Compare trusted and blocked roots with snapshot|Offline|12'
   'WINDOWS AND COMPLIANCE|H|Health|Check servicing, system files and restart needs|Local|13'
   'INCIDENT REVIEW|J|SignIns|Recent sign-ins, session timeline and optional OU check|Local/LAN|20'
   'INCIDENT REVIEW|N|NetworkApps|Local TCP/UDP apps, signatures and malware evidence|Local|21'
   'INCIDENT REVIEW|F|Forensic|Collect offline evidence by days and scan depth|Offline|22'
   'INCIDENT REVIEW|0|Offline|Quick 24-hour scan using approved Ready and catalog|Offline|23'
   'INCIDENT REVIEW|L|Watch|Check progress of running local malware scans|Read|24'
   'INCIDENT REVIEW|E|SavedReview|Review sign-ins from a saved Security.csv without a scan|Offline|25'
   'DIRECTORY AND INFRASTRUCTURE|T|DirectoryAudit|Selected OU, GPO permissions and recent DC changes|LAN|30'
   'DIRECTORY AND INFRASTRUCTURE|A|ActiveDirectory|All DCs: replication, SYSVOL, FRS and DFSR|LAN|31'
   'DIRECTORY AND INFRASTRUCTURE|3|Domain|Membership and Group Policy troubleshooting|LAN|32'
   'DIRECTORY AND INFRASTRUCTURE|2|Combined|Windows assessment plus domain and Group Policy|LAN|33'
   'DIRECTORY AND INFRASTRUCTURE|5|VMware|ESXi and vCenter sign-ins and VM activity|LAN|34'
   'MIGRATION AND PATCHING|M|Migration|DHCP readiness, backup, preview and restore|Wizard|40'
   'MIGRATION AND PATCHING|P|Patches|Check missing updates and export patch request|Offline|41'
   'MIGRATION AND PATCHING|K|Pack|Download Microsoft updates for a saved request|Online|42'
   'MIGRATION AND PATCHING|V|VerifyPack|Verify downloaded updates against this computer|Offline|43'
   'PREPARATION AND SUPPORT|9|Prepare|Choose downloads, refresh Ready or get WMF 5.1|Online|50'
   'PREPARATION AND SUPPORT|7|Update|Update Kavosh, manage offline tools and RSAT|Menu|51'
   'PREPARATION AND SUPPORT|6|Check|Verify Windows platform, prerequisites and files|Read|52'
   'REPORTS AND LOGS|D|Dashboard|Rebuild and open bilingual report index|Local|60'
   'REPORTS AND LOGS|R|Reports|Open reports by date and type|Read|61'
   'REPORTS AND LOGS|8|Status|Show recent activity and support log locations|Read|62'
  }
  Updates {
   'PACKAGE PREPARATION|S|SelectDownloads|Choose specific downloads and WMF installers|Online|10'
   'PACKAGE PREPARATION|A|Prepare|Refresh complete Ready kit and catalog|Online|11'
   'PACKAGE PREPARATION|I|Import|Import previously approved local Ready kit|Local|12'
   'PACKAGE PREPARATION|1|Release|Check GitHub and offer new release|Online|13'
   'PACKAGE PREPARATION|W|Catalog|Refresh Microsoft offline patch catalog only|Online|14'
   'PACKAGE PREPARATION|C|Trust|Refresh trusted and disallowed root lists|Online|15'
   'PACKAGE PREPARATION|Z|Export|Export CA snapshot ZIP without scanners|Local|16'
   'SECURITY TOOLS|2|ClamAV|Refresh ClamAV engine and definitions|Online|20'
   'SECURITY TOOLS|3|Explorer|Download Microsoft Process Explorer|Online|21'
   'SECURITY TOOLS|7|Scanners|Refresh Autorunsc, Safety Scanner and Defender data|Online|22'
   'SECURITY TOOLS|6|OpenExplorer|Open Process Explorer for manual signature review|Manual|23'
   'SECURITY TOOLS|8|OpenScanner|Launch Safety Scanner, which can remove files|Change|24'
   'THIS COMPUTER|4|Defender|Update local Defender intelligence|Change|30'
   'THIS COMPUTER|R|RSAT|Install RSAT through Windows servicing|Change|31'
   'THIS COMPUTER|5|Requirements|Inspect installed tools and dependencies|Read|32'
   'THIS COMPUTER|9|VMware|Check ESXi SSH and vCenter prerequisites|Read|33'
  }
  Migration {
   'WINDOWS SERVICES|1|DHCP|DHCP Server - check, backup, test, restore or roll back|Wizard|10'
  }

 }
 $seen=@{}
 foreach($line in $rows){
  $p=$line.Split('|')
  if($p.Count -ne 6 -or $p[5] -notmatch '^\d{2}$' -or $seen.ContainsKey($p[5]) -or $p[1] -in 'B','Q','?' -or $seen.ContainsKey($p[1])){throw "Invalid $Page menu definition."}
  $seen[$p[1]]=$true;$seen[$p[5]]=$true
  [pscustomobject]@{Group=$p[0];Key=$p[1];Action=$p[2];Label=$p[3];Impact=$p[4];Number=$p[5]}
 }
}
function Read-KavoshPage($Page,$Root){
 $title=@{Home='Main menu';Updates='Updates and offline tools';Migration='Service migration'}[$Page]
 $routes=@(Get-KavoshRoutes $Page)
 while($true){
  Write-Host "`nKavosh | $title" -ForegroundColor Cyan
  if($Page -eq 'Home'){
   Write-Host "Reports: $Root\Report  |  61 opens report history. Single-key shortcuts are in parentheses." -ForegroundColor Cyan
   try{
    $recent=Get-ReportHistory $Root|Select-Object -First 1
    if($recent){Write-Host "Latest accessible report: $($recent.Path)" -ForegroundColor Green}
   }catch{Write-Host 'Report history is unavailable. Check access to Report.'}
   $kit=if((Test-Path -LiteralPath "$Root\Ready\Field.csv") -or (Test-Path -LiteralPath "$Root\Field.csv")){'present'}else{'absent'}
   $cat=if((Test-Path -LiteralPath "$Root\Catalog\wsusscn2.cab") -and (Test-Path -LiteralPath "$Root\Catalog\wsusscn2.cab.json")){'present'}else{'absent'}
   Write-Host "$env:COMPUTERNAME | Kit $kit | Catalog $cat | Files checked at use"
  }
  if($Page -eq 'Updates' -and (Test-Path -LiteralPath "$Root\Ready\Field.csv")){
   Write-Host 'With Ready present, selective updates reuse the other verified files.' -ForegroundColor Yellow
  }
  $section=''
  foreach($r in $routes){
   if($r.Group -ne $section){$section=$r.Group;Write-Host "  $section" -ForegroundColor DarkCyan}
   $color=if($r.Impact -eq 'Change'){'Yellow'}else{'Gray'}
   Write-Host ('  {0,-2} ({3})  {1,-55} [{2}]' -f $r.Number,$r.Label,$r.Impact,$r.Key) -ForegroundColor $color
  }
  $answer=if($Page -eq 'Home'){Read-Host 'Select [52]  |  ? Help  |  Q Exit'}else{Read-Host 'Select  |  ? Help  |  B or Enter Back'}
  if($null -eq $answer -or $answer -in 'Q','B'){return}
  $answer=$answer.Trim()
  if(!$answer){if($Page -eq 'Home'){$answer='6'}else{return}}
  if($answer -eq '?'){
   Write-Host 'Local uses this host. LAN can contact internal systems. Online needs internet.'
   Write-Host 'Change can modify this host. Check the target before confirming.'
   Write-Host '50 opens the checklist. 51 then 14 updates only the catalog. 41 checks patches offline.'
   Write-Host 'Review support logs with 8. Transfer private evidence only over approved channels.'
   continue
  }
  $row=$routes|Where-Object {$_.Key -eq $answer -or $_.Number -eq $answer}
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
