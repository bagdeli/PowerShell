$script:TraceSteps=@(
 'Refresh.procexp64.exe','Refresh.autorunsc64.exe','Refresh.msert.exe','Refresh.mpam-fe.exe'
 'Patches','Pack','VerifyPack','Health','Dashboard','Forensic','Catalog','Prepare','Offline','Release','ProcessExplorer','MicrosoftTools','TrustLists','ClamAV','Assemble','VerifyKit'
 'Check.Inventory','Check.Platform','Check.Trust','Check.Tools','CaseManifest','Trust.Download','Trust.Verify','Trust.Reference'
 'Trust.Root','Trust.CA','Trust.Disallowed','AuthRoot','Disallowed','Update.ProcessExplorer','UnknownFailure'
 '01_System/BIOS','01_System/Build','01_System/Clock','01_System/Context','01_System/Disks'
 '01_System/Features','01_System/Hardware','01_System/OS','01_System/Storage','01_System/Timezone'
 '02_Volatile/Interactive','02_Volatile/LogonSessions','02_Volatile/Neighbors','02_Volatile/Netstat','02_Volatile/Network'
 '02_Volatile/Processes','02_Volatile/Routes','02_Volatile/SMBSessions','02_Volatile/TCP','02_Volatile/UDP'
 '03_Identity/Group-544','03_Identity/Group-555','03_Identity/Group-580','03_Identity/LocalAccounts','03_Identity/LocalGroups'
 '03_Identity/PasswordPolicy','03_Identity/Profiles','04_Security/AuditPolicy','04_Security/BitLocker','04_Security/ComputerGPO'
 '04_Security/Defender','04_Security/Detections','04_Security/DeviceGuard','04_Security/Firewall','04_Security/FirewallRules'
 '04_Security/LSA','04_Security/MachineCertificates','04_Security/PSLogging','04_Security/RDP','04_Security/RDPListener'
 '04_Security/SMB','04_Security/SecureBoot','04_Security/TPM','04_Security/UAC','05_Software/Drivers'
 '05_Software/Hotfixes','05_Software/Installed','05_Software/Packages','05_Software/RebootIndicators','05_Software/Services'
 '05_Software/Startup','05_Software/Tasks','05_Software/UpdateHistory','06_Roles/DHCPScopes','06_Roles/DNSForwarders'
 '06_Roles/DNSZones','06_Roles/DomainController','06_Roles/IISPools','06_Roles/IISSites','06_Roles/Replication'
 '06_Roles/ShareAccess','06_Roles/Shares','06_Roles/Signals','06_Roles/VMs','06_Roles/VirtualSwitches'
 '07_Events/Channels','Access review','AccessReview','Antivirus','Autorunsc'
 'Baseline changes','Built-in providers','CTL.Behind','CTL.Different','CTL.Match'
 'CTL.Newer','CTL.NoCache','CTL.NoReference','CaseFolder','CaseReport'
 'Channel.Application','Channel.Microsoft-Windows-GroupPolicy/Operational','Channel.Other','Channel.Security','Channel.Setup'
 'Channel.System','Check','Combined','Devices, storage and update configuration','Directory and controllers'
 'ActiveDirectory','DCInventory','DCProbe','DCReport','Domain','DomainEngine','DomainReport','ESXi','Elevated'
 'Elevation','Event interpretation','Events','Expected group / Computer','Expected group / User'
 'ExportKit','Finalize archive','Host','HostEngine','HostManifest'
 'HostReport','Images','Interfaces, DC locators and DNS','Inventory','Menu'
 'Native log archive','NeedsAdmin','Options','Other','PatchCheck'
 'Plan','Platform','Policy copies and targeting','Policy failure details','Policy membership comparison'
 'Process image inspection','ProcessImages','Resources, profiles and services','Resultant Set of Policy','Roles'
 'Run','Scan','Security retention','Session, SMB and certificates','Stored evidence'
 'System and restart state','Time, site and secure channel','Timeline reconciliation','Tools.Prepare','Tools.SafetyScanner'
 'Trust','Trust lists','Trust.Configure','Trust.Prepare','Trust.Restore'
 'Trust.Review','TrustInventory','TrustReport','Update','Update assessment'
 'Update.Check','Update.ClamAV','Update.Defender','Update.Install','Update.OpenProcessExplorer'
 'Update.Prerequisites','Update.ProcessExplorer','Update.RSAT','Update.ShowPrerequisites','VMware'
 'VMwareReport','Windows Update','Windows event channels','Windows identity and role','vCenter'
)
# Local support log. Never write exception text, arguments, console streams or evidence.
function New-LogFolder($Root,[ValidateSet('Updates','Runs','Policy','Trust')]$Group){
 for($p=Get-Item -LiteralPath $Root -Force;$p;$p=$p.Parent){
  if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked diagnostic path refused.'}
 }
 foreach($path in "$Root\Logs","$Root\Logs\$Group"){
  if([io.directory]::CreateDirectory($path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked log folder refused.'}
 }
 return $path
}
function Get-TraceFolder {
 $local=[Environment]::GetFolderPath('LocalApplicationData')
 if(!$local){throw 'Local user profile unavailable.'}
 $d=[IO.Directory]::CreateDirectory("$local\Kavosh\Diagnostics")
 for($p=$d;$p;$p=$p.Parent){
  if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked diagnostic path refused.'}
 }
 $d.FullName
}
function Write-RunEvent($State,$Step,$Issue=$null,[long]$Ms=-1,[int]$Code=-999,[int]$Number=-1){
 if(!$script:TraceFile){return}
 try{
  if($State -notin 'START','DONE','ERROR','PARTIAL','SKIP','EMPTY','OK','REVIEW','INFO','END','CANCEL','HANDOFF','RETURN','WARN','COMPLETE'){$State='INFO'}
  if($Step -notin $script:TraceSteps){$Step='Other'}
  $line=[datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')+" | pid=$PID | $($State.ToUpperInvariant()) | $Step"
  if($Ms -ge 0){$line+=" | ms=$Ms"}
  if($Code -ne -999){$line+=" | exit=$Code"}
  if($Number -ge 0){$line+=" | index=$Number"}
  if($Issue -is [Management.Automation.ErrorRecord]){
   $err=$Issue.Exception
   $kind=$err.GetType().Name
   if($kind -notin 'UnauthorizedAccessException','IOException','InvalidOperationException','RuntimeException','CommandNotFoundException','ItemNotFoundException','ParameterBindingException','CimException','TimeoutException','WebException','HttpRequestException','Win32Exception','COMException','ArgumentException','SecurityException','FileNotFoundException','DirectoryNotFoundException','CryptographicException','PSInvalidOperationException'){$kind='OtherException'}
   $src=[IO.Path]::GetFileName($Issue.InvocationInfo.ScriptName)
   if($src -notin 'Invoke-Kavosh.ps1','Portable.ps1','Suite.ps1','Collect.ps1','Core.ps1','Inventory.ps1','Events.ps1','Report.ps1','Maintenance.ps1','Scan.ps1','Trust.ps1','TrustTools.ps1','Invoke-KavoshDomainDoctor.ps1','PolicyResults.ps1','LogArchive.ps1','ImageAudit.ps1','ScannerTools.ps1','Update-Kavosh.ps1','Review-VMware.ps1','VMware.ps1','Prepare-Offline.ps1','Controllers.ps1','HostHealth.ps1','Directory.ps1','PolicyCopies.ps1','Roles.ps1','Archive.ps1','Export-TrustKit.ps1'){$src='Other'}
   $line+=" | type=$kind category=$($Issue.CategoryInfo.Category) HRESULT=0x$($err.HResult.ToString('X8')) source=$src line=$([int]$Issue.InvocationInfo.ScriptLineNumber)"
   if($err -is [ComponentModel.Win32Exception]){$line+=" win32=$($err.NativeErrorCode)"}
  }
  if($Step -eq 'Run' -and $State -eq 'START'){
   $line+=" | suite=4.7.0 ps=$($PSVersionTable.PSVersion) os=$([Environment]::OSVersion.Version) bits=$([IntPtr]::Size*8) started=$([Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().Ticks)"
  }
  if($Step -eq 'Plan' -and $Profile -in 'Quick','Deep' -and $Mode -in 'Evidence','Quick','Deep' -and $Engine -in 'Auto','ClamAV','Both','Defender' -and $ImageScan -in 'Off','SignQuick','SignDeep','Quick','Deep'){
   $line+=" | profile=$Profile days=$([int]$Days) budgetMiB=$([int]$LogBudgetMB) overrides=$([bool]$ChannelHours) mode=$Mode engine=$Engine images=$ImageScan onlineUpdates=$([bool]$OnlineUpdates)"
  }
  $item=Get-Item -LiteralPath $script:TraceFile -Force -ErrorAction Stop
  if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked log refused.'}
  if($item.Length -gt 2MB -and $State -notin 'END','HANDOFF','RETURN'){
   if(!$script:TraceCapped){
    $script:TraceCapped=$true
    [io.file]::AppendAllText($item.FullName,[datetime]::UtcNow.ToString('o')+' | WARN | Detail limit reached'+[Environment]::NewLine)
   }
   return
  }
  [io.file]::AppendAllText($item.FullName,$line+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
 }catch{
  if(!$script:TraceWarning){Write-Host 'Support logging interrupted. Collection can continue.' -ForegroundColor Yellow;$script:TraceWarning=$true}
 }
}
function Start-RunTrace([switch]$Child,[string]$ResumeId){
 $script:TraceFile=$null
 $script:TraceWarning=$false
 $script:TraceCapped=$false
 $script:TraceClock=[Diagnostics.Stopwatch]::StartNew()
 $script:TraceOwner=$false
 try{
  $dir=Get-TraceFolder
  $id=if($Child){$env:KAVOSH_SUPPORT_RUN}else{$ResumeId}
  if($id -cmatch '^\d{8}T\d{9}Z-[a-f0-9]{32}$' -and [io.file]::Exists("$dir\Kavosh-$id.log")){
   $script:TraceFile="$dir\Kavosh-$id.log"
  }elseif(!$Child){
   $id=[datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')+'-'+[guid]::NewGuid().ToString('N')
   $path="$dir\Kavosh-$id.log"
   [io.file]::Open($path,'CreateNew','Write','None').Dispose()
   $script:TraceFile=$path
   $script:TraceOwner=$true
   Write-RunEvent START Run
  }
  if(!$Child){
   $env:KAVOSH_SUPPORT_RUN=$id
   Write-Host "Support log: $script:TraceFile" -ForegroundColor Cyan
   if($ResumeId){Write-RunEvent START Elevated}
  }
 }catch{if(!$Child){Write-Host 'Support log unavailable. Check local profile permissions and free space.' -ForegroundColor Yellow}}
}
function Show-RunStatus([switch]$Follow){
 $folder=Get-TraceFolder
 $logs=@(Get-ChildItem -LiteralPath $folder -Filter 'Kavosh-*.log' -File|Where-Object {$_.Name -cmatch '^Kavosh-\d{8}T\d{9}Z-[a-f0-9]{32}\.log$' -and !($_.Attributes -band [IO.FileAttributes]::ReparsePoint)}|Sort-Object LastWriteTimeUtc -Descending|Select-Object -First 10)
 Write-Host "Support folder: $folder"
 if(!$logs.Count){Write-Host 'No support logs yet.';return}
 foreach($file in $logs){
  $last=Get-Content -LiteralPath $file.FullName -Tail 1
  $status='No final marker'
  if($last -match '\| END \| Run \| .*exit=(-?\d+)'){
   $status=switch($Matches[1]){'0'{'Finished'}'2'{'Partial'}'3'{'Review'}default{'Failed'}}
  }
  elseif($last -match 'pid=(\d+) '){
   $proc=Get-Process -Id ([int]$Matches[1]) -ErrorAction SilentlyContinue
   if($proc -and $proc.StartTime.ToUniversalTime() -le $file.LastWriteTimeUtc){$status='Possibly active'}
  }
  Write-Host "$status | $($file.Name)"
  $age=[math]::Max(0,[math]::Floor(([datetime]::UtcNow-$file.LastWriteTimeUtc).TotalSeconds))
  Write-Host "  Last activity $age seconds ago. $last"
 }
 $path=$logs[0].FullName
 Write-Host "Latest log: $path"
 Write-Host 'Review before sharing. Only send the relevant .log file. No upload is performed.'
 if($Follow){
  Write-Host 'Following this run. Press Ctrl+C to stop watching.'
  Get-Content -LiteralPath $path -Tail 12 -Wait
 }else{Get-Content -LiteralPath $path -Tail 12}
}
