$sys='HKLM:\SYSTEM\CurrentControlSet'
$cv='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$services=@();$features=@();$apps=@();$def=$null;$fw=@();$hot=@();$rdp=$null;$smb=$null
Snapshot '02_Volatile/Processes' {Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CreationDate,SessionId,HandleCount,WorkingSetSize}
Snapshot '02_Volatile/TCP' {Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess}
Snapshot '02_Volatile/UDP' {Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort,OwningProcess}
Native '02_Volatile/Netstat' 'netstat.exe' @('-ano')
Native '02_Volatile/Interactive' 'quser.exe' @()
Snapshot '02_Volatile/LogonSessions' {Get-CimInstance Win32_LogonSession | Select-Object LogonId,LogonType,AuthenticationPackage,StartTime}
Snapshot '02_Volatile/SMBSessions' {Get-SmbSession | Select-Object ClientComputerName,ClientUserName,NumOpens,SecondsExists,Dialect,SessionId}
Native '02_Volatile/Network' 'ipconfig.exe' @('/all')
Native '02_Volatile/Routes' 'route.exe' @('print')
Native '02_Volatile/Neighbors' 'arp.exe' @('-a')
Native '01_System/Clock' 'w32tm.exe' @('/query','/status')
Native '01_System/Timezone' 'tzutil.exe' @('/g')
Snapshot '01_System/Context' {[pscustomobject]@{Case=$caseId;Company=$brand;ToolVersion=$toolVersion;Mode=$Mode;Engine=$Engine;UTC=$started.ToString('o');LocalTime=(Get-Date).ToString('o');Operator=$principal.Identity.Name;TimeZone=[TimeZoneInfo]::Local.Id;PS=$PSVersionTable.PSVersion.ToString();Days=$Days}}
Snapshot '01_System/OS' {$os | Select-Object Caption,Version,BuildNumber,OSArchitecture,ProductType,InstallDate,LastBootUpTime,LocalDateTime,CurrentTimeZone,FreePhysicalMemory}
Registry '01_System/Build' $cv @('ProductName','EditionID','DisplayVersion','ReleaseId','CurrentBuild','UBR','BuildLabEx','InstallationType')
Snapshot '01_System/Hardware' {Get-CimInstance Win32_ComputerSystem | Select-Object Name,Manufacturer,Model,Domain,DomainRole,PartOfDomain,NumberOfLogicalProcessors,TotalPhysicalMemory,HypervisorPresent}
Snapshot '01_System/BIOS' {Get-CimInstance Win32_BIOS | Select-Object Manufacturer,SerialNumber,SMBIOSBIOSVersion,ReleaseDate}
Snapshot '01_System/Storage' {Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,VolumeName,FileSystem,Size,FreeSpace}
Snapshot '01_System/Disks' {Get-CimInstance Win32_DiskDrive | Select-Object Model,SerialNumber,Size,InterfaceType,Status}
if($os.ProductType -eq 1){
 Snapshot '01_System/Features' {Get-WindowsOptionalFeature -Online | Where-Object State -eq Enabled | Select-Object FeatureName,State}
}else{Snapshot '01_System/Features' {Import-Module ServerManager; $script:features=@(Get-WindowsFeature | Where-Object {$_.Installed} | Select-Object Name,DisplayName,FeatureType);$features}}
Snapshot '05_Software/Services' {$script:services=@(Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,StartName,PathName,ProcessId);$services}
Snapshot '05_Software/Installed' {
 $script:apps=@(foreach($key in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'){
 if(Test-Path -LiteralPath $key){Get-ChildItem -LiteralPath $key | Get-ItemProperty | Where-Object {$_.DisplayName} | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate,InstallLocation,PSChildName}
 });$apps
}
Snapshot '05_Software/Drivers' {Get-CimInstance Win32_SystemDriver | Select-Object Name,PathName,StartMode,State,ServiceType}
Snapshot '05_Software/Startup' {$script:startupApps=@(Get-CimInstance Win32_StartupCommand | Select-Object Name,Location,User,Command);$startupApps}
Snapshot '05_Software/Tasks' {Get-ScheduledTask | ForEach-Object {
 $item=Read-TaskReview $_
 [void]$securityView.Tasks.Add($item)
 $_
} | Select-Object TaskName,TaskPath,State,@{n='Principal';e={$_.Principal.UserId}},@{n='Actions';e={@($_.Actions | Select-Object Execute,Arguments,ClassId,WorkingDirectory)}},@{n='Triggers';e={@($_.Triggers | Select-Object Enabled,StartBoundary,EndBoundary)}}}
$missing=@($securityView.Tasks | Where-Object Error).Count
if($missing){Mark 'Task runtime' PARTIAL ($securityView.Tasks.Count-$missing) "$missing runtime queries failed. See Summary.json."}
Snapshot '05_Software/Hotfixes' {$script:hot=@(Get-HotFix | Select-Object HotFixID,Description,InstalledBy,InstalledOn);$hot}
Snapshot '05_Software/Packages' {Get-WindowsPackage -Online | Select-Object PackageName,PackageState,ReleaseType,InstallTime}
Snapshot '05_Software/RebootIndicators' {[pscustomobject]@{CBS=Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending';WU=Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired';PendingRename=[bool](Get-ItemProperty -LiteralPath "$sys\Control\Session Manager").PendingFileRenameOperations}}
Snapshot '05_Software/UpdateHistory' {
 $session=New-Object -ComObject Microsoft.Update.Session;$search=$session.CreateUpdateSearcher();$search.Online=$false
 $total=$search.GetTotalHistoryCount();if($total){$search.QueryHistory(0,$total) | Select-Object Date,Title,ResultCode,HResult,Operation}
}
if($os.ProductType -ne 2){
 Snapshot '03_Identity/LocalAccounts' {$script:localUsers=@(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Select-Object Name,SID,Disabled,Lockout,PasswordRequired,PasswordExpires);$localUsers}
 Snapshot '03_Identity/LocalGroups' {Get-CimInstance Win32_Group -Filter 'LocalAccount=True' | Select-Object Name,SID,Description}
 foreach($rid in 544,555,580){Snapshot "03_Identity/Group-$rid" {
  $group=Get-CimInstance Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-$rid'"
  if(!$group){throw 'Local group unavailable'}
  $entry=[ADSI]("WinNT://$machine/"+$group.Name+',group')
  foreach($member in $entry.psbase.Invoke('Members')){$member.GetType().InvokeMember('ADsPath','GetProperty',$null,$member,$null)}
 }}
}else{Mark '03_Identity/LocalSAM' SKIP 0 'Domain controller: no ordinary local SAM'}
Snapshot '03_Identity/Profiles' {Get-CimInstance Win32_UserProfile | Select-Object SID,LocalPath,LastUseTime,Loaded,Special}
Native '03_Identity/PasswordPolicy' 'net.exe' @('accounts')
Native '04_Security/AuditPolicy' 'auditpol.exe' @('/get','/category:*','/r')
if($OfflineOnly){Mark '04_Security/ComputerGPO' SKIP 0 'Offline mode uses local Group Policy events without gpresult.'}
else{Native '04_Security/ComputerGPO' 'gpresult.exe' @('/scope','computer','/z')}
Snapshot '04_Security/Firewall' {$script:fw=@(Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,LogBlocked,LogAllowed,LogFileName);$fw}
Native '04_Security/FirewallRules' 'netsh.exe' @('advfirewall','firewall','show','rule','name=all','verbose')
Snapshot '04_Security/Defender' {$script:def=Get-MpComputerStatus | Select-Object AMRunningMode,AMProductVersion,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureVersion,AntivirusSignatureLastUpdated,IsTamperProtected,FullScanEndTime,QuickScanEndTime;$def}
Snapshot '04_Security/Endpoint' {Get-EndpointEvidence $apps $services $def}
Snapshot '04_Security/MicrosoftScannerLogs' {
 foreach($name in 'msert.log','mrt.log'){
  $tool=if($name -eq 'msert.log'){'Microsoft Safety Scanner'}else{'Malicious Software Removal Tool'}
  $file="$env:SystemRoot\debug\$name"
  $time='';$result='Unavailable';$lines=''
  try{
   if(!(Test-Path -LiteralPath $file -PathType Leaf -ErrorAction Stop)){$result='No log'}
   else{
    $info=Get-Item -LiteralPath $file -Force -ErrorAction Stop
    if(($info.Attributes -bor $info.Directory.Attributes) -band [io.fileattributes]::ReparsePoint){throw 'Linked scanner log'}
    $time=$info.LastWriteTimeUtc.ToString('o')
    $tail=@(Get-Content -LiteralPath $file -Tail 120 -ErrorAction Stop)
    $lines=($tail | Where-Object {$_ -match 'result|return code|finished|threat|infect|detect|error|remov|clean|scan started'}|Select-Object -Last 12) -join ' | '
    if(!$lines){$lines=($tail|Select-Object -Last 6) -join ' | '}
    if($lines.Length -gt 2400){$lines=$lines.Substring($lines.Length-2400)}
    $result=if($lines){'Excerpt only'}else{'Empty'}
   }
  }catch{$result='Read failed'}
  [pscustomobject]@{Tool=$tool;Log=$name;ModifiedUTC=$time;State=$result;Detail=$lines}
 }
}
Snapshot '04_Security/Detections' {
 $script:threats=@(Get-MpThreatDetection | Select-Object ThreatID,InitialDetectionTime,ActionSuccess,Resources,ProcessName)
 $threats
}
Snapshot '04_Security/BitLocker' {Get-CimInstance -Namespace 'root/cimv2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume | Select-Object DriveLetter,ProtectionStatus,ConversionStatus,EncryptionMethod}
Snapshot '04_Security/SecureBoot' {Confirm-SecureBootUEFI}
Snapshot '04_Security/TPM' {Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled,TpmActivated,LockedOut}
if([version]$os.Version -ge [version]'10.0'){Snapshot '04_Security/DeviceGuard' {Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard | Select-Object SecurityServicesConfigured,SecurityServicesRunning,VirtualizationBasedSecurityStatus}}
Snapshot '04_Security/SMB' {$script:smb=Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,EnableSMB2Protocol,RequireSecuritySignature,EncryptData,EnableSecuritySignature;$smb}
Snapshot '04_Security/RDP' {$script:rdp=Get-ItemProperty -LiteralPath "$sys\Control\Terminal Server" | Select-Object fDenyTSConnections;$rdp}
Registry '04_Security/RDPListener' "$sys\Control\Terminal Server\WinStations\RDP-Tcp" @('PortNumber','UserAuthentication','SecurityLayer','MinEncryptionLevel')
Registry '04_Security/LSA' "$sys\Control\Lsa" @('RunAsPPL','LmCompatibilityLevel','NoLMHash','RestrictAnonymous','LimitBlankPasswordUse')
Registry '04_Security/UAC' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' @('EnableLUA','ConsentPromptBehaviorAdmin','LocalAccountTokenFilterPolicy','FilterAdministratorToken')
Snapshot '04_Security/PSLogging' {foreach($k in 'ScriptBlockLogging','ModuleLogging','Transcription'){
 $key="HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\$k";if(Test-Path $key){Get-ItemProperty $key | Select-Object PSChildName,EnableScriptBlockLogging,EnableModuleLogging,EnableTranscripting}else{"$k : registry policy not present"}
}}
Snapshot '04_Security/MachineCertificates' {Get-ChildItem Cert:\LocalMachine\My | Select-Object Subject,Issuer,NotBefore,NotAfter,Thumbprint}
if($def -and $def.RealTimeProtectionEnabled -eq $false){Note 'Defender reports real-time protection off. Check third-party protection.'}
foreach($firewallProfile in $fw){if([string]$firewallProfile.Enabled -eq 'False'){Note "Firewall profile disabled: $($firewallProfile.Name)"}}
if($smb.EnableSMB1Protocol){Note 'SMBv1 reported enabled. Validate business need.'}
if($rdp -and $null -ne $rdp.fDenyTSConnections -and $rdp.fDenyTSConnections -eq 0){Note 'RDP allowed by local configuration. Validate NLA, gateway and network controls.'}
if([version]$os.Version -lt [version]'10.0'){Note 'Legacy server release: verify ESU coverage and migration plan.'}
