function Invoke-SystemChecks {
    Write-Title 'Operating system, restart state and caching'
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $ver = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $info = [ordered]@{
        'Computer' = $env:COMPUTERNAME; 'Domain' = $cs.Domain; 'Console user' = $script:TargetUser
        'Windows' = "$($os.Caption) $($ver.DisplayVersion) (build $($os.BuildNumber).$($ver.UBR))"
        'Last boot (reported by Windows)' = $os.LastBootUpTime; 'Model' = "$($cs.Manufacturer) $($cs.Model)"
    }
    foreach ($key in $info.Keys){$script:Data.System[$key]=$info[$key]}
    foreach ($key in $script:Data.System.Keys) { Write-Host "  $key : $($script:Data.System[$key])" }

    $fast = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' 'HiberbootEnabled'
    $boots = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Boot'; Id = 27 } -MaxEvents 30 -ErrorAction SilentlyContinue)
    $names = @{ 0 = 'Full boot (restart or cold start)'; 1 = 'Fast Startup (kernel restored from disk)'; 2 = 'Resume from hibernation' }
    $lastType = $null
    if ($boots.Count) { $lastType = [int]$boots[0].Properties[0].Value }
    $lastFull = $boots | Where-Object { [int]$_.Properties[0].Value -eq 0 } | Select-Object -First 1
    if ($lastFull) { $script:LastFullBoot = $lastFull.TimeCreated; $script:Data.System['Last FULL boot'] = $lastFull.TimeCreated }
    if ($script:Role -ge 2 -and $fast -ne 1) { Add-Check 'Restart' 'Fast Startup' 'SKIP' 'Not enabled for this server.' }
    elseif ($fast -eq 1) {
        Add-Check 'Restart' 'Fast Startup' 'WARN' 'Enabled - "Shut down" does not perform a full boot'
        Add-Finding 'Warning' 'FAST_STARTUP' 'Fast Startup is enabled' 'Shut down + power on restores the old kernel session, so computer startup policy and the computer token may not be rebuilt. "Restart" does perform a full boot.' 'Use Restart (not Shut down), or disable Fast Startup from the repair menu / by GPO.'
    } else { Add-Check 'Restart' 'Fast Startup' 'INFO' 'Disabled or not available' }
    if ($null -ne $lastType) {
        $status = if ($lastType -eq 0) { 'PASS' } else { 'WARN' }
        Add-Check 'Restart' 'Last start type' $status "$($names[$lastType]) at $($boots[0].TimeCreated)"
        if ($lastType -ne 0) { Add-Finding 'Warning' 'NOT_A_FULL_BOOT' 'The last start was not a full boot' "$($names[$lastType]) at $($boots[0].TimeCreated). Last full boot: $(if ($lastFull) { $lastFull.TimeCreated } else { 'not found in the log' })." 'Restart the computer completely (repair menu: full restart).' }
    }

    $pending = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'Component servicing' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update' }
    if (Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations') { $pending += 'Pending file operations' }
    if ($pending.Count) {
        Add-Check 'Restart' 'Pending restart' 'WARN' ($pending -join ', ')
        Add-Finding 'Info' 'PENDING_REBOOT' 'Windows is waiting for a restart' ($pending -join ', ') 'Restart the computer.'
    } else { Add-Check 'Restart' 'Pending restart' 'PASS' 'None' }

    $wait = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon' 'SyncForegroundPolicy'
    if ($wait -eq 1) { Add-Check 'Policy engine' 'Always wait for the network at startup and logon' 'PASS' 'Enabled' }
    else { Add-Check 'Policy engine' 'Always wait for the network at startup and logon' 'WARN' 'Not enabled (Fast Logon Optimization applies some settings only after a later logon)' }

    $loopback = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'UserPolicyMode'
    Add-Check 'Policy engine' 'Loopback processing' 'INFO' $(if ($loopback -eq 1) { 'Merge' } elseif ($loopback -eq 2) { 'Replace' } else { 'Not configured' })
    Add-Check 'Policy engine' 'Cached domain logons allowed' 'INFO' (Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount')

    Write-Title 'Services'
    foreach ($name in 'gpsvc', 'Netlogon', 'W32Time', 'LanmanWorkstation', 'Dnscache', 'NlaSvc') {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $svc) { Add-CoverageGap 'Services' $name 'Service unavailable.'; continue }
        $needed = $name -notin 'W32Time', 'NlaSvc' -and ($name -ne 'Netlogon' -or $cs.PartOfDomain)   # trigger-started (or replaced on new builds): stopped is legitimate
        if ($svc.Status -ne 'Running' -and -not $needed) {Add-Check 'Services' $name 'INFO' "$($svc.Status), verify trigger and role";continue}
        if ($svc.Status -eq 'Running') { Add-Check 'Services' $name 'PASS' "$($svc.Status)" }
        else {
            Add-Check 'Services' $name 'FAIL' "$($svc.Status)"
            Add-Finding 'Critical' 'SERVICE_STOPPED' 'A required service is not running' $name "Check the expected $name start mode for this operating system, service dependencies and recent events."
        }
    }
}

function Add-ResourceSnapshot($Computer,$OS,$Disks) {
    $free=$null
    if($OS.TotalVisibleMemorySize){$free=[math]::Round(100*$OS.FreePhysicalMemory/$OS.TotalVisibleMemorySize,1)}
    $state=if($null -eq $free){'UNKNOWN'}elseif($free -le 5){'WARN'}else{'INFO'}
    Add-Row Resources ([ordered]@{Host=$Computer;Windows=$OS.Caption;Build=$OS.BuildNumber;LastBootUtc=Get-UtcString $OS.LastBootUpTime;MemoryGB=[math]::Round($OS.TotalVisibleMemorySize/1MB,1);FreeMemoryPct=$free;Status=$state})
    if($state -eq 'WARN'){Add-Finding Warning MEMORY_PRESSURE 'Low available memory at capture time' "$Computer / $free% available." 'Check sustained memory pressure and paging before drawing conclusions.'}
    foreach($d in $Disks){
        if(-not $d.Size){continue}
        $pc=[math]::Round(100*$d.FreeSpace/$d.Size,1); $gb=[math]::Round($d.FreeSpace/1GB,2)
        $state=if($gb -lt 1 -and $pc -lt 5){'FAIL'}elseif($gb -lt 10 -and $pc -lt 12){'WARN'}else{'PASS'}
        Add-Row Volumes ([ordered]@{Host=$Computer;Drive=$d.DeviceID;FileSystem=$d.FileSystem;SizeGB=[math]::Round($d.Size/1GB,2);FreeGB=$gb;FreePct=$pc;Status=$state})
        if($state -ne 'PASS'){Add-Finding Warning LOW_SPACE 'A volume is low on free space' "$Computer / $($d.DeviceID) / $gb GB ($pc%) free." 'Check growth and volume capacity. On domain controllers review database, log and SYSVOL volumes.'}
    }
}

function Read-HostHealth {
    $os=Get-CimInstance Win32_OperatingSystem
    Add-ResourceSnapshot $env:COMPUTERNAME $os @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')
    $cpu=@(Get-CimInstance Win32_Processor)
    $sample=$cpu|Measure-Object -Property LoadPercentage -Average
    Add-Check Resources 'CPU load sample' INFO "$($sample.Average)% across $($cpu.Count) processor packages."
    $tz=[TimeZoneInfo]::Local
    $script:Data.System['Time zone']=$tz.Id
    $script:Data.System['Architecture']=$os.OSArchitecture
    $last=@(Get-CimInstance Win32_QuickFixEngineering -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 12)
    foreach($q in $last){Add-Row Updates ([ordered]@{Update=$q.HotFixID;Type=$q.Description;InstalledUtc=Get-UtcString $q.InstalledOn})}
    if(-not $last.Count){Add-CoverageGap 'Servicing' 'Hotfix inventory' 'No QFE records available.'}
    else{Add-Check Servicing 'Recent hotfix inventory' INFO 'Local QFE records only. Patch compliance is not inferred.'}
    $profiles=@(Get-CimInstance Win32_UserProfile -Filter 'Loaded=True AND Special=False' -ErrorAction SilentlyContinue)
    foreach($profile in $profiles){
        $flags=@(if($profile.Status -band 1){'Temporary'};if($profile.Status -band 2){'Roaming'};if($profile.Status -band 4){'Mandatory'};if($profile.Status -band 8){'Corrupted'})
        $state=if($profile.Status -band 9){'WARN'}else{'INFO'}
        Add-Check Profile $profile.LocalPath $state "$(if($flags.Count){$flags -join ', '}else{'Loaded'})"
        if($state -eq 'WARN'){Add-Finding Warning PROFILE_STATE 'A temporary or corrupted profile is loaded' $profile.LocalPath 'Review User Profile Service events and free space. Confirm the affected session.'}
    }
    foreach($svc in @(Get-CimInstance Win32_Service -Filter "Name='ProfSvc' OR Name='Winmgmt' OR Name='LanmanServer' OR Name='MpsSvc' OR Name='EventLog' OR Name='Schedule' OR Name='BITS' OR Name='wuauserv' OR Name='CryptSvc' OR Name='Dhcp' OR Name='RpcSs' OR Name='NlaSvc' OR Name='gpsvc' OR Name='Netlogon' OR Name='W32Time' OR Name='Dnscache' OR Name='LanmanWorkstation'")){
        $status=if($svc.State -eq 'Running'){'PASS'}elseif($svc.Name -in 'EventLog','Winmgmt','RpcSs','ProfSvc','Schedule'){'WARN'}else{'INFO'}
        Add-Row Services ([ordered]@{Host=$env:COMPUTERNAME;Service=$svc.Name;State=$svc.State;Start=$svc.StartMode;Status=$status})
        if($status -eq 'WARN'){Add-Check Services $svc.Name WARN "$($svc.State), $($svc.StartMode)"}
    }
    if($script:Role -ge 2){
        $roles=@(Get-CimInstance Win32_ServerFeature -Filter 'ParentID=0' -ErrorAction SilentlyContinue | ForEach-Object Name)
        Add-Check 'Server' 'Installed top-level roles and features' $(if($roles.Count){'INFO'}else{'UNKNOWN'}) ($roles -join ', ')
    }
}

function Read-SessionHealth {
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $script:Data.System['Process identity']=$identity.Name
    if($script:TargetUser -ne $identity.Name -or (Test-IsAdmin)){
        Add-Check Session 'Resource visibility' INFO 'Mapped resources below belong to this process token. The desktop user or a non-elevated session may see different mappings.'
    }
    try{
        $maps=@(Get-CimInstance Win32_NetworkConnection -ErrorAction Stop)
        foreach($m in $maps){
            Add-Row SessionDrives ([ordered]@{Letter=$m.LocalName;Remote=$m.RemoteName;State=$m.ConnectionState;Persistent=$m.Persistent;Scope='Process session'})
        }
        Add-Check SMB 'Network connections' INFO "$($maps.Count) visible in this process session."
    } catch {Add-CoverageGap SMB 'Network connections' (Get-BriefError $_)}
    if(Get-Command Get-SmbConnection -ErrorAction SilentlyContinue){
        try {
            $smb=@(Get-SmbConnection -ErrorAction Stop)
            foreach($c in $smb){Add-Check SMB "$($c.ServerName)\$($c.ShareName)" INFO "Negotiated dialect $($c.Dialect). Open handles: $($c.NumOpens)."}
        }catch{Add-CoverageGap SMB 'SMB session metadata' (Get-BriefError $_)}
    }
    try {
        $certs=@(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\My' -ErrorAction Stop)
        foreach($cert in $certs){
            $days=[math]::Floor(($cert.NotAfter-(Get-Date)).TotalDays)
            $purpose=($cert.EnhancedKeyUsageList | ForEach-Object FriendlyName) -join ', '
            $status=if($days -le 30 -or $cert.NotBefore -gt (Get-Date)){'WARN'}else{'INFO'}
            Add-Row Certificates ([ordered]@{Subject=$cert.Subject;Issuer=$cert.Issuer;Usage=$purpose;ExpiresUtc=Get-UtcString $cert.NotAfter;DaysLeft=$days;Status=$status})
        }
        Add-Check Certificates 'Local machine personal store' INFO "$($certs.Count) certificates. Date checks only. Check actual bindings before renewal."
    }catch{Add-CoverageGap Certificates 'Local machine store' (Get-BriefError $_)}
    if(Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue){
        try{foreach($fp in Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop){Add-Check Firewall $fp.Name INFO "Enabled: $($fp.Enabled). Inbound default: $($fp.DefaultInboundAction). Outbound default: $($fp.DefaultOutboundAction)."}}
        catch{Add-CoverageGap Firewall 'Effective profiles' (Get-BriefError $_)}
    }
    if(Test-Path -LiteralPath (Join-Path ([Environment]::SystemDirectory) 'dsregcmd.exe')){
        try {
            $registration=Invoke-Utility 'dsregcmd.exe' @('/status') 25
            $lines=@($registration.Text -split '\r?\n' | Where-Object {$_ -match '^\s*(AzureAdJoined|EnterpriseJoined|DomainJoined|DeviceAuthStatus|WorkplaceJoined|AzureAdPrt)\s*:'} | ForEach-Object {$_.Trim()})
            if($lines.Count){Add-Check Identity 'Device registration in process context' INFO ($lines -join ' | ')}
            else{Add-CoverageGap Identity 'Device registration' "No supported fields. Exit $($registration.Code)."}
        }catch{Add-CoverageGap Identity 'Device registration' (Get-BriefError $_)}
    }
}

function Read-NetworkHealth {
    $domain=$script:ComputerSystem.Domain
    $profiles=@(Get-NetConnectionProfile -ErrorAction SilentlyContinue)
    $adapters=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True')
    $resolvers=@()
    foreach($a in $adapters){
        $p=@($profiles|Where-Object InterfaceIndex -eq $a.InterfaceIndex)
        $dns=@($a.DNSServerSearchOrder|Where-Object {$_})
        $resolvers+=$dns
        $apipa=@($a.IPAddress|Where-Object {$_ -like '169.254.*'})
        Add-Row Interfaces ([ordered]@{Index=$a.InterfaceIndex;Adapter=$a.Description;Profile=$p.NetworkCategory -join ', ';IP=$a.IPAddress -join ', ';Gateway=$a.DefaultIPGateway -join ', ';DHCP=$a.DHCPEnabled;DNS=$dns -join ', ';Suffix=$a.DNSDomain;Status=$(if($apipa.Count){'WARN'}else{'INFO'})})
    }
    $script:Data.System['DNS suffix search list']=(@($adapters|ForEach-Object DNSDomainSuffixSearchOrder|Where-Object {$_}|Sort-Object -Unique) -join ', ')
    if(-not $script:ComputerSystem.PartOfDomain){return}
    if(-not $profiles.Count){Add-CoverageGap Network 'Network profile' 'No active connection profile returned.'}
    elseif(@($profiles|Where-Object NetworkCategory -eq DomainAuthenticated).Count){Add-Check Network 'Network profile' PASS 'At least one domain-authenticated connection.'}
    else{Add-Finding Warning NOT_DOMAIN_PROFILE 'No domain-authenticated network profile' (($profiles|ForEach-Object {"$($_.InterfaceAlias)=$($_.NetworkCategory)"}) -join ', ') 'Confirm the active adapter, domain DNS, VPN timing and domain firewall profile.'}
    foreach($rr in "_ldap._tcp.dc._msdcs.$domain","_kerberos._tcp.$domain","_ldap._tcp.pdc._msdcs.$domain"){
        try{
            $answers=@(Resolve-DnsName -Type SRV $rr -DnsOnly -QuickTimeout -ErrorAction Stop|Where-Object NameTarget)
            if(-not $answers.Count){throw 'No SRV target returned.'}
            Add-Check DNS $rr PASS (($answers.NameTarget|Sort-Object -Unique) -join ', ')
        }catch{Add-Check DNS $rr FAIL (Get-BriefError $_);Add-Finding Warning DNS_SRV 'A domain locator lookup failed' $rr 'Verify active DNS servers, record registration and DNS suffix routing.'}
    }
    $resolvers=@($resolvers|Sort-Object -Unique)
    if(-not $resolvers.Count){Add-CoverageGap DNS 'Adapter resolvers' 'No active DNS server list.'}
    foreach($resolver in $resolvers){
        try {
            $ans=@(Resolve-DnsName -Type SRV "_ldap._tcp.dc._msdcs.$domain" -Server $resolver -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object NameTarget)
            if(-not $ans.Count){throw 'No domain locator records.'}
            Add-Check DNS "Resolver $resolver" PASS (($ans.NameTarget|Sort-Object -Unique) -join ', ')
        }catch{Add-Check DNS "Resolver $resolver" WARN (Get-BriefError $_);Add-Finding Warning DNS_RESOLVER 'A configured resolver did not return domain locators' $resolver 'Check the interface, VPN, split DNS, routing and forwarders before changing server addresses.'}
    }
    try{
        $records=@(Resolve-DnsName "$env:COMPUTERNAME.$domain" -Type A -DnsOnly -QuickTimeout -ErrorAction Stop|Where-Object IPAddress)
        $local=@($adapters|ForEach-Object IPAddress)
        $matchesLocal=@($records.IPAddress|Where-Object {$_ -in $local})
        Add-Check DNS 'Host A record' $(if($matchesLocal.Count){'PASS'}else{'WARN'}) "A: $($records.IPAddress -join ', '). Compare with the active adapters, NAT and VPN."
    }catch{Add-CoverageGap DNS 'Host A record' (Get-BriefError $_)}
}

function Read-DomainTrust {
    $domain=$script:ComputerSystem.Domain
    foreach($part in '/dsgetsite',"/dsgetdc:$domain"){
        try{
            $result=Invoke-Utility 'nltest.exe' @($part)
            $outcome=if($result.Code -eq 0){'PASS'}else{'WARN'}
            Add-Check Locator $part $outcome "Exit $($result.Code). $($result.Text)"
        }catch{Add-CoverageGap Locator $part (Get-BriefError $_)}
    }
    foreach($query in '/source','/status'){
        try {
            $r=Invoke-Utility 'w32tm.exe' @('/query',$query)
            Add-Check Time $query $(if($r.Code -eq 0){'INFO'}else{'UNKNOWN'}) "Exit $($r.Code). $($r.Text)"
        }catch{Add-CoverageGap Time $query (Get-BriefError $_)}
    }
    if($null -eq $script:Role){Add-CoverageGap Trust 'Member secure channel' 'Host role is unknown.'}
    elseif($script:OnDC){Add-Check Trust 'Member secure channel' SKIP 'Domain controller. Review Netlogon, replication and DCDiag instead.'}
    elseif(-not (Test-IsAdmin)){Add-CoverageGap Trust 'Member secure channel' 'Elevation required.'}
    else{
        try{
            $result=Invoke-Utility 'nltest.exe' @("/sc_query:$domain")
            Add-Check Trust 'Last Netlogon channel status' $(if($result.Code -eq 0){'INFO'}else{'WARN'}) $result.Text
        } catch {Add-CoverageGap Trust 'Last Netlogon channel status' (Get-BriefError $_)}
        try{
            $healthy=Test-ComputerSecureChannel -ErrorAction Stop
            Add-Check Trust 'Member secure channel' $(if($healthy){'PASS'}else{'FAIL'}) "Test-ComputerSecureChannel returned $healthy"
            if(-not $healthy){Add-Finding Critical SECURE_CHANNEL 'Secure channel validation failed' $domain 'Verify the active DC, time, DNS and machine account across controllers before attempting a repair.'}
        }catch{Add-CoverageGap Trust 'Member secure channel' (Get-BriefError $_)}
    }
}

function Read-LocalEvents {
    $since=(Get-Date).AddDays(-$EventDays)
    $logs=[ordered]@{
        'System'='GroupPolicy|NETLOGON|Time-Service|Kerberos|LsaSrv|DNS Client|Schannel|Ntfs|^disk$|Tcpip|DHCP|NlaSvc|DistributedCOM|WHEA-Logger'
        'Application'='Group Policy|User Profile|Folder Redirection|CertificateServices|Application Error|Windows Error Reporting'
        'Microsoft-Windows-GroupPolicy/Operational'='.'
        'Microsoft-Windows-SMBClient/Connectivity'='.'
        'Microsoft-Windows-User Profile Service/Operational'='.'
        'Microsoft-Windows-WindowsUpdateClient/Operational'='.'
        'Microsoft-Windows-DNS-Client/Operational'='.'
        'Microsoft-Windows-TaskScheduler/Operational'='.'
        'Microsoft-Windows-User Device Registration/Admin'='.'
    }
    foreach($log in $logs.Keys){
        $status='READ';$detail='';$hits=@()
        try {
            $meta=Get-WinEvent -ListLog $log -ErrorAction Stop
            if(-not $meta.IsEnabled){$status='SKIP';$detail='Channel disabled.'}
            else {
                $cap=if($log -in 'System','Application'){3000}else{301}
                $sourceEvents=@(Get-WinEvent -FilterHashtable @{LogName=$log;StartTime=$since;Level=1,2,3} -MaxEvents $cap -ErrorAction Stop)
                $hits=@($sourceEvents | Where-Object {$_.ProviderName -match $logs[$log]} | Select-Object -First 300)
                if($sourceEvents.Count -eq $cap -or $hits.Count -eq 300){$detail="Bounded sample. Up to $cap recent events inspected, 300 retained.";$status='PARTIAL'}
            }
        } catch {
            if($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound'){
                $status='UNKNOWN';$detail=Get-BriefError $_
                Add-CoverageGap 'Local event log' $log $detail
            }
        }
        foreach($e in $hits){
            Add-Row Events ([ordered]@{Time=Get-UtcString $e.TimeCreated;Log=$log;Source=$e.ProviderName;Id=$e.Id;Level=$e.LevelDisplayName;Activity=$e.ActivityId;Message=$e.Message})
        }
        Add-Row EventLogs ([ordered]@{Host=$env:COMPUTERNAME;Log=$log;Status=$status;Records=$hits.Count;Detail=$detail})
    }
    $trace=Join-Path $env:ProgramData 'GroupPolicy\Preference\Trace'
    if(Test-Path -LiteralPath $trace){
        Get-ChildItem -LiteralPath $trace -File -Filter '*.log' -ErrorAction SilentlyContinue | Copy-Item -Destination $script:ReportDir -ErrorAction SilentlyContinue
    }
}

function Summarize-Events {
    $rules=@{
        1085=@('GroupPolicy','Group Policy extension processing failed','Check the extension named in the event and the Group Policy operational log at the same time.')
        5719=@('NETLOGON','Netlogon could not locate a controller','Correlate with boot, VPN, network readiness, DNS and DC availability.')
        1129=@('GroupPolicy','Policy processing lost domain connectivity','Compare policy timestamps with network readiness and DC discovery.')
        1058=@('GroupPolicy','A policy file could not be read','Check the named policy path on the relevant DC and compare SYSVOL versions.')
        1030=@('GroupPolicy','Policy enumeration failed','Review DC discovery and access to the named policy.')
        1055=@('GroupPolicy','Computer name resolution failed','Check host registration and domain DNS.')
        1053=@('GroupPolicy','User name resolution failed','Compare account identity and Global Catalog availability.')
        4098=@('Group Policy','A preference item reported a failure','Check the named item, user context and error code.')
        1014=@('DNS.Client','DNS resolution timed out','Check resolver reachability and interface selection.')
        3210=@('NETLOGON','Netlogon authentication failed','Compare machine account and trust state on the named DC.')
        1508=@('User Profile','Windows could not load a registry profile','Check profile access, storage and locks.')
        1511=@('User Profile','A temporary profile was used','Check profile permissions and local free space.')
        36=@('Time-Service','Time synchronization was lost','Check the time source, latest sync and offset to each DC.')
        7=@('^disk$','A storage device reported a bad block','Review storage health and confirm usable backups.')
        55=@('Ntfs','A file system error was recorded','Review storage events and arrange controlled maintenance.')
    }
    foreach($batch in @($script:Data.Events|Group-Object -Property Source,Id)){
        $sample=$batch.Group|Sort-Object Time -Descending|Select-Object -First 1
        $id=[int]$sample.Id; $rule=$rules[$id]
        $what=if($rule -and $sample.Source -match $rule[0]){$rule[1]}else{'Review source events'}
        Add-Row EventSummary ([ordered]@{Source=$sample.Source;Id=$id;Occurrences=$batch.Count;LatestUtc=$sample.Time;Observation=$what})
        if($rule -and $sample.Source -match $rule[0]){
            $extra=''
            if($id -eq 1085){
                $exts=@($batch.Group|ForEach-Object {if($_.Message -match 'apply the Group Policy (.+?) settings\.'){$Matches[1]}}|Group-Object|ForEach-Object {"$($_.Name) ($($_.Count))"})
                if($exts.Count){$extra=' Extensions: '+($exts -join ', ')}
            }
            Add-Finding Warning "EVENT_$id" $what "$($sample.Source) / $($batch.Count) recorded, latest $($sample.Time).$extra" $rule[2]
        }
    }
}

function Read-PlatformReadiness {
    foreach($item in 'gpresult.exe','nltest.exe','w32tm.exe','dcdiag.exe'){
        $exists=Test-Path -LiteralPath (Join-Path ([Environment]::SystemDirectory) $item) -PathType Leaf
        $result=if($exists){'INFO'}elseif($item -eq 'dcdiag.exe'){'SKIP'}else{'UNKNOWN'}
        $detail=if($exists){'Available in the Windows system directory.'}elseif($item -eq 'dcdiag.exe'){'Optional RSAT diagnostic absent. Built-in directory and replication checks remain available.'}else{'Windows utility unavailable. Related checks may be partial.'}
        Add-Check Dependencies $item $result $detail
    }
    if(-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem){
        Add-Finding Warning WOW64 'Process architecture can affect registry and system file visibility' '32-bit process on 64-bit Windows.' 'Use the supplied launcher or the native Windows PowerShell executable.'
    }
    $script:Data.System['Installed components policy']='Local Windows components only. No installation or download during diagnosis.'
    $system=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec $TimeoutSeconds
    if([int]$system.BuildNumber -lt 10240 -or ($system.ProductType -ne 1 -and [int]$system.BuildNumber -lt 14393)){
        Add-Check Dependencies 'Operating system' WARN 'Outside the intended Windows 10 or Windows Server 2016 and later range.'
    }
    foreach($serviceName in 'Winmgmt','EventLog'){
        $service=Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if(-not $service -or $service.Status -ne 'Running'){Add-CoverageGap Dependencies $serviceName 'A built-in information provider is unavailable.'}
    }
}

function Read-WindowsReliability {
    try {
        $devices=@(Get-CimInstance Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0' -OperationTimeoutSec $TimeoutSeconds | Where-Object {$_.ConfigManagerErrorCode -notin 22,24,45})
        Add-Check Devices 'Device Manager' $(if($devices.Count){'WARN'}else{'PASS'}) "$($devices.Count) devices with reported problems, excluding disabled or absent devices."
        foreach($dev in @($devices | Select-Object -First 30)){Add-Check Devices $dev.Name WARN "Configuration Manager code $($dev.ConfigManagerErrorCode). Class $($dev.PNPClass)."}
    }catch{Add-CoverageGap Devices 'Device Manager' (Get-BriefError $_)}
    try {
        $state=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec $TimeoutSeconds
        $script:Data.System['Physical memory GB']=[math]::Round($state.TotalPhysicalMemory/1GB,1)
        $memory=@(Get-CimInstance Win32_PageFileUsage -OperationTimeoutSec $TimeoutSeconds)
        foreach($page in $memory){Add-Check Resources $page.Name INFO "Allocated $($page.AllocatedBaseSize) MB. Current $($page.CurrentUsage) MB. Peak $($page.PeakUsage) MB."}
    }catch{Add-CoverageGap Resources 'Paging and memory' (Get-BriefError $_)}
    if(Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue){
        try {
            $disks=@(Get-PhysicalDisk -ErrorAction Stop)
            foreach($disk in $disks){Add-Check Storage "Physical disk $($disk.DeviceId)" $(if($disk.HealthStatus -eq 'Healthy'){'PASS'}elseif($disk.HealthStatus -in 'Warning','Unhealthy'){'WARN'}else{'UNKNOWN'}) "$($disk.HealthStatus). $($disk.OperationalStatus -join ', '). Provider-reported health."}
        }catch{Add-CoverageGap Storage 'Physical disk provider' (Get-BriefError $_)}
    }
    if(Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue){
        try {
            $av=Get-MpComputerStatus -ErrorAction Stop
            $age=$av.AntivirusSignatureAge
            $status=if($av.AntivirusEnabled -and $age -gt 7){'WARN'}else{'INFO'}
            Add-Check Protection 'Microsoft Defender status' $status "Mode: $($av.AMRunningMode). Real-time protection: $($av.RealTimeProtectionEnabled). Signature age: $age days. Other providers may be active."
        }catch{Add-CoverageGap Protection 'Microsoft Defender status' (Get-BriefError $_)}
    }else{Add-Check Protection 'Microsoft Defender status' SKIP 'Optional provider unavailable. No conclusion about other providers.'}
    try {
        $policy=Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' UseWUServer
        Add-Check Servicing 'Managed update source' INFO $(if($policy -eq 1){'Managed WSUS policy present.'}else{'No enabled UseWUServer policy observed. Other update management can apply.'})
        $pending=Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' ComputerName
        if($pending -and $pending -ne $env:COMPUTERNAME){
            Add-Finding Warning RENAME_PENDING 'Computer name differs from the active name' "$env:COMPUTERNAME -> $pending" 'Confirm the planned rename and domain computer account before policy troubleshooting.'
        }
    }catch{Add-CoverageGap Servicing 'Windows configuration' (Get-BriefError $_)}
}
