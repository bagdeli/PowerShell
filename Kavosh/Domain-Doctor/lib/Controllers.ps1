# Status is directional. An inbound neighbor has a source, a destination and a naming context.
function Get-ReplicationState($Result,$Failures,$LastSuccess,[datetime]$Now,[int]$Limit) {
    if($null -eq $Result -or $null -eq $Failures){return 'UNKNOWN'}
    if([int]$Result -ne 0 -or [int]$Failures -gt 0){return 'FAIL'}
    if(-not $LastSuccess -or ([datetime]$LastSuccess).Year -lt 1700){return 'UNKNOWN'}
    $age=($Now.ToUniversalTime()-([datetime]$LastSuccess).ToUniversalTime()).TotalMinutes
    if($age -lt -5){return 'UNKNOWN'}
    if($age -gt $Limit){return 'WARN'}
    return 'PASS'
}

function Read-InboundReplication($Server,$Set,$Record) {
    $controller=$null
    try {
        $controller=[DirectoryServices.ActiveDirectory.DomainController]::GetDomainController((New-DirectoryContext DirectoryServer $Server))
        $Record.Site=$controller.SiteName
        try {
            $roles=@($controller.Roles | ForEach-Object {$_.ToString()})
            $Record.FSMO=if($roles.Count){$roles -join ', '}else{'None'}
            foreach($role in $roles){Add-Row Roles ([ordered]@{Domain=$Set.Domain;DC=$Server;Role=$role})}
        }catch{Add-CoverageGap 'FSMO' $Server (Get-BriefError $_)}
        try {
            $Record.Queue=$controller.GetReplicationOperationInformation().PendingOperations.Count
            if($Record.Queue -gt 0){Add-Check Replication "Pending on $Server" INFO "$($Record.Queue) operations at capture time. A nonempty queue alone is not a failure."}
        }catch{Add-CoverageGap Replication "Queue on $Server" (Get-BriefError $_)}
        try {
            $failures=@($controller.GetReplicationConnectionFailures())
            $Record.ConnectionFailures=$failures.Count
            foreach($f in $failures){
                Add-Row DirectoryHealth ([ordered]@{DC=$Server;Component='Connection';Status='FAIL';Evidence="$($f.SourceServer) | $($f.LastErrorCode) | $($f.LastErrorMessage) | consecutive: $($f.ConsecutiveFailureCount)";TimeUtc=Get-UtcString $f.FirstFailureTime})
                Add-Finding Warning CONNECTION_FAILURE 'A controller reported a replication connection failure' "$($f.SourceServer) -> $Server, code $($f.LastErrorCode)" 'Check the reported source, network, DNS and the destination Directory Service log.'
            }
        }catch{Add-CoverageGap Replication "Connection failures on $Server" (Get-BriefError $_)}
        $links=@($controller.GetAllReplicationNeighbors())
        $bad=0; $old=0; $missing=0; $domainPaths=0
        foreach($n in $links){
            $src=$null
            try{$src=$n.SourceServer}catch{}
            $state=Get-ReplicationState $n.LastSyncResult $n.ConsecutiveFailureCount $n.LastSuccessfulSync (Get-Date) $MaxReplicationMinutes
            if(-not $src){$src='Unresolved source';if($state -ne 'FAIL'){$state='UNKNOWN'}}
            if($n.PartitionName -eq $Set.DomainDn){$domainPaths++}
            switch($state){'FAIL'{$bad++} 'WARN'{$old++} 'UNKNOWN'{$missing++}}
            $success=Get-UtcString $n.LastSuccessfulSync
            $age=if($success){[math]::Round(((Get-Date).ToUniversalTime()-$n.LastSuccessfulSync.ToUniversalTime()).TotalMinutes,1)}
            Add-Row Replication ([ordered]@{Source=$src;Destination=$Server;Partition=$n.PartitionName;Status=$state;LastSuccessUtc=$success;AgeMinutes=$age;AttemptUtc=Get-UtcString $n.LastAttemptedSync;Failures=$n.ConsecutiveFailureCount;Code=$n.LastSyncResult;Message=$n.LastSyncMessage})
        }
        $Record.Inbound=$links.Count
        $Record.Replication=if($bad){'FAIL'}elseif($missing){'UNKNOWN'}elseif($old){'WARN'}elseif(-not $domainPaths -and $Set.DCs.Count -gt 1){'WARN'}elseif(-not $links.Count){'SINGLE'}else{'PASS'}
        if($bad){Add-Finding Critical REPLICATION_ERROR 'Inbound replication returned an error' "$Server reports $bad failed partner and partition pairs." 'Check the source, destination, naming context and result code in Replication. Review DNS, time and the Directory Service log for this pair.'}
        if($old){Add-Finding Warning REPLICATION_AGE 'Last successful replication exceeds the review threshold' "$Server has $old pairs older than $MaxReplicationMinutes minutes." 'Compare with site-link schedules, maintenance and recent successful attempts before diagnosing a fault.'}
        if($missing){Add-CoverageGap Replication "Metadata on $Server" "$missing relationships have incomplete or inconsistent evidence."}
        if(-not $domainPaths -and $Set.DCs.Count -gt 1){
            Add-Finding Warning NO_DOMAIN_NEIGHBOR 'No inbound neighbor reported for the domain partition' "$Server / $($Set.DomainDn)" 'Verify this controller and the intended site topology. A full mesh is not required.'
        }
    }catch{Add-CoverageGap Replication "Inbound on $Server" (Get-BriefError $_);$Record.Replication='UNKNOWN'}
    finally{if($controller){$controller.Dispose()}}
}

function Summarize-Replication($Set){
    $rows=@($script:Data.Controllers | Where-Object Domain -eq $Set.Domain)
    $known=@($rows | Where-Object {$_.Replication -in 'PASS','FAIL','WARN','SINGLE'})
    $unread=$Set.DCs.Count-$known.Count
    $state=if('FAIL' -in $rows.Replication){'FAIL'}elseif($unread -or -not $Set.Inventory){'UNKNOWN'}elseif('WARN' -in $rows.Replication){'WARN'}elseif($Set.DCs.Count -lt 2){'INFO'}else{'PASS'}
    Add-Check Replication "$($Set.Domain) / inbound evidence" $state "$($known.Count) of $($Set.DCs.Count) DCs with usable neighbor metadata. Age threshold: $MaxReplicationMinutes minutes."
    if($Set.DCs.Count -lt 2 -or $unread -or -not $Set.Inventory){return}
    # Transitive reachability in the observed domain partition, excluding read-only origins.
    $sources=@($rows | Where-Object {$_.Mode -eq 'Writable'} | ForEach-Object DC)
    if(-not $sources.Count -or 'Unknown' -in $rows.Mode){Add-CoverageGap Topology $Set.Domain 'Cannot reliably identify writable sources.';return}
    $links=@($script:Data.Replication | Where-Object {$_.Partition -eq $Set.DomainDn -and $_.Source -in $Set.DCs -and $_.Destination -in $Set.DCs})
    $lost=0
    foreach($src in $sources){
        $reached=@{$src=$true}
        do {
            $prev=$reached.Count
            foreach($edge in $links){if($reached[$edge.Source]){$reached[$edge.Destination]=$true}}
        }while($reached.Count -gt $prev)
        $gap=@($Set.DCs|Where-Object {-not $reached[$_]})
        if($gap.Count){$lost++;Add-Finding Warning TOPOLOGY_GAP 'No observed path through inbound partners' "$src to $($gap -join ', ') for $($Set.DomainDn)." 'Confirm site links, KCC configuration, aliases and controller retirement. This test checks known paths, not live delivery.'}
    }
    Add-Check Topology "$($Set.Domain) / transitive paths" $(if($lost){'WARN'}else{'PASS'}) "$($sources.Count) writable sources. $lost with missing paths in the observed topology. Link freshness is assessed separately."
}

function Read-RemoteHealth($Server){
    if($SkipRemoteHealth){Add-Check 'DC telemetry' $Server SKIP 'Remote services, resources, DFSR state and logs omitted by request.';return}
    $remote=$null
    try{
        $opts=New-CimSessionOption -Protocol Dcom
        $p=@{ComputerName=$Server;SessionOption=$opts;OperationTimeoutSec=$TimeoutSeconds;ErrorAction='Stop'}
        if($script:Cred){$p.Credential=$script:Cred}
        $remote=New-CimSession @p
        $get=@{CimSession=$remote;OperationTimeoutSec=$TimeoutSeconds;ErrorAction='Stop'}
        $os=Get-CimInstance @get -ClassName Win32_OperatingSystem
        $disks=@(Get-CimInstance @get -ClassName Win32_LogicalDisk -Filter 'DriveType=3')
        Add-ResourceSnapshot $Server $os $disks
        $services=@(Get-CimInstance @get -ClassName Win32_Service -Filter "Name='NTDS' OR Name='Kdc' OR Name='Netlogon' OR Name='W32Time' OR Name='DFSR' OR Name='DNS' OR Name='ADWS' OR Name='LanmanServer' OR Name='NtFrs'")
        foreach($svcName in 'NTDS','Kdc','Netlogon','W32Time','DFSR','DNS','ADWS','LanmanServer','NtFrs'){
            $svc=$services|Where-Object Name -eq $svcName|Select-Object -First 1
            $required=$svcName -in 'NTDS','Kdc','Netlogon','W32Time','LanmanServer'
            if(-not $svc -and -not $required){continue}
            $state=if(-not $svc){'UNKNOWN'}elseif($svc.State -eq 'Running'){'PASS'}elseif($required){'FAIL'}elseif($svc.StartMode -eq 'Disabled'){'INFO'}else{'WARN'}
            Add-Row Services ([ordered]@{Host=$Server;Service=$svcName;State=$svc.State;Start=$svc.StartMode;Status=$state})
            if($state -in 'WARN','FAIL'){Add-Finding Warning DC_SERVICE 'Review a controller service' "$Server / $svcName / $($svc.State), $($svc.StartMode)" 'Check the installed roles and service dependencies before taking action.'}
            if($state -eq 'UNKNOWN'){Add-CoverageGap 'DC services' "$Server / $svcName" 'Service not returned.'}
        }
        try{
            $sets=@(Get-CimInstance @get -Namespace 'root\microsoftdfs' -ClassName DfsrReplicatedFolderInfo -Filter "ReplicatedFolderName='SYSVOL Share'")
            if(-not $sets.Count){throw 'No DFSR SYSVOL instance. Check whether SYSVOL uses DFSR or legacy FRS.'}
            foreach($share in $sets){
                $names=@('Uninitialized','Initialized','Initial sync','Auto recovery','Normal','In error')
                $stage=if($null -eq $share.State){'UNKNOWN'}elseif($share.State -eq 4){'PASS'}elseif($share.State -eq 5){'FAIL'}else{'WARN'}
                Add-Row DirectoryHealth ([ordered]@{DC=$Server;Component='SYSVOL DFSR';Status=$stage;Evidence="$($share.State) $($names[[int]$share.State])";TimeUtc=Get-UtcString (Get-Date)})
                if($stage -ne 'PASS'){Add-Finding Warning DFSR_STATE 'SYSVOL is outside the normal DFSR state' "$Server / $($share.State)" 'Review DFS Replication events, initialization state and partner availability.'}
            }
        }catch{Add-CoverageGap DFSR $Server (Get-BriefError $_)}
        foreach($log in 'Directory Service','DFS Replication','DNS Server','System'){
            if($log -eq 'DNS Server' -and 'DNS' -notin $services.Name){continue}
            if($script:LogStore -and $script:LogStore.Profile -eq 'Deep'){Save-ControllerEvents $Server $log $get}
            try {
                $cut=(Get-Date).AddDays(-$EventDays).ToUniversalTime().ToString('yyyyMMddHHmmss.000000+000')
                $events=@(Get-CimInstance @get -ClassName Win32_NTLogEvent -Filter "LogFile='$log' AND TimeGenerated >= '$cut' AND (EventType=1 OR EventType=2)" -Property TimeGenerated,SourceName,EventCode,Message | Select-Object -First 101)
                $sampled=$events.Count -eq 101
                if($log -eq 'System'){$events=@($events|Where-Object {$_.SourceName -match 'Netlogon|Kerberos|KDC|Time-Service|GroupPolicy|DNS|NTFS|^disk$'})}
                Add-Row EventLogs ([ordered]@{Host=$Server;Log=$log;Status=$(if($sampled){'PARTIAL'}else{'READ'});Records=$events.Count;Detail='Sample of up to 101 warnings and errors per channel. System providers filtered.'})
                foreach($e in $events){
                    Add-Row DirectoryHealth ([ordered]@{DC=$Server;Component=$log;Status='WARN';Evidence="$($e.SourceName) / $($e.EventCode) / $($e.Message)";TimeUtc=Get-UtcString $e.TimeGenerated})
                }
                $high=@($events|Where-Object {($log -eq 'Directory Service' -and $_.EventCode -in 1311,1566,1865,1925,1988,2042,2087,2088,2095) -or ($log -eq 'DFS Replication' -and $_.EventCode -in 2213,4012,4614,5002,5008,5014) -or ($log -eq 'DNS Server' -and $_.EventCode -in 4000,4007,4013,4015)})
                if($high.Count){Add-Finding Warning DC_EVENT 'Controller logs contain events requiring review' "$Server / $log / IDs: $(($high.EventCode|Sort-Object -Unique) -join ', ')" 'Correlate timestamps with recovery events, live service state and the affected replication link.'}
            }catch{Add-CoverageGap 'Controller log' "$Server / $log" (Get-BriefError $_)}
        }
    }catch{Add-CoverageGap 'DC telemetry' $Server (Get-BriefError $_)}
    finally{if($remote){Remove-CimSession -CimSession $remote -ErrorAction SilentlyContinue}}
}

function Read-ControllerHealth($Server,$Set){
    $r=[ordered]@{DC=$Server;Domain=$Set.Domain;Site='Unknown';Mode='Unknown';LDAP='UNKNOWN';InitialSync='UNKNOWN';GC='Unknown';ClockSeconds=$null;SYSVOL='UNKNOWN';NETLOGON='UNKNOWN';Replication='UNKNOWN';Inbound=$null;ConnectionFailures=$null;Queue=$null;FSMO='Unknown';PortFailures='';LatencyMs=$null}
    try {
        $started=[datetime]::UtcNow
        $rd=Invoke-LdapRead $Server '' '(objectClass=*)' @('dnsHostName','defaultNamingContext','currentTime','isSynchronized','isGlobalCatalogReady','dsServiceName') Base
        $r.LatencyMs=[int]([datetime]::UtcNow-$started).TotalMilliseconds
        if($rd.dnsHostName -ne $Server -or $rd.defaultNamingContext -ne $Set.DomainDn){throw 'RootDSE returned a different server or naming context.'}
        $r.LDAP='PASS'; $Set.Online+=$Server
        if($rd.isSynchronized -eq 'TRUE'){$r.InitialSync='PASS'}
        elseif($rd.isSynchronized -eq 'FALSE'){$r.InitialSync='FAIL';Add-Finding Critical INITIAL_SYNC 'Initial synchronization is incomplete' $Server 'Check inbound partner health for each naming context and the Directory Service event log.'}
        else {Add-CoverageGap 'DC readiness' $Server 'isSynchronized was not returned.'}
        if($rd.currentTime -match '^(\d{14})'){
            $remoteTime=[datetime]::ParseExact($Matches[1],'yyyyMMddHHmmss',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal)
            $r.ClockSeconds=[math]::Round(($remoteTime.ToUniversalTime()-$started.AddMilliseconds($r.LatencyMs/2)).TotalSeconds,1)
            if([math]::Abs($r.ClockSeconds) -ge 60){Add-Finding Warning DC_CLOCK 'Directory clock differs from this host' "$Server / approximately $($r.ClockSeconds) seconds" 'Compare the affected clocks with the domain time hierarchy and review the configured Kerberos tolerance.'}
        }else{Add-CoverageGap 'DC clock' $Server 'RootDSE currentTime unavailable.'}
        try{
            $dsa=Invoke-LdapRead $Server $rd.dsServiceName '(objectClass=*)' @('options','msDS-isRODC') Base
            if($dsa.'msDS-isRODC' -eq 'TRUE'){$r.Mode='Read-only'}elseif($dsa.'msDS-isRODC' -eq 'FALSE'){$r.Mode='Writable'}
            if($dsa.ContainsKey('options')){
                $r.GC=if([int]$dsa.options -band 1){if($rd.isGlobalCatalogReady -eq 'TRUE'){'Ready'}elseif($rd.isGlobalCatalogReady -eq 'FALSE'){'Not ready'}else{'Unknown'}}else{'Not configured'}
                if($r.GC -eq 'Not ready'){Add-Finding Warning GC_NOT_READY 'A configured Global Catalog is not ready' $Server 'Check initial synchronization, naming contexts and Directory Service events.'}
            }
        }catch{Add-CoverageGap 'Controller role' $Server (Get-BriefError $_)}
        if(-not $script:OnDC -and $script:Role -in 1,3 -and $Set.Domain -eq $script:ComputerSystem.Domain -and (Test-IsAdmin)){
            try{
                $trust=Test-ComputerSecureChannel -Server $Server -ErrorAction Stop
                Add-Check Trust "Member validation with $Server" $(if($trust){'PASS'}else{'WARN'}) "Member check using the preferred server returned $trust. Confirm with Netlogon and account state."
                if(-not $trust){Add-Finding Warning DC_TRUST 'Member validation failed with a preferred controller' $Server 'Compare this result with other controllers, machine password timestamps, time and DNS before any repair.'}
            }catch{Add-CoverageGap Trust "Member validation with $Server" (Get-BriefError $_)}
        }
        Read-InboundReplication $Server $Set $r
    }catch{Add-CoverageGap 'Controller LDAP' $Server (Get-BriefError $_)}
    $ports=@(88,135,389,445)
    if($r.GC -eq 'Ready'){$ports+=3268}
    $failed=@(foreach($port in $ports){if(-not (Test-TcpPort $Server $port)){$port}})
    $r.PortFailures=$failed -join ', '
    Add-Check Network "Client TCP to $Server" $(if($failed.Count){'WARN'}else{'PASS'}) "Tested: $($ports -join ', '). Failed: $(if($failed.Count){$r.PortFailures}else{'none'})."
    if($failed.Count){Add-Finding Warning DC_TCP 'A client connection test failed' "$Server / TCP $($r.PortFailures)" 'Check name resolution, routing, service availability and firewalls from this host. This observation does not measure inter-controller traffic.'}
    foreach($share in 'SYSVOL','NETLOGON'){
        if(445 -in $failed){Add-CoverageGap 'Controller shares' "$Server / $share" 'SMB connection test failed.';continue}
        try {
            $folder=Get-Item -LiteralPath "\\$Server\$share" -ErrorAction Stop
            if(-not $folder.PSIsContainer){throw 'Expected a directory.'}
            $r[$share]='PASS'
        }catch{Add-CoverageGap 'Controller shares' "$Server / $share" (Get-BriefError $_)}
    }
    Add-Row Controllers $r
    if($r.LDAP -eq 'PASS'){
        Read-RemoteHealth $Server
        if($SkipDcDiag){Add-Check DCDiag $Server SKIP 'Omitted by request.'}
        elseif(-not (Test-IsAdmin) -or -not (Test-Path -LiteralPath (Join-Path ([Environment]::SystemDirectory) 'dcdiag.exe'))){
            Add-Check DCDiag $Server SKIP 'Optional. Requires the elevated AD DS diagnostic tools. LDAP and replication checks run independently.'
        }else{
            try {
                $diag=Invoke-Utility 'dcdiag.exe' @("/s:$Server",'/test:Advertising','/test:Services','/test:NetLogons','/test:SysVolCheck','/test:Replications','/test:KnowsOfRoleHolders','/test:DFSREvent','/q') 120
                $filename="dcdiag-$Server.txt"
                Set-Content -LiteralPath (Join-Path $script:ReportDir $filename) -Value $diag.Text -Encoding UTF8
                $state=if($diag.Code -eq 0 -and -not $diag.Text){'PASS'}else{'WARN'}
                Add-Check DCDiag $Server $state "Exit $($diag.Code). Review $filename for test messages."
                if($state -eq 'WARN'){Add-Finding Warning DCDIAG_OUTPUT 'DCDiag returned diagnostic output' "$Server / $filename" 'Review the raw file. Permissions or unavailable services can also cause diagnostic errors.'}
            }catch{Add-CoverageGap DCDiag $Server (Get-BriefError $_)}
        }
    }
}
