function Get-LogSelections([string]$Text,[datetime]$End){
    $ranges=@{}
    foreach($part in ($Text -split ';')){
        if(!$part.Trim()){continue}
        $pair=$part.Split('=')
        if($pair.Count -ne 2){throw 'Use Channel=hours, Channel=all, or Channel=UTC..UTC.'}
        $name=$pair[0].Trim();$value=$pair[1].Trim()
        if(!$name -or $name -match '[\r\n"]' -or $ranges.ContainsKey($name)){throw 'Empty, invalid or duplicate channel.'}
        $to=$End
        if($value -eq 'all'){$from=[datetime]::SpecifyKind([datetime]'1601-01-01','Utc')}
        elseif($value -match '^\d{1,5}$' -and [int]$value -ge 1 -and [int]$value -le 87600){$from=$End.AddHours(-[int]$value)}
        elseif($value -match '^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\.\.(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$'){
            $from=[datetimeoffset]::ParseExact($Matches[1],"yyyy-MM-dd'T'HH:mm:ss'Z'",[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
            $to=[datetimeoffset]::ParseExact($Matches[2],"yyyy-MM-dd'T'HH:mm:ss'Z'",[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
            if($from -ge $to -or $to -gt $End){throw 'Channel ranges must be increasing and end no later than collection start.'}
        }else{throw "Invalid range for $name. Specify 1-87600 hours, all or a pair of UTC timestamps."}
        $ranges[$name]=[pscustomobject]@{Since=$from;Until=$to}
    }
    return $ranges
}
function Read-CollectionPlan([int]$DefaultDays,[int]$Budget,[int]$MaxDays,[switch]$ServerTool,[string]$KitRoot=$PSScriptRoot,[string]$Approved) {
    Write-Host 'Kavosh | 1 Quick: 24 hours, priority logs. 2 Deep: all registered local channels. 3 Advanced. Q Cancel.' -ForegroundColor Cyan
    $answer=Read-Host 'Collect sensitive Windows records locally [1/2/3/Q, default 1]'
    if($answer -eq 'Q'){return}
    if($answer -notin '','1','2','3'){throw 'Invalid profile.'}
    $deep=$answer -eq '2'
    $hours='';$days=if($deep){$DefaultDays}else{1}
    if($answer -eq '3'){
        $choice=Read-Host 'Channel scope: Q priority or D all [D]'
        if($choice -notin '','D','Q'){throw 'Invalid scope.'}
        $deep=$choice -ne 'Q'
        $inputDays=Read-Host "Default days per channel (1-$MaxDays) [$DefaultDays]"
        $days=if($inputDays){[int]$inputDays}else{$DefaultDays}
        if($days -lt 1 -or $days -gt $MaxDays){throw 'Invalid days.'}
        if((Read-Host 'List available local channels first? [y/N]') -eq 'y'){
            [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogNames() | Sort-Object | Out-Host
        }
        Write-Host 'Example: Security=48;System=all;Application=2026-01-01T00:00:00Z..2026-01-02T00:00:00Z'
        $hours=Read-Host 'Override local channel windows, blank keeps defaults'
        [void](Get-LogSelections $hours ([datetime]::UtcNow))
        $b=Read-Host "ZIP budget in MiB (16-32768) [$Budget]"
        if($b){$Budget=[int]$b}
        if($Budget -lt 16 -or $Budget -gt 32768){throw 'Budget outside range.'}
    }
    $profile=if($deep){'Deep'}else{'Quick'}
    $mode='Evidence';$engine='Auto';$pin='';$images='Off'
    if($ServerTool){
        $run=Read-Host 'Additional local antivirus scan: N none, Q targeted, D fixed drives [N]'
        if($run -notin '','N','Q','D'){throw 'Invalid scan selection.'}
        if($run -in 'Q','D'){
            $mode=if($run -eq 'Q'){'Quick'}else{'Deep'}
            $name=Read-Host 'Engine: D Defender, C offline ClamAV, B both [D]'
            if($name -notin '','D','C','B'){throw 'Invalid engine selection.'}
            $engine=if($name -eq 'C'){'ClamAV'}elseif($name -eq 'B'){'Both'}else{'Defender'}
        }
    }
    Write-Host 'Process images | S Windows signatures (recommended) / M signatures + modules'
    Write-Host '                 P Process Explorer (manual) / N skip'
    Write-Host '                 Q ClamAV files / D ClamAV files + modules (optional kit)'
    do{
        $im=([string](Read-Host 'Choose S, M, P, Q, D or N [Enter = skip]')).Trim()
        $valid=$im -in '','N','Q','D','P','S','M'
        if(!$valid){Write-Host 'Please choose a listed option or press Enter to skip.'}
    }until($valid)
    if($im -in 'Q','D'){$images=if($im -eq 'Q'){'Quick'}else{'Deep'}}
    if($im -eq 'P'){Write-Host 'Manual review requires Update.cmd option 3.'}
    if($im -in 'S','M'){$images=if($im -eq 'S'){'SignQuick'}else{'SignDeep'}}
    if($engine -in 'Both','ClamAV' -or $images -in 'Quick','Deep'){
        try{
            $pin=Resolve-KavoshReceipt $KitRoot $Approved
            Write-Host 'ClamAV preparation record found. All kit files will be verified before scanning.'
        }catch{
            Write-Warning $_.Exception.Message
            Write-Host 'ClamAV will not run. To set it up later, use Update.cmd option 2 on a trusted connected PC.'
            if($engine -eq 'Both'){$engine='Defender';Write-Host 'Only the requested Defender scan remains.'}
            elseif($engine -eq 'ClamAV'){$engine='Auto';$mode='Evidence';Write-Host 'General antivirus scan skipped. Evidence collection is available.'}
            if($images -in 'Quick','Deep'){
                $images=if($images -eq 'Quick'){'SignQuick'}else{'SignDeep'}
                Write-Host 'Proposed alternative: Windows signature verification only. This does not scan for malware.' -ForegroundColor Yellow
                Write-Host 'Windows may contact certificate services. Choose N below to cancel this plan.'
            }
        }
    }
    Write-Host "$profile | $days day(s) | overrides [$hours] | ZIP limit $Budget MiB | extra scan $mode $engine | process images $images | manual Process Explorer $($im -eq 'P')"
    if((Read-Host 'Proceed on this authorized host? [Y/n]') -notin '','Y'){return}
    if($im -eq 'P'){
        try{& "$PSScriptRoot\Update-Kavosh.ps1" -Action OpenProcessExplorer}
        catch{Write-Warning "Process Explorer not opened. $($_.Exception.Message)"}
    }
    [pscustomobject]@{Profile=$profile;Days=$days;Budget=$Budget;Hours=$hours;Mode=$mode;Engine=$engine;Pin=$pin;Images=$images}
}
# Windows event archive shared by both Kavosh tools. Private staging files only.
# Keep the raw EVTX in a verified ZIP. Do not clear, enable or reconfigure any log.
function Get-LogStreamHash([IO.Stream]$Stream) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($sha.ComputeHash($Stream))).Replace('-','')}finally{$sha.Dispose()}
}
function Get-LogFileHash([string]$Path) {
    $handle=[IO.File]::OpenRead($Path)
    try{Get-LogStreamHash $handle}finally{$handle.Dispose()}
}
function Start-LogArchive([string]$Directory,[datetime]$Since,[datetime]$Until,[int]$BudgetMB,[string]$ChannelHours='', [string]$Profile='Deep'){
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $folder=[IO.Directory]::CreateDirectory($Directory)
    if($folder.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Archive folder is a link.'}
    if($Until -le $Since -or $BudgetMB -le 0){throw 'Invalid log range or budget.'}
    $script:LogStore=[pscustomobject]@{
        Folder=$folder.FullName;Since=$Since.ToUniversalTime();Until=$Until.ToUniversalTime()
        Audit=(New-Object Collections.ArrayList);AuditCount=0;Clears=0;Created=0;Deleted=0
        ChannelCount=0;ChannelNumber=0
        Profile=$Profile;Overrides=Get-LogSelections $ChannelHours $Until.ToUniversalTime()
        Budget=[long]$BudgetMB*1MB;Used=[long]0;Entries=(New-Object Collections.ArrayList)
    }
}
function Get-LogUtc([datetime]$Time){
    $Time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[cultureinfo]::InvariantCulture)
}
function New-LogEntry([string]$Machine,[string]$Channel,[string]$Format){
    $row=[pscustomobject][ordered]@{
        Host=$Machine;Channel=$Channel;Format=$Format;State='ERROR';Records=0;CapacityMiB=$null;FileMiB=$null;AvailableRecords=$null;RetentionMode='';Enabled=$null
        FromUtc=Get-LogUtc $script:LogStore.Since;ToUtc=Get-LogUtc $script:LogStore.Until
        SavedFromUtc='';FirstSavedUtc='';LastSavedUtc='';OldestAvailableUtc='';NewestAvailableUtc='';HistoryHours=$null;File='';Bytes=0;RawBytes=0;SHA256='';RawSHA256='';Detail=''
    }
    [void]$script:LogStore.Entries.Add($row)
    return $row
}
function Get-ArchiveRoom {
    $s=$script:LogStore
    $volume=[IO.Path]::GetPathRoot($s.Folder)
    $drive=New-Object IO.DriveInfo $volume
    [long][Math]::Max([long]0,[long][Math]::Min([long]($s.Budget-$s.Used),[long]($drive.AvailableFreeSpace-512MB)))
}
function New-LogStem($Row) {
    $clean=($Row.Host+'_'+$Row.Channel) -replace '[^a-zA-Z0-9_-]','_'
    '{0:D4}_{1}' -f $script:LogStore.Entries.Count,$clean.Substring(0,[Math]::Min(68,$clean.Length))
}
function Save-LogZip($Row,[string]$Source,[string]$Member,[long]$Limit) {
    $s=$script:LogStore
    $temporary=Join-Path $s.Folder (([guid]::NewGuid().ToString('N'))+'.partial')
    $final=Join-Path $s.Folder ($Member+'.zip')
    if($Member -notmatch '^[A-Za-z0-9_-]+\.(evtx|jsonl|log)$' -or [IO.File]::Exists($final)){throw 'Invalid or duplicate archive name.'}
    $raw=(Get-Item -LiteralPath $Source).Length
    $sourceHash=Get-LogFileHash $Source
    try{
        $zip=[IO.Compression.ZipFile]::Open($temporary,[IO.Compression.ZipArchiveMode]::Create)
        try{
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$Source,$Member,[IO.Compression.CompressionLevel]::Optimal)
        }finally{$zip.Dispose()}
        $bytes=(Get-Item -LiteralPath $temporary).Length
        if($bytes -gt $Limit){return $false}
        $zip=[IO.Compression.ZipFile]::OpenRead($temporary)
        try{
            if($zip.Entries.Count -ne 1 -or $zip.Entries[0].Length -ne $raw){throw 'ZIP size check failed.'}
            $stream=$zip.Entries[0].Open()
            try{if((Get-LogStreamHash $stream) -ne $sourceHash){throw 'Archive round-trip check failed.'}}finally{$stream.Dispose()}
        }finally{$zip.Dispose()}
        $digest=Get-LogFileHash $temporary
        [IO.File]::Move($temporary,$final)
        $s.Used+=$bytes
        $Row.File=$Member+'.zip';$Row.SHA256=$digest;$Row.RawSHA256=$sourceHash
        $Row.Bytes=$bytes;$Row.RawBytes=$raw
        return $true
    }finally{if([IO.File]::Exists($temporary)){[IO.File]::Delete($temporary)}}
}
function Get-LogBoundary([string]$Name,[bool]$Reverse,[switch]$File){
    $type=if($File){[System.Diagnostics.Eventing.Reader.PathType]::FilePath}else{[System.Diagnostics.Eventing.Reader.PathType]::LogName}
    $query=New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($Name,$type)
    $query.ReverseDirection=$Reverse
    $reader=New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
    try{
        $event=$reader.ReadEvent()
        if($event){try{if($event.TimeCreated){return Get-LogUtc $event.TimeCreated}}finally{$event.Dispose()}}
    }finally{$reader.Dispose()}
}
function Save-LocalEventChannel($Session,[string]$Name,[scriptblock]$AfterExport) {
    $s=$script:LogStore
    $row=New-LogEntry $env:COMPUTERNAME $Name 'EVTX'
    if($script:TraceFile){
        $archiveTimer=[Diagnostics.Stopwatch]::StartNew()
        $activityName=if($Name -in 'Security','System','Application','Setup','Microsoft-Windows-GroupPolicy/Operational'){'Channel.'+$Name}else{'Channel.Other'}
        $sequence=if($s.ChannelCount){$s.ChannelNumber}else{$s.Entries.Count}
        Write-RunEvent START $activityName -Number $sequence -Total $s.ChannelCount
    }
    $stem=New-LogStem $row
    $begin=$s.Since;$finish=$s.Until
    if($s.Overrides.ContainsKey($Name)){
        $override=$s.Overrides[$Name];$begin=$override.Since;$finish=$override.Until
        $row.FromUtc=Get-LogUtc $begin;$row.ToUtc=Get-LogUtc $finish
    }
    $logName=[System.Diagnostics.Eventing.Reader.PathType]::LogName
    try{
        try{$info=$Session.GetLogInformation($Name,$logName)}catch{
            if($Session -is [System.Diagnostics.Eventing.Reader.EventLogSession]){
                $disabled=$false
                try{
                    $cfg=New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration($Name)
                    try{$disabled=!$cfg.IsEnabled}finally{$cfg.Dispose()}
                }catch{}
                if($disabled){$row.State='SKIP';$row.Detail='Disabled channel with no readable metadata.';return}
            }
            throw
        }
        $row.AvailableRecords=$info.RecordCount
        if($null -ne $info.FileSize){$row.FileMiB=[math]::Round($info.FileSize/1MB,3)}
        if($Session -is [System.Diagnostics.Eventing.Reader.EventLogSession]){
            try{
                $config=[System.Diagnostics.Eventing.Reader.EventLogConfiguration]::new($Name)
                try{$row.CapacityMiB=[math]::Round($config.MaximumSizeInBytes/1MB,3);$row.RetentionMode=[string]$config.LogMode;$row.Enabled=$config.IsEnabled}
                finally{$config.Dispose()}
            }catch{$row.RetentionMode='Unavailable'}
        }
        if($null -ne $info.RecordCount -and $info.RecordCount -eq 0){
            $row.State='EMPTY';$row.Detail='No retained records reported by Windows.';return
        }
        try{
            $row.OldestAvailableUtc=Get-LogBoundary $Name $false
            $row.NewestAvailableUtc=Get-LogBoundary $Name $true
            if($row.OldestAvailableUtc -and $row.NewestAvailableUtc){
                $first=[datetimeoffset]::Parse($row.OldestAvailableUtc).UtcDateTime
                $last=[datetimeoffset]::Parse($row.NewestAvailableUtc).UtcDateTime
                if($last -ge $first){$row.HistoryHours=[Math]::Round(($last-$first).TotalHours,3)}
                if($first -gt $begin){$row.Detail='Oldest visible record is newer than requested start. '}
            }
        }catch{$row.Detail='Record boundaries unavailable. '}
        $room=Get-ArchiveRoom
        if($room -lt 64KB){$row.State='PARTIAL';$row.Detail+='Archive budget or disk reserve reached.';return}
        $drive=New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($s.Folder))
        if($drive.AvailableFreeSpace -lt (512MB+2*[long]$info.FileSize)){
            $row.State='PARTIAL';$row.Detail+='Not enough free space for a safe temporary native export.';return
        }
        $limit=[long][Math]::Min([long]$room,[long]([Math]::Max(1MB,[long]($s.Budget*0.65))))
        for($attempt=0;$attempt -lt 10;$attempt++){
            $tmp=Join-Path $s.Folder (([guid]::NewGuid().ToString('N'))+'.evtx')
            try{
                $start=Get-LogUtc $begin
                $filter="*[System[TimeCreated[@SystemTime >= '$start' and @SystemTime <= '$($row.ToUtc)']]]"
                $fallback=$false
                if($begin.Year -eq 1601){$filter='*'}
                try{$Session.ExportLog($Name,$logName,$filter,$tmp)}
                catch{
                    $ex=$_.Exception.GetBaseException()
                    if($attempt -or $filter -eq '*' -or $ex -isnot [System.Diagnostics.Eventing.Reader.EventLogInvalidDataException] -or [IO.File]::Exists($tmp)){throw}
                    $Session.ExportLog($Name,$logName,'*',$tmp)
                    $fallback=$true
                }
                $export=$Session.GetLogInformation($tmp,[System.Diagnostics.Eventing.Reader.PathType]::FilePath)
                if($null -eq $export.RecordCount){throw 'Windows did not report the exported record count.'}
                if($export.RecordCount -eq 0){
                    if($attempt){$row.State='PARTIAL';$row.Detail+='Original window exceeded budget. Shorter window empty.'}
                    else{$row.State='EMPTY';$row.Detail+='No retained records in the requested window.'}
                    return
                }
                if(Save-LogZip $row $tmp ($stem+'.evtx') $limit){
                    $row.Records=$export.RecordCount;$row.SavedFromUtc=$start
                    if($attempt){$row.State='PARTIAL';$row.Detail+='Window shortened to fit compressed allocation.'}
                    else{$row.State='OK';$row.Detail+='All retained events returned by Windows for the requested interval.'}
                    if($fallback -or $filter -eq '*'){$row.SavedFromUtc='';$row.Detail='Full retained channel without time filter. '}
                    if($fallback){$row.State='PARTIAL';$row.Detail+='Windows rejected the filtered query. '}
                    try{
                        $row.FirstSavedUtc=Get-LogBoundary $tmp $false -File
                        $row.LastSavedUtc=Get-LogBoundary $tmp $true -File
                    }catch{$row.State='PARTIAL';$row.Detail+='Saved boundaries unavailable. '}
                    if($AfterExport){
                        # A full EVTX fallback can contain records outside the requested window.
                        $filterExportWindow=$fallback
                        $windowFloor=$begin.ToUniversalTime()
                        $windowCeiling=$finish.ToUniversalTime()
                        & $AfterExport $tmp $Name
                    }
                    return
                }
                $begin=$begin.AddTicks([long](($finish-$begin).Ticks/2))
            }finally{if([IO.File]::Exists($tmp)){[IO.File]::Delete($tmp)}}
        }
        $row.State='PARTIAL';$row.Detail+='Compressed channel did not fit after ten attempts.'
    }catch{
        if($script:TraceFile){Write-RunEvent ERROR $activityName $_ -Number $sequence}
        $row.State=if($row.File){'PARTIAL'}else{'ERROR'}
        $row.Detail+=$_.Exception.Message
    }finally{
        if($script:TraceFile){Write-RunEvent $row.State $activityName -Ms $archiveTimer.ElapsedMilliseconds -Number $sequence}
    }
}
function Export-LocalEventArchive([string[]]$Priority,[scriptblock]$AfterExport,$Session){
    if(!$Session){$Session=[System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession}
    $names=@($Session.GetLogNames() | Sort-Object -Unique)
    if(!$names.Count){throw 'Windows returned no registered channels.'}
    $handled=@{}
    $selected=@($Priority)+@($script:LogStore.Overrides.Keys | Sort-Object)
    if($script:LogStore.Profile -ne 'Quick'){$selected+=$names}
    $script:LogStore.ChannelCount=@($selected|Where-Object {$_}|Sort-Object -Unique).Count
    $script:LogStore.ChannelNumber=0
    foreach($name in $selected){
        if(!$name -or $handled[$name]){continue}
        $handled[$name]=$true
        $script:LogStore.ChannelNumber++
        if($name -notin $names){
            $row=New-LogEntry $env:COMPUTERNAME $name 'EVTX'
            $row.State=if($name -in 'System','Security','Application'){'ERROR'}else{'SKIP'}
            $row.Detail='Expected channel not listed by Windows.'
        }else{Save-LocalEventChannel $Session $name $AfterExport}
    }
}
function Complete-LogArchive {
    if($script:TraceFile){Write-RunEvent START Channel.Finish}
    $s=$script:LogStore
    $r=$s.Entries
    $limited=@($r|Where-Object State -in 'ERROR','PARTIAL').Count
    $r | Export-Csv -LiteralPath (Join-Path $s.Folder 'Archive.csv') -NoTypeInformation -Encoding UTF8
    $auxiliary=@(foreach($file in Get-ChildItem -LiteralPath $s.Folder -File -Force){
        if($file.Extension -ne '.zip' -and $file.Name -notin 'Archive.json','Archive.sha256'){
            [pscustomobject]@{File=$file.Name;Bytes=$file.Length;SHA256=Get-LogFileHash $file.FullName}
        }
    })
    $summary=[pscustomobject][ordered]@{
        Schema=1;Profile=$s.Profile;FromUtc=Get-LogUtc $s.Since;ToUtc=Get-LogUtc $s.Until
        BudgetBytes=$s.Budget;StoredBytes=$s.Used;Sources=$r.Count;Limited=$limited
        Saved=@($r|Where-Object File).Count;Empty=@($r|Where-Object State -eq 'EMPTY').Count
        Skipped=@($r|Where-Object State -eq 'SKIP').Count
        EventRecords=[long](($r|Where-Object Format -ne 'Trace'|Measure-Object -Property Records -Sum).Sum)
        AuditCount=$s.AuditCount;Clears=$s.Clears;Created=$s.Created;Deleted=$s.Deleted;Audit=@($s.Audit)
        Entries=@($r);Auxiliary=$auxiliary
    }
    $json=Join-Path $s.Folder 'Archive.json'
    [IO.File]::WriteAllText($json,($summary | ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))
    $hash=Get-LogFileHash $json
    [IO.File]::WriteAllText((Join-Path $s.Folder 'Archive.sha256'),$hash)
    Write-Host "Log archive | $($summary.Saved) files | $($summary.EventRecords) events | $limited gaps | JSON SHA-256 $hash"
    return $summary
}
# Use named event fields. The recorded security principal may be a service account.
function Convert-AuditRecord($Record,[string]$Channel){
    $id=[int]$Record.Id
    $actions=@{
        1102='Audit log cleared';104='Log cleared';4720='User created';4726='User deleted'
        4722='Account enabled';4725='Account disabled';4723='Password change attempt';4724='Password reset attempt'
        4738='Account changed';4781='Account renamed';4719='Audit policy changed';4728='Global group addition'
        4732='Local group addition';4756='Universal group addition';4729='Global group removal';4733='Local group removal'
        4757='Universal group removal';4697='Service installed';4698='Task created';4702='Task updated'
        4741='Computer account created';4743='Computer account deleted';4739='Domain policy changed'
    }
    if(!$actions[$id]){return}
    if($id -eq 104){
        if($Channel -ne 'System' -or $Record.ProviderName -ne 'Microsoft-Windows-Eventlog'){return}
    }elseif($Channel -ne 'Security'){return}
    $xml=[xml]$Record.ToXml();$fields=@{}
    foreach($node in $xml.SelectNodes("//*[local-name()='EventData']/*[@Name]")){$fields[$node.GetAttribute('Name')]=$node.InnerText}
    foreach($node in $xml.SelectNodes("//*[local-name()='UserData']/*/*")){$fields[$node.LocalName]=$node.InnerText}
    $account=$fields.SubjectUserName
    $sid=$fields.SubjectUserSid
    if(!$sid -or $sid -eq '-'){
        $security=$xml.SelectSingleNode("/*/*[local-name()='System']/*[local-name()='Security']")
        if($security){$sid=$security.GetAttribute('UserID')}
    }
    if(!$account -or $account -eq '-'){$account='Unknown'}
    $target=$fields.TargetUserName
    if($id -in 1102,104){$target=if($fields.Channel){$fields.Channel}elseif($id -eq 1102){'Security'}else{'Unknown'}}
    elseif(!$target){$target=if($fields.ServiceName){$fields.ServiceName}else{$fields.TaskName}}
    $outcome='Unspecified'
    $keywordNode=$xml.SelectSingleNode("/*/*[local-name()='System']/*[local-name()='Keywords']")
    if($keywordNode -and $keywordNode.InnerText -match '^0x[0-9a-f]{1,16}$'){
        $flags=[Convert]::ToUInt64($keywordNode.InnerText.Substring(2),16)
        if($flags -band [uint64]4503599627370496){$outcome='Audit failure'}
        elseif($flags -band [uint64]9007199254740992){$outcome='Audit success'}
    }
    [pscustomobject][ordered]@{
        UTC=$Record.TimeCreated.ToUniversalTime().ToString('o');Host=$Record.MachineName;Channel=$Channel
        RecordID=$Record.RecordId;EventID=$id;Action=$actions[$id];Outcome=$outcome
        Actor=$account;ActorDomain=$fields.SubjectDomainName;ActorSID=$sid;LogonID=$fields.SubjectLogonId
        Target=$target;TargetDomain=$fields.TargetDomainName;TargetSID=$fields.TargetSid
        MemberSID=$fields.MemberSid;PreviousName=$fields.OldTargetUserName;NewName=$fields.NewTargetUserName;Provider=$Record.ProviderName
    }
}
function Save-AuditRows($File,$Channel){
    if($Channel -notin 'Security','System'){return}
    $path=Join-Path $script:LogStore.Folder ("Audit-"+$Channel+'.csv')
    $filter=if($Channel -eq 'Security'){
        '*[System[(EventID=1102 or EventID=4719 or EventID=4781 or (EventID >= 4697 and EventID <= 4702) or (EventID >= 4720 and EventID <= 4757))]]'
    }else{'*[System[EventID=104]]'}
    $query=New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($File,[System.Diagnostics.Eventing.Reader.PathType]::FilePath,$filter)
    $query.ReverseDirection=$true
    $reader=New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
    try{
        & {
            while($null -ne ($rec=$reader.ReadEvent())){
                try{
                    if($filterExportWindow -and (!$rec.TimeCreated -or $rec.TimeCreated.ToUniversalTime() -lt $windowFloor -or $rec.TimeCreated.ToUniversalTime() -gt $windowCeiling)){continue}
                    $auditRow=Convert-AuditRecord $rec $Channel
                    if($auditRow){
                        $script:LogStore.AuditCount++
                        if($auditRow.EventID -in 1102,104){$script:LogStore.Clears++}
                        if($auditRow.EventID -eq 4720){$script:LogStore.Created++}
                        if($auditRow.EventID -eq 4726){$script:LogStore.Deleted++}
                        if($script:LogStore.Audit.Count -lt 250 -or ($auditRow.EventID -in 1102,104,4720,4726 -and $script:LogStore.Audit.Count -lt 1000)){
                            [void]$script:LogStore.Audit.Add($auditRow)
                        }
                        $auditRow
                    }
                }finally{$rec.Dispose()}
            }
        }|Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
    }finally{$reader.Dispose()}
}
