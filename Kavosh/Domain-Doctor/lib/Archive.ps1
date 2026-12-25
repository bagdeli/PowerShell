# Preserve every returned CIM event separately from the bounded diagnostic sample.
function Save-ControllerEvents($Server,$Channel,$CimOptions){
    $s=$script:LogStore
    $row=New-LogEntry $Server $Channel 'CIM-JSONL'
    $tmp=Join-Path $s.Folder (([guid]::NewGuid().ToString('N'))+'.jsonl')
    $retained=0
    try{
        $room=Get-ArchiveRoom
        if($room -lt 64KB){$row.State='PARTIAL';$row.Detail='ZIP budget or disk reserve reached.';return}
        $rawCap=[Math]::Min([long]256MB,[long]($room-32KB))
        $cut=$s.Since.ToString('yyyyMMddHHmmss.ffffff+000',[cultureinfo]::InvariantCulture)
        $end=$s.Until.ToString('yyyyMMddHHmmss.ffffff+000',[cultureinfo]::InvariantCulture)
        $list='TimeGenerated','TimeWritten','RecordNumber','EventIdentifier','EventCode','EventType','SourceName','Category','ComputerName','Logfile','User','InsertionStrings','Message'
        $out=New-Object IO.StreamWriter($tmp,$false,(New-Object Text.UTF8Encoding($false)))
        $issue='';$length=[long]0
        try{
            Get-CimInstance @CimOptions -ClassName Win32_NTLogEvent -Filter "LogFile='$Channel' AND TimeGenerated >= '$cut' AND TimeGenerated <= '$end'" -Property $list | ForEach-Object {
                $obj=[ordered]@{}
                foreach($prop in $list){
                    $value=$_.$prop
                    if($value -is [datetime]){$value=$value.ToUniversalTime().ToString('o')}
                    $obj[$prop]=$value
                }
                $line=ConvertTo-Json -InputObject $obj -Depth 5 -Compress
                $length+=[text.encoding]::UTF8.GetByteCount($line)+2
                if($length -gt $rawCap){throw 'CIM staging limit reached.'}
                if($_.TimeGenerated -is [datetime]){
                    $stamp=Get-LogUtc $_.TimeGenerated
                    if(!$row.FirstSavedUtc -or $stamp -lt $row.FirstSavedUtc){$row.FirstSavedUtc=$stamp}
                    if(!$row.LastSavedUtc -or $stamp -gt $row.LastSavedUtc){$row.LastSavedUtc=$stamp}
                }
                $out.WriteLine($line)
                $retained++
            }
        }catch{$issue=$_.Exception.Message}finally{$out.Dispose()}
        if($retained){
            if(Save-LogZip $row $tmp ((New-LogStem $row)+'.jsonl') $room){
                $row.State=if($issue){'PARTIAL'}else{'OK'}
                $row.Records=$retained;$row.SavedFromUtc=$row.FromUtc
                $row.Detail="CIM projection of all event levels. $issue"
            }else{$row.State='PARTIAL';$row.Detail='Does not fit remaining ZIP budget.'}
        }elseif($issue){$row.Detail=$issue}else{$row.State='EMPTY';$row.Detail='No retained CIM events in window.'}
    }catch{$row.Detail=$_.Exception.Message}
    finally{if([IO.File]::Exists($tmp)){[IO.File]::Delete($tmp)}}
}
function Save-PreferenceTraces([string]$Path) {
    $traces=Get-ChildItem -LiteralPath $Path -File -Filter '*.log' -ErrorAction Stop
    foreach($trace in $traces){
        $row=New-LogEntry $env:COMPUTERNAME $trace.Name 'Trace'
        $row.FromUtc='';$row.ToUtc=''
        try{
            $room=Get-ArchiveRoom
            if($trace.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked trace file skipped.'}
            if($trace.Length -gt $room){$row.State='PARTIAL';$row.Detail='Full trace would exceed safe staging limit.';continue}
            if(Save-LogZip $row $trace.FullName ((New-LogStem $row)+'.log') $room){
                $row.State='OK';$row.Detail="Full trace, no event filter. File last written $(Get-LogUtc $trace.LastWriteTimeUtc)"
            }else{$row.State='PARTIAL';$row.Detail='Trace exceeded ZIP budget.'}
        }catch{$row.Detail=$_.Exception.Message}
    }
}
