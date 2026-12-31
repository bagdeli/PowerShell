# Common diagnostic primitives. Compatible with Windows PowerShell 5.1.
function Write-Title($Text) { Write-Host "`n--- $Text " -ForegroundColor Cyan }
function HtmlText($Value) { [System.Net.WebUtility]::HtmlEncode([string]$Value) }

function Add-Finding {
    param([ValidateSet('Critical', 'Warning', 'Info')][string]$Severity, [string]$Code, [string]$Title, [string]$Detail, [string]$Fix)
    if ($script:Data.Findings | Where-Object { $_.Code -eq $Code -and $_.Detail -eq $Detail }) { return }
    [void]$script:Data.Findings.Add([pscustomobject]@{ Severity = $Severity; Code = $Code; Title = $Title; Detail = $Detail; Fix = $Fix })
    $color = @{ Critical = 'Red'; Warning = 'Yellow'; Info = 'Gray' }[$Severity]
    Write-Host "  [$Severity] $Title - $Detail" -ForegroundColor $color
}

function Add-Check([string]$Area, [string]$Name, [ValidateSet('PASS', 'WARN', 'FAIL', 'INFO', 'UNKNOWN', 'SKIP')][string]$Status, [string]$Value) {
    [void]$script:Data.Checks.Add([pscustomobject]@{ Area = $Area; Check = $Name; Status = $Status; Value = $Value })
    $color = @{ PASS = 'Green'; WARN = 'Yellow'; FAIL = 'Red'; INFO = 'Gray'; UNKNOWN = 'Yellow'; SKIP = 'DarkGray' }[$Status]
    Write-Host ("  {0,-5} {1}: {2}" -f $Status, $Name, $Value) -ForegroundColor $color
}

function Test-IsAdmin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-RegValue($Path, $Name) {
    $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    if ($item) { $item.$Name }
}

function Test-TcpPort([string]$Server, [int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($Server, $Port, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne(2000)) { return $false }
        $client.EndConnect($async); return $true
    } catch { return $false } finally { $client.Close() }
}
function New-AdEntry([string]$Path) {
    if ($script:Cred) {
        New-Object System.DirectoryServices.DirectoryEntry($Path, $script:Cred.UserName, $script:Cred.GetNetworkCredential().Password)
    } else {
        New-Object System.DirectoryServices.DirectoryEntry($Path)
    }
}
function ConvertTo-LdapValue([string]$Value) {
    $Value.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace([string][char]0,'\00')
}

function ConvertTo-SidString($Bytes) { (New-Object System.Security.Principal.SecurityIdentifier($Bytes, 0)).Value }
function Resolve-SidName([string]$Sid) {
    try { (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value }
    catch { $Sid }
}

function New-DiagnosticState {
    $script:Data = [ordered]@{
        Version=$ToolVersion; RunId=[guid]::NewGuid().ToString('N'); GeneratedUtc=[DateTime]::UtcNow.ToString('o')
        Mode=$(if($ReplayPath){'Offline review'}else{'Live diagnosis'})
        System=[ordered]@{}
    }
    foreach($key in 'Checks','Findings','Events','Actions','Stages','Controllers','Replication','DirectoryHealth','Accounts','Membership','Groups','Policies','Gpos','PolicyBreakdown','PolicyErrors','PolicyTrace','Targeting','Extensions','Drives','Changes','Interfaces','Volumes','Updates','ExpectedGroups','Certificates','SessionDrives','EventSummary','EventLogs','Services','Resources','Roles'){
        $script:Data[$key] = New-Object System.Collections.ArrayList
    }
    $script:DomainSets=@{}; $script:AdSids=@{}; $script:Accounts=@{}; $script:Token=@{}
    $script:GroupCache=@{}; $script:MissingGroups=@{}; $script:GroupNames=@{}
    $script:SidCache=@{}; $script:Complete=@{}; $script:DirectComplete=@{}
    $script:Clients=@{}; $script:Context=$null
    $script:LastFullBoot=$null; $script:Cred=$Credential; $script:CredentialRejected=$false; $script:DcList=@()
    $script:OnDC=$false; $script:CoreOS=$false
    $script:TargetUser=$UserName; $script:RunStart=Get-Date
    $script:TokenOwner=@{}; $script:Role=$null
}

function Add-Row($Table, $Record) { [void]$script:Data[$Table].Add([pscustomobject]$Record) }

function Get-BriefError($Problem) {
    $ex=$Problem.Exception
    if($null -eq $ex){return [string]$Problem}
    $deep=$ex.GetBaseException()
    $text=($deep.Message -replace '\s+',' ').Trim()
    if($text.Length -gt 450){$text=$text.Substring(0,450)+'...'}
    return "$($deep.GetType().Name): $text"
}

function Invoke-Stage([string]$Name,[scriptblock]$Work) {
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $status='Complete'; $note=''
    $count=$script:Data.Checks.Count
    if($script:TraceFile){Write-RunEvent START $Name}
    Write-Title $Name
    try {
        $ErrorActionPreference='Stop'
        & $Work
        if(@($script:Data.Checks | Select-Object -Skip $count | Where-Object Status -eq 'UNKNOWN').Count){$status='Partial'}
    } catch {
        $status='Partial'
        if($script:TraceFile){Write-RunEvent ERROR $Name $_}
        $note="$(Get-BriefError $_) ($([IO.Path]::GetFileName($_.InvocationInfo.ScriptName)) line $($_.InvocationInfo.ScriptLineNumber))"
        Add-Check 'Coverage' $Name UNKNOWN $note
        Add-Finding Warning 'INCOMPLETE_STAGE' 'A diagnostic stage was incomplete' "$Name - $note" 'Review the failed provider and permissions, then collect a new report.'
    }
    if($script:TraceFile){Write-RunEvent $status $Name -Ms $watch.ElapsedMilliseconds}
    Add-Row Stages ([ordered]@{Stage=$Name;Status=$status;Seconds=[math]::Round($watch.Elapsed.TotalSeconds,2);Detail=$note})
}

function Get-UtcString($Date) {
    if($null -eq $Date -or [string]::IsNullOrWhiteSpace([string]$Date)){return ''}
    try {
        if($Date -is [string] -and $Date -match '^/Date\((-?\d+)(?:[+-]\d+)?\)/$'){
            $Date=([DateTime]'1970-01-01Z').ToUniversalTime().AddMilliseconds([double]$Matches[1])
        }
        $stamp=[datetime]$Date
        if($stamp.Year -lt 1700){return ''}
        return $stamp.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ssZ')
    } catch {return ''}
}

function Read-SafeXml([string]$Path) {
    $options=New-Object System.Xml.XmlReaderSettings
    $options.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $options.XmlResolver=$null; $options.MaxCharactersInDocument=134217728
    $reader=[Xml.XmlReader]::Create($Path,$options)
    try { $doc=New-Object Xml.XmlDocument; $doc.XmlResolver=$null; $doc.Load($reader); return $doc }
    finally { $reader.Dispose() }
}

# Bounded non-interactive Windows utilities. Only internal, fixed executable names.
function Invoke-Utility([string]$Name,[string[]]$Arguments,[int]$Seconds=20) {
    $path=Join-Path ([Environment]::SystemDirectory) $Name
    if(-not (Test-Path -LiteralPath $path -PathType Leaf)){throw "$Name is unavailable."}
    $workDir=$null
    if($Name -eq 'gpresult.exe' -and $script:ReportDir){
        $Arguments=@($Arguments)
        for($i=1;$i -lt $Arguments.Count;$i++){
            if($Arguments[$i-1] -in '/x','/h' -and [IO.Path]::GetDirectoryName($Arguments[$i]) -eq $script:ReportDir){
                $workDir=$script:ReportDir
                $Arguments[$i]=[IO.Path]::GetFileName($Arguments[$i])
            }
        }
    }
    $pieces=foreach($part in $Arguments){
        if($part -match '["\r\n\x00]'){throw 'Invalid native argument.'}
        '"'+($part -replace '(\\+)$','$1$1')+'"'
    }
    $p=New-Object Diagnostics.Process
    if($workDir){$p.StartInfo.WorkingDirectory=$workDir}
    $p.StartInfo.FileName=$path; $p.StartInfo.Arguments=$pieces -join ' '
    $p.StartInfo.UseShellExecute=$false; $p.StartInfo.CreateNoWindow=$true
    $p.StartInfo.RedirectStandardOutput=$true; $p.StartInfo.RedirectStandardError=$true
    try {
        [void]$p.Start()
        $out=$p.StandardOutput.ReadToEndAsync(); $err=$p.StandardError.ReadToEndAsync()
        if(-not $p.WaitForExit($Seconds*1000)){
            try {$p.Kill()} catch {}
            throw "$Name exceeded $Seconds seconds."
        }
        $p.WaitForExit()
        [pscustomobject]@{Code=$p.ExitCode;Text=($out.Result+"`n"+$err.Result).Trim()}
    } finally {$p.Dispose()}
}

function Get-RoleLabel([int]$Number) {
    switch($Number){
        0 {'Standalone workstation'} 1 {'Domain workstation'}
        2 {'Standalone server'} 3 {'Member server'}
        4 {'Domain controller'} 5 {'Domain controller (PDC emulator)'}
        default {'Unknown'}
    }
}

function Add-CoverageGap($Area,$Name,$Reason) {Add-Check $Area $Name 'UNKNOWN' ([string]$Reason)}

function Get-SidLabel([string]$Sid) {
    if($script:GroupNames.ContainsKey($Sid)){return $script:GroupNames[$Sid]}
    if(-not $script:SidCache.ContainsKey($Sid)){
        $script:SidCache[$Sid]=if($ReplayPath){$Sid}else{Resolve-SidName $Sid}
    }
    $script:SidCache[$Sid]
}

function Get-HistoricalDelta([string]$Path) {
    if(Test-Path -LiteralPath $Path -PathType Container){$Path=Join-Path $Path 'findings.json'}
    $old=Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    if(-not $old.System.Computer -or $old.System.Computer -ne $script:Data.System.Computer -or $old.System.Domain -ne $script:Data.System.Domain){throw 'The baseline belongs to a different computer or domain.'}
    if($old.System.'Console user' -ne $script:Data.System.'Console user'){throw 'The target user differs from the baseline.'}
    $script:Data.System['Baseline UTC']=$old.GeneratedUtc
    foreach($table in 'Checks','Membership','Replication','Policies','Targeting'){
        $before=@{}; $after=@{}
        foreach($source in 'before','after'){
            $index=if($source -eq 'before'){$before}else{$after}
            $items=if($source -eq 'before'){$old.$table}else{$script:Data[$table]}
            foreach($i in $items){
                if($null -eq $i){continue}
                switch($table){
                    Checks {$key="$($i.Area) / $($i.Check)";$value=$i.Status}
                    Membership {$key="$($i.Account) / $($i.Kind) / $($i.Key)";$value="$($i.Status) | Present: $($i.Present) | Absent: $($i.Absent) | Unknown: $($i.Unknown)"}
                    Replication {$key="$($i.Source) -> $($i.Destination) / $($i.Partition)";$value="$($i.Status) | $($i.Code)"}
                    Policies {$key="$($i.DC) / $($i.Guid)";$value="$($i.Status) | $($i.AD) / $($i.SYSVOL)"}
                    Targeting {$key="$($i.GPO) / $($i.Side) / $($i.Type) / $($i.Item)";$value=$i.Result}
                }
                $index[$key]=[string]$value
            }
        }
        foreach($key in @(($before.Keys + $after.Keys) | Sort-Object -Unique)){
            if($before[$key] -ne $after[$key]){
                Add-Row Changes ([ordered]@{Area=$table;Subject=$key;Before=$(if($before.ContainsKey($key)){$before[$key]}else{'No evidence'});Now=$(if($after.ContainsKey($key)){$after[$key]}else{'No evidence'})})
            }
        }
    }
    Add-Check History 'Baseline comparison' INFO "$($script:Data.Changes.Count) changed observations. Missing evidence does not prove resolution."
}
