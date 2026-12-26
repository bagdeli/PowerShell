#requires -Version 5.1
# No network, live Windows logs, real accounts, system-wide process inventory or AV execution.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. "$root\Server-Triage\LogArchive.ps1"
. "$root\Server-Triage\ImageAudit.ps1"
. "$root\Domain-Doctor\lib\Archive.ps1"
$count=0
function Confirm-Example($ok,$label){
    if(!$ok){throw "FAILED $label"}
    $script:count++
}
function Get-LogBoundary([string]$Name,[bool]$Reverse,[switch]$File){
    if($Reverse){return '2026-01-03T00:00:00.000Z'}
    '2026-01-02T22:00:00.000Z'
}
$leaf='Kavosh-Archive-'+[guid]::NewGuid().ToString('N')
$parent=(Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName.TrimEnd('\')
$temp=[IO.Directory]::CreateDirectory((Join-Path $parent $leaf)).FullName
try{
    $until=([datetimeoffset]'2026-01-03T00:00:00Z').UtcDateTime
    $since=$until.AddDays(-2)
    $windows=Get-LogSelections 'Security=6;App=all;System=2026-01-01T04:05:06Z..2026-01-02T01:02:03Z' $until
    Confirm-Example (($until-$windows.Security.Since).TotalHours -eq 6 -and $windows.App.Since.Year -eq 1601) 'relative and full windows'
    Confirm-Example ($windows.System.Since.Hour -eq 4 -and $windows.System.Until.Second -eq 3) 'explicit UTC'
    foreach($bad in 'X=0','X=-1','Security=1;security=2','X=12..13','X=2026-01-02T00:00:00Z..2026-01-01T00:00:00Z','X=2026-01-01T00:00:00Z..2030-01-01T00:00:00Z'){
        $fail=$false
        try{[void](Get-LogSelections $bad $until)}catch{$fail=$true}
        Confirm-Example $fail 'bad range rejected'
    }
    $fake=[pscustomobject]@{Queries=@{}}
    $fake|Add-Member ScriptMethod GetLogNames {return @('Security','System','Application','Sample/Empty','Sample/Denied','Sample-Full','Sample/Full')}
    $fake|Add-Member ScriptMethod GetLogInformation {
        param($name,$type)
        if($name -eq 'Sample/Denied'){throw 'access denied'}
        [pscustomobject]@{RecordCount=$(if($name -eq 'Sample/Empty'){0}else{120});FileSize=4096}
    }
    $fake|Add-Member ScriptMethod ExportLog {
        param($name,$type,$query,$path)
        $this.Queries[$name]=$query
        [IO.File]::WriteAllText($path,("Sample data $name"+[char]10)*120)
    }
    $out=Join-Path $temp 'deep'
    Start-LogArchive $out $since $until 16 'Security=6' Deep
    Export-LocalEventArchive @('Security','Security','Optional') {} $fake
    $summary=Complete-LogArchive
    Confirm-Example ($summary.Sources -eq 8 -and $summary.Limited -eq 1 -and $summary.Empty -eq 1 -and $summary.Skipped -eq 1) 'status accounting and deduplication'
    Confirm-Example ($summary.EventRecords -eq 600 -and $summary.Saved -eq 5) 'full event counts beyond preview caps'
    Confirm-Example ($summary.Entries[0].HistoryHours -eq 2 -and $fake.Queries.Security.Contains('2026-01-02T18:00:00.000Z')) 'observed span and requested filter are distinct'
    Confirm-Example ($summary.StoredBytes -eq (Get-ChildItem -LiteralPath $out -Filter '*.zip' | Measure-Object Length -Sum).Sum) 'compressed budget equals actual output'
    $zipped=@($summary.Entries|Where-Object File)
    foreach($item in $zipped){
        $p=Join-Path $out $item.File
        $zip=[IO.Compression.ZipFile]::OpenRead($p)
        try{
            $stream=$zip.Entries[0].Open()
            try{Confirm-Example ((Get-LogStreamHash $stream) -eq $item.RawSHA256 -and (Get-LogFileHash $p) -eq $item.SHA256) 'verified archive and original'}finally{$stream.Dispose()}
        }finally{$zip.Dispose()}
    }
    $receipt=Get-LogFileHash "$out\Archive.json"
    $ok=& "$root\Server-Triage\Test-KavoshArchive.ps1" -Path $out -ExpectedHash $receipt
    Confirm-Example ($ok.Verified -and $ok.Records -eq 600 -and $LASTEXITCODE -eq 0) "Archive verification $ok"
    [IO.File]::AppendAllText("$out\Archive.csv","mutated")
    $bad=& "$root\Domain-Doctor\Test-KavoshArchive.ps1" -Path $out -ExpectedHash $receipt
    Confirm-Example ($LASTEXITCODE -eq 1 -and $bad -match 'changed file') 'changed archive CSV rejected'
    $quick=Join-Path $temp 'quick'
    Start-LogArchive $quick $since $until 16 'System=2' Quick
    Export-LocalEventArchive @('Security') {} $fake
    Confirm-Example ($script:LogStore.Entries.Count -eq 2) 'priority plus overrides only'
    $small=New-LogEntry 'Example' 'Budget' 'Trace'
    $src=Join-Path $out 'Archive.csv'
    Confirm-Example (!(Save-LogZip $small $src 'small.log' 1) -and !(Test-Path -LiteralPath "$quick\small.log")) 'reject over-budget output'
    $script:LogStore.Used=$script:LogStore.Budget
    Save-LocalEventChannel $fake 'System' {}
    Confirm-Example ($script:LogStore.Entries[-1].State -eq 'PARTIAL') 'storage exhaustion visible'
    $event=[pscustomobject]@{Payload='';Id=1102;TimeCreated=$until;MachineName='demo';ProviderName='Microsoft-Windows-Eventlog';RecordId=6}
    $event|Add-Member ScriptMethod ToXml {return $this.Payload}
    $event.Payload='<Event><UserData><LogFileCleared><SubjectUserName>alex</SubjectUserName><SubjectDomainName>DEMO</SubjectDomainName><SubjectUserSid>S-1-5-21-1</SubjectUserSid><SubjectLogonId>0x123</SubjectLogonId></LogFileCleared></UserData></Event>'
    $a=Convert-AuditRecord $event Security
    Confirm-Example ($a.Actor -eq 'alex' -and $a.ActorDomain -eq 'DEMO' -and $a.ActorSID -eq 'S-1-5-21-1' -and $a.Target -eq 'Security' -and $a.LogonID -eq '0x123') 'clear event actor account SID and logon session'
    $event.Id=104
    $event.Payload='<Event><System><Security UserID="S-1-5-18"/></System><UserData><LogFileCleared><Channel>Application</Channel></LogFileCleared></UserData></Event>'
    $a=Convert-AuditRecord $event System
    Confirm-Example ($a.Actor -eq 'Unknown' -and $a.ActorSID -eq 'S-1-5-18' -and $a.Target -eq 'Application') 'no attribution invented'
    $event.ProviderName='unrelated'
    Confirm-Example ($null -eq (Convert-AuditRecord $event System)) 'unrelated provider excluded'
    foreach($id in 4720,4726,4725,4732,4781,4741){
        $event.Id=$id
        $event.Payload='<Event><System><Keywords>0x8020000000000000</Keywords></System><EventData><Data Name="SubjectUserName">operator</Data><Data Name="TargetUserName">demo-account</Data><Data Name="TargetSid">S-1-5-21-42</Data></EventData></Event>'
        $a=Convert-AuditRecord $event Security
        Confirm-Example ($a.EventID -eq $id -and $a.Actor -eq 'operator' -and $a.Target -eq 'demo-account' -and $a.TargetSID -eq 'S-1-5-21-42' -and $a.Outcome -eq 'Audit success') "actor and target $id"
    }
    function Get-CimInstance($ClassName,$Filter,$Property){
        if($ClassName -ne 'Win32_NTLogEvent' -or $Filter.Contains('EventType')){throw 'Wrong source or scope'}
        foreach($i in 1..315){[pscustomobject]@{RecordNumber=$i;TimeGenerated=$until;EventType=3;Message="sample $i"}}
    }
    Start-LogArchive (Join-Path $temp 'dc') $since $until 32
    Save-ControllerEvents 'demo.example.test' 'System' @{}
    $dc=$script:LogStore.Entries[0]
    Confirm-Example ($dc.State -eq 'OK' -and $dc.Records -eq 315 -and $dc.File -like '*.jsonl.zip') "controller stream exceeds UI sample $($dc.Detail)"
    function Get-CimInstance($ClassName,$Filter,$Property){
        if($ClassName -ne 'Win32_Process'){throw 'Only the current test process is available.'}
        $me=Get-Process -Id $PID
        foreach($idx in 1,2){
            [pscustomobject]@{ProcessId=$me.Id;Name='QA process';CreationDate=$me.StartTime;ExecutablePath=$me.Path}
        }
        [pscustomobject]@{ProcessId=0;Name='Protected';ExecutablePath=$null}
    }
    $self=@(Get-ProcessFiles Quick)
    Confirm-Example ($self.Count -eq 3 -and $self[0].SHA256.Length -eq 64 -and $self[0].SHA256 -eq $self[1].SHA256) 'duplicate image associations keep the same digest'
    Confirm-Example ($self[2].Result -eq 'Unavailable') 'unreadable image remains unresolved'
    $self=@(Get-ProcessFiles Deep)
    Confirm-Example (@($self|Where-Object {$_.Type -eq 'Module' -and $_.SHA256}).Count -gt 0) 'deep view covers modules in isolated test process'
    function Read-Host($prompt){$script:answers.Dequeue()}
    $script:answers=New-Object 'Collections.Generic.Queue[string]'
    foreach($answer in '3','D','7','n','Security=2;System=all','256','N','N','Y'){$script:answers.Enqueue($answer)}
    $plan=Read-CollectionPlan 30 512 3650 -ServerTool
    Confirm-Example ($plan.Profile -eq 'Deep' -and $plan.Days -eq 7 -and $plan.Budget -eq 256 -and $plan.Hours -eq 'Security=2;System=all') 'interactive advanced settings'
    foreach($answer in '1','N','Y'){$script:answers.Enqueue($answer)}
    $plan=Read-CollectionPlan 3 256 90
    Confirm-Example ($plan.Profile -eq 'Quick' -and $plan.Days -eq 1 -and $plan.Images -eq 'Off') 'quick domain default'
    foreach($answer in '1','S','Y'){$script:answers.Enqueue($answer)}
    $plan=Read-CollectionPlan 3 256 90
    Confirm-Example ($plan.Images -eq 'SignQuick' -and !$plan.Pin) 'Signature mode without ClamAV'
    foreach($part in 'Server-Triage\Collect.ps1','Domain-Doctor\Invoke-KavoshDomainDoctor.ps1'){
        $source=Get-Content -LiteralPath (Join-Path $root $part) -Encoding UTF8 -Raw
        $ast=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$null,[ref]$null)
        $menu=$ast.Find({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -like '*$Interactive*' -and $n.Clauses[0].Item2.Extent.Text -match 'Read-CollectionPlan'},$true)
        if(!$menu){throw "Missing interactive block: $part"}
        $fragment=[scriptblock]::Create($ast.ParamBlock.Extent.Text+";" + $menu.Clauses[0].Item2.Extent.Text.Trim('{}')+';return $plan')
        $answersForMenu=if($part -like 'Server*'){@('1','N','N','Y')}else{@('1','N','Y')}
        foreach($answer in $answersForMenu){$script:answers.Enqueue($answer)}
        $selection=& $fragment -Profile Deep -Interactive
        Confirm-Example ($selection.Days -eq 1 -and $selection.Profile -eq 'Quick' -and $selection.Mode -eq 'Evidence') "bound menu defaults $part"
    }
    $script:answers.Enqueue('Q')
    Confirm-Example ($null -eq (Read-CollectionPlan 30 512 3650)) 'menu cancel'
    function Get-KavoshTrustFolder {Join-Path $temp 'TestTrust'}
    foreach($answer in '1','d',''){$script:answers.Enqueue($answer)}
    $plan=Read-CollectionPlan 3 256 90 -KitRoot $temp
    Confirm-Example ($plan.Images -eq 'SignDeep' -and !$plan.Pin -and !$script:answers.Count) 'D followed by Enter without a kit'
    foreach($answer in '1','Q','C','Q',''){$script:answers.Enqueue($answer)}
    $plan=Read-CollectionPlan 30 512 3650 -ServerTool -KitRoot $temp
    Confirm-Example ($plan.Images -eq 'SignQuick' -and $plan.Mode -eq 'Evidence' -and !$plan.Pin) 'Server without optional antivirus'
    $kitPath=Join-Path $temp 'Offline'
    [void][IO.Directory]::CreateDirectory("$kitPath\ClamAV")
    [IO.File]::WriteAllText("$kitPath\ClamAV\clamscan.exe",'test only - never executed')
    [IO.File]::WriteAllText("$kitPath\Source.json",(@{Scanner='Fixture';PreparedUTC=[datetime]::UtcNow.ToString('o')}|ConvertTo-Json))
    & {foreach($relative in 'ClamAV\clamscan.exe','Source.json'){
        [pscustomobject]@{Path=$relative;SHA256=(Get-LogFileHash "$kitPath\$relative")}
    }} | Export-Csv -LiteralPath "$kitPath\Files.csv" -NoTypeInformation -Encoding UTF8
    $digest=Get-LogFileHash "$kitPath\Files.csv"
    $failed=$false
    try{[void](Resolve-KavoshReceipt $temp '')}catch{$failed=$true}
    Confirm-Example $failed 'An inventory cannot authorize itself'
    $proof=Save-KavoshReceipt $digest
    foreach($answer in '1','D',''){$script:answers.Enqueue($answer)}
    $plan=Read-CollectionPlan 3 256 90 -KitRoot $temp
    Confirm-Example ($plan.Images -eq 'Deep' -and $plan.Pin -eq $digest -and !$script:answers.Count) 'Automatic receipt, no hash prompt'
    Confirm-Example ((Get-VerifiedClam $temp '').Receipt -eq $digest) 'Full file verification with saved trust'
    [IO.File]::AppendAllText("$kitPath\ClamAV\clamscan.exe",'modified')
    $failed=$false
    try{[void](Get-VerifiedClam $temp '')}catch{$failed=$true}
    Confirm-Example $failed 'Modified engine blocked'
    [IO.File]::AppendAllText("$kitPath\Files.csv",'modified')
    foreach($answer in '1','D','B','invalid','D',''){$script:answers.Enqueue($answer)}
    $plan=Read-CollectionPlan 30 512 3650 -ServerTool -KitRoot $temp
    Confirm-Example ($plan.Images -eq 'SignDeep' -and $plan.Engine -eq 'Defender' -and !$plan.Pin) 'Changed inventory blocked, retry menu, preserve requested Defender'
    function Get-VerifiedClam($base,$pin){
        if($pin -ne 'test-only'){throw 'Unexpected kit.'}
        [pscustomobject]@{Exe="$temp\ClamAV\mock.exe";Stale=$false;Version='Simulated';PreparedUTC=$until}
    }
    $example=Join-Path $temp 'example.txt'
    [IO.File]::WriteAllText($example,'plain test')
    function Get-ProcessFiles($depth){
        [pscustomobject]@{ProcessID=1;Path=$example;SHA256=(Get-LogFileHash $example);Result='Unconfirmed';Detail=''}
    }
    function Start-Process($FilePath,$WorkingDirectory,$ArgumentList,[switch]$NoNewWindow,[switch]$Wait,[switch]$PassThru,$RedirectStandardOutput,$RedirectStandardError){
        if($ArgumentList -notlike '*--file-list=*' -or $ArgumentList -match 'virusTotal|https|--remove'){throw 'invalid local plan'}
        [IO.File]::WriteAllText($RedirectStandardOutput,($example+': '+$script:result))
        [IO.File]::WriteAllText($RedirectStandardError,'')
        [pscustomobject]@{ExitCode=$script:exitCode}
    }
    foreach($case in @(@('OK',0,'OK'),@('Test FOUND',1,'REVIEW'),@('Not opened ERROR',2,'ERROR'),@('no result',0,'PARTIAL'))){
        $script:result=$case[0];$script:exitCode=$case[1]
        $ans=Invoke-ImageAudit $temp "$temp\Images" Deep 'test-only'
        Confirm-Example ($ans.State -eq $case[2]) "process assessment $($case[2]) $($ans.Detail)"
    }
    function Get-AuthenticodeSignature($LiteralPath){[pscustomobject]@{Status='Valid';SignerCertificate=@{Subject='Example signer'}}}
    $ans=Invoke-ImageAudit $temp "$temp\Signs" SignQuick ''
    Confirm-Example ($ans.State -eq 'OK' -and $ans.Signatures[0].Issuer -eq 'Example signer') 'Signature output and hash verification'
    Write-Output "PASS $count archive and audit checks on PowerShell $($PSVersionTable.PSVersion)"
}finally{
    $own=Get-Item -LiteralPath $temp -Force
    if($own.Parent.FullName.TrimEnd('\') -eq $parent -and $own.Name -eq $leaf -and -not ($own.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        Remove-Item -LiteralPath $own.FullName -Recurse -Force
    }
}
