#requires -Version 5.1
# Standalone offline checks for the reviewed sources. No collection, repairs or stored cases.
# Invoke with -File. Exit 0 = all met, 2 = unmet criteria, 1 = harness error.
[CmdletBinding()]
param([switch]$Json)
$ErrorActionPreference = 'Stop'
$tools = Split-Path -Parent $PSScriptRoot
$kirp = Join-Path $tools 'Server-Triage'
$doctor = Join-Path $tools 'Domain-Doctor'
$results = New-Object System.Collections.ArrayList
function Test-Observation([string]$Id,[bool]$Met,[string]$Criterion,[string]$Observed) {
    $state = if ($Met) {'PASS'} else {'FAIL'}
    [void]$results.Add([pscustomobject][ordered]@{
        Id=$Id; Status=$state; Criterion=$Criterion; Observed=$Observed
    })
}
function Read-CodeTree([string]$Path) {
    $parseErrors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile($Path,[ref]$null,[ref]$parseErrors)
    if ($parseErrors.Count) { throw "Parse failed for $Path. $($parseErrors.Message)" }
    return $tree
}
function Test-CollectorLayout {
    $entry = Read-CodeTree (Join-Path $kirp 'Collect.ps1')
    $loop = $entry.Find({param($n)
        $n -is [Management.Automation.Language.ForEachStatementAst] -and
        $n.Variable.VariablePath.UserPath -eq 'moduleName'
    },$true)
    if (-not $loop -or $loop.Body.Extent.Text -notmatch 'Modules\\\$moduleName\.ps1') {
        throw 'Collector loader changed. Review the K01 check before running it.'
    }
    $names = @($loop.Condition.FindAll({param($n)
        $n -is [Management.Automation.Language.StringConstantExpressionAst]
    },$true) | ForEach-Object Value)
    if (-not $names.Count) { throw 'No collector modules found.' }
    $missing = @($names | Where-Object { -not (Test-Path -LiteralPath "$kirp\Modules\$_.ps1" -PathType Leaf) })
    Test-Observation K01 ($missing.Count -eq 0) 'All required modules exist at the loader paths' "Expected $($names.Count), missing $($missing.Count) [$($missing -join ', ')]"
    $versions = foreach ($part in 'Collect.ps1','README.md','Case-Record.txt','Modules\Report.ps1') {
        $raw = [IO.File]::ReadAllText((Join-Path $kirp $part))
        $m = [regex]::Match($raw,'KIRP\s+(\d+\.\d+(?:\.\d+)?)')
        if ($m.Success) { $m.Groups[1].Value } else { 'unknown' }
    }
    Test-Observation K02 ('unknown' -notin $versions -and @($versions | Sort-Object -Unique).Count -eq 1) 'Collector, README, case form and HTML identify the same version' ($versions -join ' / ')
}
function Test-CollectorPlatform {
    # A standalone copy cannot load the collector modules. Use synthetic CIM replies only.
    $probe=Join-Path $work 'Collect.ps1'
    Copy-Item -LiteralPath (Join-Path $kirp 'Collect.ps1') -Destination $probe
    function Get-CimInstance {
        [CmdletBinding()]
        param([string]$ClassName,[int]$OperationTimeoutSec)
        if($ClassName -ne 'Win32_OperatingSystem'){throw 'Unexpected inventory request.'}
        if($sample[1] -eq -1){throw 'Synthetic CIM access error.'}
        [pscustomobject]@{Caption=$sample[0];ProductType=$sample[1];Version=$sample[2]}
    }
    function Start-Process {throw 'No elevation is allowed during a platform check.'}
    $profiles=@(
        @('Windows 11 Enterprise',1,'10.0.26300',4,'Windows client detected'),
        @('Windows 10 Pro',1,'10.0.19045',4,'Windows client detected'),
        @('Windows Server 2012',3,'6.2.9200',0,'Platform check only'),
        @('Domain controller',2,'10.0.20348',0,'Platform check only'),
        @('Member server',3,'10.0.26300',0,'Platform check only'),
        @('Old server',3,'6.1.7601',4,'version is too old'),
        @('Unknown type',0,'10.0',1,'incomplete or unknown'),
        @('Unknown version',3,'not-a-version',1,'incomplete or unknown'),
        @('Read error',-1,'',1,'CIM/WMI access')
    )
    $n=0
    foreach($package in $kirp,$doctor){
        $files=@(Get-ChildItem -LiteralPath $package -File | Where-Object Extension -in '.cmd','.ps1')
        $bad=@(foreach($file in $files){
            $body=[IO.File]::ReadAllText($file.FullName)
            if($file.Extension -eq '.cmd' -and $body -match '[\u0600-\u06FF]|(?im)^\s*pause\s*$'){$file.Name}
            if($body -match '(?im)^(?=.*(?:Write-Host|Read-Host|Write-Warning|Write-Error|Write-Progress|throw )).*[\u0600-\u06FF]'){$file.Name}
        })
        Test-Observation ('CLI-'+(Split-Path $package -Leaf)) ($bad.Count -eq 0) 'English console messages and launcher prompts' ($bad -join ', ')
    }
    foreach($sample in $profiles){
        $n++
        $lines=& $probe -CheckPlatform 6>&1
        $code=$LASTEXITCODE
        $output=$lines -join ' '
        $ok=$output -notmatch '[\u0600-\u06FF]' -and $code -eq $sample[3] -and $output.Contains($sample[4]) -and $output.Contains("[KIRP $code]") -and
            $output -notmatch 'Approve the Windows UAC|Collection stopped' -and !(Test-Path -LiteralPath (Join-Path $work 'Results'))
        if($sample[1] -eq 1){$ok=$ok -and $output.Contains($sample[0]) -and $output.Contains('No report created')}
        Test-Observation "OS$n" $ok "$($sample[0]) platform message and exit code" "Expected $($sample[3]), observed $code"
    }
}
function Test-EventMapping {
    # Import only the two literal lookup tables and the decoder. Never source the provider loop.
    $tree = Read-CodeTree "$kirp\Modules\Events.ps1"
    $counts = @{}
    foreach ($node in $tree.EndBlock.Statements) {
        if ($node -is [Management.Automation.Language.AssignmentStatementAst] -and
            $node.Left.Extent.Text -in '$labels','$rdpLabels') {
            $value = $node.Right.Expression.SafeGetValue()
            Set-Variable -Name $node.Left.VariablePath.UserPath -Value $value -Scope Local
        }
        if ($node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in 'Pick','Get-EventLead','DecodeEvent') {
            . ([scriptblock]::Create($node.Extent.Text))
        }
    }
    $r = [pscustomobject]@{
        Id=4624; RecordId=81; ProviderName='Microsoft-Windows-Security-Auditing'
        TimeCreated=[datetime]'2026-01-02T03:04:05Z'
        Payload='<Event><EventData><Data Name="TargetUserName">alex</Data><Data Name="TargetDomainName">EXAMPLE</Data><Data Name="LogonType">10</Data><Data Name="TargetLogonId">0xabc</Data><Data Name="IpAddress">192.0.2.17</Data></EventData></Event>'
    }
    $r | Add-Member -MemberType ScriptMethod -Name ToXml -Value { return $this.Payload }
    $row = DecodeEvent $r 'Security'
    $ok = $row.Target -eq 'alex' -and $row.Domain -eq 'EXAMPLE' -and $row.SourceAddress -eq '192.0.2.17' -and
          $row.LogonType -eq '10' -and $row.TargetLogonId -eq '0xabc' -and $row.RecordID -eq 81 -and $row.UTC -eq '2026-01-02T03:04:05.0000000Z'
    Test-Observation K03 $ok 'Security 4624 preserves named fields and UTC' "$($row.EventID) $($row.Domain) $($row.TargetLogonId) $($row.UTC)"
    $r.Payload = '<Event><EventData><Data Name="AccountName">alex</Data><Data Name="AccountDomain">EXAMPLE</Data><Data Name="LogonID">0xabc</Data><Data Name="SessionName">RDP-Tcp#7</Data><Data Name="ClientName">QA</Data><Data Name="ClientAddress">192.0.2.17</Data></EventData></Event>'
    foreach ($id in 4778,4779) {
        $r.Id = $id
        $row = DecodeEvent $r 'Security'
        $keptDomain = 'EXAMPLE' -in @($row.Domain,$row.SubjectDomain,$row.AccountDomain)
        $keptId = '0xabc' -in @($row.LogonID,$row.TargetLogonId,$row.SubjectLogonId)
        $keptSession = $row.SessionName -eq 'RDP-Tcp#7'
        Test-Observation "K04-$id" ($keptDomain -and $keptId -and $keptSession) "Security $id preserves correlation fields" "Domain=$keptDomain, LogonID=$keptId, SessionName=$keptSession"
    }
}
function Test-CaseVerification {
    $case = Join-Path $work 'sample'
    [void][IO.Directory]::CreateDirectory((Join-Path $case '01_System'))
    $file = Join-Path $case '01_System\sample.txt'
    $manifest = Join-Path $case 'Manifest.csv'
    $sidecar = Join-Path $case 'Manifest.sha256'
    [IO.File]::WriteAllText($file,'Alpha')
    $csvFlags=@{Encoding='UTF8'}
    if ($PSVersionTable.PSVersion.Major -lt 6) { $csvFlags.NoTypeInformation=$true }
    [pscustomobject]@{
        Path='01_System\sample.txt'; Bytes=5; SHA256=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    } | Export-Csv -LiteralPath $manifest @csvFlags
    $digest = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash
    [IO.File]::WriteAllText($sidecar,$digest)
    function Test-VerificationCode($Id,$Expected,$Label) {
        & "$kirp\Verify.ps1" -CasePath $case -ExpectedHash $digest *> $null
        $code = $LASTEXITCODE
        Test-Observation $Id ($code -eq $Expected) $Label "Exit $code, expected $Expected"
    }
    Test-VerificationCode K05 0 'Accept an unchanged case with an independently computed digest'
    [IO.File]::WriteAllText($file,'Bravo')
    Test-VerificationCode K06 1 'Reject a same-length content change'
    [IO.File]::WriteAllText($file,'Alpha')
    [IO.File]::WriteAllText($sidecar,('0'*64))
    Test-VerificationCode K07 1 'Reject a changed sidecar'
    [IO.File]::WriteAllText($sidecar,$digest)
    [IO.File]::WriteAllText("$case\extra.txt",'Extra')
    Test-VerificationCode K08 1 'Reject an extra file'
    Remove-Item -LiteralPath "$case\extra.txt"
    Remove-Item -LiteralPath $file
    Test-VerificationCode K09 1 'Reject a missing file'
}
function Test-DoctorReports {
    $script:ToolRoot=$doctor
    $ToolVersion='QA'
    $Company='QA'
    $CompanyUrl='https://example.test'
    $CompanyMail='qa@example.test'
    $ReplayPath=$null
    foreach ($lib in 'Core','PolicyResults','Report') { . "$doctor\lib\$lib.ps1" }
    New-DiagnosticState
    $script:ReportDir = Join-Path $work 'source'
    [void][IO.Directory]::CreateDirectory($script:ReportDir)
    $d=$script:Data
    $d.System['Computer']='QA01'
    $d.System['Domain']='example.test'
    $d.System['Console user']='EXAMPLE\alex'
    $d.System['RSoP Computer']='EXAMPLE\QA01'
    Add-Row Checks ([ordered]@{Area='QA';Check='Example';Status='PASS';Value='Example'})
    Add-Row EventLogs ([ordered]@{Host='QA01';Log='System';Status='PARTIAL';Records=300;Detail='Sample'})
    Export-Report
    $summary=$d.Summary
    $partialVisible = $summary.Verdict -match 'partial|incomplete|limited|review' -or $summary.Partial -gt 0 -or $summary.PartialLogs -gt 0
    Test-Observation D01 $partialVisible 'Summary discloses a partial event sample' "EventLogs=PARTIAL, verdict=$($summary.Verdict), unknown=$($summary.Unknown)"
    $d.EventLogs.Clear()
    Add-Row Drives ([ordered]@{Side='User';Drive='Q:';Action='Update';Status='WARN';Result='5'})
    Export-Report
    Test-Observation D02 ($d.Summary.Warnings -gt 0 -or $d.Summary.Verdict -match 'review|warn|investigate' -or $d.Summary.DriveWarnings -gt 0) 'Summary discloses drive warnings' "Drives=WARN, verdict=$($d.Summary.Verdict), warnings=$($d.Summary.Warnings)"
    foreach ($pair in @(@('a','Yes','Yes'),@('b','No','Yes'),@('c','Unknown','Unknown'))) {
        Add-Row ExpectedGroups ([ordered]@{Account='User';Requested='QA';DC=$pair[0];Direct=$pair[1];Primary='No';Effective=$pair[2];Policy='Unknown'})
    }
    Add-Row Targeting ([ordered]@{GPO='Sample';Side='User';Type='Drive';Item='Q';Scope='Applied';Result='BLOCKED';DC='dc1.example.test';Evaluation='Example'})
    Add-Row Checks ([ordered]@{Area='Coverage';Check='QA stage';Status='UNKNOWN';Value='Sample read failed'})
    Add-Row Stages ([ordered]@{Stage='QA stage';Status='Partial';Detail='Sample read failed'})
    Add-Row Findings ([ordered]@{Severity='Warning';Code='INCOMPLETE_STAGE';Title='Test';Detail='QA stage';Fix='Review'})
    Export-Report
    $csv = @(Import-Csv -LiteralPath "$script:ReportDir\tables\ExpectedGroups.csv" -Encoding UTF8)
    $jsonData = [IO.File]::ReadAllText("$script:ReportDir\findings.json") | ConvertFrom-Json
    $mismatches = @($jsonData.ExpectedGroups | Where-Object {
        $dc=$_.DC
        $other=@($csv | Where-Object DC -eq $dc)
        $other.Count -ne 1 -or $other[0].Direct -ne $_.Direct -or $other[0].Effective -ne $_.Effective
    })
    Test-Observation D03 ($mismatches.Count -eq 0 -and $csv.Count -eq 3) 'ExpectedGroups CSV preserves Direct and Effective from JSON' "Mismatched rows $($mismatches.Count) / 3"
    $ReplayPath=$script:ReportDir
    New-DiagnosticState
    Read-PreviousRun $ReplayPath 6>$null
    $t=$script:Data.Targeting[0]
    Test-Observation D04 ($t.DC -eq 'dc1.example.test' -and $t.Scope -eq 'Applied') 'Replay keeps the source controller and policy scope' "DC=[$($t.DC)] Scope=[$($t.Scope)]"
    $evidence = $script:Data | ConvertTo-Json -Depth 10 -Compress
    Test-Observation D05 ($evidence -match 'QA stage') 'Replay keeps a trace of an incomplete source stage' "Source stage retained=$($evidence -match 'QA stage')"
    $native = '<Rsop><ComputerResults><Name>EXAMPLE\QA02</Name><SecurityGroup><SID>S-1-5-11</SID></SecurityGroup><GPO><Name>Foreign</Name><Link><AppliedOrder>1</AppliedOrder></Link></GPO></ComputerResults></Rsop>'
    [IO.File]::WriteAllText("$ReplayPath\gpresult.xml",$native)
    New-DiagnosticState
    $rejected=$false
    try { Read-PreviousRun $ReplayPath 6>$null } catch { if ($_.Exception.Message -match 'identity|mismatch|computer|host') { $rejected=$true } else { throw } }
    $foreign=@($script:Data.Gpos | Where-Object Name -eq Foreign).Count
    Test-Observation D06 ($rejected -or ($foreign -eq 0 -and -not $script:Token.Computer)) 'Do not merge QA02 computer policy with QA01 JSON' "Imported policy rows from QA02=$foreign, rejected=$rejected"
    $matching=$native.Replace('QA02','QA01').Replace('Foreign','Local')
    [IO.File]::WriteAllText("$ReplayPath\gpresult.xml",$matching)
    New-DiagnosticState
    Read-PreviousRun $ReplayPath 6>$null
    $applied = @($script:Data.Gpos | Where-Object { $_.Name -eq 'Local' -and $_.Status -eq 'Applied' }).Count
    Test-Observation D07 ($applied -eq 1 -and 'S-1-5-11' -in $script:Token.Computer) 'Import one policy and its group for the matching computer' "Applied policies=$applied"
    $anotherUser = '<Rsop><UserResults><Name>OTHER\alex</Name><SecurityGroup><SID>S-1-5-11</SID></SecurityGroup></UserResults></Rsop>'
    [IO.File]::WriteAllText("$ReplayPath\gpresult.xml",$anotherUser)
    New-DiagnosticState
    Read-PreviousRun $ReplayPath 6>$null
    $excluded = -not $script:Token.User -and 'User identity' -in $script:Data.Checks.Check
    Test-Observation D08 $excluded 'Exclude an explicitly different user and flag the identity gap' "Excluded with warning=$excluded"
}
if ($env:OS -ne 'Windows_NT') { throw 'Windows PowerShell 5.1 or PowerShell 7 on Windows is required.' }
$parentDir = (Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName.TrimEnd('\')
$leafName = 'OurTools-QA-' + [guid]::NewGuid().ToString('N')
$work = Join-Path $parentDir $leafName
[void](New-Item -Path $work -ItemType Directory -ErrorAction Stop)
try {
    Test-CollectorLayout
    Test-CollectorPlatform
    Test-EventMapping
    Test-CaseVerification
    Test-DoctorReports
} finally {
    $own = Get-Item -LiteralPath $work -Force
    if ($own.Parent.FullName.TrimEnd('\') -ne $parentDir -or $own.Name -ne $leafName -or
        ($own.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected temporary folder. No recursive cleanup performed.'
    }
    Remove-Item -LiteralPath $own.FullName -Recurse -Force
}
$failed = @($results | Where-Object Status -eq FAIL).Count
if ($Json) {
    [pscustomobject][ordered]@{
        PowerShell=$PSVersionTable.PSVersion.ToString()
        Total=$results.Count; Passed=$results.Count-$failed; Failed=$failed; Checks=$results
    } | ConvertTo-Json -Depth 6
} else {
    $results | ForEach-Object { '{0} {1} {2} | {3}' -f $_.Status,$_.Id,$_.Criterion,$_.Observed }
    Write-Output "$($results.Count) checks, $failed unmet criteria on PowerShell $($PSVersionTable.PSVersion)"
}
if ($failed) { exit 2 }
exit 0
