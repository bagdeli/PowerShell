#requires -Version 5.1
# Synthetic render and scan simulation only. Do not execute Collect.ps1 or any engine.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$base=Join-Path (Split-Path -Parent $PSScriptRoot) 'AmIExpose\KIRP'
$leaf='Kavosh-render-'+[guid]::NewGuid().ToString('N')
$parent=(Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName.TrimEnd('\')
$root=(New-Item -Path (Join-Path $parent $leaf) -ItemType Directory).FullName
$nTests=0
function Assert-Render($Condition,$Label){
    if(-not $Condition){throw "FAILED $Label"}
    $script:nTests++
}
try {
    $utf=New-Object Text.UTF8Encoding($true)
    $log=Join-Path $root 'collection.log'
    $status=New-Object Collections.ArrayList
    $notes=New-Object Collections.ArrayList
    $roles=New-Object Collections.ArrayList
    $runs=New-Object Collections.ArrayList
    $leads=New-Object Collections.ArrayList
    $preview=New-Object Collections.ArrayList
    $features=@(); $apps=@(); $services=@(); $hot=@(); $counts=@{'Security / 4624 / Logon success'=3}
    $machine='QA-01'; $brand='Kavosh'; $caseId='synthetic'; $os=@{Caption='QA <sample>';Version='10';BuildNumber='1'}
    $principal=@{Identity=@{Name='EXAMPLE\qa'}}
    $toolVersion=([IO.File]::ReadAllText("$base\Tool.json")|ConvertFrom-Json).Version
    $started=[datetime]::UtcNow; $from=$started.AddDays(-1).ToString('o'); $to=$started.ToString('o'); $Days=1
    $Mode='Evidence'; $Engine='Auto'; $scanReview=0; $exitStatus=0
    $scanDir=(New-Item -Path "$root\09_Scan" -ItemType Directory).FullName
    foreach($part in 'Core','Scan','Report'){. "$base\Modules\$part.ps1"}
    function Start-Process($FilePath,$WorkingDirectory,$ArgumentList,[switch]$NoNewWindow,[switch]$Wait,[switch]$PassThru,$RedirectStandardOutput,$RedirectStandardError){
        [IO.File]::WriteAllText($RedirectStandardOutput,$script:sample)
        [IO.File]::WriteAllText($RedirectStandardError,'')
        [pscustomobject]@{ExitCode=$script:fakeExit}
    }
    function Get-CimInstance {throw 'No live providers in this test.'}
    Invoke-Triage
    Assert-Render ($runs.Count -eq 0 -and $notes[0] -match 'Evidence only') 'Evidence mode skips scanners'
    Snapshot '09_Scan/Test' {[pscustomobject]@{Name='Synthetic'}}
    Assert-Render ($status[0].State -eq 'OK' -and $status[0].Rows -eq 1) 'Snapshot row count'
    Mark 'Optional' SKIP 0 'Fixture'
    Mark 'Empty' EMPTY 0 'Fixture'
    Publish
    $summary=[IO.File]::ReadAllText("$root\Summary.json") | ConvertFrom-Json
    Assert-Render ($summary.Version -eq $toolVersion -and $summary.EventCounts[0].Count -eq 3) 'Version and event count'
    Assert-Render ($summary.Skipped -eq 1 -and $summary.Empty -eq 1 -and $summary.FailedOrPartial -eq 0) 'Coverage categories'
    Assert-Render ([IO.File]::ReadAllText("$root\Report.html").Contains('QA &lt;sample&gt;')) 'HTML escapes evidence'
    Assert-Render ([IO.File]::ReadAllText("$root\Forensic.txt").Contains('Synthetic')) 'Snapshot in text'
    $Mode='Quick'; $Engine='Both'; $fakeExe=Join-Path $base 'simulated.exe'
    $fakeExit=1; $sample='Detection (simulated)'
    Invoke-Scanner 'ClamAV' $fakeExe @($root)
    Assert-Render ($runs[0].State -eq 'REVIEW' -and $scanReview -eq 1) 'ClamAV detection never marked OK'
    $fakeExit=2; $sample='Indeterminate result'
    Invoke-Scanner 'Defender' $fakeExe @($root)
    Assert-Render ($runs[1].State -eq 'PARTIAL' -and $scanReview -eq 2) 'Defender 2 requires review'
    $fakeExit=0; $sample='Scanned files: 0'
    Invoke-Scanner 'ClamAV' $fakeExe @($root)
    Assert-Render ($runs[2].State -eq 'PARTIAL') 'Zero files cannot pass'
    $exitStatus=3
    Publish
    $after=[IO.File]::ReadAllText("$root\Summary.json") | ConvertFrom-Json
    Assert-Render ($after.PlannedExitCode -eq 3 -and $after.ScannerRuns.Count -eq 3 -and $after.ScannerReviews -eq 2 -and $after.FailedOrPartial -eq 2) 'Combined gaps and review'
    Assert-Render ([IO.File]::ReadAllText("$root\Report.html").Contains('0002-Defender.err.log')) 'Engine stderr linked by name'
    $base=$root
    [void][IO.Directory]::CreateDirectory("$root\Offline")
    [IO.File]::WriteAllText("$root\Offline\Files.csv",'sample')
    $OfflineHash='0'*64; $rejected=$false
    try{Resolve-Clam}catch{$rejected=$_.Exception.Message -like '*independently supplied digest*'}
    Assert-Render $rejected 'Unapproved offline inventory rejected before engine use'
    Write-Output "PASS $nTests collector checks on PowerShell $($PSVersionTable.PSVersion)"
}finally{
    $own=Get-Item -LiteralPath $root -Force
    if($own.Parent.FullName.TrimEnd('\') -eq $parent -and $own.Name -eq $leaf -and -not ($own.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        Remove-Item -LiteralPath $own.FullName -Recurse -Force
    }
}
