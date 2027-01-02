#requires -Version 5.1
param([Parameter(Mandatory=$true)]$Build)
$ErrorActionPreference='Stop'
$root="$Build\KavoshSuite-5.2.0"
. "$root\Diagnostics.ps1"
. "$root\ImageAudit.ps1"
$dir=Join-Path $env:TEMP ('KavoshProgress-'+[guid]::NewGuid().ToString('N'))
[void][io.directory]::CreateDirectory($dir)
$script:TraceFile="$dir\activity.log"
[io.file]::WriteAllText($script:TraceFile,'')
function Wait-Stage($match){
 $timer=[Diagnostics.Stopwatch]::StartNew()
 do{
  if($script:DisplayJob.State.Record -match $match){return}
  Start-Sleep -Milliseconds 100
 }while($timer.Elapsed.TotalSeconds -lt 6)
 throw "Expected $match. Observed $($script:DisplayJob.State.Record)"
}
try{
 Start-KavoshDisplay Check $script:TraceFile -TestOnly
 Write-RunEvent START Channel.Security -Number 3 -Total 4
 Wait-Stage 'Channel.Security 3/4 .+50%'
 $first=$script:DisplayJob.State.Frames
 Write-RunEvent START 'private.invalid'
 Write-RunEvent START ScanWatch -Number 456
 Write-RunEvent INFO ScanWatch -Number 456 -Quiet 600 -CpuMs 7000
 Wait-Stage 'CPU/log unchanged 600s'
 if($script:DisplayJob.State.Frames -le $first){throw 'Animation frozen'}
 if((Get-Content $script:TraceFile -Raw) -match 'private.invalid'){throw 'Private data in status log'}
 if((Get-ScanActivity 119) -notlike 'Monitoring*' -or (Get-ScanActivity 120) -notlike 'No CPU*' -or (Get-ScanActivity 600) -notlike 'CHECK*'){throw 'Inactivity thresholds'}
 $exe=(Get-Process -Id $PID).Path
 $params='-NoProfile -NonInteractive -Command "Start-Sleep -Milliseconds 850; [Console]::Out.WriteLine(''sample''); [Console]::Error.WriteLine(''test''); exit 17"'
 $r=Invoke-WatchedScanner $exe $params "$dir\a.out.log" "$dir\a.err.log" Fixture 1
 if($r.ExitCode -ne 17 -or $r.Stopped){throw 'Scanner exit status changed'}
 if((Get-Content "$dir\a.out.log" -Raw).Trim() -ne 'sample' -or (Get-Content "$dir\a.err.log" -Raw).Trim() -ne 'test'){throw 'Pipe data lost'}
 $log=Get-Content "$dir\a.out.activity.log" -Raw
 if($log -notmatch 'elapsed' -or $log -notmatch 'exited 17'){throw 'Activity log'}
 Wait-Stage 'Scanner results'
}finally{Stop-KavoshDisplay}
if($script:DisplayJob){throw 'Display not released'}
& {
 function Get-Process {return @()}
 if((Show-ScannerActivity 6>&1|Out-String) -notmatch 'No visible scanner'){throw 'Missing scanner message'}
}
'PASS live progress, privacy, scanner output and cleanup'
