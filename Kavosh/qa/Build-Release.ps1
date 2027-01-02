#requires -Version 5.1
# Build deterministic release ZIPs from a positive list. Never recurse over a live project.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Destination)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$dest=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
if(Test-Path -LiteralPath $dest){throw 'Use a new output directory.'}
[void][IO.Directory]::CreateDirectory($dest)
$public=Join-Path $dest 'source\Kavosh'
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.IO.Compression
$utf8=New-Object Text.UTF8Encoding($false)
$common=@('Test-KavoshArchive.ps1','LogArchive.ps1','ImageAudit.ps1','Prepare-Offline.ps1','LICENSE','README.md','AGENTS.md','Tool.json','Test-KavoshReport.ps1','Update.cmd','Update-Kavosh.ps1','THIRD-PARTY.md')
$packages=[ordered]@{
 'Server-Triage'=$common+@(
   'TrustTools.ps1','Start CA Review.cmd','Modules/Trust.ps1','Review-VMware.ps1','Start VMware Review.cmd','Modules/VMware.ps1','examples/Example-VMware.html','examples/Example-VMware.fa.html','ScannerTools.ps1','Case-Record.txt','Start Server Triage.cmd','Run.cmd','assets/Kavosh.svg','assets/ReportLanguage.ps1','assets/fa.json','assets/report.css','assets/report.js','examples/Example-Report.html','examples/Example-Report.fa.html','Collect.ps1','Verify.ps1',
   'Modules/Core.ps1','Modules/Posture.ps1','Modules/Maintenance.ps1','Modules/Events.ps1','Modules/Inventory.ps1','Modules/Report.ps1','Modules/Roles.ps1','Modules/Scan.ps1')
 'Domain-Doctor'=$common+@(
   'Check Membership.cmd','Report Only.cmd','Start Domain Doctor.cmd','Start GPO Doctor.cmd','Invoke-KavoshDomainDoctor.ps1','Invoke-KavoshGpoDoctor.ps1',
   'assets/Kavosh.svg','assets/ReportLanguage.ps1','assets/fa.json','assets/report.css','assets/report.js',
   'lib/Archive.ps1','lib/Controllers.ps1','lib/Core.ps1','lib/Directory.ps1','lib/HostHealth.ps1','lib/PolicyCopies.ps1','lib/PolicyResults.ps1','lib/Repairs.ps1','lib/Report.ps1',
   'packages/README.md','packages/Install-OptionalRsat.ps1','tests/Test-Offline.ps1','examples/Example-Report.html','examples/Example-Report.fa.html')
}
function Copy-ApprovedFile([string]$Path) {
    $from=Join-Path $root $Path
    $to=Join-Path $public $Path
    $item=Get-Item -LiteralPath $from -Force
    if($item.PSIsContainer -or $item.Length -eq 0 -or $item.Length -gt 2MB){throw "Unexpected file: $Path"}
    for($p=$item; $p; $p=$(if($p.PSIsContainer){$p.Parent}else{$p.Directory})){
        if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Linked path: $Path"}
        if($p.FullName -eq $root){break}
    }
    if($Path.EndsWith('.ps1')){
        $errors=$null
        [void][Management.Automation.Language.Parser]::ParseFile($from,[ref]$null,[ref]$errors)
        if($errors.Count){throw "PowerShell parse error in $Path. $($errors.Message)"}
    }
    if($Path.EndsWith('.html') -and [IO.File]::ReadAllText($from) -notmatch 'SIMULATED EXAMPLE'){throw 'Only simulated HTML is permitted.'}
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($to))
    [IO.File]::Copy($from,$to)
}
foreach($file in 'Invoke-DhcpMigration.ps1','ReportFolder.ps1','State.ps1','Transfer.ps1','Start DHCP.cmd','README.md','AGENTS.md','Tool.json','LICENSE','Kavosh.svg'){
 Copy-ApprovedFile "Suite/Migration/DHCP/$file"
}
foreach($shared in 'Suite/IncidentReview.ps1','Suite/Downloads.ps1','qa/Test-Incident.ps1','Suite/Menu.ps1','Suite/DirectoryHealth.ps1','qa/Test-DirectoryHealth.ps1','qa/Test-Progress.ps1','qa/Test-Posture.ps1','Suite/PatchOps.ps1','Suite/Dashboard.ps1','qa/Test-Planning.ps1','qa/Test-Dhcp.ps1','README.md','AGENTS.md','LICENSE','.gitignore','.gitattributes','qa/Build-Release.ps1','qa/Test-Accuracy.ps1','qa/Test-Release.ps1','qa/Test-Collector.ps1','qa/Test-Archive.ps1','qa/Test-Trust.ps1','qa/Build-Suite.ps1','qa/Test-Suite.ps1','Suite/Invoke-Kavosh.ps1','Suite/Start Kavosh.cmd','Suite/Suite.ps1','Suite/Tool.json','Suite/README.md','Suite/AGENTS.md','Suite/Update.cmd','Suite/Portable.ps1','Suite/Prepare Offline.cmd','Suite/Start Offline.cmd','qa/Test-Portable.ps1','Suite/Diagnostics.ps1','Suite/Show Status.cmd','Suite/Watch Scanners.cmd','qa/Test-Diagnostics.ps1','qa/Test-Policy.ps1','Suite/Export-TrustKit.ps1','qa/Test-VMware.ps1'){
    Copy-ApprovedFile $shared
}
if((Get-FileHash "$root\Server-Triage\Update-Kavosh.ps1").Hash -ne (Get-FileHash "$root\Domain-Doctor\Update-Kavosh.ps1").Hash){
    throw 'The updater copies differ.'
}
foreach($module in 'Test-KavoshArchive.ps1','ImageAudit.ps1','LogArchive.ps1','Prepare-Offline.ps1'){
    if((Get-FileHash "$root\Server-Triage\$module").Hash -ne (Get-FileHash "$root\Domain-Doctor\$module").Hash){throw "Shared file differs: $module"}
}
foreach($asset in 'report.css','report.js','Kavosh.svg','ReportLanguage.ps1'){
    if((Get-FileHash "$root\Server-Triage\assets\$asset").Hash -ne (Get-FileHash "$root\Domain-Doctor\assets\$asset").Hash){throw "Shared report asset differs: $asset"}
}
if((Get-FileHash "$root\Server-Triage\Test-KavoshReport.ps1").Hash -ne (Get-FileHash "$root\Domain-Doctor\Test-KavoshReport.ps1").Hash){throw 'Report validators differ.'}
$hashes=foreach($relative in $packages.Keys){
    $folder=Join-Path $public $relative
    $list=$packages[$relative]
    foreach($name in $list){Copy-ApprovedFile "$relative/$name"}
    $info=[IO.File]::ReadAllText("$folder\Tool.json") | ConvertFrom-Json
    if($info.Id -cnotin 'KIRP','DomainDoctor' -or $info.Version -notmatch '^\d+\.\d+\.\d+$' -or
       $info.Repository -cne 'bagdeli/PowerShell'){throw 'Review the package identity.'}
    $label="$($info.Id)-$($info.Version)"
    $entry=if($info.Id -eq 'KIRP'){'Collect.ps1'}else{'Invoke-KavoshDomainDoctor.ps1'}
    foreach($doc in $entry,'README.md','AGENTS.md'){
        if(-not [IO.File]::ReadAllText((Join-Path $folder $doc)).Contains($info.Version)){throw "Version missing in $relative/$doc"}
    }
    $lines=@('"Path","SHA256"')
    foreach($name in $list){
        $sha=(Get-FileHash -LiteralPath (Join-Path $folder $name) -Algorithm SHA256).Hash
        $lines+=('"'+$name+'","'+$sha+'"')
    }
    $inv=Join-Path $dest "$label.csv"
    [IO.File]::WriteAllText($inv,($lines -join [char]10)+[char]10,$utf8)
    $out=Join-Path $dest "$label.zip"
    $zip=[IO.Compression.ZipFile]::Open($out,[IO.Compression.ZipArchiveMode]::Create)
    try{
        foreach($name in ($list+@('Package.csv'))){
            $file=if($name -eq 'Package.csv'){$inv}else{Join-Path $folder $name}
            $member=$zip.CreateEntry("$label/$name",[IO.Compression.CompressionLevel]::Optimal)
            $member.LastWriteTime=[datetimeoffset]::new(2026,1,1,0,0,0,[timespan]::Zero)
            $stream=$member.Open()
            try{
                $bytes=[IO.File]::ReadAllBytes($file)
                $stream.Write($bytes,0,$bytes.Length)
            }finally{$stream.Dispose()}
        }
    }finally{$zip.Dispose()}
    ((Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant()+'  '+$label+'.zip')
}
[IO.File]::WriteAllText((Join-Path $dest 'SHA256SUMS.txt'),($hashes -join [char]10)+[char]10,$utf8)
$hashes
