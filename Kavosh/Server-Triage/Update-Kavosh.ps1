#requires -Version 5.1
# MIT | Kavosh. Use only on a trusted maintenance workstation.
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [ValidateSet('Check','Install','Prerequisites','ShowPrerequisites','ClamAV','Defender','RSAT','ProcessExplorer','OpenProcessExplorer')]
    [string]$Action='Check',
    [string]$OutputRoot,
    [switch]$FreshCopy,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256
)
$ErrorActionPreference='Stop'
if($env:KAVOSH_SUPPORT_RUN -and (Test-Path -LiteralPath "$PSScriptRoot\Diagnostics.ps1")){
 . "$PSScriptRoot\Diagnostics.ps1"
 Start-RunTrace -Child
}
try{
if($script:TraceFile){Write-RunEvent START ('Update.'+$Action)}

$ProgressPreference='SilentlyContinue'
$baseDir=$PSScriptRoot
$repo='bagdeli/PowerShell'
$headers=@{'User-Agent'='Kavosh-Windows-Tools'; Accept='application/vnd.github+json'}

function Get-KavoshAsset($Releases,[string]$Id) {
    $choices=@(foreach($r in $Releases){
        if($r.draft -or $r.prerelease -or $r.tag_name -cnotmatch '^kavosh-v\d+\.\d+\.\d+$'){continue}
        foreach($a in $r.assets){
            if($a.name -cnotmatch ('^'+[regex]::Escape($Id)+'-(\d+\.\d+\.\d+)\.zip$')){continue}
            $version=[version]$Matches[1]
            $url="https://github.com/$repo/releases/download/$($r.tag_name)/$($a.name)"
            if($a.browser_download_url -cne $url -or $a.state -ne 'uploaded' -or
                $a.digest -cnotmatch '^sha256:[0-9a-f]{64}$' -or $a.size -lt 1 -or $a.size -gt 16MB){
                throw 'Unverified or incomplete GitHub release metadata.'
            }
            [pscustomobject]@{Version=$version;Url=$url;SHA256=$a.digest.Substring(7);Bytes=$a.size;Tag=$r.tag_name}
        }
    })
    if(-not $choices.Count){throw 'No stable Kavosh package found in the most recent 100 releases.'}
    $latest=$choices | Sort-Object Version -Descending | Select-Object -First 1
    if(@($choices | Where-Object Version -eq $latest.Version | Select-Object -ExpandProperty SHA256 -Unique).Count -ne 1){
        throw 'Multiple digests for the same version.'
    }
    return $latest
}

function Expand-KavoshAsset($Archive,$Parent,$Id,$Asset) {
    if((Get-Item -LiteralPath $Archive).Length -ne $Asset.Bytes -or
       (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash -ne $Asset.SHA256){
        throw 'Release size or SHA-256 mismatch.'
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $folder="$Id-$($Asset.Version)"
    $prefix="$folder/"
    $seen=@{}; $unpacked=0
    $zip=[IO.Compression.ZipFile]::OpenRead($Archive)
    try{
        if($zip.Entries.Count -lt 1 -or $zip.Entries.Count -gt 256){throw 'Unexpected file count.'}
        foreach($entry in $zip.Entries){
            $file=$entry.FullName
            if(-not $file.StartsWith($prefix,[StringComparison]::Ordinal)){throw 'Unexpected ZIP root.'}
            $name=$file.Substring($prefix.Length)
            if($seen.ContainsKey($name) -or $name.Length -gt 180 -or
               $name -notmatch '^(?:[a-z0-9_-]+/)*(?:LICENSE|[a-z0-9_-][a-z0-9_ .-]*\.(?:ps1|cmd|json|md|txt|css|js|svg|html|csv))$' -or
               $name -match '(^|/)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|/|$)' -or
               $name -match '^(Offline|Results|reports|Backup|\.git)/'){throw "Unexpected ZIP member: $name"}
            $seen[$name]=$true
            $unpacked+=$entry.Length
            if($unpacked -gt 32MB){throw 'Package exceeds uncompressed limit.'}
            $destination=Join-Path $Parent $file
            [void][IO.Directory]::CreateDirectory((Split-Path -Parent $destination))
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$destination,$false)
        }
    }finally{$zip.Dispose()}
    $path=Join-Path $Parent $folder
    $required=if($Id -eq 'KavoshSuite'){@('Invoke-Kavosh.ps1','Modules/Portable.ps1','Prepare Offline.cmd','Start Offline.cmd','Diagnostics.ps1','Show Status.cmd','Start Kavosh.cmd','Modules/Suite.ps1','Modules/Trust.ps1','Collect.ps1','Invoke-KavoshDomainDoctor.ps1','lib/Report.ps1','Modules/Report.ps1','assets/domain-fa.json','assets/Kavosh.svg','assets/report.js','assets/report.css')}
        elseif($Id -eq 'KIRP'){@('Collect.ps1','Verify.ps1','Modules/Scan.ps1','Prepare-Offline.ps1','Run.cmd','assets/Kavosh.svg','assets/report.js','assets/report.css')}
        else{@('Invoke-KavoshGpoDoctor.ps1','Invoke-KavoshDomainDoctor.ps1','lib/Report.ps1','assets/Kavosh.svg','Start Domain Doctor.cmd')}
    foreach($item in @('Tool.json','Package.csv','Test-KavoshArchive.ps1','LogArchive.ps1','ImageAudit.ps1','Prepare-Offline.ps1','assets/fa.json','assets/ReportLanguage.ps1','Test-KavoshReport.ps1','LICENSE','Update-Kavosh.ps1','AGENTS.md','README.md')+$required){
        if(-not $seen.ContainsKey($item)){throw "Missing package file: $item"}
    }
    $descriptor=[IO.File]::ReadAllText("$path\Tool.json") | ConvertFrom-Json
    if($descriptor.Id -cne $Id -or $descriptor.Version -cne [string]$Asset.Version){throw 'Package identity mismatch.'}
    $seen.Remove('Package.csv')
    foreach($line in (Import-Csv -LiteralPath "$path\Package.csv" -Encoding UTF8)){
        if(-not $seen.ContainsKey($line.Path) -or $line.SHA256 -notmatch '^[0-9a-f]{64}$' -or
           (Get-FileHash -LiteralPath (Join-Path $path $line.Path) -Algorithm SHA256).Hash -ne $line.SHA256){
            throw 'Invalid package file inventory.'
        }
        $seen.Remove($line.Path)
    }
    if($seen.Count){throw 'Unlisted package files.'}
    return $path
}

function Save-KavoshProcessExplorer {
    Write-Host 'Microsoft terms: https://learn.microsoft.com/en-us/sysinternals/license-terms'
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $dir=Join-Path $baseDir 'Optional'
    if($baseDir -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new($baseDir.Substring(0,1)).DriveType -ne 'Fixed'){throw 'This download needs a local fixed drive. Run Prepare Offline.cmd on a connected PC, then copy Ready to the server.'}
    $parent=[IO.Directory]::CreateDirectory($dir)
    for($p=$parent;$p;$p=$p.Parent){
        if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked optional directory.'}
    }
    $leaf='.kavosh-'+[guid]::NewGuid().ToString('N')
    $temp=New-Item -Path (Join-Path $dir $leaf) -ItemType Directory
    $tls=[Net.ServicePointManager]::SecurityProtocol
    try{
        if($PSVersionTable.PSEdition -eq 'Desktop'){[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12}
        $source='https://download.sysinternals.com/files/ProcessExplorer.zip'
        $inputZip=Join-Path $temp.FullName 'Microsoft.zip'
        Invoke-WebRequest -UseBasicParsing -Uri $source -OutFile $inputZip -TimeoutSec 120 -MaximumRedirection 0
        $ready=[IO.Directory]::CreateDirectory((Join-Path $temp.FullName 'Ready')).FullName
        $zip=[IO.Compression.ZipFile]::OpenRead($inputZip)
        try{
            foreach($file in 'procexp64.exe','Eula.txt'){
                $member=$zip.GetEntry($file)
                if(!$member -or !$member.Length -or $member.Length -gt 32MB){throw 'Unexpected Sysinternals package.'}
                [IO.Compression.ZipFileExtensions]::ExtractToFile($member,(Join-Path $ready $file))
            }
        }finally{$zip.Dispose()}
        $exe=Join-Path $ready 'procexp64.exe'
        $sig=Get-AuthenticodeSignature -LiteralPath $exe
        $meta=(Get-Item -LiteralPath $exe).VersionInfo
        if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation,' -or
           $meta.ProductName -ne 'Process Explorer' -or $meta.ProductVersion -notmatch '^[0-9.]+$'){throw 'Cannot validate Microsoft Process Explorer.'}
        $digest=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        if($ExpectedSha256 -and $digest -ne $ExpectedSha256){throw 'Process Explorer executable digest differs from approved value.'}
        $final=Join-Path $dir ("ProcessExplorer-"+$meta.ProductVersion+'-'+$digest.Substring(0,12))
        if(Test-Path -LiteralPath $final){
            if((Get-Item -LiteralPath $final -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link.'}
            foreach($file in 'procexp64.exe','Eula.txt'){
                if((Get-FileHash -LiteralPath "$final\$file").Hash -ne (Get-FileHash -LiteralPath "$ready\$file").Hash){throw 'Existing optional files differ. Inspect them manually.'}
            }
        }else{[IO.Directory]::Move($ready,$final)}
        [pscustomobject]@{Version=$meta.ProductVersion;Path="$final\procexp64.exe";SHA256=$digest;License="$final\Eula.txt";Launched=$false}
    }finally{
        [Net.ServicePointManager]::SecurityProtocol=$tls
        $check=Get-Item -LiteralPath $temp.FullName -Force
        if($check.Name -eq $leaf -and $check.Parent.FullName -eq $parent.FullName -and !($check.Attributes -band [IO.FileAttributes]::ReparsePoint)){
            Remove-Item -LiteralPath $check.FullName -Recurse -Force
        }
    }
}

function Get-ToolRequirements($Id) {
    $cmds=if($Id -eq 'KIRP'){@('Get-CimInstance','Get-WinEvent','Get-MpComputerStatus','Update-MpSignature')}
        else{@('Get-CimInstance','Get-WinEvent','gpresult.exe','nltest.exe','w32tm.exe','dcdiag.exe')}
    if($Id -eq 'KavoshSuite'){$cmds+=@('Get-MpComputerStatus','Update-MpSignature','certutil.exe','expand.exe')}
    foreach($cmd in $cmds){
        $optional=$cmd -in 'dcdiag.exe','Update-MpSignature','Get-MpComputerStatus'
        [pscustomobject]@{Component=$cmd;Optional=$optional;Available=[bool](Get-Command $cmd -ErrorAction SilentlyContinue);Source='Windows servicing'}
    }
    if($Id -in 'KIRP','DomainDoctor','KavoshSuite'){
        [pscustomobject]@{Component='ClamAV kit inventory';Optional=$true;Available=(Test-Path -LiteralPath "$baseDir\Offline\Files.csv");Source='Cisco-Talos/clamav + FreshClam'}
    }
}

function Install-KavoshRsat {
    if($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess){throw 'Use native 64-bit Windows PowerShell 5.1.'}
    $identity=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if(-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Windows servicing requires elevation.'}
    $os=Get-CimInstance Win32_OperatingSystem
    if($os.ProductType -eq 1 -and [int]$os.BuildNumber -ge 17763){
        $id='Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0'
        $feature=Get-WindowsCapability -Online -Name $id
        if($feature.Name -ne $id){throw 'Windows does not offer this RSAT component.'}
        if($feature.State -ne 'Installed'){Add-WindowsCapability -Online -Name $id}
        if((Get-WindowsCapability -Online -Name $id).State -ne 'Installed'){throw 'RSAT is not yet installed. Review Windows servicing status.'}
    }elseif($os.ProductType -eq 3 -and [int]$os.BuildNumber -ge 14393){
        if(-not (Get-WindowsFeature -Name RSAT-ADDS-Tools).Installed){
            $result=Install-WindowsFeature -Name RSAT-ADDS-Tools
            if(-not $result.Success){throw 'Windows did not complete RSAT installation.'}
            $result
        }
    }else{throw 'RSAT setup is unavailable on this build or role. Domain controllers are excluded.'}
    Write-Output 'Installed components receive updates via Windows servicing. No automatic reboot.'
}

if($env:OS -ne 'Windows_NT'){throw 'Windows is required.'}
$tool=[IO.File]::ReadAllText("$baseDir\Tool.json") | ConvertFrom-Json
if($tool.Id -cnotin 'KIRP','DomainDoctor','KavoshSuite' -or $tool.Version -cnotmatch '^\d+\.\d+\.\d+$'){throw 'Invalid local tool metadata.'}
if(($FreshCopy -or $OutputRoot) -and $Action -ne 'Install'){throw 'OutputRoot and FreshCopy apply to Install only.'}
if($ExpectedSha256 -and $Action -notin 'Install','Check','ClamAV','ProcessExplorer'){throw 'Digest pin not supported for this action.'}
switch($Action){
    'OpenProcessExplorer' {
        if(!$PSCmdlet.ShouldProcess('Process Explorer','Open local Microsoft image signature review')){return}
        $dir=Join-Path $baseDir 'Optional'
        $pkg=Get-ChildItem -LiteralPath $dir -Directory -Filter 'ProcessExplorer-*' -ErrorAction SilentlyContinue |
            Where-Object {$_.Name -match '^ProcessExplorer-\d+(\.\d+){1,3}-[0-9A-F]{12}$'} |
            Sort-Object {[version]($_.Name.Split('-')[1])} -Descending | Select-Object -First 1
        if(!$pkg){throw 'Use Update.cmd option 3 on a trusted workstation first. Copy the complete Optional folder.'}
        $exe=Join-Path $pkg.FullName 'procexp64.exe'
        $file=Get-Item -LiteralPath $exe -Force
        foreach($p in $file,$pkg,$pkg.Parent){
            if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link in Process Explorer path.'}
        }
        $sig=Get-AuthenticodeSignature -LiteralPath $exe
        if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation,' -or
           $file.VersionInfo.ProductName -ne 'Process Explorer' -or !(Test-Path -LiteralPath (Join-Path $pkg.FullName "Eula.txt") -PathType Leaf) -or
           $pkg.Name -ne ('ProcessExplorer-'+$file.VersionInfo.ProductVersion+'-'+(Get-FileHash -LiteralPath $exe).Hash.Substring(0,12))){throw 'Process Explorer validation failed.'}
        $prefs=Get-ItemProperty 'HKCU:\Software\Sysinternals\Process Explorer' -ErrorAction SilentlyContinue
        if($prefs.VirusTotalCheck -or $prefs.VirusTotalSubmitUnknown){throw 'VirusTotal is enabled. Disable external checks before using this local review.'}
        Write-Host 'Process Explorer > Options > Verify Image Signatures. View > Select Columns > Process Image > Verified Signer.'
        Write-Host 'Manual review only. No verdict is imported. Leave VirusTotal off. Windows may contact certificate services.'
        Start-Process -FilePath $exe -WorkingDirectory $pkg.FullName
        return
    }
    'ProcessExplorer' {
        if($PSCmdlet.ShouldProcess('Local Optional directory','Download and verify Microsoft Process Explorer x64 and its license')){Save-KavoshProcessExplorer}
        return
    }
    'Prerequisites' { Get-ToolRequirements $tool.Id; return }
    'ShowPrerequisites' { Get-ToolRequirements $tool.Id | Format-List Component,Available,Optional,Source; return }
    'ClamAV' {
        if($PSCmdlet.ShouldProcess('Local Kavosh kit','Download ClamAV and update signatures on this clean workstation')){
            $opts=@{}
            if($ExpectedSha256){$opts.ExpectedSha256=$ExpectedSha256}
            & "$baseDir\Prepare-Offline.ps1" -Refresh @opts
        }
        return
    }
    'Defender' {
        if($tool.Id -notin 'KIRP','KavoshSuite'){throw 'Defender action applies to KIRP only.'}
        if($PSCmdlet.ShouldProcess('Microsoft Defender','Update signatures using configured sources')){
            Update-MpSignature -ErrorAction Stop
            Get-MpComputerStatus | Select-Object AntivirusSignatureVersion,AntivirusSignatureLastUpdated
        }
        return
    }
    'RSAT' {
        if($tool.Id -notin 'DomainDoctor','KavoshSuite'){throw 'RSAT applies to Domain Doctor only.'}
        if($PSCmdlet.ShouldProcess('Local Windows servicing','Install optional AD DS administration tools')){Install-KavoshRsat}
        return
    }
}
$previousTls=[Net.ServicePointManager]::SecurityProtocol
try {
    if($PSVersionTable.PSEdition -eq 'Desktop'){[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12}
    $releases=Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases?per_page=100" -Headers $headers -TimeoutSec 30 -MaximumRedirection 0
    $asset=Get-KavoshAsset $releases $tool.Id
    if($ExpectedSha256 -and $ExpectedSha256 -ne $asset.SHA256){throw 'Approved digest differs from release metadata.'}
    $newer=$asset.Version -gt [version]$tool.Version
    [pscustomobject][ordered]@{Tool=$tool.Id;Product=$tool.DisplayName;Installed=$tool.Version;Available=$asset.Version.ToString();UpdateAvailable=$newer;Release=$asset.Tag;SHA256=$asset.SHA256}
    if($Action -eq 'Check'){return}
    if($asset.Version -lt [version]$tool.Version){throw 'Refusing a downgrade.'}
    if(-not $newer -and -not $FreshCopy){Write-Output 'Current version. Use -FreshCopy to create a clean copy.';return}
    if(-not $OutputRoot){$OutputRoot=Split-Path -Parent $baseDir}
    $parent=Get-Item -LiteralPath $OutputRoot -Force
    if(-not $parent.PSIsContainer -or $parent.FullName -notmatch '^[A-Za-z]:\\' -or
       [IO.DriveInfo]::new($parent.FullName.Substring(0,1)).DriveType -ne 'Fixed'){throw 'Select an existing, trusted local fixed-drive directory.'}
    for($p=$parent; $p; $p=$p.Parent){
        if($p.Attributes -band [IO.FileAttributes]::ReparsePoint -or $p.FullName -eq $baseDir){throw 'Select a separate directory without links.'}
    }
    $target=Join-Path $parent.FullName "$($tool.Id)-$($asset.Version)"
    if(Test-Path -LiteralPath $target){throw 'Version folder exists. Select a different -OutputRoot.'}
    if(-not $PSCmdlet.ShouldProcess($target,'Install verified package side by side')){return}
    $leaf='.kavosh-'+[guid]::NewGuid().ToString('N')
    $temp=New-Item -Path (Join-Path $parent.FullName $leaf) -ItemType Directory
    try {
        $zip=Join-Path $temp.FullName 'asset.zip'
        Invoke-WebRequest -UseBasicParsing -Uri $asset.Url -OutFile $zip -TimeoutSec 120 -MaximumRedirection 4
        $ready=Expand-KavoshAsset $zip $temp.FullName $tool.Id $asset
        [IO.Directory]::Move($ready,$target)
        Write-Output "Installed at $target. Start that copy when approved. No downloaded script was launched."
    }finally{
        $check=Get-Item -LiteralPath $temp.FullName -Force
        if($check.Name -eq $leaf -and $check.Parent.FullName -eq $parent.FullName -and
           -not ($check.Attributes -band [IO.FileAttributes]::ReparsePoint)){
            Remove-Item -LiteralPath $check.FullName -Recurse -Force
        }
    }
}finally{[Net.ServicePointManager]::SecurityProtocol=$previousTls}
}catch{
 if($script:TraceFile){Write-RunEvent ERROR ('Update.'+$Action) $_}
 throw
}
