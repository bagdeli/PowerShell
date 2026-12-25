#requires -Version 5.1
# Test the public updater with real ZIPs and synthetic HTTPS responses. No network.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Build)
$ErrorActionPreference='Stop'
$buildDir=(Get-Item -LiteralPath $Build).FullName
$leaf='Kavosh-release-'+[guid]::NewGuid().ToString('N')
$parent=(Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName.TrimEnd('\')
$work=(New-Item -Path (Join-Path $parent $leaf) -ItemType Directory).FullName
$checks=0
function Assert-Release($Condition,$Label){
    if(-not $Condition){throw "FAILED $Label"}
    $script:checks++
}
function Assert-Refused([scriptblock]$Operation,[string]$Pattern) {
    $msg=''
    try { & $Operation | Out-Null } catch { $msg=$_.Exception.Message }
    Assert-Release ($msg -match $Pattern) "Expected '$Pattern', received '$msg'"
}
function Invoke-RestMethod($Uri,$Headers,$TimeoutSec,$MaximumRedirection) {
    if($Uri -cne 'https://api.github.com/repos/bagdeli/PowerShell/releases?per_page=100'){throw 'Unexpected API request'}
    return $mock
}
function Invoke-WebRequest([switch]$UseBasicParsing,$Uri,$OutFile,$TimeoutSec,$MaximumRedirection) {
    if($Uri -cne $url){throw 'Unexpected asset request'}
    [IO.File]::Copy($archive,$OutFile)
}
try{
    foreach($part in 'Server-Triage','Domain-Doctor'){
        $src=Join-Path $buildDir "source/Kavosh/$part"
        $tool=[IO.File]::ReadAllText("$src\Tool.json") | ConvertFrom-Json
        $label="$($tool.Id)-$($tool.Version)"
        $archive=Join-Path $buildDir "$label.zip"
        $hash=(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
        $digestLine=$hash+'  '+$label+'.zip'
        Assert-Release ($digestLine -cin [IO.File]::ReadAllLines("$buildDir\SHA256SUMS.txt")) 'Published digest'
        $url="https://github.com/bagdeli/PowerShell/releases/download/kavosh-v1.1.0/$label.zip"
        $item=@{name="$label.zip";digest="sha256:$hash";size=(Get-Item -LiteralPath $archive).Length;state='uploaded';browser_download_url=$url}
        $mock=@(@{tag_name='kavosh-v1.1.0';assets=@($item);draft=$false;prerelease=$false})
        $updater=Join-Path $src 'Update-Kavosh.ps1'
        $info=& $updater -Action Check
        Assert-Release ($info.Available -eq $tool.Version -and -not $info.UpdateAvailable) 'Current version'
        Assert-Refused { & $updater -Action Install -OutputRoot $work -FreshCopy -ExpectedSha256 ('0'*64) } 'Approved digest'
        $item.digest='sha256:'+('1'*64)
        Assert-Refused { & $updater -Action Install -OutputRoot $work -FreshCopy } 'SHA-256 mismatch'
        $item.digest="sha256:$hash"
        $item.browser_download_url='https://example.test/other.zip'
        Assert-Refused { & $updater -Action Check } 'release metadata'
        $item.browser_download_url=$url
        $mock[0].prerelease=$true
        Assert-Refused { & $updater -Action Check } 'No stable'
        $mock[0].prerelease=$false
        $prior=Join-Path $work "prior-$($tool.Id)"
        [void][IO.Directory]::CreateDirectory($prior)
        [IO.File]::Copy($updater,"$prior\Update-Kavosh.ps1")
        $tool.Version='0.1.0'
        [IO.File]::WriteAllText("$prior\Tool.json",($tool|ConvertTo-Json))
        & "$prior\Update-Kavosh.ps1" -Action Install -OutputRoot $work -ExpectedSha256 $hash | Out-Null
        $new=Join-Path $work $label
        Assert-Release ((Test-Path -LiteralPath "$new\Package.csv") -and (Test-Path -LiteralPath "$prior\Tool.json")) 'Side by side installation'
        $members=@(Get-ChildItem -LiteralPath $new -Recurse -File)
        $sourceCount=@(Get-ChildItem -LiteralPath $src -Recurse -File).Count
        Assert-Release ($members.Count -eq $sourceCount+1) 'File count'
        $differences=@(foreach($file in $members){
            $rel=$file.FullName.Substring($new.Length+1)
            if($rel -eq 'Package.csv'){continue}
            if((Get-FileHash -LiteralPath $file.FullName).Hash -ne (Get-FileHash -LiteralPath (Join-Path $src $rel)).Hash){$rel}
        })
        Assert-Release ($differences.Count -eq 0) 'Exact source bytes'
        Assert-Refused { & $updater -Action Install -OutputRoot $work -FreshCopy } 'Version folder exists'
        $tool.Version='999.0.0'
        [IO.File]::WriteAllText("$prior\Tool.json",($tool|ConvertTo-Json))
        Assert-Refused { & "$prior\Update-Kavosh.ps1" -Action Install -OutputRoot $work } 'downgrade'
    }
    Assert-Release (@(Get-ChildItem -LiteralPath $work -Force -Filter '.kavosh-*').Count -eq 0) 'Temporary directories cleaned'
    Write-Output "PASS $checks release checks on PowerShell $($PSVersionTable.PSVersion)"
}finally{
    $own=Get-Item -LiteralPath $work -Force
    if($own.Parent.FullName.TrimEnd('\') -eq $parent -and $own.Name -eq $leaf -and -not ($own.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        Remove-Item -LiteralPath $own.FullName -Recurse -Force
    }
}
