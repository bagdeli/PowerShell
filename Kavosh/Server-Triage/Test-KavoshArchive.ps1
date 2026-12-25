#requires -Version 5.1
# Compare with a separately retained digest. Never extract or execute captured files.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Path,[Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedHash)
$ErrorActionPreference='Stop'
try{
    $folder=Get-Item -LiteralPath $Path -Force
    if(!$folder.PSIsContainer -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid archive directory.'}
    . "$PSScriptRoot\LogArchive.ps1"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $listed=@{}
    foreach($item in Get-ChildItem -LiteralPath $folder.FullName -Force){
        if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unexpected link or directory.'}
        $listed.Add($item.Name,$item)
    }
    $json=$listed['Archive.json'].FullName
    if(!$json -or (Get-LogFileHash $json) -ne $ExpectedHash){throw 'Archive index digest mismatch.'}
    if([IO.File]::ReadAllText($listed['Archive.sha256'].FullName).Trim() -ne $ExpectedHash){throw 'Archive receipt mismatch.'}
    $index=[IO.File]::ReadAllText($json)|ConvertFrom-Json
    $listed.Remove('Archive.json');$listed.Remove('Archive.sha256')
    $bytes=[long]0;$records=[long]0;$total=0
    foreach($row in @($index.Entries)+@($index.Auxiliary)){
        if(!$row.File){continue}
        $entry=$listed[$row.File]
        if(!$entry -or $entry.Length -ne $row.Bytes -or (Get-LogFileHash $entry.FullName) -ne $row.SHA256){throw "Missing, duplicate or changed file: $($row.File)"}
        $listed.Remove($row.File)
        if($entry.Extension -eq '.zip'){
            $total++;$bytes+=$entry.Length
            if($row.Format -ne 'Trace'){$records+=[long]$row.Records}
            $zip=[IO.Compression.ZipFile]::OpenRead($entry.FullName)
            try{
                if($zip.Entries.Count -ne 1 -or $zip.Entries[0].FullName -cne $entry.BaseName -or $zip.Entries[0].Length -ne $row.RawBytes){throw 'Unexpected ZIP content.'}
                $stream=$zip.Entries[0].Open()
                try{if((Get-LogStreamHash $stream) -ne $row.RawSHA256){throw 'Original file digest mismatch.'}}finally{$stream.Dispose()}
            }finally{$zip.Dispose()}
        }
    }
    if($listed.Count -or $total -ne $index.Saved -or $bytes -ne $index.StoredBytes -or $bytes -gt $index.BudgetBytes -or $records -ne $index.EventRecords){
        throw 'Archive inventory or totals do not reconcile.'
    }
    [pscustomobject]@{Verified=$true;ZipCount=$total;Records=$records;StoredBytes=$bytes;Incomplete=$index.Limited;Skipped=$index.Skipped}
    exit 0
}catch{
    Write-Output ("Archive check failed: "+$_.Exception.Message)
    exit 1
}
