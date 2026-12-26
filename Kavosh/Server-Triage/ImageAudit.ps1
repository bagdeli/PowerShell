function Get-KavoshTrustFolder {
    $local=[Environment]::GetFolderPath('LocalApplicationData')
    if(!$local){throw 'Windows user profile unavailable.'}
    Join-Path $local 'Kavosh\Trust'
}
function Get-KavoshReceiptPath([string]$Digest){
    if($Digest -notmatch '^[a-f0-9]{64}$'){throw 'Invalid kit identifier.'}
    Join-Path (Get-KavoshTrustFolder) ('ClamAV-'+$Digest.ToUpperInvariant()+'.sha256')
}
function Save-KavoshReceipt([string]$Digest){
    $path=Get-KavoshReceiptPath $Digest
    $dir=[IO.Directory]::CreateDirectory((Split-Path -Parent $path))
    for($p=$dir;$p;$p=$p.Parent){
        if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Receipt folder contains a link.'}
    }
    if(![IO.File]::Exists($path)){
        $stream=[IO.File]::Open($path,'CreateNew','Write','None')
        try{$bytes=[Text.Encoding]::ASCII.GetBytes($Digest);$stream.Write($bytes,0,$bytes.Length)}
        finally{$stream.Dispose()}
    }
    if((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint -or [IO.File]::ReadAllText($path).Trim() -ne $Digest){throw 'Receipt verification failed.'}
    return $path
}
function Resolve-KavoshReceipt([string]$Folder,[string]$Approved){
    $index=Join-Path $Folder 'Offline\Files.csv'
    if(!(Test-Path -LiteralPath $index -PathType Leaf) -or !(Test-Path -LiteralPath (Join-Path $Folder 'Offline\ClamAV\clamscan.exe') -PathType Leaf)){
        throw 'ClamAV is not installed in this copy.'
    }
    $digest=(Get-FileHash -LiteralPath $index -Algorithm SHA256 -ErrorAction Stop).Hash
    if($Approved){
        if($Approved -ne $digest){throw 'The kit differs from the approved inventory.'}
        return $Approved
    }
    $path=Get-KavoshReceiptPath $digest
    if(!(Test-Path -LiteralPath $path -PathType Leaf)){throw 'No trusted preparation record for this kit. It may have changed.'}
    $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if($item.Length -gt 256){throw 'Invalid preparation record.'}
    for($p=$item.Directory;$p;$p=$p.Parent){
        if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Receipt folder contains a link.'}
    }
    if($item.Attributes -band [IO.FileAttributes]::ReparsePoint -or [IO.File]::ReadAllText($path).Trim() -ne $digest){throw 'Preparation record does not match the kit.'}
    return $digest
}
function Get-VerifiedClam([string]$base,[string]$OfflineHash){
 $dir="$base\Offline"; $index="$dir\Files.csv"
 if(!(Test-Path -LiteralPath $index -PathType Leaf)){throw 'No completed Offline kit. Run Prepare-Offline.ps1 on a clean workstation.'}
 if(!$OfflineHash){$OfflineHash=Resolve-KavoshReceipt $base ''}
 if((Get-LogFileHash $index) -ne $OfflineHash){throw 'Offline inventory does not match the independently supplied digest.'}
 $listed=@{}
 foreach($row in (Import-Csv -LiteralPath $index)){
  if($listed.ContainsKey($row.Path) -or $row.SHA256 -notmatch '^[a-f0-9]{64}$'){throw 'Invalid Offline inventory.'}
  $listed[$row.Path]=$row.SHA256
 }
 $pending=New-Object Collections.Stack;$pending.Push((Get-Item -LiteralPath $dir -Force))
 while($pending.Count){
  $obj=$pending.Pop()
  if($obj.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Links are forbidden in Offline.'}
  if($obj.PSIsContainer){foreach($node in (Get-ChildItem -LiteralPath $obj.FullName -Force)){$pending.Push($node)};continue}
  if($obj.FullName -eq $index){continue}
  $rel=$obj.FullName.Substring($dir.Length+1)
  if(!$listed.ContainsKey($rel) -or (Get-LogFileHash $obj.FullName) -ne $listed[$rel]){throw "Unexpected or modified file: $rel"}
  $listed.Remove($rel)
 }
 if($listed.Count){throw 'Missing Offline files.'}
 if((Get-LogFileHash $index) -ne $OfflineHash){throw 'Offline inventory changed during verification.'}
 $meta=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText("$dir\Source.json"))
 $age=([datetime]::UtcNow-([datetimeoffset]::Parse($meta.PreparedUTC)).UtcDateTime).TotalHours

 $exe="$dir\ClamAV\clamscan.exe"
 if(!(Test-Path -LiteralPath $exe -PathType Leaf)){throw 'Missing clamscan.exe.'}
 [pscustomobject]@{Exe=$exe;Receipt=$OfflineHash;Prepared=$meta.PreparedUTC;Version=$meta.Scanner;Stale=($age -gt 72 -or $age -lt -1)}
}
function Get-ProcessFiles([string]$Depth) {
    $known=@{}
    foreach($task in (Get-CimInstance Win32_Process -Property ProcessId,Name,CreationDate,ExecutablePath)){
        $paths=@([pscustomobject]@{Kind='Image';Path=$task.ExecutablePath;Problem=''})
        if($Depth -eq 'Deep' -and $task.ProcessId -gt 0){
            try{
                $p=Get-Process -Id $task.ProcessId -ErrorAction Stop
                if($task.CreationDate -and [math]::Abs(($p.StartTime-$task.CreationDate).TotalSeconds) -gt 1){throw 'PID was reused.'}
                $modules=@($p.Modules)
                if(!$modules.Count){throw 'Module list unavailable.'}
                foreach($module in $modules){
                    if($module.FileName -ne $task.ExecutablePath){$paths+=[pscustomobject]@{Kind='Module';Path=$module.FileName;Problem=''}}
                }
            }catch{$paths+=[pscustomobject]@{Kind='Modules';Path='';Problem=$_.Exception.Message}}
        }
        foreach($candidate in $paths){
            $file=$candidate.Path;$problem=$candidate.Problem
            if(!$file -and !$problem){$problem='No readable image path.'}
            if($file -and !$known.ContainsKey($file)){
                try{
                    if($file -notmatch '^[a-z]:\\' -or $file.Substring(2) -match '[:*?"<>|\r\n]' -or
                       (New-Object IO.DriveInfo ($file.Substring(0,1))).DriveType -ne 'Fixed'){throw 'Not a local fixed-drive path.'}
                    $node=Get-Item -LiteralPath $file -Force -ErrorAction Stop
                    if($node.PSIsContainer){throw 'Expected a regular file.'}
                    while($node){
                        if($node.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked path skipped.'}
                        if($node.PSIsContainer){$node=$node.Parent}else{$node=$node.Directory}
                    }
                    $known[$file]=@{Hash=Get-LogFileHash $file;Error=''}
                }catch{$known[$file]=@{Hash='';Error=$_.Exception.Message}}
            }
            if($file){$problem=$known[$file].Error}
            [pscustomobject][ordered]@{
                ProcessID=$task.ProcessId;Process=$task.Name;StartUTC=$(if($task.CreationDate){$task.CreationDate.ToUniversalTime().ToString('o')})
                Type=$candidate.Kind;Path=$file;SHA256=$(if($file){$known[$file].Hash})
                Result=$(if($problem){'Unavailable'}else{'Unconfirmed'});Detail=$problem
            }
        }
    }
}
function Invoke-SignatureReview($Inventory,$Destination,$Depth){
    $index=@{}
    foreach($row in $Inventory){
        if(!$row.SHA256){continue}
        if(!$index.ContainsKey($row.Path)){
            $publisher='';$detail='';$result='Unavailable'
            try{
                $signed=Get-AuthenticodeSignature -LiteralPath $row.Path -ErrorAction Stop
                if((Get-LogFileHash $row.Path) -ne $row.SHA256){throw 'File changed during verification.'}
                $publisher=$signed.SignerCertificate.Subject
                $result=[string]$signed.Status
                $detail=$signed.StatusMessage
            }catch{$detail=$_.Exception.Message}
            $index[$row.Path]=[pscustomobject]@{Path=$row.Path;Result=$result;Issuer=$publisher;SHA256=$row.SHA256;Detail=$detail}
        }
        $entry=$index[$row.Path]
        $row.Result=$entry.Result
        $row.Detail=$entry.Detail
        $row | Add-Member NoteProperty Signer $entry.Issuer
    }
    $rows=@($index.Values | Sort-Object Result,Path)
    $Inventory | Select-Object ProcessID,Process,StartUTC,Type,Path,SHA256,Result,Signer,Detail | Export-Csv -LiteralPath (Join-Path $Destination 'ProcessImages.csv') -NoTypeInformation -Encoding UTF8
    $unknown=@($Inventory | Where-Object Result -ne 'Valid').Count
    $summary=[pscustomobject]@{
        Depth=$Depth;Targets=$rows.Count;Associations=$Inventory.Count;Unconfirmed=$unknown;Scanner='Windows Authenticode'
        State=if(!$rows.Count){'ERROR'}elseif($unknown){'PARTIAL'}else{'OK'}
        Detail='On-disk signatures only. Unconfirmed counts associations without valid signatures, including inaccessible files. See ProcessImages.csv.'
        Signatures=$rows
    }
    $summary | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Destination 'Summary.json') -Encoding UTF8
    return $summary
}
function Invoke-ImageAudit([string]$BaseDir,[string]$Destination,[string]$Depth,[string]$Receipt) {
    $ErrorActionPreference='Stop'
    [void][IO.Directory]::CreateDirectory($Destination)
    if($Depth -in 'SignQuick','SignDeep'){
        $inventory=@(Get-ProcessFiles ($Depth.Substring(4)))
        return Invoke-SignatureReview $inventory $Destination $Depth
    }
    $inventory=@(Get-ProcessFiles $Depth)
    $files=@($inventory|Where-Object SHA256|ForEach-Object Path|Sort-Object -Unique)
    $text=Join-Path $Destination 'Targets.txt'
    [IO.File]::WriteAllLines($text,[string[]]$files,(New-Object Text.UTF8Encoding($false)))
    $out=Join-Path $Destination 'ClamAV.out.log'
    $err=Join-Path $Destination 'ClamAV.err.log'
    $code=$null;$state='ERROR';$reason='';$version='';$prepared='';$stale=$false
    try{
        if(!$files.Count){throw 'No eligible local process images.'}
        $kit=Get-VerifiedClam $BaseDir $Receipt
        $version=$kit.Version;$prepared=$kit.Prepared;$stale=$kit.Stale
        $options='--follow-dir-symlinks=0 --follow-file-symlinks=0 --database="'+$BaseDir+'\Offline\ClamAV\database" --file-list="'+$text+'"'
        $proc=Start-Process -FilePath $kit.Exe -WorkingDirectory (Split-Path -Parent $kit.Exe) -ArgumentList $options -NoNewWindow -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
        $code=$proc.ExitCode
        $results=@{}
        foreach($line in [IO.File]::ReadLines($out)){
            if($line -match '^([a-z]:\\.+?): (.+)$'){$results[$Matches[1]]=$Matches[2]}
        }
        $after=@{}
        foreach($item in $inventory){
            if(!$item.SHA256){continue}
            $path=$item.Path
            if(!$after.ContainsKey($path)){try{$after[$path]=Get-LogFileHash $path}catch{$after[$path]=''}}
            $detail=$results[$path];$item.Detail=$detail
            if($detail -match ' FOUND$'){$item.Result='Detection'}
            elseif($detail -match ' ERROR$'){$item.Result='Error'}
            elseif($detail -ceq 'OK'){$item.Result='No detection reported'}
            if($item.SHA256 -ne $after[$path]){$item.Detail="Image changed or became inaccessible. $detail";$item.Result='Changed'}
        }
        $state=if($code -eq 1 -or @($inventory|Where-Object Result -eq 'Detection').Count){'REVIEW'}
            elseif($null -eq $code -or $code -ne 0){'ERROR'}
            elseif($stale -or (Get-Item -LiteralPath $err).Length -or @($inventory|Where-Object Result -ne 'No detection reported').Count -or
                   (Select-String -LiteralPath $out -Pattern 'Total errors:\s*[1-9]|Scanned files:\s*0\s*$| ERROR$' -Quiet)){'PARTIAL'}else{'OK'}
        $reason='On-disk files only. A scan cannot establish process memory integrity. Review output, errors, engine limits and definition age.'
    }catch{$reason=$_.Exception.Message}
    $inventory | Export-Csv -LiteralPath (Join-Path $Destination 'ProcessImages.csv') -NoTypeInformation -Encoding UTF8
    $summary=[pscustomobject][ordered]@{
        Depth=$Depth;State=$state;Targets=$files.Count;Associations=$inventory.Count;Exit=$code;Scanner=$version;PreparedUTC=$prepared
        Stale=$stale;Detections=@($inventory|Where-Object Result -eq 'Detection').Count
        Unconfirmed=@($inventory|Where-Object Result -notin 'Detection','No detection reported').Count;Detail=$reason
    }
    $summary | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Destination 'Summary.json') -Encoding UTF8
    return $summary
}
