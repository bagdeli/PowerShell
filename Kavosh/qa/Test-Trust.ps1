$ErrorActionPreference='Stop'
$base=Join-Path $PSScriptRoot '..\Server-Triage'
. "$base\Modules\Trust.ps1"
. "$base\Modules\Report.ps1"
. "$base\assets\ReportLanguage.ps1"
$translations=[io.file]::ReadAllText("$base\assets\fa.json")|ConvertFrom-Json
$a=[pscustomobject]@{Updated=1;Digest='a'}
$b=[pscustomobject]@{Updated=2;Digest='b'}
$c=[pscustomobject]@{Updated=1;Digest='c'}
foreach($pair in @(@($a,$b,'Behind'),@($b,$a,'Newer'),@($a,$a,'Match'),@($c,$a,'Different'),@($null,$a,'NoCache'),@($a,$null,'NoReference'))){
 if((Compare-TrustList $pair[0] $pair[1]) -ne $pair[2]){throw "Incorrect state $($pair[2])"}
}
foreach($inPersian in $false,$true){
 $html=New-Object IO.StringWriter
 $sample=@{Lists=@($a);Settings=@();Certificates=@([pscustomobject]@{State='BlockMatch';Subject='<script>'});Errors=@('missing <img>')}
 Write-TrustTables $sample
 $out=$html.ToString()
 if($out -match '<script>|<img>' -or $out -notmatch '&lt;script&gt;' -or $out -notmatch 'trust-conflicts'){throw 'Unsafe or missing output'}
 if($inPersian -ne ($out -match '[\u0600-\u06ff]')){throw 'Wrong language'}
}
$bad=$false
try{Read-KavoshCtl ([byte[]](0,1,2)) '9' -Reference}catch{$bad=$true}
if(!$bad){throw 'Accepted invalid CMS'}
$work=Join-Path $env:TEMP ([guid]::NewGuid().ToString('N'))
[void][io.directory]::CreateDirectory($work)
try{
 '{"Files":[{"Name":"../a.crt","SHA256":"abc"}]}'|Set-Content -LiteralPath "$work\Snapshot.json"
 $bad=$false
 try{Read-TrustBundle $work}catch{$bad=$_.Exception.Message -like 'Invalid snapshot*'}
 if(!$bad){throw 'Unsafe manifest accepted'}
}finally{Remove-Item -LiteralPath "$work\Snapshot.json";Remove-Item -LiteralPath $work}
'10 trust checks passed'
