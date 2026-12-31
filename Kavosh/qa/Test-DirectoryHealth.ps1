param($Build)
$ErrorActionPreference='Stop'
$root="$Build\KavoshSuite-5.1.0"
. "$root\Modules\DirectoryHealth.ps1"
. "$root\Modules\Menu.ps1"
if(!(Get-KavoshRoutes Home|Where-Object Action -eq ActiveDirectory)){throw 'Missing route'}
if(!(Test-DCName 'dc01.test.local') -or (Test-DCName 'bad.test /fix')){throw 'Name validation'}
$nodes=@([pscustomobject]@{Name='a.test';Domain='test.local'},[pscustomobject]@{Name='b.test';Domain='test.local'})
$rows=[Collections.Generic.List[object]]::new()
$rows.Add((New-DCRow a.test b.test PathComplete Captured '<script>'))
$rows.Add((New-DCRow a.test b.test DNS Review 'test'))
Complete-DCPaths $rows @('client','a.test','b.test') $nodes
if($rows.Count -ne 5 -or !($rows|Where-Object {$_.Source -eq 'b.test' -and $_.Target -eq 'a.test'})){throw 'Direction'}
$folder=Join-Path $env:TEMP ([guid]::NewGuid().ToString('N'))
[void][io.directory]::CreateDirectory($folder)
if((Save-DCReview $root $folder $rows $nodes) -ne 2){throw 'Partial coverage'}
$m=Get-Content "$folder\DirectoryHealth.json" -Raw|ConvertFrom-Json
if($m.Unknown -ne 3 -or $m.ExpectedPaths -ne 4 -or $m.CompletedPaths -ne 1 -or $m.Review -ne 1){throw 'Counts'}
foreach($lang in 'fa','en'){
 $doc=Get-Content "$folder\DirectoryHealth.$lang.html" -Raw
 if($doc -match '<script>' -or $doc -notmatch '&lt;script&gt;'){throw 'Encoding'}
}
$rows.Clear()
Complete-DCPaths $rows @('a.test') @($nodes[0])
if($rows.Count){throw 'Self path'}
& {
 function Get-CimInstance($ClassName,$Filter,$OperationTimeoutSec,$Namespace){
  switch($ClassName){
   Win32_ComputerSystem{[pscustomobject]@{DNSHostName='a';Domain='test';DomainRole=5}}
   Win32_Service{[pscustomobject]@{State='Running';StartMode='Auto'}}
   Win32_Share{foreach($s in 'SYSVOL','NETLOGON'){[pscustomobject]@{Name=$s;Path='synthetic'}}}
   DfsrReplicatedFolderInfo{[pscustomobject]@{State=4}}
  }
 }
 function Get-WinEvent($ListLog){[pscustomobject]@{IsEnabled=$true;RecordCount=0}}
 function Get-ItemPropertyValue($LiteralPath,$Name){3}
 function Resolve-DnsName($Name,$Type,[switch]$DnsOnly,[switch]$QuickTimeout){[pscustomobject]@{NameTarget='a.test'}}
 $sim=[scriptblock]::Create(($directoryProbe.ToString() -replace '(?s) function native\(.*?\n \}', ' function native($tool,$options,$limit){emit $tool Captured $options}'))
 $out=@(& $sim 'a.test' @($nodes[0]) $true $false)
 foreach($check in 'Identity','DFSR SYSVOL','NtFrs','SYSVOL','NETLOGON','repadmin','dcdiag','SourceComplete'){
  if(!($out|Where-Object Check -eq $check)){throw "No $check"}
 }
 if(@($out|Where-Object Check -eq dfsrmig).Count -ne 2){throw 'Missing PDC migration evidence'}
 $failed=$false
 try{& $sim 'b.test' @($nodes[1]) $false $false|Out-Null}catch{$failed=$true}
 if(!$failed){throw 'DC mismatch accepted'}
}
'PASS DirectoryHealth'
