function Log([string]$Text){
 $line=[datetime]::UtcNow.ToString('o')+' '+$Text
 [IO.File]::AppendAllText($log,$line+[Environment]::NewLine,$utf)
 Write-Host $line
}
function Mark($Source,$State,$Rows,$Info=''){
 [void]$status.Add([pscustomobject]@{Source=$Source;State=$State;Rows=$Rows;Detail=[string]$Info})
 Log "$State | $Source | $Rows | $Info"
}
function Note($text){[void]$notes.Add($text)}
function Digest($path){
 $algo=[Security.Cryptography.SHA256]::Create(); $stream=[IO.File]::OpenRead($path)
 try{return ([BitConverter]::ToString($algo.ComputeHash($stream))).Replace('-','')}finally{$stream.Dispose();$algo.Dispose()}
}
function Writer($path){New-Object IO.StreamWriter($path,$false,$utf)}
function Snapshot([string]$Source,[scriptblock]$Query){
 $n=0;$w=$null
 try{
  $w=Writer (Join-Path $root ($Source+'.txt'))
  & $Query | ForEach-Object {
   if($_ -is [string]){$w.WriteLine($_)}else{$w.WriteLine((ConvertTo-Json -InputObject $_ -Depth 5 -Compress))}
   $n++
  }
  $w.Dispose();$w=$null
  if($n){Mark $Source OK $n}else{Mark $Source EMPTY 0 'No objects returned'}
 }catch{
  $detail=$_.Exception.Message
  if($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.Exception -is [UnauthorizedAccessException]){$detail='Permission denied. Review administrator rights and source permissions. '+$detail}
  $state='ERROR';if($n){$state='PARTIAL'};Mark $Source $state $n $detail
 }finally{if($w){$w.Dispose()}}
}
function Native($Source,$Exe,[string[]]$Options){
 Snapshot $Source {
  & (Join-Path "$env:SystemRoot\System32" $Exe) @Options
  if($LASTEXITCODE -ne 0){throw "$Exe exit $LASTEXITCODE"}
 }
}
function Registry($Source,$Key,$Properties){
 Snapshot $Source {Get-ItemProperty -LiteralPath $Key | Select-Object -Property $Properties}
}
function Role($Name,$Evidence){[void]$roles.Add([pscustomobject]@{Role=$Name;Evidence=$Evidence});Log "Role: $Name | $Evidence"}
