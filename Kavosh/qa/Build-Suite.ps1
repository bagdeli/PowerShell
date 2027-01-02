#requires -Version 5.1
param([Parameter(Mandatory=$true)][string]$Destination)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$dest=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
& "$PSScriptRoot\Build-Release.ps1" -Destination "$dest\components" | Out-Null
$src="$dest\components\source\Kavosh"
$meta=Get-Content -LiteralPath "$root\Suite\Tool.json" -Raw|ConvertFrom-Json
if($meta.Id -cne 'KavoshSuite' -or $meta.Version -cnotmatch '^\d+\.\d+\.\d+$' -or $meta.Repository -cne 'bagdeli/PowerShell'){throw 'Invalid suite metadata'}
$label="$($meta.Id)-$($meta.Version)"
$folder="$dest\$label"
function Copy-SuiteFile($source,$target){
 if(Test-Path -LiteralPath $target){throw "Duplicate file $target"}
 [void][IO.Directory]::CreateDirectory((Split-Path $target -Parent))
 [io.file]::Copy($source,$target)
}
foreach($file in 'Start Kavosh.cmd','Menu.ps1','IncidentReview.ps1','Downloads.ps1','DirectoryHealth.ps1','PatchOps.ps1','Dashboard.ps1','Portable.ps1','Prepare Offline.cmd','Start Offline.cmd','Show Status.cmd','Watch Scanners.cmd','Diagnostics.ps1','Invoke-Kavosh.ps1','Suite.ps1','Export-TrustKit.ps1','Update.cmd','Tool.json','README.md','AGENTS.md'){
 $name=if($file -in 'Suite.ps1','Menu.ps1','IncidentReview.ps1','Downloads.ps1','DirectoryHealth.ps1','PatchOps.ps1','Dashboard.ps1','Portable.ps1'){"Modules/$file"}else{$file}
 Copy-SuiteFile "$src\Suite\$file" "$folder\$name"
}
foreach($file in 'Invoke-DhcpMigration.ps1','ReportFolder.ps1','State.ps1','Transfer.ps1','Start DHCP.cmd','README.md','AGENTS.md','Tool.json','LICENSE','Kavosh.svg'){
 Copy-SuiteFile "$src\Suite\Migration\DHCP\$file" "$folder\Migration\DHCP\$file"
}
foreach($part in 'Server-Triage','Domain-Doctor'){
 $dir="$src\$part"
 $id=(Get-Content "$dir\Tool.json" -Raw|ConvertFrom-Json).Id
 foreach($row in Import-Csv "$dest\components\$id-*.csv"){
  $n=$row.Path
  if($n -in 'Tool.json','Update.cmd','Run.cmd','Start Server Triage.cmd','Start Domain Doctor.cmd','Start GPO Doctor.cmd','Report Only.cmd','Check Membership.cmd','Start CA Review.cmd' -or $n -like 'tests/*' -or $n -like 'examples/*'){continue}
  $target=if($n -in 'README.md','AGENTS.md','THIRD-PARTY.md'){"docs/$part/$n"}elseif($part -eq 'Domain-Doctor' -and $n -eq 'assets/fa.json'){'assets/domain-fa.json'}else{$n}
  if(Test-Path -LiteralPath "$folder\$target"){
   if((Get-FileHash -LiteralPath "$folder\$target").Hash -ne $row.SHA256){throw "Incompatible shared file $n"}
  }else{Copy-SuiteFile "$dir\$n" "$folder\$target"}
 }
}
$rows=@(Get-ChildItem -LiteralPath $folder -Recurse -File|Sort-Object FullName|ForEach-Object {
 [pscustomobject]@{Path=$_.FullName.Substring($folder.Length+1).Replace('\','/');SHA256=(Get-FileHash -LiteralPath $_.FullName).Hash}
})
$lines=@('"Path","SHA256"')
foreach($r in $rows){$lines+=('"'+$r.Path+'","'+$r.SHA256+'"')}
[io.file]::WriteAllText("$folder\Package.csv",($lines -join [char]10)+[char]10,[Text.UTF8Encoding]::new($false))
$zip=[io.compression.zipfile]::Open("$dest\$label.zip",[IO.Compression.ZipArchiveMode]::Create)
try{
 foreach($n in ($rows.Path+@('Package.csv'))){
  $item=$zip.CreateEntry("$label/$n")
  $item.LastWriteTime=[datetimeoffset]::new(2026,1,1,0,0,0,[timespan]::Zero)
  $s=$item.Open()
  try{$bytes=[io.file]::ReadAllBytes("$folder\$n");$s.Write($bytes,0,$bytes.Length)}finally{$s.Dispose()}
 }
}finally{$zip.Dispose()}
$sum=(Get-FileHash -LiteralPath "$dest\$label.zip").Hash.ToLowerInvariant()+"  $label.zip"
[io.file]::WriteAllText("$dest\SHA256SUMS.txt",$sum+[char]10)
$sum
