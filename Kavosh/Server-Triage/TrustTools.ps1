#requires -Version 5.1
[CmdletBinding()]
param([ValidateSet('Prepare','Review','Configure','Restore')][string]$Action='Review',[string]$OutputFolder)
$ErrorActionPreference='Stop'
if($env:KAVOSH_SUPPORT_RUN -and (Test-Path -LiteralPath "$PSScriptRoot\Diagnostics.ps1")){
 . "$PSScriptRoot\Diagnostics.ps1"
 Start-RunTrace -Child
}
try{
if($script:TraceFile){Write-RunEvent START ('Trust.'+$Action)}

$base=$PSScriptRoot
$parent="$base\Optional\Trust"
. "$base\Modules\Trust.ps1"
if($Action -eq 'Prepare'){New-TrustBundle $parent;return}
if(!$OutputFolder){$OutputFolder=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Kavosh\TrustReports'}
$dest=if($OutputFolder -match '\\Report\\Certificates\\\d{8}-\d{6}-[a-f0-9]{10}$' -and [io.directory]::Exists($OutputFolder) -and !@(Get-ChildItem -LiteralPath $OutputFolder -Force).Count){$OutputFolder}else{Join-Path $OutputFolder ([datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')+'-'+[guid]::NewGuid().ToString('N').Substring(0,6))}
[void][io.directory]::CreateDirectory($dest)
$r=Get-TrustReview $parent $dest
if($script:TraceFile){
 if($r.Errors.Count){Write-RunEvent PARTIAL TrustInventory}
 foreach($list in $r.Lists){Write-RunEvent INFO $list.Source;Write-RunEvent INFO ('CTL.'+$list.State)}
 Write-RunEvent START TrustReport
}
. "$base\Modules\Report.ps1"
. "$base\assets\ReportLanguage.ps1"
$translations=[io.file]::ReadAllText("$base\assets\fa.json")|ConvertFrom-Json
$css=[io.file]::ReadAllText("$base\assets\report.css")
$logo=[convert]::ToBase64String([io.file]::ReadAllBytes("$base\assets\Kavosh.svg"))
foreach($inPersian in $false,$true){
 $lang=Select-Caption en fa
 $dir=Select-Caption ltr rtl
 $title=Select-Caption 'Windows certificate trust review' 'بررسی اعتماد گواهی‌های ویندوز'
 $html=[io.streamwriter]::new("$dest\Trust.$lang.html",$false,[text.encoding]::UTF8)
 try{
  $html.WriteLine("<!doctype html><html lang='$lang' dir='$dir'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><meta http-equiv='Content-Security-Policy' content=""default-src 'none'; style-src 'unsafe-inline'; img-src data:""><title>$title</title><style>$css</style></head><body><main class='wrap'><div class='brand'><img alt='Kavosh' width='60' src='data:image/svg+xml;base64,$logo'><strong>Kavosh Server Triage</strong></div><h1>$title</h1><p>$(EncodeHtml $r.Computer) | $($r.CheckedUtc)</p>")
  Write-TrustTables $r
  $html.WriteLine('</main></body></html>')
 }finally{$html.Dispose()}
}
$r.Lists|Format-Table Source,State,LocalEntries,ReferenceEntries,ReferenceUtc
Write-Host "Reports saved to $dest"
foreach($problem in $r.Errors){Write-Warning $problem}
if($Action -eq 'Review'){
 if($r.Errors.Count -or @($r.Lists|Where-Object State -eq 'NoCache').Count){exit 2}
 return
}
if(![Environment]::Is64BitProcess -or !([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Use an elevated 64-bit PowerShell console.'}
$sub='SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate'
$ctlKey=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sub,$true)
if(!$ctlKey){throw 'Windows automatic update key unavailable. Consult the policy administrator.'}
try{
 $current=$ctlKey.GetValue('RootDirUrl',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
 $programs=[Environment]::GetFolderPath('ProgramFiles')
 $prefix=([uri]("$programs\KavoshCTL-")).AbsoluteUri
 if($null -ne $current -and $current -notmatch ('^'+[regex]::Escape($prefix)+'[a-f0-9]{32}$')){throw 'An existing source is managed outside Kavosh. No change made.'}
 if($Action -eq 'Restore'){
  if(!$current){Write-Host 'No Kavosh source configured.';return}
  if((Read-Host 'Restore the Windows default source? This may allow Internet requests. Type RESTORE') -cne 'RESTORE'){return}
  $ctlKey.DeleteValue('RootDirUrl')
  Write-Host 'Default Windows source restored. Cached lists and staged folders retained.'
  return
 }
 if($r.Errors.Count -or @($r.Lists|Where-Object State -notin 'Match','Behind','NoCache').Count){throw 'Incomplete review, inconsistent lists or downgrade risk. No change made.'}
 if($r.Settings[1].Value -eq 1 -or $r.Settings[2].Value -eq 0){throw 'Update policy restricts refresh. Consult the policy administrator.'}
 if((Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 10).PartOfDomain){throw 'Domain member. Use the documented Group Policy procedure.'}
 $folder=Get-TrustFolder $parent
 if(([datetime]::UtcNow-(Get-Item -LiteralPath "$folder\Snapshot.json").LastWriteTimeUtc).TotalDays -gt 30){throw 'Refresh this snapshot before configuring Windows.'}
 Write-Host "Current source (blank means Windows default) $current"
 if((Read-Host 'Redirect future Windows trust list updates to a fixed local copy? Refresh it regularly. Type CONFIGURE') -cne 'CONFIGURE'){return}
 $target=Join-Path $programs ('KavoshCTL-'+[guid]::NewGuid().ToString('N'))
 [void](New-Item -ItemType Directory -Path $target)
 foreach($file in Get-ChildItem -LiteralPath $folder -File){Copy-Item -LiteralPath $file.FullName -Destination $target}
 $copy=Read-TrustBundle $target
 foreach($list in $r.Lists){
  if($copy.($list.Source).Digest -ne $list.ReferenceDigest){throw 'Source changed during staging.'}
 }
 foreach($n in 'authrootstl','disallowedcertstl'){
  & "$env:SystemRoot\System32\expand.exe" "$target\$n.cab" "$target\$n.check" | Out-Null
  if($LASTEXITCODE -or (Get-FileHash "$target\$n.check").Hash -ne (Get-FileHash "$target\$n.stl").Hash){throw 'CAB does not match signed list.'}
  Remove-Item -LiteralPath "$target\$n.check"
 }
 if($ctlKey.GetValue('RootDirUrl') -ne $current){throw 'Source changed during staging.'}
 $url=([uri]$target).AbsoluteUri
 @{Previous=$current;Configured=$url;Utc=[datetime]::UtcNow.ToString('o')}|ConvertTo-Json|Set-Content -LiteralPath "$dest\Source.json" -Encoding UTF8
 $ctlKey.SetValue('RootDirUrl',$url,[Microsoft.Win32.RegistryValueKind]::String)
 Write-Host "Local source configured at $url. Refresh pending. Run Review again after Windows processes the lists."
}finally{$ctlKey.Close()}
}catch{
 if($script:TraceFile){Write-RunEvent ERROR ('Trust.'+$Action) $_}
 throw
}
