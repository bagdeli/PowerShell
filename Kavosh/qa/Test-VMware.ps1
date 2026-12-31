#requires -Version 5.1
param([string]$ExampleFolder)
$ErrorActionPreference='Stop'
$base=Join-Path (Split-Path -Parent $PSScriptRoot) 'Server-Triage'
foreach($n in 'Core','Report','VMware'){. "$base\Modules\$n.ps1"}
$version=([IO.File]::ReadAllText("$base\Tool.json")|ConvertFrom-Json).Version
$utf=New-Object Text.UTF8Encoding($true)
$simulated=$true;$limit=5000
$fromUtc=[datetimeoffset]::Parse('2026-01-02T00:00:00Z').UtcDateTime
$toUtc=$fromUtc.AddDays(1)
$ESXi='esxi.example.test';$vCenter='vc.example.test'
$records=New-Object Collections.ArrayList
$coverage=New-Object Collections.ArrayList
$root=Join-Path ([IO.Path]::GetTempPath()) ('VMReview-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
$checks=0
function Check($case,$label){
 if(!$case){throw "FAILED $label"}
 $script:checks++
}
try{
 Assert-VMEndpoint $ESXi
 foreach($bad in '-F','x y','user@host','https://server','server;id'){
  $caught=$false
  try{Assert-VMEndpoint $bad}catch{$caught=$true}
  Check $caught 'Reject malformed endpoint'
 }
 $log=@'
KAVOSH_BEGIN auth.log
2026-01-01T22:00:00Z sshd[4]: Accepted password for older from 192.0.2.3 port 1234 ssh2
2026-01-02T09:00:00Z sshd[10]: Accepted keyboard-interactive/pam for ops from 192.0.2.4 port 1024 ssh2
2026-01-02T10:00:00Z sshd[11]: Accepted publickey for ops from 2001:db8::1 port 1026 ssh2
2026-01-02T10:10:00Z sshd[12]: Failed password for invalid user guest from 192.0.2.5 port 1025 ssh2
KAVOSH_END 0
KAVOSH_BEGIN hostd.log
2026-01-02T10:12:00Z Hostd[9]: [opID=example user=vpxuser] Task Created : haTask-17-vim.VirtualMachine.powerOff-150
2026-01-02T10:12:10Z Hostd[9]: [opID=example user=vpxuser] Task Completed : haTask-17-vim.VirtualMachine.powerOff-150 Status success
2026-01-02T10:13:00Z Hostd[9]: Event 3 : User ops@192.0.2.4 logged in as VMware Host Client
KAVOSH_END 0
KAVOSH_BEGIN vpxa.log
KAVOSH_END 1
KAVOSH_BEGIN shell.log
KAVOSH_END 0
'@
 [IO.File]::WriteAllText("$root\ESXi.txt",$log,$utf)
 Read-HostEvidence "$root\ESXi.txt" $limit
 Check ($records.Count -eq 6 -and $records[0].Actor -eq 'ops' -and $records[1].SourceAddress -eq '2001:db8::1') 'Time filter, SSH methods and IPv6'
 Check ($records[2].Kind -eq 'Failure' -and $records[3].Actor -eq 'vpxuser' -and $records[3].Target -eq 'MoRef 17') 'Do not infer a person or VM name'
 Check ($records[3].Outcome -eq 'Created' -and $records[4].Outcome -eq 'Completed / success') 'Requests and completion remain distinct'
 Check (($coverage|Where-Object Source -eq 'vpxa.log').State -eq 'ERROR') 'Unavailable file reported'
 $sample=[pscustomobject]@{CreatedTime=$fromUtc.AddHours(11);UserName='EXAMPLE\ops';IpAddress='192.0.2.4';Key=555;UserAgent='vSphere Client';ChainId=19;Vm=@{Name='Example <VM>'}}
 $entry=Convert-CenterEvent $sample 'UserLoginSessionEvent'
 Check ($entry.Kind -eq 'Login' -and $entry.Actor -eq 'EXAMPLE\ops') 'vCenter session'
 [void]$records.Add($entry)
 $sample.Key=556
 $sample|Add-Member NoteProperty Info (@{DescriptionId='VirtualMachine.createSnapshot';State='running'})
 $op=Convert-CenterEvent $sample 'TaskEvent'
 Check ($op.Outcome -eq 'running' -and $op.Action -like '*Snapshot') 'vCenter task'
 [void]$records.Add($op)
 $sample.Key=557
 [void]$records.Add((Convert-CenterEvent $sample 'VmRemovedEvent'))
 Add-VMCoverage vCenter OK 3 'Simulated event feed.'
 Publish-VMReport
 $data=Get-Content "$root\Summary.json" -Raw -Encoding UTF8|ConvertFrom-Json
 Check ($data.Logins -eq 4 -and $data.LastByAccount.Count -eq 3 -and $data.Failures -eq 1 -and $data.Operations -eq 4) 'Report totals and unique source accounts'
 Check (@(Import-Csv "$root\Timeline.csv").Count -eq 9) 'Full CSV timeline'
 Check ([IO.File]::ReadAllText("$root\VMware.fa.html").Contains('ورودهای موفق اخیر')) 'Persian report'
 Check ([IO.File]::ReadAllText("$root\VMware.html").Contains('Example &lt;VM&gt;')) 'HTML escaping'
 if($ExampleFolder){
  $dir=(Resolve-Path -LiteralPath $ExampleFolder).Path
  foreach($name in 'VMware.html','VMware.fa.html'){
   [IO.File]::WriteAllText("$dir\Example-$name",([IO.File]::ReadAllText("$root\$name").Replace('href="VMware','href="Example-VMware').Replace([Environment]::NewLine,[string][char]10)))
  }
 }
 Write-Output "PASS $checks VMware checks on PowerShell $($PSVersionTable.PSVersion)"
}finally{
 $dir=Get-Item -LiteralPath $root
 if($dir.Name -like 'VMReview-*' -and $dir.Parent.FullName.TrimEnd('\') -eq [IO.Path]::GetTempPath().TrimEnd('\') -and !($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)){
  Get-ChildItem -LiteralPath $dir.FullName -File|Remove-Item -Force
  [IO.Directory]::Delete($dir.FullName)
 }
}
