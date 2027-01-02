#requires -Version 5.1
param([string]$Build)
$ErrorActionPreference='Stop'
$root="$Build\KavoshSuite-5.2.0"
if(!$Build){$root="$PSScriptRoot\..\Suite";$modules=$root}else{$modules="$root\Modules"}
foreach($n in 'Menu','Portable','Downloads','IncidentReview','DirectoryHealth'){. "$modules\$n.ps1"}
$script:checks=0
function Assert-Review($x,$text){if(!$x){throw "Incident test failed $text"};$script:checks++}
function Read-Host($Prompt){if(!$script:answers.Count){throw "Unexpected prompt $Prompt"};$script:answers.Dequeue()}
function Set-Answers($list){$script:answers=[collections.queue]::new();foreach($x in $list){$script:answers.Enqueue($x)}}
$dest=Join-Path $env:TEMP ([guid]::NewGuid().ToString('N'))
[void][io.directory]::CreateDirectory($dest)
Set-Answers @('6,8','9','S')
$selected=@(Read-DownloadChoices $dest)
Assert-Review ('mpam-fe.exe' -notin $selected -and 'ClamAV' -notin $selected -and 'WMF2012' -in $selected -and 'msert.exe' -in $selected) selection
Set-Answers @('N','10','S')
Assert-Review ((Read-DownloadChoices $dest) -eq 'WMF2012R2') wmf
function Save-WmfPackage($Root,$Target){$script:targetWMF=$Target}
function New-FieldKit{throw 'Unrequested full kit'}
Start-DownloadSelection $dest @('WMF2012R2')
Assert-Review ($script:targetWMF -eq 'WMF2012R2') 'WMF only'
foreach($file in "$root\Update.cmd","$root\Migration\DHCP\Start DHCP.cmd"){
 $txt=[io.file]::ReadAllText($file)
 Assert-Review ($txt.Contains('KB3191564') -and $txt.Contains('KB3191565') -and $txt.IndexOf('PSVersionTable') -lt $txt.IndexOf('call :policy')) bootstrap
}
Set-Answers @('2,1,1','y')
$hosts=@(Read-ApprovedHosts @('a.example.test','b.example.test','bad/host'))
Assert-Review ($hosts.Count -eq 2) hostselection
Set-Answers @('1','N')
Assert-Review (!@(Read-ApprovedHosts @('a.example.test')).Count) decline
$case=New-Incident
$test=Read-AuditWindow $case 'unapproved.example.test' Logons ([datetime]::UtcNow.AddHours(-1)) ([datetime]::UtcNow)
Assert-Review (!$test -and $case.Coverage[0].State -eq 'Unknown') 'no implicit remote reads'
function sample($id,$number,$data,$kind='Session',$machine='node'){
 [pscustomobject]@{Node=$machine;Id=$id;Record=$number;Fields=[pscustomobject]$data;Kind=$kind;Time=([datetimeoffset]'2026-01-01T00:00:00Z').AddSeconds($number).ToString('o')}
}
$who='S-1-5-21-1-2-3-1100'
$login=sample 4624 2 @{TargetLogonId='0x01bc';TargetUserSid=$who;TargetUserName='<tag>';LogonType=10} Logons
$records=@(
 sample 4663 3 @{SubjectLogonId='0x1bc';SubjectUserSid=$who;ObjectName='not creation'}
 sample 4663 4 @{SubjectLogonId='0x1bc';SubjectUserSid='mismatch'}
 sample 4663 5 @{SubjectLogonId='0x1bc'} Session other
 sample 1 6 @{LogonId='0x1bc';ProcessGuid='testguid'} Sysmon
 sample 11 7 @{ProcessGuid='testguid';TargetFilename='test'} Sysmon
 sample 11 8 @{ProcessGuid='another'} Sysmon
 sample 4634 9 @{TargetLogonId='0x1bc'}
 sample 4663 10 @{SubjectLogonId='0x1bc'}
)
Add-SessionTimeline $case $login $records
Assert-Review ($case.Rows.Count -eq 3 -and $case.Rows[2].Item -like 'File created or overwritten*') 'session, GUID and logoff'
Add-LoginRows $case @($login)
Find-RelatedSignIns $case $login @((sample 4624 11 @{TargetUserSid=$who} Logons other),(sample 4624 12 @{TargetUserSid='different'} Logons other))
Assert-Review ($case.Rows.Count -eq 5) 'cross-host SID only'
Add-DirectoryChanges $case @((sample 4728 50 @{TargetSid='S-1-5-21-1-2-3-512'}),(sample 5136 51 @{AttributeLDAPDisplayName='gPLink'}),(sample 5136 52 @{AttributeLDAPDisplayName='telephoneNumber'}))
Assert-Review ($case.Rows.Count -eq 7 -and $case.Rows[5].Item -like 'Priority group*' -and $case.Rows[6].Category -eq 'Group Policy') 'directory changes'
$when=[datetimeoffset]::UtcNow
$apps=@([pscustomobject]@{ProcessID=5;Type='Image';StartUTC=$when.AddDays(-1).ToString('o');SHA256='abc';Result='Valid'})
$ports=@([pscustomobject]@{OwningProcess=5;Protocol='TCP'},[pscustomobject]@{OwningProcess=6;Protocol='UDP'})
Add-NetworkRows $case $apps $ports @([pscustomobject]@{Type='Image';SHA256='abc';Result='Detection'}) $when
Assert-Review ($case.Rows[7].State -eq 'Detection' -and $case.Rows[8].State -eq 'Unknown') 'network correlation'
$apps[0].StartUTC=$when.AddMinutes(1).ToString('o')
Add-NetworkRows $case $apps $ports @() $when
Assert-Review ($case.Rows[9].State -eq 'Unknown') 'PID recycling'
Add-Observation $case 'Antimalware' test Context '=test' '<tag>'
$rc=Save-Incident $case $dest SignIns test
Assert-Review ($rc -eq 2 -and (Import-Csv "$dest\Observations.csv")[-1].Item -eq "'=test") 'partial, CSV neutralization'
foreach($l in 'fa','en'){
 $html=[io.file]::ReadAllText("$dest\Review.$l.html")
 Assert-Review (!$html.Contains('<tag>') -and $html.Contains('&lt;tag&gt;')) 'escaping'
 foreach($m in [regex]::Matches($html,"href='#([^']+)'")){Assert-Review ($html.Contains("id='$($m.Groups[1].Value)'")) 'link'}
}
Assert-Review (!(Import-Csv "$dest\Manifest.csv"|Where-Object File -eq 'Manifest.csv')) 'manifest'
foreach($r in Get-KavoshRoutes Home){Assert-Review ($r.Number -match '^\d{2}$') 'number'}
$untrusted=New-Incident
$untrusted|Add-Member -MemberType NoteProperty -Name Approved -Value @()
Assert-Review ($untrusted.Approved.Count -eq 0) 'empty confirmation'
$script:at=[datetime]::UtcNow
function Get-WinEvent($FilterHashtable,$MaxEvents,$LogName,[switch]$Oldest,$ErrorAction){
 if($Oldest){return [pscustomobject]@{TimeCreated=$script:at.AddDays(-4)}}
 $entry=[pscustomobject]@{TimeCreated=$script:at;Id=4624;RecordId=12}
 $entry|Add-Member ScriptMethod ToXml {'<Event><EventData><Data Name="TargetLogonId">0x11a</Data><Data Name="TargetUserName">example</Data><Data Name="LogonType">2</Data><Data Name="CommandLine">excluded</Data></EventData></Event>'}
 $entry|Add-Member ScriptMethod Dispose {}
 $entry
}
$sampleCase=New-Incident
$recent=@(Get-RecentSignIns $sampleCase 1)
Assert-Review ($recent.Count -eq 1 -and $recent[0].Fields.TargetLogonId -eq '0x11a' -and !$recent[0].Fields.CommandLine) 'typed XML'
$fake=New-Incident
$fakeLogins=@(foreach($i in 1..6){sample $(if($i -eq 6){4624}else{4625}) $i @{TargetUserName='test';TargetDomainName='example';IpAddress='192.0.2.22'}})
Add-LoginRows $fake $fakeLogins
Assert-Review ($fake.Rows[-1].Details -like 'Review:*') 'repeated failures then success'
$run1="$dest\old";$run2="$dest\new"
foreach($d in $run1,$run2){[void][io.directory]::CreateDirectory($d)}
function Get-ReportHistory($Root,[switch]$All){[pscustomobject]@{Group='DirectoryAudit';Path=$run1}}
$scope=[pscustomobject]@{Domain='example.test';ID='test';DN='OU=Test,DC=example,DC=test'}
$c=New-Incident
Add-Observation $c 'OU permissions' test Context 'test' 'view'
Save-PermissionSnapshot $c $scope $run1 $dest
$null=Save-Incident $c $run1 DirectoryAudit test
Add-Observation $c 'Group Policy' test Review 'extra' 'edit'
Save-PermissionSnapshot $c $scope $run2 $dest
Assert-Review ($c.Rows[-1].Item -like 'New observation*') 'compare identical OU'
@('"UTC","Channel","EventID","RecordID","Target","TargetLogonId","LogonType"','"2026-01-01T00:01:02Z","Security","4624","1","sample","0x7a","2"')|Set-Content -LiteralPath "$dest\Security.csv" -Encoding UTF8
$arch=New-Incident
Set-Answers @('1')
Show-SavedReview $arch "$dest\Security.csv"
Assert-Review ($arch.Rows.Count -eq 1 -and $arch.Coverage[0].State -eq 'Partial') 'offline CSV'
function Write-RunEvent {}
function Get-RemoteMarker {throw 'Unchecked component contacted the network'}
$ms="$dest\prior\Optional\Microsoft";[void][io.directory]::CreateDirectory($ms)
foreach($n in 'autorunsc64.exe','msert.exe','mpam-fe.exe'){
 [io.file]::WriteAllText("$ms\$n",'test');[io.file]::WriteAllText("$ms\$n.json",'test')
}
[io.file]::WriteAllText("$ms\Eula.txt",'test')
Sync-MicrosoftFiles "$dest\selected" "$dest\prior" @{} @{} -Selected @('ClamAV')
Assert-Review (Test-Path "$dest\selected\Optional\Microsoft\mpam-fe.exe") 'unchecked network isolation'
Set-Answers @('50','20','30','21','25')
foreach($expected in 'Prepare','SignIns','DirectoryAudit','NetworkApps','SavedReview'){
 $result=Read-KavoshPage Home $dest 6>$null
 Assert-Review ($result.Action -eq $expected) 'home route'
}
"PASS $script:checks incident checks on $($PSVersionTable.PSVersion)"
