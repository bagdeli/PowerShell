#requires -Version 5.1
# Offline self-test. No domain discovery, workstation scan, prompts or repair operations.
[CmdletBinding()]
param([string]$ExampleFolder,[string]$ExistingCapture)
$ErrorActionPreference='Stop'
$ToolRoot=Split-Path -Parent $PSScriptRoot
$ToolVersion='3.3.1'; $Company="Kavosh Etela'at Radin Parsian";$CompanyUrl='https://kavosh.info';$CompanyMail='info@kavosh.info'
$ReplayPath='offline';$NoPrompt=$true;$MaxReplicationMinutes=240;$TimeoutSeconds=15
$work=Join-Path ([IO.Path]::GetTempPath()) ('KavoshDoctorTests_'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($work)
$count=0
function Assert-Evidence($TrueOrFalse,[string]$Label){
    if(-not $TrueOrFalse){throw "FAILED: $Label"}
    $script:count++
    Write-Output "OK $Label"
}
foreach($file in @(Get-ChildItem -LiteralPath $ToolRoot -Filter '*.ps1' -File -Recurse)){
    $tokens=$null; $errors=$null
    [void][Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)
    Assert-Evidence ($errors.Count -eq 0) "Parse $($file.Name) $($errors.Message)"
}
foreach($lib in 'Core','HostHealth','Directory','Controllers','PolicyResults','PolicyCopies','Report','Repairs'){. (Join-Path $ToolRoot "lib\$lib.ps1")}
New-DiagnosticState
Assert-Evidence ((Get-SidAssertion 'S-1-5-11') -eq '(objectSid=\01\01\00\00\00\00\00\05\0B\00\00\00)') 'LDAP binary SID'
& {
    $NoPrompt=$false; $ReplayPath=''
    $script:UserName='EXAMPLE\first';$script:ExpectedUserGroup='Old';$script:ExpectedComputerGroup='Kept';$script:GpoName=''
    $script:answers=New-Object Collections.Queue
    foreach($answer in 'EXAMPLE\alex','-','','Drive*'){$script:answers.Enqueue($answer)}
    function Read-Host {return $script:answers.Dequeue()}
    Request-DiagnosticTarget
    Assert-Evidence ($script:UserName -eq 'EXAMPLE\alex' -and $script:ExpectedUserGroup -eq '' -and $script:ExpectedComputerGroup -eq 'Kept' -and $script:GpoName -eq 'Drive*') 'Target prompt keeps, clears and replaces values'
    $script:UserName='';$script:ExpectedComputerGroup='';$script:GpoName=''
}
$now=[datetime]'2026-12-01T10:00:00Z'
Assert-Evidence ((Get-ReplicationState 0 0 $now $now 240) -eq 'PASS') 'Recent successful neighbor'
Assert-Evidence ((Get-ReplicationState 1722 2 $now $now 240) -eq 'FAIL') 'Reported RPC error takes precedence'
Assert-Evidence ((Get-ReplicationState 0 1 $now $now 240) -eq 'FAIL') 'Failure counter takes precedence'
Assert-Evidence ((Get-ReplicationState 0 0 $now.AddHours(-5) $now 240) -eq 'WARN') 'Late neighbor'
Assert-Evidence ((Get-ReplicationState 0 0 ([datetime]::MinValue) $now 240) -eq 'UNKNOWN') 'Never successful'
Assert-Evidence ((Get-ReplicationState 0 0 $now.AddMinutes(25) $now 240) -eq 'UNKNOWN') 'Future time'
Assert-Evidence ((Get-ReplicationState $null 0 $now $now 240) -eq 'UNKNOWN') 'Missing result'
Assert-Evidence ((Get-RoleLabel 1) -eq 'Domain workstation' -and (Get-RoleLabel 3) -eq 'Member server' -and (Get-RoleLabel 5) -like 'Domain controller*') 'Workstation and server roles'
Assert-Evidence ((Get-DnsDomain 'CN=Example,OU=Test,DC=emea,DC=example,DC=test') -eq 'emea.example.test') 'User home domain'
Assert-Evidence ((ConvertTo-LdapValue 'a(b)*\') -eq 'a\28b\29\2a\5c') 'LDAP literal escaping'
Assert-Evidence ((Get-FileTimeText '9223372036854775807') -eq '') 'No expiry sentinel'
Assert-Evidence ((Get-FileTimeText '0') -eq '') 'Unset file time'
$g=[xml]'<GPO><IsValid>false</IsValid><FilterAllowed>false</FilterAllowed><Link><AppliedOrder>0</AppliedOrder></Link></GPO>'
Assert-Evidence ((Get-GpoOutcome $g.DocumentElement) -eq 'Not applied (invalid or unavailable)') 'An invalid policy is not a WMI denial'
$g=[xml]'<GPO><AccessDenied>true</AccessDenied><FilterAllowed>false</FilterAllowed></GPO>'
Assert-Evidence ((Get-GpoOutcome $g.DocumentElement) -eq 'Denied (security filtering)') 'Explicit security filtering'
$g=[xml]'<GPO><FilterAllowed>false</FilterAllowed><FilterName>Example</FilterName></GPO>'
Assert-Evidence ((Get-GpoOutcome $g.DocumentElement) -eq 'Denied (WMI filter)') 'WMI requires identifiable filter evidence'
$g=[xml]'<GPO><IsValid>true</IsValid><Enabled>true</Enabled><FilterAllowed>true</FilterAllowed><Link><AppliedOrder>1</AppliedOrder></Link></GPO>'
Assert-Evidence ((Get-GpoOutcome $g.DocumentElement) -eq 'Applied') 'Applied order'
$g=[xml]'<GPO><VersionDirectory>0</VersionDirectory><VersionSysvol>0</VersionSysvol><Link><AppliedOrder>0</AppliedOrder></Link></GPO>'
Assert-Evidence ((Get-GpoOutcome $g.DocumentElement) -eq 'Not applied (empty)') 'Empty local policy'
$g=[xml]'<GPO/>'
Assert-Evidence ((Get-GpoOutcome $g.DocumentElement) -eq 'Unknown') 'Missing status evidence'
$trace=New-Object Collections.ArrayList
$Token.User=@('S-1-5-11')
$filter=[xml]'<Filters><FilterGroup userContext="1" sid="S-1-5-12" bool="AND" not="1"/><FilterGroup userContext="1" sid="S-1-5-11" bool="AND"/></Filters>'
Assert-Evidence ((Test-FilterList $filter.DocumentElement User $null $trace) -eq $true) 'Negated group with AND'
$filter=[xml]'<Filters><FilterCollection not="1"><FilterGroup sid="S-1-5-11" userContext="1"/><FilterSite bool="OR" /></FilterCollection></Filters>'
Assert-Evidence ((Test-FilterList $filter.DocumentElement User $null $trace) -eq $false) 'Nested OR and collection negation'
$filter=[xml]'<Filters><FilterGroup userContext="1" sid="S-1-5-12"/><FilterGroup userContext="1" sid="S-1-5-11" bool="OR"/></Filters>'
Assert-Evidence ((Test-FilterList $filter.DocumentElement User $null $trace) -and -not $Data.Findings.Count) 'A successful OR expression creates no missing-member finding'
$filter=[xml]'<Filters><FilterGroup sid="S-1-5-11"/></Filters>'
Assert-Evidence ($null -eq (Test-FilterList $filter.DocumentElement Machine $null $trace)) 'Unknown does not mean absent'
$filter=[xml]'<Filters><FilterUnknown/><FilterGroup sid="S-1-5-11" userContext="1" bool="AND"/></Filters>'
Assert-Evidence ($null -eq (Test-FilterList $filter.DocumentElement User $null $trace)) 'Unknown AND true'
$filter=[xml]'<Filters><FilterUnknown/><FilterGroup sid="S-1-5-12" userContext="1" bool="AND"/></Filters>'
Assert-Evidence ($false -eq (Test-FilterList $filter.DocumentElement User $null $trace)) 'Unknown AND false'
$bad=Join-Path $work 'invalid.xml'
Set-Content -LiteralPath $bad -Value '<!DOCTYPE test [<!ENTITY hello "test">]><test>&hello;</test>' -Encoding UTF8
$blocked=$false
try{[void](Read-SafeXml $bad)}catch{$blocked=$true}
Assert-Evidence $blocked 'Unsafe XML declaration refused'
$ini=Join-Path $work 'gpt.ini'
Set-Content -LiteralPath $ini -Value "[General]`r`n Version = 131075" -Encoding ASCII
Assert-Evidence ((Get-GptVersion $ini) -eq 131075) 'Read gpt.ini'
$docDir=Join-Path $work 'host'
[void][IO.Directory]::CreateDirectory((Join-Path $docDir 'User\Preferences\Drives'))
$file=Join-Path $docDir 'User\Preferences\Drives\Drives.xml'
Set-Content -LiteralPath $file -Value '<Drives/>' -Encoding UTF8
$manifest=Get-PolicyManifest $docDir
Set-Content -LiteralPath $file -Value '<Drives><Drive/></Drives>' -Encoding UTF8
Assert-Evidence ($manifest -and $manifest -ne (Get-PolicyManifest $docDir)) 'Configuration content mismatch even when versions match'
$script:Role=1
Invoke-Repair 'Forbidden in tests' '' {throw 'Never reached'}
Assert-Evidence ($Data.Actions.Count -eq 0) 'Offline mode cannot invoke repairs'
Invoke-Stage 'Failure isolation test' {throw 'Expected provider error.'}
Invoke-Stage 'Recovery test' {Add-Check 'QA' 'Subsequent check' PASS 'Completed'}
Assert-Evidence ($Data.Stages[0].Status -eq 'Partial' -and $Data.Stages[1].Status -eq 'Complete') 'Failed providers do not suppress later stages'
$dc1='dc01.example.test'; $dc2='dc02.example.test'; $dc3='dc03.example.test'
$set=[pscustomobject]@{DCs=@($dc1,$dc2,$dc3);Dc=$dc1;Domain='example.test';DomainDn='DC=example,DC=test';Online=@($dc1,$dc2);Inventory=$true;Targets=@{User='user';Computer='computer'}}
$sidRoot='S-1-5-21-1001-1002-1003'
# Feed a protocol-shaped response into the live LDAP decoder without binding a socket.
Add-Type -AssemblyName System.DirectoryServices.Protocols
$stub=New-Object PSObject
$stub|Add-Member -MemberType ScriptMethod -Name SendRequest -Value {
    param($request)
    $identity=[Security.Principal.SecurityIdentifier]::new('S-1-5-11')
    $raw=[byte[]]::new($identity.BinaryLength)
    $identity.GetBinaryForm($raw,0)
    $attrs=@{
        AttributeNames=@('objectSid','objectGUID','tokenGroups','memberOf','sAMAccountName')
        objectSid=[DirectoryServices.Protocols.DirectoryAttribute]::new('objectSid',$raw)
        tokenGroups=[DirectoryServices.Protocols.DirectoryAttribute]::new('tokenGroups',$raw)
        objectGUID=[DirectoryServices.Protocols.DirectoryAttribute]::new('objectGUID',([guid]'10000000-0000-0000-0000-000000000001').ToByteArray())
        memberOf=[DirectoryServices.Protocols.DirectoryAttribute]::new('memberOf','CN=Example,DC=example,DC=test')
        sAMAccountName=[DirectoryServices.Protocols.DirectoryAttribute]::new('sAMAccountName','alex')
    }
    return @{Entries=@(@{DistinguishedName='CN=Alex,DC=example,DC=test';Attributes=$attrs});Controls=@()}
}
$Clients[$dc1]=$stub
$object=Invoke-LdapRead $dc1 'DC=example,DC=test' '(objectClass=user)' @('objectSid','objectGUID','tokenGroups','memberOf','sAMAccountName')
Assert-Evidence ($object.objectSid -eq 'S-1-5-11' -and $object.tokenGroups[0] -eq 'S-1-5-11') 'Decode binary SID fields'
Assert-Evidence ($object.objectGuid -eq '10000000-0000-0000-0000-000000000001' -and $object.sAMAccountName -eq 'alex') 'Decode object GUID and name'
Assert-Evidence ($object.memberOf.Count -eq 1 -and $object.memberOf[0] -like 'CN=Example,*') 'Preserve single direct values as a set'
$Clients.Clear()
# Fake the policy file provider and simulate AD plus SYSVOL changes.
& {
    New-DiagnosticState
    $fakeGuid='{10000000-0000-0000-0000-000000000001}'
    $testSet=[pscustomobject]@{DCs=@($dc1,$dc2,$dc3);Dc=$dc1;Domain=$set.Domain;DomainDn=$set.DomainDn;Online=@($dc1,$dc2)}
    foreach($server in $testSet.DCs){Add-Row Controllers ([ordered]@{DC=$server;SYSVOL='PASS'})}
    function Invoke-LdapRead($Server,$Base,$Filter,$Fields,$Scope){
        @{name=$fakeGuid;displayName='Example policy';versionNumber=$(if($Server -eq $dc1){65537}else{65538});flags=0}
    }
    function Get-GptVersion($Path){return 65537}
    function Get-PolicyManifest($Path){return "Manifest: $Path"}
    function Test-Path {return $false}
    function Join-Path($Path,$ChildPath){return "$Path\$ChildPath"}
    Invoke-PolicyInventory $testSet
    Assert-Evidence ($Data.Policies.Count -eq 3 -and $Data.Policies[2].Status -eq 'UNKNOWN') 'Missing policy copy retained as unknown'
    Assert-Evidence ($Data.Policies[1].Status -eq 'FAIL' -and $Data.Policies[0].Content -eq 'DIFFERENT') 'AD and SYSVOL mismatch and file drift'
    Assert-Evidence ($Data.Policies[1].ComputerVersion -eq 2 -and $Data.Policies[1].UserVersion -eq 1) 'Separate user and computer halves of policy version'
}
& {
    New-DiagnosticState
    $script:OnDC=$true; $script:Role=4
    function Invoke-Utility {return [pscustomobject]@{Code=0;Text='simulated result'}}
    function Test-ComputerSecureChannel {throw 'Member-only command attempted on DC'}
    Read-DomainTrust
    Assert-Evidence ($Data.Checks[-1].Status -eq 'SKIP') 'DC omits member-only trust command'
    $script:Role=$null
    Read-DomainTrust
    Assert-Evidence ($Data.Checks[-1].Status -eq 'UNKNOWN') 'Unknown role cannot be treated as a member workstation'
}
& {
    New-DiagnosticState
    $fakeContext=[pscustomobject]@{Domain='example.test';DomainDn='DC=example,DC=test';Online=@()}
    $script:SkipRemoteHealth=$true;$script:SkipDcDiag=$true
    function Invoke-LdapRead($Server,$Base,$Filter,$Fields,$Scope) {
        if(-not $Base){return @{dnsHostName=$Server;defaultNamingContext='DC=example,DC=test';currentTime=[datetime]::UtcNow.ToString('yyyyMMddHHmmss.0Z');isSynchronized='TRUE';isGlobalCatalogReady='TRUE';dsServiceName='CN=NTDS Settings'}}
        return @{'msDS-isRODC'='FALSE';options='1'}
    }
    function Read-InboundReplication($Server,$Set,$Record){$Record.Replication='PASS'}
    function Test-TcpPort {return $true}
    function Get-Item {return @{PSIsContainer=$true}}
    Read-ControllerHealth $dc1 $fakeContext
    Assert-Evidence ($Data.Controllers[0].GC -eq 'Ready' -and $Data.Controllers[0].Mode -eq 'Writable') 'Controller role and GC readiness'
    Assert-Evidence ($Data.Controllers[0].SYSVOL -eq 'PASS' -and $Data.Controllers[0].NETLOGON -eq 'PASS' -and $Data.Controllers[0].Replication -eq 'PASS') 'Share and replication evidence captured independently'
    Assert-Evidence ($fakeContext.Online.Count -eq 1 -and $Data.Controllers[0].InitialSync -eq 'PASS') 'Verified LDAP server admitted to comparisons'
}
New-DiagnosticState
# Replace directory input only. The real snapshot parser, comparison and reports are used.
function Invoke-LdapRead($Server,$Base,$Filter,$Fields,$Scope){
    if($Server -eq $dc3){throw 'Offline DC was queried.'}
    if($Filter -like '*objectClass=group*'){
        return @{objectSid="$sidRoot-1200";sAMAccountName='Project';DN='CN=Project,DC=example,DC=test';groupType=-2147483646}
    }
    if($Fields -contains 'memberOf;range=2-*'){return @{'memberOf;range=2-*'=@('C')}}
    $person=$Filter -eq 'user' -or $Base -like 'CN=Alex,*'
    $sam=if($person){'Alex'}else{'CLIENT01$'}
    $rid=if($person){513}else{515}
    $sid=if($person){"$sidRoot-1101"}else{"$sidRoot-1102"}
    if($Fields -contains 'tokenGroups'){
        if($script:NoTokens){return @{objectSid=$sid}}
        $groups=@("$sidRoot-$rid")
        if($Server -eq $dc1){$groups+="$sidRoot-1200"}
        return @{objectSid=$sid;tokenGroups=$groups}
    }
    $links=if($Server -eq $dc1 -and $person){@('CN=Project,DC=example,DC=test')}else{@()}
    return @{DN="CN=$sam,DC=example,DC=test";objectSid=$sid;objectGUID="guid-$sam";sAMAccountName=$sam;primaryGroupID=$rid;userAccountControl=512;'msDS-User-Account-Control-Computed'='0';memberOf=$links}
}
Assert-Evidence ((@(Read-MultiAttribute $dc1 @{'memberOf;range=0-1'=@('A','B');DN='CN=Test'} 'memberOf') -join '') -eq 'ABC') 'Ranged memberOf continuation'
New-DiagnosticState
$script:NoTokens=$true;Read-AccountSnapshot $dc1 $set User; $script:NoTokens=$false
Assert-Evidence ($Data.Accounts[0].Status -eq 'UNKNOWN' -and $null -eq $Data.Accounts[0].EffectiveCount) 'Unreadable tokenGroups excluded'
New-DiagnosticState
foreach($dc in $set.DCs){Read-AccountSnapshot $dc $set User}
$Data.Accounts[1].ObjectGuid='other'
Compare-AccountViews User $set
Assert-Evidence ('IDENTITY_CONFLICT' -in $Data.Findings.Code -and -not $Data.Membership.Count) 'Different account GUIDs cannot be compared'
New-DiagnosticState
$single=[pscustomobject]@{DCs=@($dc1);Domain=$set.Domain;Dc=$dc1;Inventory=$true;Online=@($dc1);Targets=$set.Targets;DomainDn=$set.DomainDn}
Read-AccountSnapshot $dc1 $single Computer
Compare-AccountViews Computer $single
Assert-Evidence ('SINGLE' -in $Data.Membership.Status -and 'MATCH' -notin $Data.Membership.Status) 'Single-DC domain does not claim peer agreement'
New-DiagnosticState
foreach($dc in $set.DCs){
    Add-Row Controllers ([ordered]@{Domain=$set.Domain;DC=$dc;Mode=$(if($dc -eq $dc3){'Read-only'}else{'Writable'});Replication='PASS'})
}
foreach($pair in @(@($dc1,$dc2),@($dc2,$dc1),@($dc2,$dc3))){
    Add-Row Replication ([ordered]@{Source=$pair[0];Destination=$pair[1];Partition=$set.DomainDn;Status='PASS'})
}
Summarize-Replication $set
Assert-Evidence ('TOPOLOGY_GAP' -notin $Data.Findings.Code -and $Data.Checks[-1].Status -eq 'PASS') 'Transitive paths and read-only destination'
$Data.Replication.RemoveAt(2)
Summarize-Replication $set
Assert-Evidence ('TOPOLOGY_GAP' -in $Data.Findings.Code) 'Unreachable domain partition path'
New-DiagnosticState
Add-Row Events ([ordered]@{Source='Unrelated application';Id=1085;Time='2026-12-01 09:00:00Z';Message='Unrelated'})
Summarize-Events
Assert-Evidence (-not $Data.Findings.Count) 'Event provider and ID must both match'

New-DiagnosticState
$Data.System['Computer']='QA & <script>bad()</script>'
Add-Check 'QA' 'CSV escape' INFO '=1+2'
$script:ReportDir=Join-Path $work 'escaping'
[void][IO.Directory]::CreateDirectory($script:ReportDir)
Export-Report
$page=Get-Content -LiteralPath $script:ReportPath -Raw -Encoding UTF8
Assert-Evidence ($page -notmatch '<script>bad\(\)</script>' -and $page.Contains('&lt;script&gt;bad()&lt;/script&gt;')) 'HTML text escaped'
$csv=Import-Csv -LiteralPath (Join-Path $script:ReportDir 'tables\Checks.csv')
Assert-Evidence ($csv.Value -eq "'=1+2") 'CSV formula guard'
New-DiagnosticState
$Data.System['Computer']='EXAMPLE-CLIENT01'
$Data.System['Domain']=$set.Domain
$Data.System['Console user']='EXAMPLE\Alex'
$Data.System['Windows']='Windows 11 Enterprise (simulated)'
$actorRows=@(
    [pscustomobject]@{UTC='2026-12-01T08:03:00Z';Host='EXAMPLE-CLIENT01';Channel='Security';RecordID=651;EventID=1102;Action='Audit log cleared';Actor='audit-demo';ActorDomain='EXAMPLE';ActorSID='S-1-5-21-1-2-3-1111';LogonID='0x12f';Target='Security'}
    [pscustomobject]@{UTC='2026-12-01T08:14:00Z';Host='EXAMPLE-CLIENT01';Channel='Security';RecordID=663;EventID=4720;Action='User created';Outcome='Audit success';Actor='ops-demo';ActorDomain='EXAMPLE';LogonID='0x221';Target='temporary-demo';TargetSID='S-1-5-21-1-2-3-1122'}
    [pscustomobject]@{UTC='2026-12-01T09:14:00Z';Host='EXAMPLE-CLIENT01';Channel='Security';RecordID=712;EventID=4726;Action='User deleted';Outcome='Audit success';Actor='ops-demo';ActorDomain='EXAMPLE';LogonID='0x221';Target='temporary-demo';TargetSID='S-1-5-21-1-2-3-1122'}
)
$Data['Archive']=[pscustomobject]@{Saved=1;EventRecords=97;StoredBytes=39012;Limited=0;Skipped=0;Clears=1;Created=1;Deleted=1;Audit=$actorRows
    Entries=@([pscustomobject]@{Host='EXAMPLE-CLIENT01';Channel='Security';State='OK';Format='EVTX';Records=97;HistoryHours=2;OldestAvailableUtc='2026-12-01T08:00:00Z';NewestAvailableUtc='2026-12-01T10:00:00Z';FromUtc='2026-11-28T10:00:00Z';ToUtc='2026-12-01T10:00:00Z';SavedFromUtc='2026-11-28T10:00:00Z';Bytes=39012;Detail='Simulated archive. Oldest visible record is newer than requested start.'})}
Add-Finding Warning AUDIT_CLEAR 'Log clearing was recorded' 'One simulated event, ID 1102.' 'Confirm account, source and timestamps against approved changes.'
Add-Check Archive 'Security history' UNKNOWN 'Only two hours of visible Security history for the requested three days.'
$Data.Mode='Simulated example'; $Data.System['Evidence']='Synthetic example. No network involved.'
$script:GroupNames["$sidRoot-513"]='Domain Users'; $script:GroupNames["$sidRoot-515"]='Domain Computers'; $script:GroupNames["$sidRoot-1200"]='Project'
foreach($kind in 'User','Computer'){
    foreach($dc in $set.DCs){Read-AccountSnapshot $dc $set $kind}
    Compare-AccountViews $kind $set
}
$Token.User=@("$sidRoot-513")
Compare-ExpectedGroup User Project $set
Assert-Evidence ($Data.ExpectedGroups[0].Effective -eq 'Yes' -and $Data.ExpectedGroups[1].Effective -eq 'No' -and $Data.ExpectedGroups[2].Effective -eq 'Unknown') 'Named group per-controller test'
Assert-Evidence ($Data.ExpectedGroups[0].Policy -eq 'No' -and $Data.ExpectedGroups[0].Direct -eq 'Yes') 'Policy-time versus direct membership'
$drift=@($Data.Membership|Where-Object Status -eq 'DIFFERENT')
Assert-Evidence ($drift.Count -eq 3) 'User direct and effective plus computer effective difference'
Assert-Evidence (@($drift|Where-Object {$_.Present -eq $dc1 -and $_.Absent -eq $dc2 -and $_.Unknown -eq $dc3}).Count -eq 3) 'Present, absent and unknown controllers are separate'
Assert-Evidence (@($Data.Membership|Where-Object Status -eq 'PARTIAL').Count -eq 2) 'Matching readable controllers with incomplete coverage'
Assert-Evidence (-not $Complete.User -and -not $Complete.Computer) 'No false consensus with unavailable DC'
$Token.User=@("$sidRoot-513");Compare-PolicyGroups
Assert-Evidence ('POLICY_GROUP_GAP' -notin $Data.Findings.Code) 'Stale token finding suppressed without consensus'
Assert-Evidence ($Data.Accounts[0].PrimaryGroup -eq "$sidRoot-513" -and $Data.Accounts[3].PrimaryGroup -eq "$sidRoot-515") 'Primary group extracted independently'
Assert-Evidence ($Data.Accounts[0].Locked -eq 'False' -and $Data.Accounts[1].Enabled -eq 'True') 'Account state flags'
foreach($dc in $set.DCs){
    $readable=$dc -ne $dc3
    $state=if($readable){'PASS'}else{'UNKNOWN'}
    Add-Row Controllers ([ordered]@{DC=$dc;Domain=$set.Domain;Site='HQ';Mode='Writable';LDAP=$state;InitialSync=$state;GC=$(if($readable){'Ready'}else{'Unknown'});ClockSeconds=$(if($readable){0.6});SYSVOL=$state;NETLOGON=$state;Replication=$(if($dc -eq $dc2){'FAIL'}else{$state});Inbound=$(if($readable){1});Queue=$(if($readable){0});ConnectionFailures=$(if($readable){0});FSMO='Unknown';PortFailures='';LatencyMs=$(if($readable){12})})
}
Add-Row Replication ([ordered]@{Source=$dc1;Destination=$dc2;Partition=$set.DomainDn;Status='FAIL';LastSuccessUtc='2026-12-01 02:00:00Z';AgeMinutes=480;AttemptUtc='2026-12-01 09:55:00Z';Failures=4;Code=1722;Message='Example RPC error'})
Add-Row Replication ([ordered]@{Source=$dc2;Destination=$dc1;Partition=$set.DomainDn;Status='PASS';LastSuccessUtc='2026-12-01 09:45:00Z';AgeMinutes=15;AttemptUtc='2026-12-01 09:45:00Z';Failures=0;Code=0;Message=''})
Add-Finding Critical REPLICATION_ERROR 'Inbound replication returned an error' "$dc1 to $dc2, last error 1722." 'Review this connection and the destination Directory Service log.'
Summarize-Replication $set
Add-Row Events ([ordered]@{Source='Microsoft-Windows-GroupPolicy';Id=1085;Time='2026-12-01 09:00:00Z';Message='Windows failed to apply the Group Policy Registry settings.'})
Summarize-Events
Assert-Evidence ('EVENT_1085' -in $Data.Findings.Code) 'Detect extension processing failure'
foreach($evt in 4016,7016){
    Add-Row PolicyTrace ([ordered]@{UTC='2026-12-01 09:00:00Z';Channel='Microsoft-Windows-GroupPolicy/Operational';RecordID=$evt;EventID=$evt;Level=if($evt -eq 4016){4}else{2};Activity='cycle-example';Extension='Group Policy Registry';GPO='Example registry';Guid='';Item='Example setting';Path='';Code=if($evt -eq 7016){183};Message='Example event'})
}
Resolve-PolicyErrors
Assert-Evidence ($Data.PolicyErrors.Count -eq 1 -and $Data.PolicyErrors[0].Records -eq 2 -and $Data.PolicyBreakdown[0].Code -eq 183 -and $Data.PolicyErrors[0].NextStep -like 'Already exists*') 'Processing cycle includes success context without counting it as failure'
$script:ReportDir=Join-Path $work 'simulated'
[void][IO.Directory]::CreateDirectory($script:ReportDir)
Export-Report
$page=Get-Content -LiteralPath $script:ReportPath -Raw -Encoding UTF8
$fa=[IO.File]::ReadAllText($script:PersianReportPath)
Assert-Evidence ($fa.Contains('برابر 2 ساعت') -and $page.Contains('audit-demo') -and $fa.Contains('temporary-demo')) 'Short retention and explicit actor evidence'
Assert-Evidence ($fa.Contains('lang="fa" dir="rtl"') -and $fa.Contains('ماتریس عضویت') -and $fa.Contains('خطا در همانندسازی ورودی')) 'Persian guidance and direction'
Assert-Evidence ($fa.Contains('تأیید 2 از 3 کنترل‌کننده با LDAP') -and $fa.Contains('عضو (Present)') -and $fa.Contains('فاقد عضویت (Absent)')) 'Persian controller and membership evidence'
Assert-Evidence ($fa.Contains("href='GPO-Report.html'") -and $page.Contains("href='GPO-Report.fa.html'")) 'Language navigation both ways'
$sourceBytes=[IO.File]::ReadAllBytes((Join-Path $ToolRoot 'assets\Kavosh.svg'))
Assert-Evidence ($fa.Contains([Convert]::ToBase64String($sourceBytes)) -and $fa.Contains('Windows failed to apply the Group Policy Registry settings.')) 'Company SVG and original event wording'
Assert-Evidence ($page.Contains("data:image/svg+xml;base64,$([Convert]::ToBase64String($sourceBytes))") -and $page.Contains((HtmlText $Company))) 'Embedded source logo and company'
Assert-Evidence ($page.Contains('Controller membership matrix') -and $page.Contains('>Present<') -and $page.Contains('>Absent<')) 'Controller matrix printed with evidence'
Assert-Evidence ($page.Contains('dc01.example.test') -and $page.Contains('dc03.example.test') -and $page.Contains('DIFFERENT') -and $page -notmatch 'System\.Collections\.') 'Self-contained report content'
$exported=Get-Content -LiteralPath (Join-Path $script:ReportDir 'findings.json') -Raw -Encoding UTF8|ConvertFrom-Json
Assert-Evidence ($exported.Summary.MembershipDifferences -eq 3 -and $exported.Summary.FailedPairs -eq 1) 'JSON totals'
$audit=& (Join-Path $ToolRoot 'Test-KavoshReport.ps1') -Path $script:ReportDir
Assert-Evidence ($audit.Consistent -and $LASTEXITCODE -eq 0) "CSV and summary reconciliation $($audit.Differences)"
$originalHtml=[IO.File]::ReadAllBytes($script:PersianReportPath)
try{
    [IO.File]::WriteAllText($script:PersianReportPath,$fa.Replace('<b>2 / 3</b>','<b>3 / 3</b>'))
    $audit=& (Join-Path $ToolRoot 'Test-KavoshReport.ps1') -Path $script:ReportDir
    Assert-Evidence (-not $audit.Consistent -and $LASTEXITCODE -eq 2 -and 'GPO-Report.fa.html card 3' -in $audit.Differences) 'A changed Persian metric is rejected'
}finally{[IO.File]::WriteAllBytes($script:PersianReportPath,$originalHtml)}
$syntheticCsv=Join-Path $script:ReportDir 'tables\ExpectedGroups.csv'
$originalBytes=[IO.File]::ReadAllBytes($syntheticCsv)
try{
    $altered=Import-Csv -LiteralPath $syntheticCsv -Encoding UTF8
    $altered[0].Direct='No'
    $csvParams=@{}
    if($PSVersionTable.PSVersion.Major -lt 6){$csvParams.NoTypeInformation=$true}
    $altered | Export-Csv -LiteralPath $syntheticCsv -Encoding UTF8 @csvParams
    $audit=& (Join-Path $ToolRoot 'Test-KavoshReport.ps1') -Path $script:ReportDir
    Assert-Evidence (-not $audit.Consistent -and $LASTEXITCODE -eq 2) 'Semantic drift in the CSV is detected'
} finally {[IO.File]::WriteAllBytes($syntheticCsv,$originalBytes)}
Assert-Evidence ($exported.Summary.CheckCounts.FAIL -eq $exported.Summary.FailedChecks -and $exported.Summary.LimitedEvidence) 'Summary distribution and evidence limits'
if($ExampleFolder){
    $target=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ExampleFolder)
    [void][IO.Directory]::CreateDirectory($target)
    [IO.File]::WriteAllText((Join-Path $target 'Example-Report.html'),$page.Replace("href='GPO-Report.fa.html'","href='Example-Report.fa.html'").Replace("`r`n","`n"))
    [IO.File]::WriteAllText((Join-Path $target 'Example-Report.fa.html'),$fa.Replace("href='GPO-Report.html'","href='Example-Report.html'").Replace("`r`n","`n"))
}
if($ExistingCapture){
    $capture=(Resolve-Path -LiteralPath $ExistingCapture).ProviderPath
    & (Join-Path $ToolRoot 'Invoke-KavoshDomainDoctor.ps1') -ReplayPath $capture -NoOpen -OutputRoot $work
    $outdir=Get-ChildItem -LiteralPath $work -Directory -Filter 'Review_*' | Select-Object -First 1
    $review=Get-Content -LiteralPath (Join-Path $outdir.FullName 'findings.json') -Raw -Encoding UTF8|ConvertFrom-Json
    Assert-Evidence ('INCOMPLETE_STAGE' -notin $review.Findings.Code -and 'EVENT_1085' -in $review.Findings.Code) 'Archived capture events'
    Assert-Evidence (@($review.Gpos|Where-Object Status -eq 'Applied').Count -eq 3 -and @($review.Gpos|Where-Object Status -like '*WMI*').Count -eq 0) 'Archived sample agrees with native applied policy count'
    Assert-Evidence ($review.Drives.Count -eq 8 -and $review.Actions.Count -eq 0) 'Native map records and no repairs'
}
Write-Output "PASS $count checks on PowerShell $($PSVersionTable.PSVersion)"
