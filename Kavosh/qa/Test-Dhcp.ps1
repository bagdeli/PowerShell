#requires -Version 5.1
param([Parameter(Mandatory=$true)]$Build)
$root="$Build\KavoshSuite-4.5.2"
. "$root\Modules\Menu.ps1"
. "$root\Migration\DHCP\Invoke-DhcpMigration.ps1"
$count=0
function Check-Case($ok,$msg){if(!$ok){throw "DHCP test failed: $msg"};$script:count++}
function Check-Block($op){$bad=$false;try{& $op|Out-Null}catch{$bad=$true};Check-Case $bad 'expected rejection'}
foreach($page in 'Home','Updates','Migration'){
 $routes=@(Get-KavoshRoutes $page)
 Check-Case ($routes.Count -gt 0 -and !@($routes|Where-Object {$_.Label.Length -lt 12 -or $_.Label -match '[^\x20-\x7E]'}).Count) $page
}
$script:Store=Join-Path $env:TEMP ('DhcpQA-'+[guid]::NewGuid().ToString('N'))
$script:OwnerAdmin=$false
$script:Trace=$null
[void][io.directory]::CreateDirectory($script:Store)
$x='<DHCPServer xmlns="http://schemas.microsoft.com/windows/DHCPServer"><IPv4><Filters/><Scopes><Scope><ScopeId>10.2.0.0</ScopeId><Reservations><Reservation><IPAddress>10.2.0.5</IPAddress></Reservation></Reservations><Leases><Lease><IPAddress>10.2.0.7</IPAddress><ClientId>abc</ClientId></Lease></Leases></Scope></Scopes></IPv4><IPv6><Scopes><Scope><Prefix>2001:db8::</Prefix></Scope></Scopes></IPv6></DHCPServer>'
function Export-DhcpServer{[CmdletBinding()]param($File,[switch]$Leases)
 if(!$Leases){throw 'Missing leases'};[io.file]::WriteAllText($File,$x)
}
function Backup-DhcpServer{[CmdletBinding()]param($Path)
 [io.file]::WriteAllText("$Path\mock.dat",'test')
}
function Import-DhcpServer{throw 'Import must not run'}
function Read-Host($Prompt){return 'N'}
$s=[pscustomobject]@{Computer='source';MachineGuid='a';Version='10.0';Administrator=$true;FreeMiB=2048;CanCapture=$true;Conflicts=@();Review=@();Failover=@();StaticIPv4=@();Bindings6=@(@{BindingState=$true});Scopes=@(@{Id='10.2.0.0';Name='<script>'},@{Id='2001:db8::';Name='v6'})}
$t=$s.PSObject.Copy();$t.MachineGuid='b';$t.Computer='target';$t.Scopes=@()
$set=Save-DhcpSet $s Final
$set=Test-BackupSet $set.Path
Check-Case ($set.Index.Scopes.Count -eq 2 -and $set.Index.Scopes[0].Reservations -eq 1 -and $set.Index.Scopes[0].Leases -eq 1) 'scope inventory'
$p=New-DhcpPlan $set $t Full @()
Check-Case (!$p.Blockers.Count -and $p.Selected.Count -eq 2) 'ready'
Check-Case ((Get-ImportArguments $p test safety).Leases) 'full'
Check-Case (!(Invoke-DhcpRestore $set $p $Store)) 'cancel'
$sel=New-DhcpPlan $set $t Selected @('10.2.0.0')
$a=Get-ImportArguments $sel test safety
Check-Case ($a.Leases -and $a.ScopeId.Count -eq 1 -and !$a.Prefix -and !$a.ScopeOverwrite) 'selected'
Check-Case ((Get-ImportArguments (New-DhcpPlan $set $t Selected @('2001:db8::')) test safety).Prefix.Count -eq 1) 'prefix'
Check-Block {New-DhcpPlan $set $t Selected @()}
Check-Block {New-DhcpPlan $set $t Selected @('1.2.3.4')}
$config=New-DhcpPlan $set $t Configuration @()
Check-Case (!(Get-ImportArguments $config test safety).Leases) 'config'
Check-Case ((Get-ImportArguments (New-DhcpPlan $set $t Server @()) test safety).ServerConfigOnly) 'server'
foreach($field in 'MachineGuid','Scopes','Version','Failover','Conflicts'){
 $bad=$t.PSObject.Copy()
 switch($field){Version{$bad.Version='6.3'} Failover{$bad.Failover=@('peer')} Conflicts{$bad.Conflicts=@('blocked')} default{$bad.$field=$s.$field}}
 $plan=New-DhcpPlan $set $bad Full @()
 Check-Case ($plan.Blockers.Count -gt 0) $field
 Check-Block {Get-ImportArguments $plan test safety}
}
Check-Case (@(Compare-DhcpXml $set.Xml $set.Xml $p).Count -eq 0) 'equal'
$changed=[xml]$x.Replace('abc','xyz')
Check-Case (@(Compare-DhcpXml $set.Xml $changed $p).Count -eq 1) 'changed lease'
Check-Case (@(Compare-DhcpXml $set.Xml $changed $config).Count -eq 0) 'excluded lease'
Check-Case (@(Compare-DhcpXml $set.Xml ([xml]$x.Replace('10.2.0.5','10.2.0.9')) $p).Count -eq 2) 'reservation'
function Get-LocalDhcp{return $s}
$r=Invoke-DhcpCompare $set $p $Store
Check-Case (!$r.Differences.Count) 'export comparison'
Save-View $Store Test $s $set $p $r
Check-Case (([io.file]::ReadAllText("$Store\Test.fa.html")).Contains('&lt;script&gt;') -and (Test-Path "$Store\Test.html")) 'html'
foreach($xmlText in '<DHCPServer/>','<!DOCTYPE x><DHCPServer><IPv4/></DHCPServer>'){
 [io.file]::WriteAllText("$Store\invalid.xml",$xmlText)
 Check-Block {Read-DhcpXml "$Store\invalid.xml"}
}
$mockImported=$false
function Get-LocalDhcp{if($script:mockImported){return $s};return $t}
function Read-Host($Prompt){if($Prompt -like 'Confirm*'){return 'ISOLATED'};return "RESTORE $env:COMPUTERNAME"}
function Export-DhcpServer{[CmdletBinding()]param($File,[switch]$Leases)
 if($script:mockImported){[io.file]::WriteAllText($File,$x)}else{[io.file]::WriteAllText($File,'<DHCPServer><IPv4/><IPv6/></DHCPServer>')}
}
function Import-DhcpServer{[CmdletBinding(SupportsShouldProcess)]param($File,$BackupPath,[switch]$Force,[switch]$Leases)
 if(!$Leases -or !$Force -or !(Test-Path -LiteralPath $BackupPath) -or (Get-FileHash -LiteralPath $File).Hash -ne $set.XmlHash){throw 'Import arguments invalid'}
 $script:mockImported=$true
}
$job=New-PrivateFolder $Store Trial
$result=Invoke-DhcpRestore $set $p $job
Check-Case ($mockImported -and !$result.Differences.Count -and (Test-Path "$job\Comparison.json")) 'mock import'
Check-Case (@(Get-ChildItem -LiteralPath $Store -Directory -Filter 'BeforeImport-*').Count -eq 1) 'safety copy'
$exe=(Get-Process -Id $PID).Path
$out='M','1','?','X','B','B','Q'|& $exe -NoProfile -File "$root\Invoke-Kavosh.ps1"
Check-Case (!$LASTEXITCODE -and @($out|Select-String 'Kavosh \| Main menu').Count -eq 2 -and @($out|Select-String 'Kavosh \| DHCP migration').Count -eq 3) 'menu navigation'
[io.file]::AppendAllText("$($set.Path)\DHCP.xml",' ')
Check-Block {Test-BackupSet $set.Path}
"PASS DHCP $count"
