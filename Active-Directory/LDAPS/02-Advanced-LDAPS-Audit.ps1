#Requires -Version 5.1
#Requires -RunAsAdministrator
param([string]$ReportDirectory="$env:LOCALAPPDATA\LDAPS-Audit")
Import-Module ActiveDirectory -ErrorAction Stop
New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null
Start-Transcript -Path (Join-Path $ReportDirectory ("AD-Audit-"+(Get-Date -Format yyyyMMdd-HHmmss)+".txt"))
try{
 $config=(Get-ADRootDSE).configurationNamingContext
 foreach($container in 'Enrollment Services','Certification Authorities','AIA','CDP'){
  Get-ADObject -SearchBase "CN=$container,CN=Public Key Services,CN=Services,$config" -SearchScope OneLevel -LDAPFilter '(objectClass=*)' -Properties dNSHostName | Format-List Name,ObjectClass,dNSHostName,DistinguishedName
 }
 Get-ChildItem Cert:\LocalMachine\Root | Format-Table Subject,Thumbprint,NotAfter
 Get-ADDomainController -Filter * | ForEach-Object {Get-ADComputer $_.Name | Format-List Name,DistinguishedName}
 repadmin /replsummary
 repadmin /showrepl
 dcdiag /test:Advertising /test:Services /test:MachineAccount /test:NetLogons /test:SysVolCheck /test:Replications
 Get-SmbShare | Where-Object Name -in @('SYSVOL','NETLOGON')
 Get-WinEvent -FilterHashtable @{LogName='DFS Replication';Level=2,3;StartTime=(Get-Date).AddDays(-3)} -MaxEvents 20 -ErrorAction SilentlyContinue | Format-List TimeCreated,Id,Message
 w32tm /query /status
 w32tm /query /source
 foreach($dc in Get-ADDomainController -Filter *){ $ports=@(636);if($dc.IsGlobalCatalog){$ports+=3269}; & "$PSScriptRoot\06-Test-LDAPS.ps1" -ServerName $dc.HostName -Port $ports -ReportDirectory $ReportDirectory | Format-List }
}finally{Stop-Transcript}
