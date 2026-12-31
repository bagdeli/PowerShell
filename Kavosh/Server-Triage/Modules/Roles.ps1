# Role signals indicate installation, not necessarily active use.
$extraLogs=@()
if($os.ProductType -eq 2){
 Role 'Domain controller' 'OS ProductType 2'
 $extraLogs+='Directory Service','DFS Replication'
 if($OfflineOnly){Mark '06_Roles/Replication' SKIP 0 'Offline mode excludes Active Directory queries.'}else{
 Snapshot '06_Roles/DomainController' {Get-ADDomainController -Identity $machine -Server localhost | Select-Object HostName,Domain,Forest,Site,IsReadOnly,IsGlobalCatalog,OperationMasterRoles}
 Snapshot '06_Roles/Replication' {Get-ADReplicationPartnerMetadata -Target $machine -Scope Server | Select-Object Partner,Partition,LastReplicationSuccess,LastReplicationResult,ConsecutiveReplicationFailures}
 }
}
foreach($feature in $features){if([string]$feature.FeatureType -eq 'Role'){Role $feature.DisplayName $feature.Name}}
$names=@($services | ForEach-Object {$_.Name})
foreach($pattern in 'MSSQLSERVER','MSSQL$*','MSExchange*','CertSvc','ADFSsrv','WSUSService','WinRM','RemoteAccess','TermService','WDSserver','ClusSvc','Veeam*','VMTools'){
 $matching=@($services | Where-Object {$_.Name -like $pattern})
 if($matching.Count){Snapshot ('06_Roles/Service-'+$pattern.TrimEnd('*')) {$matching};Role ('Service: '+$pattern) ($matching.Name -join ', ')}
}
if($names -contains 'DNS'){
 Role 'DNS server' 'DNS service';$extraLogs+='DNS Server'
 Snapshot '06_Roles/DNSZones' {Get-DnsServerZone | Select-Object ZoneName,ZoneType,IsDsIntegrated,IsReverseLookupZone,DynamicUpdate}
 Snapshot '06_Roles/DNSForwarders' {Get-DnsServerForwarder | Select-Object IPAddress,UseRootHint,Timeout}
}
if($names -contains 'DHCPServer'){
 Role 'DHCP server' 'DHCPServer service';$extraLogs+='Microsoft-Windows-Dhcp-Server/Operational'
 Snapshot '06_Roles/DHCPScopes' {Get-DhcpServerv4Scope | Select-Object ScopeId,Name,State,StartRange,EndRange,SubnetMask,LeaseDuration}
}
if($names -contains 'W3SVC'){
 Role 'IIS' 'W3SVC service'
 Snapshot '06_Roles/IISSites' {Import-Module WebAdministration;Get-Website | Select-Object Name,ID,State,PhysicalPath,ApplicationPool,@{n='Bindings';e={@($_.Bindings.Collection | Select-Object Protocol,BindingInformation)}},@{n='LogDirectory';e={$_.LogFile.Directory}}}
 Snapshot '06_Roles/IISPools' {Import-Module WebAdministration;Get-ChildItem IIS:\AppPools | Select-Object Name,State,ManagedRuntimeVersion,ManagedPipelineMode}
}
if($names -contains 'vmms'){
 Role 'Hyper-V' 'vmms service';$extraLogs+='Microsoft-Windows-Hyper-V-VMMS-Admin'
 Snapshot '06_Roles/VMs' {Get-VM | Select-Object Name,Id,State,Version,ProcessorCount,MemoryAssigned,Status}
 Snapshot '06_Roles/VirtualSwitches' {Get-VMSwitch | Select-Object Name,Id,SwitchType,NetAdapterInterfaceDescription}
}
if($names -contains 'LanmanServer'){
 Snapshot '06_Roles/Shares' {Get-SmbShare | Select-Object Name,Path,Description,Special,EncryptData,ScopeName}
 Snapshot '06_Roles/ShareAccess' {Get-SmbShare | ForEach-Object {Get-SmbShareAccess -Name $_.Name | Select-Object Name,AccountName,AccessControlType,AccessRight}}
}
if(!$roles.Count){Role 'Undetermined' 'No recognized role signals; inspect inventory and gaps'}
Snapshot '06_Roles/Signals' {$roles}
