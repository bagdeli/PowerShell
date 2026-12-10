#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string[]]$ServerName,[string]$BaseDN,[int[]]$Port=@(636),[string]$ExpectedThumbprint,[string]$ReportDirectory="$env:LOCALAPPDATA\LDAPS-Audit")
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.DirectoryServices.Protocols
New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null
$results = @(foreach($name in $ServerName){ foreach($p in $Port){
 $tcp=$null; $ssl=$null; $ldap=$null; $cert=$null
 $r=[ordered]@{Server=$name;Port=$p;TLS=$false;Encrypted=$false;Thumbprint='';Bind=$false;Query=$false;Success=$false;Error=''}
 try {
  $tcp=[System.Net.Sockets.TcpClient]::new()
  $task=$tcp.ConnectAsync($name,$p)
  if(-not $task.Wait(10000)){throw 'TCP timeout'}
  $tcp.ReceiveTimeout=10000; $tcp.SendTimeout=10000
  $ssl=[System.Net.Security.SslStream]::new($tcp.GetStream(),$false)
  $ssl.AuthenticateAsClient($name,$null,[System.Security.Authentication.SslProtocols]::Tls12,$false)
  $r.TLS=$true; $r.Encrypted=$ssl.IsEncrypted
  $cert=[System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate)
  $r.Thumbprint=$cert.Thumbprint
  if($ExpectedThumbprint -and $cert.Thumbprint -ne $ExpectedThumbprint){throw 'Unexpected certificate'}
  $ldap=[System.DirectoryServices.Protocols.LdapConnection]::new([System.DirectoryServices.Protocols.LdapDirectoryIdentifier]::new($name,$p))
  $ldap.SessionOptions.ProtocolVersion=3
  $ldap.SessionOptions.SecureSocketLayer=$true
  $ldap.AuthType=[System.DirectoryServices.Protocols.AuthType]::Negotiate
  $ldap.Timeout=[TimeSpan]::FromSeconds(10)
  $ldap.Bind(); $r.Bind=$true
  $dn=$BaseDN
  if(-not $dn){
   $q=[System.DirectoryServices.Protocols.SearchRequest]::new('','(objectClass=*)',[System.DirectoryServices.Protocols.SearchScope]::Base,@('defaultNamingContext'))
   $a=$ldap.SendRequest($q)
   $dn=[string]$a.Entries[0].Attributes['defaultNamingContext'][0]
  }
  $q=[System.DirectoryServices.Protocols.SearchRequest]::new($dn,'(objectClass=domainDNS)',[System.DirectoryServices.Protocols.SearchScope]::Base,@('distinguishedName'))
  $a=$ldap.SendRequest($q)
  if($a.Entries.Count -lt 1){throw 'No query results'}
  $r.Query=$true; $r.Success=$r.Encrypted
 }catch{$r.Error=$_.Exception.GetBaseException().Message}
 finally{if($ldap){$ldap.Dispose()};if($ssl){$ssl.Dispose()};if($tcp){$tcp.Dispose()};if($cert){$cert.Dispose()}}
 [pscustomobject]$r
}})
$results | Export-Csv (Join-Path $ReportDirectory ("LDAPS-Test-"+(Get-Date -Format yyyyMMdd-HHmmss)+".csv")) -NoTypeInformation
$results
