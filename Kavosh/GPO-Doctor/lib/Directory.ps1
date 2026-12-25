# AD reads are pinned to a named server. Never turn a failed lookup into an empty set.
function Convert-DomainDn([string]$Dn) {
    if($Dn -notmatch '(?i)(?:^|,)(DC=[^,]+(?:,DC=[^,]+)*)$'){throw "No domain naming context in the distinguished name."}
    return $Matches[1]
}
function Get-DnsDomain([string]$Dn) { ((Convert-DomainDn $Dn) -replace '(?i)DC=','') -replace ',','.' }

function New-DirectoryContext($Type,$Name) {
    $t=[System.DirectoryServices.ActiveDirectory.DirectoryContextType]$Type
    if($script:Cred){
        return [DirectoryServices.ActiveDirectory.DirectoryContext]::new($t,$Name,$script:Cred.UserName,$script:Cred.GetNetworkCredential().Password)
    }
    [DirectoryServices.ActiveDirectory.DirectoryContext]::new($t,$Name)
}

function Get-SidAssertion([string]$Sid) {
    $id=[Security.Principal.SecurityIdentifier]::new($Sid)
    $bytes=[byte[]]::new($id.BinaryLength)
    $id.GetBinaryForm($bytes,0)
    return '(objectSid=\'+([BitConverter]::ToString($bytes).Replace('-','\'))+')'
}

function Get-PinnedClient([string]$Server) {
    if($script:CredentialRejected){throw 'Further LDAP binds suppressed after an explicit credential rejection.'}
    if($script:Clients.ContainsKey($Server)){return $script:Clients[$Server]}
    if($Server -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$'){throw 'Invalid domain controller DNS name.'}
    $name=[DirectoryServices.Protocols.LdapDirectoryIdentifier]::new($Server,389,$true,$false)
    $client=[DirectoryServices.Protocols.LdapConnection]::new($name)
    try{
        $client.AuthType=[DirectoryServices.Protocols.AuthType]::Negotiate
        $client.SessionOptions.ProtocolVersion=3
        $client.SessionOptions.Signing=$true; $client.SessionOptions.Sealing=$true
        $client.SessionOptions.ReferralChasing=[DirectoryServices.Protocols.ReferralChasingOptions]::None
        $client.Timeout=[TimeSpan]::FromSeconds($TimeoutSeconds)
        if($script:Cred){$client.Credential=$script:Cred.GetNetworkCredential()}
        $client.Bind(); $script:Clients[$Server]=$client; return $client
    }catch{
        $failure=$_.Exception.GetBaseException()
        if($script:Cred -and $failure -is [DirectoryServices.Protocols.LdapException] -and $failure.ErrorCode -eq 49){
            $script:CredentialRejected=$true
        }
        $client.Dispose();throw
    }
}

function Invoke-LdapRead([string]$Server,[string]$Base,[string]$Filter,[string[]]$Fields,[string]$Scope='Subtree') {
    $client=Get-PinnedClient $Server
    $req=[DirectoryServices.Protocols.SearchRequest]::new($Base,$Filter,[DirectoryServices.Protocols.SearchScope]$Scope,$Fields)
    $req.TimeLimit=[TimeSpan]::FromSeconds($TimeoutSeconds)
    $page=$null
    if($Scope -ne 'Base'){
        $page=[DirectoryServices.Protocols.PageResultRequestControl]::new(500)
        [void]$req.Controls.Add($page)
    }
    do {
        $response=$client.SendRequest($req)
        foreach($entry in $response.Entries) {
            $r=@{DN=$entry.DistinguishedName}
            foreach($key in $entry.Attributes.AttributeNames){
                $a=$entry.Attributes[$key]
                $plain=($key -split ';')[0]
                if($plain -in 'objectSid','tokenGroups'){
                    $v=@(foreach($b in $a.GetValues([byte[]])) { ([Security.Principal.SecurityIdentifier]::new([byte[]]$b,0)).Value })
                }elseif($plain -eq 'objectGUID'){
                    $v=@([guid]::new([byte[]]$a[0]).ToString())
                }else{ $v=@($a.GetValues([string])) }
                if($key -match ';range=' -or $plain -in 'tokenGroups','memberOf'){$r[$key]=$v}
                elseif($v.Count -eq 1){$r[$key]=$v[0]}else{$r[$key]=$v}
            }
            $r
        }
        if(-not $page){break}
        $pc=$response.Controls | Where-Object {$_ -is [DirectoryServices.Protocols.PageResultResponseControl]} | Select-Object -First 1
        if(-not $pc){break}
        $page.Cookie=$pc.Cookie
    }while($page.Cookie.Length)
}

function Read-MultiAttribute($Server,$Entry,[string]$Attribute) {
    $item=$Entry; $offset=0
    while($true){
        if($item.ContainsKey($Attribute)){ $item[$Attribute]; return }
        $key=$item.Keys | Where-Object {$_ -like "$Attribute;range=$offset-*"} | Select-Object -First 1
        if(-not $key){
            if($offset -ne 0){throw "Missing continuation of $Attribute on $Server"}
            return
        }
        $item[$key]
        if($key -match '-\*$'){return}
        if($key -notmatch '-(\d+)$' -or [int]$Matches[1] -lt $offset){throw "Invalid range returned by $Server."}
        $offset=1+[int]$Matches[1]
        $item=Invoke-LdapRead $Server $Entry.DN '(objectClass=*)' @("$Attribute;range=$offset-*") Base
        if(-not $item){throw "Cannot finish $Attribute on $Server."}
    }
}

function Get-DomainSet([string]$Domain) {
    if($script:DomainSets.ContainsKey($Domain)){return $script:DomainSets[$Domain]}
    if($Domain -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$'){throw 'Invalid AD DNS domain name.'}
    $dn='DC='+($Domain -replace '\.',',DC=')
    $servers=@(); $seed=$null; $forest=$null; $listed=$false
    $root=$null
    try {
        $root=New-AdEntry "LDAP://$Domain/RootDSE"
        $seed=[string]$root.Properties['dnsHostName'].Value
        if($seed){$servers+=$seed}
    } catch {Write-Verbose (Get-BriefError $_)} finally {if($root){$root.Dispose()}}
    $domainObject=$null
    try {
        $domainObject=[DirectoryServices.ActiveDirectory.Domain]::GetDomain((New-DirectoryContext Domain $Domain))
        $fromDomain=@($domainObject.DomainControllers | ForEach-Object {$_.Name})
        if($fromDomain.Count){$servers+=$fromDomain;$listed=$true}
    } catch {Write-Verbose (Get-BriefError $_)} finally {if($domainObject){$domainObject.Dispose()}}
    if(-not $servers.Count){
        $servers=@(Resolve-DnsName -Type SRV "_ldap._tcp.dc._msdcs.$Domain" -DnsOnly -ErrorAction Stop |
            Where-Object {$_.NameTarget -and $_.NameTarget.TrimEnd('.').EndsWith(".$Domain",[StringComparison]::OrdinalIgnoreCase)} |
            ForEach-Object {$_.NameTarget.TrimEnd('.')})
    }
    $seed=$null
    foreach($s in @($servers | Select-Object -Unique)){
        try {
            $rd=Invoke-LdapRead $s '' '(objectClass=*)' @('defaultNamingContext','rootDomainNamingContext','dnsHostName','configurationNamingContext') Base
            if($rd.defaultNamingContext -ne $dn -or $rd.dnsHostName -ne $s){throw 'The server identity or domain returned by RootDSE did not match.'}
            $seed=$s; $forest=$rd.rootDomainNamingContext; break
        } catch { Add-CoverageGap 'Discovery' $s (Get-BriefError $_) }
    }
    if(-not $seed){
        foreach($candidate in @($servers|Sort-Object -Unique)){
            Add-Row Controllers ([ordered]@{DC=$candidate;Domain=$Domain;Site='Unknown';Mode='Unknown';LDAP='UNKNOWN';InitialSync='UNKNOWN';GC='Unknown';SYSVOL='UNKNOWN';NETLOGON='UNKNOWN';Replication='UNKNOWN'})
        }
        throw "No verified LDAP connection to $Domain. Check DC discovery, credentials and network reachability."}
    try {
        $objects=@(Invoke-LdapRead $seed $dn '(&(objectCategory=computer)(|(primaryGroupID=516)(primaryGroupID=521)(userAccountControl:1.2.840.113556.1.4.803:=8192)))' @('dNSHostName'))
        foreach($dc in $objects){if($dc.dNSHostName){$servers+=$dc.dNSHostName}}
        if($objects.Count){$listed=$true}
    } catch {Add-CoverageGap 'Discovery' "DC inventory on $seed" (Get-BriefError $_)}
    $names=@($servers | Where-Object {$_ -match '^[a-z0-9][a-z0-9.-]*$'} | ForEach-Object {$_.TrimEnd('.').ToLowerInvariant()} | Sort-Object -Unique)
    if(-not $listed){Add-CoverageGap 'Discovery' $Domain 'Inventory is incomplete. Only locator results were available.'}
    $ctx=[pscustomobject]@{Domain=$Domain;DomainDn=$dn;ForestDn=$forest;Dc=$seed;DCs=$names;Inventory=$listed;Config=$rd.configurationNamingContext;Online=@();Targets=@{}}
    $script:DomainSets[$Domain]=$ctx
    Add-Check 'Discovery' $Domain INFO "$($names.Count) controllers identified. Reference for policy files: $seed."
    return $ctx
}

function Find-ForestObject($Root,[string]$Filter){
    $entry=$null; $q=$null; $rows=$null
    try {
        $entry=New-AdEntry "GC://$Root"
        $q=[DirectoryServices.DirectorySearcher]::new($entry)
        $q.Filter=$Filter; $q.ClientTimeout=[TimeSpan]::FromSeconds($TimeoutSeconds)
        $q.SizeLimit=3
        foreach($attr in 'distinguishedName','objectSid','sAMAccountName','groupType'){[void]$q.PropertiesToLoad.Add($attr)}
        $rows=$q.FindAll()
        foreach($row in $rows){
            $p=$row.Properties
            [pscustomobject]@{Dn=[string]$p['distinguishedname'][0];Sid=ConvertTo-SidString $p['objectsid'][0];Name=[string]$p['samaccountname'][0];Type=[int]$p['grouptype'][0]}
        }
    } finally {if($rows){$rows.Dispose()};if($q){$q.Dispose()};if($entry){$entry.Dispose()}}
}

function Set-DomainTargets($Context) {
    $Context.Targets['Computer']='(&(objectCategory=computer)(sAMAccountName='+(ConvertTo-LdapValue ($env:COMPUTERNAME+'$'))+'))'
    if(-not $script:TargetUser){Add-CoverageGap Directory 'User' 'No interactive domain user was identified. Use -UserName DOMAIN\user or user@domain.';return}
    $id=$script:TargetUser
    if($id -notmatch '[\\@]'){
        $Context.Targets['User']='(&(objectCategory=person)(objectClass=user)(sAMAccountName='+(ConvertTo-LdapValue $id)+'))'
        return
    }
    $found=@(); $sid=$null
    try {
        if($id -match '@'){$filter='(userPrincipalName='+(ConvertTo-LdapValue $id)+')'}
        else {
            $sid=[Security.Principal.NTAccount]::new($id).Translate([Security.Principal.SecurityIdentifier]).Value
            $filter=Get-SidAssertion $sid
        }
        $found=@(Find-ForestObject $Context.ForestDn "(&(objectClass=user)(objectCategory=person)$filter)")
    }catch{Write-Verbose (Get-BriefError $_)}
    if($found.Count -eq 1){
        $domain=Get-DnsDomain $found[0].Dn
        $home=Get-DomainSet $domain
        $home.Targets['User']="(&(objectCategory=person)$(Get-SidAssertion $found[0].Sid))"
        $script:TokenOwner['UserSid']=$found[0].Sid
        $script:TokenOwner['UserSam']=$found[0].Name
        $script:Data.System['User home domain']=$domain
    }elseif($id -match '@'){
        $Context.Targets['User']='(&(objectClass=user)(objectCategory=person)(userPrincipalName='+(ConvertTo-LdapValue $id)+'))'
    }elseif($sid){
        $Context.Targets['User']="(&(objectCategory=person)$(Get-SidAssertion $sid))"
        $script:TokenOwner['UserSid']=$sid
        Add-CoverageGap Directory 'User home domain' 'Global Catalog lookup failed. Searching the computer domain by exact user SID only.'
    }else{Add-CoverageGap Directory 'User' 'Could not resolve a unique domain account. No other user was substituted.'}
}

function Get-FileTimeText($Raw) {
    if(-not $Raw -or [string]$Raw -in '0','9223372036854775807'){return ''}
    try {return Get-UtcString ([datetime]::FromFileTimeUtc([long]$Raw))}catch{return ''}
}

function Read-AccountSnapshot($Server,$Context,$Kind) {
    $rec=[ordered]@{Account=$Kind;Domain=$Context.Domain;DC=$Server;Status='UNKNOWN';ObservedUtc=Get-UtcString (Get-Date);Identity='';SID='';ObjectGuid='';DN='';PrimaryGroup='';DirectCount=$null;EffectiveCount=$null;Enabled='Unknown';Locked='Unknown';PasswordExpired='Unknown';PasswordSetUtc='';PasswordExpiryUtc='';AccountExpiryUtc='';Direct=@();Effective=@();Detail=''}
    try {
        if($Server -notin $Context.Online){throw 'No verified RootDSE response for this controller.'}
        $properties=@('objectSid','objectGUID','sAMAccountName','primaryGroupID','userAccountControl','msDS-User-Account-Control-Computed','msDS-UserPasswordExpiryTimeComputed','accountExpires','pwdLastSet','memberOf')
        $hits=@(Invoke-LdapRead $Server $Context.DomainDn $Context.Targets[$Kind] $properties)
        if($hits.Count -ne 1){throw "Account matches: $($hits.Count). Check object visibility, identity and replication."}
        $hit=$hits[0]
        if(-not $hit.objectSid -or -not $hit.objectGUID){throw 'Object identity fields unavailable.'}
        $rec.Identity=$hit.sAMAccountName; $rec.DN=$hit.DN; $rec.SID=$hit.objectSid; $rec.ObjectGuid=$hit.objectGUID
        if($hit.primaryGroupID){$rec.PrimaryGroup=$rec.SID -replace '-\d+$',('-'+$hit.primaryGroupID)}
        if($hit.ContainsKey('userAccountControl')){$rec.Enabled=[string](-not ([int]$hit.userAccountControl -band 2))}
        $flags=$hit.'msDS-User-Account-Control-Computed'
        if($null -ne $flags){
            $rec.Locked=[string][bool]([int]$flags -band 16)
            $rec.PasswordExpired=[string][bool]([int]$flags -band 8388608)
        }
        $rec.PasswordSetUtc=Get-FileTimeText $hit.pwdLastSet
        $rec.PasswordExpiryUtc=Get-FileTimeText $hit.'msDS-UserPasswordExpiryTimeComputed'
        $rec.AccountExpiryUtc=Get-FileTimeText $hit.accountExpires
        if($rec.Enabled -eq 'False' -or $rec.Locked -eq 'True' -or $rec.PasswordExpired -eq 'True' -or ($rec.AccountExpiryUtc -and ([datetime]$rec.AccountExpiryUtc) -lt (Get-Date))){
            Add-Finding Critical ACCOUNT_STATE 'Account sign-in needs investigation' "$Kind on $Server. Enabled: $($rec.Enabled), locked: $($rec.Locked), password expired: $($rec.PasswordExpired), account expiry: $($rec.AccountExpiryUtc)." 'Confirm with the account owner and the responsible administrator. Check other controllers before changing the account.'
        }elseif($rec.PasswordExpiryUtc -and ([datetime]$rec.PasswordExpiryUtc) -lt (Get-Date).AddDays(10)){
            Add-Finding Warning PASSWORD_WINDOW 'Password expiry is near or past' "$Kind on $Server. Expiry: $($rec.PasswordExpiryUtc)" 'Check the applicable password policy and the current status with the owner.'
        }
        try {
            $rec.Direct=@(Read-MultiAttribute $Server $hit 'memberOf' | Sort-Object -Unique)
            $rec.DirectCount=$rec.Direct.Count
        }catch{$rec.Detail='Direct groups: '+(Get-BriefError $_)}
        # tokenGroups is a computed BASE attribute. Read one principal at a time.
        $base=Invoke-LdapRead $Server $hit.DN '(objectClass=*)' @('tokenGroups','objectSid') Base
        if($base.objectSid -ne $hit.objectSid){throw 'Object identity changed during the two reads.'}
        $sids=@(Read-MultiAttribute $Server $base 'tokenGroups' | Sort-Object -Unique)
        if(-not $sids.Count){throw 'No tokenGroups values. Check visibility and Global Catalog availability.'}
        if($rec.PrimaryGroup -and $rec.PrimaryGroup -notin $sids){throw 'Computed groups omitted the primary group. Snapshot excluded.'}
        $rec.Effective=$sids; $rec.EffectiveCount=$sids.Count
        $rec.Status=if($null -eq $rec.DirectCount){'PARTIAL'}else{'READ'}
    }catch{$rec.Detail=($rec.Detail+' '+(Get-BriefError $_)).Trim()}
    if($rec.Status -ne 'READ'){Add-CoverageGap Membership "$Kind on $Server" $rec.Detail}
    Add-Row Accounts $rec
}

function Compare-AccountViews($Kind,$Context) {
    $rows=@($script:Data.Accounts | Where-Object {$_.Account -eq $Kind -and $_.Domain -eq $Context.Domain})
    $identified=@($rows | Where-Object {$_.SID -and $_.ObjectGuid})
    $identities=@($identified | ForEach-Object {"$($_.SID)/$($_.ObjectGuid)"} | Sort-Object -Unique)
    if($identities.Count -gt 1){
        Add-Finding Critical IDENTITY_CONFLICT 'Controllers returned different account identities' "$Kind in $($Context.Domain). Compare SID and object GUID in the account table." 'Determine which object is intended. Group sets for different identities were not compared.'
        Add-Check Membership "$Kind identity" FAIL 'SID or object GUID differs. Comparison withheld.'
        return
    }
    if(-not $identified.Count){Add-CoverageGap Membership "$Kind identity" 'No readable, verified identity.';return}
    $first=$identified[0]
    $script:Accounts[$Kind]=@{Dn=$first.DN;Sid=$first.SID;PrimaryRid=($first.PrimaryGroup -split '-')[-1];Domain=$Context.Domain}
    $script:Data.System["$Kind DN"]=$first.DN
    $script:Data.System["$Kind SID"]=$first.SID
    foreach($field in 'Enabled','PrimaryGroup','DN','PasswordSetUtc','AccountExpiryUtc'){
        $values=@($identified | ForEach-Object {$_.$field} | Where-Object {$_ -and $_ -ne 'Unknown'} | Sort-Object -Unique)
        if($values.Count -gt 1){
            Add-Finding Warning ACCOUNT_DIVERGENCE 'Account attributes differ across controllers' "$Kind / $field. See the per-controller account table." 'Check the timing of recent object changes and the inbound replication paths. Do not select a winner from a single snapshot.'
        }
    }
    foreach($mode in 'Effective','Direct'){
        $field=$mode+'Count'
        $valid=@($rows | Where-Object {$null -ne $_.$field -and $_.SID -eq $first.SID})
        $unknown=@($Context.DCs | Where-Object {$_ -notin $valid.DC})
        $all=@($valid | ForEach-Object {$_.$mode} | Where-Object {$_} | Sort-Object -Unique)
        $different=0
        if($mode -eq 'Effective' -and $valid.Count){
            $ref=$valid | Where-Object DC -eq $Context.Dc | Select-Object -First 1
            if(-not $ref){$ref=$valid[0]}
            $script:AdSids[$Kind]=@($ref.Effective)
            $script:Accounts[$Kind]['Reference']=$ref.DC
        }
        foreach($key in $all) {
            $yes=@($valid | Where-Object {$key -in $_.$mode} | ForEach-Object DC)
            $no=@($valid | Where-Object {$key -notin $_.$mode} | ForEach-Object DC)
            $state=if($no.Count){'DIFFERENT'}elseif($unknown.Count -or -not $Context.Inventory){'PARTIAL'}elseif($valid.Count -eq 1){'SINGLE'}else{'MATCH'}
            $label=if($mode -eq 'Effective'){Get-SidLabel $key}else{$key}
            if($no.Count){$different++}
            Add-Row Membership ([ordered]@{Account=$Kind;Kind=$mode;Group=$label;Key=$key;Status=$state;Present=$yes -join ', ';Absent=$no -join ', ';Unknown=$unknown -join ', '})
        }
        $complete=$Context.Inventory -and -not $unknown.Count -and $valid.Count -gt 0 -and $different -eq 0
        if($mode -eq 'Effective'){$script:Complete[$Kind]=$complete}else{$script:DirectComplete[$Kind]=$complete}
        $status=if($different){'FAIL'}elseif($unknown.Count -or -not $Context.Inventory){'UNKNOWN'}elseif($valid.Count -eq 1){'INFO'}else{'PASS'}
        Add-Check Membership "$Kind / $mode" $status "$($valid.Count) of $($Context.DCs.Count) readable. $different differences. $($unknown.Count) unavailable."
        if($different){
            $level=if($mode -eq 'Effective'){'Critical'}else{'Warning'}
            Add-Finding $level GROUP_DIVERGENCE 'Controllers disagree on group membership' "$Kind / $mode in $($Context.Domain): $different different groups. See Membership for present, absent and unreadable controllers." 'Compare the affected group on the listed controllers, then check inbound replication, recent changes and Global Catalog availability. A difference alone does not establish its cause.'
        }
    }
}

function Compare-PolicyGroups {
    foreach($kind in 'Computer','User'){
        $ad=@($script:AdSids[$kind] | Where-Object {$_})
        $seen=@($script:Token[$kind] | Where-Object {$_})
        $keys=@(($ad+$seen) | Sort-Object -Unique)
        $different=@($script:Data.Membership|Where-Object {$_.Kind -eq 'Effective' -and $_.Account -eq $kind -and $_.Status -eq 'DIFFERENT'}|ForEach-Object Key)
        $stale=@()
        foreach($key in $keys){
            $inAd=if($key -in $different){'Different'}elseif(-not $ad.Count){'Unknown'}elseif($key -in $ad){'Yes'}elseif($script:Complete[$kind]){'No'}else{'Unknown'}
            $inRsop=if(-not $seen.Count){'Unknown'}elseif($key -in $seen){'Yes'}else{'No'}
            $name=Get-SidLabel $key
            Add-Row Groups ([ordered]@{Account=$kind;Group=$name;SID=$key;'In AD now'=$inAd;'Seen by Group Policy'=$inRsop})
            if($script:Complete[$kind] -and $key -like 'S-1-5-21-*' -and $inAd -eq 'Yes' -and $inRsop -eq 'No'){$stale+=$name}
        }
        if($stale.Count){
            Add-Finding Warning POLICY_GROUP_GAP 'Current directory groups are missing from the policy snapshot' "$kind / $($stale.Count): $(($stale|Select-Object -First 8) -join ', ')" 'Confirm the last policy processing time and sign-in session. Check replication before refreshing the user session or scheduling a computer restart.'
        }
    }
}

function Invoke-DirectoryInventory {
    Add-Type -AssemblyName System.DirectoryServices.Protocols -ErrorAction Stop
    $script:Context=Get-DomainSet $script:ComputerSystem.Domain
    $script:DcList=$script:Context.DCs
    try {Set-DomainTargets $script:Context} catch {Add-CoverageGap Directory 'Target user resolution' (Get-BriefError $_)}
    foreach($contextItem in @($script:DomainSets.Values)){
        foreach($dc in $contextItem.DCs){
            Invoke-Stage "Controller / $dc" {Read-ControllerHealth $dc $contextItem}
        }
        foreach($kind in @($contextItem.Targets.Keys)){
            Invoke-Stage "Membership / $kind" {
                foreach($dc in $contextItem.DCs){Read-AccountSnapshot $dc $contextItem $kind}
                Compare-AccountViews $kind $contextItem
            }
        }
        Invoke-Stage "Replication / $($contextItem.Domain)" {Summarize-Replication $contextItem}
        Invoke-Stage "Controller comparison / $($contextItem.Domain)" {Read-DomainSummary $contextItem}
    }
}

function Compare-ExpectedGroup($Kind,[string]$GroupName,$Set){
    if(-not $GroupName){return}
    $name=$GroupName.Trim()
    $filter=if($name -match '^S-1-\d+(?:-\d+)+$'){Get-SidAssertion $name}
        elseif($name -match '^CN='){'(distinguishedName='+(ConvertTo-LdapValue $name)+')'}
        elseif($name -match '\\'){throw 'Use an unqualified group sAMAccountName in the account domain, a group DN or an exact SID.'}
        else{'(sAMAccountName='+(ConvertTo-LdapValue $name)+')'}
    $identity=$script:Accounts[$Kind]
    $rows=@()
    foreach($dc in $Set.DCs){
        $r=[pscustomobject][ordered]@{Account=$Kind;Requested=$name;DC=$dc;Group='';SID='';Direct='Unknown';Primary='Unknown';Effective='Unknown';Policy='Unknown';Status='UNKNOWN';Detail=''}
        try{
            if(-not $identity){throw 'No consistent account identity.'}
            if($dc -notin $Set.Online){throw 'DC not readable.'}
            $hits=@(Invoke-LdapRead $dc $Set.DomainDn "(&(objectClass=group)$filter)" @('objectSid','groupType','sAMAccountName'))
            if($hits.Count -ne 1 -or -not $hits[0].objectSid){throw 'Expected group not uniquely visible in the account domain.'}
            $group=$hits[0];$r.Group=$group.sAMAccountName;$r.SID=$group.objectSid
            $account=$script:Data.Accounts|Where-Object {$_.Account -eq $Kind -and $_.DC -eq $dc}|Select-Object -First 1
            if($account.SID -ne $identity.Sid){throw 'No matching account view.'}
            if($null -ne $account.DirectCount){$r.Direct=if($group.DN -in $account.Direct){'Yes'}else{'No'}}
            if($account.PrimaryGroup){$r.Primary=if($group.objectSid -eq $account.PrimaryGroup){'Yes'}else{'No'}}
            if($script:Token[$Kind]){$r.Policy=if($r.SID -in $script:Token[$Kind]){'Yes'}else{'No'}}
            if($null -eq $group.groupType){throw 'Group type unavailable.'}
            if(-not ([int]$group.groupType -band 0x80000000)){$r.Detail='Distribution group. Security membership cannot be expected.';$r.Status='WARN'}
            elseif($null -eq $account.EffectiveCount){throw 'Security groups were not readable.'}
            elseif($r.SID -in $account.Effective){
                $r.Effective='Yes';$r.Status='PASS'
                if($r.Direct -eq 'No' -and $r.Primary -eq 'No'){$r.Detail='Effective without a visible direct link. Check nested membership.'}
            }else{$r.Effective='No';$r.Status='WARN';$r.Detail='Expected security membership absent from this snapshot.'}
        }catch{$r.Detail=Get-BriefError $_}
        $rows+=$r
    }
    $ids=@($rows.SID|Where-Object {$_}|Sort-Object -Unique)
    if($ids.Count -gt 1){
        foreach($row in $rows){if($row.SID){$row.Status='DIFFERENT'}}
        Add-Finding Critical EXPECTED_GROUP_IDENTITY 'The expected group has different SIDs across controllers' "$Kind / $name" 'Check whether the group was recreated and review replication and policy target SIDs.'
    }
    foreach($row in $rows){Add-Row ExpectedGroups $row}
    $yes=@($rows|Where-Object Effective -eq Yes).Count
    $no=@($rows|Where-Object Effective -eq No).Count
    $unknown=$rows.Count-$yes-$no
    $status=if($ids.Count -gt 1 -or ($yes -and $no)){'FAIL'}elseif($no -or 'WARN' -in $rows.Status){'WARN'}elseif($unknown -or -not $Set.Inventory){'UNKNOWN'}else{'PASS'}
    Add-Check 'Expected membership' "$Kind / $name" $status "$yes present, $no absent, $unknown indeterminate. Verify the group SID on each copy."
    if($no){Add-Finding Warning EXPECTED_GROUP_GAP 'Expected membership was absent on a readable controller' "$Kind / $name / $(($rows|Where-Object Effective -eq No|ForEach-Object DC) -join ', ')" 'Confirm the account, group SID and intended nesting. Review replication before changing membership.'}
    if($unknown){Add-CoverageGap 'Expected membership' "$Kind / $name / unavailable" "$unknown indeterminate results. See the expected membership table."}
}

function Read-DomainSummary($Set){
    $rows=@($script:Data.Controllers|Where-Object Domain -eq $Set.Domain)
    $known=@($rows|Where-Object {$null -ne $_.ClockSeconds})
    if($known.Count -gt 1){
        $spread=($known.ClockSeconds|Measure-Object -Maximum -Minimum)
        $seconds=[math]::Round($spread.Maximum-$spread.Minimum,1)
        Add-Check Time "$($Set.Domain) / controller clock spread" $(if($seconds -gt 30){'WARN'}else{'INFO'}) "$seconds seconds across $($known.Count) clocks, estimated from LDAP relative to this client. Verify with a common time source."
    }
    if($Set.Inventory -and $rows.Count -eq $Set.DCs.Count -and 'Unknown' -notin $rows.FSMO){
        $expected=@('PdcRole','RidRole','InfrastructureRole')
        if($Set.ForestDn -eq $Set.DomainDn){$expected+='SchemaRole','NamingRole'}
        foreach($role in $expected){
            $owners=@($script:Data.Roles|Where-Object {$_.Domain -eq $Set.Domain -and $_.Role -eq $role}|ForEach-Object DC)
            $status=if($owners.Count -eq 1){'PASS'}else{'WARN'}
            Add-Check FSMO "$($Set.Domain) / $role" $status "Reported owner count $($owners.Count). $($owners -join ', ')"
            if($status -eq 'WARN'){Add-Finding Warning FSMO_OWNER 'Unexpected number of FSMO owners reported' "$($Set.Domain) / $role / $($owners.Count)" 'Verify the role holder using a second administrative view and inspect directory replication.'}
        }
    }
    $dnsControllers=@($script:Data.Services|Where-Object {$_.Host -in $Set.DCs -and $_.Service -eq 'DNS' -and $_.State -eq 'Running'}|ForEach-Object Host|Sort-Object -Unique)
    foreach($resolver in $dnsControllers){
        try {
            $answers=@(Resolve-DnsName -Server $resolver -Type SRV "_ldap._tcp.dc._msdcs.$($Set.Domain)" -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object NameTarget | ForEach-Object {$_.NameTarget.TrimEnd('.')} | Sort-Object -Unique)
            if(-not $answers.Count){throw 'No LDAP locator records returned.'}
            $delta=@(Compare-Object -ReferenceObject $Set.DCs -DifferenceObject $answers | ForEach-Object {"$($_.InputObject) $(if($_.SideIndicator -eq '<='){'not in SRV answer'}else{'only in SRV answer'})"})
            Add-Check 'Controller DNS' $resolver $(if($delta.Count){'WARN'}else{'PASS'}) "LDAP locators: $($answers.Count). $($delta -join ', ')"
        }catch{Add-CoverageGap 'Controller DNS' $resolver (Get-BriefError $_)}
    }
}
