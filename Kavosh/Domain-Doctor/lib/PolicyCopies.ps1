function Get-GroupInfo($Sid,$Context) {
    if($script:GroupCache.ContainsKey($Sid)){return $script:GroupCache[$Sid]}
    $group=$null
    try {
        $hits=@(Find-ForestObject $Context.ForestDn "(&(objectClass=group)$(Get-SidAssertion $Sid))")
        if($hits.Count -ne 1){throw "Group SID not uniquely visible in the Global Catalog. Matches: $($hits.Count)."}
        $hit=$hits[0];$dn=Convert-DomainDn $hit.Dn
        $group=[pscustomobject]@{Dn=$hit.Dn;Name=$hit.Name;Security=[bool]($hit.Type -band 0x80000000);DomainLocal=[bool]($hit.Type -band 4);DomainDn=$dn;Computers=$null;Users=$null;Changed=$null}
        $script:GroupNames[$Sid]=$hit.Name
        if($dn -eq $Context.DomainDn){
            $info=Invoke-LdapRead $Context.Dc $hit.Dn '(objectClass=group)' @('whenChanged') Base
            $group.Changed=$info.whenChanged
            # Query existence only. Do not fetch a roster of other accounts.
            $client=Get-PinnedClient $Context.Dc
            foreach($category in 'computer','person'){
                $filter="(&(objectCategory=$category)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=$(ConvertTo-LdapValue $hit.Dn)))"
                $req=[DirectoryServices.Protocols.SearchRequest]::new($dn,$filter,[DirectoryServices.Protocols.SearchScope]::Subtree,[string[]]@('1.1'))
                $req.TimeLimit=[TimeSpan]::FromSeconds($TimeoutSeconds)
                [void]$req.Controls.Add([DirectoryServices.Protocols.PageResultRequestControl]::new(1))
                $found=$client.SendRequest($req).Entries.Count
                if($category -eq 'computer'){$group.Computers=$found}else{$group.Users=$found}
            }
        }
    }catch{Add-CoverageGap 'Target group' $Sid (Get-BriefError $_)}
    $script:GroupCache[$Sid]=$group
    return $group
}

function Test-GroupFilter($Node,[string]$Side,$Context,$Trace) {
    $sid=$Node.GetAttribute('sid'); $name=$Node.GetAttribute('name')
    $kind=if($Node.GetAttribute('userContext') -eq '1'){'User'}else{'Computer'}
    $negate=$Node.GetAttribute('not') -eq '1'
    $label="$($Node.GetAttribute('bool')) $(if($negate){'NOT '})$kind in $name"
    if($Node.GetAttribute('localGroup') -eq '1' -or ($Side -eq 'Machine' -and $kind -eq 'User')){
        [void]$Trace.Add("$label | Context requires local verification.");return $null
    }
    if($sid -notmatch '^S-\d+(?:-\d+)+$'){
        [void]$Trace.Add("$label | Missing or invalid SID.")
        Add-Finding Warning NO_SID 'Target group SID is unavailable' $name 'Verify the group selected in the preference item.'
        return $null
    }
    $group=$null
    if($sid -like 'S-1-5-21-*'){
        $group=Get-GroupInfo $sid $Context
        if($group){
            if(-not $group.Security){Add-Finding Warning DISTRIBUTION_GROUP 'A targeting filter refers to a distribution group' $group.Name 'Review the intended security group and filter logic.'}
            if($group.DomainLocal -and $group.DomainDn -ne $Context.DomainDn){[void]$Trace.Add("$label | Check the domain-local resource context.")}
            if(($kind -eq 'Computer' -and $group.Computers -eq 0 -and $group.Users -gt 0) -or ($kind -eq 'User' -and $group.Users -eq 0 -and $group.Computers -gt 0)){
                [void]$Trace.Add("$label | Only the other account type was visible through member links. Check primary groups and scope.")
            }
            if($group.Changed){[void]$Trace.Add("Group whenChanged on $($Context.Dc): $($group.Changed). This can reflect any attribute.")}
        }
    }
    $policy=@($script:Token[$kind]|Where-Object {$_})
    $policyMatch=if($policy.Count){$sid -in $policy}else{$null}
    $directoryMatch=if($script:Complete[$kind]){$sid -in $script:AdSids[$kind]}else{$null}
    $match=if($null -ne $policyMatch){$policyMatch}else{$directoryMatch}
    if($Node.GetAttribute('primaryGroup') -eq '1'){
        $primary=@($script:Data.Accounts|Where-Object Account -eq $kind|ForEach-Object PrimaryGroup|Sort-Object -Unique)
        if($primary.Count -ne 1 -or -not $primary[0] -or -not $script:Complete[$kind]){$match=$null}
        else{$match=$primary[0] -eq $sid}
    }
    [void]$Trace.Add("$label | $sid | AD consensus: $(if($null -eq $directoryMatch){'unknown'}else{$directoryMatch}) | RSoP: $(if($null -eq $policyMatch){'unknown'}else{$policyMatch})")
    if($null -eq $match){return $null}
    return [bool]($match -xor $negate)
}

function Test-FilterList($Parent, [string]$Side, $Context, $Trace) {
    $total = $null; $first = $true
    foreach ($f in $Parent.ChildNodes) {
        if ($f.NodeType -ne 'Element' -or $f.LocalName -eq 'FilterRunOnce') { continue }
        if ($f.LocalName -eq 'FilterGroup') { $value = Test-GroupFilter $f $Side $Context $Trace }
        elseif ($f.LocalName -eq 'FilterCollection') {
            [void]$Trace.Add("$($f.GetAttribute('bool')) (")
            $value = Test-FilterList $f $Side $Context $Trace
            if ($null -ne $value -and $f.GetAttribute('not') -eq '1') { $value = -not $value }
            [void]$Trace.Add(") = $value")
        } else {
            $value = $null
            [void]$Trace.Add("$($f.GetAttribute('bool')) $($f.LocalName) (not evaluated)")
        }
        if ($first) { $total = $value; $first = $false; continue }
        if ($f.GetAttribute('bool') -eq 'OR') {
            if ($true -eq $total -or $true -eq $value) { $total = $true }
            elseif ($null -eq $total -or $null -eq $value) { $total = $null }
            else { $total = $false }
        } else {
            if (($null -ne $total -and -not $total) -or ($null -ne $value -and -not $value)) { $total = $false }
            elseif ($null -eq $total -or $null -eq $value) { $total = $null }
            else { $total = $true }
        }
    }
    return $total
}

function Read-TargetingFile($File,$Side,$Policy,$Context,$VersionsMatch){
    $doc=Read-SafeXml $File
    $scope=if($Side -eq 'Machine'){'Computer'}else{'User'}
    $evidence=@($script:Data.Gpos|Where-Object {$_.Side -eq $scope -and $_.Guid -eq $Policy.name})
    $status=if($evidence.Count -eq 1){$evidence[0].Status}else{'Unknown'}
    foreach($filters in $doc.SelectNodes('//Filters[.//FilterGroup]')){
        $item=$filters.ParentNode; $name=$item.GetAttribute('name')
        $trace=New-Object Collections.ArrayList
        $disabled=$item.GetAttribute('disabled') -eq '1'
        $single=[bool]$filters.SelectSingleNode('.//FilterRunOnce')
        $match=Test-FilterList $filters $Side $Context $trace
        $outcome=if($disabled){'DISABLED'}elseif($null -eq $match){'UNDECIDED'}elseif($match){'PASS'}else{'BLOCKED'}
        if($single){[void]$trace.Add('Apply once is set. Prior application history must be checked separately.')}
        if(-not $VersionsMatch){[void]$trace.Add('Cross-controller consistency is not established. This result is for the named copy only.')}
        Add-Row Targeting ([ordered]@{GPO=$Policy.displayName;Side=$Side;Type=$item.LocalName;Item=$name;Scope=$status;Result=$outcome;DC=$Context.Dc;Evaluation=$trace -join "`n"})
        if($status -eq 'Unknown' -and $GpoName){Add-Finding Info TARGET_SCOPE 'Targeting does not establish policy scope' "$($Policy.displayName) / $scope" 'Confirm policy links, loopback and recorded scope before interpreting the item condition.'}
        if($disabled -or $single){Add-Finding Info ITEM_OPTIONS 'Review preference processing options' "$($Policy.displayName) / $name, disabled: $disabled, apply once: $single." 'Confirm whether these item settings are intentional.'}
        if($outcome -eq 'BLOCKED' -and $status -eq 'Applied'){
            Add-Finding Info ITEM_EXCLUDED 'The evaluated group conditions excluded an item' "$($Policy.displayName) / $name" 'Exclusion can be intended. Check the complete filter expression and the intended recipients.'
            $children=@($filters.ChildNodes | Where-Object NodeType -eq 'Element')
            if($children.Count -eq 1 -and $children[0].LocalName -eq 'FilterGroup' -and $VersionsMatch -and $script:Complete.Computer -and $script:DirectComplete.Computer -and $script:Token.Computer.Count -gt 0 -and -not $script:OnDC){
                $node=$children[0];$sid=$node.GetAttribute('sid')
                $group=$script:GroupCache[$sid]
                if($group.Security -and $group.DomainDn -eq $Context.DomainDn -and $node.GetAttribute('not') -ne '1' -and $node.GetAttribute('userContext') -ne '1' -and $node.GetAttribute('primaryGroup') -ne '1' -and $sid -notin $script:AdSids.Computer -and $sid -notin $script:Token.Computer){
                    $script:MissingGroups[$group.Dn]=$group.Name
                }
            }
        }
    }
}

function Get-GptVersion([string]$Path) {
    $lines=Get-Content -LiteralPath $Path -ErrorAction Stop
    foreach($line in $lines){if($line -match '^\s*Version\s*=\s*(\d+)\s*$'){return [long]$Matches[1]}}
    throw 'Missing or invalid Version in gpt.ini.'
}

function Get-PolicyManifest($Path) {
    $list=New-Object Collections.Generic.List[string]
    foreach($side in 'Machine','User'){
        $root=Join-Path $Path $side
        if(-not (Test-Path -LiteralPath $root -ErrorAction Stop)){continue}
        $files=@(Get-ChildItem -LiteralPath $root -File -Recurse -ErrorAction Stop | Where-Object {
            $_.Name -in 'Registry.pol','GptTmpl.inf','scripts.ini','psscripts.ini' -or ($_.Extension -eq '.xml' -and $_.FullName -match '\\Preferences\\')
        } | Sort-Object FullName)
        foreach($file in $files){
            if($file.Length -gt 32MB){throw 'A policy configuration file exceeds 32 MB.'}
            $digest=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
            $list.Add($file.FullName.Substring($Path.Length).ToLowerInvariant()+'='+$digest)
        }
    }
    $list -join '|'
}

function Invoke-PolicyInventory($Context) {
    $base="CN=Policies,CN=System,$($Context.DomainDn)"
    $byDC=@{}; $catalog=@{}
    foreach($dc in $Context.Online){
        try {
            $entries=@(Invoke-LdapRead $dc $base '(objectClass=groupPolicyContainer)' @('name','displayName','versionNumber','flags') OneLevel)
            $map=@{}
            foreach($entry in $entries){
                if($entry.name -notmatch '^\{[a-f0-9-]{36}\}$'){continue}
                $map[$entry.name]=$entry
                if(-not $GpoName -or $entry.displayName -like $GpoName){$catalog[$entry.name]=$entry.displayName}
            }
            $byDC[$dc]=$map
        } catch {Add-CoverageGap 'GPO list' $dc (Get-BriefError $_)}
    }
    if(-not $catalog.Count){Add-CoverageGap GPO 'Policy inventory' 'No matching visible policy objects. Check read permissions and the name filter.';return}
    $mismatch=0; $incomplete=0; $step=0
    foreach($guid in @($catalog.Keys|Sort-Object)){
        $step++
        if(-not $NoPrompt){Write-Progress -Activity 'Comparing AD and SYSVOL copies' -Status "$step of $($catalog.Count)" -PercentComplete (100*$step/$catalog.Count)}
        $copies=@();$versions=@();$manifests=@();$flags=@()
        $label=$catalog[$guid]
        foreach($dc in $Context.DCs){
            $path="\\$dc\SYSVOL\$($Context.Domain)\Policies\$guid"
            $entry=if($byDC.ContainsKey($dc)){$byDC[$dc][$guid]}
            $row=[pscustomobject][ordered]@{GPO=$label;Guid=$guid;DC=$dc;AD=$null;SYSVOL=$null;UserVersion=$null;ComputerVersion=$null;Flags=$null;Content='Not checked';Status='UNKNOWN';Detail=''}
            try {
                if(-not $entry -or $null -eq $entry.versionNumber){throw 'No visible object or version on this controller.'}
                $row.AD=([long]$entry.versionNumber -band 4294967295L); $versions+=$row.AD
                $row.Flags=$entry.flags; $flags+=$entry.flags
                $row.UserVersion=$row.AD -shr 16; $row.ComputerVersion=$row.AD -band 65535
                $health=$script:Data.Controllers|Where-Object DC -eq $dc|Select-Object -First 1
                if($health.SYSVOL -ne 'PASS'){throw 'SYSVOL accessibility was not confirmed.'}
                $row.SYSVOL=Get-GptVersion (Join-Path $path 'gpt.ini')
                $row.Status=if($row.AD -eq $row.SYSVOL){'PASS'}else{'FAIL'}
                if(-not $SkipContentCheck){
                    $manifest=Get-PolicyManifest $path
                    $manifests+=[string]$manifest
                    $row.Content='Read'
                }
            }catch{$row.Detail=Get-BriefError $_;if($row.Status -ne 'FAIL'){$row.Status='UNKNOWN'}}
            $copies+=$row
        }
        $versionDiff=@($versions|Sort-Object -Unique).Count -gt 1 -or @($flags|Sort-Object -Unique).Count -gt 1
        $contentDiff=@($manifests|Sort-Object -Unique).Count -gt 1
        if($versionDiff -or $contentDiff -or 'FAIL' -in $copies.Status){
            $mismatch++
            Add-Finding Warning GPO_COPY_DIFFERENCE 'Policy copies differ' "$label / $guid. AD versions or flags differ: $versionDiff. Selected file contents differ: $contentDiff. AD versus SYSVOL mismatch: $('FAIL' -in $copies.Status)." 'Compare the affected copies and recent edits, then review AD and DFSR replication separately.'
        }
        $partial='UNKNOWN' -in $copies.Status
        if($partial){$incomplete++}
        foreach($row in $copies){
            if($row.Content -eq 'Read'){$row.Content=if($contentDiff){'DIFFERENT'}elseif($manifests.Count -lt 2){'Single copy'}elseif($partial){'Partial match'}else{'Match'}}
            if(($versionDiff -or $contentDiff) -and $row.Status -eq 'PASS'){$row.Status='DIFFERENT'}
            Add-Row Policies $row
        }
        if(-not $byDC.ContainsKey($Context.Dc) -or -not $byDC[$Context.Dc][$guid]){continue}
        $policy=$byDC[$Context.Dc][$guid]
        $ok= -not ($partial -or $versionDiff -or $contentDiff -or 'FAIL' -in $copies.Status -or $SkipContentCheck)
        $ref=$copies | Where-Object DC -eq $Context.Dc
        if($null -eq $ref.SYSVOL){continue}
        foreach($side in 'Machine','User'){
            $root="\\$($Context.Dc)\SYSVOL\$($Context.Domain)\Policies\$guid\$side\Preferences"
            try {
                if(-not (Test-Path -LiteralPath $root -ErrorAction Stop)){continue}
                foreach($file in Get-ChildItem -LiteralPath $root -Filter '*.xml' -Recurse -File -ErrorAction Stop){
                    try{Read-TargetingFile $file.FullName $side $policy $Context $ok}
                    catch{Add-CoverageGap 'Preference XML' $file.FullName (Get-BriefError $_)}
                }
            }catch{Add-CoverageGap 'Preference directory' $root (Get-BriefError $_)}
        }
    }
    if(-not $NoPrompt){Write-Progress -Activity 'Comparing AD and SYSVOL copies' -Completed}
    Add-Check GPO 'Policy copy comparison' $(if($mismatch){'WARN'}elseif($incomplete){'UNKNOWN'}else{'PASS'}) "$($catalog.Count) policies. $mismatch differences. $incomplete with missing evidence. Targeting evaluated on $($Context.Dc)."
    if($incomplete){Add-CoverageGap GPO 'Incomplete copies' "$incomplete policies. Review the per-controller table for permissions or missing metadata."}
}
