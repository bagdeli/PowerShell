function Get-XmlValue($Node,[string]$Tag) {
    $child=$Node.SelectSingleNode("*[local-name()='$Tag']")
    if($child){return $child.InnerText}
    return ''
}
function Get-GpoOutcome($Node) {
    $links=@($Node.SelectNodes("*[local-name()='Link']"))
    $orders=@($links|ForEach-Object {Get-XmlValue $_ 'AppliedOrder'}|Where-Object {$_ -match '^\d+$'})
    if((Get-XmlValue $Node AccessDenied) -eq 'true'){return 'Denied (security filtering)'}
    if((Get-XmlValue $Node Enabled) -eq 'false'){return 'Disabled'}
    if((Get-XmlValue $Node IsValid) -eq 'false'){return 'Not applied (invalid or unavailable)'}
    if($links.Count -and -not @($links|Where-Object {(Get-XmlValue $_ Enabled) -ne 'false'}).Count){return 'Link disabled'}
    if((Get-XmlValue $Node FilterAllowed) -eq 'false'){
        $filter=$Node.SelectSingleNode("*[local-name()='FilterName' or local-name()='FilterId' or local-name()='WMIFilter' or local-name()='WmiFilter']")
        if($filter -and $filter.InnerText.Trim()){return 'Denied (WMI filter)'}
        return 'Not applied (filter unspecified)'
    }
    if(@($orders|Where-Object {[long]$_ -gt 0}).Count){return 'Applied'}
    if($orders.Count -and (Get-XmlValue $Node VersionDirectory) -eq '0' -and (Get-XmlValue $Node VersionSysvol) -eq '0' -and -not (Get-XmlValue $Node ExtensionName)){return 'Not applied (empty)'}
    if($orders.Count){return 'Not applied (no applied order)'}
    return 'Unknown'
}

function Read-RsopDocument([string]$Path) {
    $doc=Read-SafeXml $Path
    if($doc.DocumentElement.LocalName -ne 'Rsop'){throw 'Expected a gpresult Rsop document.'}
    foreach($side in 'User','Computer'){
        $node=$doc.DocumentElement.SelectSingleNode("*[local-name()='$($side)Results']")
        if(-not $node){continue}
        $owner=Get-XmlValue $node Name
        $expected=$script:TargetUser
        $originalOwner=$script:Data.System["RSoP $side"]
        if($ReplayPath -and $originalOwner -and ($owner -ne $originalOwner)){
            Add-CoverageGap 'RSoP' "$side identity" 'Archived XML identity differs from the original RSoP owner. Scope excluded.'
            continue
        }
        if($side -eq 'Computer'){
            $hostName=([string]$script:Data.System.Computer -split '\\')[-1].Split('.')[0].TrimEnd('$')
            $reported=($owner -split '\\')[-1].Split('.')[0].TrimEnd('$')
            if(($hostName -and $reported -ne $hostName) -or -not $reported){
                Add-CoverageGap 'RSoP' 'Computer identity' 'The XML computer differs from the target or has no identity. Computer scope excluded.'
                continue
            }
        }
        $script:TokenOwner[$side]=$owner
        if($side -eq 'User' -and $expected -and ($owner -ne $expected)){
            $same=$false
            if($ReplayPath -and $originalOwner -eq $owner -and $originalOwner){$same=$true}
            if(-not $same -and $expected -notmatch '[\\@]' -and $owner.Split('\')[-1] -eq $expected){
                $userDomain=Get-XmlValue $node Domain
                $same=$userDomain -and ($userDomain -eq $script:Data.System.Domain)
            }
            if($script:TokenOwner.UserSid -and -not $ReplayPath){
                try {$same=([Security.Principal.NTAccount]::new($owner).Translate([Security.Principal.SecurityIdentifier]).Value -eq $script:TokenOwner.UserSid)}catch{}
            }
            if(-not $same){
                Add-CoverageGap 'RSoP' 'User identity' 'The report identity differs from the requested user. Excluded to avoid mixing logon sessions.'
                continue
            }
        }
        $script:Token[$side]=@($node.SelectNodes("*[local-name()='SecurityGroup']/*[local-name()='SID']")|ForEach-Object {$_.InnerText})
        $script:Data.System["RSoP $side"]=$owner
        if((Get-XmlValue $node 'SlowLink') -eq 'true'){Add-Finding Warning SLOW_LINK 'Policy was processed over a slow link' $side 'Check connection speed and the processing settings of the affected extensions.'}
        foreach($g in $node.SelectNodes("*[local-name()='GPO']")){
            $guid=$g.SelectSingleNode("*[local-name()='Path']/*[local-name()='Identifier']")
            $link=$g.SelectSingleNode("*[local-name()='Link']/*[local-name()='SOMPath']")
            $status=Get-GpoOutcome $g
            Add-Row Gpos ([ordered]@{Side=$side;Name=Get-XmlValue $g Name;Status=$status;Link=$link.InnerText;Guid=$guid.InnerText;AD=Get-XmlValue $g VersionDirectory;SYSVOL=Get-XmlValue $g VersionSysvol;Valid=Get-XmlValue $g IsValid;FilterAllowed=Get-XmlValue $g FilterAllowed})
        }
        foreach($ext in $node.SelectNodes("*[local-name()='ExtensionStatus']")){
            $err=Get-XmlValue $ext Error; $name=Get-XmlValue $ext Name
            $state=if($err -eq '0'){'PASS'}elseif($err){'WARN'}else{'UNKNOWN'}
            Add-Row Extensions ([ordered]@{Side=$side;Extension=$name;Status=$state;Code=$err;LastProcessing=Get-XmlValue $ext EndTime;Logging=Get-XmlValue $ext LoggingStatus})
            if($state -eq 'WARN'){Add-Finding Warning RSoP_EXTENSION 'A policy extension returned a nonzero result' "$side / $name / $err" 'Review the corresponding operational event and the native result code.'}
        }
        foreach($drive in $node.SelectNodes(".//*[local-name()='DriveMapRsopSetting']")){
            $fields=@{}
            foreach($prop in $drive.SelectNodes(".//*[local-name()='PROPERTY']")){$fields[$prop.GetAttribute('NAME')]=$prop.InnerText}
            $action=@{U='Update';D='Delete';R='Replace';C='Create'}[[string]$fields.polmkrAction]
            $code=$fields.polmkrClassResultCode
            $state=if($code -match '^(0x)?0+$'){'PASS'}elseif($code){'WARN'}else{'UNKNOWN'}
            Add-Row Drives ([ordered]@{Side=$side;Drive=$fields.name;Action=$action;Precedence=$fields.precedence;GPO=$fields.polmkrBaseGpoDisplayName;Status=$state;Result=$code;Path=$fields.polmkrPath;Message=$fields.polmkrClassResultText})
        }
    }
}

function Confirm-RsopCoverage {
    foreach($side in 'Computer','User'){
        if(-not $script:Token.ContainsKey($side)){
            Add-CoverageGap RSoP $side 'Scope missing. Group comparisons for this scope cannot confirm policy-time membership.'
        }elseif(-not $script:Token[$side].Count){Add-CoverageGap RSoP "$side group evidence" 'No security groups recorded.'}
        else {Add-Check RSoP $side INFO "$($script:Token[$side].Count) groups in the last recorded policy context."}
    }
}

function Invoke-GpResult {
    $userArgs=@()
    if($script:TargetUser -and (Test-IsAdmin)){$userArgs=@('/user',$script:TargetUser)}
    $xmlPath=Join-Path $script:ReportDir 'gpresult.xml'
    $htmlPath=Join-Path $script:ReportDir 'gpresult.html'
    foreach($format in 'x','h'){
        $file=if($format -eq 'x'){$xmlPath}else{$htmlPath}
        try{
            $result=Invoke-Utility 'gpresult.exe' ($userArgs+@("/$format",$file,'/f')) 90
            if($result.Code -ne 0 -or -not (Test-Path -LiteralPath $file)){throw "gpresult returned $($result.Code). $($result.Text)"}
            if($format -eq 'x'){Read-RsopDocument $file}
        }catch{Add-CoverageGap RSoP "gpresult /$format" (Get-BriefError $_)}
    }
    if(-not $script:Token.ContainsKey('Computer') -and (Test-IsAdmin)){
        $path=Join-Path $script:ReportDir 'gpresult-computer.xml'
        try{
            $r=Invoke-Utility 'gpresult.exe' @('/scope','computer','/x',$path,'/f') 90
            if($r.Code -eq 0 -and (Test-Path -LiteralPath $path)){Read-RsopDocument $path}
        }catch{Add-CoverageGap RSoP 'Computer fallback' (Get-BriefError $_)}
    }
    Confirm-RsopCoverage
}

function Read-PreviousRun($Folder){
    $saved=$null
    $path=Join-Path $Folder 'findings.json'
    if(Test-Path -LiteralPath $path){
        $saved=Get-Content -LiteralPath $path -Encoding UTF8 -Raw | ConvertFrom-Json
        foreach($prop in $saved.System.PSObject.Properties){$script:Data.System[$prop.Name]=[string]$prop.Value}
        $script:TargetUser=$saved.System.'Console user'
        $script:Data.System['Source version']=if($saved.System.'Source version'){$saved.System.'Source version'}elseif($saved.Version){[string]$saved.Version}else{'Unknown'}
        $script:Data.System['Source generated UTC']=if($saved.System.'Source generated UTC'){$saved.System.'Source generated UTC'}elseif($saved.GeneratedUtc){Get-UtcString $saved.GeneratedUtc}else{'Unknown'}
        foreach($stage in $saved.Stages){
            if($stage.Status -ne 'Complete'){
                $label=([string]$stage.Stage) -replace '^(Source / )+',''
                Add-Row Stages ([ordered]@{Stage="Source / $label";Status=$stage.Status;Seconds=$stage.Seconds;Detail=$stage.Detail})
            }
        }
        foreach($event in $saved.Events){
            Add-Row Events ([ordered]@{Time=Get-UtcString $event.Time;Log=$event.Log;Source=$event.Source;Id=[int]$event.Id;RecordID=$event.RecordID;Level=$event.Level;Activity=$event.Activity;Message=$event.Message})
        }
        foreach($check in $saved.Checks){
            if($check.Area -eq 'RSoP' -or ($check.Area -eq 'Coverage' -and $check.Check -eq 'Offline review')){continue}
            Add-Row Checks ([ordered]@{Area=$check.Area;Check=$check.Check;Status=$check.Status;Value=$check.Value})
        }
        foreach($t in $saved.Targeting){Add-Row Targeting ([ordered]@{GPO=$t.GPO;Side=$t.Side;Type=$t.Type;Item=$t.Item;Scope=$t.Scope;Result=$t.Result;DC=$t.DC;Evaluation=("Historical snapshot only. "+($t.Evaluation -replace '^(Historical snapshot only\. )+',''))})}
        foreach($key in 'Controllers','Replication','DirectoryHealth','Membership','Accounts','Roles','Interfaces','Volumes','Resources','Services','Certificates','SessionDrives','Updates','EventLogs','Policies','ExpectedGroups','Actions'){
            foreach($row in @($saved.$key)){if($null -ne $row){Add-Row $key $row}}
        }
        foreach($g in $saved.Groups){if($g.SID){$script:GroupNames[$g.SID]=$g.Group}}
        foreach($f in $saved.Findings){
            if($f.Code -notmatch '^(EVENT_|STALE_TOKEN|GPO_FILTERED|GPO_NOT_IN_SCOPE|POLICY_GROUP_GAP|RSoP_EXTENSION|SLOW_LINK)'){
                $summary=if($f.Detail -like 'Historical: *'){$f.Detail}else{"Historical: "+$f.Detail}
                Add-Finding $f.Severity $f.Code $f.Title $summary $f.Fix
            }
        }
    }
    Add-Check Coverage 'Offline review' INFO 'Re-read stored policy XML and events only. Other observations are historical. No services, network or domain were contacted.'
    $primary=Join-Path $Folder 'gpresult.xml'
    if(Test-Path -LiteralPath $primary){Read-RsopDocument $primary}
    elseif($saved){
        Add-CoverageGap RSoP 'Original XML' 'Primary XML absent. Stored policy rows are historical and could not be re-evaluated.'
        foreach($table in 'Gpos','Drives','Extensions'){
            foreach($item in $saved.$table){
                if($item.Side -eq 'Computer' -and (Test-Path -LiteralPath (Join-Path $Folder 'gpresult-computer.xml'))){continue}
                if($item){Add-Row $table $item}
            }
        }
    }
    $extra=Join-Path $Folder 'gpresult-computer.xml'
    if(-not $script:Token.ContainsKey('Computer') -and (Test-Path -LiteralPath $extra)){Read-RsopDocument $extra}
    Confirm-RsopCoverage
    if($saved.Groups){foreach($g in $saved.Groups){
        $observed=if(-not $script:Token[$g.Account]){'Unknown'}elseif($g.SID -in $script:Token[$g.Account]){'Yes'}else{'No'}
        Add-Row Groups ([ordered]@{Account=$g.Account;Group=$g.Group;SID=$g.SID;'In AD now'=$g.'In AD now';'Seen by Group Policy'=$observed})
    }}
}
