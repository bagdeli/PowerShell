# These commands are only reachable from the interactive menu.
function Invoke-CheckedCommand {
    param([string]$Name,[Parameter(ValueFromRemainingArguments=$true)][string[]]$Parameters)
    $full=Join-Path ([Environment]::SystemDirectory) $Name
    & $full @Parameters | Out-Host
    if($LASTEXITCODE -ne 0){throw "$Name returned exit code $LASTEXITCODE."}
}
function Test-DirectoryRepairAccess {
    if(-not $script:Context -or $script:OnDC -or $script:Cred){return $false}
    try {
        $sid=[Security.Principal.WindowsIdentity]::GetCurrent()
        $object=$sid.User.AccountDomainSid
        if(-not $object){return $false}
        $admin=[Security.Principal.SecurityIdentifier]::new("$($object.Value)-512")
        if(-not ([Security.Principal.WindowsPrincipal]::new($sid)).IsInRole($admin)){return $false}
        $computerSid=[Security.Principal.SecurityIdentifier]::new($script:Accounts.Computer.Sid)
        return $object.Value -eq $computerSid.AccountDomainSid.Value
    }catch{return $false}
}
function Invoke-Repair([string]$Title, [string]$Warning, [scriptblock]$Action, [switch]$NeedsAdmin) {
    if ($ReplayPath -or $NoPrompt -or $NoMenu -or $script:OnDC -or $null -eq $script:Role) { Write-Warning 'Repairs are unavailable for this run.';return }
    if ($NeedsAdmin -and -not (Test-IsAdmin)) { Write-Host 'Run PowerShell as Administrator for this action.' -ForegroundColor Red; return }
    Write-Host "`n$Title" -ForegroundColor Cyan
    if ($Warning) { Write-Host $Warning -ForegroundColor Yellow }
    if ((Read-Host 'Continue? [y/N]') -notmatch '^(y|yes)$') { return }
    try { $ErrorActionPreference='Stop'; & $Action; $outcome = 'Done' } catch { $outcome = "Failed: $($_.Exception.Message)" }
    Write-Host $outcome
    [void]$script:Data.Actions.Add([pscustomobject]@{ Time = (Get-UtcString (Get-Date)); Action = $Title; Outcome = $outcome })
    Export-Report
}

function Request-DiagnosticTarget {
    if($NoPrompt -or $ReplayPath){return}
    Write-Title 'Investigate membership on this computer'
    Write-Host 'Press Enter to keep a value. Enter a single dash to clear it.'
    $fields=[ordered]@{
        UserName='User (DOMAIN\user or UPN, default is console user)'
        ExpectedUserGroup='Expected user group (sAMAccountName, SID or DN)'
        ExpectedComputerGroup='Expected computer group (sAMAccountName, SID or DN)'
        GpoName='Optional policy name or wildcard'
    }
    foreach($key in $fields.Keys){
        $current=Get-Variable -Name $key -Scope Script -ValueOnly
        $answer=(Read-Host "$($fields[$key]) [$current]").Trim()
        if($answer -eq '-'){$answer=''}
        elseif(-not $answer){continue}
        Set-Variable -Name $key -Scope Script -Value $answer
    }
}

function Show-Menu {
    while ($true) {
        if($script:OnDC -or $null -eq $script:Role -or -not $script:ComputerSystem){
            Write-Host 'Read-only menu: 1. Diagnose again   2. Open or locate report   15. Select account or groups   0. Exit'
        }else{
        Write-Host @"

  ===============================================================
    KAVOSH DOMAIN DOCTOR  -  $Company
    Repair menu                                  $CompanyUrl
  ===============================================================
    DIAGNOSE
      1. Run the full diagnosis again
      2. Open the HTML report
     15. Choose user and expected groups, then diagnose again
    REFRESH
      3. Force Group Policy update (gpupdate /force)
      4. Purge COMPUTER Kerberos ticket + update computer policy
      5. Purge USER Kerberos tickets + update user policy
    CACHE
      6. Reset Group Policy history cache (backup kept)
      7. Reset local Registry.pol files (backup kept)
    SYSTEM
      8. Disable Fast Startup
      9. Enable 'Always wait for the network at startup and logon'
     10. Flush and re-register DNS, rediscover domain controller
     11. Resynchronise time with the domain
     12. Repair the secure channel to the domain
    DIRECTORY (Domain Admin)
     13. Add this computer to a targeted group it is missing from
    RESTART
     14. FULL restart of this computer

      0. Exit
"@ -ForegroundColor White
        }
        $choice=Read-Host 'Choose'
        if($choice -notin '0','1','2','15' -and ($script:OnDC -or $null -eq $script:Role -or -not $script:ComputerSystem)){Write-Warning 'Repairs are disabled for domain controllers and unknown host roles.';continue}
        if($choice -in '4','5','10','11','12','13' -and -not $script:ComputerSystem.PartOfDomain){Write-Warning 'Domain membership is required.';continue}
        switch ($choice) {
            '1' { Invoke-Diagnosis }
            '15' { Request-DiagnosticTarget; Invoke-Diagnosis }
            '2' { if($script:CoreOS){Write-Host $script:ReportPath}else{Start-Process $script:ReportPath -ErrorAction Continue} }
            '3' { Invoke-Repair 'Force Group Policy update' '' { Invoke-CheckedCommand 'gpupdate.exe' /force | Out-Host } }
            '4' { Invoke-Repair 'Purge computer ticket and update computer policy' '' { Invoke-CheckedCommand 'klist.exe' '-li' '0x3e7' purge | Out-Host; Invoke-CheckedCommand 'gpupdate.exe' /target:computer /force | Out-Host } -NeedsAdmin }
            '5' { Invoke-Repair 'Purge user tickets and update user policy' 'Affects the account running this window. The logon token itself changes only after sign-out / sign-in.' { Invoke-CheckedCommand 'klist.exe' purge | Out-Host; Invoke-CheckedCommand 'gpupdate.exe' /target:user /force | Out-Host } }
            '6' {
                Invoke-Repair 'Reset Group Policy history cache' 'Cached preference history is moved into the report folder; policy is then read again.' {
                    $backup = Join-Path $script:ReportDir ('Backup-History_{0:HHmmss}' -f (Get-Date))
                    New-Item -ItemType Directory -Force -Path $backup | Out-Null
                    Invoke-CheckedCommand 'reg.exe' export 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History' (Join-Path $backup 'history.reg') /y | Out-Null
                    $folder = Join-Path $env:ProgramData 'Microsoft\Group Policy\History'
                    if (Test-Path $folder) {
                        Copy-Item -LiteralPath $folder -Destination $backup -Recurse -Force -ErrorAction Stop
                        Get-ChildItem -LiteralPath $folder -Force | Remove-Item -Recurse -Force -ErrorAction Stop
                    }
                    Invoke-CheckedCommand 'gpupdate.exe' /force | Out-Host
                } -NeedsAdmin
            }
            '7' {
                Invoke-Repair 'Reset local Registry.pol files' 'Settings made with the LOCAL group policy editor are removed (a .bak copy is kept). Domain policy is downloaded again.' {
                    foreach ($side in 'Machine', 'User') {
                        $pol = Join-Path $env:windir "System32\GroupPolicy\$side\Registry.pol"
                        if (Test-Path $pol) { Move-Item -LiteralPath $pol -Destination ('{0}.{1:yyyyMMddHHmmss}.bak' -f $pol, (Get-Date)) -ErrorAction Stop }
                    }
                    Invoke-CheckedCommand 'gpupdate.exe' /force | Out-Host
                } -NeedsAdmin
            }
            '8' { Invoke-Repair 'Disable Fast Startup' 'Undo: set HiberbootEnabled back to 1.' { Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name HiberbootEnabled -Value 0 -Type DWord -ErrorAction Stop } -NeedsAdmin }
            '9' {
                Invoke-Repair 'Enable Always wait for the network' 'Logon can be a little slower. A domain GPO overrides this local value.' {
                    $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon'
                    if (-not (Test-Path $key)) { New-Item -Path $key -Force -ErrorAction Stop | Out-Null }
                    Set-ItemProperty $key -Name SyncForegroundPolicy -Value 1 -Type DWord -ErrorAction Stop
                } -NeedsAdmin
            }
            '10' { Invoke-Repair 'Flush DNS and rediscover the DC' '' { Invoke-CheckedCommand 'ipconfig.exe' /flushdns | Out-Host; Invoke-CheckedCommand 'ipconfig.exe' /registerdns | Out-Host; Invoke-CheckedCommand 'nltest.exe' "/dsgetdc:$((Get-CimInstance Win32_ComputerSystem).Domain)" /force | Out-Host } -NeedsAdmin }
            '11' { Invoke-Repair 'Resynchronise time' '' { Invoke-CheckedCommand 'w32tm.exe' /resync /rediscover | Out-Host } -NeedsAdmin }
            '12' {
                Invoke-Repair 'Repair the secure channel' 'Use an account authorized for this computer. This changes the machine password.' {
                    if (-not $script:Cred) { $script:Cred = Get-Credential -Message 'Account authorized for this machine' }
                    if (-not $script:Cred -or -not $script:Context.Dc){throw 'A verified DC and an explicit credential are required.'}
                    $dc = $script:Context.Dc
                    Reset-ComputerMachinePassword -Server $dc -Credential $script:Cred -ErrorAction Stop
                } -NeedsAdmin
            }
            '13' {
                if (-not $script:MissingGroups.Count) { Write-Host 'The diagnosis found no targeted group that this computer is missing from.'; break }
                if (-not (Test-DirectoryRepairAccess)) { Write-Host 'Domain Admin rights are required.' -ForegroundColor Red; break }
                $list = @($script:MissingGroups.Keys)
                for ($i = 0; $i -lt $list.Count; $i++) { Write-Host "  $($i + 1). $($script:MissingGroups[$list[$i]])  [$($list[$i])]" }
                $pick = (Read-Host 'Group number (Enter to cancel)') -as [int]
                if (-not $pick -or $pick -lt 1 -or $pick -gt $list.Count) { break }
                $groupDn = $list[$pick - 1]
                Invoke-Repair "Add $env:COMPUTERNAME to $($script:MissingGroups[$groupDn])" 'This CHANGES Active Directory and everything that group grants will apply to this computer.' {
                    if((Read-Host 'Type the full computer name to confirm the directory change') -ne $env:COMPUTERNAME){throw 'Cancelled.'}
                    $dc=$script:Context.Dc
                    $view=@($script:Data.Controllers | Where-Object { $_.DC -eq $dc -and $_.LDAP -eq 'PASS' -and $_.Mode -eq 'Writable' })
                    if($view.Count -ne 1){throw 'No verified writable reference controller.'}
                    $cached=@($script:GroupCache.Keys | Where-Object {$script:GroupCache[$_].Dn -eq $groupDn})
                    if($cached.Count -ne 1){throw 'The original group identity is unavailable.'}
                    $fresh=Invoke-LdapRead $dc $groupDn '(objectClass=group)' @('objectSid','groupType') Base
                    if($fresh.objectSid -ne $cached[0] -or -not ([int]$fresh.groupType -band 0x80000000)){throw 'Group identity changed. Diagnose again.'}
                    $computer=$script:Accounts['Computer']
                    $now=Invoke-LdapRead $dc $computer.Dn '(objectClass=computer)' @('objectSid','tokenGroups') Base
                    $memberships=@(Read-MultiAttribute $dc $now 'tokenGroups')
                    if($now.objectSid -ne $computer.Sid -or -not $memberships.Count -or $fresh.objectSid -in $memberships){
                        throw 'Computer identity or effective membership changed or is unreadable. Diagnose again.'
                    }
                    $group = New-AdEntry ('LDAP://' + $dc + '/' + $groupDn.Replace('/', '\/'))
                    try {
                        [void]$group.Properties['member'].Add($computer.Dn)
                        $group.CommitChanges()
                    } finally { $group.Dispose() }
                    Write-Host 'Restart the computer so it receives a new token.'
                }
            }
            '14' { Invoke-Repair 'Full restart in 60 seconds' 'Save all work first. Cancel with: shutdown /a' { Invoke-CheckedCommand 'shutdown.exe' /r /t 60 /c 'Kavosh Domain Doctor: full restart' } }
            '0' { return }
            default { Write-Host 'Unknown choice.' }
        }
    }
}
