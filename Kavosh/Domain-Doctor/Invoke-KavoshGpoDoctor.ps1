#requires -Version 5.1
# Compatibility entry point for existing launchers.
[CmdletBinding()]
param(
    [string]$GpoName,
    [string]$UserName,
    [string]$ExpectedUserGroup,
    [string]$ExpectedComputerGroup,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$OutputRoot,
    [string]$ReplayPath,
    [string]$CompareWith,
    [ValidateSet('Quick','Deep')][string]$Profile='Deep',
    [ValidateRange(16,32768)][int]$LogBudgetMB=256,
    [ValidatePattern('^[^"\r\n]*$')][string]$ChannelHours='',
    [ValidateSet('Off','Quick','Deep')][string]$ImageScan='Off',
    [switch]$Interactive,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$OfflineHash,
    [ValidateRange(1,90)][int]$EventDays=3,
    [ValidateRange(1,43200)][int]$MaxReplicationMinutes=240,
    [ValidateRange(3,120)][int]$TimeoutSeconds=15,
    [switch]$SkipRemoteHealth,
    [switch]$SkipContentCheck,
    [switch]$SkipDcDiag,
    [switch]$AskForTarget,
    [switch]$NoPrompt,
    [switch]$NoMenu,
    [switch]$NoOpen
)
$ErrorActionPreference='Stop'
& (Join-Path $PSScriptRoot 'Invoke-KavoshDomainDoctor.ps1') @PSBoundParameters
