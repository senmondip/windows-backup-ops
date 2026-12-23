<#
.SYNOPSIS
    Windows backup agent audit (windows-backup-agent-audit)
    Verifies backup agent service state, binary version, and last successful run across Windows Server hosts.

.DESCRIPTION
    Audits one or more Windows Server hosts (local and/or remote over WinRM) to verify:
      1. Backup agent Windows service existence, state, and start mode.
      2. Agent executable version (discovered dynamically from the service binary path).
      3. Last successful backup timestamp and recency against a configurable SLA threshold,
         along with any newer backup failure or error log entries.

    By default, the script targets the built-in Windows Server Backup engine ("wbengine") and
    its operational event log ("Microsoft-Windows-Backup", Event ID 4), and also queries
    Get-WBSummary when the WindowsServerBackup module is installed on the target host.
    Any Windows backup agent service (e.g., Azure MARS "obengine" or a third-party agent)
    can be audited via flags or environment variables.

.ASSUMPTIONS
    Operational Assumptions:
      - Executed on Windows using Windows PowerShell 5.1 or PowerShell 7+ (WinRM/WSMan client required for remote hosts).
      - Remote targets have WinRM enabled and reachable (TCP 5985 HTTP or TCP 5986 HTTPS with --use-ssl).
      - The executing account (or supplied credential) has administrative / Backup Operators permissions
        on target hosts to query service configuration, read binary metadata, query Event Logs, and
        (for wbengine) invoke Get-WBSummary.
      - For demand-started services like "wbengine" (StartMode = Manual), a "Stopped" state when idle
        is treated as normal unless "--require-running" is specified; a "Disabled" StartMode always fails.
      - For automatic services (StartMode = Auto), a non-Running state fails the audit.
      - All timestamps are normalized to UTC for cross-timezone fleet comparisons.

.PARAMETER / CLI USAGE
    Supports both GNU-style (--flag) and PowerShell-style (-Flag) options. Positional-only host
    arguments are rejected.

    Flags:
      --help, -h, -?                 Show usage information and exit.
      --hosts <list>                 Comma-separated hostnames/FQDNs/IPs (or set BACKUP_AUDIT_HOSTS).
      --hosts-file <path>            Path to newline-delimited host file (# comments and blank lines ignored).
      --service <name>               Windows service name to audit (default: wbengine, or BACKUP_AUDIT_SERVICE).
      --event-log <name>             Event log name for backup events (default: Microsoft-Windows-Backup,
                                     or BACKUP_AUDIT_EVENT_LOG).
      --success-event-ids <ids>      Comma-separated integer Event IDs indicating a successful backup
                                     (default: 4, or BACKUP_AUDIT_SUCCESS_EVENT_IDS).
      --max-age-hours <int>          Maximum allowed age in hours since last successful run
                                     (default: 24, or BACKUP_AUDIT_MAX_AGE_HOURS).
      --require-running              Fail if the service is not currently Running, even when StartMode is Manual.
      --auth <scheme>                WinRM authentication: Default, Kerberos, Negotiate, Basic, Credssp.
      --use-ssl                      Connect to remote hosts via WinRM HTTPS (port 5986).
      --prompt-cred                  Prompt interactively for remote credentials via Get-Credential.
      --timeout-sec <int>            WinRM open/operation timeout in seconds (default: 30).
      --throttle-limit <int>         Maximum concurrent remote host checks (default: 16).
      --fail-on-warn                 Exit with code 1 if any host reports WARN in addition to FAIL.
      --json                         Emit machine-readable JSON report to stdout.

    Environment Variables (overridden by explicit CLI flags):
      BACKUP_AUDIT_HOSTS             Comma-separated list of target hosts.
      BACKUP_AUDIT_SERVICE           Backup service name (default: wbengine).
      BACKUP_AUDIT_EVENT_LOG         Event log name (default: Microsoft-Windows-Backup).
      BACKUP_AUDIT_SUCCESS_EVENT_IDS Comma-separated Event IDs for successful runs (default: 4).
      BACKUP_AUDIT_MAX_AGE_HOURS     Maximum age threshold in hours (default: 24).
      BACKUP_AUDIT_USERNAME          Username for remote WinRM authentication (requires BACKUP_AUDIT_PASSWORD).
      BACKUP_AUDIT_PASSWORD          Password for remote WinRM authentication (requires BACKUP_AUDIT_USERNAME).

    Examples:
      pwsh -File .\windows-backup-agent-audit.ps1 --hosts srv01.example.internal,srv02.example.internal
      pwsh -File .\windows-backup-agent-audit.ps1 --hosts-file .\servers.txt --max-age-hours 12 --json
      pwsh -File .\windows-backup-agent-audit.ps1 --hosts srv01 --service obengine --event-log CloudBackup/Operational --success-event-ids 4,14 --require-running
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Show-Usage {
    $usage = @'
Windows backup agent audit (windows-backup-agent-audit)
Verify backup agent service, binary version, and last successful run across Windows Server hosts.

USAGE:
  windows-backup-agent-audit.ps1 (--hosts <h1,h2> | --hosts-file <path>) [OPTIONS]

REQUIRED TARGETING (flag or env var; positional args are not accepted):
  --hosts <list>               Comma-separated hostnames, FQDNs, or IPs (env: BACKUP_AUDIT_HOSTS)
  --hosts-file <path>          File with one host per line (# comments allowed)

OPTIONS:
  --service <name>             Windows service name (default: wbengine | env: BACKUP_AUDIT_SERVICE)
  --event-log <name>           Event log to query (default: Microsoft-Windows-Backup | env: BACKUP_AUDIT_EVENT_LOG)
  --success-event-ids <ids>    Comma-separated Event IDs for success (default: 4 | env: BACKUP_AUDIT_SUCCESS_EVENT_IDS)
  --max-age-hours <int>        Max hours since last successful backup (default: 24 | env: BACKUP_AUDIT_MAX_AGE_HOURS)
  --require-running            Require service State=Running even if StartMode is Manual
  --auth <scheme>              WinRM auth: Default, Kerberos, Negotiate, Basic, Credssp (default: Default)
  --use-ssl                    Use HTTPS (WinRM 5986) for remote connections
  --prompt-cred                Prompt interactively for credentials via Get-Credential
  --timeout-sec <int>          WinRM open/operation timeout in seconds (default: 30)
  --throttle-limit <int>       Max concurrent remote sessions (default: 16)
  --fail-on-warn               Return exit code 1 on WARN status as well as FAIL
  --json                       Output structured JSON report to stdout
  --help, -h, -?               Display this help text and exit

ENVIRONMENT CREDENTIALS (optional, for non-interactive runs):
  BACKUP_AUDIT_USERNAME        Remote username (must be paired with BACKUP_AUDIT_PASSWORD)
  BACKUP_AUDIT_PASSWORD        Remote password (must be paired with BACKUP_AUDIT_USERNAME)

EXIT CODES:
  0  All hosts passed (or only WARN when --fail-on-warn is not set)
  1  One or more hosts failed (or warned with --fail-on-warn)
  2  Invalid arguments, missing prerequisites, or credential error
'@
    [Console]::Out.WriteLine($usage)
}

function Write-Stderr {
    param([Parameter(Mandatory = $true)][string]$Message)
    [Console]::Error.WriteLine($Message)
}

function Get-SafePropertyValue {
    param(
        [Parameter(Mandatory = $false)]$Object,
        [Parameter(Mandatory = $true)][string]$PropertyName,
        $Default = $null
    )
    if ($null -eq $Object) {
        return $Default
    }
    $prop = $Object.PSObject.Properties[$PropertyName]
    if ($null -eq $prop) {
        return $Default
    }
    return $prop.Value
}

function Parse-PositiveInt {
    param(
        [Parameter(Mandatory = $true)][string]$RawValue,
        [Parameter(Mandatory = $true)][string]$FlagName
    )
    [int]$parsed = 0
    if (-not [int]::TryParse($RawValue, [ref]$parsed) -or $parsed -le 0) {
        throw [System.ArgumentException]::new("$FlagName requires a positive integer, got '$RawValue'.")
    }
    return $parsed
}

function Parse-EventIdList {
    param([Parameter(Mandatory = $true)][string]$RawValue)
    $ids = New-Object 'System.Collections.Generic.List[int]'
    foreach ($token in ($RawValue -split ',')) {
        $trimmed = $token.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed)) {
            continue
        }
        [int]$id = 0
        if (-not [int]::TryParse($trimmed, [ref]$id) -or $id -lt 0) {
            throw [System.ArgumentException]::new("--success-event-ids requires non-negative integers, got '$trimmed'.")
        }
        if (-not $ids.Contains($id)) {
            $ids.Add($id)
        }
    }
    if ($ids.Count -eq 0) {
        throw [System.ArgumentException]::new('--success-event-ids must contain at least one valid integer Event ID.')
    }
    return @($ids.ToArray())
}

function Parse-CliArguments {
    param([Parameter(Mandatory = $false)][object[]]$RawArgs = @())

    $config = [ordered]@{
        Help            = $false
        Hosts           = New-Object 'System.Collections.Generic.List[string]'
        HostsFile       = $null
        ServiceName     = if ([string]::IsNullOrWhiteSpace($env:BACKUP_AUDIT_SERVICE)) { 'wbengine' } else { $env:BACKUP_AUDIT_SERVICE.Trim() }
        EventLogName    = if ([string]::IsNullOrWhiteSpace($env:BACKUP_AUDIT_EVENT_LOG)) { 'Microsoft-Windows-Backup' } else { $env:BACKUP_AUDIT_EVENT_LOG.Trim() }
        SuccessEventIds = if ([string]::IsNullOrWhiteSpace($env:BACKUP_AUDIT_SUCCESS_EVENT_IDS)) { @(4) } else { Parse-EventIdList -RawValue $env:BACKUP_AUDIT_SUCCESS_EVENT_IDS }
        MaxAgeHours     = if ([string]::IsNullOrWhiteSpace($env:BACKUP_AUDIT_MAX_AGE_HOURS)) { 24 } else { Parse-PositiveInt -RawValue $env:BACKUP_AUDIT_MAX_AGE_HOURS.Trim() -FlagName 'BACKUP_AUDIT_MAX_AGE_HOURS' }
        RequireRunning  = $false
        Auth            = 'Default'
        UseSsl          = $false
        PromptCred      = $false
        TimeoutSec      = 30
        ThrottleLimit   = 16
        FailOnWarn      = $false
        Json            = $false
    }

    if (-not [string]::IsNullOrWhiteSpace($env:BACKUP_AUDIT_HOSTS)) {
        foreach ($h in ($env:BACKUP_AUDIT_HOSTS -split ',')) {
            $trimmed = $h.Trim()
            if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
                $config.Hosts.Add($trimmed)
            }
        }
    }

    # Normalize tokens so --flag=value and PowerShell array arguments (e.g. -Hosts a,b) work uniformly.
    $tokens = New-Object 'System.Collections.Generic.List[string]'
    foreach ($item in $RawArgs) {
        if ($item -is [System.Array]) {
            $tokens.Add(($item -join ','))
        }
        elseif ($null -ne $item) {
            $tokens.Add([string]$item)
        }
    }

    $hostsSpecifiedViaFlag = $false
    $validAuthSchemes = @('Default', 'Kerberos', 'Negotiate', 'Basic', 'Credssp')

    for ($i = 0; $i -lt $tokens.Count; $i++) {
        $rawToken = $tokens[$i]
        $flagName = $rawToken
        $inlineValue = $null
        $hasInlineValue = $false

        if ($rawToken -match '^(--?[A-Za-z0-9?-]+)=(.*)$') {
            $flagName = $Matches[1]
            $inlineValue = $Matches[2]
            $hasInlineValue = $true
        }

        if ($flagName -notmatch '^-') {
            throw [System.ArgumentException]::new("Unexpected positional argument '$rawToken'. Use --hosts or --hosts-file to specify targets.")
        }

        # Normalize both --kebab-case and -PascalCase flags to a canonical lowercase key.
        $normalized = $flagName.TrimStart('-').ToLowerInvariant()

        switch ($normalized) {
            { $_ -in @('help', 'h', '?') } {
                $config.Help = $true
                return $config
            }
            'json' {
                if ($hasInlineValue) { throw [System.ArgumentException]::new("$flagName does not take a value.") }
                $config.Json = $true
            }
            { $_ -in @('require-running', 'requirerunning') } {
                if ($hasInlineValue) { throw [System.ArgumentException]::new("$flagName does not take a value.") }
                $config.RequireRunning = $true
            }
            { $_ -in @('use-ssl', 'usessl') } {
                if ($hasInlineValue) { throw [System.ArgumentException]::new("$flagName does not take a value.") }
                $config.UseSsl = $true
            }
            { $_ -in @('prompt-cred', 'promptcred') } {
                if ($hasInlineValue) { throw [System.ArgumentException]::new("$flagName does not take a value.") }
                $config.PromptCred = $true
            }
            { $_ -in @('fail-on-warn', 'failonwarn') } {
                if ($hasInlineValue) { throw [System.ArgumentException]::new("$flagName does not take a value.") }
                $config.FailOnWarn = $true
            }
            default {
                if ($hasInlineValue) {
                    $val = $inlineValue
                }
                else {
                    if ($i + 1 -ge $tokens.Count) {
                        throw [System.ArgumentException]::new("Missing value for argument '$flagName'.")
                    }
                    $i++
                    $val = $tokens[$i]
                }

                switch ($normalized) {
                    'hosts' {
                        if (-not $hostsSpecifiedViaFlag) {
                            # CLI --hosts explicitly overrides BACKUP_AUDIT_HOSTS env var.
                            $config.Hosts.Clear()
                            $hostsSpecifiedViaFlag = $true
                        }
                        foreach ($h in ($val -split ',')) {
                            $trimmed = $h.Trim()
                            if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
                                $config.Hosts.Add($trimmed)
                            }
                        }
                    }
                    { $_ -in @('hosts-file', 'hostsfile') } {
                        $config.HostsFile = $val
                    }
                    { $_ -in @('service', 'service-name', 'servicename') } {
                        if ([string]::IsNullOrWhiteSpace($val)) {
                            throw [System.ArgumentException]::new("$flagName cannot be empty.")
                        }
                        $config.ServiceName = $val.Trim()
                    }
                    { $_ -in @('event-log', 'eventlog') } {
                        if ([string]::IsNullOrWhiteSpace($val)) {
                            throw [System.ArgumentException]::new("$flagName cannot be empty.")
                        }
                        $config.EventLogName = $val.Trim()
                    }
                    { $_ -in @('success-event-ids', 'successeventids') } {
                        $config.SuccessEventIds = Parse-EventIdList -RawValue $val
                    }
                    { $_ -in @('max-age-hours', 'maxagehours') } {
                        $config.MaxAgeHours = Parse-PositiveInt -RawValue $val -FlagName $flagName
                    }
                    'auth' {
                        $matched = $validAuthSchemes | Where-Object { $_.ToLowerInvariant() -eq $val.Trim().ToLowerInvariant() } | Select-Object -First 1
                        if ($null -eq $matched) {
                            throw [System.ArgumentException]::new("Invalid --auth '$val'. Allowed values: $($validAuthSchemes -join ', ').")
                        }
                        $config.Auth = $matched
                    }
                    { $_ -in @('timeout-sec', 'timeoutsec') } {
                        $config.TimeoutSec = Parse-PositiveInt -RawValue $val -FlagName $flagName
                    }
                    { $_ -in @('throttle-limit', 'throttlelimit') } {
                        $config.ThrottleLimit = Parse-PositiveInt -RawValue $val -FlagName $flagName
                    }
                    default {
                        throw [System.ArgumentException]::new("Unknown argument '$flagName'. Run with --help for usage.")
                    }
                }
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($config.HostsFile)) {
        if (-not (Test-Path -LiteralPath $config.HostsFile -PathType Leaf)) {
            throw [System.IO.FileNotFoundException]::new("Hosts file not found: '$($config.HostsFile)'.")
        }
        $lines = Get-Content -LiteralPath $config.HostsFile -ErrorAction Stop
        foreach ($line in $lines) {
            $clean = ($line -replace '#.*$', '').Trim()
            if (-not [string]::IsNullOrWhiteSpace($clean)) {
                $config.Hosts.Add($clean)
            }
        }
    }

    # Deduplicate hosts case-insensitively while preserving declaration order.
    $deduped = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($h in $config.Hosts) {
        if ($seen.Add($h)) {
            $deduped.Add($h)
        }
    }
    $config.Hosts = $deduped

    if ($config.Hosts.Count -eq 0) {
        throw [System.ArgumentException]::new('No target hosts provided. Pass --hosts, --hosts-file, or set BACKUP_AUDIT_HOSTS.')
    }

    return $config
}

function Resolve-Credential {
    param([Parameter(Mandatory = $true)][bool]$PromptCred)

    $envUser = $env:BACKUP_AUDIT_USERNAME
    $envPass = $env:BACKUP_AUDIT_PASSWORD
    $hasUser = -not [string]::IsNullOrWhiteSpace($envUser)
    $hasPass = -not [string]::IsNullOrEmpty($envPass)

    if ($hasUser -xor $hasPass) {
        throw [System.InvalidOperationException]::new('Incomplete environment credentials: both BACKUP_AUDIT_USERNAME and BACKUP_AUDIT_PASSWORD must be set together.')
    }

    if ($PromptCred) {
        $cred = Get-Credential
        if ($null -eq $cred) {
            throw [System.OperationCanceledException]::new('Credential prompt was cancelled by the user.')
        }
        return $cred
    }

    if ($hasUser -and $hasPass) {
        $secure = ConvertTo-SecureString -String $envPass -AsPlainText -Force
        return [System.Management.Automation.PSCredential]::new($envUser, $secure)
    }

    return $null
}

function Test-Prerequisites {
    param(
        [Parameter(Mandatory = $true)][bool]$HasRemoteHosts,
        [Parameter(Mandatory = $true)][string]$Auth,
        [Parameter(Mandatory = $true)][bool]$UseSsl,
        [Parameter(Mandatory = $false)]$Credential
    )

    # Check platform using .NET API so it works consistently on both PS 5.1 and PS 7+.
    if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
        throw [System.PlatformNotSupportedException]::new('This script must run on Windows (Windows PowerShell 5.1 or PowerShell 7+ on Windows) to query Windows services, CIM, and WinRM.')
    }

    foreach ($cmd in @('Get-CimInstance', 'Get-WinEvent', 'Invoke-Command')) {
        if ($null -eq (Get-Command -Name $cmd -ErrorAction SilentlyContinue)) {
            throw [System.MissingMethodException]::new("Required PowerShell cmdlet '$cmd' is not available in this session.")
        }
    }

    if ($HasRemoteHosts) {
        if ($null -eq (Get-Command -Name 'New-PSSessionOption' -ErrorAction SilentlyContinue)) {
            throw [System.MissingMethodException]::new('WinRM remoting cmdlet New-PSSessionOption is not available.')
        }
        if ($Auth -eq 'Basic' -and -not $UseSsl) {
            Write-Stderr 'WARNING: Using Basic authentication without --use-ssl transmits credentials without transport encryption unless WinRM unencrypted traffic is explicitly permitted.'
        }
        if ($Auth -in @('Basic', 'Credssp') -and $null -eq $Credential) {
            throw [System.InvalidOperationException]::new("Authentication scheme '$Auth' requires explicit credentials (--prompt-cred or BACKUP_AUDIT_USERNAME/BACKUP_AUDIT_PASSWORD).")
        }
    }
}

function Test-IsLocalHostTarget {
    param([Parameter(Mandatory = $true)][string]$HostName)

    $localNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    [void]$localNames.Add('.')
    [void]$localNames.Add('localhost')
    [void]$localNames.Add('127.0.0.1')
    [void]$localNames.Add('::1')
    if (-not [string]::IsNullOrWhiteSpace($env:COMPUTERNAME)) {
        [void]$localNames.Add($env:COMPUTERNAME)
    }
    try {
        $dnsHost = [System.Net.Dns]::GetHostName()
        if (-not [string]::IsNullOrWhiteSpace($dnsHost)) {
            [void]$localNames.Add($dnsHost)
        }
        $fqdn = ([System.Net.Dns]::GetHostEntry($dnsHost)).HostName
        if (-not [string]::IsNullOrWhiteSpace($fqdn)) {
            [void]$localNames.Add($fqdn)
        }
    }
    catch {
        # DNS resolution failure should not prevent matching short names.
    }

    return $localNames.Contains($HostName)
}

# Scriptblock executed on each target host (locally or via WinRM Invoke-Command).
# Returns raw structured telemetry; status evaluation happens centrally on the coordinator.
$HostProbeScriptBlock = {
    param(
        [string]$ServiceName,
        [string]$EventLogName,
        [int[]]$SuccessEventIds
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $probe = [ordered]@{
        TargetComputerName    = $env:COMPUTERNAME
        CollectedAtUtc        = [DateTime]::UtcNow.ToString('o')
        ServiceExists         = $false
        ServiceName           = $ServiceName
        ServiceDisplayName    = $null
        ServiceState          = $null
        ServiceStartMode      = $null
        ServicePathRaw        = $null
        ExecutablePath        = $null
        ProductVersion        = $null
        FileVersion           = $null
        VersionError          = $null
        WBSummaryAvailable    = $false
        WBLastSuccessUtc      = $null
        WBLastBackupUtc       = $null
        WBLastResultHr        = $null
        WBLastTarget          = $null
        WBSummaryError        = $null
        EventLogExists        = $false
        EventLastSuccessUtc   = $null
        EventLastSuccessId    = $null
        EventLastErrorUtc     = $null
        EventLastErrorId      = $null
        EventLastErrorMessage = $null
        EventLogError         = $null
        ProbeFatalError       = $null
    }

    try {
        # 1. Service inspection via CIM (gives StartMode and PathName, which Get-Service lacks in PS 5.1).
        $escapedService = $ServiceName.Replace("'", "''")
        $cimSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$escapedService'" -ErrorAction Stop | Select-Object -First 1

        if ($null -ne $cimSvc) {
            $probe.ServiceExists = $true
            $probe.ServiceDisplayName = $cimSvc.DisplayName
            $probe.ServiceState = $cimSvc.State
            $probe.ServiceStartMode = $cimSvc.StartMode
            $probe.ServicePathRaw = $cimSvc.PathName

            # Extract executable path defensively from quoted or unquoted PathName strings with arguments.
            $rawPath = [string]$cimSvc.PathName
            if (-not [string]::IsNullOrWhiteSpace($rawPath)) {
                $trimmedPath = $rawPath.Trim()
                $exeCandidate = $null
                if ($trimmedPath -match '^"([^"]+)"') {
                    $exeCandidate = $Matches[1]
                }
                elseif ($trimmedPath -match '^(.*?\.exe)(?:\s|$)') {
                    $exeCandidate = $Matches[1]
                }
                else {
                    $exeCandidate = ($trimmedPath -split '\s+', 2)[0]
                }

                if (-not [string]::IsNullOrWhiteSpace($exeCandidate)) {
                    $expanded = [System.Environment]::ExpandEnvironmentVariables($exeCandidate.Trim())
                    $probe.ExecutablePath = $expanded
                    if (Test-Path -LiteralPath $expanded -PathType Leaf) {
                        try {
                            $ver = (Get-Item -LiteralPath $expanded -ErrorAction Stop).VersionInfo
                            $probe.ProductVersion = if ($null -ne $ver.ProductVersion) { $ver.ProductVersion.Trim() } else { $null }
                            $probe.FileVersion = if ($null -ne $ver.FileVersion) { $ver.FileVersion.Trim() } else { $null }
                        }
                        catch {
                            $probe.VersionError = $_.Exception.Message
                        }
                    }
                    else {
                        $probe.VersionError = "Service binary not found at '$expanded'."
                    }
                }
            }
            else {
                $probe.VersionError = 'Service PathName is empty.'
            }
        }

        # 2. Windows Server Backup summary (only queried for wbengine when the module is installed).
        if ($ServiceName -ieq 'wbengine') {
            $wbModule = Get-Module -ListAvailable -Name 'WindowsServerBackup' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -ne $wbModule) {
                $probe.WBSummaryAvailable = $true
                try {
                    Import-Module -Name 'WindowsServerBackup' -ErrorAction Stop
                    $summary = Get-WBSummary -ErrorAction Stop
                    if ($null -ne $summary) {
                        $lastSuccessProp = $summary.PSObject.Properties['LastSuccessfulBackupTime']
                        if ($null -ne $lastSuccessProp -and $lastSuccessProp.Value -is [datetime]) {
                            $dt = ([datetime]$lastSuccessProp.Value).ToUniversalTime()
                            # Windows Server Backup uses Year <= 1970 / DateTime.MinValue when no backup has ever run.
                            if ($dt.Year -gt 1970) {
                                $probe.WBLastSuccessUtc = $dt.ToString('o')
                            }
                        }

                        $lastBackupProp = $summary.PSObject.Properties['LastBackupTime']
                        if ($null -ne $lastBackupProp -and $lastBackupProp.Value -is [datetime]) {
                            $dtLast = ([datetime]$lastBackupProp.Value).ToUniversalTime()
                            if ($dtLast.Year -gt 1970) {
                                $probe.WBLastBackupUtc = $dtLast.ToString('o')
                            }
                        }

                        $hrProp = $summary.PSObject.Properties['LastBackupResultHR']
                        if ($null -ne $hrProp -and $null -ne $hrProp.Value) {
                            $probe.WBLastResultHr = [int]$hrProp.Value
                        }

                        $targetProp = $summary.PSObject.Properties['LastBackupTarget']
                        if ($null -ne $targetProp) {
                            $probe.WBLastTarget = [string]$targetProp.Value
                        }
                    }
                }
                catch {
                    $probe.WBSummaryError = $_.Exception.Message
                }
            }
        }

        # 3. Event Log inspection for last successful run and most recent error event.
        try {
            $logInfo = Get-WinEvent -ListLog $EventLogName -ErrorAction Stop
            if ($null -ne $logInfo) {
                $probe.EventLogExists = $true

                try {
                    $successEvt = Get-WinEvent -FilterHashtable @{
                        LogName = $EventLogName
                        Id      = $SuccessEventIds
                    } -MaxEvents 1 -ErrorAction Stop | Select-Object -First 1

                    if ($null -ne $successEvt -and $null -ne $successEvt.TimeCreated) {
                        $probe.EventLastSuccessUtc = ([datetime]$successEvt.TimeCreated).ToUniversalTime().ToString('o')
                        $probe.EventLastSuccessId = [int]$successEvt.Id
                    }
                }
                catch {
                    # Get-WinEvent throws "No events were found that match the specified selection criteria" when empty.
                    if ($_.Exception.Message -notmatch 'No events were found') {
                        $probe.EventLogError = $_.Exception.Message
                    }
                }

                try {
                    # Level 2 = Error. Provides actionable context if a recent run failed after the last success.
                    $errEvt = Get-WinEvent -FilterHashtable @{
                        LogName = $EventLogName
                        Level   = 2
                    } -MaxEvents 1 -ErrorAction Stop | Select-Object -First 1

                    if ($null -ne $errEvt -and $null -ne $errEvt.TimeCreated) {
                        $probe.EventLastErrorUtc = ([datetime]$errEvt.TimeCreated).ToUniversalTime().ToString('o')
                        $probe.EventLastErrorId = [int]$errEvt.Id
                        if (-not [string]::IsNullOrWhiteSpace($errEvt.Message)) {
                            $singleLine = ($errEvt.Message -replace '\s+', ' ').Trim()
                            $probe.EventLastErrorMessage = if ($singleLine.Length -gt 200) { $singleLine.Substring(0, 197) + '...' } else { $singleLine }
                        }
                    }
                }
                catch {
                    if ($_.Exception.Message -notmatch 'No events were found' -and [string]::IsNullOrWhiteSpace($probe.EventLogError)) {
                        $probe.EventLogError = $_.Exception.Message
                    }
                }
            }
        }
        catch {
            if ($_.Exception.Message -match 'There is not an event log|could not be found') {
                $probe.EventLogExists = $false
            }
            else {
                $probe.EventLogError = $_.Exception.Message
            }
        }
    }
    catch {
        $probe.ProbeFatalError = $_.Exception.Message
    }

    return [PSCustomObject]$probe
}

function Convert-ProbeToAuditResult {
    param(
        [Parameter(Mandatory = $true)][string]$RequestedHost,
        [Parameter(Mandatory = $false)]$Probe,
        [Parameter(Mandatory = $false)][string]$TransportError,
        [Parameter(Mandatory = $true)][int]$MaxAgeHours,
        [Parameter(Mandatory = $true)][bool]$RequireRunning
    )

    $findings = New-Object 'System.Collections.Generic.List[string]'
    $actions = New-Object 'System.Collections.Generic.List[string]'
    $severity = 'PASS'

    $setSeverity = {
        param([string]$Candidate)
        if ($Candidate -eq 'FAIL') {
            return 'FAIL'
        }
        if ($Candidate -eq 'WARN' -and $script:currentSev -ne 'FAIL') {
            return 'WARN'
        }
        return $script:currentSev
    }

    if (-not [string]::IsNullOrWhiteSpace($TransportError)) {
        $findings.Add("Remote execution failed: $TransportError")
        $actions.Add('Verify host reachability, WinRM service (5985/5986), firewall rules, and credentials.')
        return [PSCustomObject][ordered]@{
            host              = $RequestedHost
            resolvedComputer  = $null
            status            = 'FAIL'
            serviceName       = $null
            serviceState      = $null
            serviceStartMode  = $null
            version           = $null
            executablePath    = $null
            lastSuccessUtc    = $null
            lastSuccessSource = 'None'
            ageHours          = $null
            lastErrorUtc      = $null
            lastErrorSummary  = $null
            findings          = @($findings.ToArray())
            recommendedAction = ($actions -join ' ')
        }
    }

    $fatalErr = Get-SafePropertyValue -Object $Probe -PropertyName 'ProbeFatalError'
    if (-not [string]::IsNullOrWhiteSpace($fatalErr)) {
        $findings.Add("Host probe failed: $fatalErr")
        $actions.Add('Check administrative permissions (CIM/Service/EventLog access) on the target host.')
        return [PSCustomObject][ordered]@{
            host              = $RequestedHost
            resolvedComputer  = Get-SafePropertyValue -Object $Probe -PropertyName 'TargetComputerName'
            status            = 'FAIL'
            serviceName       = Get-SafePropertyValue -Object $Probe -PropertyName 'ServiceName'
            serviceState      = Get-SafePropertyValue -Object $Probe -PropertyName 'ServiceState'
            serviceStartMode  = Get-SafePropertyValue -Object $Probe -PropertyName 'ServiceStartMode'
            version           = $null
            executablePath    = $null
            lastSuccessUtc    = $null
            lastSuccessSource = 'None'
            ageHours          = $null
            lastErrorUtc      = $null
            lastErrorSummary  = $null
            findings          = @($findings.ToArray())
            recommendedAction = ($actions -join ' ')
        }
    }

    $svcExists = [bool](Get-SafePropertyValue -Object $Probe -PropertyName 'ServiceExists' -Default $false)
    $svcName = Get-SafePropertyValue -Object $Probe -PropertyName 'ServiceName'
    $svcState = Get-SafePropertyValue -Object $Probe -PropertyName 'ServiceState'
    $svcStartMode = Get-SafePropertyValue -Object $Probe -PropertyName 'ServiceStartMode'

    if (-not $svcExists) {
        $severity = 'FAIL'
        $findings.Add("Service '$svcName' is not installed.")
        $actions.Add("Install or verify the backup agent service '$svcName' on $RequestedHost.")
    }
    else {
        if ($svcStartMode -eq 'Disabled') {
            $severity = 'FAIL'
            $findings.Add("Service '$svcName' is Disabled.")
            $actions.Add("Enable service '$svcName' (Set-Service -Name '$svcName' -StartupType Manual/Automatic).")
        }
        elseif ($svcState -ne 'Running') {
            if ($RequireRunning -or $svcStartMode -eq 'Auto') {
                $severity = 'FAIL'
                $findings.Add("Service '$svcName' state is '$svcState' (StartMode: $svcStartMode).")
                $actions.Add("Start service '$svcName' and investigate why it stopped.")
            }
            elseif ($svcStartMode -eq 'Manual' -and $svcState -eq 'Stopped') {
                # Demand-started backup engines (such as wbengine) normally stay Stopped between runs.
                $findings.Add("Service '$svcName' is Stopped (normal for Manual/demand-start).")
            }
            else {
                if ($severity -ne 'FAIL') { $severity = 'WARN' }
                $findings.Add("Service '$svcName' is in transitional/unexpected state '$svcState' (StartMode: $svcStartMode).")
                $actions.Add("Inspect service '$svcName' state on $RequestedHost.")
            }
        }
    }

    $prodVer = Get-SafePropertyValue -Object $Probe -PropertyName 'ProductVersion'
    $fileVer = Get-SafePropertyValue -Object $Probe -PropertyName 'FileVersion'
    $version = if (-not [string]::IsNullOrWhiteSpace($prodVer)) { $prodVer } elseif (-not [string]::IsNullOrWhiteSpace($fileVer)) { $fileVer } else { $null }
    $verErr = Get-SafePropertyValue -Object $Probe -PropertyName 'VersionError'
    if ($svcExists -and [string]::IsNullOrWhiteSpace($version)) {
        if ($severity -ne 'FAIL') { $severity = 'WARN' }
        $msg = if (-not [string]::IsNullOrWhiteSpace($verErr)) { "Version unreadable: $verErr" } else { 'Agent binary version metadata is empty.' }
        $findings.Add($msg)
        $actions.Add('Verify agent binary path and file integrity.')
    }

    # Reconcile last successful run across WBSummary and Event Log, picking the freshest timestamp.
    $wbSuccessStr = Get-SafePropertyValue -Object $Probe -PropertyName 'WBLastSuccessUtc'
    $evtSuccessStr = Get-SafePropertyValue -Object $Probe -PropertyName 'EventLastSuccessUtc'

    $wbSuccessDt = $null
    $evtSuccessDt = $null
    if (-not [string]::IsNullOrWhiteSpace($wbSuccessStr)) {
        $wbSuccessDt = [DateTime]::Parse($wbSuccessStr, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
    }
    if (-not [string]::IsNullOrWhiteSpace($evtSuccessStr)) {
        $evtSuccessDt = [DateTime]::Parse($evtSuccessStr, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
    }

    $lastSuccessDt = $null
    $lastSuccessSource = 'None'
    if ($null -ne $wbSuccessDt -and $null -ne $evtSuccessDt) {
        if ($wbSuccessDt -ge $evtSuccessDt) {
            $lastSuccessDt = $wbSuccessDt
            $lastSuccessSource = 'WBSummary'
        }
        else {
            $lastSuccessDt = $evtSuccessDt
            $lastSuccessSource = 'EventLog'
        }
    }
    elseif ($null -ne $wbSuccessDt) {
        $lastSuccessDt = $wbSuccessDt
        $lastSuccessSource = 'WBSummary'
    }
    elseif ($null -ne $evtSuccessDt) {
        $lastSuccessDt = $evtSuccessDt
        $lastSuccessSource = 'EventLog'
    }

    $ageHours = $null
    $lastSuccessIso = $null
    if ($null -eq $lastSuccessDt) {
        $severity = 'FAIL'
        $evtLogExists = [bool](Get-SafePropertyValue -Object $Probe -PropertyName 'EventLogExists' -Default $false)
        $evtLogErr = Get-SafePropertyValue -Object $Probe -PropertyName 'EventLogError'
        if (-not [string]::IsNullOrWhiteSpace($evtLogErr)) {
            $findings.Add("No successful backup recorded (Event log error: $evtLogErr).")
            $actions.Add('Verify permissions to read the backup event log and run a manual backup check.')
        }
        elseif (-not $evtLogExists -and -not [bool](Get-SafePropertyValue -Object $Probe -PropertyName 'WBSummaryAvailable' -Default $false)) {
            $findings.Add('Backup event log not found and WBSummary unavailable; no backup history present.')
            $actions.Add('Verify backup schedule configuration and event log name (--event-log).')
        }
        else {
            $findings.Add('No successful backup run recorded.')
            $actions.Add('Verify backup job schedule and trigger an immediate backup run.')
        }
    }
    else {
        $lastSuccessIso = $lastSuccessDt.ToUniversalTime().ToString('o')
        $ageHours = [Math]::Round(([DateTime]::UtcNow - $lastSuccessDt.ToUniversalTime()).TotalHours, 2)
        if ($ageHours -gt $MaxAgeHours) {
            $severity = 'FAIL'
            $findings.Add("Last successful run is stale (${ageHours}h old; threshold ${MaxAgeHours}h).")
            $actions.Add('Investigate missed or failing backup schedules and verify backup target availability.')
        }
    }

    # Surface recent backup failures that occurred after the last successful run.
    $wbLastHr = Get-SafePropertyValue -Object $Probe -PropertyName 'WBLastResultHr'
    $wbLastBackupStr = Get-SafePropertyValue -Object $Probe -PropertyName 'WBLastBackupUtc'
    if ($null -ne $wbLastHr -and [int]$wbLastHr -ne 0) {
        $hrHex = ('0x{0:X8}' -f ([uint32]([int]$wbLastHr)))
        $wbLastBackupNewer = $true
        if ($null -ne $lastSuccessDt -and -not [string]::IsNullOrWhiteSpace($wbLastBackupStr)) {
            $wbLastDt = [DateTime]::Parse($wbLastBackupStr, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
            $wbLastBackupNewer = ($wbLastDt -gt $lastSuccessDt)
        }
        if ($wbLastBackupNewer) {
            if ($severity -ne 'FAIL') { $severity = 'WARN' }
            $findings.Add("Most recent backup reported HRESULT $hrHex.")
            $actions.Add("Review Windows Server Backup failure details (HRESULT $hrHex).")
        }
    }

    $evtLastErrStr = Get-SafePropertyValue -Object $Probe -PropertyName 'EventLastErrorUtc'
    $evtLastErrId = Get-SafePropertyValue -Object $Probe -PropertyName 'EventLastErrorId'
    $evtLastErrMsg = Get-SafePropertyValue -Object $Probe -PropertyName 'EventLastErrorMessage'
    $evtLastErrSummary = $null
    if (-not [string]::IsNullOrWhiteSpace($evtLastErrStr)) {
        $evtErrDt = [DateTime]::Parse($evtLastErrStr, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
        $evtLastErrSummary = "Event $evtLastErrId at ${evtLastErrStr}: $evtLastErrMsg"
        if ($null -eq $lastSuccessDt -or $evtErrDt -gt $lastSuccessDt) {
            if ($severity -ne 'FAIL') { $severity = 'WARN' }
            $findings.Add("Newer error event (ID $evtLastErrId) recorded after last success.")
            $actions.Add('Inspect backup event log error details on target host.')
        }
    }

    if ($findings.Count -eq 0) {
        $findings.Add('Healthy.')
    }

    return [PSCustomObject][ordered]@{
        host              = $RequestedHost
        resolvedComputer  = Get-SafePropertyValue -Object $Probe -PropertyName 'TargetComputerName'
        status            = $severity
        serviceName       = $svcName
        serviceState      = $svcState
        serviceStartMode  = $svcStartMode
        version           = $version
        executablePath    = Get-SafePropertyValue -Object $Probe -PropertyName 'ExecutablePath'
        lastSuccessUtc    = $lastSuccessIso
        lastSuccessSource = $lastSuccessSource
        ageHours          = $ageHours
        lastErrorUtc      = $evtLastErrStr
        lastErrorSummary  = $evtLastErrSummary
        findings          = @($findings.ToArray())
        recommendedAction = if ($actions.Count -gt 0) { ($actions | Select-Object -Unique) -join ' ' } else { $null }
    }
}

function Invoke-FleetAudit {
    param([Parameter(Mandatory = $true)][System.Collections.IDictionary]$Config, [Parameter(Mandatory = $false)]$Credential)

    $localHosts = New-Object 'System.Collections.Generic.List[string]'
    $remoteHosts = New-Object 'System.Collections.Generic.List[string]'

    foreach ($h in $Config.Hosts) {
        if ((Test-IsLocalHostTarget -HostName $h) -and $null -eq $Credential -and -not $Config.UseSsl) {
            $localHosts.Add($h)
        }
        else {
            $remoteHosts.Add($h)
        }
    }

    $probesByHost = New-Object 'System.Collections.Generic.Dictionary[string, object]' ([System.StringComparer]::OrdinalIgnoreCase)
    $errorsByHost = New-Object 'System.Collections.Generic.Dictionary[string, string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($lh in $localHosts) {
        try {
            $localProbe = & $HostProbeScriptBlock $Config.ServiceName $Config.EventLogName $Config.SuccessEventIds
            $probesByHost[$lh] = $localProbe
        }
        catch {
            $errorsByHost[$lh] = $_.Exception.Message
        }
    }

    if ($remoteHosts.Count -gt 0) {
        $timeoutMs = $Config.TimeoutSec * 1000
        $sessionOpt = New-PSSessionOption -OpenTimeout $timeoutMs -OperationTimeout $timeoutMs -CancelTimeout $timeoutMs

        $invokeParams = @{
            ComputerName   = @($remoteHosts.ToArray())
            ScriptBlock    = $HostProbeScriptBlock
            ArgumentList   = @($Config.ServiceName, $Config.EventLogName, $Config.SuccessEventIds)
            ThrottleLimit  = $Config.ThrottleLimit
            SessionOption  = $sessionOpt
            Authentication = $Config.Auth
            ErrorAction    = 'Continue'
            ErrorVariable  = 'remoteErrors'
        }
        if ($Config.UseSsl) {
            $invokeParams['UseSSL'] = $true
        }
        if ($null -ne $Credential) {
            $invokeParams['Credential'] = $Credential
        }

        $remoteErrors = @()
        $remoteResults = @(Invoke-Command @invokeParams)

        foreach ($res in $remoteResults) {
            $psComp = Get-SafePropertyValue -Object $res -PropertyName 'PSComputerName'
            if (-not [string]::IsNullOrWhiteSpace($psComp)) {
                $probesByHost[$psComp] = $res
            }
        }

        foreach ($err in $remoteErrors) {
            $target = $null
            if ($null -ne $err.TargetObject -and $err.TargetObject -is [string]) {
                $target = $err.TargetObject
            }
            elseif ($null -ne $err.PSObject.Properties['OriginInfo'] -and $null -ne $err.OriginInfo) {
                $target = Get-SafePropertyValue -Object $err.OriginInfo -PropertyName 'PSComputerName'
            }

            if (-not [string]::IsNullOrWhiteSpace($target) -and -not $errorsByHost.ContainsKey($target)) {
                $errorsByHost[$target] = $err.Exception.Message
            }
        }
    }

    $auditResults = New-Object 'System.Collections.Generic.List[object]'
    foreach ($h in $Config.Hosts) {
        if ($probesByHost.ContainsKey($h)) {
            $auditResults.Add((Convert-ProbeToAuditResult -RequestedHost $h -Probe $probesByHost[$h] -MaxAgeHours $Config.MaxAgeHours -RequireRunning $Config.RequireRunning))
        }
        elseif ($errorsByHost.ContainsKey($h)) {
            $auditResults.Add((Convert-ProbeToAuditResult -RequestedHost $h -TransportError $errorsByHost[$h] -MaxAgeHours $Config.MaxAgeHours -RequireRunning $Config.RequireRunning))
        }
        else {
            $auditResults.Add((Convert-ProbeToAuditResult -RequestedHost $h -TransportError 'No response or error record returned by WinRM.' -MaxAgeHours $Config.MaxAgeHours -RequireRunning $Config.RequireRunning))
        }
    }

    return @($auditResults.ToArray())
}

function Write-HumanReport {
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Config,
        [Parameter(Mandatory = $true)][object[]]$Results
    )

    $passCount = @($Results | Where-Object { $_.status -eq 'PASS' }).Count
    $warnCount = @($Results | Where-Object { $_.status -eq 'WARN' }).Count
    $failCount = @($Results | Where-Object { $_.status -eq 'FAIL' }).Count

    [Console]::Out.WriteLine("Windows Backup Agent Audit - $([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss')) UTC")
    [Console]::Out.WriteLine("Service: $($Config.ServiceName) | EventLog: $($Config.EventLogName) (IDs: $($Config.SuccessEventIds -join ',')) | MaxAge: $($Config.MaxAgeHours)h | Hosts: $(@($Results).Count)")
    [Console]::Out.WriteLine('')

    $tableRows = foreach ($r in $Results) {
        [PSCustomObject][ordered]@{
            Host         = $r.host
            Status       = $r.status
            ServiceState = if ($r.serviceState) { "$($r.serviceState) ($($r.serviceStartMode))" } else { 'N/A' }
            Version      = if ($r.version) { $r.version } else { 'N/A' }
            LastSuccess  = if ($r.lastSuccessUtc) { $r.lastSuccessUtc } else { 'NEVER' }
            AgeHours     = if ($null -ne $r.ageHours) { "$($r.ageHours)h" } else { 'N/A' }
            Findings     = ($r.findings -join '; ')
        }
    }

    $tableText = ($tableRows | Format-Table -AutoSize | Out-String).TrimEnd()
    [Console]::Out.WriteLine($tableText)

    $actionable = @($Results | Where-Object { $_.status -ne 'PASS' })
    if ($actionable.Count -gt 0) {
        [Console]::Out.WriteLine('')
        [Console]::Out.WriteLine('Action Required:')
        foreach ($item in $actionable) {
            [Console]::Out.WriteLine("  [$($item.status)] $($item.host)")
            foreach ($f in $item.findings) {
                [Console]::Out.WriteLine("    - Finding: $f")
            }
            if (-not [string]::IsNullOrWhiteSpace($item.lastErrorSummary)) {
                [Console]::Out.WriteLine("    - LastError: $($item.lastErrorSummary)")
            }
            if (-not [string]::IsNullOrWhiteSpace($item.recommendedAction)) {
                [Console]::Out.WriteLine("    - NextStep: $($item.recommendedAction)")
            }
        }
    }

    [Console]::Out.WriteLine('')
    [Console]::Out.WriteLine("Summary: PASS=$passCount  WARN=$warnCount  FAIL=$failCount")
}

# --- Entrypoint ---
try {
    $config = Parse-CliArguments -RawArgs $args
}
catch {
    Write-Stderr "Argument error: $($_.Exception.Message)"
    Write-Stderr 'Run with --help for usage information.'
    exit 2
}

if ($config.Help) {
    Show-Usage
    exit 0
}

try {
    $credential = Resolve-Credential -PromptCred $config.PromptCred
    $hasRemote = $false
    foreach ($h in $config.Hosts) {
        if (-not (Test-IsLocalHostTarget -HostName $h) -or $null -ne $credential -or $config.UseSsl) {
            $hasRemote = $true
            break
        }
    }
    Test-Prerequisites -HasRemoteHosts $hasRemote -Auth $config.Auth -UseSsl $config.UseSsl -Credential $credential
}
catch {
    Write-Stderr "Prerequisite/credential error: $($_.Exception.Message)"
    exit 2
}

$results = @(Invoke-FleetAudit -Config $config -Credential $credential)

$passCount = @($results | Where-Object { $_.status -eq 'PASS' }).Count
$warnCount = @($results | Where-Object { $_.status -eq 'WARN' }).Count
$failCount = @($results | Where-Object { $_.status -eq 'FAIL' }).Count

if ($config.Json) {
    $report = [ordered]@{
        generatedAtUtc  = [DateTime]::UtcNow.ToString('o')
        serviceName     = $config.ServiceName
        eventLogName    = $config.EventLogName
        successEventIds = @($config.SuccessEventIds)
        maxAgeHours     = $config.MaxAgeHours
        requireRunning  = $config.RequireRunning
        summary         = [ordered]@{
            total = @($results).Count
            pass  = $passCount
            warn  = $warnCount
            fail  = $failCount
        }
        results         = @($results)
    }
    [Console]::Out.WriteLine(($report | ConvertTo-Json -Depth 6))
}
else {
    Write-HumanReport -Config $config -Results $results
}

if ($failCount -gt 0 -or ($config.FailOnWarn -and $warnCount -gt 0)) {
    exit 1
}

exit 0
