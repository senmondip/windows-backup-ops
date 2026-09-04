<#
.SYNOPSIS
    Active Directory object & GPO report — inventories OUs, stale computer objects
    and GPO links, and emits either a human-readable report or JSON.

.DESCRIPTION
    Produces three inventories against a single AD domain:

      1. Organizational Units  — DN, name, child object counts, whether GPO
                                 inheritance is blocked, and the GPOs linked to it.
      2. Stale computer objects — computers whose LastLogonTimestamp (or, if that
                                 attribute has never been written, whose creation
                                 date) is older than -StaleDays, plus disabled and
                                 never-logged-on computers.
      3. GPOs                   — every GPO in the domain with its link count,
                                 link targets, enabled/enforced state, WMI filter
                                 and whether it is unlinked or has an empty
                                 (all-settings-disabled) side.

    The report is read-only. It creates, modifies and deletes nothing in AD.

.NOTES
    OPERATIONAL ASSUMPTIONS
    -----------------------
    * Runs on Windows PowerShell 5.1 or PowerShell 7+ on a domain-joined machine,
      or on a machine with RSAT installed and line-of-sight to a domain controller.
    * Requires the ActiveDirectory module (RSAT-AD-PowerShell). The GroupPolicy
      module (GPMC) is required only for GPO reporting; without it the script
      still produces OU and computer inventories and says so loudly.
    * Requires read access to the domain naming context. Ordinary Authenticated
      Users can read most of what is needed; reading gPLink/gPOptions on OUs and
      enumerating GPO permissions may require delegated read rights in hardened
      environments.
    * LastLogonTimestamp is replicated lazily. Its default replication window is
      msDS-LogonTimeSyncInterval, normally 14 days, so a computer can appear up
      to ~14 days staler than it really is. Do not set -StaleDays below ~30
      unless you also raise -Confidence expectations. The script reports the
      effective skew in the summary.
    * Read-only, so it is safe to run during business hours, but a large domain
      means a large LDAP query. Use -SearchBase to scope it.

    NOTHING IS HARDCODED
    --------------------
    Domain, DC, credentials, scope and output paths all come from parameters or
    environment variables:
      AD_REPORT_DOMAIN     -> -Domain
      AD_REPORT_SERVER     -> -Server        (specific DC to bind to)
      AD_REPORT_SEARCHBASE -> -SearchBase
      AD_REPORT_STALE_DAYS -> -StaleDays
      AD_REPORT_OUTPUT     -> -OutputPath
    Explicit parameters always win over environment variables.

.PARAMETER Domain
    DNS name of the target domain. Defaults to $env:AD_REPORT_DOMAIN, then to the
    current computer's domain.

.PARAMETER Server
    Specific domain controller to bind to. Pinning a DC makes repeated runs
    consistent, since replication latency otherwise changes the answer between
    runs. Defaults to $env:AD_REPORT_SERVER, then to DC locator.

.PARAMETER SearchBase
    Distinguished name to scope the OU and computer searches to. Defaults to
    $env:AD_REPORT_SEARCHBASE, then to the whole domain.

.PARAMETER StaleDays
    A computer is stale if it has not authenticated in this many days.
    Default 90. Minimum enforced value is 30 (see the replication note above).

.PARAMETER Credential
    PSCredential for cross-domain or workgroup-machine runs. Prefer Kerberos
    (run as a domain user) where possible; this exists for the cases where you
    cannot. Never pass a plaintext password on the command line.

.PARAMETER Json
    Emit the whole report as a single JSON document on stdout instead of the
    human-readable text report.

.PARAMETER OutputPath
    Write the report to this file instead of stdout. Encoding is UTF-8 without BOM.

.PARAMETER IncludeDisabled
    Include disabled computer objects in the stale list. By default disabled
    computers are counted and summarised but not listed individually, because
    they are usually already-handled work.

.PARAMETER SkipGpo
    Skip GPO collection entirely. Useful when the GroupPolicy module is absent or
    when you only want the computer hygiene numbers quickly.

.PARAMETER Help
    Print usage and exit. --help / -h / -? also work.

.EXAMPLE
    .\windows-ad-object-report.ps1
    Text report for the current domain, 90-day staleness threshold.

.EXAMPLE
    .\windows-ad-object-report.ps1 -StaleDays 180 -SearchBase 'OU=Workstations,DC=example,DC=com'

.EXAMPLE
    .\windows-ad-object-report.ps1 --json --output-path C:\Reports\ad.json

.EXAMPLE
    pwsh ./windows-ad-object-report.ps1 --help

.OUTPUTS
    Text report (default) or a JSON object with keys:
      metadata, summary, organizationalUnits, staleComputers, gpos, warnings

.LINK
    Exit codes: 0 = report produced. 1 = usage error. 2 = prerequisite missing.
    3 = AD unreachable / access denied. 4 = report produced but incomplete
    (some section failed); the JSON 'warnings' array explains what.
#>

[CmdletBinding()]
param(
    [string]        $Domain,
    [string]        $Server,
    [string]        $SearchBase,
    [int]           $StaleDays = 0,          # 0 = "not supplied"; resolved below
    [pscredential]  $Credential,
    [switch]        $Json,
    [string]        $OutputPath,
    [switch]        $IncludeDisabled,
    [switch]        $SkipGpo,
    [switch]        $Help,

    # PowerShell's parser rejects unknown parameters, but GNU-style long flags
    # (--json, --stale-days 90) are what people's fingers type and what CI jobs
    # emit. Collect the leftovers here and translate them before doing any work.
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]      $RemainingArgs
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Accumulates non-fatal problems. A non-empty list at the end means exit 4.
$script:Warnings = New-Object System.Collections.Generic.List[string]

function Write-Warn {
    param([Parameter(Mandatory)][string]$Message)
    $script:Warnings.Add($Message)
    Write-Warning $Message
}

function Show-Usage {
    @'
windows-ad-object-report - Active Directory object & GPO report

USAGE
  windows-ad-object-report.ps1 [options]

OPTIONS
  --domain <fqdn>          Target domain DNS name.        [env AD_REPORT_DOMAIN]
  --server <dc>            Bind to this domain controller.[env AD_REPORT_SERVER]
  --search-base <dn>       Limit search to this DN.   [env AD_REPORT_SEARCHBASE]
  --stale-days <n>         Staleness threshold, min 30, default 90.
                                                     [env AD_REPORT_STALE_DAYS]
  --credential             Prompt for alternate credentials (no plaintext).
  --json                   Emit JSON instead of the text report.
  --output-path <file>     Write to file instead of stdout.[env AD_REPORT_OUTPUT]
  --include-disabled       List disabled computers individually.
  --skip-gpo               Do not collect GPO data.
  -h, --help, -?           This message.

EXAMPLES
  windows-ad-object-report.ps1
  windows-ad-object-report.ps1 --stale-days 180 --json --output-path .\ad.json
  windows-ad-object-report.ps1 --search-base "OU=Sites,DC=corp,DC=example" --skip-gpo

EXIT CODES
  0 ok   1 usage error   2 missing prerequisite   3 AD unreachable/denied
  4 report produced but a section failed (see warnings)

NOTES
  Read-only. Requires the ActiveDirectory module; GPO sections additionally
  require the GroupPolicy module. LastLogonTimestamp replicates lazily (default
  ~14 days), so treat stale dates as "no later than", never as exact.
'@
}

# ---------------------------------------------------------------------------
# Argument translation: GNU-style long flags -> the bound parameters above.
# ---------------------------------------------------------------------------

# Map of long flag -> [type] so the loop below knows whether to consume a value.
$LongFlags = @{
    '--domain'           = 'value'
    '--server'           = 'value'
    '--search-base'      = 'value'
    '--searchbase'       = 'value'
    '--stale-days'       = 'value'
    '--staledays'        = 'value'
    '--output-path'      = 'value'
    '--output'           = 'value'
    '--json'             = 'switch'
    '--include-disabled' = 'switch'
    '--skip-gpo'         = 'switch'
    '--credential'       = 'switch'
    '--help'             = 'switch'
    '-h'                 = 'switch'
    '-?'                 = 'switch'
}

$PromptForCredential = $false

if ($RemainingArgs) {
    $i = 0
    while ($i -lt $RemainingArgs.Count) {
        $raw = $RemainingArgs[$i]

        # Support both "--flag value" and "--flag=value".
        $flag = $raw
        $inlineValue = $null
        if ($raw -match '^(--[^=]+)=(.*)$') {
            $flag = $Matches[1]
            $inlineValue = $Matches[2]
        }
        $flag = $flag.ToLowerInvariant()

        if (-not $LongFlags.ContainsKey($flag)) {
            Write-Error "Unknown argument: '$raw'. Run with --help for usage." -ErrorAction Continue
            exit 1
        }

        if ($LongFlags[$flag] -eq 'switch') {
            if ($null -ne $inlineValue) {
                Write-Error "Argument '$flag' does not take a value." -ErrorAction Continue
                exit 1
            }
            switch ($flag) {
                '--json'             { $Json = [switch]$true }
                '--include-disabled' { $IncludeDisabled = [switch]$true }
                '--skip-gpo'         { $SkipGpo = [switch]$true }
                '--credential'       { $PromptForCredential = $true }
                default              { $Help = [switch]$true }   # --help, -h, -?
            }
            $i++
            continue
        }

        # Value flag: take the inline value, else the next token.
        $value = $inlineValue
        if ($null -eq $value) {
            if ($i + 1 -ge $RemainingArgs.Count) {
                Write-Error "Argument '$flag' requires a value." -ErrorAction Continue
                exit 1
            }
            $value = $RemainingArgs[$i + 1]
            $i++
        }
        if ([string]::IsNullOrWhiteSpace($value)) {
            Write-Error "Argument '$flag' requires a non-empty value." -ErrorAction Continue
            exit 1
        }

        switch ($flag) {
            '--domain'      { $Domain     = $value }
            '--server'      { $Server     = $value }
            '--search-base' { $SearchBase = $value }
            '--searchbase'  { $SearchBase = $value }
            '--output-path' { $OutputPath = $value }
            '--output'      { $OutputPath = $value }
            { $_ -in '--stale-days', '--staledays' } {
                $parsed = 0
                if (-not [int]::TryParse($value, [ref]$parsed)) {
                    Write-Error "--stale-days must be an integer, got '$value'." -ErrorAction Continue
                    exit 1
                }
                $StaleDays = $parsed
            }
        }
        $i++
    }
}

if ($Help) { Show-Usage; exit 0 }

# ---------------------------------------------------------------------------
# Resolve configuration: explicit parameter > environment variable > default.
# ---------------------------------------------------------------------------

function Resolve-Setting {
    param(
        [string]$Current,
        [string]$EnvName
    )
    if (-not [string]::IsNullOrWhiteSpace($Current)) { return $Current }
    $envValue = [Environment]::GetEnvironmentVariable($EnvName)
    if (-not [string]::IsNullOrWhiteSpace($envValue)) { return $envValue.Trim() }
    return $null
}

$Domain     = Resolve-Setting -Current $Domain     -EnvName 'AD_REPORT_DOMAIN'
$Server     = Resolve-Setting -Current $Server     -EnvName 'AD_REPORT_SERVER'
$SearchBase = Resolve-Setting -Current $SearchBase -EnvName 'AD_REPORT_SEARCHBASE'
$OutputPath = Resolve-Setting -Current $OutputPath -EnvName 'AD_REPORT_OUTPUT'

if ($StaleDays -le 0) {
    $envStale = [Environment]::GetEnvironmentVariable('AD_REPORT_STALE_DAYS')
    $parsedEnv = 0
    if (-not [string]::IsNullOrWhiteSpace($envStale) -and [int]::TryParse($envStale.Trim(), [ref]$parsedEnv)) {
        $StaleDays = $parsedEnv
    } else {
        if (-not [string]::IsNullOrWhiteSpace($envStale)) {
            Write-Warn "AD_REPORT_STALE_DAYS='$envStale' is not an integer; using default 90."
        }
        $StaleDays = 90
    }
}

# Floor of 30 days: below that, lazy LastLogonTimestamp replication produces
# false positives faster than an operator can triage them. Refuse rather than
# hand someone a list of live machines to delete.
if ($StaleDays -lt 30) {
    Write-Error "--stale-days must be at least 30 (LastLogonTimestamp replicates lazily, default ~14 days). Got $StaleDays." -ErrorAction Continue
    exit 1
}

if ($PromptForCredential -and -not $Credential) {
    # Interactive prompt only. A password never arrives via argv or env here,
    # because both are readable by other processes / shell history.
    if (-not [Environment]::UserInteractive) {
        Write-Error "--credential requires an interactive session. Run as the target identity instead." -ErrorAction Continue
        exit 1
    }
    $Credential = Get-Credential -Message 'Credentials for Active Directory read access'
    if (-not $Credential) {
        Write-Error "Credential prompt cancelled." -ErrorAction Continue
        exit 1
    }
}

if ($OutputPath) {
    $outDir = Split-Path -Path $OutputPath -Parent
    if ($outDir -and -not (Test-Path -LiteralPath $outDir -PathType Container)) {
        Write-Error "Output directory does not exist: $outDir" -ErrorAction Continue
        exit 1
    }
}

# ---------------------------------------------------------------------------
# Prerequisites
# ---------------------------------------------------------------------------

# The AD cmdlets are Windows-only. Fail with the actual remediation rather than
# letting an obscure "term not recognized" surface later.
if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) {
    Write-Error "This script requires Windows: the ActiveDirectory module is not available on this platform." -ErrorAction Continue
    exit 2
}

if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    Write-Error @"
The ActiveDirectory PowerShell module is not installed.

  Windows Server : Install-WindowsFeature RSAT-AD-PowerShell
  Windows 10/11  : Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0

Install it (or run this from a domain controller) and try again.
"@ -ErrorAction Continue
    exit 2
}

try {
    Import-Module ActiveDirectory -ErrorAction Stop -Verbose:$false
} catch {
    Write-Error "Failed to import the ActiveDirectory module: $($_.Exception.Message)" -ErrorAction Continue
    exit 2
}

# GroupPolicy is optional: its absence degrades the report, it does not kill it.
$GpoModuleAvailable = $false
if (-not $SkipGpo) {
    if (Get-Module -ListAvailable -Name GroupPolicy) {
        try {
            Import-Module GroupPolicy -ErrorAction Stop -Verbose:$false
            $GpoModuleAvailable = $true
        } catch {
            Write-Warn "GroupPolicy module present but failed to load: $($_.Exception.Message). GPO details will be limited to OU link DNs."
        }
    } else {
        Write-Warn "GroupPolicy module not installed (Install-WindowsFeature GPMC / Rsat.GroupPolicy.Management.Tools). GPO details will be limited to OU link DNs."
    }
}

# ---------------------------------------------------------------------------
# Connection
# ---------------------------------------------------------------------------

# Splat reused by every AD cmdlet so -Server/-Credential are applied uniformly.
# Forgetting one of these on a single call is the classic way a cross-domain
# report silently reports on the wrong domain.
$AdCommon = @{}
if ($Server)     { $AdCommon['Server']     = $Server }
if ($Credential) { $AdCommon['Credential'] = $Credential }

try {
    if ($Domain) {
        $domainObj = Get-ADDomain -Identity $Domain @AdCommon -ErrorAction Stop
    } else {
        $domainObj = Get-ADDomain @AdCommon -ErrorAction Stop
    }
} catch [System.Security.Authentication.AuthenticationException] {
    Write-Error "Authentication to Active Directory failed: $($_.Exception.Message)" -ErrorAction Continue
    exit 3
} catch {
    Write-Error @"
Cannot reach Active Directory: $($_.Exception.Message)

Check that:
  * this host can resolve and reach a domain controller for the target domain
  * the current identity (or --credential) has read access to the domain
  * --domain / --server name a domain and DC that actually exist
"@ -ErrorAction Continue
    exit 3
}

$DomainDN   = $domainObj.DistinguishedName
$DomainName = $domainObj.DNSRoot

# Pin the DC we actually bound to. Without this, one run can hit DC-A and the
# next DC-B, and lastLogonTimestamp differences look like real changes.
if (-not $Server) {
    try {
        $dc = Get-ADDomainController -DomainName $DomainName -Discover -ErrorAction Stop
        $Server = $dc.HostName[0]
        $AdCommon['Server'] = $Server
    } catch {
        Write-Warn "Could not pin a specific domain controller; results may vary between runs due to replication latency."
        $Server = '(DC locator)'
    }
}

if (-not $SearchBase) { $SearchBase = $DomainDN }

# Validate the search base up front. An invalid DN otherwise produces an empty
# report that looks like a clean environment.
try {
    $null = Get-ADObject -Identity $SearchBase @AdCommon -ErrorAction Stop
} catch {
    Write-Error "SearchBase '$SearchBase' does not exist or is not readable in domain $DomainName." -ErrorAction Continue
    exit 3
}

$Now       = Get-Date
$StaleCut  = $Now.AddDays(-$StaleDays)
$RunStamp  = $Now.ToString('yyyy-MM-ddTHH:mm:ssK')

Write-Verbose "Domain=$DomainName Server=$Server SearchBase=$SearchBase StaleDays=$StaleDays"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function Get-AttributeValue {
    <#
        AD objects returned by the cmdlets are ADPropertyValueCollection-backed.
        Under Set-StrictMode, touching a property that was not requested throws,
        and an unset attribute may be absent rather than $null. This normalises
        both cases to $null so the rest of the script can just test for $null.
    #>
    param(
        [Parameter(Mandatory)] $Object,
        [Parameter(Mandatory)][string]$Name
    )
    if ($null -eq $Object) { return $null }
    if (-not $Object.PSObject.Properties.Match($Name).Count) { return $null }
    $value = $Object.$Name
    if ($null -eq $value) { return $null }
    if ($value -is [string] -and [string]::IsNullOrWhiteSpace($value)) { return $null }
    return $value
}

function ConvertFrom-FileTimeSafe {
    <#
        lastLogonTimestamp is a Windows FILETIME integer. Values of 0 mean
        "never", and some replicas hand back values outside the range DateTime
        accepts. Both must not blow up a whole-domain report.
    #>
    param($FileTime)
    if ($null -eq $FileTime) { return $null }
    try {
        $ticks = [int64]$FileTime
    } catch {
        return $null
    }
    if ($ticks -le 0 -or $ticks -ge 2650467743999999999) { return $null }
    try   { return [datetime]::FromFileTime($ticks) }
    catch { return $null }
}

function ConvertFrom-GPLink {
    <#
        gPLink is a single string of concatenated links, most-recently-added
        first, in the form:
            [LDAP://cn={GUID},cn=policies,cn=system,DC=x;<options>]
        <options> is a bit field: 1 = link disabled, 2 = link enforced.
        Link precedence is the REVERSE of the string order, so index them from
        the end: the last entry in the string wins at index 1.
    #>
    param([string]$GPLink)

    $result = @()
    if ([string]::IsNullOrWhiteSpace($GPLink)) { return $result }

    $matches = [regex]::Matches($GPLink, '\[LDAP://(?<dn>[^;\]]+);(?<opt>\d+)\]')
    if ($matches.Count -eq 0) {
        Write-Warn "Unparseable gPLink value encountered; skipping: $GPLink"
        return $result
    }

    # Reverse to get true precedence order (1 = highest precedence).
    $ordered = @($matches) 
    [array]::Reverse($ordered)

    $precedence = 1
    foreach ($m in $ordered) {
        $dn  = $m.Groups['dn'].Value
        $opt = 0
        [void][int]::TryParse($m.Groups['opt'].Value, [ref]$opt)

        # The GPO's GUID is the CN of the policy container.
        $guid = $null
        if ($dn -match 'CN=(\{[0-9A-Fa-f-]{36}\})') { $guid = $Matches[1] }

        $result += [pscustomobject]@{
            Precedence = $precedence
            GpoDn      = $dn
            GpoGuid    = $guid
            Enabled    = -not ($opt -band 1)
            Enforced   = [bool]($opt -band 2)
        }
        $precedence++
    }
    return $result
}

# ---------------------------------------------------------------------------
# Collection: GPOs (done first so OU links can be resolved to friendly names)
# ---------------------------------------------------------------------------

$GpoByGuid = @{}
$GpoReport = @()

if ($GpoModuleAvailable) {
    try {
        $gpoArgs = @{ All = $true; Domain = $DomainName }
        if ($Server) { $gpoArgs['Server'] = $Server }
        # Get-GPO has no -Credential parameter; it uses the caller's token. If
        # -Credential was supplied for a foreign domain, say so instead of
        # quietly reporting the wrong domain's policies.
        if ($Credential) {
            Write-Warn "Get-GPO does not accept -Credential; GPO data was collected using the current session identity, not the supplied credential."
        }
        $allGpos = @(Get-GPO @gpoArgs -ErrorAction Stop)
    } catch {
        Write-Warn "GPO enumeration failed ($($_.Exception.Message)). GPO section will be omitted."
        $allGpos = @()
        $GpoModuleAvailable = $false
    }

    foreach ($g in $allGpos) {
        # GPO status tells us whether either half of the policy is switched off,
        # which is a common cause of "the GPO is linked but does nothing".
        $status = [string]$g.GpoStatus
        $entry = [pscustomobject]@{
            Name             = $g.DisplayName
            Id               = $g.Id.ToString('B')      # {guid} form, matches gPLink
            Status           = $status
            Created          = $g.CreationTime
            Modified         = $g.ModificationTime
            ComputerVersion  = "$($g.Computer.DSVersion)/$($g.Computer.SysvolVersion)"
            UserVersion      = "$($g.User.DSVersion)/$($g.User.SysvolVersion)"
            WmiFilter        = if ($g.WmiFilter) { $g.WmiFilter.Name } else { $null }
            LinkCount        = 0
            Links            = @()
            Unlinked         = $true
            AllSettingsDisabled = ($status -eq 'AllSettingsDisabled')
            # Version 0 on both halves means the GPO has never had a setting
            # configured — an empty policy someone forgot to finish.
            Empty            = ($g.Computer.DSVersion -eq 0 -and $g.User.DSVersion -eq 0)
        }
        $GpoByGuid[$entry.Id.ToUpperInvariant()] = $entry
        $GpoReport += $entry
    }
}

# ---------------------------------------------------------------------------
# Collection: OUs
# ---------------------------------------------------------------------------

$OuReport = @()
try {
    # gPOptions bit 1 = "Block Policy Inheritance". It is not surfaced as a
    # named property, so request it explicitly.
    $ous = @(Get-ADOrganizationalUnit -Filter * -SearchBase $SearchBase -SearchScope Subtree `
                -Properties gPLink, gPOptions, whenCreated, whenChanged, Description `
                @AdCommon -ErrorAction Stop)
} catch {
    Write-Warn "OU enumeration failed: $($_.Exception.Message)"
    $ous = @()
}

foreach ($ou in $ous) {
    $links = ConvertFrom-GPLink -GPLink ([string](Get-AttributeValue -Object $ou -Name 'gPLink'))

    # Resolve each link's GUID to a display name where we have GPO data.
    $resolved = foreach ($l in $links) {
        $name = $null
        if ($l.GpoGuid -and $GpoByGuid.ContainsKey($l.GpoGuid.ToUpperInvariant())) {
            $gpoEntry = $GpoByGuid[$l.GpoGuid.ToUpperInvariant()]
            $name = $gpoEntry.Name
            $gpoEntry.LinkCount++
            $gpoEntry.Unlinked = $false
            $gpoEntry.Links += $ou.DistinguishedName
        } elseif ($l.GpoGuid) {
            # A link whose GPO no longer exists: an orphaned link. Worth acting on.
            $name = "(orphaned link - no GPO for $($l.GpoGuid))"
            Write-Verbose "Orphaned gPLink on $($ou.DistinguishedName): $($l.GpoGuid)"
        }
        [pscustomobject]@{
            Precedence = $l.Precedence
            GpoName    = $name
            GpoGuid    = $l.GpoGuid
            Enabled    = $l.Enabled
            Enforced   = $l.Enforced
            Orphaned   = ($null -ne $l.GpoGuid -and -not $GpoByGuid.ContainsKey($l.GpoGuid.ToUpperInvariant()) -and $GpoModuleAvailable)
        }
    }

    $gpOptions = Get-AttributeValue -Object $ou -Name 'gPOptions'
    $blocked = $false
    if ($null -ne $gpOptions) { $blocked = [bool]([int]$gpOptions -band 1) }

    # Direct children only (OneLevel): "how many things live here", not
    # "how many things live under here". The latter double-counts nested OUs.
    $childUsers = 0; $childComputers = 0; $childGroups = 0; $childOus = 0
    try {
        $children = @(Get-ADObject -Filter * -SearchBase $ou.DistinguishedName -SearchScope OneLevel `
                        -Properties objectClass @AdCommon -ErrorAction Stop)
        foreach ($c in $children) {
            switch ($c.ObjectClass) {
                'user'               { $childUsers++ }
                'computer'           { $childComputers++ }
                'group'              { $childGroups++ }
                'organizationalUnit' { $childOus++ }
            }
        }
    } catch {
        Write-Warn "Could not enumerate children of $($ou.DistinguishedName): $($_.Exception.Message)"
    }

    $OuReport += [pscustomobject]@{
        Name              = $ou.Name
        DistinguishedName = $ou.DistinguishedName
        Description       = Get-AttributeValue -Object $ou -Name 'Description'
        Created           = Get-AttributeValue -Object $ou -Name 'whenCreated'
        Modified          = Get-AttributeValue -Object $ou -Name 'whenChanged'
        BlocksInheritance = $blocked
        LinkedGpoCount    = @($resolved).Count
        LinkedGpos        = @($resolved)
        ChildUsers        = $childUsers
        ChildComputers    = $childComputers
        ChildGroups       = $childGroups
        ChildOus          = $childOus
        IsEmpty           = (($childUsers + $childComputers + $childGroups + $childOus) -eq 0)
    }
}

# ---------------------------------------------------------------------------
# Collection: computer objects
# ---------------------------------------------------------------------------

$ComputerReport   = @()
$TotalComputers   = 0
$DisabledComputers = 0
$NeverLoggedOn    = 0

try {
    # LastLogonDate is the module's friendly projection of lastLogonTimestamp;
    # request the raw attribute too so we can distinguish "never" (absent/0)
    # from "old". PasswordLastSet is the corroborating signal — a machine whose
    # password is also stale is genuinely gone, since domain members rotate it
    # every 30 days by default.
    $computers = @(Get-ADComputer -Filter * -SearchBase $SearchBase -SearchScope Subtree `
                    -Properties LastLogonDate, lastLogonTimestamp, PasswordLastSet, `
                                OperatingSystem, OperatingSystemVersion, whenCreated, `
                                Enabled, Description, DNSHostName `
                    @AdCommon -ErrorAction Stop)
} catch {
    Write-Warn "Computer enumeration failed: $($_.Exception.Message)"
    $computers = @()
}

foreach ($c in $computers) {
    $TotalComputers++

    $enabled = Get-AttributeValue -Object $c -Name 'Enabled'
    if ($enabled -eq $false) { $DisabledComputers++ }

    $lastLogon = ConvertFrom-FileTimeSafe (Get-AttributeValue -Object $c -Name 'lastLogonTimestamp')
    if (-not $lastLogon) {
        # Fall back to the module's projection in case the raw attribute was
        # filtered out by the DC's ACL but LastLogonDate came through.
        $lastLogon = Get-AttributeValue -Object $c -Name 'LastLogonDate'
    }

    $created = Get-AttributeValue -Object $c -Name 'whenCreated'
    $pwdSet  = Get-AttributeValue -Object $c -Name 'PasswordLastSet'

    $neverLoggedOn = ($null -eq $lastLogon)
    if ($neverLoggedOn) { $NeverLoggedOn++ }

    # Reference date for staleness: last logon if we have one, otherwise
    # creation date. A brand-new prestaged computer object that has never logged
    # on is NOT stale — it is waiting to be built. Using whenCreated prevents
    # that false positive.
    $reference = if ($lastLogon) { $lastLogon } elseif ($created) { $created } else { $null }
    if ($null -eq $reference) {
        Write-Warn "Computer $($c.Name): no last-logon or creation date readable; cannot assess staleness."
        continue
    }

    $isStale = $reference -lt $StaleCut
    if (-not $isStale) { continue }
    if (($enabled -eq $false) -and -not $IncludeDisabled) { continue }

    $daysSince = [int]([math]::Floor(($Now - $reference).TotalDays))

    # Confidence is about how much corroboration we have, not about certainty.
    # High: password is also stale, so the machine is not rotating it => gone.
    # Medium: last logon is stale but the password is recent, which can mean a
    #         cloned image, a DC that has not replicated, or an odd client.
    # Low:    inferred only from creation date; verify before touching.
    $confidence = 'Medium'
    if ($null -ne $pwdSet -and $pwdSet -lt $StaleCut) { $confidence = 'High' }
    elseif ($neverLoggedOn) { $confidence = 'Low' }

    $ComputerReport += [pscustomobject]@{
        Name              = $c.Name
        DnsHostName       = Get-AttributeValue -Object $c -Name 'DNSHostName'
        DistinguishedName = $c.DistinguishedName
        Enabled           = [bool]$enabled
        LastLogon         = if ($lastLogon) { $lastLogon.ToString('yyyy-MM-dd') } else { $null }
        NeverLoggedOn     = $neverLoggedOn
        PasswordLastSet   = if ($pwdSet) { ([datetime]$pwdSet).ToString('yyyy-MM-dd') } else { $null }
        Created           = if ($created) { ([datetime]$created).ToString('yyyy-MM-dd') } else { $null }
        DaysSinceActivity = $daysSince
        OperatingSystem   = Get-AttributeValue -Object $c -Name 'OperatingSystem'
        Description       = Get-AttributeValue -Object $c -Name 'Description'
        Confidence        = $confidence
        ParentOu          = ($c.DistinguishedName -replace '^CN=[^,]+,', '')
    }
}

$ComputerReport = @($ComputerReport | Sort-Object -Property DaysSinceActivity -Descending)

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

$unlinkedGpos = @($GpoReport | Where-Object { $_.Unlinked })
$emptyGpos    = @($GpoReport | Where-Object { $_.Empty })
$disabledGpos = @($GpoReport | Where-Object { $_.AllSettingsDisabled })
$blockingOus  = @($OuReport  | Where-Object { $_.BlocksInheritance })
$emptyOus     = @($OuReport  | Where-Object { $_.IsEmpty })
$orphanLinks  = @($OuReport | ForEach-Object { $_.LinkedGpos } | Where-Object { $_.Orphaned })
$highConf     = @($ComputerReport | Where-Object { $_.Confidence -eq 'High' })

$Summary = [ordered]@{
    domain                 = $DomainName
    searchBase             = $SearchBase
    staleThresholdDays     = $StaleDays
    organizationalUnits    = $OuReport.Count
    emptyOus               = $emptyOus.Count
    ousBlockingInheritance = $blockingOus.Count
    computersTotal         = $TotalComputers
    computersDisabled      = $DisabledComputers
    computersNeverLoggedOn = $NeverLoggedOn
    computersStale         = $ComputerReport.Count
    computersStaleHighConfidence = $highConf.Count
    gposTotal              = $GpoReport.Count
    gposUnlinked           = $unlinkedGpos.Count
    gposEmpty              = $emptyGpos.Count
    gposAllSettingsDisabled = $disabledGpos.Count
    orphanedGpoLinks       = $orphanLinks.Count
}

# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

function Format-TextReport {
    $sb = New-Object System.Text.StringBuilder
    function Add { param([string]$Line = '') ; [void]$sb.AppendLine($Line) }

    Add "==============================================================================="
    Add " ACTIVE DIRECTORY OBJECT & GPO REPORT"
    Add "==============================================================================="
    Add " Domain          : $DomainName"
    Add " Domain controller: $Server"
    Add " Search base     : $SearchBase"
    Add " Generated       : $RunStamp"
    Add " Stale threshold : $StaleDays days (cutoff $($StaleCut.ToString('yyyy-MM-dd')))"
    Add ""

    Add "-- SUMMARY --------------------------------------------------------------------"
    Add ("  OUs                     : {0} ({1} empty, {2} blocking inheritance)" -f `
            $Summary.organizationalUnits, $Summary.emptyOus, $Summary.ousBlockingInheritance)
    Add ("  Computers               : {0} total, {1} disabled, {2} never logged on" -f `
            $Summary.computersTotal, $Summary.computersDisabled, $Summary.computersNeverLoggedOn)
    Add ("  Stale computers         : {0} ({1} high confidence)" -f `
            $Summary.computersStale, $Summary.computersStaleHighConfidence)
    if ($GpoModuleAvailable) {
        Add ("  GPOs                    : {0} total, {1} unlinked, {2} empty, {3} fully disabled" -f `
                $Summary.gposTotal, $Summary.gposUnlinked, $Summary.gposEmpty, $Summary.gposAllSettingsDisabled)
        Add ("  Orphaned GPO links      : {0}" -f $Summary.orphanedGpoLinks)
    } else {
        Add "  GPOs                    : not collected (GroupPolicy module unavailable or --skip-gpo)"
    }
    Add ""

    # Actionable items first. An operator reading top-down should hit the work
    # before they hit the inventory.
    Add "-- ACTION ITEMS ---------------------------------------------------------------"
    $actions = @()
    if ($highConf.Count -gt 0) {
        $actions += "  [!] $($highConf.Count) computer object(s) stale by both logon AND password age. Disable, then delete after a hold period."
    }
    if ($orphanLinks.Count -gt 0) {
        $actions += "  [!] $($orphanLinks.Count) GPO link(s) point at GPOs that no longer exist. Remove the links."
    }
    if ($unlinkedGpos.Count -gt 0) {
        $actions += "  [ ] $($unlinkedGpos.Count) GPO(s) are not linked anywhere. Back up and delete, or link them."
    }
    if ($emptyGpos.Count -gt 0) {
        $actions += "  [ ] $($emptyGpos.Count) GPO(s) contain no settings at all."
    }
    if ($disabledGpos.Count -gt 0) {
        $actions += "  [ ] $($disabledGpos.Count) GPO(s) have all settings disabled and are doing nothing."
    }
    if ($blockingOus.Count -gt 0) {
        $actions += "  [ ] $($blockingOus.Count) OU(s) block policy inheritance. Confirm each is deliberate."
    }
    if ($emptyOus.Count -gt 0) {
        $actions += "  [ ] $($emptyOus.Count) OU(s) contain no objects. Candidates for removal."
    }
    if ($actions.Count -eq 0) { $actions = @("  Nothing flagged.") }
    $actions | ForEach-Object { Add $_ }
    Add ""

    Add "-- STALE COMPUTERS ------------------------------------------------------------"
    if ($ComputerReport.Count -eq 0) {
        Add "  None older than $StaleDays days."
    } else {
        Add ("  {0,-20} {1,-11} {2,-11} {3,6} {4,-6} {5,-9} {6}" -f 'NAME','LASTLOGON','PWDSET','DAYS','STATE','CONF','OS')
        foreach ($c in $ComputerReport) {
            Add ("  {0,-20} {1,-11} {2,-11} {3,6} {4,-6} {5,-9} {6}" -f
                    $c.Name.Substring(0, [Math]::Min(20, $c.Name.Length)),
                    ($(if ($c.NeverLoggedOn) { 'never' } else { $c.LastLogon })),
                    ($(if ($c.PasswordLastSet) { $c.PasswordLastSet } else { '-' })),
                    $c.DaysSinceActivity,
                    ($(if ($c.Enabled) { 'enabled' } else { 'DISABL' })),
                    $c.Confidence,
                    ($(if ($c.OperatingSystem) { $c.OperatingSystem } else { 'unknown' })))
        }
        if (-not $IncludeDisabled -and $DisabledComputers -gt 0) {
            Add ""
            Add "  ($DisabledComputers disabled computer object(s) omitted; rerun with --include-disabled to list them.)"
        }
    }
    Add ""

    Add "-- ORGANIZATIONAL UNITS -------------------------------------------------------"
    if ($OuReport.Count -eq 0) {
        Add "  No OUs found under $SearchBase."
    } else {
        foreach ($ou in ($OuReport | Sort-Object DistinguishedName)) {
            $flags = @()
            if ($ou.BlocksInheritance) { $flags += 'BLOCKS-INHERITANCE' }
            if ($ou.IsEmpty)           { $flags += 'EMPTY' }
            $flagText = if ($flags.Count) { '  [' + ($flags -join ', ') + ']' } else { '' }
            Add ("  {0}{1}" -f $ou.DistinguishedName, $flagText)
            Add ("      objects: {0} users, {1} computers, {2} groups, {3} child OUs" -f `
                    $ou.ChildUsers, $ou.ChildComputers, $ou.ChildGroups, $ou.ChildOus)
            if ($ou.LinkedGpoCount -gt 0) {
                foreach ($l in $ou.LinkedGpos) {
                    $lf = @()
                    if (-not $l.Enabled) { $lf += 'link disabled' }
                    if ($l.Enforced)     { $lf += 'ENFORCED' }
                    if ($l.Orphaned)     { $lf += 'ORPHANED' }
                    $lft = if ($lf.Count) { ' (' + ($lf -join ', ') + ')' } else { '' }
                    Add ("      GPO [{0}] {1}{2}" -f $l.Precedence, $l.GpoName, $lft)
                }
            } else {
                Add "      GPO links: none"
            }
        }
    }
    Add ""

    if ($GpoModuleAvailable) {
        Add "-- GROUP POLICY OBJECTS -------------------------------------------------------"
        if ($GpoReport.Count -eq 0) {
            Add "  No GPOs found in $DomainName."
        } else {
            foreach ($g in ($GpoReport | Sort-Object -Property @{E={$_.LinkCount}}, Name)) {
                $flags = @()
                if ($g.Unlinked)            { $flags += 'UNLINKED' }
                if ($g.Empty)               { $flags += 'NO-SETTINGS' }
                if ($g.AllSettingsDisabled) { $flags += 'ALL-DISABLED' }
                if ($g.WmiFilter)           { $flags += "WMI:$($g.WmiFilter)" }
                $flagText = if ($flags.Count) { '  [' + ($flags -join ', ') + ']' } else { '' }
                Add ("  {0}{1}" -f $g.Name, $flagText)
                Add ("      id {0}  status {1}  links {2}  modified {3}" -f `
                        $g.Id, $g.Status, $g.LinkCount,
                        $(if ($g.Modified) { ([datetime]$g.Modified).ToString('yyyy-MM-dd') } else { 'unknown' }))
                foreach ($link in $g.Links) { Add ("      -> {0}" -f $link) }
            }
        }
        Add ""
    }

    if ($script:Warnings.Count -gt 0) {
        Add "-- WARNINGS -------------------------------------------------------------------"
        foreach ($w in $script:Warnings) { Add "  ! $w" }
        Add ""
        Add "  This report is INCOMPLETE. Resolve the above before acting on the numbers."
        Add ""
    }

    Add "Note: lastLogonTimestamp replicates lazily (msDS-LogonTimeSyncInterval, ~14 days"
    Add "by default), so dates above are a lower bound on recency. Verify a machine is"
    Add "genuinely retired before deleting its object; deletion breaks its domain trust"
    Add "permanently and the machine must be rejoined."

    return $sb.ToString()
}

if ($Json) {
    $payload = [ordered]@{
        metadata = [ordered]@{
            report           = 'windows-ad-object-report'
            generated        = $RunStamp
            domain           = $DomainName
            domainController = $Server
            searchBase       = $SearchBase
            staleDays        = $StaleDays
            includeDisabled  = [bool]$IncludeDisabled
            gpoDataCollected = $GpoModuleAvailable
            hostname         = [System.Net.Dns]::GetHostName()
        }
        summary             = $Summary
        organizationalUnits = $OuReport
        staleComputers      = $ComputerReport
        gpos                = $GpoReport
        warnings            = @($script:Warnings)
    }
    # Depth 6 covers OU -> LinkedGpos -> fields without truncating to "System.Object[]".
    $rendered = $payload | ConvertTo-Json -Depth 6
} else {
    $rendered = Format-TextReport
}

if ($OutputPath) {
    try {
        # UTF8NoBOM keeps the JSON parseable by tools that choke on a BOM.
        # Windows PowerShell 5.1 lacks that encoding name, so write via .NET.
        [System.IO.File]::WriteAllText(
            (([System.IO.Path]::GetFullPath((Join-Path (Get-Location).ProviderPath $OutputPath)))),
            $rendered,
            (New-Object System.Text.UTF8Encoding($false)))
        Write-Host "Report written to $OutputPath" -ForegroundColor Green
    } catch {
        Write-Error "Failed to write report to '$OutputPath': $($_.Exception.Message)" -ErrorAction Continue
        exit 1
    }
} else {
    Write-Output $rendered
}

# Exit 4 signals "you have a report, but do not trust it completely" — distinct
# from exit 0 (clean) so a scheduled job can alert on partial collection.
if ($script:Warnings.Count -gt 0) { exit 4 }
exit 0
