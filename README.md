# windows-backup-ops

PowerShell scripts for Windows Server backup and Active Directory operations reporting.

Each script queries a host or set of hosts and writes a report on one aspect of data-protection readiness: VSS writer state, backup agent status, directory object inventory, or volume capacity trend. Input is a host name or a list of host names, plus credentials with remote administrative rights. Output is written to the console and to CSV.

## Scripts

| Script | Purpose |
| --- | --- |
| `windows-vss-writer-check` | Reports VSS writer state and last error, the usual cause of failed application backups. |
| `windows-backup-agent-audit` | Verifies backup agent service, version and last successful run across hosts. |
| `windows-ad-object-report` | Inventories OUs, stale computer objects and GPO links. |
| `windows-disk-space-forecast` | Forecasts volume exhaustion from performance counter history. |

## Requirements

- Windows Server 2016 or later, or Windows 10/11 with RSAT
- PowerShell 5.1 or PowerShell 7
- WinRM enabled on target hosts for remote execution
- An account with local administrator rights on target hosts
- `ActiveDirectory` module (`windows-ad-object-report` only)

## Usage

```powershell
# Single host
.\windows-vss-writer-check.ps1 -ComputerName SRV-APP-01

# Multiple hosts from a file, results to CSV
.\windows-backup-agent-audit.ps1 -ComputerName (Get-Content .\hosts.txt) -OutputPath .\agent-audit.csv

# Directory inventory scoped to an OU
.\windows-ad-object-report.ps1 -SearchBase "OU=Servers,DC=example,DC=com" -StaleDays 90

# Capacity forecast over 30 days of counter history
.\windows-disk-space-forecast.ps1 -ComputerName SRV-FILE-01 -HistoryDays 30 -ForecastDays 180
```

Run with `-Credential` to supply alternate credentials. All scripts support `-Verbose`.

These scripts are generalised from production data-protection work and contain no customer data or site specifics.
