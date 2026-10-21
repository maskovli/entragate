#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Verifies every KQL query in the PIM Activation Monitor workbook: offline syntax
  and semantic analysis with Microsoft's Kusto.Language parser, and optionally a
  live run of each query against a Log Analytics workspace.

.DESCRIPTION
  Extracts every query step (and the query-backed parameter) from
  PimActivationMonitor.workbook.json, replaces the workbook parameter macros
  ({TimeRange}, {Severity}, {CriticalRoles}, ...) with representative values, and:

    1. Offline (default): parses and analyzes each query with Kusto.Language against
       a declared AuditLogs/SigninLogs schema. Reports every error diagnostic.
       Needs Kusto.Language.dll (NuGet package Microsoft.Azure.Kusto.Language);
       pass -KustoLanguagePath, or let the script download it to a temp folder.

    2. Live (-WorkspaceId): additionally executes each query with
       `az monitor log-analytics query` and reports row counts. Read-only.

  Exit code 1 when any query fails, so the script can run in CI.

.PARAMETER WorkbookPath
  Path to the generated workbook JSON. Default: next to this script.

.PARAMETER KustoLanguagePath
  Path to Kusto.Language.dll. Default: downloaded to the temp folder on first use.

.PARAMETER WorkspaceId
  Log Analytics workspace ID (customer ID, GUID) for the live run. Requires an
  authenticated Azure CLI with Log Analytics Reader on the workspace.

.PARAMETER Days
  Time range used for the live run. Default: 30.

.EXAMPLE
  ./Test-PimActivationWorkbookQueries.ps1
  Offline parse of all queries.

.EXAMPLE
  ./Test-PimActivationWorkbookQueries.ps1 -WorkspaceId 00000000-0000-0000-0000-000000000000
  Offline parse plus a live run of every query.

.NOTES
  Name       : Test-PimActivationWorkbookQueries.ps1
  Project    : EntraGate
  Repository : https://github.com/maskovli/entragate
  Author     : Marius A. Skovli
  Created    : 2026-09-05
  Modified   : 2026-09-05
  Version    : 1.0.0
  Requires   : PowerShell 7.2+; Azure CLI for -WorkspaceId
  License    : MIT (see LICENSE)
#>
[CmdletBinding()]
param(
  [string] $WorkbookPath      = (Join-Path $PSScriptRoot 'PimActivationMonitor.workbook.json'),
  [string] $KustoLanguagePath,
  [string] $WorkspaceId,
  [int]    $Days = 30
)
$ErrorActionPreference = 'Stop'

# --- Load workbook and collect queries ---------------------------------------
$wb = Get-Content -Raw $WorkbookPath | ConvertFrom-Json -Depth 50
$paramsItem = $wb.items | Where-Object { $_.type -eq 9 } | Select-Object -First 1
$defaults = @{}
foreach ($p in $paramsItem.content.parameters) { if ($p.type -eq 1) { $defaults[$p.name] = [string]$p.value } }

$end   = [datetime]::UtcNow.Date
$start = $end.AddDays(-$Days)
$macros = [ordered]@{
  '{TimeRange:start}' = $start.ToString('yyyy-MM-ddTHH:mm:ssZ')
  '{TimeRange:end}'   = $end.ToString('yyyy-MM-ddTHH:mm:ssZ')
  '{TimeRange:grain}' = '1d'
  '{TimeRange}'       = "> ago(${Days}d)"
  '{Severity}'        = "'*'"
  '{Scope}'           = "'*'"
  '{Users}'           = "'*'"
  '{SelectedRole}'    = '*'
  '{SelectedUser}'    = '*'
  '{CriticalRoles}'   = $defaults['CriticalRoles']
  '{HighRoles}'       = $defaults['HighRoles']
  '{HomeCountry}'     = ''
}
function Resolve-Macros([string] $q) { foreach ($k in $macros.Keys) { $q = $q.Replace($k, $macros[$k]) }; $q }

$queries = @()
foreach ($p in $paramsItem.content.parameters) { if ($p.query -and $p.queryType -eq 0) { $queries += [pscustomobject]@{ Name = "parameter $($p.name)"; Query = Resolve-Macros $p.query } } }
foreach ($i in $wb.items) { if ($i.type -eq 3) { $queries += [pscustomobject]@{ Name = $i.name; Query = Resolve-Macros $i.content.query } } }

$unresolved = $queries | Where-Object { $_.Query -match '\{[A-Za-z]+(:[a-z]+)?\}' }
if ($unresolved) { Write-Error "Unresolved parameter macros in: $($unresolved.Name -join ', ')" }

# --- Offline analysis with Kusto.Language -------------------------------------
if (-not $KustoLanguagePath) {
  $dir = Join-Path ([IO.Path]::GetTempPath()) 'kusto-language'
  $KustoLanguagePath = Join-Path $dir 'lib/net6.0/Kusto.Language.dll'
  if (-not (Test-Path $KustoLanguagePath)) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $zip = Join-Path $dir 'kusto-language.zip'
    Write-Host 'Downloading Microsoft.Azure.Kusto.Language from NuGet...'
    Invoke-WebRequest -Uri 'https://www.nuget.org/api/v2/package/Microsoft.Azure.Kusto.Language/' -OutFile $zip
    Expand-Archive -Path $zip -DestinationPath $dir -Force
  }
}
Add-Type -Path $KustoLanguagePath

$auditLogs  = [Kusto.Language.Symbols.TableSymbol]::new('AuditLogs',
  '(TimeGenerated: datetime, LoggedByService: string, OperationName: string, Result: string, Category: string, TargetResources: dynamic, AdditionalDetails: dynamic, InitiatedBy: dynamic, CorrelationId: string, Id: string)')
$signinLogs = [Kusto.Language.Symbols.TableSymbol]::new('SigninLogs',
  '(TimeGenerated: datetime, IPAddress: string, UserPrincipalName: string, LocationDetails: dynamic, Location: string, AppDisplayName: string)')
$db      = [Kusto.Language.Symbols.DatabaseSymbol]::new('LogAnalytics', [Kusto.Language.Symbols.Symbol[]]@($auditLogs, $signinLogs))
$globals = [Kusto.Language.GlobalState]::Default.WithDatabase($db)

$failed = 0
Write-Host "`nOffline analysis (Kusto.Language $([Reflection.AssemblyName]::GetAssemblyName($KustoLanguagePath).Version))"
foreach ($q in $queries) {
  $code  = [Kusto.Language.KustoCode]::ParseAndAnalyze($q.Query, $globals)
  $diags = @($code.GetDiagnostics() | Where-Object { $_.Severity -eq 'Error' })
  if ($diags.Count -eq 0) { Write-Host ("  OK    {0}" -f $q.Name) }
  else {
    $failed++
    Write-Host ("  FAIL  {0}" -f $q.Name) -ForegroundColor Red
    foreach ($d in $diags) {
      $line = ($q.Query.Substring(0, [Math]::Min($d.Start, $q.Query.Length)) -split "`n").Count
      Write-Host ("        line {0}: {1}" -f $line, $d.Message) -ForegroundColor Red
    }
  }
}

# --- Live run -------------------------------------------------------------------
if ($WorkspaceId) {
  Write-Host "`nLive run against workspace $WorkspaceId (last $Days days)"
  foreach ($q in $queries) {
    $tmp = New-TemporaryFile
    Set-Content -Path $tmp -Value $q.Query -Encoding utf8
    $out = az monitor log-analytics query --workspace $WorkspaceId --analytics-query "@$tmp" -o json 2>&1
    Remove-Item $tmp -Force
    if ($LASTEXITCODE -ne 0) { $failed++; Write-Host ("  FAIL  {0}: {1}" -f $q.Name, ($out -join ' ')) -ForegroundColor Red }
    else { $rows = ($out | ConvertFrom-Json).Count; Write-Host ("  OK    {0,-24} {1} rows" -f $q.Name, $rows) }
  }
}

if ($failed -gt 0) { Write-Host "`n$failed query check(s) failed." -ForegroundColor Red; exit 1 }
Write-Host "`nAll $($queries.Count) queries passed."
