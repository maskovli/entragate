#requires -Version 7.0
#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Audit which MCP clients can reach the Microsoft MCP Server for Enterprise, and the exact
  delegated scopes granted to each (tenant-wide governance report). Read-only.

.DESCRIPTION
  Lists every OAuth2 permission grant whose RESOURCE is the Microsoft MCP Server for Enterprise
  (appId e8c77dc2-69b3-43f4-bc51-3213c9d915b4), resolves the client service principal behind each
  grant, and reports the granted MCP scopes. Use this to:
    - confirm only approved clients (VS Code, Claude, your custom app) hold a grant
    - detect scope creep / over-permissioned clients (e.g. a client granted "all" MCP scopes)
    - produce an auditable snapshot (optional CSV) for change control

  Connects with read-only admin scopes only (Directory.Read.All, DelegatedPermissionGrant.Read.All) -
  this audit tool never requests write permissions.

.PARAMETER TenantId
  Verified domain (e.g. spirhed.onmicrosoft.com) or tenant GUID. Optional.

.PARAMETER ClientName
  Optional filter: only report clients whose display name matches this (wildcards allowed),
  e.g. 'Visual Studio Code', '*Claude*'.

.PARAMETER BroadGrantThreshold
  A client holding at least this many scopes is flagged for review. Default 14 (one more than the
  four-domain least-privilege baseline of 13).

.PARAMETER ExportCsv
  Also write a timestamped CSV snapshot to -OutputDir.

.PARAMETER OutputDir
  Directory for the CSV snapshot. Default current dir.

.PARAMETER PassThru
  Emit the report objects to the pipeline (in addition to the console table).

.EXAMPLE
  pwsh -NoProfile
  ./Get-EntraMcpClientGrants.ps1
  Console report of every MCP client and its granted scopes.

.EXAMPLE
  ./Get-EntraMcpClientGrants.ps1 -ClientName '*Claude*' -ExportCsv
  Report only Claude clients and write a CSV snapshot.

.NOTES
  Name       : Get-EntraMcpClientGrants.ps1
  Project    : EntraGate
  Repository : https://github.com/maskovli/entragate
  Author     : Marius A. Skovli
  Created    : 2026-06-05
  Modified   : 2026-06-05
  Version    : 1.0.0
  Requires   : PowerShell 7.2+, Microsoft.Entra.Beta 1.3.0+
  License    : MIT (see LICENSE)

  Run in a CLEAN PowerShell session: pwsh -NoProfile (Microsoft.Entra and the Microsoft.Graph SDK
  cannot coexist in one session - see Enable-EntraMcpEnterprise.ps1 / the runbook).
  Requires Microsoft.Entra.Beta 1.3.0+. Admin role: Application/Cloud Application Administrator,
  Privileged Role Administrator, or any role able to read service principals and permission grants.
#>

[CmdletBinding()]
param(
  [string]$TenantId,
  [string]$ClientName,
  [ValidateRange(1, 41)][int]$BroadGrantThreshold = 14,
  [switch]$ExportCsv,
  [ValidateNotNullOrEmpty()][string]$OutputDir = '.',
  [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$McpServerAppId = 'e8c77dc2-69b3-43f4-bc51-3213c9d915b4'
$EntraBetaMin = [version]'1.3.0'
$ReadScopes = @('Directory.Read.All', 'DelegatedPermissionGrant.Read.All')

# ---------------- Helpers ----------------
function Assert-CleanSession {
  # The real conflict is an OLDER Microsoft.Graph.Authentication already loaded than the 2.37.0 that
  # Microsoft.Entra.Beta 1.3.0 needs. Microsoft.Graph.BETA.* modules are Entra.Beta's own dependencies
  # and load with it - they are NOT a conflict, so we must not flag them.
  $needAuth = [version]'2.37.0'
  $auth = Get-Module Microsoft.Graph.Authentication | Sort-Object Version -Descending | Select-Object -First 1
  if (($auth -and $auth.Version -lt $needAuth) -or (Get-Module EntraGate)) {
    $why = if (Get-Module EntraGate) { 'EntraGate is loaded (it pulls the Microsoft.Graph SDK)' }
    else { "Microsoft.Graph.Authentication v$($auth.Version) is loaded (need $needAuth+)" }
    throw "Conflicting module in this session: $why. Start a clean 'pwsh -NoProfile' session and run this script there; do not load EntraGate or the Microsoft.Graph SDK in it."
  }
}

function Import-EntraBeta {
  if (-not (Get-Module -ListAvailable Microsoft.Entra.Beta | Where-Object { $_.Version -ge $EntraBetaMin })) {
    Write-Host "Installing Microsoft.Entra.Beta (CurrentUser)..." -ForegroundColor Yellow
    Install-Module Microsoft.Entra.Beta -Scope CurrentUser -Force -AllowClobber -MinimumVersion $EntraBetaMin -ErrorAction Stop
  }
  try { Import-Module Microsoft.Entra.Beta -MinimumVersion $EntraBetaMin -ErrorAction Stop }
  catch {
    if ($_.Exception.Message -match 'Microsoft\.Graph\.Authentication|already loaded') {
      throw "Assembly conflict importing Microsoft.Entra.Beta. Use a clean 'pwsh -NoProfile' session.`nOriginal: $($_.Exception.Message)"
    }
    throw
  }
}

function Ensure-EntraConnection {
  $ctx = Get-EntraContext -ErrorAction SilentlyContinue
  $needConnect = $true
  if ($ctx -and $ctx.Account) {
    $missing = if ($ctx.Scopes) { $ReadScopes | Where-Object { $ctx.Scopes -notcontains $_ } } else { $ReadScopes }
    if (-not $missing -or @($missing).Count -eq 0) {
      Write-Host ("Using Entra session: {0} / {1}" -f $ctx.Account, $ctx.TenantId) -ForegroundColor DarkGray
      $needConnect = $false
    }
  }
  if ($needConnect) {
    $connect = @{ Scopes = $ReadScopes }
    if ($TenantId) { $connect.TenantId = $TenantId }
    Write-Host "Connecting to Microsoft Entra (read-only)..." -ForegroundColor Yellow
    Connect-Entra @connect | Out-Null
  }
}

function Resolve-OutputDir([string]$Path) {
  try { return (Resolve-Path -Path $Path -ErrorAction Stop).Path }
  catch { New-Item -ItemType Directory -Path $Path -Force | Out-Null; return (Resolve-Path -Path $Path).Path }
}

# ---------------- MAIN ----------------
Write-Host ""
Write-Host "=== Microsoft MCP Server for Enterprise - client grant audit ===" -ForegroundColor Cyan

Assert-CleanSession
Import-EntraBeta
Ensure-EntraConnection

$server = Get-EntraBetaServicePrincipal -Filter "appId eq '$McpServerAppId'" -ErrorAction SilentlyContinue
if (-not $server) {
  Write-Host "The MCP Server for Enterprise is not provisioned in this tenant (no service principal found)." -ForegroundColor Yellow
  Write-Host "Run Enable-EntraMcpEnterprise.ps1 first." -ForegroundColor DarkGray
  return
}
Write-Host ("Server SP : {0} ({1})" -f $server.DisplayName, $server.Id) -ForegroundColor DarkGray

# All delegated grants where the MCP Server is the RESOURCE (mirrors Microsoft's Scenario 3 audit).
$grants = @(Get-EntraBetaOAuth2PermissionGrant -All | Where-Object { $_.ResourceId -eq $server.Id })

$spCache = @{}
function Get-ClientSp([string]$Id) {
  if (-not $spCache.ContainsKey($Id)) {
    $spCache[$Id] = try { Get-EntraBetaServicePrincipal -ServicePrincipalId $Id -ErrorAction Stop } catch { $null }
  }
  return $spCache[$Id]
}

$report = foreach ($g in $grants) {
  $sp = Get-ClientSp $g.ClientId
  $scopeList = @(($g.Scope ?? '') -split ' ' | Where-Object { $_ } | Sort-Object)
  [pscustomobject]@{
    ClientName  = if ($sp) { $sp.DisplayName } else { '(unknown SP)' }
    ClientAppId = if ($sp) { $sp.AppId } else { $null }
    ConsentType = $g.ConsentType
    ScopeCount  = $scopeList.Count
    Broad       = $scopeList.Count -ge $BroadGrantThreshold
    Scopes      = ($scopeList -join ' ')
    GrantId     = $g.Id
    ClientSpId  = $g.ClientId
  }
}

if ($ClientName) { $report = @($report | Where-Object { $_.ClientName -like $ClientName }) }
$report = @($report | Sort-Object ClientName)

if ($report.Count -eq 0) {
  Write-Host ""
  Write-Host "No MCP client grants found$(if ($ClientName) { " matching '$ClientName'" })." -ForegroundColor Yellow
  return
}

# ---------------- Console report ----------------
Write-Host ""
Write-Host ("{0} MCP client grant(s) found:" -f $report.Count) -ForegroundColor Cyan
foreach ($r in $report) {
  $colour = if ($r.Broad) { 'Yellow' } else { 'Green' }
  Write-Host ""
  Write-Host ("  {0}  [{1} scope(s)]{2}" -f $r.ClientName, $r.ScopeCount, $(if ($r.Broad) { ' - REVIEW: broad grant' } else { '' })) -ForegroundColor $colour
  Write-Host ("    AppId : {0}   Consent: {1}" -f $r.ClientAppId, $r.ConsentType) -ForegroundColor DarkGray
  if ($r.ScopeCount -gt 0) {
    ($r.Scopes -split ' ') | ForEach-Object { Write-Host ("      - {0}" -f $_) -ForegroundColor DarkGray }
  }
}

$broad = @($report | Where-Object Broad)
if ($broad.Count -gt 0) {
  Write-Host ""
  Write-Host ("WARNING: {0} client(s) hold >= {1} scopes - confirm they need that breadth (least privilege)." -f $broad.Count, $BroadGrantThreshold) -ForegroundColor Yellow
  Write-Host "Trim with: Revoke-EntraBetaMCPServerPermission -ApplicationName '<client>' -Scopes <scope1>,<scope2>" -ForegroundColor DarkGray
}

# ---------------- Optional CSV snapshot ----------------
if ($ExportCsv) {
  $outDir = Resolve-OutputDir $OutputDir
  $ts = (Get-Date).ToString('yyyyMMdd-HHmmss')
  $path = Join-Path $outDir ("McpClientGrants_{0}.csv" -f $ts)
  $report | Select-Object ClientName, ClientAppId, ConsentType, ScopeCount, Broad, Scopes, GrantId |
    Export-Csv -NoTypeInformation -Encoding UTF8 -Path $path
  Write-Host ""
  Write-Host ("CSV snapshot: {0}" -f $path) -ForegroundColor Green
}

if ($PassThru) { $report }
