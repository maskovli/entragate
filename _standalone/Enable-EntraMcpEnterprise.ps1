#requires -Version 7.0
#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Enable the Microsoft MCP Server for Enterprise (read-only Entra oversight) and grant a
  least-privilege MCP scope set to a chosen MCP client (VS Code, Claude, or a custom app).

.DESCRIPTION
  The Microsoft MCP Server for Enterprise (public preview) exposes READ-ONLY Microsoft Entra
  data to MCP clients over DELEGATED permissions only - every call runs as the signed-in
  administrator and honours their roles, scopes and Conditional Access. App-only is not supported.
    Overview : https://learn.microsoft.com/graph/mcp-server/overview
    Setup    : https://learn.microsoft.com/graph/mcp-server/get-started

  What this script does:
    - Guards against the Microsoft.Graph SDK <-> Microsoft.Entra assembly conflict (see .NOTES)
    - Ensures Microsoft.Entra.Beta is installed and imported with the correct dependency chain
    - Connects with the minimum admin scopes needed to register the server and consent
    - Provisions the MCP Server service principal in your tenant (idempotent - first grant does it)
    - Grants ONLY the least-privilege MCP scopes for the four oversight domains below
      (additive - existing scopes on the client are preserved) and prints an audit summary

  Oversight domains and their least-privilege scopes (all read-only):
    UsersGroupsGuests      MCP.User.Read.All, MCP.Group.Read.All, MCP.GroupMember.Read.All,
                           MCP.AuditLog.Read.All
    PrivilegedAccess       MCP.RoleManagement.Read.Directory, MCP.RoleAssignmentSchedule.Read.Directory,
                           MCP.RoleEligibilitySchedule.Read.Directory      (PIM needs Entra ID P2 / ID Governance)
    ConditionalAccessRisk  MCP.Policy.Read.ConditionalAccess, MCP.IdentityRiskyUser.Read.All,
                           MCP.IdentityRiskEvent.Read.All, MCP.IdentityRiskyServicePrincipal.Read.All  (CA=P1, risk=P2)
    Applications           MCP.Application.Read.All, MCP.DelegatedPermissionGrant.Read.All

  What it deliberately does NOT do:
    - It does not connect the MCP client itself (per-client step - see the runbook)
    - It does not grant write scopes (the server is read-only by design)
    - It does not grant "all" MCP permissions (run the cmdlet without -Scopes for that)

.PARAMETER TenantId
  Verified domain (e.g. spirhed.onmicrosoft.com) or tenant GUID. Optional.

.PARAMETER ClientName
  Predefined MCP client to grant scopes to: VisualStudioCode, VisualStudio, ChatGPT, or Claude.
  Default 'VisualStudioCode' (the easiest client to smoke-test the server with).

.PARAMETER ClientAppId
  Application (client) ID of a CUSTOM app registration to grant scopes to instead of a predefined
  client - e.g. an app you registered for the Claude Code CLI with an http://localhost:<port>/callback
  redirect URI. When supplied, -ClientName is ignored.

.PARAMETER Domain
  Which oversight domain(s) to grant: UsersGroupsGuests, PrivilegedAccess, ConditionalAccessRisk,
  Applications, or All (default).

.PARAMETER Scopes
  Explicit list of MCP scopes to grant, overriding -Domain. Use to fine-tune least privilege.

.PARAMETER SkipServerProvisioning
  Reserved: the grant itself provisions the server SP, so this is informational only and kept for
  forward compatibility / readability of intent.

.EXAMPLE
  pwsh -NoProfile
  ./Enable-EntraMcpEnterprise.ps1 -WhatIf
  Dry run in a clean session: shows what would be granted to VS Code without changing the tenant.

.EXAMPLE
  ./Enable-EntraMcpEnterprise.ps1 -ClientName VisualStudioCode
  Provisions the server and grants the full four-domain least-privilege set to VS Code, so you can
  validate the server in Copilot Agent mode ("How many users are in my tenant?").

.EXAMPLE
  ./Enable-EntraMcpEnterprise.ps1 -ClientName Claude -Domain UsersGroupsGuests,Applications
  Grants only the users/groups and application scopes to the predefined Claude client.

.EXAMPLE
  ./Enable-EntraMcpEnterprise.ps1 -ClientAppId 1111aaaa-2222-bbbb-3333-cccccccccccc
  Grants the full set to your own app registration (e.g. for the Claude Code CLI).

.NOTES
  Name       : Enable-EntraMcpEnterprise.ps1
  Project    : EntraGate
  Repository : https://github.com/maskovli/entragate
  Author     : Marius A. Skovli
  Created    : 2026-06-05
  Modified   : 2026-06-05
  Version    : 1.0.0
  Requires   : PowerShell 7.2+, Microsoft.Entra.Beta 1.3.0+
  License    : MIT (see LICENSE)

  Run in a CLEAN PowerShell session:  pwsh -NoProfile
  Microsoft.Entra (Entra PowerShell) and the Microsoft.Graph SDK both bundle DIFFERENT versions of
  Microsoft.Graph.Authentication and cannot coexist in one session. Do NOT import EntraGate or run any
  Connect-MgGraph / Get-Mg* command in the session where you run this script.

  Requires Microsoft.Entra.Beta 1.3.0+:
    Install-Module Microsoft.Entra.Beta -Scope CurrentUser -Force
  Admin role: Application Administrator or Cloud Application Administrator (to register + consent).
  Admin scopes used: Application.ReadWrite.All, Directory.Read.All, DelegatedPermissionGrant.ReadWrite.All
  Server appId: e8c77dc2-69b3-43f4-bc51-3213c9d915b4   Endpoint: https://mcp.svc.cloud.microsoft/enterprise
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
  [string]$TenantId,
  [ValidateSet('VisualStudioCode', 'VisualStudio', 'ChatGPT', 'Claude')][string]$ClientName = 'VisualStudioCode',
  [ValidatePattern('^[0-9a-fA-F-]{36}$')][string]$ClientAppId,
  [ValidateSet('UsersGroupsGuests', 'PrivilegedAccess', 'ConditionalAccessRisk', 'Applications', 'All')][string[]]$Domain = @('All'),
  [string[]]$Scopes,
  [switch]$SkipServerProvisioning
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$McpServerAppId = 'e8c77dc2-69b3-43f4-bc51-3213c9d915b4'
$McpEndpoint = 'https://mcp.svc.cloud.microsoft/enterprise'
$EntraBetaMin = [version]'1.3.0'
$RequiredAdminScopes = @('Application.ReadWrite.All', 'Directory.Read.All', 'DelegatedPermissionGrant.ReadWrite.All')

# Least-privilege MCP scopes per oversight domain (all read-only). See .DESCRIPTION for licensing.
$ScopesByDomain = [ordered]@{
  UsersGroupsGuests     = @('MCP.User.Read.All', 'MCP.Group.Read.All', 'MCP.GroupMember.Read.All', 'MCP.AuditLog.Read.All')
  PrivilegedAccess      = @('MCP.RoleManagement.Read.Directory', 'MCP.RoleAssignmentSchedule.Read.Directory', 'MCP.RoleEligibilitySchedule.Read.Directory')
  ConditionalAccessRisk = @('MCP.Policy.Read.ConditionalAccess', 'MCP.IdentityRiskyUser.Read.All', 'MCP.IdentityRiskEvent.Read.All', 'MCP.IdentityRiskyServicePrincipal.Read.All')
  Applications          = @('MCP.Application.Read.All', 'MCP.DelegatedPermissionGrant.Read.All')
}

# ---------------- Helpers ----------------
function Assert-CleanSession {
  # The real conflict is an OLDER Microsoft.Graph.Authentication already loaded than the 2.37.0 that
  # Microsoft.Entra.Beta 1.3.0 needs (.NET can't load two versions of one strong-named assembly).
  # NOTE: Microsoft.Graph.BETA.* modules are Entra.Beta's own dependencies and load with it - they are
  # NOT a conflict, so we must not flag them (doing so broke re-runs in the same session).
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
  try {
    Import-Module Microsoft.Entra.Beta -MinimumVersion $EntraBetaMin -ErrorAction Stop
  }
  catch {
    if ($_.Exception.Message -match 'Microsoft\.Graph\.Authentication|already loaded') {
      throw "Assembly conflict importing Microsoft.Entra.Beta. Start a clean 'pwsh -NoProfile' session, run this script first, and do not load the Microsoft.Graph SDK or EntraGate in the same session.`nOriginal error: $($_.Exception.Message)"
    }
    throw
  }
}

function Ensure-EntraConnection {
  $ctx = Get-EntraContext -ErrorAction SilentlyContinue
  $needConnect = $true
  if ($ctx -and $ctx.Account) {
    $missing = if ($ctx.Scopes) { $RequiredAdminScopes | Where-Object { $ctx.Scopes -notcontains $_ } } else { $RequiredAdminScopes }
    Write-Host "Existing Microsoft Entra session:" -ForegroundColor Cyan
    Write-Host ("  Account : {0}" -f $ctx.Account)
    Write-Host ("  Tenant  : {0}" -f $ctx.TenantId)
    if ($TenantId -and $TenantId -ne $ctx.TenantId) {
      Write-Host ("Note: requested tenant '{0}' differs from current session." -f $TenantId) -ForegroundColor Yellow
    }
    if (-not $missing -or @($missing).Count -eq 0) { $needConnect = $false }
    else { Write-Host ("Session is missing admin scopes: {0}" -f ($missing -join ', ')) -ForegroundColor Yellow }
  }
  if ($needConnect) {
    $connect = @{ Scopes = $RequiredAdminScopes }
    if ($TenantId) { $connect.TenantId = $TenantId }
    Write-Host "Connecting to Microsoft Entra (sign in as Application / Cloud Application Administrator)..." -ForegroundColor Yellow
    Connect-Entra @connect | Out-Null
  }
  return Get-EntraContext
}

function Resolve-RequestedScopes {
  if ($Scopes) { return @($Scopes | Select-Object -Unique) }
  $selected = if ($Domain -contains 'All') { @($ScopesByDomain.Keys) } else { @($Domain) }
  $out = foreach ($d in $selected) { $ScopesByDomain[$d] }
  return @($out | Select-Object -Unique)
}

# ---------------- MAIN ----------------
Write-Host ""
Write-Host "=== Microsoft MCP Server for Enterprise - enable & grant (read-only) ===" -ForegroundColor Cyan
if ($WhatIfPreference) { Write-Host "WhatIf mode: no changes will be made." -ForegroundColor Yellow }

Assert-CleanSession
Import-EntraBeta
$ctx = Ensure-EntraConnection

$grantScopes = Resolve-RequestedScopes
$target = if ($ClientAppId) { "custom app $ClientAppId" } else { "client '$ClientName'" }

Write-Host ""
Write-Host ("Server   : Microsoft MCP Server for Enterprise ({0})" -f $McpServerAppId) -ForegroundColor Cyan
Write-Host ("Endpoint : {0}" -f $McpEndpoint) -ForegroundColor DarkGray
Write-Host ("Grant to : {0}" -f $target) -ForegroundColor Cyan
Write-Host ("Scopes   : {0} (read-only)" -f $grantScopes.Count) -ForegroundColor Cyan
$grantScopes | ForEach-Object { Write-Host ("  - {0}" -f $_) -ForegroundColor DarkGray }

# Grant-EntraBetaMCPServerPermission provisions the server SP on first call and is additive on scopes.
$grantArgs = @{ Scopes = $grantScopes }
if ($ClientAppId) { $grantArgs.ApplicationId = $ClientAppId } else { $grantArgs.ApplicationName = $ClientName }

$desc = "Grant $($grantScopes.Count) read-only MCP scope(s) to $target"
if ($PSCmdlet.ShouldProcess($McpEndpoint, $desc)) {
  Write-Host ""
  Write-Host "Granting (this also provisions the MCP Server service principal on first run)..." -ForegroundColor Yellow
  try {
    $grant = Grant-EntraBetaMCPServerPermission @grantArgs -ErrorAction Stop
  }
  catch {
    if ($_.Exception.Message -match 'Microsoft\.Graph\.Authentication|already loaded') {
      throw "Assembly conflict. Use a clean 'pwsh -NoProfile' session (see Get-Help -Full / .NOTES).`nOriginal: $($_.Exception.Message)"
    }
    throw
  }

  # ---------------- Audit summary ----------------
  Write-Host ""
  Write-Host "=== Granted (read back from the consent grant) ===" -ForegroundColor Cyan
  $granted = @()
  if ($grant -and $grant.Scope) { $granted = @($grant.Scope -split ' ' | Where-Object { $_ } | Sort-Object) }
  if ($granted.Count -gt 0) {
    $granted | ForEach-Object { Write-Host ("  OK  {0}" -f $_) -ForegroundColor Green }
    $extra = @($granted | Where-Object { $grantScopes -notcontains $_ })
    if ($extra.Count -gt 0) {
      Write-Host ("Note: client already held {0} scope(s) beyond this request (additive grant preserved them)." -f $extra.Count) -ForegroundColor Yellow
    }
  }
  else {
    Write-Host "  (could not read scopes back from the grant object - verify with Get-EntraMcpClientGrants.ps1)" -ForegroundColor Yellow
  }
}
else {
  Write-Host "WhatIf: skipped the grant." -ForegroundColor DarkGray
}

# ---------------- Next steps ----------------
Write-Host ""
Write-Host "=== Next steps ===" -ForegroundColor Cyan
if ($ClientAppId) {
  Write-Host "Connect the Claude Code CLI to the server (Entra has no Dynamic Client Registration, so we pin the app):" -ForegroundColor White
  Write-Host "  1. On the app registration, add redirect URI:  http://localhost:8080/callback  (Web platform)" -ForegroundColor Gray
  Write-Host ("  2. claude mcp add --transport http entra-enterprise {0} --client-id {1} --callback-port 8080" -f $McpEndpoint, $ClientAppId) -ForegroundColor Gray
  Write-Host "  3. Inside Claude Code run  /mcp  and sign in via the browser when prompted." -ForegroundColor Gray
}
elseif ($ClientName -eq 'Claude') {
  Write-Host "The predefined 'Claude' client is the clean path for Claude Desktop / claude.ai connectors." -ForegroundColor White
  Write-Host "For the Claude Code CLI, register your own app + redirect URI and re-run with -ClientAppId (see the runbook)." -ForegroundColor Gray
}
else {
  Write-Host "Validate the server fastest via VS Code Copilot Agent mode:" -ForegroundColor White
  Write-Host "  1. Install the 'Microsoft MCP Server for Enterprise' MCP server in VS Code (see the setup doc link)." -ForegroundColor Gray
  Write-Host "  2. Open Copilot Chat in Agent mode and ask:  'How many users are in my tenant?'" -ForegroundColor Gray
}
Write-Host ""
Write-Host "Audit every MCP client + its granted scopes any time with:  ./Get-EntraMcpClientGrants.ps1" -ForegroundColor DarkGray
Write-Host "Disable the server (kill switch):  Set its servicePrincipal accountEnabled = false (see runbook)." -ForegroundColor DarkGray
Write-Host ""
