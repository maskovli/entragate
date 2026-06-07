#requires -Version 7.0
#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Register (or reuse) a single-tenant Entra app registration for connecting the Claude Code CLI to the
  Microsoft MCP Server for Enterprise, and grant it the least-privilege read-only MCP scopes.

.DESCRIPTION
  Microsoft Entra ID does not support OAuth Dynamic Client Registration (DCR), so the Claude Code CLI
  needs a PRE-REGISTERED app with a fixed loopback redirect URI. This script collapses steps 1-2 of the
  Claude Code connection (see docs/entra-mcp-enterprise-setup.md, section 3c) into one command:

    1. Creates/reuses a single-tenant WEB app registration with redirect
       http://localhost:<port>/callback, creates its service principal (needed for sign-in), and
       (optionally) issues a client secret.
    2. Grants the four-domain least-privilege READ-ONLY MCP scope set to that app
       (additive - mirrors Enable-EntraMcpEnterprise.ps1).

  It then prints the exact 'claude mcp add' command to run.

  The client secret is a control-plane (Tier-0) credential: it is shown ONCE. Store it in Key Vault /
  your password manager immediately and never commit it. Prefer a short lifetime and rotation.

.PARAMETER TenantId
  Verified domain (e.g. spirhed.onmicrosoft.com) or tenant GUID. Optional.

.PARAMETER DisplayName
  App registration display name. Default 'EntraGate MCP Client (Claude Code)'.

.PARAMETER RedirectPort
  Loopback port for the OAuth callback. Default 8080 -> redirect http://localhost:8080/callback.
  Must match the --callback-port you pass to 'claude mcp add'.

.PARAMETER Domain
  Which oversight domain(s) to grant: UsersGroupsGuests, PrivilegedAccess, ConditionalAccessRisk,
  Applications, or All (default). Mirrors Enable-EntraMcpEnterprise.ps1.

.PARAMETER Scopes
  Explicit list of MCP scopes to grant, overriding -Domain.

.PARAMETER NoSecret
  Do not create a client secret (use when you want to test a public/PKCE client instead). Note:
  Microsoft's guidance for custom connectors to this server points to a confidential (Web) client.

.PARAMETER SecretValidMonths
  Client secret lifetime in months. Default 12.

.PARAMETER SkipGrant
  Only register the app (skip the MCP scope grant). Grant later with
  Enable-EntraMcpEnterprise.ps1 -ClientAppId <appId>.

.EXAMPLE
  pwsh -NoProfile
  ./Register-EntraMcpClientApp.ps1 -WhatIf
  Dry run: shows what would be created/granted without changing the tenant.

.EXAMPLE
  ./Register-EntraMcpClientApp.ps1
  Registers the app + secret, grants the full read-only set, prints the 'claude mcp add' command.

.NOTES
  Name       : Register-EntraMcpClientApp.ps1
  Project    : EntraGate
  Repository : https://github.com/maskovli/entragate
  Author     : Marius A. Skovli
  Created    : 2026-06-05
  Modified   : 2026-06-05
  Version    : 1.0.0
  Requires   : PowerShell 7.2+, Microsoft.Entra.Beta 1.3.0+
  License    : MIT (see LICENSE)

  Run in a CLEAN session: pwsh -NoProfile  (Microsoft.Entra and the Microsoft.Graph SDK conflict).
  Requires Microsoft.Entra.Beta 1.3.0+. Role: Application Administrator or Cloud Application Administrator.
  Admin scopes used: Application.ReadWrite.All, Directory.Read.All, DelegatedPermissionGrant.ReadWrite.All
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
  [string]$TenantId,
  [ValidateNotNullOrEmpty()][string]$DisplayName = 'EntraGate MCP Client (Claude Code)',
  [ValidateRange(1024, 65535)][int]$RedirectPort = 8080,
  [ValidateSet('UsersGroupsGuests', 'PrivilegedAccess', 'ConditionalAccessRisk', 'Applications', 'All')][string[]]$Domain = @('All'),
  [string[]]$Scopes,
  [switch]$NoSecret,
  [ValidateRange(1, 24)][int]$SecretValidMonths = 12,
  [switch]$SkipGrant
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$McpServerAppId = 'e8c77dc2-69b3-43f4-bc51-3213c9d915b4'
$McpEndpoint = 'https://mcp.svc.cloud.microsoft/enterprise'
$EntraBetaMin = [version]'1.3.0'
$RequiredAdminScopes = @('Application.ReadWrite.All', 'Directory.Read.All', 'DelegatedPermissionGrant.ReadWrite.All')

# Least-privilege MCP scopes per oversight domain (all read-only). Mirrors Enable-EntraMcpEnterprise.ps1.
$ScopesByDomain = [ordered]@{
  UsersGroupsGuests     = @('MCP.User.Read.All', 'MCP.Group.Read.All', 'MCP.GroupMember.Read.All', 'MCP.AuditLog.Read.All')
  PrivilegedAccess      = @('MCP.RoleManagement.Read.Directory', 'MCP.RoleAssignmentSchedule.Read.Directory', 'MCP.RoleEligibilitySchedule.Read.Directory')
  ConditionalAccessRisk = @('MCP.Policy.Read.ConditionalAccess', 'MCP.IdentityRiskyUser.Read.All', 'MCP.IdentityRiskEvent.Read.All', 'MCP.IdentityRiskyServicePrincipal.Read.All')
  Applications          = @('MCP.Application.Read.All', 'MCP.DelegatedPermissionGrant.Read.All')
}

# ---------------- Helpers ----------------
function Assert-CleanSession {
  # The real conflict is an OLDER Microsoft.Graph.Authentication already loaded than the 2.37.0 that
  # Microsoft.Entra.Beta 1.3.0 needs. Microsoft.Graph.BETA.* modules are Entra.Beta's own dependencies
  # and load with it - they are NOT a conflict, so we must not flag them (doing so broke re-runs).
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
    $missing = if ($ctx.Scopes) { $RequiredAdminScopes | Where-Object { $ctx.Scopes -notcontains $_ } } else { $RequiredAdminScopes }
    Write-Host ("Entra session: {0} / {1}" -f $ctx.Account, $ctx.TenantId) -ForegroundColor DarkGray
    if (-not $missing -or @($missing).Count -eq 0) { $needConnect = $false }
    else { Write-Host ("Missing admin scopes: {0}" -f ($missing -join ', ')) -ForegroundColor Yellow }
  }
  if ($needConnect) {
    $connect = @{ Scopes = $RequiredAdminScopes }
    if ($TenantId) { $connect.TenantId = $TenantId }
    Write-Host "Connecting to Microsoft Entra (Application / Cloud Application Administrator)..." -ForegroundColor Yellow
    Connect-Entra @connect | Out-Null
  }
}

function Resolve-RequestedScopes {
  if ($Scopes) { return @($Scopes | Select-Object -Unique) }
  $selected = if ($Domain -contains 'All') { @($ScopesByDomain.Keys) } else { @($Domain) }
  $out = foreach ($d in $selected) { $ScopesByDomain[$d] }
  return @($out | Select-Object -Unique)
}

# ---------------- MAIN ----------------
Write-Host ""
Write-Host "=== Register Entra app for Claude Code -> MCP Server for Enterprise ===" -ForegroundColor Cyan
if ($WhatIfPreference) { Write-Host "WhatIf mode: no changes will be made." -ForegroundColor Yellow }

Assert-CleanSession
Import-EntraBeta
Ensure-EntraConnection

$redirectUri = "http://localhost:$RedirectPort/callback"
$nameFilter = $DisplayName.Replace("'", "''")

# 1. Create or reuse the app registration ------------------------------------------------
$app = Get-EntraBetaApplication -Filter "displayName eq '$nameFilter'" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($app) {
  Write-Host ("App exists: {0} (appId {1})" -f $app.DisplayName, $app.AppId) -ForegroundColor DarkGray
  $existing = @(); if ($app.Web -and $app.Web.RedirectUris) { $existing = @($app.Web.RedirectUris) }
  if ($existing -notcontains $redirectUri) {
    if ($PSCmdlet.ShouldProcess($app.DisplayName, "Add redirect URI $redirectUri")) {
      Set-EntraBetaApplication -ApplicationId $app.Id -Web @{ RedirectUris = @($existing + $redirectUri | Select-Object -Unique) }
      Write-Host ("Added redirect URI: {0}" -f $redirectUri) -ForegroundColor Green
    }
  }
  else { Write-Host ("Redirect URI already present: {0}" -f $redirectUri) -ForegroundColor DarkGray }
}
elseif ($PSCmdlet.ShouldProcess($DisplayName, "Create single-tenant Web app registration")) {
  $app = New-EntraBetaApplication -DisplayName $DisplayName -SignInAudience 'AzureADMyOrg' -Web @{ RedirectUris = @($redirectUri) }
  Write-Host ("Created app: {0} (appId {1})" -f $app.DisplayName, $app.AppId) -ForegroundColor Green
}

if (-not $app) { Write-Host "WhatIf: would create the app, service principal, secret and grant. Stopping." -ForegroundColor DarkGray; return }

# 2. Ensure the service principal exists -------------------------------------------------
$sp = Get-EntraBetaServicePrincipal -Filter "appId eq '$($app.AppId)'" -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $sp) {
  if ($PSCmdlet.ShouldProcess($app.AppId, "Create service principal")) {
    $sp = New-EntraBetaServicePrincipal -AppId $app.AppId -AccountEnabled $true
    Write-Host ("Created service principal: {0}" -f $sp.Id) -ForegroundColor Green
  }
}
else { Write-Host ("Service principal exists: {0}" -f $sp.Id) -ForegroundColor DarkGray }

# 3. Client secret (shown once) ----------------------------------------------------------
$secret = $null
if (-not $NoSecret) {
  if ($PSCmdlet.ShouldProcess($app.DisplayName, "Create client secret (valid $SecretValidMonths month(s))")) {
    # Microsoft.Open.MSGraph.Model.PasswordCredential has no DisplayName property; set EndDateTime only.
    $cred = @{ EndDateTime = (Get-Date).AddMonths($SecretValidMonths) }
    $pw = New-EntraBetaApplicationPassword -ApplicationId $app.Id -PasswordCredential $cred
    $secret = if ($pw.PSObject.Properties.Name -contains 'SecretText') { $pw.SecretText } else { $null }
  }
}

# 4. Grant least-privilege MCP scopes ----------------------------------------------------
$granted = @()
if (-not $SkipGrant) {
  $grantScopes = Resolve-RequestedScopes
  Write-Host ("Granting {0} read-only MCP scope(s) to the app..." -f $grantScopes.Count) -ForegroundColor Yellow
  if ($PSCmdlet.ShouldProcess($McpEndpoint, "Grant $($grantScopes.Count) MCP scope(s) to $($app.AppId)")) {
    $grant = Grant-EntraBetaMCPServerPermission -ApplicationId $app.AppId -Scopes $grantScopes
    if ($grant -and $grant.Scope) { $granted = @($grant.Scope -split ' ' | Where-Object { $_ } | Sort-Object) }
  }
}

# ---------------- Summary ----------------
Write-Host ""
Write-Host "=== Summary ===" -ForegroundColor Cyan
Write-Host ("Application (client) ID : {0}" -f $app.AppId)
Write-Host ("Object ID               : {0}" -f $app.Id)
Write-Host ("Tenant                  : {0}" -f (Get-EntraContext).TenantId)
Write-Host ("Redirect URI            : {0}" -f $redirectUri)
if ($granted.Count -gt 0) {
  Write-Host ("Granted scopes          : {0}" -f $granted.Count) -ForegroundColor Green
  $granted | ForEach-Object { Write-Host ("  - {0}" -f $_) -ForegroundColor DarkGray }
}

if ($secret) {
  Write-Host ""
  Write-Host "CLIENT SECRET (shown once - store in Key Vault / 1Password NOW, then it's gone):" -ForegroundColor Yellow
  Write-Host ("  {0}" -f $secret) -ForegroundColor White
  Write-Host ("  Expires: {0:yyyy-MM-dd}" -f (Get-Date).AddMonths($SecretValidMonths)) -ForegroundColor DarkGray
}
elseif (-not $NoSecret -and -not $WhatIfPreference) {
  Write-Host "Note: secret object returned no SecretText - create one in the portal (Certificates & secrets) if needed." -ForegroundColor Yellow
}

# ---------------- Next steps ----------------
Write-Host ""
Write-Host "=== Connect Claude Code ===" -ForegroundColor Cyan
$secretFlag = if ($NoSecret) { '' } else { ' --client-secret' }
Write-Host ("  claude mcp add --transport http entra-enterprise {0} --client-id {1} --callback-port {2}{3}" -f $McpEndpoint, $app.AppId, $RedirectPort, $secretFlag)
if (-not $NoSecret) { Write-Host "  (paste the secret above when prompted, or set `$env:MCP_CLIENT_SECRET first)" -ForegroundColor DarkGray }
Write-Host "  Then run  /mcp  in Claude Code to sign in, and START A NEW SESSION so the tools load." -ForegroundColor DarkGray
Write-Host "  Verify the grant any time with:  ./Get-EntraMcpClientGrants.ps1 -ClientName '$DisplayName'" -ForegroundColor DarkGray
Write-Host ""
