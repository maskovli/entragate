#requires -Version 7.0
#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Provision Microsoft Entra ID emergency access ("break glass") accounts to Microsoft best practice.

.DESCRIPTION
  Creates two or more cloud-only emergency access accounts following Microsoft guidance:
    https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access
    https://learn.microsoft.com/security/benchmark/azure/mcsb-v2-privileged-access (PA-5)

  What it does:
    - Creates cloud-only accounts on the tenant's *.onmicrosoft.com initial domain
      (no dependency on federation or a custom/vanity domain)
    - Sets a 32-char random password that never expires (defense-in-depth only)
    - Assigns Global Administrator as PERMANENT ACTIVE (not PIM-eligible), so emergency
      sign-in never depends on PIM activation
    - Adds the accounts to a dedicated Conditional Access exclusion group
      (assigned membership, NOT a dynamic rule)
    - Optionally issues a Temporary Access Pass (TAP) per account to bootstrap
      registration of a phishing-resistant method (passkey / FIDO2 / CBA)
    - Reports the object IDs (for Sentinel/Log Analytics alerting) and lists any
      enabled Conditional Access policy that does NOT yet exclude the group

  What it deliberately does NOT do (do these by hand, see the runbook):
    - It does not register the passkey/FIDO2/CBA method (interactive, per account)
    - It does not edit Conditional Access policies (it only reports gaps)
    - It does not tag the accounts with a tier attribute, so no dynamic "include"
      group can pull them into a policy that would block them

  Idempotent: re-running reconciles role assignment and group membership for
  accounts that already exist.

.PARAMETER TenantId
  Verified domain (e.g. contoso.onmicrosoft.com) or tenant GUID.

.PARAMETER Count
  Number of emergency access accounts to ensure. Default 2 (Microsoft minimum).

.PARAMETER Prefix
  UPN / mailNickname prefix. Accounts are <Prefix>01, <Prefix>02, ... Default 'brkglss'.

.PARAMETER InitialDomain
  Override the *.onmicrosoft.com domain. Auto-detected (isInitial) when omitted.

.PARAMETER ExclusionGroupName
  Display name of the CA exclusion security group. Default 'CA90-Exclude-BreakGlass'.

.PARAMETER IssueTap
  Also issue a Temporary Access Pass per account to bootstrap passkey registration.
  Requires Temporary Access Pass to be enabled in the Authentication methods policy.

.PARAMETER TapLifetimeMinutes
  TAP lifetime in minutes. Default 60.

.PARAMETER WriteSecretReport
  Write generated passwords / TAPs to a file in -OutputDir. OFF by default; when off,
  secrets are shown once in the console only. Any secret file name matches .gitignore
  (*-secret*) — move it into your password manager and delete it immediately.

.PARAMETER OutputDir
  Directory for the (non-secret) object-ID report. Default current dir.

.EXAMPLE
  ./New-EntraBreakGlassAccounts.ps1 -TenantId contoso.onmicrosoft.com -WhatIf
  Dry run: shows exactly what would be created/changed without touching the tenant.

.EXAMPLE
  ./New-EntraBreakGlassAccounts.ps1 -TenantId contoso.onmicrosoft.com -IssueTap
  Creates two break-glass accounts and issues a TAP for each to register a passkey.

.NOTES
  Requires Microsoft.Graph.Authentication:
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force
  Delegated scopes used:
    User.ReadWrite.All, RoleManagement.ReadWrite.Directory, Group.ReadWrite.All,
    UserAuthenticationMethod.ReadWrite.All, Policy.Read.All, Domain.Read.All
  The caller must be Global Administrator or Privileged Role Administrator to assign GA.
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
  [string]  $TenantId,
  [ValidateRange(2, 10)][int]$Count = 2,
  [ValidatePattern('^[a-z0-9]{2,16}$')][string]$Prefix = 'brkglss',
  [string]  $InitialDomain,
  [ValidateNotNullOrEmpty()][string]$ExclusionGroupName = 'CA90-Exclude-BreakGlass',
  [switch]  $IssueTap,
  [ValidateRange(10, 480)][int]$TapLifetimeMinutes = 60,
  [switch]  $WriteSecretReport,
  [ValidateNotNullOrEmpty()][string]$OutputDir = '.'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Well-known Global Administrator roleTemplateId (identical in every tenant)
$GlobalAdminRoleId = '62e90394-69f5-4237-9190-012177145e10'
$GraphBase = 'https://graph.microsoft.com/v1.0'

$RequiredGraphScopes = @(
  'User.ReadWrite.All',
  'RoleManagement.ReadWrite.Directory',
  'Group.ReadWrite.All',
  'UserAuthenticationMethod.ReadWrite.All',
  'Policy.Read.All',
  'Domain.Read.All'
)

# ---------------- Helpers ----------------
function Ensure-Module {
  param([Parameter(Mandatory)][string]$Name, [string]$MinVersion = '0.0.1')
  if (-not (Get-Module -ListAvailable -Name $Name | Where-Object { $_.Version -ge [version]$MinVersion })) {
    Write-Host "Installing module $Name (CurrentUser)..." -ForegroundColor Yellow
    Install-Module $Name -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
  }
  Import-Module $Name -ErrorAction Stop | Out-Null
}

function Ensure-GraphWithScopes {
  Ensure-Module Microsoft.Graph.Authentication -MinVersion '2.15.0'

  $ctx = Get-MgContext -ErrorAction SilentlyContinue
  $needLogin = $true
  if ($ctx -and $ctx.Account) {
    $missing = if ($ctx.Scopes) { $RequiredGraphScopes | Where-Object { $ctx.Scopes -notcontains $_ } } else { $RequiredGraphScopes }
    Write-Host "Existing Microsoft Graph session:" -ForegroundColor Cyan
    Write-Host ("  Account : {0}" -f $ctx.Account)
    Write-Host ("  Tenant  : {0}" -f $ctx.TenantId)
    if ($TenantId -and ($TenantId -ne $ctx.TenantId)) {
      Write-Host ("Note: requested tenant '{0}' differs from current session." -f $TenantId) -ForegroundColor Yellow
    }
    if (-not $missing -or @($missing).Count -eq 0) {
      $ans = Read-Host "Use this session? [Y]es / [S]witch account"
      if ([string]::IsNullOrWhiteSpace($ans) -or $ans -match '^(y|yes)$') { $needLogin = $false }
    }
    else {
      Write-Host ("Session is missing scopes: {0}" -f ($missing -join ', ')) -ForegroundColor Yellow
    }
  }

  if ($needLogin) {
    if (Get-Command Disconnect-MgGraph -ErrorAction SilentlyContinue) { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null }
    $connect = @{ Scopes = $RequiredGraphScopes; NoWelcome = $true }
    if ($TenantId) { $connect.TenantId = $TenantId }
    Write-Host "Connecting to Microsoft Graph (Interactive)..." -ForegroundColor Yellow
    try {
      Connect-MgGraph @connect | Out-Null
    }
    catch {
      Write-Warning ("Interactive failed: {0} -> Device Code..." -f $_.Exception.Message)
      $connect.UseDeviceCode = $true
      Connect-MgGraph @connect | Out-Null
    }
  }
  Invoke-MgGraphRequest -Method GET -Uri "$GraphBase/organization?`$select=id,displayName" -OutputType PSObject -ErrorAction Stop | Out-Null
}

function New-StrongPassword {
  param([ValidateRange(16, 128)][int]$Length = 32)
  # Ambiguous characters (O/0, l/1, I) removed for safe manual transcription.
  $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
  $lower = 'abcdefghijkmnopqrstuvwxyz'
  $digit = '23456789'
  $symbol = '!@#$%^&*()-_=+[]{}?'
  $sets = @($upper, $lower, $digit, $symbol)
  $all = -join $sets

  $chars = [System.Collections.Generic.List[char]]::new()
  foreach ($s in $sets) { $chars.Add($s[[System.Security.Cryptography.RandomNumberGenerator]::GetInt32($s.Length)]) }
  while ($chars.Count -lt $Length) { $chars.Add($all[[System.Security.Cryptography.RandomNumberGenerator]::GetInt32($all.Length)]) }

  # Fisher-Yates shuffle so the guaranteed class characters aren't always in front.
  for ($i = $chars.Count - 1; $i -gt 0; $i--) {
    $j = [System.Security.Cryptography.RandomNumberGenerator]::GetInt32($i + 1)
    ($chars[$i], $chars[$j]) = ($chars[$j], $chars[$i])
  }
  -join $chars
}

function Resolve-OutputDir([string]$Path) {
  try { return (Resolve-Path -Path $Path -ErrorAction Stop).Path }
  catch { New-Item -ItemType Directory -Path $Path -Force | Out-Null; return (Resolve-Path -Path $Path).Path }
}

function Get-InitialDomain {
  if ($InitialDomain) { return $InitialDomain }
  $resp = Invoke-MgGraphRequest -Method GET -Uri "$GraphBase/domains?`$select=id,isInitial" -OutputType PSObject
  $init = @($resp.value | Where-Object { $_.isInitial }) | Select-Object -First 1
  if (-not $init) { throw "Could not auto-detect the *.onmicrosoft.com initial domain. Pass -InitialDomain explicitly." }
  return $init.id
}

function Get-UserByUpn([string]$Upn) {
  try {
    return Invoke-MgGraphRequest -Method GET -OutputType PSObject `
      -Uri ("{0}/users/{1}?`$select=id,userPrincipalName,displayName,accountEnabled" -f $GraphBase, [uri]::EscapeDataString($Upn))
  }
  catch { return $null }
}

function Ensure-ExclusionGroup([string]$Name) {
  $flt = [uri]::EscapeDataString("displayName eq '$Name'")
  $resp = Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri "$GraphBase/groups?`$filter=$flt&`$select=id,displayName"
  $existing = @($resp.value) | Select-Object -First 1
  if ($existing) {
    Write-Host ("Exclusion group exists: {0} ({1})" -f $existing.displayName, $existing.id) -ForegroundColor DarkGray
    return $existing.id
  }
  if (-not $PSCmdlet.ShouldProcess($Name, "Create Conditional Access exclusion security group")) { return $null }
  $body = @{
    displayName     = $Name
    description     = 'Break-glass / emergency access accounts. Excluded from all blocking Conditional Access policies. Assigned membership only.'
    mailEnabled     = $false
    mailNickname    = ($Name -replace '[^a-zA-Z0-9]', '')
    securityEnabled = $true
  } | ConvertTo-Json
  $g = Invoke-MgGraphRequest -Method POST -Uri "$GraphBase/groups" -Body $body -ContentType 'application/json' -OutputType PSObject
  Write-Host ("Created exclusion group: {0} ({1})" -f $Name, $g.id) -ForegroundColor Green
  return $g.id
}

function Test-GroupMember([string]$GroupId, [string]$UserId) {
  $resp = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
    -Uri ("{0}/groups/{1}/members?`$select=id&`$top=999" -f $GraphBase, $GroupId)
  return (@($resp.value).id -contains $UserId)
}

function Add-GroupMember([string]$GroupId, [string]$UserId) {
  if (Test-GroupMember -GroupId $GroupId -UserId $UserId) { return $false }
  if (-not $PSCmdlet.ShouldProcess($UserId, "Add to exclusion group $GroupId")) { return $false }
  $body = @{ '@odata.id' = "$GraphBase/directoryObjects/$UserId" } | ConvertTo-Json
  Invoke-MgGraphRequest -Method POST -Uri "$GraphBase/groups/$GroupId/members/`$ref" -Body $body -ContentType 'application/json' | Out-Null
  return $true
}

function Test-GlobalAdminAssignment([string]$UserId) {
  $flt = [uri]::EscapeDataString("roleDefinitionId eq '$GlobalAdminRoleId' and principalId eq '$UserId'")
  $resp = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
    -Uri "$GraphBase/roleManagement/directory/roleAssignments?`$filter=$flt"
  return (@($resp.value).Count -gt 0)
}

function Add-GlobalAdminAssignment([string]$UserId) {
  if (Test-GlobalAdminAssignment -UserId $UserId) { return $false }
  if (-not $PSCmdlet.ShouldProcess($UserId, "Assign Global Administrator (permanent active)")) { return $false }
  $body = @{
    roleDefinitionId = $GlobalAdminRoleId
    principalId      = $UserId
    directoryScopeId = '/'
  } | ConvertTo-Json
  Invoke-MgGraphRequest -Method POST -Uri "$GraphBase/roleManagement/directory/roleAssignments" -Body $body -ContentType 'application/json' | Out-Null
  return $true
}

function New-BreakGlassUser([string]$Upn, [string]$DisplayName, [string]$Password) {
  if (-not $PSCmdlet.ShouldProcess($Upn, "Create cloud-only emergency access account")) { return $null }
  $body = @{
    accountEnabled    = $true
    displayName       = $DisplayName
    userPrincipalName = $Upn
    mailNickname      = ($Upn.Split('@')[0])
    passwordProfile   = @{
      password                      = $Password
      forceChangePasswordNextSignIn = $false
    }
    passwordPolicies  = 'DisablePasswordExpiration'
  } | ConvertTo-Json -Depth 5
  return Invoke-MgGraphRequest -Method POST -Uri "$GraphBase/users" -Body $body -ContentType 'application/json' -OutputType PSObject
}

function New-Tap([string]$UserId, [int]$Minutes) {
  if (-not $PSCmdlet.ShouldProcess($UserId, "Issue Temporary Access Pass ($Minutes min)")) { return $null }
  $body = @{ lifetimeInMinutes = $Minutes; isUsableOnce = $false } | ConvertTo-Json
  try {
    $tap = Invoke-MgGraphRequest -Method POST -OutputType PSObject -ContentType 'application/json' `
      -Uri "$GraphBase/users/$UserId/authentication/temporaryAccessPassMethods" -Body $body
    return $tap.temporaryAccessPass
  }
  catch {
    Write-Warning ("Could not issue TAP for {0}: {1}" -f $UserId, $_.Exception.Message)
    Write-Warning "Ensure 'Temporary Access Pass' is enabled in Authentication methods policy and targets these accounts."
    return $null
  }
}

function Get-CaPoliciesMissingExclusion([string]$GroupId) {
  $resp = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
    -Uri "$GraphBase/identity/conditionalAccess/policies?`$select=id,displayName,state,conditions"
  $gaps = foreach ($p in @($resp.value)) {
    if ($p.state -eq 'enabledForReportingButNotEnforced') { continue }  # report-only does not need exclusion
    if ($p.state -eq 'disabled') { continue }
    $excl = @()
    if ($p.conditions -and $p.conditions.users -and $p.conditions.users.excludeGroups) { $excl = @($p.conditions.users.excludeGroups) }
    if ($excl -notcontains $GroupId) {
      [pscustomobject]@{ DisplayName = $p.displayName; Id = $p.id; State = $p.state }
    }
  }
  return @($gaps)
}

# ---------------- MAIN ----------------
Write-Host ""
Write-Host "=== Entra ID emergency access (break glass) provisioning ===" -ForegroundColor Cyan
if ($WhatIfPreference) { Write-Host "WhatIf mode: no changes will be made." -ForegroundColor Yellow }

Ensure-GraphWithScopes
$outDir = Resolve-OutputDir $OutputDir
$domain = Get-InitialDomain
Write-Host ("Initial domain : {0}" -f $domain) -ForegroundColor Cyan

$groupId = Ensure-ExclusionGroup -Name $ExclusionGroupName

$results = @()
for ($i = 1; $i -le $Count; $i++) {
  $suffix = '{0:D2}' -f $i
  $upn = "{0}{1}@{2}" -f $Prefix, $suffix, $domain
  $display = "Break Glass $suffix (Emergency Access - DO NOT USE)"
  Write-Host ""
  Write-Host ("--- {0} ---" -f $upn) -ForegroundColor Cyan

  $password = $null
  $user = Get-UserByUpn -Upn $upn
  if ($user) {
    Write-Host "Account already exists - reconciling role and group membership." -ForegroundColor DarkGray
  }
  else {
    $password = New-StrongPassword -Length 32
    $user = New-BreakGlassUser -Upn $upn -DisplayName $display -Password $password
    if ($user) { Write-Host ("Created account: {0}" -f $user.id) -ForegroundColor Green }
  }

  if (-not $user) { continue }  # WhatIf or skipped

  if (Add-GlobalAdminAssignment -UserId $user.id) { Write-Host "Assigned Global Administrator (permanent active)." -ForegroundColor Green }
  else { Write-Host "Global Administrator already assigned." -ForegroundColor DarkGray }

  if ($groupId) {
    if (Add-GroupMember -GroupId $groupId -UserId $user.id) { Write-Host ("Added to {0}." -f $ExclusionGroupName) -ForegroundColor Green }
    else { Write-Host ("Already in {0}." -f $ExclusionGroupName) -ForegroundColor DarkGray }
  }

  $tap = $null
  if ($IssueTap) { $tap = New-Tap -UserId $user.id -Minutes $TapLifetimeMinutes }

  $results += [pscustomobject]@{
    UserPrincipalName = $upn
    DisplayName       = $display
    ObjectId          = $user.id
    Password          = $password   # null when account pre-existed
    TemporaryAccessPass = $tap
  }
}

# ---------------- Conditional Access gap report ----------------
Write-Host ""
Write-Host "=== Conditional Access exclusion check ===" -ForegroundColor Cyan
if ($groupId) {
  $gaps = Get-CaPoliciesMissingExclusion -GroupId $groupId
  if (@($gaps).Count -eq 0) {
    Write-Host "All enabled CA policies already exclude the break-glass group (or none exist yet)." -ForegroundColor Green
  }
  else {
    Write-Host ("{0} enabled CA polic(ies) do NOT exclude '{1}'. Add the exclusion manually:" -f @($gaps).Count, $ExclusionGroupName) -ForegroundColor Yellow
    $gaps | Format-Table DisplayName, State, Id -AutoSize | Out-String | Write-Host
  }
}
else {
  Write-Host "Exclusion group was not created (WhatIf). Skipping CA check." -ForegroundColor DarkGray
}

# ---------------- Summary ----------------
Write-Host ""
Write-Host "=== Summary ===" -ForegroundColor Cyan
$results | Format-Table UserPrincipalName, ObjectId -AutoSize | Out-String | Write-Host

$created = @($results | Where-Object { $_.Password })
if (@($created).Count -gt 0) {
  Write-Host "SECRETS (shown once - store in your password manager NOW, then they're gone):" -ForegroundColor Yellow
  foreach ($r in $created) {
    Write-Host ("  {0}" -f $r.UserPrincipalName) -ForegroundColor White
    Write-Host ("    Password : {0}" -f $r.Password)
    if ($r.TemporaryAccessPass) { Write-Host ("    TAP      : {0}  (valid {1} min)" -f $r.TemporaryAccessPass, $TapLifetimeMinutes) }
  }
}

# KQL snippet for Sentinel / Log Analytics, pre-filled with the object IDs
$ids = @($results.ObjectId | Where-Object { $_ })
if (@($ids).Count -gt 0) {
  $idList = ($ids | ForEach-Object { '"' + $_ + '"' }) -join ', '
  Write-Host ""
  Write-Host "Sentinel / Log Analytics detection (object IDs pre-filled):" -ForegroundColor Cyan
  Write-Host "  SigninLogs"
  Write-Host ("  | where UserId in ({0})" -f $idList)
}

# Non-secret object-ID report (safe to keep)
$ts = (Get-Date).ToString('yyyyMMdd-HHmmss')
$reportPath = Join-Path $outDir ("BreakGlass_ObjectIds_{0}.csv" -f $ts)
$results | Select-Object UserPrincipalName, DisplayName, ObjectId | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $reportPath
Write-Host ""
Write-Host ("Object-ID report (non-secret): {0}" -f $reportPath) -ForegroundColor Green

if ($WriteSecretReport -and @($created).Count -gt 0) {
  $secretPath = Join-Path $outDir ("BreakGlass-secret_{0}.csv" -f $ts)
  $created | Select-Object UserPrincipalName, ObjectId, Password, TemporaryAccessPass |
    Export-Csv -NoTypeInformation -Encoding UTF8 -Path $secretPath
  Write-Host ("SECRET report written: {0}" -f $secretPath) -ForegroundColor Yellow
  Write-Host "  -> Move into 1Password and DELETE this file. (Matches .gitignore '*-secret*'.)" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Next steps (manual - see the break-glass runbook):" -ForegroundColor Cyan
Write-Host "  1. Register a phishing-resistant method per account (passkey / FIDO2 / CBA) via https://aka.ms/mysecurityinfo"
Write-Host "  2. Add '$ExclusionGroupName' to the exclusion of every blocking CA policy listed above"
Write-Host "  3. Deploy the Sentinel/Log Analytics alert on the object IDs above (Sev 0)"
Write-Host "  4. Store credentials in 1Password and validate sign-in; schedule a 90-day drill"
Write-Host ""
