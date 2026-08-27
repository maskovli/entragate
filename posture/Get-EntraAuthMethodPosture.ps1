#!/usr/bin/env pwsh
#Requires -Version 7.2
<#
.SYNOPSIS
  Read-only assessment of which authentication methods a tenant has registered and which
  it actually uses.

.DESCRIPTION
  Answers three questions that are routinely conflated, and whose differences are where
  the real posture sits:

    1. What is REGISTERED?  reports/authenticationMethods/userRegistrationDetails
    2. What is actually USED? reports/authenticationMethods/userSignInsByAuthMethodSummary
    3. Who can sign in with NO multifactor method at all?

  On (1) vs (2): a tenant can be 95% passkey-registered and still authenticate almost
  entirely with Authenticator push. Registration measures readiness; usage measures
  behaviour. Only the contrast tells you whether a passwordless rollout actually landed.

  On (3): the registration report DOES NOT RETURN DISABLED USERS, so the gap is computed
  by joining the report onto /users rather than read off the report. Reading the report
  alone is wrong in both directions — it counts disabled accounts nobody will act on, and
  misses sign-in-enabled accounts absent from the report entirely, which is the dangerous
  direction: a licensed account with no MFA is exactly what gets password-sprayed.

  Also reported: the registered-versus-capable delta (capable means registered AND
  permitted by the authentication methods policy — a tenant can be 100% registered and
  60% capable), phishing-resistant coverage for admins separately from everyone else, and
  accounts holding a phishing-resistant credential whose second-factor fallback is SMS or
  voice.

  READ-ONLY. Issues GET requests only. Safe to re-run.

  Graph endpoints used:
    GET  v1.0/reports/authenticationMethods/userRegistrationDetails
    GET  beta/reports/authenticationMethods/userSignInsByAuthMethodSummary(period='d30')
    GET  v1.0/users?$select=id,userPrincipalName,displayName,accountEnabled,userType,onPremisesSyncEnabled

.PARAMETER TenantId
  Tenant to assess, as a GUID or a domain. Omit to use the current Graph context.

.PARAMETER OutputPath
  Directory for the section JSON and CSV evidence. Created if absent.

.PARAMETER UsagePeriod
  Aggregation window for the usage report: d1, d7 or d30. Default d30.

.PARAMETER ForceReconnect
  Re-authenticate rather than reusing the cached Graph session.

.PARAMETER PassThru
  Emit the section object to the pipeline as well as writing it to disk.

.EXAMPLE
  ./Get-EntraAuthMethodPosture.ps1 -TenantId contoso.onmicrosoft.com -OutputPath ./out

.EXAMPLE
  ./Get-EntraAuthMethodPosture.ps1 -UsagePeriod d7 -OutputPath ./out -PassThru

.NOTES
  Name       : Get-EntraAuthMethodPosture.ps1
  Project    : EntraGate — EntraPosture toolkit
  Repository : https://github.com/maskovli/entragate
  Author     : Marius A. Skovli
  Created    : 2026-08-25
  Modified   : 2026-08-25
  Version    : 1.0.0
  Requires   : PowerShell 7.2+, Microsoft.Graph.Authentication
  License    : MIT (see ../LICENSE)

  Delegated scopes (all read-only): AuditLog.Read.All, Directory.Read.All, User.Read.All.
  The signed-in account also needs an ACTIVE directory role — Reports Reader, Security
  Reader or Global Reader. A PIM-eligible but unactivated role returns 403 with a valid
  token.

  Licence: the authentication method reports require Microsoft Entra ID P1 or P2. Without
  it the sections report NotLicensed rather than empty.

  Usage-report caveats, per the API contract: it counts INTERACTIVE sign-ins only, and
  EXCLUDES sign-ins satisfied by a claim in the token. A low usage count for a strong
  method can therefore mean "rarely used" or "used once, then carried by SSO" — the ratio
  is directional, not a per-user truth. Both caveats are recorded in the output.
#>
[CmdletBinding()]
param(
  [string]$TenantId,
  [string]$OutputPath = '.',
  [ValidateSet('d1', 'd7', 'd30')][string]$UsagePeriod = 'd30',
  [switch]$ForceReconnect,
  [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Imported by path, WITHOUT -Force: a no-op when already loaded, so an orchestrator
# running several collectors does not re-import the module once per collector. -Force
# would also tear down and rebuild the module instance, which breaks test mocks. During
# development, Remove-Module EntraPosture to pick up edits.
Import-Module (Join-Path $PSScriptRoot 'EntraPosture.psd1')

$Section = 'authMethods'
Reset-PostureRun

# ── Connect ─────────────────────────────────────────────────────────────────────
Connect-PostureGraph -TenantId $TenantId -ForceReconnect:$ForceReconnect | Out-Null
$tenant = Get-PostureTenantContext
Write-PostureTag ('Tenant: {0} ({1}) — Entra ID P1={2} P2={3}' -f
  ($tenant.DisplayName ?? '(unknown)'), ($tenant.PrimaryDomain ?? $tenant.Id),
  ($tenant.HasP1 ?? 'unknown'), ($tenant.HasP2 ?? 'unknown')) INFO

# ── Collect ─────────────────────────────────────────────────────────────────────
$regResult = Get-PostureGraphSet -Section $Section -Scope 'AuditLog.Read.All' `
  -Uri 'v1.0/reports/authenticationMethods/userRegistrationDetails?$top=999' `
  -Impact 'Method registration and MFA coverage cannot be assessed. Adoption, capability and the no-MFA account list are all unavailable.'

# $filter and $count are unreliable on this endpoint (it returns BadRequest for several
# documented filters), so everything is counted client-side.
$usageResult = Get-PostureGraphSet -Section $Section -Scope 'AuditLog.Read.All' `
  -Uri ("beta/reports/authenticationMethods/userSignInsByAuthMethodSummary(period='{0}')" -f $UsagePeriod) `
  -Impact 'Actual method USAGE cannot be assessed — only what is registered. A passwordless rollout that never got used would look successful.'

$userResult = Get-PostureGraphSet -Section $Section -Scope 'User.Read.All' `
  -Uri 'v1.0/users?$select=id,userPrincipalName,displayName,accountEnabled,userType,onPremisesSyncEnabled&$top=999' `
  -Impact 'The MFA-gap join cannot run. Because the registration report omits disabled users, gaps cannot be computed from the report alone.'

Write-PostureTag ('Registration: {0} · Usage: {1} · Users: {2}' -f
  $regResult.Status, $usageResult.Status, $userResult.Status) `
  ($regResult.Status -eq 'Ok' ? 'OK' : 'WARN')

# ── Analyse ─────────────────────────────────────────────────────────────────────
$registration = @($regResult.Items)
$usage        = @($usageResult.Items)
$users        = @($userResult.Items)

$usageUnavailable = ($usageResult.Status -ne 'Ok')

$adoption = if ($regResult.Status -eq 'Ok') {
  Get-PostureAdoptionSummary -Registration $registration -Usage $usage -UsageUnavailable:$usageUnavailable
} else { $null }

# Requires BOTH reads. With either missing the answer would be wrong rather than partial,
# so it is skipped and the caveat explains why.
$gap = if ($regResult.Status -eq 'Ok' -and $userResult.Status -eq 'Ok') {
  Get-PostureMfaGap -User $users -Registration $registration
} else {
  Add-PostureCaveat -Section $Section -Source 'join(userRegistrationDetails, users)' -Status 'Skipped' `
    -Reason ('Registration report was {0} and the user list was {1}; both are required.' -f $regResult.Status, $userResult.Status) `
    -Impact 'The no-MFA account list is not reported. Do not read its absence as "no accounts without MFA".'
  $null
}

# Initialised then conditionally assigned rather than written as an `if` expression: an
# empty array returned from an if-expression unrolls to $null on the pipeline, and .Count
# on $null throws under StrictMode.
$weakFallback = @()
if ($regResult.Status -eq 'Ok') { $weakFallback = @(Get-PostureWeakFallback -Registration $registration) }

# ── Render ──────────────────────────────────────────────────────────────────────
Write-PostureSignal '1' 'What is registered, and how strong is it?'
if ($adoption) {
  $t = $adoption.Totals
  # Formatted against the invariant culture on purpose: the host locale would render
  # "85,7%", which makes report diffs and downstream CSV parsing locale-dependent.
  $pct = {
    param($n, $d)
    if ($d -gt 0) { ([string]::Format([cultureinfo]::InvariantCulture, '{0,5:N1}%', (100 * $n / $d))) } else { '    -' }
  }
  Write-Host ('  Principals in report            {0,6}' -f $t.Principals)
  Write-Host ('  MFA registered                  {0,6}  {1}' -f $t.MfaRegistered, (& $pct $t.MfaRegistered $t.Principals))
  Write-Host ('  MFA capable (allowed by policy) {0,6}  {1}' -f $t.MfaCapable, (& $pct $t.MfaCapable $t.Principals))
  Write-Host ('  Passwordless capable            {0,6}  {1}' -f $t.PasswordlessCapable, (& $pct $t.PasswordlessCapable $t.Principals))
  Write-Host ('  Phishing-resistant registered   {0,6}  {1}' -f $t.PhishingResistantRegistered, (& $pct $t.PhishingResistantRegistered $t.Principals))
  Write-Host ('  Admins                          {0,6}   of which phishing-resistant: {1}' -f $t.Admins, $t.AdminsPhishingResistant)
  if ($t.MfaRegistered -gt $t.MfaCapable) {
    Write-Host ('  {0} principal(s) registered a method the authentication methods policy does not permit' -f ($t.MfaRegistered - $t.MfaCapable)) -ForegroundColor Yellow
    Write-Host '     <-- they did the work; policy is blocking capability. Run Get-EntraAuthPolicyPosture.ps1 for which method.' -ForegroundColor DarkGray
  }
}
else { Write-PostureTag ('Registration report unavailable ({0}) — {1}' -f $regResult.Status, $regResult.Reason) WARN }

Write-PostureSignal '2' 'What is actually used, versus what is registered?'
if ($adoption -and -not $usageUnavailable) {
  Write-Host ('  {0,-38} {1,10} {2,14}' -f 'Method', 'Registered', 'Sign-ins')
  foreach ($m in $adoption.Methods) {
    # SSPR-only methods cannot appear in sign-in usage by definition, so they are
    # labelled rather than flagged — otherwise every tenant gets a false finding.
    $flag =
      if ($m.SsprOnly)            { '  (SSPR only — never a sign-in factor)' }
      elseif ($m.RegisteredButUnused) { '  <-- registered, never used in window' }
      else                        { '' }
    Write-Host ('  {0,-38} {1,10} {2,14}{3}' -f $m.Method, $m.RegisteredUsers, $m.SuccessfulSignIns, $flag)
  }
  Write-Host '  Note: interactive sign-ins only, and excludes sign-ins satisfied by a token claim.' -ForegroundColor DarkGray
  Write-Host '        A strong method with low usage may be carried by SSO rather than unused.' -ForegroundColor DarkGray
}
elseif ($adoption) {
  Write-PostureTag ('Usage report unavailable ({0}) — registration shown without usage.' -f $usageResult.Status) WARN
  foreach ($m in $adoption.Methods) { Write-Host ('  {0,-38} {1,10} {2,14}' -f $m.Method, $m.RegisteredUsers, 'not measured') }
}
if ($adoption -and $adoption.UnknownMethods.Count -gt 0) {
  Write-Host ('  Unrecognised method(s): {0}' -f ($adoption.UnknownMethods -join ', ')) -ForegroundColor Yellow
  Write-Host '     <-- newer than this tool''s strength table; classify before trusting the strength split.' -ForegroundColor DarkGray
}

Write-PostureSignal '3' 'Who can sign in with no multifactor method?'
if ($gap) {
  Write-Host ('  Members with a gap  {0,6}' -f $gap.MemberGapCount)
  Write-Host ('  Guests with a gap   {0,6}   (usually the home tenant''s responsibility)' -f $gap.GuestGapCount)
  Write-Host ('  Disabled, excluded  {0,6}   (cannot sign in, so not an exposure)' -f $gap.DisabledSkipped)
  if ($gap.MemberNotInReportCount -gt 0) {
    Write-Host ('  {0} of those member(s) are absent from the registration report entirely' -f $gap.MemberNotInReportCount) -ForegroundColor Red
    Write-Host '     <-- the case a report-only read misses completely: no registration data exists at all.' -ForegroundColor DarkGray
  }
  $show = @($gap.Gaps | Where-Object { $_.UserType -ne 'Guest' } | Select-Object -First 15)
  if ($show.Count -gt 0) {
    Write-Host ''
    $show | Format-Table UserPrincipalName, IsAdmin, IsMfaRegistered, IsMfaCapable, Reason -AutoSize -Wrap |
      Out-String -Width 200 | Write-Host
    if ($gap.MemberGapCount -gt 15) { Write-Host ('  ... {0} more in auth-methods-gaps.csv' -f ($gap.MemberGapCount - 15)) -ForegroundColor DarkGray }
  }
}
else { Write-PostureTag 'Not computed — see caveats.' SKIP }

Write-PostureSignal '4' 'Does a strong credential have a weak fallback?'
if ($weakFallback.Count -gt 0) {
  Write-Host ('  {0} account(s) hold a phishing-resistant method but Entra will select SMS or voice as the second factor.' -f $weakFallback.Count) -ForegroundColor Yellow
  Write-Host '     <-- an attacker who steers the flow to a second-factor challenge downgrades a strong credential' -ForegroundColor DarkGray
  Write-Host '         to an interceptable one. Note this is the FALLBACK path, not the primary credential.' -ForegroundColor DarkGray
  $weakFallback | Select-Object -First 15 |
    Format-Table UserPrincipalName, IsAdmin, PhishingResistant, SystemPreferred -AutoSize -Wrap |
    Out-String -Width 200 | Write-Host
}
elseif ($regResult.Status -eq 'Ok') { Write-PostureTag 'No phishing-resistant account falls back to SMS or voice.' OK }

# ── Findings ────────────────────────────────────────────────────────────────────
$findings = [System.Collections.Generic.List[object]]::new()

if ($gap -and $gap.MemberGapCount -gt 0) {
  $admins = @($gap.Gaps | Where-Object { $_.IsAdmin -eq $true })
  $findings.Add((New-PostureFinding `
    -Id 'AM-001' -Severity ($admins.Count -gt 0 ? 'critical' : 'high') -Domain $Section `
    -Title ('{0} sign-in-enabled member account(s) without usable multifactor authentication' -f $gap.MemberGapCount) `
    -Evidence @{ memberGaps = $gap.MemberGapCount; guestGaps = $gap.GuestGapCount
                 absentFromReport = $gap.NotInReportCount
                 memberAbsentFromReport = $gap.MemberNotInReportCount; adminGaps = $admins.Count
                 accounts = @($gap.Gaps | Where-Object { $_.UserType -ne 'Guest' } | Select-Object -First 50 -ExpandProperty UserPrincipalName) } `
    -Why 'These accounts can authenticate with a password alone. They are the cheapest entry point into the tenant, and password spray and credential stuffing target exactly this population.' `
    -RiskIfLeft 'A single phished or sprayed password grants interactive access with no second factor. Where the account holds a directory role, that is immediate privileged access.' `
    -How @(
      'Confirm which accounts are human and which are shared mailboxes or service identities.',
      'Humans: enforce registration of a phishing-resistant method, bootstrapping with a Temporary Access Pass.',
      'Shared mailboxes: block interactive sign-in rather than registering MFA — they should not be sign-in-able.',
      'Service identities: move to a workload identity with a certificate; do not give them a second factor.',
      'Only then tighten the Conditional Access baseline, so the policy change does not lock out an account with nothing registered.') `
    -Validation 'Re-run this collector: the account either shows isMfaRegistered and isMfaCapable true, or is no longer sign-in enabled.' `
    -Rollback 'Re-enable sign-in on any account blocked in error. No standing change is made to the directory.' `
    -BreakGlassNote 'Emergency-access accounts legitimately appear here until a FIDO2 key is registered. Exclude them by object, never by leaving the gap open.' `
    -Confidence 'high'))
}

if ($adoption -and $adoption.Totals.MfaRegistered -gt $adoption.Totals.MfaCapable) {
  $delta = $adoption.Totals.MfaRegistered - $adoption.Totals.MfaCapable
  $findings.Add((New-PostureFinding `
    -Id 'AM-002' -Severity 'medium' -Domain $Section `
    -Title ('{0} principal(s) registered a method the authentication methods policy does not permit' -f $delta) `
    -Evidence @{ registered = $adoption.Totals.MfaRegistered; capable = $adoption.Totals.MfaCapable; delta = $delta } `
    -Why 'Capability is registration intersected with policy. These users did what was asked of them and still cannot satisfy an MFA requirement, which produces support tickets that look like user error but are configuration.' `
    -RiskIfLeft 'Enforcing an MFA baseline locks these users out, and the lockout will be blamed on the policy change rather than the pre-existing mismatch.' `
    -How @(
      'Run Get-EntraAuthPolicyPosture.ps1 to identify which method is registered but disabled or out of scope.',
      'Either permit the method for the affected population, or migrate those users to a permitted method before enforcing.') `
    -Validation 'The registered and capable counts converge on a re-run.' `
    -Rollback 'Configuration-only; revert the authentication methods policy change.' `
    -Confidence 'high'))
}

if ($weakFallback.Count -gt 0) {
  $adminFallback = @($weakFallback | Where-Object { $_.IsAdmin })
  $findings.Add((New-PostureFinding `
    -Id 'AM-003' -Severity ($adminFallback.Count -gt 0 ? 'high' : 'medium') -Domain $Section `
    -Title ('{0} phishing-resistant account(s) fall back to SMS or voice for the second factor' -f $weakFallback.Count) `
    -Evidence @{ affected = $weakFallback.Count; admins = $adminFallback.Count
                 accounts = @($weakFallback | Select-Object -First 50 -ExpandProperty UserPrincipalName) } `
    -Why 'The strong credential is not the problem — the fallback is. Where Entra selects SMS or voice as the second factor, an adversary who can drive the flow to a second-factor challenge substitutes an interceptable channel for a device-bound one.' `
    -RiskIfLeft 'The phishing-resistant control is bypassable for these accounts, so any assurance claim based on it overstates the real posture.' `
    -How @(
      'Remove SMS and voice as usable methods for the affected population, keeping Authenticator or an OATH token as the fallback.',
      'Where a Conditional Access policy requires phishing-resistant strength, confirm no weaker path satisfies it.',
      'Retire phone-based methods tenant-wide once the population is fully covered by stronger fallbacks.') `
    -Validation 'systemPreferredAuthenticationMethods no longer resolves to sms or voice for these accounts.' `
    -Rollback 'Re-permit the phone method for the affected group.' `
    -BreakGlassNote 'Confirm emergency-access accounts retain a working method before removing any phone method they depend on.' `
    -Confidence 'medium'))
}

# ── Export ──────────────────────────────────────────────────────────────────────
# Array-valued fields are precomputed with DIRECT assignment, never written as `if`
# expressions inline in the hashtable. An if-expression unrolls its result on the
# pipeline, which silently turns a one-element array into a scalar and an empty array into
# $null — so a JSON consumer expecting a list gets a bare string instead.
$methodRows = @(); $unknownRows = @(); $gapRows = @()
if ($adoption) { $methodRows = @($adoption.Methods); $unknownRows = @($adoption.UnknownMethods) }
if ($gap)      { $gapRows    = @($gap.Gaps) }

$data = [ordered]@{
  status      = $regResult.Status
  collectedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  tenant      = [ordered]@{ id = $tenant.Id; displayName = $tenant.DisplayName
                            primaryDomain = $tenant.PrimaryDomain
                            licence = [ordered]@{ hasP1 = $tenant.HasP1; hasP2 = $tenant.HasP2; source = $tenant.LicenceSource } }
  run         = [ordered]@{ operator = $tenant.Account; usagePeriod = $UsagePeriod
                            grantedScopes = @($tenant.GrantedScopes) }
  sources     = @(
    [ordered]@{ name = 'userRegistrationDetails'; status = $regResult.Status;   recordCount = $regResult.Count }
    [ordered]@{ name = 'userSignInsByAuthMethodSummary'; status = $usageResult.Status; recordCount = $usageResult.Count
                caveat = 'Interactive sign-ins only; excludes sign-ins satisfied by a token claim.' }
    [ordered]@{ name = 'users'; status = $userResult.Status; recordCount = $userResult.Count }
  )
  totals      = if ($adoption) { $adoption.Totals } else { $null }
  methods        = $methodRows
  unknownMethods = $unknownRows
  mfaGap      = if ($gap) {
    [ordered]@{ memberGaps = $gap.MemberGapCount; guestGaps = $gap.GuestGapCount
                disabledExcluded = $gap.DisabledSkipped; absentFromReport = $gap.NotInReportCount
                memberAbsentFromReport = $gap.MemberNotInReportCount }
  } else { $null }
  weakFallbackCount = if ($regResult.Status -eq 'Ok') { $weakFallback.Count } else { $null }
}

$written = Export-PostureSection -OutputPath $OutputPath -Section $Section -Data $data -Finding $findings -Evidence @{
  'auth-methods-usage'         = $methodRows
  'auth-methods-gaps'          = $gapRows
  'auth-methods-weak-fallback' = $weakFallback
}

Write-PostureVerdict @(
  'Read in this order: Signal 1 (readiness) -> Signal 2 (behaviour) -> Signal 3 (exposure) -> Signal 4 (bypass).'
  'High registration with low usage of the strong method means the rollout landed on paper but not in practice —'
  '  the credential exists and nothing routes traffic to it. That is a Conditional Access question, not a registration one.'
  'Registered above capable is always a policy problem, never a user problem.'
  'Signal 3 is the only one that is an exposure today. Signals 1, 2 and 4 describe how strong the ceiling is.'
  ('Section written to {0}' -f $written.Json)
)

$caveats = @(Get-PostureCaveat)
if ($caveats.Count -gt 0) {
  Write-Host 'Caveats — what this run could NOT read:' -ForegroundColor Yellow
  $caveats | Format-Table Source, Status, Impact -AutoSize -Wrap | Out-String -Width 200 | Write-Host
}

if ($PassThru) { $data }
