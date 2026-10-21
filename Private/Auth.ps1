# ── Private/Auth.ps1 · Shared authentication for all EntraGate modules ──

# Scopes are split into read-only and write sets (decision #4, pulse/docs/ENTRAGATE-DELIVERY.md):
# this is the least-privilege inventory that lets us register TWO apps later — a
# read-only app (reporting/oversight, e.g. Ridge) consents only $ReadScopes, while the
# write-capable interactive tool consents $ReadScopes + $WriteScopes. Each write scope
# is mapped to the operation that needs it. Today we still request the full set in one
# admin-consent so there are no per-user incremental-consent prompts.

# Read-only surface: reporting, PIM/eligibility reads, app/risk/audit inventory.
$script:ReadScopes = @(
  'User.Read'
  'Directory.Read.All'
  'Organization.Read.All'
  # PIM reads - Directory
  'RoleManagementPolicy.Read.Directory'
  'RoleEligibilitySchedule.Read.Directory'
  'RoleAssignmentSchedule.Read.Directory'
  'RoleManagement.Read.Directory'
  # PIM reads - Groups
  'Group.Read.All'
  'PrivilegedAccess.Read.AzureADGroup'
  'PrivilegedEligibilitySchedule.Read.AzureADGroup'
  # Inventory / governance reads
  'Application.Read.All'
  'IdentityRiskEvent.Read.All'
  'IdentityRiskyUser.Read.All'
  'UserAuthenticationMethod.Read.All'
  'Policy.Read.All'
  'AuditLog.Read.All'
  'Domain.Read.All'
)

# Write surface: each scope maps to the privileged operation that requires it.
$script:WriteScopes = @(
  # PIM activation - Directory roles (Invoke-GatePim)
  'RoleAssignmentSchedule.ReadWrite.Directory'
  'RoleManagement.ReadWrite.Directory'
  # PIM activation - Groups (Invoke-GatePim)
  'PrivilegedAccess.ReadWrite.AzureADGroup'
  'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup'
  # Access Reviews (Invoke-GateAccessReview)
  'AccessReview.ReadWrite.All'
  # User lifecycle (Copy-GateUser, New-GateUser)
  'User.ReadWrite.All'
  'Group.ReadWrite.All'
  'Directory.ReadWrite.All'
  # Break-glass / emergency access (Invoke-GateBreakGlass)
  'UserAuthenticationMethod.ReadWrite.All'
)

# Full set requested today (write-capable tool). A read-only app would use $ReadScopes only.
$script:RequiredGraphScopes = $script:ReadScopes + $script:WriteScopes

# Shared paged GET against Microsoft Graph (raw REST, follows @odata.nextLink).
# Returns the combined 'value' collection, or the single object when the response
# has no 'value' member. Lets modules drop the heavy workload Mg* cmdlets and rely
# on Microsoft.Graph.Authentication only.
function Invoke-GateGraphGet {
  param([Parameter(Mandatory)][string]$Uri, [int]$MaxPages = 50)
  # Accept both absolute and version-relative URIs; normalize to absolute.
  if ($Uri -notmatch '^https?://') { $Uri = "https://graph.microsoft.com/$($Uri.TrimStart('/'))" }
  $first = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
  if (-not ($first.PSObject.Properties.Name -contains 'value')) { return $first }
  $items = @($first.value)
  $next  = $first.'@odata.nextLink'
  $page  = 1
  while ($next -and $page -lt $MaxPages) {
    $resp  = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject
    $items += $resp.value
    $next   = $resp.'@odata.nextLink'
    $page++
  }
  return $items
}

function Get-GateGraphErrorMessage {
  <#
  .SYNOPSIS  The actual reason a Graph call failed, not just the HTTP status.
  .DESCRIPTION
    Invoke-MgGraphRequest's exception message is only "Response status code does not
    indicate success: BadRequest (Bad Request)" — the reason Graph gives (error.code +
    error.message) is in the response body, which the SDK tucks into
    $ErrorRecord.ErrorDetails.Message behind the request line and headers. Extract it,
    and append a plain-language hint for the PIM policy failures operators actually hit.
    Falls back to the exception message when there is no parseable body, so it is safe
    for any ErrorRecord (Az cmdlets included).
  #>
  param([Parameter(Mandatory)][System.Management.Automation.ErrorRecord]$ErrorRecord)

  $fallback = $ErrorRecord.Exception.Message
  $raw = $ErrorRecord.ErrorDetails.Message
  if ([string]::IsNullOrWhiteSpace($raw)) { return $fallback }

  # The body is the JSON object at the end of the dump; headers precede it.
  $jsonStart = $raw.IndexOf('{"error"')
  if ($jsonStart -lt 0) { $jsonStart = $raw.IndexOf('{') }
  if ($jsonStart -lt 0) { return $fallback }

  try {
    $parsed = $raw.Substring($jsonStart) | ConvertFrom-Json -ErrorAction Stop
  } catch {
    Write-Verbose "Get-GateGraphErrorMessage: response body is not JSON — using exception message."
    return $fallback
  }
  if (-not $parsed.error -or -not $parsed.error.message) { return $fallback }

  $code = [string]$parsed.error.code
  $msg  = [string]$parsed.error.message
  $text = "$code $msg"

  # PIM activation rejections come back as opaque rule names; translate the common ones.
  $hint = if ($text -match 'MfaRule') {
    ' — activation requires MFA: sign in again (-ForceLogin, or [S] in menu 9) so the token carries a fresh MFA claim'
  } elseif ($text -match 'TicketingRule') {
    ' — this role requires a ticket number: answer Y to "Requires ticket number?"'
  } elseif ($text -match 'ExpirationRule') {
    ' — requested duration exceeds the policy maximum for this role: pick a shorter duration'
  } elseif ($text -match 'JustificationRule') {
    ' — this role requires a justification'
  } elseif ($text -match 'RoleAssignmentExists|assignment already exists') {
    ' — the role is already active'
  } elseif ($text -match 'PendingApproval|requires approval') {
    ' — the request needs approver sign-off; track it under Privileged Identity Management in the portal'
  } else { '' }

  return ('{0}{1}{2}' -f ($code ? "[$code] " : ''), $msg, $hint)
}

# ── Session / tenant helpers (pure where possible — unit-testable) ─────────────

function Test-GateInteractiveHost {
  <#
  .SYNOPSIS  True when this process can actually prompt a human.
  .DESCRIPTION
    [Environment]::UserInteractive is hardcoded $true on .NET for Unix, so it can
    never detect a piped/headless pwsh on macOS or Linux. Redirected stdin is the
    reliable signal: no TTY means Read-Host would block forever and interactive
    browser auth cannot be completed.
  #>
  if ($env:CI) { return $false }
  if ($env:ENTRAGATE_NONINTERACTIVE) { return $false }
  # Some hosts (certain embedded/remoting runspaces) throw on the console properties;
  # treat that as "cannot tell" and assume interactive rather than blocking the user.
  try { if ([Console]::IsInputRedirected) { return $false } }
  catch { Write-Verbose "Console.IsInputRedirected unavailable: $($_.Exception.Message)" }
  return $true
}

function Test-GateGuid {
  <# .SYNOPSIS  True when the string is a GUID (tenant id rather than a domain). #>
  param([string]$Value)
  return ($Value -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')
}

function Test-GateTenantMatch {
  <#
  .SYNOPSIS  Does an existing session satisfy the requested tenant?
  .DESCRIPTION
    -TenantId accepts either a GUID or a domain (spirhed.onmicrosoft.com,
    contoso.com). A GUID compares directly against the context tenant id. A DOMAIN
    can never equal a GUID, so comparing them with -ne — as this code used to —
    reports a mismatch for every domain-form tenant and forces a full interactive
    re-login on every launch. Match a domain against the signed-in account's own
    domain first (free), then against the tenant's verified domains (one Graph
    call, supplied by the caller only when the cheap check fails).
    No requested tenant means any live session is acceptable.
  #>
  param(
    [string]   $Requested,
    [string]   $ContextTenantId,
    [string]   $Account,
    [string[]] $VerifiedDomains
  )
  if ([string]::IsNullOrWhiteSpace($Requested)) { return $true }
  if (Test-GateGuid $Requested) {
    return ($Requested -ieq [string]$ContextTenantId)
  }
  if ($Account -and (($Account -split '@')[-1] -ieq $Requested)) { return $true }
  if ($VerifiedDomains -and @($VerifiedDomains | Where-Object { $_ -ieq $Requested }).Count -gt 0) { return $true }
  return $false
}

function Get-GateVerifiedDomains {
  <# .SYNOPSIS  Verified domains of the signed-in tenant; empty on failure. #>
  try {
    $org = Invoke-MgGraphRequest -Method GET -OutputType PSObject -ErrorAction Stop `
             -Uri 'https://graph.microsoft.com/v1.0/organization?$select=verifiedDomains'
    return @((@($org.value) | Select-Object -First 1).verifiedDomains.name)
  } catch {
    Write-Verbose "Get-GateVerifiedDomains failed: $($_.Exception.Message)"
    return @()
  }
}

function Get-GateAuthRecordPath {
  <#
  .SYNOPSIS  Where the Graph SDK keeps its cached account hint (mg.authrecord.json).
  .DESCRIPTION
    Mirrors Constants.AuthRecordPath in Microsoft.Graph.Authentication:
    <user profile>/.mg/mg.authrecord.json on every platform ($HOME is the profile on
    Windows too). One resolver so reading, staleness checks and removal can never
    disagree about which file they mean.
  #>
  return (Join-Path $HOME '.mg/mg.authrecord.json')
}

function Get-GateAuthRecord {
  <#
  .SYNOPSIS  The account the Graph SDK has cached on disk, or $null.
  .DESCRIPTION
    Connect-MgGraph writes an auth record next to the token cache naming the
    account it will try to reuse. Reading it lets us predict, BEFORE blocking on
    Connect-MgGraph, whether sign-in can be silent or will need a browser — which
    is what stops the two-minute stall described in Invoke-GateGraphLogin.
    This is an SDK implementation detail, so it is treated purely as a hint: any
    problem reading it returns $null and the normal code path still runs.
  #>
  param([string]$Path = (Get-GateAuthRecordPath))
  try {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
    $rec = $raw | ConvertFrom-Json -ErrorAction Stop
    if (-not $rec.username -and -not $rec.tenantId) { return $null }
    return [pscustomobject]@{ Account = $rec.username; TenantId = $rec.tenantId }
  } catch {
    Write-Verbose "Get-GateAuthRecord: unreadable ($($_.Exception.Message)) — ignoring."
    return $null
  }
}

function Remove-GateAuthRecord {
  <#
  .SYNOPSIS  Drop the Graph SDK's cached account hint so the next sign-in is recorded afresh.
  .DESCRIPTION
    The SDK writes mg.authrecord.json ONLY when the file does not exist yet (the first
    interactive sign-in). When it exists it is handed to Azure.Identity verbatim and is
    never rewritten — not when -TenantId points at another tenant, not when the operator
    picks a different account in the browser. (Verified against Microsoft.Graph.
    Authentication 2.26.1, AuthenticationHelpers.GetInteractiveBrowserCredentialAsync.)
    So the hint left behind by one customer engagement drags every later launch back to
    that tenant until the file goes away. Disconnect-MgGraph does delete it, but only in
    a process that is already connected — in a fresh one it throws "No application to
    sign out from" before it gets that far, which is why -ForceLogin alone could never
    recover from a stale hint.
    Only the hint is removed; the tokens themselves stay in the OS token cache.
    Never throws: $true when a file was removed, $false otherwise.
  #>
  [CmdletBinding(SupportsShouldProcess)]
  param([string]$Path = (Get-GateAuthRecordPath))
  try {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    if (-not $PSCmdlet.ShouldProcess($Path, 'Remove cached Graph account hint')) { return $false }
    Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
    Write-Verbose "Remove-GateAuthRecord: removed $Path"
    return $true
  } catch {
    Write-Verbose "Remove-GateAuthRecord: could not remove $Path ($($_.Exception.Message))"
    return $false
  }
}

function Invoke-GateOidcDiscovery {
  <#
  .SYNOPSIS  Anonymous OpenID discovery for a tenant — HTTP status plus parsed body.
  .DESCRIPTION
    Kept as its own function so Resolve-GateTenantId can be unit-tested with the network
    mocked. No credentials are involved: the discovery document is public.
  #>
  param([Parameter(Mandatory)][string]$Tenant)
  $uri  = "https://login.microsoftonline.com/$([uri]::EscapeDataString($Tenant))/v2.0/.well-known/openid-configuration"
  $resp = Invoke-WebRequest -Uri $uri -Method GET -SkipHttpErrorCheck -TimeoutSec 10 -ErrorAction Stop
  $body = $null
  try { $body = $resp.Content | ConvertFrom-Json -ErrorAction Stop }
  catch { Write-Verbose "Invoke-GateOidcDiscovery: non-JSON reply for '$Tenant'." }
  return [pscustomobject]@{ StatusCode = [int]$resp.StatusCode; Body = $body }
}

function Resolve-GateTenantId {
  <#
  .SYNOPSIS  Turn a tenant given as GUID or domain into the tenant GUID — without signing in.
  .DESCRIPTION
    -TenantId accepts a domain, but the SDK's cached account hint and Get-MgContext only
    carry GUIDs, so a domain can never be compared to them directly. The tenant's OpenID
    discovery document is anonymous and carries the GUID in its issuer: one unauthenticated
    GET that works for onmicrosoft.com and custom verified domains alike, and doubles as a
    "does this tenant exist" check — a mistyped domain fails here with AADSTS90002 instead
    of in a browser flow that blocks for two minutes.
    Status is Resolved (TenantId set), NotFound (no such tenant) or Unknown (offline or an
    unexpected reply). Callers must fall back on Unknown, never fail.
  #>
  param([Parameter(Mandatory)][string]$Tenant)
  $Tenant = $Tenant.Trim()
  if (Test-GateGuid $Tenant) {
    return [pscustomobject]@{ TenantId = $Tenant.ToLowerInvariant(); Status = 'Resolved' }
  }
  try {
    $r = Invoke-GateOidcDiscovery -Tenant $Tenant
  } catch {
    Write-Verbose "Resolve-GateTenantId: discovery for '$Tenant' failed ($($_.Exception.Message))."
    return [pscustomobject]@{ TenantId = $null; Status = 'Unknown' }
  }
  if ($r.StatusCode -eq 200 -and "$($r.Body.issuer)" -match '/([0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})/') {
    return [pscustomobject]@{ TenantId = $Matches[1].ToLowerInvariant(); Status = 'Resolved' }
  }
  if ($r.StatusCode -eq 400 -and ("$($r.Body.error)" -eq 'invalid_tenant' -or "$($r.Body.error_description)" -match 'AADSTS90002')) {
    return [pscustomobject]@{ TenantId = $null; Status = 'NotFound' }
  }
  Write-Verbose "Resolve-GateTenantId: unexpected discovery reply for '$Tenant' (HTTP $($r.StatusCode))."
  return [pscustomobject]@{ TenantId = $null; Status = 'Unknown' }
}

function Get-GateLoginPlan {
  <#
  .SYNOPSIS  Decide, before Connect-MgGraph blocks, how a sign-in must be run.
  .DESCRIPTION
    Pure function so the tenant-switch rules are unit-testable without a Graph SDK.
    Inputs: the requested tenant (GUID, domain or empty), the SDK's cached account hint
    (Get-GateAuthRecord, or $null), that request resolved to a GUID when possible
    (Resolve-GateTenantId), and whether this is a forced re-login.
      TenantId      what to pass to Connect-MgGraph, or $null to let the cached account
                    sign in silently. Passing a tenant the cached account already belongs
                    to makes MSAL drop the cached token and go interactive, so it is set
                    only when we are actually moving tenant.
      RemoveRecord  $true when the cached hint must be deleted BEFORE connecting. The SDK
                    records an account only on a sign-in that starts without a hint, so
                    this is what makes the tenant we are about to sign in to the one that
                    is remembered next time — and what makes a reset real in a fresh
                    process. Set only on a CERTAIN mismatch (a differing GUID, given or
                    resolved); an unresolved domain keeps the hint and behaves as before.
      ExpectBrowser $true when interactive sign-in is unavoidable.
      Reason        short tag for messages and tests.
  #>
  param(
    [string]   $Requested,
    [psobject] $Record,
    [string]   $ResolvedTenantId,
    [switch]   $Reset
  )
  $Requested = "$Requested".Trim()
  $target = if ($ResolvedTenantId) { $ResolvedTenantId } elseif ($Requested) { $Requested } else { $null }
  $plan = [pscustomobject]@{ TenantId = $null; RemoveRecord = $false; ExpectBrowser = $true; Reason = '' }

  if ($Reset) {
    # A reset must re-authenticate from a clean account picker and record whatever the
    # operator chooses — so the old hint always goes.
    $plan.TenantId = $target; $plan.RemoveRecord = $true; $plan.Reason = 'reset'
    return $plan
  }
  if (-not $Record) {
    $plan.TenantId = $target; $plan.Reason = 'no-record'
    return $plan
  }
  if (-not $Requested) {
    # Silent SSO to whatever the SDK has on file. By design — but the caller must SAY
    # which tenant that is, since a stale hint is exactly how launches end up at the
    # previous customer.
    $plan.ExpectBrowser = $false; $plan.Reason = 'cached'
    return $plan
  }

  $fits = Test-GateTenantMatch -Requested $Requested -ContextTenantId $Record.TenantId -Account $Record.Account
  if (-not $fits -and $ResolvedTenantId) { $fits = ($ResolvedTenantId -ieq [string]$Record.TenantId) }
  if ($fits) {
    $plan.ExpectBrowser = $false; $plan.Reason = 'cached-fits'
    return $plan
  }

  # Mismatch. Certain when we hold a GUID for the request (given, or resolved from the
  # domain); then the stale hint is dropped so this sign-in becomes the remembered one.
  # A guest account is deliberately treated the same way: one browser hop per tenant
  # switch is predictable, silently landing in the wrong tenant is not.
  $requestedGuid = if (Test-GateGuid $Requested) { $Requested.ToLowerInvariant() } elseif ($ResolvedTenantId) { $ResolvedTenantId } else { $null }
  if ($requestedGuid) {
    $plan.TenantId = $requestedGuid; $plan.RemoveRecord = $true; $plan.Reason = 'switch-tenant'
  } else {
    $plan.TenantId = $Requested; $plan.Reason = 'switch-tenant-unresolved'
  }
  return $plan
}

function Invoke-GateGraphLogin {
  <# .SYNOPSIS  Sign in to Microsoft Graph.
     Without -Reset, this reuses the persistent CurrentUser token cache SILENTLY
     (no browser) when a valid token exists, and opens the browser only on a cache
     miss — that is what gives cross-session single sign-on. With -Reset (switch
     account / forced re-login), the cached session, the persistent token cache and
     the SDK's account hint are cleared first so the next sign-in truly re-authenticates.
     The SDK remembers exactly ONE account (mg.authrecord.json) and never updates it on
     its own, so this function also decides when that hint is stale and has to go —
     see Get-GateLoginPlan and Remove-GateAuthRecord. #>
  param([string]$TenantId, [switch]$Reset)

  $TenantId = "$TenantId".Trim()

  if ($Reset) {
    # Disconnect-MgGraph removes the cached account for the current context scope — it
    # is the supported way to clear the persistent CurrentUser token cache. (There is
    # NO Clear-MgContext cmdlet in the Graph SDK; the previous guarded call silently
    # no-op'd, so switch-account did not actually purge the cache.) In a fresh process
    # it throws before deleting the account hint; the plan below removes that explicitly.
    if (Get-Command Disconnect-MgGraph -ErrorAction SilentlyContinue) {
      Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
    }
    # Drop only an active Az session tied to the outgoing identity — do NOT blanket-wipe
    # all in-process Az contexts (that would collateral-damage an unrelated Az login).
    # Connect-GateAzure re-validates identity on next use.
    if ((Get-Command Get-AzContext -ErrorAction SilentlyContinue) -and (Get-AzContext -ErrorAction SilentlyContinue)) {
      try { Disconnect-AzAccount -ErrorAction SilentlyContinue | Out-Null } catch {}
    }
  }

  $connArgs = @{
    Scopes       = $script:RequiredGraphScopes
    NoWelcome    = $true
    # CurrentUser (the default) persists the token in the OS-protected cache so
    # sign-in survives across sessions — no re-auth on every launch (silent SSO,
    # and WAM on Windows once a broker redirect URI is added). 'Process' would
    # force a fresh interactive login every time. On shared/multi-user machines
    # use [S]witch account / Disconnect to clear the cache. See
    # pulse/docs/ENTRAGATE-DELIVERY.md.
    ContextScope = 'CurrentUser'
  }

  # What the SDK will try first: the ONE account it has on file. Only a hint — and a
  # stale one (last sign-in was at another customer) drags every launch back there.
  $cached = Get-GateAuthRecord

  # A domain-form tenant cannot be compared with the GUID in that hint. Resolve it (one
  # anonymous discovery call) only when the cheap account-domain check fails, so the
  # common case costs nothing — and a mistyped tenant fails HERE, not in a browser flow
  # that blocks for two minutes.
  $resolved = $null
  if ($TenantId -and -not (Test-GateGuid $TenantId)) {
    $cheapFit = $cached -and (Test-GateTenantMatch -Requested $TenantId -ContextTenantId $cached.TenantId -Account $cached.Account)
    if (-not $cheapFit) {
      $res = Resolve-GateTenantId -Tenant $TenantId
      if ($res.Status -eq 'NotFound') {
        throw "Tenant '$TenantId' was not found (AADSTS90002). Check the spelling, or pass the tenant GUID."
      }
      if ($res.Status -eq 'Resolved') { $resolved = $res.TenantId }
    }
  }

  $plan = Get-GateLoginPlan -Requested $TenantId -Record $cached -ResolvedTenantId $resolved -Reset:$Reset
  if ($plan.TenantId) { $connArgs.TenantId = $plan.TenantId }

  # Predict whether a browser is unavoidable so we can warn first (TTY) or fail
  # fast instead of blocking (no TTY). Reset always re-authenticates.
  $expectBrowser  = [bool]$plan.ExpectBrowser
  $canPromptHuman = Test-GateInteractiveHost

  if ($expectBrowser -and -not $canPromptHuman) {
    $who = if ($cached) { "cached account is $($cached.Account)" } else { 'no cached account' }
    throw ("Interactive sign-in is required$(if ($TenantId) { " for tenant '$TenantId'" }) but this " +
           "session has no terminal to complete it in ($who).`n" +
           'Run EntraGate in a real terminal once to sign in — the token is then cached ' +
           '(ContextScope CurrentUser) and later headless runs reuse it silently.')
  }

  if ($plan.RemoveRecord) {
    if ($cached -and $plan.Reason -eq 'switch-tenant') {
      $shown = if ($resolved -and $resolved -ine $TenantId) { "$TenantId ($resolved)" } else { $TenantId }
      Write-Cyber "Cached sign-in is $($cached.Account) (tenant $($cached.TenantId)) — switching to $shown." 'INFO' 'DarkGray'
    }
    # Without this the SDK keeps the old account on file and every later launch without
    # -Tenant goes back to it. Removing the hint makes THIS sign-in the remembered one.
    Remove-GateAuthRecord | Out-Null
  }

  # Reuses the cached token silently when valid; otherwise interactive browser auth
  # (authorization code + PKCE). Device code is intentionally not used: it is a common
  # phishing vector, and Microsoft recommends blocking it tenant-wide via Conditional Access.
  if ($expectBrowser) {
    Write-Cyber "Opening browser for sign-in$(if ($connArgs.TenantId) { " — tenant $($connArgs.TenantId)" })..." 'AUTH' 'Yellow'
    Write-Cyber 'Complete sign-in in the browser. MSAL waits about 2 minutes, then gives up.' 'INFO' 'DarkGray'
  } else {
    # A cached ACCOUNT does not guarantee a usable refresh token: a sign-in-frequency
    # Conditional Access policy (or a revoked/expired token) makes MSAL fall back to the
    # browser anyway. So do not claim reuse before it has actually happened — and name
    # the tenant, so a stale hint is recognisable before the browser opens.
    Write-Cyber "Signing in as $($cached.Account) (cached token, tenant $($cached.TenantId))..." 'AUTH' 'Yellow'
    if ($canPromptHuman) {
      Write-Cyber 'Wrong tenant? Ctrl+C, then: gate -Tenant <profile, domain or GUID>   ·   gate -ForceLogin to pick another account' 'INFO' 'DarkGray'
    } else {
      Write-Cyber 'If this stalls, the cached token expired and needs an interactive sign-in.' 'INFO' 'DarkGray'
    }
  }
  # Make sure the hint is on screen before Connect-MgGraph blocks.
  [Console]::Out.Flush()

  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  try {
    Connect-MgGraph @connArgs
  } catch {
    throw "Sign-in failed: $($_.Exception.Message). EntraGate needs an interactive browser session on first sign-in — there is no device code fallback."
  }

  $ctx = Get-MgContext
  if (-not $ctx -or -not $ctx.Account) {
    # Connect-MgGraph does NOT throw when the interactive browser flow times out: it
    # returns normally after roughly 120s having established nothing. Without this
    # branch the user just sees a two-minute freeze and then a bare "Login failed."
    if ($sw.Elapsed.TotalSeconds -ge 90) {
      $why = if ($expectBrowser) { 'the browser flow was never completed' }
             else { "the cached token for $($cached.Account) is no longer usable, so MSAL fell back to the browser" }
      throw ("Sign-in timed out after $([int]$sw.Elapsed.TotalSeconds)s — $why " +
             "(MSAL returns silently on timeout).`n" +
             "  • A sign-in-frequency Conditional Access policy forces periodic interactive re-auth; " +
             "run EntraGate in a real terminal and complete the browser sign-in.`n" +
             "  • If no browser opened, check your default browser.`n" +
             "  • If you did sign in but only after the timeout, the token IS cached now — just run EntraGate again.`n" +
             '  • To switch identity deliberately, re-run with -ForceLogin.')
    }
    throw ("Sign-in did not produce a Graph session$(if ($TenantId) { " for tenant '$TenantId'" }). " +
           'Verify the tenant is correct and that your account exists in it.')
  }
  # Prove the token actually works before reporting success — a context alone does not
  # mean Graph will accept it. Keep the object: it carries the object id the dashboard
  # needs, so this doubles as the Get-GateUserId warm-up instead of a throwaway call.
  $me = Invoke-MgGraphRequest -Method GET -OutputType PSObject -ErrorAction Stop `
          -Uri 'https://graph.microsoft.com/v1.0/me?$select=id'
  Write-Cyber "Signed in as: $($ctx.Account)" 'OK' 'Green'

  # The SDK never updates its hint. If we ended up as a DIFFERENT account than the hint
  # named (silent reuse failed and another account was picked in the browser), the hint
  # is stale now: drop it so the next launch records this account instead of trying the
  # old one first. The same account in another tenant (a guest) is left alone.
  if ($cached -and $cached.Account -and $ctx.Account -and ($ctx.Account -ine [string]$cached.Account) -and (Test-Path -LiteralPath (Get-GateAuthRecordPath))) {
    if (Remove-GateAuthRecord) {
      Write-Cyber "Cached account hint named $($cached.Account); dropped. The next launch opens the browser once, then remembers $($ctx.Account)." 'INFO' 'DarkGray'
    }
  }

  # Reset cached state
  $script:GateSession.GraphConnected   = $true
  $script:GateSession.CachedTenantName = $null
  $script:GateSession.CachedUserId     = $me.id
  $script:GateSession.RoleNames        = $null
}

function Connect-GateGraph {
  <#
  .SYNOPSIS  Ensure a valid Graph session — reuse, switch, or fresh login.
  .DESCRIPTION
    Reuses a live session that already satisfies -TenantId without prompting, so a
    relaunch costs no keystrokes and the module stays scriptable. Prompts only on a
    genuine tenant mismatch. -ForceLogin always re-authenticates.
    Called automatically by Start-EntraGate; individual modules can also call it.
  #>
  param(
    [string] $TenantId,
    [switch] $ForceLogin
  )

  # A UPN is not a tenant. Catch it here, before it can look like a tenant mismatch or
  # be handed to Connect-MgGraph as an authority that can never resolve.
  if ($TenantId -match '@') {
    throw ("'-TenantId $TenantId' looks like a user principal name. Pass the tenant instead: " +
           "the domain after '@' ($(($TenantId -split '@')[-1])) or the tenant GUID.")
  }

  # Reset per-session caches
  $script:GateSession.CachedTenantName = $null
  $script:GateSession.AzConnected      = $false
  $script:GateSession.RoleNames        = $null

  if ($ForceLogin) { Invoke-GateGraphLogin -TenantId $TenantId -Reset; return }

  $ctx = Get-MgContext -ErrorAction SilentlyContinue
  if ($ctx -and $ctx.Account) {
    $alive = $false
    try {
      Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me' -ErrorAction Stop | Out-Null
      $alive = $true
    } catch { Write-Verbose "Graph liveness probe failed (treating session as dead): $($_.Exception.Message)" }

    if ($alive) {
      # A domain-form -TenantId can never equal the GUID in $ctx.TenantId, so only
      # consult verified domains (one Graph call) when the cheap checks say "mismatch".
      # Getting this wrong forces a needless interactive re-login on every launch.
      $tenantOk = Test-GateTenantMatch -Requested $TenantId -ContextTenantId $ctx.TenantId -Account $ctx.Account
      if (-not $tenantOk -and $TenantId -and -not (Test-GateGuid $TenantId)) {
        $tenantOk = Test-GateTenantMatch -Requested $TenantId -ContextTenantId $ctx.TenantId `
                      -Account $ctx.Account -VerifiedDomains (Get-GateVerifiedDomains)
      }
      $tenantMismatch = -not $tenantOk

      # Reuse requires the cached token to cover ALL required scopes; otherwise the
      # first write (PIM/break-glass) would fail with an authorization error. Re-consent
      # incrementally (no -Reset — keep the account) instead of falsely reusing.
      if ($ctx.Scopes -and -not $tenantMismatch) {
        $missingScopes = @($script:RequiredGraphScopes | Where-Object { $_ -notin $ctx.Scopes })
        if ($missingScopes.Count -gt 0) {
          Write-Cyber "Cached session missing $($missingScopes.Count) required scope(s) — re-consenting." 'WARN' 'Yellow'
          Invoke-GateGraphLogin -TenantId $TenantId
          return
        }
      }

      # A live session that already satisfies the request is reused WITHOUT prompting.
      # The old code asked [C]ontinue/[S]witch/[Q]uit here on every call, which cost a
      # keystroke on each launch and made the module unusable from a script. Switching
      # identity is an explicit action instead: -ForceLogin, or [S] in menu 9.
      if (-not $tenantMismatch) {
        Write-Cyber "Reusing session: $($ctx.Account)" 'OK' 'Green'
        $script:GateSession.GraphConnected = $true
        return
      }

      # Genuine tenant mismatch — this one does need a decision.
      if (-not (Test-GateInteractiveHost)) {
        throw ("Existing Graph session is $($ctx.Account) (tenant $($ctx.TenantId)) but '$TenantId' was " +
               'requested; cannot switch tenant without a terminal. Re-run interactively, or drop -TenantId ' +
               'to use the signed-in tenant.')
      }

      Write-Host ""
      Write-Host "Signed in to a different tenant than requested:" -ForegroundColor Yellow
      Write-Host ("  Account   : {0}" -f $ctx.Account)
      Write-Host ("  Tenant    : {0}" -f $ctx.TenantId)
      Write-Host ("  Requested : {0}" -f $TenantId)
      Write-Host ""
      Write-Host "  [S] Switch to requested tenant (browser)   [C] Continue in current tenant   [Q] Quit" -ForegroundColor Cyan
      switch -Regex ((Read-Host 'Select [S/C/Q]').Trim()) {
        '^[Qq]$' { throw 'Aborted by user.' }
        '^[Cc]$' {
          Write-Cyber "Continuing in $($ctx.TenantId)." 'OK' 'Green'
          $script:GateSession.GraphConnected = $true
          return
        }
        default { Invoke-GateGraphLogin -TenantId $TenantId -Reset; return }
      }
    }
  }

  Invoke-GateGraphLogin -TenantId $TenantId
}

function Connect-GateAzure {
  <#
  .SYNOPSIS  Lazy Azure connection — validates identity matches Graph session.
  .DESCRIPTION
    Only called when Azure Resources PIM is needed. Ensures Az identity
    matches the active Graph identity to prevent cross-tenant leaks.
  #>
  param([string]$TenantId)

  if ($script:GateSession.AzConnected) { return }

  # Ensure Az modules
  if (-not (Get-Module -ListAvailable -Name 'Az.Accounts')) {
    throw "Az.Accounts not installed. Run: Install-Module Az.Accounts -Scope CurrentUser -Force"
  }
  if (-not (Get-Module -ListAvailable -Name 'Az.Resources')) {
    throw "Az.Resources not installed. Run: Install-Module Az.Resources -Scope CurrentUser -Force"
  }
  Import-Module Az.Accounts  -ErrorAction Stop | Out-Null
  Import-Module Az.Resources -ErrorAction Stop | Out-Null

  # Truth from Graph
  $graphCtx = Get-MgContext -ErrorAction SilentlyContinue
  if (-not $graphCtx -or -not $graphCtx.Account) {
    throw "No Graph session — connect to Graph first."
  }
  $expectedUpn = $graphCtx.Account
  # Connect-AzAccount -Tenant requires a tenant GUID, not a domain, when signing in with a
  # B2B/guest account (documented API limitation). $TenantId may be a domain, and the Graph
  # context always holds the GUID — so prefer the GUID unless the caller supplied one.
  $expectedTenant = if ($TenantId -and (Test-GateGuid $TenantId)) { $TenantId } else { $graphCtx.TenantId }

  # Match on Account.Id only — Tenant.Id reflects the subscription tenant, not the Entra tenant.
  $matchCtx = Get-AzContext -ListAvailable -ErrorAction SilentlyContinue |
    Where-Object { $_.Account -and $_.Account.Id -ieq $expectedUpn } |
    Select-Object -First 1

  if ($matchCtx) {
    Select-AzContext -InputObject $matchCtx -ErrorAction Stop | Out-Null
    Write-Cyber "Az context reused: $($matchCtx.Account.Id)" 'OK' 'Green'
    $script:GateSession.AzConnected = $true
    return
  }

  $azCtx = Get-AzContext -ErrorAction SilentlyContinue
  if ($azCtx -and $azCtx.Account -and $azCtx.Account.Id -ine $expectedUpn) {
    Write-Cyber "Active Az context belongs to a different identity — clearing." 'WARN' 'Yellow'
    try { Clear-AzContext -Scope Process -Force -ErrorAction SilentlyContinue | Out-Null } catch {}
  }

  Write-Cyber "Connecting to Azure as $expectedUpn..." 'AUTH' 'Yellow'
  $azArgs = @{
    Tenant        = $expectedTenant
    AccountId     = $expectedUpn
    WarningAction = 'SilentlyContinue'
  }
  # Az PowerShell's interactive login shows a tenant/subscription picker every time
  # (LoginExperienceV2). EntraGate never relies on the default subscription — every PIM
  # query passes an explicit -Scope — so the picker is pure friction. Setting
  # LoginExperienceV2 to Off would skip it, but Microsoft advises against that: it silently
  # adopts "the first tenant and subscription returned by Azure", which is a poor property
  # for a privileged tool. Naming a subscription is the deterministic way to skip it.
  $cfg = Get-GateConfig -TenantId $graphCtx.TenantId -Account $expectedUpn
  if ($cfg.AzureSubscriptionId) {
    $azArgs.Subscription = $cfg.AzureSubscriptionId
    Write-Cyber "Using configured subscription $($cfg.AzureSubscriptionId)." 'INFO' 'DarkGray'
  } else {
    Write-Cyber "Azure will ask which subscription to use — set azureSubscriptionId in $(Get-GateConfigPath) to skip this." 'INFO' 'DarkGray'
  }
  Connect-AzAccount @azArgs | Out-Null

  # Verify
  $newCtx = Get-AzContext -ErrorAction SilentlyContinue
  if (-not $newCtx -or $newCtx.Account.Id -ine $expectedUpn) {
    throw "Azure login returned wrong identity."
  }
  Write-Cyber "Az session OK: $($newCtx.Account.Id)" 'OK' 'Green'
  $script:GateSession.AzConnected = $true
}

function Get-GateUserId {
  <# .SYNOPSIS  Returns the current user's object ID (cached). #>
  if ($script:GateSession.CachedUserId) { return $script:GateSession.CachedUserId }
  try {
    $me = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me' -ErrorAction Stop
    if ($me -and $me.id) {
      $script:GateSession.CachedUserId = $me.id
      return $me.id
    }
  } catch { Write-Verbose "Get-GateUserId /me failed: $($_.Exception.Message)" }
  try {
    $acct = (Get-MgContext).Account
    $u = Invoke-MgGraphRequest -Method GET -Uri ('https://graph.microsoft.com/v1.0/users/' + $acct + '?$select=id') -ErrorAction Stop
    if ($u -and $u.id) {
      $script:GateSession.CachedUserId = $u.id
      return $u.id
    }
    throw "no id returned"
  } catch { throw "Could not resolve current user: $($_.Exception.Message)" }
}

function Get-GateTenantName {
  <# .SYNOPSIS  Returns the org display name (cached per session). #>
  if ($script:GateSession.CachedTenantName) { return $script:GateSession.CachedTenantName }
  try {
    $org  = Invoke-GateGraphGet 'v1.0/organization?$select=id,displayName'
    $name = (@($org) | Select-Object -First 1).displayName
    if ($name) {
      $script:GateSession.CachedTenantName = $name
      return $name
    }
  } catch { Write-Verbose "Get-GateTenantName org lookup failed: $($_.Exception.Message)" }
  try {
    $tid = (Get-MgContext).TenantId
    $script:GateSession.CachedTenantName = $tid
    return $tid
  } catch { Write-Verbose "Get-GateTenantName tenant-id fallback failed: $($_.Exception.Message)" }
  return 'Unknown'
}
