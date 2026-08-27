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
  param([string]$Path = (Join-Path $HOME '.mg/mg.authrecord.json'))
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

function Invoke-GateGraphLogin {
  <# .SYNOPSIS  Sign in to Microsoft Graph.
     Without -Reset, this reuses the persistent CurrentUser token cache SILENTLY
     (no browser) when a valid token exists, and opens the browser only on a cache
     miss — that is what gives cross-session single sign-on. With -Reset (switch
     account / forced re-login), the cached session and persistent token cache are
     cleared first so the next sign-in truly re-authenticates. #>
  param([string]$TenantId, [switch]$Reset)

  if ($Reset) {
    # Disconnect-MgGraph removes the cached account for the current context scope — it
    # is the supported way to clear the persistent CurrentUser token cache. (There is
    # NO Clear-MgContext cmdlet in the Graph SDK; the previous guarded call silently
    # no-op'd, so switch-account did not actually purge the cache.)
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

  # Only pin -TenantId when we actually need to move tenant. Passing it when the
  # cached account already belongs to that tenant makes MSAL discard the cached
  # token and go interactive, which is the whole 2-minute stall below.
  $cached      = Get-GateAuthRecord
  $cachedFits  = $cached -and (Test-GateTenantMatch -Requested $TenantId `
                                -ContextTenantId $cached.TenantId -Account $cached.Account)
  if ($TenantId -and -not $cachedFits) { $connArgs.TenantId = $TenantId }

  # Predict whether a browser is unavoidable so we can warn first (TTY) or fail
  # fast instead of blocking (no TTY). Reset always re-authenticates.
  $expectBrowser  = [bool]$Reset -or -not $cachedFits
  $canPromptHuman = Test-GateInteractiveHost

  if ($expectBrowser -and -not $canPromptHuman) {
    $who = if ($cached) { "cached account is $($cached.Account)" } else { 'no cached account' }
    throw ("Interactive sign-in is required$(if ($TenantId) { " for tenant '$TenantId'" }) but this " +
           "session has no terminal to complete it in ($who).`n" +
           'Run EntraGate in a real terminal once to sign in — the token is then cached ' +
           '(ContextScope CurrentUser) and later headless runs reuse it silently.')
  }

  # Reuses the cached token silently when valid; otherwise interactive browser auth
  # (authorization code + PKCE). Device code is intentionally not used: it is a common
  # phishing vector, and Microsoft recommends blocking it tenant-wide via Conditional Access.
  if ($expectBrowser) {
    Write-Cyber "Opening browser for sign-in$(if ($TenantId) { " — tenant $TenantId" })..." 'AUTH' 'Yellow'
    Write-Cyber 'Complete sign-in in the browser. MSAL waits about 2 minutes, then gives up.' 'INFO' 'DarkGray'
  } else {
    # A cached ACCOUNT does not guarantee a usable refresh token: a sign-in-frequency
    # Conditional Access policy (or a revoked/expired token) makes MSAL fall back to the
    # browser anyway. So do not claim reuse before it has actually happened.
    Write-Cyber "Signing in as $($cached.Account) (cached token)..." 'AUTH' 'Yellow'
    if (-not $canPromptHuman) {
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

  # Reset cached state
  $script:GateSession.GraphConnected   = $true
  $script:GateSession.CachedTenantName = $null
  $script:GateSession.CachedUserId     = $me.id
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

  # Reset per-session caches
  $script:GateSession.CachedTenantName = $null
  $script:GateSession.AzConnected      = $false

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
