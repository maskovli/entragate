# ── posture/EntraPosture.psm1 · Shared library for the EntraPosture toolkit ──
#
# READ-ONLY. This module issues GET requests only. There is no write path and there
# will not be one — Tests/Posture.Hygiene.Tests.ps1 fails the build if a POST/PATCH/
# PUT/DELETE method or a ReadWrite scope appears anywhere under posture/.
#
# The output contract this file implements is documented in posture/README.md.
# Read that before changing anything here: the collectors, the orchestrator and any
# later document generator are all written against it.
#
# Central design rule — "could not read" is never "zero":
#   Every Graph read returns a New-PostureResult envelope whose Count is $null unless
#   Status is Ok. A missing scope rendered as "0 non-compliant devices" reads as a clean
#   bill of health, and that is how a tool loses a customer's trust. The same discipline
#   is already in ../Private/Dashboard.ps1.

Set-StrictMode -Version Latest

$script:GraphV1   = 'https://graph.microsoft.com/v1.0'
$script:GraphBeta = 'https://graph.microsoft.com/beta'

# Sign-in log retention: 7 days on Free, 30 days on both P1 and P2.
# https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention
$script:RetentionDaysPremium = 30
$script:RetentionDaysFree    = 7

# Delegated read-only scopes. Requested as ONE consent so a run never prompts twice.
# Each carries the reads that need it, so a Denied result can name the right one.
$script:RequiredScopes = [ordered]@{
  'AuditLog.Read.All'                       = 'sign-in logs, authentication method reports'
  'Directory.Read.All'                      = 'tenant licensing resolution (signIns fails intermittently without it)'
  'Policy.Read.All'                         = 'authentication methods policy, strengths, authorization, cross-tenant'
  'Policy.Read.ConditionalAccess'           = 'Conditional Access policies and applied-policy telemetry on sign-ins'
  'User.Read.All'                           = 'user inventory for the MFA-gap join'
  'Group.Read.All'                          = 'CA include/exclude group membership expansion'
  'Device.Read.All'                         = 'Entra device inventory and trust type'
  'UserAuthenticationMethod.Read.All'       = 'per-user registered methods (break-glass FIDO2 check)'
  'RoleManagement.Read.Directory'           = 'directory role assignments and eligibility'
  'Organization.Read.All'                   = 'tenant name, verified domains, subscribed SKUs'
  'DeviceManagementManagedDevices.Read.All' = 'Intune device compliance and OS version'
}

# Directory roles that grant the reporting surface. Named in Denied results because
# delegated access is scope INTERSECT *active* role: an account whose Reports Reader is
# PIM-eligible but not activated gets a 403 with a technically perfect token, and
# diagnosing that as a scope problem sends people down the wrong path entirely.
$script:ReportingRoles = @('Reports Reader', 'Security Reader', 'Global Reader')

# Run-level caveat store. Reset-PostureRun clears it; Get-PostureGraphSet registers
# automatically on any non-Ok status so a collector cannot forget to.
$script:Caveats = [System.Collections.Generic.List[object]]::new()

# ── Console output ──────────────────────────────────────────────────────────────
# Standalone copy of the Write-Cyber tag vocabulary from ../Private/UI.ps1 (OK, ERR,
# WARN, AUTH, INFO, SKIP). Copied rather than imported: this module must not depend on
# the EntraGate module being loaded.

function Write-PostureTag {
  <#
  .SYNOPSIS  Tagged status line. Mirrors Write-Cyber in ../Private/UI.ps1.
  .EXAMPLE   Write-PostureTag 'Read 412 devices' OK
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory, Position = 0)][string]$Message,
    [Parameter(Position = 1)][ValidateSet('OK', 'ERR', 'WARN', 'AUTH', 'INFO', 'SKIP')][string]$Tag = 'INFO',
    [Parameter(Position = 2)][string]$Color
  )
  $default = @{ OK = 'Green'; ERR = 'Red'; WARN = 'Yellow'; AUTH = 'Cyan'; INFO = 'Gray'; SKIP = 'DarkGray' }
  if (-not $Color) { $Color = $default[$Tag] }
  Write-Host ('[{0,-4}] ' -f $Tag) -NoNewline -ForegroundColor $default[$Tag]
  Write-Host $Message -ForegroundColor $Color
}

function Write-PostureSignal {
  <#
  .SYNOPSIS  Numbered diagnostic section header.
  .DESCRIPTION
    The house layout from ../_standalone/Test-EntraSignInFrequency.ps1: numbered
    "=== SIGNAL n ===" sections, each stating the question it answers, closing on
    Write-PostureVerdict. Readers follow the signals in order rather than hunting a wall
    of tables for the one number that matters.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Number,
    [Parameter(Mandatory)][string]$Question
  )
  Write-Host ''
  Write-Host ('=== SIGNAL {0}: {1} ===' -f $Number, $Question) -ForegroundColor Cyan
}

function Write-PostureVerdict {
  <#
  .SYNOPSIS  Closing verdict block stating how to read the signals above.
  .PARAMETER Lines  Ordered reading guidance. Say what the combination means, not just
                    what each signal said — the correlation is the finding.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string[]]$Lines)
  Write-Host ''
  Write-Host '=== VERDICT ===' -ForegroundColor Cyan
  foreach ($l in $Lines) { Write-Host "  $l" }
  Write-Host ''
}

# ── Read-status contract ────────────────────────────────────────────────────────

function New-PostureResult {
  <#
  .SYNOPSIS  The read-status envelope every Graph read returns.
  .DESCRIPTION
    Count is $null unless Status is Ok. That single rule is what stops "could not read"
    from being rendered as "zero" downstream — see posture/README.md for the full status
    semantics table.

    Pure: registers no caveat and touches no module state, so it is directly testable.
    Get-PostureGraphSet does the caveat registration.
  .OUTPUTS
    PSCustomObject with Status, Items, Count, Endpoint, Scope, Role, Reason, Raw, Window.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]
    [ValidateSet('Ok', 'Denied', 'NotLicensed', 'Empty', 'Throttled', 'Error', 'Skipped', 'Unknown')]
    [string]$Status,

    [object[]]$Items,
    [string]$Endpoint,
    [string]$Scope,
    [string]$Role,
    [string]$Reason,
    [object]$Raw,
    [hashtable]$Window
  )

  $itemArray = @($Items | Where-Object { $null -ne $_ })

  # Count is a fact only when the read succeeded. Anything else is unknown, not zero.
  $count = if ($Status -eq 'Ok') { $itemArray.Count } else { $null }

  [pscustomobject]@{
    Status   = $Status
    Items    = $itemArray
    Count    = $count
    Endpoint = $Endpoint
    Scope    = $Scope
    Role     = $Role
    Reason   = $Reason
    Raw      = $Raw
    Window   = $Window
  }
}

function Get-PostureProp {
  <#
  .SYNOPSIS  Read a property that Graph may have omitted, without throwing.
  .DESCRIPTION
    Graph omits properties that are null or were not selected, and under
    Set-StrictMode -Version Latest reading an absent property on a PSObject throws
    PropertyNotFoundException. So every OPTIONAL field on a Graph response goes through
    here: a tenant that simply never set onPremisesSyncEnabled must not crash a
    collection run halfway through.

    Handles both PSObject (from -OutputType PSObject) and hashtable responses.
  #>
  [CmdletBinding()]
  param(
    [object]$Object,
    [Parameter(Mandatory)][string]$Name,
    [object]$Default = $null
  )
  if ($null -eq $Object) { return $Default }
  if ($Object -is [System.Collections.IDictionary]) {
    if ($Object.Contains($Name)) { return $Object[$Name] }
    return $Default
  }
  $prop = $Object.PSObject.Properties[$Name]
  if ($prop) {
    if ($null -eq $prop.Value) { return $Default }
    return $prop.Value
  }
  return $Default
}

function Add-PostureCaveat {
  <#
  .SYNOPSIS  Record one gap in coverage for the report's caveats table.
  .DESCRIPTION
    The caveats table in a delivered report is generated from these rows, never retyped.
    That is what keeps a report honest about its own blind spots — the runbook this
    toolkit reproduces got its Intune 403 into print precisely because the gap was
    recorded rather than quietly dropped.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Section,
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$Status,
    [string]$Reason,
    [string]$Scope,
    [string]$Role,
    [Parameter(Mandatory)][string]$Impact
  )
  $script:Caveats.Add([pscustomobject]@{
      Section = $Section
      Source  = $Source
      Status  = $Status
      Reason  = $Reason
      Scope   = $Scope
      Role    = $Role
      Impact  = $Impact
    })
}

function Get-PostureCaveat {
  <# .SYNOPSIS  Every caveat recorded in this run, in registration order. #>
  [CmdletBinding()]
  param()
  return @($script:Caveats)
}

function Reset-PostureRun {
  <# .SYNOPSIS  Clear run state. Call at the start of a collector so re-runs in one session are clean. #>
  [CmdletBinding()]
  param()
  $script:Caveats.Clear()
}

# ── Graph error triage ──────────────────────────────────────────────────────────

function Resolve-PostureGraphError {
  <#
  .SYNOPSIS  Classify a Graph failure into a Status plus an actionable reason.
  .DESCRIPTION
    Generalised from the typed triage in the SGDN tooling
    (customers/saint-gobain/sgdn/iam/import/_shared/Get-OTLastLogon-Cloud.ps1). The
    distinctions are not cosmetic — they change what a consultant does next:

      NotLicensed   the finding is unavailable, not absent. Nothing to fix in the tenant.
      Denied        a coverage gap in THIS run. Names the scope AND the directory role,
                    because delegated access is scope INTERSECT *active* role.
      Throttled     re-running works. Not a tenant finding at all.
      Error         everything else; surface the reason, compute nothing over it.

    Takes the message and status code rather than an ErrorRecord so it is testable
    against synthetic payloads without a Graph connection.
  .OUTPUTS
    PSCustomObject with Status, Reason, Retryable.
  #>
  [CmdletBinding()]
  param(
    [string]$Message,
    [int]$StatusCode = 0,
    [switch]$RetriesExhausted
  )

  $msg = [string]$Message

  # Premium-licence gate. Graph returns this for signIns, signInActivity and the
  # authenticationMethods reports on a tenant without Entra ID P1/P2.
  if ($msg -match 'NonPremiumTenant|RequestFromNonPremiumTenantOrB2CTenant|tenant doesn''t have premium|neither tenant is B2C') {
    return [pscustomobject]@{
      Status    = 'NotLicensed'
      Reason    = 'Requires Microsoft Entra ID P1 or P2. This finding is unavailable on the current licence, not absent from the tenant.'
      Retryable = $false
    }
  }

  # Authorisation. Scope and role are filled in by the caller, which knows which read failed.
  if ($StatusCode -in 401, 403 -or
      $msg -match 'Authorization_RequestDenied|Access is denied|Insufficient privileges|Forbidden|Unauthorized') {
    return [pscustomobject]@{
      Status    = 'Denied'
      Reason    = ('Access denied. Delegated access needs the scope AND an *active* directory role ({0}) — a PIM-eligible but unactivated role returns 403 with a valid token. Graph said: {1}' -f
                    ($script:ReportingRoles -join ' / '), $msg)
      Retryable = $false
    }
  }

  if ($StatusCode -eq 429 -or $msg -match '\b429\b|too many requests|throttl') {
    return [pscustomobject]@{
      Status    = if ($RetriesExhausted) { 'Throttled' } else { 'Error' }
      Reason    = 'Graph throttled this read beyond the retry budget. Re-run later; this is not a tenant finding.'
      Retryable = $true
    }
  }

  if ($StatusCode -ge 500 -and $StatusCode -lt 600) {
    return [pscustomobject]@{
      Status    = 'Error'
      Reason    = ('Graph returned HTTP {0}. Transient service-side failure; re-run before treating it as a finding.' -f $StatusCode)
      Retryable = $true
    }
  }

  # Resource genuinely absent, e.g. an unconfigured cross-tenant partner or an
  # optional policy object. Distinct from Denied: nothing is being withheld.
  if ($StatusCode -eq 404 -or $msg -match 'ResourceNotFound|Request_ResourceNotFound') {
    return [pscustomobject]@{
      Status    = 'Empty'
      Reason    = 'Graph reports the resource does not exist. Treated as genuinely not configured.'
      Retryable = $false
    }
  }

  return [pscustomobject]@{
    Status    = 'Error'
    Reason    = if ($msg) { $msg } else { 'Unclassified Graph failure with no message.' }
    Retryable = $false
  }
}

function Get-PostureRequiredScope {
  <# .SYNOPSIS  The delegated read-only scope set, as an ordered map of scope -> what needs it. #>
  [CmdletBinding()]
  param([switch]$NamesOnly)
  if ($NamesOnly) { return @($script:RequiredScopes.Keys) }
  return $script:RequiredScopes
}

# ── Graph access ────────────────────────────────────────────────────────────────

function Invoke-PostureGraph {
  <#
  .SYNOPSIS  One GET against Graph, with retry on 429 / 5xx / client timeout.
  .DESCRIPTION
    Ported from Invoke-IXGraph in personal/epm/tools/intune-xtenant/IntuneXTenant.psm1 —
    the only implementation in the workspace that reads the real Retry-After header
    rather than guessing a fixed backoff, and the only one that treats a swallowed
    HttpClient timeout as retryable. Both matter on the report endpoints, which are
    aggressively throttled.

    GET only. Method is not a parameter, by design: this module has no write path.
  .PARAMETER Uri
    Absolute, or version-relative ("v1.0/users", "beta/auditLogs/signIns").
  .OUTPUTS
    The raw Graph response as a PSObject. Throws on non-retryable failure — callers
    that want an envelope go through Get-PostureGraphSet.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Uri,
    [int]$MaxRetries = 5
  )

  if ($Uri -notmatch '^https?://') { $Uri = 'https://graph.microsoft.com/' + $Uri.TrimStart('/') }

  $attempt = 0
  while ($true) {
    try {
      return Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject -ErrorAction Stop
    }
    catch {
      $ex = $_.Exception
      $status = 0
      try { $status = [int]$ex.Response.StatusCode } catch { $status = 0 }

      # A cancelled HttpClient task surfaces as a TaskCanceledException, not an HTTP
      # status. Without this branch a slow tenant looks like a hard failure.
      $isTimeout = ($ex -is [System.Threading.Tasks.TaskCanceledException]) -or
                   ($ex.InnerException -is [System.Threading.Tasks.TaskCanceledException]) -or
                   ($ex.Message -match 'HttpClient\.Timeout')
      $isThrottle = ($status -eq 429) -or ($ex.Message -match '\b429\b|too many requests|throttl')
      $isServer   = ($status -ge 500 -and $status -lt 600)

      if (($isTimeout -or $isThrottle -or $isServer) -and $attempt -lt $MaxRetries) {
        $wait = 30
        if ($isThrottle) {
          # Honour what Graph actually asked for. Guessing either wastes time or
          # gets throttled again on the retry.
          try {
            $h = $ex.Response.Headers
            if ($h.RetryAfter -and $h.RetryAfter.Delta) { $wait = [int]$h.RetryAfter.Delta.TotalSeconds }
          } catch { $wait = 30 }
        }
        elseif ($isTimeout) { $wait = 10 }

        $reason = if ($isThrottle) { '429 throttle' } elseif ($isTimeout) { 'client timeout' } else { "HTTP $status" }
        Write-PostureTag ('Retry ({0}) in {1}s — attempt {2}/{3}' -f $reason, $wait, ($attempt + 1), $MaxRetries) WARN
        Start-Sleep -Seconds $wait
        $attempt++
        continue
      }

      # Mark exhaustion so Resolve-PostureGraphError can distinguish Throttled from Error.
      if ($isThrottle) { $ex.Data['PostureRetriesExhausted'] = $true }
      throw
    }
  }
}

function Get-PostureGraphSet {
  <#
  .SYNOPSIS  Paged Graph read returning a New-PostureResult envelope. Never throws.
  .DESCRIPTION
    Accumulates into a List[object] rather than "$items += $resp.value", which is O(n^2)
    array reallocation — the shape used in ../Private/Auth.ps1:65. On the report
    endpoints, which return hundreds of pages, that difference is measurable.

    Registers a caveat automatically on any non-Ok status. Automatic rather than left to
    the caller because a forgotten caveat is exactly the failure this design exists to
    prevent: a section silently missing from the report reads as a section with nothing
    to report.
  .PARAMETER Section
    Report section this read belongs to. Used for caveat attribution.
  .PARAMETER Impact
    What the report loses if this read fails. Written for a customer to read.
  .PARAMETER Single
    The endpoint returns one object, not a collection (policy singletons).
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Uri,
    [Parameter(Mandatory)][string]$Section,
    [Parameter(Mandatory)][string]$Impact,
    [string]$Scope,
    [int]$MaxPages = 200,
    [switch]$Single,
    [hashtable]$Window
  )

  $role = $script:ReportingRoles -join ' / '

  try {
    $first = Invoke-PostureGraph -Uri $Uri

    if ($Single -or -not ($first.PSObject.Properties.Name -contains 'value')) {
      return New-PostureResult -Status Ok -Items @($first) -Endpoint $Uri -Scope $Scope -Role $role -Window $Window
    }

    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($v in @(Get-PostureProp $first 'value' @())) { $items.Add($v) }

    # @odata.nextLink is ABSENT on the last page, not null — and under
    # Set-StrictMode -Version Latest reading an absent property throws. Every
    # single-page read would fail. Same for 'value' above on an odd response shape.
    $next = Get-PostureProp $first '@odata.nextLink'
    $page = 1
    while ($next -and $page -lt $MaxPages) {
      $resp = Invoke-PostureGraph -Uri $next
      foreach ($v in @(Get-PostureProp $resp 'value' @())) { $items.Add($v) }
      $next = Get-PostureProp $resp '@odata.nextLink'
      $page++
    }

    # A truncated read is not a complete one. Say so rather than reporting the partial
    # count as the tenant total.
    if ($next) {
      Add-PostureCaveat -Section $Section -Source $Uri -Status 'Ok' `
        -Reason ('Stopped after {0} pages ({1} records); more data remained.' -f $MaxPages, $items.Count) `
        -Scope $Scope -Role $role `
        -Impact ('{0} — counts are a lower bound, not the tenant total.' -f $Impact)
    }

    if ($items.Count -eq 0) {
      return New-PostureResult -Status Empty -Items @() -Endpoint $Uri -Scope $Scope -Role $role `
        -Reason 'Graph returned 200 with no records.' -Window $Window
    }

    return New-PostureResult -Status Ok -Items $items.ToArray() -Endpoint $Uri -Scope $Scope -Role $role -Window $Window
  }
  catch {
    $ex = $_.Exception
    $code = 0
    try { $code = [int]$ex.Response.StatusCode } catch { $code = 0 }
    $exhausted = $false
    try { $exhausted = [bool]$ex.Data['PostureRetriesExhausted'] } catch { $exhausted = $false }

    # ErrorDetails carries the Graph error body; Exception.Message is often just the
    # HTTP status, which classifies nothing.
    $body = $null
    try { $body = $_.ErrorDetails.Message } catch { $body = $null }
    if (-not $body) { $body = $ex.Message }

    $triage = Resolve-PostureGraphError -Message $body -StatusCode $code -RetriesExhausted:$exhausted

    Add-PostureCaveat -Section $Section -Source $Uri -Status $triage.Status `
      -Reason $triage.Reason -Scope $Scope -Role $role -Impact $Impact

    return New-PostureResult -Status $triage.Status -Items @() -Endpoint $Uri `
      -Scope $Scope -Role $role -Reason $triage.Reason -Raw $body -Window $Window
  }
}

function Test-PostureCaTelemetryTrustworthy {
  <#
  .SYNOPSIS  Can an empty appliedConditionalAccessPolicies array be believed?
  .DESCRIPTION
    THE trap in this whole toolkit. appliedConditionalAccessPolicies on a sign-in comes
    back EMPTY rather than erroring when the caller lacks Policy.Read.ConditionalAccess.
    Read naively, that yields "no Conditional Access policy applied to any sign-in" — a
    confident, catastrophic false negative in a customer deliverable.

    So: probe the CA policy endpoint first. If the probe is denied, CA effectiveness is
    Denied, not Empty. No collector may interpret that property without coming through
    here.
  .OUTPUTS
    PSCustomObject with Trustworthy (bool), Status, Reason.
  #>
  [CmdletBinding()]
  param([string]$Section = 'conditionalAccess')

  $probe = Get-PostureGraphSet -Uri "$script:GraphV1/identity/conditionalAccess/policies?`$top=1" `
    -Section $Section -Scope 'Policy.Read.ConditionalAccess' `
    -Impact 'Conditional Access effectiveness cannot be assessed — applied-policy telemetry on sign-ins is unreadable and would appear as "no policy applied".'

  if ($probe.Status -eq 'Ok' -or $probe.Status -eq 'Empty') {
    return [pscustomobject]@{
      Trustworthy = $true
      Status      = 'Ok'
      Reason      = 'CA policy endpoint is readable, so an empty applied-policy array on a sign-in is a genuine "not applied".'
    }
  }

  return [pscustomobject]@{
    Trustworthy = $false
    Status      = $probe.Status
    Reason      = ('CA policy endpoint is not readable ({0}). Empty applied-policy arrays cannot be distinguished from missing permission, so CA effectiveness is reported as {0} rather than "no policy applied". {1}' -f $probe.Status, $probe.Reason)
  }
}

# ── Connection and tenant context ───────────────────────────────────────────────

function Connect-PostureGraph {
  <#
  .SYNOPSIS  Ensure a Graph session that actually holds the scopes this toolkit needs.
  .DESCRIPTION
    Combines two proven patterns:

      ../_standalone/Test-EntraSignInFrequency.ps1 — connect with -ContextScope
      CurrentUser so the token cache persists to disk and re-runs are silent SSO.

      customers/saint-gobain/sgdn/iam/ca/Deploy-CAPolicies.ps1 — diff granted against
      required scopes AFTER connecting and fail loudly. Connect-MgGraph silently reuses
      a cached context whose scopes were never requested, so without the diff the run
      dies mid-collection on a 403 instead of at the door. Then a cheap real read as a
      token test, because a context object is not proof of a working token.

    Device code flow is deliberately not offered: it is a common phishing vector and
    Microsoft recommends blocking it tenant-wide. Same stance as ../Private/Auth.ps1.
  #>
  [CmdletBinding()]
  param(
    [string]$TenantId,
    [switch]$ForceReconnect
  )

  if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) {
    throw 'Microsoft.Graph.Authentication is not installed. Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
  }
  Import-Module Microsoft.Graph.Authentication -ErrorAction Stop | Out-Null

  $required = @($script:RequiredScopes.Keys)

  if ($ForceReconnect) {
    Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
  }

  $ctx = Get-MgContext -ErrorAction SilentlyContinue
  $needLogin = $true

  if ($ctx -and $ctx.Account -and -not $ForceReconnect) {
    $granted = @($ctx.Scopes)
    $missing = @($required | Where-Object { $_ -notin $granted })
    Write-PostureTag ('Existing session: {0} (tenant {1})' -f $ctx.Account, $ctx.TenantId) AUTH
    if ($missing.Count -eq 0) { $needLogin = $false }
    else { Write-PostureTag ('Re-consenting for {0} missing scope(s): {1}' -f $missing.Count, ($missing -join ', ')) WARN }
  }

  if ($needLogin) {
    $connect = @{ Scopes = $required; NoWelcome = $true; ContextScope = 'CurrentUser' }
    # Only pin -TenantId when actually switching: passing it when the cached account
    # already belongs there discards the cached token. See ../CLAUDE.md.
    if ($TenantId -and $ctx -and $ctx.TenantId -ne $TenantId) { $connect.TenantId = $TenantId }
    elseif ($TenantId -and -not $ctx) { $connect.TenantId = $TenantId }

    Write-PostureTag 'Connecting to Microsoft Graph (read-only scopes)...' AUTH
    Connect-MgGraph @connect | Out-Null
    $ctx = Get-MgContext -ErrorAction SilentlyContinue
  }

  if (-not $ctx -or -not $ctx.Account) {
    throw 'No Graph context after connecting. The interactive browser flow returns normally on timeout without throwing — re-run and complete sign-in.'
  }

  # Verify what we actually got. This is the check whose absence produces a mid-run 403.
  $granted = @($ctx.Scopes)
  $missing = @($required | Where-Object { $_ -notin $granted })
  if ($missing.Count -gt 0) {
    throw ("The Graph context is missing required scopes: {0}`nGranted: {1}`nRe-run with -ForceReconnect to re-consent." -f
      ($missing -join ', '), $(if ($granted) { $granted -join ', ' } else { '(none)' }))
  }

  # Preflight: prove the token works before spending a collection run on it.
  try {
    $null = Invoke-PostureGraph -Uri "$script:GraphV1/organization?`$select=id,displayName"
  }
  catch {
    $body = $null
    try { $body = $_.ErrorDetails.Message } catch { $body = $null }
    if (-not $body) { $body = $_.Exception.Message }
    $t = Resolve-PostureGraphError -Message $body
    throw ("Preflight read failed ({0}). {1}`nThe scopes are consented but the directory role may not be active — this toolkit needs {2} as an ACTIVE role, not merely PIM-eligible." -f
      $t.Status, $t.Reason, ($script:ReportingRoles -join ' / '))
  }

  Write-PostureTag ('Connected: {0} — {1} scope(s) granted' -f $ctx.Account, $granted.Count) OK
  return $ctx
}

function Get-PostureTenantContext {
  <#
  .SYNOPSIS  Tenant identity plus the licence facts that gate half the findings.
  .DESCRIPTION
    Licence detection runs up front so licence-gated sections can be marked NotLicensed
    deliberately rather than failing mid-run with an opaque error. It also sets the
    sign-in retention ceiling: 30 days on P1/P2, 7 on Free.
  .OUTPUTS
    PSCustomObject with Id, DisplayName, PrimaryDomain, VerifiedDomains, Account,
    GrantedScopes, HasP1, HasP2, LicenceSource, RetentionDays.
  #>
  [CmdletBinding()]
  param()

  $ctx = Get-MgContext -ErrorAction SilentlyContinue
  if (-not $ctx) { throw 'No Graph context. Call Connect-PostureGraph first.' }

  # /organization returns a COLLECTION, not a singleton — no -Single here, or the
  # envelope itself would be handed back instead of the organization object.
  $orgResult = Get-PostureGraphSet -Uri "$script:GraphV1/organization?`$select=id,displayName,verifiedDomains" `
    -Section 'tenant' -Scope 'Organization.Read.All' `
    -Impact 'Tenant name and verified domains are unavailable; the report is labelled by tenant ID only.'

  $org = if ($orgResult.Status -eq 'Ok') { @($orgResult.Items) | Select-Object -First 1 } else { $null }
  $domains = @()
  $primary = $null
  $vd = @(Get-PostureProp $org 'verifiedDomains' @())
  if ($vd.Count -gt 0) {
    $domains = @($vd | ForEach-Object { Get-PostureProp $_ 'name' } | Where-Object { $_ })
    $primary = @($vd | Where-Object { Get-PostureProp $_ 'isDefault' $false } |
      ForEach-Object { Get-PostureProp $_ 'name' }) | Select-Object -First 1
    if (-not $primary) { $primary = @($domains) | Select-Object -First 1 }
  }

  # Premium detection from subscribedSkus. servicePlans is the reliable signal —
  # SKU part numbers vary across bundles, so match the plan rather than the SKU name.
  $skuResult = Get-PostureGraphSet -Uri "$script:GraphV1/subscribedSkus" `
    -Section 'tenant' -Scope 'Organization.Read.All' `
    -Impact 'Entra ID licence tier is unknown; retention capping and licence-gated findings fall back to the conservative Free assumption.'

  $hasP1 = $null; $hasP2 = $null; $source = 'unknown'
  if ($skuResult.Status -eq 'Ok') {
    $plans = [System.Collections.Generic.List[string]]::new()
    foreach ($sku in $skuResult.Items) {
      foreach ($sp in @(Get-PostureProp $sku 'servicePlans' @())) {
        $n = Get-PostureProp $sp 'servicePlanName'
        if ($n) { $plans.Add([string]$n) }
      }
    }
    # AAD_PREMIUM = Entra ID P1, AAD_PREMIUM_P2 = P2.
    $hasP2 = [bool](@($plans | Where-Object { $_ -eq 'AAD_PREMIUM_P2' }).Count)
    $hasP1 = [bool](@($plans | Where-Object { $_ -in 'AAD_PREMIUM', 'AAD_PREMIUM_P2' }).Count)
    $source = 'subscribedSkus'
  }

  # Unknown licence is treated as Free for capping. Over-reading a window we cannot
  # fill produces an empty result that looks like a clean finding.
  $retention = if ($hasP1 -eq $true) { $script:RetentionDaysPremium } else { $script:RetentionDaysFree }

  [pscustomobject]@{
    Id              = $ctx.TenantId
    DisplayName     = Get-PostureProp $org 'displayName'
    PrimaryDomain   = $primary
    VerifiedDomains = $domains
    Account         = $ctx.Account
    GrantedScopes   = @($ctx.Scopes)
    HasP1           = $hasP1
    HasP2           = $hasP2
    LicenceSource   = $source
    RetentionDays   = $retention
  }
}

function Get-PostureSignInWindow {
  <#
  .SYNOPSIS  Resolve a requested day count against Entra's actual retention ceiling.
  .DESCRIPTION
    Entra retains sign-in logs for 7 days on Free and 30 on both P1 and P2. Silently
    returning 7 days of data for a -Days 90 request is how a false "no legacy
    authentication observed" reaches a customer, so the cap and its reason become machine
    fields the report must print.
  .OUTPUTS
    PSCustomObject with RequestedDays, EffectiveDays, CapReason, From, To.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][int]$RequestedDays,
    [int]$RetentionDays = $script:RetentionDaysPremium
  )

  $effective = $RequestedDays
  $reason = $null
  if ($RequestedDays -gt $RetentionDays) {
    $effective = $RetentionDays
    $reason = ('Requested {0} days; Microsoft Entra retains sign-in logs for {1} days on this licence tier. Window capped to {1} days — the report covers {1} days, not {0}.' -f
      $RequestedDays, $RetentionDays)
  }
  if ($RequestedDays -lt 1) {
    $effective = 1
    $reason = 'Requested window was less than one day; using 1 day.'
  }

  $to = (Get-Date).ToUniversalTime()
  $from = $to.AddDays(-$effective)

  [pscustomobject]@{
    RequestedDays = $RequestedDays
    EffectiveDays = $effective
    CapReason     = $reason
    From          = $from.ToString('yyyy-MM-ddTHH:mm:ssZ')
    To            = $to.ToString('yyyy-MM-ddTHH:mm:ssZ')
  }
}

# ── OS version normalisation ────────────────────────────────────────────────────
# Normalisation and support judgement are deliberately separate. Normalisation is
# deterministic and always safe. Support status depends on dated external knowledge and
# goes stale — see Get-PostureOsSupportStatus.

function ConvertTo-PostureOsVersion {
  <#
  .SYNOPSIS  Normalise a free-text OS version string into structured fields. Pure.
  .DESCRIPTION
    osVersion from Intune and operatingSystemVersion from Entra are free text, and three
    cases silently corrupt a census if handled uniformly:

      1. The "10.0." prefix carries no information. Windows 11 reports 10.0.* too, so
         generation must come from the BUILD, cross-checked against the OS string —
         builds 14393/17763/20348/25398/26100 are ambiguous between client and Server.
      2. macOS before 11 puts the meaningful major in the SECOND component
         ("Mac OS X 10.15.7" is Catalina, not "macOS 10"). Without its own branch every
         pre-Big-Sur Mac collapses into one bogus bucket.
      3. Android strings are vendor-patched ("13 QP1A.190711.020").

    Anything unparseable returns Confidence 'Unparsed' and is counted in an explicit
    unknown bucket — never defaulted into a version, and never into "supported".
  .PARAMETER OperatingSystem
    The platform string alongside the version ("Windows", "macOS", "iOS", "Android").
    Used to disambiguate Windows client from Server.
  .OUTPUTS
    PSCustomObject with Platform, Generation, Major, Minor, Build, Revision, ReleaseId,
    ReleaseName, Raw, Confidence.
  #>
  [CmdletBinding()]
  param(
    [string]$Version,
    [string]$OperatingSystem
  )

  $unparsed = {
    param($raw, $plat)
    [pscustomobject]@{
      Platform = $plat; Generation = $null; Major = $null; Minor = $null
      Build = $null; Revision = $null; ReleaseId = $null; ReleaseName = $null
      Raw = $raw; Confidence = 'Unparsed'
    }
  }

  $raw = [string]$Version
  $osText = [string]$OperatingSystem

  # Classify the platform from either field — Entra and Intune disagree on spelling
  # ("macOS" vs "Mac OS X" vs "macMDM").
  $combined = "$osText $raw"
  $platform =
    if ($combined -match '(?i)\bwindows\b|\bwinserver\b')      { 'Windows' }
    elseif ($combined -match '(?i)mac\s*os|macos|\bmacmdm\b')  { 'macOS' }
    elseif ($combined -match '(?i)ipad')                       { 'iPadOS' }
    elseif ($combined -match '(?i)\bios\b|iphone|ipod')        { 'iOS' }
    elseif ($combined -match '(?i)android')                    { 'Android' }
    elseif ($combined -match '(?i)linux|ubuntu|rhel|centos')   { 'Linux' }
    elseif ($combined -match '(?i)chrome\s*os')                { 'ChromeOS' }
    else                                                       { 'Unknown' }

  if ([string]::IsNullOrWhiteSpace($raw)) { return & $unparsed $raw $platform }

  switch ($platform) {

    'Windows' {
      # Expect 10.0.<build>.<revision>; tolerate a missing revision. The build is the
      # only component that identifies the release.
      if ($raw -notmatch '^\s*(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?') { return & $unparsed $raw $platform }
      $major = [int]$Matches[1]
      $minor = [int]$Matches[2]
      $build = [int]$Matches[3]
      $rev   = if ($Matches[4]) { [int]$Matches[4] } else { $null }

      $isServer = $osText -match '(?i)server'

      # Generation from the build, not the "10.0" prefix.
      $generation =
        if ($isServer)          { 'Windows Server' }
        elseif ($build -ge 22000) { 'Windows 11' }
        elseif ($build -ge 10240) { 'Windows 10' }
        else                      { 'Windows (legacy)' }

      # Confidence drops on builds shared between client and Server when the OS string
      # does not say which. A census must be able to show those separately rather than
      # asserting a guess.
      $ambiguous = @(14393, 17763, 20348, 25398, 26100, 26200)
      $confidence = if (-not $isServer -and $build -in $ambiguous) { 'Ambiguous' } else { 'Exact' }

      return [pscustomobject]@{
        Platform = 'Windows'; Generation = $generation
        Major = $major; Minor = $minor; Build = $build; Revision = $rev
        ReleaseId = $null; ReleaseName = $null
        Raw = $raw; Confidence = $confidence
      }
    }

    'macOS' {
      if ($raw -notmatch '(\d+)(?:\.(\d+))?(?:\.(\d+))?') { return & $unparsed $raw $platform }
      $first  = [int]$Matches[1]
      $second = if ($Matches[2]) { [int]$Matches[2] } else { $null }
      $third  = if ($Matches[3]) { [int]$Matches[3] } else { $null }

      # Pre-Big-Sur: the major lives in the second component (10.15 = Catalina).
      # Getting this wrong buckets every such Mac as "macOS 10".
      if ($first -eq 10 -and $null -ne $second) {
        return [pscustomobject]@{
          Platform = 'macOS'; Generation = 'macOS (pre-11)'
          Major = $second; Minor = $third; Build = $null; Revision = $null
          ReleaseId = ('10.{0}' -f $second); ReleaseName = $null
          Raw = $raw; Confidence = 'Exact'
        }
      }

      return [pscustomobject]@{
        Platform = 'macOS'; Generation = 'macOS'
        Major = $first; Minor = $second; Build = $third; Revision = $null
        ReleaseId = [string]$first; ReleaseName = $null
        Raw = $raw; Confidence = 'Exact'
      }
    }

    { $_ -in 'iOS', 'iPadOS' } {
      if ($raw -notmatch '^\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?') { return & $unparsed $raw $platform }
      return [pscustomobject]@{
        Platform = $platform; Generation = $platform
        Major = [int]$Matches[1]
        Minor = if ($Matches[2]) { [int]$Matches[2] } else { $null }
        Build = if ($Matches[3]) { [int]$Matches[3] } else { $null }
        Revision = $null; ReleaseId = [string][int]$Matches[1]; ReleaseName = $null
        Raw = $raw; Confidence = 'Exact'
      }
    }

    'Android' {
      # Vendor builds append a patch string: "13 QP1A.190711.020".
      if ($raw -notmatch '^\s*(\d+)(?:\.(\d+))?') { return & $unparsed $raw $platform }
      return [pscustomobject]@{
        Platform = 'Android'; Generation = 'Android'
        Major = [int]$Matches[1]
        Minor = if ($Matches[2]) { [int]$Matches[2] } else { $null }
        Build = $null; Revision = $null
        ReleaseId = [string][int]$Matches[1]; ReleaseName = $null
        Raw = $raw; Confidence = 'Exact'
      }
    }

    default {
      if ($raw -notmatch '(\d+)') { return & $unparsed $raw $platform }
      return [pscustomobject]@{
        Platform = $platform; Generation = $platform
        Major = [int]$Matches[1]; Minor = $null; Build = $null; Revision = $null
        ReleaseId = $null; ReleaseName = $null
        Raw = $raw; Confidence = 'Partial'
      }
    }
  }
}

function Get-PostureOsLifecycle {
  <#
  .SYNOPSIS  Load the dated OS lifecycle table.
  .DESCRIPTION
    Never fetched over the network. A jump host may have no egress, and a silent fetch
    failure either blocks the run or fabricates a fallback — both worse than a table
    that honestly reports its own age. Refreshing it is a reviewable commit.
  #>
  [CmdletBinding()]
  param([string]$Path)

  if (-not $Path) { $Path = Join-Path $PSScriptRoot 'data/os-lifecycle.json' }
  if (-not (Test-Path $Path)) {
    return [pscustomobject]@{ Loaded = $false; Path = $Path; Reason = 'Lifecycle table not found.' }
  }

  try {
    $data = Get-Content -Path $Path -Raw | ConvertFrom-Json
    $asOf = [datetime]::Parse($data.asOf)
    $ageDays = [int]((Get-Date) - $asOf).TotalDays
    $stale = $ageDays -gt [int]$data.staleAfterDays

    return [pscustomobject]@{
      Loaded         = $true
      Path           = $Path
      AsOf           = $asOf.ToString('yyyy-MM-dd')
      AgeDays        = $ageDays
      StaleAfterDays = [int]$data.staleAfterDays
      IsStale        = $stale
      Sources        = @($data.sources)
      Windows        = @($data.windows)
      MacOS          = @($data.macos)
      MacOSLegacy    = @($data.macosLegacy)
      WindowsServer  = @($data.windowsServer)
      Mobile         = @($data.mobile)
    }
  }
  catch {
    return [pscustomobject]@{ Loaded = $false; Path = $Path; Reason = ('Lifecycle table unreadable: {0}' -f $_.Exception.Message) }
  }
}

function Get-PostureOsSupportStatus {
  <#
  .SYNOPSIS  Judge one normalised OS version against the lifecycle table.
  .DESCRIPTION
    Two decisions in here exist to keep customer reports honest:

      Windows carries TWO end-of-updates dates. Home/Pro and Enterprise/Education differ
      by twelve months. The edition is usually unknown from Graph, so both are reported
      and the status reflects the LATER one — under-claiming rather than raising a false
      finding against a fleet that is still supported.

      Staleness refusal. When the table is older than its own staleAfterDays, every
      device returns NotAssessed. A report claiming "supported" from a two-year-old table
      is worse than one that says it does not know. Release-name mapping still emits,
      because that part does not decay.

    Apple entries carry vendorPublishesNoEol rather than an invented date: Apple
    publishes no end-of-life dates, and "current + 2" is convention, not commitment.
  .OUTPUTS
    PSCustomObject with Status, ReleaseId, ReleaseName, EndOfUpdates,
    EndOfUpdatesConsumer, ReleasesBehind, Reason.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][object]$OsVersion,
    [Parameter(Mandatory)][object]$Lifecycle
  )

  $unknown = {
    param($reason, $releaseId, $releaseName)
    [pscustomobject]@{
      Status = 'NotAssessed'; ReleaseId = $releaseId; ReleaseName = $releaseName
      EndOfUpdates = $null; EndOfUpdatesConsumer = $null; ReleasesBehind = $null; Reason = $reason
    }
  }

  if (-not $Lifecycle -or -not $Lifecycle.Loaded) {
    return & $unknown 'Lifecycle table unavailable.' $null $null
  }

  # Guard before any lookup: an unparsed version has no build or major to match on, and
  # letting it fall through produces a spurious match against whatever sorts first.
  #
  # Note also: every lookup below uses "Select-Object -First 1", never "[0]". Under
  # Set-StrictMode -Version Latest, indexing [0] into an EMPTY array throws
  # IndexOutOfRangeException — which is exactly what happens on the first device running
  # a build newer than the shipped table. Select-Object yields $null instead.
  if ($OsVersion.Confidence -eq 'Unparsed') {
    return & $unknown 'Version string could not be parsed.' $null $null
  }

  # Resolve the release name first: it is a static mapping and survives staleness.
  $releaseId = $null; $releaseName = $null; $entry = $null; $ordered = @()

  switch ($OsVersion.Platform) {
    'Windows' {
      # Windows Server shares builds with the client (26100 is both Windows 11 24H2 and
      # Server 2025). Naming a Server after a client release and judging it against a
      # client end-of-updates date would be a wrong finding, so Server gets named
      # correctly and left unassessed — server lifecycle is out of scope here.
      if ($OsVersion.Generation -eq 'Windows Server') {
        $srv = @($Lifecycle.WindowsServer | Where-Object { [int]$_.build -eq [int]$OsVersion.Build }) | Select-Object -First 1
        $name = if ($srv) { $srv.name } else { ('Windows Server (build {0})' -f $OsVersion.Build) }
        return [pscustomobject]@{
          Status = 'NotAssessed'; ReleaseId = $null; ReleaseName = $name
          EndOfUpdates = $null; EndOfUpdatesConsumer = $null; ReleasesBehind = $null
          Reason = 'Windows Server lifecycle is out of scope for endpoint posture. Check https://learn.microsoft.com/lifecycle/products/ for this release.'
        }
      }
      $ordered = @($Lifecycle.Windows | Sort-Object -Property build -Descending)
      $entry = @($Lifecycle.Windows | Where-Object { [int]$_.build -eq [int]$OsVersion.Build }) | Select-Object -First 1
      if ($entry) { $releaseId = $entry.releaseId; $releaseName = $entry.releaseName }
    }
    'macOS' {
      # Pre-Big-Sur is looked up by releaseId, not major: 10.15 Catalina reports major 15
      # after normalisation and would otherwise match macOS 15 Sequoia.
      if ($OsVersion.Generation -eq 'macOS (pre-11)') {
        $entry = @($Lifecycle.MacOSLegacy | Where-Object { $_.releaseId -eq $OsVersion.ReleaseId }) | Select-Object -First 1
        if ($entry) {
          return [pscustomobject]@{
            Status = 'Unsupported'; ReleaseId = $entry.releaseId; ReleaseName = $entry.name
            EndOfUpdates = $null; EndOfUpdatesConsumer = $null; ReleasesBehind = $null
            Reason = ('macOS {0} ({1}) stopped receiving security updates around {2}. Apple publishes no formal end-of-life dates, but this release is several generations past the supported window.' -f
              $entry.releaseId, $entry.name, $entry.endedYear)
          }
        }
        return & $unknown ('Pre-Big-Sur macOS {0} is not in the lifecycle table, but any 10.x release is long past security updates.' -f $OsVersion.ReleaseId) $OsVersion.ReleaseId $null
      }
      $ordered = @($Lifecycle.MacOS | Sort-Object -Property major -Descending)
      $entry = @($Lifecycle.MacOS | Where-Object { [int]$_.major -eq [int]$OsVersion.Major }) | Select-Object -First 1
      if ($entry) { $releaseId = [string]$entry.major; $releaseName = $entry.name }
    }
    default {
      $ordered = @($Lifecycle.Mobile | Where-Object { $_.platform -eq $OsVersion.Platform } | Sort-Object -Property major -Descending)
      $entry = @($ordered | Where-Object { [int]$_.major -eq [int]$OsVersion.Major }) | Select-Object -First 1
      if ($entry) { $releaseId = [string]$entry.major; $releaseName = $entry.name }
    }
  }

  # Staleness refusal. Census and release name still emit; the verdict does not.
  if ($Lifecycle.IsStale) {
    return & $unknown ('Lifecycle table is {0} days old (asOf {1}, stale after {2}). Support status not assessed — refresh {3}.' -f
      $Lifecycle.AgeDays, $Lifecycle.AsOf, $Lifecycle.StaleAfterDays, $Lifecycle.Path) $releaseId $releaseName
  }

  if (-not $entry) {
    return & $unknown 'Release not present in the lifecycle table — newer than the table, or an unrecognised build.' $releaseId $releaseName
  }

  # How far behind the newest release the table knows about. Reported as distance rather
  # than a verdict, which stays true even as the table ages.
  $behind = $null
  if ($ordered.Count -gt 0) {
    $key = if ($OsVersion.Platform -eq 'Windows') { 'build' } else { 'major' }
    $idx = 0
    for ($i = 0; $i -lt $ordered.Count; $i++) {
      if ([int]$ordered[$i].$key -eq [int]$entry.$key) { $idx = $i; break }
    }
    $behind = $idx
  }

  # Apple: no vendor EOL dates exist, so do not invent one.
  if ($entry.PSObject.Properties.Name -contains 'vendorPublishesNoEol' -and $entry.vendorPublishesNoEol) {
    $status = if ($behind -ge 3) { 'LikelyUnsupported' } elseif ($behind -ge 2) { 'Ageing' } else { 'Current' }
    return [pscustomobject]@{
      Status = $status; ReleaseId = $releaseId; ReleaseName = $releaseName
      EndOfUpdates = $null; EndOfUpdatesConsumer = $null; ReleasesBehind = $behind
      Reason = ('{0} releases behind the newest in the table. The vendor publishes no end-of-life dates, so this is a distance measure, not an EOL claim.' -f $behind)
    }
  }

  $eouEnt = if ($entry.PSObject.Properties.Name -contains 'eouEnterprise') { $entry.eouEnterprise } else { $null }
  $eouCon = if ($entry.PSObject.Properties.Name -contains 'eouConsumer')   { $entry.eouConsumer }   else { $null }

  # Two dates, and the edition is usually unknown from Graph. Neither extreme is
  # acceptable: taking the earlier one raises a false "unsupported" against a supported
  # Enterprise fleet, and taking the later one hides a Home/Pro fleet weeks from its
  # cliff. So when the two straddle today, say exactly that and name both dates —
  # EditionDependent is more useful to a customer than a confident wrong answer either way.
  $parse = {
    param($d)
    if (-not $d) { return $null }
    if ($d -eq 'ended') { return [datetime]::MinValue }
    try { return [datetime]::Parse($d) } catch { return $null }
  }
  $dEnt = & $parse $eouEnt
  $dCon = & $parse $eouCon
  $now = Get-Date

  if ($dEnt -and $dCon -and (($dEnt -lt $now) -ne ($dCon -lt $now))) {
    $supported = if ($dEnt -ge $now) { 'Enterprise/Education' } else { 'Home/Pro' }
    $expired   = if ($dEnt -lt $now) { 'Enterprise/Education' } else { 'Home/Pro' }
    return [pscustomobject]@{
      Status = 'EditionDependent'; ReleaseId = $releaseId; ReleaseName = $releaseName
      EndOfUpdates = $eouEnt; EndOfUpdatesConsumer = $eouCon; ReleasesBehind = $behind
      Reason = ('Support depends on edition, which Graph does not report: still supported on {0}, past end of updates on {1}. Enterprise/Education: {2}; Home/Pro: {3}. Confirm the edition split before acting.' -f
        $supported, $expired, ($eouEnt ?? 'n/a'), ($eouCon ?? 'n/a'))
    }
  }

  # Both dates on the same side of today. Which one drives the verdict is asymmetric on
  # purpose: Unsupported comes from the LATER date so a supported Enterprise fleet is
  # never falsely condemned, while EndingSoon comes from the EARLIER one so an imminent
  # Home/Pro cliff is not hidden behind a comfortable Enterprise date. "Ending soon" is
  # true of part of the fleet either way, and it is the status that prompts action.
  $usable = @(@($dEnt, $dCon) | Where-Object { $_ -and $_ -ne [datetime]::MinValue })

  if ($usable.Count -eq 0) {
    $ended = ($eouEnt -eq 'ended') -or ($eouCon -eq 'ended')
    return [pscustomobject]@{
      Status = if ($ended) { 'Unsupported' } else { 'NotAssessed' }
      ReleaseId = $releaseId; ReleaseName = $releaseName
      EndOfUpdates = $eouEnt; EndOfUpdatesConsumer = $eouCon; ReleasesBehind = $behind
      Reason = if ($ended) { 'End of updates has passed for every edition in the table.' } else { 'No usable end-of-updates date in the table.' }
    }
  }

  $latest   = @($usable | Sort-Object -Descending) | Select-Object -First 1
  $earliest = @($usable | Sort-Object) | Select-Object -First 1
  $daysToLatest   = [int]($latest - $now).TotalDays
  $daysToEarliest = [int]($earliest - $now).TotalDays

  $status =
    if ($daysToLatest -lt 0)      { 'Unsupported' }
    elseif ($daysToEarliest -le 90) { 'EndingSoon' }
    else                          { 'Supported' }

  $nearestEdition =
    if ($usable.Count -lt 2)      { 'this edition' }
    elseif ($earliest -eq $dCon)  { 'Home/Pro' }
    else                          { 'Enterprise/Education' }

  $reason =
    if ($status -eq 'EndingSoon') {
      ('End of updates for {0} in {1} days ({2}). Enterprise/Education: {3}; Home/Pro: {4}.' -f
        $nearestEdition, $daysToEarliest, $earliest.ToString('yyyy-MM-dd'), ($eouEnt ?? 'n/a'), ($eouCon ?? 'n/a'))
    }
    else {
      ('End of updates {0} ({1} days). Enterprise/Education: {2}; Home/Pro: {3}.' -f
        $latest.ToString('yyyy-MM-dd'), $daysToLatest, ($eouEnt ?? 'n/a'), ($eouCon ?? 'n/a'))
    }

  [pscustomobject]@{
    Status = $status; ReleaseId = $releaseId; ReleaseName = $releaseName
    EndOfUpdates = $eouEnt; EndOfUpdatesConsumer = $eouCon; ReleasesBehind = $behind
    Reason = $reason
  }
}

# ── Findings and rating ─────────────────────────────────────────────────────────

# Severity vocabulary, most severe first. Maps 1:1 to the severity markers in
# the internal posture runbook (docs/internal/, not published) so report.md is a rendering of
# these objects rather than a separate authoring step.
$script:SeverityRank = [ordered]@{ critical = 0; high = 1; medium = 2; info = 3 }

function New-PostureFinding {
  <#
  .SYNOPSIS  One posture finding, shaped for direct rendering into a deliverable.
  .DESCRIPTION
    The six narrative fields — Why, RiskIfLeft, How, Validation, Rollback,
    BreakGlassNote — match the runbook item-for-item. Keeping them structured means the
    Markdown report and any later Word or PowerPoint deliverable are formatters, never
    authors: nobody re-writes the remediation prose per customer, and nothing is dropped
    in translation between formats.

    Confidence is explicit because some findings rest on a sample (sign-in telemetry over
    a bounded window) and others on complete configuration reads. Presenting both at the
    same certainty misleads.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Id,
    [Parameter(Mandatory)][ValidateSet('critical', 'high', 'medium', 'info')][string]$Severity,
    [Parameter(Mandatory)][string]$Domain,
    [Parameter(Mandatory)][string]$Title,
    [hashtable]$Evidence = @{},
    [Parameter(Mandatory)][string]$Why,
    [Parameter(Mandatory)][string]$RiskIfLeft,
    [string[]]$How = @(),
    [string]$Validation,
    [string]$Rollback,
    [string]$BreakGlassNote,
    [ValidateSet('high', 'medium', 'low')][string]$Confidence = 'high'
  )

  [pscustomobject]@{
    id             = $Id
    severity       = $Severity
    domain         = $Domain
    title          = $Title
    evidence       = $Evidence
    why            = $Why
    riskIfLeft     = $RiskIfLeft
    how            = @($How)
    validation     = $Validation
    rollback       = $Rollback
    breakGlassNote = $BreakGlassNote
    confidence     = $Confidence
  }
}

function Get-PostureFindingSet {
  <#
  .SYNOPSIS  Return findings in deterministic report order, most severe first.
  .DESCRIPTION
    Two runs over identical input must produce identical order, so a diff between runs
    shows real drift rather than reshuffling. Severity, then domain, then id — all total
    orders, no ties left to sort stability.
  #>
  [CmdletBinding()]
  param([Parameter(ValueFromPipeline)][object[]]$Finding)
  end {
    $all = @($input | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($all.Count -eq 0) { $all = @($Finding | Where-Object { $null -ne $_ }) }
    return @($all | Sort-Object `
        @{ Expression = { $script:SeverityRank[[string]$_.severity] } }, `
        @{ Expression = { [string]$_.domain } }, `
        @{ Expression = { [string]$_.id } })
  }
}

function Get-PostureRating {
  <#
  .SYNOPSIS  Compute a posture rating out of 5 — or refuse to.
  .DESCRIPTION
    Refuses when any input is unavailable: Value is $null and BlockedBy names which. A
    maturity score computed from half the evidence is a fabrication, and it is exactly
    the number a customer will quote back. Even when complete the rating is a computed
    SUGGESTION with its inputs exposed, for the consultant to confirm or override.
  .PARAMETER Input
    Hashtable of dimension name -> score 0..4, or $null where the evidence could not be read.
  .OUTPUTS
    PSCustomObject with Value, Max, Label, Inputs, BlockedBy.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][hashtable]$Score)

  $labels = @(
    'Initial',                  # 1
    'Developing',               # 2
    'Established / maturing',   # 3
    'Managed',                  # 4
    'Optimised'                 # 5
  )

  $blocked = @(@($Score.Keys) | Where-Object { $null -eq $Score[$_] } | Sort-Object)

  if ($blocked.Count -gt 0) {
    return [pscustomobject]@{
      Value     = $null
      Max       = 5
      Label     = $null
      Inputs    = $Score
      BlockedBy = $blocked
      Reason    = ('Rating not computed: {0} of {1} inputs could not be read ({2}). A score from partial evidence would be a fabrication.' -f
        $blocked.Count, $Score.Keys.Count, ($blocked -join ', '))
    }
  }

  if ($Score.Keys.Count -eq 0) {
    return [pscustomobject]@{
      Value = $null; Max = 5; Label = $null; Inputs = $Score; BlockedBy = @()
      Reason = 'Rating not computed: no inputs supplied.'
    }
  }

  $mean = ([double](@($Score.Keys | ForEach-Object { [double]$Score[$_] }) | Measure-Object -Sum).Sum) / $Score.Keys.Count
  $value = [int][math]::Round($mean, 0) + 1
  $value = [math]::Max(1, [math]::Min(5, $value))

  [pscustomobject]@{
    Value     = $value
    Max       = 5
    Label     = $labels[$value - 1]
    Inputs    = $Score
    BlockedBy = @()
    Reason    = ('Computed from {0} dimensions (mean {1:N2}). A suggestion — confirm or override before delivery.' -f $Score.Keys.Count, $mean)
  }
}

# ── Configuration and blueprints ────────────────────────────────────────────────

function Get-PostureConfig {
  <#
  .SYNOPSIS  Per-tenant settings from ~/.entragate/config.json. Never customer values in code.
  .DESCRIPTION
    Reads the same file as ../Private/Config.ps1 so one config serves the module and this
    toolkit. Standalone re-implementation rather than an import: this module must not
    require the EntraGate module to be loaded.

    Resolution order, later wins: defaults -> "default" block -> matching "tenants" entry.
    A tenant key may be the tenant GUID or any of its domains. Anything unreadable is
    reported once and ignored — a broken config must never stop an assessment.

    Where a setting is absent the collectors report the observation WITHOUT a verdict
    ("8 sign-ins from PH, VN — no trusted-country list configured, not assessed") rather
    than guessing at intent.
  #>
  [CmdletBinding()]
  param([string]$TenantId, [string[]]$Domain)

  $defaults = [ordered]@{
    PostureBlueprint        = 'generic-baseline'
    PostureOsLifecyclePath  = $null
    PostureTrustedCountries = @()
    PostureStaleDeviceDays  = 180
    PostureSignInSampleSize = 5000
    PostureCaNamingPattern  = $null
    BreakGlassExclusionGroup = 'CA-Exclude-BreakGlass'
    BreakGlassPrefix         = 'breakglass'
    BreakGlassCount          = 2
  }

  $keyMap = @{
    postureblueprint         = 'PostureBlueprint'
    postureoslifecyclepath   = 'PostureOsLifecyclePath'
    posturetrustedcountries  = 'PostureTrustedCountries'
    posturestaledevicedays   = 'PostureStaleDeviceDays'
    posturesigninsamplesize  = 'PostureSignInSampleSize'
    posturecanamingpattern   = 'PostureCaNamingPattern'
    breakglassexclusiongroup = 'BreakGlassExclusionGroup'
    breakglassprefix         = 'BreakGlassPrefix'
    breakglasscount          = 'BreakGlassCount'
  }

  $cfg = [ordered]@{}
  foreach ($k in $defaults.Keys) { $cfg[$k] = $defaults[$k] }
  # Track which values are still shipped defaults, so collectors can withhold a verdict
  # rather than judging a tenant against a convention nobody configured.
  $configured = @{}

  $path = if ($env:ENTRAGATE_CONFIG) { $env:ENTRAGATE_CONFIG } else { Join-Path $HOME '.entragate/config.json' }
  if (-not (Test-Path $path)) {
    return [pscustomobject]@{ Settings = $cfg; Configured = $configured; Path = $path; Loaded = $false }
  }

  try {
    $json = Get-Content -Path $path -Raw | ConvertFrom-Json

    $apply = {
      param($block)
      if (-not $block) { return }
      foreach ($p in $block.PSObject.Properties) {
        $canon = $keyMap[$p.Name.ToLowerInvariant()]
        if ($canon) { $cfg[$canon] = $p.Value; $configured[$canon] = $true }
      }
    }

    if ($json.PSObject.Properties.Name -contains 'default') { & $apply $json.default }

    if ($json.PSObject.Properties.Name -contains 'tenants') {
      $keys = @($TenantId) + @($Domain)
      foreach ($k in ($keys | Where-Object { $_ })) {
        $match = @($json.tenants.PSObject.Properties | Where-Object { $_.Name -ieq $k }) | Select-Object -First 1
        if ($match) { & $apply $match.Value }
      }
    }

    return [pscustomobject]@{ Settings = $cfg; Configured = $configured; Path = $path; Loaded = $true }
  }
  catch {
    Write-PostureTag ('Config at {0} is unreadable, using defaults: {1}' -f $path, $_.Exception.Message) WARN
    return [pscustomobject]@{ Settings = $cfg; Configured = $configured; Path = $path; Loaded = $false }
  }
}

function Get-PostureBlueprint {
  <#
  .SYNOPSIS  Load a target-state blueprint by name or path.
  .DESCRIPTION
    Blueprints are DATA, not code — which is how a house naming standard coexists with
    the rule that no customer-specific value belongs in this repository's source. The
    shipped default imposes no naming convention at all.

    Entries flagged assumed:true are surfaced by the gap collector as "proposed — confirm
    with customer", never as findings. Naming conventions carry open questions, and a
    tool must not launder an assumption into an audit result.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Name)

  $path = if (Test-Path $Name) { $Name } else { Join-Path $PSScriptRoot ('blueprints/{0}.json' -f $Name) }
  if (-not (Test-Path $path)) {
    $available = @(Get-ChildItem (Join-Path $PSScriptRoot 'blueprints') -Filter '*.json' -ErrorAction SilentlyContinue |
      ForEach-Object { $_.BaseName })
    throw ("Blueprint '{0}' not found at {1}. Available: {2}" -f $Name, $path, ($available -join ', '))
  }

  $bp = Get-Content -Path $path -Raw | ConvertFrom-Json
  $bp | Add-Member -NotePropertyName 'sourcePath' -NotePropertyValue $path -Force
  return $bp
}

# ── Output ──────────────────────────────────────────────────────────────────────

function Resolve-PostureOutputDir {
  <# .SYNOPSIS  Create the run folder if needed and return its absolute path. #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Path)
  try { return (Resolve-Path -Path $Path -ErrorAction Stop).Path }
  catch {
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    return (Resolve-Path -Path $Path).Path
  }
}

function Export-PostureSection {
  <#
  .SYNOPSIS  Write one section as JSON plus its CSV evidence.
  .DESCRIPTION
    The CSV is one row per object with no aggregation. It is what an auditor re-computes
    the summary from, which makes it a first-class output rather than a debug dump.

    Caveats recorded during the run travel with the section, so a section can never be
    read as clean when part of it could not be read.
  .OUTPUTS
    PSCustomObject with the written paths.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$OutputPath,
    [Parameter(Mandatory)][string]$Section,
    [Parameter(Mandatory)][hashtable]$Data,
    [hashtable]$Evidence = @{},
    [object[]]$Finding = @()
  )

  $dir = Resolve-PostureOutputDir $OutputPath
  $csvWritten = @{}

  foreach ($name in $Evidence.Keys) {
    $rows = @($Evidence[$name])
    $file = Join-Path $dir ('{0}.csv' -f $name)
    if ($rows.Count -gt 0) {
      $rows | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8
    }
    else {
      # An empty evidence file is a real answer and keeps the artefact set predictable.
      Set-Content -Path $file -Value '' -Encoding UTF8
    }
    $csvWritten[$name] = Split-Path $file -Leaf
  }

  $payload = [ordered]@{}
  foreach ($k in $Data.Keys) { $payload[$k] = $Data[$k] }
  $payload['evidence'] = $csvWritten

  # These three are always lists, even with one element or none. ConvertTo-Json renders a
  # one-element array as a bare scalar and an empty one as null, which breaks any consumer
  # that iterates them — so they are pinned to arrays explicitly.
  $payload['caveats']  = [object[]]@(Get-PostureCaveat | Where-Object { $_.Section -eq $Section })
  $payload['findings'] = [object[]]@(Get-PostureFindingSet -Finding $Finding)

  $jsonPath = Join-Path $dir ('{0}.json' -f $Section)
  # -AsArray is not used: the payload is an object, not a list. The casts above are what
  # keep the list-valued members from collapsing.
  $payload | ConvertTo-Json -Depth 20 | Set-Content -Path $jsonPath -Encoding UTF8

  [pscustomobject]@{ Section = $Section; Json = $jsonPath; Csv = $csvWritten; Directory = $dir }
}

# ── Authentication method analysis ──────────────────────────────────────────────
#
# Method names are shared between reports/authenticationMethods/userRegistrationDetails
# (methodsRegistered) and .../userSignInsByAuthMethodSummary (authenticationMethod), which
# is why registered-vs-used is an exact join rather than a string match against sign-in
# log display names like 'Authenticator App'.

# Strength classes, strongest first. Used for the "holds a phishing-resistant method but
# falls back to something phishable" finding.
$script:MethodClass = @{
  # Phishing-resistant: bound to a device or a certificate, not replayable.
  fido2SecurityKey             = 'PhishingResistant'
  passKeyDeviceBound           = 'PhishingResistant'
  passKeySynced                = 'PhishingResistant'
  passKeyDeviceBoundAuthenticator = 'PhishingResistant'
  windowsHelloForBusiness      = 'PhishingResistant'
  macOsSecureEnclaveKey        = 'PhishingResistant'
  x509CertificateMultiFactor   = 'PhishingResistant'
  x509CertificateSingleFactor  = 'PhishingResistant'

  # Strong, but replayable under a real-time AiTM proxy.
  microsoftAuthenticatorPasswordless = 'Strong'
  microsoftAuthenticatorPush         = 'Strong'
  softwareOneTimePasscode            = 'Strong'
  hardwareOneTimePasscode            = 'Strong'

  # Weak: interceptable out-of-band channels.
  mobilePhone          = 'Weak'
  alternateMobilePhone = 'Weak'
  officePhone          = 'Weak'
  email                = 'Weak'
  securityQuestion     = 'Weak'
}

# Methods usable ONLY for self-service password reset, never as a sign-in factor. They
# will always show zero sign-ins, so flagging them "registered but never used" would
# manufacture a false finding in every tenant.
$script:SsprOnlyMethods = @('email', 'securityQuestion')

$script:MethodClassTail = @{
  # Bootstrap only, by design time-limited.
  temporaryAccessPass = 'Bootstrap'
  # Password is not a second factor.
  password = 'Password'
}
foreach ($k in $script:MethodClassTail.Keys) { $script:MethodClass[$k] = $script:MethodClassTail[$k] }

# systemPreferredAuthenticationMethods uses a different, smaller vocabulary — it names
# only SECOND-FACTOR methods, so a passwordless-capable user still shows push or sms here.
$script:SystemPreferredClass = @{
  push                 = 'Strong'
  oath                 = 'Strong'
  sms                  = 'Weak'
  voiceMobile          = 'Weak'
  voiceAlternateMobile = 'Weak'
  voiceOffice          = 'Weak'
  none                 = 'None'
}

function Get-PostureMethodClass {
  <#
  .SYNOPSIS  Strength class for a Graph authentication method name.
  .DESCRIPTION
    Returns 'Unknown' for a name not in the table. Callers must SURFACE unknowns rather
    than bucketing them into "other": Microsoft keeps adding methods (qrCodePin,
    externalAuthenticationMethod), and silently absorbing a new one hides real adoption.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][AllowEmptyString()][string]$Method, [switch]$SystemPreferred)
  $table = if ($SystemPreferred) { $script:SystemPreferredClass } else { $script:MethodClass }
  if ($table.ContainsKey($Method)) { return $table[$Method] }
  return 'Unknown'
}

function Get-PostureMfaGap {
  <#
  .SYNOPSIS  Accounts that can sign in but hold no MFA method.
  .DESCRIPTION
    Computed by joining the registration report onto the user list, never read off the
    report alone. userRegistrationDetails DOES NOT RETURN DISABLED USERS, so the naive
    count is wrong in both directions:

      - disabled accounts absent from the report are not gaps (they cannot sign in), and
        counting them inflates the finding with noise nobody will act on;
      - sign-in-enabled accounts absent from the report entirely ARE gaps, and reading
        only the report misses them completely — the most dangerous direction, because a
        licensed account with no MFA is exactly what gets sprayed.

    Guests are reported separately: their MFA is usually the home tenant's business, and
    mixing them into the member count makes the number unusable.
  .PARAMETER User
    /users records with id, userPrincipalName, accountEnabled, userType.
  .PARAMETER Registration
    userRegistrationDetails records.
  .OUTPUTS
    PSCustomObject with Gaps, MemberGapCount, GuestGapCount, DisabledSkipped,
    NotInReportCount, Total.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$User,
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Registration
  )

  $byId = @{}
  foreach ($r in $Registration) {
    $rid = Get-PostureProp $r 'id'
    if ($rid) { $byId[[string]$rid] = $r }
  }

  $gaps = [System.Collections.Generic.List[object]]::new()
  $disabledSkipped = 0
  $notInReport = 0

  foreach ($u in $User) {
    # Only sign-in-enabled accounts can be an exposure.
    if ((Get-PostureProp $u 'accountEnabled') -ne $true) { $disabledSkipped++; continue }

    $uid = [string](Get-PostureProp $u 'id')
    $reg = if ($byId.ContainsKey($uid)) { $byId[$uid] } else { $null }
    $inReport = [bool]$reg
    if (-not $inReport) { $notInReport++ }

    # Absent from the report on an enabled account means no registration data exists,
    # which for an enabled account means no MFA.
    $registered = [bool](Get-PostureProp $reg 'isMfaRegistered' $false)
    $capable    = [bool](Get-PostureProp $reg 'isMfaCapable' $false)
    if ($registered -and $capable) { continue }

    $methods = @(Get-PostureProp $reg 'methodsRegistered' @())

    $gaps.Add([pscustomobject]@{
        Id                = $uid
        UserPrincipalName = Get-PostureProp $u 'userPrincipalName'
        DisplayName       = Get-PostureProp $u 'displayName'
        UserType          = Get-PostureProp $u 'userType' 'Unknown'
        OnPremisesSynced  = [bool](Get-PostureProp $u 'onPremisesSyncEnabled' $false)
        InRegistrationReport = $inReport
        IsMfaRegistered   = $registered
        IsMfaCapable      = $capable
        IsAdmin           = if ($inReport) { [bool](Get-PostureProp $reg 'isAdmin' $false) } else { $null }
        MethodsRegistered = ($methods -join '; ')
        # Registered-but-not-capable is a different problem from no methods at all:
        # the user did the work and the authentication methods policy is blocking it.
        Reason = if ($registered -and -not $capable) {
          'Registered a method the authentication methods policy does not permit — capability is blocked by policy, not by the user.'
        }
        elseif (-not $inReport) {
          'Absent from the registration report while sign-in enabled — no MFA registration data exists for this account.'
        }
        else { 'No multifactor method registered.' }
      })
  }

  $memberGaps = @($gaps | Where-Object { $_.UserType -ne 'Guest' })
  $guestGaps  = @($gaps | Where-Object { $_.UserType -eq 'Guest' })

  [pscustomobject]@{
    Gaps             = @($gaps)
    MemberGapCount   = $memberGaps.Count
    GuestGapCount    = $guestGaps.Count
    DisabledSkipped  = $disabledSkipped
    NotInReportCount = $notInReport
    # Split out because the member figure is the actionable one — mixing guests into it
    # makes the headline number read as larger than the tenant's own exposure.
    MemberNotInReportCount = @($memberGaps | Where-Object { -not $_.InRegistrationReport }).Count
    Total            = $gaps.Count
  }
}

function Get-PostureAdoptionSummary {
  <#
  .SYNOPSIS  Per-method adoption, contrasted against actual usage.
  .DESCRIPTION
    Registered and used are different questions and the gap between them is where the
    real posture lives: a tenant can be 95% passkey-registered and still authenticate
    almost entirely with push.

    Two caveats belong in every report using the usage figures, because the API defines
    them and omitting them overstates the data: the usage summary counts INTERACTIVE
    sign-ins only, and EXCLUDES sign-ins satisfied by a claim in the token. So a low
    usage count for a strong method can mean "rarely used" or "used once then carried by
    SSO" — the ratio is directional, not a per-user truth.
  .PARAMETER Registration
    userRegistrationDetails records.
  .PARAMETER Usage
    userSignInUsageByAuthMethodActivity records (authenticationMethod, successActivityCount).
  .OUTPUTS
    PSCustomObject with Methods, Totals, UnknownMethods.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Registration,
    [AllowEmptyCollection()][object[]]$Usage = @(),
    [switch]$UsageUnavailable
  )

  $regCount = @{}
  $unknown = [System.Collections.Generic.List[string]]::new()

  foreach ($r in $Registration) {
    foreach ($m in @(Get-PostureProp $r 'methodsRegistered' @())) {
      if (-not $m) { continue }
      if (-not $regCount.ContainsKey($m)) { $regCount[$m] = 0 }
      $regCount[$m]++
      if ((Get-PostureMethodClass -Method $m) -eq 'Unknown' -and $m -notin $unknown) { $unknown.Add($m) }
    }
  }

  $useCount = @{}
  foreach ($u in $Usage) {
    $m = [string](Get-PostureProp $u 'authenticationMethod')
    if (-not $m) { continue }
    $useCount[$m] = [int64](Get-PostureProp $u 'successActivityCount' 0)
    if ((Get-PostureMethodClass -Method $m) -eq 'Unknown' -and $m -notin $unknown) { $unknown.Add($m) }
  }

  $allMethods = @($regCount.Keys) + @($useCount.Keys) | Sort-Object -Unique

  $rows = foreach ($m in $allMethods) {
    $reg = if ($regCount.ContainsKey($m)) { $regCount[$m] } else { 0 }
    # Usage is $null, not 0, when the usage report could not be read — the distinction
    # between "never used" and "not measured" is the whole point of the envelope.
    $use = if ($UsageUnavailable) { $null } elseif ($useCount.ContainsKey($m)) { $useCount[$m] } else { 0 }
    $ssprOnly = $m -in $script:SsprOnlyMethods
    [pscustomobject]@{
      Method            = $m
      Class             = Get-PostureMethodClass -Method $m
      SsprOnly          = $ssprOnly
      RegisteredUsers   = $reg
      SuccessfulSignIns = $use
      # Registered but never used: either genuinely unused, or used once and carried by
      # SSO. Flagged for attention, not asserted as a finding. Never flagged for an
      # SSPR-only method, which cannot appear in sign-in usage by definition.
      RegisteredButUnused = if ($UsageUnavailable -or $ssprOnly) { $null } else { ($reg -gt 0 -and $use -eq 0) }
    }
  }

  $principals = @($Registration).Count
  $hasPhishRes = {
    param($r)
    @(@(Get-PostureProp $r 'methodsRegistered' @()) |
      Where-Object { (Get-PostureMethodClass -Method ([string]$_)) -eq 'PhishingResistant' }).Count -gt 0
  }
  $phishRes = @($Registration | Where-Object { & $hasPhishRes $_ }).Count

  [pscustomobject]@{
    Methods = @($rows | Sort-Object -Property @{ Expression = { $_.RegisteredUsers } } -Descending)
    Totals  = [pscustomobject]@{
      Principals                = $principals
      MfaRegistered             = @($Registration | Where-Object { Get-PostureProp $_ 'isMfaRegistered' $false }).Count
      MfaCapable                = @($Registration | Where-Object { Get-PostureProp $_ 'isMfaCapable' $false }).Count
      PasswordlessCapable       = @($Registration | Where-Object { Get-PostureProp $_ 'isPasswordlessCapable' $false }).Count
      PhishingResistantRegistered = $phishRes
      Admins                    = @($Registration | Where-Object { Get-PostureProp $_ 'isAdmin' $false }).Count
      AdminsPhishingResistant   = @($Registration | Where-Object {
          (Get-PostureProp $_ 'isAdmin' $false) -and (& $hasPhishRes $_)
        }).Count
    }
    UnknownMethods = @($unknown)
  }
}

function Get-PostureWeakFallback {
  <#
  .SYNOPSIS  Users holding a phishing-resistant method whose second-factor fallback is weak.
  .DESCRIPTION
    Precise framing matters here. systemPreferredAuthenticationMethods names only
    SECOND-FACTOR methods, so a Windows Hello or FIDO2 user legitimately shows 'push' or
    'sms' there — that is not a misconfiguration in itself.

    The finding is narrower and real: the account can authenticate phishing-resistantly,
    AND the second-factor path Entra will select is SMS or voice. An attacker who can
    steer the flow to a second-factor challenge downgrades a strong credential to an
    interceptable one. Reporting it as "not defaulting to their strongest method" would
    overstate it; reporting it as a phishable fallback path is accurate.
  .OUTPUTS
    Array of PSCustomObject, one per affected principal.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Registration)

  $rows = foreach ($r in $Registration) {
    $strong = @(@(Get-PostureProp $r 'methodsRegistered' @()) |
      Where-Object { (Get-PostureMethodClass -Method ([string]$_)) -eq 'PhishingResistant' })
    if ($strong.Count -eq 0) { continue }

    $preferred = @(Get-PostureProp $r 'systemPreferredAuthenticationMethods' @())
    $weak = @($preferred | Where-Object { (Get-PostureMethodClass -Method ([string]$_) -SystemPreferred) -eq 'Weak' })
    if ($weak.Count -eq 0) { continue }

    [pscustomobject]@{
      Id                  = Get-PostureProp $r 'id'
      UserPrincipalName   = Get-PostureProp $r 'userPrincipalName'
      DisplayName         = Get-PostureProp $r 'userDisplayName'
      IsAdmin             = [bool](Get-PostureProp $r 'isAdmin' $false)
      PhishingResistant   = ($strong -join '; ')
      SystemPreferred     = ($preferred -join '; ')
      UserPreferred       = Get-PostureProp $r 'userPreferredMethodForSecondaryAuthentication'
      SystemPreferredEnabled = [bool](Get-PostureProp $r 'isSystemPreferredAuthenticationMethodEnabled' $false)
    }
  }
  # Returns PLAIN, not ",@($rows)". The comma idiom protects an empty array from being
  # unrolled, but a caller that then wraps the result in @() ends up with a one-element
  # array containing an empty array — a phantom row with none of the expected properties.
  #
  # The convention across this module: functions return plain collections, and callers
  # write "$x = @(f ...)" as a DIRECT assignment. Direct assignment preserves an empty
  # array; only an `if` expression unrolls it.
  return @($rows)
}
