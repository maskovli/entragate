# ── Private/Dashboard.ps1 · Dashboard counters for Start-EntraGate ──
#
# Startup used to stall here with nothing on screen. Three things caused it:
#
#   1. The PIM counts went through Get-MgRoleManagementDirectory* cmdlets, which
#      forced the 3.4s Microsoft.Graph.Identity.Governance import and then cost
#      ~5.5s for the first call. Raw REST against the same endpoints is ~1s and
#      needs only Microsoft.Graph.Authentication.
#   2. Access reviews enumerated up to 50 definitions and, for every InProgress
#      instance, called the slow decisions/filterByCurrentUser endpoint — an
#      unbounded O(definitions x instances) serial walk. The definitions-level
#      filterByCurrentUser(on='reviewer') endpoint returns only the reviews the
#      signed-in user actually reviews (1 instead of 6 in the Spirhed tenant),
#      which bounds the work by the user's own review load, not tenant size.
#   3. Nothing printed while any of it ran, so a slow tenant looked like a hang.
#
# Every section comes back as a status envelope (New-GateDashboardSection), never a bare
# counter or $null:
#
#   Status     Ok · Denied · NotLicensed · Budget · Throttled · Error · Skipped
#   Value      the counters — $null unless Status is Ok, so "could not read" can never
#              be rendered as 0
#   Reason     the real cause: Get-GateGraphErrorMessage for a Graph failure, "time
#              budget" for a section the budget never reached
#   ElapsedMs  what the section cost, for tuning dashboardBudgetSeconds
#
# The status words are the ones posture/EntraPosture.psm1 uses (New-PostureResult),
# copied rather than imported so EntraGate never depends on the posture module. Budget is
# the dashboard's own word for "not attempted within dashboardBudgetSeconds".
#
# Why the envelope: on a customer tenant (2026-10-21) the serial walk hit the 25s budget,
# and the risky-users line still printed the hard-coded "needs Entra P2 +
# IdentityRiskyUser.Read.All" — a reason that had nothing to do with what happened.
# Reasons are derived from the failure now; nothing per line is hard-coded.
#
# Collection stays serial on purpose: the Graph SDK context does not carry into
# ForEach-Object -Parallel runspaces, and that path has cost days before.

$script:GateDashboardStatuses = @('Ok', 'Denied', 'NotLicensed', 'Budget', 'Throttled', 'Error', 'Skipped')

# Sections in COLLECTION ORDER: cheap counters first, the app-credential scan (up to ten
# pages of 999 applications) last, so a budget hit costs the slowest counter rather than
# CA or risk. Scope names the delegated permission a Denied line should point at; Command
# is the collector, invoked by name so Pester can mock it inside the module.
$script:GateDashboardSections = [ordered]@{
  Pim        = @{ Label = 'PIM roles';       Menu = 1; Command = 'Get-GateDashboardPimCounts'
                  Scope = 'RoleEligibilitySchedule.Read.Directory + RoleAssignmentSchedule.Read.Directory' }
  Ca         = @{ Label = 'CA policies';     Menu = 5; Command = 'Get-GateDashboardCaCounts'
                  Scope = 'Policy.Read.All' }
  Risk       = @{ Label = 'Risky users';     Menu = 7; Command = 'Get-GateDashboardRiskCounts'
                  Scope = 'IdentityRiskyUser.Read.All' }
  Reviews    = @{ Label = 'Access reviews';  Menu = 2; Command = 'Get-GateDashboardReviewCounts'
                  Scope = 'AccessReview.ReadWrite.All' }
  BreakGlass = @{ Label = 'Break-glass';     Menu = 3; Command = 'Get-GateDashboardBreakGlassCounts'
                  Scope = 'Group.Read.All, Directory.Read.All, UserAuthenticationMethod.Read.All, AuditLog.Read.All' }
  Secrets    = @{ Label = 'App credentials'; Menu = 8; Command = 'Get-GateDashboardSecretCounts'
                  Scope = 'Application.Read.All' }
}

# What an Ok Value holds, per section. Collectors may return more (the break-glass health
# object carries UPNs and problem lists); only these keys survive normalisation, which is
# what keeps the on-disk snapshot down to counts, timestamps and names of roles.
#   int        a count                 int+delta  a count whose change since the last
#   date       a point in time                    snapshot is shown on the dashboard
#   bool/string                        roles      a list of { Role; EndDateTime; Scope } —
#                                                 display names and scope ids only
$script:GateDashboardValueSchema = @{
  Pim        = [ordered]@{ Eligible = 'int+delta'; Active = 'int'; SoonestEnd = 'date'; SoonestRole = 'string'; ActiveRoles = 'roles' }
  Ca         = [ordered]@{ Enabled = 'int+delta'; ReportOnly = 'int'; Disabled = 'int'; Total = 'int' }
  Risk       = [ordered]@{ Total = 'int+delta'; High = 'int' }
  Reviews    = [ordered]@{ Pending = 'int+delta'; Deadline = 'date' }
  BreakGlass = [ordered]@{ Total = 'int+delta'; Healthy = 'int'; Issues = 'int+delta'; Expected = 'int'; GroupFound = 'bool' }
  Secrets    = [ordered]@{ Expired = 'int+delta'; Expiring = 'int+delta'; WindowDays = 'int' }
}

# ── Envelope ──────────────────────────────────────────────────────────────────

function ConvertTo-GateDashboardTyped {
  <#
  .SYNOPSIS  Coerce one value to its schema type; $null stays $null (never 0, never now).
  .DESCRIPTION
    Handles both live values and what ConvertFrom-Json hands back: Int64 for counts and
    DateTime for ISO timestamps (ConvertFrom-Json parses those itself). Pure.
  #>
  param($Value, [Parameter(Mandatory)][string]$Type)
  if ($Type -eq 'roles') {
    # A list — empty, never $null. Assigned, not wrapped in @(): the callee returns ",$array"
    # (one object), and @(command) around that would nest the list one level deeper.
    $list = ConvertTo-GateDashboardRoleList -Value $Value
    return ,[object[]]$list
  }
  if ($null -eq $Value) { return $null }
  switch -Regex ($Type) {
    '^int'  { if ("$Value" -eq '') { return $null }; return [int]$Value }
    '^date' {
      if ($Value -is [datetimeoffset]) { return $Value }
      if ($Value -is [datetime])       { return [datetimeoffset]$Value }
      if ("$Value" -eq '')             { return $null }
      try { return [datetimeoffset]::Parse("$Value", [cultureinfo]::InvariantCulture) }
      catch { Write-Verbose "ConvertTo-GateDashboardTyped: ignoring unparseable date '$Value'."; return $null }
    }
    '^bool' { return [bool]$Value }
    default { return "$Value" }
  }
}

function ConvertTo-GateDashboardRoleList {
  <#
  .SYNOPSIS  Normalise a list of active roles to Role / EndDateTime / Scope objects. Pure.
  .DESCRIPTION
    Accepts live hashtables, objects and what ConvertFrom-Json hands back, matching keys
    case-insensitively. Nothing else survives — no principal ids, no UPNs — which is what
    keeps the snapshot to role names and scope ids. Order is kept. Always an array.
  #>
  param($Value)
  $out = [System.Collections.Generic.List[object]]::new()
  foreach ($item in @($Value)) {
    if ($null -eq $item) { continue }
    $pick = {
      param($Key)
      if ($item -is [System.Collections.IDictionary]) { if ($item.Contains($Key)) { return $item[$Key] }; return $null }
      $p = $item.PSObject.Properties[$Key]
      return ($p ? $p.Value : $null)
    }
    $role  = "$(& $pick 'Role')".Trim()
    $scope = "$(& $pick 'Scope')".Trim()
    $out.Add([pscustomobject]@{
      Role        = ($role -eq '') ? 'unknown role' : $role
      EndDateTime = ConvertTo-GateDashboardTyped -Value (& $pick 'EndDateTime') -Type 'date'
      Scope       = ($scope -eq '') ? '/' : $scope
    })
  }
  return ,[object[]]$out.ToArray()
}

function ConvertTo-GateDashboardValue {
  <#
  .SYNOPSIS  Normalise a collector's raw result to the section schema. Pure.
  .DESCRIPTION
    Accepts a hashtable or an object (live results and parsed JSON alike), matches keys
    case-insensitively, drops everything the schema does not name and types the rest.
    Missing keys become $null, never 0.
  #>
  param([Parameter(Mandatory)][string]$Section, $Raw)
  $schema = $script:GateDashboardValueSchema[$Section]
  if (-not $schema) { throw "Unknown dashboard section '$Section'." }
  $out = [ordered]@{}
  foreach ($key in $schema.Keys) {
    $v = $null
    if ($null -ne $Raw) {
      if ($Raw -is [System.Collections.IDictionary]) { if ($Raw.Contains($key)) { $v = $Raw[$key] } }
      else { $p = $Raw.PSObject.Properties[$key]; if ($p) { $v = $p.Value } }
    }
    $out[$key] = ConvertTo-GateDashboardTyped -Value $v -Type $schema[$key]
  }
  return [pscustomobject]$out
}

function New-GateDashboardSection {
  <#
  .SYNOPSIS  The status envelope every dashboard section is reported in.
  .DESCRIPTION
    Value is $null unless Status is Ok — the one rule that stops "could not read" from
    becoming "0 risky users" downstream. Pure and testable; collection is elsewhere.
  .OUTPUTS   PSCustomObject with Name, Status, Value, Reason, ElapsedMs, CollectedAt.
  #>
  param(
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][ValidateSet('Ok', 'Denied', 'NotLicensed', 'Budget', 'Throttled', 'Error', 'Skipped')]
    [string]$Status,
    $Value,
    [string]$Reason,
    [int]$ElapsedMs = 0,
    $CollectedAt
  )
  if (-not $script:GateDashboardSections.Contains($Name)) { throw "Unknown dashboard section '$Name'." }
  [pscustomobject]@{
    Name        = $Name
    Status      = $Status
    Value       = ($Status -eq 'Ok') ? (ConvertTo-GateDashboardValue -Section $Name -Raw $Value) : $null
    Reason      = ($Status -eq 'Ok') ? '' : "$Reason"
    ElapsedMs   = $ElapsedMs
    CollectedAt = ConvertTo-GateDashboardTyped -Value $CollectedAt -Type 'date'
  }
}

function New-GateDashboardState {
  <# .SYNOPSIS  A full state with every section Skipped. Separate from collection so the shape is testable. #>
  param([string]$TenantId, [int]$BudgetSeconds = 25, [string]$SkippedReason = 'not collected')
  $sections = [ordered]@{}
  foreach ($name in @($script:GateDashboardSections.Keys)) {
    $sections[$name] = New-GateDashboardSection -Name $name -Status Skipped -Reason $SkippedReason
  }
  [pscustomobject]@{
    Version       = 1
    TenantId      = "$TenantId".Trim().ToLowerInvariant()
    CollectedAt   = $null
    BudgetSeconds = $BudgetSeconds
    ElapsedMs     = $null
    Sections      = $sections
  }
}

# ── Failure classification ────────────────────────────────────────────────────

function Get-GateGraphErrorStatusCode {
  <#
  .SYNOPSIS  The HTTP status behind a failed Graph call, or 0 when there is none to find.
  .DESCRIPTION
    Invoke-MgGraphRequest throws HttpRequestException, which carries StatusCode on .NET 5+;
    older shapes only say "Response status code does not indicate success: Forbidden
    (Forbidden)." and leave "HTTP/1.1 403 Forbidden" in ErrorDetails. All three are read.
  #>
  param([Parameter(Mandatory)][System.Management.Automation.ErrorRecord]$ErrorRecord)
  $ex = $ErrorRecord.Exception
  while ($ex) {
    $p = $ex.PSObject.Properties['StatusCode']
    if ($p -and $null -ne $p.Value) { try { return [int]$p.Value } catch { Write-Verbose "StatusCode '$($p.Value)' is not numeric." } }
    $ex = $ex.InnerException
  }
  $raw = "$($ErrorRecord.ErrorDetails.Message)"
  if ($raw -match '(?m)^HTTP/\d(?:\.\d)?\s+(\d{3})\b') { return [int]$Matches[1] }
  $names = @{ BadRequest = 400; Unauthorized = 401; Forbidden = 403; NotFound = 404; TooManyRequests = 429
              InternalServerError = 500; BadGateway = 502; ServiceUnavailable = 503; GatewayTimeout = 504 }
  if ("$($ErrorRecord.Exception.Message)" -match 'does not indicate success:\s*(\w+)') {
    $n = $Matches[1]
    if ($names.ContainsKey($n)) { return $names[$n] }
    if ($n -match '^\d{3}$')    { return [int]$n }
  }
  return 0
}

function Get-GateDashboardFailure {
  <#
  .SYNOPSIS  Classify a failed read from its message and HTTP status: @{ Status; Reason }. Pure.
  .DESCRIPTION
    Licence first: Graph answers a P2-only read on an unlicensed tenant with 403 and a
    licence message, and that is NotLicensed, not Denied (the Test-GateRiskLicenseError
    rule the risky-users view already applies). Then 401/403 or the usual denial codes →
    Denied, 429 → Throttled, everything else → Error. Reason is always the message that
    was actually returned.
  #>
  param([string]$Message, [int]$StatusCode = 0)
  $msg = ("$Message" -replace '\s+', ' ').Trim()
  if ($msg -eq '') { $msg = ($StatusCode -gt 0) ? "HTTP $StatusCode" : 'no error message' }
  if (Test-GateRiskLicenseError -Message $msg) { return @{ Status = 'NotLicensed'; Reason = $msg } }
  if ($StatusCode -in 401, 403 -or
      $msg -match 'Authorization_RequestDenied|Access is denied|Insufficient privileges|Forbidden|Unauthorized') {
    return @{ Status = 'Denied'; Reason = $msg }
  }
  if ($StatusCode -eq 429 -or $msg -match '\b429\b|too many requests|throttl') {
    return @{ Status = 'Throttled'; Reason = $msg }
  }
  return @{ Status = 'Error'; Reason = $msg }
}

function Resolve-GateDashboardError {
  <#
  .SYNOPSIS  ErrorRecord → @{ Status; Reason } for a section that threw.
  .DESCRIPTION
    A TimeoutException is the collectors' own signal for "the time budget ran out mid-walk"
    and maps to Budget; anything else goes through Get-GateGraphErrorMessage (the real
    error.code/message, not "Response status code does not indicate success") and the
    status-code classifier.
  #>
  param([Parameter(Mandatory)][System.Management.Automation.ErrorRecord]$ErrorRecord)
  if ($ErrorRecord.Exception -is [System.TimeoutException]) {
    return @{ Status = 'Budget'; Reason = $ErrorRecord.Exception.Message }
  }
  return (Get-GateDashboardFailure -Message (Get-GateGraphErrorMessage $ErrorRecord) `
                                    -StatusCode (Get-GateGraphErrorStatusCode $ErrorRecord))
}

# ── Collectors — each returns the raw counters or throws; the runner classifies ──

function Get-GateDirectoryRoleNames {
  <#
  .SYNOPSIS  roleDefinitionId → displayName for every directory role, one Graph call per session.
  .DESCRIPTION
    Cached in $script:GateSession.RoleNames, which Connect-GateGraph clears with the other
    per-session caches, so a tenant switch never shows another tenant's custom role names.
    A failed lookup yields an empty map and is not cached: callers fall back to the id and
    the next collection tries again.
  #>
  if ($script:GateSession.RoleNames -is [hashtable]) { return $script:GateSession.RoleNames }
  $map = @{}
  try {
    foreach ($def in @(Invoke-GateGraphGet 'v1.0/roleManagement/directory/roleDefinitions?$select=id,displayName')) {
      if ($def.id -and $def.displayName) { $map["$($def.id)"] = "$($def.displayName)" }
    }
    $script:GateSession.RoleNames = $map
  } catch {
    Write-Verbose "Role definition lookup failed, showing role ids: $(Get-GateGraphErrorMessage $_)"
  }
  return $map
}

function Sort-GateDashboardRoles {
  <# .SYNOPSIS  Soonest end first, permanent (no end) last, name as the tiebreak. Pure. #>
  param([array]$Roles)
  $timed = @($Roles | Where-Object { $null -ne $_.EndDateTime } | Sort-Object -Property EndDateTime, Role)
  $perm  = @($Roles | Where-Object { $null -eq $_.EndDateTime } | Sort-Object -Property Role)
  return ,[object[]]($timed + $perm)
}

function Get-GateDashboardActiveRoles {
  <#
  .SYNOPSIS  Active assignment instances → sorted { Role; EndDateTime; Scope } list. Pure.
  .DESCRIPTION
    EndDateTime is $null for a permanent assignment (and for an end Graph sent in a form
    that does not parse — then it is shown as permanent rather than as a countdown to a
    guess). Scope is directoryScopeId, '/' meaning tenant-wide. A role whose name is not
    in -Names shows the first eight characters of its id.
  #>
  param([array]$Instances, [hashtable]$Names = @{})
  $roles = foreach ($i in @($Instances)) {
    if ($null -eq $i) { continue }
    $id   = "$($i.roleDefinitionId)".Trim()
    $name = if ($Names -and $id -and $Names.ContainsKey($id) -and "$($Names[$id])" -ne '') { "$($Names[$id])" }
            elseif ($id.Length -gt 8) { $id.Substring(0, 8) }
            elseif ($id -ne '')       { $id }
            else                      { 'unknown role' }
    [pscustomobject]@{
      Role        = $name
      EndDateTime = ConvertTo-GateDashboardTyped -Value $i.endDateTime -Type 'date'
      Scope       = ("$($i.directoryScopeId)".Trim() -eq '') ? '/' : "$($i.directoryScopeId)".Trim()
    }
  }
  $sorted = Sort-GateDashboardRoles -Roles @($roles)   # assigned, not @()-wrapped: see ConvertTo-GateDashboardTyped
  return ,[object[]]$sorted
}

function Get-GateDashboardPimCounts {
  <#
  .SYNOPSIS  Active + eligible directory roles for a principal, with every active role and its end.
  .DESCRIPTION
    Raw REST only. Display names come from one roleDefinitions call per session
    (Get-GateDirectoryRoleNames), made only when something is active. PIM for Groups and
    Azure resources stay in Invoke-GatePim -PimAction ListActive.
  .OUTPUTS   @{ Eligible; Active; SoonestEnd; SoonestRole; ActiveRoles }
  #>
  param([Parameter(Mandatory)][string]$PrincipalId)

  $filter = [uri]::EscapeDataString("principalId eq '$PrincipalId'")
  $base   = 'https://graph.microsoft.com/v1.0/roleManagement/directory'

  $eligible = @(Invoke-GateGraphGet "$base/roleEligibilityScheduleInstances?`$filter=$filter")
  $active   = @(Invoke-GateGraphGet "$base/roleAssignmentScheduleInstances?`$filter=$filter&`$select=id,roleDefinitionId,directoryScopeId,endDateTime")

  $names = @{}
  if ($active.Count -gt 0) { $names = Get-GateDirectoryRoleNames }
  $roles   = Get-GateDashboardActiveRoles -Instances $active -Names $names   # already an array; @() here would nest it
  $soonest = @($roles | Where-Object { $null -ne $_.EndDateTime } | Select-Object -First 1)
  return @{
    Eligible    = $eligible.Count
    Active      = $active.Count
    SoonestEnd  = ($soonest.Count -gt 0) ? $soonest[0].EndDateTime : $null
    SoonestRole = ($soonest.Count -gt 0) ? $soonest[0].Role : $null
    ActiveRoles = $roles
  }
}

function Get-GateDashboardReviewCounts {
  <#
  .SYNOPSIS  Access review decisions awaiting the signed-in user, plus the nearest deadline.
  .DESCRIPTION
    Asks Graph for the definitions where the current user is a reviewer rather than
    listing every definition in the tenant, so cost scales with the user's own review
    load. -MaxDefinitions and -Deadline bound it regardless; running into either throws a
    TimeoutException, which the runner reports as Budget — a half-walked count is not a
    count, and must not be shown as one.
  .OUTPUTS   @{ Pending; Deadline }
  #>
  param(
    [int]      $MaxDefinitions = 25,
    [datetime] $Deadline       = [datetime]::MaxValue
  )

  $q = [char]0x27   # single quote, keeps the OData literal readable in an expandable string
  $defs = @(Invoke-GateGraphGet ("v1.0/identityGovernance/accessReviews/definitions/" +
                                 "filterByCurrentUser(on=${q}reviewer${q})"))

  $pending = 0; $earliest = $null; $seen = 0
  foreach ($def in $defs) {
    if ($seen -ge $MaxDefinitions) {
      throw [System.TimeoutException]::new("stopped after $seen of $($defs.Count) reviews (limit $MaxDefinitions)")
    }
    if ([datetime]::Now -ge $Deadline) {
      throw [System.TimeoutException]::new("time budget (stopped after $seen of $($defs.Count) reviews)")
    }
    $seen++
    $instances = @(Invoke-GateGraphGet ("v1.0/identityGovernance/accessReviews/definitions/$($def.id)" +
                                        "/instances?`$filter=status eq ${q}InProgress${q}&`$top=10"))
    foreach ($inst in $instances) {
      if ([datetime]::Now -ge $Deadline) {
        throw [System.TimeoutException]::new("time budget (stopped after $($seen - 1) of $($defs.Count) reviews)")
      }
      $dec = Invoke-MgGraphRequest -Method GET -OutputType PSObject -ErrorAction Stop `
               -Uri ("https://graph.microsoft.com/v1.0/identityGovernance/accessReviews/definitions/$($def.id)" +
                     "/instances/$($inst.id)/decisions/filterByCurrentUser(on=${q}reviewer${q})" +
                     "?`$filter=decision eq ${q}NotReviewed${q}&`$count=true&`$top=1")
      $n = $dec.'@odata.count'
      if ($null -ne $n) { $pending += [int]$n }
      elseif ($dec.value) { $pending += @($dec.value).Count }

      if ($inst.endDateTime) {
        # An unparseable endDateTime only costs the "due in N days" hint.
        $end = ConvertTo-GateDashboardTyped -Value $inst.endDateTime -Type 'date'
        if ($null -ne $end -and (-not $earliest -or $end -lt $earliest)) { $earliest = $end }
      }
    }
  }
  return @{ Pending = $pending; Deadline = $earliest }
}

function Get-GateDashboardCaCounts {
  <# .SYNOPSIS  CA policy counts by state. Throws without Policy.Read.All. #>
  $policies = @(Invoke-GateGraphGet 'v1.0/identity/conditionalAccess/policies?$select=id,state')
  $s = Get-GateCaStateSummary -Policies $policies
  return @{ Enabled = $s.Enabled; ReportOnly = $s.ReportOnly; Disabled = $s.Disabled; Total = $s.Total }
}

function Get-GateDashboardRiskCounts {
  <# .SYNOPSIS  Users with current risk. Throws without P2 or IdentityRiskyUser.Read.All — the runner tells the two apart. #>
  $risky = @(Get-GateRiskyUserList)
  $sum = Get-GateRiskSummary -RiskyUsers $risky
  return @{ Total = $sum.Total; High = $sum.High }
}

function Get-GateDashboardBreakGlassCounts {
  <# .SYNOPSIS  Break-glass health reduced to counts: the dashboard never needs the UPNs. #>
  param([string]$GroupName, [string]$Prefix, [int]$Expected = 2)
  $bgArgs = @{}
  if ($GroupName) { $bgArgs.ExclusionGroupName = $GroupName }
  if ($Prefix)    { $bgArgs.Prefix             = $Prefix }
  $h = Get-GateBreakGlassHealth @bgArgs
  return @{ Total = $h.Total; Healthy = $h.Healthy; Issues = $h.Issues; Expected = $Expected; GroupFound = [bool]$h.GroupFound }
}

function Get-GateDashboardSecretCounts {
  <# .SYNOPSIS  Expired/expiring app credentials. The slowest counter: up to ten pages of 999 applications. #>
  param([int]$WindowDays = 30)
  $apps = @(Invoke-GateGraphGet 'v1.0/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials&$top=999' -MaxPages 10)
  $rows = @(Get-GateAppCredentialRows -Applications $apps -WindowDays $WindowDays)
  $sum  = Get-GateCredentialSummary -Rows $rows
  return @{ Expired = $sum.Expired; Expiring = $sum.Expiring; WindowDays = $WindowDays }
}

# ── Runner ────────────────────────────────────────────────────────────────────

function Invoke-GateDashboardSection {
  <#
  .SYNOPSIS  Run one collector under the deadline and wrap the outcome in an envelope.
  .DESCRIPTION
    Past the deadline the collector is not started at all (Budget, "time budget"). A
    collector that throws is classified by Resolve-GateDashboardError, so a 403 reads as
    Denied with Graph's own message, a licence refusal as NotLicensed, a 429 as Throttled.
    The command is invoked by name with an argument hashtable rather than as a script
    block: a script block passed between functions resolves its variables from wherever
    it is invoked, and a closure made inside a module cannot see the module's private
    functions.
  #>
  param(
    [Parameter(Mandatory)][string]$Name,
    [hashtable]$Arguments = @{},
    [datetime]$Deadline = [datetime]::MaxValue
  )
  $meta = $script:GateDashboardSections[$Name]
  if (-not $meta) { throw "Unknown dashboard section '$Name'." }
  if ([datetime]::Now -ge $Deadline) {
    return New-GateDashboardSection -Name $Name -Status Budget -Reason 'time budget' -CollectedAt ([datetimeoffset]::Now)
  }
  Write-Cyber "Loading $($meta.Label.ToLower())..." 'INFO' 'DarkGray'
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  try {
    $raw = & $meta.Command @Arguments
    return New-GateDashboardSection -Name $Name -Status Ok -Value $raw `
             -ElapsedMs ([int]$sw.ElapsedMilliseconds) -CollectedAt ([datetimeoffset]::Now)
  } catch {
    $f = Resolve-GateDashboardError -ErrorRecord $_
    Write-Verbose "Dashboard section $Name → $($f.Status): $($f.Reason)"
    return New-GateDashboardSection -Name $Name -Status $f.Status -Reason $f.Reason `
             -ElapsedMs ([int]$sw.ElapsedMilliseconds) -CollectedAt ([datetimeoffset]::Now)
  }
}

function Get-GateDashboard {
  <#
  .SYNOPSIS  Collect the dashboard sections, in order, with progress output and a total time budget.
  .PARAMETER BudgetSeconds
    Upper bound on collection. Sections not reached come back as Budget instead of
    silently delaying the menu.
  .PARAMETER IncludeReviews
    Access reviews cost one Graph call plus a walk over the user's own reviews;
    -IncludeReviews:$false skips it (Skipped, with that reason) for the fastest start.
  .PARAMETER Section
    Collect only these sections and leave the rest Skipped. The post-activation refresh
    uses -Section Pim so an activated role shows up without a full re-collection.
  .OUTPUTS   The state object from New-GateDashboardState, with CollectedAt and ElapsedMs set.
  #>
  param(
    [Parameter(Mandatory)][string]$PrincipalId,
    [string]   $TenantId,
    [int]      $BudgetSeconds    = 25,
    [bool]     $IncludeReviews   = $true,
    [string]   $BreakGlassGroupName,
    [string]   $BreakGlassPrefix,
    [int]      $BreakGlassCount  = 2,
    [int]      $SecretWindowDays = 30,
    [string[]] $Section
  )

  $state    = New-GateDashboardState -TenantId $TenantId -BudgetSeconds $BudgetSeconds
  $deadline = [datetime]::Now.AddSeconds($BudgetSeconds)
  $sw       = [System.Diagnostics.Stopwatch]::StartNew()

  $arguments = @{
    Pim        = @{ PrincipalId = $PrincipalId }
    Ca         = @{}
    Risk       = @{}
    Reviews    = @{ Deadline = $deadline }
    BreakGlass = @{ GroupName = $BreakGlassGroupName; Prefix = $BreakGlassPrefix; Expected = $BreakGlassCount }
    Secrets    = @{ WindowDays = $SecretWindowDays }
  }

  foreach ($name in @($script:GateDashboardSections.Keys)) {
    if ($Section -and $name -notin $Section) { continue }
    if ($name -eq 'Reviews' -and -not $IncludeReviews) {
      $state.Sections[$name] = New-GateDashboardSection -Name $name -Status Skipped `
                                 -Reason "includeReviews is false in $(Get-GateConfigPath)" -CollectedAt ([datetimeoffset]::Now)
      continue
    }
    $state.Sections[$name] = Invoke-GateDashboardSection -Name $name -Arguments $arguments[$name] -Deadline $deadline
  }

  $state.CollectedAt = [datetimeoffset]::Now
  $state.ElapsedMs   = [int]$sw.ElapsedMilliseconds
  return $state
}
