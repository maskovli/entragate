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
# Every section is best-effort: a missing scope or a 403 degrades that one counter
# to $null (rendered as "n/a") and never blocks the menu.

function New-GateDashboardState {
  <# .SYNOPSIS  Empty counter set. Separate from collection so the shape is testable. #>
  [pscustomobject]@{
    PimActive       = $null
    PimEligible     = $null
    ReviewsPending  = $null
    ReviewsDeadline = $null
    BreakGlass      = $null
    CaPolicies      = $null    # @{ Enabled; ReportOnly; Disabled; Total }
    RiskyUsers      = $null    # @{ Total; High } — current risk only
    Secrets         = $null    # @{ Expired; Expiring; WindowDays }
    Partial         = @()      # section names skipped for time or failure
  }
}

function Get-GateDashboardPimCounts {
  <#
  .SYNOPSIS  Active + eligible directory role counts for a principal, via raw REST.
  .OUTPUTS   @{ Eligible; Active } — a member is $null when its call failed.
  #>
  param([Parameter(Mandatory)][string]$PrincipalId)

  $filter = [uri]::EscapeDataString("principalId eq '$PrincipalId'")
  $base   = 'https://graph.microsoft.com/v1.0/roleManagement/directory'

  $eligible = $null; $active = $null
  try { $eligible = @(Invoke-GateGraphGet "$base/roleEligibilityScheduleInstances?`$filter=$filter").Count }
  catch { Write-Verbose "PIM eligible count failed: $($_.Exception.Message)" }
  try { $active = @(Invoke-GateGraphGet "$base/roleAssignmentScheduleInstances?`$filter=$filter").Count }
  catch { Write-Verbose "PIM active count failed: $($_.Exception.Message)" }

  return @{ Eligible = $eligible; Active = $active }
}

function Get-GateDashboardReviewCounts {
  <#
  .SYNOPSIS  Access review decisions awaiting the signed-in user, plus the nearest deadline.
  .DESCRIPTION
    Asks Graph for the definitions where the current user is a reviewer rather than
    listing every definition in the tenant, so cost scales with the user's own review
    load. -MaxDefinitions and -Deadline bound it regardless.
  .OUTPUTS   @{ Pending; Deadline; Complete } — Pending $null when unavailable.
  #>
  param(
    [int]      $MaxDefinitions = 25,
    [datetime] $Deadline       = [datetime]::MaxValue
  )

  $q = [char]0x27   # single quote, keeps the OData literal readable in an expandable string
  try {
    $defs = @(Invoke-GateGraphGet ("v1.0/identityGovernance/accessReviews/definitions/" +
                                   "filterByCurrentUser(on=${q}reviewer${q})"))
  } catch {
    Write-Verbose "Access review definitions unavailable: $($_.Exception.Message)"
    return @{ Pending = $null; Deadline = $null; Complete = $false }
  }

  $pending = 0; $earliest = $null; $complete = $true
  $seen = 0
  foreach ($def in $defs) {
    if ($seen -ge $MaxDefinitions -or [datetime]::Now -ge $Deadline) { $complete = $false; break }
    $seen++
    try {
      $instances = @(Invoke-GateGraphGet ("v1.0/identityGovernance/accessReviews/definitions/$($def.id)" +
                                          "/instances?`$filter=status eq ${q}InProgress${q}&`$top=10"))
    } catch { $complete = $false; continue }

    foreach ($inst in $instances) {
      if ([datetime]::Now -ge $Deadline) { $complete = $false; break }
      try {
        $dec = Invoke-MgGraphRequest -Method GET -OutputType PSObject -ErrorAction Stop `
                 -Uri ("https://graph.microsoft.com/v1.0/identityGovernance/accessReviews/definitions/$($def.id)" +
                       "/instances/$($inst.id)/decisions/filterByCurrentUser(on=${q}reviewer${q})" +
                       "?`$filter=decision eq ${q}NotReviewed${q}&`$count=true&`$top=1")
        $n = $dec.'@odata.count'
        if ($null -ne $n) { $pending += [int]$n }
        elseif ($dec.value) { $pending += @($dec.value).Count }
      } catch { $complete = $false; continue }

      if ($inst.endDateTime) {
        try {
          $end = ([datetimeoffset]$inst.endDateTime).LocalDateTime
          if (-not $earliest -or $end -lt $earliest) { $earliest = $end }
        } catch {
          # An unparseable endDateTime only costs us the "due in N days" hint.
          Write-Verbose "Unparseable review endDateTime '$($inst.endDateTime)': $($_.Exception.Message)"
        }
      }
    }
  }

  return @{ Pending = $pending; Deadline = $earliest; Complete = $complete }
}

function Get-GateDashboardCaCounts {
  <# .SYNOPSIS  CA policy counts by state; $null when Policy.Read.All is missing. #>
  try {
    $policies = @(Invoke-GateGraphGet 'v1.0/identity/conditionalAccess/policies?$select=id,state')
    return Get-GateCaStateSummary -Policies $policies
  } catch {
    Write-Verbose "CA policy count failed: $($_.Exception.Message)"
    return $null
  }
}

function Get-GateDashboardRiskCounts {
  <# .SYNOPSIS  Users with current risk; $null when P2/scope is missing. #>
  try {
    $risky = @(Get-GateRiskyUserList)
    $sum = Get-GateRiskSummary -RiskyUsers $risky
    return @{ Total = $sum.Total; High = $sum.High }
  } catch {
    Write-Verbose "Risky user count failed: $($_.Exception.Message)"
    return $null
  }
}

function Get-GateDashboardSecretCounts {
  <# .SYNOPSIS  Expired/expiring app credentials; $null when Application.Read.All is missing. #>
  param([int]$WindowDays = 30)
  try {
    $apps = @(Invoke-GateGraphGet 'v1.0/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials&$top=999' -MaxPages 10)
    $rows = @(Get-GateAppCredentialRows -Applications $apps -WindowDays $WindowDays)
    $sum  = Get-GateCredentialSummary -Rows $rows
    return @{ Expired = $sum.Expired; Expiring = $sum.Expiring; WindowDays = $WindowDays }
  } catch {
    Write-Verbose "App credential count failed: $($_.Exception.Message)"
    return $null
  }
}

function Get-GateDashboard {
  <#
  .SYNOPSIS  Collect all dashboard counters with progress output and a total time budget.
  .PARAMETER BudgetSeconds
    Upper bound on counter collection. Sections not reached are reported as partial
    rather than silently delaying the menu.
  .PARAMETER IncludeReviews
    Access reviews cost one Graph call plus a walk over the user's own reviews;
    -IncludeReviews:$false skips it for the fastest possible start.
  #>
  param(
    [Parameter(Mandatory)][string]$PrincipalId,
    [int]    $BudgetSeconds  = 25,
    [bool]   $IncludeReviews = $true,
    [string] $BreakGlassGroupName,
    [string] $BreakGlassPrefix,
    [int]    $SecretWindowDays = 30
  )

  $state    = New-GateDashboardState
  $deadline = [datetime]::Now.AddSeconds($BudgetSeconds)

  Write-Cyber 'Loading PIM roles...' 'INFO' 'DarkGray'
  $pim = Get-GateDashboardPimCounts -PrincipalId $PrincipalId
  $state.PimEligible = $pim.Eligible
  $state.PimActive   = $pim.Active
  if ($null -eq $pim.Eligible -or $null -eq $pim.Active) { $state.Partial += 'PIM' }

  if ($IncludeReviews) {
    if ([datetime]::Now -ge $deadline) {
      $state.Partial += 'Access reviews (time budget)'
    } else {
      Write-Cyber 'Loading access reviews...' 'INFO' 'DarkGray'
      $rev = Get-GateDashboardReviewCounts -Deadline $deadline
      $state.ReviewsPending  = $rev.Pending
      $state.ReviewsDeadline = $rev.Deadline
      if (-not $rev.Complete) { $state.Partial += 'Access reviews' }
    }
  }

  if ([datetime]::Now -ge $deadline) {
    $state.Partial += 'Break-glass (time budget)'
  } else {
    Write-Cyber 'Loading break-glass health...' 'INFO' 'DarkGray'
    try {
      $bgArgs = @{}
      if ($BreakGlassGroupName) { $bgArgs.ExclusionGroupName = $BreakGlassGroupName }
      if ($BreakGlassPrefix)    { $bgArgs.Prefix             = $BreakGlassPrefix }
      $state.BreakGlass = Get-GateBreakGlassHealth @bgArgs
    } catch {
      Write-Verbose "Break-glass health failed: $($_.Exception.Message)"
      $state.Partial += 'Break-glass'
    }
  }

  if ([datetime]::Now -ge $deadline) {
    $state.Partial += 'CA policies (time budget)'
  } else {
    Write-Cyber 'Loading CA policies...' 'INFO' 'DarkGray'
    $state.CaPolicies = Get-GateDashboardCaCounts
    if ($null -eq $state.CaPolicies) { $state.Partial += 'CA policies' }
  }

  if ([datetime]::Now -ge $deadline) {
    $state.Partial += 'Risky users (time budget)'
  } else {
    Write-Cyber 'Loading risky users...' 'INFO' 'DarkGray'
    # $null here can mean "no P2 license" — rendered as n/a, never counted as clean.
    $state.RiskyUsers = Get-GateDashboardRiskCounts
    if ($null -eq $state.RiskyUsers) { $state.Partial += 'Risky users' }
  }

  if ([datetime]::Now -ge $deadline) {
    $state.Partial += 'App credentials (time budget)'
  } else {
    Write-Cyber 'Loading app credentials...' 'INFO' 'DarkGray'
    $state.Secrets = Get-GateDashboardSecretCounts -WindowDays $SecretWindowDays
    if ($null -eq $state.Secrets) { $state.Partial += 'App credentials' }
  }

  return $state
}
