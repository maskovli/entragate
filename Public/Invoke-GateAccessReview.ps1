# ── Public/Invoke-GateAccessReview.ps1 · Access Reviews ──
#
# Lists the access review decisions waiting on the signed-in user and lets them
# approve or deny individually or in bulk — no portal clicking. Every write goes
# through ShouldProcess (ConfirmImpact High) and is verified with a read-back
# before being reported as done.
#
# Uses Microsoft Graph v1.0, raw REST only (no workload cmdlet imports):
#   GET   .../accessReviews/definitions/filterByCurrentUser(on='reviewer')
#   GET   .../definitions/{id}/instances?$filter=status eq 'InProgress'
#   GET   .../instances/{id}/decisions/filterByCurrentUser(on='reviewer')
#   PATCH .../decisions/{id}    → Approve / Deny (+ justification)
#
# The definitions-level filterByCurrentUser endpoint is the same one the dashboard
# counter uses (Private/Dashboard.ps1): it bounds the walk by the user's own review
# load instead of enumerating every definition in the tenant.

# ── Pure helpers (no Graph — unit-testable) ─────────────────────────────────────

function Test-GateReviewGuest {
  <#
  .SYNOPSIS  Is this decision about a guest (B2B) account?
  .NOTES
    The decision item's principal carries userType only sometimes; the #EXT# marker
    in the UPN is the reliable fallback for guests. Missing both means we call it a
    member — same "missing data is not evidence" rule as the guest lifecycle module.
  #>
  param([string]$UserPrincipalName, [string]$UserType)
  if ($UserType -eq 'Guest') { return $true }
  return ([string]$UserPrincipalName -match '#EXT#')
}

function ConvertTo-GateReviewRows {
  <# .SYNOPSIS  Graph decision items + their definition/instance → flat rows. Pure apart from clock. #>
  param([array]$Decisions, $Definition, $Instance)

  $deadline = $null
  if ($Instance.endDateTime) {
    # An unparseable endDateTime only costs us the "due ..." hint.
    try { $deadline = ([datetimeoffset]$Instance.endDateTime).LocalDateTime } catch {}
  }

  foreach ($d in @($Decisions)) {
    $upn     = [string]$d.principal.userPrincipalName
    $isGuest = Test-GateReviewGuest -UserPrincipalName $upn -UserType ([string]$d.principal.userType)
    [pscustomobject]@{
      ReviewName    = $Definition.displayName
      Principal     = $d.principal.displayName
      Upn           = $upn
      PrincipalType = ([string]$d.principal.'@odata.type') -replace '#microsoft.graph.', ''
      UserType      = $isGuest ? 'Guest' : 'Member'
      Resource      = $d.resource.displayName
      ResourceType  = ([string]$d.resource.'@odata.type') -replace '#microsoft.graph.', ''
      Deadline      = $deadline
      DefinitionId  = $Definition.id
      InstanceId    = $Instance.id
      DecisionId    = $d.id
      IsSeparator   = $false
    }
  }
}

function Get-GateReviewSummary {
  <# .SYNOPSIS  Per-review totals: guests, members, earliest deadline. #>
  param([array]$Rows)
  foreach ($g in (@($Rows) | Where-Object { -not $_.IsSeparator } | Group-Object ReviewName)) {
    $deadlines = @($g.Group | Where-Object Deadline | ForEach-Object Deadline)
    [pscustomobject]@{
      ReviewName = $g.Name
      Total      = $g.Count
      Guests     = @($g.Group | Where-Object UserType -eq 'Guest').Count
      Members    = @($g.Group | Where-Object UserType -eq 'Member').Count
      Deadline   = $deadlines ? ($deadlines | Sort-Object | Select-Object -First 1) : $null
    }
  }
}

function Read-GateReviewJustification {
  <#
  .SYNOPSIS  A non-empty justification: the supplied one, or prompted for.
  .NOTES
    Graph stores the justification on every decision, so it is required before any
    write. Headless sessions must supply -Justification — prompting would block.
  #>
  param([string]$Justification, [string]$Prompt = 'Justification')
  # Enter used to throw 'Justification required.' and, under Start-EntraGate's
  # ErrorActionPreference = Stop, end the session mid-review. Ask again instead.
  return (Read-GateRequiredInput -Prompt $Prompt -Value $Justification `
            -MissingText 'A justification is required for every decision — please enter one.' `
            -NonInteractiveText 'A justification is required for access review decisions — pass -Justification when running non-interactively.')
}

# ── Graph helpers ───────────────────────────────────────────────────────────────

function Get-GateReviewPendingDecisions {
  <#
  .SYNOPSIS  All NotReviewed decisions across the signed-in user's InProgress reviews.
  .DESCRIPTION
    Same endpoint pattern as the dashboard counter: filterByCurrentUser(on='reviewer')
    at the definitions level returns only the reviews this user actually reviews, so
    cost scales with their own review load rather than tenant size. Each level is
    best-effort — a failing definition/instance is skipped, never fatal.
  #>
  $q = [char]0x27   # single quote, keeps the OData literals readable in expandable strings

  $defs = @(Invoke-GateGraphGet ("v1.0/identityGovernance/accessReviews/definitions/" +
                                 "filterByCurrentUser(on=${q}reviewer${q})"))
  $rows = @()
  foreach ($def in $defs) {
    try {
      $instances = @(Invoke-GateGraphGet ("v1.0/identityGovernance/accessReviews/definitions/$($def.id)" +
                                          "/instances?`$filter=status eq ${q}InProgress${q}&`$top=100"))
    } catch {
      Write-Cyber "Skipping review '$($def.displayName)': $($_.Exception.Message)" 'SKIP' 'DarkYellow'
      continue
    }
    foreach ($inst in $instances) {
      try {
        $decisions = @(Invoke-GateGraphGet ("v1.0/identityGovernance/accessReviews/definitions/$($def.id)" +
                                            "/instances/$($inst.id)/decisions/filterByCurrentUser(on=${q}reviewer${q})" +
                                            "?`$filter=decision eq ${q}NotReviewed${q}&`$top=100"))
      } catch {
        Write-Cyber "Skipping an instance of '$($def.displayName)': $($_.Exception.Message)" 'SKIP' 'DarkYellow'
        continue
      }
      $rows += @(ConvertTo-GateReviewRows -Decisions $decisions -Definition $def -Instance $inst)
    }
  }
  return $rows
}

function Submit-GateReviewDecision {
  <#
  .SYNOPSIS  PATCH one decision, then read it back.
  .OUTPUTS   The decision value Graph reports AFTER the write — the caller compares
             it against what was sent instead of trusting a 2xx status.
  #>
  param(
    [Parameter(Mandatory)] $Row,
    [Parameter(Mandatory)][ValidateSet('Approve','Deny')][string] $Decision,
    [Parameter(Mandatory)][string] $Justification
  )
  $uri = "https://graph.microsoft.com/v1.0/identityGovernance/accessReviews/definitions/$($Row.DefinitionId)" +
         "/instances/$($Row.InstanceId)/decisions/$($Row.DecisionId)"
  Invoke-MgGraphRequest -Method PATCH -ContentType 'application/json' -Uri $uri `
    -Body (@{ decision = $Decision; justification = $Justification } | ConvertTo-Json) | Out-Null
  # Read-back: report what the directory now says, not what we sent.
  $check = Invoke-MgGraphRequest -Method GET -OutputType PSObject -ErrorAction Stop -Uri $uri
  return [string]$check.decision
}

function Invoke-GateReviewBulkDecision {
  <# .SYNOPSIS  Guarded bulk approve/deny — per-item ShouldProcess, per-item verify. #>
  param(
    [array] $Rows,
    [Parameter(Mandatory)][ValidateSet('Approve','Deny')][string] $Decision,
    [Parameter(Mandatory)][string] $Justification,
    [Parameter(Mandatory)][System.Management.Automation.PSCmdlet] $Caller
  )
  $done = 0; $failed = 0; $skipped = 0
  foreach ($row in @($Rows)) {
    $target = "$($row.Principal) → $($row.Resource) [$($row.ReviewName)]"
    if (-not $Caller.ShouldProcess($target, "$Decision access review decision")) { $skipped++; continue }
    try {
      $actual = Submit-GateReviewDecision -Row $row -Decision $Decision -Justification $Justification
      if ($actual -eq $Decision) {
        Write-Cyber "  + ${Decision}: $target" 'OK' 'Green'
        $done++
      } else {
        Write-Cyber "  - $target — read-back reports '$actual', not '$Decision'" 'ERR' 'Red'
        $failed++
      }
    } catch {
      Write-Cyber "  - $target — $($_.Exception.Message)" 'ERR' 'Red'
      $failed++
    }
  }
  $verb = $Decision -eq 'Approve' ? 'approved' : 'denied'
  $tail = $skipped -gt 0 ? ", $skipped skipped" : ''
  Write-Cyber "Done: $done $verb, $failed failed$tail." ($failed -gt 0 ? 'WARN' : 'OK') ($failed -gt 0 ? 'Yellow' : 'Green')
  return @{ Done = $done; Failed = $failed; Skipped = $skipped }
}

# ── UI ──────────────────────────────────────────────────────────────────────────

function Show-GateReviewReport {
  param([array]$Rows)
  $y = "`e[38;5;226m"; $d = "`e[38;5;240m"; $r = "`e[0m"

  Write-Host ""
  Write-Host "`e[38;5;51m╸ ENTRA::REVIEWS ╺ pending decisions ╺╺╺$r"
  Write-Host ""
  Write-Host "  ${y}$(@($Rows).Count)${r} decision(s) waiting on you:"
  foreach ($s in @(Get-GateReviewSummary -Rows $Rows)) {
    $due = 'no deadline'
    if ($s.Deadline) {
      $days = [math]::Max(0, [math]::Round(($s.Deadline - [datetime]::Now).TotalDays))
      $due  = "due $($s.Deadline.ToString('yyyy-MM-dd')) (in ${days}d)"
    }
    Write-Host ("  {0,-45} {1,3} guest(s), {2,3} member(s)  ${d}{3}${r}" -f $s.ReviewName, $s.Guests, $s.Members, $due)
  }
}

# ── Public function ───────────────────────────────────────────────────────────

function Invoke-GateAccessReview {
  <#
  .SYNOPSIS
    Semi-automate Entra Access Reviews — list, approve, deny in bulk.
  .DESCRIPTION
    Fetches every NotReviewed decision assigned to the signed-in reviewer across all
    InProgress review instances, then lists them or approves/denies them with a
    justification. Every write is confirmed via ShouldProcess (answer [A] once to
    approve a whole batch) and verified with a read-back before it counts as done.

    Interactive mode (default) shows a summary and a menu: pick individual items,
    or bulk-approve/deny all guests or everything. -WhatIf previews any action.
  .PARAMETER ReviewAction
    Review (interactive, default), ListPending, AutoApprove or AutoDeny. The Auto
    actions apply to ALL pending decisions and are meant for scripted runs together
    with -Justification and -Confirm:$false.
  .PARAMETER Justification
    Recorded on every decision. Prompted for when omitted; required up front in
    non-interactive sessions.
  .EXAMPLE
    Invoke-GateAccessReview                             # interactive
    Invoke-GateAccessReview -ReviewAction ListPending   # just show what's waiting
    Invoke-GateAccessReview -ReviewAction AutoDeny -Justification 'Guest no longer in project'
  #>
  [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
  param(
    [ValidateSet('ListPending','Review','AutoApprove','AutoDeny')]
    [string] $ReviewAction = 'Review',

    [string] $TenantId,
    [string] $Justification
  )

  if (-not $script:GateSession.GraphConnected) { Connect-GateGraph -TenantId $TenantId }

  if ($ReviewAction -eq 'Review' -and -not (Test-GateInteractiveHost)) {
    Write-Cyber 'No terminal to prompt in — showing pending decisions instead (ListPending).' 'WARN' 'Yellow'
    $ReviewAction = 'ListPending'
  }

  # ── Scriptable one-shot actions ──
  if ($ReviewAction -ne 'Review') {
    Write-Cyber 'Scanning for pending access review decisions...' 'INFO' 'DarkGray'
    try {
      $rows = @(Get-GateReviewPendingDecisions)
    } catch {
      Write-Cyber "Could not read access reviews: $($_.Exception.Message)" 'ERR' 'Red'
      return
    }
    if ($rows.Count -eq 0) { Write-Cyber "No pending access review decisions — all caught up." 'OK' 'Green'; return }

    switch ($ReviewAction) {
      'ListPending' {
        Show-GateReviewReport -Rows $rows
        $rows | Format-Table ReviewName, Principal, Upn, UserType, Resource, ResourceType,
          @{ n = 'Deadline'; e = { $_.Deadline ? $_.Deadline.ToString('yyyy-MM-dd') : 'n/a' } } -AutoSize
      }
      'AutoApprove' {
        $note = Read-GateReviewJustification -Justification $Justification -Prompt "Justification for approving ALL $($rows.Count) item(s)"
        Invoke-GateReviewBulkDecision -Rows $rows -Decision 'Approve' -Justification $note -Caller $PSCmdlet | Out-Null
      }
      'AutoDeny' {
        $note = Read-GateReviewJustification -Justification $Justification -Prompt "Justification for denying ALL $($rows.Count) item(s)"
        Invoke-GateReviewBulkDecision -Rows $rows -Decision 'Deny' -Justification $note -Caller $PSCmdlet | Out-Null
      }
    }
    return
  }

  # ── Interactive review loop ──
  $rows = @()
  $running = $true
  $refresh = $true
  while ($running) {
    if ($refresh) {
      Write-Cyber 'Scanning for pending access review decisions...' 'INFO' 'DarkGray'
      try {
        $rows = @(Get-GateReviewPendingDecisions)
      } catch {
        Write-Cyber "Could not read access reviews: $($_.Exception.Message)" 'ERR' 'Red'
        return
      }
      if ($rows.Count -eq 0) { Write-Cyber "No pending access review decisions — all caught up." 'OK' 'Green'; return }
      Show-GateReviewReport -Rows $rows
      $refresh = $false
    }

    $guests = @($rows | Where-Object UserType -eq 'Guest')
    Write-Host ""
    Write-Host "  [S] Select items to approve/deny   [G] Approve all guests   [X] Deny all guests" -ForegroundColor Cyan
    Write-Host "  [A] Approve ALL   [D] Deny ALL   [R] Refresh   [B] Back" -ForegroundColor Cyan
    switch -Regex ((Read-Host "  Select").Trim()) {

      '^[Ss]$' {
        $picked = Select-GateItems -Rows $rows -Multi `
                    -ShowCols 'ReviewName','Principal','UserType','Resource','Deadline' `
                    -Transforms @{ Deadline = { param($v, $r) $v ? $v.ToString('yyyy-MM-dd') : 'n/a' } } `
                    -Title '╸ ENTRA::REVIEWS ╺ select decisions ╺╺╺ space=toggle  enter=confirm  esc=cancel'
        if (-not $picked -or @($picked).Count -eq 0) { Write-Cyber 'Nothing selected.' 'INFO' 'DarkGray'; continue }

        Write-Host ""
        Write-Host "  [A] Approve selected   [D] Deny selected   [C] Cancel" -ForegroundColor Cyan
        $ans = (Read-Host "  Select").Trim()
        if ($ans -notmatch '^[AaDd]$') { Write-Cyber 'Cancelled.' 'INFO' 'DarkGray'; continue }
        $decision = $ans -match '^[Dd]$' ? 'Deny' : 'Approve'
        $verbing  = $decision -eq 'Approve' ? 'approving' : 'denying'

        $note = Read-GateReviewJustification -Justification $Justification -Prompt "Justification for $verbing $(@($picked).Count) item(s)"
        Invoke-GateReviewBulkDecision -Rows $picked -Decision $decision -Justification $note -Caller $PSCmdlet | Out-Null
        $refresh = $true
      }

      '^[Gg]$' {
        if ($guests.Count -eq 0) { Write-Cyber 'No guest decisions pending.' 'INFO' 'DarkGray'; continue }
        $note = Read-GateReviewJustification -Justification $Justification -Prompt "Justification for approving $($guests.Count) guest(s)"
        Invoke-GateReviewBulkDecision -Rows $guests -Decision 'Approve' -Justification $note -Caller $PSCmdlet | Out-Null
        $refresh = $true
      }

      '^[Xx]$' {
        if ($guests.Count -eq 0) { Write-Cyber 'No guest decisions pending.' 'INFO' 'DarkGray'; continue }
        $note = Read-GateReviewJustification -Justification $Justification -Prompt "Justification for denying $($guests.Count) guest(s)"
        Invoke-GateReviewBulkDecision -Rows $guests -Decision 'Deny' -Justification $note -Caller $PSCmdlet | Out-Null
        $refresh = $true
      }

      '^[Aa]$' {
        $note = Read-GateReviewJustification -Justification $Justification -Prompt "Justification for approving ALL $($rows.Count) item(s)"
        Invoke-GateReviewBulkDecision -Rows $rows -Decision 'Approve' -Justification $note -Caller $PSCmdlet | Out-Null
        $refresh = $true
      }

      '^[Dd]$' {
        $note = Read-GateReviewJustification -Justification $Justification -Prompt "Justification for denying ALL $($rows.Count) item(s)"
        Invoke-GateReviewBulkDecision -Rows $rows -Decision 'Deny' -Justification $note -Caller $PSCmdlet | Out-Null
        $refresh = $true
      }

      '^[Rr]$' { $refresh = $true }
      '^[Bb]$' { $running = $false }
      default  { Write-Host "  Invalid selection." -ForegroundColor Yellow }
    }
  }
}
