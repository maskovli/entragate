# ── Private/DashboardView.ps1 · Rendering the dashboard ──
#
# Lines are grouped by severity — what needs attention first, then what is healthy, then
# what could not be assessed and why — under one headline with the counts and the time
# the numbers are from. Collection order (cheap first) is a cost decision and has nothing
# to say about what the operator should look at first; the screenshot that prompted this
# had "137 expired app credentials" sitting under two green lines.
#
# Get-GateDashboardLines is pure (state in, line objects out) so the grouping, the
# reasons and the delta text are testable without a console. Show-GateDashboard only
# prints. The ANSI palette is the same 256-colour set the rest of the TUI uses.

function Format-GateTimeLeft {
  <# .SYNOPSIS  "47 min", "2 h 15 min", "3 d 4 h", "less than a minute", "ended". Pure. #>
  param([Parameter(Mandatory)][datetimeoffset]$End, [datetimeoffset]$Now = [datetimeoffset]::Now)
  $span = $End - $Now
  if ($span.TotalSeconds -le 0) { return 'ended' }
  if ($span.TotalMinutes -lt 1) { return 'less than a minute' }
  $mins  = [int][math]::Floor($span.TotalMinutes)
  if ($mins -lt 60) { return "$mins min" }
  $hours = [int][math]::Floor($span.TotalHours)
  if ($hours -lt 24) {
    $m = $mins - $hours * 60
    return ($m -gt 0) ? "$hours h $m min" : "$hours h"
  }
  $days = [int][math]::Floor($span.TotalDays)
  $h = $hours - $days * 24
  return ($h -gt 0) ? "$days d $h h" : "$days d"
}

function Format-GateDashboardTime {
  <# .SYNOPSIS  "14:02" for today, "14 Oct 09:15" otherwise. Pure. #>
  param([Parameter(Mandatory)][datetimeoffset]$At, [datetimeoffset]$Now = [datetimeoffset]::Now)
  $a = $At.ToLocalTime(); $n = $Now.ToLocalTime()
  if ($a.Date -eq $n.Date) { return $a.ToString('HH:mm', [cultureinfo]::InvariantCulture) }
  return $a.ToString('dd MMM HH:mm', [cultureinfo]::InvariantCulture)
}

function Format-GateDashboardReason {
  <# .SYNOPSIS  One line, at most -Max visible characters, for a failure reason. Pure. #>
  param([string]$Reason, [int]$Max = 120)
  $t = ("$Reason" -replace '\s+', ' ').Trim()
  if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max - 1) + '…' }
  return $t
}

function Get-GateDashboardDeltaText {
  <# .SYNOPSIS  " (+3 since 14 Oct)" for a changed counter, '' otherwise. #>
  param([hashtable]$Delta, [string]$Section, [string]$Key, [datetimeoffset]$Now = [datetimeoffset]::Now)
  if (-not $Delta) { return '' }
  $k = "$Section.$Key"
  if (-not $Delta.ContainsKey($k)) { return '' }
  $text = Format-GateDashboardDelta -Delta $Delta[$k].Delta -Since $Delta[$k].Since -Now $Now
  return ($text -eq '') ? '' : " ($text)"
}

function Get-GateDashboardLine {
  <#
  .SYNOPSIS  One section envelope → @{ Name; Severity; Rank; Text }. Pure.
  .DESCRIPTION
    Rank orders within the groups: 0 red, 1 yellow (both Severity Attention), 2 Healthy,
    3 NotAssessed. A non-Ok section is always NotAssessed and always carries its reason;
    Denied adds the scope the section needs, because that is what the operator fixes.
  #>
  param([Parameter(Mandatory)]$Section, [hashtable]$Delta, [datetimeoffset]$Now = [datetimeoffset]::Now)
  $g = "`e[38;5;46m"; $y = "`e[38;5;226m"; $red = "`e[38;5;196m"; $d = "`e[38;5;240m"; $r = "`e[0m"
  $meta = $script:GateDashboardSections[$Section.Name]
  $menu = "${d}· menu $($meta.Menu)${r}"
  $line = { param($Rank, $Text)
    $sev = switch ($Rank) { { $_ -le 1 } { 'Attention' } 2 { 'Healthy' } default { 'NotAssessed' } }
    [pscustomobject]@{ Name = $Section.Name; Severity = $sev; Rank = $Rank; Text = $Text }
  }

  if ($Section.Status -ne 'Ok') {
    $reason = Format-GateDashboardReason $Section.Reason
    $text = switch ($Section.Status) {
      'Budget'      { "not collected — $reason · D to retry" }
      'Denied'      { "access denied — $reason ${d}(needs $($meta.Scope))${r}" }
      'NotLicensed' { "not licensed — $reason" }
      'Throttled'   { "throttled — $reason · D to retry" }
      'Error'       { "error — $reason" }
      default       { "skipped — $reason" }
    }
    return (& $line 3 "${d}· $($meta.Label): $text${r}")
  }

  $v = $Section.Value
  $dt = { param($Key) Get-GateDashboardDeltaText -Delta $Delta -Section $Section.Name -Key $Key -Now $Now }
  switch ($Section.Name) {
    'Pim' {
      $elig = "$($v.Eligible) eligible$(& $dt 'Eligible')"
      if ($v.Active -gt 0) {
        $ends = ''
        if ($null -ne $v.SoonestEnd) {
          $role = $v.SoonestRole ? $v.SoonestRole : 'a role'
          $ends = " ${d}·${r} $role ends in $(Format-GateTimeLeft -End $v.SoonestEnd -Now $Now)"
        }
        $s = ($v.Active -eq 1) ? '' : 's'
        return (& $line 2 "${g}●${r} $($v.Active) PIM role$s active$ends   ${d}○ $elig${r}")
      }
      return (& $line 2 "${d}○${r} $($v.Eligible) PIM roles eligible$(& $dt 'Eligible') ${d}(none active)${r}")
    }
    'Reviews' {
      if ($v.Pending -gt 0) {
        $s   = ($v.Pending -eq 1) ? '' : 's'
        $due = ''
        if ($null -ne $v.Deadline) {
          $days = [math]::Max(0, [math]::Round(($v.Deadline - $Now).TotalDays))
          $due  = "(due in $days days) "
        }
        return (& $line 1 "${y}⚠${r} $($v.Pending) access review$s pending$(& $dt 'Pending') ${d}$due$menu")
      }
      return (& $line 2 "${g}✓${r} No pending access reviews")
    }
    'BreakGlass' {
      if ($v.Total -eq 0) { return (& $line 1 "${y}⚠${r} No break-glass accounts found $menu") }
      if ($v.Issues -gt 0) {
        return (& $line 0 "${red}⚠${r} Break-glass: $($v.Issues) of $($v.Total) need attention$(& $dt 'Issues') $menu")
      }
      if ($null -ne $v.Expected -and $v.Total -lt $v.Expected) {
        return (& $line 0 "${red}⚠${r} Break-glass: only $($v.Total) of $($v.Expected) expected accounts found $menu")
      }
      return (& $line 2 "${g}✓${r} $($v.Total) break-glass accounts healthy$(& $dt 'Total')")
    }
    'Risk' {
      if ($v.Total -gt 0) {
        $s  = ($v.Total -eq 1) ? '' : 's'
        $hi = ($v.High -gt 0) ? " ${d}($($v.High) high)${r}" : ''
        return (& $line 0 "${red}⚠${r} $($v.Total) user$s at risk$(& $dt 'Total')$hi $menu")
      }
      return (& $line 2 "${g}✓${r} No users at risk")
    }
    'Secrets' {
      $win = ($null -ne $v.WindowDays) ? "(≤$($v.WindowDays)d)" : ''
      if (($v.Expired + $v.Expiring) -gt 0) {
        return (& $line 1 ("${y}⚠${r} App credentials: $($v.Expired) expired$(& $dt 'Expired'), " +
                           "$($v.Expiring) expiring$(& $dt 'Expiring') ${d}$win $menu"))
      }
      return (& $line 2 "${g}✓${r} No app credentials expiring ${d}$win${r}")
    }
    'Ca' {
      $extra = @()
      if ($v.ReportOnly -gt 0) { $extra += "$($v.ReportOnly) report-only" }
      if ($v.Disabled -gt 0)   { $extra += "$($v.Disabled) disabled" }
      $tail = ($extra.Count -gt 0) ? ($extra -join ' · ') : ''
      if ($v.Enabled -eq 0) {
        $t = $tail ? "${d}($tail) " : ''
        return (& $line 1 "${y}⚠${r} No CA policies enabled $t$menu")
      }
      $t = $tail ? " ${d}($tail)${r}" : ''
      return (& $line 2 "${g}●${r} $($v.Enabled) CA policies enabled$(& $dt 'Enabled')$t")
    }
  }
  return (& $line 3 "${d}· $($meta.Label): no renderer${r}")
}

function Get-GateDashboardLines {
  <#
  .SYNOPSIS  All section lines, ordered: attention (red, then yellow), healthy, not assessed. Pure.
  .DESCRIPTION
    Within a rank the collection order is kept, so the output is stable between refreshes.
  #>
  param([Parameter(Mandatory)]$State, $Previous, [datetimeoffset]$Now = [datetimeoffset]::Now)
  $delta = Get-GateDashboardDelta -Current $State -Previous $Previous
  $lines = foreach ($name in @($script:GateDashboardSections.Keys)) {
    $s = $State.Sections[$name]
    if ($s) { Get-GateDashboardLine -Section $s -Delta $delta -Now $Now }
  }
  return @($lines | Sort-Object -Property Rank -Stable)
}

function Format-GateDashboardHeadline {
  <# .SYNOPSIS  "3 need attention · 2 healthy · 1 not assessed · as of 14:02". Pure. #>
  param([object[]]$Lines, $AsOf, [switch]$Cached, [datetimeoffset]$Now = [datetimeoffset]::Now)
  $g = "`e[38;5;46m"; $y = "`e[38;5;226m"; $red = "`e[38;5;196m"; $d = "`e[38;5;240m"; $r = "`e[0m"
  $Lines = @($Lines)
  $att = @($Lines | Where-Object Severity -eq 'Attention').Count
  $ok  = @($Lines | Where-Object Severity -eq 'Healthy').Count
  $na  = @($Lines | Where-Object Severity -eq 'NotAssessed').Count
  $attColor = if (@($Lines | Where-Object Rank -eq 0).Count -gt 0) { $red } elseif ($att -gt 0) { $y } else { $g }
  $verb = ($att -eq 1) ? 'needs' : 'need'
  $parts = @("${attColor}$att $verb attention${r}", "${g}$ok healthy${r}", "${d}$na not assessed${r}")
  if ($null -ne $AsOf) {
    $when = "as of $(Format-GateDashboardTime -At ([datetimeoffset]$AsOf) -Now $Now)"
    if ($Cached) { $when += ' · cached, refreshing…' }
    $parts += "${d}$when${r}"
  }
  return ($parts -join " ${d}·${r} ")
}

function Show-GateDashboard {
  <#
  .SYNOPSIS  Print the dashboard: headline, then the lines grouped by severity.
  .PARAMETER Previous  The snapshot the deltas are measured against (usually the one shown at launch).
  .PARAMETER Cached    Marks the headline: these numbers are from an earlier run and a refresh is under way.
  #>
  param([Parameter(Mandatory)]$State, $Previous, [switch]$Cached, [datetimeoffset]$Now = [datetimeoffset]::Now)
  $c = "`e[38;5;51m"; $d = "`e[38;5;240m"; $r = "`e[0m"
  $lines = Get-GateDashboardLines -State $State -Previous $Previous -Now $Now

  Write-Host ""
  Write-Host "  $(Format-GateDashboardHeadline -Lines $lines -AsOf $State.CollectedAt -Cached:$Cached -Now $Now)"
  $titles = [ordered]@{ Attention = 'Needs attention'; Healthy = 'Healthy'; NotAssessed = 'Not assessed' }
  foreach ($sev in $titles.Keys) {
    $members = @($lines | Where-Object Severity -eq $sev)
    if ($members.Count -eq 0) { continue }
    Write-Host ""
    Write-Host "  ${c}$($titles[$sev])${r}"
    foreach ($l in $members) { Write-Host "  $($l.Text)" }
  }
  $budgetHit = @($State.Sections.Values | Where-Object Status -eq 'Budget').Count -gt 0
  if ($budgetHit) {
    Write-Host ""
    Write-Host "  ${d}Not everything fit in $($State.BudgetSeconds)s: raise dashboardBudgetSeconds in $(Get-GateConfigPath), or press D to retry.${r}"
  }
}

# ── Orchestration used by Start-EntraGate ─────────────────────────────────────

function Get-GateDashboardCollectArgs {
  <#
  .SYNOPSIS  The Get-GateDashboard splat for a tenant: principal, budget and the tenant's settings.
  .PARAMETER BudgetSeconds  An explicit -DashboardBudgetSeconds; 0 means the tenant's configured budget.
  #>
  param([Parameter(Mandatory)][string]$TenantId, [int]$BudgetSeconds = 0)
  $cfg = Get-GateConfig -TenantId $TenantId
  @{
    PrincipalId         = (Get-GateUserId)
    TenantId            = $TenantId
    BudgetSeconds       = ($BudgetSeconds -gt 0) ? $BudgetSeconds : [int]$cfg.DashboardBudgetSeconds
    IncludeReviews      = [bool]$cfg.IncludeReviews
    BreakGlassGroupName = $cfg.BreakGlassExclusionGroup
    BreakGlassPrefix    = $cfg.BreakGlassPrefix
    BreakGlassCount     = [int]$cfg.BreakGlassCount
    SecretWindowDays    = [int]$cfg.SecretExpiryWindowDays
  }
}

function Update-GateDashboardView {
  <#
  .SYNOPSIS  Collect (all sections, or -Section), render, save the snapshot. Returns the new state.
  .DESCRIPTION
    With -Section the fresh sections are merged into -State and the rest is kept, so the
    post-activation PIM refresh costs two Graph calls, not a full collection; the state's
    own CollectedAt stays, each section carries its own. -ClearScreen redraws the header
    first — only on an interactive host, where there is a screen to clear.
  #>
  param(
    [Parameter(Mandatory)][hashtable]$CollectArgs,
    $State,
    $Previous,
    [string[]]$Section,
    [switch]$ClearScreen,
    [hashtable]$HeaderArgs = @{}
  )
  $collect = $CollectArgs.Clone()
  if ($Section) { $collect.Section = $Section }
  $fresh = Get-GateDashboard @collect
  if ($Section -and $State) {
    foreach ($name in $Section) { $State.Sections[$name] = $fresh.Sections[$name] }
    $fresh = $State
  }
  if ($ClearScreen -and (Test-GateInteractiveHost)) {
    Clear-Host
    Show-GateHeader @HeaderArgs
  }
  Show-GateDashboard -State $fresh -Previous $Previous
  Save-GateDashboardSnapshot -State $fresh | Out-Null
  return $fresh
}
