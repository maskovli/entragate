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
#
# The PIM line lists every active directory role as a child line with a T-minus countdown
# (T-hh:mm:ss) that keeps ticking while the menu waits for input — see "Live countdown"
# at the end of this file. No Graph is involved in the tick; the end times are in the state.

function Format-GateCountdown {
  <#
  .SYNOPSIS  "T-hh:mm:ss" to an end time, "permanent" for none, "T-00:00:00 · expired" once passed. Pure.
  .DESCRIPTION
    Hours are not capped at 24 — T-30:00:00 is a valid countdown. Whole seconds, rounded
    down, so the display never shows a second the role does not have.
  #>
  param($End, [datetimeoffset]$Now = [datetimeoffset]::Now)
  $end = ConvertTo-GateDashboardTyped -Value $End -Type 'date'
  if ($null -eq $end) { return 'permanent' }
  $secs = [long][math]::Floor(($end - $Now).TotalSeconds)
  if ($secs -le 0) { return 'T-00:00:00 · expired' }
  $h = [math]::Floor($secs / 3600); $m = [math]::Floor(($secs % 3600) / 60); $s = $secs % 60
  return ('T-{0:00}:{1:00}:{2:00}' -f $h, $m, $s)
}

function Format-GateDashboardRoleLine {
  <#
  .SYNOPSIS  One child line under the PIM header: "  T-06:10:32  Role" (+ " · scope: <id>" off tenant scope). Pure.
  .DESCRIPTION
    The countdown column is ten wide so names line up; "permanent" is dim, an expired
    countdown red. A scope other than "/" is appended dim. The visible width stays within
    -MaxWidth by truncating the role name with "…", never below twelve characters — the
    tick rewrites these lines in place and a wrapped line would break the row arithmetic.
  #>
  param([Parameter(Mandatory)]$Role, [datetimeoffset]$Now = [datetimeoffset]::Now, [int]$MaxWidth = 98)
  $red = "`e[38;5;196m"; $d = "`e[38;5;240m"; $r = "`e[0m"
  $count   = Format-GateCountdown -End $Role.EndDateTime -Now $Now
  $col     = $count.PadRight(10)
  $scope   = "$($Role.Scope)".Trim()
  $suffix  = ($scope -ne '' -and $scope -ne '/') ? " · scope: $scope" : ''
  $name    = "$($Role.Role)".Trim()
  if ($name -eq '') { $name = 'unknown role' }
  # Fit: the name keeps at least 30 characters, a long scope id is what gets cut first.
  $avail = [Math]::Max(12, $MaxWidth - (2 + $col.Length + 2))
  if (($name.Length + $suffix.Length) -gt $avail) {
    $nameRoom = [Math]::Max([Math]::Min(30, $avail), $avail - $suffix.Length)
    if ($name.Length -gt $nameRoom) { $name = $name.Substring(0, $nameRoom - 1) + '…' }
    $suffixRoom = $avail - $name.Length
    if ($suffix.Length -gt $suffixRoom) { $suffix = ($suffixRoom -gt 1) ? ($suffix.Substring(0, $suffixRoom - 1) + '…') : '' }
  }
  $colText = if ($count -match 'expired') { "${red}$col${r}" } elseif ($count -eq 'permanent') { "${d}$col${r}" } else { $col }
  $tail    = $suffix ? "${d}$suffix${r}" : ''
  return "  $colText  $name$tail"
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
  $line = { param($Rank, $Text, $Children)
    $sev = switch ($Rank) { { $_ -le 1 } { 'Attention' } 2 { 'Healthy' } default { 'NotAssessed' } }
    # @($null) is a one-element array; a line without children must get an empty one.
    [pscustomobject]@{ Name = $Section.Name; Severity = $sev; Rank = $Rank; Text = $Text; Children = @($Children | Where-Object { $null -ne $_ }) }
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
        # Header line, then one child per active role (soonest end first, permanent last);
        # Show-GateDashboard formats the children with the countdown for its own "now".
        $s = ($v.Active -eq 1) ? '' : 's'
        $roles = Sort-GateDashboardRoles -Roles @($v.ActiveRoles)
        return (& $line 2 "${g}●${r} $($v.Active) PIM role$s active ${d}· $elig${r}" $roles)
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

  # Assemble first, print after: the countdown needs to know how many lines follow the
  # first role line, and counting what is printed is the only way that survives scrolling.
  $out = [System.Collections.Generic.List[string]]::new()
  $firstRole = -1; $roles = @(); $roleWidth = 0
  $out.Add('')
  $out.Add("  $(Format-GateDashboardHeadline -Lines $lines -AsOf $State.CollectedAt -Cached:$Cached -Now $Now)")
  $titles = [ordered]@{ Attention = 'Needs attention'; Healthy = 'Healthy'; NotAssessed = 'Not assessed' }
  foreach ($sev in $titles.Keys) {
    $members = @($lines | Where-Object Severity -eq $sev)
    if ($members.Count -eq 0) { continue }
    $out.Add('')
    $out.Add("  ${c}$($titles[$sev])${r}")
    foreach ($l in $members) {
      $out.Add("  $($l.Text)")
      foreach ($child in @($l.Children)) {
        if ($firstRole -lt 0) { $firstRole = $out.Count; $roles = @($l.Children) }
        $text = "  $(Format-GateDashboardRoleLine -Role $child -Now $Now)"
        $out.Add($text)
        $roleWidth = [Math]::Max($roleWidth, (Get-GateVisibleLength $text))
      }
    }
  }
  $budgetHit = @($State.Sections.Values | Where-Object Status -eq 'Budget').Count -gt 0
  if ($budgetHit) {
    $out.Add('')
    $out.Add("  ${d}Not everything fit in $($State.BudgetSeconds)s: raise dashboardBudgetSeconds in $(Get-GateConfigPath), or press D to retry.${r}")
  }
  foreach ($o in $out) { Write-Host $o }

  # Bookkeeping for the live countdown (Read-GateMenuChoice): the role lines, how many
  # lines this block printed after the first of them, and their widest visible width.
  $script:GateDashboardTick = $null
  if ($firstRole -ge 0) {
    $script:GateDashboardTick = @{
      Roles               = $roles
      LinesAfterFirstRole = $out.Count - $firstRole - 1
      Width               = $roleWidth
    }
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
  $script:GateDashboardTick = $null
  Show-GateDashboard -State $fresh -Previous $Previous
  Save-GateDashboardSnapshot -State $fresh | Out-Null
  return $fresh
}

# ── Live countdown while the menu waits ───────────────────────────────────────
#
# While Read-Host waits at "Select:", the role lines under the PIM header tick once a
# second from the end times already in the state — no Graph. Show-GateDashboard records
# where the role lines are relative to the end of its output; Start-EntraGate adds the
# fixed height of its menu block; Wait-GateMenuKey rewrites each line in place (save
# cursor, up N, carriage return, line, clear to end of line, restore cursor) until a key
# is available, which Read-Host then consumes as usual. The four console seams are the
# only code that touches the real console, so tests mock them; the decision and the
# escape string are pure. Anything that goes wrong in the tick falls back to the plain
# prompt. A role reaching zero shows "expired" and stops; D or a return from menu 1
# re-collects.

$script:GateDashboardTick = $null   # @{ Roles; LinesAfterFirstRole; Width } from the last render, or $null

function Test-GateConsoleVirtualTerminal {
  <# .SYNOPSIS  Console seam: does the host interpret ANSI cursor movement? #>
  try { return [bool]$Host.UI.SupportsVirtualTerminal } catch { return $false }
}

function Get-GateConsoleSize {
  <# .SYNOPSIS  Console seam: @{ Width; Height } of the window, 0/0 when unknown. #>
  try { return @{ Width = [int][Console]::WindowWidth; Height = [int][Console]::WindowHeight } }
  catch { return @{ Width = 0; Height = 0 } }
}

function Test-GateConsoleKeyAvailable {
  <# .SYNOPSIS  Console seam: is a key waiting? Throws on redirected input — the caller treats that as "stop ticking". #>
  return [bool][Console]::KeyAvailable
}

function Write-GateConsoleRaw {
  <# .SYNOPSIS  Console seam: write raw text (escape sequences included), no newline, no host processing. #>
  param([string]$Text)
  [Console]::Write($Text)
}

function Test-GateCountdownTick {
  <#
  .SYNOPSIS  Should the role lines tick at this prompt? Pure — every input is a parameter.
  .DESCRIPTION
    Yes only when a human can press a key (interactive), the host moves the cursor (VT),
    at least one role still has time left, the first role line is still inside the window
    (LinesAbove < Height) and no role line wraps (LineWidth < Width). A wrapped or
    scrolled-off line would make the cursor arithmetic rewrite the wrong rows.
  #>
  param(
    [bool]$Interactive, [bool]$VirtualTerminal, [object[]]$Roles,
    [int]$LinesAbove, [int]$Width, [int]$Height, [int]$LineWidth,
    [datetimeoffset]$Now = [datetimeoffset]::Now
  )
  if (-not $Interactive -or -not $VirtualTerminal) { return $false }
  if (@($Roles | Where-Object { $null -ne $_.EndDateTime -and $_.EndDateTime -gt $Now }).Count -eq 0) { return $false }
  if ($LinesAbove -le 0 -or $Height -le 0 -or $LinesAbove -ge $Height) { return $false }
  if ($Width -le 0 -or $LineWidth -ge $Width) { return $false }
  return $true
}

function Get-GateCountdownRedraw {
  <#
  .SYNOPSIS  The escape string that rewrites every role line in place for -Now. Pure.
  .DESCRIPTION
    Per role: save cursor (ESC 7), up (LinesAbove - index) rows, carriage return, the
    two-column margin and the line, clear to end of line (ESC [K), restore cursor (ESC 8).
    The cursor ends exactly where it started, on the prompt.
  #>
  param([object[]]$Roles, [int]$LinesAbove, [datetimeoffset]$Now = [datetimeoffset]::Now)
  $sb = [System.Text.StringBuilder]::new()
  $Roles = @($Roles)
  for ($j = 0; $j -lt $Roles.Count; $j++) {
    $up = $LinesAbove - $j
    if ($up -le 0) { continue }
    [void]$sb.Append("`e7`e[${up}A`r  ").Append((Format-GateDashboardRoleLine -Role $Roles[$j] -Now $Now)).Append("`e[K`e8")
  }
  return $sb.ToString()
}

function Wait-GateMenuKey {
  <#
  .SYNOPSIS  Tick the countdown lines once a second until a key is pressed; the key is left for Read-Host.
  .DESCRIPTION
    Polls KeyAvailable every -PollMs and redraws only when the displayed second changes.
    Returns as soon as a key is waiting, or when no role has time left (nothing to tick:
    Read-Host then simply blocks as before). Any exception — redirected input, a host
    without a console — ends the tick quietly; the prompt still works.
  #>
  param([Parameter(Mandatory)][object[]]$Roles, [Parameter(Mandatory)][int]$LinesAbove, [int]$PollMs = 250)
  $shown = ''
  try {
    while (-not (Test-GateConsoleKeyAvailable)) {
      $now   = [datetimeoffset]::Now
      $stamp = $now.ToString('HH:mm:ss')
      if ($stamp -ne $shown) {
        Write-GateConsoleRaw (Get-GateCountdownRedraw -Roles $Roles -LinesAbove $LinesAbove -Now $now)
        $shown = $stamp
        if (@($Roles | Where-Object { $null -ne $_.EndDateTime -and $_.EndDateTime -gt $now }).Count -eq 0) { return }
      }
      Start-Sleep -Milliseconds $PollMs
    }
  } catch [System.Management.Automation.PipelineStoppedException] {
    throw
  } catch {
    Write-Verbose "Countdown stopped: $($_.Exception.Message)"
  }
}

function Read-GateMenuChoice {
  <#
  .SYNOPSIS  Print the menu prompt, tick the countdown while waiting (when it can), then read the choice.
  .PARAMETER LinesBelowDashboard
    Lines the caller printed between the end of the dashboard and the prompt line, so the
    role lines can be found again from the prompt.
  .PARAMETER Tick
    The caller has rendered the dashboard since the last prompt. Without it the role lines'
    distance from the prompt is unknown and the prompt is plain.
  .DESCRIPTION
    The prompt is written here and Read-Host is called without one, so the screen looks
    the same whether or not the lines tick. Nothing here touches the console unless the
    pure decision says a tick is possible; headless and non-VT hosts get the plain prompt.
  #>
  param([string]$Prompt = '  Select', [int]$LinesBelowDashboard = 0, [switch]$Tick)
  Write-Host "${Prompt}: " -NoNewline
  if ($Tick -and $script:GateDashboardTick) {
    $t          = $script:GateDashboardTick
    $linesAbove = $t.LinesAfterFirstRole + $LinesBelowDashboard + 1
    $size       = Get-GateConsoleSize
    if (Test-GateCountdownTick -Interactive (Test-GateInteractiveHost) -VirtualTerminal (Test-GateConsoleVirtualTerminal) `
          -Roles $t.Roles -LinesAbove $linesAbove -Width $size.Width -Height $size.Height -LineWidth $t.Width) {
      Wait-GateMenuKey -Roles $t.Roles -LinesAbove $linesAbove
    }
  }
  return (Read-Host)
}
