# ── Public/Invoke-GateConditionalAccess.ps1 · Conditional Access policy overview ──
#
# Read-only: lists and inspects CA policies, and reports which enabled policies do
# not exclude the break-glass group. EntraGate deliberately does NOT write CA
# policies — a bad PATCH can wipe includeUsers/excludeGroups wholesale (Graph
# replaces the nested users object, not merges it). Edit CA in the portal or with
# a dedicated, dry-run-first standalone script.

# ── Pure helpers (no Graph — unit-testable) ─────────────────────────────────────

function Get-GateCaStateSummary {
  <# .SYNOPSIS  Count policies by state. #>
  param([array]$Policies)
  $enabled    = @($Policies | Where-Object { $_.state -eq 'enabled' }).Count
  $reportOnly = @($Policies | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' }).Count
  $disabled   = @($Policies | Where-Object { $_.state -eq 'disabled' }).Count
  [pscustomobject]@{
    Total      = @($Policies).Count
    Enabled    = $enabled
    ReportOnly = $reportOnly
    Disabled   = $disabled
  }
}

function Format-GateCaUserScope {
  <# .SYNOPSIS  Compact "who does this apply to" summary from policy conditions. #>
  param($Conditions)
  $u = $Conditions.users
  if (-not $u) { return '?' }
  # @($null).Count is 1 — count only real entries, or a missing property reads as a hit.
  $count = { param($v) @($v | Where-Object { $null -ne $_ -and $_ -ne '' }).Count }

  $inc = @()
  if (@($u.includeUsers) -contains 'All') { $inc += 'All users' }
  elseif ((& $count $u.includeUsers) -gt 0 -and @($u.includeUsers) -notcontains 'None') {
    $inc += "$(& $count $u.includeUsers) user(s)"
  }
  if ((& $count $u.includeGroups) -gt 0) { $inc += "$(& $count $u.includeGroups) group(s)" }
  if ((& $count $u.includeRoles)  -gt 0) { $inc += "$(& $count $u.includeRoles) role(s)" }
  if ($u.PSObject.Properties['includeGuestsOrExternalUsers'] -and $u.includeGuestsOrExternalUsers) { $inc += 'guests/external' }
  if ($inc.Count -eq 0) { $inc += 'none' }

  $exc = @()
  if ((& $count $u.excludeUsers)  -gt 0) { $exc += "$(& $count $u.excludeUsers) user(s)" }
  if ((& $count $u.excludeGroups) -gt 0) { $exc += "$(& $count $u.excludeGroups) group(s)" }
  if ((& $count $u.excludeRoles)  -gt 0) { $exc += "$(& $count $u.excludeRoles) role(s)" }

  $txt = $inc -join ' + '
  if ($exc.Count -gt 0) { $txt += " (excl. $($exc -join ' + '))" }
  return $txt
}

function Format-GateCaGrantSummary {
  <# .SYNOPSIS  Compact grant-control summary ("block", "MFA", "MFA AND compliantDevice"). #>
  param($GrantControls)
  if (-not $GrantControls) { return 'session only' }
  $controls = @($GrantControls.builtInControls)
  if ($GrantControls.authenticationStrength -and $GrantControls.authenticationStrength.displayName) {
    $controls += "strength: $($GrantControls.authenticationStrength.displayName)"
  }
  if ($controls.Count -eq 0) { return 'session only' }
  $op = ([string]$GrantControls.operator -eq 'AND') ? ' AND ' : ' OR '
  return ($controls -join $op)
}

# ── Graph read helpers ──────────────────────────────────────────────────────────

function Get-GateCaPolicies {
  <# .SYNOPSIS  All CA policies (full objects — needed for conditions/grant summaries). #>
  Invoke-GateGraphGet 'v1.0/identity/conditionalAccess/policies'
}

# ── UI ──────────────────────────────────────────────────────────────────────────

function Show-GateCaPolicyList {
  param([array]$Policies)
  $g = "`e[38;5;46m"; $y = "`e[38;5;226m"; $d = "`e[38;5;240m"; $r = "`e[0m"

  $sum = Get-GateCaStateSummary -Policies $Policies
  Write-Host ""
  Write-Host "`e[38;5;51m╸ ENTRA::CA ╺ conditional access policies ╺╺╺$r"
  Write-Host ""
  Write-Host "  ${g}●${r} $($sum.Enabled) enabled   ${y}◐${r} $($sum.ReportOnly) report-only   ${d}○${r} $($sum.Disabled) disabled   ${d}($($sum.Total) total)${r}"
  Write-Host ""

  foreach ($p in ($Policies | Sort-Object { switch ($_.state) { 'enabled' {0}; 'enabledForReportingButNotEnforced' {1}; default {2} } }, displayName)) {
    $mark = switch ($p.state) {
      'enabled'                            { "${g}●${r}" }
      'enabledForReportingButNotEnforced'  { "${y}◐${r}" }
      default                              { "${d}○${r}" }
    }
    $grant = Format-GateCaGrantSummary $p.grantControls
    Write-Host "  $mark $($p.displayName)"
    Write-Host "     ${d}$(Format-GateCaUserScope $p.conditions) → $grant${r}"
  }
}

function Show-GateCaPolicyDetail {
  param([array]$Policies)
  $rows = @($Policies | ForEach-Object {
    [pscustomobject]@{
      DisplayName = $_.displayName
      State       = $_.state
      Id          = $_.id
      IsSeparator = $false
    }
  })
  $picked = Select-GateItems -Rows $rows -ShowCols 'DisplayName','State' `
              -Title '╸ ENTRA::CA ╺ select policy to inspect ╺╺╺ enter=confirm  esc=cancel'
  if (-not $picked) { return }
  $p = $Policies | Where-Object { $_.id -eq $picked.Id } | Select-Object -First 1
  if (-not $p) { return }

  # Raw JSON is the most faithful view of a CA policy — summaries hide too much.
  Write-Host ""
  Write-Host "  $($p.displayName)  [$($p.state)]" -ForegroundColor Cyan
  Write-Host ""
  $p | Select-Object displayName, state, createdDateTime, modifiedDateTime, conditions, grantControls, sessionControls |
    ConvertTo-Json -Depth 10 | Write-Host
}

function Show-GateCaBreakGlassGaps {
  param([string]$ExclusionGroupName)
  # Reuses the break-glass module's resolver + gap check so the two views agree.
  $resolved = Resolve-GateBreakGlassAccounts -ExclusionGroupName $ExclusionGroupName -Prefix $null
  if (-not $resolved.GroupId) {
    Write-Cyber "Exclusion group '$ExclusionGroupName' not found — configure breakGlassExclusionGroup in $(Get-GateConfigPath)." 'WARN' 'Yellow'
    return
  }
  $gaps = Get-GateBreakGlassCaGaps -GroupId $resolved.GroupId
  if (@($gaps).Count -eq 0) {
    Write-Cyber "All enabled CA policies exclude '$ExclusionGroupName'." 'OK' 'Green'
  } else {
    Write-Cyber "Enabled policies NOT excluding '$ExclusionGroupName':" 'WARN' 'Yellow'
    $gaps | ForEach-Object { Write-Host "    • $_" }
  }
}

# ── Public function ───────────────────────────────────────────────────────────

function Invoke-GateConditionalAccess {
  <#
  .SYNOPSIS
    Read-only Conditional Access overview: policy list, per-policy detail, and
    break-glass exclusion gaps.
  .DESCRIPTION
    Lists all CA policies with state, user scope and grant controls; inspect any
    policy as raw JSON; and check which enabled policies do not exclude the
    break-glass group. Requires Policy.Read.All.

    This module never writes CA policies. Editing them safely requires a full
    GET→modify→PATCH round-trip of the conditions object (Graph replaces nested
    objects wholesale) — use the portal or a dedicated dry-run-first script.
  .EXAMPLE
    Invoke-GateConditionalAccess
  #>
  [CmdletBinding()]
  param([string] $TenantId)

  if (-not $script:GateSession.GraphConnected) { Connect-GateGraph -TenantId $TenantId }

  $cfg = Get-GateConfig -TenantId (Get-MgContext -ErrorAction SilentlyContinue).TenantId

  $policies = $null
  $running = $true
  $refresh = $true
  while ($running) {
    if ($refresh) {
      Write-Cyber 'Loading Conditional Access policies...' 'INFO' 'DarkGray'
      try {
        $policies = @(Get-GateCaPolicies)
      } catch {
        Write-Cyber "Could not read CA policies (needs Policy.Read.All): $($_.Exception.Message)" 'ERR' 'Red'
        return
      }
      Show-GateCaPolicyList -Policies $policies
      $refresh = $false
    }
    Write-Host ""
    Write-Host "  [V] View policy detail   [G] Break-glass gaps   [R] Refresh   [B] Back" -ForegroundColor Cyan
    switch -Regex ((Read-Host "  Select").Trim()) {
      '^[Vv]$' { Show-GateCaPolicyDetail -Policies $policies }
      '^[Gg]$' { Show-GateCaBreakGlassGaps -ExclusionGroupName $cfg.BreakGlassExclusionGroup }
      '^[Rr]$' { $refresh = $true }
      '^[Bb]$' { $running = $false }
      default  { Write-Host "  Invalid selection." -ForegroundColor Yellow }
    }
  }
}
