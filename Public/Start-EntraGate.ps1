# ── Public/Start-EntraGate.ps1 · Main entry point ──

function Start-EntraGate {
  <#
  .SYNOPSIS
    Launch the EntraGate dashboard — your gateway to Entra Identity Governance.
  .DESCRIPTION
    Shows a live dashboard with pending items count, then a menu to navigate
    into PIM, Access Reviews, Guest Lifecycle, and more.
  .EXAMPLE
    Start-EntraGate
    Start-EntraGate -TenantId "abc-123"
    gate   # alias
  #>
  [CmdletBinding()]
  param(
    [Alias('Tenant')]
    [string] $TenantId,

    [switch] $ForceLogin,

    # Skip counter collection entirely and go straight to the menu (~1.5s).
    [switch] $NoDashboard,

    # Upper bound on dashboard collection. Sections not reached are shown as partial.
    # Defaults to the tenant's dashboardBudgetSeconds from Get-GateConfig.
    [ValidateRange(5, 300)]
    [int] $DashboardBudgetSeconds
  )

  $ErrorActionPreference = 'Stop'

  # ── Banner + Auth ──
  Clear-Host
  Show-GateHeader
  Connect-GateGraph -TenantId $TenantId -ForceLogin:$ForceLogin

  $ctx     = Get-MgContext
  $tenant  = Get-GateTenantName
  $tidFull = $ctx.TenantId

  # ── Dashboard counters (best-effort, progress-reporting, time-bounded) ──
  $dashboard = $null
  if (-not $NoDashboard) {
    Write-Host ""
    $meId = Get-GateUserId
    $cfg  = Get-GateConfig -TenantId $tidFull
    # Explicit parameter wins; otherwise the tenant's configured budget. Tenants with
    # slow governance endpoints can also set "includeReviews": false to skip that scan.
    $budget = if ($PSBoundParameters.ContainsKey('DashboardBudgetSeconds')) { $DashboardBudgetSeconds }
              else { [int]$cfg.DashboardBudgetSeconds }
    $dashboard = Get-GateDashboard -PrincipalId $meId -BudgetSeconds $budget `
                   -IncludeReviews ([bool]$cfg.IncludeReviews) `
                   -BreakGlassGroupName $cfg.BreakGlassExclusionGroup -BreakGlassPrefix $cfg.BreakGlassPrefix `
                   -SecretWindowDays ([int]$cfg.SecretExpiryWindowDays)
  }

  # ── Display dashboard ──
  Clear-Host
  Show-GateHeader -Account $ctx.Account -TenantName $tenant -TenantId $tidFull

  $c = "`e[38;5;51m"; $g = "`e[38;5;46m"; $y = "`e[38;5;226m"; $red = "`e[38;5;196m"; $d = "`e[38;5;240m"; $r = "`e[0m"

  Write-Host ""
  if ($NoDashboard) {
    Write-Host "  ${d}· Dashboard skipped (-NoDashboard)${r}"
  } else {
    # PIM — $null means the call failed (missing scope), which is not the same as zero.
    if ($null -eq $dashboard.PimEligible -and $null -eq $dashboard.PimActive) {
      Write-Host "  ${d}○ PIM roles: n/a ${d}(needs RoleEligibilitySchedule.Read.Directory)${r}"
    } elseif ($dashboard.PimActive -gt 0) {
      Write-Host "  ${g}●${r} $($dashboard.PimActive) PIM roles active    ${d}○${r} $($dashboard.PimEligible) eligible"
    } else {
      Write-Host "  ${d}○${r} $($dashboard.PimEligible) PIM roles eligible  ${d}(none active)${r}"
    }
    # Reviews
    if ($null -eq $dashboard.ReviewsPending) {
      Write-Host "  ${d}· Access reviews: n/a${r}"
    } elseif ($dashboard.ReviewsPending -gt 0) {
      $daysLeft = if ($dashboard.ReviewsDeadline) { [math]::Max(0, [math]::Round(($dashboard.ReviewsDeadline - [datetime]::Now).TotalDays)) } else { '?' }
      Write-Host "  ${y}⚠${r} $($dashboard.ReviewsPending) access reviews pending ${d}(due in $daysLeft days) · menu 2${r}"
    } else {
      Write-Host "  ${g}✓${r} No pending access reviews"
    }
    # Break-glass
    if ($dashboard.BreakGlass) {
      $bg = $dashboard.BreakGlass
      if ($bg.Total -eq 0) {
        Write-Host "  ${y}⚠${r} No break-glass accounts found ${d}· menu 3${r}"
      } elseif ($bg.Issues -gt 0 -or $bg.Total -lt 2) {
        Write-Host "  ${red}⚠${r} Break-glass: $($bg.Issues) of $($bg.Total) need attention ${d}· menu 3${r}"
      } else {
        Write-Host "  ${g}✓${r} $($bg.Total) break-glass accounts healthy"
      }
    } else {
      Write-Host "  ${d}· Break-glass: n/a${r}"
    }
    # Risky users — $null may also mean "no Entra P2"; never render that as zero risk.
    if ($null -eq $dashboard.RiskyUsers) {
      Write-Host "  ${d}· Risky users: n/a (needs Entra P2 + IdentityRiskyUser.Read.All)${r}"
    } elseif ($dashboard.RiskyUsers.Total -gt 0) {
      $hi = $dashboard.RiskyUsers.High -gt 0 ? " ${d}($($dashboard.RiskyUsers.High) high)${r}" : ''
      Write-Host "  ${red}⚠${r} $($dashboard.RiskyUsers.Total) users at risk$hi ${d}· menu 7${r}"
    } else {
      Write-Host "  ${g}✓${r} No users at risk"
    }
    # App credentials
    if ($null -eq $dashboard.Secrets) {
      Write-Host "  ${d}· App credentials: n/a${r}"
    } elseif (($dashboard.Secrets.Expired + $dashboard.Secrets.Expiring) -gt 0) {
      Write-Host "  ${y}⚠${r} App credentials: $($dashboard.Secrets.Expired) expired, $($dashboard.Secrets.Expiring) expiring ${d}(≤$($dashboard.Secrets.WindowDays)d) · menu 8${r}"
    } else {
      Write-Host "  ${g}✓${r} No app credentials expiring ${d}(≤$($dashboard.Secrets.WindowDays)d)${r}"
    }
    # Conditional Access
    if ($null -eq $dashboard.CaPolicies) {
      Write-Host "  ${d}· CA policies: n/a (needs Policy.Read.All)${r}"
    } else {
      $caExtra = @()
      if ($dashboard.CaPolicies.ReportOnly -gt 0) { $caExtra += "$($dashboard.CaPolicies.ReportOnly) report-only" }
      if ($dashboard.CaPolicies.Disabled -gt 0)   { $caExtra += "$($dashboard.CaPolicies.Disabled) disabled" }
      $caTail = $caExtra.Count -gt 0 ? " ${d}($($caExtra -join ' · '))${r}" : ''
      Write-Host "  ${g}●${r} $($dashboard.CaPolicies.Enabled) CA policies enabled$caTail"
    }

    if (@($dashboard.Partial).Count -gt 0) {
      Write-Host "  ${d}· incomplete: $($dashboard.Partial -join ', ')${r}"
      Write-Host "  ${d}  raise dashboardBudgetSeconds in $(Get-GateConfigPath), or use -NoDashboard${r}"
    }
  }

  # ── Menu loop ──

  $menuRunning = $true
  $reloadRequested = $false
  while ($menuRunning) {
    Write-Host ""
    Write-Host "  ${c}Navigate to${r}" -ForegroundColor Cyan
    Write-Host "  ${g}▸${r} 1  PIM Activation ${d}(Directory · Groups · Azure)${r}"
    Write-Host "    2  Access Reviews"
    Write-Host "  ${g}▸${r} 3  Break-Glass Accounts ${d}(health · provision)${r}"
    Write-Host "  ${g}▸${r} 4  User Provisioning ${d}(new hire · copy users)${r}"
    Write-Host "  ${g}▸${r} 5  Conditional Access ${d}(policies · break-glass gaps)${r}"
    Write-Host "  ${g}▸${r} 6  Guest Lifecycle ${d}(stale · pending invites)${r}"
    Write-Host "  ${g}▸${r} 7  Risky Users ${d}(identity protection)${r}"
    Write-Host "  ${g}▸${r} 8  Apps & Licenses ${d}(expiring secrets · SKUs)${r}"
    Write-Host "    9  Session & Auth"
    Write-Host "    Q  Quit"
    Write-Host ""
    $choice = Read-Host "  Select"

    switch ($choice) {
      '1' {
        Write-Host ""
        Invoke-GatePim -TenantId $TenantId
      }
      '2' {
        Write-Host ""
        Invoke-GateAccessReview -TenantId $TenantId
      }
      '3' {
        Write-Host ""
        Invoke-GateBreakGlass -TenantId $TenantId
      }
      '4' {
        Write-Host ""
        Write-Host "  User Provisioning:" -ForegroundColor Cyan
        Write-Host "    [N] New user (onboard)  [C] Copy user(s)  [B] Back" -ForegroundColor Cyan
        $uAns = Read-Host "    Select"
        switch -Regex ($uAns) {
          '^[Nn]$' { Write-Host ""; New-GateUser -TenantId $TenantId }
          '^[Cc]$' { Write-Host ""; Copy-GateUser -TenantId $TenantId }
        }
      }
      '5' {
        Write-Host ""
        Invoke-GateConditionalAccess -TenantId $TenantId
      }
      '6' {
        Write-Host ""
        Invoke-GateGuestLifecycle -TenantId $TenantId
      }
      '7' {
        Write-Host ""
        Invoke-GateRiskyUsers -TenantId $TenantId
      }
      '8' {
        Write-Host ""
        Write-Host "  Apps & Licenses:" -ForegroundColor Cyan
        Write-Host "    [A] App credential expiry  [L] License overview  [B] Back" -ForegroundColor Cyan
        $aAns = Read-Host "    Select"
        switch -Regex ($aAns) {
          '^[Aa]$' { Write-Host ""; Invoke-GateExpiringSecrets -TenantId $TenantId }
          '^[Ll]$' { Write-Host ""; Invoke-GateLicenseOverview -TenantId $TenantId }
        }
      }
      '9' {
        Write-Host ""
        Write-Host "  Session info:" -ForegroundColor Cyan
        Write-Host "    Graph Account : $($ctx.Account)"
        Write-Host "    Tenant        : $tenant ($tidFull)"
        Write-Host "    Az Connected  : $($script:GateSession.AzConnected)"
        Write-Host ""
        Write-Host "    [S] Switch account  [R] Reload module  [D] Disconnect  [B] Back" -ForegroundColor Cyan
        $sAns = Read-Host "    Select"
        switch -Regex ($sAns) {
          '^[Ss]$' { Connect-GateGraph -TenantId $TenantId -ForceLogin; $ctx = Get-MgContext; $tenant = Get-GateTenantName }
          '^[Rr]$' {
            # A running pwsh keeps the module code it started with — edits on disk (the
            # symlinked working tree) are invisible until re-import. Reload here so a code
            # change never requires hunting for a new terminal.
            Write-Cyber "Reloading EntraGate from disk..." 'INFO' 'Cyan'
            try {
              Import-Module EntraGate -Force -ErrorAction Stop
              $reloadRequested = $true
              $menuRunning = $false
            } catch {
              Write-Cyber "Reload failed: $($_.Exception.Message)" 'ERR' 'Red'
            }
          }
          '^[Dd]$' { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null; Write-Cyber "Disconnected." 'OK' 'Green'; $menuRunning = $false }
        }
      }
      { $_ -match '^[Qq]$' } { $menuRunning = $false }
      default { Write-Host "  Invalid selection." -ForegroundColor Yellow }
    }
  }

  Write-Host ""
  if ($reloadRequested) {
    # Module-qualified so the freshly imported module's entry point runs, not this
    # (old) copy. ForceLogin is deliberately not forwarded — the reload should reuse
    # the session silently, not trigger a new browser round-trip.
    Write-Cyber "Module reloaded — restarting EntraGate." 'OK' 'Green'
    $restart = @{}
    if ($PSBoundParameters.ContainsKey('TenantId'))               { $restart.TenantId = $TenantId }
    if ($PSBoundParameters.ContainsKey('NoDashboard'))            { $restart.NoDashboard = $NoDashboard }
    if ($PSBoundParameters.ContainsKey('DashboardBudgetSeconds')) { $restart.DashboardBudgetSeconds = $DashboardBudgetSeconds }
    EntraGate\Start-EntraGate @restart
    return
  }

  Write-Cyber "EntraGate session ended." 'INFO' 'DarkGray'
}
