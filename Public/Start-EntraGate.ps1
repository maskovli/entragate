# ── Public/Start-EntraGate.ps1 · Main entry point ──

function Start-EntraGate {
  <#
  .SYNOPSIS
    Launch the EntraGate dashboard — your gateway to Entra Identity Governance.
  .DESCRIPTION
    Shows a dashboard of the tenant's governance counters — grouped by severity, each
    section honest about why it could not be read — then a menu to navigate into PIM,
    Access Reviews, Guest Lifecycle, and more. The previous run's dashboard is shown at
    once while the fresh one is collected; [D] in the menu refreshes it.
  .EXAMPLE
    Start-EntraGate
    Start-EntraGate -TenantId "abc-123"
    Start-EntraGate -Tenant Contoso        # a saved profile, by name
    gate   # alias
  #>
  [CmdletBinding()]
  param(
    # A tenant GUID, a domain, or the name of a saved profile (see ~/.entragate/profiles.json).
    # Without it, an interactive session picks from the saved profiles at startup.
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

  # ── Tenant profiles ──
  # -Tenant may name a saved profile (name, domain or GUID): resolve it to the GUID before
  # auth, so the login plan can compare it with the cached account without a discovery
  # call. Without -Tenant, an interactive session picks from the saved profiles instead of
  # silently landing in whatever tenant the SDK's account hint points at. Scripted and
  # headless runs are untouched: no -Tenant still means the cached sign-in.
  $profiles = @(Get-GateProfiles)
  if ($TenantId) {
    $hit = Find-GateProfile -Value $TenantId -Profiles $profiles
    if ($hit -and $hit.TenantId -ine $TenantId) {
      Write-Cyber "Profile '$($hit.Name)' → tenant $($hit.TenantId)" 'INFO' 'DarkGray'
      $TenantId = $hit.TenantId
    }
  } elseif ($profiles.Count -gt 0 -and (Test-GateInteractiveHost)) {
    $cachedTenant = (Get-GateAuthRecord).TenantId
    do {
      $pick = Select-GateProfile -Profiles $profiles -CachedTenantId $cachedTenant
      if ($pick.Action -eq 'Manage') { Invoke-GateProfileManager; $profiles = @(Get-GateProfiles) }
    } while ($pick.Action -eq 'Manage' -and $profiles.Count -gt 0)
    switch ($pick.Action) {
      'Profile' { $TenantId = $pick.Profile.TenantId }
      'Tenant'  { $TenantId = $pick.Tenant }
      'Quit'    { Write-Cyber "EntraGate session ended." 'INFO' 'DarkGray'; return }
    }
  }

  Connect-GateGraph -TenantId $TenantId -ForceLogin:$ForceLogin

  $ctx     = Get-MgContext
  $tenant  = Get-GateTenantName
  $tidFull = $ctx.TenantId

  # Known tenant: refresh its profile quietly. New tenant: offer to save it (interactive only).
  Update-GateProfileFromSignIn -TenantId $tidFull -Account $ctx.Account -TenantName $tenant | Out-Null

  # ── Dashboard (best-effort, progress-reporting, time-bounded) ──
  # The previous run's snapshot goes up first, marked with its own time, so a customer
  # tenant shows its picture the moment sign-in completes; the fresh counters replace it
  # and every counter that changed carries the delta. An explicit -DashboardBudgetSeconds
  # wins over the tenant's configured budget. -NoDashboard skips all of it until [D].
  $dashboard      = $null   # the state on screen; $null until something has been collected
  $snapshot       = $null   # the launch-time snapshot: the baseline every delta is measured against
  $budgetOverride = $PSBoundParameters.ContainsKey('DashboardBudgetSeconds') ? $DashboardBudgetSeconds : 0
  if (-not $NoDashboard) {
    Write-Host ""
    $snapshot = Import-GateDashboardSnapshot -TenantId $tidFull
    if ($snapshot) {
      Show-GateDashboard -State $snapshot -Cached
      Write-Host ""
    }
    $collectArgs = Get-GateDashboardCollectArgs -TenantId $tidFull -BudgetSeconds $budgetOverride
    $dashboard   = Get-GateDashboard @collectArgs
  }

  # ── Display dashboard ──
  Clear-Host
  Show-GateHeader -Account $ctx.Account -TenantName $tenant -TenantId $tidFull

  $c = "`e[38;5;51m"; $g = "`e[38;5;46m"; $d = "`e[38;5;240m"; $r = "`e[0m"

  # $tickReady: the active-role countdown may tick at the next prompt. Set by every render
  # of the dashboard, cleared by every choice — once anything else has printed, the role
  # lines' distance from the prompt is unknown and the prompt stays plain.
  $tickReady = $false
  if ($NoDashboard) {
    Write-Host ""
    Write-Host "  ${d}· Dashboard skipped (-NoDashboard) · D collects it${r}"
  } else {
    $script:GateDashboardTick = $null
    Show-GateDashboard -State $dashboard -Previous $snapshot
    Save-GateDashboardSnapshot -State $dashboard | Out-Null
    $tickReady = $true
  }

  # ── Menu loop ──

  # The module's own manifest, captured while this module instance is still intact. [R]
  # reloads by this PATH, never by name: by name, a session launched from a worktree
  # (tools/Start-EntraGateSession.ps1) silently gets the installed module instead of the
  # tree it was started from, and two EntraGate instances stay loaded.
  $moduleBase = if ($MyInvocation.MyCommand.Module) { $MyInvocation.MyCommand.Module.ModuleBase }
                else { Split-Path -Parent $PSScriptRoot }
  $manifest   = Join-Path $moduleBase 'EntraGate.psd1'

  $menuRunning     = $true
  $reloadRequested = $false
  $switchTenant    = $null   # tenant (GUID or domain) chosen with [T]; restarts the session
  $switchLabel     = $null
  while ($menuRunning) {
    Write-Host ""
    # One line per entry so the block's height is known: the countdown needs the distance
    # from the role lines to the prompt (this block plus the two blank lines around it).
    $menuLines = @(
      "  ${c}Navigate to${r}"
      "  ${g}▸${r} 1  PIM Activation ${d}(Directory · Groups · Azure)${r}"
      "    2  Access Reviews"
      "  ${g}▸${r} 3  Break-Glass Accounts ${d}(health · provision)${r}"
      "  ${g}▸${r} 4  User Provisioning ${d}(new hire · copy users)${r}"
      "  ${g}▸${r} 5  Conditional Access ${d}(policies · break-glass gaps)${r}"
      "  ${g}▸${r} 6  Guest Lifecycle ${d}(stale · pending invites)${r}"
      "  ${g}▸${r} 7  Risky Users ${d}(identity protection)${r}"
      "  ${g}▸${r} 8  Apps & Licenses ${d}(expiring secrets · SKUs)${r}"
      "    9  Session & Auth"
      "    D  Refresh dashboard"
      "    T  Change tenant ${d}(saved profiles)${r}"
      "    Q  Quit"
    )
    foreach ($menuLine in $menuLines) { Write-Host $menuLine }
    Write-Host ""
    $choice    = Read-GateMenuChoice -Prompt '  Select' -LinesBelowDashboard ($menuLines.Count + 2) -Tick:$tickReady
    $tickReady = $false

    # One failing action must not end the session. A module used to throw straight
    # through this loop (e.g. an empty justification), and under ErrorActionPreference
    # = Stop that dropped the operator back to the shell — sign-in, dashboard and role
    # selection all had to be redone. Show the error and return to the menu instead.
    try {
      switch ($choice) {
        '1' {
          Write-Host ""
          Invoke-GatePim -TenantId $TenantId
          # The PIM line on screen is stale now: an activation (or deactivation) changed the
          # active count and the soonest expiry. Re-collect that section only — two or three Graph
          # calls, not a full collection — and redraw below the activation output, so what
          # PIM just printed does not scroll away. Nothing to update under -NoDashboard.
          if ($dashboard -and $null -ne $dashboard.CollectedAt) {
            $collectArgs = Get-GateDashboardCollectArgs -TenantId $tidFull -BudgetSeconds $budgetOverride
            $dashboard   = Update-GateDashboardView -CollectArgs $collectArgs -State $dashboard -Previous $snapshot -Section Pim
            $tickReady   = $true
          }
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
            '^[Ss]$' {
              Connect-GateGraph -TenantId $TenantId -ForceLogin
              $ctx = Get-MgContext; $tenant = Get-GateTenantName; $tidFull = $ctx.TenantId
              Update-GateProfileFromSignIn -TenantId $tidFull -Account $ctx.Account -TenantName $tenant | Out-Null
            }
            '^[Rr]$' {
              # A running pwsh keeps the module code it started with — edits on disk (the
              # symlinked working tree) are invisible until re-import. Reload here so a code
              # change never requires hunting for a new terminal. Only the flags are set:
              # the import itself happens in the restart block after the menu loop, because
              # Import-Module -Force removes THIS module instance — private helpers included —
              # while this function is still running. Importing here used to leave the loop
              # and the restart block calling Write-Cyber in a scope where it no longer
              # existed ("The term 'Write-Cyber' is not recognized"), dropping the operator
              # to the prompt.
              $reloadRequested = $true
              $menuRunning     = $false
            }
            '^[Dd]$' { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null; Write-Cyber "Disconnected." 'OK' 'Green'; $menuRunning = $false }
          }
        }
        { $_ -match '^[Dd]$' } {
          # Refresh: re-collect every section within the budget and redraw the screen.
          # Deltas stay relative to the snapshot shown at launch, not to the last refresh —
          # "what changed since I was last here" is the question, not "since a minute ago".
          $collectArgs = Get-GateDashboardCollectArgs -TenantId $tidFull -BudgetSeconds $budgetOverride
          $dashboard   = Update-GateDashboardView -CollectArgs $collectArgs -Previous $snapshot -ClearScreen `
                           -HeaderArgs @{ Account = $ctx.Account; TenantName = $tenant; TenantId = $tidFull }
          $tickReady   = $true
        }
        { $_ -match '^[Tt]$' } {
          # Change tenant: pick a saved profile (or type another tenant) and restart the
          # session against it — header, sign-in and dashboard are all tenant-specific.
          # Picking the tenant we are already in is a no-op, not a re-login.
          $profiles     = @(Get-GateProfiles)
          $cachedTenant = (Get-GateAuthRecord).TenantId
          $current      = @{ TenantId = $tidFull; Account = $ctx.Account; Name = $tenant }
          do {
            $pick = Select-GateProfile -Profiles $profiles -CachedTenantId $cachedTenant -CurrentTenantId $tidFull -AllowBack
            if ($pick.Action -eq 'Manage') { Invoke-GateProfileManager -Current $current; $profiles = @(Get-GateProfiles) }
          } while ($pick.Action -eq 'Manage')

          $target = $null
          if ($pick.Action -eq 'Profile') {
            $target      = $pick.Profile.TenantId
            $switchLabel = $pick.Profile.Domain ? "$($pick.Profile.Name) ($($pick.Profile.Domain))" : $pick.Profile.Name
          } elseif ($pick.Action -eq 'Tenant') {
            $target      = $pick.Tenant
            $switchLabel = $pick.Tenant
          }
          if ($target) {
            if (Test-GateTenantMatch -Requested $target -ContextTenantId $tidFull -Account $ctx.Account) {
              Write-Cyber "Already signed in to $tenant ($tidFull)." 'INFO' 'DarkGray'
            } else {
              if ($pick.Action -eq 'Profile' -and $pick.Profile.Account) {
                Write-Cyber "Last signed in there as $($pick.Profile.Account)." 'INFO' 'DarkGray'
              }
              $switchTenant = $target
              $menuRunning  = $false
            }
          }
        }
        { $_ -match '^[Qq]$' } { $menuRunning = $false }
        default { Write-Host "  Invalid selection." -ForegroundColor Yellow }
      }
    } catch {
      Write-Host ""
      Write-Cyber "$($_.Exception.Message)" 'ERR' 'Red'
      Write-Cyber 'Back to the menu — the session is still signed in.' 'INFO' 'DarkGray'
    }
  }

  Write-Host ""
  if ($reloadRequested -or $switchTenant) {
    # Module-qualified so the freshly imported module's entry point runs, not this (old)
    # copy. A tenant switch re-enters the same way, since header, sign-in and dashboard
    # all belong to one tenant. ForceLogin is forwarded only for the switch: a reload
    # must reuse the session silently, a switch must re-authenticate against the new
    # tenant — the same path as [S] Switch account, pinned to the chosen tenant.
    $restart = @{}
    if ($switchTenant) { $restart.TenantId = $switchTenant; $restart.ForceLogin = $true }
    elseif ($TenantId) { $restart.TenantId = $TenantId }
    if ($PSBoundParameters.ContainsKey('NoDashboard'))            { $restart.NoDashboard = $NoDashboard }
    if ($PSBoundParameters.ContainsKey('DashboardBudgetSeconds')) { $restart.DashboardBudgetSeconds = $DashboardBudgetSeconds }
    if ($switchTenant) {
      Write-Cyber "Switching tenant — a browser opens to sign in to $switchLabel." 'AUTH' 'Yellow'
    } else {
      Write-Cyber "Reloading EntraGate from $manifest ..." 'INFO' 'Cyan'
      # From here on, built-in cmdlets only. Import-Module -Force tears this module instance
      # down the moment it returns — Write-Cyber and every Get-Gate*/Test-Gate* helper are
      # gone even though this function is still on the stack (the old [R] handler crashed
      # exactly there). The manifest PATH keeps a worktree session on its own tree; -Global
      # puts the exports back in the global session state so `gate` keeps working at the
      # prompt afterwards. Tests/StartEntraGate.Tests.ps1 enforces both with an AST check.
      try {
        Import-Module $manifest -Force -Global -ErrorAction Stop
      } catch {
        Write-Host '[' -NoNewline -ForegroundColor DarkGray
        Write-Host 'ERR' -NoNewline -ForegroundColor Red
        Write-Host '] ' -NoNewline -ForegroundColor DarkGray
        Write-Host "Reload failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "      Fix the code and start gate again — this session cannot go back to the menu: the module it was running is unloaded." -ForegroundColor DarkGray
        return
      }
      Write-Host '[' -NoNewline -ForegroundColor DarkGray
      Write-Host 'OK' -NoNewline -ForegroundColor Green
      Write-Host '] ' -NoNewline -ForegroundColor DarkGray
      Write-Host 'Module reloaded — restarting EntraGate.' -ForegroundColor Green
    }
    EntraGate\Start-EntraGate @restart
    return
  }

  Write-Cyber "EntraGate session ended." 'INFO' 'DarkGray'
}
