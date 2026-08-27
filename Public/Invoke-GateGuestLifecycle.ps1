# ── Public/Invoke-GateGuestLifecycle.ps1 · Guest (B2B) account lifecycle ──
#
# Lists guest accounts with invitation state and sign-in staleness, and offers a
# guarded DISABLE for stale guests. Additive-before-subtractive: EntraGate only
# disables (reversible) — deleting guests is a separate, deliberate portal/script
# action after review.

# ── Pure helpers (no Graph — unit-testable) ─────────────────────────────────────

function Get-GateGuestClass {
  <#
  .SYNOPSIS  Classify one guest for lifecycle review.
  .OUTPUTS   PendingAcceptance | NeverSignedIn | Stale | Active | Disabled
  .NOTES
    -LastSignIn $null means "no sign-in recorded OR sign-in data unavailable";
    combined with -SignInKnown:$false the class degrades to Active (we refuse to
    call a guest stale on missing data — same principle as the dashboard's
    null-vs-zero rule).
  #>
  param(
    [bool]     $AccountEnabled = $true,
    [string]   $ExternalUserState,     # 'PendingAcceptance' | 'Accepted' | $null
    [datetime] $CreatedDateTime,
    [nullable[datetime]] $LastSignIn,
    [bool]     $SignInKnown = $true,
    [int]      $StaleDays   = 90,
    [datetime] $Now         = [datetime]::Now
  )
  if (-not $AccountEnabled)                        { return 'Disabled' }
  if ($ExternalUserState -eq 'PendingAcceptance')  { return 'PendingAcceptance' }
  if (-not $SignInKnown)                           { return 'Active' }
  if ($null -eq $LastSignIn) {
    # Accepted but never signed in — stale once the account itself is old enough.
    return ($CreatedDateTime -lt $Now.AddDays(-$StaleDays)) ? 'NeverSignedIn' : 'Active'
  }
  return ($LastSignIn -lt $Now.AddDays(-$StaleDays)) ? 'Stale' : 'Active'
}

function Get-GateGuestSummary {
  <# .SYNOPSIS  Count classified guest rows per class. #>
  param([array]$Rows)
  [pscustomobject]@{
    Total    = @($Rows).Count
    Active   = @($Rows | Where-Object Class -eq 'Active').Count
    Pending  = @($Rows | Where-Object Class -eq 'PendingAcceptance').Count
    Never    = @($Rows | Where-Object Class -eq 'NeverSignedIn').Count
    Stale    = @($Rows | Where-Object Class -eq 'Stale').Count
    Disabled = @($Rows | Where-Object Class -eq 'Disabled').Count
  }
}

# ── Graph helpers ───────────────────────────────────────────────────────────────

function Get-GateGuests {
  <#
  .SYNOPSIS  All guest users, with signInActivity when the tenant allows it.
  .OUTPUTS   @{ Guests; SignInKnown } — SignInKnown false when the tenant refused
             the signInActivity projection (no AuditLog.Read.All or no P1).
  #>
  $base = "v1.0/users?`$filter=userType eq 'Guest'&`$top=999&`$select=" +
          'id,displayName,mail,userPrincipalName,accountEnabled,createdDateTime,externalUserState'
  try {
    $guests = @(Invoke-GateGraphGet ($base + ',signInActivity'))
    return @{ Guests = $guests; SignInKnown = $true }
  } catch {
    Write-Verbose "signInActivity unavailable, retrying without: $($_.Exception.Message)"
  }
  $guests = @(Invoke-GateGraphGet $base)
  return @{ Guests = $guests; SignInKnown = $false }
}

function ConvertTo-GateGuestRows {
  <# .SYNOPSIS  Graph guest objects → classified rows. Pure apart from clock. #>
  param([array]$Guests, [bool]$SignInKnown, [int]$StaleDays)
  foreach ($u in @($Guests)) {
    $last = $null
    if ($SignInKnown -and $u.signInActivity -and $u.signInActivity.lastSignInDateTime) {
      try { $last = ([datetimeoffset]$u.signInActivity.lastSignInDateTime).LocalDateTime } catch {}
    }
    $created = [datetime]::MinValue
    if ($u.createdDateTime) { try { $created = ([datetimeoffset]$u.createdDateTime).LocalDateTime } catch {} }
    $class = Get-GateGuestClass -AccountEnabled ([bool]$u.accountEnabled) `
               -ExternalUserState ([string]$u.externalUserState) -CreatedDateTime $created `
               -LastSignIn $last -SignInKnown $SignInKnown -StaleDays $StaleDays
    [pscustomobject]@{
      DisplayName = $u.displayName
      Mail        = ($u.mail ? $u.mail : $u.userPrincipalName)
      ObjectId    = $u.id
      Enabled     = [bool]$u.accountEnabled
      Created     = $created
      LastSignIn  = $last
      Class       = $class
      IsSeparator = $false
    }
  }
}

# ── UI ──────────────────────────────────────────────────────────────────────────

function Show-GateGuestReport {
  param([array]$Rows, [bool]$SignInKnown, [int]$StaleDays)
  $g = "`e[38;5;46m"; $y = "`e[38;5;226m"; $red = "`e[38;5;196m"; $d = "`e[38;5;240m"; $r = "`e[0m"

  $sum = Get-GateGuestSummary -Rows $Rows
  Write-Host ""
  Write-Host "`e[38;5;51m╸ ENTRA::GUESTS ╺ B2B lifecycle ╺╺╺$r"
  Write-Host ""
  Write-Host ("  {0} guests: {1}{2} active{3}  {4}{5} pending invite{3}  {6}{7} stale/never (>{8}d){3}  {9}{10} disabled{3}" -f `
    $sum.Total, $g, $sum.Active, $r, $y, $sum.Pending, $red, ($sum.Stale + $sum.Never), $StaleDays, $d, $sum.Disabled)
  if (-not $SignInKnown) {
    Write-Cyber "Sign-in data unavailable (needs AuditLog.Read.All + Entra P1) — staleness not assessed." 'WARN' 'Yellow'
  }
  Write-Host ""

  $order = @{ 'Stale' = 0; 'NeverSignedIn' = 1; 'PendingAcceptance' = 2; 'Disabled' = 3; 'Active' = 4 }
  foreach ($row in ($Rows | Sort-Object { $order[$_.Class] }, DisplayName)) {
    $mark, $note = switch ($row.Class) {
      'Stale'             { "${red}✖${r}", "last sign-in $($row.LastSignIn.ToString('yyyy-MM-dd'))" }
      'NeverSignedIn'     { "${red}✖${r}", "never signed in (invited $($row.Created.ToString('yyyy-MM-dd')))" }
      'PendingAcceptance' { "${y}◐${r}", "invite not accepted (sent $($row.Created.ToString('yyyy-MM-dd')))" }
      'Disabled'          { "${d}○${r}", 'disabled' }
      default             { "${g}●${r}", ($row.LastSignIn ? "last sign-in $($row.LastSignIn.ToString('yyyy-MM-dd'))" : 'recently added') }
    }
    Write-Host "  $mark $($row.DisplayName)  ${d}$($row.Mail) — $note${r}"
  }
}

function Invoke-GateGuestDisable {
  <# .SYNOPSIS  Multi-select stale/never guests and disable them (guarded). #>
  param([array]$Rows, [System.Management.Automation.PSCmdlet]$Caller)

  $candidates = @($Rows | Where-Object { $_.Class -in 'Stale', 'NeverSignedIn' -and $_.Enabled })
  if ($candidates.Count -eq 0) { Write-Cyber "No enabled stale guests to disable." 'INFO' 'DarkGray'; return }

  $picked = Select-GateItems -Rows $candidates -Multi `
              -ShowCols 'DisplayName','Mail','Class','LastSignIn' `
              -Title '╸ ENTRA::GUESTS ╺ select guests to DISABLE ╺╺╺ space=toggle  enter=confirm  esc=cancel'
  if (-not $picked) { Write-Cyber "Nothing selected." 'INFO' 'DarkGray'; return }

  Write-Host ""
  Write-Cyber "Disabling blocks sign-in but keeps the account, group memberships and sharing links — reversible." 'INFO' 'Cyan'
  foreach ($p in @($picked)) {
    if (-not $Caller.ShouldProcess($p.Mail, 'Disable guest account')) { continue }
    try {
      Invoke-MgGraphRequest -Method PATCH -ContentType 'application/json' `
        -Uri "https://graph.microsoft.com/v1.0/users/$($p.ObjectId)" `
        -Body (@{ accountEnabled = $false } | ConvertTo-Json) | Out-Null
      # Read-back: report what the directory now says, not what we sent.
      $check = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
                 -Uri "https://graph.microsoft.com/v1.0/users/$($p.ObjectId)?`$select=accountEnabled"
      if ($check.accountEnabled) { Write-Cyber "  - $($p.Mail): still enabled after PATCH" 'ERR' 'Red' }
      else { Write-Cyber "  + Disabled: $($p.Mail)" 'OK' 'Green' }
    } catch {
      Write-Cyber "  - $($p.Mail): $($_.Exception.Message)" 'ERR' 'Red'
    }
  }
}

# ── Public function ───────────────────────────────────────────────────────────

function Invoke-GateGuestLifecycle {
  <#
  .SYNOPSIS
    Review guest (B2B) accounts: pending invitations, stale and never-signed-in
    guests, with a guarded option to disable them.
  .DESCRIPTION
    Classifies every guest as Active, PendingAcceptance, NeverSignedIn, Stale or
    Disabled. Staleness threshold comes from guestStaleDays in the per-tenant
    config (default 90). Sign-in data needs AuditLog.Read.All and Entra ID P1;
    without it guests are never marked stale (missing data is not evidence).

    The only write is Disable (reversible) — deletion is intentionally not
    offered here.
  .PARAMETER StaleDays
    Days without a sign-in before a guest counts as stale. Default from config.
  .EXAMPLE
    Invoke-GateGuestLifecycle
    Invoke-GateGuestLifecycle -StaleDays 180
  #>
  [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
  param(
    [ValidateRange(7, 3650)][int] $StaleDays,
    [string] $TenantId
  )

  if (-not $script:GateSession.GraphConnected) { Connect-GateGraph -TenantId $TenantId }

  $cfg = Get-GateConfig -TenantId (Get-MgContext -ErrorAction SilentlyContinue).TenantId
  if (-not $PSBoundParameters.ContainsKey('StaleDays')) { $StaleDays = [int]$cfg.GuestStaleDays }

  $rows = @(); $signInKnown = $false
  $running = $true
  $refresh = $true
  while ($running) {
    if ($refresh) {
      Write-Cyber 'Loading guest accounts...' 'INFO' 'DarkGray'
      try {
        $res = Get-GateGuests
      } catch {
        Write-Cyber "Could not read guests: $($_.Exception.Message)" 'ERR' 'Red'
        return
      }
      $signInKnown = [bool]$res.SignInKnown
      $rows = @(ConvertTo-GateGuestRows -Guests $res.Guests -SignInKnown $signInKnown -StaleDays $StaleDays)
      Show-GateGuestReport -Rows $rows -SignInKnown $signInKnown -StaleDays $StaleDays
      $refresh = $false
    }
    Write-Host ""
    Write-Host "  [D] Disable stale guests   [R] Refresh   [B] Back" -ForegroundColor Cyan
    switch -Regex ((Read-Host "  Select").Trim()) {
      '^[Dd]$' { Invoke-GateGuestDisable -Rows $rows -Caller $PSCmdlet; $refresh = $true }
      '^[Rr]$' { $refresh = $true }
      '^[Bb]$' { $running = $false }
      default  { Write-Host "  Invalid selection." -ForegroundColor Yellow }
    }
  }
}
