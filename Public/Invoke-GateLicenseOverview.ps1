# ── Public/Invoke-GateLicenseOverview.ps1 · Tenant license (SKU) overview ──
#
# Read-only view of subscribed SKUs: purchased vs consumed vs available seats.
# Requires Organization.Read.All. Assignment errors and per-user licensing live
# in the portal / License Overview — this view answers "do we have seats left?".

# ── Pure helpers (no Graph — unit-testable) ─────────────────────────────────────

function Get-GateLicenseRows {
  <#
  .SYNOPSIS  subscribedSkus objects → rows with availability + state.
  .DESCRIPTION
    State: Exhausted (0 or negative left), Low (≤ threshold or ≤10% left), OK.
    Suspended/warning SKUs surface capabilityStatus as-is.
  #>
  param([array]$Skus, [int]$LowSeatThreshold = 3)
  foreach ($s in @($Skus)) {
    $enabled  = [int]$s.prepaidUnits.enabled
    $consumed = [int]$s.consumedUnits
    $left     = $enabled - $consumed
    $state = if ($enabled -eq 0)                { 'OK' }        # trial/addon rows with 0 purchased
             elseif ($left -le 0)               { 'Exhausted' }
             elseif ($left -le $LowSeatThreshold -or $left -le [math]::Ceiling($enabled * 0.1)) { 'Low' }
             else                               { 'OK' }
    [pscustomobject]@{
      Sku       = $s.skuPartNumber
      Enabled   = $enabled
      Consumed  = $consumed
      Available = $left
      Status    = [string]$s.capabilityStatus
      State     = $state
    }
  }
}

# ── UI ──────────────────────────────────────────────────────────────────────────

function Show-GateLicenseReport {
  param([array]$Rows)
  $g = "`e[38;5;46m"; $y = "`e[38;5;226m"; $red = "`e[38;5;196m"; $d = "`e[38;5;240m"; $r = "`e[0m"

  Write-Host ""
  Write-Host "`e[38;5;51m╸ ENTRA::LICENSES ╺ subscribed SKUs ╺╺╺$r"
  Write-Host ""
  if (@($Rows).Count -eq 0) { Write-Host "  No subscribed SKUs found."; return }

  $order = @{ Exhausted = 0; Low = 1; OK = 2 }
  foreach ($row in ($Rows | Sort-Object { $order[$_.State] }, Sku)) {
    $mark = switch ($row.State) {
      'Exhausted' { "${red}✖${r}" }
      'Low'       { "${y}◐${r}" }
      default     { "${g}●${r}" }
    }
    $suspended = ($row.Status -and $row.Status -ne 'Enabled') ? "  ${red}[$($row.Status)]${r}" : ''
    Write-Host ("  {0} {1,-40} {2,5} used / {3,-5} purchased  ({4} left){5}" -f `
      $mark, $row.Sku, $row.Consumed, $row.Enabled, $row.Available, $suspended)
  }
  $short = @($Rows | Where-Object State -in 'Exhausted','Low')
  if ($short.Count -gt 0) {
    Write-Host ""
    Write-Cyber "$($short.Count) SKU(s) exhausted or low — new assignments (incl. Copy-GateUser -CopyLicenses) will fail on those." 'WARN' 'Yellow'
  }
}

# ── Public function ───────────────────────────────────────────────────────────

function Invoke-GateLicenseOverview {
  <#
  .SYNOPSIS
    Read-only license overview: purchased vs consumed seats per SKU, flagging
    exhausted and low SKUs.
  .DESCRIPTION
    Reads /subscribedSkus (Organization.Read.All). "Low" = 3 seats or 10% left,
    whichever is larger. SKU part numbers are Microsoft's internal names
    (e.g. SPE_E5) — the portal shows the marketing names.
  .EXAMPLE
    Invoke-GateLicenseOverview
  #>
  [CmdletBinding()]
  param([string] $TenantId)

  if (-not $script:GateSession.GraphConnected) { Connect-GateGraph -TenantId $TenantId }

  $running = $true
  $refresh = $true
  while ($running) {
    if ($refresh) {
      Write-Cyber 'Loading subscribed SKUs...' 'INFO' 'DarkGray'
      try {
        $skus = @(Invoke-GateGraphGet 'v1.0/subscribedSkus')
      } catch {
        Write-Cyber "Could not read subscribed SKUs (needs Organization.Read.All): $($_.Exception.Message)" 'ERR' 'Red'
        return
      }
      $rows = @(Get-GateLicenseRows -Skus $skus)
      Show-GateLicenseReport -Rows $rows
      $refresh = $false
    }
    Write-Host ""
    Write-Host "  [R] Refresh   [B] Back" -ForegroundColor Cyan
    switch -Regex ((Read-Host "  Select").Trim()) {
      '^[Rr]$' { $refresh = $true }
      '^[Bb]$' { $running = $false }
      default  { Write-Host "  Invalid selection." -ForegroundColor Yellow }
    }
  }
}
