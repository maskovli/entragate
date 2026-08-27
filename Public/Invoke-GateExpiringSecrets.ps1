# ── Public/Invoke-GateExpiringSecrets.ps1 · App registration credential expiry ──
#
# Read-only inventory of client secrets and certificates on app registrations,
# flagging expired and soon-to-expire credentials. Requires Application.Read.All.
# A scriptable export lives in _standalone/Export-EntraAppRegistrations.ps1.

# ── Pure helpers (no Graph — unit-testable) ─────────────────────────────────────

function Get-GateCredentialState {
  <#
  .SYNOPSIS  Classify one credential end date against an expiry window.
  .OUTPUTS   @{ State = 'Expired'|'Expiring'|'OK'; DaysLeft = [int] }
  #>
  param(
    [Parameter(Mandatory)][datetime] $EndDateTime,
    [int]      $WindowDays = 30,
    [datetime] $Now        = [datetime]::Now
  )
  $daysLeft = [math]::Floor(($EndDateTime - $Now).TotalDays)
  $state = if ($daysLeft -lt 0) { 'Expired' }
           elseif ($daysLeft -le $WindowDays) { 'Expiring' }
           else { 'OK' }
  return [pscustomobject]@{ State = $state; DaysLeft = [int]$daysLeft }
}

function Get-GateAppCredentialRows {
  <# .SYNOPSIS  App objects → one row per credential, classified. Pure given fetched data. #>
  param([array]$Applications, [int]$WindowDays = 30, [datetime]$Now = [datetime]::Now)
  foreach ($app in @($Applications)) {
    $creds = @()
    foreach ($c in @($app.passwordCredentials)) { $creds += [pscustomobject]@{ Kind = 'secret'; Cred = $c } }
    foreach ($c in @($app.keyCredentials))      { $creds += [pscustomobject]@{ Kind = 'certificate'; Cred = $c } }
    foreach ($entry in $creds) {
      $c = $entry.Cred
      if (-not $c.endDateTime) { continue }
      $end = $null
      try { $end = ([datetimeoffset]$c.endDateTime).LocalDateTime } catch { continue }
      $cls = Get-GateCredentialState -EndDateTime $end -WindowDays $WindowDays -Now $Now
      [pscustomobject]@{
        App         = $app.displayName
        AppId       = $app.appId
        Kind        = $entry.Kind
        Name        = ($c.displayName ? $c.displayName : '(unnamed)')
        EndDateTime = $end
        DaysLeft    = $cls.DaysLeft
        State       = $cls.State
        IsSeparator = $false
      }
    }
  }
}

function Get-GateCredentialSummary {
  <# .SYNOPSIS  Count credential rows per state. #>
  param([array]$Rows)
  [pscustomobject]@{
    Total    = @($Rows).Count
    Expired  = @($Rows | Where-Object State -eq 'Expired').Count
    Expiring = @($Rows | Where-Object State -eq 'Expiring').Count
    OK       = @($Rows | Where-Object State -eq 'OK').Count
  }
}

# ── Graph helpers ───────────────────────────────────────────────────────────────

function Get-GateApplications {
  <# .SYNOPSIS  App registrations with their credential collections. #>
  Invoke-GateGraphGet ('v1.0/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials&$top=999')
}

# ── UI ──────────────────────────────────────────────────────────────────────────

function Show-GateCredentialReport {
  param([array]$Rows, [int]$WindowDays, [switch]$IncludeHealthy)
  $g = "`e[38;5;46m"; $y = "`e[38;5;226m"; $red = "`e[38;5;196m"; $d = "`e[38;5;240m"; $r = "`e[0m"

  $sum = Get-GateCredentialSummary -Rows $Rows
  Write-Host ""
  Write-Host "`e[38;5;51m╸ ENTRA::APPS ╺ app registration credentials ╺╺╺$r"
  Write-Host ""
  Write-Host "  ${red}✖ $($sum.Expired) expired${r}   ${y}◐ $($sum.Expiring) expiring ≤${WindowDays}d${r}   ${g}● $($sum.OK) healthy${r}   ${d}($($sum.Total) credentials)${r}"
  Write-Host ""

  $show = $IncludeHealthy ? $Rows : @($Rows | Where-Object State -ne 'OK')
  if (@($show).Count -eq 0) {
    Write-Host "  ${g}✓${r} Nothing expired or expiring within $WindowDays days."
    return
  }
  foreach ($row in ($show | Sort-Object DaysLeft)) {
    $mark, $note = switch ($row.State) {
      'Expired'  { "${red}✖${r}", "expired $([math]::Abs($row.DaysLeft))d ago" }
      'Expiring' { "${y}◐${r}", "expires in $($row.DaysLeft)d" }
      default    { "${g}●${r}", "expires $($row.EndDateTime.ToString('yyyy-MM-dd'))" }
    }
    Write-Host "  $mark $($row.App)  ${d}$($row.Kind) '$($row.Name)' — $note ($($row.EndDateTime.ToString('yyyy-MM-dd')))${r}"
  }
}

# ── Public function ───────────────────────────────────────────────────────────

function Invoke-GateExpiringSecrets {
  <#
  .SYNOPSIS
    Read-only report of expired and soon-to-expire client secrets and certificates
    on app registrations.
  .DESCRIPTION
    Walks all app registrations and classifies every credential against an expiry
    window (secretExpiryWindowDays in the per-tenant config, default 30). Requires
    Application.Read.All. Rotation itself is a deliberate act in the portal or a
    dedicated pipeline — this view only surfaces what needs attention.
  .PARAMETER WindowDays
    Days ahead that counts as "expiring". Default from config.
  .EXAMPLE
    Invoke-GateExpiringSecrets
    Invoke-GateExpiringSecrets -WindowDays 60
  #>
  [CmdletBinding()]
  param(
    [ValidateRange(1, 365)][int] $WindowDays,
    [string] $TenantId
  )

  if (-not $script:GateSession.GraphConnected) { Connect-GateGraph -TenantId $TenantId }

  $cfg = Get-GateConfig -TenantId (Get-MgContext -ErrorAction SilentlyContinue).TenantId
  if (-not $PSBoundParameters.ContainsKey('WindowDays')) { $WindowDays = [int]$cfg.SecretExpiryWindowDays }

  $rows = @()
  $showAll = $false
  $running = $true
  $refresh = $true
  while ($running) {
    if ($refresh) {
      Write-Cyber 'Loading app registrations...' 'INFO' 'DarkGray'
      try {
        $apps = @(Get-GateApplications)
      } catch {
        Write-Cyber "Could not read applications (needs Application.Read.All): $($_.Exception.Message)" 'ERR' 'Red'
        return
      }
      $rows = @(Get-GateAppCredentialRows -Applications $apps -WindowDays $WindowDays)
      Show-GateCredentialReport -Rows $rows -WindowDays $WindowDays -IncludeHealthy:$showAll
      $refresh = $false
    }
    Write-Host ""
    $toggle = $showAll ? '[A] Hide healthy' : '[A] Show all credentials'
    Write-Host "  $toggle   [R] Refresh   [B] Back" -ForegroundColor Cyan
    switch -Regex ((Read-Host "  Select").Trim()) {
      '^[Aa]$' { $showAll = -not $showAll; Show-GateCredentialReport -Rows $rows -WindowDays $WindowDays -IncludeHealthy:$showAll }
      '^[Rr]$' { $refresh = $true }
      '^[Bb]$' { $running = $false }
      default  { Write-Host "  Invalid selection." -ForegroundColor Yellow }
    }
  }
}
