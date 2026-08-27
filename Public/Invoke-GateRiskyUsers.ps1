# ── Public/Invoke-GateRiskyUsers.ps1 · Identity Protection: risky users & detections ──
#
# Read-only view over Identity Protection (requires Entra ID P2 and
# IdentityRiskyUser.Read.All / IdentityRiskEvent.Read.All). Remediation
# (dismiss / confirm compromised) needs IdentityRiskyUser.ReadWrite.All, which is
# intentionally not in EntraGate's scope set — remediate in the portal under
# Identity Protection, where the full investigation context lives.

# ── Pure helpers (no Graph — unit-testable) ─────────────────────────────────────

function Get-GateRiskSummary {
  <# .SYNOPSIS  Count risky users by riskLevel; only current (atRisk/confirmedCompromised) rows expected. #>
  param([array]$RiskyUsers)
  [pscustomobject]@{
    Total  = @($RiskyUsers).Count
    High   = @($RiskyUsers | Where-Object { $_.riskLevel -eq 'high' }).Count
    Medium = @($RiskyUsers | Where-Object { $_.riskLevel -eq 'medium' }).Count
    Low    = @($RiskyUsers | Where-Object { $_.riskLevel -eq 'low' }).Count
  }
}

function Test-GateRiskLicenseError {
  <# .SYNOPSIS  True when a Graph error means "tenant has no Identity Protection (P2)". #>
  param([string]$Message)
  return ([string]$Message -match '(?i)premium|license|B2C tenant|not enabled|subscription')
}

# ── Graph helpers ───────────────────────────────────────────────────────────────

function Get-GateRiskyUserList {
  <# .SYNOPSIS  Users whose risk is current (atRisk or confirmedCompromised). #>
  $q = [char]0x27
  Invoke-GateGraphGet ("v1.0/identityProtection/riskyUsers?`$filter=riskState eq ${q}atRisk${q} or riskState eq ${q}confirmedCompromised${q}&`$top=500")
}

function Get-GateRiskDetections {
  <# .SYNOPSIS  Risk detections in the last -Days days, newest first. #>
  param([int]$Days = 30)
  $since = [datetime]::UtcNow.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
  Invoke-GateGraphGet ("v1.0/identityProtection/riskDetections?`$filter=detectedDateTime ge $since&`$top=200&`$orderby=detectedDateTime desc")
}

# ── UI ──────────────────────────────────────────────────────────────────────────

function Show-GateRiskyUserReport {
  param([array]$RiskyUsers)
  $g = "`e[38;5;46m"; $y = "`e[38;5;226m"; $red = "`e[38;5;196m"; $d = "`e[38;5;240m"; $r = "`e[0m"

  $sum = Get-GateRiskSummary -RiskyUsers $RiskyUsers
  Write-Host ""
  Write-Host "`e[38;5;51m╸ ENTRA::RISK ╺ risky users (atRisk · confirmedCompromised) ╺╺╺$r"
  Write-Host ""
  if ($sum.Total -eq 0) {
    Write-Host "  ${g}✓${r} No users with current risk."
    return
  }
  Write-Host "  ${red}✖ $($sum.High) high${r}   ${y}◐ $($sum.Medium) medium${r}   ${d}○ $($sum.Low) low${r}   ${d}($($sum.Total) total)${r}"
  Write-Host ""

  $order = @{ high = 0; medium = 1; low = 2 }
  foreach ($u in ($RiskyUsers | Sort-Object { $order[[string]$_.riskLevel] ?? 3 }, userPrincipalName)) {
    $mark = switch ([string]$u.riskLevel) {
      'high'   { "${red}✖${r}" }
      'medium' { "${y}◐${r}" }
      default  { "${d}○${r}" }
    }
    $updated = ''
    if ($u.riskLastUpdatedDateTime) {
      try { $updated = ([datetimeoffset]$u.riskLastUpdatedDateTime).LocalDateTime.ToString('yyyy-MM-dd HH:mm') } catch {}
    }
    $state = ($u.riskState -eq 'confirmedCompromised') ? " ${red}[CONFIRMED COMPROMISED]${r}" : ''
    Write-Host "  $mark $($u.userPrincipalName)$state  ${d}$($u.riskLevel) · updated $updated${r}"
  }
  Write-Host ""
  Write-Cyber "Remediate in the portal (Identity Protection → Risky users): dismiss, confirm compromised, or require password reset." 'INFO' 'Cyan'
}

function Show-GateRiskDetectionReport {
  param([int]$Days = 30)
  Write-Cyber "Loading risk detections (last $Days days)..." 'INFO' 'DarkGray'
  try {
    $detections = @(Get-GateRiskDetections -Days $Days)
  } catch {
    Write-Cyber "Could not read risk detections: $($_.Exception.Message)" 'ERR' 'Red'
    return
  }
  $d = "`e[38;5;240m"; $r = "`e[0m"
  Write-Host ""
  if ($detections.Count -eq 0) { Write-Host "  No risk detections in the last $Days days."; return }
  foreach ($det in $detections) {
    $when = ''
    if ($det.detectedDateTime) {
      try { $when = ([datetimeoffset]$det.detectedDateTime).LocalDateTime.ToString('yyyy-MM-dd HH:mm') } catch {}
    }
    Write-Host "  • $when  $($det.userPrincipalName)"
    Write-Host "    ${d}$($det.riskEventType) · $($det.riskLevel) · $($det.riskState) · $($det.ipAddress)${r}"
  }
}

# ── Public function ───────────────────────────────────────────────────────────

function Invoke-GateRiskyUsers {
  <#
  .SYNOPSIS
    Read-only Identity Protection view: users with current risk, and recent risk
    detections.
  .DESCRIPTION
    Lists users in riskState atRisk/confirmedCompromised (by riskLevel) and risk
    detections from the last 30 days. Requires Entra ID P2; on tenants without it
    the view explains the missing license instead of failing.

    Read-only by design — remediation actions live in the portal where the full
    investigation context (sign-in logs, detections timeline) is available.
  .EXAMPLE
    Invoke-GateRiskyUsers
  #>
  [CmdletBinding()]
  param([string] $TenantId)

  if (-not $script:GateSession.GraphConnected) { Connect-GateGraph -TenantId $TenantId }

  $riskyUsers = $null
  $running = $true
  $refresh = $true
  while ($running) {
    if ($refresh) {
      Write-Cyber 'Loading risky users...' 'INFO' 'DarkGray'
      try {
        $riskyUsers = @(Get-GateRiskyUserList)
      } catch {
        $msg = $_.Exception.Message
        if (Test-GateRiskLicenseError -Message $msg) {
          Write-Cyber "Identity Protection is not available in this tenant (requires Entra ID P2)." 'WARN' 'Yellow'
        } else {
          Write-Cyber "Could not read risky users (needs IdentityRiskyUser.Read.All): $msg" 'ERR' 'Red'
        }
        return
      }
      Show-GateRiskyUserReport -RiskyUsers $riskyUsers
      $refresh = $false
    }
    Write-Host ""
    Write-Host "  [D] Recent detections (30d)   [R] Refresh   [B] Back" -ForegroundColor Cyan
    switch -Regex ((Read-Host "  Select").Trim()) {
      '^[Dd]$' { Show-GateRiskDetectionReport -Days 30 }
      '^[Rr]$' { $refresh = $true }
      '^[Bb]$' { $running = $false }
      default  { Write-Host "  Invalid selection." -ForegroundColor Yellow }
    }
  }
}
