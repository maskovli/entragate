# ── Public/Invoke-GateBreakGlass.ps1 · Break-glass / emergency access accounts ──
#
# Health-checks and (guardedly) provisions Microsoft Entra ID emergency access
# accounts per Microsoft guidance:
#   https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access
#
# A reusable, scriptable variant lives in _standalone/New-EntraBreakGlassAccounts.ps1.
# This module-native version reuses EntraGate's shared auth/UI and adds a recurring
# health view to the dashboard.

# Well-known Global Administrator roleTemplateId (identical in every tenant)
$script:GateGABuiltInRoleId = '62e90394-69f5-4237-9190-012177145e10'

# ── Pure helpers (no Graph — unit-testable) ─────────────────────────────────────

function Test-GateNeverExpire {
  <# .SYNOPSIS  True when passwordPolicies disables expiration. #>
  param([string]$PasswordPolicies)
  return ([string]$PasswordPolicies -match 'DisablePasswordExpiration')
}

function Get-GateBreakGlassVerdict {
  <# .SYNOPSIS  Reduce individual checks to a healthy verdict + problem list. #>
  param(
    [bool]$Enabled,
    [bool]$HasGlobalAdmin,
    [bool]$NeverExpire,
    [bool]$HasPasskey,
    [bool]$CaExcluded
  )
  $problems = @()
  if (-not $Enabled)        { $problems += 'account disabled' }
  if (-not $HasGlobalAdmin) { $problems += 'no permanent Global Admin' }
  if (-not $NeverExpire)    { $problems += 'password can expire' }
  if (-not $HasPasskey)     { $problems += 'no passkey/FIDO2 method' }
  if (-not $CaExcluded)     { $problems += 'not excluded from all CA' }
  [pscustomobject]@{ Healthy = ($problems.Count -eq 0); Problems = $problems }
}

function Format-GateCheck {
  <# .SYNOPSIS  Green dot / red cross for a boolean, with a label. #>
  param([bool]$Ok, [string]$Label)
  $g = "`e[38;5;46m"; $red = "`e[38;5;196m"; $r = "`e[0m"
  $mark = if ($Ok) { "${g}●${r}" } else { "${red}✖${r}" }
  return "$mark $Label"
}

# ── Graph read helpers ──────────────────────────────────────────────────────────

function Resolve-GateBreakGlassAccounts {
  <#
  .SYNOPSIS  Find break-glass accounts: members of the CA exclusion group, else UPN prefix.
  .OUTPUTS   @{ GroupId; GroupFound; Accounts = @(user objects) }
  #>
  param([string]$ExclusionGroupName, [string]$Prefix)

  $groupId = $null; $accounts = @()
  $flt = [uri]::EscapeDataString("displayName eq '$ExclusionGroupName'")
  $grp = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
           -Uri "https://graph.microsoft.com/v1.0/groups?`$filter=$flt&`$select=id,displayName"
  $g = @($grp.value) | Select-Object -First 1

  if ($g) {
    $groupId = $g.id
    $mem = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
             -Uri "https://graph.microsoft.com/v1.0/groups/$groupId/members?`$select=id,userPrincipalName,displayName,accountEnabled,passwordPolicies&`$top=999"
    $accounts = @($mem.value | Where-Object { $_.userPrincipalName })
  }

  if (@($accounts).Count -eq 0 -and $Prefix) {
    # Fallback: UPN prefix (e.g. before the exclusion group exists)
    $pf = [uri]::EscapeDataString($Prefix)
    $usr = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
             -Uri "https://graph.microsoft.com/v1.0/users?`$filter=startsWith(userPrincipalName,'$pf')&`$select=id,userPrincipalName,displayName,accountEnabled,passwordPolicies&`$top=50"
    $accounts = @($usr.value)
  }

  return [pscustomobject]@{ GroupId = $groupId; GroupFound = [bool]$g; Accounts = @($accounts) }
}

function Test-GateBreakGlassGlobalAdmin {
  <# .SYNOPSIS  True when the principal has a permanent (active) Global Admin assignment. #>
  param([string]$UserId)
  $flt = [uri]::EscapeDataString("principalId eq '$UserId' and roleDefinitionId eq '$script:GateGABuiltInRoleId'")
  $resp = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
            -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?`$filter=$flt"
  return (@($resp.value).Count -gt 0)
}

function Get-GateBreakGlassPasskeyCount {
  <# .SYNOPSIS  Count of registered FIDO2 / passkey methods (synced or device-bound). #>
  param([string]$UserId)
  $resp = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
            -Uri "https://graph.microsoft.com/v1.0/users/$UserId/authentication/methods"
  return @($resp.value | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.fido2AuthenticationMethod' }).Count
}

function Get-GateBreakGlassLastSignIn {
  <# .SYNOPSIS  Last interactive sign-in (needs AuditLog.Read.All); null if unavailable. #>
  param([string]$UserId)
  try {
    $u = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
           -Uri "https://graph.microsoft.com/v1.0/users/$UserId`?`$select=signInActivity"
    if ($u.signInActivity -and $u.signInActivity.lastSignInDateTime) {
      return ([datetimeoffset]$u.signInActivity.lastSignInDateTime).LocalDateTime
    }
  } catch {}
  return $null
}

function Get-GateBreakGlassCaGaps {
  <# .SYNOPSIS  Enabled CA policies that do NOT exclude the break-glass group. #>
  param([string]$GroupId)
  $resp = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
            -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?`$select=id,displayName,state,conditions"
  $gaps = foreach ($p in @($resp.value)) {
    if ($p.state -ne 'enabled') { continue }   # report-only and disabled don't need the exclusion
    $excl = @()
    if ($p.conditions -and $p.conditions.users -and $p.conditions.users.excludeGroups) {
      $excl = @($p.conditions.users.excludeGroups)
    }
    if ($excl -notcontains $GroupId) { $p.displayName }
  }
  return @($gaps)
}

function Get-GateBreakGlassHealth {
  <#
  .SYNOPSIS  Full health snapshot of the break-glass accounts. Best-effort; never throws.
  .DESCRIPTION
    Used by both the dashboard line and the feature view. Naming defaults come from
    Get-GateConfig, not from this module — see Private/Config.ps1 for per-tenant
    overrides, since group-name and UPN conventions differ per customer.
  #>
  param(
    [string]$ExclusionGroupName,
    [string]$Prefix
  )
  $cfg = Get-GateConfig -TenantId (Get-MgContext -ErrorAction SilentlyContinue).TenantId
  if (-not $ExclusionGroupName) { $ExclusionGroupName = $cfg.BreakGlassExclusionGroup }
  if (-not $Prefix)             { $Prefix             = $cfg.BreakGlassPrefix }

  $resolved = Resolve-GateBreakGlassAccounts -ExclusionGroupName $ExclusionGroupName -Prefix $Prefix
  $caGaps = @(); $caKnown = $false
  if ($resolved.GroupId) {
    try { $caGaps = Get-GateBreakGlassCaGaps -GroupId $resolved.GroupId; $caKnown = $true } catch {}
  }
  $caExcluded = ($caKnown -and @($caGaps).Count -eq 0)

  $rows = foreach ($a in @($resolved.Accounts)) {
    $hasGa = $false; $passkeys = 0; $last = $null
    try { $hasGa = Test-GateBreakGlassGlobalAdmin -UserId $a.id } catch {}
    try { $passkeys = Get-GateBreakGlassPasskeyCount -UserId $a.id } catch {}
    $last = Get-GateBreakGlassLastSignIn -UserId $a.id
    $neverExpire = Test-GateNeverExpire $a.passwordPolicies
    $verdict = Get-GateBreakGlassVerdict -Enabled ([bool]$a.accountEnabled) -HasGlobalAdmin $hasGa `
                 -NeverExpire $neverExpire -HasPasskey ($passkeys -gt 0) -CaExcluded $caExcluded
    [pscustomobject]@{
      Upn         = $a.userPrincipalName
      ObjectId    = $a.id
      Enabled     = [bool]$a.accountEnabled
      HasGA       = $hasGa
      NeverExpire = $neverExpire
      Passkeys    = $passkeys
      CaExcluded  = $caExcluded
      LastSignIn  = $last
      Healthy     = $verdict.Healthy
      Problems    = $verdict.Problems
    }
  }
  $rows = @($rows)

  [pscustomobject]@{
    GroupFound = $resolved.GroupFound
    GroupId    = $resolved.GroupId
    GroupName  = $ExclusionGroupName
    Prefix     = $Prefix
    CaKnown    = $caKnown
    CaGaps     = @($caGaps)
    Accounts   = $rows
    Total      = $rows.Count
    Healthy    = @($rows | Where-Object { $_.Healthy }).Count
    Issues     = @($rows | Where-Object { -not $_.Healthy }).Count
  }
}

# ── Graph write helpers (provisioning) ──────────────────────────────────────────

function Get-GateInitialDomain {
  param([string]$InitialDomain)
  if ($InitialDomain) { return $InitialDomain }
  $resp = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
            -Uri "https://graph.microsoft.com/v1.0/domains?`$select=id,isInitial"
  $init = @($resp.value | Where-Object { $_.isInitial }) | Select-Object -First 1
  if (-not $init) { throw "Could not auto-detect the *.onmicrosoft.com initial domain. Pass -InitialDomain." }
  return $init.id
}

function Resolve-GateBreakGlassGroup {
  <# .SYNOPSIS  Return the exclusion group id, creating it (assigned membership) if missing. #>
  param([string]$Name)
  $flt = [uri]::EscapeDataString("displayName eq '$Name'")
  $resp = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
            -Uri "https://graph.microsoft.com/v1.0/groups?`$filter=$flt&`$select=id,displayName"
  $existing = @($resp.value) | Select-Object -First 1
  if ($existing) { return $existing.id }

  if (-not $PSCmdlet.ShouldProcess($Name, 'Create Conditional Access exclusion group')) { return $null }
  $body = @{
    displayName     = $Name
    description     = 'Break-glass / emergency access accounts. Excluded from all blocking Conditional Access policies. Assigned membership only.'
    mailEnabled     = $false
    mailNickname    = ($Name -replace '[^a-zA-Z0-9]', '')
    securityEnabled = $true
  } | ConvertTo-Json
  $g = Invoke-MgGraphRequest -Method POST -ContentType 'application/json' -OutputType PSObject `
         -Uri 'https://graph.microsoft.com/v1.0/groups' -Body $body
  Write-Cyber "Created exclusion group: $Name" 'OK' 'Green'
  return $g.id
}

function Add-GateBreakGlassGroupMember {
  param([string]$GroupId, [string]$UserId)
  $mem = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
           -Uri "https://graph.microsoft.com/v1.0/groups/$GroupId/members?`$select=id&`$top=999"
  if (@($mem.value).id -contains $UserId) { return $false }
  $body = @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$UserId" } | ConvertTo-Json
  Invoke-MgGraphRequest -Method POST -ContentType 'application/json' `
    -Uri "https://graph.microsoft.com/v1.0/groups/$GroupId/members/`$ref" -Body $body | Out-Null
  return $true
}

function Add-GateBreakGlassGlobalAdmin {
  param([string]$UserId)
  if (Test-GateBreakGlassGlobalAdmin -UserId $UserId) { return $false }
  $body = @{ roleDefinitionId = $script:GateGABuiltInRoleId; principalId = $UserId; directoryScopeId = '/' } | ConvertTo-Json
  Invoke-MgGraphRequest -Method POST -ContentType 'application/json' `
    -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments' -Body $body | Out-Null
  return $true
}

function New-GateBreakGlassUser {
  param([string]$Upn, [string]$DisplayName, [string]$Password)
  $body = @{
    accountEnabled    = $true
    displayName       = $DisplayName
    userPrincipalName = $Upn
    mailNickname      = ($Upn.Split('@')[0])
    passwordProfile   = @{ password = $Password; forceChangePasswordNextSignIn = $false }
    passwordPolicies  = 'DisablePasswordExpiration'
  } | ConvertTo-Json -Depth 5
  return Invoke-MgGraphRequest -Method POST -ContentType 'application/json' -OutputType PSObject `
           -Uri 'https://graph.microsoft.com/v1.0/users' -Body $body
}

function Set-GateBreakGlassNeverExpire {
  param([string]$UserId)
  $body = @{ passwordPolicies = 'DisablePasswordExpiration' } | ConvertTo-Json
  Invoke-MgGraphRequest -Method PATCH -ContentType 'application/json' `
    -Uri "https://graph.microsoft.com/v1.0/users/$UserId" -Body $body | Out-Null
}

function New-GateBreakGlassTap {
  param([string]$UserId, [int]$Minutes)
  $body = @{ lifetimeInMinutes = $Minutes; isUsableOnce = $false } | ConvertTo-Json
  try {
    $tap = Invoke-MgGraphRequest -Method POST -ContentType 'application/json' -OutputType PSObject `
             -Uri "https://graph.microsoft.com/v1.0/users/$UserId/authentication/temporaryAccessPassMethods" -Body $body
    return $tap.temporaryAccessPass
  } catch {
    Write-Cyber "TAP failed for $UserId — is Temporary Access Pass enabled in Authentication methods? $($_.Exception.Message)" 'WARN' 'Yellow'
    return $null
  }
}

# ── UI ──────────────────────────────────────────────────────────────────────────

function Show-GateBreakGlassHealthReport {
  param([pscustomobject]$Health)
  $c = "`e[38;5;51m"; $g = "`e[38;5;46m"; $y = "`e[38;5;226m"; $red = "`e[38;5;196m"; $d = "`e[38;5;240m"; $r = "`e[0m"

  Write-Host ""
  Write-Host "${c}╸ ENTRA::BREAK-GLASS ╺ emergency access health ╺╺╺${r}"
  Write-Host ""

  if ($Health.Total -eq 0) {
    $where = if ($Health.GroupFound) { "group '$($Health.GroupName)' is empty" }
             else { "group '$($Health.GroupName)' not found and no user matches prefix '$($Health.Prefix)'" }
    Write-Cyber "No break-glass accounts found — $where." 'WARN' 'Yellow'
    Write-Cyber "Use Provision to create them, or set the naming convention for this tenant in $(Get-GateConfigPath)." 'INFO' 'DarkGray'
    return
  }

  foreach ($a in $Health.Accounts) {
    $title = if ($a.Healthy) { "${g}● $($a.Upn)${r}" } else { "${red}✖ $($a.Upn)${r}" }
    Write-Host "  $title"
    $line1 = '     ' + (Format-GateCheck $a.Enabled 'enabled') + '   ' +
                        (Format-GateCheck $a.HasGA 'global admin (permanent)') + '   ' +
                        (Format-GateCheck $a.NeverExpire 'never-expire')
    $line2 = '     ' + (Format-GateCheck ($a.Passkeys -gt 0) "passkey/FIDO2 ($($a.Passkeys))") + '   ' +
                        (Format-GateCheck $a.CaExcluded 'excluded from all CA')
    Write-Host $line1
    Write-Host $line2
    $lastTxt = if ($a.LastSignIn) {
      $days = [math]::Round(([datetime]::Now - $a.LastSignIn).TotalDays)
      "$($a.LastSignIn.ToString('yyyy-MM-dd'))  ${d}($days d ago)${r}"
    } else { "${d}none recorded${r}" }
    Write-Host "     ${d}last sign-in:${r} $lastTxt"
    if (-not $a.Healthy) { Write-Host "     ${y}→ $($a.Problems -join '; ')${r}" }
    Write-Host ""
  }

  if (-not $Health.CaKnown) {
    Write-Cyber "Conditional Access coverage unknown (needs Policy.Read.All)." 'WARN' 'Yellow'
  } elseif (@($Health.CaGaps).Count -gt 0) {
    Write-Cyber "CA policies NOT excluding the break-glass group:" 'WARN' 'Yellow'
    foreach ($p in $Health.CaGaps) { Write-Host "     ${red}•${r} $p" }
  }

  $verdict = if ($Health.Issues -eq 0) { "${g}$($Health.Healthy)/$($Health.Total) healthy${r}" }
             else { "${red}$($Health.Issues) of $($Health.Total) need attention${r}" }
  Write-Host ""
  Write-Host "  Verdict: $verdict"
  if ($Health.Total -lt 2) { Write-Cyber "Microsoft recommends at least TWO emergency access accounts." 'WARN' 'Yellow' }
}

# ── Actions ─────────────────────────────────────────────────────────────────────

function Invoke-GateBreakGlassProvision {
  <# .SYNOPSIS  Create/repair break-glass accounts. Guarded: requires typed CREATE confirmation. #>
  param(
    [string]$ExclusionGroupName, [string]$Prefix, [int]$Count,
    [string]$InitialDomain, [switch]$IssueTap, [int]$TapLifetimeMinutes
  )
  $domain = Get-GateInitialDomain -InitialDomain $InitialDomain
  Write-Host ""
  Write-Host "About to ensure $Count emergency access account(s):" -ForegroundColor Cyan
  for ($i = 1; $i -le $Count; $i++) {
    Write-Host ("  • {0}{1:D2}@{2}  → permanent Global Administrator" -f $Prefix, $i, $domain)
  }
  Write-Host "  • Group : $ExclusionGroupName (created/used for CA exclusion)" -ForegroundColor DarkGray
  Write-Cyber "These are permanent Global Administrators. Register a passkey afterwards and exclude them from CA." 'WARN' 'Yellow'
  Write-Host ""

  $confirm = Read-Host "Type CREATE to proceed (anything else cancels)"
  if ($confirm -cne 'CREATE') { Write-Cyber "Cancelled." 'INFO' 'DarkGray'; return }

  $groupId = Resolve-GateBreakGlassGroup -Name $ExclusionGroupName
  $results = @()
  for ($i = 1; $i -le $Count; $i++) {
    $upn = '{0}{1:D2}@{2}' -f $Prefix, $i, $domain
    $display = 'Break Glass {0:D2} (Emergency Access - DO NOT USE)' -f $i

    $existing = $null
    try {
      $existing = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
                    -Uri ("https://graph.microsoft.com/v1.0/users/{0}?`$select=id,userPrincipalName,passwordPolicies" -f [uri]::EscapeDataString($upn))
    } catch {}

    $password = $null; $tap = $null
    if ($existing) {
      Write-Cyber "$upn exists — reconciling." 'INFO' 'DarkGray'
      if (-not (Test-GateNeverExpire $existing.passwordPolicies)) {
        if ($PSCmdlet.ShouldProcess($upn, 'Set password to never expire')) { Set-GateBreakGlassNeverExpire -UserId $existing.id }
      }
      $userId = $existing.id
    }
    else {
      if (-not $PSCmdlet.ShouldProcess($upn, 'Create cloud-only emergency access account')) { continue }
      $password = New-GateRandomPassword -Length 32
      $u = New-GateBreakGlassUser -Upn $upn -DisplayName $display -Password $password
      $userId = $u.id
      Write-Cyber "Created $upn ($userId)" 'OK' 'Green'
    }

    if ($PSCmdlet.ShouldProcess($upn, 'Ensure permanent Global Administrator')) {
      if (Add-GateBreakGlassGlobalAdmin -UserId $userId) { Write-Cyber "  + Global Administrator (permanent)" 'OK' 'Green' }
    }
    if ($groupId -and $PSCmdlet.ShouldProcess($upn, "Add to $ExclusionGroupName")) {
      if (Add-GateBreakGlassGroupMember -GroupId $groupId -UserId $userId) { Write-Cyber "  + $ExclusionGroupName" 'OK' 'Green' }
    }
    if ($IssueTap -and $PSCmdlet.ShouldProcess($upn, 'Issue Temporary Access Pass')) {
      $tap = New-GateBreakGlassTap -UserId $userId -Minutes $TapLifetimeMinutes
    }

    $results += [pscustomobject]@{ Upn = $upn; ObjectId = $userId; Password = $password; Tap = $tap }
  }

  $created = @($results | Where-Object { $_.Password })
  if (@($created).Count -gt 0) {
    Write-Host ""
    Write-Cyber "SECRETS shown once — store them in your password manager now:" 'WARN' 'Yellow'
    foreach ($x in $created) {
      Write-Host ("  {0}" -f $x.Upn) -ForegroundColor White
      Write-Host ("    Password : {0}" -f $x.Password)
      if ($x.Tap) { Write-Host ("    TAP      : {0}  (valid {1} min)" -f $x.Tap, $TapLifetimeMinutes) }
    }
  }
  Write-Host ""
  Write-Cyber "Next: register a passkey per account (https://aka.ms/mysecurityinfo), then exclude the group from all blocking CA." 'INFO' 'Cyan'
  return $results
}

function Invoke-GateBreakGlassIssueTap {
  param([pscustomobject]$Health, [int]$TapLifetimeMinutes)
  if ($Health.Total -eq 0) { Write-Cyber "No break-glass accounts found." 'WARN' 'Yellow'; return }
  $rows = @($Health.Accounts | ForEach-Object { [pscustomobject]@{ Upn = $_.Upn; ObjectId = $_.ObjectId; IsSeparator = $false } })
  $picked = Select-GateItems -Rows $rows -ShowCols 'Upn' `
              -Title '╸ ENTRA::BREAK-GLASS ╺ select account for a Temporary Access Pass ╺╺╺ enter=confirm  esc=cancel'
  if (-not $picked) { Write-Cyber "Nothing selected." 'INFO' 'DarkGray'; return }
  foreach ($p in @($picked)) {
    if ($PSCmdlet.ShouldProcess($p.Upn, 'Issue Temporary Access Pass')) {
      $tap = New-GateBreakGlassTap -UserId $p.ObjectId -Minutes $TapLifetimeMinutes
      if ($tap) { Write-Host ("  {0} → TAP: {1}  (valid {2} min)" -f $p.Upn, $tap, $TapLifetimeMinutes) -ForegroundColor Yellow }
    }
  }
}

# ── Public function ───────────────────────────────────────────────────────────

function Invoke-GateBreakGlass {
  <#
  .SYNOPSIS
    Health-check and (guardedly) provision Entra ID emergency access (break-glass) accounts.
  .DESCRIPTION
    Default action is a read-only Health report: per-account checks for permanent Global
    Admin, never-expire password, a registered passkey/FIDO2 method, and exclusion from all
    enabled Conditional Access policies, plus last sign-in. From the interactive view you can
    Provision/repair accounts (guarded — creates Global Administrators), issue a Temporary
    Access Pass for passkey registration, or list CA exclusion gaps.

    A scriptable variant is _standalone/New-EntraBreakGlassAccounts.ps1.
  .EXAMPLE
    Invoke-GateBreakGlass
    Invoke-GateBreakGlass -Action Provision -IssueTap
    Invoke-GateBreakGlass -Action ListCaGaps
  #>
  [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
  param(
    [ValidateSet('Health', 'Provision', 'IssueTap', 'ListCaGaps')]
    [string] $Action = 'Health',
    # Naming defaults resolve from Get-GateConfig (per-tenant), not from this module.
    [string] $ExclusionGroupName,
    [ValidatePattern('^[a-z0-9]{2,16}$')][string]$Prefix,
    [ValidateRange(2, 10)][int]$Count,
    [string] $InitialDomain,
    [switch] $IssueTap,
    [ValidateRange(10, 480)][int]$TapLifetimeMinutes = 60,
    [string] $TenantId
  )

  if (-not $script:GateSession.GraphConnected) { Connect-GateGraph -TenantId $TenantId }

  # Apply per-tenant conventions for anything the caller left unset.
  $cfg = Get-GateConfig -TenantId (Get-MgContext -ErrorAction SilentlyContinue).TenantId
  if (-not $ExclusionGroupName) { $ExclusionGroupName = $cfg.BreakGlassExclusionGroup }
  if (-not $Prefix)             { $Prefix             = $cfg.BreakGlassPrefix }
  if (-not $PSBoundParameters.ContainsKey('Count')) { $Count = [int]$cfg.BreakGlassCount }

  # Non-interactive (explicit) actions run once and return.
  switch ($Action) {
    'Provision' {
      Invoke-GateBreakGlassProvision -ExclusionGroupName $ExclusionGroupName -Prefix $Prefix -Count $Count `
        -InitialDomain $InitialDomain -IssueTap:$IssueTap -TapLifetimeMinutes $TapLifetimeMinutes
      return
    }
    'IssueTap' {
      $h = Get-GateBreakGlassHealth -ExclusionGroupName $ExclusionGroupName -Prefix $Prefix
      Invoke-GateBreakGlassIssueTap -Health $h -TapLifetimeMinutes $TapLifetimeMinutes
      return
    }
    'ListCaGaps' {
      $h = Get-GateBreakGlassHealth -ExclusionGroupName $ExclusionGroupName -Prefix $Prefix
      if (-not $h.CaKnown) { Write-Cyber "CA coverage unknown (needs Policy.Read.All)." 'WARN' 'Yellow'; return }
      if (@($h.CaGaps).Count -eq 0) { Write-Cyber "All enabled CA policies exclude the break-glass group." 'OK' 'Green' }
      else { $h.CaGaps | ForEach-Object { Write-Host "  • $_" } }
      return
    }
  }

  # Default: Health report + interactive sub-menu.
  $running = $true
  $first = $true
  while ($running) {
    if ($first) {
      $health = Get-GateBreakGlassHealth -ExclusionGroupName $ExclusionGroupName -Prefix $Prefix
      Show-GateBreakGlassHealthReport -Health $health
      $first = $false
    }
    Write-Host ""
    Write-Host "  [R] Refresh   [P] Provision/repair   [T] Issue TAP   [C] CA gaps   [B] Back" -ForegroundColor Cyan
    switch -Regex ((Read-Host "  Select").Trim()) {
      '^[Rr]$' { $first = $true }
      '^[Pp]$' {
        Invoke-GateBreakGlassProvision -ExclusionGroupName $ExclusionGroupName -Prefix $Prefix -Count $Count `
          -InitialDomain $InitialDomain -IssueTap:$IssueTap -TapLifetimeMinutes $TapLifetimeMinutes
        $first = $true
      }
      '^[Tt]$' { Invoke-GateBreakGlassIssueTap -Health $health -TapLifetimeMinutes $TapLifetimeMinutes }
      '^[Cc]$' {
        if (-not $health.CaKnown) { Write-Cyber "CA coverage unknown (needs Policy.Read.All)." 'WARN' 'Yellow' }
        elseif (@($health.CaGaps).Count -eq 0) { Write-Cyber "All enabled CA policies exclude the break-glass group." 'OK' 'Green' }
        else { Write-Cyber "CA policies missing the exclusion:" 'WARN' 'Yellow'; $health.CaGaps | ForEach-Object { Write-Host "    • $_" } }
      }
      '^[Bb]$' { $running = $false }
      default  { Write-Host "  Invalid selection." -ForegroundColor Yellow }
    }
  }
}
