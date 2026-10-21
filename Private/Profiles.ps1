# ── Private/Profiles.ps1 · Saved tenant profiles ──
#
# A profile is a tenant the operator has signed in to before — a display name, the tenant
# GUID, its primary domain and the account used last time. Profiles turn switching between
# customer tenants into a menu choice instead of a GUID lookup: the startup picker lists
# them, `-Tenant <name>` resolves them, and [T] in the menu switches between them.
#
#   ~/.entragate/profiles.json      (ENTRAGATE_PROFILES overrides the path)
#   {
#     "version": 1,
#     "profiles": [
#       { "name": "Contoso", "tenantId": "<guid>", "domain": "contoso.onmicrosoft.com",
#         "account": "admin@contoso.onmicrosoft.com", "lastUsed": "2026-10-15T07:12:00.0000000+00:00" }
#     ],
#     "declined": [ "<guid>" ]
#   }
#
# EntraGate writes this file itself, so it is kept apart from config.json, which the
# operator edits by hand and which holds settings rather than state. Nothing in it is a
# secret — names, GUIDs, domains and UPNs, no tokens. Anything unreadable is reported once
# and treated as empty: profiles are a convenience and can never block a sign-in.
# "declined" lists tenants the operator chose not to save, so the question is asked once
# per tenant rather than on every launch; Manage profiles → [A] adds one later.

$script:GateProfileWarned = $false

function Get-GateProfilePath {
  <# .SYNOPSIS  Location of the profile store. ENTRAGATE_PROFILES overrides it. #>
  if ($env:ENTRAGATE_PROFILES) { return $env:ENTRAGATE_PROFILES }
  return (Join-Path $HOME '.entragate/profiles.json')
}

function ConvertTo-GateProfile {
  <#
  .SYNOPSIS  Normalize one raw JSON entry to a profile object; $null without a tenant GUID.
  .DESCRIPTION
    The GUID is the key — a profile without one can never be matched against a sign-in,
    so it is dropped rather than carried around. Pure.
  #>
  param($Raw)
  if (-not $Raw) { return $null }
  $tid = "$($Raw.tenantId)".Trim().ToLowerInvariant()
  if (-not (Test-GateGuid $tid)) { return $null }
  $lastUsed = $null
  if ($Raw.lastUsed) {
    try { $lastUsed = [datetimeoffset]::Parse("$($Raw.lastUsed)", [cultureinfo]::InvariantCulture) }
    catch { Write-Verbose "ConvertTo-GateProfile: ignoring unparseable lastUsed '$($Raw.lastUsed)'." }
  }
  [pscustomobject]@{
    Name     = "$($Raw.name)".Trim()
    TenantId = $tid
    Domain   = "$($Raw.domain)".Trim().ToLowerInvariant()
    Account  = "$($Raw.account)".Trim()
    LastUsed = $lastUsed
  }
}

function Import-GateProfileStore {
  <#
  .SYNOPSIS  Read the store: @{ Profiles = [object[]]; Declined = [string[]] }. Never throws.
  .DESCRIPTION
    Duplicate tenant GUIDs keep the first entry. Read on every call rather than memoized:
    the file is tiny and changes during a session (a profile is saved right after sign-in).
  #>
  param([string]$Path = (Get-GateProfilePath))
  $store = @{ Profiles = @(); Declined = @() }
  if (-not (Test-Path -LiteralPath $Path)) { return $store }
  try {
    $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($raw)) { return $store }
    $json = $raw | ConvertFrom-Json -ErrorAction Stop
  } catch {
    if (-not $script:GateProfileWarned) {
      Write-Cyber "Ignoring unreadable profile store '$Path': $($_.Exception.Message)" 'WARN' 'Yellow'
      $script:GateProfileWarned = $true
    }
    return $store
  }
  $seen = @{}
  $store.Profiles = @(foreach ($entry in @($json.profiles)) {
    $p = ConvertTo-GateProfile $entry
    if ($p -and -not $seen.ContainsKey($p.TenantId)) { $seen[$p.TenantId] = $true; $p }
  })
  $store.Declined = @(@($json.declined) | ForEach-Object { "$_".Trim().ToLowerInvariant() } |
                      Where-Object { Test-GateGuid $_ } | Select-Object -Unique)
  return $store
}

function Save-GateProfileStore {
  <#
  .SYNOPSIS  Write the store, profiles sorted by name.
  .DESCRIPTION
    Write-then-rename, so a crash mid-write cannot leave a torn file behind for the next
    launch to choke on. Creates ~/.entragate on first use.
  #>
  param([Parameter(Mandatory)][hashtable]$Store, [string]$Path = (Get-GateProfilePath))
  $dir = Split-Path -Parent $Path
  if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
  $doc = [ordered]@{
    version  = 1
    profiles = @(foreach ($p in @($Store.Profiles | Sort-Object Name, Domain)) {
      [ordered]@{
        name     = $p.Name
        tenantId = $p.TenantId
        domain   = $p.Domain
        account  = $p.Account
        lastUsed = $p.LastUsed ? $p.LastUsed.ToUniversalTime().ToString('o') : $null
      }
    })
    declined = @($Store.Declined)
  }
  $tmp = "$Path.tmp"
  $doc | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $tmp -Encoding utf8 -ErrorAction Stop
  Move-Item -LiteralPath $tmp -Destination $Path -Force -ErrorAction Stop
}

function Get-GateProfiles {
  <# .SYNOPSIS  Saved profiles, sorted by name. #>
  param([string]$Path = (Get-GateProfilePath))
  return @((Import-GateProfileStore -Path $Path).Profiles | Sort-Object Name, Domain)
}

function Find-GateProfile {
  <#
  .SYNOPSIS  The saved profile a -Tenant value refers to — by GUID, domain or name — or $null.
  .DESCRIPTION
    Lets `gate -Tenant Contoso` work as well as `gate -Tenant contoso.onmicrosoft.com`. A
    GUID only ever matches a tenant id; anything else matches a domain first, then a
    profile name, case-insensitively. Pure.
  #>
  param([string]$Value, [object[]]$Profiles)
  $v = "$Value".Trim()
  if (-not $v -or -not $Profiles) { return $null }
  if (Test-GateGuid $v) {
    $hit = @($Profiles | Where-Object { $_.TenantId -ieq $v })
  } else {
    $hit = @($Profiles | Where-Object { $_.Domain -and $_.Domain -ieq $v })
    if ($hit.Count -eq 0) { $hit = @($Profiles | Where-Object { $_.Name -and $_.Name -ieq $v }) }
  }
  if ($hit.Count -eq 0) { return $null }
  return $hit[0]
}

function Set-GateProfile {
  <#
  .SYNOPSIS  Add or update a profile, keyed by tenant GUID. Returns the profile as saved.
  .DESCRIPTION
    Only the fields given (and non-blank) change, so refreshing the account after a sign-in
    never blanks a name. -Touch stamps LastUsed. Saving also lifts an earlier "don't ask
    again" for the tenant.
  #>
  param(
    [Parameter(Mandatory)][string]$TenantId,
    [string]$Name,
    [string]$Domain,
    [string]$Account,
    [switch]$Touch,
    [string]$Path = (Get-GateProfilePath)
  )
  $TenantId = $TenantId.Trim().ToLowerInvariant()
  if (-not (Test-GateGuid $TenantId)) { throw "A profile is keyed by the tenant GUID — '$TenantId' is not one." }

  $store    = Import-GateProfileStore -Path $Path
  $existing = @($store.Profiles | Where-Object { $_.TenantId -eq $TenantId })
  if ($existing.Count -gt 0) {
    $profile = $existing[0]
  } else {
    $profile = [pscustomobject]@{ Name = ''; TenantId = $TenantId; Domain = ''; Account = ''; LastUsed = $null }
  }
  if (-not [string]::IsNullOrWhiteSpace($Name))    { $profile.Name    = $Name.Trim() }
  if (-not [string]::IsNullOrWhiteSpace($Domain))  { $profile.Domain  = $Domain.Trim().ToLowerInvariant() }
  if (-not [string]::IsNullOrWhiteSpace($Account)) { $profile.Account = $Account.Trim() }
  if ($Touch) { $profile.LastUsed = [datetimeoffset]::UtcNow }
  if ($existing.Count -eq 0) { $store.Profiles = @($store.Profiles) + @($profile) }
  $store.Declined = @($store.Declined | Where-Object { $_ -ne $TenantId })
  Save-GateProfileStore -Store $store -Path $Path
  return $profile
}

function Remove-GateProfile {
  <# .SYNOPSIS  Delete a profile by tenant GUID. $true when one was removed. #>
  param([Parameter(Mandatory)][string]$TenantId, [string]$Path = (Get-GateProfilePath))
  $TenantId = $TenantId.Trim().ToLowerInvariant()
  $store  = Import-GateProfileStore -Path $Path
  $before = @($store.Profiles).Count
  $store.Profiles = @($store.Profiles | Where-Object { $_.TenantId -ne $TenantId })
  if (@($store.Profiles).Count -eq $before) { return $false }
  Save-GateProfileStore -Store $store -Path $Path
  return $true
}

function Add-GateDeclinedTenant {
  <# .SYNOPSIS  Remember that the operator does not want this tenant saved. #>
  param([Parameter(Mandatory)][string]$TenantId, [string]$Path = (Get-GateProfilePath))
  $TenantId = $TenantId.Trim().ToLowerInvariant()
  $store = Import-GateProfileStore -Path $Path
  if ($store.Declined -contains $TenantId) { return }
  $store.Declined = @($store.Declined) + @($TenantId)
  Save-GateProfileStore -Store $store -Path $Path
}

# ── Signed-in tenant → profile ─────────────────────────────────────────────────

function Get-GateTenantPrimaryDomain {
  <#
  .SYNOPSIS  The signed-in tenant's initial (*.onmicrosoft.com) domain, else its default one; $null on failure.
  .DESCRIPTION
    Deliberately not the signed-in account's domain: a guest's UPN belongs to another
    tenant, and a wrong domain in a profile would later resolve `-Tenant` to the wrong place.
  #>
  try {
    $org = Invoke-MgGraphRequest -Method GET -OutputType PSObject -ErrorAction Stop `
             -Uri 'https://graph.microsoft.com/v1.0/organization?$select=verifiedDomains'
    $domains = @((@($org.value) | Select-Object -First 1).verifiedDomains)
    $ranked  = @($domains | Where-Object { $_.isInitial }) + @($domains | Where-Object { $_.isDefault }) + $domains
    $name    = (@($ranked) | Select-Object -First 1).name
    if (-not $name) { return $null }
    return "$name".ToLowerInvariant()
  } catch {
    Write-Verbose "Get-GateTenantPrimaryDomain failed: $($_.Exception.Message)"
    return $null
  }
}

function Get-GateProfileDefaultName {
  <#
  .SYNOPSIS  Suggested profile name: the tenant's "name" from config.json, else its display name.
  .DESCRIPTION
    Get-GateTenantName falls back to the GUID when the organization lookup fails; a GUID is
    no name, so that case yields '' and the operator is asked for one.
  #>
  param([string]$TenantId, [string]$Account, [string]$TenantName)
  try {
    $cfgName = (Get-GateConfig -TenantId $TenantId -Account $Account).Name
    if (-not [string]::IsNullOrWhiteSpace($cfgName)) { return "$cfgName".Trim() }
  } catch { Write-Verbose "Get-GateProfileDefaultName: config lookup failed ($($_.Exception.Message))." }
  if ($TenantName -and -not (Test-GateGuid $TenantName) -and $TenantName -ne 'Unknown') { return $TenantName.Trim() }
  return ''
}

function New-GateProfileFromSession {
  <#
  .SYNOPSIS  Ask for a name and save the signed-in tenant as a profile. Returns the profile.
  .DESCRIPTION
    Enter accepts the suggested name; with no suggestion the question repeats until a name
    is given (Read-GateRequiredInput). The domain comes from Graph, best-effort.
  #>
  param(
    [Parameter(Mandatory)][string]$TenantId,
    [string]$Account,
    [string]$DefaultName,
    [string]$Path = (Get-GateProfilePath)
  )
  $prompt = $DefaultName ? "  Profile name [$DefaultName]" : '  Profile name'
  $name = Read-Host $prompt
  if ([string]::IsNullOrWhiteSpace($name)) { $name = $DefaultName }
  $name = Read-GateRequiredInput -Prompt '  Profile name' -Value $name

  $domain = Get-GateTenantPrimaryDomain
  $saved  = Set-GateProfile -TenantId $TenantId -Name $name -Domain $domain -Account $Account -Touch -Path $Path
  $where  = $saved.Domain ? " ($($saved.Domain))" : ''
  Write-Cyber "Saved profile '$($saved.Name)'$where. Next time: gate -Tenant '$($saved.Name)', or pick it at startup." 'OK' 'Green'
  return $saved
}

function Update-GateProfileFromSignIn {
  <#
  .SYNOPSIS  After a successful sign-in: refresh the matching profile, or offer to save a new one.
  .DESCRIPTION
    Known tenant: account and last-used are refreshed silently. Unknown tenant in an
    interactive session: one question — save it as a profile? "n" is remembered per tenant
    so the question is not repeated on every launch; the tenant can still be added later
    via Manage profiles → [A]. Headless sessions never prompt. Never throws: profiles are a
    convenience and must not stop a session that has just signed in.
  .OUTPUTS  The profile in effect, or $null.
  #>
  param(
    [string]$TenantId,
    [string]$Account,
    [string]$TenantName,
    [string]$Path = (Get-GateProfilePath)
  )
  try {
    $TenantId = "$TenantId".Trim().ToLowerInvariant()
    if (-not (Test-GateGuid $TenantId)) { return $null }

    $store = Import-GateProfileStore -Path $Path
    if (@($store.Profiles | Where-Object { $_.TenantId -eq $TenantId }).Count -gt 0) {
      return (Set-GateProfile -TenantId $TenantId -Account $Account -Touch -Path $Path)
    }
    if ($store.Declined -contains $TenantId) { return $null }
    if (-not (Test-GateInteractiveHost)) { return $null }

    $label = ($TenantName -and $TenantName -ne $TenantId) ? "$TenantName ($TenantId)" : $TenantId
    Write-Host ""
    Write-Cyber "New tenant: $label is not among your saved profiles." 'INFO' 'Cyan'
    $ans = Read-Host '  Save it as a profile? [Y/n]'
    if ("$ans".Trim() -match '^[Nn]') {
      Add-GateDeclinedTenant -TenantId $TenantId -Path $Path
      Write-Cyber "Not saved. EntraGate will not ask again for this tenant — add it later via [T] → M → A." 'INFO' 'DarkGray'
      return $null
    }
    $default = Get-GateProfileDefaultName -TenantId $TenantId -Account $Account -TenantName $TenantName
    return (New-GateProfileFromSession -TenantId $TenantId -Account $Account -DefaultName $default -Path $Path)
  } catch {
    Write-Cyber "Could not update tenant profiles: $($_.Exception.Message)" 'WARN' 'Yellow'
    return $null
  }
}

# ── Picker and manager (interactive) ───────────────────────────────────────────

function Format-GateProfileRow {
  <# .SYNOPSIS  One aligned "name  domain  account" line for the picker and manager. #>
  param($Profile, [int]$NameWidth, [int]$DomainWidth)
  $name   = $Profile.Name   ? $Profile.Name   : '(unnamed)'
  $domain = $Profile.Domain ? $Profile.Domain : ($Profile.TenantId.Substring(0, 8) + '…')
  return ('{0}  {1}  {2}' -f $name.PadRight($NameWidth), $domain.PadRight($DomainWidth), $Profile.Account).TrimEnd()
}

function Get-GateProfileColumnWidths {
  param([object[]]$Profiles)
  $nameW = 0; $domW = 0
  foreach ($p in @($Profiles)) {
    $n = ($p.Name   ? $p.Name   : '(unnamed)').Length
    $d = ($p.Domain ? $p.Domain : 9).Length
    if ($n -gt $nameW) { $nameW = $n }
    if ($d -gt $domW)  { $domW  = $d }
  }
  return @{ Name = $nameW; Domain = $domW }
}

function Select-GateProfile {
  <#
  .SYNOPSIS  Numbered tenant picker: saved profiles, another tenant, manage, quit/back.
  .DESCRIPTION
    At startup Enter takes the default — the profile the cached Graph sign-in belongs to,
    because that is the one that signs in silently; every other choice costs one browser
    hop. Without a cached match the most recently used profile is the default. From the
    menu (-AllowBack) Enter goes back instead, and the live tenant is marked "current".
  .OUTPUTS  @{ Action = 'Profile' | 'Tenant' | 'Manage' | 'Quit' | 'Back'; Profile; Tenant }
  #>
  param(
    [object[]]$Profiles,
    [string]$CachedTenantId,
    [string]$CurrentTenantId,
    [switch]$AllowBack
  )
  $c = "`e[38;5;51m"; $g = "`e[38;5;46m"; $d = "`e[38;5;240m"; $r = "`e[0m"
  $Profiles = @($Profiles)

  $defaultIdx = 0
  if (-not $AllowBack -and $Profiles.Count -gt 0) {
    if ($CachedTenantId) {
      for ($i = 0; $i -lt $Profiles.Count; $i++) {
        if ($Profiles[$i].TenantId -ieq $CachedTenantId) { $defaultIdx = $i + 1; break }
      }
    }
    if ($defaultIdx -eq 0) {
      $recent = @($Profiles | Where-Object { $_.LastUsed } | Sort-Object LastUsed -Descending | Select-Object -First 1)
      $defaultIdx = ($recent.Count -gt 0) ? ([array]::IndexOf($Profiles, $recent[0]) + 1) : 1
    }
  }
  $w = Get-GateProfileColumnWidths -Profiles $Profiles

  while ($true) {
    Write-Host ""
    Write-Host "  ${c}Tenant profiles${r}"
    if ($Profiles.Count -eq 0) {
      Write-Host "  ${d}No saved profiles yet — EntraGate offers to save a tenant after signing in to it.${r}"
    }
    for ($i = 0; $i -lt $Profiles.Count; $i++) {
      $p = $Profiles[$i]; $n = $i + 1
      $mark = ($n -eq $defaultIdx) ? "${g}▸${r}" : ' '
      $tag = ''
      if ($CurrentTenantId -and $p.TenantId -ieq $CurrentTenantId)    { $tag = " ${d}← current${r}" }
      elseif ($CachedTenantId -and $p.TenantId -ieq $CachedTenantId)  { $tag = " ${d}← cached sign-in, no browser${r}" }
      Write-Host ("  {0} {1,2}  {2}{3}" -f $mark, $n, (Format-GateProfileRow -Profile $p -NameWidth $w.Name -DomainWidth $w.Domain), $tag)
    }
    $leave = $AllowBack ? 'B  Back' : 'Q  Quit'
    Write-Host "    ${d}N  Another tenant (domain or GUID)   M  Manage profiles   $leave${r}"
    $prompt = ($defaultIdx -gt 0) ? "  Select [$defaultIdx]" : '  Select'
    $ans = "$(Read-Host $prompt)".Trim()

    if ($ans -eq '') {
      if ($AllowBack -or $defaultIdx -eq 0) { return @{ Action = 'Back' } }
      return @{ Action = 'Profile'; Profile = $Profiles[$defaultIdx - 1] }
    }
    if ($ans -match '^\d+$' -and [int]$ans -ge 1 -and [int]$ans -le $Profiles.Count) {
      return @{ Action = 'Profile'; Profile = $Profiles[[int]$ans - 1] }
    }
    switch -Regex ($ans) {
      '^[Nn]$' {
        $t = Read-GateRequiredInput -Prompt '  Tenant (domain or GUID)'
        return @{ Action = 'Tenant'; Tenant = $t }
      }
      '^[Mm]$' { return @{ Action = 'Manage' } }
      '^[Qq]$' { return @{ Action = ($AllowBack ? 'Back' : 'Quit') } }
      '^[Bb]$' { if ($AllowBack) { return @{ Action = 'Back' } } }
    }
    Write-Host "  Invalid selection." -ForegroundColor Yellow
  }
}

function Invoke-GateProfileManager {
  <#
  .SYNOPSIS  Rename or remove saved profiles; add the signed-in tenant when it is not saved yet.
  .PARAMETER Current
    Optional @{ TenantId; Account; Name } for the live session. When that tenant has no
    profile (declined earlier, or removed), [A] saves it — the only way back in after "n".
  #>
  param([hashtable]$Current, [string]$Path = (Get-GateProfilePath))
  $c = "`e[38;5;51m"; $d = "`e[38;5;240m"; $r = "`e[0m"
  while ($true) {
    $profiles = @(Get-GateProfiles -Path $Path)
    $canAdd = $Current -and $Current.TenantId -and
              @($profiles | Where-Object { $_.TenantId -ieq $Current.TenantId }).Count -eq 0
    if ($profiles.Count -eq 0 -and -not $canAdd) {
      Write-Cyber 'No saved profiles yet — EntraGate offers to save a tenant after signing in to it.' 'INFO' 'DarkGray'
      return
    }
    $w = Get-GateProfileColumnWidths -Profiles $profiles
    Write-Host ""
    Write-Host "  ${c}Manage profiles${r}"
    for ($i = 0; $i -lt $profiles.Count; $i++) {
      Write-Host ("    {0,2}  {1}  {2}{3}{4}" -f ($i + 1), (Format-GateProfileRow -Profile $profiles[$i] -NameWidth $w.Name -DomainWidth $w.Domain), $d, $profiles[$i].TenantId, $r)
    }
    $addHint = $canAdd ? "A  Add current tenant ($($Current.Name ? $Current.Name : $Current.TenantId))   " : ''
    Write-Host "    ${d}${addHint}B  Back${r}"
    $ans = "$(Read-Host '  Number to edit')".Trim()

    if ($ans -eq '' -or $ans -match '^[Bb]$') { return }
    if ($canAdd -and $ans -match '^[Aa]$') {
      $default = Get-GateProfileDefaultName -TenantId $Current.TenantId -Account $Current.Account -TenantName $Current.Name
      New-GateProfileFromSession -TenantId $Current.TenantId -Account $Current.Account -DefaultName $default -Path $Path | Out-Null
      continue
    }
    if ($ans -notmatch '^\d+$' -or [int]$ans -lt 1 -or [int]$ans -gt $profiles.Count) {
      Write-Host "  Invalid selection." -ForegroundColor Yellow
      continue
    }
    $p = $profiles[[int]$ans - 1]
    Write-Host "    [R] Rename  [D] Remove  [B] Back" -ForegroundColor Cyan
    switch -Regex ("$(Read-Host '    Select')".Trim()) {
      '^[Rr]$' {
        $new = Read-GateRequiredInput -Prompt "    New name for '$($p.Name)'"
        Set-GateProfile -TenantId $p.TenantId -Name $new -Path $Path | Out-Null
        Write-Cyber "Renamed to '$new'." 'OK' 'Green'
      }
      '^[Dd]$' {
        if ("$(Read-Host "    Remove profile '$($p.Name)' ($($p.TenantId))? [y/N]")".Trim() -match '^[Yy]') {
          Remove-GateProfile -TenantId $p.TenantId -Path $Path | Out-Null
          Write-Cyber "Removed '$($p.Name)'. Signing in to that tenant again will offer to save it." 'OK' 'Green'
        }
      }
    }
  }
}
