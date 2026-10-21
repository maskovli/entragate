# ── Private/DashboardSnapshot.ps1 · The last dashboard, per tenant ──
#
#   ~/.entragate/dashboard/<tenantGuid>.json     (ENTRAGATE_DASHBOARD overrides the directory)
#
# Collection costs up to dashboardBudgetSeconds, and an operator opening a customer tenant
# wants the picture first and the refresh second. So the previous run's dashboard is
# rendered the moment sign-in completes, marked with its own time, and replaced once the
# fresh counters are in; counters that changed since then are shown with the delta.
#
# What is in the file: status words, failure reasons, counts, timestamps and the name of
# the role that ends first. Nothing else can get in — the value schema in Dashboard.ps1
# decides which keys are written, so UPNs, object ids and tokens never reach disk.
#
# Best-effort like profiles.json: an unreadable snapshot warns once and reads as "no
# snapshot"; a failed save warns once and the session carries on. Nothing here may block
# a sign-in or the menu.

$script:GateDashboardSnapshotWarned  = $false
$script:GateDashboardSnapshotVersion = 1

function Get-GateDashboardStoreDirectory {
  <# .SYNOPSIS  Directory holding the per-tenant snapshots. ENTRAGATE_DASHBOARD overrides it. #>
  if ($env:ENTRAGATE_DASHBOARD) { return $env:ENTRAGATE_DASHBOARD }
  return (Join-Path $HOME '.entragate/dashboard')
}

function Get-GateDashboardSnapshotPath {
  <# .SYNOPSIS  <directory>/<tenantGuid>.json — the GUID is the key, so anything else is refused. #>
  param([Parameter(Mandatory)][string]$TenantId, [string]$Directory = (Get-GateDashboardStoreDirectory))
  $tid = "$TenantId".Trim().ToLowerInvariant()
  if (-not (Test-GateGuid $tid)) { throw "A dashboard snapshot is keyed by the tenant GUID — '$TenantId' is not one." }
  return (Join-Path $Directory "$tid.json")
}

function ConvertTo-GateCamelCase {
  param([Parameter(Mandatory)][string]$Name)
  return $Name.Substring(0, 1).ToLowerInvariant() + $Name.Substring(1)
}

function ConvertTo-GateDashboardTimestamp {
  <# .SYNOPSIS  ISO 8601 in UTC for the file, or $null. #>
  param($Value)
  $t = ConvertTo-GateDashboardTyped -Value $Value -Type 'date'
  if ($null -eq $t) { return $null }
  return $t.ToUniversalTime().ToString('o')
}

function ConvertTo-GateDashboardRoleDocument {
  <# .SYNOPSIS  Active roles → JSON-ready { role; endDateTime; scope } entries, nothing more. Pure. #>
  param($Roles)
  foreach ($r in @($Roles)) {
    if ($null -eq $r) { continue }
    [ordered]@{
      role        = "$($r.Role)"
      endDateTime = ConvertTo-GateDashboardTimestamp $r.EndDateTime
      scope       = "$($r.Scope)"
    }
  }
}

function ConvertTo-GateDashboardSnapshot {
  <#
  .SYNOPSIS  State object → JSON-ready ordered document. Pure.
  .DESCRIPTION
    Only schema keys are written per section value; that is the no-secrets guarantee.
    Timestamps go out as UTC ISO strings so they survive ConvertTo-Json intact.
  #>
  param([Parameter(Mandatory)]$State)
  $sections = [ordered]@{}
  foreach ($name in @($script:GateDashboardSections.Keys)) {
    $s = $State.Sections[$name]
    if (-not $s) { continue }
    $value = $null
    if ($s.Status -eq 'Ok' -and $null -ne $s.Value) {
      $value  = [ordered]@{}
      $schema = $script:GateDashboardValueSchema[$name]
      foreach ($key in $schema.Keys) {
        $v     = $s.Value.$key
        $camel = ConvertTo-GateCamelCase $key
        switch ($schema[$key]) {
          'date'  { $value[$camel] = ConvertTo-GateDashboardTimestamp $v }
          'roles' { $value[$camel] = @(ConvertTo-GateDashboardRoleDocument -Roles $v) }   # @() keeps an empty list as []
          default { $value[$camel] = $v }
        }
      }
    }
    $sections[(ConvertTo-GateCamelCase $name)] = [ordered]@{
      status      = $s.Status
      reason      = $s.Reason
      elapsedMs   = $s.ElapsedMs
      collectedAt = ConvertTo-GateDashboardTimestamp $s.CollectedAt
      value       = $value
    }
  }
  [ordered]@{
    version       = $script:GateDashboardSnapshotVersion
    tenantId      = $State.TenantId
    collectedAt   = ConvertTo-GateDashboardTimestamp $State.CollectedAt
    budgetSeconds = $State.BudgetSeconds
    elapsedMs     = $State.ElapsedMs
    sections      = $sections
  }
}

function ConvertFrom-GateDashboardSnapshot {
  <#
  .SYNOPSIS  Parsed JSON document → state object, or $null when it is not a usable snapshot. Pure.
  .DESCRIPTION
    A section with an unknown status word is left Skipped rather than failing the whole
    file. -TenantId rejects a document that belongs to another tenant.
  #>
  param($Document, [string]$TenantId)
  if (-not $Document) { return $null }
  if ([int]$Document.version -ne $script:GateDashboardSnapshotVersion) { return $null }
  $tid = "$($Document.tenantId)".Trim().ToLowerInvariant()
  if (-not (Test-GateGuid $tid)) { return $null }
  if ($TenantId -and $tid -ne "$TenantId".Trim().ToLowerInvariant()) { return $null }
  if (-not $Document.sections) { return $null }

  $state = New-GateDashboardState -TenantId $tid -BudgetSeconds ([int]$Document.budgetSeconds)
  $state.CollectedAt = ConvertTo-GateDashboardTyped -Value $Document.collectedAt -Type 'date'
  $state.ElapsedMs   = ConvertTo-GateDashboardTyped -Value $Document.elapsedMs   -Type 'int'
  if ($null -eq $state.CollectedAt) { return $null }   # a snapshot without a time cannot be marked "as of"

  foreach ($name in @($script:GateDashboardSections.Keys)) {
    $p = $Document.sections.PSObject.Properties[$name]   # case-insensitive: "breakGlass" matches
    if (-not $p -or -not $p.Value) { continue }
    $raw    = $p.Value
    $status = "$($raw.status)"
    if ($status -notin $script:GateDashboardStatuses) { continue }
    $state.Sections[$name] = New-GateDashboardSection -Name $name -Status $status -Value $raw.value `
                               -Reason "$($raw.reason)" `
                               -ElapsedMs ([int](ConvertTo-GateDashboardTyped -Value $raw.elapsedMs -Type 'int')) `
                               -CollectedAt $raw.collectedAt
  }
  return $state
}

function Import-GateDashboardSnapshot {
  <# .SYNOPSIS  The saved snapshot for a tenant, or $null. Never throws. #>
  param([Parameter(Mandatory)][string]$TenantId, [string]$Directory = (Get-GateDashboardStoreDirectory))
  if (-not (Test-GateGuid "$TenantId".Trim())) { return $null }
  $path = $null
  try {
    $path = Get-GateDashboardSnapshotPath -TenantId $TenantId -Directory $Directory
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $raw = Get-Content -LiteralPath $path -Raw -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
    $doc = $raw | ConvertFrom-Json -ErrorAction Stop
    return (ConvertFrom-GateDashboardSnapshot -Document $doc -TenantId $TenantId)
  } catch {
    if (-not $script:GateDashboardSnapshotWarned) {
      Write-Cyber "Ignoring unreadable dashboard snapshot '$path': $($_.Exception.Message)" 'WARN' 'Yellow'
      $script:GateDashboardSnapshotWarned = $true
    }
    return $null
  }
}

function Save-GateDashboardSnapshot {
  <#
  .SYNOPSIS  Write the state as the tenant's snapshot. $true on success; never throws.
  .DESCRIPTION
    Write-then-rename, so a crash mid-write cannot leave a torn file for the next launch.
    Creates the directory on first use. A state without a tenant GUID or a collection
    time is not worth keeping and is not written.
  #>
  param([Parameter(Mandatory)]$State, [string]$Directory = (Get-GateDashboardStoreDirectory))
  if (-not (Test-GateGuid "$($State.TenantId)") -or $null -eq $State.CollectedAt) { return $false }
  try {
    $path = Get-GateDashboardSnapshotPath -TenantId $State.TenantId -Directory $Directory
    $dir  = Split-Path -Parent $path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null }
    $tmp = "$path.tmp"
    ConvertTo-GateDashboardSnapshot -State $State | ConvertTo-Json -Depth 6 |
      Set-Content -LiteralPath $tmp -Encoding utf8 -ErrorAction Stop
    Move-Item -LiteralPath $tmp -Destination $path -Force -ErrorAction Stop
    return $true
  } catch {
    if (-not $script:GateDashboardSnapshotWarned) {
      Write-Cyber "Could not save the dashboard snapshot: $($_.Exception.Message)" 'WARN' 'Yellow'
      $script:GateDashboardSnapshotWarned = $true
    }
    return $false
  }
}

# ── Change since the previous snapshot ────────────────────────────────────────

function Get-GateDashboardDelta {
  <#
  .SYNOPSIS  Counters that changed between two states, keyed "Section.Key". Pure.
  .DESCRIPTION
    Only int+delta schema keys, and only where BOTH states have the section Ok — a
    section that was Denied last time has no baseline, and a missing baseline is not 0.
  .OUTPUTS   Hashtable: "Secrets.Expired" → @{ Section; Key; From; To; Delta; Since }
  #>
  param($Current, $Previous)
  $out = @{}
  if (-not $Current -or -not $Previous -or $null -eq $Previous.CollectedAt) { return $out }
  foreach ($name in @($script:GateDashboardSections.Keys)) {
    $cur = $Current.Sections[$name]; $prev = $Previous.Sections[$name]
    if (-not $cur -or -not $prev -or $cur.Status -ne 'Ok' -or $prev.Status -ne 'Ok') { continue }
    $schema = $script:GateDashboardValueSchema[$name]
    foreach ($key in $schema.Keys) {
      if ($schema[$key] -ne 'int+delta') { continue }
      $a = $prev.Value.$key; $b = $cur.Value.$key
      if ($null -eq $a -or $null -eq $b) { continue }
      $d = [int]$b - [int]$a
      if ($d -eq 0) { continue }
      # Since is the previous STATE's time: the baseline is "when I last looked", not the
      # per-section timestamp (which a partial refresh moves on its own).
      $out["$name.$key"] = [pscustomobject]@{
        Section = $name; Key = $key; From = [int]$a; To = [int]$b; Delta = $d; Since = $Previous.CollectedAt
      }
    }
  }
  return $out
}

function Format-GateDashboardSince {
  <# .SYNOPSIS  "09:15" when the baseline is from today, else "14 Oct" (and the year when it differs). Pure. #>
  param([Parameter(Mandatory)][datetimeoffset]$Since, [datetimeoffset]$Now = [datetimeoffset]::Now)
  $s = $Since.ToLocalTime(); $n = $Now.ToLocalTime()
  if ($s.Date -eq $n.Date)  { return $s.ToString('HH:mm', [cultureinfo]::InvariantCulture) }
  if ($s.Year -eq $n.Year)  { return $s.ToString('dd MMM', [cultureinfo]::InvariantCulture) }
  return $s.ToString('dd MMM yyyy', [cultureinfo]::InvariantCulture)
}

function Format-GateDashboardDelta {
  <# .SYNOPSIS  "+3 since 14 Oct" / "-2 since 09:15"; '' for no change. Pure. #>
  param([int]$Delta, $Since, [datetimeoffset]$Now = [datetimeoffset]::Now)
  if ($Delta -eq 0 -or $null -eq $Since) { return '' }
  $sign = ($Delta -gt 0) ? '+' : '-'
  return ('{0}{1} since {2}' -f $sign, [math]::Abs($Delta), (Format-GateDashboardSince -Since ([datetimeoffset]$Since) -Now $Now))
}
