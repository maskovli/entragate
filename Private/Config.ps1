# ── Private/Config.ps1 · Tenant-aware configuration ──
#
# EntraGate runs against many different tenants, so naming conventions must not be
# baked into the module. The defaults below are deliberately generic; per-customer
# conventions belong in the user's own config file:
#
#   ~/.entragate/config.json
#   {
#     "default": { "breakGlassPrefix": "breakglass" },
#     "tenants": {
#       "df55caf0-d133-463b-8185-15182f501a6d": {
#         "name": "Spirhed",
#         "breakGlassExclusionGroup": "CA90-Exclude-BreakGlass",
#         "breakGlassPrefix": "brkglss"
#       },
#       "contoso.onmicrosoft.com": { "breakGlassPrefix": "emergency" }
#     }
#   }
#
# Resolution order (later wins): module defaults -> "default" block -> matching
# "tenants" entry. A tenant key may be the tenant GUID or any of its domains.
# The file is optional; anything unreadable or malformed is reported once and
# ignored, so a broken config can never stop EntraGate from starting.

# Generic, vendor-neutral defaults. Nothing customer-specific belongs here.
$script:GateConfigDefaults = [ordered]@{
  BreakGlassExclusionGroup = 'CA-Exclude-BreakGlass'
  BreakGlassPrefix         = 'breakglass'
  BreakGlassCount          = 2
  DashboardBudgetSeconds   = 25
  IncludeReviews           = $true
  # Days ahead an app credential counts as "expiring" (Invoke-GateExpiringSecrets + dashboard).
  SecretExpiryWindowDays   = 30
  # Days without a sign-in before a guest counts as stale (Invoke-GateGuestLifecycle).
  GuestStaleDays           = 90
  # Optional: subscription passed to Connect-AzAccount so Az does not prompt for one.
  # No default — a wrong guess would put a privileged session in the wrong context.
  AzureSubscriptionId      = $null
  # Optional: how the operator refers to the tenant. Seeds the name when a tenant profile
  # is saved (Private/Profiles.ps1); the profile itself lives in profiles.json, not here.
  Name                     = $null
}

# camelCase JSON key -> canonical PascalCase setting name.
$script:GateConfigKeyMap = @{
  breakglassexclusiongroup = 'BreakGlassExclusionGroup'
  breakglassprefix         = 'BreakGlassPrefix'
  breakglasscount          = 'BreakGlassCount'
  dashboardbudgetseconds   = 'DashboardBudgetSeconds'
  includereviews           = 'IncludeReviews'
  secretexpirywindowdays   = 'SecretExpiryWindowDays'
  gueststaledays           = 'GuestStaleDays'
  azuresubscriptionid      = 'AzureSubscriptionId'
  name                     = 'Name'
}

$script:GateConfigCache   = $null
$script:GateConfigWarned  = $false

function Get-GateConfigPath {
  <# .SYNOPSIS  Location of the optional user config. ENTRAGATE_CONFIG overrides it. #>
  if ($env:ENTRAGATE_CONFIG) { return $env:ENTRAGATE_CONFIG }
  return (Join-Path $HOME '.entragate/config.json')
}

function ConvertTo-GateConfigTable {
  <#
  .SYNOPSIS  Normalize one JSON config block to a hashtable of known settings.
  .DESCRIPTION
    Unknown keys are dropped rather than passed through, so a typo cannot silently
    become a setting that nothing reads. Pure — no file or Graph access.
  #>
  param($Block)
  $out = @{}
  if (-not $Block) { return $out }
  foreach ($prop in $Block.PSObject.Properties) {
    $canonical = $script:GateConfigKeyMap[$prop.Name.ToLowerInvariant()]
    if ($canonical) { $out[$canonical] = $prop.Value }
  }
  return $out
}

function Merge-GateConfig {
  <#
  .SYNOPSIS  Overlay config layers; later layers win. Pure and unit-testable.
  .PARAMETER Layer  Ordered hashtables, lowest precedence first.
  #>
  param([hashtable[]]$Layer)
  $merged = @{}
  foreach ($l in $Layer) {
    if (-not $l) { continue }
    foreach ($k in $l.Keys) {
      if ($null -ne $l[$k] -and '' -ne $l[$k]) { $merged[$k] = $l[$k] }
    }
  }
  return $merged
}

function Select-GateTenantConfigKey {
  <#
  .SYNOPSIS  Which "tenants" key applies to this tenant, or $null.
  .DESCRIPTION
    Matches the tenant GUID or any domain, case-insensitively, so one config can be
    keyed however the operator thinks about the customer. Pure.
  #>
  param(
    [string[]] $Keys,
    [string]   $TenantId,
    [string]   $Account,
    [string[]] $Domains
  )
  if (-not $Keys) { return $null }
  $candidates = @()
  if ($TenantId) { $candidates += $TenantId }
  if ($Account -and $Account -match '@') { $candidates += ($Account -split '@')[-1] }
  if ($Domains) { $candidates += $Domains }

  foreach ($cand in $candidates) {
    foreach ($k in $Keys) {
      if ($k -ieq $cand) { return $k }
    }
  }
  return $null
}

function Import-GateConfigFile {
  <# .SYNOPSIS  Parse the config file once per session. Returns $null when absent/invalid. #>
  param([string]$Path = (Get-GateConfigPath))

  if ($null -ne $script:GateConfigCache) { return $script:GateConfigCache }
  if (-not (Test-Path -LiteralPath $Path)) { return $null }
  try {
    $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
    $script:GateConfigCache = $raw | ConvertFrom-Json -ErrorAction Stop
    return $script:GateConfigCache
  } catch {
    if (-not $script:GateConfigWarned) {
      Write-Cyber "Ignoring unreadable config '$Path': $($_.Exception.Message)" 'WARN' 'Yellow'
      $script:GateConfigWarned = $true
    }
    return $null
  }
}

function Get-GateConfig {
  <#
  .SYNOPSIS  Effective settings for a tenant: module defaults + user config overrides.
  .EXAMPLE
    $cfg = Get-GateConfig -TenantId (Get-MgContext).TenantId
    $cfg.BreakGlassPrefix
  #>
  param(
    [string]   $TenantId,
    [string]   $Account,
    [string[]] $Domains,
    [string]   $Path = (Get-GateConfigPath)
  )

  $layers = @([hashtable]$script:GateConfigDefaults)

  $file = Import-GateConfigFile -Path $Path
  if ($file) {
    $layers += ConvertTo-GateConfigTable $file.default
    if ($file.tenants) {
      $key = Select-GateTenantConfigKey -Keys @($file.tenants.PSObject.Properties.Name) `
               -TenantId $TenantId -Account $Account -Domains $Domains
      if ($key) {
        Write-Verbose "EntraGate: applying tenant config '$key'"
        $layers += ConvertTo-GateConfigTable $file.tenants.$key
      }
    }
  }

  return [pscustomobject](Merge-GateConfig -Layer $layers)
}
