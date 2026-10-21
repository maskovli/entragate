#Requires -Version 7.2

# ── EntraGate · Module Loader ──────────────────────────────────────
# Dot-source Private (internal) functions first, then Public (exported).
# File naming convention:  Auth.ps1, UI.ps1, etc.
# Each .ps1 file should define one or more functions.

# ── Graph dependency alignment ─────────────────────────────────────
# Microsoft.Graph workload modules pin Microsoft.Graph.Authentication to an
# exact version. With minimum-version constraints in the manifest, a machine
# with skewed Graph installs (e.g. Authentication 2.37.0 but Users only up to
# 2.34.0) resolves Authentication to the newest copy, and the workload import
# then fails with "Assembly with same name is already loaded". The Graph
# modules are therefore not in RequiredModules; the loader resolves a version
# that all of them share and pins every import to it.
#
# Only Microsoft.Graph.Authentication is imported at load time. It carries
# Connect-MgGraph / Invoke-MgGraphRequest, which is all the dashboard and the
# shared Graph helpers need. The four workload modules are heavy (importing
# all five costs ~7s on an M-series Mac, over 4s of it Identity.Governance
# alone) and each is only needed inside one feature, so they are imported on
# first use by Import-GateGraphModule. That keeps `gate` startup at ~1.5s.

$script:GateGraphAuthModule = 'Microsoft.Graph.Authentication'

# Workload module -> the features that need it. Used for the "install this" hint.
$script:GateGraphWorkloads = [ordered]@{
  'Microsoft.Graph.Identity.Governance' = 'PIM activation (groups)'
  'Microsoft.Graph.Users'               = 'user provisioning (New-GateUser, Copy-GateUser)'
  'Microsoft.Graph.Users.Actions'       = 'license assignment'
  'Microsoft.Graph.Groups'              = 'group membership'
}

$script:GateGraphMinVersion = [version]'2.15.0'

# Resolved once at load; every later workload import is pinned to this.
$script:GateGraphVersion = $null

# Names of workload modules already imported this session (memoization).
$script:GateGraphImported = [System.Collections.Generic.HashSet[string]]::new(
  [System.StringComparer]::OrdinalIgnoreCase)

function Resolve-GateGraphVersion {
  <#
  .SYNOPSIS
    Pick the Graph SDK version to pin every import to.
  .DESCRIPTION
    Preference order:
      1. A Graph module already loaded in this session — its assemblies cannot be
         unloaded, so we must align to it or fail with a clear message.
      2. The highest version that Authentication AND every *installed* workload
         module share, so a later lazy import cannot hit the "assembly already
         loaded" wall.
      3. The highest installed Authentication version, when no workload module is
         installed at all (dashboard-only use still works).
    Workload modules that are missing, or missing at the chosen version, are not
    fatal here — Import-GateGraphModule reports them when a feature needs them.
  .OUTPUTS
    [pscustomobject] @{ Version; Aligned; Skew }
      Version = version to pin, Aligned = workload names available at it,
      Skew    = workload names installed but NOT available at it.
  #>
  [CmdletBinding()]
  param(
    [string]   $AuthModule   = $script:GateGraphAuthModule,
    [string[]] $WorkloadNames = @($script:GateGraphWorkloads.Keys),
    [version]  $MinVersion   = $script:GateGraphMinVersion,
    # Injectable for tests: should return objects with Name + Version.
    [scriptblock] $AvailableProvider,
    [scriptblock] $LoadedProvider
  )

  $allNames = @($AuthModule) + @($WorkloadNames)

  $available = if ($AvailableProvider) { & $AvailableProvider $allNames }
               else { Get-Module -ListAvailable -Name $allNames }
  $loaded    = if ($LoadedProvider) { & $LoadedProvider $allNames }
               else { Get-Module -Name $allNames }

  # version list per module name, filtered to >= MinVersion
  $byName = @{}
  foreach ($n in $allNames) { $byName[$n] = @() }
  foreach ($m in @($available)) {
    if ([version]$m.Version -lt $MinVersion) { continue }
    if ($byName.ContainsKey($m.Name)) { $byName[$m.Name] += [version]$m.Version }
  }
  foreach ($n in $allNames) { $byName[$n] = @($byName[$n] | Sort-Object -Unique) }

  if ($byName[$AuthModule].Count -eq 0) {
    throw ("EntraGate requires $AuthModule $MinVersion or newer.`n" +
           "Install it with:  Install-Module $AuthModule -Scope CurrentUser -MinimumVersion $MinVersion")
  }

  # (1) Align to whatever is already loaded — those assemblies are locked in.
  $loadedVersions = @(@($loaded).Version | Sort-Object -Unique)
  if ($loadedVersions.Count -gt 1) {
    $list = (@($loaded) | ForEach-Object { "$($_.Name) $($_.Version)" }) -join ', '
    throw ("EntraGate: Microsoft.Graph modules are already loaded at mixed versions ($list). " +
           'Start a fresh PowerShell session and import EntraGate first.')
  }
  if ($loadedVersions.Count -eq 1) {
    $target = [version]$loadedVersions[0]
    if ($byName[$AuthModule] -notcontains $target) {
      throw ("EntraGate: $AuthModule is loaded at $target, which is below the required " +
             "minimum $MinVersion. Start a fresh PowerShell session.")
    }
  }
  else {
    # (2) Highest version shared by Authentication and every installed workload.
    $installedWorkloads = @($WorkloadNames | Where-Object { $byName[$_].Count -gt 0 })
    $common = @($byName[$AuthModule])
    foreach ($n in $installedWorkloads) {
      $common = @($common | Where-Object { $byName[$n] -contains $_ })
    }
    # (3) No shared version (skewed install) — pin to newest Authentication and
    #     let Import-GateGraphModule explain the skew per feature.
    $target = if ($common.Count -gt 0) { @($common | Sort-Object -Descending)[0] }
              else { @($byName[$AuthModule] | Sort-Object -Descending)[0] }
  }

  $aligned = @($WorkloadNames | Where-Object { $byName[$_] -contains $target })
  $skew    = @($WorkloadNames | Where-Object { $byName[$_].Count -gt 0 -and $byName[$_] -notcontains $target })

  [pscustomobject]@{ Version = $target; Aligned = $aligned; Skew = $skew }
}

function Import-GateGraphModule {
  <#
  .SYNOPSIS
    Import a Microsoft.Graph workload module on first use, pinned to the resolved version.
  .DESCRIPTION
    Called at the top of the features that need workload cmdlets. Memoized, so the
    cost is paid once per session and only when the feature is actually opened.
    Throws an actionable install command when the module is missing or version-skewed.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string[]]$Name)

  foreach ($n in $Name) {
    if ($script:GateGraphImported.Contains($n)) { continue }

    $version = $script:GateGraphVersion
    $already = Get-Module -Name $n
    if ($already) {
      if ($already.Version -ne $version) {
        throw ("EntraGate: $n is loaded at $($already.Version) but EntraGate is pinned to $version. " +
               'Start a fresh PowerShell session.')
      }
      [void]$script:GateGraphImported.Add($n)
      continue
    }

    $have = @(Get-Module -ListAvailable -Name $n | Where-Object { [version]$_.Version -eq $version })
    if ($have.Count -eq 0) {
      $need = $script:GateGraphWorkloads[$n]
      $what = if ($need) { " — needed for $need" } else { '' }
      throw ("EntraGate: $n $version is not installed$what.`n" +
             "Install the matching version with:`n" +
             "  Install-Module $n -RequiredVersion $version -Scope CurrentUser`n" +
             'The version must match the rest of the Graph SDK exactly; workload modules pin ' +
             "$script:GateGraphAuthModule to one version.")
    }

    Write-Verbose "EntraGate: importing $n $version (lazy)"
    # -Global so a later direct Graph cmdlet call cannot auto-load a different version.
    Import-Module -Name $n -RequiredVersion $version -Global -ErrorAction Stop
    [void]$script:GateGraphImported.Add($n)
  }
}

# ── Resolve + import the auth module (everything else is lazy) ─────
$script:GateGraphResolution = Resolve-GateGraphVersion
$script:GateGraphVersion    = $script:GateGraphResolution.Version

Import-Module -Name $script:GateGraphAuthModule -RequiredVersion $script:GateGraphVersion -Global -ErrorAction Stop
[void]$script:GateGraphImported.Add($script:GateGraphAuthModule)

if (@($script:GateGraphResolution.Skew).Count -gt 0) {
  Write-Verbose ("EntraGate: Graph SDK pinned to $script:GateGraphVersion; these workload modules are " +
                 "installed at other versions only and will error if their feature is used: " +
                 ($script:GateGraphResolution.Skew -join ', '))
}

# ── Load module source ─────────────────────────────────────────────
$Private = @(Get-ChildItem -Path "$PSScriptRoot/Private/*.ps1" -ErrorAction SilentlyContinue)
$Public  = @(Get-ChildItem -Path "$PSScriptRoot/Public/*.ps1"  -ErrorAction SilentlyContinue)

foreach ($file in ($Private + $Public)) {
  try {
    . $file.FullName
  } catch {
    Write-Error "EntraGate: Failed to load $($file.FullName): $_"
  }
}

# Aliases. Both must also be listed in AliasesToExport in the manifest, otherwise
# PowerShell cannot discover them for auto-loading and typing the alias in a fresh
# shell fails with "not recognized" before the module ever gets a chance to load.
# Defined in module scope (no -Scope Global) so the manifest exports them properly and
# Remove-Module takes them away again; -Scope Global would leak them past module removal.
Set-Alias -Name 'gate'      -Value 'Start-EntraGate'
Set-Alias -Name 'entragate' -Value 'Start-EntraGate'

# Module-scoped state
$script:GateSession = @{
  GraphConnected   = $false
  AzConnected      = $false
  CachedTenantName = $null
  CachedUserId     = $null
  RoleNames        = $null   # roleDefinitionId → displayName; filled by the dashboard on first use
}
