<#
.SYNOPSIS
  Map Azure RBAC role assignments in use across selected Management Groups
  and Subscriptions, recursively.

.DESCRIPTION
  Starting from a Tenant Root Group, Management Group, or Subscription
  selected interactively, this script enumerates Azure role assignments
  and exports two CSVs:
    - role_assignments.csv : one row per assignment, with principal
                             (User/Group/ServicePrincipal resolved to a
                             friendly name), role, scope type, resource
                             name and type, resource group, subscription,
                             and tags.
    - roles_in_use.csv     : one row per unique role definition assigned
                             anywhere in scope, with assignment count,
                             scope-types used, and the role's Actions /
                             DataActions / NotActions / NotDataActions.

  Use -Recurse to traverse all child Management Groups and their
  subscriptions from the chosen scope.

.PARAMETER TenantId
  (Optional) Tenant ID or verified domain to authenticate against.

.PARAMETER ExportPath
  (Optional) Directory for CSV/JSON output (will be created). Default: .\output

.PARAMETER IncludeClassicAdmins
  Include Classic Administrators in the export.

.PARAMETER AutoUpdateModules
  Attempt to auto-update Az modules if installed version is below minimum.

.PARAMETER OutputJson
  In addition to CSV, also write JSON files.

.PARAMETER NoLog
  Disable file logging (PowerShell transcript).

.PARAMETER Recurse
  When set, and a Tenant Root Group / Management Group is selected, recursively
  traverse all child MGs and their subscriptions.

.NOTES
  Name       : Export-AzureRbacAssignments.ps1
  Project    : EntraGate
  Repository : https://github.com/maskovli/entragate
  Author     : Marius A. Skovli
  Created    : 2025-12-05
  Modified   : 2026-06-05
  Version    : 1.0.0
  Requires   : PowerShell 7.2+, Az.Accounts 2.15.0+, Az.Resources 6.17.0+
  License    : MIT (see LICENSE)

  Requires PowerShell 7+ and the Az modules: Az.Accounts, Az.Resources.
  First time:
    Install-Module Az -Scope CurrentUser -Force

  Author: Marius A. Skovli - Spirhed Group - https://spirhed.com
  Date:   05.12.2025
#>

[CmdletBinding()]
param(
  [string]$TenantId,
  [string]$ExportPath = ".\output",
  [switch]$IncludeClassicAdmins,
  [switch]$AutoUpdateModules,
  [switch]$OutputJson,
  [switch]$NoLog,
  [switch]$Recurse
)

$ErrorActionPreference = 'Stop'
Write-Host "`n=== Export-AzureRbacAssignments ===" -ForegroundColor Cyan

# --- 0) Paths & logging -------------------------------------------------------
if (-not (Test-Path $ExportPath)) { New-Item -ItemType Directory -Path $ExportPath | Out-Null }
$rolesCsv   = Join-Path $ExportPath 'roles_in_use.csv'
$assignCsv  = Join-Path $ExportPath 'role_assignments.csv'
$rolesJson  = Join-Path $ExportPath 'roles_in_use.json'
$assignJson = Join-Path $ExportPath 'role_assignments.json'
$logPath    = Join-Path $ExportPath 'export-azurerbacassignments.log'
if (-not $NoLog) { try { Start-Transcript -Path $logPath -Append -ErrorAction Stop | Out-Null } catch { Write-Host "Warning: could not start transcript log ($logPath)." -ForegroundColor Yellow } }

# --- 1) Modules ---------------------------------------------------------------
$RequiredModules = @(
  @{ Name="Az.Accounts";  MinVersion="2.15.0" },
  @{ Name="Az.Resources"; MinVersion="6.17.0" }
)
foreach ($m in $RequiredModules) {
  $installed = Get-Module -ListAvailable -Name $m.Name | Sort-Object Version -Descending | Select-Object -First 1
  if (-not $installed) { Write-Host ("Installing {0}..." -f $m.Name) -ForegroundColor Yellow; Install-Module -Name $m.Name -Scope CurrentUser -Force }
  elseif ([version]$installed.Version -lt [version]$m.MinVersion) {
    Write-Host ("Module {0} is {1}, recommended >= {2}." -f $m.Name, $installed.Version, $m.MinVersion) -ForegroundColor Yellow
    if ($AutoUpdateModules) { try { Update-Module -Name $m.Name -Force -ErrorAction Stop } catch { Write-Host "Warning: could not update $($m.Name)." -ForegroundColor Yellow } }
    else { Write-Host "Tip: Run 'Update-Module $($m.Name) -Force' to update." -ForegroundColor Yellow }
  }
  Import-Module $m.Name -ErrorAction Stop
}

# --- 2) Sign-in / session reuse ----------------------------------------------
$ctx = Get-AzContext -ErrorAction SilentlyContinue
$needLogin = $true
if ($ctx -and $ctx.Account) {
  Write-Host "Existing Azure context:" -ForegroundColor Cyan
  Write-Host ("  Account : {0}" -f $ctx.Account)
  Write-Host ("  Tenant  : {0}" -f $ctx.Tenant.Id)
  if ($TenantId -and ($TenantId -ne $ctx.Tenant.Id)) { Write-Host ("Note: Requested tenant '{0}' differs from current '{1}'" -f $TenantId, $ctx.Tenant.Id) -ForegroundColor Yellow }
  $ans = Read-Host "Use this session? [Y]es / [S]witch account"
  if ([string]::IsNullOrWhiteSpace($ans) -or $ans -match '^(y|yes)$') {
    $needLogin = $false
    if ($TenantId -and ($TenantId -ne $ctx.Tenant.Id)) {
      Write-Host "Switching tenant (without new sign-in if possible)..." -ForegroundColor Yellow
      try { Set-AzContext -Tenant $TenantId -ErrorAction Stop | Out-Null }
      catch { Connect-AzAccount -Tenant $TenantId -AccountId $ctx.Account -Force | Out-Null }
    }
  }
}
if ($needLogin) { if ($TenantId) { Connect-AzAccount -Tenant $TenantId | Out-Null } else { Connect-AzAccount | Out-Null } }
$ctx = Get-AzContext
Write-Host ("Signed in as: {0} (Tenant {1})" -f $ctx.Account, $ctx.Tenant.Id) -ForegroundColor Green

# --- 3) Locate Tenant Root Group ---------------------------------------------
Write-Host "`nLocating Tenant Root Group..." -ForegroundColor Cyan
$rootMg = $null
try { $rootMg = Get-AzManagementGroup -GroupName $ctx.Tenant.Id -Expand -ErrorAction Stop }
catch {
  try { $allTop = Get-AzManagementGroup -Expand -ErrorAction Stop; $rootMg = $allTop | Where-Object { $_.DisplayName -eq "Tenant Root Group" } | Select-Object -First 1 }
  catch { Write-Host "Warning: could not enumerate Management Groups." -ForegroundColor Yellow }
}
if (-not $rootMg) { throw "Could not find Tenant Root Group. Check MG access." }
Write-Host ("Root MG: {0} ({1})" -f $rootMg.DisplayName, $rootMg.Name) -ForegroundColor Cyan

# --- 4) Interactive scope menu ------------------------------------------------
Write-Host "`nSelect the scope to collect role assignments from:" -ForegroundColor Cyan
$subsAll = @(); try { $subsAll = Get-AzSubscription -TenantId $ctx.Tenant.Id | Sort-Object Name } catch { Write-Host "Warning: could not list subscriptions." -ForegroundColor Yellow }
$mgListForMenu = @()
try { $mgListForMenu = Get-AzManagementGroup -GroupName $rootMg.Name -Expand -Recurse -ErrorAction Stop }
catch { Write-Host "Warning: could not enumerate the entire MG tree, showing root only." -ForegroundColor Yellow; $mgListForMenu = @($rootMg) }
$mgListForMenu = @($rootMg) + ($mgListForMenu | Where-Object { $_.Name -ne $rootMg.Name })
$mgListForMenu = $mgListForMenu | Sort-Object DisplayName, Name | Select-Object -Unique Name, DisplayName

$choices = @()
Write-Host "TRG: Tenant Root Group" -ForegroundColor Yellow
$choices += [pscustomobject]@{ Key="TRG"; Type="ManagementGroup"; Name=$rootMg.Name; Label=$rootMg.DisplayName }
$idx = 1
foreach ($mg in $mgListForMenu) { $key = "MG$idx"; Write-Host ("{0}: {1} ({2})" -f $key, $mg.DisplayName, $mg.Name); $choices += [pscustomobject]@{ Key=$key; Type="ManagementGroup"; Name=$mg.Name; Label=$mg.DisplayName }; $idx++ }
$idx = 1
foreach ($s in $subsAll) { $key = "S$idx"; Write-Host ("{0}: {1}" -f $key, $s.Name); $choices += [pscustomobject]@{ Key=$key; Type="Subscription"; Name=$s.Id; Label=$s.Name }; $idx++ }

$sel = Read-Host "`nSelect scopes (e.g. TRG, MG2, S1, comma-separated). Empty = TRG"
$scopeSelection = if ([string]::IsNullOrWhiteSpace($sel)) { @("TRG") } else { $sel.Split(',') | ForEach-Object { $_.Trim().ToUpper() } }
$selectedMenuItems = $choices | Where-Object { $scopeSelection -contains $_.Key }
if (-not $selectedMenuItems) { Write-Host "No valid selection. Falling back to TRG." -ForegroundColor Yellow; $selectedMenuItems = $choices | Where-Object { $_.Key -eq "TRG" } }

# --- Recurse helpers ---------------------------------------------------------
function Get-DescendantMGs {
  param([string]$MgName)
  $queue = New-Object System.Collections.ArrayList; [void]$queue.Add($MgName)
  $seen = @{}; $result=@()
  while ($queue.Count -gt 0) {
    $name = $queue[0]; $null = $queue.RemoveAt(0)
    if ($seen.ContainsKey($name)) { continue }
    $seen[$name] = $true
    try {
      $mg = Get-AzManagementGroup -GroupName $name -Expand -ErrorAction Stop
      if ($mg) { $result += $mg }
      foreach ($c in ($mg.Children | Where-Object { $_.Type -like "*managementGroups*" })) { [void]$queue.Add($c.Name) }
    } catch { Write-Host ("Warning: could not expand MG {0}: {1}" -f $name, $_.Exception.Message) -ForegroundColor Yellow }
  }
  return ($result | Sort-Object Name | Select-Object -Unique Name, DisplayName)
}
function Get-SubscriptionsUnderMGs {
  param([object[]]$MgEntries)
  $subSet = @{}
  foreach ($mg in $MgEntries) {
    try {
      $subs = Get-AzManagementGroupSubscription -GroupName $mg.Name -ErrorAction Stop
      foreach ($s in $subs) { if (-not $subSet.ContainsKey($s.Id)) { $subSet[$s.Id] = $s } }
    } catch { }
  }
  return $subSet.GetEnumerator() | ForEach-Object { $_.Value }
}

# Final working set
$finalMGs=@(); $finalSubs=@()
foreach ($itm in $selectedMenuItems) {
  if ($itm.Type -eq "ManagementGroup") {
    if ($Recurse) {
      Write-Host ("Recursive traversal from MG: {0}" -f $itm.Label) -ForegroundColor Cyan
      $allMgsUnder = Get-DescendantMGs -MgName $itm.Name
      $finalMGs += $allMgsUnder
      $finalSubs += Get-SubscriptionsUnderMGs -MgEntries $allMgsUnder
    } else { $finalMGs += [pscustomobject]@{ Name=$itm.Name; DisplayName=$itm.Label } }
  } else { $finalSubs += [pscustomobject]@{ Id=$itm.Name; Name=$itm.Label } }
}
$finalMGs  = $finalMGs  | Sort-Object Name | Select-Object -Unique Name, DisplayName
$finalSubs = $finalSubs | Sort-Object Id   | Select-Object -Unique Id, Name
if ((-not $finalMGs) -and (-not $finalSubs)) { $finalMGs = @([pscustomobject]@{ Name=$rootMg.Name; DisplayName=$rootMg.DisplayName }) }

# --- 5) Fetch role assignments -----------------------------------------------
$allAssignments = @()
$raParams = @{}; if ($IncludeClassicAdmins) { $raParams['IncludeClassicAdministrators'] = $true }
foreach ($mg in $finalMGs) {
  $scope = "/providers/Microsoft.Management/managementGroups/$($mg.Name)"
  Write-Host ("Fetching MG: {0}" -f $mg.DisplayName) -ForegroundColor Cyan
  try { $allAssignments += Get-AzRoleAssignment -Scope $scope @raParams -ErrorAction Stop }
  catch { Write-Host ("Warning: could not fetch MG {0}: {1}" -f $mg.DisplayName, $_.Exception.Message) -ForegroundColor Yellow }
}
foreach ($sub in $finalSubs) {
  Write-Host ("Fetching Subscription: {0}" -f $sub.Name) -ForegroundColor Cyan
  try { Set-AzContext -SubscriptionId $sub.Id -Tenant $ctx.Tenant.Id | Out-Null; $allAssignments += Get-AzRoleAssignment @raParams -ErrorAction Stop }
  catch { Write-Host ("Warning: could not fetch Sub {0}: {1}" -f $sub.Name, $_.Exception.Message) -ForegroundColor Yellow }
}

# --- 6) Caches & helpers (principal + scope details) -------------------------
$principalCache = @{}
function Resolve-Principal {
  param([string]$ObjectId,[string]$ObjectType,[string]$SignInName,[string]$DisplayName)
  if ([string]::IsNullOrWhiteSpace($ObjectId)) { return @{ FriendlyName=$DisplayName; PrincipalName=$SignInName } }
  if ($principalCache.ContainsKey($ObjectId)) { return $principalCache[$ObjectId] }
  $result = @{ FriendlyName=$DisplayName; PrincipalName=$SignInName }
  try {
    switch ($ObjectType) {
      'User' { $u = Get-AzADUser -ObjectId $ObjectId -ErrorAction Stop; $result.FriendlyName = $u.DisplayName; if ($u.UserPrincipalName) { $result.PrincipalName = $u.UserPrincipalName } }
      'Group' { $g = Get-AzADGroup -ObjectId $ObjectId -ErrorAction Stop; $result.FriendlyName = $g.DisplayName; if (-not $result.PrincipalName) { $result.PrincipalName = $g.DisplayName } }
      'ServicePrincipal' { $sp = Get-AzADServicePrincipal -ObjectId $ObjectId -ErrorAction Stop; $result.FriendlyName = $sp.AppDisplayName; if (-not $result.PrincipalName) { $result.PrincipalName = ($sp.ServicePrincipalNames | Select-Object -First 1) } }
      default { try { $obj = Get-AzADObject -ObjectId $ObjectId -ErrorAction Stop; if ($obj.DisplayName) { $result.FriendlyName = $obj.DisplayName }; if (-not $result.PrincipalName) { $result.PrincipalName = $obj.AdditionalProperties.userPrincipalName } } catch { } }
    }
  } catch { }
  $principalCache[$ObjectId] = $result; return $result
}

function Get-ScopeType { param([string]$Scope)
  if ($Scope -match "/providers/Microsoft.Management/managementGroups/") { "ManagementGroup" }
  elseif ($Scope -match "^/subscriptions/[^/]+$") { "Subscription" }
  elseif ($Scope -match "^/subscriptions/[^/]+/resourceGroups/[^/]+$") { "ResourceGroup" }
  else { "Resource" }
}

# Sub id -> name map (for fast lookup)
$subNameMap = @{}; foreach ($s in $subsAll) { $subNameMap[$s.Id] = $s.Name }

# Scope cache: details per scope (name, type, rg, sub, tags)
$scopeCache = @{}
function Format-Tags { param($TagHash) if (-not $TagHash) { return "" } ($TagHash.GetEnumerator() | ForEach-Object { "{0}={1}" -f $_.Key, $_.Value }) -join '; ' }

function Resolve-ScopeDetails {
  param([string]$Scope)
  if ($scopeCache.ContainsKey($Scope)) { return $scopeCache[$Scope] }

  $stype = Get-ScopeType -Scope $Scope
  $det = @{
    ResourceName      = $null
    ResourceType      = $null
    ResourceGroup     = $null
    SubscriptionId    = $null
    SubscriptionName  = $null
    Tags              = ""
  }

  try {
    if ($stype -eq "ManagementGroup") {
      $mgName = ($Scope -split "/")[-1]
      $det.ResourceName = $mgName
      $det.ResourceType = "Microsoft.Management/managementGroups"
    }
    elseif ($stype -eq "Subscription") {
      if ($Scope -match "^/subscriptions/([^/]+)$") { $det.SubscriptionId = $Matches[1] }
      $det.SubscriptionName = $subNameMap[$det.SubscriptionId]
      $det.ResourceName = $det.SubscriptionId
      $det.ResourceType = "Microsoft.Resources/subscriptions"
    }
    elseif ($stype -eq "ResourceGroup") {
      if ($Scope -match "^/subscriptions/([^/]+)/resourceGroups/([^/]+)$") {
        $det.SubscriptionId = $Matches[1]; $det.ResourceGroup = $Matches[2]; $det.SubscriptionName = $subNameMap[$det.SubscriptionId]
        try {
          Set-AzContext -SubscriptionId $det.SubscriptionId -Tenant $ctx.Tenant.Id | Out-Null
          $rg = Get-AzResourceGroup -Name $det.ResourceGroup -ErrorAction Stop
          $det.ResourceName = $rg.ResourceGroupName
          $det.ResourceType = "Microsoft.Resources/resourceGroups"
          $det.Tags = Format-Tags $rg.Tags
        } catch { $det.ResourceName = $det.ResourceGroup; $det.ResourceType = "Microsoft.Resources/resourceGroups" }
      }
    }
    else {
      # Resource
      if ($Scope -match "^/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/.+$") {
        $det.SubscriptionId = $Matches[1]; $det.ResourceGroup = $Matches[2]; $det.SubscriptionName = $subNameMap[$det.SubscriptionId]
      }
      try {
        if ($det.SubscriptionId) { Set-AzContext -SubscriptionId $det.SubscriptionId -Tenant $ctx.Tenant.Id | Out-Null }
        $res = Get-AzResource -ResourceId $Scope -ErrorAction Stop
        $det.ResourceName = $res.Name
        $det.ResourceType = $res.ResourceType
        if (-not $det.ResourceGroup) { $det.ResourceGroup = $res.ResourceGroupName }
        $det.Tags = Format-Tags $res.Tags
      } catch {
        # Fallback when Get-AzResource cannot resolve (child resources etc.)
        $parts = $Scope -split "/"
        $det.ResourceName = $parts[-1]
        $det.ResourceType = ($parts[6..($parts.Length-2)] -join "/") # providers/<ns>/<type>/...
      }
    }
  } catch { }

  $scopeCache[$Scope] = $det
  return $det
}

# --- 7) Normalize assignments (with FriendlyName + resource columns) ---------
$assignOut = $allAssignments | ForEach-Object {
  $resolved = Resolve-Principal -ObjectId $_.ObjectId -ObjectType $_.ObjectType -SignInName $_.SignInName -DisplayName $_.DisplayName
  $sd = Resolve-ScopeDetails -Scope $_.Scope
  [pscustomobject]@{
    FriendlyName      = $resolved.FriendlyName
    PrincipalName     = $resolved.PrincipalName
    PrincipalId       = $_.ObjectId
    PrincipalType     = $_.ObjectType
    RoleName          = $_.RoleDefinitionName
    RoleDefinitionId  = $_.RoleDefinitionId
    Scope             = $_.Scope
    ScopeType         = Get-ScopeType -Scope $_.Scope
    ResourceName      = $sd.ResourceName
    ResourceType      = $sd.ResourceType
    ResourceGroup     = $sd.ResourceGroup
    SubscriptionId    = $sd.SubscriptionId
    SubscriptionName  = $sd.SubscriptionName
    Tags              = $sd.Tags
  }
}

# --- 8) Role definitions (incl. custom per subscription) ---------------------
Write-Host "`nFetching role definitions..." -ForegroundColor Cyan
$roleDefs = @{}
foreach ($sub in $subsAll) {
  try {
    Set-AzContext -SubscriptionId $sub.Id -Tenant $ctx.Tenant.Id | Out-Null
    Get-AzRoleDefinition | ForEach-Object { if (-not $roleDefs.ContainsKey($_.Id)) { $roleDefs[$_.Id] = $_ } }
  } catch { Write-Host ("Warning: could not fetch role definitions for {0}" -f $sub.Name) -ForegroundColor Yellow }
}
try { Get-AzRoleDefinition | ForEach-Object { if (-not $roleDefs.ContainsKey($_.Id)) { $roleDefs[$_.Id] = $_ } } } catch { }

# --- 9) Aggregate by role ----------------------------------------------------
$rolesOut = @()
$grpByRole = $assignOut | Group-Object RoleDefinitionId
foreach ($g in $grpByRole) {
  $rid = $g.Name; $def = $roleDefs[$rid]
  $actions=@(); $dataActions=@(); $notActions=@(); $notDataActions=@()
  if ($def) {
    $actions        = $def.Actions        | Sort-Object -Unique
    $dataActions    = $def.DataActions    | Sort-Object -Unique
    $notActions     = $def.NotActions     | Sort-Object -Unique
    $notDataActions = $def.NotDataActions | Sort-Object -Unique
  } else { Write-Host ("Warning: role definition not found for {0}" -f $rid) -ForegroundColor Yellow }
  $scopesUsed = $g.Group | Select-Object -ExpandProperty Scope -Unique
  $scopeTypes = $g.Group | Select-Object -ExpandProperty ScopeType -Unique

  $rolesOut += [pscustomobject]@{
    RoleName         = $def?.RoleName ?? ($g.Group | Select-Object -First 1).RoleName
    RoleDefinitionId = $rid
    IsCustom         = $def?.IsCustom
    Assignments      = $g.Count
    ScopesCount      = $scopesUsed.Count
    ScopeTypesUsed   = ($scopeTypes -join '; ')
    ExampleScopes    = ($scopesUsed | Select-Object -First 5) -join '; '
    Actions          = ($actions -join '; ')
    DataActions      = ($dataActions -join '; ')
    NotActions       = ($notActions -join '; ')
    NotDataActions   = ($notDataActions -join '; ')
  }
}

# --- 10) Export --------------------------------------------------------------
$assignOut | Sort-Object ScopeType, RoleName, FriendlyName, PrincipalName | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $assignCsv
$rolesOut  | Sort-Object -Property @{Expression="Assignments";Descending=$true} | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $rolesCsv
if ($OutputJson) {
  $assignOut | ConvertTo-Json -Depth 8 | Out-File -FilePath $assignJson -Encoding UTF8
  $rolesOut  | ConvertTo-Json -Depth 6 | Out-File -FilePath $rolesJson  -Encoding UTF8
}

Write-Host "`nDone." -ForegroundColor Green
Write-Host ("  Unique roles: {0}" -f ($rolesOut.Count))
Write-Host ("  Assignments:  {0}" -f ($assignOut.Count))
Write-Host ("  Export path:  {0}" -f (Resolve-Path $ExportPath))
Write-Host ("    - {0}" -f $rolesCsv)
Write-Host ("    - {0}" -f $assignCsv)
if ($OutputJson) { Write-Host ("    - {0}" -f $rolesJson); Write-Host ("    - {0}" -f $assignJson) }
if (-not $NoLog) { try { Stop-Transcript | Out-Null } catch { } }
