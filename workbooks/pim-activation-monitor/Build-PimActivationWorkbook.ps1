#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Generates the "PIM Activation Monitor" Azure Monitor workbook (gallery template
  JSON + ARM deployment template) from a single shared KQL base.

.DESCRIPTION
  The workbook gives a tenant-wide view of Privileged Identity Management (PIM)
  activations from the Microsoft Entra AuditLogs table, enriched with country,
  city and coordinates from SigninLogs (IP-based join). Every role is classified
  into one of three lamps:

    Critical  (red)     Control-plane roles: Global Administrator, Privileged Role
                        Administrator, and the other roles that can take over the tenant
    High      (yellow)  Management-plane roles: Security, Exchange, Intune, User
                        Administrator, and so on
    Standard  (green)   Everything else

  The lists are workbook parameters, so each tenant can adapt them without
  editing the template (for Spirhed customers: red = P0, yellow = P1, green = P2/T1).

  Why a generator: Azure Workbooks cannot share KQL between steps, so the same
  base query must be repeated in every step. Keeping the base here once, and
  generating the JSON, keeps the twelve copies identical and reviewable.

  Field mapping was verified against live PIM audit events (Graph
  /auditLogs/directoryAudits, September 2026):
    - The client IP is in AdditionalDetails[key == 'ipaddr'];
      InitiatedBy.user.ipAddress is null for PIM completion events
    - Role  = TargetResources[type == 'Role'].displayName
    - User  = InitiatedBy.user.userPrincipalName (also TargetResources[type == 'User'])
    - Justification, StartTime, ExpirationTime, IsAuthenticatedWithMfa,
      IsActivationRequireApproval, UserAgent live in AdditionalDetails

.PARAMETER OutputDir
  Where to write PimActivationMonitor.workbook.json and azuredeploy.json.
  Default: the script folder.

.EXAMPLE
  ./Build-PimActivationWorkbook.ps1
  Regenerates both output files next to the script.

.NOTES
  Name       : Build-PimActivationWorkbook.ps1
  Project    : EntraGate
  Repository : https://github.com/maskovli/entragate
  Author     : Marius A. Skovli
  Created    : 2026-09-05
  Modified   : 2026-09-05
  Version    : 1.0.0
  Requires   : PowerShell 7.2+
  License    : MIT (see LICENSE)

  Data requirements in the target Log Analytics workspace:
    Entra ID diagnostic settings streaming AuditLogs and SigninLogs.
#>
[CmdletBinding()]
param(
  [string] $OutputDir   = $PSScriptRoot,
  [string] $DisplayName = 'PIM Activation Monitor'
)
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Role classification defaults (editable in the workbook UI, comma-separated)
# ---------------------------------------------------------------------------
$CriticalRolesDefault = @(
  'Global Administrator', 'Privileged Role Administrator', 'Privileged Authentication Administrator',
  'Hybrid Identity Administrator', 'Partner Tier2 Support', 'Partner Tier1 Support',
  'Domain Name Administrator', 'External Identity Provider Administrator',
  'Application Administrator', 'Cloud Application Administrator', 'Conditional Access Administrator',
  'Directory Synchronization Accounts',
  # Azure RBAC (PIM for Azure resources)
  'Owner', 'User Access Administrator', 'Role Based Access Control Administrator'
) -join ', '

$HighRolesDefault = @(
  'Security Administrator', 'Security Operator', 'Authentication Administrator',
  'Authentication Policy Administrator', 'User Administrator', 'Groups Administrator',
  'Helpdesk Administrator', 'Password Administrator', 'Exchange Administrator',
  'SharePoint Administrator', 'Teams Administrator', 'Intune Administrator',
  'Compliance Administrator', 'Identity Governance Administrator',
  'Lifecycle Workflows Administrator', 'Attribute Assignment Administrator',
  'Azure DevOps Administrator', 'Global Reader', 'Directory Writers',
  # Azure RBAC
  'Contributor', 'Key Vault Administrator'
) -join ', '

# ---------------------------------------------------------------------------
# Shared KQL base. Every query step starts with this block.
# {Param} tokens are Azure Workbooks parameter macros, resolved at render time.
# ---------------------------------------------------------------------------
$Base = @'
// ---- PIM Activation Monitor: shared base (generated, do not edit per step) ----
let CriticalRoles = split(tolower(replace_regex(trim(@'\s+', '{CriticalRoles}'), @'\s*,\s*', ',')), ',');
let HighRoles     = split(tolower(replace_regex(trim(@'\s+', '{HighRoles}'),     @'\s*,\s*', ',')), ',');
let HomeCountryParam = toupper(trim(@'\s+', '{HomeCountry}'));
// IP -> geo lookup from sign-in logs (AuditLogs carries no location). Looks back 7 days
// before the selected range so the IP that performed the activation is usually known.
let IpGeo = SigninLogs
| where TimeGenerated between (datetime({TimeRange:start}) - 7d .. datetime({TimeRange:end}))
| where isnotempty(IPAddress) and isnotempty(tostring(LocationDetails.countryOrRegion))
| summarize arg_max(TimeGenerated, LocationDetails) by IPAddress
| project IPAddress,
          Country   = toupper(tostring(LocationDetails.countryOrRegion)),
          City      = tostring(LocationDetails.city),
          Latitude  = toreal(LocationDetails.geoCoordinates.latitude),
          Longitude = toreal(LocationDetails.geoCoordinates.longitude);
let Raw = materialize(AuditLogs
| where TimeGenerated {TimeRange}
| where LoggedByService =~ 'PIM'
| where OperationName =~ 'Add member to role completed (PIM activation)'
| where Result =~ 'success'
| mv-apply R = TargetResources on (
    summarize Role        = take_anyif(tostring(R.displayName), R.type =~ 'Role'),
              RoleId      = take_anyif(tostring(R.id), R.type =~ 'Role'),
              TargetGroup = take_anyif(tostring(R.displayName), R.type =~ 'Group'),
              TargetUser  = take_anyif(tostring(R.userPrincipalName), R.type =~ 'User'))
| mv-apply D = AdditionalDetails on (
    summarize Justification    = take_anyif(tostring(D.value), D.key =~ 'Justification'),
              DetailIp         = take_anyif(tostring(D.value), D.key =~ 'ipaddr'),
              StartTime        = take_anyif(todatetime(D.value), D.key =~ 'StartTime'),
              ExpirationTime   = take_anyif(todatetime(D.value), D.key =~ 'ExpirationTime'),
              MfaAuthenticated = take_anyif(tostring(D.value), D.key =~ 'IsAuthenticatedWithMfa'),
              ApprovalRequired = take_anyif(tostring(D.value), D.key =~ 'IsActivationRequireApproval'),
              UserAgent        = take_anyif(tostring(D.value), D.key =~ 'UserAgent'),
              RequestId        = take_anyif(tostring(D.value), D.key =~ 'RoleAssignmentRequestId'))
| extend User            = tolower(coalesce(tostring(InitiatedBy.user.userPrincipalName), TargetUser))
| extend UserDisplayName = coalesce(tostring(InitiatedBy.user.displayName), User)
| extend IPAddress       = coalesce(DetailIp, tostring(InitiatedBy.user.ipAddress), tostring(InitiatedBy.app.ipAddress))
| extend Scope = case(Category =~ 'RoleManagement',     'Entra role',
                      Category =~ 'GroupManagement',    'Group',
                      Category =~ 'ResourceManagement', 'Azure resource',
                      Category)
| extend Severity = case(set_has_element(CriticalRoles, tolower(Role)) or set_has_element(CriticalRoles, tolower(TargetGroup)), 'Critical',
                         set_has_element(HighRoles,     tolower(Role)) or set_has_element(HighRoles,     tolower(TargetGroup)), 'High',
                         'Standard')
| extend SeverityRank = case(Severity == 'Critical', 0, Severity == 'High', 1, 2)
| extend Role = iff(Scope == 'Group' and isnotempty(TargetGroup), strcat(TargetGroup, ' / ', Role), Role)
| extend DurationHours = round((ExpirationTime - StartTime) / 1h, 1)
| extend MfaAuthenticated = iff(MfaAuthenticated =~ 'True', 'Yes', 'No')
| extend ApprovalRequired = iff(ApprovalRequired =~ 'True', 'Yes', 'No')
| join kind=leftouter IpGeo on IPAddress
| project-away IPAddress1
| extend Country = iff(isempty(Country), 'Unknown', Country));
// Home country: explicit parameter, otherwise the most common country in the range.
let HomeCountry = iff(isnotempty(HomeCountryParam), HomeCountryParam,
    toscalar(Raw | where Country != 'Unknown' | summarize c = count() by Country | top 1 by c | project Country));
let Activations = Raw
| extend HomeCountry = HomeCountry
| extend OutsideHome = Country != 'Unknown' and Country != HomeCountry
| extend OffHours = hourofday(TimeGenerated) < 6 or hourofday(TimeGenerated) >= 18 or dayofweek(TimeGenerated) in (0d, 6d)
| where '*' in ({Severity}) or Severity in ({Severity})
| where '*' in ({Scope})    or Scope    in ({Scope})
| where '*' in ({Users})    or User     in ({Users});
'@

function Q([string] $Body) { $Base.TrimEnd() + "`n" + $Body.Trim() + "`n" }

# ---------------------------------------------------------------------------
# JSON building blocks
# ---------------------------------------------------------------------------
$WorkspaceType = 'microsoft.operationalinsights/workspaces'

function New-TextItem([string] $Name, [string] $Markdown, [string] $CustomWidth) {
  $item = [ordered]@{ type = 1; content = [ordered]@{ json = $Markdown }; name = $Name }
  if ($CustomWidth) { $item.customWidth = $CustomWidth }
  $item
}

function New-QueryItem {
  param(
    [string] $Name, [string] $Title, [string] $Query, [string] $Visualization,
    [int] $Size = 0, [string] $CustomWidth, [hashtable] $Settings = @{},
    [string] $ExportField, [string] $ExportParameter, [switch] $ShowExportToExcel
  )
  $content = [ordered]@{
    version                 = 'KqlItem/1.0'
    query                   = $Query
    size                    = $Size
    title                   = $Title
    timeContext             = [ordered]@{ durationMs = 0 }
    timeContextFromParameter = 'TimeRange'
    queryType               = 0
    resourceType            = $WorkspaceType
    crossComponentResources = @('{Workspace}')
    visualization           = $Visualization
  }
  if ($ShowExportToExcel) { $content.showExportToExcel = $true }
  if ($ExportField) {
    $content.exportFieldName     = $ExportField
    $content.exportParameterName = $ExportParameter
    $content.exportDefaultValue  = '*'
  }
  foreach ($k in $Settings.Keys) { $content[$k] = $Settings[$k] }
  $item = [ordered]@{ type = 3; content = $content; name = $Name }
  if ($CustomWidth) { $item.customWidth = $CustomWidth }
  $item
}

function Threshold([string] $Op, $Value, [string] $Representation, [string] $Text = '{0}{1}') {
  [ordered]@{ operator = $Op; thresholdValue = $Value; representation = $Representation; text = $Text }
}

# Severity lamp: icon per classification (Learn: workbooks grid "Icons to represent status")
$SeverityIconFormatter = [ordered]@{
  columnMatch   = 'Severity'
  formatter     = 18
  formatOptions = [ordered]@{
    thresholdsOptions = 'icons'
    thresholdsGrid    = @(
      (Threshold '==' 'Critical' 'critical'),
      (Threshold '==' 'High'     'warning'),
      (Threshold 'Default' $null 'success')
    )
  }
}

function ColorThresholdFormatter([string] $Column, [array] $Grid) {
  [ordered]@{
    columnMatch   = $Column
    formatter     = 18
    formatOptions = [ordered]@{ thresholdsOptions = 'colors'; thresholdsGrid = $Grid }
  }
}

function BarFormatter([string] $Column, [string] $Palette) {
  [ordered]@{ columnMatch = $Column; formatter = 4; formatOptions = [ordered]@{ palette = $Palette } }
}

function SparklineFormatter([string] $Column, [string] $Palette) {
  [ordered]@{ columnMatch = $Column; formatter = 9; formatOptions = [ordered]@{ min = 0; palette = $Palette } }
}

function Label([string] $Column, [string] $Text) { [ordered]@{ columnId = $Column; label = $Text } }

$SeverityColors = @(
  [ordered]@{ seriesName = 'Critical'; color = 'redBright' },
  [ordered]@{ seriesName = 'High';     color = 'yellow' },
  [ordered]@{ seriesName = 'Standard'; color = 'green' }
)

# ---------------------------------------------------------------------------
# Tiles ("lamps")
# ---------------------------------------------------------------------------
function New-Tile([string] $Name, [string] $Title, [string] $Filter, [string] $Palette, [string] $Aggregation = 'count()') {
  $q = Q @"
let s = Activations $Filter;
s
| summarize Count = $Aggregation
| extend Title = '$Title',
         Trend = toscalar(s
                  | make-series T = $Aggregation default = 0 on TimeGenerated
                    from datetime({TimeRange:start}) to datetime({TimeRange:end}) step {TimeRange:grain}
                  | project T)
| project Title, Count, Trend
"@
  New-QueryItem -Name $Name -Query $q -Visualization 'tiles' -Size 4 -CustomWidth '25' -Settings @{
    tileSettings = [ordered]@{
      titleContent     = [ordered]@{ columnMatch = 'Title'; formatter = 1 }
      leftContent      = [ordered]@{
        columnMatch   = 'Count'; formatter = 12
        formatOptions = [ordered]@{ palette = $Palette }
        numberFormat  = [ordered]@{ unit = 17; options = [ordered]@{ style = 'decimal'; maximumFractionDigits = 0 } }
      }
      secondaryContent = [ordered]@{
        columnMatch = 'Trend'; formatter = 9
        formatOptions = [ordered]@{ min = 0; palette = $Palette }
      }
      showBorder = $true
      size       = 'auto'
    }
  }
}

# ---------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------
function New-Duration([long] $Ms) { [ordered]@{ durationMs = $Ms } }

$Parameters = [ordered]@{
  type    = 9
  content = [ordered]@{
    version    = 'KqlParameterItem/1.0'
    parameters = @(
      [ordered]@{
        id = '8d1c3d6e-4f7a-4b1c-9d2e-0a1b2c3d4e01'; version = 'KqlParameterItem/1.0'
        name = 'Subscription'; type = 6; isRequired = $true
        query = "resources`r`n| where type =~ 'microsoft.operationalinsights/workspaces'`r`n| summarize by subscriptionId`r`n| project value = strcat('/subscriptions/', subscriptionId), label = subscriptionId"
        crossComponentResources = @('value::selected')
        typeSettings = [ordered]@{ additionalResourceOptions = @() }
        queryType = 1; resourceType = 'microsoft.resourcegraph/resources'
      },
      [ordered]@{
        id = '8d1c3d6e-4f7a-4b1c-9d2e-0a1b2c3d4e02'; version = 'KqlParameterItem/1.0'
        name = 'Workspace'; label = 'Log Analytics workspace'; type = 5; isRequired = $true
        query = "resources`r`n| where type =~ 'microsoft.operationalinsights/workspaces'`r`n| project id"
        crossComponentResources = @('{Subscription}')
        typeSettings = [ordered]@{ additionalResourceOptions = @() }
        queryType = 1; resourceType = 'microsoft.resourcegraph/resources'
      },
      [ordered]@{
        id = '8d1c3d6e-4f7a-4b1c-9d2e-0a1b2c3d4e03'; version = 'KqlParameterItem/1.0'
        name = 'TimeRange'; label = 'Time range'; type = 4; isRequired = $true
        value = (New-Duration 2592000000)
        typeSettings = [ordered]@{
          selectableValues = @(
            (New-Duration 3600000), (New-Duration 14400000), (New-Duration 43200000), (New-Duration 86400000),
            (New-Duration 259200000), (New-Duration 604800000), (New-Duration 1209600000),
            (New-Duration 2592000000), (New-Duration 5184000000), (New-Duration 7776000000)
          )
          allowCustom = $true
        }
      },
      [ordered]@{
        id = '8d1c3d6e-4f7a-4b1c-9d2e-0a1b2c3d4e04'; version = 'KqlParameterItem/1.0'
        name = 'Severity'; type = 2; isRequired = $true; multiSelect = $true; quote = "'"; delimiter = ','
        jsonData = '[{"value":"Critical","label":"Critical (red)"},{"value":"High","label":"High (yellow)"},{"value":"Standard","label":"Standard (green)"}]'
        value = @('value::all')
        typeSettings = [ordered]@{ additionalResourceOptions = @('value::all'); selectAllValue = '*'; showDefault = $false }
      },
      [ordered]@{
        id = '8d1c3d6e-4f7a-4b1c-9d2e-0a1b2c3d4e05'; version = 'KqlParameterItem/1.0'
        name = 'Scope'; type = 2; isRequired = $true; multiSelect = $true; quote = "'"; delimiter = ','
        jsonData = '[{"value":"Entra role","label":"Entra roles"},{"value":"Group","label":"PIM for Groups"},{"value":"Azure resource","label":"Azure resources"}]'
        value = @('value::all')
        typeSettings = [ordered]@{ additionalResourceOptions = @('value::all'); selectAllValue = '*'; showDefault = $false }
      },
      [ordered]@{
        id = '8d1c3d6e-4f7a-4b1c-9d2e-0a1b2c3d4e06'; version = 'KqlParameterItem/1.0'
        name = 'Users'; type = 2; isRequired = $true; multiSelect = $true; quote = "'"; delimiter = ','
        query = @"
AuditLogs
| where TimeGenerated {TimeRange}
| where LoggedByService =~ 'PIM' and OperationName =~ 'Add member to role completed (PIM activation)'
| extend User = tolower(tostring(InitiatedBy.user.userPrincipalName))
| where isnotempty(User)
| summarize Count = count() by User
| order by Count desc, User asc
| project Value = User, Label = strcat(User, ' (', Count, ')')
"@
        value = @('value::all')
        typeSettings = [ordered]@{ additionalResourceOptions = @('value::all'); selectAllValue = '*'; showDefault = $false }
        timeContext = [ordered]@{ durationMs = 0 }; timeContextFromParameter = 'TimeRange'
        queryType = 0; resourceType = $WorkspaceType
        crossComponentResources = @('{Workspace}')
      },
      [ordered]@{
        id = '8d1c3d6e-4f7a-4b1c-9d2e-0a1b2c3d4e07'; version = 'KqlParameterItem/1.0'
        name = 'CriticalRoles'; label = 'Critical roles (red)'; type = 1; isRequired = $true
        description = 'Comma-separated role or PIM group names classified as Critical. Case-insensitive.'
        value = $CriticalRolesDefault
      },
      [ordered]@{
        id = '8d1c3d6e-4f7a-4b1c-9d2e-0a1b2c3d4e08'; version = 'KqlParameterItem/1.0'
        name = 'HighRoles'; label = 'High roles (yellow)'; type = 1; isRequired = $true
        description = 'Comma-separated role or PIM group names classified as High. Everything else is Standard (green).'
        value = $HighRolesDefault
      },
      [ordered]@{
        id = '8d1c3d6e-4f7a-4b1c-9d2e-0a1b2c3d4e09'; version = 'KqlParameterItem/1.0'
        name = 'HomeCountry'; label = 'Home country (blank = auto)'; type = 1
        description = 'Two-letter country code, e.g. NO. Blank uses the most common activation country in the selected range.'
        value = ''
      }
    )
    style        = 'pills'
    queryType    = 0
    resourceType = $WorkspaceType
  }
  name = 'parameters'
}

# ---------------------------------------------------------------------------
# Steps
# ---------------------------------------------------------------------------
$Header = New-TextItem 'header' @'
## PIM Activation Monitor
Every successful Privileged Identity Management activation in the selected range, where it came from, and how sensitive the role is.
Lamps: **Critical** (red) = control-plane roles that can take over the tenant, **High** (yellow) = management-plane roles, **Standard** (green) = everything else. Edit the two role lists above to match your tier model.
Location is resolved from sign-in logs by IP address; activations from an IP with no recent sign-in show as *Unknown*. Times are UTC.
'@

$TilesRow1 = @(
  (New-Tile 'tile-total'    'All activations'      ''                                 'blue'),
  (New-Tile 'tile-critical' 'Critical (red)'       "| where Severity == 'Critical'"   'redBright'),
  (New-Tile 'tile-high'     'High (yellow)'        "| where Severity == 'High'"       'yellow'),
  (New-Tile 'tile-standard' 'Standard (green)'     "| where Severity == 'Standard'"   'green')
)
$TilesRow2 = @(
  (New-Tile 'tile-users'     'Distinct users'               ''                                 'turquoise' 'dcount(User)'),
  (New-Tile 'tile-countries' 'Countries seen'               "| where Country != 'Unknown'"     'turquoise' 'dcount(Country)'),
  (New-Tile 'tile-outside'   'Outside home country'         '| where OutsideHome'                                            'orange'),
  (New-Tile 'tile-nomfa'     'Activations without MFA'      "| where MfaAuthenticated == 'No'"                               'redBright')
)

$Timeline = New-QueryItem -Name 'chart-timeline' -Title 'Activations over time, by severity' -Size 0 -Visualization 'barchart' -Query (Q @'
Activations
| summarize Activations = count() by bin(TimeGenerated, {TimeRange:grain}), Severity
| order by TimeGenerated asc
'@) -Settings @{
  chartSettings = [ordered]@{
    xAxis = 'TimeGenerated'; yAxis = @('Activations'); group = 'Severity'; createOtherGroup = 0
    showLegend = $true; seriesLabelSettings = $SeverityColors
  }
}

$Map = New-QueryItem -Name 'map-countries' -Title 'Where activations come from' -Size 2 -CustomWidth '55' -Visualization 'map' -Query (Q @'
Activations
| where Country != 'Unknown' and isnotnull(Latitude) and isnotnull(Longitude)
| summarize Activations = count(), Users = dcount(User), Critical = countif(Severity == 'Critical'),
            Latitude = avg(Latitude), Longitude = avg(Longitude) by Country
| extend Label = strcat(Country, ' (', Activations, ')')
'@) -Settings @{
  mapSettings = [ordered]@{
    locInfo           = 'LatLong'
    latitude          = 'Latitude'
    longitude         = 'Longitude'
    sizeSettings      = 'Activations'
    sizeAggregation   = 'Sum'
    labelSettings     = 'Label'
    legendMetric      = 'Activations'
    legendAggregation = 'Sum'
    itemColorSettings = [ordered]@{ nodeColorField = 'Critical'; colorAggregation = 'Sum'; type = 'heatmap'; heatmapPalette = 'redBright' }
  }
}

$CountryGrid = New-QueryItem -Name 'grid-countries' -Title 'Countries' -Size 2 -CustomWidth '45' -Visualization 'table' -Query (Q @'
Activations
| summarize Activations = count(), Users = dcount(User), Critical = countif(Severity == 'Critical'),
            Worst = min(SeverityRank), IPs = dcount(IPAddress), LastSeen = max(TimeGenerated) by Country
| extend Severity = case(Worst == 0, 'Critical', Worst == 1, 'High', 'Standard')
| extend Home = case(Country == 'Unknown', 'Unknown', Country == HomeCountry, 'Home', 'Outside')
| order by Worst asc, Activations desc
| project Severity, Country, Home, Activations, Critical, Users, IPs, LastSeen
'@) -Settings @{
  gridSettings = [ordered]@{
    formatters = @(
      $SeverityIconFormatter,
      (ColorThresholdFormatter 'Home' @((Threshold '==' 'Outside' 'redBright'), (Threshold '==' 'Unknown' 'gray'), (Threshold 'Default' $null 'green'))),
      (BarFormatter 'Activations' 'blue'),
      (BarFormatter 'Critical' 'redBright')
    )
    labelSettings = @((Label 'Severity' 'Worst role'), (Label 'IPs' 'Distinct IPs'), (Label 'LastSeen' 'Last activation (UTC)'))
  }
}

$RoleGrid = New-QueryItem -Name 'grid-roles' -Title 'Roles activated (select a row to filter the activation list)' -Size 0 -Visualization 'table' -ExportField 'Role' -ExportParameter 'SelectedRole' -Query (Q @'
let byRole = Activations
| summarize Activations = count(), Users = dcount(User), Countries = dcountif(Country, Country != 'Unknown'),
            AvgHours = round(avg(DurationHours), 1), LastActivation = max(TimeGenerated),
            Severity = take_any(Severity), SeverityRank = min(SeverityRank), Scope = take_any(Scope) by Role;
let trend = Activations
| make-series Trend = count() default = 0 on TimeGenerated from datetime({TimeRange:start}) to datetime({TimeRange:end}) step {TimeRange:grain} by Role
| project Role, Trend;
byRole
| join kind=leftouter trend on Role
| order by SeverityRank asc, Activations desc
| project Severity, Role, Scope, Activations, Trend, Users, Countries, AvgHours, LastActivation
'@) -Settings @{
  gridSettings = [ordered]@{
    formatters = @(
      $SeverityIconFormatter,
      (BarFormatter 'Activations' 'blue'),
      (SparklineFormatter 'Trend' 'blue')
    )
    labelSettings = @((Label 'AvgHours' 'Avg. duration (h)'), (Label 'LastActivation' 'Last activation (UTC)'))
  }
}

$UserGrid = New-QueryItem -Name 'grid-users' -Title 'Users (select a row to filter the activation list)' -Size 0 -Visualization 'table' -ExportField 'User' -ExportParameter 'SelectedUser' -Query (Q @'
Activations
| summarize Activations = count(), Critical = countif(Severity == 'Critical'), Worst = min(SeverityRank),
            Roles = strcat_array(make_set(Role, 12), ', '),
            Countries = strcat_array(make_set(Country, 8), ', '),
            IPs = dcount(IPAddress), OutsideHome = countif(OutsideHome), NoMfa = countif(MfaAuthenticated == 'No'),
            LastActivation = max(TimeGenerated) by User, UserDisplayName
| extend Severity = case(Worst == 0, 'Critical', Worst == 1, 'High', 'Standard')
| order by Worst asc, Critical desc, Activations desc
| project Severity, User, UserDisplayName, Activations, Critical, Roles, Countries, IPs, OutsideHome, NoMfa, LastActivation
'@) -Settings @{
  gridSettings = [ordered]@{
    formatters = @(
      $SeverityIconFormatter,
      (BarFormatter 'Activations' 'blue'),
      (BarFormatter 'Critical' 'redBright'),
      (ColorThresholdFormatter 'OutsideHome' @((Threshold '>' 0 'redBright'), (Threshold 'Default' $null 'green'))),
      (ColorThresholdFormatter 'NoMfa'       @((Threshold '>' 0 'redBright'), (Threshold 'Default' $null 'green')))
    )
    labelSettings = @((Label 'UserDisplayName' 'Display name'), (Label 'IPs' 'Distinct IPs'), (Label 'OutsideHome' 'Outside home'), (Label 'NoMfa' 'No MFA'), (Label 'LastActivation' 'Last activation (UTC)'))
  }
}

$Findings = New-QueryItem -Name 'grid-findings' -Title 'Findings worth a second look' -Size 0 -CustomWidth '50' -Visualization 'table' -Query (Q @'
union isfuzzy=true
  (Activations | where Severity == 'Critical' and OffHours
     | extend Finding = 'Critical role activated off-hours (before 06:00 / after 18:00 UTC, or weekend)', Severity = 'Critical'),
  (Activations | where OutsideHome
     | extend Finding = strcat('Activation from outside home country ', HomeCountry), Severity = iff(Severity == 'Critical', 'Critical', 'High')),
  (Activations | where MfaAuthenticated == 'No'
     | extend Finding = 'No MFA recorded on the activation', Severity = 'Critical'),
  (Activations | where strlen(Justification) < 5
     | extend Finding = 'Missing or trivial justification', Severity = 'High'),
  (Activations | where Country == 'Unknown'
     | extend Finding = 'Activation IP not seen in sign-in logs (location unknown)', Severity = 'Standard')
| summarize Count = count(), Users = dcount(User), Example = take_any(strcat(User, ' - ', Role)), Last = max(TimeGenerated) by Finding, Severity
| extend Rank = case(Severity == 'Critical', 0, Severity == 'High', 1, 2)
| order by Rank asc, Count desc
| project Severity, Finding, Count, Users, Example, Last
'@) -Settings @{
  gridSettings = [ordered]@{
    formatters = @($SeverityIconFormatter, (BarFormatter 'Count' 'orange'))
    labelSettings = @((Label 'Last' 'Last seen (UTC)'))
  }
}

$HourChart = New-QueryItem -Name 'chart-hours' -Title 'Activations by hour of day (UTC)' -Size 0 -CustomWidth '50' -Visualization 'barchart' -Query (Q @'
Activations
| summarize Activations = count() by Hour = hourofday(TimeGenerated), Severity
| order by Hour asc
'@) -Settings @{
  chartSettings = [ordered]@{
    xAxis = 'Hour'; yAxis = @('Activations'); group = 'Severity'; createOtherGroup = 0
    showLegend = $true; seriesLabelSettings = $SeverityColors
  }
}

$DetailGrid = New-QueryItem -Name 'grid-activations' -Title 'Activations: {SelectedUser} / {SelectedRole}' -Size 0 -Visualization 'table' -ShowExportToExcel -Query (Q @'
Activations
| where '{SelectedRole}' == '*' or Role == '{SelectedRole}'
| where '{SelectedUser}' == '*' or User == '{SelectedUser}'
| extend Location = iff(Country == 'Unknown', 'Unknown', strcat(Country, iff(isempty(City), '', strcat(' / ', City))))
| extend Browser = extract(@'(Edg|Chrome|Firefox|Safari)/\d+', 0, UserAgent)
| order by TimeGenerated desc
| project TimeGenerated, Severity, User, Role, Scope, Location, OutsideHome, IPAddress, DurationHours, MfaAuthenticated, ApprovalRequired, Justification, Browser, RequestId
'@) -Settings @{
  gridSettings = [ordered]@{
    formatters = @(
      $SeverityIconFormatter,
      (ColorThresholdFormatter 'OutsideHome'      @((Threshold '==' 'true' 'redBright' 'Outside'), (Threshold 'Default' $null 'green' 'Home'))),
      (ColorThresholdFormatter 'MfaAuthenticated' @((Threshold '==' 'No' 'redBright'), (Threshold 'Default' $null 'green'))),
      (BarFormatter 'DurationHours' 'gray')
    )
    labelSettings = @(
      (Label 'TimeGenerated' 'Time (UTC)'), (Label 'OutsideHome' 'Outside home'), (Label 'IPAddress' 'IP address'),
      (Label 'DurationHours' 'Duration (h)'), (Label 'MfaAuthenticated' 'MFA'), (Label 'ApprovalRequired' 'Approval'),
      (Label 'RequestId' 'Role assignment request ID')
    )
    rowLimit = 1000
  }
}

$Footer = New-TextItem 'footer' @'
Source: `AuditLogs` (service PIM, operation *Add member to role completed (PIM activation)*, result success) joined to `SigninLogs` on IP address for location. Requires Entra ID diagnostic settings for both tables. Template: EntraGate, [github.com/maskovli/entragate](https://github.com/maskovli/entragate), MIT.
'@

# ---------------------------------------------------------------------------
# Assemble
# ---------------------------------------------------------------------------
$Workbook = [ordered]@{
  version = 'Notebook/1.0'
  items   = @($Header, $Parameters) + $TilesRow1 + $TilesRow2 + @($Timeline, $Map, $CountryGrid, $RoleGrid, $UserGrid, $Findings, $HourChart, $DetailGrid, $Footer)
  isLocked = $false
  fallbackResourceIds = @('azure monitor')
  '$schema' = 'https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json'
}

$WorkbookJson = $Workbook | ConvertTo-Json -Depth 40

$Arm = [ordered]@{
  '$schema'      = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#'
  contentVersion = '1.0.0.0'
  metadata       = [ordered]@{
    description = 'PIM Activation Monitor: Azure Monitor workbook for Microsoft Entra PIM activations (EntraGate, MIT).'
  }
  parameters = [ordered]@{
    workbookDisplayName = [ordered]@{ type = 'string'; defaultValue = $DisplayName; metadata = @{ description = 'Display name shown in the workbook gallery.' } }
    workbookSourceId    = [ordered]@{ type = 'string'; defaultValue = 'azure monitor'; metadata = @{ description = 'Resource the workbook is attached to. "azure monitor" places it in the Azure Monitor gallery; a Log Analytics workspace resource ID places it in that workspace (or Microsoft Sentinel).' } }
    workbookId          = [ordered]@{ type = 'string'; defaultValue = '[newGuid()]'; metadata = @{ description = 'Workbook resource name (GUID). Keep the same value to update in place.' } }
    location            = [ordered]@{ type = 'string'; defaultValue = '[resourceGroup().location]' }
  }
  resources = @(
    [ordered]@{
      type       = 'microsoft.insights/workbooks'
      apiVersion = '2022-04-01'
      name       = "[parameters('workbookId')]"
      location   = "[parameters('location')]"
      kind       = 'shared'
      properties = [ordered]@{
        displayName    = "[parameters('workbookDisplayName')]"
        serializedData = $WorkbookJson
        version        = '1.0'
        sourceId       = "[parameters('workbookSourceId')]"
        category       = 'workbook'
      }
    }
  )
  outputs = [ordered]@{ workbookId = [ordered]@{ type = 'string'; value = "[resourceId('microsoft.insights/workbooks', parameters('workbookId'))]" } }
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$wbPath  = Join-Path $OutputDir 'PimActivationMonitor.workbook.json'
$armPath = Join-Path $OutputDir 'azuredeploy.json'
Set-Content -Path $wbPath  -Value $WorkbookJson -Encoding utf8NoBOM
Set-Content -Path $armPath -Value ($Arm | ConvertTo-Json -Depth 20) -Encoding utf8NoBOM

Write-Host "Wrote $wbPath  ($([math]::Round((Get-Item $wbPath).Length / 1KB)) KB, $($Workbook.items.Count) steps)"
Write-Host "Wrote $armPath"
