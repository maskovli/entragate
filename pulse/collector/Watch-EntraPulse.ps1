#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication
<#
.SYNOPSIS
    Collector for the Entra & Intune Pulse dashboard.

.DESCRIPTION
    Poller Microsoft Graph og pusher normaliserte hendelser og Autopilot-status
    til Pulse-dashbordet (pulse/server). Kritiske hendelser (break-glass) pushes
    i tillegg til en Teams-kanal via Workflows-webhook.

    Feed-hendelser per syklus:
      - auditLogs/directoryAudits   -> PIM-aktiveringer, Conditional Access-endringer
      - auditLogs/signIns           -> break-glass-innlogginger (krever Entra ID P1)
      - deviceManagement/managedDevices -> compliance-drift (diff mot forrige syklus)
      - deviceManagement/autopilotEvents (beta) -> Autopilot deployment-kort
      - security/alerts_v2          -> høy/medium Defender-alerts

    Domeneseksjoner (faner i dashbordet):
      Identity : aktive brukere/gjester, app-SPer, aktive PIM-sesjoner, MFA-gaps,
                 sign-in-lokasjoner (geoCoordinates) for verdenskart
      Endpoint : compliance-fordeling, OS-split, enrollments 24t, policy gaps,
                 APNs-/VPP-sertifikatstatus
      XDR      : Secure Score, aktive alerts per severity, incidents, risky users
      Governance: tredjeparts-/AI-konnektor-inventar (delegerte consents + scopes),
                 consent-posture (authorizationPolicy/adminConsentRequestPolicy),
                 app-credentials som utløper, risky workload identities

    Graph-tilganger (read-only, delegated eller application):
      User.Read.All, Application.Read.All, Directory.Read.All, AuditLog.Read.All,
      Reports.Read.All, RoleAssignmentSchedule.Read.Directory, IdentityRiskyUser.Read.All,
      Policy.Read.All, IdentityRiskyServicePrincipal.Read.All,
      DeviceManagementManagedDevices.Read.All, DeviceManagementConfiguration.Read.All,
      DeviceManagementServiceConfig.Read.All, DeviceManagementApps.Read.All,
      SecurityEvents.Read.All, SecurityAlert.Read.All, SecurityIncident.Read.All

    Data-flyt/DLP-innsyn (hvem delte hva med hvilken AI-app) ligger IKKE i Graph —
    det er Microsoft Purview (Activity Explorer / DSPM for AI / unified audit) og
    Security & Compliance PowerShell. Governance-fanen viser TILGANGEN (scopes/consent)
    og AT appen er brukt; Purview svarer på HVA den rørte.

    Lisenskrav: MFA-gaps, sign-in-lokasjoner og risky users krever Entra ID P1/P2.
    Hver metrikk degraderer pent (utelates) ved manglende scope/lisens.

    Eksponeringsscore, CVE-er og angrepsflate finnes IKKE i Microsoft Graph — de
    ligger på Defender for Endpoint-API-et (api.security.microsoft.com) eller via
    security/runHuntingQuery (KQL). Se pulse/README.md for veikart.

.PARAMETER DashboardUrl
    Basis-URL til Pulse-dashbordet, f.eks. https://pulse.<env>.azurecontainerapps.io

.PARAMETER ApiKey
    Delt hemmelighet for ingest (header x-api-key). Faller tilbake til env PULSE_API_KEY.

.PARAMETER BreakGlassUpn
    UPN-er for break-glass-kontoer som skal overvåkes for innlogging.

.PARAMETER TeamsWebhookUrl
    Valgfri Teams Workflows-webhook for umiddelbar varsling av kritiske hendelser.

.PARAMETER PollSeconds
    Sekunder mellom hver syklus. Standard 60.

.PARAMETER Once
    Kjør én syklus og avslutt (nyttig for cron/Automation).

.PARAMETER StatePath
    Sti til checkpoint-fil (lastRun + compliance-snapshot).

.EXAMPLE
    ./Watch-EntraPulse.ps1 -DashboardUrl http://localhost:8080 -ApiKey dev-key `
        -BreakGlassUpn bg-admin-01@contoso.com, bg-admin-02@contoso.com

.NOTES
    Name:       Watch-EntraPulse.ps1
    Project:    EntraGate
    Repository: https://github.com/maskovli/EntraGate
    Author:     Marius A. Skovli
    Created:    2026-06-12
    Modified:   2026-06-14
    Version:    0.3.0
    Requires:   PowerShell 7.2+, Microsoft.Graph.Authentication
    License:    MIT
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$DashboardUrl,
    [string]$ApiKey = $env:PULSE_API_KEY,
    [string[]]$BreakGlassUpn = @(),
    [string]$TeamsWebhookUrl,
    [int]$PollSeconds = 60,
    [switch]$Once,
    [string]$StatePath = (Join-Path $HOME '.entragate-pulse-state.json'),
    [string]$TenantId,
    [string]$ClientId,
    [string]$CertificateThumbprint,
    [switch]$UseDeviceCode
)

$ErrorActionPreference = 'Stop'

function Write-Pulse {
    param([ValidateSet('OK','ERR','WARN','INFO')] [string]$Tag, [string]$Message)
    $color = @{ OK = 'Green'; ERR = 'Red'; WARN = 'Yellow'; INFO = 'Cyan' }[$Tag]
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] " -NoNewline -ForegroundColor DarkGray
    Write-Host "[$Tag] " -NoNewline -ForegroundColor $color
    Write-Host $Message
}

if (-not $ApiKey) { throw 'ApiKey mangler — angi -ApiKey eller sett PULSE_API_KEY.' }

# --- Auth ---------------------------------------------------------------
$ctx = Get-MgContext
if (-not $ctx) {
    if ($ClientId -and $TenantId -and $CertificateThumbprint) {
        Write-Pulse INFO 'Kobler til Graph (app-only, sertifikat)…'
        Connect-MgGraph -ClientId $ClientId -TenantId $TenantId `
            -CertificateThumbprint $CertificateThumbprint -NoWelcome
    }
    else {
        $scopes = @(
            # Identity
            'User.Read.All', 'Application.Read.All', 'Directory.Read.All',
            'AuditLog.Read.All', 'Reports.Read.All',
            'RoleAssignmentSchedule.Read.Directory', 'IdentityRiskyUser.Read.All',
            # Governance (app/consent/AI-connector oversight)
            'Policy.Read.All', 'IdentityRiskyServicePrincipal.Read.All',
            # Endpoint (Intune)
            'DeviceManagementManagedDevices.Read.All',
            'DeviceManagementConfiguration.Read.All',
            'DeviceManagementServiceConfig.Read.All',
            'DeviceManagementApps.Read.All',
            # XDR / security
            'SecurityEvents.Read.All', 'SecurityAlert.Read.All', 'SecurityIncident.Read.All'
        )
        $connect = @{ NoWelcome = $true; Scopes = $scopes }
        # Device code/non-/common flows krever pinnet tenant (ellers AADSTS70011)
        if ($TenantId) { $connect.TenantId = $TenantId }
        if ($UseDeviceCode) {
            $connect.UseDeviceAuthentication = $true
            Write-Pulse INFO 'Kobler til Graph (device code) — følg kode/URL under:'
        }
        else {
            Write-Pulse INFO 'Kobler til Graph (delegated)…'
        }
        Connect-MgGraph @connect
    }
}
$ctx = Get-MgContext
if (-not $ctx -or -not $ctx.TenantId) {
    throw 'Graph-pålogging fullførte ikke (tom tenant). Kjør i forgrunn og fullfør samtykke i nettleseren, eller bruk app-only (-ClientId/-TenantId/-CertificateThumbprint).'
}
Write-Pulse OK "Graph tilkoblet: $($ctx.TenantId)"

# --- State (checkpoint) --------------------------------------------------
$state = if (Test-Path $StatePath) {
    Get-Content $StatePath -Raw | ConvertFrom-Json -AsHashtable
} else { @{} }
if (-not $state.compliance) { $state.compliance = @{} }

function Get-GraphPaged {
    param([string]$Uri, [int]$MaxPages = 10)
    $items = @(); $next = $Uri; $page = 0
    while ($next -and $page -lt $MaxPages) {
        $resp = Invoke-MgGraphRequest -Method GET -Uri $next
        $items += $resp.value
        $next = $resp.'@odata.nextLink'
        $page++
    }
    return $items
}

# $count med ConsistencyLevel: eventual — Uri må inkludere $count=true&$top=1
function Get-GraphCount {
    param([string]$Uri)
    $resp = Invoke-MgGraphRequest -Method GET -Uri $Uri -Headers @{ ConsistencyLevel = 'eventual' }
    return [int]($resp.'@odata.count')
}

# Hjelper: bygg ett metric-objekt med valgfri severity
function New-Metric {
    param([string]$Key, [string]$Label, $Value, [string]$Unit, [string]$Severity)
    $m = @{ key = $Key; label = $Label; value = $Value }
    if ($Unit) { $m.unit = $Unit }
    if ($Severity) { $m.severity = $Severity }
    return $m
}

# Felles enhets-henting (superset av properties) — pages én gang per syklus
function Get-ManagedDevices {
    Get-GraphPaged ("v1.0/deviceManagement/managedDevices?`$select=" +
        "id,deviceName,complianceState,operatingSystem,enrolledDateTime," +
        "deviceEnrollmentType,userPrincipalName&`$top=1000") -MaxPages 20
}

function ConvertFrom-IsoDurationSeconds {
    param([string]$Duration)
    if ([string]::IsNullOrWhiteSpace($Duration)) { return 0 }
    try { return [int][System.Xml.XmlConvert]::ToTimeSpan($Duration).TotalSeconds }
    catch { return 0 }
}

# --- Kilder ---------------------------------------------------------------
function Get-AuditEvents {
    param([string]$Since)
    $events = @()
    $audits = Get-GraphPaged "v1.0/auditLogs/directoryAudits?`$filter=activityDateTime ge $Since&`$top=100" -MaxPages 3
    foreach ($a in $audits) {
        $initiator = $a.initiatedBy.user.userPrincipalName ?? $a.initiatedBy.app.displayName ?? 'unknown'
        # PIM-aktivering
        if ($a.loggedByService -eq 'PIM' -and $a.activityDisplayName -like '*completed (PIM activation)*') {
            $role = ($a.targetResources | Where-Object type -eq 'Role' | Select-Object -First 1).displayName ?? 'unknown role'
            $events += @{
                id = "pim-$($a.id)"; type = 'pim'; severity = 'info'
                title = "$initiator activated $role"
                detail = $a.resultReason
                timestamp = $a.activityDateTime
            }
        }
        # Conditional Access-endringer
        elseif ($a.activityDisplayName -in 'Add conditional access policy', 'Update conditional access policy', 'Delete conditional access policy') {
            $policy = ($a.targetResources | Select-Object -First 1).displayName ?? 'unknown policy'
            $events += @{
                id = "ca-$($a.id)"; type = 'ca'; severity = 'warning'
                title = "$($a.activityDisplayName): $policy"
                detail = "Changed by $initiator"
                timestamp = $a.activityDateTime
            }
        }
    }
    return $events
}

function Get-BreakGlassEvents {
    param([string]$Since)
    if ($BreakGlassUpn.Count -eq 0) { return @() }
    $upnFilter = ($BreakGlassUpn | ForEach-Object { "userPrincipalName eq '$($_.ToLower())'" }) -join ' or '
    $signIns = Get-GraphPaged "v1.0/auditLogs/signIns?`$filter=createdDateTime ge $Since and ($upnFilter)&`$top=50" -MaxPages 2
    return @($signIns | ForEach-Object {
        $outcome = ($_.status.errorCode -eq 0) ? 'SUCCESS' : "failure ($($_.status.errorCode))"
        @{
            id = "bg-$($_.id)"; type = 'breakglass'; severity = 'critical'
            title = "Break-glass sign-in: $($_.userPrincipalName) — $outcome"
            detail = "From $($_.ipAddress) · $($_.location.city ?? '?'), $($_.location.countryOrRegion ?? '?') · App: $($_.appDisplayName)"
            timestamp = $_.createdDateTime
        }
    })
}

function Get-ComplianceEvents {
    param($Devices)
    $events = @(); $current = @{}
    foreach ($d in $Devices) {
        $current[$d.id] = $d.complianceState
        $previous = $state.compliance[$d.id]
        if ($previous -and $previous -ne $d.complianceState) {
            $toBad = $d.complianceState -eq 'noncompliant'
            $events += @{
                id = "comp-$($d.id)-$($d.complianceState)-$(Get-Date -Format yyyyMMddHHmm)"
                type = 'compliance'
                severity = $toBad ? 'warning' : 'info'
                title = "Compliance: $($d.deviceName) $previous -> $($d.complianceState)"
                detail = $d.userPrincipalName
                timestamp = (Get-Date).ToUniversalTime().ToString('o')
            }
        }
    }
    $state.compliance = $current
    return $events
}

function Get-AutopilotDeployments {
    $apEvents = Get-GraphPaged "beta/deviceManagement/autopilotEvents?`$top=25" -MaxPages 1
    # Én enhet kan ha flere deployments — behold kun nyeste per serienummer
    $latest = $apEvents |
        Group-Object { $_.deviceSerialNumber ?? $_.id } |
        ForEach-Object {
            $_.Group | Sort-Object { $_.deploymentStartDateTime ?? $_.eventDateTime } -Descending |
                Select-Object -First 1
        }
    return @($latest | ForEach-Object {
        $status = switch -Wildcard ($_.deploymentState) {
            'success*'   { 'succeeded' }
            'failure*'   { 'failed' }
            'inProgress' { 'inProgress' }
            default      { 'unknown' }
        }
        $prepSec    = ConvertFrom-IsoDurationSeconds $_.devicePreparationDuration
        $setupSec   = ConvertFrom-IsoDurationSeconds $_.deviceSetupDuration
        $accountSec = ConvertFrom-IsoDurationSeconds $_.accountSetupDuration
        $totalSec   = ConvertFrom-IsoDurationSeconds $_.deploymentTotalDuration

        # Fase/progresjon er en heuristikk — Autopilot eksponerer ikke delsteg
        $phase = 'Device preparation'; $pct = 10
        if ($setupSec -gt 0)   { $phase = 'Device setup';  $pct = 45 }
        if ($accountSec -gt 0) { $phase = 'Account setup'; $pct = 80 }
        if ($status -in 'succeeded', 'failed') { $pct = 100; $phase = 'Done' }

        @{
            id = "ap-$($_.deviceSerialNumber ?? $_.id)"
            device = $_.managedDeviceName ?? $_.deviceSerialNumber ?? 'unknown'
            user = $_.userPrincipalName
            profile = $_.windowsAutopilotDeploymentProfileDisplayName
            phase = $phase
            currentTask = "Enrollment: $($_.enrollmentState) · Deployment: $($_.deploymentState)"
            percentComplete = $pct
            totalTimeSeconds = $totalSec
            status = $status
            platform = 'windows'
            startedAt = $_.deploymentStartDateTime
        }
    })
}

# macOS/iOS-enrollment finnes IKKE i autopilotEvents (Windows-only) — utled fra
# managedDevices: Apple-enrollment-typer, nylig enrolledDateTime.
function Get-AppleEnrollments {
    param($Devices, [int]$DaysBack = 30, [int]$Max = 12)
    $cut = (Get-Date).ToUniversalTime().AddDays(-$DaysBack)
    $apple = $Devices | Where-Object {
        ($_.operatingSystem -match '^(macOS|Mac OS|iOS|iPadOS)') -and
        $_.enrolledDateTime -and ([datetime]$_.enrolledDateTime).ToUniversalTime() -gt $cut
    } | Sort-Object { [datetime]$_.enrolledDateTime } -Descending | Select-Object -First $Max

    return @($apple | ForEach-Object {
        # Enrollment-type -> lesbar kilde (jf. deviceEnrollmentType-enum)
        $source = switch ($_.deviceEnrollmentType) {
            'appleBulkWithUser'                  { 'ADE (ABM, med bruker)' }
            'appleBulkWithoutUser'               { 'ADE (ABM, uten bruker)' }
            'appleUserEnrollment'                { 'User enrollment (BYOD)' }
            'appleUserEnrollmentWithServiceAccount' { 'User enrollment (servicekonto)' }
            default                              { $_.deviceEnrollmentType }
        }
        $isMac = $_.operatingSystem -match 'mac'
        @{
            id = "apple-$($_.id)"
            device = $_.deviceName ?? 'unknown'
            user = $_.userPrincipalName
            profile = ($isMac ? 'macOS enrollment' : "$($_.operatingSystem) enrollment")
            phase = 'Enrolled'
            currentTask = "Source: $source · Compliance: $($_.complianceState)"
            percentComplete = 100
            totalTimeSeconds = 0
            status = ($_.complianceState -eq 'compliant') ? 'succeeded' : 'unknown'
            platform = 'apple'
            startedAt = $_.enrolledDateTime
        }
    })
}

# --- Seksjoner: Identity / Endpoint / XDR ----------------------------------
# Hver metrikk er pakket i Add-Safe slik at manglende scope/lisens degraderer
# pent (metrikken utelates) i stedet for å felle hele syklusen.
function Add-Safe {
    param([System.Collections.ArrayList]$Target, [string]$Name, [scriptblock]$Action)
    try { $r = & $Action; if ($null -ne $r) { [void]$Target.Add($r) } }
    catch { Write-Pulse WARN "$Name utilgjengelig: $($_.Exception.Message)" }
}

function Get-IdentitySection {
    $metrics = [System.Collections.ArrayList]::new()
    Add-Safe $metrics 'Active users' {
        New-Metric activeUsers 'Active users' (Get-GraphCount "v1.0/users?`$filter=accountEnabled eq true and userType eq 'Member'&`$count=true&`$top=1")
    }
    Add-Safe $metrics 'Guest users' {
        $g = Get-GraphCount "v1.0/users?`$filter=userType eq 'Guest'&`$count=true&`$top=1"
        New-Metric guests 'Guest users' $g $null ($g -gt 0 ? 'warning' : $null)
    }
    Add-Safe $metrics 'Active apps' {
        New-Metric activeApps 'App service principals' (Get-GraphCount "v1.0/servicePrincipals?`$filter=servicePrincipalType eq 'Application'&`$count=true&`$top=1")
    }
    Add-Safe $metrics 'PIM sessions' {
        $pim = Get-GraphPaged "v1.0/roleManagement/directory/roleAssignmentScheduleInstances?`$filter=assignmentType eq 'Activated'&`$top=100" -MaxPages 2
        $n = @($pim).Count
        New-Metric pimActive 'Active PIM sessions' $n $null ($n -gt 0 ? 'warning' : 'good')
    }
    Add-Safe $metrics 'MFA gaps' {
        # userRegistrationDetails: hverken $count eller $filter er robust her
        # (ga BadRequest) -> hent uten filter og tell isMfaCapable=false klient-side.
        $u = Get-GraphPaged 'v1.0/reports/authenticationMethods/userRegistrationDetails?$top=999' -MaxPages 20
        $gaps = @($u | Where-Object { $_.isMfaCapable -eq $false }).Count
        New-Metric mfaGaps 'MFA gaps' $gaps $null ($gaps -gt 0 ? 'critical' : 'good')
    }

    # Sign-in-lokasjoner siste 24t — aggreger per by/land (geoCoordinates på signIn)
    $locations = [System.Collections.ArrayList]::new()
    try {
        $cut = (Get-Date).ToUniversalTime().AddHours(-24).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $signIns = Get-GraphPaged "v1.0/auditLogs/signIns?`$filter=createdDateTime ge $cut&`$top=1000" -MaxPages 5
        $agg = @{}
        foreach ($s in $signIns) {
            $geo = $s.location.geoCoordinates
            if ($null -eq $geo -or $null -eq $geo.latitude -or $null -eq $geo.longitude) { continue }
            $key = "$($s.location.city)|$($s.location.countryOrRegion)"
            if (-not $agg.ContainsKey($key)) {
                $agg[$key] = @{
                    lat = [double]$geo.latitude; lon = [double]$geo.longitude
                    city = $s.location.city; country = $s.location.countryOrRegion
                    count = 0; failures = 0
                }
            }
            $agg[$key].count++
            if ($s.status.errorCode -ne 0) { $agg[$key].failures++ }
        }
        foreach ($v in $agg.Values) { [void]$locations.Add($v) }
    }
    catch { Write-Pulse WARN "Sign-in-lokasjoner utilgjengelig: $($_.Exception.Message)" }

    return @{ metrics = @($metrics); locations = @($locations) }
}

function Get-EndpointSection {
    param($Devices)
    $metrics = [System.Collections.ArrayList]::new()

    # Compliance-fordeling (client-side fra delt enhets-henting)
    $byState = ($Devices | Group-Object complianceState -AsHashTable -AsString) ?? @{}
    $count = { param($s) @($byState[$s]).Count }
    $nc = & $count 'noncompliant'; $gr = & $count 'inGracePeriod'
    [void]$metrics.Add((New-Metric compliant 'Compliant' (& $count 'compliant') $null 'good'))
    [void]$metrics.Add((New-Metric noncompliant 'Noncompliant' $nc $null ($nc -gt 0 ? 'critical' : 'good')))
    [void]$metrics.Add((New-Metric grace 'In grace' $gr $null ($gr -gt 0 ? 'warning' : $null)))

    # OS-split (operatingSystem er fritekst — normaliser)
    $os = @{ win = 0; mac = 0; mobile = 0 }
    foreach ($d in $Devices) {
        switch -Wildcard ($d.operatingSystem) {
            'Windows*' { $os.win++ }
            'macOS*'   { $os.mac++ }
            'Mac OS*'  { $os.mac++ }
            'iOS*'     { $os.mobile++ }
            'iPadOS*'  { $os.mobile++ }
            'Android*' { $os.mobile++ }
        }
    }
    [void]$metrics.Add((New-Metric win 'Windows' $os.win))
    [void]$metrics.Add((New-Metric mac 'macOS' $os.mac))
    [void]$metrics.Add((New-Metric mobile 'iOS / Android' $os.mobile))

    # Enrollments siste 24t
    $cut24 = (Get-Date).ToUniversalTime().AddHours(-24)
    $enroll24 = @($Devices | Where-Object {
        $_.enrolledDateTime -and ([datetime]$_.enrolledDateTime).ToUniversalTime() -gt $cut24
    }).Count
    [void]$metrics.Add((New-Metric enroll24 'Enrolled (24h)' $enroll24))

    # Policy gaps — config-profiler i error/conflict (legacy templates roll-up)
    Add-Safe $metrics 'Policy gaps' {
        $sum = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/deviceManagement/deviceConfigurationDeviceStateSummaries'
        $gaps = [int]($sum.errorDeviceCount) + [int]($sum.conflictDeviceCount)
        New-Metric policygaps 'Policy gaps' $gaps $null ($gaps -gt 0 ? 'warning' : 'good')
    }

    # Sertifikater / tokens
    $certs = [System.Collections.ArrayList]::new()
    $daysLeft = { param($exp) if ($exp) { [int]([datetime]$exp - (Get-Date)).TotalDays } else { $null } }
    $certStatus = { param($d) if ($null -eq $d) { 'ok' } elseif ($d -lt 14) { 'critical' } elseif ($d -lt 45) { 'warning' } else { 'ok' } }
    Add-Safe $certs 'APNs-sertifikat' {
        $apns = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/deviceManagement/applePushNotificationCertificate'
        if (-not $apns.expirationDateTime) { return $null }
        $dl = & $daysLeft $apns.expirationDateTime
        @{ name = 'Apple APNs push certificate'; expires = ([datetime]$apns.expirationDateTime).ToString('yyyy-MM-dd'); daysLeft = $dl; status = (& $certStatus $dl) }
    }
    try {
        foreach ($t in (Get-GraphPaged 'v1.0/deviceAppManagement/vppTokens' -MaxPages 1)) {
            $dl = & $daysLeft $t.expirationDateTime
            $st = ($t.state -ne 'valid') ? 'critical' : (& $certStatus $dl)
            [void]$certs.Add(@{ name = "VPP token — $($t.organizationName ?? $t.appleId)"; expires = ($t.expirationDateTime ? ([datetime]$t.expirationDateTime).ToString('yyyy-MM-dd') : $null); daysLeft = $dl; status = $st })
        }
    } catch { Write-Pulse WARN "VPP-tokens utilgjengelig: $($_.Exception.Message)" }

    return @{ metrics = @($metrics); certificates = @($certs) }
}

function Get-XdrSection {
    $metrics = [System.Collections.ArrayList]::new()
    $events = [System.Collections.ArrayList]::new()

    Add-Safe $metrics 'Secure Score' {
        $ss = (Get-GraphPaged 'v1.0/security/secureScores?$top=1' -MaxPages 1) | Select-Object -First 1
        if (-not $ss) { return $null }
        $pct = ($ss.maxScore -gt 0) ? [int]([math]::Round($ss.currentScore / $ss.maxScore * 100)) : 0
        New-Metric secureScore 'Secure Score' $pct '%' ($pct -lt 70 ? 'warning' : 'good')
    }

    # Aktive alerts etter severity (alerts_v2) + feed-hendelser for høy/medium
    $alerts = @{ high = 0; medium = 0; low = 0; informational = 0 }
    try {
        $rows = Get-GraphPaged "v1.0/security/alerts_v2?`$filter=status eq 'new' or status eq 'inProgress'&`$top=1000" -MaxPages 3
        foreach ($a in $rows) {
            if ($alerts.ContainsKey($a.severity)) { $alerts[$a.severity]++ }
        }
        foreach ($a in ($rows | Where-Object severity -in 'high', 'medium' | Select-Object -First 8)) {
            [void]$events.Add(@{
                id = "alert-$($a.id)"; type = 'alert'
                severity = ($a.severity -eq 'high') ? 'critical' : 'warning'
                title = "Defender: $($a.title)"
                detail = "Severity $($a.severity) · $($a.serviceSource)"
                timestamp = $a.createdDateTime
            })
        }
    } catch { Write-Pulse WARN "Alerts utilgjengelig: $($_.Exception.Message)" }

    Add-Safe $metrics 'Incidents' {
        $n = Get-GraphCount "v1.0/security/incidents?`$filter=status eq 'active' or status eq 'inProgress'&`$count=true&`$top=1"
        New-Metric incidents 'Active incidents' $n $null ($n -gt 0 ? 'critical' : 'good')
    }
    Add-Safe $metrics 'Risky users' {
        # $count støttes ikke på riskyUsers — tell klient-side
        $ru = Get-GraphPaged "v1.0/identityProtection/riskyUsers?`$filter=riskState ne 'dismissed' and riskState ne 'remediated'&`$top=500" -MaxPages 3
        $hm = @($ru | Where-Object riskLevel -in 'high', 'medium').Count
        New-Metric riskyUsers 'Risky users (H/M)' $hm $null ($hm -gt 0 ? 'critical' : 'good')
    }

    return @{ section = @{ metrics = @($metrics); alerts = $alerts }; events = @($events) }
}

# --- Governance: app / consent / AI-connector oversight --------------------
# Microsoft-eide tenant-IDer (high-confidence allowlist for first-party-klassifisering)
$script:MsTenantIds = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
# Delegerte scopes som gir bred lese-/skrivetilgang til bruker-/org-data
$script:HighRiskScopes = @(
    'Mail.Read', 'Mail.ReadWrite', 'Mail.Send', 'MailboxSettings.Read',
    'Files.Read.All', 'Files.ReadWrite.All', 'Sites.Read.All', 'Sites.ReadWrite.All',
    'Sites.FullControl.All', 'Directory.Read.All', 'Directory.ReadWrite.All',
    'User.Read.All', 'User.ReadWrite.All', 'Group.Read.All', 'GroupMember.Read.All',
    'Chat.Read.All', 'ChannelMessage.Read.All', 'full_access_as_app'
)
# AI-verktøy identifiseres heuristisk på navn/utgiver (Graph har ingen "AI-app"-flagg).
# Utvid $script:KnownAiAppIds med verifiserte appId-er etter hvert som de bekreftes.
$script:KnownAiAppIds = @()
$script:AiNamePattern = 'anthropic|claude|openai|chatgpt|\bgpt\b|gemini|perplexity|glean|mistral|cursor|notion ai|otter\.ai|fireflies|\bmcp\b'

function Test-IsAiApp {
    param($Sp)
    if ($script:KnownAiAppIds -contains $Sp.appId) { return $true }
    $hay = "$($Sp.displayName) $($Sp.verifiedPublisher.displayName) $($Sp.homepage)"
    return [bool]($hay -match $script:AiNamePattern)
}

function Get-GovernanceSection {
    param([string]$TenantId)
    $metrics = [System.Collections.ArrayList]::new()
    $events  = [System.Collections.ArrayList]::new()
    $apps    = [System.Collections.ArrayList]::new()
    $posture = [ordered]@{}

    # 1) Service principals + delegerte consents
    $sps = @(); $grantsByClient = @{}
    try {
        $sps = Get-GraphPaged ('v1.0/servicePrincipals?$select=' +
            'id,appId,displayName,appOwnerOrganizationId,servicePrincipalType,signInAudience,' +
            'tags,verifiedPublisher,homepage,accountEnabled&$top=100') -MaxPages 30
    } catch { Write-Pulse WARN "ServicePrincipals utilgjengelig: $($_.Exception.Message)" }
    try {
        foreach ($g in (Get-GraphPaged 'v1.0/oauth2PermissionGrants?$top=200' -MaxPages 20)) {
            if (-not $grantsByClient.ContainsKey($g.clientId)) {
                $grantsByClient[$g.clientId] = @{ scopes = [System.Collections.Generic.HashSet[string]]::new(); admin = $false; user = $false }
            }
            foreach ($s in ($g.scope -split '\s+' | Where-Object { $_ })) { [void]$grantsByClient[$g.clientId].scopes.Add($s) }
            if ($g.consentType -eq 'AllPrincipals') { $grantsByClient[$g.clientId].admin = $true } else { $grantsByClient[$g.clientId].user = $true }
        }
    } catch { Write-Pulse WARN "OAuth2-grants utilgjengelig: $($_.Exception.Message)" }

    # Klassifiser apper (kun aktiverte, app-baserte SPer)
    $thirdParty = 0; $aiCount = 0; $userConsented = 0; $highRisk = 0
    $candidates = $sps | Where-Object { $_.servicePrincipalType -eq 'Application' -and $_.accountEnabled -ne $false }
    foreach ($sp in $candidates) {
        $owner = $sp.appOwnerOrganizationId
        $isMicrosoft = ($owner -in $script:MsTenantIds) -or ($sp.verifiedPublisher.displayName -eq 'Microsoft Corporation')
        $isThirdParty = $owner -and ($owner -ne $TenantId) -and -not $isMicrosoft
        $isMultiTenant = $sp.signInAudience -in 'AzureADMultipleOrgs', 'AzureADandPersonalMicrosoftAccount', 'PersonalMicrosoftAccount'
        $isAi = Test-IsAiApp $sp

        $grant = $grantsByClient[$sp.id]
        $scopes = @($grant.scopes)
        # Forhøyet tilgang = kjent høyrisiko-scope ELLER ethvert tenant-bredt *.Read.All/*.ReadWrite.All/*.FullControl.All
        $hasElevated = @($scopes | Where-Object { $_ -in $script:HighRiskScopes -or $_ -match '\.(Read|ReadWrite|FullControl)\.All$' }).Count -gt 0
        $consentType = if ($grant.admin -and $grant.user) { 'mixed' } elseif ($grant.admin) { 'admin' } elseif ($grant.user) { 'user' } else { $null }
        $risk = if ($hasElevated -and $grant.user) { 'high' } elseif ($hasElevated) { 'medium' } elseif ($scopes.Count) { 'low' } else { $null }

        # Tredjeparts-AI er hovedmålet (datalekkasje-risiko); Microsofts egne Copilot-agenter
        # er førsteparts og teller IKKE som "AI connector" her.
        $isThirdPartyAi = $isAi -and $isThirdParty
        if ($isThirdParty) { $thirdParty++ }
        if ($isThirdPartyAi) { $aiCount++ }
        if ($grant.user) { $userConsented++ }
        if ($risk -eq 'high') { $highRisk++ }

        # Listen viser kun tredjeparts-apper: AI-koblinger og apper med faktiske tilganger.
        # Microsoft førsteparts (inkl. egne Copilot-agenter) holdes utenfor.
        if ($isThirdParty -and ($isAi -or $scopes.Count)) {
            [void]$apps.Add(@{
                name = $sp.displayName
                publisher = $sp.verifiedPublisher.displayName
                type = ($isMicrosoft ? 'microsoft' : ($isThirdParty ? 'thirdParty' : 'unknown'))
                multiTenant = [bool]$isMultiTenant
                category = ($isAi ? 'ai' : $null)
                consentType = $consentType
                permissions = @($scopes | Sort-Object)
                permissionCount = $scopes.Count
                risk = $risk
            })
        }
    }
    # Sorter: AI først, så høyest risiko, kapp til 40
    $rankRisk = @{ high = 0; medium = 1; low = 2 }
    $apps = @($apps | Sort-Object @{e={$_.category -ne 'ai'}}, @{e={$rankRisk[$_.risk] ?? 3}} | Select-Object -First 40)

    [void]$metrics.Add((New-Metric thirdParty 'Third-party apps' $thirdParty $null ($thirdParty -gt 0 ? 'warning' : 'good')))
    [void]$metrics.Add((New-Metric aiConnectors 'Third-party AI' $aiCount $null ($aiCount -gt 0 ? 'warning' : 'good')))
    [void]$metrics.Add((New-Metric highRiskConsents 'High-risk consents' $highRisk $null ($highRisk -gt 0 ? 'critical' : 'good')))
    [void]$metrics.Add((New-Metric userConsented 'User-consented apps' $userConsented $null ($userConsented -gt 0 ? 'warning' : $null)))

    # 2) App-credentials som utløper (<30 dager)
    try {
        $apps2 = Get-GraphPaged 'v1.0/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials&$top=999' -MaxPages 10
        $soon = (Get-Date).AddDays(30); $expiring = 0
        foreach ($a in $apps2) {
            foreach ($c in @($a.passwordCredentials) + @($a.keyCredentials)) {
                if ($c.endDateTime -and [datetime]$c.endDateTime -lt $soon -and [datetime]$c.endDateTime -gt (Get-Date)) {
                    $expiring++
                    $days = [int]([datetime]$c.endDateTime - (Get-Date)).TotalDays
                    [void]$events.Add(@{
                        id = "appcred-$($a.id)-$($c.keyId ?? $c.endDateTime)"; type = 'appcred'
                        severity = ($days -lt 7 ? 'critical' : 'warning')
                        title = "App credential expiring: $($a.displayName) ($days d)"
                        detail = "endDateTime $([datetime]$c.endDateTime | Get-Date -Format 'yyyy-MM-dd')"
                        timestamp = (Get-Date).ToUniversalTime().ToString('o')
                    })
                }
            }
        }
        [void]$metrics.Add((New-Metric expiringSecrets 'App secrets <30d' $expiring $null ($expiring -gt 0 ? 'warning' : 'good')))
    } catch { Write-Pulse WARN "App-credentials utilgjengelig: $($_.Exception.Message)" }

    # 3) Risky workload identities (krever Workload ID Premium)
    Add-Safe $metrics 'Risky workload IDs' {
        $ru = Get-GraphPaged "v1.0/identityProtection/riskyServicePrincipals?`$filter=riskState ne 'dismissed' and riskState ne 'remediated'&`$top=200" -MaxPages 3
        $n = @($ru | Where-Object riskLevel -in 'high', 'medium').Count
        New-Metric riskySp 'Risky workload IDs' $n $null ($n -gt 0 ? 'critical' : 'good')
    }

    # 4) Consent-posture (authorizationPolicy + adminConsentRequestPolicy)
    try {
        $az = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/policies/authorizationPolicy?$select=defaultUserRolePermissions,allowUserConsentForRiskyApps'
        $userConsentAllowed = @($az.defaultUserRolePermissions.permissionGrantPoliciesAssigned).Count -gt 0
        $posture['userConsent'] = @{ label = 'User consent to apps'; value = ($userConsentAllowed ? 'Allowed' : 'Disabled'); severity = ($userConsentAllowed ? 'warning' : 'good') }
        if ($null -ne $az.allowUserConsentForRiskyApps) {
            $posture['riskyConsent'] = @{ label = 'Consent for risky apps'; value = ($az.allowUserConsentForRiskyApps ? 'Allowed' : 'Blocked'); severity = ($az.allowUserConsentForRiskyApps ? 'critical' : 'good') }
        }
    } catch { Write-Pulse WARN "authorizationPolicy utilgjengelig: $($_.Exception.Message)" }
    try {
        $acr = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/policies/adminConsentRequestPolicy'
        $posture['adminWorkflow'] = @{ label = 'Admin consent workflow'; value = ($acr.isEnabled ? 'Enabled' : 'Disabled'); severity = ($acr.isEnabled ? 'good' : 'warning') }
    } catch { Write-Pulse WARN "adminConsentRequestPolicy utilgjengelig: $($_.Exception.Message)" }

    # 5) Nylige consent-hendelser (audit) -> feed; flagg nye AI-konnektorer
    try {
        $since = (Get-Date).ToUniversalTime().AddDays(-7).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $consents = Get-GraphPaged ("v1.0/auditLogs/directoryAudits?`$filter=activityDateTime ge $since and " +
            "(activityDisplayName eq 'Consent to application' or activityDisplayName eq 'Add app role assignment to service principal')" +
            "&`$top=50") -MaxPages 2
        foreach ($c in $consents) {
            $target = ($c.targetResources | Select-Object -First 1).displayName ?? 'unknown app'
            $initiator = $c.initiatedBy.user.userPrincipalName ?? $c.initiatedBy.app.displayName ?? 'unknown'
            $isAi = [bool]($target -match $script:AiNamePattern)
            [void]$events.Add(@{
                id = "consent-$($c.id)"
                type = ($isAi ? 'aiconnector' : 'consent')
                severity = ($isAi ? 'critical' : 'warning')
                title = ($isAi ? "AI connector consented: $target" : "App consent: $target")
                detail = "By $initiator"
                timestamp = $c.activityDateTime
            })
        }
    } catch { Write-Pulse WARN "Consent-audit utilgjengelig: $($_.Exception.Message)" }

    return @{ section = @{ metrics = @($metrics); apps = @($apps); posture = $posture }; events = @($events) }
}

# --- Push ------------------------------------------------------------------
function Push-Dashboard {
    param($Deployments, $Events, $Identity, $Endpoint, $Xdr, $Governance)
    $payload = @{ deployments = @($Deployments); events = @($Events) }
    if ($Identity) { $payload.identity = $Identity }
    if ($Endpoint) { $payload.endpoint = $Endpoint }
    if ($Xdr)      { $payload.xdr = $Xdr }
    if ($Governance) { $payload.governance = $Governance }
    $body = $payload | ConvertTo-Json -Depth 6
    $resp = Invoke-RestMethod -Method Post -Uri "$($DashboardUrl.TrimEnd('/'))/api/ingest" `
        -Headers @{ 'x-api-key' = $ApiKey } -ContentType 'application/json' -Body $body
    return $resp
}

function Send-TeamsAlert {
    param($Event)
    if (-not $TeamsWebhookUrl) { return }
    $card = @{
        type = 'message'
        attachments = @(@{
            contentType = 'application/vnd.microsoft.card.adaptive'
            content = @{
                '$schema' = 'http://adaptivecards.io/schemas/adaptive-card.json'
                type = 'AdaptiveCard'; version = '1.4'
                body = @(
                    @{ type = 'TextBlock'; size = 'Large'; weight = 'Bolder'; color = 'Attention'
                       text = $Event.title }
                    @{ type = 'TextBlock'; wrap = $true; text = $Event.detail ?? '' }
                    @{ type = 'TextBlock'; isSubtle = $true; spacing = 'Small'
                       text = "Entra & Intune Pulse · $($Event.timestamp)" }
                )
            }
        })
    } | ConvertTo-Json -Depth 8
    Invoke-RestMethod -Method Post -Uri $TeamsWebhookUrl -ContentType 'application/json' -Body $card | Out-Null
}

# --- Hovedløkke -------------------------------------------------------------
Write-Pulse INFO "Starter collector mot $DashboardUrl (poll: ${PollSeconds}s)"
while ($true) {
    # lastRun kan komme tilbake fra JSON som DateTime — normaliser til OData-format
    $since = if ($state.lastRun) { ([datetime]$state.lastRun).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { (Get-Date).ToUniversalTime().AddHours(-1).ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $cycleStart = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $events = @(); $deployments = @()
    $identity = $null; $endpoint = $null; $xdr = $null; $governance = $null
    $tenantId = (Get-MgContext).TenantId

    # Enhetene hentes én gang og gjenbrukes av både compliance-events og endpoint-seksjon
    $devices = @()
    try { $devices = Get-ManagedDevices }
    catch { Write-Pulse ERR "Enhets-henting: $($_.Exception.Message)" }

    foreach ($source in @(
        @{ Name = 'Audit (PIM/CA)';  Action = { Get-AuditEvents -Since $since } },
        @{ Name = 'Break-glass';     Action = { Get-BreakGlassEvents -Since $since } },
        @{ Name = 'Compliance';      Action = { Get-ComplianceEvents -Devices $devices } }
    )) {
        try { $events += & $source.Action }
        catch { Write-Pulse ERR "$($source.Name): $($_.Exception.Message)" }
    }
    try { $deployments += Get-AutopilotDeployments }
    catch { Write-Pulse ERR "Autopilot: $($_.Exception.Message)" }
    try { $deployments += Get-AppleEnrollments -Devices $devices }
    catch { Write-Pulse ERR "Apple-enrollment: $($_.Exception.Message)" }

    # Domeneseksjoner
    try { $identity = Get-IdentitySection }
    catch { Write-Pulse ERR "Identity-seksjon: $($_.Exception.Message)" }
    try { $endpoint = Get-EndpointSection -Devices $devices }
    catch { Write-Pulse ERR "Endpoint-seksjon: $($_.Exception.Message)" }
    try {
        $xdrResult = Get-XdrSection
        $xdr = $xdrResult.section
        $events += $xdrResult.events
    }
    catch { Write-Pulse ERR "XDR-seksjon: $($_.Exception.Message)" }

    try {
        $govResult = Get-GovernanceSection -TenantId $tenantId
        $governance = $govResult.section
        $events += $govResult.events
    }
    catch { Write-Pulse ERR "Governance-seksjon: $($_.Exception.Message)" }

    try {
        $resp = Push-Dashboard -Deployments $deployments -Events $events `
            -Identity $identity -Endpoint $endpoint -Xdr $xdr -Governance $governance
        Write-Pulse OK "Pushet $(@($events).Count) events, $(@($deployments).Count) deployments, $(@($devices).Count) enheter, $(@($governance.apps).Count) apper (feed: $($resp.events))"
    }
    catch { Write-Pulse ERR "Dashboard-push feilet: $($_.Exception.Message)" }

    if ($TeamsWebhookUrl) {
        # Dedupliser identiske kritiske varsler (samme tittel) per syklus
        $criticals = $events | Where-Object severity -eq 'critical' | Sort-Object title -Unique
        foreach ($critical in $criticals) {
            try { Send-TeamsAlert -Event $critical; Write-Pulse WARN "Teams-alarm sendt: $($critical.title)" }
            catch { Write-Pulse ERR "Teams-webhook feilet: $($_.Exception.Message)" }
        }
    }

    $state.lastRun = $cycleStart
    $state | ConvertTo-Json -Depth 5 | Set-Content $StatePath

    if ($Once) { break }
    Start-Sleep -Seconds $PollSeconds
}
