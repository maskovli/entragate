# Project Ridge — Identity · Endpoint · XDR · Governance

> Working product name: **Project Ridge**. The PowerShell identity/access module keeps its name, **EntraGate**, and feeds Ridge.

Live security dashboard for Microsoft Entra ID, Intune, and Defender XDR, following
the same pattern as the Azure Local Monitor: a collector polls Microsoft Graph and
pushes normalized state to a small web app that renders it in real time and alerts
to Teams. The dashboard opens on an executive **Overview** (key `0`) and drills down
into operator tabs — Identity, Endpoint, XDR, Governance (keys `1`–`4`). State is
persisted to a durable file store, so it survives a server restart.

```
┌──────────────────┐   POST /api/ingest    ┌─────────────────┐   SSE   ┌──────────┐
│ Watch-EntraPulse │ ────────────────────> │ pulse server    │ ──────> │ Browser  │
│ (PowerShell,     │                       │ (Node, no deps, │         │ Overview │
│  Microsoft Graph)│ ──> Teams webhook     │  durable store) │         │ + tabs   │
└──────────────────┘     (critical only)   └─────────────────┘         └──────────┘
```

## Tabs and signals

### Overview (executive landing)

The default surface for IT/OT leadership — a projection over the same signal store,
no extra Graph calls. **Domain posture** RAG cards (Identity, Endpoint, XDR,
Governance, Service Health, Certificates) each roll up the worst severity the
collector already classified and drill down to the tab that justifies them.
**Disruption Watch** surfaces only Sev0/Sev1 signals (break-glass sign-in, expired/
expiring certs, active incidents, noncompliant spikes). **Coverage & compliance**
and **What changed** summarise posture and period-over-period deltas. A missing
section degrades its card to *unknown* — never a faked *healthy*.

> The RAG roll-up and Sev mapping here are mechanical interim rules; the final
> posture/trend spec is owned by the Design thread (RIDGE-DESIGN.md §7). The
> authoritative Sev tier moves to the collector with the canonical-envelope work.

### Identity
| Tile / view | Graph source (verified) | Notes |
|---|---|---|
| Active users | `GET /users?$filter=accountEnabled eq true and userType eq 'Member'&$count=true` | needs `ConsistencyLevel: eventual` |
| Guest users | `GET /users?$filter=userType eq 'Guest'&$count=true` | |
| App service principals | `GET /servicePrincipals?$filter=servicePrincipalType eq 'Application'&$count=true` | excludes MS first-party SPs |
| Active PIM sessions | `GET /roleManagement/directory/roleAssignmentScheduleInstances?$filter=assignmentType eq 'Activated'` | directory roles only |
| MFA gaps | `GET /reports/authenticationMethods/userRegistrationDetails?$filter=isMfaCapable eq false&$count=true` | **P1/P2** |
| Sign-in world map | `GET /auditLogs/signIns?$filter=createdDateTime ge {-24h}` → `location.geoCoordinates` | **P1/P2**; coords often null |

### Endpoint (Intune)
| Tile / view | Graph source (verified) | Notes |
|---|---|---|
| Compliance breakdown | `deviceManagement/managedDevices` grouped by `complianceState` | |
| OS split | `managedDevices.operatingSystem` (free-text, normalized) | |
| Enrolled (24h) | `managedDevices` filtered `enrolledDateTime gt {-24h}` | `gt`, not `ge` |
| Policy gaps | `deviceManagement/deviceConfigurationDeviceStateSummaries` (error+conflict) | classic profiles only |
| APNs certificate | `deviceManagement/applePushNotificationCertificate.expirationDateTime` | singleton |
| VPP tokens | `deviceAppManagement/vppTokens` (`state`, `expirationDateTime`) | note: `deviceAppManagement` |
| Autopilot / macOS enrollment cards | `deviceManagement/autopilotEvents` (beta) | phase/% is a heuristic |

### XDR
| Tile / view | Graph source (verified) | Notes |
|---|---|---|
| Secure Score | `GET /security/secureScores?$top=1` → `currentScore` / `maxScore` | tenant-wide M365 score |
| Active alerts by severity | `GET /security/alerts_v2?$filter=status eq 'new' or status eq 'inProgress'` | tally `severity` client-side |
| Active incidents | `GET /security/incidents?$filter=status eq 'active' or status eq 'inProgress'&$count=true` | |
| Risky users (H/M) | `GET /identityProtection/riskyUsers?$filter=riskState ne 'dismissed' and riskState ne 'remediated'` | **P2**; tally client-side |

Every tile is wrapped so a missing scope or license degrades gracefully — the tile is
simply omitted that cycle, the rest of the dashboard keeps working.

## Quickstart (local)

```bash
# 1. Start the dashboard
cd pulse/server
PULSE_API_KEY=dev-key node server.mjs        # open http://localhost:8080

# 2. Start the collector (separate terminal). First run consents to scopes.
pwsh ./pulse/collector/Watch-EntraPulse.ps1 `
    -DashboardUrl http://localhost:8080 -ApiKey dev-key `
    -BreakGlassUpn bg-admin-01@contoso.com
```

For a headless terminal (no browser handoff), use the device-code flow with a pinned
tenant — required because the `/common` endpoint can't resolve resource scopes
(AADSTS70011):

```bash
pwsh ./pulse/collector/Watch-EntraPulse.ps1 `
    -DashboardUrl http://localhost:8080 -ApiKey dev-key `
    -UseDeviceCode -TenantId <your-tenant-guid> -Once
```

## Regenerating the world map

`public/worldmap.js` is a pre-projected SVG path built offline from public-domain
country GeoJSON (no runtime CDN dependency):

```bash
node pulse/server/tools/make-worldmap.mjs /path/to/countries.geo.json
```

## Deploy to Azure Container Apps

```bash
az containerapp up \
  --name security-pulse --resource-group rg-pulse --location norwayeast \
  --source pulse/server --ingress external --target-port 8080 \
  --env-vars PULSE_API_KEY=<strong-random-key>
```

Run the collector wherever it can reach Graph and the dashboard: a workstation for
demos, or Azure Automation / a container job with app-only auth
(`-ClientId -TenantId -CertificateThumbprint`) for continuous operation. For app-only,
grant the application-permission equivalents of the scopes below and admin-consent them.

## Graph permissions and licensing

Read-only delegated scopes (union across all tabs):

```
User.Read.All  Application.Read.All  Directory.Read.All  AuditLog.Read.All
Reports.Read.All  RoleAssignmentSchedule.Read.Directory  IdentityRiskyUser.Read.All
DeviceManagementManagedDevices.Read.All  DeviceManagementConfiguration.Read.All
DeviceManagementServiceConfig.Read.All  DeviceManagementApps.Read.All
SecurityEvents.Read.All  SecurityAlert.Read.All  SecurityIncident.Read.All
```

- **MFA gaps**, **sign-in locations**, and **risky users** require **Entra ID P1/P2**
  (risky users needs P2 / ID Protection).
- **MFA gaps** scope is `Reports.Read.All` — *not* `AuditLog.Read.All`.
- `autopilotEvents` and per-device update/health reports are **beta** — field names may change.

## Not available in Microsoft Graph (roadmap)

The verification pass confirmed that several requested signals do **not** exist on
`graph.microsoft.com` and must come from a different surface. These tiles are
intentionally omitted from the Graph collector rather than faked:

| Requested | Where it actually lives |
|---|---|
| Exposure score, per-device exposure | Defender for Endpoint API `GET https://api.security.microsoft.com/api/exposureScore` (`Score.Read.All`) |
| Vulnerabilities / CVEs, attack surface | Defender for Endpoint API `/api/vulnerabilities`, or Graph `POST /security/runHuntingQuery` (KQL, `ThreatHunting.Read.All`) over `DeviceTvmSoftwareVulnerabilities` |
| Microsoft Secure Score **for Devices** | Defender for Endpoint API `/api/configurationScore` |
| Secure Boot 2026 CA / DB update readiness | Not in Graph; on-device Windows servicing/registry signal — surface via a custom inventory or proactive-remediation script |
| Windows feature/quality update per-device state | Intune Reports **export** API: `POST /deviceManagement/reports/exportJobs` (async), report names `FeatureUpdateDeviceState` / `QualityUpdateDeviceStatusByPolicy` |
| Devices with no compliance policy | Intune Reports export API, report `DevicesWithoutCompliancePolicy` |

A future collector mode can add a Defender for Endpoint API client (separate token
audience, `api.security.microsoft.com`) and an `exportJobs` poller to light up the
XDR exposure tiles and the Windows Update / Secure Boot endpoint tiles.

## Security notes

- Ingest is protected by a shared key (`x-api-key`); ingest is disabled until
  `PULSE_API_KEY` is set. Use a strong random value in anything non-local.
- The dashboard is unauthenticated by default. Beyond a demo, put Container Apps
  built-in authentication (EasyAuth) with Entra ID in front of it — the data
  (sign-in activity, device names, UPNs, alerts) is internal.
- The collector is read-only against Graph; it writes nothing back to the tenant.

## Known limitations

- Autopilot progress (% and phase) is a heuristic from phase durations — Autopilot
  does not expose per-step detail like Azure Local's 24-step model.
- Dashboard state is persisted to a durable JSON file (`PULSE_STATE_DIR`, default
  `pulse/server/.data/`), so Disruption Watch, history and last-known posture survive
  a restart. The store technology (file/SQLite/Azure Files) is an open design choice.
- Compliance drift is diffed between cycles, so the first cycle after a collector
  restart establishes a baseline and reports nothing.
- Sign-in `geoCoordinates` are frequently null (VPN, trusted/named locations, service
  sign-ins); those points are dropped, so the map under-counts.
- This is an operational pulse/demo surface, not a SIEM. Detections that matter belong
  in Sentinel / Defender XDR analytics rules.
```
