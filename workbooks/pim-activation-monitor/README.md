# PIM Activation Monitor (Azure Monitor workbook)

Tenant-wide view of every successful **Privileged Identity Management (PIM) activation**: who
activated what, from which country and IP address, for how long, and how sensitive the role is.
Roles are classified into three lamps that drive tiles, charts, grids and the map:

| Lamp | Class | Default content | Spirhed tier model |
|---|---|---|---|
| Red | **Critical** | Global Administrator, Privileged Role Administrator, Privileged Authentication Administrator, Hybrid Identity Administrator, Partner Tier1/Tier2 Support, Domain Name Administrator, External Identity Provider Administrator, Application Administrator, Cloud Application Administrator, Conditional Access Administrator, Directory Synchronization Accounts, Azure Owner / User Access Administrator / RBAC Administrator | P0 (control plane) |
| Yellow | **High** | Security, Authentication, Authentication Policy, User, Groups, Helpdesk, Password, Exchange, SharePoint, Teams, Intune, Compliance, Identity Governance, Lifecycle Workflows, Attribute Assignment, Azure DevOps Administrator, Global Reader, Directory Writers, Azure Contributor, Key Vault Administrator | P1 (management plane) |
| Green | **Standard** | Everything else | P2 / T1 |

Both lists are **workbook parameters** (comma-separated, case-insensitive), so a tenant can adapt
the classification in the UI without touching the template. PIM for Groups activations match on
the group name as well as the role.

## What is on the page

1. **Lamps**: eight tiles with sparklines. All / Critical / High / Standard activations, distinct
   users, countries seen, activations from outside the home country, activations without MFA.
2. **Timeline**: activations per day stacked by severity (red / yellow / green).
3. **Map + country grid**: bubble size = activations, colour = critical activations; the grid
   shows worst role per country, whether it is the home country, users, distinct IPs.
4. **Roles**: one row per role with lamp, scope (Entra role / Group / Azure resource), count,
   trend, users, countries, average activation duration. Selecting a row filters the list at the bottom.
5. **Users**: one row per user with worst lamp, critical count, roles, countries, IPs,
   outside-home and no-MFA counters. Selecting a row filters the list at the bottom.
6. **Findings**: critical roles activated off-hours (06-18 UTC, weekdays), activations from
   outside the home country, activations without MFA, missing justification, unknown location.
7. **Hour of day** distribution by severity.
8. **Activation list**: every activation with time, lamp, user, role, location, IP, duration,
   MFA, approval, justification, browser and role assignment request ID. Exportable to Excel.

Home country is a parameter; left blank it is the most common activation country in the range.

## Data source and field mapping

`AuditLogs` where `LoggedByService == 'PIM'`, `OperationName == 'Add member to role completed
(PIM activation)'` and `Result == 'success'`, joined to `SigninLogs` on IP address for country,
city and coordinates (`LocationDetails`). Field mapping was verified against live PIM events via
Microsoft Graph `/auditLogs/directoryAudits` (Entra roles, September 2026):

| Workbook column | Source |
|---|---|
| Role, RoleId | `TargetResources[type == 'Role'].displayName / .id` |
| User | `InitiatedBy.user.userPrincipalName`, fallback `TargetResources[type == 'User'].userPrincipalName` |
| IPAddress | `AdditionalDetails['ipaddr']` (note: `InitiatedBy.user.ipAddress` is **null** on PIM completion events) |
| Justification, StartTime, ExpirationTime, MFA, approval, UserAgent, RequestId | `AdditionalDetails` keys `Justification`, `StartTime`, `ExpirationTime`, `IsAuthenticatedWithMfa`, `IsActivationRequireApproval`, `UserAgent`, `RoleAssignmentRequestId` |
| Scope | `Category`: RoleManagement = Entra role, GroupManagement = Group, ResourceManagement = Azure resource |
| Country, City, Latitude, Longitude | Most recent `SigninLogs` row with the same `IPAddress` (7-day look-back before the range) |

PIM for Groups and Azure resource activations use the same operation name and are handled
generically; their `TargetResources` layout was not available in the reference tenant when this
was built, so verify the Role / Group columns in your tenant the first time they appear.

**Workspace requirements:** Entra ID diagnostic settings streaming `AuditLogs` and `SigninLogs`
to the Log Analytics workspace. Activations from an IP with no sign-in in the window show as
*Unknown* location (listed under Findings so the gap is visible, not hidden).

## Files

| File | Purpose |
|---|---|
| `Build-PimActivationWorkbook.ps1` | Generator. Holds the shared KQL base once and emits the two files below. Edit this, not the JSON. |
| `PimActivationMonitor.workbook.json` | Gallery template. Paste into **Azure Monitor > Workbooks > New > Advanced Editor**. |
| `azuredeploy.json` | ARM template (`microsoft.insights/workbooks`). |
| `Test-PimActivationWorkbookQueries.ps1` | Verifies every query: offline parse and semantic analysis with Microsoft's Kusto.Language against the AuditLogs/SigninLogs schema, plus an optional live run with `-WorkspaceId`. Exit code 1 on failure. |

## Deploy

Azure Monitor gallery (subscription-wide, any workspace selectable in the workbook):

```bash
az deployment group create --resource-group <rg> --template-file azuredeploy.json --parameters workbookDisplayName="PIM Activation Monitor"
```

Attached to a workspace or Microsoft Sentinel instead:

```bash
az deployment group create --resource-group <rg> --template-file azuredeploy.json --parameters workbookSourceId=/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<workspace>
```

Pass a fixed `workbookId` GUID to update an existing deployment in place. Readers need
**Log Analytics Reader** on the workspace and **Workbook Reader** on the workbook.

## Verify

```bash
pwsh ./Test-PimActivationWorkbookQueries.ps1
```

```bash
pwsh ./Test-PimActivationWorkbookQueries.ps1 -WorkspaceId <workspace customer ID>
```

## Regenerate after edits

```bash
pwsh ./Build-PimActivationWorkbook.ps1
```
