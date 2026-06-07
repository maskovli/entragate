# EntraGate — `_standalone/` scripts

Standalone, single-file PowerShell tools for **Microsoft Entra ID** governance, oversight and
operations. Each script runs on its own (no module import required) and is the working reference that
the [EntraGate](https://github.com/maskovli/entragate) module migrates from.

> **Author:** Marius A. Skovli · **License:** MIT (see [`../LICENSE`](../LICENSE)) · **Requires:** PowerShell 7.2+
>
> Every script carries a metadata block in its `.NOTES`. Run `Get-Help ./<script>.ps1 -Full` for full usage.

## ⚠️ Two module families — do not mix in one session

These scripts use two **mutually incompatible** PowerShell module families:

| Family | Used by | Notes |
|---|---|---|
| **Microsoft.Graph SDK** (`Microsoft.Graph.*`) | All scripts except the MCP ones | Governance, export, hygiene, PIM, break-glass |
| **Microsoft.Entra.Beta** (Entra PowerShell) | The three `*-EntraMcp*` scripts | MCP Server for Enterprise enablement |

Both bundle **different versions of `Microsoft.Graph.Authentication`**, and .NET cannot load two
versions of one assembly in a single session. **Run the MCP scripts in a clean `pwsh -NoProfile`
session**, separate from any session that has imported the EntraGate module or the Microsoft.Graph
SDK. The MCP scripts guard against this and fail fast with guidance.

## Conventions

- **Auth:** delegated / interactive sign-in; least-privilege scopes per script (listed below).
- **Output:** CSV / NDJSON reports written to the working directory (or `-OutputDir`).
- **Safety:** write-capable scripts support `-WhatIf`; secrets are shown once and never committed (`*-secret*` is git-ignored).
- **Headers:** standardized `.NOTES` metadata block — Name, Project, Repository, Author, Created, Modified, Version, Requires, License.

---

## Microsoft MCP Server for Enterprise — read-only oversight

Adopt Microsoft's **official, read-only** MCP server for natural-language Entra oversight from an MCP
client (Claude, VS Code, …). Delegated only; no write operations. Full setup/operations runbook:
[`../docs/entra-mcp-enterprise-setup.md`](../docs/entra-mcp-enterprise-setup.md). Oversight prompt
playbook: [`../docs/entra-mcp-playbook.md`](../docs/entra-mcp-playbook.md).
*(These use `Microsoft.Entra.Beta` — clean `pwsh -NoProfile` session required.)*

| Script | Purpose |
|---|---|
| **Enable-EntraMcpEnterprise.ps1** | Provisions the MCP Server for Enterprise service principal and grants a least-privilege, four-domain **read-only** MCP scope set to a chosen client (VS Code / Claude / custom app). `-WhatIf`, prints an audit summary. |
| **Register-EntraMcpClientApp.ps1** | Registers/reuses a single-tenant Web app (loopback redirect + client secret + service principal) for connecting the Claude Code CLI, then grants the scopes. Prints the ready-to-run `claude mcp add` command. |
| **Get-EntraMcpClientGrants.ps1** | Tenant-wide audit of every MCP client and its granted scopes; flags broad / over-permissioned grants; optional CSV snapshot. Read-only. |

## Privileged access

| Script | Purpose · key parameters · scopes |
|---|---|
| **Activate-EntraPimRoles.ps1** | Interactive **PIM activation / deactivation** across Entra directory roles, PIM-for-Groups (member/owner) and Azure resource roles. Params: `-Action` (Activate/Deactivate/List…/Report), `-Target`, `-Duration` (e.g. `1h30m`), `-Justification`, `-Roles`, `-Ticket*`. Scopes: `RoleAssignmentSchedule.ReadWrite.Directory`, `RoleManagement.ReadWrite.Directory`, `PrivilegedAccess.ReadWrite.AzureADGroup`, … (+ `Az.Accounts`/`Az.Resources` for Azure resources). |
| **New-EntraBreakGlassAccounts.ps1** | Provisions cloud-only **emergency-access** accounts to Microsoft best practice: permanent active Global Administrator, CA-exclusion group, optional Temporary Access Pass, plus a CA-gap report and Sentinel KQL. Idempotent, `-WhatIf`. Params: `-Count`, `-Prefix`, `-ExclusionGroupName`, `-IssueTap`. Scopes: `User.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `Group.ReadWrite.All`, `UserAuthenticationMethod.ReadWrite.All`, `Policy.Read.All`, `Domain.Read.All`. |

## Identity governance & hygiene

| Script | Purpose · key parameters · scopes |
|---|---|
| **Invoke-EntraAccessReview.ps1** | Rule-based automation of **access-review** decisions for the signed-in reviewer; **dry-run by default** (PATCH only with `-Commit`). Ordered rules → Approve/Deny/ManualReview, NDJSON audit log, `-WhatIf`. Params: `-ReviewName`, `-MaxDecisions`, `-LogPath`, `-Commit`. Scopes: `AccessReview.ReadWrite.All`, `User.Read.All`, `AuditLog.Read.All`. |
| **Find-EntraShadowAccounts.ps1** | Detects potential **duplicate / shadow accounts** and finds users by phone/email across UPN, mail, proxyAddresses, phones, identities and auth methods. CSV outputs with similarity + risk score. Params: `-UserQuery` / `-AllUsers`, `-Phone`, `-Email`, `-NameSimilarityThreshold`. Scopes: `User.Read`, `Directory.Read.All`, `UserAuthenticationMethod.Read.All`. |

## Inventory & export

| Script | Purpose · key parameters · scopes |
|---|---|
| **Export-EntraAppRegistrations.ps1** | Exports all **app registrations** with permissions (configured & granted, delegated & application — GUIDs resolved), owners, and **expiring secrets/certificates**. Outputs a summary CSV + a permissions CSV. Params: `-ExpiringDays` (default 30), `-OutputDir`. Scopes: `Application.Read.All`, `Directory.Read.All`, `DelegatedPermissionGrant.Read.All`. |
| **Export-AzureRbacAssignments.ps1** | Recursively exports **Azure RBAC** assignments from a Tenant Root Group / management group / subscription, plus a roles-in-use report. Params: `-ExportPath`, `-Recurse`, `-IncludeClassicAdmins`, `-OutputJson`. Uses **Az** (`Az.Accounts` / `Az.Resources`); relies on the signed-in user's Azure RBAC read access (no Graph scopes). |

---

## Usage

```powershell
# Discover full usage for any script
Get-Help ./New-EntraBreakGlassAccounts.ps1 -Full

# Preview first with -WhatIf where supported
./New-EntraBreakGlassAccounts.ps1 -TenantId contoso.onmicrosoft.com -WhatIf

# MCP scripts: clean session only
pwsh -NoProfile
./Enable-EntraMcpEnterprise.ps1 -WhatIf
```

See [`../CHANGELOG.md`](../CHANGELOG.md) and the repository [`../README.md`](../README.md) for the EntraGate module itself.
