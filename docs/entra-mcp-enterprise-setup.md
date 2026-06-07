# Microsoft MCP Server for Enterprise — setup & operations runbook

Read-only, delegated identity oversight for Microsoft Entra via the **official** Microsoft MCP
Server for Enterprise (public preview). No custom server to host or maintain.

| | |
|---|---|
| **Server appId** | `e8c77dc2-69b3-43f4-bc51-3213c9d915b4` |
| **Endpoint** | `https://mcp.svc.cloud.microsoft/enterprise` |
| **Auth** | Delegated only — runs as the signed-in admin; app-only is **not** supported |
| **Access** | **Read-only** (Entra identity & directory insights + admin reporting) |
| **Tools** | `microsoft_graph_suggest_queries`, `microsoft_graph_get`, `microsoft_graph_list_properties` |
| **Throttling** | 100 calls / minute / user, plus standard Microsoft Graph limits |
| **Cloud** | Public cloud (global) only |
| **Cost** | No extra cost; you need the licences for the data you read (see below) |

Sources: [Overview](https://learn.microsoft.com/graph/mcp-server/overview) ·
[Get started](https://learn.microsoft.com/graph/mcp-server/get-started) ·
[Manage permissions](https://learn.microsoft.com/powershell/entra-powershell/how-to-manage-mcp-server-permissions) ·
[Sample prompts](https://learn.microsoft.com/graph/mcp-server/mcp-server-sample-prompts)

---

## 1. Prerequisites

- **PowerShell 7.2+** and **Microsoft.Entra.Beta 1.3.0+** (`Install-Module Microsoft.Entra.Beta -Scope CurrentUser -Force`).
- Provisioning/grant role: **Application Administrator** or **Cloud Application Administrator**
  (Privileged Role Administrator also works for grant management).
- A signed-in admin whose **own** directory roles cover the data they query — the server enforces
  the user's privileges, not just the granted scopes.
- Licences for the data you intend to read:

  | Domain | Scopes | Minimum licence |
  |---|---|---|
  | Users, groups & guests | `MCP.User.Read.All`, `MCP.Group.Read.All`, `MCP.GroupMember.Read.All`, `MCP.AuditLog.Read.All` | Entra ID Free / P1 |
  | PIM, roles & break-glass | `MCP.RoleManagement.Read.Directory`, `MCP.RoleAssignmentSchedule.Read.Directory`, `MCP.RoleEligibilitySchedule.Read.Directory` | **PIM → Entra ID P2 / ID Governance** |
  | Conditional Access & risk | `MCP.Policy.Read.ConditionalAccess`, `MCP.IdentityRiskyUser.Read.All`, `MCP.IdentityRiskEvent.Read.All`, `MCP.IdentityRiskyServicePrincipal.Read.All` | CA → P1; **risk data → P2** |
  | App registrations & secrets/certs | `MCP.Application.Read.All`, `MCP.DelegatedPermissionGrant.Read.All` | Entra ID Free / P1 |

> [!IMPORTANT]
> **Run all Entra PowerShell in a clean session: `pwsh -NoProfile`.**
> Microsoft.Entra (Entra PowerShell) and the Microsoft.Graph SDK both bundle
> `Microsoft.Graph.Authentication` at **different versions**, and .NET cannot load two versions of
> one strong-named assembly in the same session. Do **not** import EntraGate or run
> `Connect-MgGraph` / `Get-Mg*` in the session you use for the steps below. Symptom if you do:
> *"Could not load file or assembly 'Microsoft.Graph.Authentication' … Assembly with same name is already loaded."*
> `Enable-EntraMcpEnterprise.ps1` and `Get-EntraMcpClientGrants.ps1` both guard against this.

---

## 2. Provision the server and grant least-privilege scopes

Scripted (recommended — idempotent, guarded, prints an audit summary):

```powershell
pwsh -NoProfile
cd _standalone
./Enable-EntraMcpEnterprise.ps1 -WhatIf      # preview, no changes
./Enable-EntraMcpEnterprise.ps1              # provision server + grant 13 read-only scopes to VS Code
```

Manual equivalent (per Microsoft docs):

```powershell
Connect-Entra -Scopes 'Application.ReadWrite.All','Directory.Read.All','DelegatedPermissionGrant.ReadWrite.All'
$scopes = @(
  'MCP.User.Read.All','MCP.Group.Read.All','MCP.GroupMember.Read.All','MCP.AuditLog.Read.All',
  'MCP.RoleManagement.Read.Directory','MCP.RoleAssignmentSchedule.Read.Directory','MCP.RoleEligibilitySchedule.Read.Directory',
  'MCP.Policy.Read.ConditionalAccess','MCP.IdentityRiskyUser.Read.All','MCP.IdentityRiskEvent.Read.All','MCP.IdentityRiskyServicePrincipal.Read.All',
  'MCP.Application.Read.All','MCP.DelegatedPermissionGrant.Read.All'
)
Grant-EntraBetaMCPServerPermission -ApplicationName 'VisualStudioCode' -Scopes $scopes
```

The first `Grant-*` call provisions the server service principal in the tenant. Grants are
**additive** — they preserve any scopes the client already holds. Omitting `-Scopes` grants **all**
41 MCP scopes; we deliberately do not do that.

---

## 3. Connect a client

### 3a. Visual Studio Code (fastest validation)

The predefined VS Code client is the quickest way to prove the server + scopes work, independent of
any Claude wiring.

1. Install the **Microsoft MCP Server for Enterprise** MCP server in VS Code (MCP install link in the
   [Get started](https://learn.microsoft.com/graph/mcp-server/get-started) doc) and sign in with an admin account.
2. Open Copilot Chat in **Agent** mode and ask: *"How many users are in my tenant?"*
3. The response shows the tools invoked, the Graph call executed, and the natural-language answer.

### 3b. Claude Desktop / claude.ai (predefined client)

Use the predefined `Claude` client. In the directory it appears as **"M365 MCP Client for Claude"**.

```powershell
./Enable-EntraMcpEnterprise.ps1 -ClientName Claude
```

Then add the connector in Claude Desktop / claude.ai and authenticate when prompted.

### 3c. Claude Code (CLI) — custom app registration

Entra ID does **not** support OAuth Dynamic Client Registration (DCR), which is Claude Code's default
remote-MCP path. So we pin a pre-registered app with a fixed loopback redirect.

**Scripted (recommended):** `./Register-EntraMcpClientApp.ps1` does steps 1–2 below in one command —
creates the Web app + loopback redirect + client secret + service principal, then grants the
least-privilege scopes and prints the `claude mcp add` line. Manual steps follow for reference.

1. **Register an app** (single-tenant):
   - Platform **Web** (confidential client — Microsoft's guidance for custom connectors to this server),
     redirect URI `http://localhost:8080/callback`.
   - Create a **client secret** (Certificates & secrets). Treat it as a control-plane (Tier-0)
     credential — store/rotate it in **Key Vault**, never in source or plaintext config.
   - Note the **Application (client) ID**.
2. **Grant the scopes** to that app:
   ```powershell
   ./Enable-EntraMcpEnterprise.ps1 -ClientAppId <appId>
   ```
3. **Add the server in Claude Code** (verified flags, Claude Code 2.1.146+):
   ```bash
   claude mcp add --transport http entra-enterprise https://mcp.svc.cloud.microsoft/enterprise \
     --client-id <appId> --callback-port 8080 --client-secret
   ```
   `--client-secret` prompts once and stores the secret in the OS keychain (or set `MCP_CLIENT_SECRET`).
   Use `-s project` to write a shared `.mcp.json`, or `-s user` for all your projects.
4. In Claude Code run `/mcp` and complete the browser sign-in.

> [!NOTE]
> **To confirm at first connect:** whether this server accepts a public (PKCE, no-secret) client — if
> so you can drop the secret and register the app as a public client. If the OAuth handshake fails,
> verify the redirect URI matches exactly (`http://localhost:8080/callback`) and that admin consent
> was granted for the MCP scopes.

---

## 4. Verify & audit

```powershell
pwsh -NoProfile
cd _standalone
./Get-EntraMcpClientGrants.ps1            # every MCP client + its granted scopes
./Get-EntraMcpClientGrants.ps1 -ExportCsv # + timestamped CSV snapshot for change control
```

Confirm only approved clients hold a grant and none is over-permissioned. Re-run after any change and
keep the CSV with the change record.

---

## 5. Governance

- **Least privilege**: grant only the domains in use; trim with `Revoke-EntraBetaMCPServerPermission`.
- **Identity boundary**: the server is delegated and read-only; every action is the signed-in admin's,
  so normal sign-in/audit logs attribute it to a person — keep using PIM for the admin's roles.
- **Client credential = Tier-0**: any client secret/certificate is a control-plane credential. Key
  Vault storage, rotation, Conditional Access on the client app, and sign-in monitoring apply.
- **Periodic review**: run the audit on a schedule; alert on new MCP client grants in Sentinel.

---

## 6. Roll back / disable

```powershell
# Remove specific scopes from a client
Revoke-EntraBetaMCPServerPermission -ApplicationName 'VisualStudioCode' -Scopes 'MCP.IdentityRiskyUser.Read.All'

# Remove a client's access entirely (deletes its OAuth2 permission grant)
Revoke-EntraBetaMCPServerPermission -ApplicationName 'VisualStudioCode'

# Kill switch: disable the whole MCP Server in the tenant (it is Microsoft-owned and cannot be deleted)
Connect-Entra -Scopes 'Application.ReadWrite.All'
$sp = Get-EntraBetaServicePrincipal -Filter "appId eq 'e8c77dc2-69b3-43f4-bc51-3213c9d915b4'"
Set-EntraBetaServicePrincipal -ServicePrincipalId $sp.Id -AccountEnabled $false
```
