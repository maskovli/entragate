# Entra IAM oversight playbook — Microsoft MCP Server for Enterprise

Curated **read-only** prompts for day-to-day identity oversight through the MCP server, grouped by
the four domains we grant. Each prompt notes the MCP scope it relies on. The server can only **read**
— it surfaces the underlying Microsoft Graph call so you can lift it into a script or into EntraGate
for any remediation.

> **Before you start**
> - **Read-only.** Nothing here changes the tenant. Remediation is manual or via EntraGate.
> - **Throttling:** 100 calls/min/user. Avoid repeatedly enumerating the whole directory.
> - **Licences:** PIM and risk prompts need Entra ID **P2 / ID Governance**, or they return empty.
> - **Your roles matter:** the server enforces the signed-in admin's privileges, not just the scopes.

---

## 1. Users, groups & guests
Scopes: `MCP.User.Read.All`, `MCP.Group.Read.All`, `MCP.GroupMember.Read.All`, `MCP.AuditLog.Read.All`

- "How many users — and how many guest users — are in the tenant?"
- "List user accounts that haven't signed in for the last 90 days." *(User + AuditLog)*
- "List disabled user accounts." / "Show me recently created users." / "Show recently deleted users."
- "List users synced from on-premises Active Directory."
- "Find groups without owners." *(ownerless-group hygiene)*
- "List members of `<group>`." / "Which groups is `<user@domain>` a member of?"
- **Spirhed:** "List guest accounts with no sign-in in the last 90 days." *(stale-guest cleanup)*
- **Spirhed:** "List security groups whose name does not start with our tier prefix (Enterprise/Specialized/Privileged)." *(naming-standard drift — see the tier-model skill)*

## 2. PIM, roles & break-glass
Scopes: `MCP.RoleManagement.Read.Directory`, `MCP.RoleAssignmentSchedule.Read.Directory`, `MCP.RoleEligibilitySchedule.Read.Directory` (+ `MCP.Policy.Read.ConditionalAccess`, `MCP.User.Read.All` for break-glass checks)

- "List all Global Administrators." / "Which roles is `<user@domain>` assigned to?"
- "Show active PIM role assignments." *(RoleAssignmentSchedule)*
- "Who is eligible for the `<role name>` role?" *(RoleEligibilitySchedule)*
- "List permanent (standing) privileged role assignments that are active and not time-bound through PIM." *(find standing admin access — high-value governance)*
- **Spirhed (break-glass):** "List the emergency-access accounts and confirm each has Global Administrator assigned as permanent active (not PIM-eligible)."
- **Spirhed (break-glass):** "Which enabled Conditional Access policies do **not** exclude the break-glass exclusion group?" *(cross-checks the gap that `New-EntraBreakGlassAccounts.ps1` reports)*

## 3. Conditional Access & risk
Scopes: `MCP.Policy.Read.ConditionalAccess`, `MCP.IdentityRiskyUser.Read.All`, `MCP.IdentityRiskEvent.Read.All`, `MCP.IdentityRiskyServicePrincipal.Read.All` (+ `MCP.AuditLog.Read.All` for risky sign-ins)

- "List all Conditional Access policies and their state (enabled / report-only / disabled)."
- "Which Conditional Access policies are still in report-only or disabled?"
- "Is MFA required for all administrator roles? Show any gaps." *(combines roles + CA)*
- "List high-risk users." *(IdentityRiskyUser)* / "Show recent risk detections." *(IdentityRiskEvent)*
- "List risky service principals / workload identities." *(IdentityRiskyServicePrincipal)*
- **Spirhed:** "Find CA policies with no MFA or device-compliance grant control." *(weak-policy review)*

## 4. App registrations & secrets/certs
Scopes: `MCP.Application.Read.All`, `MCP.DelegatedPermissionGrant.Read.All`

- "How many applications are registered?" / "List app registrations with their owners."
- "Show me applications from external publishers." / "Who owns `<application name>`?"
- **Spirhed:** "List app registrations with client secrets or certificates expiring in the next 60 days." *(credential-expiry hygiene — complements `Export-EntraAppRegistrations.ps1`)*
- **Spirhed:** "List applications that hold admin-consented high-privilege Microsoft Graph permissions." *(over-privileged apps)*
- **Spirhed:** "List delegated permission grants that look over-scoped or consented tenant-wide." *(consent hygiene — DelegatedPermissionGrant)*

---

## From insight to action
The server is the **oversight** half. When a prompt surfaces something to fix:
- Re-use the Graph call it shows you in a script, or
- Drive the change through **EntraGate** (PIM activation, break-glass, user provisioning) or the
  `_standalone/` scripts — which keep the write path delegated, auditable, and tier-aware.

Write/automation against Entra is intentionally **out of scope** for this read-only server.
