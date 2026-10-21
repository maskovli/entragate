# Permissions, roles and what EntraGate writes

This document is for the operator who signs in with EntraGate and for the security team of the
tenant it is used in. It lists every Microsoft Graph permission EntraGate requests, which menu
item uses which permission, the Microsoft Entra role each operation needs, and exactly which
objects the tool can write. The scope lists are taken from `Private/Auth.ps1`, the per-feature
behaviour from `Public/*.ps1`, and the role requirements from Microsoft Learn (retrieved
2026-10-21, links at the end).

## How EntraGate authenticates

- Delegated, interactive browser sign-in through the Microsoft Graph PowerShell SDK
  (`Connect-MgGraph`). There is no app-only access and no client secret anywhere in EntraGate.
- EntraGate does not ship its own app registration. It uses the SDK's built-in public client,
  **Microsoft Graph Command Line Tools** (application ID `14d82eec-204b-4c2f-b7e8-296a70dab67e`).
  Consent therefore lands on that enterprise application in the tenant and is shared with every
  other use of the Graph PowerShell SDK there. A dedicated EntraGate app registration with
  separate read-only and write consent is planned (`entragate-hardening-spec.md`, item EG-46)
  but not built.
- All scopes below are requested in **one** consent at the first sign-in, so a run never
  prompts twice. Nearly all of them require admin consent. In practice the first sign-in in a
  tenant must be done by an account that can consent on behalf of the organization, or an
  administrator must grant the permissions to Microsoft Graph Command Line Tools beforehand.
- Device code flow is deliberately not offered. Sign-in is browser-based only.
- The token is cached per user on the workstation (`-ContextScope CurrentUser`), so a second
  launch is silent. See *Local footprint* below.

### Effective permission is scope ∩ role

A delegated token lets EntraGate do what the signed-in user is allowed to do, and no more. Two
consequences matter in practice:

1. A consented scope is not enough. The account also needs a Microsoft Entra directory role that
   permits the operation, **active** at the time of the call. A role that is PIM-eligible but not
   activated yields a 403 with a perfectly valid token. Activate the role first (menu 1), then
   run the operation.
2. A missing role, scope or licence never shows up as "zero" in EntraGate. Counters that cannot
   be read render as `n/a`. *Could not read* is never presented as *nothing found*.

## Scopes requested

### Read scopes (17)

| Scope | Used for |
|---|---|
| `User.Read` | The signed-in user's own profile (`/me`) |
| `Directory.Read.All` | Users, groups, role assignments and domains for break-glass health and user provisioning lookups |
| `Organization.Read.All` | Tenant name, verified domains, subscribed SKUs (license overview) |
| `RoleManagementPolicy.Read.Directory` | PIM policy rules: maximum duration, justification and ticket requirements |
| `RoleEligibilitySchedule.Read.Directory` | Eligible directory roles (dashboard counter, PIM list) |
| `RoleAssignmentSchedule.Read.Directory` | Active directory roles (dashboard counter, PIM list) |
| `RoleManagement.Read.Directory` | Role definitions and permanent role assignments (break-glass Global Administrator check) |
| `Group.Read.All` | Groups and memberships for PIM for Groups and the break-glass exclusion group |
| `PrivilegedAccess.Read.AzureADGroup` | PIM for Groups: active memberships |
| `PrivilegedEligibilitySchedule.Read.AzureADGroup` | PIM for Groups: eligible memberships |
| `Application.Read.All` | App registrations with their secrets and certificates (credential expiry) |
| `IdentityRiskEvent.Read.All` | Risk detections (risky users view) |
| `IdentityRiskyUser.Read.All` | Users at risk (dashboard counter, risky users view) |
| `UserAuthenticationMethod.Read.All` | Registered passkeys on break-glass accounts |
| `Policy.Read.All` | Conditional Access policies (CA overview, break-glass CA gaps, dashboard counter) |
| `AuditLog.Read.All` | `signInActivity` for break-glass last sign-in and guest staleness |
| `Domain.Read.All` | The tenant's initial `.onmicrosoft.com` domain for break-glass UPNs |

### Write scopes (9)

| Scope | Operation that needs it |
|---|---|
| `RoleAssignmentSchedule.ReadWrite.Directory` | PIM self-activation and self-deactivation of directory roles (`Invoke-GatePim`) |
| `RoleManagement.ReadWrite.Directory` | Permanent Global Administrator assignment for break-glass accounts (`Invoke-GateBreakGlass -Action Provision`). Also accepted by the PIM endpoints |
| `PrivilegedAccess.ReadWrite.AzureADGroup` | PIM for Groups activation (`Invoke-GatePim`) |
| `PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup` | PIM for Groups activation requests (`Invoke-GatePim`) |
| `AccessReview.ReadWrite.All` | Approve or deny access review decisions (`Invoke-GateAccessReview`). Also covers the read side, since `AccessReview.Read.All` is not requested separately |
| `User.ReadWrite.All` | Create users, set manager, set password policy, disable guests (`New-GateUser`, `Copy-GateUser`, `Invoke-GateBreakGlass`, `Invoke-GateGuestLifecycle`) |
| `Group.ReadWrite.All` | Create the break-glass exclusion group and add members; copy group memberships |
| `Directory.ReadWrite.All` | Requested for user provisioning as the broad fallback for directory writes. The module groups it with `Copy-GateUser` and `New-GateUser`. It is a candidate for removal when the read/write split is implemented |
| `UserAuthenticationMethod.ReadWrite.All` | Issue a Temporary Access Pass to a break-glass account |

### Azure (not Graph)

Azure resource PIM uses the Az PowerShell modules (`Az.Accounts`, `Az.Resources`) against Azure
Resource Manager, not Graph. `Connect-GateAzure` is only called when Azure Resources are included,
it validates that the Az identity matches the Graph identity, and it probes only subscriptions in
the signed-in tenant. Activation uses the signed-in user's own eligible Azure RBAC assignments.
Set `azureSubscriptionId` in `~/.entragate/config.json` to skip the Az subscription picker.

## Per feature: reads, writes and roles

The role column gives the least privileged built-in role Microsoft Learn documents for the
operation. Where EntraGate writes, the role for the write is given; where it only reads, the
role for the read.

| Menu / command | Reads | Writes | Role needed | Licence |
|---|---|---|---|---|
| Dashboard (startup) | Own PIM eligibility and active roles, own pending access reviews, break-glass health, CA policy states, risky users, app credentials | Nothing | Each section degrades on its own to `n/a`; see the rows below | Risky users need Entra ID P2 |
| 1 PIM Activation (`Invoke-GatePim`) | Own eligible and active roles, PIM policy rules, groups, Azure subscriptions | `roleAssignmentScheduleRequests` (selfActivate, selfDeactivate); PIM for Groups `assignmentScheduleRequests`; Azure RBAC activation via Az | No admin role. The account needs an **eligible** assignment for the role, and the session must have satisfied MFA (Graph requires MFA for self-activation) | Entra ID P2 or Entra ID Governance |
| 2 Access Reviews (`Invoke-GateAccessReview`) | Review definitions, instances and decisions where the signed-in user is a reviewer | `PATCH` on the decision item: Approve or Deny with justification | No admin role. Graph only accepts decisions from a user listed as reviewer on that instance | Entra ID P2 or Entra ID Governance |
| 3 Break-Glass, Health and CA gaps | Users matching the exclusion group or UPN prefix, their role assignments, registered methods, password policy and last sign-in; enabled CA policies | Nothing | Global Reader covers all checks. Security Reader covers the CA and role reads but not other users' authentication methods | Last sign-in needs Entra ID P1 |
| 3 Break-Glass, Provision and Issue TAP | As above | Create cloud-only users, set password never to expire, create the exclusion group and add members, assign **permanent Global Administrator**, issue a Temporary Access Pass | Create user: User Administrator. Add a user to a directory role: **Privileged Role Administrator**. Temporary Access Pass for an admin account: **Privileged Authentication Administrator**. In practice this is a Global Administrator task | None beyond the tenant |
| 4 User Provisioning (`New-GateUser`, `Copy-GateUser`) | Template user, groups, licences, manager | Create user, set manager, add group memberships, assign licences | User Administrator. Assign licence: License Administrator or User Administrator. Adding members to role-assignable groups: Privileged Role Administrator | Licences must be available in the tenant |
| 5 Conditional Access (`Invoke-GateConditionalAccess`) | All CA policies with conditions | Nothing. EntraGate never writes CA policies | Security Reader (also Global Reader, Conditional Access Administrator) | None |
| 6 Guest Lifecycle (`Invoke-GateGuestLifecycle`) | Guest users, invitation state, last sign-in | Disable the account (`accountEnabled = false`) only. Never deletes | User Administrator | `signInActivity` needs Entra ID P1. Without it no guest is ever classified as stale |
| 7 Risky Users (`Invoke-GateRiskyUsers`) | Users at risk, risk detections for the last 30 days | Nothing. Dismiss and confirm compromised are deliberately out of scope | Security Reader (also Security Operator, Global Reader, Security Administrator) | **Entra ID P2** |
| 8 App credential expiry (`Invoke-GateExpiringSecrets`) | App registrations with secrets and certificates | Nothing | Default user permissions can list app registrations; Global Reader reads all standard properties | None |
| 8 License overview (`Invoke-GateLicenseOverview`) | `subscribedSkus` | Nothing | Global Reader or Directory Readers | None |
| 9 Session & Auth, T Change tenant | `/me`, `/organization` | Nothing in the tenant. Updates the local profile store | Any member of the tenant | None |

## What EntraGate writes, and what it never writes

Every write goes through PowerShell `ShouldProcess`, so `-WhatIf` and `-Confirm` work on every
writing command, and the operator is asked before each change (interactive runs can answer
*Yes to All* once per batch).

Writes:

- **PIM**: self-activation and self-deactivation requests for the signed-in user. Nothing for
  other users.
- **Access reviews**: decisions on items where the signed-in user is the reviewer. Each decision
  is read back from Graph before it is reported as done.
- **Break-glass**: cloud-only users with permanent Global Administrator, the Conditional Access
  exclusion group and its members, password set to never expire, and an optional Temporary
  Access Pass. Guarded by a typed `CREATE` confirmation in addition to `ShouldProcess`.
- **User provisioning**: new users, manager, group memberships and licences. `Copy-GateUser`
  creates accounts with a `COPY_` prefix.
- **Guest lifecycle**: disabling an account. Reversible.
- **Locally**: `~/.entragate/profiles.json`.

Never:

- Conditional Access policies. A partial `PATCH` replaces the whole `users` object, so CA edits
  stay in the portal or in a dry-run-first script under `_standalone/`.
- Risky user remediation (dismiss, confirm compromised, confirm safe).
- Deleting users, guests or groups.
- Removing authentication methods or resetting passwords of existing users.
- App registrations, service principals or consent grants.
- Anything app-only or unattended.

The `ReadWrite` scopes are broader than the operations EntraGate performs: the token can do more
than the tool does. That is why the account you sign in with should be a dedicated
administrative identity with PIM-eligible roles, not a daily-use account.

## Local footprint on the workstation

| Path | Written by | Contents |
|---|---|---|
| `~/.entragate/config.json` | The operator | Per-tenant settings (naming conventions, budgets). Not secret, but it contains tenant identifiers and group names |
| `~/.entragate/profiles.json` | EntraGate | Saved tenant profiles: name, tenant GUID, primary domain, last account. No secrets |
| Graph SDK token cache | Microsoft Graph SDK (MSAL) | Access and refresh tokens, protected by the operating system (Keychain on macOS, DPAPI on Windows) |
| `~/.mg/mg.authrecord.json` | Microsoft Graph SDK | The one account hint the SDK remembers between launches. EntraGate manages it so a plain launch does not land in the previous tenant |
| Az context | Az PowerShell | Only when Azure Resources PIM has been used |

Generated passwords (user provisioning, break-glass) are shown once, or placed on the clipboard
with `-PasswordToClipboard`. EntraGate does not write them to disk.

On a shared workstation, use menu 9 `[D] Disconnect` to drop the Graph session, and sign in
again with `-ForceLogin` to pick a different account.

## Reducing exposure today

Until a dedicated app registration with separate read-only and write consent exists, the
practical controls are:

1. One dedicated administrative account per tenant, with phishing-resistant MFA and PIM-eligible
   roles only.
2. Grant admin consent deliberately. Know that the consent is for Microsoft Graph Command Line
   Tools and therefore covers every Graph PowerShell SDK user in that tenant.
3. Activate the smallest role for the shortest duration that completes the task, and deactivate
   when done (`Invoke-GatePim -PimAction Deactivate`).
4. When scripting, run writes with `-WhatIf` first.
5. The audit trail lives in the tenant: every PIM request, access review decision and directory
   change appears in the Microsoft Entra audit log under the signing account.

## Sources

Microsoft Learn, retrieved 2026-10-21:

- List roleAssignmentScheduleInstances, permissions and roles: <https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignmentscheduleinstances>
- Create roleAssignmentScheduleRequests, MFA required for self-activation: <https://learn.microsoft.com/graph/api/rbacapplication-post-roleassignmentschedulerequests>
- Create assignmentScheduleRequest (PIM for Groups): <https://learn.microsoft.com/graph/api/privilegedaccessgroup-post-assignmentschedulerequests>
- Update accessReviewInstanceDecisionItem: <https://learn.microsoft.com/graph/api/accessreviewinstancedecisionitem-update>
- List conditionalAccessPolicies: <https://learn.microsoft.com/graph/api/conditionalaccessroot-list-policies>
- List riskyUsers: <https://learn.microsoft.com/graph/api/riskyuser-list>
- List applications: <https://learn.microsoft.com/graph/api/application-list>
- List subscribedSkus: <https://learn.microsoft.com/graph/api/subscribedsku-list>
- Create temporaryAccessPassMethod: <https://learn.microsoft.com/graph/api/authentication-post-temporaryaccesspassmethods>
- Least privileged roles by task: <https://learn.microsoft.com/entra/identity/role-based-access-control/delegate-by-task>
- Overview of Microsoft Graph permissions: <https://learn.microsoft.com/graph/permissions-overview>
- Microsoft Graph Command Line Tools application ID: <https://learn.microsoft.com/troubleshoot/entra/entra-id/governance/verify-first-party-apps-sign-in>
- Manage emergency access accounts: <https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access>
