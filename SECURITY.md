# Security policy

## Reporting a vulnerability

Report security problems privately through GitHub's private vulnerability reporting for
this repository: **https://github.com/maskovli/entragate/security/advisories/new**. Do not
open a public issue, and do not put tenant IDs, user principal names or tokens in the
report.

Include what you ran, the version (`(Get-Module EntraGate -ListAvailable).Version`), what you
expected, what happened, and whether a tenant write was involved. The maintainer aims to
acknowledge within seven days. Fixes ship as a patch release and are recorded in
`CHANGELOG.md`; you are credited in the advisory unless you prefer not to be.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.2.x   | Yes |
| 0.1.x   | No. Stubs only; upgrade to 0.2.x |

## What EntraGate is, security-wise

EntraGate runs as the signed-in operator with **delegated** Microsoft Graph permissions
through the Microsoft Graph PowerShell SDK, interactive browser sign-in only (device code
flow was removed in 0.2.0). It has no app registration, service principal or secrets of its
own. Effective access is the intersection of the consented scopes below and the operator's
active directory roles: an eligible but unactivated PIM role grants nothing, and a reader
account cannot write regardless of the scopes requested.

Azure resource PIM uses the Az modules (`Connect-AzAccount`) against the signed-in tenant's
enabled subscriptions only.

## What EntraGate writes to a tenant

Every write sits behind `ShouldProcess` (`-WhatIf` previews it, `-Confirm:$false` is for
scripted use), an explicit confirmation in the interactive menu, and a read-back before it
is reported as done. Failures are reported per object and the batch continues.

| Command | Writes |
|---|---|
| `Invoke-GatePim` | PIM activation and deactivation requests for Directory roles, PIM for Groups and Azure resource roles |
| `Invoke-GateAccessReview` | Approve or deny decisions on access reviews assigned to the signed-in reviewer, with a justification |
| `New-GateUser`, `Copy-GateUser` | Create a user, set the manager, add group memberships, assign licenses |
| `Invoke-GateBreakGlass` | Behind a typed `CREATE`: create cloud-only emergency access accounts, set the password never to expire, assign permanent Global Administrator, create the Conditional Access exclusion group and add the accounts to it, issue a Temporary Access Pass |
| `Invoke-GateGuestLifecycle` | Disable stale guest accounts (`accountEnabled = false`, reversible) |
| `Update-EntraGate` | Nothing in the tenant. It updates the local install (`git pull --ff-only` or `Update-Module`) |

## What EntraGate never writes

- **Conditional Access policies.** `Invoke-GateConditionalAccess` is read-only by design: a
  partial PATCH replaces the nested `users` object wholesale and can wipe exclusions, so CA
  edits belong in the portal or a dry-run-first script.
- **Identity Protection state.** `Invoke-GateRiskyUsers` only reads. Dismissing or confirming
  risk needs `IdentityRiskyUser.ReadWrite.All`, which is deliberately not requested.
- **Deletions.** No `DELETE` request and no `Remove-Mg*` cmdlet exists in the module. Guests
  are disabled, never deleted.
- **App registrations, credentials and license SKUs.** `Invoke-GateExpiringSecrets` and
  `Invoke-GateLicenseOverview` only read.
- **Anything from `posture/`.** The posture toolkit has no write path. A Pester test fails
  the build if a write method or a `ReadWrite` scope appears there.
- **The dashboard** only reads. A counter it could not read shows `n/a`, never `0`.

## Local state and secrets

- `~/.entragate/config.json` is maintained by the operator; EntraGate only reads it.
- `~/.entragate/profiles.json` is written by EntraGate: tenant display name, tenant ID,
  primary domain, the account last used and when. No tokens.
- Tokens live in the Graph SDK and Azure.Identity token caches, not in EntraGate. On a tenant
  switch EntraGate deletes the SDK's account hint (`~/.mg/mg.authrecord.json`), nothing else.
- Generated temporary passwords (`New-GateUser`, `Copy-GateUser`) and Temporary Access Passes
  (`Invoke-GateBreakGlass`) are shown once in the terminal, or placed on the clipboard with
  `-PasswordToClipboard`, and are never written to disk or logs by EntraGate. Clear the
  terminal scrollback after provisioning.

## Delegated Graph scopes requested at sign-in

All scopes are requested together at the first sign-in so one consent covers the whole tool
(`$script:ReadScopes` and `$script:WriteScopes` in `Private/Auth.ps1`). They are listed
separately here so the write surface is visible at a glance.

**Read**

| Scope | Used by |
|---|---|
| `User.Read` | The signed-in user's own profile |
| `Directory.Read.All` | Users, groups, roles (dashboard, all views) |
| `Organization.Read.All` | Tenant name, verified domains, subscribed SKUs (license overview) |
| `RoleManagementPolicy.Read.Directory` | PIM policy rules for Directory roles (justification, ticket, maximum duration) |
| `RoleEligibilitySchedule.Read.Directory` | Eligible Directory roles |
| `RoleAssignmentSchedule.Read.Directory` | Active Directory role assignments |
| `RoleManagement.Read.Directory` | Role definitions, break-glass health |
| `Group.Read.All` | PIM for Groups, group memberships |
| `PrivilegedAccess.Read.AzureADGroup` | PIM for Groups |
| `PrivilegedEligibilitySchedule.Read.AzureADGroup` | Eligible group memberships |
| `Application.Read.All` | App registrations and credentials (expiring secrets) |
| `IdentityRiskEvent.Read.All` | Risk detections |
| `IdentityRiskyUser.Read.All` | Risky users |
| `UserAuthenticationMethod.Read.All` | Break-glass passkey check |
| `Policy.Read.All` | Conditional Access policies, break-glass exclusion check |
| `AuditLog.Read.All` | Sign-in activity (guest staleness, break-glass last sign-in) |
| `Domain.Read.All` | Verified domains for tenant matching at sign-in |

**Write**

| Scope | Used by |
|---|---|
| `RoleAssignmentSchedule.ReadWrite.Directory` | PIM activation, Directory roles (`Invoke-GatePim`) |
| `RoleManagement.ReadWrite.Directory` | PIM activation, Directory roles (`Invoke-GatePim`); permanent role assignment for break-glass accounts |
| `PrivilegedAccess.ReadWrite.AzureADGroup` | PIM activation, Groups (`Invoke-GatePim`) |
| `PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup` | PIM activation, Groups (`Invoke-GatePim`) |
| `AccessReview.ReadWrite.All` | Access review decisions (`Invoke-GateAccessReview`) |
| `User.ReadWrite.All` | User lifecycle (`New-GateUser`, `Copy-GateUser`), break-glass accounts, guest disable |
| `Group.ReadWrite.All` | Group memberships, the break-glass CA exclusion group |
| `Directory.ReadWrite.All` | User lifecycle (manager, licenses) |
| `UserAuthenticationMethod.ReadWrite.All` | Temporary Access Pass for break-glass accounts (`Invoke-GateBreakGlass`) |

A read-only deployment can request `$script:ReadScopes` alone; the module keeps the two
lists apart for that reason.
