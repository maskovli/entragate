# EntraGate operator guide

A standard operating procedure for people who run EntraGate against a Microsoft Entra tenant:
consultants working across customer tenants and administrators of a single tenant. It covers
setup, the pre-flight checks before the first sign-in at a tenant, how to read the dashboard,
one procedure per menu item, scripted use, and troubleshooting.

Read [`permissions.md`](permissions.md) first if you are about to use EntraGate in a tenant for
the first time. It lists every permission the tool asks for and every object it can write.

## 1. What EntraGate is, and is not

EntraGate is a keyboard-driven terminal for the daily identity governance tasks that otherwise
mean clicking through the Entra admin center: activating PIM roles, deciding access reviews,
checking emergency access accounts, onboarding users, and keeping an eye on Conditional Access,
guests, risky users, expiring app credentials and licences.

It is not an investigation tool and not a policy editor. Risky user remediation, Conditional
Access changes and anything that needs the full context of the portal stay in the portal.
EntraGate shows you what needs attention and takes you there.

## 2. One-time setup on a workstation

### Prerequisites

| Component | Required | Notes |
|---|---|---|
| PowerShell 7.2 or later | Yes | `pwsh --version` |
| `Microsoft.Graph.Authentication` 2.15.0 or later | Yes | The only module needed to start |
| `Microsoft.Graph.Identity.Governance`, `Microsoft.Graph.Users`, `Microsoft.Graph.Users.Actions`, `Microsoft.Graph.Groups` | For PIM for Groups and user provisioning | Must be the **same version** as Authentication. EntraGate prints the exact install command when one is missing or skewed |
| `Microsoft.PowerShell.ConsoleGuiTools` | Optional | Interactive grid selector. Without it EntraGate falls back to numbered lists |
| `Az.Accounts`, `Az.Resources` | Only for Azure Resources PIM | Loaded lazily when Azure roles are included |
| A browser on the workstation | Yes | Sign-in is browser-based. Device code is not offered |

### Install

```powershell
git clone https://github.com/maskovli/entragate.git
./entragate/tools/Install-EntraGate.ps1        # symlink into the user module path
gate -NoDashboard                               # verify: header, sign-in, menu
```

The installer links the clone into your PowerShell module path so `gate` and `entragate` work
from any directory in any new shell. Use `-Copy` on a machine that should not track the clone,
and `-Uninstall` to remove it. Update later with `Update-EntraGate` (plain `Update-Module` does
not understand a linked install).

### Verify the installation

```powershell
Get-Module EntraGate -ListAvailable | Select-Object Name, Version, Path
Get-Module Microsoft.Graph.* -ListAvailable | Select-Object Name, Version | Sort-Object Name
```

All Graph modules should show one common version. If they do not, install the workload modules
at the Authentication module's version before the first sign-in.

## 3. Pre-flight at a new tenant

Do this once per tenant, before the first `gate -TenantId <tenant>`. It takes ten minutes and
saves an awkward conversation later.

1. **Agree the account.** Use a dedicated administrative account in that tenant, with
   phishing-resistant MFA and PIM-eligible roles. Not a daily-use identity, and not a guest
   account from another tenant unless the customer's access model prescribes it.
2. **Agree the consent.** The first sign-in asks for 26 delegated Graph scopes in one consent
   (17 read, 9 write). The consent is recorded on the enterprise application *Microsoft Graph
   Command Line Tools*, which every Graph PowerShell user in that tenant shares. Tell the
   customer's security contact what will be consented, and who will do it. The full list is in
   [`permissions.md`](permissions.md).
3. **Check licences.** Risky users need Entra ID P2. Sign-in activity (break-glass last sign-in,
   guest staleness) needs Entra ID P1. PIM and access reviews need P2 or Entra ID Governance.
   Without them the related counters show `n/a`, which is expected.
4. **Write the tenant's config entry** in `~/.entragate/config.json` (create the file if it does
   not exist). Keys under `tenants` may be the tenant GUID or any verified domain.

   ```json
   {
     "default": { "dashboardBudgetSeconds": 25 },
     "tenants": {
       "contoso.onmicrosoft.com": {
         "name": "Contoso",
         "breakGlassExclusionGroup": "CA-Exclude-BreakGlass",
         "breakGlassPrefix": "breakglass",
         "azureSubscriptionId": "00000000-0000-0000-0000-000000000000",
         "includeReviews": true,
         "secretExpiryWindowDays": 30,
         "guestStaleDays": 90
       }
     }
   }
   ```

   Ask the customer for their break-glass naming before you run the break-glass health check.
   With the wrong prefix and group name the check reports *no break-glass accounts found*,
   which is a finding about your config, not about their tenant.
5. **First sign-in.**

   ```powershell
   gate -TenantId contoso.onmicrosoft.com
   ```

   A browser opens. Sign in with the agreed account and, if you are the one consenting,
   tick *Consent on behalf of your organization*. The browser flow waits about two minutes and
   then gives up without an error, so complete it promptly. When EntraGate offers to save the
   tenant as a profile, accept it and give it the name you will use later with `-Tenant`.
6. **Read the first dashboard.** Note every `n/a` and its reason. Each one is either a missing
   licence, a missing consent, a role that is not active, or the time budget. Resolve or record
   it before you rely on the dashboard at that tenant.

## 4. Daily use

### Start

```powershell
gate                     # pick a saved profile; Enter = the cached sign-in, no browser
gate -Tenant Contoso     # a saved profile by name; its domain or GUID also work
gate -NoDashboard        # straight to the menu, about 1.5 s
```

The header shows the account and tenant you are signed in to. **Check it before every write.**
A tenant switch (`T`) restarts the session against the chosen tenant with a fresh sign-in.

### Reading the dashboard

The dashboard opens with one headline, for example `2 need attention · 2 healthy · 2 not
assessed · as of 11:41`, followed by three groups:

| Group | Contents |
|---|---|
| **Needs attention** | Red lines first (break-glass accounts failing checks, users at risk), then yellow (pending reviews, expiring credentials, no break-glass accounts found). Each line names the menu to go to |
| **Healthy** | Green lines: reads that succeeded with nothing to do, and the PIM line when roles are active |
| **Not assessed** | Sections that could not be read, each with the real reason. `access denied — …` names the missing scope, `not licensed — …` means the tenant lacks the licence, `time budget` means the collection ran out of time before this section |

A section under *Not assessed* is never shown as zero: *could not read* is never *nothing found*.
Fix the cause (activate the role, obtain consent, raise `dashboardBudgetSeconds`, or set
`includeReviews` to `false` for a tenant with a slow review scan), or record it as a known gap.

**Snapshot and refresh.** The previous run's dashboard renders immediately after sign-in, marked
`as of <time> · cached, refreshing…`, and fresh counters replace it with the change since last
time, for example `137 expired (+3 since 14 Oct)`. `D` refreshes on demand, and returning from
menu 1 re-collects the PIM section so an activated role shows up at once. With `-NoDashboard`,
`D` is how you collect the counters at all.

**Active roles.** The PIM line is a header, `● 3 PIM roles active · 32 eligible`, with one line
per active directory role beneath it: `T-06:10:32  Authentication Administrator`, soonest end
first, `permanent` for standing assignments, and `T-00:00:00 · expired` once an activation has
lapsed. In an interactive terminal the countdown ticks every second while the menu waits for
input; the first key you press stops it and is read by the menu as usual. The countdown uses
the end times already collected, so it costs no Graph calls.

### Menu map

| Key | Module | Reads | Writes |
|---|---|---|---|
| 1 | PIM Activation | Eligible and active roles | Activate / deactivate your own roles |
| 2 | Access Reviews | Decisions waiting on you | Approve / deny with justification |
| 3 | Break-Glass Accounts | Health of emergency access accounts, CA gaps | Provision or repair accounts, issue TAP (guarded) |
| 4 | User Provisioning | Template user, groups, licences | Create users, copy users |
| 5 | Conditional Access | Policies, user scope, break-glass gaps | Nothing |
| 6 | Guest Lifecycle | Guests by state and staleness | Disable stale guests |
| 7 | Risky Users | Users at risk, recent detections | Nothing |
| 8 | Apps & Licenses | Expiring credentials, SKU seats | Nothing |
| 9 | Session & Auth | Session info | Switch account, reload module, disconnect |
| D | Refresh dashboard | Re-collects the counters within the time budget | Nothing |
| T | Change tenant | Saved profiles | Restarts the session against another tenant |
| Q | Quit | | |

## 5. Procedures

Each procedure states when to use it, the steps, the decision rules, and how to verify.

### 5.1 Activate a PIM role

**When.** You need a privileged role for a specific task. Never activate "just in case".

**Steps.**

1. Menu `1`. EntraGate lists your eligible roles across directory roles, PIM for Groups and
   Azure resources (Azure is skipped when the tenant has no enabled subscriptions, and
   `Connect-GateAzure` is only called when Azure roles are included).
2. Select one or more roles. Roles that are already active are skipped.
3. Duration: Enter gives one hour. Use the shortest duration that completes the task. Formats
   `30m`, `1h`, `1h30m`, `0.5h` and `0,5h` are accepted.
4. Justification: required. Write what you are doing and for whom, with the change or ticket
   reference when one exists. A justification is audit evidence in the customer's tenant.
5. Ticket: answer `y` when the role's PIM policy requires a ticket number, or when your
   organization requires one. The policy prompts again if a required ticket, justification or
   shorter duration is missing, and retries the activation in place.
6. Confirm the `ShouldProcess` prompt per role.

**Afterwards.** Deactivate when the task is done rather than letting the activation run out:

```powershell
Invoke-GatePim -PimAction Deactivate
Invoke-GatePim -PimAction ListActive          # verify
```

**Scripted.**

```powershell
Invoke-GatePim -PimAction Activate -Target Directory -Roles 'User Administrator' `
  -Duration 1h -Justification 'CHG0012345 onboarding batch' -TicketSystem ServiceNow -TicketNumber CHG0012345
```

**If the activation fails with a claims or MFA error**, sign in again (`-ForceLogin`, or `[S]`
in menu 9) so the token carries a fresh MFA claim. Graph requires MFA in the session for
self-activation.

### 5.2 Decide access reviews

**When.** The dashboard shows pending reviews, or on the review's schedule.

**Steps.**

1. Menu `2`. EntraGate lists only the decisions where you are the reviewer, with the review
   name, the principal, whether it is a guest, and the deadline.
2. Prefer `[S] Select items` and decide in small, deliberate batches. `[A] Approve ALL` and
   `[D] Deny ALL` are for the case where you have read every line.
3. `[G] Approve all guests` and `[X] Deny all guests` act on the guest subset only.
4. Every decision requires a justification. Write the evidence: who confirmed the need, or why
   the access is no longer required.
5. Confirm each `ShouldProcess` prompt, or answer *Yes to All* once for the batch. Each decision
   is read back from Graph before EntraGate reports it as done.

**Decision rules.**

- Approve only when the need is confirmed by the resource owner or the user's manager, or when
  the access is clearly still in use.
- Deny guests whose sponsor cannot be identified or does not respond before the deadline.
- Never approve a batch to make a deadline. An expired review follows the review's own default
  decision, which is visible in the portal and is the customer's configured choice.

**Scripted** (for automation that has already made the decision):

```powershell
Invoke-GateAccessReview -ReviewAction ListPending
Invoke-GateAccessReview -ReviewAction AutoDeny -Justification 'Project closed 2026-09-30' -Confirm:$false
```

### 5.3 Check emergency access (break-glass) accounts

**When.** At onboarding of a tenant, after any Conditional Access change, and at least every 90
days, which is Microsoft's validation cadence for emergency access accounts.

**Steps.**

1. Menu `3`. The health view resolves the accounts from the exclusion group, or by UPN prefix
   when the group does not exist, and checks each account:

   | Check | Expected |
   |---|---|
   | Account enabled | Yes |
   | Permanent Global Administrator | Yes, active and permanent, not PIM-eligible |
   | Password never expires | Yes |
   | Passkey registered | At least one FIDO2 passkey |
   | Excluded from all enabled CA policies | Yes, via the exclusion group |
   | Last sign-in | Informational. Any use is an incident unless it was a planned drill |

   Microsoft's guidance is at least two accounts, cloud-only on the `.onmicrosoft.com` domain,
   with phishing-resistant authentication.
2. `[C] CA gaps` lists enabled policies that do not exclude the group. Report-only and disabled
   policies are not listed because they do not block sign-in.
3. Fix gaps outside EntraGate: register passkeys in the portal, and add the exclusion group to
   the policies in the Conditional Access blade or with a dry-run-first script from
   `_standalone/`. EntraGate never writes CA policies.

**Known limitation.** The CA gap check recognises only the exclusion **group** in a policy's
`excludeGroups`. An account excluded directly as a user, or by role, is reported as a gap.

**Provisioning** (`[P]`, or `Invoke-GateBreakGlass -Action Provision`). Only with the
customer's explicit approval, because it creates permanent Global Administrators.

1. Run with `-WhatIf` first and read the plan: UPNs, domain, group.
2. Run for real. Type `CREATE` at the guard. Confirm each step.
3. Optionally issue a Temporary Access Pass (`-IssueTap`) so a passkey can be registered
   without a password.
4. Register a passkey per account, store the credentials per the customer's procedure, add the
   group to every blocking CA policy, and set up sign-in alerting.
5. Run the health check again and keep the output with the change record.

### 5.4 Onboard or copy a user

**When.** A new hire, or a test or shadow account cloned from an existing user.

- `New-GateUser` is for a real person: their own name, UPN and mobile number, optionally seeded
  from a template colleague for groups and licences.
- `Copy-GateUser` clones an existing user into a `COPY_`-prefixed account for testing or role
  separation.

**Steps.**

1. Confirm the request with the hiring manager or HR system of record. Agree the template
   colleague when one is used.
2. Dry run:

   ```powershell
   New-GateUser -GivenName Kari -Surname Nordmann -UserPrincipalName kari.nordmann@contoso.com `
     -MobilePhone '+47 40000000' -UsageLocation NO `
     -TemplateUserUpn ola.nordmann@contoso.com -CopyGroupMemberships -CopyLicenses -WhatIf
   ```

3. Run without `-WhatIf` and confirm the prompts.
4. The initial password is shown once, or placed on the clipboard with `-PasswordToClipboard`.
   Hand it over through the customer's approved channel. Never paste it into a ticket, chat or
   e-mail. `ForceChangePasswordNextSignIn` is on by default.
5. Verify in the output: manager, group count, licences assigned.

### 5.5 Review Conditional Access

Menu `5` is read-only. `[V]` shows one policy's conditions, grant and session controls;
`[G]` shows which enabled policies miss the break-glass exclusion. Use it to orient yourself
before a change; make the change in the portal.

### 5.6 Guest lifecycle

Menu `6` classifies every guest as Active, PendingAcceptance, NeverSignedIn, Stale or Disabled.
The staleness threshold is `guestStaleDays` (default 90). `[D] Disable stale guests` is the only
write, and it is reversible. Deleting guests is a separate, deliberate action after the sponsor
has been informed. Without sign-in data (Entra ID P1) no guest is classified as stale.

### 5.7 Risky users

Menu `7` lists users with current risk and `[D]` the detections of the last 30 days. Triage and
remediation happen in Entra ID Protection or Defender, where the investigation context lives.
Requires Entra ID P2.

### 5.8 App credentials and licences

Menu `8`, `[A]` lists expired and expiring client secrets and certificates (window
`secretExpiryWindowDays`, default 30). Record the application owner for each item and raise it
with them; EntraGate does not rotate credentials. `[L]` shows subscribed SKUs with seats used
and available, flagging exhausted and low SKUs.

## 6. Sessions, tenants and accounts

- One tenant per session. `T` switches tenant and restarts the session with a fresh sign-in
  pinned to that tenant.
- Use one dedicated administrative account per tenant. The Graph SDK remembers one account
  between launches; EntraGate keeps that hint pointed at the tenant you last asked for, so a
  plain `gate` reuses it and tells you which tenant that is.
- `-ForceLogin` always opens the account picker. Menu 9 `[S]` does the same inside a session.
- On a shared workstation, menu 9 `[D] Disconnect` drops the Graph session before you leave.

## 7. Scripted and headless use

EntraGate detects a session without a terminal (`[Console]::IsInputRedirected`, `CI`, or
`ENTRAGATE_NONINTERACTIVE=1`) and refuses to start an interactive sign-in or prompt. Rules:

- Sign in interactively once on the machine first; the cached token is reused silently.
- Pass every required value as a parameter: `-Duration`, `-Justification`, `-Roles`,
  `-ReviewAction`, and `-Confirm:$false` where a `ShouldProcess` prompt would otherwise block.
- `-WhatIf` works on every writing command and is the right first run for any new script.
- `Invoke-GateAccessReview -ReviewAction Review` without a terminal downgrades itself to
  `ListPending`.

## 8. Updating

```powershell
Update-EntraGate          # git pull --ff-only on a linked install; Update-Module on a gallery install
```

Inside a session, menu 9 `[R]` reloads the module from disk and restarts the TUI, so a code change
never needs a new terminal. The header's *What's new* lists the latest changelog entries.

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| A browser opens on every launch, or you land in the wrong tenant | The SDK's cached account belongs to another tenant, or the account hint is stale | Pick the right profile at startup or pass `-Tenant`. Use `-ForceLogin` to choose another account |
| "Login failed" after about two minutes of nothing | The browser sign-in was not completed in time. MSAL gives up silently after about 120 s | Run again and complete the sign-in promptly. EntraGate explains the timeout when it happens |
| `AADSTS90002` immediately | The tenant domain or GUID is mistyped, or the tenant does not exist | Correct the value. EntraGate resolves the tenant before opening a browser so this fails fast |
| "Assembly with same name is already loaded" | Graph workload modules at a different version than Authentication | Install every workload module at the Authentication module's version. EntraGate prints the command |
| A line under *Not assessed* says `access denied — …` | Missing consent, or a role that is PIM-eligible but not active | The line names the scope. Activate the role (menu 1) and press `D`. If the scope was never consented, an admin must consent |
| A line under *Not assessed* says `time budget` | The collection ran out of time before that section | Raise `dashboardBudgetSeconds`, set `includeReviews` to `false`, or use `-NoDashboard` and press `D` when you want the counters |
| Risky users under *Not assessed*, `not licensed — …` | The tenant has no Entra ID P2 | Expected. Identity Protection data is not available without P2 |
| The role countdown does not tick | Not an interactive VT terminal, the role lines scrolled off screen, or the lines wrapped in a narrow window | Widen the terminal and press `D`. Headless runs never tick |
| Az asks for a subscription on every Azure PIM login | Az's tenant and subscription picker | Set `azureSubscriptionId` for the tenant in `config.json` |
| `InvalidAuthenticationTokenTenant` from Azure | Azure PIM probed a subscription in another tenant | Sign in to that tenant (`gate -ForceLogin -TenantId <other>`). Azure roles are only read in the signed-in tenant |
| 403 although the scope is consented | Effective permission is scope ∩ active role | Activate the role, then retry |
| `insufficient_claims` or MFA required on activation | The token has no fresh MFA claim | `-ForceLogin`, or `[S]` in menu 9, then retry |
| `Update-Module entragate` fails | The install is a symlink, not a gallery install | Use `Update-EntraGate` |
| "No terminal to prompt in" | Headless session | Pass the value as a parameter, see section 7 |
| Break-glass: "No break-glass accounts found" at a tenant that has them | Wrong `breakGlassPrefix` or `breakGlassExclusionGroup` in config | Ask the customer for their naming and update the tenant's config entry |

## 10. House rules

1. Check the header (account and tenant) before every write.
2. Additive before subtractive. Add exclusions, groups and access first; tightening is a separate,
   deliberate step.
3. Never weaken a tenant-wide policy to work around an authentication problem for one account.
   Fix the scoping or the exclusion instead.
4. Emergency access accounts are excluded from every enabled Conditional Access policy.
5. Dry run first: `-WhatIf` on anything that writes, and a read-back after.
6. Justifications are evidence. Write them for the auditor who reads them in a year.
7. Deactivate privileged roles when the task is done.

## References

- [`../README.md`](../README.md): installation, configuration, tenant profiles, session management
- [`permissions.md`](permissions.md): scopes, roles, writes, local footprint
- [`../CHANGELOG.md`](../CHANGELOG.md)
- Microsoft Learn, *Manage emergency access accounts in Microsoft Entra ID*: <https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access>
- Microsoft Learn, *Least privileged roles by task*: <https://learn.microsoft.com/entra/identity/role-based-access-control/delegate-by-task>
