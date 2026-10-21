# EntraGate

**Governance & Access Terminal for Entra**

> Your gateway to Microsoft Entra Identity Governance — from the terminal.

![PowerShell](https://img.shields.io/badge/PowerShell-7.2+-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)
[![CI](https://github.com/maskovli/entragate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/maskovli/entragate/actions/workflows/ci.yml)

<!-- TODO: Add terminal screenshot here -->
<!-- ![EntraGate Dashboard](docs/screenshot-dashboard.png) -->

---

## What is EntraGate?

EntraGate is a terminal-based dashboard for Microsoft Entra Identity Governance.
It consolidates daily identity admin tasks into a single, fast, keyboard-driven interface.

Think of it as **InTUI, but for Entra ID** — PIM activation, Access Reviews, break-glass health,
guest lifecycle, and more. Startup shows a dashboard of what needs attention (pending reviews,
expiring app credentials, break-glass gaps, users at risk), then a menu into each module.

## Features

| Module | Menu | Status | Description |
|--------|------|--------|-------------|
| **Dashboard** | start, D | ✅ Ready | Counters grouped by severity with the real reason for anything not assessed, a per-tenant snapshot with deltas, and every active PIM role with a live `T-hh:mm:ss` countdown |
| **PIM Activation** | 1 | ✅ Ready | Activate/deactivate Directory roles, PIM for Groups, Azure Resources. Duration, justification and ticket prompts follow the role's PIM policy |
| **Access Reviews** | 2 | ✅ Ready | List the decisions waiting on you; approve or deny individually or in bulk, with justification and read-back verification |
| **Break-Glass Accounts** | 3 | ✅ Ready | Health-check emergency access accounts (permanent GA, never-expire, passkey, CA exclusion, last sign-in) and guarded provisioning |
| **User Provisioning** | 4 | ✅ Ready | `New-GateUser` onboards a real new hire (identity-first, optional template colleague); `Copy-GateUser` clones a user into a prefixed shadow account |
| **Conditional Access** | 5 | ✅ Ready | Read-only policy overview with user scope, policy detail, and the enabled policies missing the break-glass exclusion |
| **Guest Lifecycle** | 6 | ✅ Ready | Classify guests as Active / Pending / Never signed in / Stale / Disabled; disable stale guests (reversible, never deletes) |
| **Risky Users** | 7 | ✅ Ready | Read-only Identity Protection view: users at risk and recent detections (needs Entra ID P2) |
| **App credential expiry** | 8 | ✅ Ready | Expired and soon-to-expire client secrets and certificates across all app registrations |
| **License Overview** | 8 | ✅ Ready | Subscribed SKUs: purchased, consumed and available seats, flagging exhausted and low SKUs |
| **Tenant profiles** | T | ✅ Ready | Remembers the tenants you sign in to; startup picker, `-Tenant <name>`, change tenant in-session |
| **Update-EntraGate** | – | ✅ Ready | Updates the module by whichever mechanism installed it (git, PSGallery, copy) |

Sibling subsystems in this repository, documented in their own READMEs: `posture/` (EntraPosture,
a read-only identity posture toolkit), `workbooks/` (Azure Monitor workbooks),
`_standalone/` (single-file operational scripts), and `pulse/` (Project Ridge, a live
Identity/Endpoint/XDR dashboard that EntraGate feeds).

## Documentation

| Document | Read it when |
|---|---|
| [`docs/operator-guide.md`](docs/operator-guide.md) | You are going to run EntraGate against a tenant: setup, pre-flight at a new tenant, one procedure per menu item, scripted use, troubleshooting |
| [`docs/permissions.md`](docs/permissions.md) | You or the tenant's security team need to know what EntraGate asks consent for, which role each operation needs, and exactly what it writes |
| [`CHANGELOG.md`](CHANGELOG.md) | What changed. The startup header shows the latest entries as *What's new* |
| [`posture/README.md`](posture/README.md) | The read-only posture toolkit and its output contract |
| [`_standalone/README.md`](_standalone/README.md) | The standalone scripts, their scopes and the module families they need |
| [`workbooks/pim-activation-monitor/README.md`](workbooks/pim-activation-monitor/README.md) | The PIM Activation Monitor workbook |
| [`docs/entra-mcp-enterprise-setup.md`](docs/entra-mcp-enterprise-setup.md), [`docs/entra-mcp-playbook.md`](docs/entra-mcp-playbook.md) | Microsoft's read-only Entra MCP server: setup and oversight prompts |

## Quick Start

```powershell
# Install (when published to PSGallery)
Install-Module EntraGate -Scope CurrentUser

# Or clone and install from the working tree — links the repo into your
# user module path so `gate` works from any directory, in any new pwsh
git clone https://github.com/maskovli/entragate.git
./entragate/tools/Install-EntraGate.ps1

# Launch (auto-loads the module — no Import-Module needed)
entragate     # or the short alias: gate
```

`Install-EntraGate.ps1` symlinks by default, so the installed module always tracks the
working tree. Use `-Copy` for a snapshot install, and `-Uninstall` to remove it.

Before the first sign-in at a tenant you do not own, read [`docs/permissions.md`](docs/permissions.md):
the first sign-in asks for 26 delegated Graph scopes in one consent, recorded on the
*Microsoft Graph Command Line Tools* enterprise application in that tenant.

### Updating

Run `Update-EntraGate`. Note that plain `Update-Module` only understands PSGallery
installs — against the default symlink install it fails with *"Module 'entragate' was
not installed by using Install-Module, so it cannot be updated."* `Update-EntraGate`
resolves how the module is actually installed and does the right thing:

- **Symlink / dev clone** (the default): `git pull --ff-only` in the linked repo. Refuses
  to pull over uncommitted changes unless `-Force`, and explains when there is no
  upstream remote (a purely local tree needs no pulling — the symlink already tracks it).
- **PSGallery** (when published): defers to `Update-Module`.
- **Copied snapshot** (`-Copy` install): points you to re-run the installer from a fresh clone.

After an update, start a new pwsh or run `Import-Module EntraGate -Force`. Inside a running
session, menu 9 `[R]` reloads the module from disk and restarts the TUI.

Startup reuses the cached sign-in silently, so a relaunch takes a couple of seconds. Once
you have saved tenant profiles, an interactive launch without `-Tenant` first asks which
tenant to open (Enter takes the cached sign-in, which needs no browser). A browser opens
only on first sign-in, on `-ForceLogin`, or when you ask for a tenant other than the one
already signed in.

`entragate` and `gate` are both aliases for `Start-EntraGate`.

```powershell
entragate                                    # pick a saved profile; Enter = the cached sign-in (fastest)
entragate -Tenant Contoso                    # a saved profile, by name (its domain or GUID also match)
entragate -TenantId contoso.onmicrosoft.com  # target a specific tenant (domain or GUID)
entragate -ForceLogin                        # force re-authentication / switch identity
entragate -NoDashboard                       # straight to the menu, skip counters (~1.5s)
entragate -DashboardBudgetSeconds 60         # allow the counters more time at a slow tenant
```

## Prerequisites

- **PowerShell 7.2+**
- **Microsoft.Graph.Authentication** (>= 2.15.0) — the only module needed to start
- **Microsoft.Graph workload modules**, imported on first use by the feature that needs
  them, all pinned to one version so they cannot collide:
  - `Microsoft.Graph.Identity.Governance` — PIM for Groups
  - `Microsoft.Graph.Users`, `Microsoft.Graph.Groups` — user provisioning
  - `Microsoft.Graph.Users.Actions` — license assignment

  Install them at the same version as Authentication, e.g.
  `Install-Module Microsoft.Graph.Users -RequiredVersion 2.26.1 -Scope CurrentUser`.
  EntraGate tells you the exact command if one is missing or version-skewed.
- **Optional**: `Microsoft.PowerShell.ConsoleGuiTools` for the interactive grid selector
- **Optional**: `Az.Accounts` + `Az.Resources` for Azure Resources PIM

## Configuration

EntraGate ships tenant-neutral defaults so it works unchanged at any customer. Naming
conventions that differ per tenant live in `~/.entragate/config.json` (optional):

```json
{
  "default": { "dashboardBudgetSeconds": 25 },
  "tenants": {
    "00000000-0000-0000-0000-000000000000": {
      "name": "Contoso",
      "breakGlassExclusionGroup": "CA90-Exclude-BreakGlass",
      "breakGlassPrefix": "brkglss"
    },
    "fabrikam.onmicrosoft.com": { "includeReviews": false }
  }
}
```

A `tenants` key may be the tenant GUID or any of its domains. Resolution order is module
defaults → `default` block → matching `tenants` entry. Set `ENTRAGATE_CONFIG` to use a
different path. A malformed file is reported once and ignored, never fatal.

| Setting | Default | Purpose |
| --- | --- | --- |
| `breakGlassExclusionGroup` | `CA-Exclude-BreakGlass` | CA exclusion group holding break-glass accounts |
| `breakGlassPrefix` | `breakglass` | UPN prefix used to find break-glass accounts when the group is absent |
| `breakGlassCount` | `2` | Accounts to ensure when provisioning |
| `dashboardBudgetSeconds` | `25` | Upper bound on dashboard collection |
| `includeReviews` | `true` | Include the access-review scan on the dashboard |
| `secretExpiryWindowDays` | `30` | Days ahead an app credential counts as expiring (dashboard and `Invoke-GateExpiringSecrets`) |
| `guestStaleDays` | `90` | Days without a sign-in before a guest counts as stale (`Invoke-GateGuestLifecycle`) |
| `azureSubscriptionId` | *unset* | Subscription passed to `Connect-AzAccount`, which skips Az's tenant/subscription picker. Unset means Azure asks |
| `name` | *unset* | How you refer to the tenant. Suggested as the profile name when EntraGate offers to save the tenant (see below) |

The posture toolkit reads its own `posture*` keys from the same file; they are listed in
[`posture/README.md`](posture/README.md).

### Tenant profiles

EntraGate remembers the tenants you sign in to, in `~/.entragate/profiles.json` (override
the path with `ENTRAGATE_PROFILES`): a name, the tenant GUID, its primary domain and the
account you used last. EntraGate writes that file itself — your own settings belong in
`config.json`, not there. Nothing in it is a secret.

- **Startup picker** — an interactive launch without `-Tenant` lists the saved profiles.
  Enter takes the profile the cached sign-in belongs to (no browser); any other choice
  signs in to that tenant with one browser hop. `N` opens a tenant that has no profile,
  `M` renames or removes profiles, `Q` quits.
- **New tenant** — after signing in to a tenant that has no profile, EntraGate asks once
  whether to save it, suggesting the tenant's display name (or `name` from `config.json`).
  Answer `n` and it will not ask again for that tenant; add it later from the picker's
  `M  Manage profiles` → `A  Add current tenant`.
- **`-Tenant <name>`** — a profile name works wherever a domain or GUID does and is
  resolved to the tenant GUID before sign-in: `gate -Tenant Contoso`.
- **Change tenant** — menu `T` picks another profile (or another tenant) and restarts the
  session against it, with a fresh sign-in pinned to that tenant. Picking the tenant you
  are already in does nothing.

Scripted and headless runs never see the picker or the question: without `-Tenant` they
use the cached sign-in exactly as before.

### Azure Resources PIM

Azure resource roles are only probed in subscriptions owned by the **signed-in tenant**.
A token issued by one tenant cannot be used against a subscription owned by another, so
including guest/B2B subscriptions produced an `InvalidAuthenticationTokenTenant` warning
per subscription and no results. To work with Azure PIM in another tenant, sign in to that
tenant (`-ForceLogin -TenantId <other>`).

Az PowerShell prompts for a tenant/subscription on every interactive login. Set
`azureSubscriptionId` to skip it. EntraGate deliberately does **not** set Az's
`LoginExperienceV2` to `Off`, because that silently adopts whatever tenant and
subscription Azure happens to return first — poor behaviour for a privileged tool.

## Usage

Every command below can also be reached from the menu. All commands that write support
`-WhatIf` and `-Confirm`, and ask before each change.

### Dashboard

```powershell
Start-EntraGate                    # interactive dashboard
Start-EntraGate -TenantId "abc"    # specify tenant
```

The dashboard opens with a headline such as `2 need attention · 2 healthy · 2 not assessed ·
as of 11:41` and groups the counters by severity. A section that could not be read is listed
under *Not assessed* with the real reason (`access denied — …` naming the scope,
`not licensed — …`, or `time budget`), never as a clean zero. The previous run's dashboard
renders instantly from a per-tenant snapshot and is replaced by fresh counters with the change
since last time; `D` refreshes on demand. Every active PIM role is listed with a `T-hh:mm:ss`
countdown that ticks while the menu waits for input.

### PIM Activation (direct)

```powershell
Invoke-GatePim                                    # interactive
Invoke-GatePim -PimAction ListActive              # show active roles
Invoke-GatePim -PimAction ListEligible            # show eligible roles
Invoke-GatePim -Target Directory -Duration 2h     # directory only
Invoke-GatePim -PimAction Deactivate              # deactivate when done
Invoke-GatePim -PimAction Activate -Target Directory -Roles 'User Administrator' `
  -Duration 1h -Justification 'CHG0012345 onboarding batch' -TicketSystem ServiceNow -TicketNumber CHG0012345
```

### Access Reviews (direct)

```powershell
Invoke-GateAccessReview                           # interactive
Invoke-GateAccessReview -ReviewAction ListPending  # just list
Invoke-GateAccessReview -ReviewAction AutoApprove -Justification "Verified"
Invoke-GateAccessReview -ReviewAction AutoDeny -Justification "Project closed" -Confirm:$false
```

### Break-glass accounts (direct)

```powershell
Invoke-GateBreakGlass                              # health report + interactive menu
Invoke-GateBreakGlass -Action ListCaGaps           # CA policies missing the exclusion
Invoke-GateBreakGlass -Action Provision -WhatIf    # show what provisioning would do
Invoke-GateBreakGlass -Action Provision -IssueTap  # guarded create/repair (typed CREATE)
Invoke-GateBreakGlass -Action IssueTap -TapLifetimeMinutes 30
```

> Provisioning creates **permanent Global Administrators**. Register a phishing-resistant
> passkey per account and exclude them from Conditional Access afterwards. A scriptable
> variant lives in `_standalone/New-EntraBreakGlassAccounts.ps1`.

### User onboarding & cloning (direct)

```powershell
# Onboard a real new hire — identity-first, optionally seeded from a colleague
New-GateUser -GivenName Kari -Surname Nordmann `
  -UserPrincipalName kari.nordmann@contoso.com `
  -MobilePhone '+47 40000000' -UsageLocation NO `
  -TemplateUserUpn ola.nordmann@contoso.com -CopyGroupMemberships -CopyLicenses

New-GateUser                                  # fully interactive (prompts + template picker)

# Clone an existing user into a prefixed shadow/test account
Copy-GateUser -SourceUserUpn jane.doe@contoso.com -CopyGroupMemberships
```

> **New-GateUser vs Copy-GateUser:** use **New-GateUser** for a real person (their
> own name, UPN, mobile). Use **Copy-GateUser** to clone someone into a `COPY_`
> prefixed shadow account for testing or role separation.

### Conditional Access, guests, risk, apps and licences (direct)

```powershell
Invoke-GateConditionalAccess                      # read-only: policies, [V] detail, [G] break-glass gaps
Invoke-GateGuestLifecycle                         # classify guests; [D] disable stale guests
Invoke-GateGuestLifecycle -StaleDays 120          # override the staleness threshold for this run
Invoke-GateRiskyUsers                             # read-only; needs Entra ID P2
Invoke-GateExpiringSecrets -WindowDays 60         # expired and expiring app credentials
Invoke-GateLicenseOverview                        # subscribed SKUs and available seats
```

### Updating (direct)

```powershell
Update-EntraGate                                  # mode-aware update
Update-EntraGate -Force                           # pull even with local uncommitted changes (fast-forward only)
```

## Permissions in brief

EntraGate signs in interactively through the Microsoft Graph PowerShell SDK and requests 17
read and 9 write delegated scopes in one consent. Effective access is the consented scope
intersected with the signed-in user's **active** directory role, so a PIM-eligible role must be
activated before the operation that needs it. EntraGate never writes Conditional Access
policies, never remediates risky users, and never deletes users, guests or groups. The full
scope list, the role per operation and the local files it writes are in
[`docs/permissions.md`](docs/permissions.md).

## Architecture

```
EntraGate/
├── EntraGate.psd1           # Module manifest
├── EntraGate.psm1           # Module loader: resolves the Graph SDK version, imports only
│                            #   Microsoft.Graph.Authentication, dot-sources Private/ then Public/
├── Private/
│   ├── Auth.ps1             # Shared auth: Connect-GateGraph, Connect-GateAzure, login plan, scopes
│   ├── Config.ps1           # Tenant-aware settings (~/.entragate/config.json)
│   ├── Profiles.ps1         # Saved tenant profiles (~/.entragate/profiles.json): picker, save prompt, change tenant
│   ├── Dashboard.ps1        # Dashboard counters (bounded, progress-reporting)
│   ├── Install.ps1          # Install-mode detection for Update-EntraGate (symlink / gallery / copy)
│   ├── UI.ps1               # Header, Write-Cyber, Select-GateItems, required-input prompts
│   ├── Duration.ps1         # ISO 8601 duration parsing
│   └── UserProvisioning.ps1 # Shared: password gen, mailNickname, existence check
├── Public/
│   ├── Start-EntraGate.ps1            # Dashboard entry point and menu loop
│   ├── Invoke-GatePim.ps1             # PIM activation module
│   ├── Invoke-GateAccessReview.ps1    # Access Reviews module
│   ├── Invoke-GateBreakGlass.ps1      # Break-glass health + provisioning
│   ├── Invoke-GateConditionalAccess.ps1  # Read-only CA overview and break-glass gaps
│   ├── Invoke-GateGuestLifecycle.ps1  # Guest classification and guarded disable
│   ├── Invoke-GateRiskyUsers.ps1      # Read-only Identity Protection view
│   ├── Invoke-GateExpiringSecrets.ps1 # App credential expiry
│   ├── Invoke-GateLicenseOverview.ps1 # Subscribed SKUs
│   ├── Copy-GateUser.ps1              # Clone an existing user (shadow/test)
│   ├── New-GateUser.ps1               # Onboard a new hire (identity-first)
│   └── Update-EntraGate.ps1           # Mode-aware module update
├── Tests/                   # Pester tests (no test touches Graph)
├── tools/
│   ├── Install-EntraGate.ps1      # Link/copy the module into the user module path
│   └── Start-EntraGateSession.ps1 # Launch a session in a dedicated terminal window
├── docs/                    # operator-guide.md, permissions.md, Entra MCP runbooks, hardening spec
│   └── internal/            # Git-ignored: tenant-specific operational documents
├── posture/                 # EntraPosture: read-only identity posture toolkit (own README)
├── workbooks/               # Azure Monitor workbooks (pim-activation-monitor: PIM activations by role tier, country, IP)
├── pulse/                   # Project Ridge: live Identity/Endpoint/XDR dashboard fed by a Graph collector (own README)
└── _standalone/             # Standalone operational scripts and migration reference (own README)
```

## Session Management

The Graph token is cached per user (`ContextScope CurrentUser`), so sign-in survives
across shells. A launch that finds a usable cached token reuses it silently and goes
straight to the dashboard — no prompt.

A browser opens only when it has to: first sign-in, `-ForceLogin`, or a request for a
tenant other than the cached one. EntraGate says so before it blocks, because MSAL's
browser flow waits about two minutes and then gives up **without raising an error** — a
silent timeout that looks exactly like a hang. If it does time out, you get an
explanation instead of a bare failure. Device code is deliberately not offered: it is a
common phishing vector and Microsoft recommends blocking it via Conditional Access.

The Graph SDK remembers one account between launches. EntraGate keeps that hint pointed
at the tenant you last asked for: a plain `gate` reuses it (and tells you which tenant
that is), `gate -TenantId <other>` switches and makes the new tenant the remembered one,
and `-ForceLogin` always starts from a clean account picker. A mistyped tenant fails
immediately with AADSTS90002 instead of opening a browser.

`-TenantId` accepts a GUID, a domain, or the name of a saved profile (resolved to the
tenant GUID before sign-in). A domain is matched against the signed-in
account's domain and, failing that, the tenant's verified domains — so asking for
`contoso.onmicrosoft.com` while already signed in there does **not** trigger a re-login.
When the tenant genuinely differs, EntraGate asks whether to switch or continue.

In a session with no TTY (piped, CI, an agent shell), EntraGate refuses to start an
interactive sign-in and fails immediately with an explanation rather than blocking on a
prompt or a browser that can never be completed. Set `ENTRAGATE_NONINTERACTIVE=1` to
force that behaviour.

When Azure Resources PIM is needed, EntraGate validates that the Az identity
matches the Graph identity — preventing cross-tenant credential leaks.

## Contributing

Contributions welcome! Open an issue or pull request on [GitHub](https://github.com/maskovli/entragate).
Run the test suite before opening a pull request; no test touches Microsoft Graph:

```powershell
Invoke-Pester ./Tests/ -Output Detailed
```

Keep the module tenant-agnostic: no customer names, GUIDs or domains in code or tests.
Per-tenant values belong in `~/.entragate/config.json`.

## License

MIT — see [LICENSE](LICENSE).

## Acknowledgements

- Built with [Microsoft Graph PowerShell SDK](https://github.com/microsoftgraph/msgraph-sdk-powershell)
- Inspired by [InTUI](https://github.com/jorgeasaurus/intui) (Intune Terminal User Interface)
