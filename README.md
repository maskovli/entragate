# EntraGate

**Governance & Access Terminal for Entra**

> Your gateway to Microsoft Entra Identity Governance — from the terminal.

![PowerShell](https://img.shields.io/badge/PowerShell-7.2+-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)

<!-- TODO: Add terminal screenshot here -->
<!-- ![EntraGate Dashboard](docs/screenshot-dashboard.png) -->

---

## What is EntraGate?

EntraGate is a terminal-based dashboard for Microsoft Entra Identity Governance.
It consolidates daily identity admin tasks into a single, fast, keyboard-driven interface.

Think of it as **InTUI, but for Entra ID** — PIM activation, Access Reviews, guest lifecycle, and more.

## Features

| Module | Status | Description |
|--------|--------|-------------|
| **PIM Activation** | ✅ Ready | Activate/deactivate Directory roles, PIM for Groups, Azure Resources |
| **Access Reviews** | 🚧 In progress | Module is a stub; full logic lives in `_standalone/Invoke-EntraAccessReview.ps1` |
| **Copy User** | ✅ Ready | Clone an Entra user — attributes, manager, group memberships, licenses |
| **New User (onboard)** | ✅ Ready | Provision a real new hire — identity-first, optional template colleague for structure/groups/licenses |
| **Break-Glass Accounts** | ✅ Ready | Health-check emergency access accounts (permanent GA, never-expire, passkey, CA exclusion) + guarded provisioning |
| Conditional Access | 🔜 Planned | View/compare CA policies |
| Guest Lifecycle | 🔜 Planned | Audit & cleanup external users |
| Risky Users | 🔜 Planned | Review risky sign-ins & users |
| App Registrations | 🔜 Planned | Find expiring secrets & certificates |
| License Overview | 🔜 Planned | SKU usage & availability |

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

After an update, start a new pwsh or run `Import-Module EntraGate -Force`.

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
    "df55caf0-d133-463b-8185-15182f501a6d": {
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
| `azureSubscriptionId` | *unset* | Subscription passed to `Connect-AzAccount`, which skips Az's tenant/subscription picker. Unset means Azure asks |
| `name` | *unset* | How you refer to the tenant. Suggested as the profile name when EntraGate offers to save the tenant (see below) |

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

### Dashboard

```powershell
Start-EntraGate                    # interactive dashboard
Start-EntraGate -TenantId "abc"    # specify tenant
```

### PIM Activation (direct)

```powershell
Invoke-GatePim                                    # interactive
Invoke-GatePim -PimAction ListActive              # show active roles
Invoke-GatePim -Target Directory -Duration 2h     # directory only
```

### Access Reviews (direct)

```powershell
Invoke-GateAccessReview                           # interactive
Invoke-GateAccessReview -ReviewAction ListPending  # just list
Invoke-GateAccessReview -ReviewAction AutoApprove -Justification "Verified"
```

### Break-glass accounts (direct)

```powershell
Invoke-GateBreakGlass                              # health report + interactive menu
Invoke-GateBreakGlass -Action ListCaGaps           # CA policies missing the exclusion
Invoke-GateBreakGlass -Action Provision -IssueTap  # guarded create/repair (typed CREATE)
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

## Architecture

```
EntraGate/
├── EntraGate.psd1           # Module manifest
├── EntraGate.psm1           # Module loader (dot-sources Private/ then Public/)
├── Private/
│   ├── Auth.ps1             # Shared auth: Connect-GateGraph, Connect-GateAzure
│   ├── Config.ps1           # Tenant-aware settings (~/.entragate/config.json)
│   ├── Profiles.ps1         # Saved tenant profiles (~/.entragate/profiles.json): picker, save prompt, change tenant
│   ├── Dashboard.ps1        # Dashboard counters (bounded, progress-reporting)
│   ├── UI.ps1               # Banners, Write-Cyber, Select-GateItems
│   ├── Duration.ps1         # ISO 8601 duration parsing
│   └── UserProvisioning.ps1 # Shared: password gen, mailNickname, existence check
├── Public/
│   ├── Start-EntraGate.ps1  # Dashboard entry point
│   ├── Invoke-GatePim.ps1   # PIM activation module
│   ├── Invoke-GateAccessReview.ps1  # Access Reviews module
│   ├── Invoke-GateBreakGlass.ps1    # Break-glass health + provisioning
│   ├── Copy-GateUser.ps1    # Clone an existing user (shadow/test)
│   └── New-GateUser.ps1     # Onboard a new hire (identity-first)
├── Tests/                   # Pester tests
├── tools/
│   ├── Install-EntraGate.ps1      # Link/copy the module into the user module path
│   └── Start-EntraGateSession.ps1 # Launch a session in a dedicated terminal window
├── workbooks/               # Azure Monitor workbooks (pim-activation-monitor: PIM activations by role tier, country, IP)
└── _standalone/             # Original standalone scripts (reference)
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

## License

MIT — see [LICENSE](LICENSE).

## Acknowledgements

- Built with [Microsoft Graph PowerShell SDK](https://github.com/microsoftgraph/msgraph-sdk-powershell)
- Inspired by [InTUI](https://github.com/jorgeasaurus/intui) (Intune Terminal User Interface)
