# CLAUDE.md — Instructions for Claude Code

## Project

**EntraGate** — a PowerShell 7.2+ module providing a terminal-based dashboard
for Microsoft Entra Identity Governance (PIM, Access Reviews, Guest Lifecycle, etc.).

## Architecture

```
EntraGate.psm1          # Module loader — resolves the Graph SDK version, imports ONLY
                        #   Microsoft.Graph.Authentication, then dot-sources Private/ + Public/
                        #   Also: Resolve-GateGraphVersion, Import-GateGraphModule (lazy workloads)
Private/Auth.ps1        # Shared auth: Connect-GateGraph, Connect-GateAzure, Get-GateUserId, Get-GateTenantName
                        #   + Test-GateTenantMatch, Test-GateInteractiveHost, Get-GateAuthRecord
Private/Config.ps1      # Tenant-aware settings: Get-GateConfig (~/.entragate/config.json)
Private/Profiles.ps1    # Saved tenant profiles (~/.entragate/profiles.json): store + Find-GateProfile (-Tenant <name>),
                        #   Select-GateProfile (startup picker / [T]), Update-GateProfileFromSignIn (save-new-tenant prompt)
Private/Dashboard.ps1   # Get-GateDashboard — bounded, progress-reporting counter collection; every section is a
                        #   status envelope (Ok/Denied/NotLicensed/Budget/Throttled/Error/Skipped; Value $null unless Ok)
Private/DashboardSnapshot.ps1  # Last dashboard per tenant (~/.entragate/dashboard/<guid>.json, ENTRAGATE_DASHBOARD) + deltas
Private/DashboardView.ps1      # Severity-grouped rendering (Show-GateDashboard), the [D] refresh orchestration, and the
                               #   live T-minus countdown of active PIM roles at the menu prompt (console seam + Wait-GateMenuKey)
Private/UI.ps1          # Shared UI: Show-GateBanner, Write-Cyber, Select-GateItems
Private/Duration.ps1    # ConvertTo-IsoDuration, Get-MinFromIso
Public/Start-EntraGate.ps1      # Main entry: dashboard + menu loop
Public/Invoke-GatePim.ps1       # PIM activation — Directory, Groups, Azure Resources ✓
Public/Invoke-GateAccessReview.ps1  # Access Reviews — list/approve/deny pending decisions ✓
tools/Install-EntraGate.ps1     # Link/copy module into the user module path (`gate` from anywhere)
tools/Start-EntraGateSession.ps1 # Launch a session in a dedicated terminal window
_standalone/            # Operational scripts (+ README.md) — Entra governance/oversight & MCP enablement; migration reference
workbooks/              # Azure Monitor workbooks. pim-activation-monitor/: generator (Build-*.ps1) -> gallery JSON + ARM;
                        #   Test-*.ps1 verifies all KQL offline (Kusto.Language) and live. Edit the generator, never the JSON
docs/                   # operator-guide.md (SOP), permissions.md (scopes, roles, writes), entra-mcp-*.md (MCP runbooks);
                        #   docs/internal/ is git-ignored and holds tenant-specific documents — never publish them
Tests/                  # Pester tests
```

## Key conventions

- **Shared state**: `$script:GateSession` hashtable (GraphConnected, AzConnected, CachedTenantName, CachedUserId)
- **Auth**: Always use `Connect-GateGraph` / `Connect-GateAzure` — never inline `Connect-MgGraph`
- **User ID**: Always use `Get-GateUserId` (cached)
- **UI output**: Use `Write-Cyber` with tags (OK, ERR, WARN, AUTH, INFO, SKIP)
- **Selection**: Use `Select-GateItems` — handles ConsoleGridView with numbered fallback
- **Duration**: Use `ConvertTo-IsoDuration` — handles 0.5h, 0,5h, 1h30m, etc.
- **Required prompts**: Use `Read-GateRequiredInput` / `Read-GateDuration` — they ask again on empty or
  invalid input; only headless runs throw (naming the parameter to pass). Never let one empty prompt
  `throw` out of a menu action — `Start-EntraGate` runs under `ErrorActionPreference = Stop`
- **Azure lazy connect**: `Connect-GateAzure` is only called when Azure Resources are needed
- **Reload ([R] in menu 9)**: `Import-Module -Force` of EntraGate itself removes the running
  module instance, private helpers included, while `Start-EntraGate` is still on the stack.
  After that call only built-in cmdlets may run in the old scope (no `Write-Cyber`, no
  `Get-Gate*`), and the import must use the manifest *path* captured at startup, never the
  name — by name, a worktree session silently gets the installed module.
  `Tests/StartEntraGate.Tests.ps1` enforces both with an AST check

### Graph module imports — lazy, never at module load

Only `Microsoft.Graph.Authentication` is imported when the module loads (0.4s; importing
all five cost 7.1s). Workload modules are imported by the feature that needs them:

```powershell
Import-GateGraphModule -Name 'Microsoft.Graph.Identity.Governance', 'Microsoft.Graph.Groups'
```

- Call it right after `Connect-GateGraph` in the public function, never at file scope
- Prefer `Invoke-GateGraphGet` / `Invoke-MgGraphRequest` (raw REST) over workload cmdlets —
  no import needed, and it was ~5x faster for the role-management endpoints
- **Raw REST sends the hashtable verbatim — SDK cmdlets silently drop schema-invalid keys.**
  Porting an SDK `-BodyParameter` body to raw REST can surface latent bugs the SDK masked:
  the PIM body carried `activatedUsing` (a read-only navigation property) for months without
  harm via the cmdlet, then broke every activation with 400 BadRequest once sent raw. When
  porting a write, dry-run the exact wire body with `isValidationOnly = $true` first
- Surface Graph failures with `Get-GateGraphErrorMessage $_` — never `$_.Exception.Message`,
  which is only "Response status code does not indicate success". The real reason
  (error.code/message) lives in `$_.ErrorDetails.Message` behind the HTTP header dump
- All imports are pinned to `$script:GateGraphVersion`; workload modules pin Authentication
  to an exact version, so a mixed set fails with "assembly with same name is already loaded"

### Tenant-agnostic by default — no customer values in the module

EntraGate runs at many customers and is a community tool. Naming conventions must not be
hardcoded; resolve them from config and let the operator override per tenant:

```powershell
$cfg = Get-GateConfig -TenantId (Get-MgContext).TenantId
if (-not $Prefix) { $Prefix = $cfg.BreakGlassPrefix }
```

- Shipped defaults are generic (`CA-Exclude-BreakGlass`, `breakglass`) — Spirhed/customer
  conventions live in `~/.entragate/config.json`, keyed by tenant GUID or domain
- Add a new setting to `$script:GateConfigDefaults` **and** `$script:GateConfigKeyMap`
- Same rule for user-facing text: no customer or vendor names (e.g. "your password
  manager", not a specific product)
- Tenant profiles are *state*, not settings: EntraGate writes `~/.entragate/profiles.json`
  itself (`Private/Profiles.ps1`) and never touches `config.json`. Everything there is
  best-effort — an unreadable store or a failed save warns and continues; nothing in it may
  block a sign-in. `-Tenant` accepts a profile name: resolve it with `Find-GateProfile`
  before auth so the login plan compares GUIDs, not names

### Auth pitfalls that caused a two-minute hang — do not regress these

- **`-TenantId` may be a GUID *or* a domain.** Never compare it directly to
  `$ctx.TenantId` (a GUID) — a domain can never match, which forces a needless
  interactive re-login. Use `Test-GateTenantMatch`
- **`Connect-MgGraph` does not throw when the interactive browser flow times out.** It
  returns normally after ~120s with no context. Always check `Get-MgContext` after it and
  treat a long elapsed time as a timeout with an explanation
- **Only pass `-TenantId` to `Connect-MgGraph` when actually switching tenant** — passing
  it when the cached account already belongs there discards the cached token
- **Never use `[Environment]::UserInteractive`** — it is hardcoded `$true` on .NET for
  Unix. Use `Test-GateInteractiveHost` (checks `[Console]::IsInputRedirected`, `$env:CI`,
  `$env:ENTRAGATE_NONINTERACTIVE`) before any `Read-Host` or interactive sign-in
- **Dashboard counters must distinguish `$null` (could not read) from `0`** — rendering a
  missing scope as "0 eligible / no pending reviews" reads as a clean bill of health.
  Sections are status envelopes: never render a non-Ok one as a number, and never
  hard-code a reason per line — `Resolve-GateDashboardError` derives it from the failure
- **The Graph SDK remembers ONE account (`~/.mg/mg.authrecord.json`) and never updates
  it** — written only by a sign-in that starts without the file, reused verbatim otherwise
  (even with `-TenantId` elsewhere, even when another account is picked in the browser), and
  `Disconnect-MgGraph` deletes it only in a connected process. A stale hint drags every plain
  launch back to the previous customer. Go through `Get-GateLoginPlan` /
  `Remove-GateAuthRecord` / `Resolve-GateTenantId`; never assume a reset cleared anything in
  a fresh shell

## Standalone script conventions — Graph auth & tenant-write safety

Applies to all `_standalone/` scripts (module code uses `Connect-GateGraph` per Key conventions).

**Graph authentication:**
- Never call `Connect-MgGraph` unconditionally — check `Get-MgContext` first and reuse the
  existing context when it already covers the required scopes
- When connecting, always use `-ContextScope CurrentUser -NoWelcome` so the token persists
  across sessions (silent SSO on subsequent runs — same fix as `Private/Auth.ps1`, commit `938ed6f`)
- Declare least-privilege scopes explicitly, and include *every* scope the script actually
  needs (e.g. `User.ReadBasic.All` for user lookups) so one consent covers the whole run —
  a run must never prompt twice

**Scripts that write to the tenant (CA policies, auth methods, directory objects):**
- **Dry-run is the default** — writing requires an explicit `-Execute` switch
- Provide a **`-TestOne` canary mode**: one real write against one low-impact target
  (prefer a disabled or report-only policy), then stop
- **Idempotent**: skip objects already in the desired state; safe to re-run
- **PATCH via full round-trip**: GET the complete sub-object (e.g. CA `conditions`), modify,
  send it back whole — never patch partial nested objects (Graph replaces e.g. the CA `users`
  object wholesale, wiping includeUsers/includeRoles/excludeGroups)
- **Verify every write** with a read-back before reporting success; report failures per object,
  don't abort the whole run

**Tenant safety principles:**
- Additive before subtractive: never remove auth methods, exclusions, or access as part of
  adding something new — tightening back up is a separate, deliberate step
- Break-glass accounts are excluded from **all** CA policies (including legacy-auth blocks and
  disabled policies, so future enables inherit the exclusion) — Marius' explicit decision
- Never weaken tenant-wide policy to work around an auth problem for a single account —
  fix scoping/exclusions instead

## Priority tasks

1. ~~**Migrate PIM**~~ ✓ Done — `Public/Invoke-GatePim.ps1` fully migrated from `_standalone/Activate-EntraPimRoles.ps1`.
2. ~~**Migrate Access Reviews**~~ ✓ Done — `Public/Invoke-GateAccessReview.ps1` fully migrated from `_standalone/Invoke-EntraAccessReview.ps1`.
3. **New modules**: Build Conditional Access, Guest Lifecycle, Risky Users, Expiring Secrets, License Overview as new files in Public/.

## Testing

```bash
pwsh -Command "Invoke-Pester ./Tests/ -Output Detailed"
```

Tests must pass on any machine, in any timezone, on any day. CI runs in UTC; Marius runs in Oslo.
Three problems of this kind were found and fixed on 2026-12-11 (CI on `main` had been red since
2026-10-21):

- **Local-time text**: functions that render "as of 14:02" call `.ToLocalTime()`. Assert against a
  local wall-clock fixture (`[datetimeoffset]::new([datetime]::new(..., [DateTimeKind]::Local))`,
  see `$script:LocalNow` in `Tests/Dashboard.Tests.ps1`), never against a fixed-offset instant.
  Countdown tests that need an exact instant keep `$script:Now` (12:02Z)
- **Real-world dates**: never judge shipped data (OS lifecycle table) against the real clock.
  `Tests/Posture.OsVersion.Tests.ps1` mocks `Get-Date` in `EntraPosture` to 2026-10-01. The single
  "table is not stale" test uses the real clock on purpose and starts failing on 2027-02-21
  (asOf 2026-08-25 + 180 days): that is the signal to refresh `posture/data/os-lifecycle.json`
- **Optional modules**: a test that mocks an Az cmdlet must stub it when Az is not installed
  (`Tests/AzScopes.Tests.ps1`). GitHub runners ship Az, so CI does not catch this

## Publishing (repository is private as of 2026-12-11)

A pre-publication scan of the full history found customer-identifying data in tests (a real
customer name and tenant domain, a consultant account in that tenant, a real-looking privileged
admin UPN, possibly real tenant GUIDs) and Spirhed product strategy (`pulse/docs/PRODUCT.md`).
Do not change visibility to public until these are removed from the files *and* from history.
Use fictional values only: `contoso.onmicrosoft.com`, `fabrikam.example`, obviously fake GUIDs.

## Commit policy

All commits are made by **Marius A. Skovli**.

- **Do NOT commit or push** — stage changes and stop. Marius reviews and commits manually
- **Do NOT add `Co-Authored-By` lines** to suggested commit messages
- Prepare a suggested commit message using conventional commits (`feat:`, `fix:`, `docs:`, `refactor:`) and present it for Marius to use
- This workflow is important for Microsoft MVP contribution tracking and community credibility

## Style

- PowerShell 7.2+ features OK (ternary, null-coalescing, etc.)
- ANSI color codes for terminal UI (256-color safe)
- Conventional commits: feat:, fix:, docs:, refactor:
- Norwegian comments OK in non-exported code
- **`_standalone/` script headers**: every script carries a metadata block in its `.NOTES` — Name, Project, Repository, Author (**Marius A. Skovli**), Created, Modified, Version, Requires, License (**MIT**). Update `Modified`/`Version` when editing; see `_standalone/README.md`.
