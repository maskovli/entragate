# Contributing to EntraGate

Thanks for helping. EntraGate is a community tool that runs at many tenants, so most of the
rules below exist to keep it safe to run anywhere. The full conventions live in
[CLAUDE.md](CLAUDE.md); this page is the short version.

## Set up a working copy

Prerequisites: PowerShell 7.2 or newer and `Microsoft.Graph.Authentication` 2.15.0 or newer.
That is the only Graph module imported at load (`EntraGate.psm1`); workload modules such as
`Microsoft.Graph.Users` are needed only by the features that use them, at the same version.

```powershell
git clone https://github.com/maskovli/entragate.git
cd entragate
./tools/Install-EntraGate.ps1     # symlinks the repo into your user module path
gate                              # the installed module now tracks your working tree
```

`[R] Reload module` in menu 9 re-imports your edits into a running session. Add `-Copy` to
the installer for a snapshot instead of a symlink, `-Uninstall` to remove it.

## Run the tests

```powershell
Invoke-Pester ./Tests/ -Output Detailed
```

Pester 5 is required (`Install-Module Pester -MinimumVersion 5.7.1 -Scope CurrentUser`), and so is
`Microsoft.Graph.Authentication` 2.15.0 or newer, because the module imports it when it loads. The
suite needs no tenant and no sign-in: Graph, Az and prompt calls are mocked, and the Az modules
do not have to be installed. It passes in any timezone. CI
(`.github/workflows/ci.yml`) runs the same command on Ubuntu, Windows and macOS for every
pull request, plus PSScriptAnalyzer over the module. New behaviour comes with a test, and
a bug fix comes with a test that failed before the fix where that is practical.

## Commits and pull requests

- Conventional Commits: `feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `ci:`, `chore:`,
  optionally scoped (`feat(pim): ...`).
- Add one bullet under `## [Unreleased]` in `CHANGELOG.md` (Keep a Changelog). The startup
  header shows the top bullets as "What's new", so write it for an operator, not a diff.
- Do not bump `ModuleVersion`; releases are cut by the maintainer.
- One logical change per pull request. The PR template carries the checklist.

## Rules every change is checked against

**Tenant-agnostic.** No customer names, tenant IDs, object GUIDs, domains or user principal
names in code, tests or docs, not as defaults and not as examples. Anything tenant-specific
(naming conventions, thresholds, subscription IDs) is read from `~/.entragate/config.json`
through `Get-GateConfig`. A new setting goes into both `$script:GateConfigDefaults` and
`$script:GateConfigKeyMap` in `Private/Config.ps1`, with a generic shipped default.

**`$null` is not `0`.** A dashboard or posture counter returns `$null` when it could not read
(missing scope, missing license, timeout) and `0` only when it read successfully and found
nothing. The renderer shows `$null` as `n/a`. "0 risky users" on a tenant without P2 reads
as a clean bill of health, which is exactly the lie this rule prevents.

**Every state-changing command supports `-WhatIf`.** `[CmdletBinding(SupportsShouldProcess)]`
on the function, `$PSCmdlet.ShouldProcess()` around every write, a read-back before the
write is reported as done, and failures reported per object instead of aborting the batch.
Prefer reversible actions (disable, not delete); the module issues no `DELETE` today.
`posture/` has no write path at all, and `Tests/Posture.Hygiene.Tests.ps1` fails the build
if one appears.

**Graph the EntraGate way.** Sign in only through `Connect-GateGraph` (no inline
`Connect-MgGraph`, no device code). Prefer raw REST (`Invoke-GateGraphGet`,
`Invoke-MgGraphRequest`) over workload cmdlets, and import a workload module lazily with
`Import-GateGraphModule` inside the feature that needs it, never at file scope. Report Graph
failures with `Get-GateGraphErrorMessage`. Required prompts go through
`Read-GateRequiredInput` and `Read-GateDuration`, so an empty answer never throws out of the
menu.

## Reporting a security issue

Do not open a public issue. See [SECURITY.md](SECURITY.md).
