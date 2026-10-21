#!/usr/bin/env pwsh
# ── tools/Start-EntraGateSession.ps1 · One-shot launcher for an interactive EntraGate session ──
#
# Graph module version alignment is handled entirely by the EntraGate.psm1 loader
# (it resolves a version common to all installed Graph modules, imports only
# Microsoft.Graph.Authentication up front and the workload modules on first use) —
# no hardcoded pin here, it goes stale on module updates.
#
# Intended to be launched in a NEW terminal window (Ghostty/Terminal) by the
# /entragate Claude Code skill, so the interactive TUI (browser sign-in, PIM
# menus, ConsoleGridView) gets a real TTY.
#
# Once tools/Install-EntraGate.ps1 has been run, this script is optional: `gate`
# auto-loads in any pwsh from any directory. It stays useful for launching a
# dedicated window and for running against a working tree that is NOT the
# installed one.
#
# Usage:
#   pwsh -NoProfile -NoExit -File ./tools/Start-EntraGateSession.ps1
#   pwsh -NoProfile -NoExit -File ./tools/Start-EntraGateSession.ps1 -TenantId contoso.onmicrosoft.com

[CmdletBinding()]
param(
  # Optional. Leave unset to pick from the saved tenant profiles (Enter = the cached
  # sign-in, silent SSO) — that is the fast path. Pass a domain, a tenant GUID or the
  # name of a saved profile to target a specific tenant; if it differs from the cached
  # session EntraGate re-authenticates against it.
  [Alias('Tenant')]
  [string] $TenantId,

  [switch] $ForceLogin
)

$ErrorActionPreference = 'Stop'

# tools/ -> repo root
$repo = Split-Path -Parent $PSScriptRoot

# Validate tenant shape early: a domain like contoso.onmicrosoft.com, a tenant GUID, or a
# saved profile name (letters, digits, spaces, dots, dashes, underscores).
if ($TenantId -and $TenantId -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._\-]*$') {
  Write-Host "Invalid tenant '$TenantId' — expected a domain (contoso.onmicrosoft.com), a tenant GUID or a saved profile name." -ForegroundColor Red
  exit 1
}

# Import THIS working tree explicitly, so a dev session always tests the checkout
# it was launched from rather than whatever version is installed.
Import-Module "$repo/EntraGate.psd1" -Force -ErrorAction Stop
Set-Location $repo

$startArgs = @{}
if ($TenantId)   { $startArgs.TenantId   = $TenantId }
if ($ForceLogin) { $startArgs.ForceLogin = $true }

Start-EntraGate @startArgs
