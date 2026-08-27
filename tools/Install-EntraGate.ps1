#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Make EntraGate importable from any directory.

.DESCRIPTION
  PowerShell only auto-loads modules that live under a PSModulePath directory in a
  folder named after the module. This links (or copies) the repo to
  <CurrentUser modules>/EntraGate so that typing `gate` or any Gate cmdlet in a fresh
  pwsh works from any working directory, with no profile edits and no path imports.

  -Link (default) creates a symlink, so the installed module always reflects the
  working tree — right for developing EntraGate. -Copy takes a snapshot instead,
  which is what you want when installing on a machine that has no clone, or when the
  repo lives on a volume that may not be mounted.

  Idempotent: re-running reports "already installed" unless the target points
  somewhere else, in which case it is replaced (only ever a symlink we own, or a
  directory containing EntraGate.psd1 — never anything else).

.PARAMETER Copy
  Copy the module files instead of symlinking.

.PARAMETER Uninstall
  Remove the installed link/copy.

.PARAMETER Scope
  CurrentUser (default) or AllUsers. AllUsers needs elevation.

.EXAMPLE
  ./tools/Install-EntraGate.ps1
.EXAMPLE
  ./tools/Install-EntraGate.ps1 -Copy
.EXAMPLE
  ./tools/Install-EntraGate.ps1 -Uninstall

.NOTES
  Name       : Install-EntraGate.ps1
  Project    : EntraGate
  Repository : https://github.com/maskovli/entragate
  Author     : Marius A. Skovli
  Created    : 2026-08-11
  Modified   : 2026-08-25
  Version    : 1.0.1
  Requires   : PowerShell 7.2+
  License    : MIT
#>
[CmdletBinding(SupportsShouldProcess)]
param(
  [switch] $Copy,
  [switch] $Uninstall,
  [ValidateSet('CurrentUser', 'AllUsers')]
  [string] $Scope = 'CurrentUser'
)

$ErrorActionPreference = 'Stop'

$ModuleName = 'EntraGate'
$repo       = Split-Path -Parent $PSScriptRoot
$manifest   = Join-Path $repo "$ModuleName.psd1"

if (-not (Test-Path -LiteralPath $manifest)) {
  throw "Cannot find $ModuleName.psd1 in '$repo'. Run this script from inside the EntraGate repo."
}

function Get-ModuleRoot {
  <# .SYNOPSIS  Per-platform module directory for the requested scope. #>
  param([string]$Scope)
  if ($IsWindows) {
    $docs = [Environment]::GetFolderPath('MyDocuments')
    return $Scope -eq 'AllUsers' ?
      (Join-Path $env:ProgramFiles 'PowerShell/Modules') :
      (Join-Path $docs 'PowerShell/Modules')
  }
  return $Scope -eq 'AllUsers' ?
    '/usr/local/share/powershell/Modules' :
    (Join-Path $HOME '.local/share/powershell/Modules')
}

$moduleRoot = Get-ModuleRoot -Scope $Scope
$target     = Join-Path $moduleRoot $ModuleName

# ── Uninstall ────────────────────────────────────────────────────────────────
if ($Uninstall) {
  if (-not (Test-Path -LiteralPath $target)) {
    Write-Host "Not installed — nothing at $target" -ForegroundColor DarkGray
    return
  }
  $item = Get-Item -LiteralPath $target -Force
  $isLink = $item.LinkType -eq 'SymbolicLink'
  # Refuse to delete a directory that is not recognisably an EntraGate install.
  if (-not $isLink -and -not (Test-Path -LiteralPath (Join-Path $target "$ModuleName.psd1"))) {
    throw "Refusing to remove '$target' — it is not a symlink and holds no $ModuleName.psd1."
  }
  if ($PSCmdlet.ShouldProcess($target, 'Remove installed module')) {
    if ($isLink) { $item.Delete() } else { Remove-Item -LiteralPath $target -Recurse -Force }
    Write-Host "Removed $target" -ForegroundColor Green
  }
  return
}

# ── Install ──────────────────────────────────────────────────────────────────
if (-not (Test-Path -LiteralPath $moduleRoot)) {
  if ($PSCmdlet.ShouldProcess($moduleRoot, 'Create module directory')) {
    New-Item -ItemType Directory -Path $moduleRoot -Force | Out-Null
  }
}

if (Test-Path -LiteralPath $target) {
  $item     = Get-Item -LiteralPath $target -Force
  $isLink   = $item.LinkType -eq 'SymbolicLink'
  $points   = if ($isLink) { $item.Target | Select-Object -First 1 } else { $null }
  $sameLink = $isLink -and $points -and ((Resolve-Path -LiteralPath $points).Path -eq (Resolve-Path -LiteralPath $repo).Path)

  if ($sameLink -and -not $Copy) {
    Write-Host "Already installed: $target -> $repo" -ForegroundColor Green
    # Single quotes: in a double-quoted PowerShell string the backtick is the escape
    # character, so "`gate`" would print as bare "gate".
    Write-Host 'Run `entragate` (or `gate`) from any directory to start.' -ForegroundColor DarkGray
    return
  }
  if (-not $isLink -and -not (Test-Path -LiteralPath (Join-Path $target "$ModuleName.psd1"))) {
    throw "Refusing to replace '$target' — it is not a symlink and holds no $ModuleName.psd1."
  }
  if ($PSCmdlet.ShouldProcess($target, 'Replace existing install')) {
    if ($isLink) { $item.Delete() } else { Remove-Item -LiteralPath $target -Recurse -Force }
  }
}

if ($Copy) {
  if ($PSCmdlet.ShouldProcess($target, "Copy $ModuleName from $repo")) {
    New-Item -ItemType Directory -Path $target -Force | Out-Null
    # Ship only what the module needs at runtime.
    Copy-Item -Path $manifest, (Join-Path $repo "$ModuleName.psm1") -Destination $target
    foreach ($dir in 'Private', 'Public') {
      $src = Join-Path $repo $dir
      if (Test-Path -LiteralPath $src) { Copy-Item -Path $src -Destination $target -Recurse }
    }
    Write-Host "Copied $ModuleName to $target" -ForegroundColor Green
  }
} else {
  if ($PSCmdlet.ShouldProcess($target, "Symlink to $repo")) {
    New-Item -ItemType SymbolicLink -Path $target -Value $repo | Out-Null
    Write-Host "Linked $target -> $repo" -ForegroundColor Green
  }
}

# ── Verify ───────────────────────────────────────────────────────────────────
if ($WhatIfPreference) { return }

$found = Get-Module -ListAvailable -Name $ModuleName |
           Where-Object { $_.Path -like "$target*" } | Select-Object -First 1
if (-not $found) {
  Write-Warning ("Installed to $target but PowerShell does not list the module. " +
                 "Check that '$moduleRoot' is in `$env:PSModulePath.")
  return
}

Write-Host ""
Write-Host "$ModuleName $($found.Version) is installed." -ForegroundColor Green
Write-Host "  Open a new pwsh anywhere and run:  entragate   (or: gate)" -ForegroundColor Cyan
Write-Host "  Per-tenant settings:               $(Join-Path $HOME '.entragate/config.json')" -ForegroundColor DarkGray
Write-Host "  Aliases are registered in an existing shell only after a reload." -ForegroundColor DarkGray
Write-Host "  Update later with:                 Update-EntraGate" -ForegroundColor DarkGray
