#Requires -Version 7.2
<#
.SYNOPSIS
    Protocol-handler target for the Project Ridge dashboard "Activate PIM roles" button.

.DESCRIPTION
    Invoked by the registered entragate:// URI scheme when an operator clicks
    "Activate PIM roles" in the Ridge dashboard. It imports the EntraGate module
    and starts the interactive PIM activation flow (Invoke-GatePim), where the
    operator signs in, satisfies MFA, and selects one or more roles to activate.

    PIM activation deliberately runs here — interactively, under the operator's own
    MFA-challenged delegated token — and NOT in the always-on collector/service and
    NOT in the Entra/Azure portal. See pulse/docs/PRODUCT.md (read-first principle).

    The protocol handler passes the full URI as the single argument, e.g.:
        entragate://pim
        entragate://pim?roles=Intune%20Administrator,Security%20Administrator

.PARAMETER Uri
    The full invoked URI (passed as %1 by the handler). Optional 'roles' query
    parameter pre-selects roles; otherwise the interactive picker is shown.

.NOTES
    Name:       Invoke-RidgePimLauncher.ps1
    Project:    EntraGate / Project Ridge
    Repository: https://github.com/maskovli/EntraGate
    Author:     Marius A. Skovli
    Created:    2026-06-14
    Modified:   2026-06-14
    Version:    0.1.0
    Requires:   PowerShell 7.2+, EntraGate module
    License:    MIT
#>
[CmdletBinding()]
param([string]$Uri)

$ErrorActionPreference = 'Stop'

Write-Host 'Project Ridge — EntraGate PIM activation' -ForegroundColor Cyan
Write-Host '----------------------------------------'

# Parse optional ?roles= from the URI (entragate://pim?roles=Role1,Role2)
$preselect = @()
if ($Uri -match '\?(.*)$') {
    $query = [System.Web.HttpUtility]::ParseQueryString($Matches[1])
    if ($query['roles']) { $preselect = $query['roles'] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } }
}

# Locate and import EntraGate (installed module, or repo-relative during dev)
try {
    Import-Module EntraGate -ErrorAction Stop
}
catch {
    $repoModule = Join-Path (Split-Path $PSScriptRoot -Parent | Split-Path -Parent) 'EntraGate.psd1'
    if (Test-Path $repoModule) { Import-Module $repoModule -Force }
    else { throw "EntraGate module not found. Install it or run from the repo. ($($_.Exception.Message))" }
}

if ($preselect.Count) {
    Write-Host "Pre-selected roles: $($preselect -join ', ')" -ForegroundColor DarkCyan
    Invoke-GatePim -Role $preselect
}
else {
    # Interactive: operator picks one or more roles, signs in, completes MFA
    Invoke-GatePim
}
