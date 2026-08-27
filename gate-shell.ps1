#!/usr/bin/env pwsh
# ── gate-shell.ps1 · Start et rent EntraGate-shell ──
# Graph-versjonsjustering håndteres av EntraGate.psm1-loaderen (den resolver
# høyeste versjon som er installert for ALLE Graph-modulene) — ingen hardkodet
# pin her, den råtner ved moduloppdateringer.
# Bruk:  pwsh -NoProfile -NoExit -File ./gate-shell.ps1

Import-Module "$PSScriptRoot/EntraGate.psd1" -Force -ErrorAction Stop
Set-Location $PSScriptRoot

Get-Module Microsoft.Graph.*, EntraGate | Select-Object Name, Version | Format-Table -AutoSize | Out-Host
if (Get-Command New-GateUser -ErrorAction SilentlyContinue) {
  Write-Host 'EntraGate klar — New-GateUser er tilgjengelig.' -ForegroundColor Green
} else {
  Write-Warning 'EntraGate lastet, men New-GateUser mangler — sjekk Import-Module-feil over.'
}
