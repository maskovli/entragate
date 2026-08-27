#
# Module manifest for EntraPosture — read-only Entra identity posture assessment.
#
# PRIVATE LIBRARY. Imported by relative path from the collectors in this folder:
#
#   Import-Module (Join-Path $PSScriptRoot 'EntraPosture.psd1') -Force
#
# Deliberately NOT installed to the user module path and NOT exported from
# EntraGate.psd1 — it serves one subsystem, not the shipped module.
#
@{
  RootModule        = 'EntraPosture.psm1'
  ModuleVersion     = '1.0.0'
  GUID              = 'c1f4a7e2-8b3d-4e56-9a10-2d7c5f8b4e93'
  Author            = 'Marius A. Skovli'
  CompanyName       = 'Spirhed'
  Copyright         = 'MIT'
  Description       = 'Shared read-only Graph, read-status, OS-normalisation and reporting layer for the EntraPosture toolkit.'

  PowerShellVersion = '7.2'

  # Only Microsoft.Graph.Authentication — everything goes through raw REST.
  # Importing workload modules pins Authentication to an exact version and a mixed
  # set then fails with "assembly with same name is already loaded". See ../CLAUDE.md.
  RequiredModules   = @('Microsoft.Graph.Authentication')

  FunctionsToExport = @(
    # Connection and tenant context
    'Connect-PostureGraph'
    'Get-PostureTenantContext'
    'Get-PostureRequiredScope'

    # Graph access
    'Invoke-PostureGraph'
    'Get-PostureGraphSet'
    'Resolve-PostureGraphError'
    'Test-PostureCaTelemetryTrustworthy'

    # Read-status contract
    'New-PostureResult'
    'Get-PostureProp'
    'Add-PostureCaveat'
    'Get-PostureCaveat'
    'Reset-PostureRun'

    # Windows and sampling
    'Get-PostureSignInWindow'

    # OS normalisation and support
    'ConvertTo-PostureOsVersion'
    'Get-PostureOsLifecycle'
    'Get-PostureOsSupportStatus'

    # Authentication method analysis
    'Get-PostureMethodClass'
    'Get-PostureMfaGap'
    'Get-PostureAdoptionSummary'
    'Get-PostureWeakFallback'

    # Findings, rating, config
    'New-PostureFinding'
    'Get-PostureFindingSet'
    'Get-PostureRating'
    'Get-PostureConfig'
    'Get-PostureBlueprint'

    # Output
    'Write-PostureTag'
    'Write-PostureSignal'
    'Write-PostureVerdict'
    'Resolve-PostureOutputDir'
    'Export-PostureSection'
  )

  CmdletsToExport   = @()
  VariablesToExport = @()
  AliasesToExport   = @()

  PrivateData = @{
    PSData = @{
      Tags       = @('Entra', 'EntraID', 'Posture', 'ConditionalAccess', 'Intune', 'ReadOnly')
      LicenseUri = 'https://github.com/maskovli/entragate/blob/main/LICENSE'
      ProjectUri = 'https://github.com/maskovli/entragate'
    }
  }
}
