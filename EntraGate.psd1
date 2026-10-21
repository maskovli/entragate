@{
  RootModule        = 'EntraGate.psm1'
  ModuleVersion     = '0.2.0'
  GUID              = 'a7e3f1b2-4c5d-6e7f-8a9b-0c1d2e3f4a5b'
  Author            = 'Marius A. Skovli'
  CompanyName       = 'Community'
  Copyright         = '(c) 2026 Marius A. Skovli. MIT License.'
  Description       = 'EntraGate — Governance & Access Terminal for Entra. A terminal-based dashboard for Microsoft Entra Identity Governance: PIM activation, Access Reviews, Guest Lifecycle, Risky Users, and more.'

  PowerShellVersion = '7.2'

  # NOTE: The Microsoft.Graph dependencies are intentionally NOT listed under
  # RequiredModules. Graph workload modules pin Microsoft.Graph.Authentication
  # to an exact version, so a minimum-version constraint here resolves
  # Authentication to the newest installed copy and any older workload module
  # then fails with "Assembly with same name is already loaded".
  # EntraGate.psm1 instead resolves the highest version installed for ALL of
  # these and imports each with -RequiredVersion (minimum 2.15.0):
  #   Microsoft.Graph.Authentication, Microsoft.Graph.Identity.Governance,
  #   Microsoft.Graph.Users, Microsoft.Graph.Users.Actions, Microsoft.Graph.Groups

  FunctionsToExport = @(
    'Start-EntraGate'
    'Invoke-GatePim'
    'Invoke-GateAccessReview'
    'Invoke-GateBreakGlass'
    'Copy-GateUser'
    'New-GateUser'
    'Invoke-GateConditionalAccess'
    'Invoke-GateGuestLifecycle'
    'Invoke-GateRiskyUsers'
    'Invoke-GateExpiringSecrets'
    'Invoke-GateLicenseOverview'
    'Update-EntraGate'
  )

  CmdletsToExport   = @()
  VariablesToExport  = @()
  AliasesToExport    = @('gate', 'entragate')

  PrivateData = @{
    PSData = @{
      Tags         = @('Entra', 'EntraID', 'PIM', 'AccessReview', 'IdentityGovernance', 'TUI', 'Terminal', 'Azure', 'Security')
      LicenseUri   = 'https://github.com/maskovli/entragate/blob/main/LICENSE'
      ProjectUri   = 'https://github.com/maskovli/entragate'
      IconUri      = ''
      ReleaseNotes = '0.2.0 replaces the 0.1.0 stubs with a working governance terminal: PIM activation for Directory roles, PIM for Groups and Azure resources, Access Reviews, break-glass health checks and guarded provisioning, user onboarding and cloning, guest lifecycle review with a reversible disable, read-only views of Conditional Access, risky users, expiring app credentials and licenses, and the read-only EntraPosture toolkit under posture/. Module load is about 17x faster through lazy Graph module imports, sign-in reuses the cached session and resolves domain or GUID tenants without the two-minute hang, saved tenant profiles and per-tenant settings live under ~/.entragate, Update-EntraGate updates whichever install mechanism is in use, and device code sign-in is removed.'
    }
  }
}
