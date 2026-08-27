# ── Public/Copy-GateUser.ps1 · Clone one or more users in Entra ID ──

# ── Module-private helpers ────────────────────────────────────────────────────
# New-GateRandomPassword and Test-GateUserExists are shared with New-GateUser and
# live in Private/UserProvisioning.ps1.

function Get-GateUserCopyTargetUpn {
  <# Build target UPN/MailNickname/DisplayName from source + prefix. #>
  param([string]$SourceUpn, [string]$SourceDisplayName, [string]$Prefix)
  $parts        = $SourceUpn -split '@', 2
  $localBase    = ($parts[0] -replace '[^a-zA-Z0-9_-]', '')
  [pscustomobject]@{
    Upn          = "$Prefix$($parts[0])@$($parts[1])"
    MailNickname = "$Prefix$localBase"
    DisplayName  = "$Prefix$SourceDisplayName"
  }
}

# ── Public function ───────────────────────────────────────────────────────────

function Copy-GateUser {
  <#
  .SYNOPSIS
    Clone one or more Entra ID users — copies attributes, optional manager,
    groups, licenses.
  .DESCRIPTION
    Creates new users based on the source users' profile properties. Useful for
    standing up "shadow" accounts for testing, role separation, or onboarding
    a similar role.

    Identity fields (UPN, MailNickname, DisplayName) get a prefix to keep them
    unique, unless an explicit -TargetUpn is given (single source only). Phone
    numbers and email aliases are intentionally NOT copied.

    With multiple sources, each user is copied independently: a failure for one
    is reported and the run continues with the next.

  .PARAMETER SourceUserUpn
    One or more UPNs or ObjectIds of users to copy. If omitted, you'll be
    prompted to pick one or more from a list (last 50 users by display name).

  .PARAMETER TargetUpn
    Explicit UPN for the new user (e.g. jane.doe.2@contoso.com). Only valid
    with a single source user. Overrides the -Prefix naming: MailNickname is
    derived from this UPN, and DisplayName defaults to the source's display
    name (override with -TargetDisplayName).

  .PARAMETER TargetDisplayName
    Explicit display name for the new user. Only used together with -TargetUpn.

  .PARAMETER Prefix
    Prefix added to UPN local part, MailNickname, and DisplayName. Default 'COPY_'.
    Ignored when -TargetUpn is set.

  .PARAMETER CopyManager
    Also set the same manager on the new user. Default: true.

  .PARAMETER CopyGroupMemberships
    Add new user to the same assigned groups (skips dynamic, synced,
    role-assignable groups — those are logged but not copied).

  .PARAMETER CopyLicenses
    Assign the same license SKUs. Requires UsageLocation on the source user.

  .PARAMETER PasswordToClipboard
    On macOS/Windows, copy the temporary password to the clipboard instead of
    printing it to the terminal (still printed if clipboard tool unavailable).
    Ignored when copying multiple users — the clipboard only holds one value,
    so passwords are printed per user instead.

  .EXAMPLE
    Copy-GateUser -SourceUserUpn jane.doe@contoso.com -CopyGroupMemberships
  .EXAMPLE
    Copy-GateUser -SourceUserUpn jane.doe@contoso.com, ola.nordmann@contoso.com `
      -CopyGroupMemberships -CopyLicenses
  .EXAMPLE
    Copy-GateUser -SourceUserUpn jane.doe@contoso.com -TargetUpn jane.doe.2@contoso.com `
      -CopyGroupMemberships -CopyLicenses
  .EXAMPLE
    Copy-GateUser  # interactive picker (multi-select)
  #>
  [CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
  param(
    [string[]] $SourceUserUpn,
    [string] $TargetUpn,
    [string] $TargetDisplayName,
    [string] $Prefix = 'COPY_',
    [bool]   $CopyManager = $true,
    [switch] $CopyGroupMemberships,
    [switch] $CopyLicenses,
    [switch] $PasswordToClipboard,
    [string] $TenantId
  )

  # -TargetUpn names exactly one new account — reject multi-source up front,
  # before any Graph traffic (also keeps this branch unit-testable offline).
  if ($TargetUpn -and @($SourceUserUpn).Count -gt 1) {
    throw "-TargetUpn is only valid with a single -SourceUserUpn. With multiple sources, use -Prefix naming."
  }

  if (-not $script:GateSession.GraphConnected) {
    Connect-GateGraph -TenantId $TenantId
  }

  # Workload cmdlets are imported here, not at module load — see Import-GateGraphModule.
  Import-GateGraphModule -Name 'Microsoft.Graph.Users', 'Microsoft.Graph.Groups'
  if ($CopyLicenses) { Import-GateGraphModule -Name 'Microsoft.Graph.Users.Actions' }

  # ── Resolve sources ────────────────────────────────────────────────────────
  if (-not $SourceUserUpn) {
    Write-Cyber "Loading user list (latest 50 by display name)..." 'INFO' 'Cyan'
    $candidates = Get-MgUser -Top 50 -Property Id,DisplayName,UserPrincipalName,JobTitle,Department `
                              -OrderBy 'displayName' -ErrorAction Stop |
                  ForEach-Object {
                    [pscustomobject]@{
                      DisplayName       = $_.DisplayName
                      UserPrincipalName = $_.UserPrincipalName
                      JobTitle          = $_.JobTitle
                      Department        = $_.Department
                      IsSeparator       = $false
                    }
                  }
    $picked = Select-GateItems -Rows $candidates -Multi `
                -ShowCols 'DisplayName','UserPrincipalName','JobTitle','Department' `
                -Title '╸ ENTRA::USER ╺ select SOURCE user(s) to copy ╺╺╺ space=toggle  enter=confirm  esc=cancel'
    if (-not $picked) { Write-Cyber "Nothing selected." 'INFO' 'DarkGray'; return }
    $SourceUserUpn = @($picked | ForEach-Object UserPrincipalName)
    if ($TargetUpn -and $SourceUserUpn.Count -gt 1) {
      throw "-TargetUpn is only valid with a single source user, but $($SourceUserUpn.Count) were selected."
    }
  }

  $SourceUserUpn = @($SourceUserUpn | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
  if ($SourceUserUpn.Count -eq 0) { Write-Cyber "No source users given." 'WARN' 'Yellow'; return }

  $multi = $SourceUserUpn.Count -gt 1
  if ($multi -and $PasswordToClipboard) {
    Write-Cyber "Multiple users — clipboard holds only one value, so passwords are printed instead." 'WARN' 'Yellow'
    $PasswordToClipboard = $false
  }
  if ($TargetUpn -and $TargetUpn -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
    throw "Invalid -TargetUpn '$TargetUpn'. Expected user@verified-domain."
  }

  $results = [System.Collections.Generic.List[object]]::new()

  foreach ($srcUpn in $SourceUserUpn) {
    if ($multi) {
      Write-Host ""
      Write-Host ("━━━ {0} ━━━" -f $srcUpn) -ForegroundColor DarkCyan
    }

    # ── Fetch source ─────────────────────────────────────────────────────────
    Write-Cyber "Fetching source user: $srcUpn" 'INFO' 'Cyan'
    try {
      $source = Get-MgUser -UserId $srcUpn -ErrorAction Stop -Property `
                  Id,DisplayName,GivenName,Surname,JobTitle,Department,CompanyName,
                  OfficeLocation,StreetAddress,City,State,PostalCode,Country,
                  UsageLocation,PreferredLanguage,EmployeeType,AccountEnabled,
                  MailNickname,UserPrincipalName
    } catch {
      Write-Cyber "Source user not found: $srcUpn — $($_.Exception.Message)" 'ERR' 'Red'
      if ($multi) { continue } else { throw }
    }

    # ── Build target identity & collision check ──────────────────────────────
    if ($TargetUpn) {
      $target = [pscustomobject]@{
        Upn          = $TargetUpn
        MailNickname = ConvertTo-GateMailNickname $TargetUpn
        DisplayName  = ($TargetDisplayName ? $TargetDisplayName : $source.DisplayName)
      }
    } else {
      $target = Get-GateUserCopyTargetUpn -SourceUpn $source.UserPrincipalName `
                                           -SourceDisplayName $source.DisplayName `
                                           -Prefix $Prefix
    }

    if (Test-GateUserExists -Upn $target.Upn) {
      Write-Cyber "Target UPN already exists: $($target.Upn). Pick a different -Prefix or remove the existing user." 'ERR' 'Red'
      if ($multi) { continue } else { throw "Target UPN already exists: $($target.Upn)." }
    }

    # ── Confirmation ──────────────────────────────────────────────────────────
    Write-Host ""
    Write-Host "About to create:" -ForegroundColor Cyan
    Write-Host ("  Source       : {0} ({1})" -f $source.DisplayName, $source.UserPrincipalName)
    Write-Host ("  New UPN      : {0}" -f $target.Upn)
    Write-Host ("  New Display  : {0}" -f $target.DisplayName)
    Write-Host ("  Manager      : {0}" -f ($CopyManager ? 'yes' : 'no'))
    Write-Host ("  Groups       : {0}" -f ($CopyGroupMemberships ? 'yes (assigned only)' : 'no'))
    Write-Host ("  Licenses     : {0}" -f ($CopyLicenses ? 'yes' : 'no'))
    Write-Host ""

    if (-not $PSCmdlet.ShouldProcess($target.Upn, 'Create copied user')) { continue }

    # ── Build payload ─────────────────────────────────────────────────────────
    $tempPassword = New-GateRandomPassword -Length 16

    # Raw REST with explicit camelCase JSON: New-MgUser -BodyParameter silently
    # drops nested PascalCase hashtable keys (passwordProfile arrives empty and
    # Graph rejects with "A password must be specified").
    $params = @{
      accountEnabled    = $true
      displayName       = $target.DisplayName
      givenName         = $source.GivenName
      surname           = $source.Surname
      userPrincipalName = $target.Upn
      mailNickname      = $target.MailNickname
      passwordProfile   = @{
        password                      = $tempPassword
        forceChangePasswordNextSignIn = $true
      }
      jobTitle          = $source.JobTitle
      department        = $source.Department
      companyName       = $source.CompanyName
      officeLocation    = $source.OfficeLocation
      streetAddress     = $source.StreetAddress
      city              = $source.City
      state             = $source.State
      postalCode        = $source.PostalCode
      country           = $source.Country
      usageLocation     = $source.UsageLocation
      preferredLanguage = $source.PreferredLanguage
      employeeType      = $source.EmployeeType
    }
    # Drop empty values
    $clean = @{}
    $params.GetEnumerator() | Where-Object { $null -ne $_.Value -and $_.Value -ne '' } |
      ForEach-Object { $clean[$_.Key] = $_.Value }

    Write-Cyber "Creating: $($target.Upn)" 'AUTH' 'Yellow'
    try {
      $newUser = Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/users' `
                   -Body ($clean | ConvertTo-Json -Depth 4) -ContentType 'application/json' `
                   -OutputType PSObject -ErrorAction Stop
    } catch {
      Write-Cyber "Create failed for $($target.Upn): $($_.Exception.Message)" 'ERR' 'Red'
      if ($multi) { continue } else { throw }
    }
    Write-Cyber "Created. ObjectId: $($newUser.Id)" 'OK' 'Green'

    # ── Password output ───────────────────────────────────────────────────────
    $pwShown = $false
    if ($PasswordToClipboard) {
      if ($IsMacOS -and (Get-Command pbcopy -ErrorAction SilentlyContinue)) {
        $tempPassword | pbcopy
        Write-Cyber "Temporary password copied to clipboard (pbcopy)." 'OK' 'Green'
        $pwShown = $true
      } elseif ($IsWindows -and (Get-Command Set-Clipboard -ErrorAction SilentlyContinue)) {
        Set-Clipboard -Value $tempPassword
        Write-Cyber "Temporary password copied to clipboard." 'OK' 'Green'
        $pwShown = $true
      }
    }
    if (-not $pwShown) {
      Write-Host ("Temporary password: {0}" -f $tempPassword) -ForegroundColor Yellow
    }

    # ── Manager ───────────────────────────────────────────────────────────────
    if ($CopyManager) {
      try {
        $mgr = Get-MgUserManager -UserId $source.Id -ErrorAction Stop
        if ($mgr) {
          $ref = @{ '@odata.id' = "https://graph.microsoft.com/v1.0/users/$($mgr.Id)" }
          Set-MgUserManagerByRef -UserId $newUser.Id -BodyParameter $ref -ErrorAction Stop
          Write-Cyber "Manager copied: $($mgr.AdditionalProperties.displayName)" 'OK' 'Green'
        } else {
          Write-Cyber "Source has no manager." 'INFO' 'DarkGray'
        }
      } catch {
        Write-Cyber "Manager copy failed: $($_.Exception.Message)" 'WARN' 'Yellow'
      }
    }

    # ── Group memberships ─────────────────────────────────────────────────────
    if ($CopyGroupMemberships) {
      Write-Cyber "Copying group memberships..." 'INFO' 'Cyan'
      $memberships = Get-MgUserMemberOf -UserId $source.Id -All |
                     Where-Object { $_.AdditionalProperties['@odata.type'] -eq '#microsoft.graph.group' }

      foreach ($g in $memberships) {
        $name = $g.AdditionalProperties.displayName
        $groupTypes = @($g.AdditionalProperties.groupTypes)
        $isDynamic    = $groupTypes -contains 'DynamicMembership'
        $isSynced     = $g.AdditionalProperties.onPremisesSyncEnabled -eq $true
        $isRoleAssign = $g.AdditionalProperties.isAssignableToRole -eq $true

        if ($isDynamic) {
          Write-Cyber "  ~ Skipped (dynamic): $name" 'SKIP' 'DarkYellow'; continue
        }
        if ($isSynced) {
          Write-Cyber "  ~ Skipped (AD-synced): $name" 'SKIP' 'DarkYellow'; continue
        }
        if ($isRoleAssign) {
          Write-Cyber "  ~ Skipped (role-assignable): $name" 'SKIP' 'DarkYellow'; continue
        }
        try {
          New-MgGroupMember -GroupId $g.Id -DirectoryObjectId $newUser.Id -ErrorAction Stop
          Write-Cyber "  + $name" 'OK' 'Green'
        } catch {
          Write-Cyber "  - $name → $($_.Exception.Message)" 'ERR' 'Red'
        }
      }
    }

    # ── Licenses ──────────────────────────────────────────────────────────────
    if ($CopyLicenses) {
      if (-not $source.UsageLocation) {
        Write-Cyber "Source has no UsageLocation — license copy skipped." 'WARN' 'Yellow'
      } else {
        $srcLic = Get-MgUserLicenseDetail -UserId $source.Id
        if (-not $srcLic) {
          Write-Cyber "Source has no licenses." 'INFO' 'DarkGray'
        } else {
          try {
            $addLicenses = $srcLic | ForEach-Object { @{ SkuId = $_.SkuId } }
            Set-MgUserLicense -UserId $newUser.Id -AddLicenses $addLicenses -RemoveLicenses @() -ErrorAction Stop
            Write-Cyber "Licenses copied: $($srcLic.Count) SKU(s)" 'OK' 'Green'
          } catch {
            Write-Cyber "License copy failed: $($_.Exception.Message)" 'ERR' 'Red'
          }
        }
      }
    }

    $results.Add([pscustomobject]@{
      SourceUpn   = $source.UserPrincipalName
      NewUpn      = $target.Upn
      NewObjectId = $newUser.Id
      Password    = if ($pwShown) { '<clipboard>' } else { $tempPassword }
    })
  }

  Write-Host ""
  if ($multi) {
    Write-Cyber "Done: $($results.Count) of $($SourceUserUpn.Count) user(s) copied." ($results.Count -eq $SourceUserUpn.Count ? 'OK' : 'WARN') ($results.Count -eq $SourceUserUpn.Count ? 'Green' : 'Yellow')
  }
  Write-Cyber "Edit the new user(s) in Entra portal to set final name, mobile, mail aliases, etc." 'OK' 'Green'

  return $results
}
