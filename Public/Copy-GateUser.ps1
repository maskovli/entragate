# ── Public/Copy-GateUser.ps1 · Clone a user in Entra ID ──

# ── Module-private helpers ────────────────────────────────────────────────────

function New-GateRandomPassword {
  <#
  .SYNOPSIS  Cryptographically random password (cross-platform).
  .DESCRIPTION
    Uses System.Security.Cryptography.RandomNumberGenerator (not Get-Random)
    so the result is suitable for security-sensitive use. Excludes ambiguous
    characters (0/O, 1/l/I) and guarantees at least one of each class.
  #>
  param([int]$Length = 16)

  $upper   = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZ'
  $lower   = [char[]]'abcdefghijkmnpqrstuvwxyz'
  $digits  = [char[]]'23456789'
  $special = [char[]]'!@#$%^&*-_=+'
  $all     = $upper + $lower + $digits + $special

  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $pickOne = {
      param($pool)
      $bytes = New-Object byte[] 4
      $rng.GetBytes($bytes)
      $idx = [BitConverter]::ToUInt32($bytes, 0) % [uint32]$pool.Length
      $pool[$idx]
    }
    $chars = @(
      & $pickOne $upper
      & $pickOne $lower
      & $pickOne $digits
      & $pickOne $special
    )
    1..($Length - 4) | ForEach-Object { $chars += (& $pickOne $all) }
    # Shuffle
    $shuffled = $chars | ForEach-Object {
      [pscustomobject]@{ C = $_; K = (& $pickOne ([char[]]'0123456789ABCDEF' * 4)) }
    } | Sort-Object K | ForEach-Object { $_.C }
    return -join $shuffled
  } finally {
    $rng.Dispose()
  }
}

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

function Test-GateUserExists {
  param([string]$Upn)
  try {
    $u = Get-MgUser -UserId $Upn -ErrorAction Stop -Property Id
    return $u.Id
  } catch { return $null }
}

# ── Public function ───────────────────────────────────────────────────────────

function Copy-GateUser {
  <#
  .SYNOPSIS
    Clone an Entra ID user — copies attributes, optional manager, groups, licenses.
  .DESCRIPTION
    Creates a new user based on a source user's profile properties. Useful for
    standing up a "shadow" account for testing, role separation, or onboarding
    a similar role.

    Identity fields (UPN, MailNickname, DisplayName) get a prefix to keep them
    unique. Phone numbers and email aliases are intentionally NOT copied.

  .PARAMETER SourceUserUpn
    UPN or ObjectId of the user to copy. If omitted, you'll be prompted to pick
    from a list (last 50 users by display name).

  .PARAMETER Prefix
    Prefix added to UPN local part, MailNickname, and DisplayName. Default 'COPY_'.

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

  .EXAMPLE
    Copy-GateUser -SourceUserUpn jane.doe@contoso.com -CopyGroupMemberships
  .EXAMPLE
    Copy-GateUser  # interactive picker
  #>
  [CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
  param(
    [string] $SourceUserUpn,
    [string] $Prefix = 'COPY_',
    [bool]   $CopyManager = $true,
    [switch] $CopyGroupMemberships,
    [switch] $CopyLicenses,
    [switch] $PasswordToClipboard,
    [string] $TenantId
  )

  if (-not $script:GateSession.GraphConnected) {
    Connect-GateGraph -TenantId $TenantId
  }

  # ── Resolve source ─────────────────────────────────────────────────────────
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
    $picked = Select-GateItems -Rows $candidates `
                -ShowCols 'DisplayName','UserPrincipalName','JobTitle','Department' `
                -Title '╸ ENTRA::USER ╺ select SOURCE user to copy ╺╺╺ enter=confirm  esc=cancel'
    if (-not $picked) { Write-Cyber "Nothing selected." 'INFO' 'DarkGray'; return }
    $SourceUserUpn = $picked.UserPrincipalName
  }

  Write-Cyber "Fetching source user: $SourceUserUpn" 'INFO' 'Cyan'
  $source = Get-MgUser -UserId $SourceUserUpn -ErrorAction Stop -Property `
              Id,DisplayName,GivenName,Surname,JobTitle,Department,CompanyName,
              OfficeLocation,StreetAddress,City,State,PostalCode,Country,
              UsageLocation,PreferredLanguage,EmployeeType,AccountEnabled,
              MailNickname,UserPrincipalName

  if (-not $source) { throw "Source user not found: $SourceUserUpn" }

  # ── Build target identity & collision check ───────────────────────────────
  $target = Get-GateUserCopyTargetUpn -SourceUpn $source.UserPrincipalName `
                                       -SourceDisplayName $source.DisplayName `
                                       -Prefix $Prefix

  if (Test-GateUserExists -Upn $target.Upn) {
    throw "Target UPN already exists: $($target.Upn). Pick a different -Prefix or remove the existing user."
  }

  # ── Confirmation ──────────────────────────────────────────────────────────
  Write-Host ""
  Write-Host "About to create:" -ForegroundColor Cyan
  Write-Host ("  Source       : {0} ({1})" -f $source.DisplayName, $source.UserPrincipalName)
  Write-Host ("  New UPN      : {0}" -f $target.Upn)
  Write-Host ("  New Display  : {0}" -f $target.DisplayName)
  Write-Host ("  Manager      : {0}" -f (if ($CopyManager) {'yes'} else {'no'}))
  Write-Host ("  Groups       : {0}" -f (if ($CopyGroupMemberships) {'yes (assigned only)'} else {'no'}))
  Write-Host ("  Licenses     : {0}" -f (if ($CopyLicenses) {'yes'} else {'no'}))
  Write-Host ""

  if (-not $PSCmdlet.ShouldProcess($target.Upn, 'Create copied user')) { return }

  # ── Build payload ─────────────────────────────────────────────────────────
  $tempPassword = New-GateRandomPassword -Length 16
  $passwordProfile = @{
    Password                      = $tempPassword
    ForceChangePasswordNextSignIn = $true
  }

  $params = @{
    AccountEnabled    = $true
    DisplayName       = $target.DisplayName
    GivenName         = $source.GivenName
    Surname           = $source.Surname
    UserPrincipalName = $target.Upn
    MailNickname      = $target.MailNickname
    PasswordProfile   = $passwordProfile
    JobTitle          = $source.JobTitle
    Department        = $source.Department
    CompanyName       = $source.CompanyName
    OfficeLocation    = $source.OfficeLocation
    StreetAddress     = $source.StreetAddress
    City              = $source.City
    State             = $source.State
    PostalCode        = $source.PostalCode
    Country           = $source.Country
    UsageLocation     = $source.UsageLocation
    PreferredLanguage = $source.PreferredLanguage
    EmployeeType      = $source.EmployeeType
  }
  # Drop empty values
  $clean = @{}
  $params.GetEnumerator() | Where-Object { $null -ne $_.Value -and $_.Value -ne '' } |
    ForEach-Object { $clean[$_.Key] = $_.Value }

  Write-Cyber "Creating: $($target.Upn)" 'AUTH' 'Yellow'
  $newUser = New-MgUser -BodyParameter $clean -ErrorAction Stop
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

  Write-Host ""
  Write-Cyber "Done — edit the new user in Entra portal to set final name, mobile, mail aliases, etc." 'OK' 'Green'

  [pscustomobject]@{
    SourceUpn   = $source.UserPrincipalName
    NewUpn      = $target.Upn
    NewObjectId = $newUser.Id
    Password    = if ($pwShown) { '<clipboard>' } else { $tempPassword }
  }
}
