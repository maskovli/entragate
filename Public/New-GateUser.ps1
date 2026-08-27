# ── Public/New-GateUser.ps1 · Onboard a new Entra ID user ──

function New-GateUser {
  <#
  .SYNOPSIS
    Create (onboard) a new Entra ID user — identity-first, with an optional
    template colleague for structural attributes, groups and licenses.
  .DESCRIPTION
    Unlike Copy-GateUser (which clones an existing user into a prefixed shadow
    account), New-GateUser provisions a real new hire: you supply the person's
    own name, UPN, mobile and optional recovery e-mail, and may point at a
    template colleague (-TemplateUserUpn) to inherit department, company,
    usage location, manager, group memberships and licenses.

    Explicit parameters always win over template values. Missing required
    identity fields (given name, surname, UPN) are prompted for interactively.

    Sensitive HR-only data such as date of birth is intentionally NOT written
    to Entra — keep it in the HR system. A private e-mail address may optionally
    be stored as a recovery address (-RecoveryEmail -> otherMails) for SSPR, if
    your policy allows it.

  .PARAMETER UserPrincipalName
    Full UPN including a verified company domain (e.g. kari.nordmann@contoso.com).
    This is NOT the person's private e-mail. Prompted if omitted.
  .PARAMETER GivenName
    First name. Prompted if omitted.
  .PARAMETER Surname
    Last name. Prompted if omitted.
  .PARAMETER DisplayName
    Defaults to "GivenName Surname" if omitted.
  .PARAMETER MailNickname
    Defaults to the sanitized UPN local part if omitted.
  .PARAMETER MobilePhone
    Optional mobile number, e.g. '+47 40000000'.
  .PARAMETER RecoveryEmail
    Optional address stored in otherMails (useful for self-service password reset).
  .PARAMETER TemplateUserUpn
    Optional template colleague to inherit structure/groups/licenses from.
    If -CopyManager/-CopyGroupMemberships/-CopyLicenses is set without this, you
    are prompted to pick a template.
  .PARAMETER ManagerUserUpn
    Optional explicit manager (overrides -CopyManager).
  .PARAMETER CopyManager
    Copy the manager from the template user (ignored if -ManagerUserUpn is set).
  .PARAMETER CopyGroupMemberships
    Add the new user to the template's assigned groups (skips dynamic, AD-synced,
    role-assignable groups — logged but not copied).
  .PARAMETER CopyLicenses
    Assign the template's license SKUs (requires a UsageLocation).
  .PARAMETER PasswordToClipboard
    Copy the temporary password to the clipboard instead of printing it.

  .EXAMPLE
    New-GateUser -GivenName Kari -Surname Nordmann `
      -UserPrincipalName kari.nordmann@contoso.com `
      -MobilePhone '+47 40000000' -UsageLocation NO `
      -TemplateUserUpn ola.nordmann@contoso.com -CopyGroupMemberships -CopyLicenses
  .EXAMPLE
    New-GateUser   # fully interactive
  #>
  [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
  param(
    [string] $UserPrincipalName,
    [string] $GivenName,
    [string] $Surname,
    [string] $DisplayName,
    [string] $MailNickname,
    [string] $MobilePhone,
    [string] $RecoveryEmail,

    [string] $JobTitle,
    [string] $Department,
    [string] $CompanyName,
    [string] $OfficeLocation,
    [string] $UsageLocation,
    [string] $Country,
    [string] $PreferredLanguage,

    [string] $TemplateUserUpn,
    [string] $ManagerUserUpn,
    [switch] $CopyManager,
    [switch] $CopyGroupMemberships,
    [switch] $CopyLicenses,

    [bool]   $AccountEnabled = $true,
    [bool]   $ForceChangePasswordNextSignIn = $true,
    [switch] $PasswordToClipboard,
    [string] $TenantId
  )

  if (-not $script:GateSession.GraphConnected) {
    Connect-GateGraph -TenantId $TenantId
  }

  # Workload cmdlets are imported here, not at module load — see Import-GateGraphModule.
  Import-GateGraphModule -Name 'Microsoft.Graph.Users', 'Microsoft.Graph.Groups'
  if ($CopyLicenses) { Import-GateGraphModule -Name 'Microsoft.Graph.Users.Actions' }

  # ── Required identity fields (prompt if missing) ──
  if (-not $GivenName)         { $GivenName         = (Read-Host "Given name").Trim() }
  if (-not $Surname)           { $Surname           = (Read-Host "Surname").Trim() }
  if (-not $UserPrincipalName) { $UserPrincipalName = (Read-Host "User principal name (user@verified-domain)").Trim() }

  if ([string]::IsNullOrWhiteSpace($GivenName) -or [string]::IsNullOrWhiteSpace($Surname)) {
    throw "Given name and surname are required."
  }
  if ($UserPrincipalName -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
    throw "Invalid UserPrincipalName '$UserPrincipalName'. Expected user@verified-domain."
  }

  if (-not $DisplayName)  { $DisplayName  = "$GivenName $Surname" }
  if (-not $MailNickname) { $MailNickname = ConvertTo-GateMailNickname $UserPrincipalName }

  # ── Template: required for any of the copy switches ──
  $wantsTemplate = $CopyManager -or $CopyGroupMemberships -or $CopyLicenses
  if ($wantsTemplate -and -not $TemplateUserUpn) {
    Write-Cyber "A template colleague is needed for -CopyManager/-CopyGroupMemberships/-CopyLicenses." 'INFO' 'Cyan'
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
                -Title '╸ ENTRA::USER ╺ select TEMPLATE colleague ╺╺╺ enter=confirm  esc=cancel'
    if (-not $picked) { throw "No template selected — aborting." }
    $TemplateUserUpn = $picked.UserPrincipalName
  }

  # ── Resolve template (optional) ──
  $template = $null
  if ($TemplateUserUpn) {
    Write-Cyber "Fetching template: $TemplateUserUpn" 'INFO' 'Cyan'
    $template = Get-MgUser -UserId $TemplateUserUpn -ErrorAction Stop -Property `
                  Id,DisplayName,JobTitle,Department,CompanyName,OfficeLocation,
                  UsageLocation,Country,PreferredLanguage,EmployeeType,UserPrincipalName
  }

  # effective value: explicit parameter wins, else template value, else null
  $pick = {
    param($explicit, $fromTemplate)
    if (-not [string]::IsNullOrWhiteSpace($explicit))                 { return $explicit }
    if ($template -and -not [string]::IsNullOrWhiteSpace($fromTemplate)) { return $fromTemplate }
    return $null
  }
  $effJobTitle      = & $pick $JobTitle          $template.JobTitle
  $effDepartment    = & $pick $Department        $template.Department
  $effCompany       = & $pick $CompanyName       $template.CompanyName
  $effOffice        = & $pick $OfficeLocation    $template.OfficeLocation
  $effUsageLocation = & $pick $UsageLocation     $template.UsageLocation
  $effCountry       = & $pick $Country           $template.Country
  $effPrefLang      = & $pick $PreferredLanguage $template.PreferredLanguage

  # ── Collision check ──
  if (Test-GateUserExists -Upn $UserPrincipalName) {
    throw "A user with UPN '$UserPrincipalName' already exists."
  }
  if ($CopyLicenses -and -not $effUsageLocation) {
    Write-Cyber "Licenses requested but no UsageLocation (none on template either). Pass -UsageLocation, e.g. NO." 'WARN' 'Yellow'
  }

  # ── Confirmation summary ──
  Write-Host ""
  Write-Host "About to create new user:" -ForegroundColor Cyan
  Write-Host ("  Display name : {0}" -f $DisplayName)
  Write-Host ("  UPN          : {0}" -f $UserPrincipalName)
  Write-Host ("  MailNickname : {0}" -f $MailNickname)
  Write-Host ("  Mobile       : {0}" -f ($MobilePhone     ? $MobilePhone     : '—'))
  Write-Host ("  Recovery mail: {0}" -f ($RecoveryEmail   ? $RecoveryEmail   : '—'))
  Write-Host ("  Department   : {0}" -f ($effDepartment   ? $effDepartment   : '—'))
  Write-Host ("  Job title    : {0}" -f ($effJobTitle     ? $effJobTitle     : '—'))
  Write-Host ("  Usage loc.   : {0}" -f ($effUsageLocation ? $effUsageLocation : '—'))
  Write-Host ("  Template     : {0}" -f ($template        ? $template.UserPrincipalName : 'none'))
  Write-Host ("  Manager      : {0}" -f ($ManagerUserUpn  ? $ManagerUserUpn  : ($CopyManager ? 'from template' : '—')))
  Write-Host ("  Groups       : {0}" -f ($CopyGroupMemberships ? 'from template (assigned only)' : '—'))
  Write-Host ("  Licenses     : {0}" -f ($CopyLicenses    ? 'from template' : '—'))
  Write-Host ("  Enabled      : {0}" -f $AccountEnabled)
  Write-Host ""

  if (-not $PSCmdlet.ShouldProcess($UserPrincipalName, 'Create new user')) { return }

  # ── Build payload ──
  $tempPassword = New-GateRandomPassword -Length 16

  # Raw REST with explicit camelCase JSON: New-MgUser -BodyParameter silently
  # drops nested PascalCase hashtable keys (passwordProfile arrives empty and
  # Graph rejects with "A password must be specified").
  $params = @{
    accountEnabled    = $AccountEnabled
    displayName       = $DisplayName
    givenName         = $GivenName
    surname           = $Surname
    userPrincipalName = $UserPrincipalName
    mailNickname      = $MailNickname
    passwordProfile   = @{ password = $tempPassword; forceChangePasswordNextSignIn = $ForceChangePasswordNextSignIn }
    mobilePhone       = $MobilePhone
    jobTitle          = $effJobTitle
    department        = $effDepartment
    companyName       = $effCompany
    officeLocation    = $effOffice
    usageLocation     = $effUsageLocation
    country           = $effCountry
    preferredLanguage = $effPrefLang
  }
  if ($RecoveryEmail) { $params.otherMails = @($RecoveryEmail) }

  # Drop empty values
  $clean = @{}
  $params.GetEnumerator() | Where-Object { $null -ne $_.Value -and $_.Value -ne '' } |
    ForEach-Object { $clean[$_.Key] = $_.Value }

  Write-Cyber "Creating: $UserPrincipalName" 'AUTH' 'Yellow'
  $newUser = Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/users' `
               -Body ($clean | ConvertTo-Json -Depth 4) -ContentType 'application/json' `
               -OutputType PSObject -ErrorAction Stop
  Write-Cyber "Created. ObjectId: $($newUser.Id)" 'OK' 'Green'

  # ── Password output ──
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

  # ── Manager (explicit wins over template) ──
  $mgrId = $null
  if ($ManagerUserUpn) {
    try { $mgrId = (Get-MgUser -UserId $ManagerUserUpn -ErrorAction Stop -Property Id).Id }
    catch { Write-Cyber "Manager '$ManagerUserUpn' not found: $($_.Exception.Message)" 'WARN' 'Yellow' }
  } elseif ($CopyManager -and $template) {
    try {
      $m = Get-MgUserManager -UserId $template.Id -ErrorAction Stop
      if ($m) { $mgrId = $m.Id } else { Write-Cyber "Template has no manager." 'INFO' 'DarkGray' }
    } catch { Write-Cyber "Manager lookup failed: $($_.Exception.Message)" 'WARN' 'Yellow' }
  }
  if ($mgrId) {
    try {
      $ref = @{ '@odata.id' = "https://graph.microsoft.com/v1.0/users/$mgrId" }
      Set-MgUserManagerByRef -UserId $newUser.Id -BodyParameter $ref -ErrorAction Stop
      Write-Cyber "Manager assigned." 'OK' 'Green'
    } catch { Write-Cyber "Manager assignment failed: $($_.Exception.Message)" 'WARN' 'Yellow' }
  }

  # ── Group memberships (from template) ──
  if ($CopyGroupMemberships -and $template) {
    Write-Cyber "Copying group memberships from template..." 'INFO' 'Cyan'
    $memberships = Get-MgUserMemberOf -UserId $template.Id -All |
                   Where-Object { $_.AdditionalProperties['@odata.type'] -eq '#microsoft.graph.group' }
    foreach ($g in $memberships) {
      $name         = $g.AdditionalProperties.displayName
      $groupTypes   = @($g.AdditionalProperties.groupTypes)
      $isDynamic    = $groupTypes -contains 'DynamicMembership'
      $isSynced     = $g.AdditionalProperties.onPremisesSyncEnabled -eq $true
      $isRoleAssign = $g.AdditionalProperties.isAssignableToRole -eq $true

      if ($isDynamic)    { Write-Cyber "  ~ Skipped (dynamic): $name" 'SKIP' 'DarkYellow'; continue }
      if ($isSynced)     { Write-Cyber "  ~ Skipped (AD-synced): $name" 'SKIP' 'DarkYellow'; continue }
      if ($isRoleAssign) { Write-Cyber "  ~ Skipped (role-assignable): $name" 'SKIP' 'DarkYellow'; continue }
      try {
        New-MgGroupMember -GroupId $g.Id -DirectoryObjectId $newUser.Id -ErrorAction Stop
        Write-Cyber "  + $name" 'OK' 'Green'
      } catch { Write-Cyber "  - $name → $($_.Exception.Message)" 'ERR' 'Red' }
    }
  }

  # ── Licenses (from template) ──
  if ($CopyLicenses -and $template) {
    if (-not $effUsageLocation) {
      Write-Cyber "No UsageLocation on new user — license assignment skipped." 'WARN' 'Yellow'
    } else {
      $srcLic = Get-MgUserLicenseDetail -UserId $template.Id
      if (-not $srcLic) {
        Write-Cyber "Template has no licenses." 'INFO' 'DarkGray'
      } else {
        try {
          $addLicenses = $srcLic | ForEach-Object { @{ SkuId = $_.SkuId } }
          Set-MgUserLicense -UserId $newUser.Id -AddLicenses $addLicenses -RemoveLicenses @() -ErrorAction Stop
          Write-Cyber "Licenses assigned: $($srcLic.Count) SKU(s)" 'OK' 'Green'
        } catch { Write-Cyber "License assignment failed: $($_.Exception.Message)" 'ERR' 'Red' }
      }
    }
  }

  Write-Host ""
  Write-Cyber "Done. Keep HR-only data (e.g. date of birth) in the HR system, not in Entra." 'OK' 'Green'

  [pscustomobject]@{
    NewUpn      = $UserPrincipalName
    NewObjectId = $newUser.Id
    DisplayName = $DisplayName
    Template    = ($template ? $template.UserPrincipalName : $null)
    Password    = ($pwShown ? '<clipboard>' : $tempPassword)
  }
}
