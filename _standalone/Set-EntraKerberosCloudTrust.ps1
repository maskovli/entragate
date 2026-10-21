#Requires -Version 5.1
<#
.SYNOPSIS
  Establish, verify, rotate or remove Microsoft Entra Kerberos in an on-premises
  Active Directory domain - the trust that backs Windows Hello for Business
  *cloud Kerberos trust*, FIDO2 on-premises SSO, and (with -SetupCloudTrust) the
  Trusted Domain Object used by Azure Files and Azure SQL Managed Instance.

.DESCRIPTION
  Wraps the Microsoft-supported `AzureADHybridAuthenticationManagement` cmdlets
  (Get/Set/Remove-AzureADKerberosServer) with the preflight, dry-run and
  read-back verification that the raw one-liners in Microsoft Learn leave to the
  operator. Learn shows *what* to run; this script makes it safe to run in a
  customer's forest and produces an auditable record of what happened.

  What it adds over the documented one-liners:

    * PREFLIGHT (read-only) - elevation, PowerShell edition, module version,
      FIPS policy (the documented cause of "Failed to read secrets"), forest and
      domain functional level, DC operating-system versions, writable DC coverage
      per AD site, local Kerberos AES256 encryption-type setting, existing
      AzureADKerberos / krbtgt_AzureAD objects, and a certificate-trust policy
      conflict check.
    * DRY-RUN BY DEFAULT - Create/RotateKey/Remove print the exact cmdlet call
      they would make and stop. Writing requires -Execute.
    * -TestOne canary - in a multi-domain run, do one real domain, then stop.
    * IDEMPOTENT - Create skips a domain whose Kerberos server object is already
      published and in sync (unless -SetupCloudTrust still has work to do).
    * VERIFIED - every write is followed by a read-back that asserts the
      on-premises object and the Microsoft Entra object agree (Id/CloudId,
      KeyVersion/CloudKeyVersion, DomainDnsName/CloudDomainDnsName), and that
      CloudTrustDisplay is populated when -SetupCloudTrust was requested.
    * MULTI-DOMAIN AWARE - -SetupCloudTrust is applied to the forest root domain
      only; child domains are processed without it, per the documented
      LsaCreateTrustedDomainEx 0x549 guidance.
    * NDJSON audit log via -LogPath.

  WHAT THIS DOES NOT DO
    It does not configure Windows Hello for Business policy. That is a separate,
    deliberate step (Intune settings catalog or GPO) - the script prints the
    exact settings to apply when it finishes. It also does not touch the Password
    Replication Policy on CN=AzureADKerberos: Microsoft explicitly advises
    against relaxing it, so privileged accounts are expected not to work with
    cloud Kerberos trust.

  WHERE TO RUN IT
    On a domain-joined Windows server that can reach a writable domain
    controller for the target domain - the Microsoft Entra Connect server, or any
    server with the Microsoft.Online.PasswordSynchronization.Rpc.dll dependency.
    Run elevated. Once per domain, in every domain and forest that contains
    Microsoft Entra users.

  CREDENTIALS
    Cloud side  : -UserPrincipalName <Hybrid Identity Administrator UPN>. This is
                  the modern-authentication path and the only one that works when
                  password sign-in is protected by MFA/FIDO2/smart card. A
                  password-based -CloudCredential is accepted but not recommended.
    Domain side : omitted -> the current Windows sign-in is used (recommended when
                  already signed in as a Domain Admin / Enterprise Admin).
                  If supplied, the username MUST be in UPN form - domain\user
                  binds over NTLM and fails.

.PARAMETER Action
  Status (default, read-only) | Create | RotateKey | Remove.

.PARAMETER Domain
  One or more on-premises AD DNS domain names. Defaults to $env:USERDNSDOMAIN.

.PARAMETER UserPrincipalName
  UPN of a Microsoft Entra Hybrid Identity Administrator. Modern auth - preferred.

.PARAMETER CloudCredential
  Password-based cloud credential. Fails if the tenant protects password sign-in.

.PARAMETER DomainCredential
  Optional AD credential (Domain Admins + Enterprise Admins). UPN form only.

.PARAMETER SetupCloudTrust
  Also create the Trusted Domain Object (inbound trust) required by Azure Files
  and Azure SQL Managed Instance. Not needed for Windows Hello for Business or
  FIDO2 alone. Applied to the forest root domain only.

.PARAMETER TopLevelNames
  Trusted Domain Object top-level names. Sovereign clouds need the cloud's TLD,
  e.g. "usgovcloudapi.net,windows.net". Default (Microsoft's): windows.net.

.PARAMETER CloudEnvironment
  Public | China | UsGovernment. Sets the module endpoint before any operation.
  Only pass this when the tenant is not in Azure Commercial.

.PARAMETER RemoveTrustedDomainObjectOnly
  With -Action Remove: remove only the Trusted Domain Object and keep the Entra
  service account, so FIDO2 / cloud Kerberos trust keeps working.

.PARAMETER Force
  With -Action RotateKey: allow a second rotation inside 24 hours.

.PARAMETER Execute
  Perform the write. Without it, Create/RotateKey/Remove are a dry run.

.PARAMETER TestOne
  Process only the first domain, then stop. Canary for multi-domain runs.

.PARAMETER AllowPowerShellCore
  Proceed under PowerShell 7+. The module ships .NET Framework assemblies and is
  documented for a Windows PowerShell prompt; 5.1 is the supported host.

.PARAMETER SkipPreflight
  Skip the read-only preflight. Not recommended.

.PARAMETER LogPath
  NDJSON audit log. Default: .\EntraKerberos-<action>-<timestamp>.ndjson

.EXAMPLE
  .\Set-EntraKerberosCloudTrust.ps1
  Read-only status for the current domain.

.EXAMPLE
  .\Set-EntraKerberosCloudTrust.ps1 -Action Create -UserPrincipalName hia@contoso.onmicrosoft.com
  Dry run: preflight + the exact call that would be made.

.EXAMPLE
  .\Set-EntraKerberosCloudTrust.ps1 -Action Create -UserPrincipalName hia@contoso.onmicrosoft.com -Execute
  Create and publish the Microsoft Entra Kerberos server object, then verify it.

.EXAMPLE
  .\Set-EntraKerberosCloudTrust.ps1 -Action Create -Domain corp.contoso.com,emea.corp.contoso.com `
      -UserPrincipalName hia@contoso.onmicrosoft.com -SetupCloudTrust -TestOne -Execute
  Canary: forest root only (with the Trusted Domain Object), then stop.

.EXAMPLE
  .\Set-EntraKerberosCloudTrust.ps1 -Action RotateKey -UserPrincipalName hia@contoso.onmicrosoft.com -Execute
  Rotate the Microsoft Entra Kerberos krbtgt key in both directories.

.LINK
  https://learn.microsoft.com/entra/identity/authentication/howto-authentication-passwordless-security-key-on-premises
.LINK
  https://learn.microsoft.com/windows/security/identity-protection/hello-for-business/deploy/hybrid-cloud-kerberos-trust
.LINK
  https://learn.microsoft.com/azure/storage/files/storage-files-identity-auth-hybrid-cloud-trust

.NOTES
  Name       : Set-EntraKerberosCloudTrust.ps1
  Project    : EntraGate
  Repository : https://github.com/maskovli/entragate
  Author     : Marius A. Skovli
  Created    : 2026-08-28
  Modified   : 2026-08-28
  Version    : 1.0.0
  Requires   : Windows PowerShell 5.1 (elevated), domain-joined Windows Server
               AzureADHybridAuthenticationManagement 2.3.331.0+
               Optional: RSAT ActiveDirectory module (richer preflight)
               Rights: AD Domain Admins + Enterprise Admins; Entra Hybrid
               Identity Administrator
  License    : MIT (see LICENSE)
#>
[CmdletBinding()]
param(
    [ValidateSet('Status', 'Create', 'RotateKey', 'Remove')]
    [string]$Action = 'Status',

    [string[]]$Domain,

    [string]$UserPrincipalName,

    [System.Management.Automation.PSCredential]$CloudCredential,

    [System.Management.Automation.PSCredential]$DomainCredential,

    [switch]$SetupCloudTrust,

    [string]$TopLevelNames,

    [ValidateSet('Public', 'China', 'UsGovernment')]
    [string]$CloudEnvironment,

    [switch]$RemoveTrustedDomainObjectOnly,

    [switch]$Force,

    [switch]$Execute,

    [switch]$TestOne,

    [switch]$AllowPowerShellCore,

    [switch]$SkipPreflight,

    [string]$LogPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 1.0

$script:MinModuleVersion = [version]'2.3.331.0'
$script:CloudEndpointMap = @{ Public = 0; China = 1; UsGovernment = 2 }
$script:Findings = New-Object System.Collections.ArrayList
$script:Results  = New-Object System.Collections.ArrayList

# ---------------------------------------------------------------------------
# Output + audit log
# ---------------------------------------------------------------------------

if (-not $LogPath) {
    $stamp   = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $LogPath = Join-Path (Get-Location).Path ("EntraKerberos-{0}-{1}.ndjson" -f $Action.ToLower(), $stamp)
}

function Write-Gate {
    param(
        [Parameter(Mandatory)][ValidateSet('OK', 'ERR', 'WARN', 'INFO', 'SKIP', 'AUTH', 'STEP')][string]$Tag,
        [Parameter(Mandatory)][string]$Message,
        [hashtable]$Data
    )
    $color = switch ($Tag) {
        'OK'   { 'Green' }
        'ERR'  { 'Red' }
        'WARN' { 'Yellow' }
        'SKIP' { 'DarkGray' }
        'AUTH' { 'Magenta' }
        'STEP' { 'Cyan' }
        default { 'Gray' }
    }
    Write-Host ("[{0,-4}] {1}" -f $Tag, $Message) -ForegroundColor $color

    $record = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString('o')
        tag       = $Tag
        message   = $Message
        action    = $Action
        mode      = $(if ($Execute) { if ($TestOne) { 'EXECUTE-TESTONE' } else { 'EXECUTE' } } else { 'DRYRUN' })
        host      = $env:COMPUTERNAME
        operator  = "$env:USERDOMAIN\$env:USERNAME"
    }
    if ($Data) { foreach ($k in $Data.Keys) { $record[$k] = $Data[$k] } }
    try {
        ($record | ConvertTo-Json -Compress -Depth 6) | Add-Content -Path $LogPath -Encoding UTF8
    } catch {
        Write-Host "  (could not append to log $LogPath : $($_.Exception.Message))" -ForegroundColor DarkYellow
    }
}

function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$Check,
        [Parameter(Mandatory)][ValidateSet('OK', 'WARN', 'FAIL', 'INFO')][string]$Status,
        [Parameter(Mandatory)][string]$Detail
    )
    $null = $script:Findings.Add([pscustomobject]@{ Check = $Check; Status = $Status; Detail = $Detail })
    $tag = switch ($Status) { 'OK' { 'OK' } 'WARN' { 'WARN' } 'FAIL' { 'ERR' } default { 'INFO' } }
    Write-Gate -Tag $tag -Message ("preflight/{0}: {1}" -f $Check, $Detail) -Data @{ check = $Check; checkStatus = $Status }
}

function Write-Banner {
    $mode = if ($Execute) { if ($TestOne) { 'EXECUTE (canary: first domain only)' } else { 'EXECUTE' } } else { 'DRY RUN - nothing will be written' }
    Write-Host ''
    Write-Host '  Microsoft Entra Kerberos / cloud Kerberos trust' -ForegroundColor Cyan
    Write-Host '  ----------------------------------------------------------------' -ForegroundColor DarkCyan
    Write-Host ("  Action    : {0}" -f $Action)
    Write-Host ("  Mode      : {0}" -f $mode) -ForegroundColor $(if ($Execute) { 'Yellow' } else { 'Green' })
    Write-Host ("  Host      : {0}   Operator: {1}\{2}" -f $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERNAME)
    Write-Host ("  Audit log : {0}" -f $LogPath)
    Write-Host ''
}

# ---------------------------------------------------------------------------
# Parameter validation
# ---------------------------------------------------------------------------

function Test-ScriptArgument {
    if ($Action -ne 'Status' -and -not $UserPrincipalName -and -not $CloudCredential) {
        throw "Action '$Action' needs cloud credentials. Pass -UserPrincipalName <Hybrid Identity Administrator UPN> (recommended) or -CloudCredential."
    }
    if ($UserPrincipalName -and $CloudCredential) {
        throw "Pass either -UserPrincipalName (modern auth) or -CloudCredential (password), not both."
    }
    if ($UserPrincipalName -and $UserPrincipalName -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
        throw "-UserPrincipalName must be a UPN, e.g. hybridadmin@contoso.onmicrosoft.com"
    }
    if ($DomainCredential -and $DomainCredential.UserName -notlike '*@*') {
        throw "-DomainCredential must use UPN form (user@domain.tld). A domain\user credential binds over NTLM and the RPC call to the DC fails."
    }
    if ($RemoveTrustedDomainObjectOnly -and $Action -ne 'Remove') {
        throw "-RemoveTrustedDomainObjectOnly only applies to -Action Remove."
    }
    if ($Force -and $Action -ne 'RotateKey') {
        throw "-Force only applies to -Action RotateKey (second rotation within 24 hours)."
    }
    if ($TopLevelNames -and -not $SetupCloudTrust) {
        throw "-TopLevelNames only applies together with -SetupCloudTrust."
    }
    if ($SetupCloudTrust -and $Action -notin @('Create', 'RotateKey')) {
        throw "-SetupCloudTrust applies to -Action Create or RotateKey."
    }
}

# ---------------------------------------------------------------------------
# Preflight (read-only)
# ---------------------------------------------------------------------------

function Test-Elevated {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { $false }
}

function Invoke-Preflight {
    param([string[]]$Domains)

    Write-Host '  Preflight (read-only)' -ForegroundColor Cyan
    Write-Host '  ----------------------------------------------------------------' -ForegroundColor DarkCyan

    # --- Platform -----------------------------------------------------------
    $onWindows = ($PSVersionTable.PSVersion.Major -lt 6) -or $PSVersionTable.Platform -eq 'Win32NT' -or $env:OS -eq 'Windows_NT'
    if (-not $onWindows) {
        Add-Finding -Check 'platform' -Status 'FAIL' -Detail 'Not Windows. AzureADHybridAuthenticationManagement is Windows-only and needs RPC access to a writable DC.'
    } else {
        Add-Finding -Check 'platform' -Status 'OK' -Detail 'Windows'
    }

    # --- PowerShell edition -------------------------------------------------
    $edition = if ($PSVersionTable.ContainsKey('PSEdition')) { $PSVersionTable.PSEdition } else { 'Desktop' }
    if ($edition -eq 'Core') {
        $msg = "PowerShell $($PSVersionTable.PSVersion) ($edition). The module ships .NET Framework assemblies and Microsoft documents it for a Windows PowerShell prompt; run powershell.exe 5.1."
        if ($AllowPowerShellCore) {
            Add-Finding -Check 'ps-edition' -Status 'WARN' -Detail "$msg Continuing because -AllowPowerShellCore was passed."
        } else {
            Add-Finding -Check 'ps-edition' -Status 'FAIL' -Detail "$msg Override with -AllowPowerShellCore."
        }
    } else {
        Add-Finding -Check 'ps-edition' -Status 'OK' -Detail "Windows PowerShell $($PSVersionTable.PSVersion)"
    }

    # --- Elevation ----------------------------------------------------------
    if (Test-Elevated) {
        Add-Finding -Check 'elevation' -Status 'OK' -Detail 'Running elevated'
    } else {
        Add-Finding -Check 'elevation' -Status 'FAIL' -Detail 'Not elevated. Start the prompt with "Run as administrator".'
    }

    # --- Module -------------------------------------------------------------
    $mod = Get-Module -ListAvailable -Name AzureADHybridAuthenticationManagement |
                Sort-Object Version -Descending | Select-Object -First 1
    if (-not $mod) {
        Add-Finding -Check 'module' -Status 'FAIL' -Detail 'AzureADHybridAuthenticationManagement not installed. Install-Module AzureADHybridAuthenticationManagement -AllowClobber'
    } elseif ($mod.Version -lt $script:MinModuleVersion) {
        Add-Finding -Check 'module' -Status 'WARN' -Detail "Version $($mod.Version) found; $($script:MinModuleVersion)+ recommended (drops the AzureADPreview dependency)."
    } else {
        Add-Finding -Check 'module' -Status 'OK' -Detail "AzureADHybridAuthenticationManagement $($mod.Version)"
    }

    # --- FIPS policy: documented cause of "Failed to read secrets" ----------
    try {
        $fips = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FIPSAlgorithmPolicy' -Name Enabled -ErrorAction Stop
        if ($fips.Enabled -eq 1) {
            Add-Finding -Check 'fips-policy' -Status 'WARN' -Detail 'FIPS algorithm policy is ENABLED on this host. This is the documented cause of "Failed to read secrets". Disable it for the duration of the run, then re-enable.'
        } else {
            Add-Finding -Check 'fips-policy' -Status 'OK' -Detail 'FIPS algorithm policy disabled'
        }
    } catch {
        Add-Finding -Check 'fips-policy' -Status 'INFO' -Detail 'FIPS policy value not present (treated as disabled)'
    }

    # --- Kerberos encryption types (local view; DCs are authoritative) ------
    try {
        $krb = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters' -Name SupportedEncryptionTypes -ErrorAction Stop
        $etypes = [int]$krb.SupportedEncryptionTypes
        if (($etypes -band 0x10) -eq 0x10) {
            Add-Finding -Check 'kerberos-etypes' -Status 'OK' -Detail ("AES256_HMAC_SHA1 enabled locally (SupportedEncryptionTypes = 0x{0:X})" -f $etypes)
        } else {
            Add-Finding -Check 'kerberos-etypes' -Status 'WARN' -Detail ("AES256_HMAC_SHA1 NOT set locally (SupportedEncryptionTypes = 0x{0:X}). Microsoft requires AES256_HMAC_SHA1 wherever the 'Network security: Configure encryption types allowed for Kerberos' policy is configured on domain controllers - verify on every DC." -f $etypes)
        }
    } catch {
        Add-Finding -Check 'kerberos-etypes' -Status 'INFO' -Detail "Encryption-type policy not configured on this host (Windows defaults include AES256). Verify the policy on the domain controllers, which are authoritative."
    }

    # --- Certificate-trust conflict (local view) ----------------------------
    try {
        $pfw = Get-ChildItem -Path 'HKLM:\SOFTWARE\Policies\Microsoft\PassportForWork' -Recurse -ErrorAction Stop |
                    Where-Object { $null -ne $_.GetValue('UseCertificateForOnPremAuth') }
        if ($pfw) {
            Add-Finding -Check 'cert-trust-conflict' -Status 'WARN' -Detail 'UseCertificateForOnPremAuth is configured by policy on this host. Certificate trust takes precedence over cloud Kerberos trust - leave it Not configured on devices that should use cloud Kerberos trust.'
        } else {
            Add-Finding -Check 'cert-trust-conflict' -Status 'OK' -Detail 'No UseCertificateForOnPremAuth policy on this host'
        }
    } catch {
        Add-Finding -Check 'cert-trust-conflict' -Status 'INFO' -Detail 'No PassportForWork policy on this host (this is a client-side setting; check the devices you target)'
    }

    # --- Active Directory topology (optional, needs RSAT) -------------------
    $adAvailable = [bool](Get-Module -ListAvailable -Name ActiveDirectory)
    if (-not $adAvailable) {
        Add-Finding -Check 'rsat-ad' -Status 'INFO' -Detail 'RSAT ActiveDirectory module not present - skipping forest/DC/object checks. Install-WindowsFeature RSAT-AD-PowerShell for the full preflight.'
        return
    }

    Import-Module ActiveDirectory -ErrorAction Stop

    foreach ($d in $Domains) {
        # Functional levels
        try {
            $adDomain = Get-ADDomain -Identity $d -ErrorAction Stop
            Add-Finding -Check "domain/$d" -Status 'OK' -Detail ("Reachable. NetBIOS {0}, DN {1}, domain mode {2}" -f $adDomain.NetBIOSName, $adDomain.DistinguishedName, $adDomain.DomainMode)
        } catch {
            Add-Finding -Check "domain/$d" -Status 'FAIL' -Detail "Could not read domain: $($_.Exception.Message)"
            continue
        }

        try {
            $adForest = Get-ADForest -Identity $adDomain.Forest -ErrorAction Stop
            $isRoot   = ($adForest.RootDomain -eq $adDomain.DNSRoot)
            Add-Finding -Check "forest/$d" -Status 'OK' -Detail ("Forest {0}, mode {1}. This domain {2} the forest root." -f $adForest.Name, $adForest.ForestMode, $(if ($isRoot) { 'IS' } else { 'is NOT' }))
        } catch {
            Add-Finding -Check "forest/$d" -Status 'WARN' -Detail "Could not read forest: $($_.Exception.Message)"
        }

        # DC OS versions + writable coverage per site
        try {
            $dcs = @(Get-ADDomainController -Filter * -Server $d -ErrorAction Stop)
            $tooOld = @($dcs | Where-Object { $_.OperatingSystem -match 'Windows Server (2003|2008|2012)' })
            if ($tooOld.Count -gt 0) {
                Add-Finding -Check "dc-os/$d" -Status 'WARN' -Detail ("{0} of {1} DCs run a version below Windows Server 2016 and cannot service cloud Kerberos trust: {2}" -f $tooOld.Count, $dcs.Count, (($tooOld | ForEach-Object { "$($_.HostName) [$($_.OperatingSystem)]" }) -join ', '))
            } else {
                Add-Finding -Check "dc-os/$d" -Status 'OK' -Detail ("All {0} DCs run Windows Server 2016 or later (patched 2016/2019 also need KB4534307 / KB4534321)" -f $dcs.Count)
            }

            $sitesNoRwdc = @($dcs | Group-Object Site | Where-Object {
                                 @($_.Group | Where-Object { -not $_.IsReadOnly }).Count -eq 0
                             } | Select-Object -ExpandProperty Name)
            if ($sitesNoRwdc.Count -gt 0) {
                Add-Finding -Check "rwdc-coverage/$d" -Status 'WARN' -Detail ("AD sites with no writable DC: {0}. Cloud Kerberos trust needs a writable DC in every site where users authenticate - the client exchanges its partial TGT there." -f ($sitesNoRwdc -join ', '))
            } else {
                $siteCount = @($dcs | Group-Object Site).Count
                Add-Finding -Check "rwdc-coverage/$d" -Status 'OK' -Detail ("Every AD site ({0}) has at least one writable DC" -f $siteCount)
            }
        } catch {
            Add-Finding -Check "dc-topology/$d" -Status 'WARN' -Detail "Could not enumerate domain controllers: $($_.Exception.Message)"
        }

        # Existing Entra Kerberos objects
        try {
            $dn  = $adDomain.DistinguishedName
            $cmp = Get-ADComputer -Filter "Name -eq 'AzureADKerberos'" -SearchBase "OU=Domain Controllers,$dn" -Server $d -ErrorAction Stop
            $usr = Get-ADUser -Filter "SamAccountName -eq 'krbtgt_AzureAD'" -SearchBase "CN=Users,$dn" -Server $d -Properties Enabled -ErrorAction SilentlyContinue
            if ($cmp) {
                Add-Finding -Check "existing-objects/$d" -Status 'INFO' -Detail ("AzureADKerberos computer object already present ({0}); krbtgt_AzureAD user {1}. Microsoft Entra Kerberos is already deployed here - Create will be a no-op unless a Trusted Domain Object is still missing." -f $cmp.DistinguishedName, $(if ($usr) { 'present' } else { 'NOT found' }))
            } else {
                Add-Finding -Check "existing-objects/$d" -Status 'OK' -Detail 'No AzureADKerberos object yet - clean deployment'
            }
        } catch {
            Add-Finding -Check "existing-objects/$d" -Status 'INFO' -Detail "Could not inspect directory objects: $($_.Exception.Message)"
        }
    }
}

# ---------------------------------------------------------------------------
# Cloud endpoint
# ---------------------------------------------------------------------------

function Set-KerberosCloudEndpoint {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param()

    if (-not $CloudEnvironment) {
        try {
            $current = Get-AzureADKerberosServerEndpoint
            Write-Gate -Tag 'INFO' -Message ("Cloud endpoint (unchanged): {0}" -f (($current | Out-String).Trim() -replace '\s+', ' '))
        } catch {
            Write-Gate -Tag 'INFO' -Message 'Could not read the current cloud endpoint; the module default (Azure Commercial) applies.'
        }
        return
    }

    $target = $script:CloudEndpointMap[$CloudEnvironment]
    if (-not $Execute) {
        Write-Gate -Tag 'INFO' -Message ("Would set cloud endpoint: Set-AzureADKerberosServerEndpoint -TargetEndpoint {0}  # {1}" -f $target, $CloudEnvironment)
        return
    }
    if ($PSCmdlet.ShouldProcess("module endpoint on $env:COMPUTERNAME", "Set cloud environment to $CloudEnvironment ($target)")) {
        Set-AzureADKerberosServerEndpoint -TargetEndpoint $target
        Write-Gate -Tag 'OK' -Message ("Cloud endpoint set to {0} ({1})" -f $CloudEnvironment, $target) -Data @{ cloudEnvironment = $CloudEnvironment }
    }
}

# ---------------------------------------------------------------------------
# Auth splat shared by every cmdlet in the module
# ---------------------------------------------------------------------------

function Get-AuthSplat {
    param([Parameter(Mandatory)][string]$DomainName)
    $splat = @{ Domain = $DomainName }
    if ($UserPrincipalName) { $splat['UserPrincipalName'] = $UserPrincipalName }
    if ($CloudCredential)   { $splat['CloudCredential']   = $CloudCredential }
    if ($DomainCredential)  { $splat['DomainCredential']  = $DomainCredential }
    $splat
}

function Format-CmdletCall {
    param([Parameter(Mandatory)][string]$Cmdlet, [Parameter(Mandatory)][hashtable]$Splat)
    $parts = foreach ($k in ($Splat.Keys | Sort-Object)) {
        $v = $Splat[$k]
        if ($v -is [switch] -or $v -is [bool]) { "-$k" }
        elseif ($v -is [System.Management.Automation.PSCredential]) { "-$k <PSCredential:$($v.UserName)>" }
        else { "-$k '$v'" }
    }
    "$Cmdlet $($parts -join ' ')"
}

# ---------------------------------------------------------------------------
# Read current state
# ---------------------------------------------------------------------------

function Get-KerberosState {
    param([Parameter(Mandatory)][string]$DomainName)

    $splat = Get-AuthSplat -DomainName $DomainName
    try {
        $srv = Get-AzureADKerberosServer @splat
    } catch {
        Write-Gate -Tag 'ERR' -Message ("[{0}] Get-AzureADKerberosServer failed: {1}" -f $DomainName, $_.Exception.Message) -Data @{ domain = $DomainName }
        return $null
    }
    if (-not $srv) { return $null }

    # Empty object == not configured yet
    $onPremId = $null
    if ($srv.PSObject.Properties.Name -contains 'Id') { $onPremId = $srv.Id }
    $cloudId  = $null
    if ($srv.PSObject.Properties.Name -contains 'CloudId') { $cloudId = $srv.CloudId }

    $cloudTrust = $null
    if ($srv.PSObject.Properties.Name -contains 'CloudTrustDisplay') { $cloudTrust = $srv.CloudTrustDisplay }

    [pscustomobject]@{
        Domain             = $DomainName
        Raw                = $srv
        Configured         = [bool]($onPremId -or $cloudId)
        OnPremPresent      = [bool]$onPremId
        CloudPresent       = [bool]$cloudId
        IdMatch            = ($onPremId -and $cloudId -and "$onPremId" -eq "$cloudId")
        KeyVersionMatch    = ($srv.KeyVersion -and $srv.CloudKeyVersion -and "$($srv.KeyVersion)" -eq "$($srv.CloudKeyVersion)")
        DomainNameMatch    = ($srv.DomainDnsName -and $srv.CloudDomainDnsName -and "$($srv.DomainDnsName)" -eq "$($srv.CloudDomainDnsName)")
        TrustedDomainObject = [bool]$cloudTrust
    }
}

function Show-KerberosState {
    param([Parameter(Mandatory)][string]$DomainName, $State, [string]$Label = 'Current state')

    Write-Host ''
    Write-Host ("  {0} - {1}" -f $Label, $DomainName) -ForegroundColor Cyan
    Write-Host '  ----------------------------------------------------------------' -ForegroundColor DarkCyan

    if (-not $State) {
        Write-Gate -Tag 'WARN' -Message ("[{0}] state could not be read" -f $DomainName) -Data @{ domain = $DomainName }
        return
    }
    if (-not $State.Configured) {
        Write-Gate -Tag 'INFO' -Message ("[{0}] Microsoft Entra Kerberos is NOT configured (all properties empty)" -f $DomainName) -Data @{ domain = $DomainName; configured = $false }
        return
    }

    $s = $State.Raw
    foreach ($p in 'Id', 'UserAccount', 'ComputerAccount', 'DisplayName', 'DomainDnsName', 'KeyVersion', 'KeyUpdatedOn', 'KeyUpdatedFrom', 'CloudId', 'CloudDisplayName', 'CloudDomainDnsName', 'CloudKeyVersion', 'CloudKeyUpdatedOn', 'CloudTrustDisplay') {
        if ($s.PSObject.Properties.Name -contains $p) {
            Write-Host ("    {0,-20}: {1}" -f $p, $s.$p)
        }
    }

    $checks = @(
        @{ Name = 'on-premises object'; Ok = $State.OnPremPresent }
        @{ Name = 'Microsoft Entra object'; Ok = $State.CloudPresent }
        @{ Name = 'Id == CloudId'; Ok = $State.IdMatch }
        @{ Name = 'KeyVersion == CloudKeyVersion'; Ok = $State.KeyVersionMatch }
        @{ Name = 'DomainDnsName == CloudDomainDnsName'; Ok = $State.DomainNameMatch }
    )
    Write-Host ''
    foreach ($c in $checks) {
        if ($c.Ok) { Write-Gate -Tag 'OK'   -Message ("[{0}] {1}" -f $DomainName, $c.Name) -Data @{ domain = $DomainName } }
        else       { Write-Gate -Tag 'WARN' -Message ("[{0}] {1} - MISMATCH or missing" -f $DomainName, $c.Name) -Data @{ domain = $DomainName } }
    }
    if ($State.TrustedDomainObject) {
        Write-Gate -Tag 'OK' -Message ("[{0}] Trusted Domain Object present (CloudTrustDisplay populated) - Azure Files / SQL MI incoming trust is set up" -f $DomainName) -Data @{ domain = $DomainName }
    } else {
        Write-Gate -Tag 'INFO' -Message ("[{0}] No Trusted Domain Object (CloudTrustDisplay empty). Only needed for Azure Files or Azure SQL Managed Instance - not for Windows Hello for Business or FIDO2." -f $DomainName) -Data @{ domain = $DomainName }
    }
}

# ---------------------------------------------------------------------------
# Forest root resolution - -SetupCloudTrust belongs on the root domain only
# ---------------------------------------------------------------------------

function Resolve-ForestRoot {
    param([Parameter(Mandatory)][string[]]$Domains)

    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        Write-Gate -Tag 'WARN' -Message ("RSAT ActiveDirectory module missing - assuming '{0}' (first -Domain entry) is the forest root for -SetupCloudTrust placement. Verify this." -f $Domains[0])
        return $Domains[0]
    }
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $root = (Get-ADForest -Identity (Get-ADDomain -Identity $Domains[0]).Forest).RootDomain
        Write-Gate -Tag 'INFO' -Message ("Forest root domain: {0}" -f $root)
        return $root
    } catch {
        Write-Gate -Tag 'WARN' -Message ("Could not resolve the forest root ({0}) - assuming '{1}'." -f $_.Exception.Message, $Domains[0])
        return $Domains[0]
    }
}

# ---------------------------------------------------------------------------
# Write operations
# ---------------------------------------------------------------------------

function Invoke-KerberosWrite {
    param(
        [Parameter(Mandatory)][string]$DomainName,
        [Parameter(Mandatory)][string]$Cmdlet,
        [Parameter(Mandatory)][hashtable]$ExtraArgs,
        [Parameter(Mandatory)][string]$Intent
    )

    $splat = Get-AuthSplat -DomainName $DomainName
    foreach ($k in $ExtraArgs.Keys) { $splat[$k] = $ExtraArgs[$k] }
    $call = Format-CmdletCall -Cmdlet $Cmdlet -Splat $splat

    Write-Host ''
    Write-Gate -Tag 'STEP' -Message ("[{0}] {1}" -f $DomainName, $Intent) -Data @{ domain = $DomainName; cmdlet = $Cmdlet }
    Write-Host ("    {0}" -f $call) -ForegroundColor DarkGray

    if (-not $Execute) {
        Write-Gate -Tag 'SKIP' -Message ("[{0}] DRY RUN - not executed. Re-run with -Execute to apply." -f $DomainName) -Data @{ domain = $DomainName; call = $call }
        return $false
    }

    if ($UserPrincipalName) {
        Write-Gate -Tag 'AUTH' -Message ("[{0}] Interactive Microsoft Entra sign-in for {1} - complete the prompt (MFA/FIDO2 as required)." -f $DomainName, $UserPrincipalName) -Data @{ domain = $DomainName }
    }

    try {
        $output = & $Cmdlet @splat
        if ($output) { $output | Out-String | Write-Host -ForegroundColor DarkGray }
        Write-Gate -Tag 'OK' -Message ("[{0}] {1} completed" -f $DomainName, $Cmdlet) -Data @{ domain = $DomainName; call = $call }
        return $true
    } catch {
        Write-Gate -Tag 'ERR' -Message ("[{0}] {1} FAILED: {2}" -f $DomainName, $Cmdlet, $_.Exception.Message) -Data @{ domain = $DomainName; call = $call; error = $_.Exception.Message }
        if ($_.Exception.Message -match '0x549') {
            Write-Gate -Tag 'INFO' -Message ("[{0}] LsaCreateTrustedDomainEx 0x549: run with -SetupCloudTrust against the FOREST ROOT domain first, then the child domain WITHOUT -SetupCloudTrust." -f $DomainName)
        }
        if ($_.Exception.Message -match 'Failed to read secrets') {
            Write-Gate -Tag 'INFO' -Message "'Failed to read secrets' is the documented FIPS-policy symptom. Temporarily disable the FIPS algorithm policy on this host, re-run, then re-enable it."
        }
        return $false
    }
}

function Invoke-CreateForDomain {
    param([Parameter(Mandatory)][string]$DomainName, [Parameter(Mandatory)][bool]$IncludeCloudTrust)

    $before = Get-KerberosState -DomainName $DomainName
    Show-KerberosState -DomainName $DomainName -State $before -Label 'Before'

    # Idempotency: fully published and in sync, and nothing left to add
    if ($before -and $before.Configured -and $before.IdMatch -and $before.KeyVersionMatch -and
        (-not $IncludeCloudTrust -or $before.TrustedDomainObject)) {
        Write-Gate -Tag 'SKIP' -Message ("[{0}] already deployed and in sync - nothing to do" -f $DomainName) -Data @{ domain = $DomainName; skipped = $true }
        return [pscustomobject]@{ Domain = $DomainName; Action = 'Create'; Outcome = 'AlreadyCompliant'; Verified = $true }
    }

    $extra = @{}
    if ($IncludeCloudTrust) {
        $extra['SetupCloudTrust'] = [switch]::Present
        if ($TopLevelNames) { $extra['TopLevelNames'] = $TopLevelNames }
    }

    $intent = if ($IncludeCloudTrust) {
        'Create/publish the Microsoft Entra Kerberos server object AND the Trusted Domain Object'
    } else {
        'Create and publish the Microsoft Entra Kerberos server object'
    }

    $ran = Invoke-KerberosWrite -DomainName $DomainName -Cmdlet 'Set-AzureADKerberosServer' -ExtraArgs $extra -Intent $intent
    if (-not $ran) {
        return [pscustomobject]@{ Domain = $DomainName; Action = 'Create'; Outcome = $(if ($Execute) { 'Failed' } else { 'DryRun' }); Verified = $false }
    }

    $after = Get-KerberosState -DomainName $DomainName
    Show-KerberosState -DomainName $DomainName -State $after -Label 'After (verification read-back)'

    $ok = $after -and $after.Configured -and $after.IdMatch -and $after.KeyVersionMatch -and $after.DomainNameMatch -and
          (-not $IncludeCloudTrust -or $after.TrustedDomainObject)
    if ($ok) { Write-Gate -Tag 'OK'  -Message ("[{0}] VERIFIED - on-premises and Microsoft Entra objects agree" -f $DomainName) -Data @{ domain = $DomainName; verified = $true } }
    else     { Write-Gate -Tag 'ERR' -Message ("[{0}] verification did NOT pass - inspect the read-back above before moving on" -f $DomainName) -Data @{ domain = $DomainName; verified = $false } }

    [pscustomobject]@{ Domain = $DomainName; Action = 'Create'; Outcome = $(if ($ok) { 'Created' } else { 'VerificationFailed' }); Verified = [bool]$ok }
}

function Invoke-RotateForDomain {
    param([Parameter(Mandatory)][string]$DomainName, [Parameter(Mandatory)][bool]$IncludeCloudTrust)

    $before = Get-KerberosState -DomainName $DomainName
    Show-KerberosState -DomainName $DomainName -State $before -Label 'Before'

    if (-not ($before -and $before.Configured)) {
        Write-Gate -Tag 'ERR' -Message ("[{0}] nothing to rotate - Microsoft Entra Kerberos is not configured in this domain" -f $DomainName) -Data @{ domain = $DomainName }
        return [pscustomobject]@{ Domain = $DomainName; Action = 'RotateKey'; Outcome = 'NotConfigured'; Verified = $false }
    }
    $beforeVersion = $before.Raw.KeyVersion

    $extra = @{ RotateServerKey = [switch]::Present }
    if ($IncludeCloudTrust) {
        $extra['SetupCloudTrust'] = [switch]::Present
        if ($TopLevelNames) { $extra['TopLevelNames'] = $TopLevelNames }
    }
    if ($Force) { $extra['Force'] = [switch]::Present }

    Write-Gate -Tag 'WARN' -Message ("[{0}] key rotation takes several hours to propagate between Kerberos KDCs, and is limited to once per 24 hours (-Force overrides)." -f $DomainName)

    $ran = Invoke-KerberosWrite -DomainName $DomainName -Cmdlet 'Set-AzureADKerberosServer' -ExtraArgs $extra -Intent 'Rotate the Microsoft Entra Kerberos krbtgt key in both directories'
    if (-not $ran) {
        return [pscustomobject]@{ Domain = $DomainName; Action = 'RotateKey'; Outcome = $(if ($Execute) { 'Failed' } else { 'DryRun' }); Verified = $false }
    }

    $after = Get-KerberosState -DomainName $DomainName
    Show-KerberosState -DomainName $DomainName -State $after -Label 'After (verification read-back)'

    $rotated = $after -and "$($after.Raw.KeyVersion)" -ne "$beforeVersion"
    $synced  = $after -and $after.KeyVersionMatch
    if ($rotated) { Write-Gate -Tag 'OK'   -Message ("[{0}] KeyVersion advanced {1} -> {2}" -f $DomainName, $beforeVersion, $after.Raw.KeyVersion) -Data @{ domain = $DomainName } }
    else          { Write-Gate -Tag 'WARN' -Message ("[{0}] KeyVersion unchanged ({1}) - rotation may have been rejected" -f $DomainName, $beforeVersion) -Data @{ domain = $DomainName } }
    if ($synced)  { Write-Gate -Tag 'OK'   -Message ("[{0}] KeyVersion == CloudKeyVersion after rotation" -f $DomainName) -Data @{ domain = $DomainName } }
    else          { Write-Gate -Tag 'ERR'  -Message ("[{0}] KeyVersion and CloudKeyVersion do NOT match after rotation" -f $DomainName) -Data @{ domain = $DomainName } }

    [pscustomobject]@{ Domain = $DomainName; Action = 'RotateKey'; Outcome = $(if ($rotated -and $synced) { 'Rotated' } else { 'VerificationFailed' }); Verified = [bool]($rotated -and $synced) }
}

function Invoke-RemoveForDomain {
    param([Parameter(Mandatory)][string]$DomainName)

    $before = Get-KerberosState -DomainName $DomainName
    Show-KerberosState -DomainName $DomainName -State $before -Label 'Before'

    if (-not ($before -and $before.Configured)) {
        Write-Gate -Tag 'SKIP' -Message ("[{0}] nothing to remove - not configured" -f $DomainName) -Data @{ domain = $DomainName }
        return [pscustomobject]@{ Domain = $DomainName; Action = 'Remove'; Outcome = 'NotConfigured'; Verified = $true }
    }

    if ($RemoveTrustedDomainObjectOnly) {
        $cmdlet = 'Remove-AzureADKerberosServerTrustedDomainObject'
        $intent = 'Remove ONLY the Trusted Domain Object (the Entra service account, and therefore FIDO2 / cloud Kerberos trust, is kept)'
    } else {
        $cmdlet = 'Remove-AzureADKerberosServer'
        $intent = 'Remove the Microsoft Entra Kerberos server from BOTH Active Directory and Microsoft Entra ID'
        Write-Host ''
        Write-Gate -Tag 'WARN' -Message ("[{0}] DESTRUCTIVE: this breaks Windows Hello for Business cloud Kerberos trust and FIDO2 on-premises SSO for this domain. Users provisioned against it lose on-premises SSO." -f $DomainName)
    }

    $ran = Invoke-KerberosWrite -DomainName $DomainName -Cmdlet $cmdlet -ExtraArgs @{} -Intent $intent
    if (-not $ran) {
        return [pscustomobject]@{ Domain = $DomainName; Action = 'Remove'; Outcome = $(if ($Execute) { 'Failed' } else { 'DryRun' }); Verified = $false }
    }

    $after = Get-KerberosState -DomainName $DomainName
    Show-KerberosState -DomainName $DomainName -State $after -Label 'After (verification read-back)'

    if ($RemoveTrustedDomainObjectOnly) {
        $ok = $after -and -not $after.TrustedDomainObject
        $desc = 'Trusted Domain Object gone, Entra service account retained'
    } else {
        $ok = (-not $after) -or (-not $after.Configured)
        $desc = 'Microsoft Entra Kerberos server removed from both directories'
    }
    if ($ok) { Write-Gate -Tag 'OK'  -Message ("[{0}] VERIFIED - {1}" -f $DomainName, $desc) -Data @{ domain = $DomainName; verified = $true } }
    else     { Write-Gate -Tag 'ERR' -Message ("[{0}] removal not confirmed by read-back" -f $DomainName) -Data @{ domain = $DomainName; verified = $false } }

    [pscustomobject]@{ Domain = $DomainName; Action = 'Remove'; Outcome = $(if ($ok) { 'Removed' } else { 'VerificationFailed' }); Verified = [bool]$ok }
}

# ---------------------------------------------------------------------------
# Next steps
# ---------------------------------------------------------------------------

function Show-NextStepGuidance {
    param([string[]]$Domains)

    Write-Host ''
    Write-Host '  Next steps - Windows Hello for Business cloud Kerberos trust' -ForegroundColor Cyan
    Write-Host '  ----------------------------------------------------------------' -ForegroundColor DarkCyan
    Write-Host @"
  This script deployed Microsoft Entra Kerberos only. Enabling cloud Kerberos
  trust on the clients is a separate, deliberate step:

  Intune (settings catalog, category "Windows Hello for Business"):
      Use Windows Hello For Business      = true
      Use Cloud Trust For On Prem Auth    = Enabled
      Require Security Device             = true          (recommended)

  GPO (Computer Configuration > Administrative Templates > Windows Components
       > Windows Hello for Business) - needs an up-to-date Passport.admx:
      Use Windows Hello for Business                          = Enabled
      Use cloud Kerberos trust for on-premises authentication  = Enabled
      Use a hardware security device                           = Enabled

  Leave "Use certificate for on-premises authentication" NOT CONFIGURED -
  certificate trust takes precedence over cloud Kerberos trust. If GPO and Intune
  both configure Windows Hello for Business, GPO wins and Intune is ignored.

  Validate on a client:
      dsregcmd /status                       # AzureAdJoined / DomainJoined / OnPremTgt
      nltest /dsgetdc:$($Domains[0]) /keylist /kdc
      klist get krbtgt

  Known limits, by design:
      * Accounts in privileged built-in groups cannot use cloud Kerberos trust.
        The Password Replication Policy on CN=AzureADKerberos blocks them, and
        Microsoft advises against relaxing it.
      * A hybrid-joined device's first cloud Kerberos trust sign-in needs line of
        sight to a writable DC.
      * Migrating from certificate trust requires certutil.exe -deletehellocontainer
        in the user context - there is no direct migration path.
      * Rotate this krbtgt key on your normal DC krbtgt schedule, and only with
        Set-AzureADKerberosServer -RotateServerKey.
"@ -ForegroundColor Gray
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

Test-ScriptArgument

if (-not $Domain -or $Domain.Count -eq 0) {
    if ($env:USERDNSDOMAIN) {
        $Domain = @($env:USERDNSDOMAIN)
    } else {
        throw "No -Domain given and USERDNSDOMAIN is not set - this host does not look domain-joined. Pass -Domain explicitly."
    }
}
$Domain = @($Domain | ForEach-Object { $_.Trim().ToLower() } | Select-Object -Unique)

Write-Banner
Write-Gate -Tag 'INFO' -Message ("Target domain(s): {0}" -f ($Domain -join ', ')) -Data @{ domains = $Domain }

if ($SkipPreflight) {
    Write-Gate -Tag 'WARN' -Message '-SkipPreflight was passed - proceeding without the read-only checks.'
} else {
    Invoke-Preflight -Domains $Domain
    $fails = @($script:Findings | Where-Object { $_.Status -eq 'FAIL' })
    if ($fails.Count -gt 0) {
        Write-Host ''
        Write-Gate -Tag 'ERR' -Message ("Preflight failed ({0} blocking finding(s)). Nothing was attempted." -f $fails.Count) -Data @{ failures = @($fails | ForEach-Object { $_.Check }) }
        $fails | ForEach-Object { Write-Host ("    - {0}: {1}" -f $_.Check, $_.Detail) -ForegroundColor Red }
        Write-Host ''
        Write-Host ("  Audit log: {0}" -f $LogPath) -ForegroundColor DarkGray
        exit 1
    }
    $warns = @($script:Findings | Where-Object { $_.Status -eq 'WARN' })
    if ($warns.Count -gt 0) {
        Write-Gate -Tag 'WARN' -Message ("{0} preflight warning(s) - review before -Execute" -f $warns.Count)
    }
}

# The module must be loaded for every path except a preflight-only failure above.
try {
    Import-Module AzureADHybridAuthenticationManagement -ErrorAction Stop
    Write-Gate -Tag 'OK' -Message ("Loaded AzureADHybridAuthenticationManagement {0}" -f (Get-Module AzureADHybridAuthenticationManagement).Version)
} catch {
    Write-Gate -Tag 'ERR' -Message ("Could not import AzureADHybridAuthenticationManagement: {0}" -f $_.Exception.Message)
    exit 1
}

Set-KerberosCloudEndpoint

$forestRoot = $null
if ($SetupCloudTrust) {
    $forestRoot = Resolve-ForestRoot -Domains $Domain
    Write-Gate -Tag 'INFO' -Message ("-SetupCloudTrust will be applied to '{0}' only; other domains are processed without it (documented LsaCreateTrustedDomainEx 0x549 guidance)." -f $forestRoot)
}

$processed = 0
foreach ($d in $Domain) {
    if ($TestOne -and $processed -ge 1) {
        Write-Gate -Tag 'SKIP' -Message ("[{0}] skipped - -TestOne stops after the first domain" -f $d) -Data @{ domain = $d }
        continue
    }

    $includeCloudTrust = [bool]($SetupCloudTrust -and $d -eq $forestRoot)
    if ($SetupCloudTrust -and -not $includeCloudTrust) {
        Write-Gate -Tag 'INFO' -Message ("[{0}] child domain - running WITHOUT -SetupCloudTrust" -f $d) -Data @{ domain = $d }
    }

    $result = switch ($Action) {
        'Status'    { $st = Get-KerberosState -DomainName $d
                      Show-KerberosState -DomainName $d -State $st -Label 'Current state'
                      [pscustomobject]@{ Domain = $d; Action = 'Status'; Outcome = $(if ($st -and $st.Configured) { 'Configured' } else { 'NotConfigured' }); Verified = $true } }
        'Create'    { Invoke-CreateForDomain -DomainName $d -IncludeCloudTrust $includeCloudTrust }
        'RotateKey' { Invoke-RotateForDomain -DomainName $d -IncludeCloudTrust $includeCloudTrust }
        'Remove'    { Invoke-RemoveForDomain -DomainName $d }
    }
    $null = $script:Results.Add($result)
    $processed++
}

# --- Summary ---------------------------------------------------------------
Write-Host ''
Write-Host '  Summary' -ForegroundColor Cyan
Write-Host '  ----------------------------------------------------------------' -ForegroundColor DarkCyan
$script:Results | Format-Table Domain, Action, Outcome, Verified -AutoSize | Out-String | Write-Host

if ($Action -eq 'Create' -and $Execute -and @($script:Results | Where-Object { $_.Verified }).Count -gt 0) {
    Show-NextStepGuidance -Domains $Domain
}
if (-not $Execute -and $Action -ne 'Status') {
    Write-Host '  DRY RUN - nothing was written. Re-run with -Execute (add -TestOne for a single-domain canary).' -ForegroundColor Yellow
}
Write-Host ("  Audit log: {0}" -f $LogPath) -ForegroundColor DarkGray
Write-Host ''

$failed = @($script:Results | Where-Object { $_.Outcome -in @('Failed', 'VerificationFailed') })
if ($failed.Count -gt 0) { exit 2 }
