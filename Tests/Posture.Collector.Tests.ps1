# End-to-end exercise of the Graph layer and the export contract, with Invoke-MgGraphRequest
# mocked inside the module. This covers what unit tests on pure functions cannot: paging,
# error classification from a real thrown exception, caveat registration, and the shape of
# the artefacts a customer deliverable is built from.

BeforeAll {
    Import-Module "$PSScriptRoot/../posture/EntraPosture.psd1" -Force
    $script:OutDir = Join-Path ([System.IO.Path]::GetTempPath()) ("posture-test-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
}

AfterAll {
    if ($script:OutDir -and (Test-Path $script:OutDir)) { Remove-Item $script:OutDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Get-PostureGraphSet — paging' {

    BeforeEach { Reset-PostureRun }

    It 'Follows @odata.nextLink and concatenates every page' {
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest {
            if ($Uri -match 'page2') { return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'c' }) } }
            return [pscustomobject]@{
                value             = @([pscustomobject]@{ id = 'a' }, [pscustomobject]@{ id = 'b' })
                '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/users?page2'
            }
        }
        $r = Get-PostureGraphSet -Uri 'v1.0/users' -Section 's' -Impact 'i'
        $r.Status | Should -Be 'Ok'
        $r.Count  | Should -Be 3
        ($r.Items.id -join '') | Should -Be 'abc'
    }

    It 'Records a caveat when it stops at MaxPages, so a partial count is not read as the total' {
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest {
            [pscustomobject]@{ value = @([pscustomobject]@{ id = 'x' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/users?more' }
        }
        $r = Get-PostureGraphSet -Uri 'v1.0/users' -Section 'devices' -Impact 'Device census' -MaxPages 3
        $r.Status | Should -Be 'Ok'
        $r.Count  | Should -Be 3
        $c = @(Get-PostureCaveat)
        $c.Count | Should -Be 1
        $c[0].Impact | Should -Match 'lower bound'
    }

    It 'Returns Empty, not Ok, for a 200 with no records' {
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest { [pscustomobject]@{ value = @() } }
        $r = Get-PostureGraphSet -Uri 'v1.0/users' -Section 's' -Impact 'i'
        $r.Status | Should -Be 'Empty'
        $r.Count  | Should -BeNullOrEmpty
    }

    It 'Returns a policy singleton without looking for a value collection' {
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest {
            [pscustomobject]@{ id = 'authenticationMethodsPolicy'; policyMigrationState = 'premigration' }
        }
        $r = Get-PostureGraphSet -Uri 'v1.0/policies/authenticationMethodsPolicy' -Section 's' -Impact 'i' -Single
        $r.Status | Should -Be 'Ok'
        $r.Items[0].policyMigrationState | Should -Be 'premigration'
    }
}

Describe 'Get-PostureGraphSet — failure classification' {

    BeforeEach { Reset-PostureRun }

    It 'Classifies a premium-licence failure as NotLicensed and never throws' {
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest {
            throw "Neither tenant is B2C or tenant doesn't have premium license"
        }
        $r = Get-PostureGraphSet -Uri 'v1.0/auditLogs/signIns' -Section 'signIn' -Impact 'Sign-in analysis unavailable'
        $r.Status | Should -Be 'NotLicensed'
        $r.Count  | Should -BeNullOrEmpty
        $r.Items  | Should -HaveCount 0
    }

    It 'Classifies a permissions failure as Denied' {
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest { throw 'Authorization_RequestDenied' }
        (Get-PostureGraphSet -Uri 'v1.0/devices' -Section 'devices' -Impact 'i').Status | Should -Be 'Denied'
    }

    It 'Registers a caveat carrying the scope and the impact for every failure' {
        # A section that silently vanishes from a report reads as a section with nothing
        # to report. The caveat is what stops that.
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest { throw 'Authorization_RequestDenied' }
        Get-PostureGraphSet -Uri 'v1.0/deviceManagement/managedDevices' -Section 'devices' `
            -Scope 'DeviceManagementManagedDevices.Read.All' -Impact 'Compliance depth inferred from Entra only' | Out-Null
        $c = @(Get-PostureCaveat)[0]
        $c.Section | Should -Be 'devices'
        $c.Status  | Should -Be 'Denied'
        $c.Scope   | Should -Be 'DeviceManagementManagedDevices.Read.All'
        $c.Impact  | Should -Match 'inferred'
        $c.Role    | Should -Match 'Reports Reader'
    }

    It 'Keeps whatever pages it did collect out of the count on a mid-paging failure' {
        $script:calls = 0
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest {
            $script:calls++
            if ($script:calls -eq 1) {
                return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'a' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/users?p2' }
            }
            throw 'Authorization_RequestDenied'
        }
        $r = Get-PostureGraphSet -Uri 'v1.0/users' -Section 's' -Impact 'i'
        $r.Status | Should -Be 'Denied'
        $r.Count  | Should -BeNullOrEmpty -Because 'a partial collection must never be presented as a total'
    }
}

Describe 'Test-PostureCaTelemetryTrustworthy' {

    BeforeEach { Reset-PostureRun }

    It 'Trusts an empty applied-policy array when the CA endpoint is readable' {
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest { [pscustomobject]@{ value = @([pscustomobject]@{ id = 'p1' }) } }
        $t = Test-PostureCaTelemetryTrustworthy
        $t.Trustworthy | Should -BeTrue
    }

    It 'Refuses to trust it when the CA endpoint is denied' {
        # THE trap: appliedConditionalAccessPolicies comes back EMPTY rather than erroring
        # without Policy.Read.ConditionalAccess. Believing it yields "no CA policy applied
        # to any sign-in" — a confident, catastrophic false negative.
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest { throw 'Authorization_RequestDenied' }
        $t = Test-PostureCaTelemetryTrustworthy
        $t.Trustworthy | Should -BeFalse
        $t.Status      | Should -Be 'Denied'
        $t.Reason      | Should -Match 'cannot be distinguished from missing permission'
    }

    It 'Trusts a tenant that genuinely has no CA policies' {
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest { [pscustomobject]@{ value = @() } }
        (Test-PostureCaTelemetryTrustworthy).Trustworthy | Should -BeTrue
    }
}

Describe 'Export-PostureSection' {

    BeforeEach { Reset-PostureRun }

    It 'Writes the section JSON and one CSV per evidence set' {
        $r = Export-PostureSection -OutputPath $script:OutDir -Section 'authMethods' `
            -Data ([ordered]@{ status = 'Ok'; totals = @{ principals = 3 } }) `
            -Evidence @{ 'auth-methods-usage' = @([pscustomobject]@{ Method = 'fido2SecurityKey'; RegisteredUsers = 2 }) }
        Test-Path $r.Json | Should -BeTrue
        Test-Path (Join-Path $script:OutDir 'auth-methods-usage.csv') | Should -BeTrue
    }

    It 'Writes an empty CSV rather than omitting the file, keeping the artefact set predictable' {
        Export-PostureSection -OutputPath $script:OutDir -Section 'empty' `
            -Data ([ordered]@{ status = 'Empty' }) -Evidence @{ 'nothing-here' = @() } | Out-Null
        Test-Path (Join-Path $script:OutDir 'nothing-here.csv') | Should -BeTrue
    }

    It 'Carries the section caveats into the JSON so it cannot be read as clean' {
        Add-PostureCaveat -Section 'authMethods' -Source 'usageReport' -Status 'NotLicensed' `
            -Impact 'Usage not measured' -Reason 'needs P1'
        # A caveat from another section must not leak into this one.
        Add-PostureCaveat -Section 'devices' -Source 'intune' -Status 'Denied' -Impact 'other section'
        $r = Export-PostureSection -OutputPath $script:OutDir -Section 'authMethods' `
            -Data ([ordered]@{ status = 'Ok' }) -Evidence @{}
        $j = Get-Content $r.Json -Raw | ConvertFrom-Json
        @($j.caveats).Count | Should -Be 1
        $j.caveats[0].Source | Should -Be 'usageReport'
    }

    It 'Orders findings most severe first' {
        $f = @(
            New-PostureFinding -Id 'B' -Severity 'info'     -Domain 'd' -Title 't' -Why 'w' -RiskIfLeft 'r'
            New-PostureFinding -Id 'A' -Severity 'critical' -Domain 'd' -Title 't' -Why 'w' -RiskIfLeft 'r'
            New-PostureFinding -Id 'C' -Severity 'medium'   -Domain 'd' -Title 't' -Why 'w' -RiskIfLeft 'r'
        )
        $r = Export-PostureSection -OutputPath $script:OutDir -Section 'ordering' `
            -Data ([ordered]@{ status = 'Ok' }) -Evidence @{} -Finding $f
        $j = Get-Content $r.Json -Raw | ConvertFrom-Json
        ($j.findings.severity -join ',') | Should -Be 'critical,medium,info'
    }

    It 'Preserves the six narrative fields a deliverable renders from' {
        # If these are dropped, the Markdown and Word renderers become authors rather than
        # formatters, and the remediation prose gets rewritten per customer.
        $f = @(New-PostureFinding -Id 'X' -Severity 'high' -Domain 'd' -Title 't' `
                -Why 'because' -RiskIfLeft 'risk' -How @('step one') `
                -Validation 'check' -Rollback 'revert' -BreakGlassNote 'exclude by object')
        $r = Export-PostureSection -OutputPath $script:OutDir -Section 'narrative' `
            -Data ([ordered]@{ status = 'Ok' }) -Evidence @{} -Finding $f
        $j = (Get-Content $r.Json -Raw | ConvertFrom-Json).findings[0]
        $j.why | Should -Be 'because'; $j.riskIfLeft | Should -Be 'risk'
        $j.how[0] | Should -Be 'step one'; $j.validation | Should -Be 'check'
        $j.rollback | Should -Be 'revert'; $j.breakGlassNote | Should -Be 'exclude by object'
    }

    It 'Creates the output directory if it does not exist' {
        $nested = Join-Path $script:OutDir 'a/b/c'
        Export-PostureSection -OutputPath $nested -Section 's' -Data ([ordered]@{ status = 'Ok' }) -Evidence @{} | Out-Null
        Test-Path (Join-Path $nested 's.json') | Should -BeTrue
    }
}

Describe 'Get-PostureRating' {

    It 'Refuses to produce a number when an input could not be read' {
        # A "3 of 5" computed from half the evidence is a fabrication, and it is exactly
        # the number a customer will quote back.
        $r = Get-PostureRating -Score @{ mfa = 2; ca = 3; devices = $null }
        $r.Value     | Should -BeNullOrEmpty
        $r.BlockedBy | Should -Contain 'devices'
        $r.Reason    | Should -Match 'fabrication'
    }

    It 'Names every blocked input, not just the first' {
        $r = Get-PostureRating -Score @{ mfa = $null; ca = 3; devices = $null }
        @($r.BlockedBy).Count | Should -Be 2
    }

    It 'Computes a rating when every input is present' {
        $r = Get-PostureRating -Score @{ mfa = 2; ca = 2; devices = 2 }
        $r.Value | Should -Be 3
        $r.Label | Should -Be 'Established / maturing'
    }

    It 'Stays inside 1..5 at both extremes' {
        (Get-PostureRating -Score @{ a = 0; b = 0 }).Value | Should -Be 1
        (Get-PostureRating -Score @{ a = 4; b = 4 }).Value | Should -Be 5
    }

    It 'Exposes its inputs so the consultant can override it' {
        (Get-PostureRating -Score @{ mfa = 3 }).Inputs.mfa | Should -Be 3
    }

    It 'Declines to rate an empty input set' {
        (Get-PostureRating -Score @{}).Value | Should -BeNullOrEmpty
    }
}

Describe 'Get-PostureProp' {

    It 'Returns a property that exists' {
        Get-PostureProp ([pscustomobject]@{ a = 1 }) 'a' | Should -Be 1
    }

    It 'Returns the default for a property Graph omitted, instead of throwing' {
        # Graph omits null and unselected properties, and under StrictMode reading an
        # absent property throws. This is what stops a collection run dying halfway.
        Get-PostureProp ([pscustomobject]@{ a = 1 }) 'missing' 'fallback' | Should -Be 'fallback'
    }

    It 'Treats an explicit null as absent' {
        Get-PostureProp ([pscustomobject]@{ a = $null }) 'a' 'fallback' | Should -Be 'fallback'
    }

    It 'Handles hashtable responses as well as PSObject' {
        Get-PostureProp @{ a = 5 } 'a'       | Should -Be 5
        Get-PostureProp @{ a = 5 } 'b' 'def' | Should -Be 'def'
    }

    It 'Survives a null object' {
        Get-PostureProp $null 'a' 'def' | Should -Be 'def'
    }
}

Describe 'Get-EntraAuthMethodPosture.ps1 — full collector path' {

    BeforeAll {
        $script:RunDir = Join-Path $script:OutDir 'collector-run'
        $script:Collector = Join-Path $PSScriptRoot '../posture/Get-EntraAuthMethodPosture.ps1'
    }

    BeforeEach {
        Reset-PostureRun

        # Only the network is stubbed. Connection, tenant context, paging, analysis,
        # findings, rendering and export all run for real.
        Mock Connect-PostureGraph { }
        Mock -ModuleName EntraPosture Get-MgContext {
            [pscustomobject]@{ TenantId = '00000000-0000-0000-0000-0000000000ff'
                               Account  = 'assessor@fabrikam.example'
                               Scopes   = @('AuditLog.Read.All', 'Directory.Read.All', 'User.Read.All') }
        }
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest {
            switch -Regex ($Uri) {
                'organization' {
                    [pscustomobject]@{ value = @([pscustomobject]@{
                        id = 'tid'; displayName = 'Fabrikam Test'
                        verifiedDomains = @([pscustomobject]@{ name = 'fabrikam.example'; isDefault = $true }) }) }
                }
                'subscribedSkus' {
                    [pscustomobject]@{ value = @([pscustomobject]@{
                        servicePlans = @([pscustomobject]@{ servicePlanName = 'AAD_PREMIUM_P2' }) }) }
                }
                'userRegistrationDetails' {
                    # Properties are deliberately OMITTED where a real tenant would omit
                    # them, not set to null — that is what breaks naive property access.
                    [pscustomobject]@{ value = @(
                        [pscustomobject]@{ id = 'u1'; userPrincipalName = 'anna@fabrikam.example'; userDisplayName = 'Anna'
                            isAdmin = $false; isMfaRegistered = $true; isMfaCapable = $true; isPasswordlessCapable = $true
                            methodsRegistered = @('windowsHelloForBusiness', 'mobilePhone')
                            systemPreferredAuthenticationMethods = @('sms')
                            isSystemPreferredAuthenticationMethodEnabled = $true }
                        [pscustomobject]@{ id = 'u2'; userPrincipalName = 'shared@fabrikam.example'; userDisplayName = 'Shared Mailbox'
                            isAdmin = $false; isMfaRegistered = $false; isMfaCapable = $false; isPasswordlessCapable = $false
                            methodsRegistered = @() }
                        [pscustomobject]@{ id = 'u3'; userPrincipalName = 'blocked@fabrikam.example'; userDisplayName = 'Blocked'
                            isAdmin = $false; isMfaRegistered = $true; isMfaCapable = $false; isPasswordlessCapable = $false
                            methodsRegistered = @('email') }
                        # A method newer than the strength table: exercises both the
                        # unrecognised-method surfacing and the single-element-array
                        # serialisation case, which collapses to a scalar if unguarded.
                        [pscustomobject]@{ id = 'u6'; userPrincipalName = 'pilot@fabrikam.example'; userDisplayName = 'Pilot'
                            isAdmin = $false; isMfaRegistered = $true; isMfaCapable = $true; isPasswordlessCapable = $false
                            methodsRegistered = @('qrCodePin') }
                    ) }
                }
                'userSignInsByAuthMethodSummary' {
                    [pscustomobject]@{ value = @(
                        [pscustomobject]@{ authenticationMethod = 'microsoftAuthenticatorPush'; successActivityCount = 1842 }
                        [pscustomobject]@{ authenticationMethod = 'windowsHelloForBusiness';    successActivityCount = 4 }
                    ) }
                }
                '/users\?' {
                    [pscustomobject]@{ value = @(
                        [pscustomobject]@{ id = 'u1'; userPrincipalName = 'anna@fabrikam.example';   displayName = 'Anna';   accountEnabled = $true;  userType = 'Member' }
                        [pscustomobject]@{ id = 'u2'; userPrincipalName = 'shared@fabrikam.example'; displayName = 'Shared'; accountEnabled = $true;  userType = 'Member' }
                        [pscustomobject]@{ id = 'u3'; userPrincipalName = 'blocked@fabrikam.example'; displayName = 'Blocked'; accountEnabled = $true; userType = 'Member' }
                        # Sign-in enabled, absent from the registration report entirely.
                        [pscustomobject]@{ id = 'u6'; userPrincipalName = 'pilot@fabrikam.example';  displayName = 'Pilot';  accountEnabled = $true;  userType = 'Member' }
                        [pscustomobject]@{ id = 'u4'; userPrincipalName = 'ghost@fabrikam.example';  displayName = 'Ghost';  accountEnabled = $true;  userType = 'Member' }
                        # Disabled and absent from the report — must not become a gap.
                        [pscustomobject]@{ id = 'u5'; userPrincipalName = 'leaver@fabrikam.example'; displayName = 'Leaver'; accountEnabled = $false; userType = 'Member' }
                    ) }
                }
                default { [pscustomobject]@{ value = @() } }
            }
        }

        $script:Result = & $script:Collector -OutputPath $script:RunDir -PassThru 6>$null 5>$null 4>$null
        $script:Json = Get-Content (Join-Path $script:RunDir 'authMethods.json') -Raw | ConvertFrom-Json
    }

    It 'Runs end to end and writes the section JSON' {
        Test-Path (Join-Path $script:RunDir 'authMethods.json') | Should -BeTrue
        $script:Json.status | Should -Be 'Ok'
    }

    It 'Writes every CSV evidence file, including the empty ones' {
        foreach ($f in 'auth-methods-usage', 'auth-methods-gaps', 'auth-methods-weak-fallback') {
            Test-Path (Join-Path $script:RunDir "$f.csv") | Should -BeTrue -Because "$f is part of the audit trail"
        }
    }

    It 'Records the licence tier it detected' {
        $script:Json.tenant.licence.hasP1 | Should -BeTrue
        $script:Json.tenant.licence.hasP2 | Should -BeTrue
    }

    It 'Reports the status of every source, so no section reads as clean by omission' {
        @($script:Json.sources).Count | Should -Be 3
        foreach ($s in $script:Json.sources) { $s.status | Should -Be 'Ok' }
    }

    It 'Carries the usage-report caveat into the output verbatim' {
        # The API counts interactive sign-ins only and excludes token-claim-satisfied
        # sign-ins. Omitting that overstates what the usage figures mean.
        $u = @($script:Json.sources | Where-Object { $_.name -eq 'userSignInsByAuthMethodSummary' })[0]
        $u.caveat | Should -Match 'Interactive sign-ins only'
        $u.caveat | Should -Match 'token claim'
    }

    It 'Counts the MFA gap from the join, excluding the disabled account' {
        # 3 gaps: the shared mailbox, the registered-but-not-capable account, and the
        # account absent from the report. NOT the disabled leaver.
        $script:Json.mfaGap.memberGaps       | Should -Be 3
        $script:Json.mfaGap.disabledExcluded | Should -Be 1
        $script:Json.mfaGap.absentFromReport | Should -Be 1
    }

    It 'Raises the no-MFA finding with the runbook narrative fields populated' {
        $f = @($script:Json.findings | Where-Object { $_.id -eq 'AM-001' })
        $f.Count | Should -Be 1
        $f[0].severity       | Should -Be 'high'
        $f[0].why            | Should -Not -BeNullOrEmpty
        $f[0].riskIfLeft     | Should -Not -BeNullOrEmpty
        $f[0].validation     | Should -Not -BeNullOrEmpty
        $f[0].rollback       | Should -Not -BeNullOrEmpty
        $f[0].breakGlassNote | Should -Match 'Exclude them by object'
    }

    It 'Raises the registered-above-capable finding and blames policy, not the user' {
        $f = @($script:Json.findings | Where-Object { $_.id -eq 'AM-002' })
        $f.Count | Should -Be 1
        $f[0].evidence.delta | Should -Be 1
        $f[0].why | Should -Match 'did what was asked'
    }

    It 'Raises the weak-fallback finding for the Windows Hello user preferring SMS' {
        $f = @($script:Json.findings | Where-Object { $_.id -eq 'AM-003' })
        $f.Count | Should -Be 1
        $script:Json.weakFallbackCount | Should -Be 1
    }

    It 'Contrasts registration against usage in the evidence CSV' {
        $rows = Import-Csv (Join-Path $script:RunDir 'auth-methods-usage.csv')
        $whfb = @($rows | Where-Object { $_.Method -eq 'windowsHelloForBusiness' })[0]
        $whfb.RegisteredUsers   | Should -Be '1'
        $whfb.SuccessfulSignIns | Should -Be '4'
    }

    It 'Orders findings most severe first' {
        $sev = @($script:Json.findings).severity
        $sev[0] | Should -Be 'high'
    }

    It 'Keeps every list field a JSON array, even with one element or none' {
        # ConvertTo-Json renders a one-element array as a bare scalar and an empty one as
        # null. A consumer that iterates the field then either crashes or silently
        # processes the characters of a string.
        $raw = Get-Content (Join-Path $script:RunDir 'authMethods.json') -Raw
        foreach ($field in 'methods', 'unknownMethods', 'findings', 'caveats', 'sources') {
            $raw | Should -Match ('"{0}"\s*:\s*\[' -f $field) -Because "$field must serialise as an array"
        }
    }

    It 'Surfaces an unrecognised method rather than absorbing it into a known bucket' {
        (Get-Content (Join-Path $script:RunDir 'authMethods.json') -Raw | ConvertFrom-Json).unknownMethods |
            Should -Contain 'qrCodePin'
    }

    It 'Emits a single-element list as an array, not a scalar' {
        # qrCodePin is the only unrecognised method in the fixture, so unknownMethods holds
        # exactly one entry — precisely the case ConvertTo-Json collapses to a bare string.
        $j = Get-Content (Join-Path $script:RunDir 'authMethods.json') -Raw | ConvertFrom-Json
        @($j.unknownMethods).Count | Should -Be 1
        $j.unknownMethods -is [System.Array] | Should -BeTrue -Because 'a consumer iterating this field would otherwise walk the characters of a string'
    }

    It 'Does not flag an SSPR-only method as registered-but-unused' {
        # email can never appear in sign-in usage, so flagging it would manufacture a
        # false finding in every tenant.
        $rows = Import-Csv (Join-Path $script:RunDir 'auth-methods-usage.csv')
        $email = @($rows | Where-Object { $_.Method -eq 'email' })
        if ($email.Count -gt 0) { $email[0].RegisteredButUnused | Should -BeNullOrEmpty }
    }
}

Describe 'Get-EntraAuthMethodPosture.ps1 — degraded reads' {

    BeforeEach {
        Reset-PostureRun
        $script:DegradedDir = Join-Path $script:OutDir ('degraded-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
        Mock Connect-PostureGraph { }
        Mock -ModuleName EntraPosture Get-MgContext {
            [pscustomobject]@{ TenantId = 'tid'; Account = 'assessor@t.test'; Scopes = @('AuditLog.Read.All') }
        }
    }

    It 'Reports NotLicensed and skips the gap when the reports need a licence the tenant lacks' {
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest {
            switch -Regex ($Uri) {
                'organization'   { [pscustomobject]@{ value = @([pscustomobject]@{ id = 't'; displayName = 'Free Tenant' }) } }
                'subscribedSkus' { [pscustomobject]@{ value = @() } }
                'reports/authenticationMethods' { throw 'RequestFromNonPremiumTenantOrB2CTenant' }
                default          { [pscustomobject]@{ value = @() } }
            }
        }
        & (Join-Path $PSScriptRoot '../posture/Get-EntraAuthMethodPosture.ps1') -OutputPath $script:DegradedDir 6>$null 5>$null | Out-Null
        $j = Get-Content (Join-Path $script:DegradedDir 'authMethods.json') -Raw | ConvertFrom-Json

        $j.status  | Should -Be 'NotLicensed'
        # The gap must be absent rather than reported as zero: "no accounts without MFA"
        # would be a false clean bill of health.
        $j.mfaGap  | Should -BeNullOrEmpty
        @($j.caveats).Count | Should -BeGreaterThan 0
        ($j.caveats.status) | Should -Contain 'NotLicensed'
    }

    It 'Still reports registration when only the usage report is denied' {
        Mock -ModuleName EntraPosture Invoke-MgGraphRequest {
            switch -Regex ($Uri) {
                'organization'   { [pscustomobject]@{ value = @([pscustomobject]@{ id = 't'; displayName = 'T' }) } }
                'subscribedSkus' { [pscustomobject]@{ value = @([pscustomobject]@{ servicePlans = @([pscustomobject]@{ servicePlanName = 'AAD_PREMIUM' }) }) } }
                'userSignInsByAuthMethodSummary' { throw 'Authorization_RequestDenied' }
                'userRegistrationDetails' {
                    [pscustomobject]@{ value = @([pscustomobject]@{ id = 'u1'; userPrincipalName = 'a@t.test'
                        userDisplayName = 'A'; isAdmin = $false; isMfaRegistered = $true; isMfaCapable = $true
                        isPasswordlessCapable = $true; methodsRegistered = @('fido2SecurityKey') }) }
                }
                '/users\?' {
                    [pscustomobject]@{ value = @([pscustomobject]@{ id = 'u1'; userPrincipalName = 'a@t.test'
                        displayName = 'A'; accountEnabled = $true; userType = 'Member' }) }
                }
                default { [pscustomobject]@{ value = @() } }
            }
        }
        & (Join-Path $PSScriptRoot '../posture/Get-EntraAuthMethodPosture.ps1') -OutputPath $script:DegradedDir 6>$null 5>$null | Out-Null
        $j = Get-Content (Join-Path $script:DegradedDir 'authMethods.json') -Raw | ConvertFrom-Json

        $j.status | Should -Be 'Ok'
        $j.totals.mfaRegistered | Should -Be 1
        # Usage null, not zero: "never used" and "not measured" are different answers.
        foreach ($m in $j.methods) { $m.SuccessfulSignIns | Should -BeNullOrEmpty }
        ($j.caveats.status) | Should -Contain 'Denied'
    }
}
