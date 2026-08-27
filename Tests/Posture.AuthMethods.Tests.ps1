# Authentication method registration, usage and gap analysis.
#
# The MFA-gap join is the highest-stakes logic in the toolkit: userRegistrationDetails
# does not return disabled users, so a naive read is wrong in BOTH directions — it counts
# disabled accounts nobody will act on, and misses sign-in-enabled accounts with no
# registration at all, which is the dangerous direction.

BeforeAll {
    Import-Module "$PSScriptRoot/../posture/EntraPosture.psd1" -Force
}

Describe 'Get-PostureMethodClass' {

    It 'Classes device-bound and certificate methods as phishing-resistant' {
        foreach ($m in 'fido2SecurityKey', 'passKeyDeviceBound', 'passKeySynced',
                       'windowsHelloForBusiness', 'macOsSecureEnclaveKey', 'x509CertificateMultiFactor') {
            Get-PostureMethodClass -Method $m | Should -Be 'PhishingResistant'
        }
    }

    It 'Classes Authenticator and OATH as Strong, not phishing-resistant' {
        # Both are replayable under a real-time AiTM proxy. Calling them
        # phishing-resistant would let a tenant claim a control it does not have.
        Get-PostureMethodClass -Method 'microsoftAuthenticatorPush'         | Should -Be 'Strong'
        Get-PostureMethodClass -Method 'microsoftAuthenticatorPasswordless' | Should -Be 'Strong'
        Get-PostureMethodClass -Method 'softwareOneTimePasscode'            | Should -Be 'Strong'
    }

    It 'Classes SMS, voice and email as Weak' {
        foreach ($m in 'mobilePhone', 'alternateMobilePhone', 'officePhone', 'email') {
            Get-PostureMethodClass -Method $m | Should -Be 'Weak'
        }
    }

    It 'Classes Temporary Access Pass as Bootstrap, not as a standing method' {
        Get-PostureMethodClass -Method 'temporaryAccessPass' | Should -Be 'Bootstrap'
    }

    It 'Returns Unknown for a method Microsoft added since this table was written' {
        # Must never be absorbed into an existing bucket: a silently mis-bucketed new
        # method hides real adoption. Callers surface the name instead.
        Get-PostureMethodClass -Method 'qrCodePin' | Should -Be 'Unknown'
    }

    It 'Uses the smaller second-factor vocabulary for system-preferred methods' {
        Get-PostureMethodClass -Method 'push' -SystemPreferred | Should -Be 'Strong'
        Get-PostureMethodClass -Method 'sms'  -SystemPreferred | Should -Be 'Weak'
        Get-PostureMethodClass -Method 'voiceMobile' -SystemPreferred | Should -Be 'Weak'
    }

    It 'Survives an empty method name' {
        Get-PostureMethodClass -Method '' | Should -Be 'Unknown'
    }
}

Describe 'Get-PostureMfaGap' {

    BeforeAll {
        $script:Users = @(
            [pscustomobject]@{ id = 'u1'; userPrincipalName = 'ok@t.test';       displayName = 'OK';       accountEnabled = $true;  userType = 'Member' }
            [pscustomobject]@{ id = 'u2'; userPrincipalName = 'nomfa@t.test';    displayName = 'No MFA';   accountEnabled = $true;  userType = 'Member' }
            [pscustomobject]@{ id = 'u3'; userPrincipalName = 'disabled@t.test'; displayName = 'Disabled'; accountEnabled = $false; userType = 'Member' }
            [pscustomobject]@{ id = 'u4'; userPrincipalName = 'missing@t.test';  displayName = 'Missing';  accountEnabled = $true;  userType = 'Member' }
            [pscustomobject]@{ id = 'u5'; userPrincipalName = 'guest@t.test';    displayName = 'Guest';    accountEnabled = $true;  userType = 'Guest' }
            [pscustomobject]@{ id = 'u6'; userPrincipalName = 'blocked@t.test';  displayName = 'Blocked';  accountEnabled = $true;  userType = 'Member' }
        )
        # u3 is absent because the report omits disabled users. u4 is absent for an
        # unexplained reason while sign-in enabled — that is the dangerous case.
        $script:Reg = @(
            [pscustomobject]@{ id = 'u1'; isMfaRegistered = $true;  isMfaCapable = $true;  isAdmin = $false; methodsRegistered = @('fido2SecurityKey') }
            [pscustomobject]@{ id = 'u2'; isMfaRegistered = $false; isMfaCapable = $false; isAdmin = $false; methodsRegistered = @() }
            [pscustomobject]@{ id = 'u5'; isMfaRegistered = $false; isMfaCapable = $false; isAdmin = $false; methodsRegistered = @() }
            [pscustomobject]@{ id = 'u6'; isMfaRegistered = $true;  isMfaCapable = $false; isAdmin = $false; methodsRegistered = @('email') }
        )
        $script:Gap = Get-PostureMfaGap -User $script:Users -Registration $script:Reg
    }

    It 'Excludes disabled accounts — they cannot sign in, so they are not an exposure' {
        @($script:Gap.Gaps | Where-Object { $_.UserPrincipalName -eq 'disabled@t.test' }).Count | Should -Be 0
        $script:Gap.DisabledSkipped | Should -Be 1
    }

    It 'Catches a sign-in-enabled account absent from the report entirely' {
        # The direction a report-only read misses completely, and the one that matters: a
        # licensed account with no MFA is exactly what gets password-sprayed.
        $m = @($script:Gap.Gaps | Where-Object { $_.UserPrincipalName -eq 'missing@t.test' })
        $m.Count | Should -Be 1
        $m[0].InRegistrationReport | Should -BeFalse
        $m[0].Reason | Should -Match 'Absent from the registration report'
    }

    It 'Counts accounts missing from the report' {
        $script:Gap.NotInReportCount | Should -Be 1
    }

    It 'Catches an account with no method registered' {
        @($script:Gap.Gaps | Where-Object { $_.UserPrincipalName -eq 'nomfa@t.test' }).Count | Should -Be 1
    }

    It 'Treats registered-but-not-capable as a gap, and names policy as the cause' {
        # The user did the work; the authentication methods policy is blocking it. A
        # different remediation from "register a method", so it must read differently.
        $b = @($script:Gap.Gaps | Where-Object { $_.UserPrincipalName -eq 'blocked@t.test' })
        $b.Count | Should -Be 1
        $b[0].IsMfaRegistered | Should -BeTrue
        $b[0].IsMfaCapable    | Should -BeFalse
        $b[0].Reason | Should -Match 'policy does not permit'
    }

    It 'Does not flag a fully covered account' {
        @($script:Gap.Gaps | Where-Object { $_.UserPrincipalName -eq 'ok@t.test' }).Count | Should -Be 0
    }

    It 'Separates guests from members — their MFA is usually the home tenant business' {
        $script:Gap.MemberGapCount | Should -Be 3
        $script:Gap.GuestGapCount  | Should -Be 1
    }

    It 'Survives an empty tenant and an empty report' {
        $g = Get-PostureMfaGap -User @() -Registration @()
        $g.Total | Should -Be 0
    }

    It 'Reports every enabled account as a gap when the report is empty' {
        $g = Get-PostureMfaGap -User $script:Users -Registration @()
        $g.Total | Should -Be 5   # all except the disabled one
    }
}

Describe 'Get-PostureAdoptionSummary' {

    BeforeAll {
        $script:Reg2 = @(
            [pscustomobject]@{ id = 'a'; isMfaRegistered = $true; isMfaCapable = $true; isPasswordlessCapable = $true;  isAdmin = $true
                               methodsRegistered = @('windowsHelloForBusiness', 'microsoftAuthenticatorPush') }
            [pscustomobject]@{ id = 'b'; isMfaRegistered = $true; isMfaCapable = $true; isPasswordlessCapable = $false; isAdmin = $false
                               methodsRegistered = @('microsoftAuthenticatorPush', 'mobilePhone') }
            [pscustomobject]@{ id = 'c'; isMfaRegistered = $true; isMfaCapable = $false; isPasswordlessCapable = $false; isAdmin = $false
                               methodsRegistered = @('qrCodePin') }
        )
        $script:Use2 = @(
            [pscustomobject]@{ authenticationMethod = 'microsoftAuthenticatorPush'; successActivityCount = 940 }
            [pscustomobject]@{ authenticationMethod = 'windowsHelloForBusiness';    successActivityCount = 0 }
        )
    }

    It 'Counts registrations per method' {
        $s = Get-PostureAdoptionSummary -Registration $script:Reg2 -Usage $script:Use2
        (@($s.Methods | Where-Object { $_.Method -eq 'microsoftAuthenticatorPush' })[0]).RegisteredUsers | Should -Be 2
    }

    It 'Contrasts registration against actual usage' {
        # The gap between them is the finding: a tenant can be passkey-registered and
        # still authenticate almost entirely with push.
        $s = Get-PostureAdoptionSummary -Registration $script:Reg2 -Usage $script:Use2
        $whfb = @($s.Methods | Where-Object { $_.Method -eq 'windowsHelloForBusiness' })[0]
        $whfb.RegisteredUsers     | Should -Be 1
        $whfb.SuccessfulSignIns   | Should -Be 0
        $whfb.RegisteredButUnused | Should -BeTrue
    }

    It 'Reports usage as null, not zero, when the usage report could not be read' {
        # "Never used" and "not measured" are different answers, and conflating them
        # invents a finding.
        $s = Get-PostureAdoptionSummary -Registration $script:Reg2 -Usage @() -UsageUnavailable
        foreach ($m in $s.Methods) {
            $m.SuccessfulSignIns   | Should -BeNullOrEmpty
            $m.RegisteredButUnused | Should -BeNullOrEmpty
        }
    }

    It 'Surfaces a method it does not recognise instead of silently bucketing it' {
        $s = Get-PostureAdoptionSummary -Registration $script:Reg2 -Usage $script:Use2
        $s.UnknownMethods | Should -Contain 'qrCodePin'
    }

    It 'Counts phishing-resistant registration separately from MFA registration' {
        $s = Get-PostureAdoptionSummary -Registration $script:Reg2 -Usage $script:Use2
        $s.Totals.MfaRegistered               | Should -Be 3
        $s.Totals.PhishingResistantRegistered | Should -Be 1
    }

    It 'Reports the registered-versus-capable delta, which policy explains' {
        $s = Get-PostureAdoptionSummary -Registration $script:Reg2 -Usage $script:Use2
        $s.Totals.MfaRegistered | Should -Be 3
        $s.Totals.MfaCapable    | Should -Be 2
    }

    It 'Tracks admin phishing-resistant coverage separately' {
        $s = Get-PostureAdoptionSummary -Registration $script:Reg2 -Usage $script:Use2
        $s.Totals.Admins                  | Should -Be 1
        $s.Totals.AdminsPhishingResistant | Should -Be 1
    }

    It 'Includes a method that appears only in usage, never in registration' {
        $s = Get-PostureAdoptionSummary -Registration @() -Usage @(
            [pscustomobject]@{ authenticationMethod = 'sms'; successActivityCount = 12 })
        @($s.Methods | Where-Object { $_.Method -eq 'sms' }).Count | Should -Be 1
    }

    It 'Survives an empty tenant' {
        (Get-PostureAdoptionSummary -Registration @() -Usage @()).Totals.Principals | Should -Be 0
    }
}

Describe 'Get-PostureWeakFallback' {

    It 'Flags a phishing-resistant account whose second-factor path is SMS' {
        # The precise finding: an attacker who steers the flow to a second-factor
        # challenge downgrades a strong credential to an interceptable one.
        $r = @([pscustomobject]@{
                id = 'x'; userPrincipalName = 'a@t.test'; userDisplayName = 'A'; isAdmin = $false
                methodsRegistered = @('windowsHelloForBusiness', 'mobilePhone')
                systemPreferredAuthenticationMethods = @('sms')
                userPreferredMethodForSecondaryAuthentication = 'sms'
                isSystemPreferredAuthenticationMethodEnabled = $true })
        $f = Get-PostureWeakFallback -Registration $r
        $f.Count | Should -Be 1
        $f[0].PhishingResistant | Should -Match 'windowsHelloForBusiness'
        $f[0].SystemPreferred   | Should -Be 'sms'
    }

    It 'Does not flag a phishing-resistant account whose fallback is push' {
        # push is Strong, not Weak. Flagging it would bury the real finding in noise.
        $r = @([pscustomobject]@{
                id = 'y'; userPrincipalName = 'b@t.test'; userDisplayName = 'B'; isAdmin = $false
                methodsRegistered = @('fido2SecurityKey')
                systemPreferredAuthenticationMethods = @('push')
                userPreferredMethodForSecondaryAuthentication = 'push'
                isSystemPreferredAuthenticationMethodEnabled = $true })
        (Get-PostureWeakFallback -Registration $r).Count | Should -Be 0
    }

    It 'Does not flag an account with no phishing-resistant method at all' {
        # Such an account has a bigger problem, reported by the adoption summary. This
        # finding is specifically about a strong credential with a weak bypass.
        $r = @([pscustomobject]@{
                id = 'z'; userPrincipalName = 'c@t.test'; userDisplayName = 'C'; isAdmin = $false
                methodsRegistered = @('mobilePhone')
                systemPreferredAuthenticationMethods = @('sms')
                userPreferredMethodForSecondaryAuthentication = 'sms'
                isSystemPreferredAuthenticationMethodEnabled = $true })
        (Get-PostureWeakFallback -Registration $r).Count | Should -Be 0
    }

    It 'Survives a missing systemPreferred array' {
        $r = @([pscustomobject]@{
                id = 'w'; userPrincipalName = 'd@t.test'; userDisplayName = 'D'; isAdmin = $false
                methodsRegistered = @('fido2SecurityKey')
                systemPreferredAuthenticationMethods = $null
                userPreferredMethodForSecondaryAuthentication = $null
                isSystemPreferredAuthenticationMethodEnabled = $false })
        (Get-PostureWeakFallback -Registration $r).Count | Should -Be 0
    }

    It 'Survives an empty tenant' {
        (Get-PostureWeakFallback -Registration @()).Count | Should -Be 0
    }
}
