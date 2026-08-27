# Tester de rene (Graph-frie) hjelperne i governance-modulene 5–8.
BeforeAll {
    . "$PSScriptRoot/../Public/Invoke-GateConditionalAccess.ps1"
    . "$PSScriptRoot/../Public/Invoke-GateGuestLifecycle.ps1"
    . "$PSScriptRoot/../Public/Invoke-GateRiskyUsers.ps1"
    . "$PSScriptRoot/../Public/Invoke-GateExpiringSecrets.ps1"
    . "$PSScriptRoot/../Public/Invoke-GateLicenseOverview.ps1"
}

Describe 'Get-GateCaStateSummary' {

    It 'Teller policyer per state' {
        $p = @(
            [pscustomobject]@{ state = 'enabled' }
            [pscustomobject]@{ state = 'enabled' }
            [pscustomobject]@{ state = 'enabledForReportingButNotEnforced' }
            [pscustomobject]@{ state = 'disabled' }
        )
        $s = Get-GateCaStateSummary -Policies $p
        $s.Total      | Should -Be 4
        $s.Enabled    | Should -Be 2
        $s.ReportOnly | Should -Be 1
        $s.Disabled   | Should -Be 1
    }
    It 'Tom liste gir nuller' {
        $s = Get-GateCaStateSummary -Policies @()
        $s.Total | Should -Be 0
        $s.Enabled | Should -Be 0
    }
}

Describe 'Format-GateCaUserScope' {

    It 'All users med gruppe-ekskludering' {
        $c = [pscustomobject]@{ users = [pscustomobject]@{
            includeUsers = @('All'); excludeGroups = @('g1','g2')
        } }
        Format-GateCaUserScope $c | Should -Be 'All users (excl. 2 group(s))'
    }
    It 'Roller uten ekskludering' {
        $c = [pscustomobject]@{ users = [pscustomobject]@{
            includeUsers = @(); includeRoles = @('r1','r2','r3')
        } }
        Format-GateCaUserScope $c | Should -Be '3 role(s)'
    }
}

Describe 'Format-GateCaGrantSummary' {

    It 'Block' {
        $g = [pscustomobject]@{ builtInControls = @('block'); operator = 'OR' }
        Format-GateCaGrantSummary $g | Should -Be 'block'
    }
    It 'AND-kombinasjon' {
        $g = [pscustomobject]@{ builtInControls = @('mfa','compliantDevice'); operator = 'AND' }
        Format-GateCaGrantSummary $g | Should -Be 'mfa AND compliantDevice'
    }
    It 'Ingen grant = session only' {
        Format-GateCaGrantSummary $null | Should -Be 'session only'
    }
}

Describe 'Get-GateGuestClass' {

    BeforeAll {
        $script:now = [datetime]'2026-08-13'
    }

    It 'Deaktivert konto vinner over alt' {
        Get-GateGuestClass -AccountEnabled $false -ExternalUserState 'PendingAcceptance' `
          -CreatedDateTime $now.AddDays(-500) -LastSignIn $null -Now $now | Should -Be 'Disabled'
    }
    It 'Ubesvart invitasjon' {
        Get-GateGuestClass -ExternalUserState 'PendingAcceptance' `
          -CreatedDateTime $now.AddDays(-10) -LastSignIn $null -Now $now | Should -Be 'PendingAcceptance'
    }
    It 'Stale når siste innlogging er eldre enn terskelen' {
        Get-GateGuestClass -ExternalUserState 'Accepted' -CreatedDateTime $now.AddDays(-400) `
          -LastSignIn $now.AddDays(-91) -StaleDays 90 -Now $now | Should -Be 'Stale'
    }
    It 'Aktiv når siste innlogging er innenfor terskelen' {
        Get-GateGuestClass -ExternalUserState 'Accepted' -CreatedDateTime $now.AddDays(-400) `
          -LastSignIn $now.AddDays(-89) -StaleDays 90 -Now $now | Should -Be 'Active'
    }
    It 'NeverSignedIn krever at kontoen selv er gammel nok' {
        Get-GateGuestClass -ExternalUserState 'Accepted' -CreatedDateTime $now.AddDays(-100) `
          -LastSignIn $null -StaleDays 90 -Now $now | Should -Be 'NeverSignedIn'
        Get-GateGuestClass -ExternalUserState 'Accepted' -CreatedDateTime $now.AddDays(-10) `
          -LastSignIn $null -StaleDays 90 -Now $now | Should -Be 'Active'
    }
    It 'Uten sign-in-data klassifiseres ingen som stale (manglende data er ikke bevis)' {
        Get-GateGuestClass -ExternalUserState 'Accepted' -CreatedDateTime $now.AddDays(-400) `
          -LastSignIn $null -SignInKnown $false -StaleDays 90 -Now $now | Should -Be 'Active'
    }
}

Describe 'Get-GateRiskSummary' {

    It 'Teller per nivå' {
        $u = @(
            [pscustomobject]@{ riskLevel = 'high' }
            [pscustomobject]@{ riskLevel = 'high' }
            [pscustomobject]@{ riskLevel = 'medium' }
            [pscustomobject]@{ riskLevel = 'low' }
        )
        $s = Get-GateRiskSummary -RiskyUsers $u
        $s.Total | Should -Be 4
        $s.High | Should -Be 2
        $s.Medium | Should -Be 1
        $s.Low | Should -Be 1
    }
}

Describe 'Test-GateRiskLicenseError' {

    It 'Kjenner igjen lisensfeil' {
        Test-GateRiskLicenseError 'The tenant does not have a premium license' | Should -BeTrue
    }
    It 'Andre feil er ikke lisensfeil' {
        Test-GateRiskLicenseError 'Insufficient privileges to complete the operation' | Should -BeFalse
    }
}

Describe 'Get-GateCredentialState' {

    BeforeAll { $script:now = [datetime]'2026-08-13' }

    It 'Utløpt' {
        $s = Get-GateCredentialState -EndDateTime $now.AddDays(-5) -WindowDays 30 -Now $now
        $s.State | Should -Be 'Expired'
        $s.DaysLeft | Should -Be -5
    }
    It 'Utløper innen vinduet' {
        (Get-GateCredentialState -EndDateTime $now.AddDays(10) -WindowDays 30 -Now $now).State | Should -Be 'Expiring'
    }
    It 'OK utenfor vinduet' {
        (Get-GateCredentialState -EndDateTime $now.AddDays(31) -WindowDays 30 -Now $now).State | Should -Be 'OK'
    }
}

Describe 'Get-GateAppCredentialRows' {

    BeforeAll { $script:now = [datetime]'2026-08-13' }

    It 'Én rad per credential, secrets og sertifikater' {
        $apps = @([pscustomobject]@{
            displayName = 'App1'; appId = 'aid-1'
            passwordCredentials = @([pscustomobject]@{ displayName = 's1'; endDateTime = '2026-08-20T00:00:00Z' })
            keyCredentials      = @([pscustomobject]@{ displayName = 'c1'; endDateTime = '2027-01-01T00:00:00Z' })
        })
        $rows = @(Get-GateAppCredentialRows -Applications $apps -WindowDays 30 -Now $now)
        $rows.Count | Should -Be 2
        ($rows | Where-Object Kind -eq 'secret').State | Should -Be 'Expiring'
        ($rows | Where-Object Kind -eq 'certificate').State | Should -Be 'OK'
    }
    It 'App uten credentials gir ingen rader' {
        $apps = @([pscustomobject]@{ displayName = 'Bare'; appId = 'aid-2'; passwordCredentials = @(); keyCredentials = @() })
        @(Get-GateAppCredentialRows -Applications $apps -Now $now).Count | Should -Be 0
    }
}

Describe 'Get-GateLicenseRows' {

    It 'Exhausted, Low og OK' {
        $skus = @(
            [pscustomobject]@{ skuPartNumber = 'FULL';  prepaidUnits = [pscustomobject]@{ enabled = 10 };  consumedUnits = 10; capabilityStatus = 'Enabled' }
            [pscustomobject]@{ skuPartNumber = 'LOW';   prepaidUnits = [pscustomobject]@{ enabled = 100 }; consumedUnits = 98; capabilityStatus = 'Enabled' }
            [pscustomobject]@{ skuPartNumber = 'FINE';  prepaidUnits = [pscustomobject]@{ enabled = 100 }; consumedUnits = 50; capabilityStatus = 'Enabled' }
        )
        $rows = @(Get-GateLicenseRows -Skus $skus)
        ($rows | Where-Object Sku -eq 'FULL').State | Should -Be 'Exhausted'
        ($rows | Where-Object Sku -eq 'LOW').State  | Should -Be 'Low'
        ($rows | Where-Object Sku -eq 'FINE').State | Should -Be 'OK'
    }
    It 'SKU med 0 kjøpte seter er OK (trial/addon), ikke Exhausted' {
        $skus = @([pscustomobject]@{ skuPartNumber = 'ZERO'; prepaidUnits = [pscustomobject]@{ enabled = 0 }; consumedUnits = 0; capabilityStatus = 'Enabled' })
        @(Get-GateLicenseRows -Skus $skus)[0].State | Should -Be 'OK'
    }
}
