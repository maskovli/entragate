BeforeAll {
    # Write-Cyber lives in UI.ps1 and only writes to the console; stub it so these
    # tests stay pure and dependency-free (no Graph SDK needed).
    function Write-Cyber { param($Text, $Tag, $Color) }
    . "$PSScriptRoot/../Private/Auth.ps1"

    $script:Guid    = 'df55caf0-d133-463b-8185-15182f501a6d'
    $script:Account = 'shadm-65281@spirhed.onmicrosoft.com'
}

Describe 'Test-GateGuid' {
    It 'Gjenkjenner en tenant-GUID' {
        Test-GateGuid 'df55caf0-d133-463b-8185-15182f501a6d' | Should -BeTrue
        Test-GateGuid 'DF55CAF0-D133-463B-8185-15182F501A6D' | Should -BeTrue
    }
    It 'Avviser domener og tomme verdier' {
        Test-GateGuid 'spirhed.onmicrosoft.com' | Should -BeFalse
        Test-GateGuid 'contoso.com'             | Should -BeFalse
        Test-GateGuid ''                        | Should -BeFalse
        Test-GateGuid 'df55caf0-d133-463b-8185' | Should -BeFalse
    }
}

Describe 'Test-GateTenantMatch' {

    Context 'Ingen tenant etterspurt' {
        It 'Godtar enhver aktiv sesjon' {
            Test-GateTenantMatch -Requested ''   -ContextTenantId $script:Guid -Account $script:Account | Should -BeTrue
            Test-GateTenantMatch -Requested $null -ContextTenantId $script:Guid -Account $script:Account | Should -BeTrue
            Test-GateTenantMatch -Requested '  ' -ContextTenantId $script:Guid -Account $script:Account | Should -BeTrue
        }
    }

    Context 'GUID-form' {
        It 'Matcher samme tenant-id, uavhengig av store/små bokstaver' {
            Test-GateTenantMatch -Requested $script:Guid -ContextTenantId $script:Guid -Account $script:Account | Should -BeTrue
            Test-GateTenantMatch -Requested $script:Guid.ToUpper() -ContextTenantId $script:Guid -Account $script:Account | Should -BeTrue
        }
        It 'Avviser en annen tenant-id' {
            Test-GateTenantMatch -Requested '00000000-0000-0000-0000-000000000000' `
                -ContextTenantId $script:Guid -Account $script:Account | Should -BeFalse
        }
    }

    Context 'Domene-form (regresjonen som tvang ny innlogging hver gang)' {
        # Den gamle koden sammenlignet -TenantId direkte mot $ctx.TenantId. Et domene
        # kan aldri være likt en GUID, så hver launch med domene-form ga falsk
        # "tenant mismatch" og full interaktiv re-login.
        It 'Matcher kontoens eget domene' {
            Test-GateTenantMatch -Requested 'spirhed.onmicrosoft.com' `
                -ContextTenantId $script:Guid -Account $script:Account | Should -BeTrue
        }
        It 'Er ikke case-sensitivt' {
            Test-GateTenantMatch -Requested 'SPIRHED.ONMICROSOFT.COM' `
                -ContextTenantId $script:Guid -Account $script:Account | Should -BeTrue
        }
        It 'Avviser et faktisk annet domene' {
            Test-GateTenantMatch -Requested 'fredolsen.onmicrosoft.com' `
                -ContextTenantId $script:Guid -Account $script:Account | Should -BeFalse
        }
        It 'Faller tilbake på verifiserte domener for egendefinerte domener' {
            Test-GateTenantMatch -Requested 'spirhed.com' -ContextTenantId $script:Guid `
                -Account $script:Account -VerifiedDomains @('spirhed.onmicrosoft.com', 'spirhed.com') | Should -BeTrue
        }
        It 'Avviser domene som ikke er verifisert i tenanten' {
            Test-GateTenantMatch -Requested 'evil.example' -ContextTenantId $script:Guid `
                -Account $script:Account -VerifiedDomains @('spirhed.onmicrosoft.com', 'spirhed.com') | Should -BeFalse
        }
    }

    Context 'Manglende kontekst' {
        It 'Avviser når det ikke finnes tenant-id å matche mot' {
            Test-GateTenantMatch -Requested $script:Guid -ContextTenantId '' -Account '' | Should -BeFalse
        }
    }
}

Describe 'Get-GateAuthRecord' {

    BeforeEach {
        $script:tmp = Join-Path ([IO.Path]::GetTempPath()) "gate-auth-$([guid]::NewGuid()).json"
    }
    AfterEach {
        if (Test-Path -LiteralPath $script:tmp) { Remove-Item -LiteralPath $script:tmp -Force }
    }

    It 'Leser konto og tenant fra auth-record' {
        @{
            username = 'shadm-65281@spirhed.onmicrosoft.com'
            tenantId = 'df55caf0-d133-463b-8185-15182f501a6d'
        } | ConvertTo-Json | Set-Content -LiteralPath $script:tmp

        $rec = Get-GateAuthRecord -Path $script:tmp
        $rec.Account  | Should -Be 'shadm-65281@spirhed.onmicrosoft.com'
        $rec.TenantId | Should -Be 'df55caf0-d133-463b-8185-15182f501a6d'
    }

    # Auth-recorden er et SDK-internt format, så den behandles som et hint:
    # alt som er uleselig må gi $null uten å kaste, ellers blokkerer den innlogging.
    It 'Returnerer null når filen mangler' {
        Get-GateAuthRecord -Path (Join-Path ([IO.Path]::GetTempPath()) 'does-not-exist-xyz.json') | Should -BeNullOrEmpty
    }
    It 'Returnerer null på ugyldig JSON' {
        'this is not json {{{' | Set-Content -LiteralPath $script:tmp
        Get-GateAuthRecord -Path $script:tmp | Should -BeNullOrEmpty
    }
    It 'Returnerer null på tom fil' {
        '' | Set-Content -LiteralPath $script:tmp
        Get-GateAuthRecord -Path $script:tmp | Should -BeNullOrEmpty
    }
    It 'Returnerer null når JSON mangler både username og tenantId' {
        '{"somethingElse":"x"}' | Set-Content -LiteralPath $script:tmp
        Get-GateAuthRecord -Path $script:tmp | Should -BeNullOrEmpty
    }
}

Describe 'Test-GateInteractiveHost' {
    # [Environment]::UserInteractive er hardkodet $true på .NET for Unix, så den kan
    # aldri oppdage en headless pwsh på macOS/Linux. Miljøvariablene må derfor virke.
    It 'Er ikke-interaktiv når CI er satt' {
        $old = $env:CI
        try { $env:CI = 'true'; Test-GateInteractiveHost | Should -BeFalse }
        finally { $env:CI = $old }
    }
    It 'Er ikke-interaktiv når ENTRAGATE_NONINTERACTIVE er satt' {
        $old = $env:ENTRAGATE_NONINTERACTIVE
        try { $env:ENTRAGATE_NONINTERACTIVE = '1'; Test-GateInteractiveHost | Should -BeFalse }
        finally { $env:ENTRAGATE_NONINTERACTIVE = $old }
    }
}

Describe 'Get-GateGraphErrorMessage' {

    BeforeAll {
        function New-FakeGraphError {
            param([string]$Body, [string]$ExceptionMessage = 'Response status code does not indicate success: BadRequest (Bad Request).')
            $er = [System.Management.Automation.ErrorRecord]::new(
                [Exception]::new($ExceptionMessage), 'GraphFail', 'InvalidOperation', $null)
            if ($PSBoundParameters.ContainsKey('Body')) {
                $er.ErrorDetails = [System.Management.Automation.ErrorDetails]::new($Body)
            }
            return $er
        }
    }

    It 'Trekker Graph-feilkoden og -meldingen ut av HTTP-dumpen (regresjonen fra PIM-aktivering)' {
        # Slik ser ErrorDetails.Message faktisk ut fra Invoke-MgGraphRequest:
        # requestlinje + headere, deretter JSON-kroppen med den egentlige årsaken.
        $dump = @'
POST https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleRequests
HTTP/1.1 400 Bad Request
Content-Type: application/json

{"error":{"code":"BadRequest","message":"Property activatedUsing in payload has a value that does not match schema.","innerError":{"date":"2026-08-25T11:16:13"}}}
'@
        $msg = Get-GateGraphErrorMessage (New-FakeGraphError -Body $dump)
        $msg | Should -Match '\[BadRequest\]'
        $msg | Should -Match 'Property activatedUsing in payload'
        $msg | Should -Not -Match 'Response status code does not indicate success'
    }

    It 'Legger på MFA-hint når policyvalidering feiler på MfaRule' {
        $body = '{"error":{"code":"RoleAssignmentRequestPolicyValidationFailed","message":"The following policy rules failed: [\"MfaRule\"]"}}'
        $msg = Get-GateGraphErrorMessage (New-FakeGraphError -Body $body)
        $msg | Should -Match 'MfaRule'
        $msg | Should -Match 'ForceLogin'
    }

    It 'Legger på ticket-hint ved TicketingRule' {
        $body = '{"error":{"code":"RoleAssignmentRequestPolicyValidationFailed","message":"The following policy rules failed: [\"TicketingRule\"]"}}'
        Get-GateGraphErrorMessage (New-FakeGraphError -Body $body) | Should -Match 'ticket number'
    }

    It 'Håndterer ren JSON uten HTTP-preamble' {
        $body = '{"error":{"code":"Request_ResourceNotFound","message":"Resource X does not exist."}}'
        $msg = Get-GateGraphErrorMessage (New-FakeGraphError -Body $body)
        $msg | Should -Match '\[Request_ResourceNotFound\] Resource X does not exist\.'
    }

    It 'Utelater kodeprefikset når koden er tom' {
        $body = '{"error":{"code":"","message":"Just the message."}}'
        Get-GateGraphErrorMessage (New-FakeGraphError -Body $body) | Should -Be 'Just the message.'
    }

    It 'Faller tilbake på exception-meldingen uten ErrorDetails' {
        Get-GateGraphErrorMessage (New-FakeGraphError) |
            Should -Be 'Response status code does not indicate success: BadRequest (Bad Request).'
    }

    It 'Faller tilbake når kroppen ikke er JSON' {
        Get-GateGraphErrorMessage (New-FakeGraphError -Body '<html>gateway error</html>') |
            Should -Match 'Response status code'
        Get-GateGraphErrorMessage (New-FakeGraphError -Body 'broken { not json') |
            Should -Match 'Response status code'
    }
}
