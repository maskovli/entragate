BeforeAll {
    # Write-Cyber lives in UI.ps1 and only writes to the console; stub it so these
    # tests stay pure and dependency-free (no Graph SDK needed).
    function Write-Cyber { param($Text, $Tag, $Color) }
    . "$PSScriptRoot/../Private/Auth.ps1"

    $script:Guid    = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'
    $script:Account = 'admin-00001@spirhed.onmicrosoft.com'
    # Connect-GateGraph resets these on entry; give it something to reset.
    $script:GateSession = @{}
}

Describe 'Test-GateGuid' {
    It 'Gjenkjenner en tenant-GUID' {
        Test-GateGuid 'dddddddd-dddd-4ddd-8ddd-dddddddddddd' | Should -BeTrue
        Test-GateGuid 'dddddddd-dddd-4ddd-8ddd-dddddddddddd' | Should -BeTrue
    }
    It 'Avviser domener og tomme verdier' {
        Test-GateGuid 'spirhed.onmicrosoft.com' | Should -BeFalse
        Test-GateGuid 'contoso.com'             | Should -BeFalse
        Test-GateGuid ''                        | Should -BeFalse
        Test-GateGuid 'dddddddd-dddd-4ddd-8ddd' | Should -BeFalse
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
            Test-GateTenantMatch -Requested 'northwindtraders.onmicrosoft.com' `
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
            username = 'admin-00001@spirhed.onmicrosoft.com'
            tenantId = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'
        } | ConvertTo-Json | Set-Content -LiteralPath $script:tmp

        $rec = Get-GateAuthRecord -Path $script:tmp
        $rec.Account  | Should -Be 'admin-00001@spirhed.onmicrosoft.com'
        $rec.TenantId | Should -Be 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'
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

Describe 'Remove-GateAuthRecord' {

    BeforeEach {
        $script:tmp = Join-Path ([IO.Path]::GetTempPath()) "gate-auth-$([guid]::NewGuid()).json"
    }
    AfterEach {
        if (Test-Path -LiteralPath $script:tmp) { Remove-Item -LiteralPath $script:tmp -Force }
    }

    It 'Sletter en eksisterende auth-record og returnerer $true' {
        '{"username":"a@b.c","tenantId":"x"}' | Set-Content -LiteralPath $script:tmp
        Remove-GateAuthRecord -Path $script:tmp | Should -BeTrue
        Test-Path -LiteralPath $script:tmp | Should -BeFalse
    }
    It 'Returnerer $false uten å kaste når filen mangler' {
        $missing = Join-Path ([IO.Path]::GetTempPath()) 'gate-auth-does-not-exist.json'
        { Remove-GateAuthRecord -Path $missing } | Should -Not -Throw
        Remove-GateAuthRecord -Path $missing | Should -BeFalse
    }
}

Describe 'Resolve-GateTenantId' {
    # Discovery-dokumentet er anonymt og gir tenant-GUID i issuer. Nettverket mockes
    # via Invoke-GateOidcDiscovery, så testene kjører offline.

    It 'Slipper en GUID rett gjennom, normalisert til små bokstaver, uten nettverkskall' {
        Mock Invoke-GateOidcDiscovery { throw 'should not be called' }
        $r = Resolve-GateTenantId -Tenant 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'
        $r.Status   | Should -Be 'Resolved'
        $r.TenantId | Should -Be 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'
        Should -Invoke Invoke-GateOidcDiscovery -Exactly -Times 0
    }
    It 'Løser et domene til tenant-GUID via issuer' {
        Mock Invoke-GateOidcDiscovery {
            [pscustomobject]@{ StatusCode = 200; Body = [pscustomobject]@{ issuer = 'https://login.microsoftonline.com/11111111-1111-4111-8111-111111111111/v2.0' } }
        }
        $r = Resolve-GateTenantId -Tenant 'northwindtraders.onmicrosoft.com'
        $r.Status   | Should -Be 'Resolved'
        $r.TenantId | Should -Be '11111111-1111-4111-8111-111111111111'
    }
    It 'Rapporterer NotFound på AADSTS90002 (feilstavet tenant) i stedet for å kaste' {
        Mock Invoke-GateOidcDiscovery {
            [pscustomobject]@{ StatusCode = 400; Body = [pscustomobject]@{ error = 'invalid_tenant'; error_description = "AADSTS90002: Tenant 'x' not found." } }
        }
        $r = Resolve-GateTenantId -Tenant 'no-such-tenant.onmicrosoft.com'
        $r.Status   | Should -Be 'NotFound'
        $r.TenantId | Should -BeNullOrEmpty
    }
    It 'Rapporterer Unknown når nettverket feiler — kaster aldri' {
        Mock Invoke-GateOidcDiscovery { throw [System.Net.Http.HttpRequestException]::new('offline') }
        $r = Resolve-GateTenantId -Tenant 'spirhed.com'
        $r.Status   | Should -Be 'Unknown'
        $r.TenantId | Should -BeNullOrEmpty
    }
    It 'Rapporterer Unknown på et uventet svar' {
        Mock Invoke-GateOidcDiscovery { [pscustomobject]@{ StatusCode = 503; Body = $null } }
        (Resolve-GateTenantId -Tenant 'spirhed.com').Status | Should -Be 'Unknown'
    }
}

Describe 'Get-GateLoginPlan' {
    # Regresjonen: SDK-ens auth-record husker ÉN konto og skrives aldri om. Etter et
    # oppdrag i tenant A gikk hver launch uten -Tenant tilbake til A, og -ForceLogin i
    # et nytt shell fikk ikke fjernet hinten. Planen avgjør når hinten må bort og når
    # -TenantId faktisk skal sendes.

    BeforeAll {
        $script:Rec = [pscustomobject]@{
            Account  = 't0a-admin@customer-a.onmicrosoft.com'
            TenantId = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'
        }
        $script:OtherGuid = '11111111-1111-4111-8111-111111111111'
    }

    Context 'Uten cached konto' {
        It 'Går i nettleser og sender tenant som oppgitt' {
            $p = Get-GateLoginPlan -Requested 'contoso.onmicrosoft.com' -Record $null
            $p.ExpectBrowser | Should -BeTrue
            $p.TenantId      | Should -Be 'contoso.onmicrosoft.com'
            $p.RemoveRecord  | Should -BeFalse
            $p.Reason        | Should -Be 'no-record'
        }
        It 'Foretrekker løst GUID over domenet' {
            $p = Get-GateLoginPlan -Requested 'contoso.com' -Record $null -ResolvedTenantId $script:OtherGuid
            $p.TenantId | Should -Be $script:OtherGuid
        }
        It 'Uten tenant: ingen -TenantId (kontovelger på common)' {
            $p = Get-GateLoginPlan -Requested '' -Record $null
            $p.TenantId      | Should -BeNullOrEmpty
            $p.ExpectBrowser | Should -BeTrue
        }
    }

    Context 'Cached konto, ingen tenant etterspurt' {
        It 'Logger inn stille med cached konto uten å sende -TenantId' {
            $p = Get-GateLoginPlan -Requested '' -Record $script:Rec
            $p.ExpectBrowser | Should -BeFalse
            $p.TenantId      | Should -BeNullOrEmpty
            $p.RemoveRecord  | Should -BeFalse
            $p.Reason        | Should -Be 'cached'
        }
    }

    Context 'Cached konto som passer' {
        It 'Samme GUID: stille, ingen -TenantId, beholder hinten' {
            $p = Get-GateLoginPlan -Requested $script:Rec.TenantId.ToUpper() -Record $script:Rec
            $p.ExpectBrowser | Should -BeFalse
            $p.TenantId      | Should -BeNullOrEmpty
            $p.RemoveRecord  | Should -BeFalse
            $p.Reason        | Should -Be 'cached-fits'
        }
        It 'Kontoens eget domene: stille' {
            $p = Get-GateLoginPlan -Requested 'customer-a.onmicrosoft.com' -Record $script:Rec
            $p.ExpectBrowser | Should -BeFalse
            $p.RemoveRecord  | Should -BeFalse
        }
        It 'Egendefinert domene løst til samme GUID: stille (ikke falsk "Opening browser")' {
            $p = Get-GateLoginPlan -Requested 'customer-a.com' -Record $script:Rec -ResolvedTenantId $script:Rec.TenantId
            $p.ExpectBrowser | Should -BeFalse
            $p.TenantId      | Should -BeNullOrEmpty
            $p.RemoveRecord  | Should -BeFalse
        }
    }

    Context 'Tenant-bytte' {
        It 'Annen GUID: sender GUID, fjerner hinten, nettleser' {
            $p = Get-GateLoginPlan -Requested $script:OtherGuid.ToUpper() -Record $script:Rec
            $p.ExpectBrowser | Should -BeTrue
            $p.TenantId      | Should -Be $script:OtherGuid
            $p.RemoveRecord  | Should -BeTrue
            $p.Reason        | Should -Be 'switch-tenant'
        }
        It 'Domene løst til annen GUID: sender GUID og fjerner hinten' {
            $p = Get-GateLoginPlan -Requested 'customer-b.onmicrosoft.com' -Record $script:Rec -ResolvedTenantId $script:OtherGuid
            $p.TenantId     | Should -Be $script:OtherGuid
            $p.RemoveRecord | Should -BeTrue
        }
        It 'Domene som ikke kunne løses (offline): sender som skrevet og BEHOLDER hinten' {
            $p = Get-GateLoginPlan -Requested 'customer-b.onmicrosoft.com' -Record $script:Rec
            $p.ExpectBrowser | Should -BeTrue
            $p.TenantId      | Should -Be 'customer-b.onmicrosoft.com'
            $p.RemoveRecord  | Should -BeFalse
            $p.Reason        | Should -Be 'switch-tenant-unresolved'
        }
    }

    Context 'Reset (-ForceLogin / [S]witch account)' {
        It 'Fjerner alltid hinten og går i nettleser mot oppgitt tenant' {
            $p = Get-GateLoginPlan -Requested $script:OtherGuid -Record $script:Rec -Reset
            $p.RemoveRecord  | Should -BeTrue
            $p.ExpectBrowser | Should -BeTrue
            $p.TenantId      | Should -Be $script:OtherGuid
            $p.Reason        | Should -Be 'reset'
        }
        It 'Fjerner hinten selv når den ville passet (ellers er ikke et bytte av konto mulig)' {
            $p = Get-GateLoginPlan -Requested $script:Rec.TenantId -Record $script:Rec -Reset
            $p.RemoveRecord  | Should -BeTrue
            $p.ExpectBrowser | Should -BeTrue
        }
        It 'Uten tenant: ingen -TenantId, kontovelger på common' {
            $p = Get-GateLoginPlan -Requested '' -Record $script:Rec -Reset
            $p.TenantId     | Should -BeNullOrEmpty
            $p.RemoveRecord | Should -BeTrue
        }
    }
}

Describe 'Connect-GateGraph — UPN oppgitt som tenant' {
    It 'Avviser en UPN og foreslår domenet etter @' {
        { Connect-GateGraph -TenantId 'admin-12345@northwindtraders.onmicrosoft.com' } |
            Should -Throw -ExpectedMessage '*northwindtraders.onmicrosoft.com) or the tenant GUID*'
    }
}

Describe 'Invoke-GateGraphLogin — hele veien fram til Connect-MgGraph, med SDK-en mocket' {
    # Kjører den faktiske innloggingsfunksjonen mot en auth-record i en temp-fil, med
    # Graph SDK-cmdletene erstattet av stubber. Verifiserer at planen faktisk blir
    # HANDLING: riktig -TenantId til Connect-MgGraph, hinten fjernet før/etter, og at
    # en ukjent tenant stopper før nettleseren.

    BeforeAll {
        # Stubber for SDK-cmdletene (finnes ikke i testprosessen); mockes per test.
        # Avanserte funksjoner (CmdletBinding), slik at -ErrorAction fra produksjonskoden
        # binder og oppfører seg som mot ekte cmdleter.
        function Connect-MgGraph       { [CmdletBinding()] param($Scopes, $NoWelcome, $ContextScope, $TenantId) }
        function Get-MgContext         { [CmdletBinding()] param() $null }
        function Disconnect-MgGraph    { [CmdletBinding()] param() }
        function Get-AzContext         { [CmdletBinding()] param() $null }
        function Invoke-MgGraphRequest { [CmdletBinding()] param($Method, $Uri, $OutputType) }

        $script:RecordA = @{
            username = 't0a-admin@customer-a.onmicrosoft.com'
            tenantId = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'
            clientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
        }
        $script:TenantB = '11111111-1111-4111-8111-111111111111'
    }

    BeforeEach {
        $script:GateSession = @{}
        $script:tmpRecord   = Join-Path ([IO.Path]::GetTempPath()) "gate-authrecord-$([guid]::NewGuid()).json"
        $script:RecordA | ConvertTo-Json | Set-Content -LiteralPath $script:tmpRecord
        $script:connectCalls = @()

        Mock Get-GateAuthRecordPath   { $script:tmpRecord }
        Mock Test-GateInteractiveHost { $true }
        Mock Invoke-MgGraphRequest    { [pscustomobject]@{ id = 'me-object-id' } }
        Mock Connect-MgGraph {
            $script:connectCalls += [pscustomobject]@{
                TenantId              = $TenantId
                RecordExistedAtConnect = (Test-Path -LiteralPath $script:tmpRecord)
            }
        }
    }
    AfterEach {
        if (Test-Path -LiteralPath $script:tmpRecord) { Remove-Item -LiteralPath $script:tmpRecord -Force }
    }

    It 'Bytte til annen tenant (domene): løser GUID, fjerner den gamle hinten FØR Connect-MgGraph og sender GUID-en' {
        Mock Invoke-GateOidcDiscovery {
            [pscustomobject]@{ StatusCode = 200; Body = [pscustomobject]@{ issuer = "https://login.microsoftonline.com/$($script:TenantB)/v2.0" } }
        }
        Mock Get-MgContext { [pscustomobject]@{ Account = 'admin@customer-b.onmicrosoft.com'; TenantId = $script:TenantB } }

        Invoke-GateGraphLogin -TenantId 'customer-b.onmicrosoft.com'

        $script:connectCalls.Count                    | Should -Be 1
        $script:connectCalls[0].TenantId              | Should -Be $script:TenantB
        $script:connectCalls[0].RecordExistedAtConnect | Should -BeFalse
        $script:GateSession.GraphConnected            | Should -BeTrue
        $script:GateSession.CachedUserId              | Should -Be 'me-object-id'
    }

    It 'Ingen tenant, cached konto logger inn stille: ingen -TenantId, hinten beholdes' {
        Mock Invoke-GateOidcDiscovery { throw 'no network call expected' }
        Mock Get-MgContext { [pscustomobject]@{ Account = $script:RecordA.username; TenantId = $script:RecordA.tenantId } }

        Invoke-GateGraphLogin

        $script:connectCalls[0].TenantId | Should -BeNullOrEmpty
        Test-Path -LiteralPath $script:tmpRecord | Should -BeTrue
        Should -Invoke Invoke-GateOidcDiscovery -Exactly -Times 0
    }

    It 'Ingen tenant, men operatøren endte som en ANNEN konto i nettleseren: hinten fjernes etterpå' {
        Mock Get-MgContext { [pscustomobject]@{ Account = 'someone-else@customer-b.onmicrosoft.com'; TenantId = $script:TenantB } }

        Invoke-GateGraphLogin

        $script:connectCalls[0].RecordExistedAtConnect | Should -BeTrue   # stille forsøk fikk sjansen først
        Test-Path -LiteralPath $script:tmpRecord        | Should -BeFalse  # men den stale hinten er borte nå
    }

    It 'Reset i et nytt shell: Disconnect-MgGraph kaster, hinten fjernes likevel før Connect-MgGraph' {
        # Den ekte cmdleten rapporterer feilen som en cmdlet-feil (respekterer -ErrorAction),
        # ikke som et script-terminerende throw — mocken må gjøre det samme.
        Mock Disconnect-MgGraph { Write-Error 'No application to sign out from.' }
        Mock Get-MgContext { [pscustomobject]@{ Account = 'picked@customer-b.onmicrosoft.com'; TenantId = $script:TenantB } }

        Invoke-GateGraphLogin -Reset

        $script:connectCalls.Count                     | Should -Be 1
        $script:connectCalls[0].TenantId               | Should -BeNullOrEmpty   # kontovelger på common
        $script:connectCalls[0].RecordExistedAtConnect | Should -BeFalse
    }

    It 'Feilstavet tenant stopper med AADSTS90002 før noen nettleser åpnes' {
        Mock Invoke-GateOidcDiscovery {
            [pscustomobject]@{ StatusCode = 400; Body = [pscustomobject]@{ error = 'invalid_tenant'; error_description = 'AADSTS90002: Tenant not found.' } }
        }

        { Invoke-GateGraphLogin -TenantId 'custmer-b.onmicrosoft.com' } | Should -Throw '*AADSTS90002*'
        Should -Invoke Connect-MgGraph -Exactly -Times 0
        Test-Path -LiteralPath $script:tmpRecord | Should -BeTrue
    }

    It 'Domene som ikke kan løses (offline): sender domenet som skrevet og beholder hinten' {
        Mock Invoke-GateOidcDiscovery { throw [System.Net.Http.HttpRequestException]::new('offline') }
        Mock Get-MgContext { [pscustomobject]@{ Account = $script:RecordA.username; TenantId = $script:RecordA.tenantId } }

        Invoke-GateGraphLogin -TenantId 'customer-b.onmicrosoft.com'

        $script:connectCalls[0].TenantId               | Should -Be 'customer-b.onmicrosoft.com'
        $script:connectCalls[0].RecordExistedAtConnect | Should -BeTrue
    }
}
