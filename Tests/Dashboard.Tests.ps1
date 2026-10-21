# Dashboard-seksjonene er status-konvolutter (Ok / Denied / NotLicensed / Budget / Throttled /
# Error / Skipped) med Value = $null for alt som ikke er Ok — "kunne ikke lese" må aldri bli 0.
# Årsaken utledes fra feilen (Get-GateGraphErrorMessage + HTTP-status), aldri hardkodet per
# linje: på en kundetenant (2026-10-21) sa risk-linjen "needs Entra P2 + IdentityRiskyUser"
# mens den egentlige årsaken var tidsbudsjettet. Ingen test her snakker med Graph.

BeforeAll {
    Import-Module "$PSScriptRoot/../EntraGate.psd1" -Force -ErrorAction Stop
    $script:Tid = 'df55caf0-d133-463b-8185-15182f501a6d'
    # Fast "nå" så tidstekster ("as of 14:02", "since 14 Oct") er deterministiske.
    $script:Now = [datetimeoffset]::new(2026, 10, 21, 14, 2, 0, [timespan]::FromHours(2))

    function New-FakeGraphError {
        param([string]$Body, [string]$Message = 'Response status code does not indicate success: BadRequest (Bad Request).', [int]$StatusCode = 0)
        $ex = if ($StatusCode -gt 0) { [System.Net.Http.HttpRequestException]::new($Message, $null, [System.Net.HttpStatusCode]$StatusCode) }
              else { [Exception]::new($Message) }
        $er = [System.Management.Automation.ErrorRecord]::new($ex, 'GraphFail', 'InvalidOperation', $null)
        if ($Body) { $er.ErrorDetails = [System.Management.Automation.ErrorDetails]::new($Body) }
        return $er
    }
    $script:Dump403 = @"
GET https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies
HTTP/1.1 403 Forbidden
Content-Type: application/json

{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation.","innerError":{"date":"2026-10-21T12:02:11"}}}
"@
    function New-TempDir { Join-Path ([IO.Path]::GetTempPath()) "gate-dash-$([guid]::NewGuid())" }
}

Describe 'New-GateDashboardSection — konvolutten' {
    It 'Ok normaliserer Value etter skjemaet og dropper alt skjemaet ikke nevner (UPN-er når aldri disk)' {
        InModuleScope EntraGate {
            $s = New-GateDashboardSection -Name BreakGlass -Status Ok -CollectedAt ([datetimeoffset]::Now) `
                   -Value @{ Total = 2; Healthy = 1; Issues = 1; Expected = 2; GroupFound = $true; Upn = 'brkglss-1@contoso.com'; Accounts = @('x') }
            $s.Status           | Should -Be 'Ok'
            $s.Value.Total      | Should -Be 2
            $s.Value.GroupFound | Should -BeTrue
            @($s.Value.PSObject.Properties.Name) | Should -Be @('Total', 'Healthy', 'Issues', 'Expected', 'GroupFound')
            $s.CollectedAt      | Should -BeOfType ([datetimeoffset])
        }
    }
    It 'Alt annet enn Ok har Value = $null, uansett hva som sendes inn' {
        InModuleScope EntraGate {
            foreach ($st in 'Denied', 'NotLicensed', 'Budget', 'Throttled', 'Error', 'Skipped') {
                $s = New-GateDashboardSection -Name Risk -Status $st -Reason 'why' -Value @{ Total = 0; High = 0 }
                $null -eq $s.Value | Should -BeTrue -Because "$st må ikke bære en verdi"
                $s.Reason          | Should -Be 'why'
            }
        }
    }
    It 'En nøkkel som mangler blir $null, ikke 0' {
        InModuleScope EntraGate {
            $s = New-GateDashboardSection -Name Risk -Status Ok -Value @{ Total = 3 }
            $s.Value.Total       | Should -Be 3
            $null -eq $s.Value.High | Should -BeTrue
        }
    }
    It 'Datoer kommer som [datetimeoffset] enten de er streng (fil) eller DateTime (ConvertFrom-Json)' {
        InModuleScope EntraGate {
            $s = New-GateDashboardSection -Name Pim -Status Ok -Value @{ Eligible = 1; Active = 1; SoonestEnd = '2026-10-21T12:47:00.0000000+00:00' }
            $s.Value.SoonestEnd | Should -BeOfType ([datetimeoffset])
            $s.Value.SoonestEnd.ToUniversalTime().Hour | Should -Be 12
            $t = New-GateDashboardSection -Name Reviews -Status Ok -Value ([pscustomobject]@{ pending = 2; deadline = [datetime]::new(2026, 10, 24, 10, 0, 0, [DateTimeKind]::Utc) })
            $t.Value.Pending  | Should -Be 2
            $t.Value.Deadline | Should -BeOfType ([datetimeoffset])
            $t.Value.Deadline.UtcDateTime.Day | Should -Be 24
        }
    }
    It 'Avviser ukjent status og ukjent seksjon' {
        InModuleScope EntraGate {
            { New-GateDashboardSection -Name Risk -Status Partial } | Should -Throw
            { New-GateDashboardSection -Name Nope -Status Ok }      | Should -Throw '*Unknown dashboard section*'
        }
    }
    It 'New-GateDashboardState har alle seksjoner Skipped i samlerekkefølge: billige først, app-credentials sist' {
        InModuleScope EntraGate {
            $st = New-GateDashboardState -TenantId 'DF55CAF0-D133-463B-8185-15182F501A6D' -BudgetSeconds 25
            @($st.Sections.Keys) | Should -Be @('Pim', 'Ca', 'Risk', 'Reviews', 'BreakGlass', 'Secrets')
            @($st.Sections.Values | ForEach-Object Status | Sort-Object -Unique) | Should -Be @('Skipped')
            $st.TenantId | Should -Be 'df55caf0-d133-463b-8185-15182f501a6d'
            $null -eq $st.CollectedAt | Should -BeTrue
        }
    }
}

Describe 'Get-GateDashboardFailure — klassifisering fra melding og HTTP-status' {
    It '403 er Denied, også uten gjenkjennelig tekst' {
        InModuleScope EntraGate {
            $f = Get-GateDashboardFailure -Message 'nope' -StatusCode 403
            $f.Status | Should -Be 'Denied'
            $f.Reason | Should -Be 'nope'
        }
    }
    It 'Authorization_RequestDenied i meldingen er Denied selv uten statuskode' {
        InModuleScope EntraGate {
            (Get-GateDashboardFailure -Message '[Authorization_RequestDenied] Insufficient privileges to complete the operation.').Status | Should -Be 'Denied'
        }
    }
    It 'Lisensmelding er NotLicensed — også når Graph pakker den i en 403 (Test-GateRiskLicenseError-regelen)' {
        InModuleScope EntraGate {
            $f = Get-GateDashboardFailure -Message "[Authorization_RequestDenied] The tenant doesn't have premium license" -StatusCode 403
            $f.Status | Should -Be 'NotLicensed'
            $f.Reason | Should -Match 'premium license'
        }
    }
    It '429 / "too many requests" er Throttled' {
        InModuleScope EntraGate {
            (Get-GateDashboardFailure -Message 'x' -StatusCode 429).Status           | Should -Be 'Throttled'
            (Get-GateDashboardFailure -Message 'Too many requests, retry later').Status | Should -Be 'Throttled'
        }
    }
    It 'Alt annet er Error med meldingen som årsak; tom melding får HTTP-koden' {
        InModuleScope EntraGate {
            $f = Get-GateDashboardFailure -Message "Service  unavailable`n(retry)" -StatusCode 503
            $f.Status | Should -Be 'Error'
            $f.Reason | Should -Be 'Service unavailable (retry)'
            (Get-GateDashboardFailure -Message '' -StatusCode 500).Reason | Should -Be 'HTTP 500'
        }
    }
}

Describe 'Resolve-GateDashboardError — fra ErrorRecord' {
    It 'Leser den egentlige Graph-årsaken ut av HTTP-dumpen, ikke "Response status code does not indicate success"' {
        InModuleScope EntraGate -Parameters @{ er = (New-FakeGraphError -Body $script:Dump403 -Message 'Response status code does not indicate success: Forbidden (Forbidden).') } {
            $f = Resolve-GateDashboardError -ErrorRecord $er
            $f.Status | Should -Be 'Denied'
            $f.Reason | Should -Be '[Authorization_RequestDenied] Insufficient privileges to complete the operation.'
        }
    }
    It 'HttpRequestException med StatusCode 429 er Throttled' {
        InModuleScope EntraGate -Parameters @{ er = (New-FakeGraphError -Message 'Response status code does not indicate success: TooManyRequests (Too Many Requests).' -StatusCode 429) } {
            (Resolve-GateDashboardError -ErrorRecord $er).Status | Should -Be 'Throttled'
        }
    }
    It 'TimeoutException er samlernes eget signal for "budsjettet tok slutt underveis" → Budget' {
        InModuleScope EntraGate {
            try { throw [System.TimeoutException]::new('time budget (stopped after 1 of 4 reviews)') }
            catch { $f = Resolve-GateDashboardError -ErrorRecord $_ }
            $f.Status | Should -Be 'Budget'
            $f.Reason | Should -Be 'time budget (stopped after 1 of 4 reviews)'
        }
    }
    It 'En vanlig exception er Error med sin egen melding' {
        InModuleScope EntraGate {
            try { throw 'Could not resolve current user: boom' } catch { $f = Resolve-GateDashboardError -ErrorRecord $_ }
            $f.Status | Should -Be 'Error'
            $f.Reason | Should -Match 'boom'
        }
    }
    It 'Get-GateGraphErrorStatusCode finner koden i exception, i dumpen eller i meldingsnavnet — ellers 0' {
        InModuleScope EntraGate -Parameters @{
            fromEx   = (New-FakeGraphError -StatusCode 403)
            fromDump = (New-FakeGraphError -Body $script:Dump403)
            fromName = (New-FakeGraphError -Message 'Response status code does not indicate success: TooManyRequests (Too Many Requests).')
            none     = (New-FakeGraphError -Message 'boom')
        } {
            Get-GateGraphErrorStatusCode $fromEx   | Should -Be 403
            Get-GateGraphErrorStatusCode $fromDump | Should -Be 403
            Get-GateGraphErrorStatusCode $fromName | Should -Be 429
            Get-GateGraphErrorStatusCode $none     | Should -Be 0
        }
    }
}

Describe 'Invoke-GateDashboardSection — kjøreren' {
    BeforeEach { InModuleScope EntraGate { Mock Write-Cyber { } } }

    It 'Passert deadline gir Budget "time budget" uten å starte samleren' {
        InModuleScope EntraGate {
            Mock Get-GateDashboardCaCounts { @{ Enabled = 1 } }
            $s = Invoke-GateDashboardSection -Name Ca -Deadline ([datetime]::Now.AddSeconds(-1))
            $s.Status | Should -Be 'Budget'
            $s.Reason | Should -Be 'time budget'
            $null -eq $s.Value | Should -BeTrue
            Should -Invoke Get-GateDashboardCaCounts -Exactly -Times 0
        }
    }
    It 'En samler som kaster 403 blir Denied med Graph-årsaken, og tar ikke ned noe' {
        InModuleScope EntraGate -Parameters @{ er = (New-FakeGraphError -Body $script:Dump403 -StatusCode 403) } {
            Mock Get-GateDashboardCaCounts { throw $er }
            $s = Invoke-GateDashboardSection -Name Ca
            $s.Status | Should -Be 'Denied'
            $s.Reason | Should -Match 'Insufficient privileges'
            $null -eq $s.Value | Should -BeTrue
        }
    }
    It 'En samler som lykkes gir Ok med normalisert Value, ElapsedMs og CollectedAt' {
        InModuleScope EntraGate {
            Mock Get-GateDashboardRiskCounts { @{ Total = 2; High = 1; Extra = 'dropped' } }
            $s = Invoke-GateDashboardSection -Name Risk
            $s.Status       | Should -Be 'Ok'
            $s.Value.Total  | Should -Be 2
            $s.Value.High   | Should -Be 1
            $s.ElapsedMs    | Should -BeGreaterOrEqual 0
            $s.CollectedAt  | Should -BeOfType ([datetimeoffset])
            Should -Invoke Write-Cyber -Exactly -Times 1 -ParameterFilter { $Text -match 'Loading risky users' }
        }
    }
}

Describe 'Get-GateDashboard — rekkefølge, budsjett og delmengder' {
    BeforeEach {
        InModuleScope EntraGate {
            Mock Write-Cyber { }
            $script:order = @()
            Mock Get-GateDashboardPimCounts        { $script:order += 'Pim';        @{ Eligible = 5; Active = 0 } }
            Mock Get-GateDashboardCaCounts         { $script:order += 'Ca';         @{ Enabled = 3; ReportOnly = 0; Disabled = 1; Total = 4 } }
            Mock Get-GateDashboardRiskCounts       { $script:order += 'Risk';       @{ Total = 0; High = 0 } }
            Mock Get-GateDashboardReviewCounts     { $script:order += 'Reviews';    @{ Pending = 0; Deadline = $null } }
            Mock Get-GateDashboardBreakGlassCounts { $script:order += 'BreakGlass'; @{ Total = 2; Healthy = 2; Issues = 0; Expected = 2; GroupFound = $true } }
            Mock Get-GateDashboardSecretCounts     { $script:order += 'Secrets';    @{ Expired = 0; Expiring = 0; WindowDays = 30 } }
        }
    }

    It 'Samler billige tellere først og app-credentials sist, og alle blir Ok' {
        InModuleScope EntraGate -Parameters @{ tid = $script:Tid } {
            $st = Get-GateDashboard -PrincipalId 'me' -TenantId $tid -BudgetSeconds 25
            $script:order | Should -Be @('Pim', 'Ca', 'Risk', 'Reviews', 'BreakGlass', 'Secrets')
            @($st.Sections.Values | ForEach-Object Status | Sort-Object -Unique) | Should -Be @('Ok')
            $st.CollectedAt | Should -BeOfType ([datetimeoffset])
            $st.ElapsedMs   | Should -BeGreaterOrEqual 0
            $st.TenantId    | Should -Be $tid
        }
    }
    It 'Sender tenantens innstillinger videre til samlerne' {
        InModuleScope EntraGate {
            Get-GateDashboard -PrincipalId 'me' -BreakGlassGroupName 'CA90-Exclude' -BreakGlassPrefix 'brk' -BreakGlassCount 3 -SecretWindowDays 45 | Out-Null
            Should -Invoke Get-GateDashboardPimCounts        -Exactly -Times 1 -ParameterFilter { $PrincipalId -eq 'me' }
            Should -Invoke Get-GateDashboardBreakGlassCounts -Exactly -Times 1 -ParameterFilter { $GroupName -eq 'CA90-Exclude' -and $Prefix -eq 'brk' -and $Expected -eq 3 }
            Should -Invoke Get-GateDashboardSecretCounts     -Exactly -Times 1 -ParameterFilter { $WindowDays -eq 45 }
        }
    }
    It 'Et budsjett som tar slutt koster de seksjonene som ikke er nådd — merket Budget, aldri 0' {
        InModuleScope EntraGate {
            Mock Get-GateDashboardPimCounts { $script:order += 'Pim'; Start-Sleep -Milliseconds 1300; @{ Eligible = 5; Active = 1 } }
            $st = Get-GateDashboard -PrincipalId 'me' -BudgetSeconds 1
            $st.Sections.Pim.Status | Should -Be 'Ok'
            foreach ($n in 'Ca', 'Risk', 'Reviews', 'BreakGlass', 'Secrets') {
                $st.Sections[$n].Status | Should -Be 'Budget' -Because "$n ble ikke nådd"
                $st.Sections[$n].Reason | Should -Be 'time budget'
                $null -eq $st.Sections[$n].Value | Should -BeTrue
            }
            Should -Invoke Get-GateDashboardCaCounts -Exactly -Times 0
            Should -Invoke Get-GateDashboardSecretCounts -Exactly -Times 0
        }
    }
    It '-IncludeReviews:$false hopper over reviews som Skipped med årsak, og samler resten' {
        InModuleScope EntraGate {
            $st = Get-GateDashboard -PrincipalId 'me' -IncludeReviews $false
            $st.Sections.Reviews.Status | Should -Be 'Skipped'
            $st.Sections.Reviews.Reason | Should -Match 'includeReviews'
            $script:order | Should -Be @('Pim', 'Ca', 'Risk', 'BreakGlass', 'Secrets')
        }
    }
    It '-Section Pim samler bare PIM; resten forblir Skipped "not collected"' {
        InModuleScope EntraGate {
            $st = Get-GateDashboard -PrincipalId 'me' -Section Pim
            $script:order | Should -Be @('Pim')
            $st.Sections.Pim.Status     | Should -Be 'Ok'
            $st.Sections.Secrets.Status | Should -Be 'Skipped'
            $st.Sections.Secrets.Reason | Should -Be 'not collected'
        }
    }
}

Describe 'Get-GateDashboardPimCounts — aktive roller og nærmeste utløp' {
    BeforeEach {
        InModuleScope EntraGate {
            $script:end47  = [datetimeoffset]::Now.AddMinutes(47)
            $script:end120 = [datetimeoffset]::Now.AddMinutes(120)
            $script:active = @(
                [pscustomobject]@{ id = 'a1'; roleDefinitionId = 'guid-permanent'; endDateTime = $null }
                [pscustomobject]@{ id = 'a2'; roleDefinitionId = 'guid-ga';        endDateTime = $script:end47.ToString('o') }
                [pscustomobject]@{ id = 'a3'; roleDefinitionId = 'guid-other';     endDateTime = $script:end120.ToString('o') }
            )
            Mock Invoke-GateGraphGet {
                if ($Uri -match 'roleEligibilityScheduleInstances') { return @([pscustomobject]@{ id = 'e1' }, [pscustomobject]@{ id = 'e2' }, [pscustomobject]@{ id = 'e3' }) }
                if ($Uri -match 'roleAssignmentScheduleInstances')  { return $script:active }
                if ($Uri -match 'roleDefinitions/guid-ga')          { return [pscustomobject]@{ id = 'guid-ga'; displayName = 'Global Administrator' } }
                throw "unexpected uri $Uri"
            }
        }
    }

    It 'Teller eligible og active, finner rollen som utløper først, og slår opp navnet med ett ekstra kall' {
        InModuleScope EntraGate {
            $c = Get-GateDashboardPimCounts -PrincipalId 'me'
            $c.Eligible    | Should -Be 3
            $c.Active      | Should -Be 3
            $c.SoonestRole | Should -Be 'Global Administrator'
            [math]::Abs(($c.SoonestEnd - $script:end47).TotalSeconds) | Should -BeLessThan 1
            Should -Invoke Invoke-GateGraphGet -Exactly -Times 1 -ParameterFilter { $Uri -match 'roleDefinitions/' }
            Should -Invoke Invoke-GateGraphGet -Exactly -Times 1 -ParameterFilter { $Uri -match 'roleAssignmentScheduleInstances' -and $Uri -match 'endDateTime' -and $Uri -match 'roleDefinitionId' }
        }
    }
    It 'Uten aktive roller slås ingen navn opp' {
        InModuleScope EntraGate {
            $script:active = @()
            $c = Get-GateDashboardPimCounts -PrincipalId 'me'
            $c.Active | Should -Be 0
            $null -eq $c.SoonestEnd  | Should -BeTrue
            $null -eq $c.SoonestRole | Should -BeTrue
            Should -Invoke Invoke-GateGraphGet -Exactly -Times 0 -ParameterFilter { $Uri -match 'roleDefinitions/' }
        }
    }
    It 'Bare permanente tildelinger: aktiv, men ingen "ends in"' {
        InModuleScope EntraGate {
            $script:active = @([pscustomobject]@{ id = 'a1'; roleDefinitionId = 'guid-permanent'; endDateTime = $null })
            $c = Get-GateDashboardPimCounts -PrincipalId 'me'
            $c.Active | Should -Be 1
            $null -eq $c.SoonestEnd | Should -BeTrue
            Should -Invoke Invoke-GateGraphGet -Exactly -Times 0 -ParameterFilter { $Uri -match 'roleDefinitions/' }
        }
    }
    It 'Feiler navneoppslaget, vises rolle-id-en — seksjonen feiler ikke' {
        InModuleScope EntraGate {
            Mock Invoke-GateGraphGet {
                if ($Uri -match 'roleEligibilityScheduleInstances') { return @() }
                if ($Uri -match 'roleAssignmentScheduleInstances')  { return $script:active }
                throw 'Response status code does not indicate success: Forbidden (Forbidden).'
            }
            $c = Get-GateDashboardPimCounts -PrincipalId 'me'
            $c.SoonestRole | Should -Be 'guid-ga'
        }
    }
    It 'Get-GateDashboardSoonestEnd ignorerer uparserbare datoer' {
        InModuleScope EntraGate {
            $s = Get-GateDashboardSoonestEnd -Instances @(
                [pscustomobject]@{ roleDefinitionId = 'bad';  endDateTime = 'not a date' }
                [pscustomobject]@{ roleDefinitionId = 'good'; endDateTime = '2026-10-21T12:00:00Z' }
            )
            $s.RoleDefinitionId | Should -Be 'good'
        }
    }
}

Describe 'Get-GateDashboardReviewCounts — bundet av budsjettet midt i gjennomgangen' {
    BeforeEach {
        InModuleScope EntraGate {
            Mock Invoke-GateGraphGet {
                if ($Uri -match 'filterByCurrentUser') { return @([pscustomobject]@{ id = 'd1' }, [pscustomobject]@{ id = 'd2' }) }
                if ($Uri -match '/instances')          { return @([pscustomobject]@{ id = 'i1'; endDateTime = '2026-10-24T10:00:00Z' }) }
                throw "unexpected uri $Uri"
            }
            Mock Invoke-MgGraphRequest { [pscustomobject]@{ '@odata.count' = 2; value = @() } }
        }
    }
    It 'Summerer NotReviewed-avgjørelser og tar den nærmeste fristen' {
        InModuleScope EntraGate {
            $r = Get-GateDashboardReviewCounts
            $r.Pending  | Should -Be 4
            $r.Deadline | Should -BeOfType ([datetimeoffset])
            $r.Deadline.UtcDateTime.Day | Should -Be 24
        }
    }
    It 'Passert deadline underveis kaster TimeoutException — en halvveis telling er ingen telling' {
        InModuleScope EntraGate {
            $err = $null
            try { Get-GateDashboardReviewCounts -Deadline ([datetime]::Now.AddSeconds(-1)) } catch { $err = $_ }
            $err.Exception | Should -BeOfType ([System.TimeoutException])
            $err.Exception.Message | Should -Match 'time budget \(stopped after 0 of 2 reviews\)'
        }
    }
}

Describe 'Format-GateTimeLeft' {
    It 'Formaterer minutter, timer og dager' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            Format-GateTimeLeft -End $now.AddMinutes(47)  -Now $now | Should -Be '47 min'
            Format-GateTimeLeft -End $now.AddMinutes(135) -Now $now | Should -Be '2 h 15 min'
            Format-GateTimeLeft -End $now.AddHours(3)     -Now $now | Should -Be '3 h'
            Format-GateTimeLeft -End $now.AddHours(76)    -Now $now | Should -Be '3 d 4 h'
            Format-GateTimeLeft -End $now.AddSeconds(20)  -Now $now | Should -Be 'less than a minute'
            Format-GateTimeLeft -End $now.AddSeconds(-20) -Now $now | Should -Be 'ended'
        }
    }
}

Describe 'Get-GateDashboardLines — gruppert etter alvorlighet, ærlig om det som mangler' {
    BeforeAll {
        # Hjelpere som bygger tilstander inne i modulen. Strippet for ANSI ved sammenligning.
        function Get-Plain { param($Text) $Text -replace "`e\[[0-9;]*m", '' }
    }
    BeforeEach {
        InModuleScope EntraGate -Parameters @{ tid = $script:Tid; now = $script:Now } {
            $script:st = New-GateDashboardState -TenantId $tid -BudgetSeconds 25
            $script:st.CollectedAt = $now
            $script:st.Sections.Pim        = New-GateDashboardSection -Name Pim        -Status Ok -CollectedAt $now -Value @{ Eligible = 5; Active = 2; SoonestEnd = $now.AddMinutes(47); SoonestRole = 'Global Administrator' }
            $script:st.Sections.Ca         = New-GateDashboardSection -Name Ca         -Status Denied -CollectedAt $now -Reason '[Authorization_RequestDenied] Insufficient privileges to complete the operation.'
            $script:st.Sections.Risk       = New-GateDashboardSection -Name Risk       -Status Ok -CollectedAt $now -Value @{ Total = 2; High = 1 }
            $script:st.Sections.Reviews    = New-GateDashboardSection -Name Reviews    -Status Ok -CollectedAt $now -Value @{ Pending = 1; Deadline = $now.AddDays(3) }
            $script:st.Sections.BreakGlass = New-GateDashboardSection -Name BreakGlass -Status Ok -CollectedAt $now -Value @{ Total = 2; Healthy = 2; Issues = 0; Expected = 2; GroupFound = $true }
            $script:st.Sections.Secrets    = New-GateDashboardSection -Name Secrets    -Status Ok -CollectedAt $now -Value @{ Expired = 137; Expiring = 4; WindowDays = 30 }
        }
    }

    It 'Rekkefølge: rødt før gult i "Needs attention", så Healthy, så Not assessed' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            $lines = Get-GateDashboardLines -State $script:st -Now $now
            @($lines | ForEach-Object Severity) | Should -Be @('Attention', 'Attention', 'Attention', 'Healthy', 'Healthy', 'NotAssessed')
            @($lines | ForEach-Object Name)     | Should -Be @('Risk', 'Reviews', 'Secrets', 'Pim', 'BreakGlass', 'Ca')
            $lines[0].Rank | Should -Be 0
            $lines[1].Rank | Should -Be 1
        }
    }
    It 'PIM-linjen med aktive roller viser antallet og når den første utløper' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            $pim = (Get-GateDashboardLines -State $script:st -Now $now | Where-Object Name -eq 'Pim').Text -replace "`e\[[0-9;]*m", ''
            $pim | Should -Match '2 PIM roles active · Global Administrator ends in 47 min'
            $pim | Should -Match '5 eligible'
        }
    }
    It 'En seksjon som ikke er Ok havner under Not assessed med den faktiske årsaken — aldri som 0' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            $ca = (Get-GateDashboardLines -State $script:st -Now $now | Where-Object Name -eq 'Ca').Text -replace "`e\[[0-9;]*m", ''
            $ca | Should -Match 'CA policies: access denied — \[Authorization_RequestDenied\] Insufficient privileges'
            $ca | Should -Match '\(needs Policy\.Read\.All\)'
            $ca | Should -Not -Match '\b0 CA policies'

            $script:st.Sections.Risk    = New-GateDashboardSection -Name Risk -Status NotLicensed -Reason "The tenant doesn't have premium license"
            $script:st.Sections.Secrets = New-GateDashboardSection -Name Secrets -Status Budget -Reason 'time budget'
            $script:st.Sections.Reviews = New-GateDashboardSection -Name Reviews -Status Throttled -Reason 'Too many requests'
            $lines = Get-GateDashboardLines -State $script:st -Now $now
            $plain = @($lines | ForEach-Object { $_.Text -replace "`e\[[0-9;]*m", '' })
            ($plain | Where-Object { $_ -match 'Risky users' })     | Should -Match 'not licensed — The tenant doesn''t have premium license'
            ($plain | Where-Object { $_ -match 'App credentials' }) | Should -Match 'not collected — time budget · D to retry'
            ($plain | Where-Object { $_ -match 'Access reviews' })  | Should -Match 'throttled — Too many requests · D to retry'
            @($lines | Where-Object Severity -eq 'NotAssessed').Count | Should -Be 4
            # Ingen "not assessed"-linje må se ut som en telling
            foreach ($p in ($plain | Where-Object { $_ -match '^· ' })) { $p | Should -Not -Match '^· [A-Za-z -]+: \d' }
        }
    }
    It 'Lange årsaker kuttes til én linje' {
        InModuleScope EntraGate {
            $t = Format-GateDashboardReason -Reason ("x" * 300 + "`n  y") -Max 120
            $t.Length | Should -Be 120
            $t        | Should -Match '…$'
        }
    }
    It 'Varsel-linjene bærer menyhintet, og de friske linjene gjør det ikke' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            $lines = Get-GateDashboardLines -State $script:st -Now $now
            foreach ($l in ($lines | Where-Object Severity -eq 'Attention')) { ($l.Text -replace "`e\[[0-9;]*m", '') | Should -Match '· menu [1-9]$' }
            foreach ($l in ($lines | Where-Object Severity -eq 'Healthy'))   { ($l.Text -replace "`e\[[0-9;]*m", '') | Should -Not -Match 'menu' }
        }
    }
    It 'Break-glass: for få kontoer er rødt selv når de som finnes er friske; ingen funnet er gult' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            $script:st.Sections.BreakGlass = New-GateDashboardSection -Name BreakGlass -Status Ok -Value @{ Total = 1; Healthy = 1; Issues = 0; Expected = 2; GroupFound = $true }
            $bg = Get-GateDashboardLines -State $script:st -Now $now | Where-Object Name -eq 'BreakGlass'
            $bg.Rank | Should -Be 0
            ($bg.Text -replace "`e\[[0-9;]*m", '') | Should -Match 'only 1 of 2 expected accounts found'
            $script:st.Sections.BreakGlass = New-GateDashboardSection -Name BreakGlass -Status Ok -Value @{ Total = 0; Healthy = 0; Issues = 0; Expected = 2; GroupFound = $false }
            (Get-GateDashboardLines -State $script:st -Now $now | Where-Object Name -eq 'BreakGlass').Rank | Should -Be 1
        }
    }
    It 'Overskriften teller gruppene og sier når tallene er fra' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            $lines = Get-GateDashboardLines -State $script:st -Now $now
            $h = (Format-GateDashboardHeadline -Lines $lines -AsOf $script:st.CollectedAt -Now $now) -replace "`e\[[0-9;]*m", ''
            $h | Should -Be '3 need attention · 2 healthy · 1 not assessed · as of 14:02'
            $one = @($lines | Where-Object Name -in 'Risk', 'Pim')
            $h1 = (Format-GateDashboardHeadline -Lines $one -AsOf $now.AddDays(-7).AddHours(-5) -Cached -Now $now) -replace "`e\[[0-9;]*m", ''
            $h1 | Should -Be '1 needs attention · 1 healthy · 0 not assessed · as of 14 Oct 09:02 · cached, refreshing…'
        }
    }
    It 'Show-GateDashboard skriver overskrift, gruppetitler og budsjett-tipset' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            $script:st.Sections.Secrets = New-GateDashboardSection -Name Secrets -Status Budget -Reason 'time budget'
            $out = @(Show-GateDashboard -State $script:st -Now $now 6>&1 | ForEach-Object { "$_" -replace "`e\[[0-9;]*m", '' })
            ($out -join "`n") | Should -Match 'need attention · 2 healthy · 2 not assessed'
            $out | Should -Contain '  Needs attention'
            $out | Should -Contain '  Healthy'
            $out | Should -Contain '  Not assessed'
            ($out | Where-Object { $_ -match 'dashboardBudgetSeconds' }) | Should -Not -BeNullOrEmpty
        }
    }
}

Describe 'Delta — hva som har endret seg siden forrige snapshot' {
    BeforeEach {
        InModuleScope EntraGate -Parameters @{ tid = $script:Tid; now = $script:Now } {
            $script:cur = New-GateDashboardState -TenantId $tid; $script:cur.CollectedAt = $now
            $script:cur.Sections.Secrets = New-GateDashboardSection -Name Secrets -Status Ok -Value @{ Expired = 137; Expiring = 4; WindowDays = 30 }
            $script:cur.Sections.Risk    = New-GateDashboardSection -Name Risk    -Status Ok -Value @{ Total = 2; High = 2 }
            $script:cur.Sections.Pim     = New-GateDashboardSection -Name Pim     -Status Ok -Value @{ Eligible = 5; Active = 2 }
            $script:prev = New-GateDashboardState -TenantId $tid; $script:prev.CollectedAt = $now.AddDays(-7)
            $script:prev.Sections.Secrets = New-GateDashboardSection -Name Secrets -Status Ok -Value @{ Expired = 134; Expiring = 5; WindowDays = 30 }
            $script:prev.Sections.Risk    = New-GateDashboardSection -Name Risk    -Status Denied -Reason 'x'
            $script:prev.Sections.Pim     = New-GateDashboardSection -Name Pim     -Status Ok -Value @{ Eligible = 5; Active = 0 }
        }
    }
    It 'Finner endrede tellere der begge er Ok; en seksjon uten baseline får ingen delta; Active teller ikke' {
        InModuleScope EntraGate {
            $d = Get-GateDashboardDelta -Current $script:cur -Previous $script:prev
            @($d.Keys | Sort-Object) | Should -Be @('Secrets.Expired', 'Secrets.Expiring')
            $d['Secrets.Expired'].Delta  | Should -Be 3
            $d['Secrets.Expiring'].Delta | Should -Be -1
            $d['Secrets.Expired'].Since  | Should -Be $script:prev.CollectedAt
            (Get-GateDashboardDelta -Current $script:cur -Previous $null).Count | Should -Be 0
        }
    }
    It 'Delta-teksten: "+3 since 14 Oct", "-2 since 09:15" samme dag, tom for 0, med år når det er et annet' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            Format-GateDashboardDelta -Delta 3  -Since $now.AddDays(-7)   -Now $now | Should -Be '+3 since 14 Oct'
            Format-GateDashboardDelta -Delta -2 -Since $now.AddHours(-5)  -Now $now | Should -Be '-2 since 09:02'
            Format-GateDashboardDelta -Delta 0  -Since $now.AddDays(-7)   -Now $now | Should -Be ''
            Format-GateDashboardDelta -Delta 1  -Since $now.AddYears(-1)  -Now $now | Should -Be '+1 since 21 Oct 2025'
        }
    }
    It 'Linjen viser deltaet ved telleren som endret seg' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            $sec = (Get-GateDashboardLines -State $script:cur -Previous $script:prev -Now $now | Where-Object Name -eq 'Secrets').Text -replace "`e\[[0-9;]*m", ''
            $sec | Should -Match '137 expired \(\+3 since 14 Oct\), 4 expiring \(-1 since 14 Oct\)'
            $risk = (Get-GateDashboardLines -State $script:cur -Previous $script:prev -Now $now | Where-Object Name -eq 'Risk').Text
            $risk | Should -Not -Match 'since'
        }
    }
}

Describe 'Snapshot — ~/.entragate/dashboard/<tenant>.json, best-effort' {
    BeforeEach {
        $script:dir = New-TempDir
        InModuleScope EntraGate {
            $script:GateDashboardSnapshotWarned = $false
            $script:cyber = @()
            Mock Write-Cyber { $script:cyber += [pscustomobject]@{ Text = $Text; Tag = $Tag } }
        }
    }
    AfterEach { if (Test-Path -LiteralPath $script:dir) { Remove-Item -LiteralPath $script:dir -Recurse -Force } }

    It 'Stien er <dir>/<tenantGuid>.json, og ENTRAGATE_DASHBOARD overstyrer katalogen' {
        InModuleScope EntraGate -Parameters @{ tid = $script:Tid; dir = $script:dir } {
            Get-GateDashboardSnapshotPath -TenantId $tid.ToUpper() -Directory $dir | Should -Be (Join-Path $dir "$tid.json")
            { Get-GateDashboardSnapshotPath -TenantId 'contoso.onmicrosoft.com' -Directory $dir } | Should -Throw '*tenant GUID*'
            $old = $env:ENTRAGATE_DASHBOARD
            try {
                $env:ENTRAGATE_DASHBOARD = $dir
                Get-GateDashboardStoreDirectory | Should -Be $dir
                $env:ENTRAGATE_DASHBOARD = $null
                Get-GateDashboardStoreDirectory | Should -Be (Join-Path $HOME '.entragate/dashboard')
            } finally { $env:ENTRAGATE_DASHBOARD = $old }
        }
    }
    It 'Rundtur: statuser, verdier, årsaker og tidspunkter overlever JSON — og deltaet mot seg selv er tomt' {
        InModuleScope EntraGate -Parameters @{ tid = $script:Tid; dir = $script:dir; now = $script:Now } {
            $st = New-GateDashboardState -TenantId $tid -BudgetSeconds 25
            $st.CollectedAt = $now; $st.ElapsedMs = 4210
            $st.Sections.Pim     = New-GateDashboardSection -Name Pim     -Status Ok -CollectedAt $now -ElapsedMs 812 -Value @{ Eligible = 5; Active = 2; SoonestEnd = $now.AddMinutes(47); SoonestRole = 'Global Administrator' }
            $st.Sections.Ca      = New-GateDashboardSection -Name Ca      -Status Budget -CollectedAt $now -Reason 'time budget'
            $st.Sections.Risk    = New-GateDashboardSection -Name Risk    -Status Denied -CollectedAt $now -Reason '[Authorization_RequestDenied] Insufficient privileges to complete the operation.'
            $st.Sections.Secrets = New-GateDashboardSection -Name Secrets -Status Ok -CollectedAt $now -Value @{ Expired = 137; Expiring = 4; WindowDays = 30 }

            Save-GateDashboardSnapshot -State $st -Directory $dir | Should -BeTrue
            $back = Import-GateDashboardSnapshot -TenantId $tid -Directory $dir
            $back | Should -Not -BeNullOrEmpty
            $back.TenantId      | Should -Be $tid
            $back.BudgetSeconds | Should -Be 25
            $back.ElapsedMs     | Should -Be 4210
            $back.CollectedAt   | Should -BeOfType ([datetimeoffset])
            ($back.CollectedAt - $now).TotalSeconds | Should -Be 0
            $back.Sections.Pim.Status            | Should -Be 'Ok'
            $back.Sections.Pim.ElapsedMs         | Should -Be 812
            $back.Sections.Pim.Value.Active      | Should -Be 2
            $back.Sections.Pim.Value.SoonestRole | Should -Be 'Global Administrator'
            ($back.Sections.Pim.Value.SoonestEnd - $now.AddMinutes(47)).TotalSeconds | Should -Be 0
            $back.Sections.Ca.Status             | Should -Be 'Budget'
            $back.Sections.Ca.Reason             | Should -Be 'time budget'
            $null -eq $back.Sections.Ca.Value    | Should -BeTrue
            $back.Sections.Risk.Reason           | Should -Match 'Insufficient privileges'
            $back.Sections.Reviews.Status        | Should -Be 'Skipped'
            (Get-GateDashboardDelta -Current $st -Previous $back).Count | Should -Be 0
            $script:cyber.Count | Should -Be 0
        }
    }
    It 'Filen holder bare tellinger, tidspunkter, statusord og årsaker — ingen UPN-er, ingen ukjente nøkler' {
        InModuleScope EntraGate -Parameters @{ tid = $script:Tid; dir = $script:dir; now = $script:Now } {
            $st = New-GateDashboardState -TenantId $tid; $st.CollectedAt = $now
            $st.Sections.BreakGlass = New-GateDashboardSection -Name BreakGlass -Status Ok -CollectedAt $now `
                                        -Value @{ Total = 2; Healthy = 2; Issues = 0; Expected = 2; GroupFound = $true; Upn = 'brkglss-1@contoso.com'; Accounts = @(@{ Upn = 'x' }) }
            Save-GateDashboardSnapshot -State $st -Directory $dir | Out-Null
            $raw = Get-Content -LiteralPath (Join-Path $dir "$tid.json") -Raw
            $raw | Should -Not -Match 'contoso'
            $raw | Should -Not -Match '(?i)upn|accounts'
            $doc = $raw | ConvertFrom-Json
            @($doc.sections.breakGlass.value.PSObject.Properties.Name) | Should -Be @('total', 'healthy', 'issues', 'expected', 'groupFound')
            @($doc.PSObject.Properties.Name) | Should -Be @('version', 'tenantId', 'collectedAt', 'budgetSeconds', 'elapsedMs', 'sections')
        }
    }
    It 'Mangler filen, er svaret $null uten advarsel' {
        InModuleScope EntraGate -Parameters @{ tid = $script:Tid; dir = $script:dir } {
            $null -eq (Import-GateDashboardSnapshot -TenantId $tid -Directory $dir) | Should -BeTrue
            $script:cyber.Count | Should -Be 0
        }
    }
    It 'En ødelagt fil gir $null og én advarsel — ikke to, ikke en feil' {
        InModuleScope EntraGate -Parameters @{ tid = $script:Tid; dir = $script:dir } {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir "$tid.json") -Value '{ not json'
            $null -eq (Import-GateDashboardSnapshot -TenantId $tid -Directory $dir) | Should -BeTrue
            $null -eq (Import-GateDashboardSnapshot -TenantId $tid -Directory $dir) | Should -BeTrue
            @($script:cyber | Where-Object Tag -eq 'WARN').Count | Should -Be 1
            $script:cyber[0].Text | Should -Match 'unreadable dashboard snapshot'
        }
    }
    It 'Et snapshot for en annen tenant, en annen versjon eller uten tidspunkt avvises' {
        InModuleScope EntraGate -Parameters @{ tid = $script:Tid; dir = $script:dir; now = $script:Now } {
            $other = '5633285f-092f-4734-a031-449f0e1030ad'
            $st = New-GateDashboardState -TenantId $other; $st.CollectedAt = $now
            Save-GateDashboardSnapshot -State $st -Directory $dir | Should -BeTrue
            $doc = Get-Content -LiteralPath (Join-Path $dir "$other.json") -Raw | ConvertFrom-Json
            $null -eq (ConvertFrom-GateDashboardSnapshot -Document $doc -TenantId $tid) | Should -BeTrue
            (ConvertFrom-GateDashboardSnapshot -Document $doc -TenantId $other).TenantId | Should -Be $other
            $doc.version = 2
            $null -eq (ConvertFrom-GateDashboardSnapshot -Document $doc -TenantId $other) | Should -BeTrue
            $doc.version = 1; $doc.collectedAt = $null
            $null -eq (ConvertFrom-GateDashboardSnapshot -Document $doc -TenantId $other) | Should -BeTrue
        }
    }
    It 'En seksjon med ukjent statusord i filen blir Skipped, resten leses' {
        InModuleScope EntraGate -Parameters @{ tid = $script:Tid; dir = $script:dir; now = $script:Now } {
            $st = New-GateDashboardState -TenantId $tid; $st.CollectedAt = $now
            $st.Sections.Risk = New-GateDashboardSection -Name Risk -Status Ok -CollectedAt $now -Value @{ Total = 1; High = 0 }
            $doc = ConvertTo-GateDashboardSnapshot -State $st
            $doc.sections.pim.status = 'Partial'
            $back = ConvertFrom-GateDashboardSnapshot -Document ($doc | ConvertTo-Json -Depth 6 | ConvertFrom-Json) -TenantId $tid
            $back.Sections.Pim.Status  | Should -Be 'Skipped'
            $back.Sections.Risk.Status | Should -Be 'Ok'
            $back.Sections.Risk.Value.Total | Should -Be 1
        }
    }
    It 'Kan ikke skrive: $false og én advarsel, aldri en feil; uten tidspunkt eller GUID skrives ingenting' {
        InModuleScope EntraGate -Parameters @{ tid = $script:Tid; dir = $script:dir; now = $script:Now } {
            $st = New-GateDashboardState -TenantId $tid; $st.CollectedAt = $now
            New-Item -ItemType File -Path $dir -Force | Out-Null      # en FIL der katalogen skulle vært
            Save-GateDashboardSnapshot -State $st -Directory $dir | Should -BeFalse
            @($script:cyber | Where-Object { $_.Tag -eq 'WARN' -and $_.Text -match 'Could not save' }).Count | Should -Be 1

            $fresh = New-GateDashboardState -TenantId $tid              # ingen CollectedAt
            Save-GateDashboardSnapshot -State $fresh -Directory (Join-Path $dir 'x') | Should -BeFalse
            $noTid = New-GateDashboardState -TenantId ''; $noTid.CollectedAt = $now
            Save-GateDashboardSnapshot -State $noTid -Directory (Join-Path $dir 'x') | Should -BeFalse
            $null -eq (Import-GateDashboardSnapshot -TenantId 'contoso.onmicrosoft.com' -Directory $dir) | Should -BeTrue
        }
    }
}
