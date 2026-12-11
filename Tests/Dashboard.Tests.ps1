# Dashboard-seksjonene er status-konvolutter (Ok / Denied / NotLicensed / Budget / Throttled /
# Error / Skipped) med Value = $null for alt som ikke er Ok — "kunne ikke lese" må aldri bli 0.
# Årsaken utledes fra feilen (Get-GateGraphErrorMessage + HTTP-status), aldri hardkodet per
# linje: på en kundetenant (2026-10-21) sa risk-linjen "needs Entra P2 + IdentityRiskyUser"
# mens den egentlige årsaken var tidsbudsjettet. Ingen test her snakker med Graph.

BeforeAll {
    Import-Module "$PSScriptRoot/../EntraGate.psd1" -Force -ErrorAction Stop
    $script:Tid = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'
    # Fast "nå" så tidstekster ("as of 14:02", "since 14 Oct") er deterministiske.
    $script:Now = [datetimeoffset]::new(2026, 10, 21, 14, 2, 0, [timespan]::FromHours(2))
    # $script:Now er et fast tidspunkt (12:02Z), som nedtellingstestene regner mot. Tidstekstene
    # ("as of 14:02", "since 09:02") vises derimot i lokal tid, så de testene trenger klokkeslett
    # som er 14:02 og 09:02 *lokalt* på maskinen som kjører suiten. Ellers står det 12:02 på en
    # UTC-runner (CI var rød på det, 2026-10-21) og en annen dato i NZ eller på Hawaii.
    $script:LocalNow     = [datetimeoffset]::new([datetime]::new(2026, 10, 21, 14, 2, 0, [DateTimeKind]::Local))
    $script:LocalWeekAgo = [datetimeoffset]::new([datetime]::new(2026, 10, 14, 9, 2, 0, [DateTimeKind]::Local))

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
    It 'ActiveRoles normaliseres til Role/EndDateTime/Scope per element; principal-id og UPN faller bort; tom liste, aldri $null' {
        InModuleScope EntraGate {
            $s = New-GateDashboardSection -Name Pim -Status Ok -Value @{ Eligible = 2; Active = 2; ActiveRoles = @(
                @{ Role = ' Global Administrator '; EndDateTime = '2026-10-21T12:47:00Z'; Scope = ''; PrincipalId = 'oid'; Upn = 'u@x' }
                [pscustomobject]@{ role = 'Global Reader'; endDateTime = $null; scope = '/administrativeUnits/au-1' }
            ) }
            $r = @($s.Value.ActiveRoles)
            $r.Count | Should -Be 2
            @($r[0].PSObject.Properties.Name) | Should -Be @('Role', 'EndDateTime', 'Scope')
            $r[0].Role  | Should -Be 'Global Administrator'
            $r[0].Scope | Should -Be '/'
            $r[0].EndDateTime | Should -BeOfType ([datetimeoffset])
            $r[1].Role  | Should -Be 'Global Reader'
            $null -eq $r[1].EndDateTime | Should -BeTrue
            $r[1].Scope | Should -Be '/administrativeUnits/au-1'
            $one = New-GateDashboardSection -Name Pim -Status Ok -Value @{ Eligible = 1; Active = 1; ActiveRoles = @(@{ Role = 'X'; EndDateTime = $null; Scope = '/' }) }
            @($one.Value.ActiveRoles).Count | Should -Be 1
            $one.Value.ActiveRoles -is [array] | Should -BeTrue
            $none = New-GateDashboardSection -Name Pim -Status Ok -Value @{ Eligible = 0; Active = 0 }
            $null -ne $none.Value.ActiveRoles | Should -BeTrue
            @($none.Value.ActiveRoles).Count | Should -Be 0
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
            $st = New-GateDashboardState -TenantId 'dddddddd-dddd-4ddd-8ddd-dddddddddddd' -BudgetSeconds 25
            @($st.Sections.Keys) | Should -Be @('Pim', 'Ca', 'Risk', 'Reviews', 'BreakGlass', 'Secrets')
            @($st.Sections.Values | ForEach-Object Status | Sort-Object -Unique) | Should -Be @('Skipped')
            $st.TenantId | Should -Be 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'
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

Describe 'Get-GateDashboardPimCounts — alle aktive roller med utløp; navn fra ett roleDefinitions-kall per sesjon' {
    BeforeEach {
        InModuleScope EntraGate {
            $script:GateSession.RoleNames = $null
            $script:end47  = [datetimeoffset]::Now.AddMinutes(47)
            $script:end120 = [datetimeoffset]::Now.AddMinutes(120)
            $script:active = @(
                [pscustomobject]@{ id = 'a1'; roleDefinitionId = 'guid-permanent-1234'; directoryScopeId = '/';                         endDateTime = $null }
                [pscustomobject]@{ id = 'a2'; roleDefinitionId = 'guid-ga';             directoryScopeId = '/';                         endDateTime = $script:end47.ToString('o') }
                [pscustomobject]@{ id = 'a3'; roleDefinitionId = 'guid-other';          directoryScopeId = '/administrativeUnits/au-1'; endDateTime = $script:end120.ToString('o') }
            )
            Mock Invoke-GateGraphGet {
                if ($Uri -match 'roleEligibilityScheduleInstances') { return @([pscustomobject]@{ id = 'e1' }, [pscustomobject]@{ id = 'e2' }, [pscustomobject]@{ id = 'e3' }) }
                if ($Uri -match 'roleAssignmentScheduleInstances')  { return $script:active }
                if ($Uri -match 'roleDefinitions\?')                { return @([pscustomobject]@{ id = 'guid-ga'; displayName = 'Global Administrator' }, [pscustomobject]@{ id = 'guid-other'; displayName = 'Security Reader' }) }
                throw "unexpected uri $Uri"
            }
        }
    }
    AfterAll { InModuleScope EntraGate { $script:GateSession.RoleNames = $null } }

    It 'Returnerer hver aktive rolle med navn, utløp og scope — sortert: først utløp først, permanente sist' {
        InModuleScope EntraGate {
            $c = Get-GateDashboardPimCounts -PrincipalId 'me'
            $c.Eligible | Should -Be 3
            $c.Active   | Should -Be 3
            @($c.ActiveRoles).Count | Should -Be 3
            @($c.ActiveRoles | ForEach-Object Role) | Should -Be @('Global Administrator', 'Security Reader', 'guid-per')
            [math]::Abs(($c.ActiveRoles[0].EndDateTime - $script:end47).TotalSeconds) | Should -BeLessThan 1
            $c.ActiveRoles[0].Scope | Should -Be '/'
            $c.ActiveRoles[1].Scope | Should -Be '/administrativeUnits/au-1'
            $null -eq $c.ActiveRoles[2].EndDateTime | Should -BeTrue
            $c.SoonestRole | Should -Be 'Global Administrator'
            [math]::Abs(($c.SoonestEnd - $script:end47).TotalSeconds) | Should -BeLessThan 1
            Should -Invoke Invoke-GateGraphGet -Exactly -Times 1 -ParameterFilter { $Uri -match 'roleDefinitions\?' }
            Should -Invoke Invoke-GateGraphGet -Exactly -Times 0 -ParameterFilter { $Uri -match 'roleDefinitions/' }   # aldri ett kall per rolle
            Should -Invoke Invoke-GateGraphGet -Exactly -Times 1 -ParameterFilter { $Uri -match 'roleAssignmentScheduleInstances' -and $Uri -match 'endDateTime' -and $Uri -match 'roleDefinitionId' }
        }
    }
    It 'Navnekartet hentes én gang per sesjon og gjenbrukes av neste samling' {
        InModuleScope EntraGate {
            Get-GateDashboardPimCounts -PrincipalId 'me' | Out-Null
            Get-GateDashboardPimCounts -PrincipalId 'me' | Out-Null
            Should -Invoke Invoke-GateGraphGet -Exactly -Times 1 -ParameterFilter { $Uri -match 'roleDefinitions' }
            $script:GateSession.RoleNames['guid-ga'] | Should -Be 'Global Administrator'
        }
    }
    It 'Uten aktive roller slås ingen navn opp, og listen er tom — ikke $null' {
        InModuleScope EntraGate {
            $script:active = @()
            $c = Get-GateDashboardPimCounts -PrincipalId 'me'
            $c.Active | Should -Be 0
            $null -ne $c.ActiveRoles | Should -BeTrue
            @($c.ActiveRoles).Count | Should -Be 0
            $null -eq $c.SoonestEnd  | Should -BeTrue
            $null -eq $c.SoonestRole | Should -BeTrue
            Should -Invoke Invoke-GateGraphGet -Exactly -Times 0 -ParameterFilter { $Uri -match 'roleDefinitions' }
        }
    }
    It 'Bare permanente tildelinger: aktiv, med navn, men ingen nedtelling' {
        InModuleScope EntraGate {
            $script:active = @([pscustomobject]@{ id = 'a1'; roleDefinitionId = 'guid-ga'; directoryScopeId = $null; endDateTime = $null })
            $c = Get-GateDashboardPimCounts -PrincipalId 'me'
            $c.Active | Should -Be 1
            @($c.ActiveRoles).Count  | Should -Be 1
            $c.ActiveRoles[0].Role   | Should -Be 'Global Administrator'
            $c.ActiveRoles[0].Scope  | Should -Be '/'
            $null -eq $c.SoonestEnd  | Should -BeTrue
        }
    }
    It 'Feiler navneoppslaget, vises de første 8 tegnene av id-en; seksjonen feiler ikke, og neste samling prøver igjen' {
        InModuleScope EntraGate {
            Mock Invoke-GateGraphGet {
                if ($Uri -match 'roleEligibilityScheduleInstances') { return @() }
                if ($Uri -match 'roleAssignmentScheduleInstances')  { return $script:active }
                throw 'Response status code does not indicate success: Forbidden (Forbidden).'
            }
            $c = Get-GateDashboardPimCounts -PrincipalId 'me'
            $c.SoonestRole | Should -Be 'guid-ga'
            @($c.ActiveRoles | ForEach-Object Role) | Should -Be @('guid-ga', 'guid-oth', 'guid-per')
            $null -eq $script:GateSession.RoleNames | Should -BeTrue
            Get-GateDashboardPimCounts -PrincipalId 'me' | Out-Null
            Should -Invoke Invoke-GateGraphGet -Exactly -Times 2 -ParameterFilter { $Uri -match 'roleDefinitions' }
        }
    }
    It 'Get-GateDashboardActiveRoles: uparserbar dato blir "ingen slutt", tom scope blir "/", tom id blir "unknown role"' {
        InModuleScope EntraGate {
            $r = Get-GateDashboardActiveRoles -Instances @(
                [pscustomobject]@{ roleDefinitionId = 'bad-date-role-id'; endDateTime = 'not a date' }
                [pscustomobject]@{ roleDefinitionId = '';                 endDateTime = '2026-10-21T12:00:00Z' }
            ) -Names @{}
            @($r).Count | Should -Be 2
            $r[0].Role  | Should -Be 'unknown role'          # den med utløp først
            $r[0].Scope | Should -Be '/'
            $r[1].Role  | Should -Be 'bad-date'
            $null -eq $r[1].EndDateTime | Should -BeTrue
            $none = Get-GateDashboardActiveRoles -Instances @() -Names @{}
            $none -is [array] | Should -BeTrue
            $none.Count | Should -Be 0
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

Describe 'Format-GateCountdown — T-hh:mm:ss' {
    It 'Hele sekunder rundet ned, timer uten tak på 24, permanent uten slutt, expired etter slutt' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            Format-GateCountdown -End $now.AddSeconds(6 * 3600 + 10 * 60 + 32) -Now $now | Should -Be 'T-06:10:32'
            Format-GateCountdown -End $now.AddHours(30)                         -Now $now | Should -Be 'T-30:00:00'
            Format-GateCountdown -End $now.AddHours(100).AddSeconds(5)          -Now $now | Should -Be 'T-100:00:05'
            Format-GateCountdown -End $now.AddSeconds(59)                       -Now $now | Should -Be 'T-00:00:59'
            Format-GateCountdown -End $now.AddMilliseconds(1500)                -Now $now | Should -Be 'T-00:00:01'
            Format-GateCountdown -End $now.AddMilliseconds(900)                 -Now $now | Should -Be 'T-00:00:00 · expired'
            Format-GateCountdown -End $null                                     -Now $now | Should -Be 'permanent'
            Format-GateCountdown -End $now.AddSeconds(-1)                       -Now $now | Should -Be 'T-00:00:00 · expired'
            Format-GateCountdown -End '2026-10-21T12:02:30Z'                    -Now $now | Should -Be 'T-00:00:30'
        }
    }
}

Describe 'Format-GateDashboardRoleLine og Sort-GateDashboardRoles — barnelinjene under PIM' {
    It 'Nedtellingskolonnen er ti bred så navnene står på linje; permanent dempet, utløpt rødt' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            $a = Format-GateDashboardRoleLine -Role ([pscustomobject]@{ Role = 'Authentication Administrator'; EndDateTime = $now.AddSeconds(6 * 3600 + 10 * 60 + 32); Scope = '/' }) -Now $now
            $b = Format-GateDashboardRoleLine -Role ([pscustomobject]@{ Role = 'Global Reader';        EndDateTime = $null;               Scope = '/' }) -Now $now
            $c = Format-GateDashboardRoleLine -Role ([pscustomobject]@{ Role = 'Global Administrator'; EndDateTime = $now.AddMinutes(-3); Scope = '/' }) -Now $now
            ($a -replace "`e\[[0-9;]*m", '') | Should -Be '  T-06:10:32  Authentication Administrator'
            ($b -replace "`e\[[0-9;]*m", '') | Should -Be '  permanent   Global Reader'
            ($c -replace "`e\[[0-9;]*m", '') | Should -Be '  T-00:00:00 · expired  Global Administrator'
            $b | Should -Match "`e\[38;5;240mpermanent"
            $c | Should -Match "`e\[38;5;196mT-00:00:00"
            $a | Should -Not -Match "`e\[38;5;(196|240)m"
        }
    }
    It 'Scope utenfor "/" legges til dempet; en lang scope-id kuttes før navnet; linjen holder seg innen 98 synlige tegn' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            $au = '/administrativeUnits/0b3e3a5f-1234-4321-9999-abcdefabcdef'
            $l = Format-GateDashboardRoleLine -Role ([pscustomobject]@{ Role = 'Global Administrator'; EndDateTime = $now.AddMinutes(47); Scope = $au }) -Now $now
            $p = $l -replace "`e\[[0-9;]*m", ''
            $p | Should -Match '^  T-00:47:00  Global Administrator · scope: /administrativeUnits/'
            $p | Should -Match '…$'
            (Get-GateVisibleLength $l) | Should -BeLessOrEqual 98
            $l2 = Format-GateDashboardRoleLine -Role ([pscustomobject]@{ Role = ('A' * 120); EndDateTime = $null; Scope = '/' }) -Now $now
            (Get-GateVisibleLength $l2) | Should -BeLessOrEqual 98
            ($l2 -replace "`e\[[0-9;]*m", '') | Should -Match 'A…$'
            $l3 = Format-GateDashboardRoleLine -Role ([pscustomobject]@{ Role = 'Reader'; EndDateTime = $null; Scope = '/' }) -Now $now -MaxWidth 40
            ($l3 -replace "`e\[[0-9;]*m", '') | Should -Be '  permanent   Reader'
            $short = Format-GateDashboardRoleLine -Role ([pscustomobject]@{ Role = 'Reader'; EndDateTime = $null; Scope = '/administrativeUnits/au-1' }) -Now $now
            ($short -replace "`e\[[0-9;]*m", '') | Should -Be '  permanent   Reader · scope: /administrativeUnits/au-1'
        }
    }
    It 'Sort-GateDashboardRoles: først utløp først, permanente sist, navn som tiebreak' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            $r = Sort-GateDashboardRoles -Roles @(
                [pscustomobject]@{ Role = 'Zed';   EndDateTime = $null;              Scope = '/' }
                [pscustomobject]@{ Role = 'Beta';  EndDateTime = $now.AddHours(2);   Scope = '/' }
                [pscustomobject]@{ Role = 'Alpha'; EndDateTime = $null;              Scope = '/' }
                [pscustomobject]@{ Role = 'Gamma'; EndDateTime = $now.AddMinutes(5); Scope = '/' }
                [pscustomobject]@{ Role = 'Delta'; EndDateTime = $now.AddHours(2);   Scope = '/' }
            )
            @($r | ForEach-Object Role) | Should -Be @('Gamma', 'Beta', 'Delta', 'Alpha', 'Zed')
            $empty = Sort-GateDashboardRoles -Roles @()            # tilordnet, ikke @()-pakket: funksjonen returnerer ",$array"
            $empty -is [array] | Should -BeTrue
            $empty.Count | Should -Be 0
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
    It 'PIM-linjen med aktive roller er en overskrift med én barnelinje per rolle — først utløp først, permanente sist' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            $script:st.Sections.Pim = New-GateDashboardSection -Name Pim -Status Ok -CollectedAt $now -Value @{
                Eligible = 5; Active = 3
                ActiveRoles = @(
                    @{ Role = 'Global Reader';        EndDateTime = $null;               Scope = '/' }
                    @{ Role = 'Global Administrator'; EndDateTime = $now.AddMinutes(47); Scope = '/' }
                    @{ Role = 'Security Reader';      EndDateTime = $now.AddHours(6);    Scope = '/' }
                )
            }
            $all = @(Get-GateDashboardLines -State $script:st -Now $now)
            $pim = $all | Where-Object Name -eq 'Pim'
            ($pim.Text -replace "`e\[[0-9;]*m", '') | Should -Be '● 3 PIM roles active · 5 eligible'
            $pim.Text | Should -Not -Match 'ends in'
            $pim.Severity | Should -Be 'Healthy'
            @($pim.Children | ForEach-Object Role) | Should -Be @('Global Administrator', 'Security Reader', 'Global Reader')
            # Ingen andre linjer har barn — @($null) er en liste med ett element, ikke en tom liste.
            foreach ($l in ($all | Where-Object Name -ne 'Pim')) { @($l.Children).Count | Should -Be 0 }
            # Uten aktive roller: ingen barn, samme linje som før.
            $script:st.Sections.Pim = New-GateDashboardSection -Name Pim -Status Ok -CollectedAt $now -Value @{ Eligible = 5; Active = 0 }
            $none = Get-GateDashboardLines -State $script:st -Now $now | Where-Object Name -eq 'Pim'
            ($none.Text -replace "`e\[[0-9;]*m", '') | Should -Match '^○ 5 PIM roles eligible \(none active\)$'
            @($none.Children).Count | Should -Be 0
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
        InModuleScope EntraGate -Parameters @{ now = $script:Now; localNow = $script:LocalNow; weekAgo = $script:LocalWeekAgo } {
            $lines = Get-GateDashboardLines -State $script:st -Now $now
            $h = (Format-GateDashboardHeadline -Lines $lines -AsOf $localNow -Now $localNow) -replace "`e\[[0-9;]*m", ''
            $h | Should -Be '3 need attention · 2 healthy · 1 not assessed · as of 14:02'
            $one = @($lines | Where-Object Name -in 'Risk', 'Pim')
            $h1 = (Format-GateDashboardHeadline -Lines $one -AsOf $weekAgo -Cached -Now $localNow) -replace "`e\[[0-9;]*m", ''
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
    It 'Show-GateDashboard skriver rollelinjene innrykket rett under PIM-linjen og noterer hvor de står, for nedtellingen' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now } {
            $script:st.Sections.Pim = New-GateDashboardSection -Name Pim -Status Ok -CollectedAt $now -Value @{
                Eligible = 5; Active = 2
                ActiveRoles = @(
                    @{ Role = 'Global Administrator'; EndDateTime = $now.AddMinutes(47); Scope = '/' }
                    @{ Role = 'Global Reader';        EndDateTime = $null;               Scope = '/' }
                )
            }
            $script:GateDashboardTick = $null
            $out = @(Show-GateDashboard -State $script:st -Now $now 6>&1 | ForEach-Object { "$_" -replace "`e\[[0-9;]*m", '' })
            $i = [array]::IndexOf($out, '  ● 2 PIM roles active · 5 eligible')
            $i | Should -BeGreaterThan 0
            $out[$i + 1] | Should -Be '    T-00:47:00  Global Administrator'
            $out[$i + 2] | Should -Be '    permanent   Global Reader'
            $script:GateDashboardTick | Should -Not -BeNullOrEmpty
            @($script:GateDashboardTick.Roles).Count | Should -Be 2
            $script:GateDashboardTick.Roles[0].Role  | Should -Be 'Global Administrator'
            $script:GateDashboardTick.LinesAfterFirstRole | Should -Be ($out.Count - ($i + 1) - 1)
            $script:GateDashboardTick.Width | Should -Be '    T-00:47:00  Global Administrator'.Length
            # Uten aktive roller: ikke noe notat.
            $script:st.Sections.Pim = New-GateDashboardSection -Name Pim -Status Ok -CollectedAt $now -Value @{ Eligible = 5; Active = 0 }
            Show-GateDashboard -State $script:st -Now $now 6>&1 | Out-Null
            $null -eq $script:GateDashboardTick | Should -BeTrue
        }
    }
}

Describe 'Nedtelling ved menyprompten — beslutning, tegnesekvens, venteløkke og prompt (ingen ekte konsoll)' {
    BeforeAll {
        $script:roles = @(
            [pscustomobject]@{ Role = 'Global Administrator'; EndDateTime = $script:Now.AddMinutes(47); Scope = '/' }
            [pscustomobject]@{ Role = 'Global Reader';        EndDateTime = $null;                      Scope = '/' }
        )
    }
    AfterEach { InModuleScope EntraGate { $script:GateDashboardTick = $null } }

    It 'Test-GateCountdownTick: ja bare når interaktiv, VT, minst én rolle med tid igjen, linjene i vinduet og ingen linje bryter' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now; roles = $script:roles } {
            $ok = @{ Interactive = $true; VirtualTerminal = $true; Roles = $roles; LinesAbove = 24; Width = 120; Height = 50; LineWidth = 60; Now = $now }
            $with = { param($Over) $h = $ok.Clone(); foreach ($k in $Over.Keys) { $h[$k] = $Over[$k] }; Test-GateCountdownTick @h }
            Test-GateCountdownTick @ok               | Should -BeTrue
            & $with @{ Interactive = $false }        | Should -BeFalse
            & $with @{ VirtualTerminal = $false }    | Should -BeFalse
            & $with @{ LinesAbove = 50 }             | Should -BeFalse   # rollelinjene er rullet ut av vinduet
            & $with @{ LinesAbove = 0 }              | Should -BeFalse
            & $with @{ Height = 0 }                  | Should -BeFalse   # ukjent vindusstørrelse
            & $with @{ LineWidth = 120 }             | Should -BeFalse   # en linje ville brutt
            & $with @{ Width = 0 }                   | Should -BeFalse
            & $with @{ Roles = @([pscustomobject]@{ Role = 'X'; EndDateTime = $null; Scope = '/' }) }              | Should -BeFalse   # bare permanente
            & $with @{ Roles = @([pscustomobject]@{ Role = 'X'; EndDateTime = $now.AddSeconds(-1); Scope = '/' }) } | Should -BeFalse   # alt utløpt
            & $with @{ Roles = @() }                 | Should -BeFalse
        }
    }
    It 'Get-GateCountdownRedraw: lagre markør, opp N rader, linje, slett til linjeslutt, gjenopprett — per rolle, radene regnet fra prompten' {
        InModuleScope EntraGate -Parameters @{ now = $script:Now; roles = $script:roles } {
            $s = Get-GateCountdownRedraw -Roles $roles -LinesAbove 24 -Now $now.AddSeconds(5)
            $s | Should -Match "^`e7`e\[24A`r    T-00:46:55  Global Administrator`e\[K`e8"
            $s | Should -Match "`e7`e\[23A`r    `e\[38;5;240mpermanent `e\[0m  Global Reader`e\[K`e8$"
            (($s -split "`e8").Count - 1) | Should -Be 2
            $one = Get-GateCountdownRedraw -Roles $roles -LinesAbove 1 -Now $now
            $one | Should -Match "`e\[1A"
            (($one -split "`e8").Count - 1) | Should -Be 1                        # rad 0 kan ikke nås og hoppes over
            (Get-GateCountdownRedraw -Roles @() -LinesAbove 10 -Now $now) | Should -Be ''
        }
    }
    It 'Wait-GateMenuKey: tegner om til en tast er tilgjengelig, og lar tasten ligge igjen til Read-Host' {
        InModuleScope EntraGate {
            $script:keys = [System.Collections.Queue]::new([object[]]@($false, $false, $true))
            Mock Test-GateConsoleKeyAvailable { $script:keys.Dequeue() }
            $script:raw = @()
            Mock Write-GateConsoleRaw { $script:raw += $Text }
            Mock Start-Sleep { }
            $live = @([pscustomobject]@{ Role = 'Global Administrator'; EndDateTime = [datetimeoffset]::Now.AddMinutes(47); Scope = '/' })
            Wait-GateMenuKey -Roles $live -LinesAbove 24
            Should -Invoke Test-GateConsoleKeyAvailable -Exactly -Times 3
            Should -Invoke Start-Sleep -Exactly -Times 2 -ParameterFilter { $Milliseconds -eq 250 }
            $script:raw.Count | Should -BeGreaterOrEqual 1
            $script:raw[0]    | Should -Match "`e\[24A`r    T-00:4[67]:\d\d  Global Administrator"
        }
    }
    It 'Wait-GateMenuKey: når ingen rolle har tid igjen, tegnes "expired" én gang og løkka slutter uten å vente på tast' {
        InModuleScope EntraGate {
            Mock Test-GateConsoleKeyAvailable { $false }
            $script:raw = @()
            Mock Write-GateConsoleRaw { $script:raw += $Text }
            Mock Start-Sleep { }
            $gone = @([pscustomobject]@{ Role = 'Global Administrator'; EndDateTime = [datetimeoffset]::Now.AddMinutes(-5); Scope = '/' })
            Wait-GateMenuKey -Roles $gone -LinesAbove 20
            $script:raw.Count | Should -Be 1
            $script:raw[0]    | Should -Match 'T-00:00:00 · expired'
            Should -Invoke Start-Sleep -Exactly -Times 0
        }
    }
    It 'Wait-GateMenuKey: en konsoll som kaster (omdirigert stdin) stopper tikkingen stille' {
        InModuleScope EntraGate {
            Mock Test-GateConsoleKeyAvailable { throw [System.InvalidOperationException]::new('Cannot see if a key has been pressed when input is redirected') }
            Mock Write-GateConsoleRaw { throw 'must not be reached' }
            $live = @([pscustomobject]@{ Role = 'X'; EndDateTime = [datetimeoffset]::Now.AddMinutes(5); Scope = '/' })
            { Wait-GateMenuKey -Roles $live -LinesAbove 10 } | Should -Not -Throw
            Should -Invoke Write-GateConsoleRaw -Exactly -Times 0
        }
    }
    It 'Read-GateMenuChoice: skriver prompten selv, tikker bare når beslutningen sier ja, og leser svaret med Read-Host' {
        InModuleScope EntraGate {
            Mock Write-Host { }
            Mock Read-Host { '7' }
            Mock Test-GateInteractiveHost { $true }
            Mock Test-GateConsoleVirtualTerminal { $true }
            Mock Get-GateConsoleSize { @{ Width = 120; Height = 50 } }
            Mock Wait-GateMenuKey { }
            $script:GateDashboardTick = @{
                Roles = @([pscustomobject]@{ Role = 'GA'; EndDateTime = [datetimeoffset]::Now.AddMinutes(30); Scope = '/' })
                LinesAfterFirstRole = 8; Width = 40
            }
            (Read-GateMenuChoice -Prompt '  Select' -LinesBelowDashboard 15 -Tick) | Should -Be '7'
            Should -Invoke Wait-GateMenuKey -Exactly -Times 1 -ParameterFilter { $LinesAbove -eq 24 }
            Should -Invoke Write-Host -Exactly -Times 1 -ParameterFilter { $Object -eq '  Select: ' -and $NoNewline }
            # Uten -Tick, headless, eller uten notat: ingen tikking — men samme prompt og samme Read-Host.
            Read-GateMenuChoice -Prompt '  Select' -LinesBelowDashboard 15 | Out-Null
            Mock Test-GateInteractiveHost { $false }
            Read-GateMenuChoice -Prompt '  Select' -LinesBelowDashboard 15 -Tick | Out-Null
            Mock Test-GateInteractiveHost { $true }
            $script:GateDashboardTick = $null
            Read-GateMenuChoice -Prompt '  Select' -LinesBelowDashboard 15 -Tick | Out-Null
            Should -Invoke Wait-GateMenuKey -Exactly -Times 1
            Should -Invoke Read-Host -Exactly -Times 4
            Should -Invoke Write-Host -Exactly -Times 4 -ParameterFilter { $Object -eq '  Select: ' }
        }
    }
}

Describe 'Delta — hva som har endret seg siden forrige snapshot' {
    # Hele blokken handler om tidstekster i lokal tid, så "nå" er lokalt 14:02 (se BeforeAll øverst).
    BeforeEach {
        InModuleScope EntraGate -Parameters @{ tid = $script:Tid; now = $script:LocalNow } {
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
        InModuleScope EntraGate -Parameters @{ now = $script:LocalNow } {
            Format-GateDashboardDelta -Delta 3  -Since $now.AddDays(-7)   -Now $now | Should -Be '+3 since 14 Oct'
            Format-GateDashboardDelta -Delta -2 -Since $now.AddHours(-5)  -Now $now | Should -Be '-2 since 09:02'
            Format-GateDashboardDelta -Delta 0  -Since $now.AddDays(-7)   -Now $now | Should -Be ''
            Format-GateDashboardDelta -Delta 1  -Since $now.AddYears(-1)  -Now $now | Should -Be '+1 since 21 Oct 2025'
        }
    }
    It 'Linjen viser deltaet ved telleren som endret seg' {
        InModuleScope EntraGate -Parameters @{ now = $script:LocalNow } {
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
            $other = '11111111-1111-4111-8111-111111111111'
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
    It 'Aktive roller overlever rundturen: navn, utløp og scope — og bare det; et eldre snapshot uten listen leses som tom liste' {
        InModuleScope EntraGate -Parameters @{ tid = $script:Tid; dir = $script:dir; now = $script:Now } {
            $st = New-GateDashboardState -TenantId $tid; $st.CollectedAt = $now
            $st.Sections.Pim = New-GateDashboardSection -Name Pim -Status Ok -CollectedAt $now -Value @{
                Eligible = 5; Active = 2
                ActiveRoles = @(
                    @{ Role = 'Global Administrator'; EndDateTime = $now.AddMinutes(47); Scope = '/'; PrincipalId = 'SECRET-OID'; Upn = 'x@contoso.com' }
                    @{ Role = 'Global Reader';        EndDateTime = $null;               Scope = '/administrativeUnits/au-1' }
                )
            }
            Save-GateDashboardSnapshot -State $st -Directory $dir | Should -BeTrue
            $raw = Get-Content -LiteralPath (Join-Path $dir "$tid.json") -Raw
            $raw | Should -Not -Match 'SECRET-OID|contoso'     # -Match er case-insensitiv: bare 'SECRET' treffer seksjonsnavnet "secrets"
            $raw | Should -Not -Match '(?i)upn|principal'
            $doc = $raw | ConvertFrom-Json
            @($doc.sections.pim.value.activeRoles).Count | Should -Be 2
            @($doc.sections.pim.value.activeRoles[0].PSObject.Properties.Name) | Should -Be @('role', 'endDateTime', 'scope')
            $back = Import-GateDashboardSnapshot -TenantId $tid -Directory $dir
            $r = @($back.Sections.Pim.Value.ActiveRoles)
            $r.Count    | Should -Be 2
            $r[0].Role  | Should -Be 'Global Administrator'
            ($r[0].EndDateTime - $now.AddMinutes(47)).TotalSeconds | Should -Be 0
            $r[1].Role  | Should -Be 'Global Reader'
            $null -eq $r[1].EndDateTime | Should -BeTrue
            $r[1].Scope | Should -Be '/administrativeUnits/au-1'

            $st0 = New-GateDashboardState -TenantId $tid; $st0.CollectedAt = $now
            $st0.Sections.Pim = New-GateDashboardSection -Name Pim -Status Ok -CollectedAt $now -Value @{ Eligible = 1; Active = 1 }
            $d0 = ConvertTo-GateDashboardSnapshot -State $st0
            $d0.sections.pim.value.Remove('activeRoles')
            $b0 = ConvertFrom-GateDashboardSnapshot -Document ($d0 | ConvertTo-Json -Depth 6 | ConvertFrom-Json) -TenantId $tid
            $null -ne $b0.Sections.Pim.Value.ActiveRoles | Should -BeTrue
            @($b0.Sections.Pim.Value.ActiveRoles).Count  | Should -Be 0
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
