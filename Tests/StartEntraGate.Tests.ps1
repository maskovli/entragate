# Én feilende handling i menyen må ikke ta hele sesjonen. Før propagerte et throw fra
# en modul (f.eks. "Justification cannot be empty.") rett ut av Start-EntraGate, og
# innlogging, dashboard og rollevalg måtte gjøres om fra bunnen.

BeforeAll {
    Import-Module "$PSScriptRoot/../EntraGate.psd1" -Force -ErrorAction Stop
    # Profilene leses fra ENTRAGATE_PROFILES; pek på en temp-fil så testene er uavhengige
    # av ~/.entragate/profiles.json på maskinen de kjører på.
    $script:oldProfilesEnv  = $env:ENTRAGATE_PROFILES
    $script:profilesPath    = Join-Path ([IO.Path]::GetTempPath()) "gate-profiles-start-$([guid]::NewGuid()).json"
    $env:ENTRAGATE_PROFILES = $script:profilesPath
    # Dashboard-snapshots likeså: en temp-katalog i stedet for ~/.entragate/dashboard.
    $script:oldDashboardEnv  = $env:ENTRAGATE_DASHBOARD
    $script:dashboardDir     = Join-Path ([IO.Path]::GetTempPath()) "gate-dashboard-start-$([guid]::NewGuid())"
    $env:ENTRAGATE_DASHBOARD = $script:dashboardDir
    $script:TidA = '11111111-1111-4111-8111-111111111111'
    $script:TidB = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'
}
AfterAll {
    $env:ENTRAGATE_PROFILES  = $script:oldProfilesEnv
    $env:ENTRAGATE_DASHBOARD = $script:oldDashboardEnv
    if (Test-Path -LiteralPath $script:profilesPath) { Remove-Item -LiteralPath $script:profilesPath -Force }
    if (Test-Path -LiteralPath $script:dashboardDir) { Remove-Item -LiteralPath $script:dashboardDir -Recurse -Force }
}

Describe 'Start-EntraGate — menyen overlever en feilende handling' {
    AfterAll {
        InModuleScope EntraGate { $script:GateSession.GraphConnected = $false }
    }

    It 'Viser feilen og går tilbake til menyen i stedet for å avslutte' {
        InModuleScope EntraGate {
            Mock Clear-Host         { }
            Mock Show-GateHeader    { }
            Mock Connect-GateGraph  { $script:GateSession.GraphConnected = $true }
            Mock Get-MgContext      { [pscustomobject]@{ Account = 'admin@contoso.onmicrosoft.com'; TenantId = '00000000-0000-0000-0000-000000000001' } }
            Mock Get-GateTenantName { 'Contoso' }
            Mock Update-GateProfileFromSignIn { $null }
            Mock Write-Host         { }
            $script:cyber = @()
            Mock Write-Cyber { $script:cyber += [pscustomobject]@{ Text = $Text; Tag = $Tag } }
            $script:menu = [System.Collections.Queue]::new([object[]]@('1', 'Q'))
            Mock Read-Host   { $script:menu.Dequeue() }
            Mock Invoke-GatePim { throw 'Justification cannot be empty.' }

            { Start-EntraGate -NoDashboard } | Should -Not -Throw

            Should -Invoke Invoke-GatePim -Exactly -Times 1
            Should -Invoke Read-Host      -Exactly -Times 2   # menyen kom opp igjen etter feilen
            @($script:cyber | Where-Object { $_.Tag -eq 'ERR' -and $_.Text -match 'Justification cannot be empty' }).Count | Should -Be 1
            @($script:cyber | Where-Object { $_.Text -match 'session ended' }).Count | Should -Be 1
        }
    }
}

Describe 'Start-EntraGate — tenant-profiler' {
    # Profilvelgeren ved oppstart, -Tenant <profilnavn>, og [T] Change tenant i menyen.
    # Read-Host er én kø for både velgeren og menyen; Connect-GateGraph logger kallene sine.
    BeforeEach {
        InModuleScope EntraGate -Parameters @{ p = $script:profilesPath; a = $script:TidA; b = $script:TidB } {
            Set-GateProfile -TenantId $a -Name 'Northwind Traders' -Domain 'northwindtraders.onmicrosoft.com' -Account 'x@northwindtraders.onmicrosoft.com' -Path $p | Out-Null
            Set-GateProfile -TenantId $b -Name 'Spirhed'    -Domain 'spirhed.onmicrosoft.com'   -Account 'y@spirhed.onmicrosoft.com'   -Path $p | Out-Null

            Mock Clear-Host         { }
            Mock Show-GateHeader    { }
            Mock Write-Host         { }
            $script:cyber = @()
            Mock Write-Cyber        { $script:cyber += [pscustomobject]@{ Text = $Text; Tag = $Tag } }
            Mock Test-GateInteractiveHost { $true }
            Mock Get-GateAuthRecord { $null }
            $script:connect = @()
            Mock Connect-GateGraph  {
                $script:connect += [pscustomobject]@{ TenantId = $TenantId; ForceLogin = [bool]$ForceLogin }
                $script:GateSession.GraphConnected = $true
            }
            Mock Get-MgContext      { [pscustomobject]@{ Account = 'y@spirhed.onmicrosoft.com'; TenantId = $b } }
            Mock Get-GateTenantName { 'Spirhed' }
            Mock Update-GateProfileFromSignIn { $null }
        }
    }
    AfterEach {
        if (Test-Path -LiteralPath $script:profilesPath) { Remove-Item -LiteralPath $script:profilesPath -Force }
        InModuleScope EntraGate { $script:GateSession.GraphConnected = $false }
    }

    It 'Uten -Tenant: velgeren vises, og valgt profil sendes som GUID til Connect-GateGraph' {
        InModuleScope EntraGate -Parameters @{ a = $script:TidA; b = $script:TidB } {
            $script:menu = [System.Collections.Queue]::new([object[]]@('2', 'Q'))   # 2 = Spirhed (sortert på navn), så Quit
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate -NoDashboard

            $script:connect.Count       | Should -Be 1
            $script:connect[0].TenantId | Should -Be $b
            Should -Invoke Read-Host -Exactly -Times 2
        }
    }
    It '-Tenant <profilnavn> løses til GUID uten velger' {
        InModuleScope EntraGate -Parameters @{ a = $script:TidA; b = $script:TidB } {
            $script:menu = [System.Collections.Queue]::new([object[]]@('Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate -Tenant 'northwind traders' -NoDashboard

            $script:connect[0].TenantId | Should -Be $a
            Should -Invoke Read-Host -Exactly -Times 1
        }
    }
    It 'Headless: ingen velger — uten -Tenant brukes den cachede innloggingen som før' {
        InModuleScope EntraGate -Parameters @{ a = $script:TidA; b = $script:TidB } {
            Mock Test-GateInteractiveHost { $false }
            $script:menu = [System.Collections.Queue]::new([object[]]@('Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate -NoDashboard

            $script:connect.Count       | Should -Be 1
            $script:connect[0].TenantId | Should -BeNullOrEmpty
        }
    }
    It 'Q i velgeren avslutter uten å logge inn' {
        InModuleScope EntraGate -Parameters @{ a = $script:TidA; b = $script:TidB } {
            $script:menu = [System.Collections.Queue]::new([object[]]@('Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate -NoDashboard

            $script:connect.Count | Should -Be 0
            @($script:cyber | Where-Object { $_.Text -match 'session ended' }).Count | Should -Be 1
        }
    }
    It '[T] Change tenant: sesjonen startes på nytt mot valgt profil med -ForceLogin' {
        InModuleScope EntraGate -Parameters @{ a = $script:TidA; b = $script:TidB } {
            # Oppstart: 2 = Spirhed (= nåværende). Menyen: T, 1 = Northwind Traders, deretter Q i den nye sesjonen.
            $script:menu = [System.Collections.Queue]::new([object[]]@('2', 'T', '1', 'Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate -NoDashboard

            $script:connect.Count         | Should -Be 2
            $script:connect[0].TenantId   | Should -Be $b
            $script:connect[0].ForceLogin | Should -BeFalse
            $script:connect[1].TenantId   | Should -Be $a
            $script:connect[1].ForceLogin | Should -BeTrue
            Should -Invoke Read-Host -Exactly -Times 4
            @($script:cyber | Where-Object { $_.Tag -eq 'AUTH' -and $_.Text -match 'Northwind Traders' }).Count | Should -Be 1
        }
    }
    It '[T] på tenanten vi allerede er i er en no-op, ikke en ny innlogging' {
        InModuleScope EntraGate -Parameters @{ a = $script:TidA; b = $script:TidB } {
            $script:menu = [System.Collections.Queue]::new([object[]]@('2', 'T', '2', 'Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate -NoDashboard

            $script:connect.Count | Should -Be 1
            @($script:cyber | Where-Object { $_.Text -match 'Already signed in' }).Count | Should -Be 1
        }
    }
}

Describe 'Start-EntraGate — dashboardet: cachet først, [D] oppdaterer, meny 1 oppdaterer PIM-linjen' {
    # Get-GateDashboard er mocket (ingen Graph); Show-GateDashboard logger hva som ble vist og om
    # det var det cachede snapshotet. Snapshot-lageret er den ekte koden mot en temp-katalog.
    BeforeEach {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
            Mock Clear-Host         { }
            Mock Show-GateHeader    { }
            Mock Write-Host         { }
            Mock Write-Cyber        { }
            Mock Test-GateInteractiveHost { $true }
            Mock Get-GateAuthRecord { $null }
            Mock Connect-GateGraph  { $script:GateSession.GraphConnected = $true }
            Mock Get-MgContext      { [pscustomobject]@{ Account = 'y@spirhed.onmicrosoft.com'; TenantId = $b } }
            Mock Get-GateTenantName { 'Spirhed' }
            Mock Update-GateProfileFromSignIn { $null }
            Mock Get-GateUserId     { 'me-id' }
            Mock Get-GateConfig     { [pscustomobject]$script:GateConfigDefaults }
            Mock Invoke-GatePim     { }
            Mock Get-GateDashboard  {
                $s = New-GateDashboardState -TenantId $TenantId -BudgetSeconds $BudgetSeconds
                $s.CollectedAt = [datetimeoffset]::Now
                $s
            }
            $script:shown = @()
            Mock Show-GateDashboard { $script:shown += [pscustomobject]@{ Cached = [bool]$Cached; AsOf = $State.CollectedAt } }
        }
    }
    AfterEach { InModuleScope EntraGate { $script:GateSession.GraphConnected = $false } }

    It 'Uten snapshot: samler ferskt, viser det én gang (ikke som cachet) og lagrer snapshotet for neste gang' {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            $script:menu = [System.Collections.Queue]::new([object[]]@('Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate

            Should -Invoke Get-GateDashboard -Exactly -Times 1 -ParameterFilter { $PrincipalId -eq 'me-id' -and $TenantId -eq $b -and $BudgetSeconds -eq 25 -and -not $Section }
            $script:shown.Count     | Should -Be 1
            $script:shown[0].Cached | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $dir "$b.json") | Should -BeTrue
        }
    }
    It 'Med snapshot: det cachede vises straks, merket cachet, så det ferske' {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            $old = New-GateDashboardState -TenantId $b; $old.CollectedAt = [datetimeoffset]::Now.AddDays(-1)
            Save-GateDashboardSnapshot -State $old -Directory $dir | Should -BeTrue
            $script:menu = [System.Collections.Queue]::new([object[]]@('Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate

            $script:shown.Count     | Should -Be 2
            $script:shown[0].Cached | Should -BeTrue
            $script:shown[0].AsOf   | Should -BeLessThan ([datetimeoffset]::Now.AddHours(-23))
            $script:shown[1].Cached | Should -BeFalse
            Should -Invoke Get-GateDashboard -Exactly -Times 1
        }
    }
    It '-DashboardBudgetSeconds vinner over tenantens konfigurerte budsjett' {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            $script:menu = [System.Collections.Queue]::new([object[]]@('Q'))
            Mock Read-Host { $script:menu.Dequeue() }
            Start-EntraGate -DashboardBudgetSeconds 60
            Should -Invoke Get-GateDashboard -Exactly -Times 1 -ParameterFilter { $BudgetSeconds -eq 60 }
        }
    }
    It '[D] samler alt på nytt og tegner skjermen om — også under -NoDashboard, der det er eneste vei til tellerne' {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            $script:menu = [System.Collections.Queue]::new([object[]]@('D', 'Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate -NoDashboard

            Should -Invoke Get-GateDashboard -Exactly -Times 1 -ParameterFilter { -not $Section }
            Should -Invoke Clear-Host        -Exactly -Times 3      # 2 ved oppstart + 1 for [D]
            Should -Invoke Show-GateHeader   -Exactly -Times 3
            $script:shown.Count | Should -Be 1
            Should -Invoke Read-Host -Exactly -Times 2
        }
    }
    It 'Headless [D]: ingen ny prompt og ingen Clear-Host — bare dashboardet skrevet ut' {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            Mock Test-GateInteractiveHost { $false }
            $script:menu = [System.Collections.Queue]::new([object[]]@('D', 'Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate -NoDashboard

            Should -Invoke Get-GateDashboard -Exactly -Times 1
            Should -Invoke Clear-Host        -Exactly -Times 2      # bare oppstartens to
            $script:shown.Count | Should -Be 1
            Should -Invoke Read-Host -Exactly -Times 2
        }
    }
    It 'Tilbake fra meny 1 samles bare PIM-seksjonen på nytt, og dashboardet tegnes om' {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            $script:menu = [System.Collections.Queue]::new([object[]]@('1', 'Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate

            Should -Invoke Invoke-GatePim    -Exactly -Times 1
            Should -Invoke Get-GateDashboard -Exactly -Times 2
            Should -Invoke Get-GateDashboard -Exactly -Times 1 -ParameterFilter { @($Section).Count -eq 1 -and $Section -contains 'Pim' }
            $script:shown.Count | Should -Be 2
            Should -Invoke Clear-Host -Exactly -Times 2            # ingen skjermtømming: aktiveringsutskriften blir stående
        }
    }
    It 'Meny 1 under -NoDashboard tegner ikke om noe — det er ikke noe dashboard å oppdatere' {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            $script:menu = [System.Collections.Queue]::new([object[]]@('1', 'Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate -NoDashboard

            Should -Invoke Get-GateDashboard -Exactly -Times 0
            $script:shown.Count | Should -Be 0
        }
    }
    It 'Meny 2 rører ikke dashboardet' {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            Mock Invoke-GateAccessReview { }
            $script:menu = [System.Collections.Queue]::new([object[]]@('2', 'Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate

            Should -Invoke Get-GateDashboard -Exactly -Times 1
            $script:shown.Count | Should -Be 1
        }
    }
}

Describe 'Start-EntraGate — [R] Reload module' {
    # Import-Module -Force av EntraGate selv fjerner den kjørende modulinstansen — private
    # hjelpere inkludert — mens Start-EntraGate fortsatt ligger på stacken. Bekreftet live på
    # pwsh 7.6.6: "The term 'Write-Cyber' is not recognized" etter re-import, og operatøren
    # havnet på promptet. Og import ved NAVN lastet den installerte modulen i stedet for
    # treet sesjonen ble startet fra (worktree), med to instanser lastet.
    BeforeAll {
        $script:srcPath = "$PSScriptRoot/../Public/Start-EntraGate.ps1"
        $tokens = $null; $errors = $null
        $script:ast = [System.Management.Automation.Language.Parser]::ParseFile($script:srcPath, [ref]$tokens, [ref]$errors)
        @($errors).Count | Should -Be 0
        # Restart-blokken: if ($reloadRequested -or $switchTenant) { … }
        $script:restart = $script:ast.Find({
            param($n)
            $n -is [System.Management.Automation.Language.IfStatementAst] -and
            $n.Clauses[0].Item1.Extent.Text -match '\$reloadRequested\s+-or\s+\$switchTenant'
        }, $true)
        $script:menuLoop = $script:ast.Find({
            param($n)
            $n -is [System.Management.Automation.Language.WhileStatementAst] -and $n.Condition.Extent.Text -match '\$menuRunning'
        }, $true)
    }

    It 'Statisk: etter Import-Module i restart-blokken kjører bare innebygde cmdlets og EntraGate\Start-EntraGate' {
        $script:restart  | Should -Not -BeNullOrEmpty
        $commands = @($script:restart.Clauses[0].Item2.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
        $import = @($commands | Where-Object { $_.GetCommandName() -eq 'Import-Module' })
        $import.Count | Should -Be 1
        $after = @($commands | Where-Object { $_.Extent.StartOffset -gt $import[0].Extent.StartOffset })
        $after.Count | Should -BeGreaterThan 0
        $allowed = @('Write-Host', 'Join-Path', 'Import-Module', 'Out-Null', 'EntraGate\Start-EntraGate')
        foreach ($c in $after) {
            $allowed | Should -Contain $c.GetCommandName() -Because "'$($c.GetCommandName())' kjører i et scope der modulens hjelpere er borte etter re-import"
        }
        @($after | Where-Object { $_.GetCommandName() -match '^(Write-Cyber|Get-Gate|Test-Gate|Show-Gate|Select-Gate)' }).Count | Should -Be 0
        # Og feilstien må returnere, ikke falle tilbake i menyen.
        $script:restart.Clauses[0].Item2.FindAll({ param($n) $n -is [System.Management.Automation.Language.ReturnStatementAst] }, $true).Count | Should -BeGreaterOrEqual 2
    }
    It 'Statisk: importen bruker manifest-stien fanget før menyløkka, med -Force og -Global — aldri navnet' {
        $import = $script:restart.Clauses[0].Item2.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Import-Module' }, $true)
        $target = $import.CommandElements[1]
        $target | Should -BeOfType ([System.Management.Automation.Language.VariableExpressionAst])
        $target.VariablePath.UserPath | Should -Be 'manifest'
        $params = @($import.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object ParameterName)
        $params | Should -Contain 'Force'
        $params | Should -Contain 'Global'
        $assign = $script:ast.Find({
            param($n)
            $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$manifest'
        }, $true)
        $assign | Should -Not -BeNullOrEmpty
        $assign.Right.Extent.Text | Should -Match "EntraGate\.psd1"
        $assign.Extent.StartOffset | Should -BeLessThan $script:menuLoop.Extent.StartOffset
    }
    It 'Statisk: [R]-tilfellet selv importerer ingenting lenger — hele filen har én Import-Module, i restart-blokken' {
        $all = @($script:ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Import-Module' }, $true))
        $all.Count | Should -Be 1
        $all[0].Extent.StartOffset | Should -BeGreaterThan $script:restart.Extent.StartOffset
        $all[0].Extent.EndOffset   | Should -BeLessThan  $script:restart.Extent.EndOffset
        $rClause = $null
        foreach ($sw in @($script:ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.SwitchStatementAst] }, $true))) {
            foreach ($cl in $sw.Clauses) { if ($cl.Item1.Extent.Text -eq "'^[Rr]$'") { $rClause = $cl } }
        }
        $rClause | Should -Not -BeNullOrEmpty
        @($rClause.Item2.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
            Where-Object { $_.GetCommandName() -in 'Import-Module', 'Write-Cyber' }).Count | Should -Be 0
        $rClause.Item2.Extent.Text | Should -Match '\$reloadRequested\s*=\s*\$true'
    }

    Context 'Adferd' {
        BeforeEach {
            InModuleScope EntraGate -Parameters @{ b = $script:TidB } {
                Mock Clear-Host         { }
                Mock Show-GateHeader    { }
                Mock Write-Host         { $script:host += "$Object" }
                $script:host  = @()
                $script:cyber = @()
                Mock Write-Cyber        { $script:cyber += [pscustomobject]@{ Text = $Text; Tag = $Tag } }
                Mock Test-GateInteractiveHost { $true }
                Mock Get-GateAuthRecord { $null }
                Mock Connect-GateGraph  { $script:GateSession.GraphConnected = $true }
                Mock Get-MgContext      { [pscustomobject]@{ Account = 'y@spirhed.onmicrosoft.com'; TenantId = $b } }
                Mock Get-GateTenantName { 'Spirhed' }
                Mock Update-GateProfileFromSignIn { $null }
                $script:imports = @()
                Mock Import-Module      { $script:imports += [pscustomobject]@{ Name = "$Name"; Global = [bool]$Global; Force = [bool]$Force } }
            }
        }
        AfterEach { InModuleScope EntraGate { $script:GateSession.GraphConnected = $false } }

        It '[R] importerer manifest-STIEN med -Force -Global etter menyløkka, og sesjonen startes på nytt' {
            InModuleScope EntraGate -Parameters @{ b = $script:TidB } {
                $script:menu = [System.Collections.Queue]::new([object[]]@('9', 'R', 'Q'))   # Q går til den nye sesjonen
                Mock Read-Host { $script:menu.Dequeue() }

                Start-EntraGate -NoDashboard

                $script:imports.Count    | Should -Be 1
                $script:imports[0].Name  | Should -Match 'EntraGate\.psd1$'
                $script:imports[0].Name  | Should -Not -Be 'EntraGate'
                $script:imports[0].Global | Should -BeTrue
                $script:imports[0].Force  | Should -BeTrue
                [IO.Path]::IsPathRooted($script:imports[0].Name) | Should -BeTrue
                Should -Invoke Read-Host         -Exactly -Times 3
                Should -Invoke Connect-GateGraph -Exactly -Times 2       # den nye sesjonen logger inn (stille) på nytt
                @($script:host  | Where-Object { $_ -match 'Module reloaded' }).Count | Should -Be 1
                @($script:cyber | Where-Object { $_.Text -match 'session ended' }).Count | Should -Be 1
                # Info-linjen før importen kan bruke Write-Cyber; den sier hvilket tre som lastes.
                @($script:cyber | Where-Object { $_.Text -match 'Reloading EntraGate from .*EntraGate\.psd1' }).Count | Should -Be 1
            }
        }
        It 'Feiler importen, meldes det med innebygd Write-Host og sesjonen avsluttes — ingen retur til menyen på en avlastet modul' {
            InModuleScope EntraGate -Parameters @{ b = $script:TidB } {
                Mock Import-Module { throw 'Dashboard.ps1: Missing closing } in statement block.' }
                $script:menu = [System.Collections.Queue]::new([object[]]@('9', 'R', 'Q'))
                Mock Read-Host { $script:menu.Dequeue() }

                { Start-EntraGate -NoDashboard } | Should -Not -Throw

                Should -Invoke Read-Host         -Exactly -Times 2       # Q ble aldri lest: ingen meny etterpå
                Should -Invoke Connect-GateGraph -Exactly -Times 1
                @($script:host | Where-Object { $_ -match 'Reload failed: Dashboard\.ps1: Missing closing' }).Count | Should -Be 1
                @($script:host | Where-Object { $_ -match 'start gate again' }).Count | Should -Be 1
                @($script:cyber | Where-Object { $_.Tag -eq 'ERR' }).Count | Should -Be 0   # feilen gikk IKKE via Write-Cyber
                @($script:cyber | Where-Object { $_.Text -match 'session ended' }).Count | Should -Be 0
            }
        }
        It '[T] Change tenant deler restart-blokken men importerer ingenting' {
            InModuleScope EntraGate -Parameters @{ b = $script:TidB; a = $script:TidA; p = $script:profilesPath } {
                Set-GateProfile -TenantId $a -Name 'Northwind Traders' -Domain 'northwindtraders.onmicrosoft.com' -Path $p | Out-Null
                Set-GateProfile -TenantId $b -Name 'Spirhed'    -Domain 'spirhed.onmicrosoft.com'   -Path $p | Out-Null
                $script:menu = [System.Collections.Queue]::new([object[]]@('2', 'T', '1', 'Q'))
                Mock Read-Host { $script:menu.Dequeue() }

                Start-EntraGate -NoDashboard

                $script:imports.Count | Should -Be 0
                Should -Invoke Connect-GateGraph -Exactly -Times 2
                @($script:cyber | Where-Object { $_.Tag -eq 'AUTH' -and $_.Text -match 'Switching tenant' }).Count | Should -Be 1
                Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

Describe 'Start-EntraGate — nedtellingen tikker ved menyprompten bare rett etter en tegning' {
    # Show-GateDashboard er ekte (Write-Host dempet) så den noterer hvor rollelinjene står;
    # konsollsømmene og Wait-GateMenuKey er mocket, så ingen test rører en ekte konsoll.
    BeforeEach {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
            Mock Clear-Host         { }
            Mock Show-GateHeader    { }
            Mock Write-Host         { }
            Mock Write-Cyber        { }
            Mock Test-GateInteractiveHost        { $true }
            Mock Test-GateConsoleVirtualTerminal { $true }
            Mock Get-GateConsoleSize             { @{ Width = 120; Height = 60 } }
            Mock Wait-GateMenuKey   { }
            Mock Get-GateAuthRecord { $null }
            Mock Connect-GateGraph  { $script:GateSession.GraphConnected = $true }
            Mock Get-MgContext      { [pscustomobject]@{ Account = 'y@spirhed.onmicrosoft.com'; TenantId = $b } }
            Mock Get-GateTenantName { 'Spirhed' }
            Mock Update-GateProfileFromSignIn { $null }
            Mock Get-GateUserId     { 'me-id' }
            Mock Get-GateConfig     { [pscustomobject]$script:GateConfigDefaults }
            Mock Invoke-GatePim     { }
            Mock Invoke-GateAccessReview { }
            Mock Get-GateDashboard  {
                $s = New-GateDashboardState -TenantId $TenantId -BudgetSeconds $BudgetSeconds
                $s.CollectedAt = [datetimeoffset]::Now
                $s.Sections.Pim = New-GateDashboardSection -Name Pim -Status Ok -CollectedAt $s.CollectedAt -Value @{
                    Eligible = 5; Active = 1
                    ActiveRoles = @(@{ Role = 'Global Administrator'; EndDateTime = [datetimeoffset]::Now.AddMinutes(47); Scope = '/' })
                }
                $s
            }
            $script:GateDashboardTick = $null
        }
    }
    AfterEach { InModuleScope EntraGate { $script:GateSession.GraphConnected = $false; $script:GateDashboardTick = $null } }

    It 'Første prompt etter oppstartstegningen tikker; avstanden er linjer etter første rollelinje + menyblokken (13 + 2 blanke) + 1' {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            $script:menu = [System.Collections.Queue]::new([object[]]@('2', 'Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate

            $script:GateDashboardTick | Should -Not -BeNullOrEmpty
            $expected = $script:GateDashboardTick.LinesAfterFirstRole + 13 + 2 + 1
            Should -Invoke Wait-GateMenuKey -Exactly -Times 1 -ParameterFilter { $LinesAbove -eq $expected -and @($Roles).Count -eq 1 }
            Should -Invoke Read-Host -Exactly -Times 2            # prompten etter meny 2 tikket ikke: avstanden er ukjent
        }
    }
    It 'Headless: Wait-GateMenuKey kalles aldri' {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            Mock Test-GateInteractiveHost { $false }
            $script:menu = [System.Collections.Queue]::new([object[]]@('Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate

            Should -Invoke Wait-GateMenuKey -Exactly -Times 0
        }
    }
    It '-NoDashboard: ingen tikking før [D] har tegnet dashboardet — så tikker neste prompt' {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            $script:menu = [System.Collections.Queue]::new([object[]]@('D', 'Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate -NoDashboard

            Should -Invoke Wait-GateMenuKey -Exactly -Times 1
            Should -Invoke Read-Host        -Exactly -Times 2
        }
    }
    It 'Tilbake fra meny 1 tegnes PIM om, og prompten tikker igjen' {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            $script:menu = [System.Collections.Queue]::new([object[]]@('1', 'Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate

            Should -Invoke Wait-GateMenuKey -Exactly -Times 2
        }
    }
    It 'Bare permanente roller: prompten er vanlig' {
        InModuleScope EntraGate -Parameters @{ b = $script:TidB; dir = $script:dashboardDir } {
            Mock Get-GateDashboard {
                $s = New-GateDashboardState -TenantId $TenantId -BudgetSeconds $BudgetSeconds
                $s.CollectedAt = [datetimeoffset]::Now
                $s.Sections.Pim = New-GateDashboardSection -Name Pim -Status Ok -CollectedAt $s.CollectedAt -Value @{
                    Eligible = 5; Active = 1; ActiveRoles = @(@{ Role = 'Global Reader'; EndDateTime = $null; Scope = '/' })
                }
                $s
            }
            $script:menu = [System.Collections.Queue]::new([object[]]@('Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate

            Should -Invoke Wait-GateMenuKey -Exactly -Times 0
        }
    }
}
