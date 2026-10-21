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
    $script:TidA = '5633285f-092f-4734-a031-449f0e1030ad'
    $script:TidB = 'df55caf0-d133-463b-8185-15182f501a6d'
}
AfterAll {
    $env:ENTRAGATE_PROFILES = $script:oldProfilesEnv
    if (Test-Path -LiteralPath $script:profilesPath) { Remove-Item -LiteralPath $script:profilesPath -Force }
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
            Set-GateProfile -TenantId $a -Name 'Fred Olsen' -Domain 'fredolsen.onmicrosoft.com' -Account 'x@fredolsen.onmicrosoft.com' -Path $p | Out-Null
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

            Start-EntraGate -Tenant 'fred olsen' -NoDashboard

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
            # Oppstart: 2 = Spirhed (= nåværende). Menyen: T, 1 = Fred Olsen, deretter Q i den nye sesjonen.
            $script:menu = [System.Collections.Queue]::new([object[]]@('2', 'T', '1', 'Q'))
            Mock Read-Host { $script:menu.Dequeue() }

            Start-EntraGate -NoDashboard

            $script:connect.Count         | Should -Be 2
            $script:connect[0].TenantId   | Should -Be $b
            $script:connect[0].ForceLogin | Should -BeFalse
            $script:connect[1].TenantId   | Should -Be $a
            $script:connect[1].ForceLogin | Should -BeTrue
            Should -Invoke Read-Host -Exactly -Times 4
            @($script:cyber | Where-Object { $_.Tag -eq 'AUTH' -and $_.Text -match 'Fred Olsen' }).Count | Should -Be 1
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
