# Lagrede tenant-profiler: oppstartsvelger, "ny tenant — lagre?" etter innlogging og
# [T] Change tenant i menyen. Lageret (profiles.json) er state skrevet av EntraGate selv,
# holdt adskilt fra config.json som er innstillinger redigert for hånd. Alt her kjører
# uten Graph SDK: SDK-cmdletene er stubber, Read-Host er en kø.

BeforeAll {
    function Invoke-MgGraphRequest { [CmdletBinding()] param($Method, $Uri, $OutputType) }
    function Write-Cyber { param($Text, $Tag, $Color) }
    . "$PSScriptRoot/../Private/Auth.ps1"       # Test-GateGuid, Test-GateInteractiveHost
    . "$PSScriptRoot/../Private/Config.ps1"     # Get-GateConfig (profilnavn fra config)
    . "$PSScriptRoot/../Private/Duration.ps1"
    . "$PSScriptRoot/../Private/UI.ps1"         # Read-GateRequiredInput
    . "$PSScriptRoot/../Private/Profiles.ps1"
    # UI.ps1 definerte den ekte Write-Cyber; demp den igjen, men samle teksten.
    function Write-Cyber { param($Text, $Tag, $Color) $script:cyber += [pscustomobject]@{ Text = $Text; Tag = $Tag } }
    $script:cyber       = @()
    $script:GateSession = @{}

    $script:TidA = '11111111-1111-4111-8111-111111111111'
    $script:TidB = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'
    $script:TidC = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'

    function New-TempStorePath { Join-Path ([IO.Path]::GetTempPath()) "gate-profiles-$([guid]::NewGuid()).json" }
    function Remove-TempStore {
        param($Path)
        foreach ($f in @($Path, "$Path.tmp")) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
    }
}

Describe 'Profillager — Import/Save/Set/Remove' {
    BeforeEach { $script:store = New-TempStorePath; $script:GateProfileWarned = $false; $script:cyber = @() }
    AfterEach  { Remove-TempStore $script:store }

    It 'Er tomt når filen mangler' {
        $s = Import-GateProfileStore -Path $script:store
        @($s.Profiles).Count | Should -Be 0
        @($s.Declined).Count | Should -Be 0
        @(Get-GateProfiles -Path $script:store).Count | Should -Be 0
    }
    It 'Set-GateProfile legger til, og Get-GateProfiles sorterer på navn' {
        Set-GateProfile -TenantId $script:TidB -Name 'Spirhed'    -Domain 'spirhed.onmicrosoft.com'   -Account 'a@spirhed.onmicrosoft.com'   -Path $script:store | Out-Null
        Set-GateProfile -TenantId $script:TidA -Name 'Northwind Traders' -Domain 'northwindtraders.onmicrosoft.com' -Account 'b@northwindtraders.onmicrosoft.com' -Path $script:store | Out-Null
        $p = @(Get-GateProfiles -Path $script:store)
        $p.Count       | Should -Be 2
        $p[0].Name     | Should -Be 'Northwind Traders'
        $p[1].Name     | Should -Be 'Spirhed'
        $p[0].TenantId | Should -Be $script:TidA
    }
    It 'Oppdaterer på tenant-GUID uten å blanke feltene som ikke er oppgitt' {
        Set-GateProfile -TenantId $script:TidA -Name 'Northwind Traders' -Domain 'northwindtraders.onmicrosoft.com' -Path $script:store | Out-Null
        Set-GateProfile -TenantId $script:TidA.ToUpper() -Account 'new@northwindtraders.onmicrosoft.com' -Touch -Path $script:store | Out-Null
        $p = @(Get-GateProfiles -Path $script:store)
        $p.Count       | Should -Be 1
        $p[0].Name     | Should -Be 'Northwind Traders'
        $p[0].Domain   | Should -Be 'northwindtraders.onmicrosoft.com'
        $p[0].Account  | Should -Be 'new@northwindtraders.onmicrosoft.com'
        $p[0].LastUsed | Should -Not -BeNullOrEmpty
    }
    It 'Normaliserer GUID og domene til små bokstaver; navn og konto beholdes som skrevet' {
        $p = Set-GateProfile -TenantId $script:TidA.ToUpper() -Name ' Northwind Traders ' -Domain 'NorthwindTraders.OnMicrosoft.com' -Account 'Admin@NorthwindTraders.onmicrosoft.com' -Path $script:store
        $p.TenantId | Should -Be $script:TidA
        $p.Domain   | Should -Be 'northwindtraders.onmicrosoft.com'
        $p.Name     | Should -Be 'Northwind Traders'
        $p.Account  | Should -Be 'Admin@NorthwindTraders.onmicrosoft.com'
    }
    It 'Avviser noe som ikke er en tenant-GUID' {
        { Set-GateProfile -TenantId 'northwindtraders.onmicrosoft.com' -Name 'x' -Path $script:store } | Should -Throw '*tenant GUID*'
    }
    It 'LastUsed overlever en rundtur gjennom JSON som tidspunkt' {
        Set-GateProfile -TenantId $script:TidA -Name 'A' -Touch -Path $script:store | Out-Null
        $p = (Get-GateProfiles -Path $script:store)[0]
        $p.LastUsed | Should -BeOfType ([datetimeoffset])
        ([datetimeoffset]::UtcNow - $p.LastUsed).TotalMinutes | Should -BeLessThan 1
    }
    It 'Én profil serialiseres fortsatt som liste' {
        Set-GateProfile -TenantId $script:TidA -Name 'A' -Path $script:store | Out-Null
        (Get-Content -LiteralPath $script:store -Raw) | Should -Match '"profiles":\s*\['
    }
    It 'Remove-GateProfile fjerner og sier fra om det skjedde' {
        Set-GateProfile -TenantId $script:TidA -Name 'A' -Path $script:store | Out-Null
        Remove-GateProfile -TenantId $script:TidA -Path $script:store | Should -BeTrue
        Remove-GateProfile -TenantId $script:TidA -Path $script:store | Should -BeFalse
        @(Get-GateProfiles -Path $script:store).Count | Should -Be 0
    }
    It '"Ikke spør igjen" huskes per tenant, og oppheves når tenanten lagres likevel' {
        Add-GateDeclinedTenant -TenantId $script:TidA.ToUpper() -Path $script:store
        Add-GateDeclinedTenant -TenantId $script:TidA -Path $script:store   # idempotent
        @((Import-GateProfileStore -Path $script:store).Declined) | Should -Be @($script:TidA)
        Set-GateProfile -TenantId $script:TidA -Name 'A' -Path $script:store | Out-Null
        @((Import-GateProfileStore -Path $script:store).Declined).Count | Should -Be 0
    }
    It 'Ignorerer en ødelagt fil uten å kaste — profiler må aldri stoppe en innlogging' {
        'not json {{{' | Set-Content -LiteralPath $script:store
        { Get-GateProfiles -Path $script:store } | Should -Not -Throw
        @(Get-GateProfiles -Path $script:store).Count | Should -Be 0
        # Varsles én gang, ikke ved hvert kall.
        Get-GateProfiles -Path $script:store | Out-Null
        @($script:cyber | Where-Object Tag -eq 'WARN').Count | Should -Be 1
    }
    It 'Dropper oppføringer uten gyldig tenantId, dubletter og ugyldige declined-verdier' {
        @"
{ "version": 1,
  "profiles": [
    { "name": "Good", "tenantId": "$($script:TidA)", "domain": "a.onmicrosoft.com" },
    { "name": "Dup",  "tenantId": "$($script:TidA.ToUpper())" },
    { "name": "NoId" },
    { "name": "BadId", "tenantId": "not-a-guid" }
  ],
  "declined": [ "$($script:TidB)", "junk", "" ]
}
"@ | Set-Content -LiteralPath $script:store
        $s = Import-GateProfileStore -Path $script:store
        @($s.Profiles).Count | Should -Be 1
        $s.Profiles[0].Name  | Should -Be 'Good'
        @($s.Declined)       | Should -Be @($script:TidB)
    }
    It 'Skriver atomisk (ingen .tmp blir liggende) og oppretter katalogen' {
        $dir  = Join-Path ([IO.Path]::GetTempPath()) "gate-profiles-dir-$([guid]::NewGuid())"
        $path = Join-Path $dir 'profiles.json'
        try {
            Set-GateProfile -TenantId $script:TidA -Name 'A' -Path $path | Out-Null
            Test-Path -LiteralPath $path       | Should -BeTrue
            Test-Path -LiteralPath "$path.tmp" | Should -BeFalse
        } finally { if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force } }
    }
}

Describe 'Find-GateProfile — -Tenant som GUID, domene eller profilnavn' {
    BeforeAll {
        $script:profiles = @(
            [pscustomobject]@{ Name = 'Northwind Traders'; TenantId = $script:TidA; Domain = 'northwindtraders.onmicrosoft.com'; Account = 'x'; LastUsed = $null }
            [pscustomobject]@{ Name = 'Spirhed';    TenantId = $script:TidB; Domain = 'spirhed.onmicrosoft.com';   Account = 'y'; LastUsed = $null }
        )
    }
    It 'Matcher GUID uavhengig av store/små bokstaver' {
        (Find-GateProfile -Value $script:TidB.ToUpper() -Profiles $script:profiles).Name | Should -Be 'Spirhed'
    }
    It 'Matcher domene' {
        (Find-GateProfile -Value 'NorthwindTraders.onmicrosoft.com' -Profiles $script:profiles).TenantId | Should -Be $script:TidA
    }
    It 'Matcher profilnavn, så `gate -Tenant "northwind traders"` virker' {
        (Find-GateProfile -Value 'northwind traders' -Profiles $script:profiles).TenantId | Should -Be $script:TidA
    }
    It 'Gir null uten treff, uten verdi og uten profiler' {
        Find-GateProfile -Value 'contoso.onmicrosoft.com' -Profiles $script:profiles | Should -BeNullOrEmpty
        Find-GateProfile -Value '' -Profiles $script:profiles | Should -BeNullOrEmpty
        Find-GateProfile -Value 'Spirhed' -Profiles @() | Should -BeNullOrEmpty
    }
    It 'En GUID matcher aldri et navn' {
        $odd = @([pscustomobject]@{ Name = $script:TidC; TenantId = $script:TidA; Domain = ''; Account = ''; LastUsed = $null })
        Find-GateProfile -Value $script:TidC -Profiles $odd | Should -BeNullOrEmpty
    }
}

Describe 'Select-GateProfile — velgeren' {
    BeforeAll {
        $script:profiles = @(
            [pscustomobject]@{ Name = 'Northwind Traders'; TenantId = $script:TidA; Domain = 'northwindtraders.onmicrosoft.com'; Account = 'a@northwindtraders.onmicrosoft.com'; LastUsed = [datetimeoffset]::UtcNow.AddDays(-3) }
            [pscustomobject]@{ Name = 'Spirhed';    TenantId = $script:TidB; Domain = 'spirhed.onmicrosoft.com';   Account = 'b@spirhed.onmicrosoft.com';   LastUsed = [datetimeoffset]::UtcNow.AddDays(-1) }
        )
    }
    BeforeEach {
        $script:out = @()
        Mock Write-Host { $script:out += "$Object" }
        Mock Test-GateInteractiveHost { $true }
    }
    It 'Enter velger profilen den cachede innloggingen hører til (den som logger inn stille)' {
        Mock Read-Host { '' }
        $pick = Select-GateProfile -Profiles $script:profiles -CachedTenantId $script:TidA.ToUpper()
        $pick.Action           | Should -Be 'Profile'
        $pick.Profile.TenantId | Should -Be $script:TidA
        ($script:out -join "`n") | Should -Match 'cached sign-in'
    }
    It 'Uten cached treff: Enter velger sist brukte profil' {
        Mock Read-Host { '' }
        (Select-GateProfile -Profiles $script:profiles -CachedTenantId $script:TidC).Profile.TenantId | Should -Be $script:TidB
    }
    It 'Et tall velger den profilen' {
        Mock Read-Host { '1' }
        (Select-GateProfile -Profiles $script:profiles).Profile.Name | Should -Be 'Northwind Traders'
    }
    It 'N spør etter en annen tenant' {
        $script:q = [System.Collections.Queue]::new([object[]]@('n', 'contoso.onmicrosoft.com'))
        Mock Read-Host { $script:q.Dequeue() }
        $pick = Select-GateProfile -Profiles $script:profiles
        $pick.Action | Should -Be 'Tenant'
        $pick.Tenant | Should -Be 'contoso.onmicrosoft.com'
    }
    It 'M går til Manage, Q avslutter' {
        Mock Read-Host { 'm' }
        (Select-GateProfile -Profiles $script:profiles).Action | Should -Be 'Manage'
        Mock Read-Host { 'Q' }
        (Select-GateProfile -Profiles $script:profiles).Action | Should -Be 'Quit'
    }
    It 'Ugyldig valg spør igjen i stedet for å gå videre' {
        $script:q = [System.Collections.Queue]::new([object[]]@('x', '9', '2'))
        Mock Read-Host { $script:q.Dequeue() }
        (Select-GateProfile -Profiles $script:profiles).Profile.Name | Should -Be 'Spirhed'
        Should -Invoke Read-Host -Exactly -Times 3
    }
    It 'Fra menyen (-AllowBack): Enter og B går tilbake, nåværende tenant markeres' {
        Mock Read-Host { '' }
        $pick = Select-GateProfile -Profiles $script:profiles -CurrentTenantId $script:TidB -AllowBack
        $pick.Action | Should -Be 'Back'
        ($script:out -join "`n") | Should -Match 'current'
        Mock Read-Host { 'b' }
        (Select-GateProfile -Profiles $script:profiles -AllowBack).Action | Should -Be 'Back'
    }
    It 'Uten profiler (fra menyen) tilbys fortsatt N og B' {
        $script:q = [System.Collections.Queue]::new([object[]]@('N', $script:TidC))
        Mock Read-Host { $script:q.Dequeue() }
        $pick = Select-GateProfile -Profiles @() -AllowBack
        $pick.Action | Should -Be 'Tenant'
        $pick.Tenant | Should -Be $script:TidC
    }
}

Describe 'Update-GateProfileFromSignIn — etter innlogging' {
    BeforeEach {
        $script:store = New-TempStorePath
        $script:cyber = @()
        Mock Write-Host { }
        Mock Test-GateInteractiveHost { $true }
        Mock Invoke-MgGraphRequest {
            [pscustomobject]@{ value = @([pscustomobject]@{ verifiedDomains = @(
                [pscustomobject]@{ name = 'northwindtraders.com';             isDefault = $true;  isInitial = $false }
                [pscustomobject]@{ name = 'NorthwindTraders.onmicrosoft.com'; isDefault = $false; isInitial = $true }
            ) }) }
        }
    }
    AfterEach { Remove-TempStore $script:store }

    It 'Kjent tenant: oppdaterer konto og sist brukt stille, uten spørsmål' {
        Set-GateProfile -TenantId $script:TidA -Name 'Northwind Traders' -Domain 'northwindtraders.onmicrosoft.com' -Account 'old@northwindtraders.onmicrosoft.com' -Path $script:store | Out-Null
        Mock Read-Host { throw 'no prompt expected' }
        $p = Update-GateProfileFromSignIn -TenantId $script:TidA.ToUpper() -Account 'new@northwindtraders.onmicrosoft.com' -TenantName 'Northwind Traders' -Path $script:store
        $p.Account  | Should -Be 'new@northwindtraders.onmicrosoft.com'
        $p.LastUsed | Should -Not -BeNullOrEmpty
        $p.Name     | Should -Be 'Northwind Traders'
        Should -Invoke Read-Host -Exactly -Times 0
    }
    It 'Ny tenant, Y + Enter: lagres med org-navnet som navn og initial-domenet fra Graph' {
        $script:q = [System.Collections.Queue]::new([object[]]@('y', ''))
        Mock Read-Host { $script:q.Dequeue() }
        $p = Update-GateProfileFromSignIn -TenantId $script:TidA -Account 'consultant-01@northwindtraders.onmicrosoft.com' -TenantName 'Northwind Traders' -Path $script:store
        $p.Name    | Should -Be 'Northwind Traders'
        $p.Domain  | Should -Be 'northwindtraders.onmicrosoft.com'   # isInitial foran isDefault, små bokstaver
        $p.Account | Should -Be 'consultant-01@northwindtraders.onmicrosoft.com'
        (Get-GateProfiles -Path $script:store)[0].TenantId | Should -Be $script:TidA
        @($script:cyber | Where-Object { $_.Tag -eq 'OK' -and $_.Text -match "Saved profile 'Northwind Traders'" }).Count | Should -Be 1
    }
    It 'Ny tenant: Enter alene på "lagre?" betyr ja, og eget navn overstyrer forslaget' {
        $script:q = [System.Collections.Queue]::new([object[]]@('', 'NT Prod'))
        Mock Read-Host { $script:q.Dequeue() }
        (Update-GateProfileFromSignIn -TenantId $script:TidA -Account 'a@b.c' -TenantName 'Northwind Traders' -Path $script:store).Name | Should -Be 'NT Prod'
    }
    It 'Org-navnet er bare GUID-en (oppslaget feilet): navn må skrives inn, tomt svar spør igjen' {
        $script:q = [System.Collections.Queue]::new([object[]]@('y', '', 'Typed Name'))
        Mock Read-Host { $script:q.Dequeue() }
        (Update-GateProfileFromSignIn -TenantId $script:TidA -Account 'a@b.c' -TenantName $script:TidA -Path $script:store).Name | Should -Be 'Typed Name'
    }
    It 'Ny tenant, n: lagres ikke, og neste innlogging spør ikke igjen' {
        Mock Read-Host { 'n' }
        Update-GateProfileFromSignIn -TenantId $script:TidA -Account 'a@b.c' -TenantName 'Northwind Traders' -Path $script:store | Should -BeNullOrEmpty
        @(Get-GateProfiles -Path $script:store).Count | Should -Be 0
        Should -Invoke Read-Host -Exactly -Times 1
        Update-GateProfileFromSignIn -TenantId $script:TidA -Account 'a@b.c' -TenantName 'Northwind Traders' -Path $script:store | Should -BeNullOrEmpty
        Should -Invoke Read-Host -Exactly -Times 1   # fortsatt bare det første spørsmålet
    }
    It 'Headless: spør aldri, lagrer ingenting' {
        Mock Test-GateInteractiveHost { $false }
        Mock Read-Host { throw 'no prompt expected' }
        Update-GateProfileFromSignIn -TenantId $script:TidA -Account 'a@b.c' -TenantName 'Northwind Traders' -Path $script:store | Should -BeNullOrEmpty
        Should -Invoke Read-Host -Exactly -Times 0
    }
    It 'Navnet i config.json ("name") vinner over org-navnet som forslag' {
        $cfg = Join-Path ([IO.Path]::GetTempPath()) "gate-cfg-$([guid]::NewGuid()).json"
        $oldEnv = $env:ENTRAGATE_CONFIG
        try {
            "{ `"tenants`": { `"$($script:TidA)`": { `"name`": `"NT (prod)`" } } }" | Set-Content -LiteralPath $cfg
            $env:ENTRAGATE_CONFIG = $cfg
            $script:GateConfigCache = $null
            $script:q = [System.Collections.Queue]::new([object[]]@('y', ''))
            Mock Read-Host { $script:q.Dequeue() }
            (Update-GateProfileFromSignIn -TenantId $script:TidA -Account 'a@b.c' -TenantName 'Northwind Traders' -Path $script:store).Name | Should -Be 'NT (prod)'
        } finally {
            $env:ENTRAGATE_CONFIG = $oldEnv
            $script:GateConfigCache = $null
            if (Test-Path -LiteralPath $cfg) { Remove-Item -LiteralPath $cfg -Force }
        }
    }
    It 'Graph-feil ved domeneoppslag: profilen lagres likevel, uten domene' {
        Mock Invoke-MgGraphRequest { throw 'Forbidden' }
        $script:q = [System.Collections.Queue]::new([object[]]@('y', ''))
        Mock Read-Host { $script:q.Dequeue() }
        $p = Update-GateProfileFromSignIn -TenantId $script:TidA -Account 'a@b.c' -TenantName 'Northwind Traders' -Path $script:store
        $p.Name   | Should -Be 'Northwind Traders'
        $p.Domain | Should -Be ''
    }
    It 'Kaster aldri — en uskrivbar sti gir en advarsel, ikke en stoppet sesjon' {
        'placeholder' | Set-Content -LiteralPath $script:store          # en FIL der katalogen skulle vært
        $bad = Join-Path $script:store 'sub/profiles.json'
        $script:q = [System.Collections.Queue]::new([object[]]@('y', ''))
        Mock Read-Host { $script:q.Dequeue() }
        { Update-GateProfileFromSignIn -TenantId $script:TidA -Account 'a@b.c' -TenantName 'X' -Path $bad } | Should -Not -Throw
        @($script:cyber | Where-Object Tag -eq 'WARN').Count | Should -BeGreaterOrEqual 1
    }
}

Describe 'Invoke-GateProfileManager — gi nytt navn, fjern, legg til nåværende' {
    BeforeEach {
        $script:store = New-TempStorePath
        $script:cyber = @()
        Mock Write-Host { }
        Mock Test-GateInteractiveHost { $true }
        Set-GateProfile -TenantId $script:TidA -Name 'Northwind Traders' -Domain 'northwindtraders.onmicrosoft.com' -Path $script:store | Out-Null
        Set-GateProfile -TenantId $script:TidB -Name 'Spirhed'    -Domain 'spirhed.onmicrosoft.com'   -Path $script:store | Out-Null
    }
    AfterEach { Remove-TempStore $script:store }

    It 'Enter går rett tilbake' {
        Mock Read-Host { '' }
        Invoke-GateProfileManager -Path $script:store
        Should -Invoke Read-Host -Exactly -Times 1
    }
    It 'Gir nytt navn' {
        $script:q = [System.Collections.Queue]::new([object[]]@('1', 'r', 'Northwind Traders AS', ''))
        Mock Read-Host { $script:q.Dequeue() }
        Invoke-GateProfileManager -Path $script:store
        (Find-GateProfile -Value $script:TidA -Profiles (Get-GateProfiles -Path $script:store)).Name | Should -Be 'Northwind Traders AS'
    }
    It 'Fjerner etter bekreftelse; N avbryter' {
        $script:q = [System.Collections.Queue]::new([object[]]@('2', 'd', 'n', '2', 'd', 'y', ''))
        Mock Read-Host { $script:q.Dequeue() }
        Invoke-GateProfileManager -Path $script:store
        $left = @(Get-GateProfiles -Path $script:store)
        $left.Count   | Should -Be 1
        $left[0].Name | Should -Be 'Northwind Traders'
    }
    It '[A] legger til nåværende tenant når den ikke er lagret (veien tilbake etter "n")' {
        Add-GateDeclinedTenant -TenantId $script:TidC -Path $script:store
        Mock Invoke-MgGraphRequest {
            [pscustomobject]@{ value = @([pscustomobject]@{ verifiedDomains = @([pscustomobject]@{ name = 'contoso.onmicrosoft.com'; isInitial = $true; isDefault = $true }) }) }
        }
        $script:q = [System.Collections.Queue]::new([object[]]@('a', '', ''))
        Mock Read-Host { $script:q.Dequeue() }
        Invoke-GateProfileManager -Current @{ TenantId = $script:TidC; Account = 'me@contoso.onmicrosoft.com'; Name = 'Contoso' } -Path $script:store
        $p = Find-GateProfile -Value $script:TidC -Profiles (Get-GateProfiles -Path $script:store)
        $p.Name   | Should -Be 'Contoso'
        $p.Domain | Should -Be 'contoso.onmicrosoft.com'
        @((Import-GateProfileStore -Path $script:store).Declined).Count | Should -Be 0
    }
    It 'Ugyldig nummer spør igjen' {
        $script:q = [System.Collections.Queue]::new([object[]]@('7', ''))
        Mock Read-Host { $script:q.Dequeue() }
        Invoke-GateProfileManager -Path $script:store
        Should -Invoke Read-Host -Exactly -Times 2
    }
}
