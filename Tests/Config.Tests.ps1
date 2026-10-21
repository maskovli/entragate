BeforeAll {
    function Write-Cyber { param($Text, $Tag, $Color) }
    . "$PSScriptRoot/../Private/Config.ps1"
}

Describe 'Merge-GateConfig' {
    It 'Senere lag vinner over tidligere' {
        $m = Merge-GateConfig -Layer @(
            @{ A = 'default'; B = 'keep' },
            @{ A = 'override' }
        )
        $m.A | Should -Be 'override'
        $m.B | Should -Be 'keep'
    }
    It 'Ignorerer null og tomme verdier, så de ikke sletter et default' {
        $m = Merge-GateConfig -Layer @(
            @{ A = 'default' },
            @{ A = $null },
            @{ A = '' }
        )
        $m.A | Should -Be 'default'
    }
    It 'Tåler tomme lag' {
        $m = Merge-GateConfig -Layer @(@{ A = 1 }, $null, @{})
        $m.A | Should -Be 1
    }
    It 'Beholder falske verdier som faktisk er satt' {
        # $false er en gyldig innstilling og må ikke behandles som "ikke satt".
        $m = Merge-GateConfig -Layer @(@{ IncludeReviews = $true }, @{ IncludeReviews = $false })
        $m.IncludeReviews | Should -BeFalse
    }
}

Describe 'ConvertTo-GateConfigTable' {
    It 'Mapper camelCase JSON-nøkler til kanoniske navn' {
        $t = ConvertTo-GateConfigTable ([pscustomobject]@{
            breakGlassExclusionGroup = 'G'
            breakGlassPrefix         = 'p'
            dashboardBudgetSeconds   = 42
        })
        $t.BreakGlassExclusionGroup | Should -Be 'G'
        $t.BreakGlassPrefix         | Should -Be 'p'
        $t.DashboardBudgetSeconds   | Should -Be 42
    }
    It 'Mapper "name" til Name, så et lagret tenant-profilnavn kan hentes fra config' {
        (ConvertTo-GateConfigTable ([pscustomobject]@{ name = 'Contoso' })).Name | Should -Be 'Contoso'
    }
    It 'Forkaster ukjente nøkler, så en skrivefeil ikke blir en stille innstilling' {
        $t = ConvertTo-GateConfigTable ([pscustomobject]@{ breakGlassPrefx = 'typo'; _comment = 'x' })
        $t.Keys | Should -Not -Contain 'breakGlassPrefx'
        $t.Count | Should -Be 0
    }
    It 'Tåler null' {
        (ConvertTo-GateConfigTable $null).Count | Should -Be 0
    }
}

Describe 'Select-GateTenantConfigKey' {
    It 'Matcher på tenant-GUID' {
        Select-GateTenantConfigKey -Keys @('df55caf0-d133-463b-8185-15182f501a6d', 'other') `
            -TenantId 'df55caf0-d133-463b-8185-15182f501a6d' | Should -Be 'df55caf0-d133-463b-8185-15182f501a6d'
    }
    It 'Matcher på kontoens domene' {
        Select-GateTenantConfigKey -Keys @('contoso.onmicrosoft.com') `
            -TenantId 'abc' -Account 'user@contoso.onmicrosoft.com' | Should -Be 'contoso.onmicrosoft.com'
    }
    It 'Matcher på verifisert domene' {
        Select-GateTenantConfigKey -Keys @('contoso.com') `
            -TenantId 'abc' -Domains @('contoso.onmicrosoft.com', 'contoso.com') | Should -Be 'contoso.com'
    }
    It 'Er ikke case-sensitivt' {
        Select-GateTenantConfigKey -Keys @('Contoso.OnMicrosoft.Com') `
            -TenantId 'abc' -Account 'user@contoso.onmicrosoft.com' | Should -Be 'Contoso.OnMicrosoft.Com'
    }
    It 'Returnerer null uten treff' {
        Select-GateTenantConfigKey -Keys @('a.com') -TenantId 'abc' -Account 'u@b.com' | Should -BeNullOrEmpty
    }
    It 'Returnerer null uten nøkler' {
        Select-GateTenantConfigKey -Keys @() -TenantId 'abc' | Should -BeNullOrEmpty
    }
    It 'Prioriterer tenant-id foran domene når begge finnes som nøkler' {
        Select-GateTenantConfigKey -Keys @('contoso.onmicrosoft.com', 'tid-1') `
            -TenantId 'tid-1' -Account 'u@contoso.onmicrosoft.com' | Should -Be 'tid-1'
    }
}

Describe 'Get-GateConfig' {

    BeforeEach {
        $script:cfgFile = Join-Path ([IO.Path]::GetTempPath()) "gate-cfg-$([guid]::NewGuid()).json"
        # Import-GateConfigFile memoiserer per sesjon; nullstill mellom hvert case.
        $script:GateConfigCache  = $null
        $script:GateConfigWarned = $false
    }
    AfterEach {
        if (Test-Path -LiteralPath $script:cfgFile) { Remove-Item -LiteralPath $script:cfgFile -Force }
        $script:GateConfigCache = $null
    }

    It 'Gir generiske defaults uten config-fil' {
        $c = Get-GateConfig -Path $script:cfgFile
        $c.BreakGlassExclusionGroup | Should -Be 'CA-Exclude-BreakGlass'
        $c.BreakGlassPrefix         | Should -Be 'breakglass'
        $c.BreakGlassCount          | Should -Be 2
        $c.Name                     | Should -BeNullOrEmpty
    }

    It 'Defaults inneholder ingen kundespesifikke navn' {
        # Modulen skal kunne brukes hos vilkårlig kunde uten endring.
        $c = Get-GateConfig -Path $script:cfgFile
        $c.BreakGlassExclusionGroup | Should -Not -Match 'CA90|spirhed'
        $c.BreakGlassPrefix         | Should -Not -Match 'brkglss|shbtg'
    }

    It 'Overstyrer via default-blokken' {
        '{ "default": { "breakGlassPrefix": "emergency" } }' | Set-Content -LiteralPath $script:cfgFile
        (Get-GateConfig -Path $script:cfgFile).BreakGlassPrefix | Should -Be 'emergency'
    }

    It 'Tenant-blokk vinner over default-blokk' {
        @'
{
  "default": { "breakGlassPrefix": "generic" },
  "tenants": { "tid-1": { "breakGlassPrefix": "custom", "breakGlassExclusionGroup": "CA-X" } }
}
'@ | Set-Content -LiteralPath $script:cfgFile
        $c = Get-GateConfig -TenantId 'tid-1' -Path $script:cfgFile
        $c.BreakGlassPrefix         | Should -Be 'custom'
        $c.BreakGlassExclusionGroup | Should -Be 'CA-X'
    }

    It 'Bruker default-blokk for en tenant uten egen oppføring' {
        @'
{
  "default": { "breakGlassPrefix": "generic" },
  "tenants": { "tid-1": { "breakGlassPrefix": "custom" } }
}
'@ | Set-Content -LiteralPath $script:cfgFile
        (Get-GateConfig -TenantId 'tid-2' -Path $script:cfgFile).BreakGlassPrefix | Should -Be 'generic'
    }

    It 'Ignorerer ødelagt config i stedet for å stoppe oppstart' {
        'not json at all {{{' | Set-Content -LiteralPath $script:cfgFile
        { Get-GateConfig -Path $script:cfgFile } | Should -Not -Throw
        (Get-GateConfig -Path $script:cfgFile).BreakGlassPrefix | Should -Be 'breakglass'
    }
}
