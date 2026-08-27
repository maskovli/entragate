# Resolve-GateGraphVersion lives in EntraGate.psm1 (it must run before anything is
# dot-sourced), so it is exercised through InModuleScope rather than dot-sourcing.
# Requires Microsoft.Graph.Authentication to be installed, same as the module itself.

BeforeAll {
    Import-Module "$PSScriptRoot/../EntraGate.psd1" -Force -ErrorAction Stop
}

Describe 'Resolve-GateGraphVersion' {

    BeforeAll {
        # Fakes for the two providers so the tests do not depend on what is installed.
        $script:mk = {
            param([hashtable]$NameToVersions)
            $rows = foreach ($n in $NameToVersions.Keys) {
                foreach ($v in $NameToVersions[$n]) { [pscustomobject]@{ Name = $n; Version = [version]$v } }
            }
            $rows
        }
        $script:auth      = 'Microsoft.Graph.Authentication'
        $script:workloads = @('Microsoft.Graph.Users', 'Microsoft.Graph.Groups')
    }

    It 'Velger høyeste versjon som alle installerte moduler deler' {
        $avail = & $script:mk @{
            'Microsoft.Graph.Authentication' = @('2.26.1', '2.34.0', '2.37.0')
            'Microsoft.Graph.Users'          = @('2.26.1', '2.34.0')
            'Microsoft.Graph.Groups'         = @('2.26.1', '2.34.0')
        }
        InModuleScope EntraGate -Parameters @{ avail = $avail; auth = $script:auth; wl = $script:workloads } {
            $r = Resolve-GateGraphVersion -AuthModule $auth -WorkloadNames $wl `
                    -AvailableProvider { $avail } -LoadedProvider { @() }
            # 2.37.0 finnes bare for Authentication; å pinne dit ville brutt lazy import
            # av workloadene med "assembly with same name is already loaded".
            $r.Version | Should -Be ([version]'2.34.0')
            $r.Skew.Count | Should -Be 0
        }
    }

    It 'Ignorerer versjoner under minimumskravet' {
        $avail = & $script:mk @{
            'Microsoft.Graph.Authentication' = @('2.10.0', '2.26.1')
            'Microsoft.Graph.Users'          = @('2.10.0', '2.26.1')
            'Microsoft.Graph.Groups'         = @('2.26.1')
        }
        InModuleScope EntraGate -Parameters @{ avail = $avail; auth = $script:auth; wl = $script:workloads } {
            $r = Resolve-GateGraphVersion -AuthModule $auth -WorkloadNames $wl `
                    -AvailableProvider { $avail } -LoadedProvider { @() }
            $r.Version | Should -Be ([version]'2.26.1')
        }
    }

    It 'Fungerer når ingen workload-modul er installert (kun dashboard)' {
        $avail = & $script:mk @{ 'Microsoft.Graph.Authentication' = @('2.26.1') }
        InModuleScope EntraGate -Parameters @{ avail = $avail; auth = $script:auth; wl = $script:workloads } {
            $r = Resolve-GateGraphVersion -AuthModule $auth -WorkloadNames $wl `
                    -AvailableProvider { $avail } -LoadedProvider { @() }
            $r.Version      | Should -Be ([version]'2.26.1')
            $r.Aligned.Count | Should -Be 0
        }
    }

    It 'Rapporterer skew når en workload mangler den valgte versjonen' {
        # Users finnes bare på 2.20.0 -> ingen felles versjon. Loaderen skal likevel
        # laste (Authentication holder for dashboardet) og flagge Users som skew,
        # slik at feilen først treffer den funksjonen som faktisk trenger modulen.
        $avail = & $script:mk @{
            'Microsoft.Graph.Authentication' = @('2.26.1')
            'Microsoft.Graph.Users'          = @('2.20.0')
            'Microsoft.Graph.Groups'         = @('2.26.1')
        }
        InModuleScope EntraGate -Parameters @{ avail = $avail; auth = $script:auth; wl = $script:workloads } {
            $r = Resolve-GateGraphVersion -AuthModule $auth -WorkloadNames $wl `
                    -AvailableProvider { $avail } -LoadedProvider { @() }
            $r.Version | Should -Be ([version]'2.26.1')
            $r.Skew    | Should -Contain 'Microsoft.Graph.Users'
            $r.Aligned | Should -Contain 'Microsoft.Graph.Groups'
        }
    }

    It 'Kaster med installasjonshint når Authentication mangler' {
        $avail = & $script:mk @{ 'Microsoft.Graph.Users' = @('2.26.1') }
        InModuleScope EntraGate -Parameters @{ avail = $avail; auth = $script:auth; wl = $script:workloads } {
            { Resolve-GateGraphVersion -AuthModule $auth -WorkloadNames $wl `
                -AvailableProvider { $avail } -LoadedProvider { @() } } |
              Should -Throw -ExpectedMessage '*Install-Module Microsoft.Graph.Authentication*'
        }
    }

    It 'Retter seg etter en Graph-modul som allerede er lastet' {
        # Lastede assemblies kan ikke lastes ut, så en nyere installert versjon
        # må ikke velges foran den som alt kjører i prosessen.
        $avail = & $script:mk @{
            'Microsoft.Graph.Authentication' = @('2.26.1', '2.37.0')
            'Microsoft.Graph.Users'          = @('2.26.1', '2.37.0')
            'Microsoft.Graph.Groups'         = @('2.26.1', '2.37.0')
        }
        $loaded = & $script:mk @{ 'Microsoft.Graph.Authentication' = @('2.26.1') }
        InModuleScope EntraGate -Parameters @{ avail = $avail; loaded = $loaded; auth = $script:auth; wl = $script:workloads } {
            $r = Resolve-GateGraphVersion -AuthModule $auth -WorkloadNames $wl `
                    -AvailableProvider { $avail } -LoadedProvider { $loaded }
            $r.Version | Should -Be ([version]'2.26.1')
        }
    }

    It 'Kaster når moduler alt er lastet på ulike versjoner' {
        $avail = & $script:mk @{
            'Microsoft.Graph.Authentication' = @('2.26.1')
            'Microsoft.Graph.Users'          = @('2.26.1')
            'Microsoft.Graph.Groups'         = @('2.26.1')
        }
        $loaded = & $script:mk @{
            'Microsoft.Graph.Authentication' = @('2.26.1')
            'Microsoft.Graph.Users'          = @('2.37.0')
        }
        InModuleScope EntraGate -Parameters @{ avail = $avail; loaded = $loaded; auth = $script:auth; wl = $script:workloads } {
            { Resolve-GateGraphVersion -AuthModule $auth -WorkloadNames $wl `
                -AvailableProvider { $avail } -LoadedProvider { $loaded } } |
              Should -Throw -ExpectedMessage '*mixed versions*'
        }
    }
}

Describe 'Import-GateGraphModule' {
    It 'Gir en handlingsrettet feil med riktig versjon når modulen mangler' {
        InModuleScope EntraGate {
            { Import-GateGraphModule -Name 'Microsoft.Graph.NotARealModule' } |
              Should -Throw -ExpectedMessage "*Install-Module Microsoft.Graph.NotARealModule -RequiredVersion $script:GateGraphVersion*"
        }
    }
    It 'Er idempotent for en modul som alt er importert' {
        InModuleScope EntraGate {
            { Import-GateGraphModule -Name 'Microsoft.Graph.Authentication' } | Should -Not -Throw
        }
    }
}
