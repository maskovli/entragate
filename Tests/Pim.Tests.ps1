# New-GatePimDirActivationBody bestemmer wire-formatet for Directory-aktivering (rå REST,
# så alt i hashtabellen går uendret på ledningen). Regresjonsdekning for feilen der den
# read-only navigasjonsegenskapen activatedUsing ble sendt som streng og Graph avviste
# HVER aktivering med 400 "Property activatedUsing in payload has a value that does not
# match schema."

BeforeAll {
    Import-Module "$PSScriptRoot/../EntraGate.psd1" -Force -ErrorAction Stop
    $script:item = [pscustomobject]@{
        Category               = 'Directory'
        Name                   = 'Application Administrator'
        Scope                  = 'Tenant'
        Dir_RoleDefinitionId   = '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3'
        Dir_ScopeId            = '/'
        Dir_EligibilitySchedId = 'sched-123'
    }
}

Describe 'New-GatePimDirActivationBody' {

    It 'Sender aldri activatedUsing (read-only navigasjonsegenskap -> 400 for alle roller)' {
        InModuleScope EntraGate -Parameters @{ item = $script:item } {
            $b = New-GatePimDirActivationBody -Item $item -PrincipalId 'me-id' -Iso 'PT4H' -Justification 'j'
            $b.Keys | Should -Not -Contain 'activatedUsing'
            ($b | ConvertTo-Json -Depth 6) | Should -Not -Match 'activatedUsing'
        }
    }

    It 'Binder til eligibility-schedulen via targetScheduleId (skrivbar streng-egenskap)' {
        InModuleScope EntraGate -Parameters @{ item = $script:item } {
            $b = New-GatePimDirActivationBody -Item $item -PrincipalId 'me-id' -Iso 'PT4H' -Justification 'j'
            $b.targetScheduleId | Should -Be 'sched-123'
        }
    }

    It 'Utelater targetScheduleId når raden mangler schedule-id' {
        InModuleScope EntraGate -Parameters @{ item = $script:item } {
            $bare = [pscustomobject]@{
                Dir_RoleDefinitionId = $item.Dir_RoleDefinitionId
                Dir_ScopeId          = '/'
                Dir_EligibilitySchedId = $null
            }
            (New-GatePimDirActivationBody -Item $bare -PrincipalId 'me-id' -Iso 'PT1H').Keys |
                Should -Not -Contain 'targetScheduleId'
        }
    }

    It 'Bygger selfActivate med AfterDuration og varigheten uendret' {
        InModuleScope EntraGate -Parameters @{ item = $script:item } {
            $b = New-GatePimDirActivationBody -Item $item -PrincipalId 'me-id' -Iso 'PT2H30M' -Justification 'j'
            $b.action                            | Should -Be 'selfActivate'
            $b.principalId                       | Should -Be 'me-id'
            $b.roleDefinitionId                  | Should -Be $item.Dir_RoleDefinitionId
            $b.directoryScopeId                  | Should -Be '/'
            $b.scheduleInfo.expiration.type      | Should -Be 'AfterDuration'
            $b.scheduleInfo.expiration.duration  | Should -Be 'PT2H30M'
        }
    }

    It 'Tar bare med ticketInfo når ticket faktisk er oppgitt' {
        InModuleScope EntraGate -Parameters @{ item = $script:item } {
            (New-GatePimDirActivationBody -Item $item -PrincipalId 'p' -Iso 'PT1H').Keys |
                Should -Not -Contain 'ticketInfo'
            $b = New-GatePimDirActivationBody -Item $item -PrincipalId 'p' -Iso 'PT1H' -TicketNumber 'CHG-42'
            $b.ticketInfo.ticketNumber | Should -Be 'CHG-42'
            $b.ticketInfo.ticketSystem | Should -Be 'N/A'
        }
    }
}
