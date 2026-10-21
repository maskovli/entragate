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

Describe 'Get-GatePimPolicyFailure' {
    It 'Kjenner igjen policy-reglene som bare betyr "input mangler"' {
        InModuleScope EntraGate {
            Get-GatePimPolicyFailure '[RoleAssignmentRequestPolicyValidationFailed] The following policy rules failed: ["TicketingRule"]' | Should -Be 'Ticketing'
            Get-GatePimPolicyFailure 'rules failed: ["JustificationRule"]' | Should -Be 'Justification'
            Get-GatePimPolicyFailure 'rules failed: ["ExpirationRule"]'    | Should -Be 'Expiration'
            Get-GatePimPolicyFailure 'rules failed: ["MfaRule"]'           | Should -Be 'Mfa'
            Get-GatePimPolicyFailure 'Something else entirely'             | Should -BeNullOrEmpty
            Get-GatePimPolicyFailure ''                                    | Should -BeNullOrEmpty
        }
    }
}

Describe 'Invoke-GatePim Activate — manglende input avbryter ikke flyten' {
    # Regresjonen: tom justification kastet "Justification cannot be empty." og hele
    # EntraGate-sesjonen døde; en TicketingRule-avvisning fra Graph ble bare listet som
    # feil, så operatøren måtte gjøre hele valget på nytt for å legge inn ticket.

    BeforeAll {
        $script:row = [pscustomobject]@{
            Category = 'Directory'; Name = 'Application Administrator'; Scope = 'Tenant'
            ActiveNow = $false; IsSeparator = $false
            Dir_RoleDefinitionId = '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3'; Dir_ScopeId = '/'; Dir_EligibilitySchedId = 'sched-123'
        }
    }
    AfterAll {
        InModuleScope EntraGate { $script:GateSession.GraphConnected = $false }
    }

    It 'Spør om justification igjen ved tomt svar, og en TicketingRule-avvisning gir ticket-prompt og nytt forsøk på SAMME rolle' {
        InModuleScope EntraGate -Parameters @{ row = $script:row } {
            $script:GateSession.GraphConnected = $true
            Mock Import-GateGraphModule   { }
            Mock Test-GateInteractiveHost { $true }
            Mock Write-Cyber              { }
            Mock Build-GatePimEligible    { @($row) }
            Mock Select-GateItems         { @($row) }

            $script:justificationPrompts = 0
            Mock Read-Host {
                switch -Regex ("$Prompt") {
                    '^Duration'        { '1h' }
                    '^Justification'   { $script:justificationPrompts++; if ($script:justificationPrompts -eq 1) { '' } else { 'Change 1234' } }
                    'ticket number\?'  { 'n' }
                    '^Ticket system'   { 'ServiceNow' }
                    '^Ticket number'   { 'INC-1' }
                    default            { throw "unexpected prompt: $Prompt" }
                }
            }
            $script:activations = @()
            Mock Invoke-GatePimActivateDir {
                $script:activations += [pscustomobject]@{ Justification = $Justification; TicketSystem = $TicketSystem; TicketNumber = $TicketNumber; Iso = $Iso }
                if ($script:activations.Count -eq 1) {
                    throw '[RoleAssignmentRequestPolicyValidationFailed] The following policy rules failed: ["TicketingRule"]'
                }
                [pscustomobject]@{ Category = 'Directory'; Role = $Item.Name; Scope = $Item.Scope; Status = 'Provisioned'; RequestId = 'req-1'; Requested = $Iso }
            }

            { Invoke-GatePim -PimAction Activate -Target Directory | Out-Null } | Should -Not -Throw

            $script:justificationPrompts          | Should -Be 2
            $script:activations.Count             | Should -Be 2
            $script:activations[0].TicketNumber   | Should -BeNullOrEmpty
            $script:activations[1].TicketSystem   | Should -Be 'ServiceNow'
            $script:activations[1].TicketNumber   | Should -Be 'INC-1'
            $script:activations[1].Justification  | Should -Be 'Change 1234'
            $script:activations[1].Iso            | Should -Be 'PT1H'
        }
    }

    It 'En avvisning som ikke kan fikses med mer input (MfaRule) rapporteres som feil uten nytt forsøk' {
        InModuleScope EntraGate -Parameters @{ row = $script:row } {
            $script:GateSession.GraphConnected = $true
            Mock Import-GateGraphModule   { }
            Mock Test-GateInteractiveHost { $true }
            $script:cyber = @()
            Mock Write-Cyber { $script:cyber += [pscustomobject]@{ Text = $Text; Tag = $Tag } }
            Mock Build-GatePimEligible    { @($row) }
            Mock Select-GateItems         { @($row) }
            Mock Read-Host {
                switch -Regex ("$Prompt") {
                    '^Duration'       { '1h' }
                    '^Justification'  { 'Change 1234' }
                    'ticket number\?' { 'n' }
                    default           { throw "unexpected prompt: $Prompt" }
                }
            }
            Mock Invoke-GatePimActivateDir { throw 'The following policy rules failed: ["MfaRule"]' }

            { Invoke-GatePim -PimAction Activate -Target Directory | Out-Null } | Should -Not -Throw

            Should -Invoke Invoke-GatePimActivateDir -Exactly -Times 1
            @($script:cyber | Where-Object { $_.Tag -eq 'ERR' -and $_.Text -match 'MfaRule' }).Count | Should -Be 1
        }
    }
}
