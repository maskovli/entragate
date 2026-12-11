# Get-GateAzScopes decides which subscriptions Azure resource PIM is probed against.
# Regression cover for the cross-tenant bug: without a tenant filter it returned every
# subscription the account could reach, and each foreign one produced an
# "InvalidAuthenticationTokenTenant / access token is from the wrong issuer" warning.

BeforeAll {
    Import-Module "$PSScriptRoot/../EntraGate.psd1" -Force -ErrorAction Stop

    # Mock needs a command to attach to. GitHub-hosted runners ship Az.Accounts, a
    # contributor's machine often does not, and without this stub every test below fails
    # there with "Could not find Command Get-AzSubscription". An advanced function, so the
    # -ErrorAction/-WarningAction the production code passes bind as on the real cmdlet.
    if (-not (Get-Command Get-AzSubscription -ErrorAction SilentlyContinue)) {
        function global:Get-AzSubscription { [CmdletBinding()] param([string]$TenantId) }
        $script:AzSubscriptionStubbed = $true
    }
}

AfterAll {
    if ($script:AzSubscriptionStubbed) { Remove-Item Function:\Get-AzSubscription -ErrorAction SilentlyContinue }
}

Describe 'Get-GateAzScopes' {

    Context 'Explicit scopes supplied' {
        It 'Bruker oppgitte scopes uten å spørre Azure' {
            InModuleScope EntraGate {
                Mock Get-AzSubscription { throw 'should not be called' }
                $r = Get-GateAzScopes -AzureScopes @('/subscriptions/aaa', '/subscriptions/bbb')
                $r | Should -Be @('/subscriptions/aaa', '/subscriptions/bbb')
                Should -Invoke Get-AzSubscription -Times 0
            }
        }
    }

    Context 'Tenant filtering' {
        It 'Spør bare om abonnementer i den innloggede tenanten' {
            InModuleScope EntraGate {
                $script:askedTenant = $null
                Mock Get-MgContext { [pscustomobject]@{ TenantId = 'df55caf0-d133-463b-8185-15182f501a6d' } }
                Mock Get-AzSubscription {
                    $script:askedTenant = $TenantId
                    @([pscustomobject]@{ Id = 'sub-1'; State = 'Enabled' })
                }
                $r = Get-GateAzScopes
                # Uten dette filteret ble fremmede tenants sine abonnementer også returnert.
                $script:askedTenant | Should -Be 'df55caf0-d133-463b-8185-15182f501a6d'
                $r | Should -Be @('/subscriptions/sub-1')
            }
        }

        It 'Bruker en GUID som er sendt inn direkte' {
            InModuleScope EntraGate {
                $script:askedTenant = $null
                Mock Get-MgContext { [pscustomobject]@{ TenantId = 'ctx-tenant' } }
                Mock Get-AzSubscription {
                    $script:askedTenant = $TenantId
                    @([pscustomobject]@{ Id = 'sub-1'; State = 'Enabled' })
                }
                Get-GateAzScopes -TenantId '11111111-2222-3333-4444-555555555555' | Out-Null
                $script:askedTenant | Should -Be '11111111-2222-3333-4444-555555555555'
            }
        }

        It 'Faller tilbake på Graph-konteksten når -TenantId er et domene' {
            # Get-AzSubscription -TenantId krever GUID; et domene ville feilet.
            InModuleScope EntraGate {
                $script:askedTenant = $null
                Mock Get-MgContext { [pscustomobject]@{ TenantId = 'df55caf0-d133-463b-8185-15182f501a6d' } }
                Mock Get-AzSubscription {
                    $script:askedTenant = $TenantId
                    @([pscustomobject]@{ Id = 'sub-1'; State = 'Enabled' })
                }
                Get-GateAzScopes -TenantId 'contoso.onmicrosoft.com' | Out-Null
                $script:askedTenant | Should -Be 'df55caf0-d133-463b-8185-15182f501a6d'
            }
        }
    }

    Context 'Subscription state' {
        It 'Hopper over abonnementer som ikke er Enabled' {
            InModuleScope EntraGate {
                Mock Get-MgContext { [pscustomobject]@{ TenantId = 'tid' } }
                Mock Get-AzSubscription {
                    @(
                        [pscustomobject]@{ Id = 'ok';       State = 'Enabled' }
                        [pscustomobject]@{ Id = 'disabled'; State = 'Disabled' }
                        [pscustomobject]@{ Id = 'warned';   State = 'Warned' }
                    )
                }
                $r = Get-GateAzScopes
                $r | Should -Be @('/subscriptions/ok')
            }
        }
    }

    Context 'Failures are non-fatal' {
        It 'Returnerer tom liste og advarer når Azure ikke kan spørres' {
            InModuleScope EntraGate {
                Mock Get-MgContext { [pscustomobject]@{ TenantId = 'tid' } }
                Mock Get-AzSubscription { throw 'no azure session' }
                Mock Write-Warning { }
                $r = Get-GateAzScopes
                @($r).Count | Should -Be 0
                Should -Invoke Write-Warning -Times 1
            }
        }

        It 'Returnerer tom liste når tenanten ikke har abonnementer' {
            InModuleScope EntraGate {
                Mock Get-MgContext { [pscustomobject]@{ TenantId = 'tid' } }
                Mock Get-AzSubscription { @() }
                @(Get-GateAzScopes).Count | Should -Be 0
            }
        }
    }
}
