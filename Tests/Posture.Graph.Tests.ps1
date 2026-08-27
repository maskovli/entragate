# Foundation tests for the EntraPosture read-status contract.
#
# Resolve-PostureGraphError and New-PostureResult are the two functions whose
# misbehaviour produces confident WRONG answers rather than visible failures — a missing
# scope rendered as "0 findings" reads as a clean bill of health. They are tested against
# synthetic payloads, with no Graph connection anywhere.

BeforeAll {
    Import-Module "$PSScriptRoot/../posture/EntraPosture.psd1" -Force
}

Describe 'New-PostureResult' {

    It 'Counts records only when the read succeeded' {
        $r = New-PostureResult -Status Ok -Items @(1, 2, 3)
        $r.Count | Should -Be 3
    }

    It 'Leaves Count null on every non-Ok status, so "could not read" is never rendered as zero' {
        foreach ($s in 'Denied', 'NotLicensed', 'Empty', 'Throttled', 'Error', 'Skipped', 'Unknown') {
            $r = New-PostureResult -Status $s -Items @()
            $r.Count | Should -BeNullOrEmpty -Because "$s must not report a count"
            $r.Status | Should -Be $s
        }
    }

    It 'Leaves Count null even when a failed read somehow carried items' {
        # Defence in depth: a partial page collected before a mid-paging failure must not
        # be presented as a complete count.
        $r = New-PostureResult -Status Denied -Items @(1, 2)
        $r.Count | Should -BeNullOrEmpty
        $r.Items.Count | Should -Be 2
    }

    It 'Always returns Items as an array, never null' {
        # Asserted without piping: PowerShell unrolls an empty collection to nothing on
        # the pipeline, which would make a correct empty array look like $null. The
        # guarantee that matters to a consumer is that .Items is always enumerable.
        foreach ($r in @(
                (New-PostureResult -Status Empty),
                (New-PostureResult -Status Ok -Items @()),
                (New-PostureResult -Status Ok -Items @(1)))) {
            $null -eq $r.Items | Should -BeFalse
            $r.Items -is [System.Object[]] | Should -BeTrue
        }
    }

    It 'Drops nulls out of Items so a sparse Graph page does not inflate the count' {
        $r = New-PostureResult -Status Ok -Items @(1, $null, 2)
        $r.Count | Should -Be 2
    }

    It 'Distinguishes Empty from Denied — a real zero from an unreadable one' {
        $empty  = New-PostureResult -Status Empty  -Items @()
        $denied = New-PostureResult -Status Denied -Items @()
        $empty.Status  | Should -Not -Be $denied.Status
        $empty.Count   | Should -BeNullOrEmpty
        $denied.Count  | Should -BeNullOrEmpty
    }

    It 'Rejects a status outside the contract' {
        { New-PostureResult -Status 'Fine' } | Should -Throw
    }
}

Describe 'Resolve-PostureGraphError' {

    Context 'Licence gate' {
        It 'Classifies the premium-tenant error as NotLicensed, not Denied' {
            # Getting this wrong sends a consultant hunting a permissions problem that
            # does not exist. The tenant needs a licence, not a role.
            $msg = "Neither tenant is B2C or tenant doesn't have premium license"
            $r = Resolve-PostureGraphError -Message $msg
            $r.Status | Should -Be 'NotLicensed'
            $r.Reason | Should -Match 'P1 or P2'
        }

        It 'Recognises the RequestFromNonPremiumTenantOrB2CTenant error code' {
            (Resolve-PostureGraphError -Message 'RequestFromNonPremiumTenantOrB2CTenant').Status |
                Should -Be 'NotLicensed'
        }

        It 'Says the finding is unavailable rather than absent' {
            (Resolve-PostureGraphError -Message 'NonPremiumTenant').Reason |
                Should -Match 'unavailable.*not absent'
        }

        It 'Puts the licence gate ahead of the 403 branch when both could match' {
            # Graph returns 403 alongside the premium message. Licence must win: telling a
            # customer to grant a role they already hold wastes a cycle and looks incompetent.
            $r = Resolve-PostureGraphError -Message "Authorization_RequestDenied: tenant doesn't have premium license" -StatusCode 403
            $r.Status | Should -Be 'NotLicensed'
        }
    }

    Context 'Authorisation' {
        It 'Classifies 403 as Denied' {
            (Resolve-PostureGraphError -Message 'Access is denied' -StatusCode 403).Status | Should -Be 'Denied'
        }

        It 'Classifies 401 as Denied' {
            (Resolve-PostureGraphError -Message 'Unauthorized' -StatusCode 401).Status | Should -Be 'Denied'
        }

        It 'Recognises Authorization_RequestDenied without a status code' {
            (Resolve-PostureGraphError -Message 'Authorization_RequestDenied').Status | Should -Be 'Denied'
        }

        It 'Names the directory role, not just the scope' {
            # Delegated access is scope INTERSECT *active* role. A PIM-eligible but
            # unactivated Reports Reader gets 403 with a technically perfect token, so a
            # scope-only diagnosis sends people down the wrong path entirely.
            $r = Resolve-PostureGraphError -Message 'Insufficient privileges' -StatusCode 403
            $r.Reason | Should -Match 'Reports Reader'
            $r.Reason | Should -Match 'active'
        }

        It 'Is not retryable' {
            (Resolve-PostureGraphError -Message 'Forbidden' -StatusCode 403).Retryable | Should -BeFalse
        }
    }

    Context 'Throttling' {
        It 'Reports Throttled only once the retry budget is spent' {
            $r = Resolve-PostureGraphError -Message 'Too many requests' -StatusCode 429 -RetriesExhausted
            $r.Status | Should -Be 'Throttled'
        }

        It 'Does not report Throttled while retries remain — the read may still succeed' {
            (Resolve-PostureGraphError -Message 'Too many requests' -StatusCode 429).Status |
                Should -Not -Be 'Throttled'
        }

        It 'Says re-running works, so it is not read as a tenant finding' {
            $r = Resolve-PostureGraphError -Message 'throttled' -StatusCode 429 -RetriesExhausted
            $r.Reason | Should -Match 'Re-run'
            $r.Reason | Should -Match 'not a tenant finding'
        }
    }

    Context 'Service and resource errors' {
        It 'Treats 5xx as a retryable Error, not a finding' {
            $r = Resolve-PostureGraphError -Message 'Internal server error' -StatusCode 503
            $r.Status    | Should -Be 'Error'
            $r.Retryable | Should -BeTrue
        }

        It 'Treats 404 as Empty — genuinely not configured, nothing withheld' {
            # An unconfigured cross-tenant partner or absent optional policy is a real
            # answer about the tenant. Reporting it as Denied would invent a permissions gap.
            (Resolve-PostureGraphError -Message 'ResourceNotFound' -StatusCode 404).Status | Should -Be 'Empty'
        }

        It 'Falls back to Error and preserves the original message' {
            $r = Resolve-PostureGraphError -Message 'Something unusual happened'
            $r.Status | Should -Be 'Error'
            $r.Reason | Should -Be 'Something unusual happened'
        }

        It 'Handles an empty message without throwing' {
            (Resolve-PostureGraphError -Message '').Status | Should -Be 'Error'
            (Resolve-PostureGraphError).Status             | Should -Be 'Error'
        }
    }
}

Describe 'Caveat registration' {

    BeforeEach { Reset-PostureRun }

    It 'Starts empty after a reset, so a re-run in one session is clean' {
        (Get-PostureCaveat).Count | Should -Be 0
    }

    It 'Records everything needed to render the caveats table' {
        Add-PostureCaveat -Section 'devices' -Source 'deviceManagement/managedDevices' `
            -Status 'Denied' -Reason 'no scope' -Scope 'DeviceManagementManagedDevices.Read.All' `
            -Role 'Reports Reader' -Impact 'Compliance depth inferred from Entra only'
        $c = @(Get-PostureCaveat)[0]
        $c.Section | Should -Be 'devices'
        $c.Status  | Should -Be 'Denied'
        $c.Scope   | Should -Be 'DeviceManagementManagedDevices.Read.All'
        $c.Impact  | Should -Match 'inferred'
    }

    It 'Preserves registration order' {
        Add-PostureCaveat -Section 'a' -Source 's1' -Status 'Denied' -Impact 'i1'
        Add-PostureCaveat -Section 'b' -Source 's2' -Status 'Empty'  -Impact 'i2'
        @(Get-PostureCaveat).Section -join ',' | Should -Be 'a,b'
    }

    It 'Requires an Impact — a caveat nobody can act on is noise' {
        # Checked through parameter metadata rather than by omitting the argument: a
        # missing mandatory parameter PROMPTS, which hangs a non-interactive test run.
        $p = (Get-Command Add-PostureCaveat).Parameters['Impact']
        @($p.Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] -and $_.Mandatory }).Count |
            Should -BeGreaterThan 0
    }
}

Describe 'Get-PostureSignInWindow' {

    It 'Caps a request beyond retention and says why' {
        # Silently returning 7 days for a -Days 90 request is how a false "no legacy
        # authentication observed" reaches a customer.
        $w = Get-PostureSignInWindow -RequestedDays 90 -RetentionDays 30
        $w.RequestedDays | Should -Be 90
        $w.EffectiveDays | Should -Be 30
        $w.CapReason     | Should -Match 'capped'
        $w.CapReason     | Should -Match '30'
    }

    It 'Caps to 7 days on a Free tenant' {
        (Get-PostureSignInWindow -RequestedDays 30 -RetentionDays 7).EffectiveDays | Should -Be 7
    }

    It 'Leaves a request inside retention untouched, with no cap reason' {
        $w = Get-PostureSignInWindow -RequestedDays 14 -RetentionDays 30
        $w.EffectiveDays | Should -Be 14
        $w.CapReason     | Should -BeNullOrEmpty
    }

    It 'Accepts exactly the retention ceiling without capping' {
        $w = Get-PostureSignInWindow -RequestedDays 30 -RetentionDays 30
        $w.EffectiveDays | Should -Be 30
        $w.CapReason     | Should -BeNullOrEmpty
    }

    It 'Floors a nonsensical window at one day' {
        (Get-PostureSignInWindow -RequestedDays 0 -RetentionDays 30).EffectiveDays | Should -Be 1
    }

    It 'Emits a UTC ISO-8601 window matching the effective day count' {
        $w = Get-PostureSignInWindow -RequestedDays 7 -RetentionDays 30
        $w.From | Should -Match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$'
        $w.To   | Should -Match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$'
        [int]((([datetime]$w.To) - ([datetime]$w.From)).TotalDays) | Should -Be 7
    }
}

Describe 'Get-PostureRequiredScope' {

    It 'Declares every scope with the reads that need it' {
        $s = Get-PostureRequiredScope
        $s.Keys | Should -Contain 'AuditLog.Read.All'
        $s['AuditLog.Read.All'] | Should -Not -BeNullOrEmpty
    }

    It 'Includes Directory.Read.All — signIns fails intermittently without it' {
        (Get-PostureRequiredScope -NamesOnly) | Should -Contain 'Directory.Read.All'
    }

    It 'Includes Policy.Read.ConditionalAccess — without it applied-policy telemetry is silently empty' {
        (Get-PostureRequiredScope -NamesOnly) | Should -Contain 'Policy.Read.ConditionalAccess'
    }

    It 'Requests no write scope' {
        (Get-PostureRequiredScope -NamesOnly) | Should -Not -Match 'ReadWrite'
    }
}
