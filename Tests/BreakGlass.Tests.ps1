BeforeAll {
    . "$PSScriptRoot/../Public/Invoke-GateBreakGlass.ps1"
}

Describe 'Test-GateNeverExpire' {

    It 'Er sann når DisablePasswordExpiration er satt' {
        Test-GateNeverExpire 'DisablePasswordExpiration' | Should -BeTrue
    }
    It 'Er sann når det er én av flere policyer' {
        Test-GateNeverExpire 'None, DisablePasswordExpiration' | Should -BeTrue
    }
    It 'Er usann for None' {
        Test-GateNeverExpire 'None' | Should -BeFalse
    }
    It 'Er usann for tom verdi' {
        Test-GateNeverExpire '' | Should -BeFalse
    }
}

Describe 'Get-GateBreakGlassVerdict' {

    It 'Healthy når alle krav er oppfylt, ingen problemer' {
        $v = Get-GateBreakGlassVerdict -Enabled $true -HasGlobalAdmin $true -NeverExpire $true -HasPasskey $true -CaExcluded $true
        $v.Healthy | Should -BeTrue
        $v.Problems.Count | Should -Be 0
    }
    It 'Ikke healthy når passkey mangler' {
        $v = Get-GateBreakGlassVerdict -Enabled $true -HasGlobalAdmin $true -NeverExpire $true -HasPasskey $false -CaExcluded $true
        $v.Healthy | Should -BeFalse
        $v.Problems | Should -Contain 'no passkey/FIDO2 method'
    }
    It 'Ikke healthy når GA mangler' {
        $v = Get-GateBreakGlassVerdict -Enabled $true -HasGlobalAdmin $false -NeverExpire $true -HasPasskey $true -CaExcluded $true
        $v.Healthy | Should -BeFalse
        $v.Problems | Should -Contain 'no permanent Global Admin'
    }
    It 'Ikke healthy når CA-eksklusjon mangler' {
        $v = Get-GateBreakGlassVerdict -Enabled $true -HasGlobalAdmin $true -NeverExpire $true -HasPasskey $true -CaExcluded $false
        $v.Problems | Should -Contain 'not excluded from all CA'
    }
    It 'Lister alle problemer når alt feiler' {
        $v = Get-GateBreakGlassVerdict -Enabled $false -HasGlobalAdmin $false -NeverExpire $false -HasPasskey $false -CaExcluded $false
        $v.Healthy | Should -BeFalse
        $v.Problems.Count | Should -Be 5
    }
}
