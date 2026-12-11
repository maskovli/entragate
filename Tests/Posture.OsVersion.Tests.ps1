# OS version normalisation and support judgement.
#
# The cases here are the ones that silently corrupt a device census rather than failing
# visibly: a shared client/Server build, a pre-Big-Sur macOS string, a vendor-patched
# Android version, and a stale lifecycle table. Each produces a plausible-looking wrong
# answer if handled naively, which is why they are pinned.

BeforeAll {
    Import-Module "$PSScriptRoot/../posture/EntraPosture.psd1" -Force
    $script:Lifecycle = Get-PostureOsLifecycle
}

Describe 'ConvertTo-PostureOsVersion — Windows' {

    It 'Takes the generation from the build, not the meaningless 10.0 prefix' {
        # Windows 11 reports 10.0.* too. Reading the prefix would label every Windows 11
        # device "Windows 10".
        $v = ConvertTo-PostureOsVersion -Version '10.0.26100.2033' -OperatingSystem 'Windows'
        $v.Generation | Should -Be 'Windows 11'
        $v.Build      | Should -Be 26100
        $v.Revision   | Should -Be 2033
    }

    It 'Separates Windows 10 from Windows 11 at build 22000' {
        (ConvertTo-PostureOsVersion -Version '10.0.19045.4046' -OperatingSystem 'Windows').Generation | Should -Be 'Windows 10'
        (ConvertTo-PostureOsVersion -Version '10.0.22000.2652' -OperatingSystem 'Windows').Generation | Should -Be 'Windows 11'
    }

    It 'Flags a build shared with Windows Server as Ambiguous when the OS string is silent' {
        # 26100 is both Windows 11 24H2 and Server 2025. A census must be able to show
        # these separately rather than asserting a guess.
        (ConvertTo-PostureOsVersion -Version '10.0.26100.2033' -OperatingSystem 'Windows').Confidence | Should -Be 'Ambiguous'
        (ConvertTo-PostureOsVersion -Version '10.0.22631.4317' -OperatingSystem 'Windows').Confidence | Should -Be 'Exact'
    }

    It 'Resolves the ambiguity when the OS string says Server' {
        $v = ConvertTo-PostureOsVersion -Version '10.0.26100.2033' -OperatingSystem 'Windows Server 2025'
        $v.Generation | Should -Be 'Windows Server'
        $v.Confidence | Should -Be 'Exact'
    }

    It 'Tolerates a missing revision component' {
        $v = ConvertTo-PostureOsVersion -Version '10.0.26100' -OperatingSystem 'Windows'
        $v.Build    | Should -Be 26100
        $v.Revision | Should -BeNullOrEmpty
    }
}

Describe 'ConvertTo-PostureOsVersion — macOS' {

    It 'Reads the major from the SECOND component before Big Sur' {
        # "Mac OS X 10.15.7" is Catalina. Treating the string uniformly collapses every
        # pre-Big-Sur Mac into one bogus "macOS 10" bucket.
        $v = ConvertTo-PostureOsVersion -Version '10.15.7' -OperatingSystem 'Mac OS X'
        $v.Generation | Should -Be 'macOS (pre-11)'
        $v.Major      | Should -Be 15
        $v.ReleaseId  | Should -Be '10.15'
    }

    It 'Reads the major from the FIRST component from Big Sur onward' {
        (ConvertTo-PostureOsVersion -Version '11.7.10' -OperatingSystem 'macOS').Major | Should -Be 11
        (ConvertTo-PostureOsVersion -Version '15.3.1'  -OperatingSystem 'macOS').Major | Should -Be 15
    }

    It 'Handles the year-based numbering Apple moved to at 26' {
        $v = ConvertTo-PostureOsVersion -Version '26.1' -OperatingSystem 'macOS'
        $v.Generation | Should -Be 'macOS'
        $v.Major      | Should -Be 26
    }

    It 'Recognises the Intune spelling of the platform' {
        (ConvertTo-PostureOsVersion -Version '15.3.1' -OperatingSystem 'macMDM').Platform | Should -Be 'macOS'
    }

    It 'Does not confuse 10.15 Catalina with 15 Sequoia' {
        # Both normalise to Major 15. Only Generation separates them, and support status
        # depends on getting this right.
        $catalina = ConvertTo-PostureOsVersion -Version '10.15.7' -OperatingSystem 'Mac OS X'
        $sequoia  = ConvertTo-PostureOsVersion -Version '15.3.1'  -OperatingSystem 'macOS'
        $catalina.Major | Should -Be $sequoia.Major
        $catalina.Generation | Should -Not -Be $sequoia.Generation
    }
}

Describe 'ConvertTo-PostureOsVersion — mobile and edge cases' {

    It 'Extracts the major from a vendor-patched Android string' {
        $v = ConvertTo-PostureOsVersion -Version '13 QP1A.190711.020' -OperatingSystem 'Android'
        $v.Platform | Should -Be 'Android'
        $v.Major    | Should -Be 13
    }

    It 'Distinguishes iPadOS from iOS' {
        (ConvertTo-PostureOsVersion -Version '18.2' -OperatingSystem 'iPadOS').Platform | Should -Be 'iPadOS'
        (ConvertTo-PostureOsVersion -Version '18.2' -OperatingSystem 'iOS').Platform    | Should -Be 'iOS'
    }

    It 'Marks unparseable input Unparsed rather than defaulting to a version' {
        # A device with no readable version must land in an explicit unknown bucket. Any
        # default here becomes a fabricated census row.
        foreach ($bad in @('', 'banana', 'unknown')) {
            $v = ConvertTo-PostureOsVersion -Version $bad -OperatingSystem 'Windows'
            $v.Confidence | Should -Be 'Unparsed'
            $v.Build      | Should -BeNullOrEmpty
            $v.Major      | Should -BeNullOrEmpty
        }
    }

    It 'Survives a null version' {
        (ConvertTo-PostureOsVersion -Version $null -OperatingSystem 'Windows').Confidence | Should -Be 'Unparsed'
    }

    It 'Still classifies the platform when the version is unusable' {
        (ConvertTo-PostureOsVersion -Version '' -OperatingSystem 'macOS').Platform | Should -Be 'macOS'
    }
}

Describe 'Get-PostureOsSupportStatus' {

    BeforeAll {
        # Judge every verdict against a fixed day, not the clock. The shipped table holds real
        # end-of-updates dates, so a clock-driven test flips as those dates pass: 23H2 went from
        # EditionDependent to Unsupported on 2026-11-10 and turned CI red with no code change.
        # 2026-10-01 is inside the window this table was compiled for (asOf 2026-08-25): 23H2
        # straddles its two dates, 24H2 is ending soon, 25H2 is supported.
        #
        # The table is loaded again under the pinned clock, so its age is judged on that day too.
        # The copy loaded on the real clock is kept for the one test whose job is to fail when
        # the shipped table has gone stale: that test should be the only red line, with its
        # own message, not the trigger for every verdict test below.
        $script:ShippedLifecycle = $script:Lifecycle
        Mock Get-Date -ModuleName EntraPosture { [datetime]::new(2026, 10, 1, 12, 0, 0) }
        $script:Lifecycle = Get-PostureOsLifecycle
    }

    AfterAll {
        $script:Lifecycle = $script:ShippedLifecycle
    }

    It 'Loads a lifecycle table that is not stale' {
        $script:ShippedLifecycle.Loaded  | Should -BeTrue
        $script:ShippedLifecycle.IsStale | Should -BeFalse -Because ('a shipped table must be current when committed; refresh {0} (asOf {1}, stale after {2} days)' -f
            $script:ShippedLifecycle.Path, $script:ShippedLifecycle.AsOf, $script:ShippedLifecycle.StaleAfterDays)
    }

    It 'Names the release for a supported Windows build' {
        $v = ConvertTo-PostureOsVersion -Version '10.0.26200.9168' -OperatingSystem 'Windows'
        $s = Get-PostureOsSupportStatus -OsVersion $v -Lifecycle $script:Lifecycle
        $s.ReleaseName | Should -Be 'Windows 11 25H2'
        $s.Status      | Should -Be 'Supported'
    }

    It 'Reports EditionDependent when Home/Pro has ended but Enterprise has not' {
        # Neither extreme is acceptable: the earlier date raises a false "unsupported"
        # against a supported Enterprise fleet, the later hides a Home/Pro cliff. Graph
        # does not report the edition, so say exactly that.
        $v = ConvertTo-PostureOsVersion -Version '10.0.22631.7517' -OperatingSystem 'Windows'
        $s = Get-PostureOsSupportStatus -OsVersion $v -Lifecycle $script:Lifecycle
        $s.Status | Should -Be 'EditionDependent'
        $s.Reason | Should -Match 'Enterprise/Education'
        $s.Reason | Should -Match 'Home/Pro'
    }

    It 'Reports both end-of-updates dates so the edition split is actionable' {
        $v = ConvertTo-PostureOsVersion -Version '10.0.26100.2033' -OperatingSystem 'Windows'
        $s = Get-PostureOsSupportStatus -OsVersion $v -Lifecycle $script:Lifecycle
        $s.EndOfUpdates         | Should -Not -BeNullOrEmpty
        $s.EndOfUpdatesConsumer | Should -Not -BeNullOrEmpty
        $s.EndOfUpdates         | Should -Not -Be $s.EndOfUpdatesConsumer
    }

    It 'Reports Unsupported once every edition has passed end of updates' {
        $v = ConvertTo-PostureOsVersion -Version '10.0.19045.4046' -OperatingSystem 'Windows'
        (Get-PostureOsSupportStatus -OsVersion $v -Lifecycle $script:Lifecycle).Status | Should -Be 'Unsupported'
    }

    It 'Names a Windows Server build correctly instead of as a client release' {
        # Build 26100 is both Windows 11 24H2 and Server 2025. Naming a Server after a
        # client release AND judging it against a client date would be a wrong finding.
        $v = ConvertTo-PostureOsVersion -Version '10.0.26100.2033' -OperatingSystem 'Windows Server 2025'
        $s = Get-PostureOsSupportStatus -OsVersion $v -Lifecycle $script:Lifecycle
        $s.ReleaseName | Should -Be 'Windows Server 2025'
        $s.Status      | Should -Be 'NotAssessed'
        $s.Reason      | Should -Match 'out of scope'
    }

    It 'Reports pre-Big-Sur macOS as Unsupported, not as the same-numbered modern release' {
        $v = ConvertTo-PostureOsVersion -Version '10.15.7' -OperatingSystem 'Mac OS X'
        $s = Get-PostureOsSupportStatus -OsVersion $v -Lifecycle $script:Lifecycle
        $s.ReleaseName | Should -Be 'Catalina'
        $s.Status      | Should -Be 'Unsupported'
    }

    It 'Measures Apple releases by distance and makes no EOL claim' {
        # Apple publishes no end-of-life dates. "Current + 2" is convention, not
        # commitment, so the output must not present a date it invented.
        $v = ConvertTo-PostureOsVersion -Version '15.3.1' -OperatingSystem 'macOS'
        $s = Get-PostureOsSupportStatus -OsVersion $v -Lifecycle $script:Lifecycle
        $s.EndOfUpdates   | Should -BeNullOrEmpty
        $s.ReleasesBehind | Should -Not -BeNullOrEmpty
        $s.Reason         | Should -Match 'no end-of-life dates'
    }

    It 'Returns NotAssessed for a release newer than the table' {
        $v = ConvertTo-PostureOsVersion -Version '10.0.99999.1' -OperatingSystem 'Windows'
        $s = Get-PostureOsSupportStatus -OsVersion $v -Lifecycle $script:Lifecycle
        $s.Status | Should -Be 'NotAssessed'
        $s.Reason | Should -Match 'newer than the table'
    }

    It 'Returns NotAssessed for an unparseable version' {
        $v = ConvertTo-PostureOsVersion -Version 'banana' -OperatingSystem 'Windows'
        (Get-PostureOsSupportStatus -OsVersion $v -Lifecycle $script:Lifecycle).Status | Should -Be 'NotAssessed'
    }

    Context 'Staleness refusal' {

        BeforeAll {
            # A table past its own staleAfterDays must stop asserting support, while still
            # mapping release names — that part does not decay.
            $script:StaleTable = [pscustomobject]@{
                Loaded = $true; Path = '/tmp/stale.json'
                AsOf = '2020-01-01'; AgeDays = 2400; StaleAfterDays = 180; IsStale = $true
                Sources = @('https://example.invalid')
                Windows = @([pscustomobject]@{ build = 26100; releaseId = '24H2'; releaseName = 'Windows 11 24H2'
                                               eouConsumer = '2099-01-01'; eouEnterprise = '2099-01-01' })
                MacOS = @(); MacOSLegacy = @(); WindowsServer = @(); Mobile = @()
            }
        }

        It 'Refuses to assert support from a stale table, even when the dates look fine' {
            $v = ConvertTo-PostureOsVersion -Version '10.0.26100.2033' -OperatingSystem 'Windows'
            $s = Get-PostureOsSupportStatus -OsVersion $v -Lifecycle $script:StaleTable
            $s.Status | Should -Be 'NotAssessed'
            $s.Status | Should -Not -Be 'Supported' -Because 'a two-year-old table claiming "supported" is worse than admitting it does not know'
        }

        It 'Still maps the release name, and names the age and refresh path' {
            $v = ConvertTo-PostureOsVersion -Version '10.0.26100.2033' -OperatingSystem 'Windows'
            $s = Get-PostureOsSupportStatus -OsVersion $v -Lifecycle $script:StaleTable
            $s.ReleaseName | Should -Be 'Windows 11 24H2'
            $s.Reason      | Should -Match '2400 days old'
            $s.Reason      | Should -Match '2020-01-01'
        }

        It 'Returns NotAssessed when no table could be loaded at all' {
            $v = ConvertTo-PostureOsVersion -Version '10.0.26100.2033' -OperatingSystem 'Windows'
            $none = [pscustomobject]@{ Loaded = $false; Path = 'missing'; Reason = 'not found' }
            (Get-PostureOsSupportStatus -OsVersion $v -Lifecycle $none).Status | Should -Be 'NotAssessed'
        }
    }
}
