# Header-layouten (Claude Code-inspirert) avhenger av at all padding regnes i SYNLIG
# bredde: ANSI-fargekoder er null brede, og å telle dem er nøyaktig feilen som i sin
# tid la høyre-rammen på sesjonsbaren sju kolonner feil.

BeforeAll {
    function Write-Cyber { param($Text, $Tag, $Color) }
    # Prompt-hjelperne bruker Test-GateInteractiveHost (Auth.ps1) og ConvertTo-IsoDuration
    # (Duration.ps1); stubb den første, last den andre, så testene kjører uten Graph SDK.
    function Test-GateInteractiveHost { $true }
    . "$PSScriptRoot/../Private/Duration.ps1"
    . "$PSScriptRoot/../Private/UI.ps1"
    $script:ansi = "`e[38;5;46m"
    $script:res  = "`e[0m"
}

Describe 'Get-GateVisibleLength' {
    It 'Teller vanlig tekst' {
        Get-GateVisibleLength 'hello' | Should -Be 5
    }
    It 'Ignorerer ANSI-sekvenser' {
        Get-GateVisibleLength "$($script:ansi)hello$($script:res)" | Should -Be 5
    }
    It 'Tom og null gir 0' {
        Get-GateVisibleLength ''    | Should -Be 0
        Get-GateVisibleLength $null | Should -Be 0
    }
}

Describe 'Format-GateBoxCell' {
    It 'Padder til eksakt bredde' {
        (Format-GateBoxCell -Text 'abc' -Width 10).Length | Should -Be 10
    }
    It 'Padder farget tekst på synlig bredde' {
        $cell = Format-GateBoxCell -Text "$($script:ansi)abc$($script:res)" -Width 10
        Get-GateVisibleLength $cell | Should -Be 10
    }
    It 'Trunkerer ren tekst med ellipse' {
        $cell = Format-GateBoxCell -Text ('x' * 30) -Width 10
        $cell.Length | Should -Be 10
        $cell        | Should -Match '…$'
    }
    It 'Trunkerer aldri midt i en ANSI-sekvens (for lang farget tekst returneres urørt)' {
        $long = "$($script:ansi)$('x' * 30)$($script:res)"
        Format-GateBoxCell -Text $long -Width 10 | Should -Be $long
    }
}

Describe 'Get-GateWhatsNew' {
    BeforeEach {
        $script:cl = Join-Path ([IO.Path]::GetTempPath()) "gate-cl-$([guid]::NewGuid()).md"
    }
    AfterEach {
        if (Test-Path -LiteralPath $script:cl) { Remove-Item -LiteralPath $script:cl -Force }
    }

    It 'Henter bullets fra [Unreleased], strippet for markdown, maks N' {
        @'
# Changelog
## [Unreleased]
### Added
- **`Feature-One`** — does a thing
- Feature two: another thing
- Feature three
- Feature four
## [0.1.0]
- old stuff
'@ | Set-Content -LiteralPath $script:cl
        $n = Get-GateWhatsNew -Path $script:cl -Max 3
        @($n).Count | Should -Be 3
        $n[0] | Should -Be 'Feature-One — does a thing'
        $n    | Should -Not -Contain 'old stuff'
    }
    It 'Stopper ved neste versjonsseksjon' {
        @'
## [Unreleased]
- only one
## [0.9.0]
- released stuff
'@ | Set-Content -LiteralPath $script:cl
        @(Get-GateWhatsNew -Path $script:cl) | Should -Be @('only one')
    }
    It 'Manglende fil gir tom liste, ikke feil' {
        @(Get-GateWhatsNew -Path '/finnes/ikke.md').Count | Should -Be 0
        @(Get-GateWhatsNew -Path '').Count | Should -Be 0
    }
    It 'Faller tilbake til nyeste utgitte versjon når [Unreleased] er tom (rett etter en release)' {
        # Et release-kutt flytter alt fra [Unreleased] til [x.y.z]. Headeren skal da vise den
        # nyeste utgivelsen — ikke stå tom til neste endring lander. Lenkereferansene nederst
        # (Keep a Changelog) er verken seksjoner eller bullets.
        @'
# Changelog
## [Unreleased]

## [0.2.0] - 2026-10-21
### Added
- **Released** feature one
- Released feature two
### Fixed
- Released fix three
- Released fix four
## [0.1.0] - 2026-04-20
- old stuff

[Unreleased]: https://github.com/example/repo/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/example/repo/compare/v0.1.0...v0.2.0
'@ | Set-Content -LiteralPath $script:cl
        $n = @(Get-GateWhatsNew -Path $script:cl -Max 3)
        $n | Should -Be @('Released feature one', 'Released feature two', 'Released fix three')
    }
    It 'Regner en [Unreleased] med bare underoverskrifter som tom, og stopper ved første seksjon med bullets' {
        @'
## [Unreleased]
### Added
### Fixed
## [0.3.0] - 2026-11-01
- newest release
## [0.2.0] - 2026-10-21
- older release
'@ | Set-Content -LiteralPath $script:cl
        @(Get-GateWhatsNew -Path $script:cl) | Should -Be @('newest release')
    }
    It 'Bruker nyeste seksjon når [Unreleased] mangler helt' {
        @'
# Changelog
## [1.0.0] - 2027-01-01
- first stable
## [0.9.0]
- beta
'@ | Set-Content -LiteralPath $script:cl
        @(Get-GateWhatsNew -Path $script:cl) | Should -Be @('first stable')
    }
    It 'Den innsjekkede CHANGELOG.md gir alltid noe å vise — også rett etter et release-kutt' {
        @(Get-GateWhatsNew -Path "$PSScriptRoot/../CHANGELOG.md").Count | Should -BeGreaterThan 0
    }
}

Describe 'Show-GateHeader' {
    BeforeAll {
        Import-Module "$PSScriptRoot/../EntraGate.psd1" -Force -ErrorAction Stop
        function Get-HeaderLines {
            param([hashtable]$HeaderArgs)
            InModuleScope EntraGate -Parameters @{ a = $HeaderArgs } {
                Show-GateHeader @a 6>&1 | ForEach-Object { "$_" -replace "`e\[[0-9;]*m", '' }
            }
        }
    }

    It 'Alle linjer i boksen er nøyaktig like brede (synlig bredde)' {
        $lines = Get-HeaderLines @{ Width = 105; Account = 'admin-00001@spirhed.onmicrosoft.com'; TenantName = 'spirhed'; TenantId = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd' }
        @($lines).Count | Should -BeGreaterThan 10
        $widths = @($lines | ForEach-Object { $_.Length } | Sort-Object -Unique)
        $widths | Should -HaveCount 1
        $widths[0] | Should -Be 104
    }
    It 'Er like presis uten konto (pre-auth)' {
        $lines = Get-HeaderLines @{ Width = 100 }
        $widths = @($lines | ForEach-Object { $_.Length } | Sort-Object -Unique)
        $widths | Should -HaveCount 1
    }
    It 'Tittelen med versjon står i toppen av rammen' {
        $lines = Get-HeaderLines @{ Width = 105 }
        $lines[0] | Should -Match '^╭─ EntraGate v\d+\.\d+\.\d+ ─+┬─+╮$'
    }
    It 'Tipskolonnen nevner de faktiske menytastene (1–9, D, T, Q) — ikke en foreldet delmengde' {
        $text = (Get-HeaderLines @{ Width = 105 }) -join "`n"
        $text | Should -Match '1 PIM · 2 reviews · 3 break-glass · 4 users'
        $text | Should -Match '5 CA · 6 guests · 7 risk · 8 apps · 9 auth'
        $text | Should -Match 'D refresh dashboard · T tenant · Q quit'
    }
    It 'Smal terminal faller tilbake til enkel banner uten feil' {
        $lines = Get-HeaderLines @{ Width = 80; Account = 'a@b.c'; TenantName = 'X'; TenantId = 'tid-123' }
        @($lines).Count | Should -BeGreaterThan 5
        ($lines -join "`n") | Should -Match 'Account'
    }
}

Describe 'Read-GateRequiredInput' {
    # Enter på et påkrevd felt kastet før — og med ErrorActionPreference = Stop i
    # Start-EntraGate tok det hele sesjonen: innlogging, dashboard og rollevalg måtte
    # gjøres om for én manglende justification. Nå spørres det igjen.

    It 'Returnerer verdien som er gitt (trimmet) uten å spørre' {
        Mock Read-Host { throw 'should not prompt' }
        Read-GateRequiredInput -Prompt 'Justification' -Value ' Change 1234 ' | Should -Be 'Change 1234'
        Should -Invoke Read-Host -Exactly -Times 0
    }
    It 'Spør igjen til noe er skrevet inn, med beskjed for hvert tomme svar' {
        $script:answers = [System.Collections.Queue]::new([object[]]@('', '   ', ' Change 1234 '))
        Mock Read-Host { $script:answers.Dequeue() }
        Mock Write-Cyber { }
        Read-GateRequiredInput -Prompt 'Justification' -MissingText 'needed' | Should -Be 'Change 1234'
        Should -Invoke Read-Host  -Exactly -Times 3
        Should -Invoke Write-Cyber -Exactly -Times 2 -ParameterFilter { $Text -eq 'needed' -and $Tag -eq 'WARN' }
    }
    It 'Kaster med veiledning om parameteren når sesjonen ikke kan spørre (headless)' {
        Mock Test-GateInteractiveHost { $false }
        Mock Read-Host { throw 'should not prompt' }
        { Read-GateRequiredInput -Prompt 'Justification' -NonInteractiveText 'pass -Justification' } |
            Should -Throw 'pass -Justification'
    }
}

Describe 'Read-GateDuration' {
    It 'Validerer en verdi gitt som parameter strengt — et skript vil ha feilen' {
        Read-GateDuration -Value '2h30m' | Should -Be 'PT2H30M'
        { Read-GateDuration -Value 'two hours' } | Should -Throw '*Invalid duration*'
    }
    It 'Spør igjen ved ugyldig varighet i stedet for å avbryte flyten' {
        $script:answers = [System.Collections.Queue]::new([object[]]@('2h30', 'PT', '2h30m'))
        Mock Read-Host { $script:answers.Dequeue() }
        Mock Write-Cyber { }
        Read-GateDuration | Should -Be 'PT2H30M'
        Should -Invoke Read-Host  -Exactly -Times 3
        Should -Invoke Write-Cyber -Exactly -Times 2 -ParameterFilter { $Tag -eq 'WARN' -and $Text -match 'Invalid' }
    }
    It 'Enter gir standardvarigheten 1 time (før: bindingsfeil som tok sesjonen)' {
        Mock Read-Host { '' }
        Read-GateDuration | Should -Be 'PT1H'
    }
    It 'Kaster headless uten -Duration' {
        Mock Test-GateInteractiveHost { $false }
        { Read-GateDuration } | Should -Throw '*-Duration*'
    }
}
