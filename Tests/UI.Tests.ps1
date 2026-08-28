# Header-layouten (Claude Code-inspirert) avhenger av at all padding regnes i SYNLIG
# bredde: ANSI-fargekoder er null brede, og å telle dem er nøyaktig feilen som i sin
# tid la høyre-rammen på sesjonsbaren sju kolonner feil.

BeforeAll {
    function Write-Cyber { param($Text, $Tag, $Color) }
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
        $lines = Get-HeaderLines @{ Width = 105; Account = 'shadm-65281@spirhed.onmicrosoft.com'; TenantName = 'spirhed'; TenantId = 'df55caf0-d133-463b-8185-15182f501a6d' }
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
    It 'Smal terminal faller tilbake til enkel banner uten feil' {
        $lines = Get-HeaderLines @{ Width = 80; Account = 'a@b.c'; TenantName = 'X'; TenantId = 'tid-123' }
        @($lines).Count | Should -BeGreaterThan 5
        ($lines -join "`n") | Should -Match 'Account'
    }
}
