# Tester de rene (Graph-frie) hjelperne i Access Review-modulen.
BeforeAll {
    # Read-GateReviewJustification delegerer til Read-GateRequiredInput (Private/UI.ps1).
    . "$PSScriptRoot/../Private/UI.ps1"
    . "$PSScriptRoot/../Public/Invoke-GateAccessReview.ps1"
}

Describe 'Test-GateReviewGuest' {

    It 'Gjest når UPN bærer #EXT#-markøren' {
        Test-GateReviewGuest -UserPrincipalName 'ola.nordmann_ext.no#EXT#@contoso.onmicrosoft.com' | Should -BeTrue
    }
    It 'Markøren matches uavhengig av casing' {
        Test-GateReviewGuest -UserPrincipalName 'ola_ext.no#ext#@contoso.onmicrosoft.com' | Should -BeTrue
    }
    It 'Gjest når userType sier Guest, selv uten markør' {
        Test-GateReviewGuest -UserPrincipalName 'ola@partner.no' -UserType 'Guest' | Should -BeTrue
    }
    It 'Medlem med vanlig UPN er ikke gjest' {
        Test-GateReviewGuest -UserPrincipalName 'kari@contoso.com' -UserType 'Member' | Should -BeFalse
    }
    It 'Manglende data er ikke bevis — tom UPN og userType gir medlem' {
        Test-GateReviewGuest -UserPrincipalName '' -UserType '' | Should -BeFalse
    }
}

Describe 'ConvertTo-GateReviewRows' {

    BeforeAll {
        $script:def  = [pscustomobject]@{ id = 'def-1'; displayName = 'Q3 gjestegjennomgang' }
        $script:inst = [pscustomobject]@{ id = 'inst-1'; endDateTime = '2026-09-01T12:00:00Z' }
        $script:decisions = @(
            [pscustomobject]@{
                id        = 'dec-1'
                decision  = 'NotReviewed'
                principal = [pscustomobject]@{
                    '@odata.type'     = '#microsoft.graph.userIdentity'
                    displayName       = 'Ola Ekstern'
                    userPrincipalName = 'ola_partner.no#EXT#@contoso.onmicrosoft.com'
                }
                resource  = [pscustomobject]@{
                    '@odata.type' = '#microsoft.graph.group'
                    displayName   = 'SEC-Project-X'
                }
            }
            [pscustomobject]@{
                id        = 'dec-2'
                decision  = 'NotReviewed'
                principal = [pscustomobject]@{
                    '@odata.type'     = '#microsoft.graph.userIdentity'
                    displayName       = 'Kari Intern'
                    userPrincipalName = 'kari@contoso.com'
                }
                resource  = [pscustomobject]@{
                    '@odata.type' = '#microsoft.graph.group'
                    displayName   = 'SEC-Project-X'
                }
            }
        )
    }

    It 'Én rad per decision med definisjon/instans-id-ene skrivingen trenger' {
        $rows = @(ConvertTo-GateReviewRows -Decisions $decisions -Definition $def -Instance $inst)
        $rows.Count | Should -Be 2
        $rows[0].ReviewName   | Should -Be 'Q3 gjestegjennomgang'
        $rows[0].DefinitionId | Should -Be 'def-1'
        $rows[0].InstanceId   | Should -Be 'inst-1'
        $rows[0].DecisionId   | Should -Be 'dec-1'
    }
    It 'Klassifiserer gjest og medlem' {
        $rows = @(ConvertTo-GateReviewRows -Decisions $decisions -Definition $def -Instance $inst)
        ($rows | Where-Object Principal -eq 'Ola Ekstern').UserType | Should -Be 'Guest'
        ($rows | Where-Object Principal -eq 'Kari Intern').UserType | Should -Be 'Member'
    }
    It 'Stripper odata-typeprefikset' {
        $rows = @(ConvertTo-GateReviewRows -Decisions $decisions -Definition $def -Instance $inst)
        $rows[0].PrincipalType | Should -Be 'userIdentity'
        $rows[0].ResourceType  | Should -Be 'group'
    }
    It 'Parser endDateTime til lokal tid' {
        $rows = @(ConvertTo-GateReviewRows -Decisions $decisions -Definition $def -Instance $inst)
        $rows[0].Deadline | Should -Be ([datetimeoffset]'2026-09-01T12:00:00Z').LocalDateTime
    }
    It 'Manglende endDateTime gir null-deadline' {
        $noEnd = [pscustomobject]@{ id = 'inst-2'; endDateTime = $null }
        @(ConvertTo-GateReviewRows -Decisions $decisions -Definition $def -Instance $noEnd)[0].Deadline | Should -BeNullOrEmpty
    }
    It 'Uparserbar endDateTime gir null-deadline i stedet for å feile' {
        $bad = [pscustomobject]@{ id = 'inst-3'; endDateTime = 'ikke-en-dato' }
        @(ConvertTo-GateReviewRows -Decisions $decisions -Definition $def -Instance $bad)[0].Deadline | Should -BeNullOrEmpty
    }
    It 'Tom decision-liste gir ingen rader' {
        @(ConvertTo-GateReviewRows -Decisions @() -Definition $def -Instance $inst).Count | Should -Be 0
    }
}

Describe 'Get-GateReviewSummary' {

    BeforeAll {
        $script:rows = @(
            [pscustomobject]@{ ReviewName = 'Review A'; UserType = 'Guest';  Deadline = [datetime]'2026-09-10'; IsSeparator = $false }
            [pscustomobject]@{ ReviewName = 'Review A'; UserType = 'Guest';  Deadline = [datetime]'2026-09-01'; IsSeparator = $false }
            [pscustomobject]@{ ReviewName = 'Review A'; UserType = 'Member'; Deadline = [datetime]'2026-09-10'; IsSeparator = $false }
            [pscustomobject]@{ ReviewName = 'Review B'; UserType = 'Member'; Deadline = $null;                  IsSeparator = $false }
        )
    }

    It 'Grupperer per review med gjest/medlem-telling' {
        $sum = @(Get-GateReviewSummary -Rows $rows)
        $sum.Count | Should -Be 2
        $a = $sum | Where-Object ReviewName -eq 'Review A'
        $a.Total   | Should -Be 3
        $a.Guests  | Should -Be 2
        $a.Members | Should -Be 1
    }
    It 'Deadline er den tidligste i gruppen' {
        $a = @(Get-GateReviewSummary -Rows $rows) | Where-Object ReviewName -eq 'Review A'
        $a.Deadline | Should -Be ([datetime]'2026-09-01')
    }
    It 'Review uten deadline gir null' {
        $b = @(Get-GateReviewSummary -Rows $rows) | Where-Object ReviewName -eq 'Review B'
        $b.Deadline | Should -BeNullOrEmpty
    }
    It 'Separator-rader telles ikke med' {
        $withSep = $rows + [pscustomobject]@{ ReviewName = 'Review A'; Name = 'skille'; IsSeparator = $true }
        $a = @(Get-GateReviewSummary -Rows $withSep) | Where-Object ReviewName -eq 'Review A'
        $a.Total | Should -Be 3
    }
    It 'Tom liste gir ingen grupper' {
        @(Get-GateReviewSummary -Rows @()).Count | Should -Be 0
    }
}

Describe 'Read-GateReviewJustification' {

    It 'Returnerer oppgitt begrunnelse uendret uten å prompte' {
        Read-GateReviewJustification -Justification 'Verified with project owner' | Should -Be 'Verified with project owner'
    }
    It 'Headless uten begrunnelse feiler raskt i stedet for å blokkere på Read-Host' {
        # Stub: modulens Test-GateInteractiveHost (Private/Auth.ps1) er ikke lastet i testen.
        function Test-GateInteractiveHost { $false }
        { Read-GateReviewJustification -Justification '' } | Should -Throw '*-Justification*'
    }
    It 'Whitespace regnes ikke som begrunnelse' {
        function Test-GateInteractiveHost { $false }
        { Read-GateReviewJustification -Justification '   ' } | Should -Throw
    }
}
