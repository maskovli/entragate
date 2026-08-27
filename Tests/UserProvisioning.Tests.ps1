BeforeAll {
    . "$PSScriptRoot/../Private/UserProvisioning.ps1"
    . "$PSScriptRoot/../Public/Copy-GateUser.ps1"
}

Describe 'New-GateRandomPassword' {

    It 'Gir standardlengde 16' {
        (New-GateRandomPassword).Length | Should -Be 16
    }
    It 'Respekterer -Length' {
        (New-GateRandomPassword -Length 24).Length | Should -Be 24
    }
    It 'Inneholder minst én av hver tegnklasse' {
        $pw = New-GateRandomPassword -Length 16
        $pw | Should -Match '[A-Z]'
        $pw | Should -Match '[a-z]'
        $pw | Should -Match '[2-9]'
        $pw | Should -Match '[!@#\$%\^&\*\-_=\+]'
    }
    It 'Utelater tvetydige tegn (0 O 1 l I), skiller på store/små bokstaver' {
        $pw = New-GateRandomPassword -Length 64
        # PowerShell -match er case-insensitiv; bruk -cmatch så vi ikke flagger lovlige L/i
        ($pw -cmatch '[0O1lI]') | Should -BeFalse
    }
    It 'To kall gir ulike passord' {
        (New-GateRandomPassword) | Should -Not -Be (New-GateRandomPassword)
    }
    It 'Avviser for kort lengde' {
        { New-GateRandomPassword -Length 4 } | Should -Throw
    }
}

Describe 'ConvertTo-GateMailNickname' {

    It 'Trekker ut lokaldel fra UPN' {
        ConvertTo-GateMailNickname 'kari.nordmann@contoso.com' | Should -Be 'kari.nordmann'
    }
    It 'Fjerner mellomrom og ugyldige tegn' {
        ConvertTo-GateMailNickname 'Ola Nordmann'  | Should -Be 'OlaNordmann'
        ConvertTo-GateMailNickname 'aa+bb!cc'       | Should -Be 'aabbcc'
    }
    It 'Trimmer ledende/etterfølgende skilletegn' {
        ConvertTo-GateMailNickname '.foo.bar.' | Should -Be 'foo.bar'
    }
    It 'Kaster feil når ingenting gyldig gjenstår' {
        { ConvertTo-GateMailNickname '   ' } | Should -Throw
        { ConvertTo-GateMailNickname '@@@' } | Should -Throw
    }
}

Describe 'Get-GateUserCopyTargetUpn' {

    It 'Prefikser UPN-lokaldel, mailNickname og displayName' {
        $t = Get-GateUserCopyTargetUpn -SourceUpn 'kari.nordmann@contoso.com' `
               -SourceDisplayName 'Kari Nordmann' -Prefix 'COPY_'
        $t.Upn          | Should -Be 'COPY_kari.nordmann@contoso.com'
        $t.MailNickname | Should -Be 'COPY_karinordmann'
        $t.DisplayName  | Should -Be 'COPY_Kari Nordmann'
    }
    It 'Fjerner ugyldige tegn fra mailNickname men ikke fra UPN' {
        $t = Get-GateUserCopyTargetUpn -SourceUpn 'ola.n@contoso.com' `
               -SourceDisplayName 'Ola N' -Prefix 'X_'
        $t.Upn          | Should -Be 'X_ola.n@contoso.com'
        $t.MailNickname | Should -Be 'X_olan'
    }
}

Describe 'Copy-GateUser parametervalidering' {

    It 'Avviser -TargetUpn sammen med flere kildebrukere (før Graph-kall)' {
        { Copy-GateUser -SourceUserUpn 'a@contoso.com', 'b@contoso.com' `
            -TargetUpn 'c@contoso.com' } |
          Should -Throw '*-TargetUpn is only valid with a single*'
    }
}
