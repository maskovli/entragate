# Update-EntraGate finnes fordi PowerShellGet svarer "Module 'entragate' was not
# installed by using Install-Module, so it cannot be updated" på standard-installasjonen
# (symlink til en git-klone). Klassifiseringen avgjør hva oppdatering faktisk betyr.

BeforeAll {
    Import-Module "$PSScriptRoot/../EntraGate.psd1" -Force -ErrorAction Stop
}

Describe 'Resolve-GateInstallMode' {

    BeforeEach {
        $script:root = Join-Path ([IO.Path]::GetTempPath()) "gate-inst-$([guid]::NewGuid())"
        New-Item -ItemType Directory -Path $script:root | Out-Null
    }
    AfterEach {
        Remove-Item -LiteralPath $script:root -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'Symlink til en git-klone -> Symlink med repo-rot' {
        $repo = Join-Path $script:root 'clone'
        New-Item -ItemType Directory -Path $repo | Out-Null
        git -C $repo init -q
        $link = Join-Path $script:root 'EntraGate'
        New-Item -ItemType SymbolicLink -Path $link -Value $repo | Out-Null

        InModuleScope EntraGate -Parameters @{ link = $link } {
            $r = Resolve-GateInstallMode -Path $link
            $r.Mode | Should -Be 'Symlink'
            $r.Repo | Should -Not -BeNullOrEmpty
            Split-Path $r.Repo -Leaf | Should -Be 'clone'
        }
    }

    It 'Symlink til en mappe uten git -> Symlink uten repo' {
        $plain = Join-Path $script:root 'plain'
        New-Item -ItemType Directory -Path $plain | Out-Null
        $link = Join-Path $script:root 'EntraGate'
        New-Item -ItemType SymbolicLink -Path $link -Value $plain | Out-Null

        InModuleScope EntraGate -Parameters @{ link = $link } {
            $r = Resolve-GateInstallMode -Path $link
            $r.Mode | Should -Be 'Symlink'
            $r.Repo | Should -BeNullOrEmpty
        }
    }

    It 'Importert rett fra en klone -> WorkingTree' {
        $repo = Join-Path $script:root 'clone'
        New-Item -ItemType Directory -Path $repo | Out-Null
        git -C $repo init -q

        InModuleScope EntraGate -Parameters @{ repo = $repo } {
            $r = Resolve-GateInstallMode -Path $repo
            $r.Mode | Should -Be 'WorkingTree'
            Split-Path $r.Repo -Leaf | Should -Be 'clone'
        }
    }

    It 'Vanlig mappe som PowerShellGet eier -> Gallery' {
        $dir = Join-Path $script:root 'EntraGate'
        New-Item -ItemType Directory -Path $dir | Out-Null
        InModuleScope EntraGate -Parameters @{ dir = $dir } {
            (Resolve-GateInstallMode -Path $dir -GalleryProbe { $true }).Mode | Should -Be 'Gallery'
        }
    }

    It 'Vanlig mappe uten galleri-eierskap -> Copy (snapshot)' {
        $dir = Join-Path $script:root 'EntraGate'
        New-Item -ItemType Directory -Path $dir | Out-Null
        InModuleScope EntraGate -Parameters @{ dir = $dir } {
            (Resolve-GateInstallMode -Path $dir -GalleryProbe { $false }).Mode | Should -Be 'Copy'
        }
    }
}

Describe 'Update-EntraGate' {

    It 'Puller ikke over ukommiterte endringer uten -Force (når remote faktisk har nytt)' {
        InModuleScope EntraGate {
            Mock Get-GateInstallInfo { [pscustomobject]@{ Mode='Symlink'; ModuleBase='/m'; Repo='/repo'; Version='0.1.0' } }
            Mock Invoke-GateGit {
                $cmd = $ArgumentList -join ' '
                if ($cmd -match 'abbrev-ref')            { return [pscustomobject]@{ ExitCode=0; Output='origin/main' } }
                if ($cmd -match 'rev-list --count HEAD') { return [pscustomobject]@{ ExitCode=0; Output='2' } }  # behind
                if ($cmd -match 'rev-list')              { return [pscustomobject]@{ ExitCode=0; Output='0' } }  # ahead
                if ($cmd -match 'status')                { return [pscustomobject]@{ ExitCode=0; Output=' M fil.ps1' } }
                [pscustomobject]@{ ExitCode=0; Output='' }
            }
            Update-EntraGate -Confirm:$false
            Should -Invoke Invoke-GateGit -Times 0 -ParameterFilter { ($ArgumentList -join ' ') -match ' pull ' }
        }
    }

    It 'Puller (kun fast-forward) når arbeidstreet er rent og remote har nytt' {
        InModuleScope EntraGate {
            Mock Get-GateInstallInfo { [pscustomobject]@{ Mode='Symlink'; ModuleBase='/m'; Repo='/repo'; Version='0.1.0' } }
            Mock Invoke-GateGit {
                $cmd = $ArgumentList -join ' '
                if ($cmd -match 'abbrev-ref')            { return [pscustomobject]@{ ExitCode=0; Output='origin/main' } }
                if ($cmd -match 'rev-list --count HEAD') { return [pscustomobject]@{ ExitCode=0; Output='1' } }
                if ($cmd -match 'rev-list')              { return [pscustomobject]@{ ExitCode=0; Output='0' } }
                if ($cmd -match 'status')                { return [pscustomobject]@{ ExitCode=0; Output='' } }
                if ($cmd -match 'log')                   { return [pscustomobject]@{ ExitCode=0; Output='abc123 siste' } }
                if ($cmd -match 'pull')                  { return [pscustomobject]@{ ExitCode=0; Output='Updating...' } }
                [pscustomobject]@{ ExitCode=0; Output='' }
            }
            Update-EntraGate -Confirm:$false
            Should -Invoke Invoke-GateGit -Times 1 -ParameterFilter { ($ArgumentList -join ' ') -match 'pull --ff-only' }
        }
    }

    It 'Sier "up to date" og hopper over skittent-tre-maset når remote ikke har noe nytt' {
        # Regresjonen fra dev-maskinen: lokal main FORAN origin + ukommitterte filer
        # ga "commit/stash first" — meningsløst når det ikke finnes noe å pulle.
        InModuleScope EntraGate {
            Mock Get-GateInstallInfo { [pscustomobject]@{ Mode='Symlink'; ModuleBase='/m'; Repo='/repo'; Version='0.1.0' } }
            Mock Write-Cyber { }
            Mock Invoke-GateGit {
                $cmd = $ArgumentList -join ' '
                if ($cmd -match 'abbrev-ref')            { return [pscustomobject]@{ ExitCode=0; Output='origin/main' } }
                if ($cmd -match 'rev-list --count HEAD') { return [pscustomobject]@{ ExitCode=0; Output='0' } }  # behind 0
                if ($cmd -match 'rev-list')              { return [pscustomobject]@{ ExitCode=0; Output='3' } }  # ahead 3
                if ($cmd -match 'status')                { return [pscustomobject]@{ ExitCode=0; Output=' M skitten.ps1' } }
                if ($cmd -match 'log')                   { return [pscustomobject]@{ ExitCode=0; Output='8874051 feat' } }
                [pscustomobject]@{ ExitCode=0; Output='' }
            }
            Update-EntraGate -Confirm:$false
            Should -Invoke Invoke-GateGit -Times 0 -ParameterFilter { ($ArgumentList -join ' ') -match 'pull' }
            Should -Invoke Write-Cyber -Times 1 -ParameterFilter { $Text -match 'Already up to date' }
            Should -Invoke Write-Cyber -Times 1 -ParameterFilter { $Text -match 'ahead of the remote' }
            Should -Invoke Write-Cyber -Times 0 -ParameterFilter { $Text -match 'uncommitted' }
        }
    }

    It 'Uten upstream: forklarer at symlinken alt følger arbeidstreet, og puller ikke' {
        InModuleScope EntraGate {
            Mock Get-GateInstallInfo { [pscustomobject]@{ Mode='Symlink'; ModuleBase='/m'; Repo='/repo'; Version='0.1.0' } }
            Mock Invoke-GateGit {
                $cmd = $ArgumentList -join ' '
                if ($cmd -match 'abbrev-ref') { return [pscustomobject]@{ ExitCode=128; Output='fatal: no upstream' } }
                [pscustomobject]@{ ExitCode=0; Output='' }
            }
            Update-EntraGate -Confirm:$false
            Should -Invoke Invoke-GateGit -Times 0 -ParameterFilter { ($ArgumentList -join ' ') -match 'pull' }
        }
    }

    It 'Galleri-installasjon delegerer til Update-Module' {
        InModuleScope EntraGate {
            Mock Get-GateInstallInfo { [pscustomobject]@{ Mode='Gallery'; ModuleBase='/m'; Repo=$null; Version='0.1.0' } }
            Mock Update-Module { }
            Update-EntraGate -Confirm:$false
            Should -Invoke Update-Module -Times 1
        }
    }

    It 'Copy-installasjon peker på installereren i stedet for å feile kryptisk' {
        InModuleScope EntraGate {
            Mock Get-GateInstallInfo { [pscustomobject]@{ Mode='Copy'; ModuleBase='/m'; Repo=$null; Version='0.1.0' } }
            Mock Invoke-GateGit { throw 'should not touch git' }
            { Update-EntraGate -Confirm:$false } | Should -Not -Throw
        }
    }
}
