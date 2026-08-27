# Mechanical enforcement of the invariants prose cannot hold.
#
# Scoped to posture/ so it is green from day one. The three existing _standalone/ scripts
# that predate the no-customer-values rule are deliberately out of scope here — see the
# note at the bottom.

BeforeAll {
    $script:PostureRoot = Join-Path $PSScriptRoot '../posture'
    $script:SourceFiles = @(Get-ChildItem $script:PostureRoot -Recurse -Include '*.ps1', '*.psm1', '*.psd1' -File)
}

Describe 'The posture toolkit is read-only' {

    It 'Ships at least one source file to check' {
        $script:SourceFiles.Count | Should -BeGreaterThan 0
    }

    It 'Issues no write method anywhere' {
        # The whole subsystem's safety story rests on this. A single PATCH added later
        # "just to fix one thing" turns a read-only assessment tool into something that
        # needs change control at every customer.
        $offenders = foreach ($f in $script:SourceFiles) {
            $hits = Select-String -Path $f.FullName -Pattern '-Method\s+[''"]?(POST|PATCH|PUT|DELETE)' -AllMatches
            foreach ($h in $hits) { '{0}:{1}: {2}' -f $f.Name, $h.LineNumber, $h.Line.Trim() }
        }
        $offenders | Should -BeNullOrEmpty
    }

    It 'Requests no ReadWrite scope' {
        $offenders = foreach ($f in $script:SourceFiles) {
            $hits = Select-String -Path $f.FullName -Pattern '\w+\.ReadWrite\.\w+' -AllMatches
            foreach ($h in $hits) { '{0}:{1}: {2}' -f $f.Name, $h.LineNumber, $h.Line.Trim() }
        }
        $offenders | Should -BeNullOrEmpty
    }

    It 'Exposes no -Execute, -Commit or -WhatIf switch' {
        # Carrying write-safety scaffolding would imply a write path exists. Remediation
        # lives in _standalone/ under the dry-run regime, deliberately separate.
        $offenders = foreach ($f in $script:SourceFiles) {
            $hits = Select-String -Path $f.FullName -Pattern '\[switch\]\s*\$(Execute|Commit)\b|SupportsShouldProcess' -AllMatches
            foreach ($h in $hits) { '{0}:{1}: {2}' -f $f.Name, $h.LineNumber, $h.Line.Trim() }
        }
        $offenders | Should -BeNullOrEmpty
    }
}

Describe 'The posture toolkit is tenant-agnostic' {

    It 'Hardcodes no customer domain' {
        # The toolkit runs at many customers and the naming standard lives in blueprint
        # DATA, not source. A customer value in code is a value that ships to the next
        # customer.
        $offenders = foreach ($f in $script:SourceFiles) {
            $hits = Select-String -Path $f.FullName -Pattern '@spirhed|spirhed\.com|\.onmicrosoft\.com' -AllMatches
            foreach ($h in $hits) {
                # A blueprint filename or a documentation example is not a hardcoded value.
                if ($h.Line -match 'contoso|example|blueprints/|\.EXAMPLE|spirhed-tier-model') { continue }
                '{0}:{1}: {2}' -f $f.Name, $h.LineNumber, $h.Line.Trim()
            }
        }
        $offenders | Should -BeNullOrEmpty
    }

    It 'Defaults no parameter to a GUID' {
        # A tenant, policy or group GUID as a default silently targets one customer's
        # object in every other customer's tenant.
        $offenders = foreach ($f in $script:SourceFiles) {
            $hits = Select-String -Path $f.FullName -Pattern '\$\w+\s*=\s*[''"][0-9a-fA-F]{8}-[0-9a-fA-F]{4}-' -AllMatches
            foreach ($h in $hits) {
                # The Global Administrator roleTemplateId is identical in every tenant —
                # a well-known constant, not a customer value.
                if ($h.Line -match '62e90394-69f5-4237-9190-012177145e10|GUID\s*=') { continue }
                '{0}:{1}: {2}' -f $f.Name, $h.LineNumber, $h.Line.Trim()
            }
        }
        $offenders | Should -BeNullOrEmpty
    }

    It 'Names no real person' {
        $offenders = foreach ($f in $script:SourceFiles) {
            $hits = Select-String -Path $f.FullName -Pattern '(?<![-\w])[a-z]+\.[a-z]+@(?!contoso|example)' -AllMatches
            foreach ($h in $hits) { '{0}:{1}: {2}' -f $f.Name, $h.LineNumber, $h.Line.Trim() }
        }
        $offenders | Should -BeNullOrEmpty
    }
}

Describe 'Repository conventions' {

    It 'Carries the standard .NOTES metadata block in every collector' {
        $collectors = @($script:SourceFiles | Where-Object { $_.Extension -eq '.ps1' })
        foreach ($f in $collectors) {
            $text = Get-Content $f.FullName -Raw
            foreach ($field in 'Name', 'Project', 'Repository', 'Author', 'Created', 'Modified', 'Version', 'Requires', 'License') {
                $text | Should -Match ('(?m)^\s*{0}\s*:' -f $field) -Because "$($f.Name) must declare $field in .NOTES"
            }
        }
    }

    It 'Attributes every collector to Marius A. Skovli' {
        foreach ($f in @($script:SourceFiles | Where-Object { $_.Extension -eq '.ps1' })) {
            (Get-Content $f.FullName -Raw) | Should -Match 'Marius A\. Skovli' -Because "$($f.Name) needs the standard authorship line"
        }
    }

    It 'Imports no Microsoft.Graph workload module' {
        # Workload modules pin Microsoft.Graph.Authentication to an exact version, and a
        # mixed set then fails with "assembly with same name is already loaded". Raw REST
        # avoids the problem entirely. See ../CLAUDE.md.
        $offenders = foreach ($f in $script:SourceFiles) {
            $hits = Select-String -Path $f.FullName -Pattern 'Import-Module\s+Microsoft\.Graph\.(?!Authentication)' -AllMatches
            foreach ($h in $hits) { '{0}:{1}: {2}' -f $f.Name, $h.LineNumber, $h.Line.Trim() }
        }
        $offenders | Should -BeNullOrEmpty
    }

    It 'Never offers device code flow' {
        # A common phishing vector that Microsoft recommends blocking tenant-wide. Same
        # stance as ../Private/Auth.ps1.
        $offenders = foreach ($f in $script:SourceFiles) {
            $hits = Select-String -Path $f.FullName -Pattern 'UseDeviceCode' -AllMatches
            foreach ($h in $hits) { '{0}:{1}: {2}' -f $f.Name, $h.LineNumber, $h.Line.Trim() }
        }
        $offenders | Should -BeNullOrEmpty
    }
}

# Out of scope by design: three _standalone/ scripts predate the tenant-agnosticism rule
# and still default to real Spirhed values —
#   Test-EntraSignInFrequency.ps1 (UPN + a CAP200 policy GUID)
#   Get-EntraUserSignInTrail.ps1  (UPN)
#   Exclude-BreakGlassFromCA.ps1  (break-glass UPN)
# Widening this suite to _standalone/ would fail the build on day one for reasons
# unrelated to this toolkit. Cleaning those up is its own change.
