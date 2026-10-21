## What and why

<!-- One or two paragraphs. Link the issue if there is one. -->

## Checklist

- [ ] `Invoke-Pester ./Tests/` is green locally, and new behaviour has a test
- [ ] A bullet is added under `## [Unreleased]` in `CHANGELOG.md`, written for an operator
- [ ] No customer values: no tenant IDs, object GUIDs, domains, user principal names or customer names in code, tests or docs; tenant-specific values go through `Get-GateConfig`
- [ ] Any write to the tenant goes through `ShouldProcess` (`-WhatIf` works), is confirmed, and is verified with a read-back; nothing is deleted
- [ ] Counters keep `$null` (could not read, shown as `n/a`) distinct from `0`
- [ ] Commit messages follow Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `ci:`, `chore:`)
