# ── Public/Update-EntraGate.ps1 · Update the module, whatever way it was installed ──

function Update-EntraGate {
  <#
  .SYNOPSIS
    Update EntraGate — pulls the linked git clone, or defers to the right mechanism.
  .DESCRIPTION
    `Update-Module` only understands PSGallery installs and fails with a confusing
    error for the default symlink install ("was not installed by using Install-Module").
    This resolves how EntraGate is actually installed and acts accordingly:

      Symlink / dev working tree  ->  `git pull --ff-only` in the linked repo
      PSGallery                   ->  Update-Module -Name EntraGate
      Copied snapshot             ->  points to tools/Install-EntraGate.ps1

    A repo with local changes is not pulled unless -Force (fast-forward only, so git
    still refuses anything destructive). After an update, start a new pwsh or run
    `Import-Module EntraGate -Force` to load the new code.
  .EXAMPLE
    Update-EntraGate
    Update-EntraGate -Force   # pull even with uncommitted local changes (ff-only)
  #>
  [CmdletBinding(SupportsShouldProcess)]
  param([switch]$Force)

  $info = Get-GateInstallInfo
  Write-Cyber "Install: $($info.Mode)$(if ($info.ModuleBase) { " at $($info.ModuleBase)" })" 'INFO' 'Cyan'

  switch ($info.Mode) {
    'NotInstalled' {
      Write-Cyber "EntraGate is not on the module path. Install with tools/Install-EntraGate.ps1 from a clone." 'WARN' 'Yellow'
      return
    }
    'Gallery' {
      if ($PSCmdlet.ShouldProcess('EntraGate', 'Update-Module from PSGallery')) {
        Update-Module -Name 'EntraGate' -ErrorAction Stop
        Write-Cyber "Updated from PSGallery. Start a new pwsh (or Import-Module EntraGate -Force) to load it." 'OK' 'Green'
      }
      return
    }
    'Copy' {
      Write-Cyber "This is a copied snapshot (Install-EntraGate.ps1 -Copy) — it has no update source." 'WARN' 'Yellow'
      Write-Cyber "Re-run tools/Install-EntraGate.ps1 from an updated clone (add -Copy to snapshot again)." 'INFO' 'Cyan'
      return
    }
  }

  # Symlink / WorkingTree — the module is a git working tree.
  $repo = $info.Repo
  if (-not $repo) {
    Write-Cyber "The install links to a directory that is not a git repository — nothing to pull." 'WARN' 'Yellow'
    Write-Cyber "The module always reflects that directory's current content." 'INFO' 'DarkGray'
    return
  }

  Write-Cyber "Linked repo: $repo" 'INFO' 'DarkGray'

  # No upstream = purely local working tree; the symlink already tracks every edit.
  $up = Invoke-GateGit -ArgumentList @('-C', $repo, 'rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}')
  if ($up.ExitCode -ne 0) {
    Write-Cyber "No upstream branch configured — the module already tracks your local working tree; nothing to pull." 'OK' 'Green'
    return
  }

  $dirty = Invoke-GateGit -ArgumentList @('-C', $repo, 'status', '--porcelain')
  if ($dirty.ExitCode -eq 0 -and $dirty.Output) {
    $n = @($dirty.Output -split "`n").Count
    if (-not $Force) {
      Write-Cyber "The repo has $n uncommitted change(s) — not pulling over local work." 'WARN' 'Yellow'
      Write-Cyber "Commit/stash first, or re-run Update-EntraGate -Force (fast-forward only)." 'INFO' 'Cyan'
      return
    }
    Write-Cyber "Pulling despite $n uncommitted change(s) (-Force, fast-forward only)." 'WARN' 'Yellow'
  }

  $before = Invoke-GateGit -ArgumentList @('-C', $repo, 'log', '-1', '--format=%h %s')
  if (-not $PSCmdlet.ShouldProcess($repo, 'git pull --ff-only')) { return }

  $pull = Invoke-GateGit -ArgumentList @('-C', $repo, 'pull', '--ff-only')
  if ($pull.ExitCode -ne 0) {
    Write-Cyber "git pull failed: $($pull.Output)" 'ERR' 'Red'
    return
  }

  $after = Invoke-GateGit -ArgumentList @('-C', $repo, 'log', '-1', '--format=%h %s')
  if ($before.Output -eq $after.Output) {
    Write-Cyber "Already up to date ($($after.Output))." 'OK' 'Green'
  } else {
    Write-Cyber "Updated: $($before.Output)  ->  $($after.Output)" 'OK' 'Green'
    Write-Cyber "Start a new pwsh (or Import-Module EntraGate -Force) to load the new code." 'INFO' 'Cyan'
  }
}
