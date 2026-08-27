# ── Private/Install.ps1 · How is EntraGate installed, and how does it update? ──
#
# EntraGate reaches machines three ways, and each has a different update story:
#
#   Symlink / WorkingTree — tools/Install-EntraGate.ps1 (default) links the user
#     module path to a git clone; a dev session may also import the clone directly.
#     The module IS the working tree, so "update" means `git pull` in the repo.
#   Gallery — Install-Module from PSGallery (when published). Updates via
#     Update-Module / Update-PSResource.
#   Copy — tools/Install-EntraGate.ps1 -Copy took a snapshot. Updating means
#     re-running the installer from a newer clone.
#
# PowerShellGet's own error for non-gallery installs ("was not installed by using
# Install-Module, so it cannot be updated") explains none of this, so
# Update-EntraGate resolves the mode and does — or explains — the right thing.

function Invoke-GateGit {
  <# .SYNOPSIS  Run git and capture exit code + combined output. Wrapper so tests can mock it. #>
  param([Parameter(Mandatory)][string[]]$ArgumentList)
  if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    return [pscustomobject]@{ ExitCode = 127; Output = 'git is not installed or not on PATH.' }
  }
  $out = & git @ArgumentList 2>&1
  [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = (($out | Out-String)).Trim() }
}

function Resolve-GateInstallMode {
  <#
  .SYNOPSIS  Classify one module directory: Symlink, WorkingTree, Gallery, or Copy.
  .PARAMETER GalleryProbe
    Injectable for tests. Defaults to asking PowerShellGet/PSResourceGet whether it
    owns an 'EntraGate' install.
  .OUTPUTS  @{ Mode; Repo } — Repo is the git working tree to pull, when there is one.
  #>
  param(
    [Parameter(Mandatory)][string]$Path,
    [scriptblock]$GalleryProbe
  )

  $dir = Get-Item -LiteralPath $Path -Force -ErrorAction Stop

  if ($dir.LinkType -eq 'SymbolicLink') {
    $target = @($dir.Target)[0]
    $repo = $null
    try {
      $resolved = (Resolve-Path -LiteralPath $target -ErrorAction Stop).Path
      $top = Invoke-GateGit -ArgumentList @('-C', $resolved, 'rev-parse', '--show-toplevel')
      if ($top.ExitCode -eq 0) { $repo = $top.Output }
    } catch {
      Write-Verbose "Resolve-GateInstallMode: symlink target unavailable: $($_.Exception.Message)"
    }
    return [pscustomobject]@{ Mode = 'Symlink'; Repo = $repo }
  }

  # Imported straight from a clone (gate-shell.ps1 / dev session)?
  $top = Invoke-GateGit -ArgumentList @('-C', $dir.FullName, 'rev-parse', '--show-toplevel')
  if ($top.ExitCode -eq 0) {
    return [pscustomobject]@{ Mode = 'WorkingTree'; Repo = $top.Output }
  }

  $isGallery = if ($GalleryProbe) { [bool](& $GalleryProbe) } else {
    $found = $false
    if (Get-Command Get-InstalledModule -ErrorAction SilentlyContinue) {
      $found = [bool](Get-InstalledModule -Name 'EntraGate' -ErrorAction SilentlyContinue)
    }
    if (-not $found -and (Get-Command Get-InstalledPSResource -ErrorAction SilentlyContinue)) {
      $found = [bool](Get-InstalledPSResource -Name 'EntraGate' -ErrorAction SilentlyContinue)
    }
    $found
  }
  return [pscustomobject]@{ Mode = ($isGallery ? 'Gallery' : 'Copy'); Repo = $null }
}

function Get-GateInstallInfo {
  <# .SYNOPSIS  Locate the active EntraGate install and classify it. #>
  param()
  $mod = Get-Module -Name 'EntraGate' -ErrorAction SilentlyContinue
  if (-not $mod) {
    $mod = Get-Module -ListAvailable -Name 'EntraGate' |
             Sort-Object Version -Descending | Select-Object -First 1
  }
  if (-not $mod) {
    return [pscustomobject]@{ Mode = 'NotInstalled'; ModuleBase = $null; Repo = $null; Version = $null }
  }
  $kind = Resolve-GateInstallMode -Path $mod.ModuleBase
  [pscustomobject]@{
    Mode       = $kind.Mode
    ModuleBase = $mod.ModuleBase
    Repo       = $kind.Repo
    Version    = $mod.Version
  }
}
