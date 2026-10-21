# ── Private/UI.ps1 · Shared UI helpers for EntraGate ──

function Show-GateBanner {
  <# .SYNOPSIS  Display the EntraGate ASCII banner. #>
  $r = "`e[0m"; $c = "`e[38;5;51m"; $g = "`e[38;5;46m"; $d = "`e[38;5;240m"

  @(
    "${c}╔══════════════════════════════════════════════════════════════════╗${r}"
    "${c}║${r}                                                                  ${c}║${r}"
    "${c}║${r}   ${g} ██████╗  █████╗ ████████╗███████╗${r}                            ${c}║${r}"
    "${c}║${r}   ${g}██╔════╝ ██╔══██╗╚══██╔══╝██╔════╝${r}                            ${c}║${r}"
    "${c}║${r}   ${g}██║  ███╗███████║   ██║   █████╗  ${r}  ${d}//${r} ${c}EntraGate${r}             ${c}║${r}"
    "${c}║${r}   ${g}██║   ██║██╔══██║   ██║   ██╔══╝  ${r}  ${d}Governance & Access${r}    ${c}║${r}"
    "${c}║${r}   ${g}╚██████╔╝██║  ██║   ██║   ███████╗${r}  ${d}Terminal for Entra${r}     ${c}║${r}"
    "${c}║${r}   ${g} ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝${r}                            ${c}║${r}"
    "${c}║${r}                                                                  ${c}║${r}"
    "${c}╚══════════════════════════════════════════════════════════════════╝${r}"
  ) | ForEach-Object { Write-Host $_ }
}

function Get-GateVisibleLength {
  <# .SYNOPSIS  Display width of a string — ANSI colour sequences are zero-width. #>
  param([string]$Text)
  if ([string]::IsNullOrEmpty($Text)) { return 0 }
  return ($Text -replace "`e\[[0-9;]*m", '').Length
}

function Format-GateBoxCell {
  <#
  .SYNOPSIS  Pad (and, for plain text, truncate with …) to an exact VISIBLE width.
  .DESCRIPTION
    Padding must count visible characters, never raw length — ANSI colour codes are
    zero-width, and counting them is exactly what once left the session bar's right
    border seven columns adrift. Truncation is only safe on text without ANSI codes
    (cutting inside an escape sequence corrupts the terminal), so coloured cells are
    the caller's responsibility to keep short.
  #>
  param([string]$Text = '', [Parameter(Mandatory)][int]$Width)
  $visible = Get-GateVisibleLength $Text
  if ($visible -gt $Width) {
    if ($Text -notmatch "`e\[") {
      $Text    = $Text.Substring(0, [Math]::Max(0, $Width - 1)) + '…'
      $visible = $Width
    } else {
      return $Text
    }
  }
  return $Text + (' ' * ($Width - $visible))
}

function Get-GateWhatsNew {
  <#
  .SYNOPSIS  First bullets of the newest CHANGELOG.md section — the header's "What's new".
  .DESCRIPTION
    Reads the bullets under [Unreleased]. Right after a release cut that section is empty,
    so the feed falls back to the newest released section ([0.2.0], ...) instead of going
    blank until the next change lands. Best-effort: a missing or unparseable changelog
    (e.g. a -Copy install, which does not ship it) just yields an empty list and the header
    drops the section. Markdown emphasis is stripped; length is the renderer's problem
    (Format-GateBoxCell truncates).
  #>
  param([string]$Path, [int]$Max = 3)
  try {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return @() }
    $out = [System.Collections.Generic.List[string]]::new()
    $in  = $false   # inside a '## [...]' section — Keep a Changelog lists them newest first
    foreach ($line in (Get-Content -LiteralPath $Path -ErrorAction Stop)) {
      if ($line -match '^## \[') {
        # Next section: done if the previous one gave us bullets; otherwise keep reading —
        # that is an empty [Unreleased] falling through to the newest release.
        if ($out.Count -gt 0) { break }
        $in = $true
        continue
      }
      if ($in -and $line -match '^- (.+)$') {
        $out.Add((($Matches[1] -replace '[`*]', '').Trim()))
        if ($out.Count -ge $Max) { break }
      }
    }
    return @($out)
  } catch {
    Write-Verbose "Get-GateWhatsNew: $($_.Exception.Message)"
    return @()
  }
}

function Show-GateHeader {
  <#
  .SYNOPSIS  Startup header: title in the border, session context left, tips + what's new right.
  .DESCRIPTION
    Layout borrowed from Claude Code's welcome box — the two-column form packs the
    banner, session identity, install mode, keyboard tips and latest changes into the
    same vertical space the old banner alone used. Narrow terminals (< 88 cols) fall
    back to the plain banner plus two context lines.
  #>
  param(
    [string]$Account,
    [string]$TenantName,
    [string]$TenantId,
    [int]$Width = 0
  )
  $c = "`e[38;5;51m"; $g = "`e[38;5;46m"; $d = "`e[38;5;240m"; $r = "`e[0m"

  $ver = [string]$MyInvocation.MyCommand.Module.Version
  if ($Width -le 0) { try { $Width = [Console]::WindowWidth } catch { $Width = 100 } }
  $Width = [Math]::Min($Width - 1, 104)

  $tidShort = if ($TenantId -and $TenantId.Length -gt 12) { $TenantId.Substring(0, 8) + '…' } else { $TenantId }

  # ── Narrow fallback ──
  if ($Width -lt 88) {
    Show-GateBanner
    if ($Account) {
      Write-Host "  ${d}Account:${r} $Account"
      Write-Host "  ${d}Tenant :${r} $TenantName ${d}($tidShort)${r}"
    }
    return
  }

  $leftW  = 50
  $rightW = $Width - $leftW - 7   # '│ ' + left + ' │ ' + right + ' │'

  # Left column: banner art + identity
  $left = [System.Collections.Generic.List[object]]::new()
  $left.Add(@{ T = '' })
  foreach ($row in @(
    ' ██████╗  █████╗ ████████╗███████╗'
    '██╔════╝ ██╔══██╗╚══██╔══╝██╔════╝'
    '██║  ███╗███████║   ██║   █████╗  '
    '██║   ██║██╔══██║   ██║   ██╔══╝  '
    '╚██████╔╝██║  ██║   ██║   ███████╗'
    ' ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝'
  )) { $left.Add(@{ T = "  $row"; C = $g }) }
  $left.Add(@{ T = '' })
  $left.Add(@{ T = '  Governance & Access Terminal for Entra'; C = $d })
  $left.Add(@{ T = '' })
  if ($Account) {
    $install = try { Get-GateInstallInfo } catch { $null }
    $left.Add(@{ T = "  Account : $Account" })
    $left.Add(@{ T = "  Tenant  : $TenantName ($tidShort)" })
    if ($install -and $install.Mode -ne 'NotInstalled') {
      $src = if ($install.Repo) { " → $($install.Repo -replace [regex]::Escape($HOME), '~')" } else { '' }
      $left.Add(@{ T = "  Install : $($install.Mode.ToLower())$src"; C = $d })
    }
  } else {
    $left.Add(@{ T = '  Signing in — a browser opens only when the cached session cannot be reused.'; C = $d })
  }

  # Right column: tips + what's new
  $right = [System.Collections.Generic.List[object]]::new()
  $right.Add(@{ T = '' })
  $right.Add(@{ T = 'Getting around'; C = $c })
  $right.Add(@{ T = '1 PIM · 2 reviews · 3 break-glass · 4 users' })
  $right.Add(@{ T = '5 CA · 6 guests · 7 risk · 8 apps · 9 auth' })
  $right.Add(@{ T = 'D refresh dashboard · T tenant · Q quit' })
  $right.Add(@{ T = 'gate -NoDashboard   skip the counters'; C = $d })
  $right.Add(@{ T = '[R] in menu 9       reload code changes'; C = $d })
  $right.Add(@{ T = 'Update-EntraGate    pull newest version'; C = $d })
  $whatsNew = Get-GateWhatsNew -Path (Join-Path (Split-Path $PSScriptRoot -Parent) 'CHANGELOG.md')
  if (@($whatsNew).Count -gt 0) {
    $right.Add(@{ T = '' })
    $right.Add(@{ T = "What's new"; C = $c })
    foreach ($n in $whatsNew) { $right.Add(@{ T = "• $n"; C = $d }) }
  }

  # ── Render ──
  $renderCell = {
    param($Cell, $CellWidth)
    $padded = Format-GateBoxCell -Text ([string]$Cell.T) -Width $CellWidth
    if ($Cell.C) { "$($Cell.C)$padded$r" } else { $padded }
  }

  $title = " EntraGate v$ver "
  $top = ('─' * $Width).ToCharArray()
  $top[0] = '╭'; $top[$Width - 1] = '╮'; $top[$leftW + 3] = '┬'
  for ($i = 0; $i -lt $title.Length; $i++) { $top[2 + $i] = $title[$i] }
  Write-Host "${c}$(-join $top)${r}"

  $rows = [Math]::Max($left.Count, $right.Count)
  for ($i = 0; $i -lt $rows; $i++) {
    $l = if ($i -lt $left.Count)  { $left[$i] }  else { @{ T = '' } }
    $rt = if ($i -lt $right.Count) { $right[$i] } else { @{ T = '' } }
    Write-Host ("${c}│${r} " + (& $renderCell $l $leftW) + " ${c}│${r} " + (& $renderCell $rt $rightW) + " ${c}│${r}")
  }

  $bottom = ('─' * $Width).ToCharArray()
  $bottom[0] = '╰'; $bottom[$Width - 1] = '╯'; $bottom[$leftW + 3] = '┴'
  Write-Host "${c}$(-join $bottom)${r}"
}

function Write-Cyber {
  <# .SYNOPSIS  Tagged console output: [OK], [ERR], [WARN], [AUTH], [INFO] #>
  param(
    [string]$Text,
    [ValidateSet('OK','ERR','WARN','AUTH','INFO','SKIP')]
    [string]$Tag = 'INFO',
    [string]$Color = 'Cyan'
  )
  $tagColor = switch ($Tag) {
    'OK'   { 'Green' }
    'ERR'  { 'Red' }
    'WARN' { 'Yellow' }
    'AUTH' { 'Magenta' }
    'SKIP' { 'DarkYellow' }
    default { 'DarkCyan' }
  }
  Write-Host "[" -NoNewline -ForegroundColor DarkGray
  Write-Host $Tag -NoNewline -ForegroundColor $tagColor
  Write-Host "] " -NoNewline -ForegroundColor DarkGray
  Write-Host $Text -ForegroundColor $Color
}

function Test-GateGridAvailable {
  <# .SYNOPSIS  Check if ConsoleGuiTools is available. #>
  if (Get-Command Out-ConsoleGridView -ErrorAction SilentlyContinue) { return $true }
  try {
    Import-Module Microsoft.PowerShell.ConsoleGuiTools -ErrorAction Stop | Out-Null
    return $true
  } catch { return $false }
}

function Select-GateItems {
  <#
  .SYNOPSIS  Unified item selector — ConsoleGridView with fallback to numbered list.
  .PARAMETER Rows        Array of objects to choose from.
  .PARAMETER ShowCols    Column names to display.
  .PARAMETER Title       Grid/menu title.
  .PARAMETER Multi       Allow multiple selection.
  .PARAMETER Transforms  Hashtable of { ColumnName = { param($val, $row) ... } } for display prettification.
  #>
  param(
    [array]    $Rows,
    [string[]] $ShowCols,
    [string]   $Title,
    [switch]   $Multi,
    [hashtable]$Transforms = @{}
  )
  if (-not $Rows -or $Rows.Count -eq 0) { return @() }

  $hasGrid = Test-GateGridAvailable

  if ($hasGrid) {
    $pairs = foreach ($r in $Rows) {
      $o = [ordered]@{}
      if ($r.IsSeparator) {
        $label = " $($r.Name) "
        $pad   = [math]::Max(0, 56 - $label.Length)
        foreach ($c in $ShowCols) {
          if ($c -eq $ShowCols[0]) { $o[$c] = "$([string]('━' * 4))$label$([string]('━' * $pad))" }
          else { $o[$c] = '' }
        }
      } else {
        foreach ($c in $ShowCols) {
          $val = $r.$c
          if ($Transforms.ContainsKey($c)) { $val = & $Transforms[$c] $val $r }
          $o[$c] = $val
        }
      }
      [pscustomobject]@{ Display = [pscustomobject]$o; Original = $r }
    }
    $displayList = $pairs | ForEach-Object { $_.Display }
    $mode = if ($Multi) { 'Multiple' } else { 'Single' }
    $sel = $displayList | Out-ConsoleGridView -Title $Title -OutputMode $mode
    if (-not $sel) { return @() }
    $picked = foreach ($s in $sel) {
      ($pairs | Where-Object { [object]::ReferenceEquals($_.Display, $s) } | Select-Object -First 1).Original
    }
    return @($picked | Where-Object { -not $_.IsSeparator })
  }

  # Fallback: numbered list
  Write-Host ""
  Write-Host $Title -ForegroundColor Cyan
  $i = 1
  foreach ($r in $Rows) {
    if ($r.IsSeparator) {
      Write-Host "  ━━━━ $($r.Name) ━━━━" -ForegroundColor DarkCyan
      continue
    }
    $vals = ($ShowCols | ForEach-Object {
      $val = $r.$_
      if ($Transforms.ContainsKey($_)) { $val = & $Transforms[$_] $val $r }
      $val
    }) -join '  │  '
    Write-Host ("  [{0,3}] {1}" -f $i, $vals)
    $r | Add-Member -NotePropertyName __Index -NotePropertyValue $i -Force
    $i++
  }
  $prompt = if ($Multi) { "Numbers (comma-separated, 'all'), Enter to cancel" } else { "Number, Enter to cancel" }
  $ans = Read-Host $prompt
  if ([string]::IsNullOrWhiteSpace($ans)) { return @() }
  if ($ans -ieq 'all') { return @($Rows | Where-Object { -not $_.IsSeparator }) }
  $idx = $ans -split '[,\s]+' | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ }
  return @($Rows | Where-Object { $idx -contains $_.__Index })
}

# ── Prompts that never take the session down ──────────────────────────────────

function Read-GateRequiredInput {
  <#
  .SYNOPSIS  A non-blank value: the one supplied, or prompted for until one is given.
  .DESCRIPTION
    Enter on a required prompt used to `throw`, and with Start-EntraGate running under
    ErrorActionPreference = Stop that ended the whole session — sign-in, dashboard and
    role selection had to be redone for one empty justification. A required value is
    asked for again instead, with a plain message saying why. Headless sessions cannot
    be prompted, so there -NonInteractiveText is thrown: it must name the parameter to
    pass. Values are trimmed.
  #>
  param(
    [Parameter(Mandatory)][string]$Prompt,
    [string]$Value,
    [string]$MissingText = "$Prompt is required — please enter a value.",
    [string]$NonInteractiveText = "$Prompt is required — pass it as a parameter when running non-interactively."
  )
  if (-not [string]::IsNullOrWhiteSpace($Value)) { return $Value.Trim() }
  if (-not (Test-GateInteractiveHost)) { throw $NonInteractiveText }
  while ($true) {
    $ans = Read-Host $Prompt
    if (-not [string]::IsNullOrWhiteSpace($ans)) { return $ans.Trim() }
    Write-Cyber $MissingText 'WARN' 'Yellow'
  }
}

function Read-GateDuration {
  <#
  .SYNOPSIS  A valid activation duration as ISO 8601: the one supplied, or prompted for until it parses.
  .DESCRIPTION
    A typo at the duration prompt ("2h30", "two hours") — or plain Enter, which failed
    parameter binding — used to abort the whole PIM flow. Interactively the parser's own
    explanation is shown and the question asked again; Enter means the 1 hour default.
    A value passed as a parameter is still validated strictly: a scripted caller wants
    the error, not a guess.
  #>
  param(
    [string]$Prompt = 'Duration (e.g. 30m, 1h, 2h30m) [1h]',
    [string]$Value
  )
  if (-not [string]::IsNullOrWhiteSpace($Value)) { return (ConvertTo-IsoDuration $Value) }
  if (-not (Test-GateInteractiveHost)) { throw 'A duration is required — pass -Duration when running non-interactively.' }
  while ($true) {
    $ans = Read-Host $Prompt
    if ([string]::IsNullOrWhiteSpace($ans)) { return 'PT1H' }
    try { return (ConvertTo-IsoDuration $ans) }
    catch { Write-Cyber $_.Exception.Message 'WARN' 'Yellow' }
  }
}
