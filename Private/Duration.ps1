# ── Private/Duration.ps1 · ISO 8601 duration helpers ──

function ConvertTo-IsoDuration {
  <# .SYNOPSIS  Convert a human-friendly duration to ISO 8601.
     Supports: 90, 90m, 0.5h, 0,5h, 1h, 2h30m, 1d, 1d12h, 01:30:00, PT1H30M.
     Rejects negative, ambiguous (e.g. '2h30'), and malformed input with a clear error
     rather than silently truncating — durations gate privileged PIM activation. #>
  param([Parameter(Mandatory)][string]$Value)
  $s = $Value.Trim().ToLower() -replace ',', '.'
  if ([string]::IsNullOrWhiteSpace($s)) { return 'PT1H' }
  if ($s -match '-') { throw "Invalid duration '$Value': negative values are not allowed." }

  $d = 0; $h = 0; $m = 0

  if ($s -match '^pt') {
    # Pass-through ISO — validate it round-trips; reject bare/malformed 'PT'.
    try { [System.Xml.XmlConvert]::ToTimeSpan($s.ToUpper()) | Out-Null }
    catch { throw "Invalid ISO 8601 duration '$Value'." }
    return $s.ToUpper()
  }
  elseif ($s -match '^\d{1,2}:\d{2}(:\d{2})?$') {
    $ts = [TimeSpan]::Parse($s)
    $d = $ts.Days; $h = $ts.Hours; $m = $ts.Minutes
    if ($ts.Seconds -gt 0) { $m += 1 }   # round stray seconds up to a whole minute
  }
  elseif ($s -match '^\d+$') {
    $m = [int]$s
  }
  elseif ($s -match '^(?:(\d+)\s*d\s*)?(?:(\d+(?:\.\d+)?)\s*h\s*)?(?:(\d+)\s*m\s*)?$' -and $Matches[0].Trim() -ne '') {
    if ($Matches[1]) { $d = [int]$Matches[1] }
    if ($Matches[2]) {
      $hRaw = [double]$Matches[2]
      $h    = [int][math]::Floor($hRaw)
      $m   += [int][math]::Round(($hRaw - $h) * 60)
    }
    if ($Matches[3]) { $m += [int]$Matches[3] }
  }
  else {
    throw "Invalid duration '$Value'. Examples: 30m, 0.5h, 1h, 1h30m, 1d, 1d12h, 01:30:00"
  }

  if ($m -ge 60) { $h += [int][math]::Floor($m / 60); $m = $m % 60 }
  $total = $d * 1440 + $h * 60 + $m
  if ($total -le 0) { throw "Invalid duration '$Value': resolves to zero." }

  # Emit combined ISO 8601, preserving days AND time (e.g. 1d12h -> P1DT12H).
  $iso = 'P'
  if ($d -gt 0) { $iso += "${d}D" }
  $t = ''
  if ($h -gt 0) { $t += "${h}H" }
  if ($m -gt 0) { $t += "${m}M" }
  if ($t) { $iso += "T$t" }
  return $iso
}

function Get-MinFromIso {
  <# .SYNOPSIS  Convert an ISO 8601 duration to whole minutes. Returns 0 on empty/unparseable input.
     Handles day+time forms (P1DT12H) and seconds (PT45S) via XmlConvert; weeks (P1W) special-cased. #>
  param([string]$Iso)
  if ([string]::IsNullOrWhiteSpace($Iso)) { return 0 }
  if ($Iso -match '^P(\d+)W$') { return [int]$Matches[1] * 7 * 24 * 60 }  # XmlConvert has no weeks
  try { return [int][math]::Round([System.Xml.XmlConvert]::ToTimeSpan($Iso).TotalMinutes) }
  catch { return 0 }
}
