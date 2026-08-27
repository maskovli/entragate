# ── Private/UserProvisioning.ps1 · Shared user-provisioning helpers ──
# Used by Public/Copy-GateUser.ps1 (clone) and Public/New-GateUser.ps1 (onboard).

function New-GateRandomPassword {
  <#
  .SYNOPSIS  Cryptographically random password (cross-platform).
  .DESCRIPTION
    Uses System.Security.Cryptography.RandomNumberGenerator (not Get-Random)
    so the result is suitable for security-sensitive use. Excludes ambiguous
    characters (0/O, 1/l/I) and guarantees at least one of each class, which
    satisfies Entra ID password complexity.
  #>
  param([ValidateRange(8, 256)][int]$Length = 16)

  $upper   = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZ'
  $lower   = [char[]]'abcdefghijkmnpqrstuvwxyz'
  $digits  = [char[]]'23456789'
  $special = [char[]]'!@#$%^&*-_=+'
  $all     = $upper + $lower + $digits + $special

  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $pickOne = {
      param($pool)
      $bytes = New-Object byte[] 4
      $rng.GetBytes($bytes)
      $idx = [BitConverter]::ToUInt32($bytes, 0) % [uint32]$pool.Length
      $pool[$idx]
    }
    $chars = @(
      & $pickOne $upper
      & $pickOne $lower
      & $pickOne $digits
      & $pickOne $special
    )
    1..($Length - 4) | ForEach-Object { $chars += (& $pickOne $all) }
    # Shuffle
    $shuffled = $chars | ForEach-Object {
      [pscustomobject]@{ C = $_; K = (& $pickOne ([char[]]'0123456789ABCDEF' * 4)) }
    } | Sort-Object K | ForEach-Object { $_.C }
    return -join $shuffled
  } finally {
    $rng.Dispose()
  }
}

function Test-GateUserExists {
  <# .SYNOPSIS  Return the object id if a user with this UPN/id exists, else $null. #>
  # Raw REST rather than Get-MgUser so this works without Microsoft.Graph.Users
  # loaded (see Import-GateGraphModule) — a 404 simply means "does not exist".
  param([string]$Upn)
  try {
    $u = Invoke-MgGraphRequest -Method GET -OutputType PSObject -ErrorAction Stop `
           -Uri ('https://graph.microsoft.com/v1.0/users/{0}?$select=id' -f [uri]::EscapeDataString($Upn))
    return $u.id
  } catch { return $null }
}

function ConvertTo-GateMailNickname {
  <#
  .SYNOPSIS  Derive a valid mailNickname from a UPN or free-text name.
  .DESCRIPTION
    Takes the local part if a UPN is passed, keeps letters/digits/dot/hyphen/
    underscore, and trims stray separators. Throws if nothing usable remains.
  #>
  param([Parameter(Mandatory)][string]$Value)
  $base  = ($Value -split '@', 2)[0]
  $clean = ($base -replace '[^a-zA-Z0-9._-]', '').Trim('.', '-', '_')
  if ([string]::IsNullOrWhiteSpace($clean)) {
    throw "Cannot derive a valid mailNickname from '$Value'."
  }
  return $clean
}
