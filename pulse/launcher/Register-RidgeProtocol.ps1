#Requires -Version 7.2
<#
.SYNOPSIS
    Registers (or removes) the entragate:// URI protocol handler so the Project Ridge
    dashboard "Activate PIM roles" button can launch EntraGate PIM activation locally.

.DESCRIPTION
    A browser cannot start a local CLI directly, so Ridge uses a custom URI scheme
    (like vscode:// or ms-teams://). This registers `entragate://` on the current user
    to run Invoke-RidgePimLauncher.ps1, which opens an interactive EntraGate PIM session.

    - Windows: per-user registry under HKCU\Software\Classes\entragate (no admin needed).
    - macOS:   builds a tiny AppleScript app bundle that handles the scheme and opens
               Terminal running the launcher, then registers it with LaunchServices.

    Run once per operator workstation as part of EntraGate setup.

.PARAMETER Unregister
    Remove the handler instead of installing it.

.EXAMPLE
    pwsh ./pulse/launcher/Register-RidgeProtocol.ps1

.NOTES
    Name:       Register-RidgeProtocol.ps1
    Project:    EntraGate / Project Ridge
    Repository: https://github.com/maskovli/EntraGate
    Author:     Marius A. Skovli
    Created:    2026-06-14
    Modified:   2026-06-14
    Version:    0.1.0
    Requires:   PowerShell 7.2+
    License:    MIT
#>
[CmdletBinding()]
param([switch]$Unregister)

$ErrorActionPreference = 'Stop'
$scheme   = 'entragate'
$launcher = Join-Path $PSScriptRoot 'Invoke-RidgePimLauncher.ps1'
$pwshPath = (Get-Command pwsh).Source

function Write-Step { param([string]$m) Write-Host "[ridge] $m" -ForegroundColor Cyan }

if ($IsWindows) {
    $base = "HKCU:\Software\Classes\$scheme"
    if ($Unregister) {
        if (Test-Path $base) { Remove-Item $base -Recurse -Force; Write-Step "Removed ${scheme}:// (Windows)." }
        else { Write-Step "${scheme}:// not registered." }
        return
    }
    New-Item -Path $base -Force | Out-Null
    Set-ItemProperty -Path $base -Name '(Default)' -Value 'URL:EntraGate Protocol'
    Set-ItemProperty -Path $base -Name 'URL Protocol' -Value ''
    New-Item -Path "$base\shell\open\command" -Force | Out-Null
    $cmd = "`"$pwshPath`" -NoExit -ExecutionPolicy Bypass -File `"$launcher`" `"%1`""
    Set-ItemProperty -Path "$base\shell\open\command" -Name '(Default)' -Value $cmd
    Write-Step "Registered ${scheme}:// -> $launcher (Windows, current user)."
}
elseif ($IsMacOS) {
    $appPath = "$HOME/Applications/EntraGateProtocol.app"
    if ($Unregister) {
        if (Test-Path $appPath) { Remove-Item $appPath -Recurse -Force; Write-Step "Removed handler app (macOS)." }
        else { Write-Step "Handler app not present." }
        return
    }
    # AppleScript that receives the URL and runs the launcher in Terminal
    $appleScript = @"
on open location theURL
    set launcherPath to "$launcher"
    tell application "Terminal"
        activate
        do script "'$pwshPath' -NoExit -File " & quoted form of launcherPath & " " & quoted form of theURL
    end tell
end open location
"@
    $tmp = New-TemporaryFile
    $scptPath = "$($tmp.FullName).applescript"
    Set-Content -Path $scptPath -Value $appleScript -Encoding utf8
    if (Test-Path $appPath) { Remove-Item $appPath -Recurse -Force }
    & /usr/bin/osacompile -o $appPath $scptPath
    Remove-Item $tmp, $scptPath -Force -ErrorAction SilentlyContinue

    # Declare the URL scheme in the app's Info.plist
    $plist = "$appPath/Contents/Info.plist"
    $pb = '/usr/libexec/PlistBuddy'
    & $pb -c 'Add :CFBundleURLTypes array' $plist 2>$null
    & $pb -c 'Add :CFBundleURLTypes:0 dict' $plist
    & $pb -c 'Add :CFBundleURLTypes:0:CFBundleURLName string com.spirhed.entragate' $plist
    & $pb -c 'Add :CFBundleURLTypes:0:CFBundleURLSchemes array' $plist
    & $pb -c "Add :CFBundleURLTypes:0:CFBundleURLSchemes:0 string $scheme" $plist

    # Register with LaunchServices
    $ls = '/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister'
    & $ls -f $appPath
    Write-Step "Registered ${scheme}:// -> $appPath (macOS). Launches: $launcher"
}
else {
    throw 'Unsupported OS. Register the entragate:// scheme manually for your desktop environment.'
}

Write-Host ''
Write-Step "Test it: open the Ridge dashboard and click 'Activate PIM roles', or run: open '${scheme}://pim'"
