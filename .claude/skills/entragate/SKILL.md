---
name: entragate
description: Launch the EntraGate identity-governance TUI (PIM activation, break-glass, access reviews) for a specific Entra tenant in a new terminal window. Trigger when the user types /entragate, optionally with a tenant (domain like spirhed.onmicrosoft.com or a tenant GUID). Use whenever the user wants to PIM into a tenant, activate a privileged role, run break-glass checks, or open EntraGate. Opens a real interactive terminal because EntraGate needs a TTY for browser sign-in and keyboard menus.
---

# EntraGate launcher

Opens an interactive **EntraGate** session against a chosen Entra tenant in a **new terminal window**. EntraGate is a keyboard-driven TUI (browser sign-in → PIM activation, break-glass, access reviews), so it must run in a real terminal — Claude's Bash tool captures stdout and would hang on the menu prompts. This skill therefore launches a fresh window and hands control to the user.

## Inputs

- **Tenant** (optional argument): a domain such as `contoso.onmicrosoft.com`, a tenant GUID,
  or the name of a saved EntraGate profile (`~/.entragate/profiles.json`; quote names with spaces).
  - If the user gave an argument with the slash command, use it verbatim.
  - If **no** argument was given, pass **no** `-TenantId` at all. EntraGate then shows its
    saved tenant profiles in the window — Enter takes the cached sign-in (silent SSO, ~2s
    to the dashboard) — or, with no profiles saved yet, reuses the cached sign-in directly.
    Do **not** substitute a default tenant: pinning a tenant that differs from the cached
    account forces an interactive browser round-trip, and MSAL's browser flow blocks for
    ~120s before giving up silently. Say in your reply which tenant it signed in to.
  - Reject anything that is not a domain, GUID or profile-name shape (`^[A-Za-z0-9][A-Za-z0-9 ._\-]*$`); ask for a valid tenant instead of launching.

- **Terminal** (optional): which terminal app to open the session in.
  - If the user does **not** specify a terminal, default to **Ghostty**.
  - If the user explicitly asks for the **default / standard / macOS terminal** (e.g. "open in the default terminal", "bruk standard terminal"), resolve the **macOS default shell-script handler** at launch time (see step 2). Today that resolves to Apple Terminal.
  - If the user names a specific terminal we support (Ghostty or Apple Terminal), use that one.

## What to do

1. Resolve the tenant per the rules above. Set `REPO=/Users/marius/Workspaces/personal/entragate`.

2. **Resolve which terminal to use.**
   - Default (nothing specified) → `Ghostty`.
   - If the user asked for the macOS default terminal, detect the current shell-script handler bundle id:

     ```bash
     swift - <<'SWIFT' 2>/dev/null
     import Foundation
     import CoreServices
     let uti = "com.apple.terminal.shell-script" as CFString
     print((LSCopyDefaultRoleHandlerForContentType(uti, .shell)?.takeRetainedValue() as String?) ?? "")
     SWIFT
     ```

     Map the bundle id to a launch method: `com.mitchellh.ghostty` → the Ghostty method below; `com.apple.Terminal` (or empty/unknown) → the Apple Terminal method below.

   Each terminal launches differently — do **not** pass Ghostty's `-e pwsh …` args to Apple Terminal. Pick the matching block.

   Append `-TenantId "<TENANT>"` to the launcher **only when the user named a tenant**. Omit the flag entirely otherwise.

3. **Ghostty** — open a new window running the launcher:

   ```bash
   open -na Ghostty.app --args -e pwsh -NoProfile -NoExit -File /Users/marius/Workspaces/personal/entragate/tools/Start-EntraGateSession.ps1
   ```

   Run it with the Bash tool. `open -na` returns immediately — do **not** wait on it or treat it as long-running.

4. **Apple Terminal** (the macOS default, and the fallback if the Ghostty `open` fails — e.g. Ghostty missing):

   ```bash
   osascript -e 'tell application "Terminal" to do script "pwsh -NoProfile -NoExit -File /Users/marius/Workspaces/personal/entragate/tools/Start-EntraGateSession.ps1"' -e 'tell application "Terminal" to activate'
   ```

5. Tell the user, concisely:
   - A new terminal window has opened (mention the tenant only if one was requested, and which terminal if it wasn't the default Ghostty).
   - A cached sign-in is reused silently (~2s to the dashboard). Only a first sign-in, a `-ForceLogin`, or a different requested tenant pops a **browser** (no device code) — and that browser flow must be completed within ~2 minutes or MSAL gives up.
   - In the window: menu **1** = PIM activation (Directory · Groups · Azure), **3** = break-glass, **T** = change tenant (saved profiles), **9** = switch account / disconnect.
   - To force a fresh login (e.g. switching identity/tenant), re-run with `-ForceLogin`, or use **[S] Switch** in menu 9.

## Notes

- Graph module version alignment is handled by the EntraGate.psm1 loader: it resolves a version common to all installed Graph modules, imports only `Microsoft.Graph.Authentication` at load (~0.4s) and each workload module on first use. The launcher and `gate-shell.ps1` deliberately have no hardcoded version pin — a pin goes stale when modules are updated.
- EntraGate is installed into the user module path (`tools/Install-EntraGate.ps1`), so **`gate` already works in any pwsh from any directory**. Prefer telling the user that over launching a window, unless they want a separate window or are testing an uninstalled working tree.
- Per-tenant naming conventions (break-glass group/prefix) live in `~/.entragate/config.json`, not in the module — EntraGate ships tenant-neutral defaults so it works at any customer.
- Do **not** try to run `Start-EntraGate` directly through the Bash tool — the PIM grid and menu prompts need a TTY. It now fails fast with a clear message instead of blocking, but it still cannot complete a sign-in.
- This skill only launches; it does not authenticate or activate roles itself. All privileged actions happen in the user's window, under their own sign-in.
