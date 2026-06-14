# Ridge → EntraGate PIM launcher

The Project Ridge dashboard has an **Activate PIM roles** button on the Identity tab.
A browser cannot start a local CLI directly, so the button is an `entragate://pim`
link handled by a per-workstation URI scheme — the same mechanism as `vscode://` or
`ms-teams://`. Clicking it opens a terminal running EntraGate's interactive
`Invoke-GatePim`, where the operator signs in, completes MFA, and activates one or
more roles.

This is deliberate: **PIM activation stays interactive, under the operator's own
MFA-challenged delegated token** — never the always-on collector/service, and never
the Entra/Azure portal. See [../docs/PRODUCT.md](../docs/PRODUCT.md) (read-first principle).

## Setup (once per operator workstation)

```powershell
pwsh ./pulse/launcher/Register-RidgeProtocol.ps1
```

- **Windows** (admin/PAW): registers `entragate://` under `HKCU` (no admin rights needed).
- **macOS**: builds `~/Applications/EntraGateProtocol.app` and registers it with LaunchServices.

Remove it with `-Unregister`.

## Files

- `Register-RidgeProtocol.ps1` — registers/removes the `entragate://` handler.
- `Invoke-RidgePimLauncher.ps1` — handler target: imports EntraGate and runs `Invoke-GatePim`.

## How the flow works

```
Ridge dashboard  ──entragate://pim──▶  OS URI handler  ──▶  pwsh Invoke-RidgePimLauncher.ps1
                                                                     │
                                                          Import-Module EntraGate
                                                          Invoke-GatePim (interactive)
                                                                     │
                                                   operator sign-in + MFA + role selection
                                                   (one or multiple roles) → Graph selfActivate
```

`entragate://pim?roles=Intune%20Administrator,Security%20Administrator` pre-selects
roles; plain `entragate://pim` shows the interactive picker.

## Notes

- The handler runs on the **operator's** machine (whoever opens the dashboard), so
  EntraGate and this handler must be present there. The dashboard only emits the link.
- No secrets are stored; activation uses the operator's interactive delegated token.
- If the button does nothing, the handler isn't registered on that workstation — run
  the setup command above.
