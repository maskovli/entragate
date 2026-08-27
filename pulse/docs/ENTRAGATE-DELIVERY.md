# EntraGate delivery — making it super-smooth, cross-platform

> Research deliverable (2026-06-14). Cited against Microsoft Learn + official framework docs, then put through an adversarial review that checked claims against the actual repo. Where the review corrected the first-pass synthesis, this document carries the **corrected** position and flags it. Scope set by Marius: first-class on **Windows + macOS**, distributable to **customer admins** (bundled with Project Ridge), keep-PowerShell-core-vs-rewrite **open**.

## TL;DR

- **Keep the PowerShell core, wrap it. A native rewrite is rejected.** The identity logic (PIM, break-glass, provisioning, access reviews) is the value; on macOS a native app gets *no* auth advantage (WAM is Windows-only), so a rewrite buys parity, not improvement, at XL cost.
- **Two tracks:**
  - **Track A — harden the module** (auth + dependencies). Smoothest-per-effort wins, ships on a private feed.
  - **Track B — a thin cross-platform .NET host** that loads the *unchanged* module in one long-lived `Microsoft.PowerShell.SDK` runspace and owns MSAL brokered auth (WAM on Windows, macOS broker on enrolled Macs, system-browser+loopback+PKCE everywhere else), injecting the token via `Connect-MgGraph -AccessToken`. Shipped as a signed/notarized native bundle. This is the real "super smooth" end-state.
- **One verified instant win — applied now:** `Private/Auth.ps1:59` set `ContextScope = 'Process'`, which is *why EntraGate re-authenticates on every launch*. Switching to the default `CurrentUser` restores silent cross-session SSO. ([Microsoft Learn](https://learn.microsoft.com/powershell/microsoftgraph/authentication-commands))
- **Honest ceiling:** macOS *true* single-tap SSO needs a managed (Intune-enrolled) Mac **and** a notarized `.app`. Unmanaged customer Macs get "browser once per token lifetime". Do not promise "no prompt" on macOS.

## Keep vs rewrite — verdict: KEEP

Three converging reasons:
1. **The value is in the PowerShell core** — already-built, auditable, MVP-tracked identity logic. A rewrite discards it.
2. **macOS nullifies the rewrite's main benefit.** Microsoft Learn states verbatim: *"On Mac, Linux, and versions of Windows earlier than 10 … MSAL will fall back to a browser."* ([WAM doc](https://learn.microsoft.com/entra/msal/dotnet/acquiring-tokens/desktop-mobile/wam)) On the founder's primary platform a native app uses the *same* browser flow the module already uses.
3. **Every smoothness win is reachable inside `Microsoft.Graph.Authentication`**, which already wraps MSAL (WAM + cross-platform persistent cache). We don't need to re-implement brokering/caching/Graph plumbing.

## Cross-platform authentication — the crux

| | Windows | macOS (managed/Intune) | macOS (unmanaged) / Linux |
|---|---|---|---|
| Best SSO | WAM broker (silent, device-bound) | macOS broker via Company Portal **+ notarized .app** | system browser + loopback + PKCE |
| Requires | WAM redirect URI; real window HWND | enrolled Mac, GUI on main UI thread, signed .app | — |
| Realistic feel | "silent WAM SSO" | "single-tap SSO" | "one sign-in per token lifetime" |

**Recommended auth approach:**
1. **App registration** — one Spirhed-owned **multi-tenant public client** (`signInAudience = AzureADMultipleOrgs`). Redirect URIs: `http://localhost` (loopback+PKCE, cross-OS), the legacy `nativeclient`, `ms-appx-web://Microsoft.AAD.BrokerPlugin/<client-id>` (Windows WAM), and `msauth.<bundle_id>://auth` (macOS broker, Track B only). Publish an **admin-consent-once** URL so a customer Global Admin consents per tenant — this removes the incremental-consent re-prompts we kept hitting. ([grant-admin-consent](https://learn.microsoft.com/entra/identity/enterprise-apps/grant-admin-consent))
2. **Token acquisition** — keep requesting all scopes up front (correct), keep refusing device-code (correct — the 120s timeout we hit + phishing vector). Track A: `CurrentUser` cache (DPAPI on Windows, Keychain on macOS) silently refreshes; Windows picks up WAM once the redirect URI exists. Track B: `Microsoft.Identity.Client` + `.Broker` with `WithParentActivityOrWindow` (real HWND) → `Connect-MgGraph -AccessToken`. ([token-cache-serialization](https://learn.microsoft.com/entra/msal/dotnet/how-to/token-cache-serialization))
3. **PIM step-up** — detect `401` + `WWW-Authenticate: error=insufficient_claims` on `selfActivate`, decode the claims directive, re-auth `WithClaims`, retry. Turns the most common PIM dead-end into one prompt and future-proofs against CAE. ([claims-challenge](https://learn.microsoft.com/entra/identity-platform/claims-challenge))
4. **GDAP caveat** — WAM with a custom multi-tenant client has a known `invalid_grant` failure activating into a *customer* tenant; keep `Set-MgGraphOption -DisableLoginByWAM` browser fallback for delegated-access scenarios.

## Form-factor comparison

| Option | Keeps PS | Cross-platform | Smoothness | Effort | Verdict |
|---|---|---|---|---|---|
| **Hardened PS module (Track A)** | Yes | Both; macOS browser-per-lifetime, Windows WAM once redirect added | Med-high | **see correction** | **Ship first** |
| **In-process .NET host of PS SDK (Track B)** | Yes | Both; Windows WAM via HWND, macOS broker via signed .app | High | L | **The "super smooth" end-state** |
| Persistent `pwsh` subprocess (JSON I/O) | Yes | Good; Windows WAM-in-hidden-console fragile | Med | M | Fallback only |
| Local web app (Ridge localhost pattern) | Yes | Good render; reintroduces browser hand-off | Med | M | Only for Ridge cross-process plumbing |
| Per-command `pwsh` spawn | Yes | Re-auths/re-imports every call | Low | S | **Avoid (anti-pattern)** |
| Full native MSAL.NET / Tauri rewrite | No | Windows great; macOS identical browser fallback | High UX | XL | **Rejected** |

A **GUI** (Avalonia/Photino) — not a TUI — is what unlocks the macOS broker, because the broker requires interactive calls on the **main UI thread** and a console/TUI has no such message loop. (Correction from review; see below.)

## Packaging, signing, updates (per OS)

- **Windows:** Authenticode-sign module + `.cat` (Track A); sign the native bundle (Track B; Win11 Smart App Control can block unsigned). Prefer **Azure Artifact Signing** (~$10/mo, HSM, CI-native) over a USB-token OV cert — **but verify Spirhed (Norway) can enroll as an EU organization first**. Do **not** pay for EV — it no longer bypasses SmartScreen (2024); reputation builds on a *constant* publisher identity, so never rotate signing identity. Front door: `winget`; launchers use `-ExecutionPolicy Bypass`. ([SmartScreen](https://learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation), [signing trust models](https://learn.microsoft.com/azure/artifact-signing/concept-trust-models))
- **macOS:** Developer ID ($99/yr; notarization free). Track B: sign `.app` → `xcrun notarytool` → staple — clears Gatekeeper quarantine **and** is the prerequisite for the macOS broker. ([notarized PowerShell](https://devblogs.microsoft.com/powershell/powershell-notarized-hardened-macos/))
- **Dependencies:** vendor `Microsoft.Graph.Authentication` at a pinned version next to the module so install is unzip + `Import-Module`, zero PSGallery resolution. Track B self-contains the engine via `Microsoft.PowerShell.SDK`.
- **Auto-update:** Track A → `Update-PSResource` from a private feed. Track B → Velopack (cross-platform, delta, ~2s silent relaunch) — security-review + version-pin before bundling. **Enterprise:** also package for Intune (`.intunewin` on Windows, Developer-ID-signed `.pkg` on macOS), which is how customer IT actually deploys.

## Migration path (corrected)

> ⚠️ The first-pass synthesis claimed "everything already uses raw REST" and sized Track A as "days/S". **The adversarial review and a direct code check disproved this:** the repo has **47 workload `Mg*` cmdlet calls and 15 `Az*` calls** vs **23 `Invoke-MgGraphRequest`**. `Public/Invoke-GatePim.ps1` has **zero** raw-REST calls (22 workload cmdlets); `Copy-GateUser.ps1` and `New-GateUser.ps1` are also workload-cmdlet-based. So pruning to `Microsoft.Graph.Authentication`-only is **blocked** until PIM + provisioning are REST-converted — materially more than "S".

1. **Now (trivial, verified):** drop `ContextScope='Process'` → default `CurrentUser` (`Auth.ps1:59`); add Disconnect/cache-clear + shared-machine guidance. **Applied in this change.**
2. **REST-convert the workload cmdlets** that block the prune (the real bulk of Track A), via the shared `Invoke-GateGraphGet` paging helper added to `Private/Auth.ps1` + `Invoke-MgGraphRequest` POSTs:
   - ✅ **`Invoke-GatePim` Directory path** — `Get-GateDirRoleMaxIso`, `Get-GateDirEligibleRows`, `Get-GateDirActiveRows`, `Invoke-GatePimActivateDir`, `Invoke-GatePimDeactivateDir` now use raw REST (`/roleManagement/directory/*`). **Needs tenant verification.**
   - ⬜ `Invoke-GatePim` Groups path (`/identityGovernance/privilegedAccess/group/*`, `Get-MgGroup`) and the Groups `Get-GateGroupMaxIso`.
   - ⬜ `Invoke-GatePim` Azure-Resources path — separate (ARM REST via `management.azure.com`, decision #9).
   - ⬜ `Copy-GateUser`, `New-GateUser` provisioning; `Get-MgUser`/`Get-MgOrganization` fallbacks in `Auth.ps1`.
3. **Prune the loader** to `Microsoft.Graph.Authentication` only — removes the entire "assembly version-skew" class.
4. **Owned identity** — register the Spirhed multi-tenant app, add redirect URIs, right-size/split scopes, point `Connect-GateGraph` at `-ClientId`, publish admin-consent-once doc.
5. **PIM step-up** — `insufficient_claims` → `WithClaims` → retry in `Invoke-GatePim`.
6. **Ship Track A** — signed module + vendored pinned Authentication on a private feed.
7. **Track B host** — `Microsoft.PowerShell.SDK` in-process runspace importing the unchanged module; MSAL brokered auth + `-AccessToken` injection.
8. **Face + distribution** — Avalonia/Photino **GUI** (required for macOS broker; a Spectre.Console TUI is a faster-to-build but macOS-broker-incapable interim), per-OS signing/notarization CI, Velopack, Intune packaging, Ridge bundling.

**Az/ARM PIM gap (corrected):** `Connect-GateAzure` hard-requires `Az.Accounts` + `Az.Resources`, and the Azure-Resources PIM path uses `Get-AzRoleEligibilityScheduleInstance` / `New-AzRoleAssignmentScheduleRequest`. The "dependency-free, Authentication-only" end-state is **not** achievable for Azure-Resource PIM without an **ARM-REST rewrite** (same token, `management.azure.com`). Sequence this explicitly or keep the lazy `Az` import and drop the "dependency-free" claim for that one feature.

## Adversarial review — corrections applied

The review returned **needs-revision**; the substantive corrections, all folded into the text above:
1. **"PIM already on raw REST" is false** — verified 0 raw-REST calls in `Invoke-GatePim`. Track A is bigger than "S".
2. **macOS broker needs a GUI, not a TUI** — interactive broker calls must run on the main UI thread; a TUI can't unlock macOS single-tap SSO.
3. **"Only a notarized .app can use the macOS broker" is overstated** — an *unsigned* script can reach the broker via `msauth.com.msauth.unsignedapp://auth`; what's blocked is the *signed-but-unbundled* case. The redirect-URI set must cover the actual OS/signing permutations (the unsignedapp URI was omitted).
4. **Update vs managed fleet unreconciled** — Velopack self-update may be exactly what AppLocker/WDAC/Intune-managed customer machines block; needs a managed (IT-controlled version) vs unmanaged story.
5. **macOS token cache is plaintext** — moving to `CurrentUser` persists a refresh token granting `RoleManagement.ReadWrite.Directory` etc.; on shared consultant Macs prefer Keychain/PoP/device-bound tokens or short lifetimes, not just "run Disconnect".

## Top risks

- Persistent cache on shared/customer admin machines (plaintext on macOS/Linux; token-replay path).
- macOS true-SSO is environment-dependent (managed Mac + notarized .app); keep browser+cache as the always-works baseline.
- WAM + custom multi-tenant client `invalid_grant` in GDAP-into-customer-tenant; keep browser fallback.
- A multi-tenant public client on `RoleManagement.ReadWrite` / `UserAuthenticationMethod.ReadWrite` / `Directory.ReadWrite.All` is a supply-chain/audit target — tightly owned, monitored, least-privilege, Assignment-required.
- Two signing pipelines = CI complexity + credential custody (Apple key, Azure signing role); any post-sign edit breaks signature/staple.
- `WAM-mandatory-on-Windows` is recent (Dec 2025) SDK behavior with open issues — re-verify against the bundled SDK version. ([office365itpros](https://office365itpros.com/2025/12/23/web-account-manager-graph-sdk/), [SDK issue](https://github.com/microsoftgraph/msgraph-sdk-powershell/issues/3613))
- Vendored-module staleness: a CVE in the pinned MSAL/Authentication stack needs a new EntraGate release — set a refresh cadence + version-check/notify.
- Genuinely headless (CI/scheduled) cannot use interactive delegated auth — that's a separate app-only certificate path, scoped deliberately.

## Decisions (locked 2026-06-14)

| # | Decision | Resolution |
|---|---|---|
| 1 | Track A→B sequencing | **Ship Track A first**, then the .NET host. |
| 2 | Windows signing identity | **Azure Artifact Signing** — pending verification Spirhed (Norway/EU org) can enroll; fallback OV+HSM. |
| 3 | Track B face | **TUI now (Spectre.Console), GUI (Avalonia/Photino) later.** |
| 4 | Scope model | **Split read-only vs write** app registrations / scope sets (least-privilege, cleaner consent + audit). |
| 5 | macOS posture | **Managed (Intune) Macs = single-tap broker SSO; unmanaged BYO Macs = browser-once-per-token-lifetime baseline.** |
| 6 | Ridge ↔ EntraGate | **In-app component** — the Track B .NET host is the convergence point (renders Ridge view + hosts EntraGate actions). `entragate://` deep-link is the interim. |
| 7 | Updater | Track A: `Update-PSResource` (private feed). Track B: **Velopack** (security-reviewed, version-pinned). Managed fleets: IT controls version via Intune; disable in-app self-update there. |
| 8 | Bundle pwsh | **Bundle the engine** (`Microsoft.PowerShell.SDK`) — zero customer PowerShell-version dependency. Trade-off: larger artifact, Spirhed owns engine CVE patching. |
| 9 | Az/ARM PIM | **Keep lazy `Az` import now**; schedule ARM-REST conversion for the dependency-free milestone (not blocking). |

> ⚠️ **Sequencing consequence of #3 + #5 + #6 — be explicit about this:** the macOS single-tap broker SSO promised by #5 requires a GUI on the main UI thread (a TUI cannot drive the macOS broker). Since #3 chooses **TUI first**, the delivery order is:
> - **TUI phase (Track A + early Track B):** both Windows and macOS get *persistent-cache browser SSO* — "sign in once per token lifetime", already a large jump from re-auth-every-launch (the `ContextScope` fix delivers this today). On Windows, WAM silent SSO also lights up once the broker redirect URI is added.
> - **GUI phase (later Track B):** macOS managed-Mac *single-tap* broker SSO arrives, and the in-app Ridge+EntraGate convergence (#6) is realised. Until then, the `entragate://` deep-link bridges Ridge → EntraGate.
>
> Net: nothing about TUI-first blocks the eventual managed-Mac SSO — it just lands with the GUI. The interim is still markedly smoother than today.

### Still to verify / action items
- **Signing eligibility** (#2): confirm Spirhed can enroll in Azure Artifact Signing as an EU organization before Phase 4; else budget OV+HSM.
- **Scope inventory** (#4): ✅ done — `Private/Auth.ps1` now splits the 27 scopes into `$ReadScopes` (18, read-only surface) and `$WriteScopes` (9, each mapped to its privileged operation), with `$RequiredGraphScopes = $ReadScopes + $WriteScopes`. The read-only app registration consents `$ReadScopes` only; the write-capable tool consents both. No runtime change yet (still one admin-consent to avoid incremental prompts).
- **WAM Dec-2025 behavior**: re-verify against the exact bundled `Microsoft.Graph.Authentication` version.

## Key sources

Microsoft Learn: [authentication-commands](https://learn.microsoft.com/powershell/microsoftgraph/authentication-commands), [Connect-MgGraph](https://learn.microsoft.com/powershell/module/microsoft.graph.authentication/connect-mggraph), [WAM](https://learn.microsoft.com/entra/msal/dotnet/acquiring-tokens/desktop-mobile/wam), [macOS broker](https://learn.microsoft.com/entra/msal/dotnet/acquiring-tokens/desktop-mobile/macos-broker-dotnet-sdk), [IsBrokerAvailable](https://learn.microsoft.com/dotnet/api/microsoft.identity.client.publicclientapplication.isbrokeravailable), [token-cache-serialization](https://learn.microsoft.com/entra/msal/dotnet/how-to/token-cache-serialization), [claims-challenge](https://learn.microsoft.com/entra/identity-platform/claims-challenge), [PowerShell SDK hosting](https://learn.microsoft.com/dotnet/api/system.management.automation.powershell), [Set-AuthenticodeSignature](https://learn.microsoft.com/powershell/module/microsoft.powershell.security/set-authenticodesignature), [notarized PowerShell on macOS](https://devblogs.microsoft.com/powershell/powershell-notarized-hardened-macos/), [Artifact Signing trust models](https://learn.microsoft.com/azure/artifact-signing/concept-trust-models), [SmartScreen reputation](https://learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation), [choosing the right NuGet package](https://learn.microsoft.com/powershell/scripting/dev-cross-plat/choosing-the-right-nuget-package). Other: [Velopack](https://github.com/velopack/velopack), [WAM-in-Graph-SDK (Dec 2025)](https://office365itpros.com/2025/12/23/web-account-manager-graph-sdk/), [msgraph-sdk-powershell #3613](https://github.com/microsoftgraph/msgraph-sdk-powershell/issues/3613), [mac SSO extension troubleshooting](https://learn.microsoft.com/entra/identity/devices/troubleshoot-mac-sso-extension-plugin).
