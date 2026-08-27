# EntraGate hardening spec — instructions for Fable

> **Purpose.** A verified, sequenced worklist to fix bugs and close vision gaps in the **EntraGate PowerShell module**. Produced by a read-only audit (4 parallel reviewers + adversarial verification + spot-checks against the live tree, 2026-06-16). **No code was changed** to produce this — it is the instruction set for a follow-up implementation pass by **Fable**.
>
> **Scope.** EntraGate module only: `EntraGate.psm1`, `EntraGate.psd1`, `Public/*.ps1`, `Private/*.ps1`, `Tests/*`. `_standalone/*` is migration reference. **Ignore `pulse/`** (Project Ridge — separate session).
>
> **Ground rules for Fable.**
> - Follow `CLAUDE.md` conventions: shared `$script:GateSession`; always `Connect-GateGraph`/`Connect-GateAzure`; `Get-GateUserId`; `Write-Cyber` tags; `Select-GateItems`; `ConvertTo-IsoDuration`.
> - The **canonical in-repo REST pattern** to copy is `Public/Invoke-GateBreakGlass.ps1`: absolute URI + `-ContentType 'application/json'` + `| ConvertTo-Json`, and GET reads via `Invoke-GateGraphGet` (relative `v1.0/...`).
> - Every state-changing command must support `-WhatIf`/`ShouldProcess`.
> - Commit policy: **do not commit or push**; stage and stop; no `Co-Authored-By`; conventional-commit message per logical change (Marius commits).
> - After each phase, run `Invoke-Pester ./Tests/ -Output Detailed` and `pwsh -c "Import-Module ./EntraGate.psd1 -Force"`.
> - Line numbers reflect the tree as audited; re-locate by symbol if they drift.

Line-number key files: `Private/Auth.ps1`, `Public/Invoke-GatePim.ps1`, `Public/Invoke-GateBreakGlass.ps1`, `Public/Invoke-GateAccessReview.ps1`, `Public/Start-EntraGate.ps1`, `Public/Copy-GateUser.ps1`, `Public/New-GateUser.ps1`, `Private/UserProvisioning.ps1`, `Private/UI.ps1`, `Private/Duration.ps1`, `EntraGate.psm1`, `EntraGate.psd1`.

---

## Phase 0 — URGENT (do first; not module logic)

### EG-1 · **critical** · Remove loose CA-export files; likely real tenant data in a public repo
- **Where:** `Tests/test.ps1`, `Tests/test2.ps1`, `Tests/ca-export.json` (~95 KB), root `ca-export.json` (5 bytes, `null`). All are untracked (`??`) and **not** gitignored (`git check-ignore ca-export.json` → exit 1).
- **Problem:** `test.ps1`/`test2.ps1` are ad-hoc CA-export scripts (they `Connect-MgGraph` and dump `conditionalAccessPolicies`, `crossTenantPartners`, `authorizationPolicy`, `authenticationMethodsPolicy` to `./ca-export.json`). The 95 KB `Tests/ca-export.json` likely holds **real Spirhed tenant policy data**; the repo is public (`github.com/maskovli/EntraGate`). One `git add .` commits tenant data. They also pollute the Pester dir and trigger interactive sign-in if the folder is run.
- **Fix:** Delete all four from the working tree. If the export logic is worth keeping, move it to `_standalone/Export-EntraCaConfig.ps1` with the mandated `.NOTES` metadata block, writing output outside the repo or to an ignored path. Add `.gitignore` rules: `ca-export.json`, `**/ca-export.json`, `Tests/*.json`. (They're untracked, so `git rm` is not needed — delete + ignore.)
- **Accept:** `git status --porcelain` shows none of the four; `git check-ignore ca-export.json Tests/ca-export.json` returns each (exit 0); `Invoke-Pester ./Tests/` discovers only `*.Tests.ps1` and never calls `Connect-MgGraph`.

---

## Phase 1 — Auth correctness (small, high-value; some fix very recent changes)

### EG-2 · **critical** · `Clear-MgContext` is a phantom cmdlet — `-Reset` never clears the persistent cache
- **Where:** `Private/Auth.ps1:83-92` (`if (Get-Command Clear-MgContext …) { Clear-MgContext -Scope CurrentUser -Force … }`).
- **Problem:** Verified on this machine: `Get-Command Clear-MgContext` → **not found**. `Microsoft.Graph.Authentication` exposes `Disconnect-MgGraph` (no `-Scope`), `Get-MgContext`, `Get/Set-MgRequestContext` — no `Clear-MgContext`. Guarded by `Get-Command … -SilentlyContinue`, so the block silently no-ops: on `-Reset` (ForceLogin / `[S]witch` / tenant-mismatch) the in-memory context is dropped but the **on-disk CurrentUser token cache is not purged**, so the next `Connect-MgGraph` silently re-logs the same user — "Switch account" is effectively broken. Security-relevant on shared consultant Macs (plaintext cache).
- **Fix:** Remove the `Clear-MgContext` block. Rely on `Disconnect-MgGraph` (already at ~`:80-82`) for reset. If a hard on-disk purge is required, delete the token-cache file at an explicit cross-platform path (`~/.graph` / `$env:USERPROFILE\.graph`) guarded by `Test-Path` — verify the exact cache location for the bundled Authentication version first. No reference to `Clear-MgContext` may remain.
- **Accept:** Signed in as A, `Connect-GateGraph -ForceLogin` → sign in as B → `(Get-MgContext).Account` is B. `grep -rn Clear-MgContext Private Public` empty.

### EG-3 · **high** · `[C/S/Q]` prompt (and menu `Read-Host`s) block non-interactive use
- **Where:** `Private/Auth.ps1:164-165` (`Read-Host "Select [C/S/Q]"`); also `Public/Start-EntraGate.ps1:136,159`.
- **Problem:** No `[Environment]::UserInteractive` / `-NonInteractive` guard. A non-interactive caller with a valid cached session hangs on `Read-Host` (or gets empty stdin → `default`), defeating the silent-SSO reuse path.
- **Fix:** When non-interactive (`-not [Environment]::UserInteractive -or $env:CI`), auto-`[C]ontinue` if the session is alive and the tenant matches; otherwise throw a clear error instead of prompting. Optionally add `-NonInteractive`/`-Quiet` to `Connect-GateGraph`. Keep the TTY prompt.
- **Accept:** `pwsh -NonInteractive -Command "Import-Module ./EntraGate.psd1; Connect-GateGraph"` with a valid cache returns without blocking or a browser; with no cache it throws rather than hanging.

### EG-4 · **high** · Session reuse never checks cached scopes ⊇ required scopes
- **Where:** `Private/Auth.ps1` reuse branch (~`:146-160`); scopes requested as the full set at `~:95`.
- **Problem:** Reuse decides only on "`$ctx.Account` present and `/me` succeeds", never comparing `$ctx.Scopes` to `$script:RequiredGraphScopes`. A token minted with fewer scopes is "reused", and the first write (PIM/break-glass) fails at runtime instead of triggering consent.
- **Fix:** After `/me` succeeds, also require `-not (@($script:RequiredGraphScopes | Where-Object { $_ -notin $ctx.Scopes }))`; if any required scope is missing, fall through to `Invoke-GateGraphLogin` for incremental consent. Document that silent reuse needs a scope-superset match.
- **Accept:** Sign in with a reduced scope set, then `Connect-GateGraph` re-consents; with a full-scope cached token a fresh process reuses silently (no browser).

### EG-5 · **medium** · `-Reset` Az teardown is too blunt (collateral-damages unrelated Az sessions)
- **Where:** `Private/Auth.ps1:88-92` (Az disconnect/clear inside the `-Reset` block).
- **Problem:** `Disconnect-AzAccount` (no filter) + `Clear-AzContext -Scope Process` wipe the current/all in-process Az context regardless of whether it matches the Graph account being switched.
- **Fix:** Only tear down Az when a live `Get-AzContext`'s `Account.Id` differs from the incoming/expected UPN (mirror the identity-match logic in `Connect-GateAzure` ~`:234-238`). Same-user reset leaves Az intact.
- **Accept:** `Connect-GateGraph -ForceLogin` for the same user leaves a matching Az context; switching users clears only the stale one.

### EG-6 · **medium** · Drop over-broad `RoleManagement.Read.All` (redundant with `.Read.Directory`)
- **Where:** `Private/Auth.ps1:19-20` (`$ReadScopes`).
- **Problem:** `.Read.All` is a superset covering Exchange/Intune/cloud-PC RBAC EntraGate never touches — widens consent, violates least-privilege (decision #4). All reads are directory + PIM-groups + Azure(ARM).
- **Fix:** Remove `'RoleManagement.Read.All'`; keep `'RoleManagement.Read.Directory'`. Verify dashboard PIM counts + `Invoke-GatePim` directory reads still work on a live tenant.
- **Accept:** With it removed, PIM directory/group reads still populate; consent no longer lists org-wide role-management read.

### EG-7 · **low** · `Connect-GateAzure` requires `Az.Resources` but only uses `Az.Accounts`
- **Where:** `Private/Auth.ps1:~208-212`. `Az.Resources` cmdlets live only in `Invoke-GatePim.ps1` (`:167,181-182,210,334,352`).
- **Fix:** Move the `Az.Resources` availability check + import into the Azure-Resources PIM path (guarding the first `Get-Az*`/`Get-AzSubscription`); keep only `Az.Accounts` in `Connect-GateAzure`. (Or leave + comment.) Aligns with the ARM-REST milestone (EG-21).
- **Accept:** `Connect-GateAzure` imports only `Az.Accounts`; Azure PIM still works.

### EG-8 · **medium** · Silent `catch {}` on control-flow-gating paths hides real failures
- **Where:** empty catches at `Private/Auth.ps1:~158` (liveness `/me` probe that decides reuse), `~:261/:278/:283` (user-id / tenant-name fallbacks). (Best-effort catches in dashboard/policy-max reads are acceptable.)
- **Fix:** Add a `Write-Cyber … 'WARN'` or `Write-Verbose $_` breadcrumb in the catches that gate control flow (at least the liveness probe and the two fallbacks). Keep best-effort catches but standardize on `# best-effort` + `Write-Verbose $_`. Don't convert to throwing.
- **Accept:** No empty `catch {}` remains in `Private/Auth.ps1`; inducing a throttled `/me` shows a diagnostic under `-Verbose` instead of silent re-auth.

---

## Phase 2 — PIM Directory fixes (correctness of the just-converted path) + duration engine

### EG-9 · **high** · Directory POST sends a raw nested hashtable — no `ConvertTo-Json`, no `ContentType`
- **Where:** `Public/Invoke-GatePim.ps1:256` and `:270`.
- **Problem:** `Invoke-MgGraphRequest -Method POST … -Body $body …` with `$body` a nested `@{ scheduleInfo = @{ expiration = @{…} } }`. Every Microsoft Learn POST example and the sibling `Invoke-GateBreakGlass.ps1:243-244` serialize explicitly (`… | ConvertTo-Json -Depth N` + `-ContentType 'application/json'`). Passing nested hashtables is not a documented contract and can 400 on `scheduleInfo.expiration`. This is the latent break in the primary activation path.
- **Fix:** End both bodies (`:241`, `:263`) with `| ConvertTo-Json -Depth 5` and add `-ContentType 'application/json'` to the calls (`:256`, `:270`). Keep `-OutputType PSObject`.
- **Accept:** A real self-activation returns a created request (`.id`, `.status`), not a 400; wire body is valid JSON with `scheduleInfo.expiration.duration`; deactivation succeeds.

### EG-10 · **high** · Directory POST URIs are relative (`'v1.0/…'`) unlike every other write in the repo
- **Where:** `Public/Invoke-GatePim.ps1:256,270`.
- **Fix:** Use absolute `https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleRequests`, matching `Invoke-GateBreakGlass.ps1`. Also normalize the first-page URI inside `Invoke-GateGraphGet` (see EG-43).
- **Accept:** Both POSTs succeed; `grep -n "-Uri 'v1.0/" Public/Invoke-GatePim.ps1` empty.

### EG-31 · **high** · `Get-MinFromIso` returns 0 for `P…DT…`, weeks, and seconds-only
- **Where:** `Private/Duration.ps1:47-51`. Runtime-confirmed: `P1DT12H → 0` (expected 2160), `P1W → 0`, `PT45S → 0`.
- **Problem:** Three ad-hoc regexes; the day pattern is anchored `^P(\d+)D$` and the `PT…` patterns require a literal `PT`, so day+time forms match nothing. This feeds PIM policy-max (`maximumDuration` from Graph can be `PT8H`, `P1DT…`, `PT…S`) → wrong caps.
- **Fix:** Parse via `[System.Xml.XmlConvert]::ToTimeSpan($Iso)` in try/catch → `TotalMinutes` (rounded); fall back to 0 only on genuine parse failure. `XmlConvert` doesn't handle `P1W` — special-case weeks if needed.
- **Accept:** `P1DT12H`=2160, `PT8H`=480, `PT1H30M`=90, `P1D`=1440, `''`/`$null`=0; existing `Tests/Duration.Tests.ps1` still pass.

### EG-32 · **high** · `ConvertTo-IsoDuration` silently truncates day+time and trailing digits
- **Where:** `Private/Duration.ps1:18-35`. Runtime-confirmed: `1d12h → P1D` (12h dropped), `2h30 → PT2H` (30 dropped).
- **Problem:** The `d` match early-returns `P{d}D`, ignoring parsed hours/minutes; `2h30` never captures the bare `30`. For privileged activation windows this is a silent, security-relevant truncation.
- **Fix:** Accumulate `$d*1440 + $h*60 + $m` and emit combined ISO (`P{d}DT{h}H{m}M`), **or** reject day+time and `h`-without-`m` inputs with a clear error. Prefer failing loud over silent truncation.
- **Accept:** `1d12h` → 2160 min (or a descriptive throw); `2h30` → `PT2H30M` (or throw); no input yields a smaller silent value than typed; existing tests pass.

### EG-33 · **medium** · Negative durations coerced positive (`-5m → PT5M`)
- **Where:** `Private/Duration.ps1:19-31`. **Fix:** detect a leading sign in the trimmed input and throw the standard "Invalid duration". **Accept:** `ConvertTo-IsoDuration '-5m'` throws; positives unaffected.

### EG-34 · **low** · `PT` passthrough not validated (`PT → PT`, `100000h` accepted)
- **Where:** `Private/Duration.ps1:8`. **Fix:** after the `^pt` passthrough, round-trip via `XmlConvert.ToTimeSpan` and reject bare/malformed `PT`; optional sane max. **Accept:** `'PT'` throws; `'PT1H30M'` passes.

### EG-42 · **low** · `Invoke-GatePim` uses `Write-Warning` instead of tagged `Write-Cyber`
- **Where:** `Public/Invoke-GatePim.ps1:169,198,228,368,372,386,390`. **Fix:** replace with `Write-Cyber <msg> 'WARN' 'Yellow'` (CLAUDE.md convention). **Accept:** `grep -n 'Write-Warning' Public/` empty.

---

## Phase 3 — State-changing safety (`ShouldProcess`) + help/outputs

### EG-12 · **high** · `Invoke-GatePim` has no `SupportsShouldProcess`/`-WhatIf`
- **Where:** `Public/Invoke-GatePim.ps1:411` (`[CmdletBinding()]` only); activate `:502-504`, deactivate `:540-542`, plus group `:295/309` and Azure `:334/352`.
- **Problem:** The most privileged command can't be dry-run and has no `-Confirm` gate; inconsistent with `Copy-GateUser`/`New-GateUser`/`Invoke-GateBreakGlass` and PSScriptAnalyzer `PSUseShouldProcessForStateChangingFunctions`.
- **Fix:** Add `[CmdletBinding(SupportsShouldProcess)]`; wrap each activate/deactivate POST in `if ($PSCmdlet.ShouldProcess("$($item.Name) ($($item.Scope))", "$PimAction PIM role")) { … }`; `-WhatIf` short-circuits before the POST. Don't set `ConfirmImpact='High'` on the whole command (double-prompt in TUI); keep the interactive `Read-Host` for TTY.
- **Accept:** `Invoke-GatePim -PimAction Activate -Target Directory -WhatIf` prints "What if:" per role and issues zero POSTs; `(Get-Command Invoke-GatePim).Parameters.ContainsKey('WhatIf')` is true.

### EG-22 · **high** · Break-glass write helpers mutate without their own `ShouldProcess`; `-WhatIf` still hits the typed-`CREATE` prompt
- **Where:** `Public/Invoke-GateBreakGlass.ps1:225-232` (GA grant), `:244-245` (new user), `:251-252` (never-expire), `:220-222` (group add), `:255-257` (TAP); typed-`CREATE` at `:335`; guards only at the orchestrator `:354-372`.
- **Problem:** Helpers that create Global Admins / cloud users are plain functions; the single top-level `ShouldProcess` is bypassable with `-Confirm:$false`/`$ConfirmPreference=None`, leaving only the typed-`CREATE` gate — which itself runs before any `ShouldProcess` so `-WhatIf` blocks on it.
- **Fix:** Give the write helpers (`Add-GateBreakGlassGlobalAdmin`, `New-GateBreakGlassUser`, `Set-GateBreakGlassNeverExpire`, `Add-GateBreakGlassGroupMember`, `New-GateBreakGlassTap`) `[CmdletBinding(SupportsShouldProcess)]` and wrap their POST/PATCH in `ShouldProcess`; make `Invoke-GateBreakGlassProvision` an advanced function that skips the `Read-Host "CREATE"` when `$WhatIfPreference`; in a non-interactive host refuse to provision unless `-Force`.
- **Accept:** `Invoke-GateBreakGlass -Action Provision -WhatIf` does zero writes and no `Read-Host`; `-Confirm:$false` non-interactive refuses without `-Force`; a Pester test asserts no POST to `roleManagement/directory/roleAssignments` under `-WhatIf`.

### EG-40 · **low** · Missing `[OutputType]`, `.OUTPUTS`, and `Invoke-GatePim` `.PARAMETER` help
- **Where:** all six exported functions. Four emit `[pscustomobject]`.
- **Fix:** Add `[OutputType([pscustomobject])]` to `Invoke-GatePim`/`Copy-GateUser`/`New-GateUser`/`Invoke-GateBreakGlass`; add `.OUTPUTS` to those four; add `.PARAMETER` blocks to `Invoke-GatePim` (`PimAction`, `Target`, `Duration`, `Roles`), matching `New-GateUser` style.
- **Accept:** `Get-Help Invoke-GatePim -Full` shows per-parameter help; `(Get-Command Copy-GateUser).OutputType` non-empty.

---

## Phase 4 — REST conversion to unblock the loader prune (ordered; each step keeps commands working)

> Dependency: do EG-19 → EG-16 → EG-17 → EG-18, **then** EG-20. Pruning before converting breaks those commands. Azure PIM (EG-21) is a separate ARM milestone and does **not** block the Graph prune.

### EG-19 · **medium** · Auth fallbacks use `Get-MgUser`/`Get-MgOrganization` (one un-imported → version-skew hazard)
- **Where:** `Private/Auth.ps1:~263` (`Get-MgUser` fallback in `Get-GateUserId`), `~:273` (`Get-MgOrganization` in `Get-GateTenantName`). `Get-MgOrganization` is in `Microsoft.Graph.Identity.DirectoryManagement`, **not** in the loader's `$GraphModuleNames` → first call auto-loads a 6th module at a skewed version (the exact failure the loader guards against).
- **Fix:** `Get-GateUserId` fallback → `Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me?$select=id'`. `Get-GateTenantName` → `Invoke-GateGraphGet 'v1.0/organization?$select=id,displayName'` → `.value[0].displayName` (or `[0]`).
- **Accept:** `grep -nE 'Get-Mg(User|Organization)' Private/Auth.ps1` empty; both resolve on a live session; `Microsoft.Graph.Identity.DirectoryManagement` is not auto-loaded after a fresh import + `Start-EntraGate`.

### EG-16 · **high** · `Start-EntraGate` dashboard reads PIM via workload cmdlets (duplicate data path, blocks prune)
- **Where:** `Public/Start-EntraGate.ps1:53-54` (`Get-MgRoleManagementDirectoryRoleEligibilityScheduleInstance` / `…RoleAssignmentScheduleInstance`).
- **Problem:** `Invoke-GatePim` already has REST equivalents (`Get-GateDirEligibleRows`/`Get-GateDirActiveRows`). Two code paths read the same PIM data two ways (can diverge) and this alone keeps `Microsoft.Graph.Identity.Governance` on the loader.
- **Fix:** Replace the two calls with the shared helpers (or a count-only variant built on `Invoke-GateGraphGet` against `/roleManagement/directory/roleEligibilityScheduleInstances` + `roleAssignmentScheduleInstances`).
- **Accept:** `grep -rn 'Get-MgRoleManagement' Public/` empty; dashboard counts equal `Invoke-GatePim -PimAction ListEligible/ListActive` row counts for the same identity.

### EG-17 · **medium** · PIM Groups path still on workload cmdlets
- **Where:** `Public/Invoke-GatePim.ps1:39` (`Get-MgPolicyRoleManagementPolicyAssignment`), `:112-113,138` (group schedule instances), `:117,142` (`Get-MgGroup`), `:295,309` (`New-MgIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequest`).
- **Fix:** Convert to REST via `Invoke-GateGraphGet` + `Invoke-MgGraphRequest` (absolute URI + `ConvertTo-Json -Depth 5` + `-ContentType`):
  - eligibility → `…/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances?$filter=principalId eq '<id>'`
  - active → `…/identityGovernance/privilegedAccess/group/assignmentScheduleInstances?$filter=principalId eq '<id>'`
  - group name → `Invoke-GateGraphGet 'v1.0/groups/<gid>?$select=displayName'` (single-object return supported)
  - policy-max (`Get-GateGroupMaxIso`) → `…/policies/roleManagementPolicyAssignments?$filter=scopeId eq '<groupId>' and scopeType eq 'Group'&$expand=policy($expand=rules)`, and **switch its property access to camelCase raw JSON** (`$a.scopeId`, `$a.policy.rules`, `$r.'@odata.type'`, `$r.target.caller`, `$r.maximumDuration`) — otherwise it silently reads `$null` (EG-15).
  - activate/deactivate → `POST …/identityGovernance/privilegedAccess/group/assignmentScheduleRequests` (body at `:281-291` already correct).
- **Accept:** With `Microsoft.Graph.Identity.Governance`/`.Groups` NOT imported, `Invoke-GatePim -Target Groups` lists and self-activates/deactivates; no `Get-Mg*`/`New-Mg*` remain in the Groups paths.

### EG-18 · **high** · Convert `Copy-GateUser` / `New-GateUser` / `UserProvisioning` to REST — with two high-consequence gotchas
- **Where (cmdlet → endpoint table):**
  | file:line | cmdlet | REST target (absolute `https://graph.microsoft.com/v1.0/…`) |
  |---|---|---|
  | `Copy-GateUser.ps1:77`, `New-GateUser.ps1:115` | `Get-MgUser -Top 50 -OrderBy displayName` | `GET /users?$top=50&$orderby=displayName&$select=id,displayName,userPrincipalName,jobTitle,department` (+ `ConsistencyLevel: eventual`+`$count=true` if `$orderby` needs it) |
  | `Copy-GateUser.ps1:96`, `New-GateUser.ps1:137,235` | `Get-MgUser -UserId … -Property …` | `GET /users/{id}?$select=…` |
  | `Copy-GateUser.ps1:160`, `New-GateUser.ps1:212` | `New-MgUser -BodyParameter` | `POST /users` (see EG-18a) |
  | `Copy-GateUser.ps1:183`, `New-GateUser.ps1:239` | `Get-MgUserManager` | `GET /users/{id}/manager?$select=id,displayName` (404 = no manager, EG-18c) |
  | `Copy-GateUser.ps1:186`, `New-GateUser.ps1:246` | `Set-MgUserManagerByRef` | `PUT /users/{id}/manager/$ref` body `@{ '@odata.id' = 'https://graph.microsoft.com/v1.0/directoryObjects/{mgrId}' }` |
  | `Copy-GateUser.ps1:199`, `New-GateUser.ps1:254` | `Get-MgUserMemberOf -All` | `GET /users/{id}/memberOf?$select=id,displayName,groupTypes,onPremisesSyncEnabled,isAssignableToRole` (see EG-18b) |
  | `Copy-GateUser.ps1:219`, `New-GateUser.ps1:267` | `New-MgGroupMember` | `POST /groups/{gid}/members/$ref` body `@{ '@odata.id' = '…/directoryObjects/{userId}' }` |
  | `Copy-GateUser.ps1:232`, `New-GateUser.ps1:278` | `Get-MgUserLicenseDetail` | `GET /users/{id}/licenseDetails` |
  | `Copy-GateUser.ps1:238`, `New-GateUser.ps1:284` | `Set-MgUserLicense` | `POST /users/{id}/assignLicense` body `@{ addLicenses=@(@{skuId=…}); removeLicenses=@() }` |
  | `UserProvisioning.ps1:51` | `Get-MgUser -UserId … -Property Id` | `GET /users/{upn}?$select=id` (404 → `$null`) |
  Use `Invoke-GateGraphGet` for GETs; `Invoke-MgGraphRequest -Method POST/PUT -ContentType 'application/json' -Body (… | ConvertTo-Json -Depth 5)` for writes.
- **EG-18a (high) — body keys MUST become camelCase.** `Copy-GateUser.ps1:133-153` / `New-GateUser.ps1:187-203` use PascalCase (`AccountEnabled`, `DisplayName`, `UserPrincipalName`, nested `PasswordProfile.Password/.ForceChangePasswordNextSignIn`, `MailNickname`, `UsageLocation`, `OtherMails`). Raw `POST /users` needs camelCase (`accountEnabled`, `displayName`, `userPrincipalName`, `passwordProfile.password/.forceChangePasswordNextSignIn`, …) — see `Invoke-GateBreakGlass.ps1:236-243`. A blind swap without re-casing creates a disabled/passwordless account or fails. Keep the "drop empty values" cleanup on the camelCase hashtable, then `ConvertTo-Json -Depth 5`.
- **EG-18b (high) — group-membership guards MUST read camelCase, not `AdditionalProperties`.** `Copy-GateUser.ps1:200-207` / `New-GateUser.ps1:255-261` read `$_.AdditionalProperties['@odata.type']`, `.groupTypes`, `.onPremisesSyncEnabled`, `.isAssignableToRole`. After REST these are top-level camelCase (`$g.'@odata.type'`, `$g.groupTypes`, `$g.onPremisesSyncEnabled`, `$g.isAssignableToRole`). If left as `AdditionalProperties` they silently become `$null`/false and the **role-assignable-group skip is bypassed** — a privilege-escalation footgun. Ensure `$select` includes those fields.
- **EG-18c (low) — 404 manager.** After conversion, `GET …/manager` returns 404 when there's no manager; treat 404 as INFO "no manager", other statuses as real errors.
- **EG-18d (medium) — license availability.** `POST assignLicense` is all-or-nothing; a single exhausted SKU fails the whole batch. Optionally `GET /subscribedSkus` and skip/deduplicate exhausted SKUs, assign individually, and name the failing SKU. Confirm fail-fast vs best-effort with Marius.
- **EG-18e (medium) — partial-failure visibility.** Both commands return a success object even if manager/group/license steps failed (only `Write-Cyber`'d). Accumulate per-step outcomes (`$warnings`, `$groupsAdded/Failed`, `$licenseStatus`, `$managerStatus`) into the returned `[pscustomobject]`.
- **EG-18f (low) — doc deviation.** Add a header comment in both files tying the (temporary) workload-cmdlet usage to this spec/`ENTRAGATE-DELIVERY.md` migration step, until converted.
- **Accept:** With `Microsoft.Graph.Users`/`.Groups` NOT imported, `New-GateUser`/`Copy-GateUser` create an **enabled** user with working temp password, manager, static-group memberships (dynamic/synced/role-assignable skipped), and licenses; `grep '\-Mg' ` in the two files + `UserProvisioning.ps1` empty; a role-assignable group is never written to.

### EG-7-pw · **low** · `New-GateRandomPassword` uses modulo-biased index + weak hex shuffle
- **Where:** `Private/UserProvisioning.ps1:26-27,38-40`. **Fix:** rejection-sampled index (discard ≥ `2^32 - (2^32 mod poolLen)`) + Fisher–Yates shuffle; keep the one-per-class guarantee. **Accept:** password still meets complexity; class positions vary; index uniform over many samples.

### EG-20 · **high** · Prune the loader to `Microsoft.Graph.Authentication` only (after EG-16/17/18/19)
- **Where:** `EntraGate.psm1:17-23` (`$GraphModuleNames` = 5 modules), version-alignment block; `EntraGate.psd1` comment block.
- **Fix:** Once EG-16/17/18/19 land, reduce `$GraphModuleNames` to `@('Microsoft.Graph.Authentication')` and delete the intersection/version-alignment logic. Handle `Az.*` per decision #9 (lazy). Update the psd1 comment.
- **Accept:** `grep -rnE '\b(Get|New|Set|Remove|Update)-Mg[A-Za-z]+' Public Private` returns only `Invoke-MgGraphRequest`/`Get-MgContext`/`Disconnect-MgGraph`; `EntraGate.psm1` imports one Graph module; `gate-shell.ps1`/`tools/*` no longer need the `2.34.0` pin (see EG-38).

### EG-21 · **medium** · Azure-Resources PIM → ARM REST (separate milestone, decision #9, non-blocking)
- **Where:** `Public/Invoke-GatePim.ps1:167,181-182,210,334,352`; `Connect-GateAzure`.
- **Fix:** Target ARM, not Graph: `GET https://management.azure.com/{scope}/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=2020-10-01&$filter=asTarget()` (+ `roleAssignmentScheduleInstances`), `PUT …/roleAssignmentScheduleRequests/{guid}?api-version=2020-10-01` with a `properties` body (`principalId`, `roleDefinitionId`, `requestType=SelfActivate/SelfDeactivate`, `scheduleInfo`, `linkedRoleEligibilityScheduleId`, `ticketInfo`). Needs an **ARM-audience token** — add `Invoke-GateArmRequest`. Verify api-version + body shape on Microsoft Learn. Keep lazy `Az` until done.
- **Accept:** Azure eligible/active list + activate/deactivate work with `Az.*` NOT imported; one sign-in yields both Graph and ARM tokens.

---

## Phase 5 — Owned identity + PIM step-up (the delivery-decision auth gaps)

### EG-46 · **high** · Wire a Spirhed-owned multi-tenant app (`-ClientId`) + admin-consent-once + read/write split
- **Where:** `Private/Auth.ps1:~94-105` (`$connArgs` has no `ClientId`; verified `grep -rniE clientid` → none). Scope split inventory exists (`$ReadScopes`/`$WriteScopes`) but is unused.
- **Fix:** (1) Register the Spirhed multi-tenant public client (`signInAudience=AzureADMultipleOrgs`) with redirect URIs per `ENTRAGATE-DELIVERY.md` (`http://localhost`, nativeclient, WAM `ms-appx-web://…`, and `msauth.com.msauth.unsignedapp://auth`). (2) Add `$script:GateClientId` (and optional read-only client id) and pass `-ClientId` in `$connArgs`. (3) Publish the admin-consent-once URL in `docs/`; read-only consumers consent `$ReadScopes`, the write tool `$ReadScopes+$WriteScopes`. (4) Keep the browser fallback for the GDAP `invalid_grant` case.
- **Accept:** `Get-MgContext` shows the Spirhed client id (not `14d82eec-…`); a consult in a consented tenant signs in with zero consent prompts; admin-consent doc exists.

### EG-11 · **high** · PIM step-up: `insufficient_claims` 401 → `WithClaims` re-auth → retry
- **Where:** `Public/Invoke-GatePim.ps1` activation POSTs (`:256/270`, `:295/309`, `:334/352`); no claims handling anywhere. (Sequence after EG-46 for a clean auth surface; Directory + Groups after they're REST.)
- **Fix:** A shared `Invoke-GatePimActivationRequest` wrapper: catch 401, read `WWW-Authenticate: error="insufficient_claims"` (via `-StatusCodeVariable`/`-ResponseHeadersVariable` or the exception response), base64url-decode the `claims` directive, re-auth `WithClaims` (extend `Invoke-GateGraphLogin`/`Connect-GateGraph`), retry once. Apply to Directory, Groups, (later) Azure.
- **Accept:** Activating a CA-MFA-gated role prompts once then succeeds instead of throwing `insufficient_claims`; a simulated 401+claims path exercises decode-and-retry.

### EG-13 · **medium** · Normalize `Ends` type across categories
- **Where:** `Public/Invoke-GatePim.ps1:99` (`$ends = $a.endDateTime`, now a string) vs Groups `:146`/Azure `:219` (`[datetime]`). **Fix:** cast to `[datetimeoffset]` (or a uniform `.ToString('u')`) in all three `Get-Gate*ActiveRows`. **Accept:** `ListActive` shows one consistent format; sorting is chronological across Directory/Groups/Azure.

### EG-14 · **medium** · Multi-role activation shares one duration; policy-max only warns; Azure has no max check
- **Where:** `Public/Invoke-GatePim.ps1:481-484`, loop `:495-511`; `Invoke-GatePimActivateDir/Group` max check; Azure has none. **Fix:** either clamp per-role to policy max (activate at max, log the clamp) or catch the over-max error and label it `Status='CappedByPolicy'`; add an Azure policy-max helper or document its absence. Decide behavior with Marius. **Accept:** a mixed set where one role exceeds its max yields a clear per-role outcome with others unaffected; uniform across categories.

### EG-15 · **low** · (folded into EG-17) camelCase for `Get-GateGroupMaxIso` + align expiration `type` casing (`afterDuration`) at `:249`/`:289`.

---

## Phase 6 — Break-glass, Access Reviews, UI

### EG-23 · **high** · CA-gap check only inspects `excludeGroups` — misses `excludeUsers`/`excludeRoles`/include scope
- **Where:** `Public/Invoke-GateBreakGlass.ps1:111-125` (`Get-GateBreakGlassCaGaps` receives only `$GroupId`).
- **Problem:** For an emergency-access safety check this is the core property. A policy excluding the accounts by `excludeUsers`/`excludeRoles` is falsely reported as a gap; a policy whose include scope doesn't cover the accounts is falsely flagged. A false "healthy" means lockout risk during an incident.
- **Fix:** Pass the resolved account object IDs in; treat as excluded if group ∈ `excludeGroups` OR each user ∈ `excludeUsers` OR the accounts' roles ∈ `excludeRoles`. Optionally down-rank policies whose include scope doesn't cover the accounts. Document residual limits (named locations/auth-context).
- **Accept:** a policy excluding accounts via `excludeUsers` is no longer listed; a Pester test with synthetic policies (mocked `Invoke-MgGraphRequest`) covering excludeGroups/excludeUsers/neither asserts the gap list.

### EG-24 · **medium** · Bootstrap TAP is reusable (`isUsableOnce=$false`, 60 min)
- **Where:** `Public/Invoke-GateBreakGlass.ps1:255-257`. **Fix:** default `isUsableOnce=$true` (or `-TapUsableOnce` defaulting true); document it's only to register a passkey; verify vs current MS Learn TAP guidance. **Accept:** new bootstrap TAPs are single-use by default; `-TapLifetimeMinutes` still honored.

### EG-25 · **low** · Empty-group message renders GUID / hard-coded default name
- **Where:** `Public/Invoke-GateBreakGlass.ps1:279`. **Fix:** thread the actual `ExclusionGroupName` (+`Prefix`) into `Get-GateBreakGlassHealth` output and display it. **Accept:** with `-ExclusionGroupName Foo`, empty/missing group names `Foo`; no raw GUID.

### EG-26 · **low** · Break-glass reads bypass `Invoke-GateGraphGet` (no paging past `$top=999`)
- **Where:** `Public/Invoke-GateBreakGlass.ps1:59-60,65-66,216-217`. **Fix:** route read GETs through `Invoke-GateGraphGet` (relative URI + paging); keep raw `Invoke-MgGraphRequest` for POST/PATCH. **Accept:** reads use the helper; >1-page membership fully enumerated.

### EG-27 · **high** · Migrate Access Reviews from stub → real command
- **Where:** `Public/Invoke-GateAccessReview.ps1:30-47` (confirmed inert stub; params unused; menu option 2 dead). Source: `_standalone/Invoke-EntraAccessReview.ps1`.
- **Fix:** Port into the Public command using shared helpers + REST + `Select-GateItems`, mirroring `Invoke-GatePim`:
  1. **Auth:** keep only `if (-not $script:GateSession.GraphConnected) { Connect-GateGraph -TenantId $TenantId }` (`:26-28`); delete inline `Ensure-Module`/`Show-ReviewBanner`/standalone `Write-Cyber`/`Invoke-GraphLogin`/`Connect-GraphForReview`; **no** device-code param.
  2. **Reads via `Invoke-GateGraphGet`** (relative `v1.0/…`): `identityGovernance/accessReviews/definitions/filterByCurrentUser(on='reviewer')`; `…/definitions/{id}/instances/filterByCurrentUser(on='reviewer')` (keep `status -eq 'InProgress'`); `…/instances/{id}/decisions/filterByCurrentUser(on='reviewer')`; `users/{id}?$select=id,userType,createdDateTime,externalUserState,externalUserStateChangeDateTime,signInActivity`.
  3. **Writes:** raw `Invoke-MgGraphRequest -Method PATCH` for the decision; **keep** the standalone's retry helper (`Invoke-GraphRequestWithRetry`) as a `Private/` function (`Invoke-GateGraphGet` has no retry).
  4. **Rule engine:** port `Invoke-DecisionRule` (PendingGuestExpired→Deny, ActiveSignIn→Approve, StaleSignIn→Deny, else ManualReview) and `Get-PrincipalSignals` verbatim (pure).
  5. **UI:** `Review` action builds one `Select-GateItems -Multi` row per pending decision (principal, UPN, current decision, recommended action). Map `-ReviewAction`: `ListPending`=read-only; `Review`=interactive; `AutoApprove`/`AutoDeny`=apply per rule to all pending, require non-empty `-Justification`.
  6. **`ShouldProcess`:** `[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]`; wrap each PATCH.
  7. **Idempotency (EG-27b):** skip/flag decisions where `decision -ne 'NotReviewed'` (port the standalone `:600-607` guard) — auto-modes must not re-PATCH already-decided items; interactive marks/omits them.
  8. Drop file logging / `-LogPath` / `-DisconnectOnExit` / `-ForceLogin` (module writes no files).
- **Accept:** `-ReviewAction ListPending` lists pending reviewer decisions, zero writes; `Review` shows multi-select and applies only picked rows; `AutoApprove`/`AutoDeny` require `-Justification` and honor the rule engine + already-decided guard; all writes honor `-WhatIf`; no `Connect-MgGraph`/`Install-Module`/file I/O in the function; Pester mocks the Graph boundary and asserts PATCH bodies + `-WhatIf` no-op.

### EG-28 · **medium** · `Select-GateItems` fallback mutates caller rows with `__Index`
- **Where:** `Private/UI.ps1:114-137` (`Add-Member -Force __Index` onto input objects). **Fix:** build a local `$map[$i]=$r` and resolve picks from it; don't mutate inputs. **Accept:** two calls on the same `$Rows` give correct picks with no `__Index` left on inputs; Pester test (mock `Test-GateGridAvailable`→false, stub `Read-Host`) asserts correct rows + unmodified inputs.

### EG-29 · **medium** · Grid-availability probed (and `Import-Module`) on every selection; no degrade signal
- **Where:** `Private/UI.ps1:56-63,83-85`. Behavior is correct (macOS degrades to numbered fallback) but re-probes each call. **Fix:** cache result in `$script:GateSession.GridAvailable`; optional one-time "install ConsoleGuiTools for a grid selector" hint. **Accept:** probe runs at most once per session; selection still works on macOS.

### EG-30 · **low** · `Write-Cyber` `ValidateSet` lacks `DRY` used by the AR standalone
- **Where:** `Private/UI.ps1:34-54`. **Fix:** during EG-27, map standalone `DRY` usages to `INFO`/`SKIP` or add `'DRY'` to the `ValidateSet`+switch; consider `ValidateSet` on `-Color`. **Accept:** migrated AR uses only valid tags; existing callers unaffected.

---

## Phase 7 — Manifest, packaging, tests, docs

### EG-35 · **medium** · No `RequiredModules` — even `Microsoft.Graph.Authentication` isn't enforced
- **Where:** `EntraGate.psd1` (no `RequiredModules` key). **Fix:** add `RequiredModules = @(@{ ModuleName='Microsoft.Graph.Authentication'; ModuleVersion='2.15.0' })` (safe — it's the alignment target). Keep workload modules out until EG-20. Decide `Az.*` (lazy is defensible; document). **Accept:** `Test-ModuleManifest ./EntraGate.psd1` passes; on a Graph-less machine, install resolves Authentication.

### EG-39 · **medium** · `$script:GateSession` initialized *after* the dot-source loop
- **Where:** `EntraGate.psm1:66-79` (dot-source) vs `84-90` (session init). **Fix:** move the `$script:GateSession = @{…}` init above the dot-source loop. **Accept:** session defined before any `. $file`; module imports; `Start-EntraGate` runs.

### EG-38 · **medium** · Version-pin duplicated (`2.34.0` in launchers vs `2.15.0` loader); no vendored copy
- **Where:** `EntraGate.psm1:24` (`2.15.0`), `gate-shell.ps1:8` + `tools/Start-EntraGateSession.ps1:34` (`2.34.0`). **Fix:** hoist the pin to one shared location both launchers reference; as the Track A packaging step, vendor a pinned `Microsoft.Graph.Authentication` beside the module (unzip+import, no PSGallery). Re-verify vs the Dec-2025 WAM behavior. **Accept:** one authoritative pin; vendored import needs no launcher workaround.

### EG-36 · **low** · Module GUID is hand-typed (version nibble `6`, not a real v4)
- **Where:** `EntraGate.psd1:4`. **Fix:** **before first publish only**, replace with `(New-Guid).Guid`; never change after publishing. **Accept:** GUID is a generated v4, set once.

### EG-37 · **low** · `ModuleVersion 0.1.0` + stale `ReleaseNotes`
- **Where:** `EntraGate.psd1:3,47`; `CHANGELOG.md`. **Fix:** bump to `0.2.0`; refresh `ReleaseNotes` to include break-glass + `New-GateUser` (+ Access Reviews once EG-27 lands); move CHANGELOG `[Unreleased]` under the version with a date on release. (`FunctionsToExport` is already complete — no change.) **Accept:** version matches CHANGELOG newest heading; notes list all shipped commands.

### EG-47 · **high** · No tests for 4 of 6 public commands; no Graph mock anywhere
- **Where:** `Tests/` (only `BreakGlass`, `Duration`, `UserProvisioning` specs; pure helpers only). **Fix:** add Pester specs mocking the Graph boundary (`Mock Invoke-MgGraphRequest` / `Mock Invoke-GateGraphGet`): (a) `Get-GateBreakGlassVerdict`/`Get-GateBreakGlassCaGaps` vs synthetic policies (covers EG-23); (b) provisioning + PIM + break-glass `-WhatIf` no-op and happy-path with asserted POST/PATCH bodies (covers EG-9/12/22); (c) ported `Invoke-DecisionRule` per rule branch (pure); (d) `Select-GateItems` fallback (mock grid→false, stub `Read-Host`) (covers EG-28). Norwegian `It` style, per existing specs.
- **Accept:** each write command has a `-WhatIf` no-op test + a mocked happy-path test; `Invoke-DecisionRule` one test per rule; `Invoke-Pester ./Tests/ -Output Detailed` passes with no live Graph.

### EG-43 · **low** · `Invoke-GateGraphGet` accepts mixed relative/absolute URIs; poor paging-error context
- **Where:** `Private/Auth.ps1:60-74`. **Fix:** normalize (prepend `https://graph.microsoft.com/` when the URI doesn't start with `http`); on a page-N failure, rethrow with the offending URI + page index. **Accept:** both URI styles behave identically; a forced later-page failure reports URI+page.

### EG-44 · **low** · README Access Reviews Usage block implies a working command
- **Where:** `README.md:82-88` (Usage) vs `:28` (table says stub). **Fix:** add a "(stub — pending migration)" note to the Usage block, or land EG-27 so the examples are true; keep the two locations consistent. **Accept:** README Usage either carries the caveat or is backed by a working command.

### EG-45 · **low (optional)** · Centralize prompts in a `Read-GateInput`/`Confirm-GateAction` helper
- **Where:** ad-hoc `Read-Host` across `Invoke-GatePim`, `Invoke-GateBreakGlass`, `Start-EntraGate`, `New-GateUser`, `Auth.ps1`. **Fix (optional):** a small `Private/UI.ps1` prompt helper for consistent styling + Pester-mockable prompts. **Accept:** if adopted, styling defined once and prompts stubbable; else document that raw `Read-Host` is acceptable.

---

## Suggested sequencing (dependency-ordered)

1. **Phase 0** — EG-1 (do immediately; tenant-data exposure).
2. **Phase 1** — EG-2, EG-3, EG-4, EG-5, EG-6, EG-7, EG-8 (auth correctness; EG-2/3/4 fix recent changes).
3. **Phase 2** — EG-9, EG-10 (Directory POST), EG-31, EG-32, EG-33, EG-34 (duration engine — feeds PIM), EG-42.
4. **Phase 3** — EG-12, EG-22, EG-40 (state-changing safety + help).
5. **Phase 4 (ordered)** — EG-19 → EG-16 → EG-17 → EG-18(+EG-7-pw) → **EG-20 prune**; EG-21 (Azure ARM) any time after, off the critical path.
6. **Phase 5** — EG-46 (owned client) → EG-11 (step-up); EG-13, EG-14, EG-15.
7. **Phase 6** — EG-23, EG-24, EG-25, EG-26 (break-glass); EG-27(+EG-27b) (Access Reviews); EG-28, EG-29, EG-30 (UI).
8. **Phase 7** — EG-35, EG-39, EG-38, EG-36, EG-37 (manifest/packaging), EG-47 (tests), EG-43, EG-44, EG-45.

## Out of scope
- `pulse/` (Project Ridge — separate session).
- The Track B cross-platform .NET host, signing/notarization, updater (see `pulse/docs/ENTRAGATE-DELIVERY.md` — later milestones).
- Anything requiring the owned app registration to already exist in Entra (EG-46 step 1 is an Entra admin action, not code).

---

*Audit method: 4 parallel read-only reviewers (auth/loader, PIM/provisioning, break-glass/AR/UI/tests, cross-cutting) + adversarial per-area verification + spot-checks against the live tree. `manifest-1` (missing export) was **refuted** on verification — `FunctionsToExport` is complete. All items above survived verification.*
