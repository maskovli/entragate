# EntraPosture — read-only identity posture assessment

A toolkit for answering, with evidence, **what is actually enforced in a Microsoft Entra
tenant today** — not what the policies claim.

Policy exports tell you what exists. They do not tell you that your only unconditional
all-users MFA policy excludes a group containing every employee, and therefore returns
`notApplied` on 100% of member sign-ins. Only correlating policy configuration against
sign-in reality does. That finding is what this toolkit exists to reproduce
automatically, at every customer, consistently.

> **Author:** Marius A. Skovli · **License:** MIT (see [`../LICENSE`](../LICENSE)) · **Requires:** PowerShell 7.2+, `Microsoft.Graph.Authentication`

## Read-only. Permanently.

There is **no write path** and there will not be one. No `-Execute`, no `-TestOne`, no
`-WhatIf` — carrying that scaffolding would imply a write path exists. `Tests/Posture.Hygiene.Tests.ps1`
fails the build if any `POST`/`PATCH`/`PUT`/`DELETE` method or any `ReadWrite` scope
appears anywhere under `posture/`.

Remediation lives in [`../_standalone/`](../_standalone/) under the established regime:
dry-run by default → `-TestOne` canary against one low-impact target → `-Execute`,
idempotent, with a read-back verification per object. See
[`../_standalone/Exclude-BreakGlassFromCA.ps1`](../_standalone/Exclude-BreakGlassFromCA.ps1)
for the reference shape.

---

## The output contract

Everything below is the interface. Collectors, the orchestrator, and any later document
generator are written against it. **Read this before changing a collector.**

### `New-PostureResult` — the read-status envelope

Every Graph read returns this. Its whole purpose is that *"could not read"* is never
rendered as *"zero"*. A missing scope displayed as `0 non-compliant devices` reads as a
clean bill of health, and that is how a tool loses a customer's trust.

| Field | Meaning |
|---|---|
| `Status` | `Ok` · `Denied` · `NotLicensed` · `Empty` · `Throttled` · `Error` · `Skipped` · `Unknown` |
| `Items` | Always an array, never `$null` |
| `Count` | `int` when `Ok`; **`$null` otherwise** |
| `Endpoint` | The Graph URI actually called |
| `Scope` | The delegated scope this read needs |
| `Role` | The Entra directory role this read needs, *active* — not merely eligible |
| `Reason` | Human-readable cause, taken from the Graph error where available |
| `Raw` | The original error payload, for diagnosis |
| `Window` | Observed time window, for time-bounded reads |

`Count = $null` unless `Ok` is the load-bearing rule. It follows the discipline already
in [`../Private/Dashboard.ps1`](../Private/Dashboard.ps1).

**Status semantics:**

| Status | Means | Consumer must |
|---|---|---|
| `Ok` | Read succeeded | Trust `Items` and `Count` |
| `Denied` | 403 / `Authorization_RequestDenied` | Report the gap in coverage, never a value |
| `NotLicensed` | Tenant lacks Entra ID P1/P2 | Say the finding is unavailable, not absent |
| `Empty` | 200 with zero rows — a genuine zero | Trust it, but see the CA caveat below |
| `Throttled` | 429 survived the retry budget | Suggest re-running; not a tenant finding |
| `Error` | Anything else | Surface `Reason`; do not compute over it |
| `Skipped` | Not attempted (dependency unavailable) | Explain what blocked it |
| `Unknown` | Not answerable over Graph at all | Name the console to check instead |

`Unknown` is for facts Graph cannot supply. A Sentinel alert rule on break-glass sign-in
is the canonical case: it must be reported as *"verify in Sentinel"*, never as absent.

### Denied vs Empty — the trap that matters most

`appliedConditionalAccessPolicies` on a sign-in returns **empty rather than erroring**
when the caller lacks `Policy.Read.ConditionalAccess`. Interpreting that naively yields
*"no Conditional Access policy applied to any sign-in"* — a confident, catastrophic false
negative in a customer deliverable.

`Test-PostureCaTelemetryTrustworthy` probes `identity/conditionalAccess/policies?$top=1`
before any empty CA-telemetry array is believed. If the probe is `Denied`, the CA
effectiveness section is `Denied`, not `Empty`. No collector may read that property
without going through the probe.

### Caveats

Every non-`Ok` envelope appends one row to a run-level collection:

```
@{ Section; Source; Status; Reason; Scope; Role; Impact }
```

The orchestrator renders it as the *Source / Used for / Caveat* table. **The table is
generated, never retyped** — that is what keeps a delivered report honest about its own
blind spots.

### `posture.json`

One file per collector, plus a merged `posture.json` written by the orchestrator.

```jsonc
{
  "schemaVersion": "1.0",
  "generatedAt": "2026-08-25T09:14:22Z",
  "tool":   { "name": "EntraPosture", "version": "1.0.0" },
  "tenant": { "id": "…", "displayName": "…", "primaryDomain": "…",
              "licence": { "hasP1": true, "hasP2": true, "source": "subscribedSkus" } },
  "run":    { "operator": "…", "grantedScopes": [], "activeRoles": [],
              "requestedDays": 90, "cappedTo": 30,
              "capReason": "Entra retains sign-in logs for 30 days on P1/P2",
              "blueprint": "spirhed-tier-model" },

  "sections": {
    "signIn": {
      "status": "Ok",
      "window": { "from": "…", "to": "…" },
      "sampleSize": 1000,
      "truncated": true,
      "metrics":       { "singleFactor": 691, "multiFactor": 309, "legacyAuth": 0 },
      "distributions": { "byCountry": {}, "byErrorCode": {}, "byTrustType": {} },
      "evidence":      { "csv": "signins.csv" }
    },
    "authMethods": {}, "authPolicy": {}, "conditionalAccess": {},
    "devices": {}, "breakGlass": {}, "blueprint": {}
  },

  "findings": [
    { "id": "CA-001", "severity": "critical", "domain": "conditionalAccess",
      "title": "…", "evidence": {},
      "why": "…", "riskIfLeft": "…",
      "how": ["Run report-only for 3-7 days", "…"],
      "validation": "…", "rollback": "…", "breakGlassNote": "…",
      "confidence": "high" }
  ],

  "rating":  { "value": 3, "max": 5, "label": "Established / maturing",
               "inputs": {}, "blockedBy": [] },
  "caveats": [ { "section": "devices", "source": "deviceManagement/managedDevices",
                 "status": "Denied", "reason": "…",
                 "scope": "DeviceManagementManagedDevices.Read.All",
                 "role": "Intune Administrator (read) / Global Reader",
                 "impact": "Compliance depth inferred from Entra device objects only" } ]
}
```

**Why the shape is what it is:**

- **`findings[]` carries exactly six narrative fields** — `why`, `riskIfLeft`, `how`,
  `validation`, `rollback`, `breakGlassNote` — matching
  [`../docs/spirhed-identity-posture-runbook-2026-06-08.md`](../docs/spirhed-identity-posture-runbook-2026-06-08.md)
  item-for-item, with `severity` mapping 1:1 to that document's severity markers. So
  `report.md` is a *rendering*, and a later Word/PowerPoint deliverable is another
  rendering of the same JSON — a formatter, never an author.
- **`sections.*.status` is mandatory** so a consumer can never read a missing section as
  a clean one.
- **All `metrics` values are `number | null`.** Never `0` as a stand-in for unknown.
- **`truncated` + `sampleSize` + `window`** make the sampling honest as machine fields
  rather than prose. A distribution over "the last 1000 events" is not a tenant-wide
  truth and must not be presented as one.
- **`rating.value` is `null` when an input is unavailable**, with `blockedBy` naming
  which. A maturity score computed from half the evidence is a fabrication. Even when
  complete, the rating is a computed *suggestion* with its inputs exposed — the
  consultant confirms or overrides it.
- **`schemaVersion`** exists because something will be written against this.

`severity` ∈ `critical` · `high` · `medium` · `info`. Ordering of `findings[]` is stable
and deterministic; two runs over identical input produce identical order.

### CSV evidence

One row per object, no aggregation. This is what an auditor re-computes the summary from,
so it is a first-class output rather than a debug dump.

```
signins.csv                 signin-policy-results.csv   auth-methods-users.csv
auth-methods-usage.csv      auth-policy-methods.csv     ca-policies.csv
ca-gaps.csv                 devices.csv                 device-os-versions.csv
breakglass.csv              blueprint-gaps.csv          findings.csv
caveats.csv
```

### Console

The house diagnostic layout from
[`../_standalone/Test-EntraSignInFrequency.ps1`](../_standalone/Test-EntraSignInFrequency.ps1):
numbered `=== SIGNAL n ===` sections with inline `<-- why this matters` tags, closing on
`=== VERDICT ===` that states the reading order. Status lines use the `Write-Cyber` tag
vocabulary from [`../Private/UI.ps1`](../Private/UI.ps1) — `OK` `ERR` `WARN` `AUTH`
`INFO` `SKIP`.

### No shared in-memory cache

Three collectors want `/users`. Caching it across them would couple them into an implicit
run order and make each un-runnable alone. Collectors pass **files** instead —
`Get-EntraCaPosture.ps1 -SignInSectionPath …` — which are inspectable, cacheable and
re-runnable, and degrade to a reduced analysis when absent.

---

## Access

Delegated interactive sign-in, read-only, requested as **one** consent so a run never
prompts twice:

```
AuditLog.Read.All                        Directory.Read.All
Policy.Read.All                          Policy.Read.ConditionalAccess
User.Read.All                            Group.Read.All
Device.Read.All                          UserAuthenticationMethod.Read.All
RoleManagement.Read.Directory            Organization.Read.All
DeviceManagementManagedDevices.Read.All
```

**Scopes alone are not enough.** The signed-in account also needs an *active* Entra
directory role — **Reports Reader** at minimum, or Security Reader / Global Reader.
Delegated access is scope ∩ active role, so an account whose Reports Reader is
PIM-eligible but **not activated** receives a 403 with a technically perfect token.
`Connect-PostureGraph` says so in its failure message, because diagnosing that as a scope
problem sends people down the wrong path entirely.

### Licence and retention limits

| Data | Requires | Retention |
|---|---|---|
| `auditLogs/signIns` | Entra ID P1/P2 | 7 days Free · **30 days P1 and P2** |
| `users?$select=signInActivity` | Entra ID P1/P2 | n/a (point-in-time) |
| `reports/authenticationMethods/*` | Entra ID P1/P2 | 1 / 7 / 30-day aggregation windows |

`-Days` is capped at 30, and at 7 when licence detection reports Free. The cap and its
reason land in `run.cappedTo` / `run.capReason`. Silently returning 7 days for a
`-Days 90` request is how a false *"no legacy authentication observed"* reaches a
customer.

---

## Scripts

| Script | Owns |
|---|---|
| `Get-EntraAuthMethodPosture.ps1` | Methods **registered** and **used**; Authenticator / WHfB / FIDO2 / passkey adoption; MFA gaps |
| `Get-EntraAuthPolicyPosture.ps1` | The policies governing methods: methods policy, strengths, registration campaign, cross-tenant, guest |
| `Get-EntraDevicePosture.ps1` | Entra + Intune device state, compliance, **OS version census** |
| `Get-EntraSignInPosture.ps1` | What is actually enforced: factors, applied-CA results, errors, legacy auth, geography |
| `Get-EntraCaPosture.ps1` | CA inventory, static gaps, and **effectiveness** against observed sign-ins |
| `Get-EntraBreakGlassPosture.ps1` | Emergency-access account health and CA exclusion coverage |
| `Get-EntraBlueprintGap.ps1` | Naming conformance and proposed groups / policies against a blueprint |
| `Invoke-EntraPostureReport.ps1` | Runs the collectors; merges JSON; renders findings, rating, caveats, `report.md` |

Each runs standalone and writes its own section JSON + CSV. The orchestrator adds
cross-collector findings and the report.

### Registered vs used

These are different questions and the toolkit answers both, because the gap between them
is where the real posture lives.

- **Registered** — `reports/authenticationMethods/userRegistrationDetails` (v1.0).
- **Used** — `reports/authenticationMethods/userSignInsByAuthMethodSummary(period='d30')`
  (beta). Chosen over paging 30 days of sign-in logs because it shares the **same enum
  vocabulary** as `methodsRegistered`, making the join exact rather than a string match
  against display names like `'Authenticator App'`.

Two caveats are recorded verbatim in every report that uses it: the summary counts
**interactive sign-ins only**, and **excludes sign-ins satisfied by a claim in the
token**. `signIn.authenticationDetails[]` is used only to attribute usage to named users
when a finding needs a remediation list.

Also distinct, and easily conflated: **`isMfaRegistered` ≠ `isMfaCapable`.** Capable
means registered *and* permitted by the authentication methods policy. A tenant can be
100% registered and 60% capable. `Get-EntraAuthPolicyPosture.ps1` explains that delta.

And: **`userRegistrationDetails` does not return disabled users.** MFA gaps are therefore
computed by joining the report against `/users`, never read off the report alone — the
naive count is wrong in both directions.

---

## OS versions

Normalisation and support judgement are deliberately separate functions. Normalisation is
deterministic and always safe. Support status depends on dated external knowledge and goes
stale.

`ConvertTo-PostureOsVersion` is pure and handles the cases that silently corrupt a
census:

- **The `10.0.` prefix carries no information** — Windows 11 also reports `10.0.*`.
  Generation comes from the build, cross-checked against the OS string because builds
  like `14393` / `17763` / `20348` / `25398` / `26100` are ambiguous between client and
  Server.
- **macOS before 11 needs its own branch** — `Mac OS X 10.15.7` puts the meaningful
  major in the *second* component. Treating it uniformly buckets every Catalina Mac as
  "macOS 10".
- **Android strings are vendor-patched** (`13 QP1A.190711.020`) — take the leading
  numeric.
- Anything unparseable is `Confidence = 'Unparsed'` in an explicit **unknown** bucket.
  Never defaulted into "supported".

`Get-PostureOsSupportStatus` reads `data/os-lifecycle.json`, which is dated and
config-driven:

- **Windows carries two end-of-updates dates.** Home/Pro and Enterprise/Education differ
  by twelve months; asserting the wrong one is a false finding in a customer report.
- **Apple gets `vendorPublishesNoEol: true`, not an invented date.** Apple publishes no
  end-of-life dates — "current + 2" is convention, not commitment. Encoding that as a
  schema field rather than a code comment is what keeps the output honest.
- **Staleness refusal:** when `today - asOf > staleAfterDays`, every device returns
  `NotAssessed` and a caveat names the `asOf` date and the refresh URL. The version
  census and release names still emit. A report claiming "supported" from a two-year-old
  table is worse than one saying "not assessed".
- **Never fetched at runtime.** A jump host may have no egress, and a silent fetch failure
  either blocks the run or fabricates a fallback. Refreshing the table is a reviewable
  commit.

---

## Blueprints

`Get-EntraBlueprintGap.ps1` compares tenant state against a target-state **blueprint** and
returns three lists: **conformant**, **misnamed** (with the proposed name), and
**missing** (with the proposed name and why it should exist).

Blueprints are **data, not code** — which is how a house naming standard coexists with the
rule that no customer-specific value belongs in this repository's source.

| Blueprint | Contents |
|---|---|
| `generic-baseline.json` | **Shipped default.** Microsoft baseline only — two or more break-glass accounts, a CA exclusion group, an unconditional all-users MFA policy, a legacy-auth block, tenant-wide risk policies. **No naming convention imposed.** |
| `spirhed-tier-model.json` | Spirhed target state: tier-scoped membership / PIM / AU / RMU / scope-tag group patterns, the `CA[NN]-[Target]-[Action]-[Spec]` convention with its number series, authentication strength per tier, break-glass expectations. |

Selected with `-Blueprint <name|path>`, or per-tenant via config.

**A blueprint entry marked `assumed: true` is emitted as *"proposed — confirm with
customer"*, never as a finding.** Naming conventions carry open questions — UPN suffixes,
which extension attribute holds the tier, the break-glass prefix — and a tool must not
launder an assumption into an audit result.

The output is a proposal. Creating any of it is a separate, deliberate act in
[`../_standalone/`](../_standalone/).

---

## Configuration

No default UPNs, no default GUIDs, no customer names in any `param()` block. The toolkit
is tenant-wide by design and needs almost no per-user parameters.

Per-tenant settings come from `~/.entragate/config.json` via
[`../Private/Config.ps1`](../Private/Config.ps1):

| Key | Purpose |
|---|---|
| `postureBlueprint` | Default blueprint name |
| `postureOsLifecyclePath` | Override the shipped lifecycle table |
| `postureTrustedCountries` | Expected sign-in countries |
| `postureStaleDeviceDays` | Age at which a device object counts as stale |
| `postureSignInSampleSize` | Sign-in events to pull |
| `postureCaNamingPattern` | Regex the CA naming check enforces |

**When a setting is unset, the tool reports the observation without a verdict** — *"8
sign-ins from PH, VN — no trusted-country list configured, not assessed"* — rather than
guessing at intent.

---

## Usage

```powershell
# Everything, with the report
./Invoke-EntraPostureReport.ps1 -TenantId contoso.onmicrosoft.com -Days 30 -OutputPath ./out

# One domain
./Get-EntraAuthMethodPosture.ps1 -TenantId contoso.onmicrosoft.com -OutputPath ./out

# CA effectiveness needs the sign-in section
./Get-EntraSignInPosture.ps1 -TenantId contoso.onmicrosoft.com -Days 30 -OutputPath ./out
./Get-EntraCaPosture.ps1     -TenantId contoso.onmicrosoft.com -OutputPath ./out `
                             -SignInSectionPath ./out/signin.json

# Against a house naming standard
./Get-EntraBlueprintGap.ps1 -TenantId contoso.onmicrosoft.com -Blueprint spirhed-tier-model -OutputPath ./out
```

Full parameter help: `Get-Help ./<script>.ps1 -Full`.

---

## Tests

```powershell
Invoke-Pester ../Tests/ -Output Detailed
```

No test touches Graph. All logic worth testing is pure and exported from the module:
error classification, OS normalisation, MFA-gap joins, CA gap detection, blueprint
comparison, rating, window capping, severity ordering.

`Posture.Hygiene.Tests.ps1` mechanically enforces what prose cannot:

- no customer literals or bare GUIDs in `param()` blocks
- no `POST` / `PATCH` / `PUT` / `DELETE`
- no `ReadWrite` scope

---

See [`../CHANGELOG.md`](../CHANGELOG.md) and the repository
[`../README.md`](../README.md) for the EntraGate module itself.
