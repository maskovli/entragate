# Project Ridge — Product Plan

> Working name **Project Ridge** (formerly "Spirhed Pulse" in drafting). **EntraGate** remains the identity/access module and feeds Ridge.

> Status: working draft. Synthesised from a doc-grounded design pass (Microsoft Learn-verified on the technical dimensions). Pairs with the running prototype in this repo (`pulse/`): a four-tab dashboard (Identity · Endpoint · XDR · Governance), a read-only Microsoft Graph collector, and a zero-dependency Node server.

## What it is

Spirhed Pulse is a low-footprint, customer-hosted operational pulse for the Microsoft services where disruption-of-service happens despite an active IOC/SOC/NOC: service-side outages, silent certificate expiry (especially on-prem NDES/SCEP PKI), and identity/endpoint/XDR posture gaps. It runs 100% inside the customer's tenant/platform (data sovereignty), packaged as one OCI image set deployed in two profiles: Azure Container Apps (Consumption, scale-to-zero collector job) and Azure Local via AKS enabled by Azure Arc plus the Container Apps cluster extension. The read-only Microsoft Graph/Defender collector, normalized signal store, dashboard (EasyAuth/Entra) and notification engine all stay in-tenant; nothing leaves except a customer-owned Teams webhook and an opt-in, metadata-only health beacon to Spirhed. Product line: (1) read-only Pulse core (Disruption Watch plus Identity/Endpoint/XDR/Service-Health/Certificates), (2) opt-in interactive PIM activation that runs under the operator's delegated token (never the background service identity, because selfActivate requires an MFA-challenged session), (3) AI assistance via one OpenAI-compatible client pointed at Azure OpenAI/Foundry (Azure) or Foundry Local (Azure Local, preview), (4) a sovereignty-preserving cross-customer fleet view fed by a push beacon plus optional Azure Lighthouse for ARM-level infra health. Headline: one image set, two deployment profiles, customer-pull-only updates, no secret sprawl, and a hard line that Spirhed central visibility is metadata-only.

## Non-negotiable principles

- **Real data only.** The product shows only real data pulled from the customer's own tenant. No dummy/seeded data. A separate **Demo build** (future) may use dummy data inspired by Spirhed and other tenants — kept strictly apart from the product.
- **Sovereign by construction.** Every data-bearing signal stays in the customer tenant; only allow-listed, PII-free metadata may leave, and only on customer opt-in.
- **Read-first.** The only write path is interactive, human-in-the-loop PIM activation under the operator's own MFA-challenged token — never the background service identity.
- **Operational pulse, not a SIEM.** Leading indicators and disruption visibility; detection/hunting/correlation stay in Sentinel / Defender XDR.

## Pillars

1. Sovereign by construction: every data-bearing signal stays in the customer tenant; only summarized, allow-listed metadata may leave, and only when the customer opts in. The data plane (Graph/Defender/PKI) and the control/infra plane (ARM via optional Lighthouse) are hard-separated.
2. Low footprint, low cost, very low barrier: one Linux OCI image set, scale-to-zero collector on Azure, read-only collectors, one-command deploy, AI off by default. If Spirhed implements something for you, you get this with it.
3. Catch the silent disruptions IOC/SOC/NOC miss: Microsoft service-side health and expiring credentials/certs, above all the on-prem NDES/SCEP MSCEP-RA pair (CEP Encryption plus Exchange Enrollment Agent) whose expiry returns HTTP 500 and silently breaks SCEP enrollment, invisible to Graph.
4. One normalized signal envelope (source graph|onprem-agent|manual; tier; status; asOf) so Graph collector, on-prem agent and manual entry interoperate, the dashboard is a projection, and the cross-customer API has one thing to aggregate.
5. Read-first, human-in-the-loop for any write: the only write path is interactive PIM activation under the operator's delegated MFA-challenged token; AI advises and prepares but the human satisfies the challenge and confirms.
6. Operational pulse, not a SIEM: leading indicators and disruption visibility; detections, hunting and correlation stay in Sentinel/Defender XDR. Hold this line to avoid positioning drift.

## Feature list

### Data model & core platform

| Feature | Phase | Priority | Notes |
|---|---|---|---|
| Canonical signal envelope (source/tier/status/asOf) unifying metrics, certs, health | MVP | must | Every collector emits one normalized record; per-section metrics/certificates/locations/alerts become typed projections. source=graph\|onprem-agent\|manual and tier carried per record so collectors interoperate and the cross-customer API has one shape. Carry tenantId/customerRef plus schemaVersion to keep AI/cross-customer/update dimensions unblocked. |
| Server-side durable persistence of the signal store | MVP | must | Prototype state is in-memory and lost on restart, a correctness gap for an always-on service (blanks Disruption Watch, resets dedup/escalation/drift baselines). Use mounted volume/SQLite/Azure Files (Container Apps) or local path (Azure Local). |
| Versioned, validated ingest contract (schemaVersion, typed/zod) | MVP | should | Replace hand-rolled sanitizers; reject unknown sections loudly in non-prod, degrade gracefully in prod. Essential once an on-prem agent and a separate update channel exist. |
| Disruption-of-service tier model on every signal (use Sev0-Sev3, not T0-T3) | MVP | must | Collector computes the tier (not the UI) so the cross-customer API can sort across tenants. Rename from T0-T3 to Sev0-Sev3/P0-P3 to avoid collision with Spirhed EAM access-tier model (T0/T1/T2). Unlicensed signals = status unknown, never healthy. |

### Dashboard

| Feature | Phase | Priority | Notes |
|---|---|---|---|
| Identity / Endpoint / XDR read-only pulse tabs | MVP | must | Existing prototype core; Graph/Defender read-only, tiles degrade gracefully when scope/license is missing. |
| Disruption Watch top strip | MVP | should | Pure tier-sorted projection over the signal store: all Sev0/Sev1 signals (service outages, imminent cert/secret expiry, break-glass sign-in, active incidents, NDES stale, noncompliant spikes). Smallest day-one value-add; no new data. |
| Dedicated Certificates tab | v1 | should | Unified sortable view: days-to-expiry, source badge (cloud/agent/manual), category, owner, host, traffic-light. On-prem PKI grouped separately from cloud tokens, the single pane IOC/SOC/NOC tooling lacks. |

### Service health

| Feature | Phase | Priority | Notes |
|---|---|---|---|
| Service-health section via Graph healthOverviews | MVP | must | GET /admin/serviceAnnouncement/healthOverviews?$expand=issues; ServiceHealth.Read.All (app permission, works headless). Map serviceInterruption to Sev0, degradation/extendedRecovery to Sev1, investigating/restoring to Sev2, operational to Sev3. Highest-value addition for the disruption-while-watched problem. |

### Certificate & PKI

| Feature | Phase | Priority | Notes |
|---|---|---|---|
| Cloud token/cert monitoring via Graph (APNs, VPP, DEP, app/SP secrets) | MVP | must | applePushNotificationCertificate.expirationDateTime, vppToken.expirationDateTime, app/servicePrincipal credential endDateTime. Pin v1.0 where possible (APNs plus vppToken); treat depOnboardingSetting/getExpiringVppTokenCount as beta-only with care for a long-lived instance. |
| Unified cert registry with source discriminator (graph\|onprem-agent\|manual) | MVP | must | Keyed on SHA-1 thumbprint for dedup/supersedence; fields include category (RA-CEP-Encryption, RA-EnrollmentAgent, NDES-TLS, ConnectorClientAuth, IssuingCA, RootCA, Apple, Other), enteredBy/enteredAt/reviewIntervalDays for manual staleness. Stored only in the customer instance. |
| NDES/SCEP MSCEP-RA awareness plus manual entry plus operator guidance | MVP | must | Flagship differentiator. CEP Encryption plus Exchange Enrollment Agent (Offline request) pair, EKU Certificate Request Agent, are NOT in Graph; expiry returns SCEP HTTP 500 and silently stops issuance. MVP = manual entry plus Sev0 alerting plus documented remediation, with absence of an entry shown as a known blind spot, not healthy. |
| NDES / Certificate-Connector health signal via Graph beta | MVP | should | ndesConnectors (beta): state/lastConnectionDateTime/connectorVersion; surface stale/out-of-support connector (6-month support window). Beta schema can drift, collector must degrade gracefully. |
| On-prem discovery agent (LocalMachine store plus NDESCertThumbprint) | v1 | must | Read-only PowerShell collector on the NDES host enumerating Cert:LocalMachine My/Root, matching the RA pair/TLS/connector client-auth, and reading HKLM MSCEP Modules NDESPolicy NDESCertThumbprint to identify the pinned cert whose silent expiry breaks the connector. POSTs source=agent to the same ingest contract; reconciles with manual by thumbprint. |
| Arc plus Azure Monitor Agent ingestion path (preferred) with scheduled-task fallback | v1 | should | Arc-first into Log Analytics for Azure Local/hybrid (Arc is install-mechanism only, no extra license); scheduled-task POST fallback where Arc is absent/air-gapped. Needs least-privilege read-only story (no private-key export). |
| Issuing/Root CA renewal impact detection | v2 | could | Warn that a CA renewal invalidates the RA chain (documented SCEP failure cause). Completes the on-prem chain picture; agent-discovered from Root and the RA cert chain. |

### Notifications

| Feature | Phase | Priority | Notes |
|---|---|---|---|
| In-process Notification Engine over a normalized alert object | MVP | must | Single engine in the Node server owning route/dedup/throttle/escalation/ack; the PowerShell collector emits alerts instead of calling Teams directly. Identical behaviour on both runtimes. Requires durable state (file/SQLite/volume), current state is in-memory. |
| Teams notifications via Workflows incoming webhook | MVP | must | Legacy M365/O365 connector webhooks are retired; use the Teams Workflows trigger posting an Adaptive Card. No app registration, no Graph mail. Incoming-webhook cards support only Action.OpenUrl/ShowCard/ToggleVisibility (no Action.Submit). |
| Generic outbound webhook plus direct SMTP channels | MVP | must | Signed (HMAC) JSON POST for customer SOC/NOC tooling, and direct SMTP for environments without Azure Monitor (the practical email path on Azure Local). Keeps Pulse self-contained on both runtimes. |
| Severity routing plus dedup/throttle plus cert expiry tiering | MVP | must | Config over the alert object: map category+severity to channels; dedup on key per window; per-cert expiry thresholds (default 90/30/7 plus expired; RA-pair and connector client-auth = Sev0/Critical). Engine-side throttle must sit in front of any Action Group bridge (Microsoft limits are not the throttle). |
| Quiet hours, escalation chains, dashboard-deeplink acknowledgement | v1 | should | Engine-native quiet hours/maintenance suppression; unacknowledged critical escalates; ack via Action.OpenUrl deep-link to the authenticated dashboard (true in-Teams one-click ack needs a proactive bot/post-and-wait flow, heavier, deferred). |
| Azure Monitor Action Groups bridge (SMS/push/voice/managed email) | v1 | should | Azure-runtime-only opt-in bridge for channels Microsoft runs as a managed service; respect rate limits (email 100/hr, SMS 1/5min, webhook 1500/min). Not available on Azure Local without a subscription, document the per-runtime channel matrix. |
| ITSM/ServiceNow via Secure Webhook; Graph change-notification alerting | v2 | could | ServiceNow via Azure Monitor Secure Webhook (Azure) or direct Table API (Azure Local); legacy ITSM action deprecating. Graph change notifications as event-driven alternative to polling needs a public notificationUrl plus lifecycle renewal, conflicts with isolation, keep opt-in; polling stays default. |

### PIM activation

| Feature | Phase | Priority | Notes |
|---|---|---|---|
| Delegated interactive auth for the activation path (architectural) | MVP | must | NON-NEGOTIABLE: selfActivate requires an MFA-challenged session (confirmed in Graph docs) and may need CA authentication-context step-up only an interactive user can satisfy. The always-on service identity is restricted to read-only inventory; activation runs under the signed-in operator delegated token (PowerShell Connect-GateGraph/Azure, or interactive auth-code/OBO in the web UI). An app-only/background identity cannot selfActivate for a human. |
| Eligibility discovery across Directory plus Groups plus Azure resources | MVP | must | Merge one pick list with plane tags (DIR/GRP/AZR), scope, ActiveNow, carrying linked eligibility ids (activatedUsing / linkedRoleEligibilityScheduleId). Must enumerate PIM-for-Groups eligibility separately, directory filterByCurrentUser does NOT return eligibility via group membership (EntraGate already does this). |
| Batch multi-role activation engine with partial-success semantics | MVP | must | Founder ask (b): activate one OR many eligibilities in one action; each is an independent selfActivate (no native batch endpoint), tracked per item (Category/Role/Scope/Status/RequestId/Error). Refactor EntraGate Invoke-GatePim picked loop into a reusable Invoke-GatePimBatch callable by CLI and server. 10-min cross-plane reauth means a mixed-plane batch prompts once. |
| Surface active sessions plus per-role policy gates (MFA/justification/ticket/auth-context/max-duration) | MVP | must | Show LIVE sessions with minutes-left and skip them in the batch; read each role unifiedRoleManagementPolicy and cap to max duration (over-max returns 400), collect required ticket/justification, surface required step-up. Already partly in EntraGate. |
| Approval-required tracking plus isValidationOnly pre-flight plus activation profiles | v1 | should | selfActivate returns PendingApproval (not failure) with a fixed 24h approver window, make it first-class. Dry-run with isValidationOnly to show a green/amber summary before committing. Profiles (activate my standard admin set) stored per-user in the customer instance only, headline UX, rides the batch engine. |

### AI assistance

| Feature | Phase | Priority | Notes |
|---|---|---|---|
| OpenAI-compatible provider abstraction (sovereign dual-runtime) | MVP | must | One chat client to Azure OpenAI/Foundry on Container Apps, or Foundry Local (preview, /v1/chat/completions, CPU/GPU, disconnected, Entra/API-key) on Azure Local, selected by config. Keystone making every AI feature sovereign by construction; no third-party model API. |
| AI off by default / no-AI fallback | MVP | must | No endpoint configured = dashboard runs unchanged, AI panels hide. Preserves low-barrier/low-cost and keeps the local path dependency-free. |
| Explain-this-finding plus Content Safety guardrails on telemetry-as-grounding | MVP | must | Read-only plain-language explanation of any tile/alert, grounded on collected JSON (no new Graph scope). Because telemetry (device/app/alert/UPN strings) is attacker-influenceable grounding, delimit plus JSON-escape it and enable Prompt Shields document-attack detection plus Groundedness detection. Highest-severity AI risk is indirect prompt injection, not vendor data leakage. |
| Alert/shift summarization, NL query (cached-snapshot), remediation advice | v1 | should | Daily digest via Teams Workflows webhook; NL query answered strictly from collected Pulse state (not model-authored live Graph); advice-and-links only, never executes in v1. Add app-side per-day token cap plus Cost Management budget alert (Azure OpenAI has no hard spend cap). |
| AI-orchestrated multi-role PIM activation with explicit confirmation | v1 | should | Founder ask (c). Model resolves eligibilities plus builds the request; deterministic executor (reuses the batch engine) runs after the human confirms and satisfies the MFA/approval boundary. AI never crosses the delegated-auth control. |

### Cross-customer

| Feature | Phase | Priority | Notes |
|---|---|---|---|
| Push health beacon (PRIMARY): minimal, opt-in, secretless | v1 | must | Each instance POSTs a small status envelope (per-area RAG, key counts, collector-cycle health, instance version) to a Spirhed control plane. Customer-controlled enable flag; nothing leaves if unset. NO PII rows. Auth via workload identity federation: Container Apps managed identity (Azure) / Arc-AKS file-projected workload-identity token (Azure Local) exchanged for a token Spirhed trusts. Use Flexible FIC (preview) to beat the 20-FIC-per-app limit at scale; FIC issuer/subject/audience must match case-sensitively (silent failure otherwise). |
| Spirhed multi-tenant aggregation console plus instance-went-dark detection | v1 | must | Spirhed-operated Container App validating each beacon federated token into a per-customer store, fleet RAG grid plus version-drift plus overdue-beacon alerts (absence is the key signal in a push model). Entra/EasyAuth in front. Per-customer identity isolation so one can be revoked/rate-limited without touching others. |
| Versioned beacon payload schema plus redaction contract plus dual kill-switch | v1 | must | Closed allow-list of metric keys plus statuses plus version; explicit PII prohibition. The auditable artifact a customer security team reviews, a code-reviewed security control, not config. Two independent off-switches: in-instance flag plus (for Lighthouse) self-service portal removal. |
| Optional Azure Lighthouse delegation for ARM-level infra health (SECONDARY) | v2 | should | For managed-service customers: narrow, auditable, PIM-gated (MFA+approver, 30min-8h, eligible authorization paired with permanent Reader) read access to Container App/Arc/AKS health, Resource Graph, Azure Monitor. Lighthouse only projects ARM (management.azure.com), it does NOT carry the Pulse data plane, so it complements, never replaces, the beacon. |
| Narrow documented exception: Entra multitenant app only for in-tenant Graph reach | future | could | Keep multitenant-app OUT of the cross-customer status path. Only legitimate future use is making Pulse installable as a gallery app each customer admin-consents in their own tenant for the in-tenant collector, customer-scoped, not Spirhed cross-tenant reach. Document to prevent scope creep. |

### Deployment & runtime

| Feature | Phase | Priority | Notes |
|---|---|---|---|
| Single OCI image set, two deployment profiles | MVP | must | Build collector plus dashboard once as Linux/amd64 OCI images; identical artifacts on Azure Container Apps and Container Apps on Arc-enabled AKS (same Microsoft.App model; only environment type plus identity differ). Arc target is Linux-only and needs LoadBalancer service type. |
| Azure profile: Container Apps Consumption, scale-to-zero collector job plus EasyAuth | MVP | must | Dashboard = HTTP app, collector = Container Apps Job on cron (idle cost approx 0). Data-plane Graph auth = user-assigned managed identity (no secrets), app-only least-privilege. Dashboard fronted by Container Apps built-in auth (Entra), group/app-role gated. |
| Azure Local profile: Arc-enabled AKS connected environment plus service-principal auth | v1 | must | AKS enabled by Arc, Container Apps cluster extension, connected environment (HAProxy plus custom CoreDNS prereq). EasyAuth and Container Apps Jobs ARE supported on Arc; managed identities are NOT, data-plane Graph auth uses AKS-Arc workload identity federation (preferred, no secret) or an app registration with certificate. EasyAuth gates the dashboard here too. |

### Update mechanism

| Feature | Phase | Priority | Notes |
|---|---|---|---|
| Spirhed release registry: signed, channelled, digest-pinned images in Premium ACR | v1 | must | Single source of truth: semver tags on stable/edge channels, referenced by immutable digest; customers never push. Control plane for software supply across all customers. |
| Azure profile update: Container Apps revisions (blue/green plus instant rollback) | MVP | must | New revision pinned to new digest plus traffic split; rollback by shifting traffic back. No GitOps machinery needed on the Azure target. |
| Azure Local update: GitOps (Flux v2) reconciliation plus ACR connected registry | v1 | must | microsoft.flux reconciles digest-pinned Pulse manifests from a customer-controlled Git source (Prune on, Git-revert rollback); customer decides when to sync, so Spirhed never reaches into the customer plane, the cluster pulls. ACR connected registry (ReadOnly) mirrors only the Pulse repo locally for intermittent connectivity. |
| Version/health plus Flux compliance surfaced in dashboard and beacon; platform-update boundary documented | v1 | should | Surface running digest, channel, last reconcile/revision, Flux compliance. Document that Pulse app updates (GitOps/ACR) are a SEPARATE lifecycle from Azure Local platform updates (Azure Update Manager monthly package). |

### Packaging & GTM

| Feature | Phase | Priority | Notes |
|---|---|---|---|
| Free/bundled read-only core plus optional Spirhed-managed paid tier | v1 | should | Core ships with every Spirhed implementation; PIM module, on-prem agent, AI, and Spirhed fleet/managed-service are the value-add/paid surface. Avoid zero-value anchoring; gate by what is bundled vs managed. |

## Roadmap

### MVP - Sovereign read-only pulse

*The core that ships with every Spirhed implementation: one image, two profiles, the disruption signals IOC/SOC/NOC miss, and the interactive PIM activation path, all in-tenant, AI off by default.*

- Canonical signal envelope plus durable server-side persistence plus versioned/validated ingest contract
- Sev0-Sev3 tier model computed by the collector (renamed from T0-T3 to avoid EAM collision)
- Identity/Endpoint/XDR tabs hardened plus Disruption Watch strip
- Service-health collector (Graph healthOverviews, app permission)
- Certificate registry with source discriminator; cloud tokens (APNs/VPP/DEP/app secrets) plus NDES connector health (beta) plus manual MSCEP-RA entry with Sev0 alerting and known-blind-spot state
- Notification engine (durable state) with Teams Workflows webhook plus generic webhook plus SMTP; severity routing, dedup/throttle, cert expiry tiering
- PIM: delegated interactive auth model locked; eligibility discovery across 3 planes; batch multi-role activation engine with partial-success; active-session plus per-role policy gate surfacing
- AI provider abstraction plus AI-off-by-default; explain-this-finding with Prompt Shields plus Groundedness guardrails
- Azure profile: Container Apps Consumption (scale-to-zero collector job), user-assigned managed identity for Graph, EasyAuth; updates via Container Apps revisions
- One-command deploy for the Azure profile

**Exit criteria:** A customer-hosted Azure instance shows live service health, cloud plus manually-entered on-prem certs (incl. MSCEP-RA) with tiered Teams alerts, the three posture tabs, Disruption Watch, and an operator can interactively batch-activate multiple PIM roles. State survives restart. AI explains a finding when an endpoint is configured and is invisible when it is not. No PII leaves the tenant. Updates roll forward and back by revision.

### v1 - Azure Local sovereignty plus on-prem PKI closure plus fleet beacon

*Make Azure Local a first-class deployment, automate the on-prem PKI blind spot, give Spirhed a metadata-only fleet view, and round out notifications/PIM/AI.*

- Azure Local profile: Arc-enabled AKS plus Container Apps cluster extension; data-plane Graph auth via AKS-Arc workload identity federation or app+certificate; EasyAuth
- Azure Local update path: Premium ACR plus microsoft.flux GitOps (digest-pinned, customer-controlled sync) plus ACR connected registry (ReadOnly); version/Flux-compliance surfaced; platform-update boundary documented
- On-prem discovery agent (LocalMachine store plus NDESCertThumbprint) via Arc+AMA preferred, scheduled-task fallback; dedicated Certificates tab
- Notifications: quiet hours, escalation chains, dashboard-deeplink ack; Azure Monitor Action Groups bridge (Azure runtime) for SMS/push/voice/managed email
- PIM: approval-required tracking (24h window), isValidationOnly pre-flight, per-user activation profiles
- AI: alert/shift summarization, cached-snapshot NL query, remediation advice (advice-only), per-day token cap plus budget alert; AI-orchestrated PIM activation with explicit human confirmation
- Cross-customer: push health beacon (secretless via workload identity federation, Flexible FIC for scale), Spirhed multi-tenant console with instance-went-dark detection, versioned beacon redaction contract plus dual kill-switch
- Packaging: free/bundled core vs optional paid/managed tier defined

**Exit criteria:** An Azure Local instance runs the same image set, authenticates Graph without a stored secret where possible, and updates via customer-pull GitOps. The on-prem agent auto-discovers the MSCEP-RA and NDESPolicy-pinned certs. Spirhed sees a fleet RAG grid and is alerted when an instance goes dark, with a customer-reviewable allow-list proving metadata-only. SMS/voice/push work on the Azure runtime.

### v2 - Managed-service depth & infra oversight

*Add the optional managed-service layer (Lighthouse infra health, ITSM, anomaly assist) and complete the on-prem chain picture, without weakening sovereignty.*

- Optional Azure Lighthouse delegation for ARM-level infra health, PIM-gated (MFA+approver, eligible authorizations, 30min-8h), infra only, never Pulse data
- ITSM/ServiceNow via Secure Webhook (Azure) / direct Table API (Azure Local); optional Graph change-notification event-driven alerting (opt-in)
- Certificate: issuing/root CA renewal impact detection; AI-assisted cert registry administration (parse pasted dumps, explain blast radius, suggest runbook)
- AI: anomaly explanation/triage assist over existing cross-cycle diffs; cheap-default model plus optional Foundry model router for cost control
- Azure Local platform-update awareness (Azure Update Manager boundary surfaced in dashboard)

**Exit criteria:** Spirhed can offer a managed tier with auditable, time-boxed infra oversight via Lighthouse and ITSM integration, while the data-sovereignty boundary remains intact and demonstrable. AI cost is bounded by a hard app-side cap regardless of provider.

### future - Optionality, not commitments

*Items gated on preview GA or explicit founder decisions; build only on demand.*

- Direct mobile push without the Azure mobile app (PWA/companion) for subscription-less Azure Local, only if a customer requires it
- Cross-customer AI insight on the Spirhed-owned model over opted-in status signals only
- Entra multitenant/gallery app for in-tenant Graph reach (customer-consented; explicitly NOT a cross-tenant data path)
- Air-gapped/disconnected customer support: offline signed-tarball update bundle replacing GitOps-from-Azure plus connected-registry assumptions

**Exit criteria:** Each item is shipped only after its dependency clears (e.g. Foundry Local GA, a contractual managed-service need, or a confirmed air-gapped customer) and the founder has signed off on the sovereignty/cost trade.

## Architecture

### Frontend

Existing Node SSE dashboard rendering the canonical signal store as projections: Identity/Endpoint/XDR tabs, a Service-Health view, a Certificates tab, and a Disruption Watch top strip (Sev0/Sev1, tier-sorted). AI panels (explain-this-finding, summaries, NL query) appear only when a model endpoint is configured, otherwise hidden. Fronted by Container Apps built-in authentication (EasyAuth) with Entra ID, gated to a customer security group/app role, on both Azure and Azure Local (EasyAuth is supported on the Arc target).

### Backend

Node Pulse server owning: the durable signal store (replaces in-memory state via mounted volume/SQLite/Azure Files on Azure, local path on Azure Local), a versioned/validated ingest API, an in-process Notification Engine (route/dedup/throttle/escalate/ack over a normalized alert object with durable state), the read-only PIM inventory feed, the AI proxy to the configured OpenAI-compatible endpoint, and the opt-in beacon emitter. PowerShell plus Microsoft Graph SDK collector runs read-only app-only least-privilege and emits normalized signals (it no longer calls Teams directly).

### Collectors

Read-only PowerShell plus Microsoft Graph SDK collector (app-only least-privilege) feeds Identity/Endpoint/XDR/Service-Health/cloud-cert signals; optional read-only on-prem agent feeds NDES/PKI signals (source=agent) via Arc+AMA or scheduled-task POST; manual entry feeds undiscoverable certs (source=manual). All three write the same canonical signal envelope into the durable store.

### Data plane

Stays 100% in the customer tenant: collector (read-only Graph/Defender, app-only) plus optional on-prem read-only agent (NDES LocalMachine store plus NDESCertThumbprint registry) into the durable signal store, then dashboard, then browser. Manual cert entries (MSCEP-RA pair etc.) live only in the instance. Sole default outbound is the customer-owned Teams webhook; SMS/push/voice/ITSM are Azure-control-plane opt-in bridges (Azure runtime only).

### Control plane

Spirhed-owned Premium ACR (release registry, signed/channelled/digest-pinned images) plus a Spirhed multi-tenant Container App that ingests beacons (federated-token validated, per-customer attributed), stores latest+history, and renders the fleet RAG/version-drift/overdue console behind EasyAuth. Customers never push to ACR; Spirhed never pulls customer data, only beacon metadata, plus optional Lighthouse ARM-infra scopes.

### Deploy — Azure

Azure Container Apps (Consumption): dashboard = HTTP app (EasyAuth), collector = Container Apps Job on cron (scale-to-zero, idle cost approx 0). Data-plane Graph auth = user-assigned managed identity (no secrets). Images pulled from Spirhed Premium ACR (or artifact cache).

### Deploy — Azure Local

AKS enabled by Azure Arc, Container Apps cluster extension, connected environment plus custom location (HAProxy plus custom CoreDNS prerequisites; LoadBalancer service type; Linux-only). Same image set and Microsoft.App app model. Managed identities are NOT available on Container Apps on Arc (verified), data-plane Graph auth uses AKS-Arc workload identity federation (preferred, secretless) or an Entra app registration with a certificate. EasyAuth and Container Apps Jobs are supported on Arc.

### Update mechanism

One Spirhed-owned Premium ACR holds signed, semver-tagged, channelled (stable/edge), digest-pinned images; customers never push. Azure profile: new Container Apps revision pinned to the new digest plus traffic split (blue/green) with instant rollback. Azure Local profile: microsoft.flux (Flux v2) reconciles digest-pinned manifests from a customer-controlled Git source (Prune on, Git-revert rollback, customer-suspendable sync, cluster pulls, Spirhed never pushes into the plane); ACR connected registry (ReadOnly) mirrors only the Pulse repo for intermittent connectivity. Pulse app updates are explicitly separate from the Azure Local platform lifecycle (Azure Update Manager monthly package).

### Authentication

Dashboard: Container Apps EasyAuth plus Entra ID (group/app-role gated) on both runtimes. Data-plane Graph: app-only least-privilege via managed identity (Azure) / workload identity federation or app+certificate (Azure Local). PIM activation: interactive per-operator delegated token only (Connect-GateGraph/Azure or web auth-code/OBO) because selfActivate requires an MFA-challenged session and may need CA auth-context step-up, the background service identity is read-only inventory only. Beacon: secretless workload identity federation (managed-identity / Arc file-projected token exchanged for a Spirhed-trusted token).

### AI layer

One OpenAI-compatible client selected by config: Azure OpenAI/Foundry on the Azure profile (private endpoint plus VNet, public access disabled, managed identity over keys, cheap-default model plus optional model router plus app-side token cap because there is no hard spend cap); Foundry Local Arc extension (preview, access-gated; /v1/chat/completions; CPU ONNX-GenAI or GPU vLLM; disconnected-capable; Entra/API-key) on the Azure Local profile. AI is read-first and off by default; all telemetry treated as untrusted grounding (delimited plus JSON-escaped, Prompt Shields document-attack plus Groundedness detection); the only write path (PIM activation) routes model planning through the deterministic batch executor behind explicit human MFA/confirmation.

### Cross-customer API

PRIMARY = push beacon: each instance emits a minimal, allow-listed, PII-free status envelope (per-area RAG, counts, collector-cycle health, instance version) to a Spirhed multi-tenant Container App control plane, authenticating secretlessly via workload identity federation; use Flexible FIC (preview) to exceed the 20-FIC-per-app limit at scale and validate issuer/subject/audience case-sensitively (silent failure otherwise). Control plane validates the federated token, attributes to a customer, stores latest+history, renders a fleet RAG console (EasyAuth), and alerts on overdue beacons (instance went dark). SECONDARY/optional = Azure Lighthouse delegation for ARM-level infra health only (PIM-gated, MFA+approver, eligible authorizations 30min-8h), Lighthouse projects only management.azure.com requests and does NOT carry the Pulse data plane. Two independent customer kill-switches: in-instance beacon flag plus Lighthouse self-service removal. Entra multitenant-app and inbound pull-per-customer are rejected as the status mechanism (sovereignty / attack-surface).

## Top risks

1. Sovereignty breach by scope creep: the strongest temptation is to widen the Lighthouse scope or add Graph reach to a Spirhed multitenant app to just see the data. This contradicts the founder hard requirement. Mitigation: hard-separate data plane (in-tenant, summarized into the beacon) from infra/control plane (ARM-only Lighthouse); treat the beacon allow-list as a code-reviewed security control, not config. Lighthouse alone CANNOT carry the Pulse signals, the beacon is mandatory for actual status.

2. The highest-value feature is the most fragile: the silent SCEP killers (MSCEP-RA pair plus the NDESPolicy-pinned client-auth cert identified only by a registry thumbprint) are invisible to Graph. MVP detection depends on manual entry (operator-dependent; entries themselves go stale) until the v1 on-prem agent ships. Mitigation: show absence as a known blind spot (never healthy), enforce reviewIntervalDays staleness, and prioritize the agent. Communicate the MVP limitation up front.

3. PIM/write privilege boundary: any design that tries to activate roles from the always-on service for a human will fail at the token layer (selfActivate needs an MFA-challenged session, possibly CA auth-context step-up, both verified). Mitigation: keep activation strictly interactive/delegated and opt-in, separated from the read-only core; surface PendingApproval (24h window) and policy-400s as first-class, not failures.

4. In-memory state is a correctness risk for an always-on service: a restart blanks Disruption Watch and resets dedup/escalation/drift baselines, producing duplicate or dropped alerts. Mitigation: durable persistence is in MVP scope, not deferred.

5. Indirect prompt injection via telemetry-as-grounding: device/app/alert/UPN strings are attacker-influenceable and fed to the model. This (not vendor data leakage) is the dominant AI risk. Mitigation: delimit plus JSON-escape untrusted fields, Prompt Shields document-attack detection, Groundedness detection, least-privilege tools, read-first output.

6. Preview-feature dependency on the sovereign path: Foundry Local on Azure Local is preview plus access-gated, and Flexible FIC is preview. The get-this-with-every-implementation promise on Azure Local can be undermined if access/API changes. Mitigation: gate AI to Container Apps if needed; ensure beacon auth works with standard 20-FIC sharding as a fallback to Flexible FIC.

7. Version drift across many isolated instances: without GitOps/revision discipline and the beacon version field, supportability erodes. Mitigation: digest-pinned channelled ACR plus Flux/revisions plus a fleet version-drift view; define N-2 Flux support window and an edge/stable promotion policy.

8. Runtime asymmetry over-promising: Action Groups, alert processing rules, Secure Webhook/ITSM, Azure mobile push, and managed identities are Azure-control-plane features absent on Azure Local. Mitigation: document a per-runtime capability matrix so customers are not promised SMS/voice/push or secretless MI where they do not exist.

9. Licensing silently removes value: MFA gaps/risky users need Entra P1/P2; some PIM needs P2/ID Governance; service health needs the service subscription. Mitigation: represent unlicensed signals as unknown (never healthy); the bundled/paid tier must not anchor at zero value.

## Open decisions (for Spirhed)

These are product-owner calls the design surfaced — settle them before the dependent build:

1. Sovereignty boundary for the cross-customer API: confirm Spirhed central visibility is metadata/health/version/compliance only (recommended) and sign off the exact beacon allow-list and retention. Defines the customer-scrutinized boundary and must be settled before building the control plane.

2. Tier vocabulary: approve renaming the operational disruption tiers from T0-T3 to Sev0-Sev3 (or P0-P3) to avoid collision with the Spirhed EAM access-tier model (T0/T1/T2) in customer-facing deliverables.

3. On-prem PKI delivery at launch: manual-entry-only for first customers vs ship the on-prem agent in v1; and agent transport default (Arc+AMA vs scheduled task). Recommend manual-entry MVP plus Arc-first agent in v1 with scheduled-task fallback.

4. Read-only vs read/write product: keep PIM as a separate opt-in module in Pulse, leave it in EntraGate (observe-only in Pulse), or both. Decides how much of Invoke-GatePim is reused vs reimplemented server-side, and the consent/permission set per plane.

5. Primary runtime commitment: Container Apps-first with Azure Local as the sovereign variant, vs both first-class from MVP, given Container Apps on Arc / Foundry Local / Flexible FIC preview status. Also: plain Helm on AKS-Arc as a preview-risk hedge for the on-prem packaging.

6. Beacon trust topology at scale: Flexible FIC (preview) vs app-per-region/batch sharding (20-FIC cap) vs API-layer token validation without per-instance FIC. Decide before onboarding beyond ~20 instances.

7. Is optional Azure Lighthouse in scope for v1 or strictly the managed-service upsell? It adds infra-health value but onboarding friction (customer Owner deployment plus PIM license on the Spirhed tenant).

8. Durable state store choice (file/SQLite/Azure Files vs Azure Local local path) and where the manual cert registry persists (app-local vs customer Key Vault/Table), affects backup, update, and the sovereignty story.

9. AI model hosting plus packaging: Azure OpenAI in the customer subscription vs fully local model on Azure Local; who owns token cost and the per-day cap value (no hard Azure OpenAI spend cap); whether AI must align to a compliance regime (EU Data Boundary, modified abuse monitoring) before finalizing responsible-AI config.

10. Notification defaults and MVP channel scope: confirm MVP = Teams Workflows plus generic webhook plus SMTP with Action Groups/ITSM as opt-in later; whether any launch customer needs SMS/voice on day one (which forces the Action Groups bridge into MVP on Azure); default expiry-tier matrix (e.g. 90/30/7 vs 90/60/30/14/7/1) and severity mapping; and whether to invest in true in-Teams ack (proactive bot) vs dashboard-deeplink ack.

11. Brand/name lock: Spirhed Pulse vs EntraGate/Security Pulse, and the bundled-core vs paid/managed-tier packaging and what each gates.

12. Cross-tenant operator model for Spirhed consultants: activate roles in customer tenants as B2B guests with their own eligibilities, or customer staff activate while Spirhed only observes (recommended observe-only). Decides whether the cross-customer API needs any per-operator delegated activation path at all.

13. Graph API version policy for a long-lived isolated instance: which beta signals (depOnboardingSetting/getExpiringVppTokenCount, ndesConnectors, autopilotEvents) are accepted vs restricted to v1.0, and the upgrade/version-pinning policy; plus pinning a GA ARM api-version for Azure resource PIM activation.

14. Air-gapped/disconnected customers in scope? If yes, GitOps-from-Azure plus connected-registry plus Arc+AMA assumptions break and an offline signed-tarball update plus manual ingest path is needed instead.

---

*Generated from the design synthesis on 2026-06-14. The full per-dimension designs (with Microsoft Learn citations) are retained in the workflow transcript.*
