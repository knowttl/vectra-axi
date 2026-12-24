# vectra-axi implementation slices

[Commissioning sequence](#commissioning-sequence) · [Phase 0: turn design knowledge into one executable catalogue](#phase-0-turn-design-knowledge-into-one-executable-catalogue) · [Phase 1: prove the session with one real user journey](#phase-1-prove-the-session-with-one-real-user-journey) · [Phase 2: finish the on-prem SOC read release](#phase-2-finish-the-on-prem-soc-read-release) · [Phase 3: adopt RUX without making callers relearn the tool](#phase-3-adopt-rux-without-making-callers-relearn-the-tool) · [Phase 4: add writes as a new capability, one family at a time](#phase-4-add-writes-as-a-new-capability-one-family-at-a-time) · [Phase 5: deliberate expansion](#phase-5-deliberate-expansion) · [Per-slice handoff template](#per-slice-handoff-template)

Status: planning baseline following the selected TypeScript, read-only-first and existing-SDK direction.
Repository: `knowttl/vectra-axi`; base: `main`.
Implementation is not authorized by this plan alone.
Historical handoffs and the original process history are preserved on [archive/internal-docs](https://github.com/knowttl/vectra-axi/tree/archive/internal-docs).

A dependency means its public contract is merged and usable.
Every slice uses synthetic fixtures and denies external network by default.
No slice's automated acceptance requires a real Vectra instance, credentials, sign-in or production data.
Recheck cited upstream contracts when implementing; record deployment/API/appliance-release prerequisites.

| ID | Deliverable | Depends on | Independent acceptance |
|---|---|---|---|
| INV-01 | Pin QUX/RUX capability inventory and sources | Approved plan | Every initial operation has version/release, route/effect, permissions/licence notes, source and disposition; no invented completeness percentage. |
| CLI-01 | TypeScript package shell, strict catalogue, leaf help and fast version | INV-01 schema | Unknown flags/combinations fail before HTTP; no-args/setup state, TOON and exit contracts; no network for version/help. |
| AUTH-01 | Profiles, QUX token authentication, verified TLS/private CA | CLI-01 | Explicit origin/version/kind, secret references, ambiguous-profile errors, no UI-login reuse, sentinel redaction. |
| AUTH-02 | QUX OAuth client credentials | AUTH-01 | Exact versioned token route, returned expiry, reacquisition without refresh-token assumption, bounded error behavior. |
| CORE-01 | Deep QUX session and fixture HTTP adapter | AUTH-02 | Known read/auth operations only; validate path/origin/redirect before credentials; credentials cannot escape through next links. |
| CORE-02 | Collections, bounded retries, cancellation and partial results | CORE-01 | Limit inside page preserves rows; known/unknown counts; repeated cursor, malformed page, rate-limit/deadline behavior with fake clock. |
| READ-01 | Detection list/show and first packaged investigation journey | CORE-02 | Filtering/fields/state/detail semantics, truncation/full, explicit empty and access errors, no external network. |
| READ-02 | Hosts/accounts/type-qualified entity reads | READ-01 | Same numeric IDs remain distinct, QUX type required, score labels truthful, unsupported filters rejected. |
| READ-03 | Detection/host/account notes and tags | READ-02 | Versioned note/tag shapes, text limits/full output, no write request possible. |
| READ-04 | Assignments, outcomes and users | READ-02 | Assignment versus resolution semantics, paginated data and denied/empty distinction. |
| READ-05 | Groups/members and triage rules | READ-02 | Group kinds preserved, paged membership, release-dependent AD group support and mutation refusal. |
| READ-06 | Audit windows | CORE-02 | Inclusive UTC day semantics, required bounded dates, response-byte cap and truthful partial/error behavior. |
| READ-07 | Health/checks and QUX health events | CORE-02 | Release-gated events, returned checkpoints, cached/fresh semantics as documented, no synthetic availability. |
| READ-08 | Lockdown status | READ-02 | Host/account status routes, product/permission limits, no unverified lockdown mutation. |
| READ-15 | QUX/RUX proxy reads | READ-02 | Proxy list/show by address/ID. |
| WRITE-15 | QUX/RUX user-defined proxy create/edit and RUX-only delete | WRITE-00, READ-15 | User-defined source guards, QUX delete refusal, no-op, pre-send re-read, exact confirmation, policy and audit tests. |
| WRITE-16 | QUX/RUX threat-feed list/show/create/edit/delete and file set/delete | WRITE-00 | Exact routes and payloads, 5000000-byte regular-file bound with SHA-256 re-verification and no stdin, metadata-only preview and journal, pre-send re-read without atomicity, exact confirmation, policy and audit tests. |
| READ-17 | QUX internal-network settings read | CORE-02 | Internal-network show with normalized sorted subnet sets, empty/malformed/denied distinction, QUX-only with RUX-unsupported refusal. |
| WRITE-17 | QUX internal-network desired-state set | WRITE-00, READ-17 | Full desired-state include/exclude/drop replacement with required flags, `none` clearing a list, CIDR validation, no-op, pre-send re-read without atomicity, exact confirmation, policy and audit tests. |
| READ-18 | QUX syslog/kafka export settings read | CORE-02 | Full-document syslog/kafka export show supporting write preview, empty/malformed/denied distinction, QUX-only with RUX-unsupported refusal. |
| WRITE-18 | QUX syslog/kafka export full-document set | WRITE-00, READ-18 | Full JSON document with real secrets, redacted-placeholder rejection, redacted before/after preview, secret-aware no-op, pre-send re-read without atomicity, exact export confirmation, policy and audit tests. |
| READ-19 | RUX notification destination list/show | RUX-01 | RUX-only destination list/show with redacted secrets, empty/malformed distinction and QUX-unsupported refusal. |
| WRITE-19 | RUX notification destination create/edit/delete | WRITE-00, READ-19 | Exact routes and full-document payloads with redacted-placeholder rejection, 24-destination limit and duplicate-title refusal, secret redaction, pre-send re-read with VERSION_CONFLICT without atomicity, exact confirmation, policy and audit tests. |
| WRITE-20 | QUX/RUX Match enablement/ruleset/assignment reads and enablement set, ruleset upload/delete and assignment set/delete | WRITE-00 | Exact routes and payloads, disruptive enablement with reboot warning and licence-gated enable, 5000000-byte regular-file bound with SHA-256 re-verification and no stdin, metadata-only preview and journal, unchanged-state no-ops, pre-send re-read without atomicity, exact confirmation, policy and audit tests. |
| PACK-01 | Read release, doctor, generated docs and installable skill | READ-01 through READ-08 | Offline packaged journeys, safe context/discovery, generated-doc freshness, explicit setup only. |
| RUX-01 | RUX v3.4 OAuth and base session adapter | PACK-01 | Unversioned token route, expiry/refresh handling, same session contracts and unchanged QUX output. |
| RUX-02 | RUX detections/entities/context reads | RUX-01 | Explicit urgency/importance versus QUX scores; RUX IDs/profile independent of QUX; supported query differences. |
| RUX-03 | RUX detection/scoring/audit events | RUX-02 | Exact checkpoint advancement, mid-page continuation, no invented total, cancellation and repeated-checkpoint protection. |
| RUX-04 | RUX notes/tags and assignments/context | RUX-02, READ-03, READ-04 | Version-specific entity/table selectors, note shapes and assignment semantics; split note/tag and assignment changes. |
| RUX-05 | RUX groups/members and triage rules | RUX-02, READ-05 | Group-kind and filter mappings, permissions and paged memberships; no QUX wire assumptions. |
| RUX-06 | RUX health and lockdown status | RUX-01, READ-07, READ-08 | Subscription-sensitive shapes, generation-specific routes and unsupported-check guidance. |
| API-01 | Reviewed raw-read surface | PACK-01 and explicit scope choice | Allowlisted operation/query/field policy, no arbitrary destination/header/method or sensitive-route bypass. |
| WRITE-00 | Mutation coordinator, fixture-only enablement | PACK-01 | Forced read-only, optional profile restrictions, original configured scope, preview/execute/confirm, durable intent/outcome, no ambiguous replay. |
| WRITE-01 | Detection/host/account desired-state tag replace | WRITE-00, READ-03 | Exact desired set, file/stdin inputs, dry-run diff, no-op, pre-send state comparison, exact target confirmation, permission and audit tests. |
| WRITE-02 | Detection/host/account action-shaped note append | WRITE-00, READ-03 | Exact appended note, file/stdin inputs, action preview, exact target confirmation, unknown-outcome no-replay, permission and audit tests. |
| WRITE-03 | QUX/RUX host/account desired-state assignment | WRITE-00, READ-04, RUX-04 | Assign/reassign/unassign previews, exact user validation, no-op, pre-send state comparison, malformed-row refusal, exact target confirmation, policy and audit tests. |
| WRITE-05 | Detection/host/account bulk tag set/delete | WRITE-00, READ-03 | Explicit bounded target list, per-target dry-run diffs, no-op detection, pre-send re-read per target, count-and-set confirmation, per-target audit, partial-failure reporting, unknown-outcome no-replay, permission and audit tests. |
| WRITE-06 | QUX/RUX detection close/open | WRITE-00, READ-01 | Explicit single/bulk targets, native close/open routes, close reasons, no-op, release gating, exact target confirmation, policy and audit tests. |
| WRITE-13 | QUX/RUX legacy detection fixed set | WRITE-00, READ-01 | Explicit single/bulk targets, mark_as_fixed payloads, no release gate, no-op, exact target confirmation, policy and audit tests. |
| WRITE-07 | QUX/RUX host/account disruptive assignment resolve | WRITE-00, READ-04, RUX-04 | Explicit host/account target, existing outcome, optional note and detection actions, no unresolve, pre-send open-assignment re-read, exact target confirmation, policy and audit tests. |
| WRITE-08 | QUX/RUX host desired-state key-asset | WRITE-00, READ-02 | Explicit host target, desired key-asset flag, no-op, pre-send state comparison, exact target confirmation, policy and audit tests. |
| WRITE-09 | QUX/RUX per-detection triage set/clear | WRITE-00, READ-01 | Explicit bounded detection targets, nonempty category validation, pre-send triage-state comparison without no-op inference, exact target confirmation, policy and audit tests. |
| WRITE-10 | QUX/RUX custom assignment outcome create/edit/delete | WRITE-00, READ-04, RUX-04 | Explicit title/category validation, builtin refusal, no-op, pre-send state comparison, exact target confirmation, policy and audit tests. |
| WRITE-ENTITY-CLOSE | QUX/RUX host/account disruptive close | WRITE-00, READ-01, READ-02 | Explicit host/account target, bounded active-detection preview, changed-set refusal, exact entity confirmation, release gating, policy and audit tests. |
| WRITE-N | Remaining separately approved mutation families | WRITE-00, corresponding reads | One reviewed family per change; concurrency evidence, unknown outcome, audit failure and disruptive-confirmation cases. |

PACK-01 is a useful SOC read release, not full Vectra API coverage.
RUX-03, RUX-04 and WRITE-N contain multiple related operations and must be split into concrete family-sized changes before assignment when they do not fit a single reviewable contract.
RUX implementation follows the user's cloud-migration needs; later writes may proceed after the QUX read release without requiring cloud migration first.
Lockdown execution, v3.5 preview support, full API coverage, cross-instance data migration and automatic identity/score conversion are not authorized features.

Each handoff includes the slice ID, prerequisite commits, exact inventory rows, grammar, API/release/auth constraints, required sources and acceptance outcomes.
The operation catalogue is the single source for grammar, help and capability documentation.
Use the session's existing seams; do not introduce a parallel HTTP or fixture system to implement a new endpoint.
When a real product choice is discovered, raise it before deciding it.
Use the repository validation/shipping gate for every authorized change, preserving user constraints in its intent.

See [design.md](design.md) for source evidence, architecture, paging, profile, output and write-policy contracts.

## Commissioning sequence

Use one isolated feature branch and one narrowly scoped handoff per slice.
Each change builds on merged prerequisite contracts rather than an in-progress private interface.
Do not make every phase one umbrella task or commission the entire catalogue as a single change.

| Phase | Slices | Review checkpoint |
|---|---|---|
| 0: executable contract | INV-01, CLI-01 | Inventory, grammar and output conventions agree; no runtime support claims beyond implemented leaves. |
| 1: first investigation | AUTH-01, AUTH-02, CORE-01, CORE-02, READ-01 | Packaged CLI lists a synthetic detection, shows it, resumes safely and refuses all business writes. |
| 2: useful QUX release | READ-02 through READ-08, PACK-01 | A complete synthetic on-prem investigation can inspect entities, notes/tags, assignment, rules/groups, audit, health and lockdown status. |
| 3: cloud adoption | RUX-01 through RUX-06 | Explicit cloud profile passes the shared contracts; QUX output stays stable and generation-specific semantics remain visible. |
| 4: controlled changes | WRITE-00, then selected WRITE-01/WRITE-02/WRITE-03/WRITE-05/WRITE-06/WRITE-07/WRITE-08/WRITE-09/WRITE-10/WRITE-13/WRITE-ENTITY-CLOSE/WRITE-15/WRITE-16/WRITE-17/WRITE-18/WRITE-19/WRITE-20/WRITE-N | Each enabled mutation has independently verified policy, preview, confirmation, outcome and audit behavior. |
| 5: deliberate expansion | Reviewed raw reads, raw API writes and separately selected long-tail families | See [Phase 5](#phase-5-deliberate-expansion) for acceptance and [inventory dispositions](inventory.md#dispositions-and-exclusions) for operation delivery states. |

Phase 1 is sequential because each step establishes a contract used by the next.
After READ-02 and CORE-02 merge, phases within the remaining QUX read tranche may be commissioned independently if their files and public contracts do not conflict.
Phase 3 and the mutation coordinator may follow PACK-01 independently, subject to separately approved scope and priorities.
No worker edits the common session's public interface unilaterally while another commissioned slice relies on it.
A change to that interface gets a small prerequisite change and updated handoffs.

## Phase 0: turn design knowledge into one executable catalogue

INV-01 inventories only the agreed domains first and records the long tail as explicitly planned or unreviewed.
Each record needs operation ID, command leaf, deployment/API/release constraints, method/path, effect, supported filters/fields, paging kind, evidence, permissions/licence notes and expected fixture cases.
The inventory does not auto-enable an endpoint merely because it exists in a downloaded specification.
Credential-export routes are blocked even if they use GET.
Adopt the published schema as evidence; do not commit proprietary bulk documentation or assume full code generation is valid.

CLI-01 extends the Node/TypeScript and Vitest tooling introduced by INV-01 with the command shell and existing AXI SDK, reusing the network-denying test harness.
See [CONTRIBUTING.md](../CONTRIBUTING.md) for development commands.
The command catalogue should drive strict leaf parsing, concise help and capability documentation rather than separate lists drifting apart.
Start with unconfigured home/setup state and implemented commands only.
Specify accepted global flags, mutually exclusive flags and unknown-input behavior once, then let individual leaves declare their own parameters.
Use a leaf version module and defer the command graph so `-v`, `-V` and `--version` remain fast and credential-free.

Completion evidence is a packaged invocation with closed stdin and a clean synthetic home directory, showing version/help, a missing-profile error and an unknown-flag error with the documented stdout/stderr/exit behavior.
Do not add endpoint dispatch stubs that claim support before an adapter exists.

The CLI-01 handoff uses INV-01 commit `ab4c042` as its prerequisite and changes no inventory records or dispositions.
Its [packaged acceptance suite](../test/cli.test.ts) packs and unpacks the package, resolves its declared binary and reuses installed local dependencies without fetching packages.
It invokes the binary with closed stdin and an empty synthetic home under the [shared network guard](../test/network-guard.ts).
It also checks version with the command graph absent and compares version latency with a Node startup floor measured in the same test process.
See [the command reference](commands.md) for shipped behavior and [CONTRIBUTING.md](../CONTRIBUTING.md) for development commands.

## Phase 1: prove the session with one real user journey

AUTH-01/02 establish the profile schema and actual credential lifecycle behind the session's implementation.
Reject mixed token/OAuth fields and unsupported generation/auth combinations at configuration load.
An OAuth token POST is an explicitly named credential exchange and never grants permission for an arbitrary business POST.
Token expiry, failed credentials, denied access and TLS trust errors have distinct actionable codes.
Known secret values are scrubbed from errors as well as ordinary results, debug output and later audit metadata.

### AUTH-01 handoff and acceptance

AUTH-01 uses CLI-01 commit `184a57a` as its prerequisite and changes no inventory records or dispositions.
See [configuration.md](configuration.md) for shipped configuration and behavior, and [design.md](design.md#evidence-and-api-contracts) for upstream evidence.
OAuth remains AUTH-02, authenticated transport remains CORE-01, and cloud profiles remain RUX-01.
See [writes.md](writes.md) for write policy configuration and [design.md](design.md#later-mutation-coordinator) for coordinator enforcement.
The [authentication acceptance suite](../test/auth.test.ts) exercises exact profile identifiers and precedence, configuration rejection, token resolution, TLS options, failure codes and sentinel redaction through SDK formatting.
Its CA material is synthetic text: it verifies option construction, not a TLS handshake or appliance compatibility.
The [packaged acceptance suite](../test/cli.test.ts) checks configured state, ambiguous-profile guidance, output redaction, ignored local config and offline help with closed stdin and synthetic home.
Both reuse the [network-denying fixture harness](../test/network-guard.ts); no live instance, real credentials or customer data is used.

### AUTH-02 handoff and acceptance

AUTH-02 uses merged AUTH-01 commit `f93e287` as its prerequisite and changes no inventory dispositions or command grammar.
The [archived handoff](https://github.com/knowttl/vectra-axi/blob/archive/internal-docs/docs/auth-02-handoff.md) records the named fake transport seam and CORE-01 integration responsibilities, with pointers to shipped behavior, upstream evidence and the `qux.oauth.exchange` inventory record.
The [OAuth acceptance suite](../test/oauth.test.ts) verifies the exact named exchange, returned expiry boundaries, cache isolation, client-credentials reacquisition, malformed replies, Bearer token syntax rejection before caching, bounded status/transport failures, CA failure and sentinel redaction through SDK formatting.
It also covers malformed Unicode in rejected tokens and unused refresh tokens with fake time and synthetic fixtures.
The [packaged suite](../test/cli.test.ts) verifies OAuth status remains offline with closed stdin without resolving a secret or calling a transport.
Both use synthetic `.invalid` origins and the [shared external-network guard](../test/network-guard.ts); no live Vectra instance or real credentials are used.
Fixture acceptance verifies constructed TLS options, not a TLS handshake or unknown appliance compatibility.
HTTP execution and destination enforcement remain CORE-01.
See [writes.md](writes.md) for write-policy fields.

### CORE-01 handoff and acceptance

CORE-01 builds on AUTH-01 and AUTH-02 without enabling command leaves or changing inventory dispositions.
See [the command reference](commands.md) for shipped behavior and the [archived handoff](https://github.com/knowttl/vectra-axi/blob/archive/internal-docs/docs/core-01-handoff.md) for the session interface.
The [session acceptance suite](../test/session.test.ts) verifies operation authorization before credentials, bound-route and query validation for redirects and continuations, shared token/OAuth transport, credential reuse and expiry, failure mapping and redaction.
It also exercises production-adapter deadline cleanup, premature response termination, body limits and IPv6 transport options through a fake HTTPS boundary.
The suite uses synthetic fixtures and the [external-network guard](../test/network-guard.ts); it does not establish live appliance or TLS-handshake compatibility.
Paging, retries and cancellation remain CORE-02; command integration remains READ-01.

### Session and investigation slices

CORE-01 owns URL construction, operation authorization, credential attachment and response validation in one path.
Redirects cannot move credential-bearing requests to another origin; continuation links are validated again rather than trusted because the first page was safe.
Tests must observe that a denied destination receives no credential or HTTP call, including a fixture credential that could otherwise write.
Do not expose a raw authenticated fetch object to command handlers.

CORE-02 exposes bounded result windows rather than leaking backend page mechanics to callers.
Its contract covers a limit ending within a page, an empty page with continuation, malformed data, a repeated continuation, a later-page failure and cancellation while waiting for Retry-After.
See [output.md](output.md) for shipped window and policy defaults; endpoint-specific deviations require reviewed evidence.
The cursor preserves any unreturned rows or offset and validates the original query context before resuming.
Read retry policy and clock behavior are exercised with fake time.
The [collection acceptance suite](../test/collections.test.ts) exercises these cases through the real session with synthetic fixtures, a fake `RawTransport` and a manual clock under the [external-network guard](../test/network-guard.ts).
It also checks cycle history across page-boundary, within-page and failed-page resumes, plus cancellation and deadline handling of pending requests.

READ-01 connects the catalogue and session to detection list/show.
Use documented server-side state/filter/field mappings, clear truncation metadata and explicit empty results.
One packaged E2E journey lists a synthetic detection, follows the suggested show command with the same profile, reads full detail and resumes a capped list without losing a row.
This journey establishes the CLI integration convention for later slices; do not duplicate it for every endpoint.
The [packaged CLI suite](../test/cli.test.ts) exercises this journey through the declared binary with synthetic profiles and a [test-only HTTPS transport](../test/detection-transport.ts) under the external-network guard.
It also covers empty, denied and malformed windows, offline help, unknown-input rejection and value validation before configuration/profile selection.

## Phase 2: finish the on-prem SOC read release

READ-02 adds host/account lookup and a type-qualified entity facade.
Reject mixed QUX entity listing rather than constructing an artificial merged ranking.
Fixture cases deliberately give a host and account the same numeric ID and different threat/certainty values.
Detail relationships retain the resource kind needed for the next command.

READ-03 retrieves notes and tags through their actual versioned routes.
Handle an embedded truncated note summary separately from the full notes resource; do not imply `--full` can recover content the upstream response never returned.
READ-04 exposes assignments, outcomes and users as distinct resources and preserves unresolved versus resolved semantics.
READ-05 preserves group types, retrieves paged members and reads triage rules without treating rule existence as evidence that a detection is benign.

READ-06 uses bounded inclusive UTC date windows for QUX audit requests, checks the response-byte ceiling and never starts from the API's unbounded date defaults.
If a window is too large, suggest a smaller date range rather than silently truncating and claiming completion.
READ-07 differentiates health snapshots from checkpoint events and checks release-specific support.
READ-08 reports account/host lockdown status without inventing a manual lockdown action.
For these operational reads, permission or licence denial is an error/disposition, not an empty healthy result.

PACK-01 assembles the first useful release, with installation instructions, explicit setup, doctor, generated help/skill, coverage, command-reference and README-summary records.
Its offline acceptance covers configuration errors and synthetic connectivity/auth/access failures.
Release notes must call this the supported QUX SOC read surface, not full Vectra coverage.
See [doctor guidance](../README.md#doctor) for generation-specific checks and safety constraints, and [development guidance](../README.md#development--testing) for documentation generation.
The [doctor suite](../test/doctor.test.ts) covers profile selection, bounded token/OAuth checks, failure reporting, redaction and context-preserving hints through synthetic transport.
The [packaged suite](../test/cli.test.ts) covers doctor success, denied access, invalid configuration and offline help; the [generated-record suite](../test/generated.test.ts) checks skill-table, coverage, command-reference and README-summary freshness against their sources.

## Phase 3: adopt RUX without making callers relearn the tool

RUX-01 adds the separate unversioned OAuth token exchange and the v3.4 profile contract.
RUX-02 maps existing caller operations to the documented RUX routes and preserves urgency/importance as distinct fields.
Cloud IDs remain scoped to their cloud profile; no implicit on-prem identity translation is part of a show command.

Split RUX-03 into detection events and entity-scoring/audit events if the response or filter mappings require separate review.
Each feed uses its returned checkpoint and tests a non-advancing checkpoint, inclusive boundary behavior, remaining-count interpretation and an output limit inside an upstream batch.
Never infer the next event ID from the number of returned events.
RUX-03 (part a) selects the detection-event feed, built on RUX-02 and READ-07.
Its [offline acceptance suite](../test/detection-events.test.ts) covers returned checkpoints, mid-batch cursors, repeated-checkpoint refusal, remaining-count reporting, cancellation and denied reads.
The [packaged cloud journey](../test/cli.test.ts) exercises detection event reads with synthetic profiles and transport fixtures.
See [the command reference](commands.md) for shipped behavior and the [capability records](../inventory/capabilities.json) for exact routes and dispositions.
RUX-03 (part b) selects the entity-scoring feed, built on RUX-02 and part a's checkpoint grammar with the required type selector; audit events remain the separate part c.
Its [offline acceptance suite](../test/entity-scoring.test.ts) covers the required type selector, returned checkpoints, mid-batch cursors, repeated-checkpoint refusal, remaining-count reporting, cancellation and denied reads.
The [packaged cloud journey](../test/cli.test.ts) exercises entity scoring reads with synthetic profiles and transport fixtures.
See [the command reference](commands.md) for shipped behavior and the [capability records](../inventory/capabilities.json) for exact routes and dispositions.
RUX audit date convenience flags expand to the documented timestamp contract, while lower-level supported time filters remain explicit.
RUX-03 (part c) implements the audit-event feed through the shared checkpoint runner with part a.
Its [offline acceptance suite](../test/audit-events.test.ts) covers returned checkpoints, mid-batch cursors, replay changes, repeated-checkpoint refusal, remaining-count reporting, cancellation, denied reads, date expansion and explicit timestamp bounds.
The [packaged cloud journey](../test/cli.test.ts) exercises audit-event reads with synthetic profiles and transport fixtures.

RUX-04/05/06 migrate the remaining named read families through the session interface, with new fixtures rather than assuming QUX response compatibility.
RUX-04 (part a) selects detection/host/account note and tag reads, built on RUX-02 and READ-03; see RUX-04b below for the separate assignment/context portion.
Its [offline acceptance suite](../test/notes.test.ts) covers version-specific note/tag selectors and response shapes, distinct host/account IDs, long-text hints, empty and denied reads, and malformed responses.
The [packaged cloud journey](../test/cli.test.ts) exercises note and tag reads with synthetic profiles and transport fixtures.
See [the command reference](commands.md) for shipped behavior and the [capability records](../inventory/capabilities.json) for exact routes and dispositions, including planned entity note/tag leaves.
Run unchanged QUX contract cases alongside each RUX change.
RUX-04b implements the assignment/outcome/user portion of RUX-04; note/tag reads remain the separate RUX-04a portion.
Its [synthetic acceptance suite](../test/assignments.test.ts) covers version-specific routes, assignment status and target kinds, distinct outcome/user identities, generation-specific user filters and fields, empty versus denied results, cursor resumption and malformed assignment rows alongside the existing QUX cases.
See [the command reference](commands.md) for shipped behavior and the [capability records](../inventory/capabilities.json) for exact routes, allowlists and dispositions.
RUX-06 implements the shared health snapshot, individual-check, health-event and lockdown-status leaves, built on RUX-01, READ-07 and READ-08.
Its [health acceptance suite](../test/health.test.ts) covers subscription-sensitive snapshots, freshness flags, unsupported checks, integer checkpoints, bounded cursor resumption, generation isolation, malformed responses and denied reads alongside the QUX cases.
Its [lockdown acceptance suite](../test/lockdown.test.ts) covers generation-specific selectors and row shapes, cloud traffic status, refusal of traffic on QUX, empty versus denied results and malformed responses.
The [packaged CLI suite](../test/cli.test.ts) exercises the cloud health and lockdown journey with synthetic profiles and transport fixtures only.
Connector status/details, EDR status/details and network-brain ping ship as RUX-only `health show` selectors with their recorded filter flags; see the [capability records](../inventory/capabilities.json) for their routes and [the command reference](commands.md) for shipped usage.
v3.5 support requires its own version-diff assessment after the preview contract becomes suitable; it is not a hidden fallback for missing 3.4 fields.

## Phase 4: add writes as a new capability, one family at a time

WRITE-00 established the coordinator with fixture-only acceptance.
See [the mutation architecture](design.md#later-mutation-coordinator) for its enforcement contract.

WRITE-01 selects per-object detection, host and account tag replacement, built on READ-03 and WRITE-00.
Its [offline acceptance suite](../test/tags.test.ts) covers desired-state diffs, no-ops, file/stdin inputs and clearing, changed current state, exact target confirmation, policy refusal, denied reads, server rejection and unknown outcomes without replay.
All acceptance uses synthetic fixtures; no live instance, real credentials or customer data is used.
See [the write reference](writes.md) for shipped usage and concurrency limits, and the [capability records](../inventory/capabilities.json) for exact routes and upstream evidence.
Bulk tag set/delete ships as the WRITE-05 slice and note edits/deletes ship as the WRITE-N (2a) slice below.

WRITE-02 selects per-object detection, host and account note append, built on READ-03 and WRITE-00.
Its [offline acceptance suite](../test/note-add.test.ts) covers action-shaped previews, exact appended bodies, file/stdin inputs, exact target confirmation, policy refusal, denied targets, server rejection and unknown outcomes without replay.
All acceptance uses synthetic fixtures; no live instance, real credentials or customer data is used.
See [the command reference](commands.md) for shipped usage and the [capability records](../inventory/capabilities.json) for exact routes and upstream evidence.
For each future mutation, define whether the command is desired-state or action-shaped and document no-op behavior accordingly.
Do not make additive note creation falsely idempotent by dropping repeated intended notes.
Tests cover changed current state, denied target, missing/mismatched confirmation, failure to write audit intent and a server-accepted mutation followed by a client timeout.
RUX bulk note append ships as WRITE-14 on RUX v3.4 through the unchanged WRITE-00 coordinator.
Its cases in the [offline acceptance suite](../test/note-add.test.ts) cover explicit bounded targets, canonical target sets, single native appends, file/stdin inputs, exact count-and-set confirmation, policy refusal, server rejection and unknown outcomes without replay, invalid and over-limit targets, and QUX refusal.
One native request appends the same note to at most 100 explicit targets; the pre-send re-read checks each target and every execution appends again.
See [the command reference](commands.md) for shipped usage and the [capability records](../inventory/capabilities.json) for exact routes and upstream evidence.

WRITE-N (2a) selects per-object detection, host and account note edit and note delete, built on READ-03/RUX-04 note reads and WRITE-00.
Its [offline acceptance suite](../test/note-edit.test.ts) covers desired-state before/after previews, exact replacement bodies, file/stdin inputs, already-matching and already-deleted no-ops, missing notes, changed current state, exact target-plus-note confirmation, policy refusal, denied reads, server rejection and unknown outcomes without replay.
All acceptance uses synthetic fixtures; no live instance, real credentials or customer data is used.
See [the command reference](commands.md) for shipped usage and the [capability records](../inventory/capabilities.json) for exact routes and upstream evidence.
Triage-rule create, full replacement and delete ship as WRITE-10 through the unchanged WRITE-00 coordinator.
JSON rule files require null conditions or an OR root with exactly one AND child and ANY_OF/NONE_OF leaves.
Previews show the complete before/after documents and warn about org-wide suppression of future detections.
Edit and delete re-read the full rule and refuse any change with VERSION_CONFLICT; this comparison is not atomic.
The [offline acceptance suite](../test/triage-rule-write.test.ts) covers exact routes and bodies, malformed input before HTTP, file/stdin inputs, confirmation, policy, metadata-only auditing, rejection and unknown outcomes without replay.
Group member add/remove/set uses full paged membership reads and a gated full replacement, refusing regex/AD groups and concurrent changes.
Group create/edit/delete ships as WRITE-12 on QUX v2.5 and RUX v3.4 through the unchanged WRITE-00 coordinator.
Its [offline acceptance suite](../test/group-write.test.ts) covers exact routes and payloads, membership-choice and release gating, equal-edit no-ops, changed metadata refusal, confirmation, policy refusal, metadata-only auditing, rejection and unknown outcomes without replay.
Create requires exactly one of members, regex or AD DN, with QUX release gates for regex and AD groups; edit and delete re-read metadata and refuse any change with VERSION_CONFLICT, and delete warns that triage rule references are orphaned; these client-side comparisons are not atomic.
See [the command reference](commands.md) for shipped usage and the [capability records](../inventory/capabilities.json) for exact routes and upstream evidence.

WRITE-03 selects desired-state QUX/RUX host and account assignment, built on READ-04/RUX-04 assignment reads and WRITE-00.
Detection assignment is outside this approved slice; see [the coverage record](coverage.md) for the upstream limitation.
Its [offline acceptance suite](../test/assignment-set.test.ts) covers assign/reassign/unassign, exact user validation, no-ops, changed current state, duplicate open assignments across pages, omitted assignee or entity identity on both entity paths, confirmation, policy refusal, audit records, server rejection and unknown outcomes without replay.
The [packaged CLI journey](../test/cli.test.ts) exercises preview, confirmation and execution through synthetic profiles and transport fixtures.
See [the write reference](writes.md) for shipped usage and concurrency limits, and the [capability records](../inventory/capabilities.json) for exact routes and upstream evidence.

WRITE-05 selects detection, host and account bulk tag set/delete, built on READ-03 and WRITE-00.
Its [offline acceptance suite](../test/tags-bulk.test.ts) covers explicit target parsing, per-target dry-run diffs, no-ops, union/subtract sends with per-target audits, changed current state, exact count-and-set confirmation, policy refusal, denied reads, server rejection, partial failures and unknown outcomes without replay.
The [packaged CLI journey](../test/cli.test.ts) exercises preview, confirmation and execution through synthetic profiles and transport fixtures.
All acceptance uses synthetic fixtures; no live instance, real credentials or customer data is used.
See [the write reference](writes.md) for shipped usage and concurrency limits, and the [capability records](../inventory/capabilities.json) for exact routes and upstream evidence.

Further named writes require exact upstream concurrency evidence, effect classification and the same coordinator.
Detection close/open ships as WRITE-06 on QUX release 9.3+ and RUX v3.4 through the unchanged WRITE-00 coordinator.
Its [offline acceptance suite](../test/detection-state.test.ts) covers explicit single/bulk targets, native routes, close reasons, no-ops, release gating, confirmation, profile policy, metadata-only auditing, rejection and ambiguous outcomes without replay.
The packaged CLI journey covers preview, confirmation refusal and execution against synthetic transport.
Detection state is re-read before sending; this client-side comparison is not atomic.
Legacy detection fixed set ships as WRITE-13 on QUX v2.5 and RUX v3.4 through the unchanged WRITE-00 coordinator.
Its cases in the same [offline acceptance suite](../test/detection-state.test.ts) cover explicit single/bulk targets, QUX bulk and RUX single/bulk routes, mark/unmark payloads, already-fixed no-ops, confirmation, profile policy, metadata-only auditing, rejection and ambiguous outcomes without replay.
Fixed state is re-read before sending; this client-side comparison is not atomic.
Marking fixed zeroes scores; detection close supersedes it on release 9.3+.
Host key-asset ships as WRITE-08 on QUX v2.5 and RUX v3.4 through the unchanged WRITE-00 coordinator.
Its [offline acceptance suite](../test/host-key-asset.test.ts) covers explicit host targets, desired-state payloads, no-ops, changed current state, exact target confirmation, policy refusal, server rejection and ambiguous outcomes without replay.
Host `key_asset` is re-read before sending; this client-side comparison is not atomic.
Per-detection triage set/clear ships as WRITE-09 on QUX v2.5 and RUX v3.4 through the unchanged WRITE-00 coordinator.
Its [offline acceptance suite](../test/detection-triage.test.ts) covers explicit bounded detection targets, nonempty category validation, pre-send triage-state comparison without no-op inference, exact target confirmation, policy refusal, server rejection and ambiguous outcomes without replay.
Triage suppresses scoring; clearing removes that suppression. This client-side comparison is not atomic.
Custom assignment outcomes ship as WRITE-10 on QUX v2.5 and RUX v3.4 through the unchanged WRITE-00 coordinator.
Its [offline acceptance suite](../test/assignment-outcome-write.test.ts) covers explicit title/category validation, builtin-outcome refusal, equal-edit no-ops, changed current state, exact target confirmation, policy refusal, server rejection and ambiguous outcomes without replay.
Edit and delete re-read before sending; this client-side comparison is not atomic.
See [the command reference](commands.md) for shipped usage and the [capability records](../inventory/capabilities.json) for exact routes and upstream evidence.
Host/account close ships as a disruptive action through WRITE-00, with exact entity confirmation and a bounded active detection preview.
It refuses a changed active detection set on the pre-send re-read; no atomic upstream concurrency contract or single inverse is evidenced.
A profile with an operations list must list its close operation.
Closing/reopening detections, resolving assignments and changing triage rules must remain distinct operations.
Assignment resolve ships as WRITE-07 for QUX v2.5 and RUX v3.4 through the unchanged WRITE-00 coordinator.
Its [offline acceptance suite](../test/assignment-resolve.test.ts) covers entity targets, outcome validation, optional notes and detection actions, confirmation, policy refusal, metadata-only auditing, rejection and unknown outcomes without replay.
The open assignment and outcome are re-read before sending; this client-side check is not atomic.
Resolution is disruptive and has no unresolve, and a profile with an operations list must list it per generation and entity kind.
Proxy reads ship as READ-15 and user-defined proxy create/edit/(RUX) delete ships as WRITE-15 on QUX v2.5 and RUX v3.4 through the unchanged WRITE-00 coordinator.
Its [offline acceptance suite](../test/proxies.test.ts) covers exact routes and payloads, QUX delete refusal, user-source guards, equal-state no-ops, changed-state refusal, confirmation, policy refusal, metadata-only auditing, rejection and unknown outcomes without replay.
Create reads the full list; edits and deletes re-read the proxy and refuse any change with VERSION_CONFLICT; these client-side comparisons are not atomic.
See [the command reference](commands.md) for shipped usage and the [capability records](../inventory/capabilities.json) for exact routes and upstream evidence.
Threat-feed list/show/create/edit/delete and file set/delete ship as WRITE-16 on QUX v2.5 and RUX v3.4 through the unchanged WRITE-00 coordinator with bounded multipart uploads.
Its [offline acceptance suite](../test/threat-feeds.test.ts) covers exact routes and payloads, create field validation, regular-file-only 5000000-byte bound with SHA-256 re-verification and stdin refusal, metadata-only preview and journal, pre-send re-read without atomicity, no no-op inference for file operations, confirmation, policy refusal, rejection and unknown outcomes without replay.
See [the command reference](commands.md) for shipped usage and the [capability records](../inventory/capabilities.json) for exact routes and upstream evidence.
Internal-network settings show ships as READ-17 and full desired-state set ships as WRITE-17 on QUX v2.5 through the unchanged WRITE-00 coordinator.
Its [offline acceptance suite](../test/settings.test.ts) covers exact routes and payloads, required include/exclude/drop flags with `none` clearing a list, network CIDR validation, normalized sorted output, equal-state no-ops, version-conflict refusal, confirmation, policy refusal, RUX-unsupported refusal, metadata-only auditing, rejection and unknown outcomes without replay.
The set re-reads before sending; this client-side comparison is not atomic.
Notification destination list/show ships as READ-19 and create/edit/delete ships as WRITE-19 on RUX v3.4 through the unchanged WRITE-00 coordinator.
Its [offline acceptance suite](../test/notifications.test.ts) covers exact routes and full-document payloads with `***redacted***` rejection, secret redaction, the 24-destination limit and duplicate-title refusal, pre-send re-read with VERSION_CONFLICT without atomicity, exact confirmation, policy refusal, metadata-only auditing, rejection and unknown outcomes without replay, and QUX-unsupported refusal.
See [the command reference](commands.md) for shipped usage and the [capability records](../inventory/capabilities.json) for exact routes and upstream evidence.
Syslog/kafka export settings show ships as READ-18 and full-document set ships as WRITE-18 on QUX v2.5 through the unchanged WRITE-00 coordinator.
Its [offline acceptance suite](../test/settings.test.ts) covers exact routes and payloads, full-document `--config-file`/stdin input with `***redacted***` rejection, redacted before/after preview with passphrase and JAAS secret redaction and full-secret POST preservation, secret-aware no-op, version-conflict refusal, exact `syslog export`/`kafka export` confirmation, policy refusal, RUX-unsupported refusal, metadata-only auditing, rejection and unknown outcomes without replay.
The set re-reads before sending; this client-side comparison is not atomic.
See [the command reference](commands.md) for shipped usage and the [capability records](../inventory/capabilities.json) for exact routes and upstream evidence.
Match enablement/ruleset/assignment reads and enablement set, ruleset upload/delete and assignment set/delete ship as WRITE-20 on QUX v2.5 and RUX v3.4 through the unchanged WRITE-00 coordinator with bounded multipart upload.
Its [offline acceptance suite](../test/match.test.ts) covers exact routes and payloads, disruptive enablement with reboot warning and licence-gated enable, regular-file-only 5000000-byte bound with SHA-256 re-verification and stdin refusal, metadata-only preview and journal, unchanged-state no-ops, pre-send re-read without atomicity, exact confirmation, policy refusal, rejection and unknown outcomes without replay.
The enablement set re-reads before sending; this client-side comparison is not atomic.
See [the command reference](commands.md) for shipped usage and the [capability records](../inventory/capabilities.json) for exact routes and upstream evidence.
If safe concurrency is unavailable for a high-impact operation, document the limitation and keep that operation disabled until its policy is deliberately resolved.
Do not promise rollback for actions without a reliable inverse.

## Phase 5: deliberate expansion

API-01 implements the separately approved reviewed raw-read slice through the existing session.
Its [offline acceptance suite](../test/api-get.test.ts) covers operation refusal, generation isolation, query and field policy, encoded pair values, bounded windows and cursor resumption, partial failures, redaction and truncation.
See [the command reference](commands.md) for shipped usage and [generated coverage](coverage.md) for per-operation availability.
Long-tail families remain separately commissioned scope.

The [raw API write passthrough](writes.md#raw-api-writes) is a separate surface from API-01 and the named write slices.
Its [offline acceptance suite](../test/api-write.test.ts) covers request forwarding, explicit read-only refusal and preservation of named write gates using fake transport.

## Per-slice handoff template

Each implementation change specifies:

1. The slice ID, exact goal, prerequisite commits and owning branch/base.
2. The relevant accepted design paragraphs and operation catalogue records.
3. Exact command leaves, flags, output shape and supported deployment/API/release/auth modes.
4. Named files/modules expected to change, with any shared-interface changes isolated first.
5. Source URLs/snapshots and the specific permission/licence constraints to revalidate.
6. Observable acceptance cases, existing fixture conventions and external-network denial.
7. Explicit exclusions, including real instances, unapproved mutations and unrelated cleanup.
8. The repository's validation/delivery instructions and the required evidence on completion.

Before declaring a phase complete, compare delivered catalogue records with its agreed inventory and list every unsupported or deferred operation explicitly.
Documentation and fixtures must describe what actually shipped, while future phases remain marked planned.
Commissioning a slice is not permission to broaden it to adjacent API families.
