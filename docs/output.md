# Output and pagination

## Home context

No arguments and `home` select the same profile as explicit reads.
See [Profiles and SecretRefs](configuration.md#profiles-and-secretrefs) for supported deployment and authentication combinations.
Unsupported deployment, version or authentication combinations fail configuration validation before any service call.
Home reads only `state=active` detections, retaining the native threat/certainty scores on both deployments.
Entities, health and other detection states are not queried or represented as empty.
The explicit `setup` command remains offline, and only `setup hooks` installs session integration.

Home fetches at most one collection page with `page_size=5`, a five-row output limit, no retries and a ten-second deadline, using the session's existing response byte limit.
The deadline also covers OAuth authentication; the named token exchange is the only possible POST and grants no response-operation permission.
Detection type and state previews stop at 80 characters; add `--full` to the scoped `detection show` hint for complete returned text.
`total` is the server count or null when unknown, never a local estimate or an entity total.
`shown` counts validated rows in this window, including when a later row is malformed.

| Live status | Meaning | Exit |
| --- | --- | --- |
| `complete` | Returned active detection collection exhausted successfully | 0 |
| `empty` | Successful exhausted read explicitly returned no active detections | 0 |
| `windowed` | Five-row limit reached with more data available | 0 |
| `denied` | API role, permission or licence denial; total unknown | 1 |
| `authentication_failed` | Missing or rejected credential; no successful detection read | 1 |
| `incomplete` | Malformed response, inconsistent count, or budget failure; validated rows retained | 1 |
| `unavailable` | Detection request or OAuth exchange service failure; no empty-success claim | 1 |

Failure output retains the error code and diagnostic guidance.
The next read keeps the selected config, profile and active filter; environment-only profiles retain their environment selection.
Run the suggested `detection list --limit 20` to obtain a larger window and a continuation cursor, then resume that cursor with the same config, profile and filters.
Home deliberately omits opaque cursors and the exhaustive command inventory to keep session context small.
Run `vectra-axi --help` for complete capability discovery.

## TOON output behavior

`complete: true` means the matching result is exhausted without error and no cursor remains.
For checkpoint feeds, this covers the current batch, not future events available through the returned checkpoint.
A bounded window with a cursor reports `complete: false` and exits 0; a failed read reports `complete: false` and exits 1.
On cursor resume, completeness describes exhaustion from that position, not whether earlier rows were included again.

- Structured results, help, errors and bounded response-invalid diagnostics go to stdout.
- `RESPONSE_INVALID` and `MALFORMED_RESPONSE` diagnostics for resource responses include `status`, `contentType`, `shape` and `shapeTruncated` without values or validator messages.
  Missing or invalid status and content type are reported as null.
  Arrays sample one element, unsafe keys become placeholders, and registered secrets are redacted.
  Shapes stop at four levels, 64 entries, 256 characters per path or 4,096 total path characters; `shapeTruncated` indicates omitted structure.
  Invalid JSON reports an undefined root shape because no parsed body is available.
  Doctor keeps response-invalid diagnostics on each failed profile under `diagnostics`.
  Bulk tag results keep response-invalid diagnostics on each refused target under `diagnostics`.
  RUX threat-feed list failures retain their error code and response diagnostics alongside any validated rows.
  Accepted named mutations with invalid JSON retain success and emit `warnings` with the operation, target, audit ID and response diagnostics; read back the target without replaying the write.
  The parse failure alone does not change exit 0 to failure; other failures in the same invocation can still produce exit 1.
- Raw API write success returns `profile`, `request.method`, `request.url`, `status` and `response`.
  An empty response body is represented as `{}`.
  If the server accepts the request and returns invalid JSON, the command exits 1 with `RESPONSE_INVALID` and read-back guidance.
- Collection lists use compact fields, counts, and a default 100-row window.
  Supported `--fields` values depend on the command and deployment.
  Detection `--fields triage_category` preserves the API value, including null, and omits the field when the API does not supply it.
- Resume collections with `--cursor` and the original filters and target context.
  A successful bounded window can still have more rows; cursors do not provide snapshot isolation.
- Detection, host, account, type-qualified entity, assignment, assignment outcome, user, group, group member and triage rule lists support `--all` on QUX and RUX.
  It traverses pages within 10 requests (including retries), 8 MiB of decoded page bodies, 60 seconds and 10,000 rows per invocation, including lookup rows for [host name resolution](#host-name-resolution).
  `--all` cannot be combined with `--limit`.
  Exhausted budgets retain validated rows, report `complete: false` with an error and continuation cursor, and exit 1.
  Resume with `--all --cursor <cursor>` and the original profile, filters and entity type to start fresh budgets at the next unread position.
- Event feeds return checkpoints and may return a cursor inside a batch.
  Drain that cursor with the original filters and without `--from` before continuing with `--from <checkpoint>`.
  `remaining_count` is not a stable total; changed batches are refused during cursor replay.
- Notes, tags, health summaries and lockdown status are nonpaged single responses and do not accept `--all`.
  Checkpoint event feeds and date-window audits also do not accept `--all`.
  Every list's help and the generated [skill command table](../skills/vectra-axi/SKILL.md) state its pagination contract for each supported deployment.
- QUX audits require both inclusive UTC dates and have no cursor; use smaller date windows if the response exceeds the byte budget.
- Failed reads retain validated rows, report `complete: false`, and exit 1.
  Access or licence denial is an error, never an empty success.
- Exit codes are 0 for success, 1 for runtime failure, and 2 for usage failure.

`api get <route>` sends one GET to any path under the profile's `/api/v<version>/` root, absolute or relative to it, with free-form `--query` pairs.
The credential's Vectra role decides what it can read, and a 401, 403 or other refusal is passed on as an error with exit 1.
Every returned field is shown, except values whose field name marks them as a credential or a one-time code (for example `password`, `token`, `api_key`, `client_secret` or `otp`), which show as `***redacted***` with one help line naming `showSecrets`.
A number is hidden only when that name ends in a secret word, such as `smtp_password` or `signing_key`, so counts such as `token_count` stay readable, and booleans such as `has_token` always stay readable.
In a hosted run without `showSecrets` the earlier rules apply instead.
With `showSecrets: true` in the profile, or `VECTRA_AXI_SHOW_SECRETS=true` for an environment profile, those values and export settings are shown as returned.
Private key blocks and JWTs stay hidden either way.
The tool's own credential is redacted everywhere, and the 8 MiB response cap and long-text truncation apply.
It does not accept another host, custom headers or another method, and it refuses the OAuth token route and paths below it.
The sensor-token and AWS connector credential routes are refused while secrets are hidden.
`api get --operation <id>` keeps the catalogued shortcut with recorded path/query keys, field projections and collection paging.
Quote `--path` and `--query` pairs joined with `&`, and percent-encode reserved characters inside values.
Checkpoint and date-window operations use their named commands instead.

## Host name resolution

On QUX and RUX, `detection list --host-name <text>` performs a read-only server-side host name search before listing detections.
The search uses the same `name` query as `host list --name <text>`, without client-side exact-match filtering; exact/partial and case matching are unspecified by the API guides.
The text must be non-empty and cannot be combined with `--host-id`.
The lookup reads at most 100 host rows, regardless of detection `--limit` or `--all`.
Detections are read only when the lookup exhausts successfully, any known server count matches the number of returned host rows, and those rows contain exactly one unique host ID.

An empty, ambiguous or incomplete lookup exits 1 with `complete: false` and validated candidates under `hosts`, including IDs and names when supplied.
The codes are `HOST_NOT_FOUND`, `HOST_AMBIGUOUS` and `HOST_LOOKUP_INCOMPLETE`, respectively; a lookup failure retains its underlying error code instead.
No detections are requested and no host lookup cursor is returned in these cases.
Use `host list --name <text>` to inspect matches, then `detection list --host-id <id>` to select the host explicitly.

Successful resolution adds `host` with the resolved ID and the name when supplied to the detection result, including empty results and partial detection failures.
The lookup and detection traversal share the request, byte, time and row budgets described above, so lookup rows reduce the available detection rows.
Detection failures retain validated detection rows and a continuation cursor when available.
Resume a detection cursor with the original profile and other filters, using either the original `--host-name` (which repeats the lookup) or `--host-id <resolved-id>` to avoid another lookup.
Keep `--all` when resuming an all-pages read.

