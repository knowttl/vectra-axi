import { AxiError } from "axi-sdk-js";
import { z } from "zod";
import { collect, collectionBudget, collectionLimit, resume } from "./collections.js";
import { embeddedNoteSummary } from "./notes.js";
import type { Session } from "./session.js";
import { shorten } from "./redact.js";

// READ-01: QUX detection list/show on the CORE-01 session and CORE-02
// collection reader. Later slices reuse this file's shape: catalogue flags map
// to the inventory's server-side query keys, rows are decoded and projected to
// the inventory's field subset, and every leaf validates before any credential
// or HTTP work. See README.md for shipped and planned read families.

export const DETECTION_LIST_OPERATION = "qux.detection.list";
export const DETECTION_SHOW_OPERATION = "qux.detection.show";
// RUX-02: the same caller operations run against the documented v3.4 routes
// on a cloud profile. Detection threat/certainty keep their labels on both
// generations; entity urgency/importance never fold into them (see
// src/entities.ts). Cloud IDs stay scoped to their cloud profile: no
// on-prem identity translation happens in any show.
export const RUX_DETECTION_LIST_OPERATION = "rux.detection.list";
export const RUX_DETECTION_SHOW_OPERATION = "rux.detection.show";

// Longest description kept inline, following the az-axi truncation convention.
export const DETECTION_TRUNCATE_AT = 1200;

// CLI flag to server-side query key, covering the inventory's recorded query
// subset for qux.detection.list and rux.detection.list. The v3.4 route
// documents every mapped key (including threat_gte/min_id/max_id), so the
// same mapping serves both generations with no silently dropped filter.
// Values pass through; the server applies them, so no client-side state enum
// or range is invented here.
const FILTER_FLAGS = {
  state: "state",
  "detection-type": "detection_type",
  "detection-category": "detection_category",
  "host-id": "host_id",
  tags: "tags",
  "certainty-gte": "certainty_gte",
  "threat-gte": "threat_gte",
  ordering: "ordering",
  "min-id": "min_id",
  "max-id": "max_id",
} as const;

const DEFAULT_LIST_FIELDS = ["id", "detection_type", "state", "threat", "certainty"] as const;
export const DETECTION_LIST_FIELDS = [...DEFAULT_LIST_FIELDS,
  "first_timestamp", "last_timestamp", "src_ip", "src_host", "summary", "grouped_details",
  "is_triaged", "triage_rule_id", "triage_category", "assigned_to", "assigned_date",
  "filtered_by_rule", "filtered_by_user", "filtered_by_ai", "is_marked_custom"] as const;
const DETECTION_SHOW_FIELDS = [...DETECTION_LIST_FIELDS, "description"] as const;

type ListQuery = Record<string, string | number | boolean>;

function invalid(message: string, ...suggestions: string[]): never {
  throw new AxiError(message, "VALIDATION_ERROR", suggestions);
}

function integerFlag(flags: ReadonlyMap<string, string | boolean>, name: string): number | undefined {
  const raw = flags.get(name);
  if (raw === undefined) return undefined;
  if (typeof raw !== "string" || !/^\d+$/.test(raw) || !Number.isSafeInteger(Number(raw)) || Number(raw) < 1) {
    invalid(`--${name} must be a positive integer`, `Example: --${name} 42`);
  }
  return Number(raw);
}

function numberFlag(flags: ReadonlyMap<string, string | boolean>, name: string): number | undefined {
  const raw = flags.get(name);
  if (raw === undefined) return undefined;
  if (typeof raw !== "string" || !raw.trim() || !Number.isFinite(Number(raw))) {
    invalid(`--${name} must be a number`, `Example: --${name} 70`);
  }
  return Number(raw);
}

// Validates list flags and maps them to server-side query keys. Resuming
// with --cursor replays the bound query, so the original filters must be
// repeated; resume() rejects a changed query context explicitly.
export function listQuery(flags: ReadonlyMap<string, string | boolean>): ListQuery {
  if (flags.has("host-name")) {
    if (flags.has("host-id")) invalid("--host-name cannot be combined with --host-id", "Choose one host selector");
    if (typeof flags.get("host-name") !== "string" || !String(flags.get("host-name")).trim()) {
      invalid("--host-name must be non-empty search text", "Example: --host-name web-01");
    }
  }
  const query: ListQuery = {};
  for (const [flag, key] of Object.entries(FILTER_FLAGS)) {
    const raw = flags.get(flag);
    if (raw !== undefined) query[key] = raw;
  }
  for (const [flag, key] of [["host-id", "host_id"], ["min-id", "min_id"], ["max-id", "max_id"]] as const) {
    const parsed = integerFlag(flags, flag);
    if (parsed !== undefined) query[key] = parsed;
  }
  for (const [flag, key] of [["certainty-gte", "certainty_gte"], ["threat-gte", "threat_gte"]] as const) {
    const parsed = numberFlag(flags, flag);
    if (parsed !== undefined) query[key] = parsed;
  }
  return query;
}

export const listLimit = collectionLimit;

// Client-side projection over the inventory's field subset. Unknown fields
// fail explicitly instead of silently returning short rows.
export function listFields(
  flags: ReadonlyMap<string, string | boolean>, allowed: readonly string[] = DETECTION_LIST_FIELDS,
  defaults: readonly string[] = DEFAULT_LIST_FIELDS,
): readonly string[] {
  const raw = flags.get("fields");
  if (raw === undefined) return defaults;
  const fields = String(raw).split(",").map((field) => field.trim()).filter(Boolean);
  const unknown = fields.filter((field) => !allowed.includes(field));
  if (fields.length === 0 || unknown.length > 0) {
    invalid(`Unknown --fields value: ${unknown.join(", ") || "(empty)"}`,
      `Supported fields: ${allowed.join(", ")}`);
  }
  return [...new Set(fields)];
}

export function showFields(flags: ReadonlyMap<string, string | boolean>): readonly string[] {
  return listFields(flags, DETECTION_SHOW_FIELDS, DETECTION_SHOW_FIELDS);
}

const detectionSchema = z.object({
  id: z.number().int().positive(),
  detection_type: z.string().nullable().optional(),
  state: z.string().nullable().optional(),
  threat: z.number().nullable().optional(),
  certainty: z.number().nullable().optional(),
  first_timestamp: z.string().nullable().optional(),
  last_timestamp: z.string().nullable().optional(),
  src_ip: z.string().nullable().optional(),
  src_host: z.record(z.string(), z.unknown()).nullable().optional(),
  summary: z.record(z.string(), z.unknown()).nullable().optional(),
  // Detection-specific keys include destination IPs and target domains.
  grouped_details: z.array(z.record(z.string(), z.unknown())).nullable().optional(),
  // Preserve the server's triage and assignment representations, including
  // nullable IDs and nested user identities, after session secret redaction.
  is_triaged: z.unknown().optional(),
  triage_rule_id: z.unknown().optional(),
  triage_category: z.unknown().optional(),
  assigned_to: z.unknown().optional(),
  assigned_date: z.unknown().optional(),
  filtered_by_rule: z.unknown().optional(),
  filtered_by_user: z.unknown().optional(),
  filtered_by_ai: z.unknown().optional(),
  is_marked_custom: z.unknown().optional(),
});
const detailSchema = detectionSchema.extend({ description: z.string().nullable().optional() });
const hostMatchSchema = z.object({ id: z.number().int().positive(), name: z.string().nullable().optional() });

function decodeDetection<T>(value: unknown, schema: z.ZodType<T>): T {
  const result = schema.safeParse(value);
  if (!result.success) {
    throw new AxiError("Vectra detection response is malformed: expected valid detection fields",
      "RESPONSE_INVALID", ["Check the QUX v2.5 API contract for this operation"]);
  }
  return result.data;
}

function summarizeFilters(query: ListQuery): string {
  const entries = Object.entries(query);
  if (entries.length === 0) return "with no filters";
  return `with ${entries.map(([key, value]) => `${key} ${value}`).join(", ")}`;
}

function shellQuote(value: string): string {
  return /^[a-zA-Z0-9_./-]+$/.test(value) ? value : `'${value.replaceAll("'", "'\"'\"'")}'`;
}

function showCommand(session: Session, flags: ReadonlyMap<string, string | boolean>, id: unknown): string {
  const config = flags.get("config");
  return `vectra-axi detection show${typeof config === "string" ? ` --config ${shellQuote(config)}` : ""}`
    + ` --profile ${shellQuote(session.profile.name)} --id ${shellQuote(String(id))}`;
}

function noteListCommand(session: Session, flags: ReadonlyMap<string, string | boolean>, id: unknown): string {
  const config = flags.get("config");
  return `vectra-axi detection note list${typeof config === "string" ? ` --config ${shellQuote(config)}` : ""}`
    + ` --profile ${shellQuote(session.profile.name)} --id ${shellQuote(String(id))}`;
}

export type LeafResult = { output: Record<string, unknown>; failed: boolean };

// Runs the bounded list window and shapes the AXI output. Partial collection
// results keep their validated rows with complete:false, an inline error and a
// cursor; the caller reports them with a nonzero exit status.
export async function runDetectionList(
  session: Session, flags: ReadonlyMap<string, string | boolean>,
): Promise<LeafResult> {
  const query = listQuery(flags);
  const limit = listLimit(flags);
  const all = flags.has("all");
  const fields = listFields(flags);
  const cursor = flags.get("cursor");
  const budget = flags.has("host-name") ? collectionBudget() : undefined;
  let host: { id: number; name?: string | null } | undefined;
  if (budget) {
    const hosts = await collect(session, session.profile.kind === "rux" ? "rux.host.list" : "qux.host.list", {
      query: { name: String(flags.get("host-name")) }, budget,
      decodeRow: (row) => {
        const parsed = hostMatchSchema.safeParse(row);
        if (!parsed.success) throw new AxiError("Vectra host response is malformed", "RESPONSE_INVALID", []);
        return parsed.data;
      },
    });
    const candidates = [...new Map(hosts.rows.map((row) => [row.id, row])).values()];
    const complete = hosts.complete && (hosts.total === null || hosts.total === hosts.rows.length);
    if (hosts.error || !complete || candidates.length !== 1) {
      return { failed: true, output: {
        profile: session.profile.name, complete: false, hosts: candidates,
        error: hosts.error?.message ?? (!complete ? "Host name lookup is incomplete"
          : candidates.length ? "Host name search is ambiguous" : "No hosts matched the host name search"),
        code: hosts.error?.code ?? (!complete ? "HOST_LOOKUP_INCOMPLETE"
          : candidates.length ? "HOST_AMBIGUOUS" : "HOST_NOT_FOUND"),
        help: ["Use host list --name <text> to inspect matches, then detection list --host-id <id>"],
      } };
    }
    host = candidates[0]!;
    query.host_id = host.id;
  }
  const decodeRow = (row: unknown): Record<string, unknown> => decodeDetection(row, detectionSchema);
  const operation = session.profile.kind === "rux" ? RUX_DETECTION_LIST_OPERATION : DETECTION_LIST_OPERATION;
  const result = typeof cursor === "string"
    ? await resume(session, operation, cursor, { query, limit, all, decodeRow, budget })
    : await collect(session, operation, { query, limit, all, decodeRow, budget });
  const rows = result.rows.map((row) =>
    Object.fromEntries(fields.filter((field) => Object.hasOwn(row, field)).map((field) => [field, row[field]])));
  const shown = rows.length;
  const count = result.total === null || result.total === shown
    ? `${shown} detections`
    : `${shown} of ${result.total} detections`;
  const profile = session.profile.name;
  if (result.error) {
    const failure = result.error;
    return { failed: true, output: {
      profile,
      ...(host ? { host } : {}),
      total: result.total,
      count,
      detections: rows,
      complete: false,
      error: failure.message,
      code: failure.code,
      ...(result.cursor ? { cursor: result.cursor } : {}),
      help: [...failure.suggestions,
        ...(result.cursor ? ["Pass --cursor <cursor> with the same filters to resume the pending page"] : [])],
    } };
  }
  if (shown === 0) {
    return { failed: false, output: {
      profile,
      ...(host ? { host } : {}),
      total: result.total,
      count,
      detections: `0 detections found ${summarizeFilters(query)}`,
      complete: true,
      help: ["Widen the filters or omit them to list every detection"],
    } };
  }
  const firstId = result.rows[0]!.id;
  return { failed: false, output: {
    profile,
    ...(host ? { host } : {}),
    total: result.total,
    count,
    detections: rows,
    complete: result.complete,
    ...(result.cursor ? { cursor: result.cursor } : {}),
    help: [
      ...(result.cursor ? ["Pass --cursor <cursor> with the same filters for the next window"] : []),
      `Run \`${showCommand(session, flags, firstId)}\` for full detail`,
    ],
  } };
}

// Session-start context uses one small page, never an exhaustive traversal.
export async function runDetectionHome(
  session: Session, context: { config?: string; envProfile: boolean },
): Promise<LeafResult> {
  const scope = `${context.config ? `--config ${shellQuote(context.config)} ` : ""}`
    + `${context.envProfile ? "" : `--profile ${shellQuote(session.profile.name)}`}`;
  const operation = session.profile.kind === "rux" ? RUX_DETECTION_LIST_OPERATION : DETECTION_LIST_OPERATION;
  const result = await collect(session, operation, {
    query: { state: "active" }, limit: 5,
    policy: { pageSize: 5, maxRequests: 1, maxAttempts: 1, deadlineMs: 10_000 },
    decodeRow: (row) => decodeDetection(row, detectionSchema),
  });
  const inconsistent = result.total !== null
    && (result.total < result.rows.length || result.complete && result.total !== result.rows.length);
  const failed = !!result.error || inconsistent;
  const status = result.error?.code === "ACCESS_DENIED" ? "denied"
    : ["REQUEST_FAILED", "TRANSPORT_FAILED", "AUTH_EXCHANGE_FAILED"].includes(result.error?.code ?? "") ? "unavailable"
    : result.error?.code === "AUTH_RESPONSE_INVALID" ? "incomplete"
    : result.error?.code.startsWith("AUTH_") ? "authentication_failed"
    : failed ? "incomplete" : result.complete ? (result.rows.length ? "complete" : "empty") : "windowed";
  return { failed, output: {
    scope: "active detections only; entities and other detection states were not queried",
    status,
    shown: result.rows.length,
    total: result.total,
    complete: result.complete && !inconsistent,
    detections: result.rows.map((row) => ({
      id: row.id,
      detection_type: typeof row.detection_type === "string" ? row.detection_type.slice(0, 80) : row.detection_type,
      state: typeof row.state === "string" ? row.state.slice(0, 80) : row.state,
      threat: row.threat, certainty: row.certainty,
    })),
    ...(result.error ? { error: result.error.message, code: result.error.code,
      diagnostics: session.diagnosticsForError(result.error) } : {}),
    ...(inconsistent ? { error: "Detection count disagrees with the validated response", code: "RESPONSE_INVALID" } : {}),
    help: [
      ...(result.error ? result.error.suggestions : []),
      `Run vectra-axi detection list ${scope} --state active --limit 20 for a larger window and continuation cursor`,
      ...(result.rows.length ? [`Run vectra-axi detection show ${scope} --id ${result.rows[0]!.id} for full detection text`] : []),
    ],
  } };
}

export function showId(flags: ReadonlyMap<string, string | boolean>): number {
  const raw = flags.get("id");
  if (raw === undefined) {
    invalid("detection show requires --id <id>",
      "Run `vectra-axi detection list` to find a detection ID",
      "Example: vectra-axi detection show --profile <name> --id 42");
  }
  if (typeof raw !== "string" || !/^\d+$/.test(raw) || Number(raw) < 1) {
    invalid("--id must be a positive integer detection ID", "Example: --id 42");
  }
  return Number(raw);
}

// Shows one detection. --full prints the complete returned description;
// otherwise long text is previewed with its total and a --full hint. --full
// only reveals what the server returned, never content the response omits.
// An embedded note summary is surfaced under its own key with a pointer to
// the full notes resource; show --full never recovers notes the detail
// response never carried.
export async function runDetectionShow(
  session: Session, flags: ReadonlyMap<string, string | boolean>,
): Promise<LeafResult> {
  const id = showId(flags);
  const fields = showFields(flags);
  const full = flags.has("full");
  const rux = session.profile.kind === "rux";
  const { body } = await session.request(
    rux ? RUX_DETECTION_SHOW_OPERATION : DETECTION_SHOW_OPERATION, { pathParams: { id } });
  const decoded = decodeDetection(body, detailSchema);
  const detail = Object.fromEntries(fields.filter((field) => Object.hasOwn(decoded, field))
    .map((field) => [field, decoded[field as keyof typeof decoded]]));
  const description = detail.description;
  const shortened = !full && typeof description === "string" ? shorten(description, DETECTION_TRUNCATE_AT) : undefined;
  const truncated = shortened !== undefined;
  const summary = embeddedNoteSummary(body);
  const profile = session.profile.name;
  const help = [
    ...(truncated ? [`Run \`${showCommand(session, flags, id)} --full\` for the complete text`] : []),
    // RUX-04 serves detection notes on cloud profiles, so the embedded
    // summary points at the note list leaf on both generations.
    ...(summary !== undefined ? [`Run \`${noteListCommand(session, flags, id)}\` for the full notes`] : []),
  ];
  return { failed: false, output: {
    profile,
    ...detail,
    ...(truncated ? {
      description: shortened,
    } : {}),
    ...(summary !== undefined ? { note_summary: summary } : {}),
    ...(help.length > 0 ? { help } : {}),
  } };
}
