import { AxiError } from "axi-sdk-js";
import { DEFAULT_COLLECTION_LIMIT } from "./collections.js";
import { runCheckpointFeed, type LeafResult } from "./event-feed.js";
import type { Session } from "./session.js";

// RUX-03 (part b): RUX v3.4 entity-scoring checkpoint events on the CORE-01
// session. The feed (paging:checkpoint) runs on the shared checkpoint-feed
// runner from part a, so it follows returned checkpoints, never a computed
// next ID, and reports remaining_count as returned, never as a stable
// total. The type selector
// is required (host or account) and travels as the wire `type` key;
// omitting it fails before any credential or HTTP work instead of letting
// the server answer 400. Scores pass through untouched: no urgency,
// importance or score conversion happens here. Denial is a thrown error,
// never an empty result. Generation gating comes from the session: the
// operation is inventoried for RUX only, so an on-prem profile fails with
// OPERATION_UNKNOWN before any credential or HTTP work. Audit events stay
// the separate RUX-03 part c.

export const ENTITY_SCORING_LIST_OPERATION = "rux.entity.scoring.list";

export const ENTITY_SCORING_TYPES = ["host", "account"] as const;
export type EntityScoringType = (typeof ENTITY_SCORING_TYPES)[number];

export type { LeafResult };

function invalid(message: string, ...suggestions: string[]): never {
  throw new AxiError(message, "VALIDATION_ERROR", suggestions);
}

// Require --type before profile selection so the request never reaches the
// server without the selector the v3.4 route mandates. Values pass through
// verbatim; only the two recorded kinds are accepted.
export function entityScoringType(flags: ReadonlyMap<string, string | boolean>): EntityScoringType {
  const raw = flags.get("type");
  if (raw === undefined) {
    invalid("entity scoring list requires --type <host|account>",
      "The v3.4 entity-scoring route mandates the type selector; omitting it returns HTTP 400",
      "Example: vectra-axi entity scoring list --profile <name> --type host");
  }
  if (typeof raw !== "string" || !(ENTITY_SCORING_TYPES as readonly string[]).includes(raw)) {
    invalid(`--type must be one of: ${ENTITY_SCORING_TYPES.join(", ")}`,
      "Example: vectra-axi entity scoring list --profile <name> --type host");
  }
  return raw as EntityScoringType;
}

export function entityScoringLimit(flags: ReadonlyMap<string, string | boolean>): number {
  const raw = flags.get("limit");
  if (raw === undefined) return DEFAULT_COLLECTION_LIMIT;
  if (typeof raw !== "string" || !/^\d+$/.test(raw) || Number(raw) < 1) {
    invalid("--limit must be a positive integer row limit", "Example: --limit 20");
  }
  return Number(raw);
}

function nonemptyFlag(flags: ReadonlyMap<string, string | boolean>, name: string, wire: string): string | undefined {
  const raw = flags.get(name);
  if (raw === undefined) return undefined;
  if (typeof raw !== "string" || !raw.trim()) {
    invalid(`--${name} requires a non-empty value`, `Example: --${name} <value> (sent as ${wire})`);
  }
  return raw;
}

// Validates event flags and maps them to server-side query keys. Timestamp
// bounds pass through for the server to apply inclusively; the CLI performs
// no client-side boundary filtering, so boundary rows arrive as returned.
// The CLI --limit is an output window only and is never sent as the upstream
// batch limit, so a limit inside an upstream batch exercises the mid-batch
// cursor path.
export function entityScoringQuery(flags: ReadonlyMap<string, string | boolean>): Record<string, string> {
  const query: Record<string, string> = { type: entityScoringType(flags) };
  const from = nonemptyFlag(flags, "from", "from");
  if (from !== undefined) {
    if (!/^-?\d+$/.test(from) || !Number.isSafeInteger(Number(from))) {
      invalid("--from must be an integer checkpoint", "Example: --from 2");
    }
    query.from = String(Number(from));
  }
  for (const [flag, wire] of [["event-timestamp-gte", "event_timestamp_gte"],
    ["event-timestamp-lte", "event_timestamp_lte"]] as const) {
    const value = nonemptyFlag(flags, flag, wire);
    if (value !== undefined) query[wire] = value;
  }
  return query;
}

// Validates event flags without a session, so cli.ts rejects bad input
// before configuration or profile selection. The runner calls it again
// first, keeping one validation path for both entry points.
export function entityScoringFlags(flags: ReadonlyMap<string, string | boolean>): void {
  entityScoringQuery(flags);
  entityScoringLimit(flags);
  const rawCursor = flags.get("cursor");
  if (rawCursor !== undefined && typeof rawCursor !== "string") {
    invalid("--cursor requires the opaque cursor value from a capped read",
      "Pass --cursor <cursor> with the original filters to resume the pending window");
  }
  if (typeof rawCursor === "string" && flags.has("from")) {
    invalid("entity scoring list cannot combine --from with --cursor",
      "The cursor already binds the checkpoint; resume with the original filters and no --from");
  }
}

export async function runEntityScoringList(
  session: Session, flags: ReadonlyMap<string, string | boolean>, options?: { signal?: AbortSignal },
): Promise<LeafResult> {
  return runCheckpointFeed(session, flags, {
    operation: ENTITY_SCORING_LIST_OPERATION,
    noun: "entity scoring event",
    leaf: "entity scoring list",
    echoFlags: ["type", "event-timestamp-gte", "event-timestamp-lte", "limit"],
    validate: entityScoringFlags,
    limit: entityScoringLimit,
    query: entityScoringQuery,
  }, options);
}
