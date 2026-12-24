import { closeSync, existsSync, openSync, unlinkSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { AxiError } from "axi-sdk-js";
import { envBoolean, profileAccess, READ_ONLY_ENV, type LoadedConfig, type SelectedProfile } from "./profiles.js";
import type { SecretRedactor } from "./redact.js";
import { configMoved, privateFiles, toolDirectory } from "./private-file.js";
import { createMutationSender, mutationNotSent, mutationAccepted, mutationHttpStatus, mutationRefusal,
  type MultipartFile, type MutationAuthorization, type MutationMethod, type MutationResponse, type RawTransport } from "./session.js";

// WRITE-00 mutation coordinator shared by named mutation families. The gate
// order follows az-axi's write gates as the reference: forced read-only,
// the profile's optional restrictions, dry run, --execute, --confirm,
// --if-match, a durable write log and an approval hook.

// Forced read-only beats every profile, mirroring AZ_AXI_READ_ONLY.
export { READ_ONLY_ENV } from "./profiles.js";
export const WRITE_LOG_ENV = "VECTRA_AXI_WRITE_LOG";

export function readOnlyForced(env: NodeJS.ProcessEnv = process.env): boolean {
  return envBoolean(READ_ONLY_ENV, env);
}

export function refuseReadOnlyPassthrough(method: MutationMethod, profile?: Pick<SelectedProfile, "writes" | "showSecrets" | "source">): void {
  if (readOnlyForced()) {
    throw new AxiError(`blocked: VECTRA_AXI_READ_ONLY refuses api ${method.toLowerCase()}`, "READ_ONLY", [
      "No credential was used and no request was sent",
      "Unset VECTRA_AXI_READ_ONLY or set it to 0 or false to send raw API writes",
    ]);
  }
  if (profile && !profileAccess(profile).rawWrites) {
    throw new AxiError(`blocked: writes.allowWrites is false and refuses api ${method.toLowerCase()}`, "WRITES_DISABLED", [
      "No credential was used and no request was sent",
      "Remove writes.allowWrites or set it to true in the profile to send raw API writes",
    ]);
  }
}

// Decided from one recorded fact: the request was never handed to the network.
function notSent(error: unknown): unknown {
  if (!(error instanceof AxiError)) return error;
  const said = error.suggestions.some((hint) => /not sent|no request was sent/i.test(hint));
  return said ? error : new AxiError(error.message, error.code, [...error.suggestions, "The write was not sent and nothing was changed"]);
}

export async function sendPassthroughWrite(args: {
  profile: SelectedProfile;
  configPath: LoadedConfig["path"];
  redactor: SecretRedactor;
  transport: RawTransport;
  method: MutationMethod;
  url: string;
  body?: string;
}): Promise<MutationResponse> {
  refuseReadOnlyPassthrough(args.method, args.profile);
  const sender = createMutationSender(args);
  const authorization = Object.freeze({ nonce: randomUUID(), method: args.method, url: args.url });
  authorizations.set(authorization, sender);
  try {
    return await sender.send(authorization, args.body === undefined ? {} : { body: args.body });
  } catch (error) {
    if (mutationNotSent(error)) throw notSent(error);
    if (mutationHttpStatus(error) > 0) throw error;
    throw new AxiError(`Vectra api ${args.method.toLowerCase()} outcome is unknown`, "OUTCOME_UNKNOWN", [
      "The request may or may not have been applied; read back the target before sending it again",
      ...(error instanceof AxiError ? error.suggestions : []),
    ]);
  }
}

// Executed mutations are recorded here: VECTRA_AXI_WRITE_LOG when set,
// otherwise the platform state directory. A blank override falls back.
export function resolveWriteLogPath(env: NodeJS.ProcessEnv = process.env): string {
  const override = env[WRITE_LOG_ENV]?.trim();
  const path = join(toolDirectory("state", env), "writes.log");
  const legacy = join(homedir(), ".vectra-axi", "writes.log");
  if (override && resolve(override) === legacy || !override && !existsSync(path) && existsSync(legacy)) throw configMoved(legacy, path);
  return override || path;
}

export type MutationEffect = "write" | "disruptive";

// The error line for a failed send: a 401 or 403 says the vendor refused it
// and nothing changed, with its redacted reason. Other statuses keep the label.
export function rejection(result: { status: number; refusal?: string }, label: string): string {
  return result.refusal ?? `${label} rejected with status ${result.status}`;
}

// A named mutation bound by its domain caller. The operation must fall
// inside the profile's configured scope. Exact target confirmation is required
// for disruptive effects or when the domain caller sets requiresConfirmation.
export type MutationDefinition = {
  operation: string;
  method: MutationMethod;
  path: string;
  effect: MutationEffect;
  target: string;
  requiresConfirmation?: boolean;
  payload?: unknown;
  multipart?: MultipartFile;
};

export type MutationPreview = {
  operation: string;
  method: MutationMethod;
  url: string;
  effect: MutationEffect;
  target: string;
  noop: boolean;
  currentState: string | null;
  proposedChange: string | null;
};

export type MutationApproval = (preview: MutationPreview) => boolean | Promise<boolean>;

export type MutationExecuteOptions = {
  execute?: boolean;
  dryRun?: boolean;
  confirm?: string;
  ifMatch?: string;
  approval?: MutationApproval;
  readState: () => unknown | Promise<unknown>;
  isNoop?: (current: unknown) => boolean;
  intentId?: string;
};

export type MutationResult =
  | { kind: "dry-run"; preview: MutationPreview }
  | { kind: "noop"; preview: MutationPreview }
  | { kind: "success"; preview: MutationPreview; auditId: string; status: number; response: unknown }
  | { kind: "failed"; preview: MutationPreview; auditId: string; status: number; refusal?: string }
  | { kind: "unknown"; preview: MutationPreview; auditId: string; httpStatus: number; guidance: string };

// The immutable original scope: copied from the configured profile when the
// coordinator is created. Read flags and later raw-read access never widen it
// because nothing after creation feeds it. Absent operations allow every one.
export type WriteScope = Readonly<{
  name: string;
  origin: string;
  apiVersion: string;
  allowWrites: boolean;
  operations?: readonly string[];
}>;

export type MutationCoordinator = {
  readonly scope: WriteScope;
  preview(definition: MutationDefinition, current?: unknown, isNoop?: (current: unknown) => boolean): MutationPreview;
  // Refuses before a command reads the state its write depends on: when
  // writes are closed, or no candidate operation is in the write scope.
  gate(candidates: readonly Pick<MutationDefinition, "operation" | "method">[]): void;
  execute(definition: MutationDefinition, options: MutationExecuteOptions): Promise<MutationResult>;
};

type AuditRecord = {
  kind: "intent" | "outcome";
  id: string;
  intentKey: string;
  time: string;
  profile: string;
  operation: string;
  method: MutationMethod;
  url: string;
  target: string;
  effect: MutationEffect;
  ifMatch?: string;
  httpStatus?: number;
  outcome?: string;
  file?: { name: string; size: number; sha256: string };
};

const authorizations = new WeakMap<MutationAuthorization, object>();

export function consumeMutationAuthorization(authorization: MutationAuthorization, sender: object): boolean {
  if (authorizations.get(authorization) !== sender) return false;
  authorizations.delete(authorization);
  return true;
}

function serialize(value: unknown): string | undefined {
  try {
    const serialized = JSON.stringify(value);
    if (value !== undefined && serialized === undefined) throw new Error("Not JSON");
    return serialized;
  } catch {
    throw new AxiError("Mutation state or payload is not serializable", "VALIDATION_ERROR", [
      "Provide JSON-serializable current state and payload",
    ]);
  }
}

export function createMutationCoordinator(args: {
  profile: SelectedProfile;
  configPath: LoadedConfig["path"];
  redactor: SecretRedactor;
  transport: RawTransport;
  clock?: () => number;
  auditPath?: string;
}): MutationCoordinator {
  const { profile, configPath, redactor, transport } = args;
  const clock = args.clock ?? Date.now;
  const auditPath = args.auditPath ?? resolveWriteLogPath();
  const access = profileAccess(profile);
  const scope: WriteScope = Object.freeze({
    name: profile.name,
    origin: profile.origin,
    apiVersion: profile.apiVersion,
    allowWrites: access.writes,
    ...(access.operations ? { operations: access.operations } : {}),
  });
  const exposedScope = Object.freeze({ ...scope });
  const closedReason: [string, string] = access.hosted && profile.source === "env-profile"
    ? ["a hosted run refuses writes from an environment profile", "Hosted writes need a profile file with writes.allowWrites true and writes.operations"]
    : profile.writes?.allowWrites === false ? ["writes.allowWrites is false", access.hosted
      ? "Set writes.allowWrites true and list the operation in writes.operations" : "Remove writes.allowWrites or set it to true in the profile to allow writes"]
    : access.operations?.length === 0 && profile.writes?.operations ? ["writes.operations is empty", access.hosted ? "Add the operation to writes.operations"
      : "Add the operation to writes.operations, or remove the list to allow every write"]
    : ["a hosted run needs writes.allowWrites true and writes.operations", "Set writes.allowWrites true and list the operation in writes.operations"];
  const sender = createMutationSender({ profile, configPath, redactor, transport });

  // Once a command has read state, a later refusal can promise only that no write was sent.
  let readFirst = false;
  const unsent = (): string => readFirst ? "No write request was sent" : "No credential was used and no request was sent";

  function enforceWriteGates(definition: Pick<MutationDefinition, "operation" | "method">): void {
    const refuse = (reason: string, hint: string): never => {
      throw new AxiError(`blocked: ${reason} for profile '${scope.name}' (${definition.method} ${definition.operation})`,
        "WRITES_DISABLED", [unsent(), hint]);
    };
    // Gate 1: forced read-only overrides every profile, then the profile's own restrictions.
    if (access.forcedReadOnly || readOnlyForced()) refuse("VECTRA_AXI_READ_ONLY refuses writes", "Unset VECTRA_AXI_READ_ONLY or set it to 0 or false to allow writes");
    if (!scope.allowWrites) refuse(...closedReason);
    // Gate 2: an operations list keeps exactly its operations.
    if (scope.operations && !scope.operations.includes(definition.operation)) {
      throw new AxiError(
        `blocked: operation '${definition.operation}' is outside the write scope of profile '${scope.name}' (${definition.method} request)`,
        "OPERATION_NOT_WRITABLE",
        [unsent(),
          access.hosted ? `Add "${definition.operation}" to writes.operations`
            : `Add "${definition.operation}" to writes.operations, or remove the list to allow every write the API credential may make`],
      );
    }
  }

  function boundMutationUrl(definition: MutationDefinition): string {
    if (!definition.operation.trim()) {
      throw new AxiError("Mutation operation must be a non-empty name", "VALIDATION_ERROR", [
        "Name the fixture operation the coordinator should authorize",
      ]);
    }
    if (!definition.target.trim()) {
      throw new AxiError("Mutation target must be a non-empty name", "VALIDATION_ERROR", [
        "Name the exact target this mutation would change",
      ]);
    }
    const prefix = `/api/v${scope.apiVersion}/`;
    // RUX v3.4 documents trailing-slash item routes; that single slash is
    // part of the bound route, not traversal, so it is set aside for the
    // segment check while the authorized URL keeps the documented form.
    const route = definition.path.length > 1 && definition.path.endsWith("/")
      ? definition.path.slice(0, -1)
      : definition.path;
    const segments = route.split("/");
    if (!route.startsWith(prefix) || segments[0] !== ""
      || segments.slice(1).some((segment) => !segment || segment === "." || segment === "..")
      || /[\s\x00-\x1f\x7f\\?#]/.test(definition.path)) {
      throw new AxiError("Refusing mutation path outside the bound operation scope", "VALIDATION_ERROR", [
        `Mutation paths must stay under ${prefix} without traversal, query strings or fragments`,
      ]);
    }
    return `${scope.origin}${definition.path}`;
  }

  function preview(definition: MutationDefinition, current?: unknown, isNoop?: (current: unknown) => boolean): MutationPreview {
    enforceWriteGates(definition);
    const url = boundMutationUrl(definition);
    return Object.freeze({
      operation: definition.operation,
      method: definition.method,
      url,
      effect: definition.effect,
      target: definition.target,
      noop: current === undefined || isNoop === undefined ? false : isNoop(current),
      currentState: current === undefined ? null : redactor.text(serialize(current)!),
      proposedChange: definition.multipart !== undefined
        ? redactor.text(serialize({ name: definition.multipart.name, size: definition.multipart.size, sha256: definition.multipart.sha256 })!)
        : definition.payload === undefined ? null : redactor.text(serialize(definition.payload)!),
    });
  }

  // Metadata only: never payloads, headers, secrets or note bodies.
  function recordAudit(record: Omit<AuditRecord, "time">): void {
    const safe = redactor.finish(redactor.value({ ...record, time: new Date(clock()).toISOString() })).value as AuditRecord;
    const line = JSON.stringify({ ...safe, intentKey: record.intentKey });
    try {
      const directory = dirname(auditPath);
      const files = privateFiles();
      files.directory(directory);
      const lockPath = `${auditPath}.lock`;
      const lock = openSync(lockPath, "wx", 0o600);
      try {
        files.protect(lockPath);
        const contents = existsSync(auditPath) ? files.read(auditPath, true) : "";
        if (record.kind === "intent") {
          if (contents && !contents.endsWith("\n")) throw new Error("Incomplete mutation journal");
          const records = contents.split("\n").filter(Boolean)
            .map((entry) => JSON.parse(entry) as AuditRecord);
          if (records.some((entry) => !entry || !["intent", "outcome"].includes(entry.kind)
            || typeof entry.intentKey !== "string" || !/^[a-f0-9]{64}$/.test(entry.intentKey))) {
            throw new Error("Invalid mutation journal");
          }
          if (records.some((entry) => entry.kind === "intent" && entry.intentKey === record.intentKey)) {
            throw new AxiError(`blocked: intent '${record.id}' was already reserved`, "ALREADY_EXECUTED", [
              `Intent '${record.id}' requires manual reconciliation; read back its target and never resend it`,
            ]);
          }
        }
        files.write(auditPath, `${contents}${line}\n`);
      } finally {
        closeSync(lock);
        unlinkSync(lockPath);
      }
    } catch (error) {
      if (error instanceof AxiError && (error.code === "ALREADY_EXECUTED" || record.kind === "intent" && error.code === "CONFIG_INSECURE")) throw error;
      if (record.kind === "intent") {
        throw new AxiError(`Mutation intent '${record.id}' could not be recorded`, "INTENT_NOT_RECORDED", [
          "The mutation was not sent",
          `Check the audit path ${auditPath}; a remaining lock requires manual reconciliation before removal`,
        ]);
      }
      throw new AxiError(`Mutation outcome '${record.id}' could not be recorded`, "OUTCOME_NOT_RECORDED", [
        "The mutation may have been applied; read back the target before doing anything else",
        `Check the audit path ${auditPath}`,
        ...(error instanceof AxiError ? error.suggestions : []),
      ]);
    }
  }

  function metadata(definition: MutationDefinition, seen: MutationPreview, id: string, ifMatch: string | undefined): Omit<AuditRecord, "kind" | "time"> {
    return {
      id,
      intentKey: createHash("sha256").update(id).digest("hex"),
      profile: scope.name,
      operation: definition.operation,
      method: definition.method,
      url: seen.url,
      target: definition.target,
      effect: definition.effect,
      ...(definition.multipart === undefined ? {} : { file: { name: definition.multipart.name,
        size: definition.multipart.size, sha256: definition.multipart.sha256 } }),
      ...(ifMatch !== undefined ? { ifMatch } : {}),
    };
  }

  async function execute(definition: MutationDefinition, options: MutationExecuteOptions): Promise<MutationResult> {
    if (definition.multipart !== undefined && definition.payload !== undefined) {
      throw new AxiError("Choose JSON or multipart, never both", "VALIDATION_ERROR");
    }
    const body = serialize(definition.payload);
    definition = { ...definition, ...(body === undefined ? {} : { payload: JSON.parse(body) as unknown }),
      ...(definition.multipart === undefined ? {} : { multipart: { ...definition.multipart } }) };
    options = { ...options };
    if (options.execute === true && options.dryRun === true) {
      throw new AxiError("--dry-run cannot be combined with --execute", "VALIDATION_ERROR", [
        "Omit --execute to preview the mutation without sending it",
      ]);
    }
    enforceWriteGates(definition);
    readFirst = true;
    const seen = preview(definition, await options.readState(), options.isNoop);
    // Gate 4: without --execute the caller runs the dry run instead.
    if (options.execute !== true) return { kind: "dry-run", preview: seen };
    // Verified already-desired state is a no-op: nothing is sent.
    if (seen.noop) return { kind: "noop", preview: seen };
    if (definition.effect === "disruptive" || definition.requiresConfirmation === true) {
      if (options.confirm === undefined) {
        throw new AxiError(
          `blocked: ${definition.method} needs --confirm '${definition.target}' (profile '${scope.name}')`,
          "CONFIRM_REQUIRED",
          [`Re-run with --confirm '${definition.target}'`],
        );
      }
      if (options.confirm !== definition.target) {
        throw new AxiError(
          `blocked: --confirm '${options.confirm}' does not match target '${definition.target}' (profile '${scope.name}')`,
          "CONFIRM_MISMATCH",
          [`Re-run with --confirm '${definition.target}'`],
        );
      }
    }
    // Gate 6: the approval hook reviews the previewed action.
    if (options.approval !== undefined && !(await options.approval(seen))) {
      throw new AxiError(`blocked: mutation ${definition.operation} was not approved (profile '${scope.name}')`,
        "APPROVAL_DENIED", ["Approve the reviewed preview before executing"]);
    }
    const id = options.intentId ?? randomUUID();
    // A re-read alone is not atomic protection; conditional writes travel as
    // If-Match only where the endpoint supports them (WRITE-N evidence).
    const meta = metadata(definition, seen, id, options.ifMatch);
    // Failure to record intent blocks the send.
    recordAudit({ ...meta, kind: "intent" });
    // Re-read before the single send; a failed re-read aborts without sending.
    let fresh: unknown;
    try {
      fresh = await options.readState();
    } catch (error) {
      recordAudit({ ...meta, kind: "outcome", httpStatus: 0, outcome: "NOT_SENT" });
      throw error;
    }
    if (options.isNoop?.(fresh) === true) {
      recordAudit({ ...meta, kind: "outcome", httpStatus: 0, outcome: "NOT_SENT" });
      return { kind: "noop", preview: seen };
    }
    const authorization = Object.freeze({ nonce: randomUUID(), method: definition.method, url: seen.url });
    authorizations.set(authorization, sender);
    let sent: MutationResponse;
    try {
      sent = await sender.send(authorization, {
        ...(body !== undefined ? { body } : {}),
        ...(definition.multipart !== undefined ? { multipart: definition.multipart } : {}),
        ...(options.ifMatch !== undefined ? { ifMatch: options.ifMatch } : {}),
      });
    } catch (error) {
      if (mutationNotSent(error)) {
        recordAudit({ ...meta, kind: "outcome", httpStatus: 0, outcome: "NOT_SENT" });
        throw notSent(error);
      }
      const httpStatus = mutationHttpStatus(error);
      // A response means the server decided: accepted bodies report SUCCESS,
      // other statuses report FAILED. No response is ambiguous and is never
      // replayed; the audit ID plus read-back guidance replaces the retry.
      if (httpStatus > 0 && mutationAccepted(error)) {
        recordAudit({ ...meta, kind: "outcome", httpStatus, outcome: "SUCCESS" });
        redactor.acceptedMutationDiagnostics.push({
          operation: definition.operation, target: definition.target, audit: id,
          code: error instanceof AxiError ? error.code : "RESPONSE_INVALID",
          ...redactor.responseDiagnostics.forError(error),
          help: ["The server accepted the mutation; read back the target without replaying the write"],
        });
        return { kind: "success", preview: seen, auditId: id, status: httpStatus, response: {} };
      }
      if (httpStatus > 0) {
        recordAudit({ ...meta, kind: "outcome", httpStatus, outcome: "FAILED" });
        const refusal = mutationRefusal(error);
        return { kind: "failed", preview: seen, auditId: id, status: httpStatus, ...(refusal ? { refusal } : {}) };
      }
      recordAudit({ ...meta, kind: "outcome", httpStatus: 0, outcome: "OUTCOME_UNKNOWN" });
      return {
        kind: "unknown",
        preview: seen,
        auditId: id,
        httpStatus: 0,
        guidance: `Mutation ${definition.operation} may or may not have been applied (audit ${id}); read back target '${definition.target}' before doing anything else; never replay this intent`,
      };
    }
    recordAudit({ ...meta, kind: "outcome", httpStatus: sent.status, outcome: "SUCCESS" });
    return { kind: "success", preview: seen, auditId: id, status: sent.status, response: sent.body };
  }

  function gate(candidates: readonly Pick<MutationDefinition, "operation" | "method">[]): void {
    const allowed = candidates.find((candidate) => !scope.operations || scope.operations.includes(candidate.operation));
    enforceWriteGates(allowed ?? candidates[0]!);
    readFirst = true;
  }

  return { scope: exposedScope, preview, gate, execute };
}
