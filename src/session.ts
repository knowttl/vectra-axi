import { request as nodeRequest } from "node:https";
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { basename } from "node:path";
import { AxiError } from "axi-sdk-js";
import { authFailure, resolveToken, tlsOptions } from "./auth.js";
import { inventory } from "./catalogue.js";
import type { CapabilityOperation } from "./inventory/schema.js";
import { oauthCredentials, tokenRoute, type OAuthCredential, type TokenTransport } from "./oauth.js";
import { profileAccess, type LoadedConfig, type SelectedProfile } from "./profiles.js";
import type { SecretRedactor } from "./redact.js";
import { cut, redactExportSettings, SHOW_SECRETS_HINT } from "./redact.js";
import { consumeMutationAuthorization } from "./writes.js";

// Single HTTP seam for the session. Tests inject a fake; production uses nodeTransport.
// Responses arrive as bounded text; the session core validates JSON and policy.
export type RawTransport = (request: {
  method: "GET" | MutationMethod;
  url: string;
  headers: Record<string, string>;
  body?: string;
  tls: ReturnType<typeof tlsOptions>;
  signal?: AbortSignal;
}) => Promise<{ status: number; location?: string; retryAfter?: string; contentType?: string; bodyText: string }>;

export type SessionRequestOptions = {
  signal?: AbortSignal;
  pathParams?: Readonly<Record<string, string | number>>;
  query?: Readonly<Record<string, string | number | boolean>>;
  // Write previews keep hiding secrets whatever showSecrets says.
  hideSecrets?: boolean;
};

// `next` is the vendor's own continuation link, which hiding a value in the body must not change.
export type SessionResponse = { status: number; body: unknown; bodyDigest?: string; next?: string };

// Compare full settings documents without exposing secrets removed from read output.
export function resourceDigest(value: unknown): string {
  const ordered = (item: unknown): unknown => {
    if (Array.isArray(item)) return item.map(ordered);
    if (item && typeof item === "object") return Object.fromEntries(
      Object.entries(item).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, child]) => [key, ordered(child)]),
    );
    return item;
  };
  return createHash("sha256").update(JSON.stringify(ordered(value))).digest("hex");
}

// The only authenticated interface command handlers receive. No transport,
// fetch handle or credential material is exposed on this object.
export type Session = {
  // READ-07 exposes the optional declared appliance release on the snapshot
  // so release-gated leaves (health events need 9.4) can refuse before HTTP.
  // Absent means undeclared: the read proceeds and the server decides.
  readonly profile: Pick<SelectedProfile, "name" | "kind" | "origin" | "apiVersion">
    // RUX-01: cloud profiles carry no appliance release, so the snapshot
    // keeps it structurally optional instead of Pick-ing a QUX-only key.
    & { applianceRelease?: string };
  request(operation: string, options?: SessionRequestOptions): Promise<SessionResponse>;
  diagnosticsForError(error: unknown): Record<string, unknown>;
  resolveContinuation(operation: string, next: string, options?: Pick<SessionRequestOptions, "pathParams">): string;
  requestPath(url: string, signal?: AbortSignal): Promise<SessionResponse>;
  redactText(text: string): string;
  readonly showSecrets: boolean;
  readonly legacySecrets: boolean;
};

const MAX_REDIRECTS = 3;
const REQUEST_TIMEOUT_MS = 30_000;
export const RESPONSE_BODY_LIMIT_BYTES = 8 * 1024 * 1024;
export const MULTIPART_FILE_LIMIT_BYTES = 5_000_000;
export type MultipartFile = { filePath: string; name: string; size: number; sha256: string };

function readUpload(filePath: string): Buffer {
  if (!filePath || filePath === "-") throw new AxiError("Upload requires a file path, never stdin", "VALIDATION_ERROR");
  let fd: number | undefined;
  try {
    fd = openSync(filePath, constants.O_RDONLY | constants.O_NONBLOCK);
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > MULTIPART_FILE_LIMIT_BYTES) {
      throw new AxiError("Upload must be a regular file of at most 5000000 bytes", "VALIDATION_ERROR");
    }
    // Read at most cap + 1 even if a file grows after stat.
    const buffer = Buffer.alloc(MULTIPART_FILE_LIMIT_BYTES + 1);
    let size = 0;
    while (size < buffer.length) {
      const read = readSync(fd, buffer, size, buffer.length - size, null);
      if (read === 0) break;
      size += read;
    }
    if (size > MULTIPART_FILE_LIMIT_BYTES) throw new AxiError("Upload exceeds 5000000 bytes", "VALIDATION_ERROR");
    return buffer.subarray(0, size);
  } catch (error) {
    if (error instanceof AxiError) throw error;
    throw new AxiError("Cannot read upload file", "VALIDATION_ERROR", ["Provide a readable regular file path"]);
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

export function describeMultipartFile(filePath: string): MultipartFile {
  const data = readUpload(filePath);
  const name = basename(filePath);
  if (/[\x00-\x1f\x7f"\\]/.test(name)) throw new AxiError("Invalid upload filename", "VALIDATION_ERROR");
  return { filePath, name, size: data.length, sha256: createHash("sha256").update(data).digest("hex") };
}

type MutationSendOptions = { body?: string; multipart?: MultipartFile; ifMatch?: string; signal?: AbortSignal };
export const HEALTH_CHECKS = ["cpu", "disk", "network", "memory", "power", "sensors",
  "system", "hostid", "connectivity", "trafficdrop"] as const;

function ensureActive(signal: AbortSignal | undefined): void {
  if (signal?.aborted) {
    throw new AxiError("Vectra request was cancelled", "REQUEST_CANCELLED", ["Reissue the read when ready"]);
  }
}

function versionPrefix(profile: Pick<SelectedProfile, "apiVersion">): string {
  return `/api/v${profile.apiVersion}/`;
}

// One path owns operation authorization: known read operations for the
// profile's generation only. The credential-exchange route is blocked here;
// the session drives it internally.
function generationLabel(profile: SelectedProfile): string {
  return profile.kind === "rux" ? "RUX v3.4" : "QUX v2.5";
}

function authorizeOperation(profile: SelectedProfile, operation: string): CapabilityOperation {
  const record = inventory.operations.find((candidate) => candidate.id === operation);
  if (!record || record.deployment !== profile.kind) {
    throw new AxiError(`Unknown Vectra operation: ${operation}`, "OPERATION_UNKNOWN", profile.kind === "rux" ? [
      "Use a known RUX v3.4 operation from the capability inventory; QUX operations need an on-prem profile",
    ] : [
      "Use a known QUX v2.5 operation from the capability inventory; RUX operations need a cloud profile",
    ]);
  }
  if (record.effect !== "read" || record.method !== "GET") {
    throw new AxiError(`Refusing non-read Vectra operation: ${operation}`, "OPERATION_BLOCKED", [
      "The session sends reviewed read operations and the named credential exchange only",
      "Credential-export and write operations are never available through this session",
    ]);
  }
  return record;
}

function cleanParam(name: string, value: string | number): string {
  const text = String(value);
  if (!text || /[\s\x00-\x1f\x7f/]/.test(text) || text === "." || text === "..") {
    throw new AxiError(`Invalid path parameter: ${name}`, "VALIDATION_ERROR", [
      "Path parameters must be non-empty without slashes, whitespace or dot segments",
    ]);
  }
  return encodeURIComponent(text);
}

export function fieldSelection(record: CapabilityOperation, raw: string, source: string): readonly string[] {
  const fields = raw.split(",").map((field) => field.trim()).filter(Boolean);
  const unknown = record.fields.includes("*") ? [] : fields.filter((field) => !record.fields.includes(field));
  if (fields.length === 0 || unknown.length > 0) {
    throw new AxiError(`Unknown ${source} value: ${unknown.join(", ") || "(empty)"}`, "VALIDATION_ERROR", [
      `Operation ${record.id} supports fields: ${record.fields.join(", ")}`,
    ]);
  }
  return [...new Set(fields)];
}

// URL construction validates the template binding, then re-checks the built
// destination before any credential is resolved or attached.
function buildOperationUrl(
  profile: SelectedProfile, record: CapabilityOperation, options?: SessionRequestOptions,
): string {
  const params = options?.pathParams ?? {};
  const path = record.path.replace(/\{([A-Za-z0-9_]+)\}/g, (match, name: string) => {
    if (!Object.hasOwn(params, name)) {
      throw new AxiError(`Missing path parameter: ${name}`, "VALIDATION_ERROR", [
        `Provide ${name} for operation ${record.id}`,
      ]);
    }
    if ((record.id === "qux.health.show" || record.id === "rux.health.show")
      && !(HEALTH_CHECKS as readonly string[]).includes(String(params[name]))) {
      throw new AxiError(`Unsupported health check: ${String(params[name])}`, "VALIDATION_ERROR", [
        `Supported checks: ${HEALTH_CHECKS.join(", ")}`,
      ]);
    }
    return cleanParam(name, params[name]!);
  });
  for (const name of Object.keys(params)) {
    if (!record.path.includes(`{${name}}`)) {
      throw new AxiError(`Unexpected path parameter: ${name}`, "VALIDATION_ERROR", [
        `Operation ${record.id} accepts path parameters only for its declared route template`,
      ]);
    }
  }
  const url = new URL(path, profile.origin);
  const query = options?.query ?? {};
  for (const [key, value] of Object.entries(query)) {
    if (!record.query.includes(key)) {
      throw new AxiError(`Unsupported query parameter: ${key}`, "VALIDATION_ERROR", [
        `Operation ${record.id} supports: ${record.query.join(", ") || "no query parameters"}`,
      ]);
    }
    if (value === null || value === undefined || typeof value === "object") {
      throw new AxiError(`Invalid query value for: ${key}`, "VALIDATION_ERROR", [
        "Query values must be scalar strings, numbers or booleans",
      ]);
    }
    url.searchParams.set(key, String(value));
  }
  assertDestination(profile, record, url, path);
  return url.href;
}

// Destination enforcement shared by initial requests, redirects and next links.
// A credentialed request never leaves the profile's HTTPS origin, so a denied
// destination fails before credential resolution and before any HTTP call.
function assertDestination(profile: SelectedProfile, record: CapabilityOperation, url: URL, path: string): void {
  if (url.protocol !== "https:" || url.origin !== profile.origin || url.username || url.password
    || !url.pathname.startsWith(versionPrefix(profile))) {
    throw new AxiError(`Refusing destination outside the profile origin for operation ${record.id}`, "DESTINATION_DENIED", [
      `Destinations must stay under ${profile.origin}${versionPrefix(profile)}; no credential was sent`,
    ]);
  }
  const bound = path.length > 1 && path.endsWith("/") ? path.slice(0, -1) : path;
  const actual = url.pathname.length > 1 && url.pathname.endsWith("/") ? url.pathname.slice(0, -1) : url.pathname;
  if (actual !== bound || [...url.searchParams.keys()].some((key) => !record.query.includes(key))) {
    throw new AxiError(`Refusing destination outside operation ${record.id}`, "DESTINATION_DENIED", [
      "Destinations must retain the operation's bound route and use only its declared query keys; no credential was sent",
    ]);
  }
  for (const [key, value] of url.searchParams) {
    if (key === "fields" || key === "exclude_fields") fieldSelection(record, value, `query ${key}`);
  }
}

function pathRefused(): never {
  throw new AxiError("Refusing an API path with empty, dot, encoded, semicolon or control segments", "DESTINATION_DENIED", [
    "Pass the path once-encoded without //, . or .. segments, semicolons, encoded slashes or control characters; no credential was sent",
  ]);
}

// The one canonical form of a raw path. Every refusal, operation lookup and
// redaction check compares this form, and the request keeps the caller's
// spelling. A path that has no single canonical form is refused.
export function canonicalApiPath(pathname: string): string {
  if (!pathname.startsWith("/") || /[\x00-\x1f\x7f\\]/.test(pathname)) pathRefused();
  const segments = pathname.split("/").slice(1);
  if (segments.length > 1 && segments.at(-1) === "") segments.pop();
  return `/${segments.map((segment) => canonicalSegment(segment)).join("/")}`;
}

function canonicalSegment(segment: string): string {
  let decoded: string;
  try {
    decoded = decodeURIComponent(segment);
  } catch {
    pathRefused();
  }
  if (!decoded || decoded === "." || decoded === ".." || /[/\\;\x00-\x1f\x7f]|%[0-9a-f]{2}/i.test(decoded)) pathRefused();
  return decoded.toLowerCase();
}

// A redirect target is checked as written, before URL resolution can fold
// dot segments or empty segments into another route.
export function assertRawLocation(location: string): void {
  let rest = location.replace(/^[a-z][a-z0-9+.-]*:/i, "");
  if (rest.startsWith("//")) rest = rest.replace(/^\/\/[^/?#]*/, "");
  rest = rest.split(/[?#]/, 1)[0]!;
  if (/[\x00-\x1f\x7f\\]/.test(rest)) pathRefused();
  const segments = rest.split("/");
  if (rest.startsWith("/")) segments.shift();
  if (segments.length > 1 && segments.at(-1) === "") segments.pop();
  if (rest !== "") for (const segment of segments) canonicalSegment(segment);
}

const versionRoot = (route: string): string => route.replace(/^\/api\/v[^/]+(?=\/|$)/, "");

const routesOf = (keep: (operation: CapabilityOperation) => boolean): string[] => [...new Set(inventory.operations
  .filter(keep).map((operation) => versionRoot(canonicalApiPath(operation.path))))];
// The tool's own token exchange: refused on every surface.
const CREDENTIAL_ROUTES = routesOf((operation) => operation.effect === "auth-exchange");
// Routes whose answer is a vendor secret: refused while secrets are hidden.
const VENDOR_SECRET_ROUTES = routesOf((operation) => operation.effect !== "auth-exchange" && operation.disposition === "blocked");
const HARMLESS_ROUTES = inventory.operations
  .filter((operation) => operation.disposition !== "blocked" && operation.effect !== "auth-exchange")
  .map((operation) => versionRoot(canonicalApiPath(operation.path.replace(/\{[^}]+\}/g, "x"))));
const EXPORT_SETTINGS_ROUTES = ["/settings/syslog_config", "/settings/kafka_config"];

const atOrBelow = (route: string, root: string): boolean => route === root || route.startsWith(`${root}/`);

// Each segment is compared without anything after its first dot, comma or
// white space, so a format suffix or stray punctuation cannot reach the same
// view under another name.
function routeOf(pathname: string): string {
  return versionRoot(canonicalApiPath(pathname)).split("/").map((segment) => segment.replace(/[.,\s].*$/, "")).join("/");
}

// Refused on every deployment, with everything below a route that has no
// harmless route under it.
export function sensitiveRoute(pathname: string, showSecrets = false): "credential" | "vendor-secret" | undefined {
  const route = routeOf(pathname);
  const under = (roots: string[]) => roots.some((root) => route === root
    || route.startsWith(`${root}/`) && !HARMLESS_ROUTES.some((harmless) => harmless.startsWith(`${root}/`)));
  return under(CREDENTIAL_ROUTES) ? "credential" : !showSecrets && under(VENDOR_SECRET_ROUTES) ? "vendor-secret" : undefined;
}

export function exportSettingsRoute(pathname: string): boolean {
  const route = routeOf(pathname);
  return EXPORT_SETTINGS_ROUTES.some((root) => atOrBelow(route, root));
}

// Raw path requests stay on the profile's HTTPS origin and version root, and
// never reach the credential-export or token-exchange routes, on the first
// hop and on every redirect.
export function assertRawDestination(
  profile: Pick<SelectedProfile, "kind" | "origin" | "apiVersion">, url: URL, surface: string, showSecrets = false, legacy = false,
): void {
  if (url.protocol !== "https:" || url.origin !== profile.origin || url.username || url.password
    || !canonicalApiPath(url.pathname).startsWith(versionPrefix(profile).toLowerCase())) {
    throw new AxiError(`Refusing API path outside ${versionPrefix(profile)}`, "DESTINATION_DENIED", [
      `${surface} stay under ${profile.origin}${versionPrefix(profile)}; no credential was sent`,
    ]);
  }
  const sensitive = sensitiveRoute(url.pathname, showSecrets);
  if (sensitive && legacy) {
    throw new AxiError("Refusing sensitive Vectra route", "OPERATION_BLOCKED", [
      `Credential, token and secret routes stay blocked on every surface, including ${surface.toLowerCase()}`,
    ]);
  }
  if (sensitive === "credential") {
    throw new AxiError("Refusing the tool's own token route", "OPERATION_BLOCKED", [
      `The credential exchange stays blocked on every surface, including ${surface.toLowerCase()}`, "No credential was sent",
    ]);
  }
  if (sensitive) {
    throw new AxiError("Refusing a route that returns secrets while secrets are hidden", "OPERATION_BLOCKED", [
      "No credential was sent", SHOW_SECRETS_HINT,
    ]);
  }
}

function resolveLink(
  profile: SelectedProfile, record: CapabilityOperation, path: string, current: string, location: string,
): string {
  let url: URL;
  try {
    url = new URL(location, current);
  } catch {
    throw new AxiError(`Invalid redirect destination for operation ${record.id}`, "DESTINATION_DENIED", [
      "The server returned a destination that cannot be parsed as a URL; no credential was sent",
    ]);
  }
  assertDestination(profile, record, url, path);
  return url.href;
}

async function sendRaw(
  profile: SelectedProfile, configPath: LoadedConfig["path"], redactor: SecretRedactor, transport: RawTransport,
  request: { method: "GET" | MutationMethod; url: string; headers: Record<string, string>; body?: string; signal?: AbortSignal },
): ReturnType<RawTransport> {
  const tls = tlsOptions(profile, configPath);
  try {
    ensureActive(request.signal);
    const response = await transport({ ...request, tls });
    ensureActive(request.signal);
    return response;
  } catch (error) {
    ensureActive(request.signal);
    if (error instanceof AxiError && error.code === "BYTE_BUDGET_EXCEEDED") throw error;
    const code = error && typeof error === "object" && "code" in error && typeof error.code === "string"
      ? error.code : undefined;
    throw authFailure({ code })
      ?? new AxiError(`Request to ${profile.origin} could not complete`, "TRANSPORT_FAILED", [
        redactor.text(error instanceof Error ? error.message : String(error)),
        "Check connectivity to the profile origin; no automatic retry was attempted",
      ]);
  }
}

function decodeResourceBody(profile: SelectedProfile, response: Awaited<ReturnType<RawTransport>>, redactor: SecretRedactor): unknown {
  const mapped = authFailure({ status: response.status });
  if (mapped) throw mapped;
  if (response.status !== 200) {
    const failure = new AxiError(`Vectra request returned status ${response.status}`, "REQUEST_FAILED", [
      "The session sends one read per request; bounded read retries live in the collection reader",
    ]);
    recordFailure(failure, { status: response.status, retryAfter: response.retryAfter });
    throw failure;
  }
  redactor.responseDiagnostics.record(response.status, new Headers(response.contentType ? { "content-type": response.contentType } : {}), undefined);
  try {
    const body: unknown = JSON.parse(response.bodyText);
    redactor.responseDiagnostics.record(response.status, new Headers(response.contentType ? { "content-type": response.contentType } : {}), body);
    return body;
  } catch {
    throw new AxiError("Vectra response is not valid JSON", "RESPONSE_INVALID", [
      `Check the ${generationLabel(profile)} API contract using the bounded shape, status and content type; response values are omitted`,
    ]);
  }
}

// Retry-After is delay seconds or an HTTP date; absent or unparseable means
// no server-directed wait. Follows the az-axi convention of clamping the past
// to zero. Delay-seconds form needs no clock, so fake-time tests use it.
export function parseRetryAfter(value: string | undefined, nowMs: number): number | undefined {
  if (value === undefined) return undefined;
  const text = value.trim();
  if (/^\d+$/.test(text)) {
    const waitMs = Number(text) * 1000;
    return Number.isSafeInteger(waitMs) ? waitMs : undefined;
  }
  // The asctime HTTP-date form omits a zone but is defined in GMT.
  const asctimeForm = /^[A-Za-z]{3} [A-Za-z]{3} (?: [1-9]|[12]\d|3[01]) \d{2}:\d{2}:\d{2} \d{4}$/.test(text);
  const at = Date.parse(asctimeForm ? `${text} GMT` : text);
  if (Number.isNaN(at)) return undefined;
  const date = new Date(at);
  const standard = date.toUTCString();
  const [weekday, day, month, year, time] = standard.split(" ");
  const weekdays = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
  const obsolete = `${weekdays[date.getUTCDay()]}, ${day}-${month}-${year!.slice(-2)} ${time} GMT`;
  const asctime = `${weekday!.slice(0, 3)} ${month} ${String(Number(day)).padStart(2, " ")} ${time} ${year}`;
  if (![standard, obsolete, asctime].includes(text)) return undefined;
  return Math.max(0, at - nowMs);
}

// Classifies a thrown read failure without touching its message or code.
// The Retry-After value stays raw: the collection reader parses it against
// its injected clock, so fake time governs waits as well as deadlines.
const failureInfo = new WeakMap<object, { status: number; retryAfter?: string }>();

function recordFailure(error: object, info: { status: number; retryAfter?: string }): void {
  failureInfo.set(error, info);
}

export function failedRead(error: unknown): { status: number; retryAfter?: string } | undefined {
  return typeof error === "object" && error !== null ? failureInfo.get(error) : undefined;
}

// The sole TokenTransport implementation: the named exchange runs over the same
// adapter and destination checks as resource requests, never following redirects.
// The expected destination cross-checks the code route against the inventoried
// generation route, so either side drifting refuses before any credential is sent.
function exchangeTransport(profile: SelectedProfile, transport: RawTransport): TokenTransport {
  const exchange = inventory.operations.find((record) => record.id === `${profile.kind}.oauth.exchange`);
  const route = profile.auth === "oauth" ? tokenRoute(profile) : undefined;
  const expected = exchange && route && exchange.path === route.url
    ? new URL(exchange.path, profile.origin).href : undefined;
  return async (request) => {
    if (request.method !== "POST" || request.url !== expected) {
      throw new AxiError("Refusing unexpected credential-exchange destination", "DESTINATION_DENIED", profile.kind === "rux" ? [
        "The OAuth exchange uses the named unversioned token route only; no credential was sent",
      ] : [
        "The OAuth exchange uses the named versioned token route only; no credential was sent",
      ]);
    }
    ensureActive(request.signal);
    const response = await transport({ method: "POST", url: request.url, headers: request.headers, body: request.body,
      tls: request.tls, ...(request.signal ? { signal: request.signal } : {}) });
    ensureActive(request.signal);
    let body: unknown = {};
    try {
      body = response.bodyText ? JSON.parse(response.bodyText) as unknown : {};
    } catch {
      body = {};
    }
    return { status: response.status, body };
  };
}

// One credential seam for reads, coordinator-authorized mutations and the
// cloud doctor check. All three resolve the same profile credential over the
// same adapter; command handlers never receive it, so credential material
// still cannot reach a caller.
export function credentialProvider(args: {
  profile: SelectedProfile;
  configPath: LoadedConfig["path"];
  redactor: SecretRedactor;
  transport: RawTransport;
}): (signal?: AbortSignal) => Promise<Pick<OAuthCredential, "header">> {
  const { profile, configPath, redactor, transport } = args;
  if (profile.auth === "oauth") {
    return oauthCredentials(profile, configPath, redactor, exchangeTransport(profile, transport));
  }
  return async () => ({ header: resolveToken(profile, redactor) });
}

export function createSession(args: {
  profile: SelectedProfile;
  configPath: LoadedConfig["path"];
  redactor: SecretRedactor;
  transport: RawTransport;
}): Session {
  const { profile, configPath, redactor, transport } = args;
  const { showSecrets, legacySecrets } = profileAccess(profile);
  redactor.showSecrets = showSecrets;
  redactor.legacy = legacySecrets;
  const snapshot = { name: profile.name, kind: profile.kind, origin: profile.origin, apiVersion: profile.apiVersion,
    ...("applianceRelease" in profile && profile.applianceRelease ? { applianceRelease: profile.applianceRelease } : {}) };
  const credentials = credentialProvider({ profile, configPath, redactor, transport });

  async function request(operation: string, options?: SessionRequestOptions): Promise<SessionResponse> {
    const record = authorizeOperation(profile, operation);
    let current = buildOperationUrl(profile, record, options);
    const path = new URL(current).pathname;
    const signal = options?.signal;
    ensureActive(signal);
    let authorization: string;
    try {
      authorization = (await credentials(signal)).header;
    } catch (error) {
      ensureActive(signal);
      throw error;
    }
    for (let hops = 0; ; hops++) {
      ensureActive(signal);
      assertDestination(profile, record, new URL(current), path);
      const response = await sendRaw(profile, configPath, redactor, transport,
        { method: "GET", url: current, headers: { Authorization: authorization, Accept: "application/json" },
          ...(signal ? { signal } : {}) });
      if (response.status < 300 || response.status > 399) {
        const body = decodeResourceBody(profile, response, redactor);
        const preview = options?.hideSecrets === true;
        const next = body && typeof body === "object" && "next" in body ? body.next : undefined;
        const exportSettings = /^qux\.setting\.(syslog|kafka)\.show$/.test(operation);
        return { status: 200, body: exportSettings && (preview || !showSecrets) ? redactExportSettings(body, redactor, !preview)
          : redactor.payload(body, preview ? { hide: true, mark: false } : {}),
          // A legacy run follows the redacted link, as 0.1.15 did, so no printed cursor carries a hidden value.
          ...(typeof next === "string" && linkHoldsOwn(next, redactor) ? { next: REFUSED_LINK } : typeof next === "string" && !legacySecrets ? { next } : {}),
          ...(exportSettings || operation.endsWith(".triage-rule.show") ? { bodyDigest: resourceDigest(body) } : {}) };
      }
      if (!response.location) {
        throw new AxiError(`Vectra redirect for ${record.id} has no destination`, "REQUEST_FAILED", [
          "The redirect response carried no Location header; no credential was forwarded",
        ]);
      }
      if (hops >= MAX_REDIRECTS) {
        throw new AxiError(`Too many redirects for ${record.id}`, "DESTINATION_DENIED", [
          "The session follows at most 3 same-origin redirects; no credential was forwarded further",
        ]);
      }
      assertRedirectClean(response.location, redactor);
      current = resolveLink(profile, record, path, current, response.location);
    }
  }

  // CORE-02 follows collection links through this validator;
  // the session fetches nothing here, so validation alone cannot leak a credential.
  function resolveContinuation(operation: string, next: string, options?: Pick<SessionRequestOptions, "pathParams">): string {
    const record = authorizeOperation(profile, operation);
    const path = new URL(buildOperationUrl(profile, record, options)).pathname;
    let url: URL;
    try {
      url = new URL(next, profile.origin);
    } catch {
      throw new AxiError(`Invalid continuation link for ${record.id}`, "VALIDATION_ERROR", [
        "Continuation links must be absolute HTTPS URLs or server-relative paths",
      ]);
    }
    assertDestination(profile, record, url, path);
    return url.href;
  }

  // Raw path read: any GET under the version root that the credential's role
  // permits. The vendor's answer is passed on, credential-named fields stay
  // redacted and export settings keep their stricter redaction.
  async function requestPath(url: string, signal?: AbortSignal): Promise<SessionResponse> {
    let current = url;
    assertRawDestination(profile, new URL(current), "Raw API reads", showSecrets, legacySecrets);
    ensureActive(signal);
    let authorization: string;
    try {
      authorization = (await credentials(signal)).header;
    } catch (error) {
      ensureActive(signal);
      throw error;
    }
    for (let hops = 0; ; hops++) {
      ensureActive(signal);
      const target = new URL(current);
      assertRawDestination(profile, target, "Raw API reads", showSecrets, legacySecrets);
      const response = await sendRaw(profile, configPath, redactor, transport,
        { method: "GET", url: current, headers: { Authorization: authorization, Accept: "application/json" },
          ...(signal ? { signal } : {}) });
      if (response.status < 300 || response.status > 399) {
        const body = decodeResourceBody(profile, response, redactor);
        return { status: 200, body: exportSettingsRoute(target.pathname) && !showSecrets
          ? redactExportSettings(body, redactor, true) : redactor.credentialFields(redactor.payload(body)) };
      }
      if (!response.location) {
        throw new AxiError("Vectra redirect has no destination", "REQUEST_FAILED", [
          "The redirect response carried no Location header; no credential was forwarded",
        ]);
      }
      if (hops >= MAX_REDIRECTS) {
        throw new AxiError("Too many redirects for the raw API read", "DESTINATION_DENIED", [
          "The session follows at most 3 same-origin redirects; no credential was forwarded further",
        ]);
      }
      assertRedirectClean(response.location, redactor);
      assertRawLocation(response.location);
      try {
        current = new URL(response.location, current).href;
      } catch {
        throw new AxiError("Invalid redirect destination for the raw API read", "DESTINATION_DENIED", [
          "The server returned a destination that cannot be parsed as a URL; no credential was sent",
        ]);
      }
    }
  }

  return { profile: snapshot, request, resolveContinuation, requestPath, redactText: (text) => redactor.text(text), showSecrets, legacySecrets,
    diagnosticsForError: (error) => redactor.responseDiagnostics.forError(error) };
}

// WRITE-00 authorized mutation transport. Reads stay on Session.request;
// a mutation travels only through this sender with a coordinator
// authorization minted after the write gates pass. The sender checks that
// authorization independently: unknown, already-used or retargeted tokens
// are refused before credential resolution and before any HTTP call.
export type MutationMethod = "POST" | "PUT" | "PATCH" | "DELETE";

export type MutationAuthorization = {
  readonly nonce: string;
  readonly method: MutationMethod;
  readonly url: string;
};

export type MutationResponse = { status: number; body: unknown };

function assertMutationDestination(profile: SelectedProfile, url: string): void {
  let destination: URL;
  try {
    destination = new URL(url);
  } catch {
    throw new AxiError("Refusing unparseable mutation destination", "DESTINATION_DENIED", [
      "Mutation destinations must be absolute HTTPS URLs under the profile origin; no credential was sent",
    ]);
  }
  if (destination.protocol !== "https:" || destination.origin !== profile.origin
    || destination.username || destination.password
    || !destination.pathname.startsWith(versionPrefix(profile))) {
    throw new AxiError("Refusing mutation destination outside the profile origin", "DESTINATION_DENIED", [
      `Mutations must stay under ${profile.origin}${versionPrefix(profile)}; no credential was sent`,
    ]);
  }
}

// HTTP detail attached to mutation failures so the coordinator can tell a
// definitive server rejection (status known) from an ambiguous outcome.
// The key is read only through mutationHttpStatus/mutationAccepted below.
function mutationFailure(
  message: string, code: string, suggestions: string[], details: { httpStatus: number; accepted?: boolean; refused?: boolean },
): AxiError {
  return Object.assign(new AxiError(message, code, suggestions), { details });
}

export function mutationHttpStatus(error: unknown): number {
  if (error && typeof error === "object" && "details" in error) {
    const details = (error as { details?: unknown }).details;
    if (details && typeof details === "object" && "httpStatus" in details) {
      const status = (details as { httpStatus?: unknown }).httpStatus;
      if (typeof status === "number" && Number.isInteger(status) && status > 0) return status;
    }
  }
  return 0;
}

export function mutationAccepted(error: unknown): boolean {
  if (error && typeof error === "object" && "details" in error) {
    const details = (error as { details?: unknown }).details;
    if (details && typeof details === "object" && "accepted" in details) {
      return (details as { accepted?: unknown }).accepted === true;
    }
  }
  return false;
}

// Outside every operation, so the destination check refuses it.
const REFUSED_LINK = "/***redacted***";

const LINK_DECODES = 10;

// Whether any part of a link holds the tool's own credential, however many times it is percent-encoded
// or form-encoded, where a plus stands for a space.
// A link that is still encoded after the last pass counts as holding it.
function linkHoldsOwn(link: string, redactor: SecretRedactor): boolean {
  const forms = [link];
  try { forms.push(new URL(link, "https://link.invalid").href); } catch { /* An invalid link is refused later. */ }
  return ["+", " "].some((plus) => forms.some((form) => {
    for (let text = form, pass = 0; pass <= LINK_DECODES; pass++) {
      if (redactor.holdsOwn(text) || redactor.holdsOwn(text.replaceAll("+", plus))) return true;
      const decoded = text.replaceAll("+", plus).replace(/(?:%[0-9a-f]{2})+/gi, (run) => Buffer.from(run.replaceAll("%", ""), "hex").toString());
      if (decoded === text) return false;
      text = decoded;
    }
    return true;
  }));
}

function assertRedirectClean(location: string, redactor: SecretRedactor): void {
  if (linkHoldsOwn(location, redactor)) {
    throw new AxiError("Refusing a redirect that holds the tool's own credential", "DESTINATION_DENIED", [
      "The server's Location header repeats the credential; the redirect was not followed",
    ]);
  }
}

const REASON_LIMIT = 500;

// The vendor's own reason for refusing a write, redacted like any answer.
// Legacy output never carried it, and its redaction rules do not cover it.
function vendorReason(bodyText: string, redactor: SecretRedactor): string | undefined {
  if (redactor.legacy) return undefined;
  let body: unknown;
  try { body = JSON.parse(bodyText); } catch { return undefined; }
  redactor.notificationSecrets(body, false, !redactor.showSecrets, true);
  const record = body && typeof body === "object" && !Array.isArray(body) ? body as Record<string, unknown> : {};
  const reason = typeof body === "string" ? body
    : ["detail", "error_description", "message", "error", "_meta"].map((key) => record[key])
      .map((value) => value && typeof value === "object" && "message" in value ? (value as { message: unknown }).message : value)
      .find((value): value is string => typeof value === "string" && value.trim() !== "");
  return reason === undefined ? undefined : cut(String(redactor.payload(reason.trim())), REASON_LIMIT);
}

function decodeMutationBody(response: Awaited<ReturnType<RawTransport>>, redactor: SecretRedactor): unknown {
  const mapped = authFailure({ status: response.status });
  if (mapped) {
    const reason = vendorReason(response.bodyText, redactor);
    throw mutationFailure(`The API refused the write with HTTP ${response.status} and nothing was changed${reason ? `: ${reason}` : ""}`,
      mapped.code, mapped.suggestions, { httpStatus: response.status, refused: true });
  }
  if (response.status < 200 || response.status > 299) {
    const failure = new AxiError(`Vectra mutation returned status ${response.status}`, "REQUEST_FAILED", [
      "The server answered the mutation; a 2xx status means it was accepted",
    ]);
    recordFailure(failure, { status: response.status, retryAfter: response.retryAfter });
    throw mutationFailure(failure.message, failure.code, failure.suggestions, { httpStatus: response.status });
  }
  redactor.responseDiagnostics.record(response.status, new Headers(response.contentType ? { "content-type": response.contentType } : {}), undefined);
  try {
    const body: unknown = response.bodyText ? JSON.parse(response.bodyText) : {};
    redactor.responseDiagnostics.record(response.status, new Headers(response.contentType ? { "content-type": response.contentType } : {}), body);
    return body;
  } catch {
    // The server accepted the mutation; only its response body was discarded.
    throw mutationFailure("Vectra mutation response is not valid JSON", "RESPONSE_INVALID",
      ["The server accepted the mutation; inspect the bounded shape, status and content type without replaying the write"],
      { httpStatus: response.status, accepted: true });
  }
}

// A definite 401 or 403 answer: the vendor refused the write and changed nothing.
export function mutationRefusal(error: unknown): string | undefined {
  const details = error && typeof error === "object" && "details" in error ? (error as { details?: unknown }).details : undefined;
  return details && typeof details === "object" && (details as { refused?: unknown }).refused === true && error instanceof Error
    ? error.message : undefined;
}

const mutationsNotSent = new WeakSet<object>();

export function mutationNotSent(error: unknown): boolean {
  return error instanceof Error && mutationsNotSent.has(error);
}

export function createMutationSender(args: {
  profile: SelectedProfile;
  configPath: LoadedConfig["path"];
  redactor: SecretRedactor;
  transport: RawTransport;
}): {
  send(authorization: MutationAuthorization, options?: MutationSendOptions): Promise<MutationResponse>;
} {
  const { profile, configPath, redactor, transport } = args;
  // The sender enforces the same immutable origin the coordinator
  // snapshotted: destination math uses this copy, never a later edit.
  // Secret values still resolve live from their environment references.
  const bound = { ...profile };
  redactor.showSecrets = profileAccess(profile).showSecrets;
  redactor.legacy = profileAccess(profile).legacySecrets;
  const credentials = credentialProvider({ profile: bound, configPath, redactor, transport });

  async function send(
    authorization: MutationAuthorization,
    options?: MutationSendOptions,
  ): Promise<MutationResponse> {
    let handedOff = false;
    try {
      if (!consumeMutationAuthorization(authorization, sender)) {
        throw new AxiError("Refusing mutation without coordinator authorization", "OPERATION_BLOCKED", [
          "Mutations are sent only with a coordinator authorization minted after the write gates pass; no credential was sent",
        ]);
      }
      if (!["POST", "PUT", "PATCH", "DELETE"].includes(authorization.method)) {
        throw new AxiError(`Refusing mutation with method: ${authorization.method}`, "OPERATION_BLOCKED", [
          "Mutations use POST, PUT, PATCH or DELETE only",
        ]);
      }
      // Re-check the bound destination after authorization, before credentials.
      assertMutationDestination(bound, authorization.url);
      let body = options?.body;
      let contentType = body === undefined ? undefined : "application/json";
      if (options?.multipart !== undefined) {
        if (body !== undefined) throw new AxiError("Choose JSON or multipart, never both", "VALIDATION_ERROR");
        const file = options.multipart;
        const data = readUpload(file.filePath);
        if (data.length !== file.size || createHash("sha256").update(data).digest("hex") !== file.sha256
          || basename(file.filePath) !== file.name || /[\x00-\x1f\x7f"\\]/.test(file.name)) {
          throw new AxiError("Upload file changed after preview", "VERSION_CONFLICT", ["Preview the file again before retrying"]);
        }
        const boundary = `vectra-axi-${randomUUID()}`;
        body = `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${file.name}"\r\nContent-Type: application/octet-stream\r\n\r\n`
          + data.toString("latin1") + `\r\n--${boundary}--\r\n`;
        contentType = `multipart/form-data; boundary=${boundary}`;
      }
      if (options?.ifMatch !== undefined && (!options.ifMatch.trim() || /[\x00-\x1f\x7f]/.test(options.ifMatch))) {
        throw new AxiError("Invalid If-Match value", "VALIDATION_ERROR", [
          "Provide the exact entity tag returned by the previewed read",
        ]);
      }
      ensureActive(options?.signal);
      let authorizationHeader: string;
      try {
        authorizationHeader = (await credentials(options?.signal)).header;
      } catch (error) {
        ensureActive(options?.signal);
        throw error;
      }
      ensureActive(options?.signal);
      assertMutationDestination(bound, authorization.url);
      const response = await sendRaw(bound, configPath, redactor, (request) => {
        handedOff = true;
        return transport(request);
      }, {
        method: authorization.method,
        url: authorization.url,
        headers: { Authorization: authorizationHeader, Accept: "application/json",
          ...(contentType !== undefined ? { "Content-Type": contentType } : {}),
          ...(options?.ifMatch !== undefined ? { "If-Match": options.ifMatch } : {}) },
        ...(body !== undefined ? { body } : {}),
        ...(options?.signal ? { signal: options.signal } : {}),
      });
      ensureActive(options?.signal);
      return { status: response.status, body: redactor.payload(decodeMutationBody(response, redactor)) };
    } catch (error) {
      if (!handedOff && error instanceof Error) mutationsNotSent.add(error);
      throw error;
    }
  }

  const sender = { send };
  return sender;
}

// Production adapter behind the single seam. Synthetic fixtures and fake
// transports cover tests; this function never runs against a real instance there.
export function nodeTransport(): RawTransport {
  return async (request) => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let onAbort: (() => void) | undefined;
    try {
      ensureActive(request.signal);
      return await new Promise<Awaited<ReturnType<RawTransport>>>((resolve, reject) => {
        const url = new URL(request.url);
        const encoding = request.headers["Content-Type"]?.startsWith("multipart/form-data;") ? "latin1" : "utf8";
        timer = setTimeout(() => {
          const error = new Error(`request to ${url.origin} timed out after ${REQUEST_TIMEOUT_MS}ms`);
          reject(error);
          pending.destroy(error);
        }, REQUEST_TIMEOUT_MS);
        const pending = nodeRequest({
          hostname: url.hostname.replace(/^\[|\]$/g, ""),
          port: url.port || 443,
          path: `${url.pathname}${url.search}`,
          method: request.method,
          headers: request.body === undefined ? request.headers
            : { ...request.headers, "Content-Length": String(Buffer.byteLength(request.body, encoding)) },
          ca: request.tls.ca,
          rejectUnauthorized: true,
        }, (response) => {
          let bytes = 0;
          const chunks: Buffer[] = [];
          response.on("error", reject);
          response.on("aborted", () => reject(new Error("response terminated before completion")));
          response.on("data", (chunk: Buffer) => {
            bytes += chunk.length;
            if (bytes > RESPONSE_BODY_LIMIT_BYTES) {
              const error = new AxiError(`Vectra response exceeded the ${RESPONSE_BODY_LIMIT_BYTES}-byte ceiling`,
                "BYTE_BUDGET_EXCEEDED", ["Request a smaller response using the operation's filters"]);
              reject(error);
              pending.destroy(error);
            } else {
              chunks.push(chunk);
            }
          });
          response.on("end", () => {
            const location = response.headers.location;
            const retryAfterHeader = response.headers["retry-after"];
            const retryAfter = Array.isArray(retryAfterHeader) ? retryAfterHeader[0] : retryAfterHeader;
            resolve({
              status: response.statusCode ?? 0,
              ...(location ? { location: Array.isArray(location) ? location[0] : location } : {}),
              ...(retryAfter ? { retryAfter } : {}),
              ...(response.headers["content-type"] ? { contentType: response.headers["content-type"] } : {}),
              bodyText: Buffer.concat(chunks).toString("utf8"),
            });
          });
        });
        pending.on("error", reject);
        onAbort = (): void => {
          const error = new Error("Vectra request was cancelled");
          reject(error);
          pending.destroy(error);
        };
        request.signal?.addEventListener("abort", onAbort, { once: true });
        if (request.signal?.aborted) {
          onAbort();
          return;
        }
        if (request.body !== undefined) pending.write(request.body, encoding);
        pending.end();
      });
    } finally {
      clearTimeout(timer);
      if (onAbort) request.signal?.removeEventListener("abort", onAbort);
    }
  };
}
