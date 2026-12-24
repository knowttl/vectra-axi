import { AxiError } from "axi-sdk-js";
import { profileAccess, type LoadedConfig, type SelectedProfile } from "./profiles.js";
import type { SecretRedactor } from "./redact.js";
import { assertRawDestination, type MutationMethod, type RawTransport } from "./session.js";
import { sendPassthroughWrite } from "./writes.js";

export const API_WRITE_METHODS = {
  "api post": "POST",
  "api put": "PUT",
  "api patch": "PATCH",
  "api delete": "DELETE",
} as const satisfies Record<string, MutationMethod>;

type RouteProfile = Pick<SelectedProfile, "kind" | "origin" | "apiVersion">;

export type ApiWriteLeaf = keyof typeof API_WRITE_METHODS;

export type ApiWriteRequest = {
  method: MutationMethod;
  path: string;
  rawQuery: string;
  body?: string;
};

export function isApiWriteLeaf(leaf: string): leaf is ApiWriteLeaf {
  return Object.hasOwn(API_WRITE_METHODS, leaf);
}

function invalid(message: string, ...suggestions: string[]): never {
  throw new AxiError(message, "VALIDATION_ERROR", suggestions);
}

export function apiPath(leaf: string, raw: string | boolean | undefined, example: string): string {
  if (typeof raw !== "string" || !raw.trim()) {
    invalid(`${leaf} requires a <path> argument`, `Example: ${example}`);
  }
  if (raw.includes("://") || /[\s\x00-\x1f\x7f\\?#]/.test(raw)) {
    invalid("Invalid API path",
      "Pass an API path such as /api/v2.5/detections/42 or detections/42, without a host, query string or fragment",
      "Use --query name=value pairs joined with & for query parameters");
  }
  const segments = raw.split("/");
  if (raw.startsWith("/")) segments.shift();
  if (raw.length > 1 && raw.endsWith("/")) segments.pop();
  for (const segment of segments) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      invalid("Invalid API path encoding", "Use valid percent-encoded path segments");
    }
    if (!decoded || decoded === "." || decoded === ".." || /[/\\]/.test(decoded)) {
      invalid("Invalid API path", "API paths cannot contain empty, . or .. segments or encoded separators");
    }
  }
  return raw;
}

function apiWriteBody(raw: string | boolean | undefined): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string") invalid("--body needs a JSON value");
  try {
    JSON.parse(raw);
  } catch {
    invalid("--body expects valid JSON", `Example: --body '{"note":"text"}'`);
  }
  return raw;
}

export function apiWriteRequest(leaf: ApiWriteLeaf, flags: ReadonlyMap<string, string | boolean>): ApiWriteRequest {
  const query = flags.get("query");
  if (query !== undefined && typeof query !== "string") invalid("--query needs name=value pairs joined with &");
  const body = apiWriteBody(flags.get("body"));
  return {
    method: API_WRITE_METHODS[leaf],
    path: apiPath(leaf, flags.get("path"),
      `vectra-axi ${leaf} /api/v2.5/detections/42/notes --body '{"note":"text"}'`),
    rawQuery: query ?? "",
    ...(body === undefined ? {} : { body }),
  };
}

export function apiUrl(profile: RouteProfile, path: string, rawQuery: string, surface: string, showSecrets = false, legacy = false): string {
  const prefix = `/api/v${profile.apiVersion}/`;
  if (path.startsWith("/") && !path.startsWith(prefix)) {
    throw new AxiError(`Refusing API path outside ${prefix}`, "DESTINATION_DENIED", [
      `${surface} stay under ${profile.origin}${prefix}; no credential was sent`,
    ]);
  }
  const url = buildApiWriteUrl(profile, path, new URLSearchParams(rawQuery));
  assertRawDestination(profile, url, surface, showSecrets, legacy);
  return url.href;
}

export function apiWriteUrl(profile: SelectedProfile, request: ApiWriteRequest): string {
  return apiUrl(profile, request.path, request.rawQuery, "Raw API writes", profileAccess(profile).showSecrets, profileAccess(profile).legacySecrets);
}

export function echoedApiUrl(profile: RouteProfile, redactor: Pick<SecretRedactor, "text">, path: string, rawQuery: string): string {
  const query = [...new URLSearchParams(redactor.text(rawQuery))]
    .map(([name, value]): [string, string] => [redactor.text(name), redactor.text(value)]);
  return buildApiWriteUrl(profile, redactor.text(path), query).href;
}

function buildApiWriteUrl(profile: RouteProfile, path: string, query: Iterable<[string, string]>): URL {
  const url = new URL(path.startsWith("/") ? path : `/api/v${profile.apiVersion}/${path}`, profile.origin);
  for (const [name, value] of query) url.searchParams.append(name, value);
  return url;
}

export async function runApiWrite(args: {
  request: ApiWriteRequest;
  profile: SelectedProfile;
  configPath: LoadedConfig["path"];
  redactor: SecretRedactor;
  transport: RawTransport;
}): Promise<Record<string, unknown>> {
  const { request, profile, redactor } = args;
  const url = apiWriteUrl(profile, request);
  const legacy = profileAccess(profile).legacySecrets;
  // Outside a hosted run without showSecrets, the caller's own input secrets never show in the answer.
  if (request.body !== undefined && !legacy) redactor.callerSecrets(JSON.parse(request.body));
  const response = await sendPassthroughWrite({ profile, configPath: args.configPath, redactor,
    transport: args.transport, method: request.method, url, ...(request.body === undefined ? {} : { body: request.body }) });
  return {
    profile: profile.name,
    request: { method: request.method, url: echoedApiUrl(profile, redactor, request.path, request.rawQuery) },
    status: response.status,
    // A hosted run without showSecrets prints the answer as before.
    response: legacy ? response.body : redactor.credentialFields(response.body),
  };
}
