import { AxiError } from "axi-sdk-js";
import { parsePairs } from "./api-get.js";
import { inventory } from "./catalogue.js";
import type { LoadedConfig, SelectedProfile } from "./profiles.js";
import type { SecretRedactor } from "./redact.js";
import type { MutationMethod, RawTransport } from "./session.js";
import { sendPassthroughWrite } from "./writes.js";

export const API_WRITE_METHODS = {
  "api post": "POST",
  "api put": "PUT",
  "api patch": "PATCH",
  "api delete": "DELETE",
} as const satisfies Record<string, MutationMethod>;

export type ApiWriteLeaf = keyof typeof API_WRITE_METHODS;

export type ApiWriteRequest = {
  method: MutationMethod;
  path: string;
  query: Array<[string, string]>;
  body?: string;
};

export function isApiWriteLeaf(leaf: string): leaf is ApiWriteLeaf {
  return Object.hasOwn(API_WRITE_METHODS, leaf);
}

function invalid(message: string, ...suggestions: string[]): never {
  throw new AxiError(message, "VALIDATION_ERROR", suggestions);
}

function apiWritePath(leaf: ApiWriteLeaf, raw: string | boolean | undefined): string {
  if (typeof raw !== "string" || !raw.trim()) {
    invalid(`${leaf} requires a <path> argument`,
      `Example: vectra-axi ${leaf} /api/v2.5/detections/42/notes --body '{"note":"text"}'`);
  }
  if (raw.includes("://") || /[\s\x00-\x1f\x7f\\?#]/.test(raw)) {
    invalid(`Invalid API path: ${raw}`,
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
      invalid(`Invalid API path encoding: ${raw}`, "Use valid percent-encoded path segments");
    }
    if (!decoded || decoded === "." || decoded === "..") {
      invalid(`Invalid API path: ${raw}`, "API paths cannot contain empty, . or .. segments");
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
    path: apiWritePath(leaf, flags.get("path")),
    query: query === undefined ? [] : parsePairs(query, "query"),
    ...(body === undefined ? {} : { body }),
  };
}

function routePattern(template: string): RegExp {
  const escape = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const trimmed = template.length > 1 && template.endsWith("/") ? template.slice(0, -1) : template;
  return new RegExp(`^${trimmed.split(/\{[A-Za-z0-9_]+\}/).map(escape).join("[^/]+")}/?$`);
}

export function apiWriteUrl(profile: SelectedProfile, request: ApiWriteRequest): string {
  const prefix = `/api/v${profile.apiVersion}/`;
  const path = request.path.startsWith("/") ? request.path : `${prefix}${request.path}`;
  if (!path.startsWith(prefix)) {
    throw new AxiError(`Refusing API path outside ${prefix}: ${request.path}`, "DESTINATION_DENIED", [
      `Raw API writes stay under ${profile.origin}${prefix}; no credential was sent`,
    ]);
  }
  const url = new URL(path, profile.origin);
  for (const [name, value] of request.query) url.searchParams.append(name, value);
  const blocked = inventory.operations.find((operation) => operation.disposition === "blocked"
    && operation.deployment === profile.kind && routePattern(operation.path).test(url.pathname));
  if (blocked) {
    throw new AxiError(`Refusing sensitive Vectra route: ${url.pathname}`, "OPERATION_BLOCKED", [
      "Credential, token and secret routes stay blocked on every surface, including raw writes",
    ]);
  }
  return url.href;
}

export async function runApiWrite(args: {
  request: ApiWriteRequest;
  profile: SelectedProfile;
  configPath: LoadedConfig["path"];
  redactor: SecretRedactor;
  transport: RawTransport;
}): Promise<Record<string, unknown>> {
  const { request, profile } = args;
  const url = apiWriteUrl(profile, request);
  const response = await sendPassthroughWrite({ profile, configPath: args.configPath, redactor: args.redactor,
    transport: args.transport, method: request.method, url, ...(request.body === undefined ? {} : { body: request.body }) });
  return {
    profile: profile.name,
    request: { method: request.method, url },
    status: response.status,
    response: response.body,
  };
}
