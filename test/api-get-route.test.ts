import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, afterEach, beforeEach, expect, it, vi } from "vitest";
import { decode } from "@toon-format/toon";
import { RAW_TRUNCATE_AT } from "../src/api-get.js";
import { main } from "../src/cli.js";
import type { RawTransport } from "../src/session.js";

// `api get <route>` reaches any path under the version root, as the raw
// writes do, and passes the vendor's answer on, refusals included.
const scratch = mkdtempSync(join(import.meta.dirname, ".api-get-route-test-"));
const configPath = join(scratch, "config.json");
const qux = { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" };
const rux = { kind: "rux", origin: "https://fixture.invalid", apiVersion: "3.4", auth: "oauth",
  clientId: "synthetic-client", secretEnv: "CLOUD_SECRET" };
type Reply = { status: number; bodyText: string; location?: string };
type Call = { method: string; url: string; headers: Record<string, string> };

beforeEach(() => {
  vi.stubEnv("SENTINEL_TOKEN", "synthetic-token");
  vi.stubEnv("CLOUD_SECRET", "synthetic-secret");
  vi.stubEnv("VECTRA_AXI_READ_ONLY", undefined);
  writeFileSync(configPath, JSON.stringify({ profiles: { lab: qux, cloud: rux } }));
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  process.exitCode = 0;
});
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

function fake(...replies: Reply[]) {
  const calls: Call[] = [];
  const transport: RawTransport = async (request) => {
    if (request.url.endsWith("/oauth2/token")) {
      return { status: 200, bodyText: JSON.stringify({ access_token: "synthetic-access", token_type: "Bearer", expires_in: 3600 }) };
    }
    calls.push({ method: request.method, url: request.url, headers: request.headers });
    return replies.shift() ?? { status: 200, bodyText: "{}" };
  };
  return { calls, transport };
}

async function run(argv: string[], transport: RawTransport): Promise<Record<string, unknown>> {
  const stdout = vi.spyOn(process.stdout, "write").mockReturnValue(true);
  await main([...argv, "--config", configPath], transport);
  return decode(stdout.mock.calls.map(([chunk]) => chunk).join("")) as Record<string, unknown>;
}

it("reads an uncatalogued path with free-form query keys and shows unknown fields", async () => {
  const body = { id: 7, future_field: { nested: [1, "two"] }, note_count: 3 };
  const { calls, transport } = fake({ status: 200, bodyText: JSON.stringify(body) });
  const output = await run(["api", "get", "/api/v2.5/vectramatch/future/7", "--profile", "lab",
    "--query", "include=everything&page_size=5"], transport);
  expect(calls).toEqual([{ method: "GET", url: "https://fixture.invalid/api/v2.5/vectramatch/future/7?include=everything&page_size=5",
    headers: expect.objectContaining({ Authorization: "Token synthetic-token" }) }]);
  expect(output).toEqual({ profile: "lab",
    request: { method: "GET", url: "https://fixture.invalid/api/v2.5/vectramatch/future/7?include=everything&page_size=5" },
    status: 200, result: body, complete: true });
  expect(process.exitCode ?? 0).toBe(0);
});

it("resolves a relative route under the RUX version and returns array bodies as rows", async () => {
  const { calls, transport } = fake({ status: 200, bodyText: JSON.stringify([{ id: 1 }, { id: 2 }]) });
  const output = await run(["api", "get", "detections/42/notes", "--profile", "cloud"], transport);
  expect(calls.map(({ url }) => url)).toEqual(["https://fixture.invalid/api/v3.4/detections/42/notes"]);
  expect(output).toMatchObject({ total: 2, count: "2 rows", rows: [{ id: 1 }, { id: 2 }], complete: true });
});

it("keeps credential-named fields and the tool's own credential redacted", async () => {
  const body = { name: "syslog-a", api_key: "vendor-held-key", nested: { client_secret: "vendor-held-secret", hint: "synthetic-token" },
    tokens_shown: true };
  const { transport } = fake({ status: 200, bodyText: JSON.stringify(body) });
  const output = await run(["api", "get", "settings/future", "--profile", "lab"], transport);
  expect(output.result).toEqual({ name: "syslog-a", api_key: "***redacted***",
    nested: { client_secret: "***redacted***", hint: "***redacted***" }, tokens_shown: "***redacted***" });
  expect(output.help).toEqual([expect.stringContaining("showSecrets: true")]);
});

it.each([
  [403, "ACCESS_DENIED"],
  [401, "AUTH_FAILED"],
  [404, "REQUEST_FAILED"],
])("passes the vendor's %i refusal on with a nonzero exit", async (status, code) => {
  const { calls, transport } = fake({ status, bodyText: '{"detail":"denied"}' });
  const output = await run(["api", "get", "/api/v2.5/users", "--profile", "lab"], transport);
  expect(calls).toHaveLength(1);
  expect(output).toMatchObject({ code });
  expect(process.exitCode).toBe(1);
});

it.each([
  ["/api/v2.5/sensor_token", "OPERATION_BLOCKED"],
  ["/api/v2.5/settings/aws_connectors", "OPERATION_BLOCKED"],
  ["/api/v2.5/settings/aws_connectors/5", "OPERATION_BLOCKED"],
  ["settings/aws_connectors/", "OPERATION_BLOCKED"],
  ["/api/v2.5/oauth2/token", "OPERATION_BLOCKED"],
  ["/oauth2/token", "DESTINATION_DENIED"],
  ["/api/v3.4/detections", "DESTINATION_DENIED"],
  ["https://elsewhere.invalid/api/v2.5/detections", "VALIDATION_ERROR"],
  ["/api/v2.5/detections/%2e%2e/sensor_token", "VALIDATION_ERROR"],
  ["/api/v2.5/detections?state=active", "VALIDATION_ERROR"],
])("refuses %s before any credential or HTTP", async (route, code) => {
  const { calls, transport } = fake();
  const output = await run(["api", "get", route, "--profile", "lab"], transport);
  expect(output).toMatchObject({ code });
  expect(calls).toEqual([]);
  expect(process.exitCode).toBe(code === "VALIDATION_ERROR" ? 2 : 1);
});

it.each([
  ["https://elsewhere.invalid/api/v2.5/detections", "DESTINATION_DENIED"],
  ["/api/v2.5/sensor_token", "OPERATION_BLOCKED"],
  ["/oauth2/token", "DESTINATION_DENIED"],
])("refuses a redirect to %s without forwarding the credential", async (location, code) => {
  const { calls, transport } = fake({ status: 302, bodyText: "", location });
  const output = await run(["api", "get", "detections", "--profile", "lab"], transport);
  expect(calls).toHaveLength(1);
  expect(output).toMatchObject({ code });
});

it("follows a same-origin redirect under the version root", async () => {
  const { calls, transport } = fake({ status: 301, bodyText: "", location: "/api/v2.5/detections/" },
    { status: 200, bodyText: '{"count":0}' });
  const output = await run(["api", "get", "detections", "--profile", "lab"], transport);
  expect(calls.map(({ url }) => url)).toEqual(["https://fixture.invalid/api/v2.5/detections",
    "https://fixture.invalid/api/v2.5/detections/"]);
  expect(output).toMatchObject({ result: { count: 0 } });
});

it("truncates long text unless --full is passed", async () => {
  const long = "x".repeat(RAW_TRUNCATE_AT + 10);
  const short = await run(["api", "get", "notes/1", "--profile", "lab"], fake({ status: 200, bodyText: JSON.stringify({ note: long }) }).transport);
  expect(short).toMatchObject({ result: { note: `${"x".repeat(RAW_TRUNCATE_AT)}\n... (truncated, ${long.length} chars total)` },
    help: ["Re-run with --full for the complete text"] });
  vi.restoreAllMocks();
  const full = await run(["api", "get", "notes/1", "--profile", "lab", "--full"], fake({ status: 200, bodyText: JSON.stringify({ note: long }) }).transport);
  expect(full).toMatchObject({ result: { note: long } });
});

it("reads while VECTRA_AXI_READ_ONLY=1 because a GET is a read", async () => {
  vi.stubEnv("VECTRA_AXI_READ_ONLY", "1");
  const { calls, transport } = fake({ status: 200, bodyText: '{"ok":true}' });
  await run(["api", "get", "detections", "--profile", "lab"], transport);
  expect(calls).toHaveLength(1);
});

it.each([
  [["--operation", "qux.detection.list"], "A <route> argument cannot be combined with --operation"],
  [["--limit", "5"], "--limit applies only to --operation reads"],
  [["--fields", "id"], "--fields applies only to --operation reads"],
  [["--path", "id=4"], "--path applies only to --operation reads"],
])("refuses operation-only flags %j with a route before HTTP", async (extra, error) => {
  const { calls, transport } = fake();
  const output = await run(["api", "get", "detections", "--profile", "lab", ...extra], transport);
  expect(output).toMatchObject({ code: "VALIDATION_ERROR", error });
  expect(calls).toEqual([]);
});

// Every spelling of a refused route reaches the same canonical form, on both
// deployments and on every redirect hop.
it.each([
  ["lab", "/api/v2.5/SENSOR_TOKEN", "OPERATION_BLOCKED"],
  ["lab", "/api/v2.5/Settings/AWS_Connectors", "OPERATION_BLOCKED"],
  ["lab", "/api/v2.5/OAuth2/Token", "OPERATION_BLOCKED"],
  ["lab", "/api/v2.5/%73ensor_token", "OPERATION_BLOCKED"],
  ["lab", "/api/v2.5/sensor_token/history", "OPERATION_BLOCKED"],
  ["lab", "/api/v2.5/%2573ensor_token", "DESTINATION_DENIED"],
  ["lab", "/api/v2.5/settings%2faws_connectors", "VALIDATION_ERROR"],
  ["lab", "/api/v2.5/sensor_token;v=1", "DESTINATION_DENIED"],
  ["lab", "/api/v2.5/sensor_token;", "DESTINATION_DENIED"],
  ["lab", "/api/v2.5/sensor_token%3bv=1", "DESTINATION_DENIED"],
  ["lab", "/api/v2.5/settings;x=1/aws_connectors", "DESTINATION_DENIED"],
  ["lab", "/api/v2.5/oauth2/token;x=1", "DESTINATION_DENIED"],
  ["lab", "/api/v2.5/settings/syslog_config;v=1", "DESTINATION_DENIED"],
  ["cloud", "sensor_token;v=1", "DESTINATION_DENIED"],
  ["cloud", "sensor_token", "OPERATION_BLOCKED"],
  ["cloud", "settings/aws_connectors", "OPERATION_BLOCKED"],
  ["cloud", "Settings/AWS_Connectors/9", "OPERATION_BLOCKED"],
])("refuses the %s spelling %s before any credential or HTTP", async (profile, route, code) => {
  const { calls, transport } = fake();
  const output = await run(["api", "get", route, "--profile", profile], transport);
  expect(output).toMatchObject({ code });
  expect(calls).toEqual([]);
});

it.each([
  ["/api/v2.5/SENSOR_TOKEN", "OPERATION_BLOCKED"],
  ["//sensor_token", "DESTINATION_DENIED"],
  ["/api/v2.5//sensor_token", "DESTINATION_DENIED"],
  ["/api/v2.5/detections/../sensor_token", "DESTINATION_DENIED"],
  ["/api/v2.5/%2573ensor_token", "DESTINATION_DENIED"],
  ["../sensor_token", "DESTINATION_DENIED"],
  ["/api/v2.5//syslog_config", "DESTINATION_DENIED"],
  ["/api/v2.5/sensor_token;v=1", "DESTINATION_DENIED"],
  ["https://fixture.invalid/api/v2.5/settings/syslog_config;v=1", "DESTINATION_DENIED"],
  ["https://user:pass@fixture.invalid/api/v2.5/detections/", "DESTINATION_DENIED"],
])("refuses a redirect spelled %s without forwarding the credential", async (location, code) => {
  const { calls, transport } = fake({ status: 302, bodyText: "", location },
    { status: 200, bodyText: JSON.stringify({ token: "vendor-sensor-token" }) });
  const output = await run(["api", "get", "detections", "--profile", "lab"], transport);
  expect(calls).toHaveLength(1);
  expect(output).toMatchObject({ code });
  expect(JSON.stringify(output)).not.toContain("vendor-sensor-token");
});

it.each([
  "settings/SYSLOG_CONFIG",
  "/api/v2.5/settings/syslog_config/destinations",
  "settings/Kafka_Config",
])("applies the strict export-settings redaction to %s", async (route) => {
  const body = { enabled: true, server: { host_url: "syslog.invalid", tls_ca: "vendor-ca", user_auth: "vendor-auth" }, port: 514 };
  const { transport } = fake({ status: 200, bodyText: JSON.stringify(body) });
  const output = await run(["api", "get", route, "--profile", "lab"], transport);
  expect(output.result).toEqual({ enabled: true, server: { host_url: "***redacted***", tls_ca: "vendor-ca", user_auth: "***redacted***" },
    port: 514 });
});

it("applies the strict export-settings redaction after a redirect to the settings route", async () => {
  const { transport } = fake({ status: 302, bodyText: "", location: "/api/v2.5/Settings/Syslog_Config" },
    { status: 200, bodyText: JSON.stringify({ name: "a", jaas_config: "vendor-jaas" }) });
  const output = await run(["api", "get", "detections", "--profile", "lab"], transport);
  expect(output.result).toEqual({ name: "a", jaas_config: "***redacted***" });
});

it("redacts vendor credential field names and keeps ordinary fields", async () => {
  const body = {
    id: 3, name: "connector", status: "active", host: "collector.invalid", port: 443, description: "ordinary text",
    cookie: "vendor-cookie", webhook_url: "https://hooks.invalid/x", jaas: "vendor-jaas", hmac_key: "vendor-hmac",
    signing_key: "vendor-signing", bearer: "vendor-bearer", jwt: "vendor-jwt", client_cert: "vendor-cert",
    pem: "vendor-pem", notes: "-----BEGIN CERTIFICATE-----\nvendor\n-----END CERTIFICATE-----",
    oauth: { client_id: "vendor-client", client_secret: "vendor-secret" },
    owner: { client_id: "ordinary-client", name: "team", token_count: 5, tokens_shown: true },
    cert_expiry: "2027-01-01",
  };
  const { transport } = fake({ status: 200, bodyText: JSON.stringify(body) });
  const output = await run(["api", "get", "connectors/future", "--profile", "lab"], transport);
  expect(output.result).toEqual({
    id: 3, name: "connector", status: "active", host: "collector.invalid", port: 443, description: "ordinary text",
    cookie: "***redacted***", webhook_url: "***redacted***", jaas: "***redacted***", hmac_key: "***redacted***",
    signing_key: "***redacted***", bearer: "***redacted***", jwt: "***redacted***", client_cert: "***redacted***",
    pem: "***redacted***", notes: "***redacted***",
    oauth: { client_id: "***redacted***", client_secret: "***redacted***" },
    owner: { client_id: "ordinary-client", name: "team", token_count: "***redacted***", tokens_shown: "***redacted***" },
    cert_expiry: "2027-01-01",
  });
});

it("redacts a short credential by field without damaging other output", async () => {
  const body = { auth_token: "at", status: "status-ok", items: [{ state: "at rest" }],
    config: { destination_params: { token: "at" } } };
  const { transport } = fake({ status: 200, bodyText: JSON.stringify(body) });
  const output = await run(["api", "get", "notifications/future", "--profile", "lab"], transport);
  expect(output.result).toEqual({ auth_token: "***redacted***", status: "status-ok", items: [{ state: "at rest" }],
    config: { destination_params: { token: "***redacted***" } } });
});
