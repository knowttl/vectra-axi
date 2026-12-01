import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, afterEach, beforeEach, expect, it, vi } from "vitest";
import { decode } from "@toon-format/toon";
import { main } from "../src/cli.js";
import type { RawTransport } from "../src/session.js";

const scratch = mkdtempSync(join(import.meta.dirname, ".api-write-test-"));
const configPath = join(scratch, "config.json");
const auditPath = join(scratch, "writes.log");
const qux = { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" };
const rux = { kind: "rux", origin: "https://fixture.invalid", apiVersion: "3.4", auth: "oauth",
  clientId: "synthetic-client", secretEnv: "CLOUD_SECRET" };
type Call = { method: string; url: string; headers: Record<string, string>; body?: string };

beforeEach(() => {
  vi.stubEnv("SENTINEL_TOKEN", "synthetic-token");
  vi.stubEnv("CLOUD_SECRET", "synthetic-secret");
  vi.stubEnv("VECTRA_AXI_READ_ONLY", undefined);
  vi.stubEnv("VECTRA_AXI_WRITE_LOG", auditPath);
  writeFileSync(configPath, JSON.stringify({ profiles: { lab: qux, cloud: rux } }));
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  process.exitCode = 0;
  rmSync(auditPath, { force: true });
});
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

function fake(response: { status: number; bodyText: string } | Error = { status: 200, bodyText: '{"ok":true}' }) {
  const calls: Call[] = [];
  const transport: RawTransport = async (request) => {
    calls.push({ method: request.method, url: request.url, headers: request.headers,
      ...(request.body === undefined ? {} : { body: request.body }) });
    if (request.url.endsWith("/oauth2/token")) {
      return { status: 200, bodyText: JSON.stringify({ access_token: "synthetic-access", token_type: "Bearer", expires_in: 3600 }) };
    }
    if (response instanceof Error) throw response;
    return response;
  };
  return { calls, transport };
}

async function run(argv: string[], transport: RawTransport): Promise<Record<string, unknown>> {
  const stdout = vi.spyOn(process.stdout, "write").mockReturnValue(true);
  await main([...argv, "--config", configPath], transport);
  return decode(stdout.mock.calls.map(([chunk]) => chunk).join("")) as Record<string, unknown>;
}

it.each([
  ["post", "POST", "/api/v2.5/detections/42/notes", '{"note":"Investigation started"}'],
  ["put", "PUT", "/api/v2.5/assignments/5", '{"assign_to_user_id":4}'],
  ["patch", "PATCH", "/api/v2.5/tagging/detection/42", '{"tags":["reviewed"]}'],
  ["delete", "DELETE", "/api/v2.5/detections/42/notes/7", undefined],
])("sends api %s to the fake transport without a writes scope, preview or confirmation", async (leaf, method, path, body) => {
  const { calls, transport } = fake();
  const output = await run(["api", leaf, path, "--profile", "lab", ...(body === undefined ? [] : ["--body", body])], transport);
  expect(calls).toEqual([{
    method,
    url: `https://fixture.invalid${path}`,
    headers: expect.objectContaining({ Authorization: "Token synthetic-token",
      ...(body === undefined ? {} : { "Content-Type": "application/json" }) }),
    ...(body === undefined ? {} : { body }),
  }]);
  expect(output).toEqual({ profile: "lab", request: { method, url: `https://fixture.invalid${path}` },
    status: 200, response: { ok: true } });
  expect(process.exitCode ?? 0).toBe(0);
  expect(existsSync(auditPath)).toBe(false);
});

it("resolves a relative path under the RUX API version and appends query pairs", async () => {
  const { calls, transport } = fake();
  await run(["api", "patch", "detections/42/close/", "--profile", "cloud", "--query", "force=true&note=R%26D",
    "--body", '{"reason":"remediated"}'], transport);
  expect(calls.map(({ method, url, body }) => ({ method, url, body }))).toEqual([
    { method: "POST", url: "https://fixture.invalid/oauth2/token", body: "grant_type=client_credentials" },
    { method: "PATCH", url: "https://fixture.invalid/api/v3.4/detections/42/close/?force=true&note=R%26D",
      body: '{"reason":"remediated"}' },
  ]);
});

it("passes free-form query names and empty values through unchanged", async () => {
  const { calls, transport } = fake();
  await run(["api", "post", "detections/42/notes", "--profile", "lab", "--query", "dry-run=true&mode=&tag=a%20b"], transport);
  expect(calls.map(({ url }) => new URL(url).searchParams.toString())).toEqual(["dry-run=true&mode=&tag=a+b"]);
});

it.each(["0", "false", "FALSE"])("sends the write when VECTRA_AXI_READ_ONLY is %j", async (value) => {
  vi.stubEnv("VECTRA_AXI_READ_ONLY", value);
  const { calls, transport } = fake();
  await run(["api", "delete", "/api/v2.5/detections/42/notes/7", "--profile", "lab"], transport);
  expect(calls.map(({ method, url }) => [method, url])).toEqual([["DELETE", "https://fixture.invalid/api/v2.5/detections/42/notes/7"]]);
});

it.each([
  ["1", "post", "lab"], ["true", "put", "lab"], ["TRUE", "patch", "cloud"], ["1", "delete", "cloud"],
])("refuses api %s writes when VECTRA_AXI_READ_ONLY=%s before credentials or HTTP", async (value, leaf, profile) => {
  vi.stubEnv("VECTRA_AXI_READ_ONLY", value);
  const { calls, transport } = fake();
  const output = await run(["api", leaf, "/api/v2.5/detections/42", "--profile", profile, "--body", "{}"], transport);
  expect(output).toMatchObject({ code: "READ_ONLY", error: `blocked: VECTRA_AXI_READ_ONLY refuses api ${leaf}` });
  expect(process.exitCode).toBe(1);
  expect(calls).toEqual([]);
});

it("keeps dedicated write commands gated on the same profile that sends raw writes", async () => {
  const { calls, transport } = fake({ status: 200, bodyText: '{"tags":[]}' });
  const output = await run(["detection", "tag", "set", "--profile", "lab", "--id", "42", "--tags", "reviewed", "--execute"], transport);
  expect(output).toMatchObject({ code: "WRITES_DISABLED" });
  expect(calls.filter(({ method }) => method !== "GET")).toEqual([]);
});

it.each([
  ["/api/v3.4/detections/42", "DESTINATION_DENIED"],
  ["/oauth2/token", "DESTINATION_DENIED"],
  ["https://elsewhere.invalid/api/v2.5/detections", "VALIDATION_ERROR"],
  ["/api/v2.5/detections/%2e%2e/users", "VALIDATION_ERROR"],
  ["/api/v2.5/detections?state=active", "VALIDATION_ERROR"],
  ["/api/v2.5//detections", "VALIDATION_ERROR"],
  ["/api/v2.5/sensor_token", "OPERATION_BLOCKED"],
  ["/api/v2.5/sensor%5Ftoken", "OPERATION_BLOCKED"],
  ["/api/v2.5/settings/aws%5Fconnectors", "OPERATION_BLOCKED"],
  ["/api/v2.5/oauth2/token", "OPERATION_BLOCKED"],
  ["/api/v2.5/oauth2%2Ftoken", "VALIDATION_ERROR"],
  ["settings/aws_connectors/", "OPERATION_BLOCKED"],
])("refuses %s with %s before any HTTP", async (path, code) => {
  const { calls, transport } = fake();
  const output = await run(["api", "post", path, "--profile", "lab"], transport);
  expect(output).toMatchObject({ code });
  expect(calls).toEqual([]);
});

it.each([
  ["post", "https://synthetic-token@fixture.invalid/api/v2.5/detections", "VALIDATION_ERROR"],
  ["put", "/api/v2.5/synthetic-token%zz", "VALIDATION_ERROR"],
  ["patch", "/api/v2.5/synthetic-token/../users", "VALIDATION_ERROR"],
  ["delete", "/api/v3.4/synthetic-token", "DESTINATION_DENIED"],
])("omits the credential from the rejected api %s path", async (leaf, path, code) => {
  const { calls, transport } = fake();
  const output = await run(["api", leaf, path, "--profile", "lab"], transport);
  expect(output).toMatchObject({ code });
  expect(JSON.stringify(output)).not.toContain("synthetic-token");
  expect(calls).toEqual([]);
});

it("rejects a malformed JSON body before any HTTP", async () => {
  const { calls, transport } = fake();
  const output = await run(["api", "post", "detections/42/notes", "--profile", "lab", "--body", "{note:"], transport);
  expect(output).toMatchObject({ code: "VALIDATION_ERROR", error: "--body expects valid JSON" });
  expect(process.exitCode).toBe(2);
  expect(calls).toEqual([]);
});

it("requires a path argument", async () => {
  const { calls, transport } = fake();
  const output = await run(["api", "put", "--profile", "lab"], transport);
  expect(output).toMatchObject({ code: "VALIDATION_ERROR", error: "api put requires a <path> argument" });
  expect(calls).toEqual([]);
});

it("reports a server rejection with its status and exit 1", async () => {
  const { calls, transport } = fake({ status: 400, bodyText: '{"detail":"bad"}' });
  const output = await run(["api", "post", "detections/42/notes", "--profile", "lab", "--body", "{}"], transport);
  expect(output).toMatchObject({ code: "REQUEST_FAILED", error: "Vectra mutation returned status 400" });
  expect(process.exitCode).toBe(1);
  expect(calls).toHaveLength(1);
});

it("reports an unknown outcome when the transport fails after the request was handed off", async () => {
  const { calls, transport } = fake(new Error("socket hang up"));
  const output = await run(["api", "delete", "detections/42/notes/7", "--profile", "lab"], transport);
  expect(output).toMatchObject({ code: "OUTCOME_UNKNOWN",
    help: expect.arrayContaining(["The request may or may not have been applied; read back the target before sending it again"]) });
  expect(calls).toHaveLength(1);
});

it("redacts a configured credential pasted into the path from the request URL echo", async () => {
  vi.stubEnv("SENTINEL_TOKEN", 'synthetic"path=token');
  const { calls, transport } = fake();
  const output = await run(["api", "post", '/api/v2.5/detections/synthetic"path=token/notes', "--profile", "lab"], transport);
  expect(calls.map(({ url }) => url)).toEqual(["https://fixture.invalid/api/v2.5/detections/synthetic%22path=token/notes"]);
  expect(output).toMatchObject({ request: { method: "POST", url: "https://fixture.invalid/api/v2.5/detections/***redacted***/notes" } });
  expect(JSON.stringify(output)).not.toContain("synthetic");
});

it("omits a configured credential from a rejected --path= flag", async () => {
  const { calls, transport } = fake();
  const output = await run(["api", "post", "--path=https://fixture.invalid/api/v2.5/detections?token=synthetic-token",
    "--profile", "lab"], transport);
  expect(output).toMatchObject({ code: "VALIDATION_ERROR", error: "Unknown flag" });
  expect(JSON.stringify(output)).not.toContain("synthetic-token");
  expect(calls).toEqual([]);
});

it("redacts a configured credential pasted into a form-encoded query value from the request URL echo", async () => {
  vi.stubEnv("CLOUD_SECRET", "synthetic secret~value");
  const { calls, transport } = fake();
  const output = await run(["api", "patch", "detections/42", "--profile", "cloud", "--query", "note=synthetic secret~value"], transport);
  expect(calls.map(({ url }) => url)).toEqual(["https://fixture.invalid/oauth2/token",
    "https://fixture.invalid/api/v3.4/detections/42?note=synthetic+secret%7Evalue"]);
  expect(output).toMatchObject({ request: { method: "PATCH", url: "https://fixture.invalid/api/v3.4/detections/42?note=***redacted***" } });
  expect(JSON.stringify(output)).not.toContain("synthetic");
});

it.each([
  ["put", "synthetic%22path%3dtoken", 'synthetic"path=token'],
  ["patch", "%73yntheti%63%22path=token", 'synthetic"path=token'],
  ["delete", "s%F0%9f%94%91cret", "s🔑cret"],
])("redacts equivalent path encodings on api %s without changing the sent URL", async (leaf, spelling, credential) => {
  vi.stubEnv("SENTINEL_TOKEN", credential);
  const { calls, transport } = fake();
  const output = await run(["api", leaf, `detections/${spelling}/notes`, "--profile", "lab"], transport);
  expect(calls.map(({ url }) => url)).toEqual([`https://fixture.invalid/api/v2.5/detections/${spelling}/notes`]);
  expect(output).toMatchObject({ request: { url: "https://fixture.invalid/api/v2.5/detections/***redacted***/notes" } });
});

it.each([
  ["post", "synthetic-token", "Unexpected argument"],
  ["put", "--synthetic-token", "Unknown flag"],
  ["patch", "--synthetic-token=ignored", "Unknown flag"],
  ["delete", "-synthetic-token", "Unexpected argument"],
])("omits unchecked operands from api %s parser errors", async (leaf, operand, error) => {
  const { calls, transport } = fake();
  const output = await run(["api", leaf, "detections/42", operand, "--profile", "lab"], transport);
  expect(output).toMatchObject({ code: "VALIDATION_ERROR", error });
  expect(JSON.stringify(output)).not.toContain("synthetic-token");
  expect(calls).toEqual([]);
});

it("redacts readable file credentials from unselected token and OAuth profiles", async () => {
  const tokenFile = join(scratch, "other-token");
  const secretFile = join(scratch, "other-secret");
  writeFileSync(tokenFile, "\uFEFFsynthetic-file=token\n", { mode: 0o600 });
  writeFileSync(secretFile, "synthetic file~secret\n", { mode: 0o600 });
  writeFileSync(configPath, JSON.stringify({ version: 1, profiles: {
    lab: qux,
    otherToken: { ...qux, tokenEnv: undefined, token: { file: tokenFile } },
    otherOAuth: { ...rux, secretEnv: undefined, clientSecret: { file: secretFile } },
    missing: { ...qux, tokenEnv: undefined, token: { file: join(scratch, "missing") } },
  } }));
  const { calls, transport } = fake({ status: 200, bodyText: JSON.stringify({
    echoed: ["synthetic-file=token", "synthetic file~secret", "synthetic-file%3dtoken"],
  }) });
  const output = await run(["api", "post", "detections/synthetic-file%3dtoken", "--profile", "lab",
    "--query", "note=synthetic+file%7Esecret"], transport);
  expect(calls.map(({ url, headers }) => [url, headers.Authorization])).toEqual([
    ["https://fixture.invalid/api/v2.5/detections/synthetic-file%3dtoken?note=synthetic+file%7Esecret", "Token synthetic-token"],
  ]);
  expect(output).toMatchObject({
    request: { url: "https://fixture.invalid/api/v2.5/detections/***redacted***?note=***redacted***" },
    response: { echoed: ["***redacted***", "***redacted***", "***redacted***"] },
  });
});

it.each([["\t", "%09"], ["\n", "%0a"]])("redacts encoded controls for the credential %j without corrupting output", async (credential, spelling) => {
  vi.stubEnv("CLOUD_SECRET", credential);
  const { calls, transport } = fake();
  const output = await run(["api", "post", `detections/${spelling}`, "--profile", "lab"], transport);
  expect(calls.map(({ url }) => url)).toEqual([`https://fixture.invalid/api/v2.5/detections/${spelling}`]);
  expect(output).toEqual({
    profile: "lab",
    request: { method: "POST", url: "https://fixture.invalid/api/v2.5/detections/***redacted***" },
    status: 200,
    response: { ok: true },
  });
});
