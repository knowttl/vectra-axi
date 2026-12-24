import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, afterEach, beforeEach, expect, it, vi } from "vitest";
import { decode } from "@toon-format/toon";
import { main } from "../src/cli.js";
import { previewNoteText } from "../src/note-edit.js";
import { SecretRedactor } from "../src/redact.js";
import type { RawTransport } from "../src/session.js";

// One switch for secrets the vendor returns: showSecrets in a profile, or
// VECTRA_AXI_SHOW_SECRETS for an environment profile. Off hides them with
// one notice, on shows them, and the tool's own credential stays hidden
// either way. Synthetic fixtures cite QUX v2.5 GET /api/v2.5/sensor_token,
// GET /api/v2.5/settings/aws_connectors, GET /api/v2.5/settings/syslog_config,
// GET /api/v2.5/proxies and RUX v3.4 GET /api/v3.4/notifications/destinations/{id}/.
const scratch = mkdtempSync(join(import.meta.dirname, ".vendor-secrets-test-"));
const configPath = join(scratch, "config.json");
const qux = { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" };
const rux = { kind: "rux", origin: "https://fixture.invalid", apiVersion: "3.4", auth: "oauth",
  clientId: "synthetic-client", secretEnv: "CLOUD_SECRET" };
const environment = { VECTRA_AXI_KIND: "qux", VECTRA_AXI_ORIGIN: "https://fixture.invalid", VECTRA_AXI_API_VERSION: "2.5",
  VECTRA_AXI_AUTH: "token", VECTRA_AXI_TOKEN: "synthetic-env-token" };
const HIDDEN = "***redacted***";
type Reply = { status: number; bodyText: string; location?: string };

beforeEach(() => {
  vi.stubEnv("SENTINEL_TOKEN", "synthetic-token");
  vi.stubEnv("CLOUD_SECRET", "synthetic-secret");
  for (const name of ["VECTRA_AXI_READ_ONLY", "VECTRA_AXI_HOSTED", "VECTRA_AXI_SHOW_SECRETS", "VECTRA_AXI_PROFILE", ...Object.keys(environment)]) vi.stubEnv(name, undefined);
  vi.stubEnv("VECTRA_AXI_WRITE_LOG", join(scratch, "writes.log"));
  profiles();
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  process.exitCode = 0;
});
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

function profiles(settings: Record<string, unknown> = {}): void {
  writeFileSync(configPath, JSON.stringify({ version: 1, profiles: { lab: { ...qux, ...settings }, cloud: { ...rux, ...settings } } }));
}

function fake(...replies: Reply[]) {
  const calls: { method: string; url: string }[] = [];
  const transport: RawTransport = async (request) => {
    if (request.url.endsWith("/oauth2/token")) {
      return { status: 200, bodyText: JSON.stringify({ access_token: "synthetic-access-token", token_type: "Bearer", expires_in: 3600 }) };
    }
    calls.push({ method: request.method, url: request.url });
    return replies.shift() ?? { status: 200, bodyText: "{}" };
  };
  return { calls, transport };
}

async function run(argv: string[], transport: RawTransport, config = true): Promise<Record<string, unknown>> {
  const stdout = vi.spyOn(process.stdout, "write").mockReturnValue(true);
  await main([...argv, ...(config ? ["--config", configPath] : [])], transport);
  const output = decode(stdout.mock.calls.map(([chunk]) => chunk).join("")) as Record<string, unknown>;
  stdout.mockRestore();
  return output;
}

const notices = (output: Record<string, unknown>) =>
  ((output.help as string[] | undefined) ?? []).filter((line) => line.includes("showSecrets: true"));
const json = (body: unknown): Reply => ({ status: 200, bodyText: JSON.stringify(body) });

const typed = { id: 1, api_key: "vendor-string-key", access_key: 4242, password_hash: true, client_secret: { raw: "vendor-nested" },
  signing_key: ["vendor-list-key"], hmac_key: "", private_token: null, name: "ordinary" };

it("hides every value type under a secret field in an answer without a schema, and says so once", async () => {
  const { transport } = fake(json(typed));
  const output = await run(["api", "get", "settings/future", "--profile", "lab"], transport);
  expect(output.result).toEqual({ id: 1, api_key: HIDDEN, access_key: HIDDEN, password_hash: true, client_secret: HIDDEN,
    signing_key: HIDDEN, hmac_key: "", private_token: null, name: "ordinary" });
  expect(notices(output)).toHaveLength(1);
  expect(JSON.stringify(output)).not.toMatch(/vendor-string-key|4242|vendor-nested|vendor-list-key/);
});

it("shows every value type when the profile turns showSecrets on", async () => {
  profiles({ showSecrets: true });
  const { transport } = fake(json(typed));
  const output = await run(["api", "get", "settings/future", "--profile", "lab"], transport);
  expect(output.result).toEqual(typed);
  expect(notices(output)).toHaveLength(0);
});

it("shows vendor secrets for an environment profile with VECTRA_AXI_SHOW_SECRETS", async () => {
  for (const [name, value] of Object.entries({ ...environment, VECTRA_AXI_SHOW_SECRETS: "true" })) vi.stubEnv(name, value);
  const { transport } = fake(json(typed));
  expect((await run(["api", "get", "settings/future"], transport, false)).result).toEqual(typed);
  vi.stubEnv("VECTRA_AXI_SHOW_SECRETS", "maybe");
  expect(await run(["api", "get", "settings/future"], fake(json(typed)).transport, false))
    .toMatchObject({ code: "CONFIG_INVALID", error: "Invalid VECTRA_AXI_SHOW_SECRETS boolean" });
});

// What main printed in a hosted run, and what this version must keep there
// while showSecrets is absent. Explicit false follows the new rules, true shows.
const hostedRead = { password: "vendor-password", access_key: 4242, client_id: "vendor-client", api_key: "",
  note: `ordinary AccountKey=${HIDDEN}YWJjZA=`, otp: 123456, webhook_secret: 5,
  scanner: { scanner_key: "vendor-scanner-key", linking_key: "vendor-linking-key", client_id: "vendor-scanner-client" } };
const hostedWrite = { id: 9, api_key: "vendor-write-key", echo: "caller-input-secret" };
it.each([
  ["no setting", {}, { password: HIDDEN, access_key: 4242, client_id: "vendor-client", api_key: "", note: `ordinary AccountKey=${HIDDEN}`,
    otp: 123456, webhook_secret: 5, scanner: hostedRead.scanner }, 0,
    { id: 9, api_key: "vendor-write-key", echo: "caller-input-secret" }, "Refusing sensitive Vectra route"],
  ["showSecrets false", { showSecrets: false }, { password: HIDDEN, access_key: HIDDEN, client_id: "vendor-client", api_key: "", note: `ordinary AccountKey=${HIDDEN}`,
    otp: HIDDEN, webhook_secret: HIDDEN,
    scanner: { scanner_key: HIDDEN, linking_key: HIDDEN, client_id: "vendor-scanner-client" } }, 1,
    { id: 9, api_key: HIDDEN, echo: HIDDEN }, "Refusing a route that returns secrets while secrets are hidden"],
  ["showSecrets true", { showSecrets: true }, hostedRead, 0,
    { id: 9, api_key: "vendor-write-key", echo: HIDDEN }, undefined],
] as const)("a hosted run with %s prints raw reads, raw write results and refusals as the table says", async (_, settings, read, notice, write, refusal) => {
  vi.stubEnv("VECTRA_AXI_HOSTED", "1");
  profiles({ ...settings, writes: { allowWrites: true, operations: ["qux.detection.note.add"] } });
  const output = await run(["api", "get", "--operation", "qux.detection.show", "--path", "id=7", "--profile", "lab"], fake(json({ id: 7, summary: hostedRead })).transport);
  expect((output.result as { summary: unknown }).summary).toEqual(read);
  expect(notices(output)).toHaveLength(notice);
  const written = await run(["api", "post", "detections/7/notes", "--body", '{"password":"caller-input-secret"}', "--profile", "lab"],
    fake(json(hostedWrite)).transport);
  expect(written.response).toEqual(write);
  const secretRoute = await run(["api", "post", "sensor_token", "--profile", "lab"], fake(json({ token: "vendor-sensor-token" })).transport);
  if (refusal) expect(secretRoute).toMatchObject({ code: "OPERATION_BLOCKED", error: refusal });
  else expect(secretRoute).toMatchObject({ response: { token: "vendor-sensor-token" } });
});

it("gives no notice when only empty or null values sit under secret fields", async () => {
  const output = await run(["api", "get", "settings/future", "--profile", "lab"], fake(json({ id: 1, api_key: "", token: null })).transport);
  expect(output.result).toEqual({ id: 1, api_key: "", token: HIDDEN });
  expect(notices(output)).toHaveLength(0);
});

it("gives no notice when field selection leaves the hidden value out", async () => {
  const body = { proxies: [{ id: 1, address: "192.0.2.1", considerProxy: true, source: "user", password: "vendor-proxy-password" }] };
  const all = await run(["api", "get", "--operation", "qux.proxy.list", "--profile", "lab"], fake(json(body)).transport);
  expect(JSON.stringify(all)).not.toContain("vendor-proxy-password");
  const selected = await run(["api", "get", "--operation", "qux.proxy.list", "--fields", "id", "--profile", "lab"], fake(json(body)).transport);
  expect(JSON.stringify(selected)).not.toContain(HIDDEN);
  expect(notices(selected)).toHaveLength(0);
});

it.each([
  ["the sensor token", "/api/v2.5/sensor_token"],
  ["the AWS connector credentials", "/api/v2.5/settings/aws_connectors"],
  ["a trailing dot", "/api/v2.5/sensor_token."],
  ["a trailing comma", "/api/v2.5/settings/aws_connectors,"],
  ["a format suffix", "/api/v2.5/sensor_token.json"],
  ["a relative path", "sensor_token"],
])("refuses %s before anything is sent while secrets are hidden, and sends it when they are shown", async (_name, path) => {
  const hidden = fake();
  expect(await run(["api", "get", path, "--profile", "lab"], hidden.transport))
    .toMatchObject({ code: "OPERATION_BLOCKED", help: expect.arrayContaining([expect.stringContaining("showSecrets: true")]) });
  expect(hidden.calls).toEqual([]);
  vi.stubEnv("VECTRA_AXI_HOSTED", "1");
  expect(await run(["api", "post", path, "--profile", "lab"], fake().transport)).toMatchObject({ code: "OPERATION_BLOCKED" });
  vi.stubEnv("VECTRA_AXI_HOSTED", undefined);
  profiles({ showSecrets: true });
  const shown = fake(json({ token: "vendor-sensor-token" }));
  expect(await run(["api", "get", path, "--profile", "lab"], shown.transport)).toMatchObject({ result: { token: "vendor-sensor-token" } });
  expect(shown.calls).toHaveLength(1);
});

it.each([
  "/api/v2.5/oauth2/token", "/api/v2.5/oauth2/token.", "/api/v2.5/oauth2/token,", "/api/v2.5/oauth2/token.json", "/api/v2.5/OAuth2/Token", "/api/v2.5/oauth2/token%20",
])("refuses the tool's own token route %s even with showSecrets on", async (path) => {
  profiles({ showSecrets: true });
  for (const argv of [["api", "get", path], ["api", "post", path, "--body", "{}"]]) {
    const { calls, transport } = fake();
    expect(await run([...argv, "--profile", "lab"], transport)).toMatchObject({ code: "OPERATION_BLOCKED", error: "Refusing the tool's own token route" });
    expect(calls).toEqual([]);
  }
});

it("never shows the tool's own credential or access token, also with showSecrets on", async () => {
  profiles({ showSecrets: true });
  const forms = (secret: string) => [secret, encodeURIComponent(secret), JSON.stringify(secret).slice(1, -1)]
    .concat([0, 1, 2].flatMap((pad) => {
      const encoded = Buffer.from(`${"x".repeat(pad)}${secret}tail`).toString("base64");
      return [encoded, encoded.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "")];
    }));
  const body = { echo: [...forms("synthetic-secret"), ...forms("synthetic-access-token"), ...forms("synthetic-client:synthetic-secret")].join(" ") };
  const output = await run(["api", "get", "settings/future", "--profile", "cloud"], fake(json(body)).transport);
  const text = JSON.stringify(output);
  for (const secret of ["synthetic-secret", "synthetic-access-token", "synthetic-client:synthetic-secret"]) {
    expect(text).not.toContain(secret);
    for (const offset of [0, 1, 2]) {
      const core = Buffer.concat([Buffer.alloc(offset), Buffer.from(secret)]).toString("base64")
        .slice(Math.ceil(offset * 8 / 6), Math.floor((offset + secret.length) * 8 / 6));
      expect(text).not.toContain(core);
      expect(text).not.toContain(core.replaceAll("+", "-").replaceAll("/", "_"));
    }
  }
});

it("hides URL-encoded and JSON-escaped base64 forms of the tool's own credential", async () => {
  vi.stubEnv("CLOUD_SECRET", "synthetic?>?~secret?>?~");
  profiles({ showSecrets: true });
  const encoded = [0, 1, 2].map((pad) => Buffer.from(`${"x".repeat(pad)}synthetic?>?~secret?>?~tail`).toString("base64"));
  const body = { echo: encoded.flatMap((text) => [encodeURIComponent(text), text.replaceAll("/", "\\/")]).join(" ") };
  const output = await run(["api", "get", "settings/future", "--profile", "cloud"], fake(json(body)).transport);
  const text = JSON.stringify(output.result);
  for (const offset of [0, 1, 2]) {
    const bytes = Buffer.from("synthetic?>?~secret?>?~");
    const core = Buffer.concat([Buffer.alloc(offset), bytes]).toString("base64")
      .slice(Math.ceil(offset * 8 / 6), Math.floor((offset + bytes.length) * 8 / 6));
    expect(core).toMatch(/[+/]/);
    expect(text).not.toContain(encodeURIComponent(core));
    expect(text).not.toContain(JSON.stringify(core.replaceAll("/", "\\/")).slice(1, -1));
  }
  expect(notices(output)).toHaveLength(0);
});

it("hides a client ID paired with an empty secret field without a notice for the empty value", async () => {
  const output = await run(["api", "get", "settings/future", "--profile", "lab"],
    fake(json({ client_id: "vendor-client-id", api_key: "" }), json({ api_key: "" })).transport);
  expect(output.result).toEqual({ client_id: HIDDEN, api_key: "" });
  expect(notices(output)).toHaveLength(1);
  const empty = await run(["api", "get", "settings/future", "--profile", "lab"], fake(json({ api_key: "" })).transport);
  expect(empty.result).toEqual({ api_key: "" });
  expect(notices(empty)).toHaveLength(0);
});

it("gives no notice when a hidden vendor value is dropped and the output holds the placeholder text", async () => {
  for (const tag of [HIDDEN, "synthetic-token"]) {
    const output = await run(["host", "tag", "list", "--id", "7", "--profile", "lab"],
      fake(json({ tags: [tag], secret: "vendor-dropped-secret" })).transport);
    expect(output).toMatchObject({ tags: [HIDDEN] });
    expect(JSON.stringify(output)).not.toMatch(/vendor-dropped-secret|synthetic-token/);
    expect(notices(output)).toHaveLength(0);
  }
});

it("fails closed on an invalid VECTRA_AXI_SHOW_SECRETS value with a file profile too", async () => {
  vi.stubEnv("VECTRA_AXI_SHOW_SECRETS", "yes");
  const { calls, transport } = fake(json({ password: "vendor-password" }));
  expect(await run(["api", "get", "settings/future", "--profile", "lab"], transport))
    .toMatchObject({ code: "CONFIG_INVALID", error: "Invalid VECTRA_AXI_SHOW_SECRETS boolean" });
  expect(calls).toEqual([]);
});

it("hides more vendor secret names and text forms, and searches a credentials object field by field", async () => {
  const body = { scanner_key: "v1", linking_key: "v2", apiKey: "v3", bearer_token: "v4", tokens: ["v5"], passphrase: "v6",
    scanner: { id: 1, key: "v7" }, other: { key: "kept" }, credentials: { username: "kept", password: "v8" },
    note: "a?access_token=v9&b=2 Authorization: Bearer v10, X-ApiKeys: accessKey=v11\nnext https://blob.invalid/?sig=v12#frag" };
  const output = await run(["api", "get", "settings/future", "--profile", "lab"], fake(json(body)).transport);
  expect(output.result).toEqual({ scanner_key: HIDDEN, linking_key: HIDDEN, apiKey: HIDDEN, bearer_token: HIDDEN, tokens: HIDDEN, passphrase: HIDDEN,
    scanner: { id: 1, key: HIDDEN }, other: { key: "kept" }, credentials: { username: "kept", password: HIDDEN },
    note: `a?access_token=${HIDDEN}&b=2 Authorization: Bearer ${HIDDEN}, X-ApiKeys: ${HIDDEN}\nnext https://blob.invalid/?sig=${HIDDEN}#frag` });
  expect(notices(output)).toHaveLength(1);
});

it("a truncated value never cuts a hidden value and still shows it as hidden", async () => {
  for (const prefix of ["x".repeat(1190), "x".repeat(5000)]) {
    const output = await run(["api", "get", "settings/future", "--profile", "lab"], fake(json({ note: `${prefix} AccountKey=vendor-account-key` })).transport);
    const note = (output.result as { note: string }).note;
    expect(note).toContain("(truncated,");
    expect(note).toContain(HIDDEN);
    expect(note).not.toContain("vendor-account-key");
    expect(notices(output)).toHaveLength(1);
  }
});

it("keeps private key blocks and JWTs hidden with showSecrets on", async () => {
  profiles({ showSecrets: true });
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ2ZW5kb3IifQ.c2lnbmF0dXJl";
  const body = { key: "-----BEGIN PRIVATE KEY-----\nvendor\n-----END PRIVATE KEY-----", session: jwt, password: "shown-password" };
  const output = await run(["api", "get", "settings/future", "--profile", "lab"], fake(json(body)).transport);
  expect(output.result).toEqual({ key: HIDDEN, session: HIDDEN, password: "shown-password" });
});

const destination = { id: "d1", destination_type: "webhook", title: "ops", enabled: true,
  config: { destination_params: { url: "https://hooks.invalid/path?token=vendor-webhook-token", secret: "vendor-hmac-secret" } } };

it("follows the switch for notification webhook secrets in a named read", async () => {
  const hidden = await run(["notification", "destination", "show", "--id", "d1", "--profile", "cloud"], fake(json({ destination })).transport);
  expect(JSON.stringify(hidden)).not.toMatch(/vendor-webhook-token|vendor-hmac-secret/);
  expect(notices(hidden)).toHaveLength(1);
  profiles({ showSecrets: true });
  const shown = await run(["notification", "destination", "show", "--id", "d1", "--profile", "cloud"], fake(json({ destination })).transport);
  expect(shown).toMatchObject({ config: { destination_params: { url: destination.config.destination_params.url, secret: "vendor-hmac-secret" } } });
  expect(notices(shown)).toHaveLength(0);
});

it("keeps hiding notification secrets in a write preview with showSecrets on", async () => {
  profiles({ showSecrets: true });
  const file = join(scratch, "destination.json");
  writeFileSync(file, JSON.stringify({ destination_type: "webhook", title: "ops", config: { destination_params: { url: "https://hooks.invalid/new?token=caller-webhook-token" } } }));
  const output = await run(["notification", "destination", "edit", "--id", "d1", "--config-file", file, "--profile", "cloud"],
    fake(json({ destination }), json({ destinations: [destination] })).transport);
  expect(output).toMatchObject({ operation: "rux.notification-destination.edit" });
  expect(JSON.stringify(output)).not.toMatch(/vendor-webhook-token|vendor-hmac-secret|caller-webhook-token/);
});

const syslog = { syslog_servers: [{ host: "198.51.100.7", port: 514, tls_key: "vendor-tls-key", password: "vendor-syslog-password" }] };

it("follows the switch for syslog export settings read raw", async () => {
  const hidden = await run(["api", "get", "settings/syslog_config", "--profile", "lab"], fake(json(syslog)).transport);
  expect(JSON.stringify(hidden)).not.toMatch(/vendor-tls-key|vendor-syslog-password/);
  expect(notices(hidden)).toHaveLength(1);
  profiles({ showSecrets: true });
  expect((await run(["api", "get", "settings/syslog_config", "--profile", "lab"], fake(json(syslog)).transport)).result).toEqual(syslog);
});

it.each([
  "settings/syslog_config.json", "settings/syslog_config.", "settings/syslog_config,", "settings/syslog_config%20",
  "settings/kafka_config.json", "settings/kafka_config.", "settings/kafka_config,",
])("hides export settings secrets read raw as %s while the switch is off", async (path) => {
  const hidden = await run(["api", "get", path, "--profile", "lab"], fake(json(syslog)).transport);
  expect(JSON.stringify(hidden)).not.toMatch(/vendor-tls-key|vendor-syslog-password/);
});

it("keeps hiding syslog secrets in the set preview with showSecrets on", async () => {
  profiles({ showSecrets: true });
  const file = join(scratch, "syslog.json");
  writeFileSync(file, JSON.stringify({ syslog_servers: [{ host: "198.51.100.8", port: 514, password: "caller-syslog-password" }] }));
  const output = await run(["setting", "syslog", "set", "--config-file", file, "--profile", "lab"], fake(json(syslog)).transport);
  expect(output).toMatchObject({ operation: "qux.setting.syslog.set" });
  expect(JSON.stringify(output)).not.toMatch(/vendor-tls-key|vendor-syslog-password|caller-syslog-password/);
});

it("follows the switch for write results and keeps the caller's own input hidden", async () => {
  const body = '{"note":"text","password":"caller-input-secret"}';
  const answer = json({ id: 9, secret: "vendor-returned-secret", echo: "caller-input-secret" });
  const hidden = await run(["api", "post", "detections/7/notes", "--body", body, "--profile", "lab"], fake(answer).transport);
  expect(hidden.response).toEqual({ id: 9, secret: HIDDEN, echo: HIDDEN });
  expect(notices(hidden)).toHaveLength(1);
  profiles({ showSecrets: true });
  const shown = await run(["api", "post", "detections/7/notes", "--body", body, "--profile", "lab"],
    fake(json({ id: 9, secret: "vendor-returned-secret", echo: "caller-input-secret" })).transport);
  expect(shown.response).toEqual({ id: 9, secret: "vendor-returned-secret", echo: HIDDEN });
});

it("hides credential-named fields in a raw write answer while the switch is off", async () => {
  const answer = () => json({ id: 9, api_key: "vendor-returned-api-key", client_id: "vendor-client-id" });
  const hidden = await run(["api", "post", "detections/7/notes", "--body", "{}", "--profile", "lab"], fake(answer()).transport);
  expect(hidden.response).toEqual({ id: 9, api_key: HIDDEN, client_id: HIDDEN });
  expect(notices(hidden)).toHaveLength(1);
  profiles({ showSecrets: true });
  const shown = await run(["api", "post", "detections/7/notes", "--body", "{}", "--profile", "lab"], fake(answer()).transport);
  expect(shown.response).toEqual({ id: 9, api_key: "vendor-returned-api-key", client_id: "vendor-client-id" });
});

it.each([false, true])("hides the caller's own notification secrets in a write preview without a notice (showSecrets %s)", async (showSecrets) => {
  profiles({ showSecrets });
  const file = join(scratch, "new-destination.json");
  writeFileSync(file, JSON.stringify({ destination_type: "webhook", title: "new",
    config: { destination_params: { url: "https://hooks.invalid/new", secret: "short" } } }));
  const output = await run(["notification", "destination", "create", "--config-file", file, "--profile", "cloud"],
    fake(json({ destinations: [] })).transport);
  expect(output).toMatchObject({ operation: "rux.notification-destination.create",
    after: { config: { destination_params: { secret: HIDDEN } } } });
  expect(notices(output)).toHaveLength(0);
});

it("follows the switch in error texts that carry the vendor's reason", async () => {
  const reason = { status: 403, bodyText: JSON.stringify({ detail: "Denied for AccountKey=vendor-account-key" }) };
  const hidden = await run(["api", "post", "detections/7/notes", "--body", "{}", "--profile", "lab"], fake(reason).transport);
  expect(hidden).toMatchObject({ code: "ACCESS_DENIED", error: `The API refused the write with HTTP 403 and nothing was changed: Denied for AccountKey=${HIDDEN}` });
  expect(notices(hidden)).toHaveLength(1);
  profiles({ showSecrets: true });
  const shown = await run(["api", "post", "detections/7/notes", "--body", "{}", "--profile", "lab"], fake(reason).transport);
  expect(shown).toMatchObject({ error: "The API refused the write with HTTP 403 and nothing was changed: Denied for AccountKey=vendor-account-key" });
  expect(notices(shown)).toHaveLength(0);
});

it.each([401, 403])("keeps the vendor's reason out of a hosted HTTP %s refusal without the switch", async (status) => {
  vi.stubEnv("VECTRA_AXI_HOSTED", "1");
  profiles({ writes: { allowWrites: true, operations: ["qux.detection.note.add"] } });
  const output = await run(["api", "post", "detections/7/notes", "--body", "{}", "--profile", "lab"],
    fake({ status, bodyText: JSON.stringify({ detail: "Bad creds token=vendor-err-token" }) }).transport);
  expect(output).toMatchObject({ error: `The API refused the write with HTTP ${status} and nothing was changed` });
  expect(JSON.stringify(output)).not.toContain("vendor-err-token");
});

it.each([
  ["a note edit or delete preview", (text: string) => previewNoteText(text), 1200],
])("never prints a piece of a hidden value from %s", (_name, preview, limit) => {
  const redactor = new SecretRedactor();
  for (let offset = 1; offset < 60; offset++) {
    const text = redactor.payload(`${"x".repeat(limit - offset)} token=vendor-note-token ${"y".repeat(50)}`) as string;
    const { value, hidden } = redactor.finish(preview(text));
    expect(value).not.toMatch(/\u{F8FF}|vendor-note-token/u);
    expect(value).toContain(HIDDEN);
    expect(hidden).toBe(true);
  }
});

it("never prints a piece of a hidden value from the home view's detection columns", async () => {
  const row = (offset: number) => ({ id: offset, detection_type: `${"x".repeat(80 - offset)} token=vendor-type-token`,
    state: `${"s".repeat(80 - offset)} token=vendor-state-token`, threat: 1, certainty: 1 });
  const rows = Array.from({ length: 40 }, (_, index) => row(index + 1));
  const output = await run(["--profile", "lab"], fake(json({ count: rows.length, next: null, results: rows })).transport);
  const text = JSON.stringify(output);
  expect(text).toContain(HIDDEN);
  expect(text).not.toMatch(/\u{F8FF}|vendor-type-token|vendor-state-token/u);
});

it("turns any piece of a hidden value left by a cut into the placeholder, and leaves other private-use text alone", () => {
  const redactor = new SecretRedactor();
  const marked = redactor.payload("token=vendor-cut-token") as string;
  const at = marked.indexOf("\u{F8FF}");
  const tail = marked.slice(at);
  for (const piece of [marked.slice(0, at + 2), marked.slice(0, at + 10), `${marked.slice(0, at + 10)} after`, marked.slice(0, -1),
    `before ${marked.slice(at + 30)}`, `${tail.slice(-2)} after`, `${tail.slice(-5)} after`, `x ${tail.slice(-5)}`]) {
    const { value, hidden } = redactor.finish(piece);
    expect(value).not.toContain("\u{F8FF}");
    expect(value).toContain(HIDDEN);
    expect(hidden).toBe(true);
  }
  for (const text of ["Apple \u{F8FF} logo", "Apple \u{F8FF}", "\u{F8FF} Apple"]) expect(redactor.finish(text)).toEqual({ value: text, hidden: false });
});

it("gives no notice for a text secret that is already the placeholder or the tool's own hidden credential", async () => {
  const body = { note: `a?token=${HIDDEN}&b=2 Authorization: Bearer synthetic-token, X-ApiKeys: accessKey=${HIDDEN}; secretKey=${HIDDEN}` };
  const output = await run(["api", "get", "settings/future", "--profile", "lab"], fake(json(body)).transport);
  expect(output.result).toEqual({ note: `a?token=${HIDDEN}&b=2 Authorization: Bearer ${HIDDEN}, X-ApiKeys: accessKey=${HIDDEN}; secretKey=${HIDDEN}` });
  expect(notices(output)).toHaveLength(0);
});

it("hides before it cuts the vendor's reason, so no piece of the tool's own credential is printed", async () => {
  const reason = { status: 403, bodyText: JSON.stringify({ detail: `${"x".repeat(495)}synthetic-token and more` }) };
  const output = await run(["api", "post", "detections/7/notes", "--body", "{}", "--profile", "lab"], fake(reason).transport);
  expect(output).toMatchObject({ code: "ACCESS_DENIED" });
  expect(String(output.error)).not.toContain("synth");
  expect(String(output.error)).toContain(HIDDEN);
});

it("hides a scanner or linking key inside lists and nested objects", async () => {
  const body = { scanners: [{ id: 1, key: "vendor-scanner-a" }], linking: [{ key: "vendor-linking-b" }],
    sensor_linking_info: { items: [{ key: "vendor-linking-c" }] }, other: [{ key: "kept" }] };
  const output = await run(["api", "get", "settings/future", "--profile", "lab"], fake(json(body)).transport);
  expect(output.result).toEqual({ scanners: [{ id: 1, key: HIDDEN }], linking: [{ key: HIDDEN }],
    sensor_linking_info: { items: [{ key: HIDDEN }] }, other: [{ key: "kept" }] });
  expect(notices(output)).toHaveLength(1);
});

it.each([
  ["lowercase", (escape: string) => escape.toLowerCase()],
  ["mixed-case", (escape: string, at: number) => at % 2 ? escape.toLowerCase() : escape],
])("hides %s percent-encoded forms of the tool's own credential", async (name, change) => {
  vi.stubEnv("CLOUD_SECRET", "synthetic?>?~secret?>?~");
  profiles({ showSecrets: true });
  const lower = (text: string) => encodeURIComponent(text).replace(/%[0-9A-F]{2}/g, (escape, at: number) => change(escape, at));
  const encoded = [0, 1, 2].map((pad) => Buffer.from(`${"x".repeat(pad)}synthetic?>?~secret?>?~tail`).toString("base64"));
  const body = { echo: [lower("synthetic?>?~secret?>?~"), ...encoded.map(lower)].join(" ") };
  const output = await run(["api", "get", "settings/future", "--profile", "cloud"], fake(json(body)).transport);
  const text = JSON.stringify(output.result);
  if (name === "mixed-case") expect(body.echo).toMatch(/%[0-9A-F]{2}.*%[0-9a-f]{2}|%[0-9a-f]{2}.*%[0-9A-F]{2}/);
  expect(text).not.toContain(lower("synthetic?>?~secret?>?~"));
  expect(text).not.toMatch(/%2[bBfF]|%3[fFeE]/);
  expect(notices(output)).toHaveLength(0);
});

it.each(["%", "%2", "%2f", "%%", "100%a"])("hides the tool's own credential right after %s", (before) => {
  for (const key of ["abc?def/ghi+1:2~", "2f?bar>key/1+2~", "key10?a>b/c+d~"]) {
    const redactor = new SecretRedactor();
    redactor.addCredential(key);
    for (const change of [(escape: string) => escape, (escape: string) => escape.toLowerCase()]) {
      const form = encodeURIComponent(key).replace(/%[0-9A-F]{2}/g, change);
      expect(redactor.text(`x ${before}${form} y ${form.toUpperCase()}`)).toBe(`x ${before}${HIDDEN} y ${form.toUpperCase()}`);
    }
  }
});

it("keeps counts and flags readable and hides numbers and booleans only under a secret name", async () => {
  const body = { token_count: 5, password_attacks: 3, has_token: true, password: 0, a: { client_id: "vendor-a", password: 0 },
    b: { client_id: "vendor-b", access_key: 4242 }, c: { client_id: "kept", has_token: true } };
  const output = await run(["api", "get", "settings/future", "--profile", "lab"], fake(json(body)).transport);
  expect(output.result).toEqual({ token_count: 5, password_attacks: 3, has_token: true, password: HIDDEN,
    a: { client_id: HIDDEN, password: HIDDEN }, b: { client_id: HIDDEN, access_key: HIDDEN }, c: { client_id: "kept", has_token: true } });
});

it("keeps the tool's own secret the plain placeholder without a notice when a vendor returns it under a secret name", async () => {
  const echoed = { id: "d1", destination_type: "webhook", title: "ops", enabled: true,
    config: { destination_params: { url: "synthetic-secret", secret: "synthetic-secret" } } };
  const output = await run(["notification", "destination", "show", "--id", "d1", "--profile", "cloud"], fake(json({ destination: echoed })).transport);
  expect(output).toMatchObject({ config: { destination_params: { url: HIDDEN, secret: HIDDEN } } });
  expect(JSON.stringify(output)).not.toContain("synthetic-secret");
  expect(notices(output)).toHaveLength(0);
});

// The text patterns as this version applies them, replacing every match.
const PATTERNS = [/(\bAccountKey=)[^;\s]+/gi, /([?&]sig=)[^&\s#]+/gi, /(\b(?:access_|id_|refresh_|auth_)?token=)[^&\s#;]+/gi,
  /(\bAuthorization:[ \t]*Bearer[ \t]+)[^\s,;]+/gi, /(\bX-ApiKeys:[ \t]*)[^\r\n]+/gi];
const replaceAll = (text: string) => PATTERNS.reduce((result, pattern) => result.replace(pattern, `$1${HIDDEN}`), text);

it("hides every generated secret beside a placeholder wherever replacing every match hides it", () => {
  let seed = 20261224;
  const next = () => { seed = (seed * 1103515245 + 12345) % 2 ** 31; return seed / 2 ** 31; };
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const prefixes = ["AccountKey=", "https://blob.invalid/x?sig=", "a?token=", "access_token=", "Authorization: Bearer ", "X-ApiKeys: "];
  const shapes: ((p: string, s: string) => string)[] = [(p, s) => `${p}${s}`, (p, s) => `${s}${p}`, (p, s) => `${p}${s}${p}`,
    (p, s) => `${p},${s}`, (p, s) => `${p};${s}`, (p, s) => `${p} ${s}`, (p, s) => `accessKey=${p}; secretKey=${s}`, (p, s) => `${s}=${p}`,
    (p, s) => `token=${s}=${p}`, (p, s) => `"${p}"${s}`, (p, s) => `accessKey=${p}, ${s}`, (p, s) => `${p}, secret=${s}`];
  const redactor = new SecretRedactor();
  let hiddenByAll = 0;
  for (let round = 0; round < 300; round++) {
    const secret = Array.from({ length: 6 + Math.floor(next() * 20) }, () => alphabet[Math.floor(next() * alphabet.length)]).join("")
      + ["", "=", "=="][Math.floor(next() * 3)];
    for (const prefix of prefixes) for (const shape of shapes) {
      const text = `${prefix}${shape(HIDDEN, secret)} end`;
      if (replaceAll(text).includes(secret)) continue;
      hiddenByAll++;
      expect(redactor.finish(redactor.payload(text)).value, text).not.toContain(secret);
    }
  }
  expect(hiddenByAll).toBeGreaterThan(300 * prefixes.length * 5);
});

it.each([
  `X-ApiKeys: accessKey=${HIDDEN}; secretKey=c2VjcmV0=`, `AccountKey=${HIDDEN}YWJj=`, `x?sig=${HIDDEN}YWJj=`, `token=${HIDDEN},secret=real=`,
  `Authorization: Bearer ${HIDDEN}YWJj=`, `X-ApiKeys: realsecret=${HIDDEN}`, `token=realsecret=${HIDDEN}`,
])("hides %s with the notice", (text) => {
  const redactor = new SecretRedactor();
  expect(redactor.finish(redactor.payload(text))).toEqual({ value: replaceAll(text), hidden: true });
});

it("leaves an exact placeholder or the mark alone without a notice, and hides around it otherwise", () => {
  const redactor = new SecretRedactor();
  redactor.notificationSecrets({ config: { destination_params: { url: "vendor-webhook-secret" } } }, false, true, true);
  for (const text of [`token=${HIDDEN}`, `token="${HIDDEN}"`, `token='${HIDDEN}'`, `X-ApiKeys: accessKey=${HIDDEN}; secretKey=${HIDDEN}`]) {
    expect(redactor.finish(redactor.payload(text))).toEqual({ value: text, hidden: false });
  }
  expect(redactor.finish(redactor.payload("X-ApiKeys: accessKey=vendor-webhook-secret; secretKey=vendor-webhook-secret")))
    .toEqual({ value: `X-ApiKeys: accessKey=${HIDDEN}; secretKey=${HIDDEN}`, hidden: true });
});

it("hides numbers under compound secret names and one-time codes, and keeps counts and flags readable", async () => {
  const body = { webhook_secret: 5, smtp_password: 1234, api_token: 99, reset_token: 7, signing_key: 3,
    passcode: "vendor-passcode", otp: 123456, totp: 654321, one_time_code: "vendor-code", mfa_code: 111111, verification_code: 222222,
    token_count: 5, password_attacks: 3, api_key_count: 2, has_token: true, mfa_enabled: false };
  const output = await run(["api", "get", "settings/future", "--profile", "lab"], fake(json(body)).transport);
  expect(output.result).toEqual({ webhook_secret: HIDDEN, smtp_password: HIDDEN, api_token: HIDDEN, reset_token: HIDDEN, signing_key: HIDDEN,
    passcode: HIDDEN, otp: HIDDEN, totp: HIDDEN, one_time_code: HIDDEN, mfa_code: HIDDEN, verification_code: HIDDEN,
    token_count: 5, password_attacks: 3, api_key_count: 2, has_token: true, mfa_enabled: false });
  expect(notices(output)).toHaveLength(1);
});

// A field whose name says it holds a secret, at any depth, beside fields
// whose names only mention one.
const secretNamedBody = { id: 19, name: "web-01", api_token: "vendor-api-token-1", webhookSecret: "vendor-webhook-1", smtp_password: "short",
  passcode: 482913, nested: { config: { x_auth_token: "vendor-nested-token" } }, list: [{ apiKey: "vendor-list-key-1" }],
  summary: "echo vendor-api-token-1 and short",
  password_last_set: "2026-01-01", token_type: "Bearer", token_count: 3, next_page_token: "page-2-cursor", secret_name: "ordinary-name",
  key: "plain-key", detection_key: "det-1", is_token: true, token_expiry: null };
const directShown = { ...secretNamedBody, api_token: HIDDEN, webhookSecret: HIDDEN, smtp_password: HIDDEN, passcode: HIDDEN,
  nested: { config: { x_auth_token: HIDDEN } }, list: [{ apiKey: HIDDEN }], summary: `echo ${HIDDEN} and short` };
// 0.1.15 hid every string under a name with token, secret, password or authorization in it, also inside other text.
const hostedShown = { ...secretNamedBody, api_token: HIDDEN, webhookSecret: HIDDEN, smtp_password: HIDDEN,
  nested: { config: { x_auth_token: HIDDEN } }, summary: `echo ${HIDDEN} and ${HIDDEN}`,
  password_last_set: HIDDEN, token_type: HIDDEN, next_page_token: HIDDEN, secret_name: HIDDEN };

it("hides every secret-named field at any depth in a named read, and its echo in other text, with one notice", async () => {
  const output = await run(["host", "show", "--id", "19", "--full", "--profile", "lab"], fake(json(secretNamedBody)).transport);
  expect(output.host).toEqual(directShown);
  expect(notices(output)).toHaveLength(1);
});

it("hides secret-named fields in a write answer and a preview", async () => {
  const written = await run(["api", "post", "hosts/19/notes", "--body", "{}", "--profile", "lab"], fake(json(secretNamedBody)).transport);
  expect(JSON.stringify(written)).not.toMatch(/vendor-api-token-1|vendor-webhook-1|vendor-nested-token|vendor-list-key-1|482913|"short"/);
  expect(notices(written)).toHaveLength(1);
  const redactor = new SecretRedactor();
  expect(redactor.finish(redactor.payload(secretNamedBody, { hide: true, mark: false })).value).toEqual(directShown);
});

it("hides a secret-named field's value in the vendor's reason for a refused write", async () => {
  const reason = { status: 403, bodyText: JSON.stringify({ detail: "Denied: vendor-error-token-1 is revoked", api_token: "vendor-error-token-1" }) };
  const output = await run(["api", "post", "detections/7/notes", "--body", "{}", "--profile", "lab"], fake(reason).transport);
  expect(output).toMatchObject({ code: "ACCESS_DENIED", error: `The API refused the write with HTTP 403 and nothing was changed: Denied: ${HIDDEN} is revoked` });
});

it("hides in a hosted run everything 0.1.15 hid by name, in named reads and raw write answers, without a notice", async () => {
  vi.stubEnv("VECTRA_AXI_HOSTED", "1");
  profiles({ writes: { allowWrites: true, operations: ["qux.detection.note.add"] } });
  const read = await run(["host", "show", "--id", "19", "--full", "--profile", "lab"], fake(json(secretNamedBody)).transport);
  expect(read.host).toEqual(hostedShown);
  expect(notices(read)).toHaveLength(0);
  const written = await run(["api", "post", "hosts/19/notes", "--body", "{}", "--profile", "lab"], fake(json(secretNamedBody)).transport);
  expect(written.response).toEqual(hostedShown);
  expect(notices(written)).toHaveLength(0);
});

it("shows secret-named fields with showSecrets on, and never the tool's own credential", async () => {
  profiles({ showSecrets: true });
  const output = await run(["host", "show", "--id", "19", "--full", "--profile", "lab"],
    fake(json({ ...secretNamedBody, own: "synthetic-token" })).transport);
  expect(output.host).toEqual({ ...secretNamedBody, own: HIDDEN });
});

it.each([
  ["an echo of the tool's credential", { api_token: HIDDEN, msg: "synthetic-token" }],
  ["a text that is already hidden", { api_token: HIDDEN, summary: `already ${HIDDEN}` }],
])("adds no notice when a secret-named field holds the placeholder beside %s", async (_name, fields) => {
  const output = await run(["host", "show", "--id", "19", "--full", "--profile", "lab"], fake(json({ id: 19, name: "web-01", ...fields })).transport);
  expect(output.host).toEqual({ id: 19, name: "web-01", ...fields, ...("msg" in fields ? { msg: HIDDEN } : {}) });
  expect(notices(output)).toHaveLength(0);
});

it("hides a long hidden number in other text and in the vendor's reason", async () => {
  const output = await run(["host", "show", "--id", "19", "--full", "--profile", "lab"],
    fake(json({ id: 19, passcode: 48291345, summary: "code 48291345" })).transport);
  expect(output.host).toEqual({ id: 19, passcode: HIDDEN, summary: `code ${HIDDEN}` });
  const refused = await run(["api", "post", "detections/7/notes", "--body", "{}", "--profile", "lab"],
    fake({ status: 403, bodyText: JSON.stringify({ detail: "Bad code 48291345", passcode: 48291345 }) }).transport);
  expect(refused.error).toContain(`Bad code ${HIDDEN}`);
});

it("hides one-time codes in camel case and keeps result codes readable", async () => {
  const codes = { userOtp: "12345678", userTOTP: "87654321", user_otp: "11223344" }, results = { token_status_code: "T-401", password_error_code: "ERR_BAD_PASS" };
  const output = await run(["host", "show", "--id", "19", "--full", "--profile", "lab"], fake(json({ id: 19, ...codes, ...results })).transport);
  expect(output.host).toEqual({ id: 19, userOtp: HIDDEN, userTOTP: HIDDEN, user_otp: HIDDEN, ...results });
});

it("follows the vendor's own next link in a direct run when a hidden value stands in it", async () => {
  const next = "https://fixture.invalid/api/v2.5/hosts?page=2&page_size=100";
  const { calls, transport } = fake(json({ count: 2, next, results: [{ id: 1, name: "h1", api_token: "page_size=100" }] }), json({ count: 2, next: null, results: [{ id: 2, name: "h2" }] }));
  const output = await run(["host", "list", "--limit", "2", "--profile", "lab"], transport);
  expect(calls.map(({ url }) => url)[1]).toBe(next);
  expect(output.code).toBeUndefined();
});

const ownInLink: [string, string][] = [
  ["as written", "hosts?page=synthetic-token"],
  ["with an escaped letter", "hosts?page=synt%68etic-token"],
  ["encoded twice", "hosts?page=synt%2568etic-token"],
  ["encoded three times", "hosts?page=synt%252568etic-token"],
  ["encoded more often than the tool decodes", `hosts?page=synt%${"25".repeat(20)}68etic-token`],
  ["next to an invalid escape", "hosts?page=%zz%ffsynt%2568etic-token"],
  ["split by a tab the URL parser drops", "hosts?page=synt\thetic-token"],
  ["in a query name", "hosts?synt%2568etic-token=1"],
  ["in the path", "hosts/synt%2568etic-token?page=2"],
  ["in the fragment", "hosts?page=2#synt%2568etic-token"],
];

it.each<[string, string, object]>([
  ...ownInLink.map(([name, link]): [string, string, object] => [name, link, {}]),
  ["inside a longer vendor value", "hosts?page=xsynthetic-token-long", { api_token: "xsynthetic-token-long" }],
])("never follows or saves a next link that holds the tool's own credential %s", async (_name, link, field) => {
  const reply = () => json({ count: 2, next: `https://fixture.invalid/api/v2.5/${link}`, results: [{ id: 1, name: "h1", ...field }] });
  const cut = await run(["host", "list", "--limit", "1", "--profile", "lab"], fake(reply()).transport);
  expect(JSON.stringify(cut)).not.toMatch(/etic-token(?!-long)/);
  if (typeof cut.cursor === "string") expect(Buffer.from(cut.cursor, "base64url").toString()).not.toContain("etic-token");
  const { calls, transport } = fake(reply(), json({ count: 2, next: null, results: [] }));
  const refused = await run(["host", "list", "--limit", "2", "--profile", "lab"], transport);
  expect(calls).toHaveLength(1);
  expect(JSON.stringify(refused)).toContain("DESTINATION_DENIED");
  expect(JSON.stringify(refused)).toContain("h1");
});

it("never follows a next link with user information", async () => {
  const { calls, transport } = fake(json({ count: 2, next: "https://alice:other@fixture.invalid/api/v2.5/hosts?page=2", results: [{ id: 1, name: "h1" }] }), json({ count: 2, next: null, results: [] }));
  const refused = await run(["host", "list", "--limit", "2", "--profile", "lab"], transport);
  expect(calls).toHaveLength(1);
  expect(JSON.stringify(refused)).toContain("DESTINATION_DENIED");
});

it.each([
  ["a named read", ["host", "list", "--profile", "lab"]],
  ["a raw read", ["api", "get", "/api/v2.5/hosts", "--profile", "lab"]],
])("never follows a redirect that holds the tool's own credential: %s", async (_name, argv) => {
  for (const [, link] of ownInLink) {
    const { calls, transport } = fake({ status: 302, bodyText: "", location: `/api/v2.5/${link}` }, json({ count: 0, next: null, results: [] }));
    const refused = JSON.stringify(await run(argv, transport));
    expect(calls).toHaveLength(1);
    expect(refused).toContain("DESTINATION_DENIED");
    expect(refused).not.toContain("etic-token");
  }
});

const formEncode = (text: string): string => new URLSearchParams([["", text]]).toString().slice(1);

it.each(["synthetic secret", "synth+tic é", "synth+tic %/s", "synth%20tic %=s"])("never follows a next link that holds the credential %j in one to three encodings", async (secret) => {
  vi.stubEnv("CLOUD_SECRET", secret);
  const encoders = [encodeURIComponent, encodeURI, formEncode];
  let forms = [secret];
  for (let depth = 0; depth < 3; depth++) {
    forms = [...new Set(forms.flatMap((form) => encoders.map((encode) => encode(form))))];
    for (const form of forms) {
      const { calls, transport } = fake(json({ count: 2, next: `https://fixture.invalid/api/v3.4/hosts?page=${form}&page_size=100`, results: [{ id: 1, name: "h1" }] }), json({ count: 2, next: null, results: [] }));
      const output = await run(["host", "list", "--limit", "2", "--profile", "cloud"], transport);
      expect(calls, form).toHaveLength(1);
      expect(JSON.stringify(output), form).toContain("DESTINATION_DENIED");
    }
  }
});

it.each(["synth%20tic+secret", "synth%2520tic%2Bsecret"])("never follows a next link that holds a credential with a percent escape and a space as %s", async (form) => {
  vi.stubEnv("CLOUD_SECRET", "synth%20tic secret");
  const { calls, transport } = fake(json({ count: 2, next: `https://fixture.invalid/api/v3.4/hosts?page=${form}&page_size=100`, results: [{ id: 1, name: "h1" }] }), json({ count: 2, next: null, results: [] }));
  const output = await run(["host", "list", "--limit", "2", "--profile", "cloud"], transport);
  expect(calls).toHaveLength(1);
  expect(JSON.stringify(output)).toContain("DESTINATION_DENIED");
});

it("hides a value under tokens in other text too", async () => {
  const output = await run(["host", "show", "--id", "19", "--full", "--profile", "lab"], fake(json({ id: 19, tokens: "tok_12345678", note: "echo tok_12345678" })).transport);
  expect(output.host).toEqual({ id: 19, tokens: HIDDEN, note: `echo ${HIDDEN}` });
});
