import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, afterEach, beforeEach, expect, it, vi } from "vitest";
import { decode } from "@toon-format/toon";
import { main } from "../src/cli.js";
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
type Reply = { status: number; bodyText: string };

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
  expect(output.result).toEqual({ id: 1, api_key: HIDDEN, access_key: HIDDEN, password_hash: HIDDEN, client_secret: HIDDEN,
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
const hostedRead = { password: "vendor-password", access_key: 4242, client_id: "vendor-client", api_key: "", note: "ordinary" };
const hostedWrite = { id: 9, api_key: "vendor-write-key", echo: "caller-input-secret" };
it.each([
  ["no setting", {}, { password: HIDDEN, access_key: 4242, client_id: HIDDEN, api_key: HIDDEN, note: "ordinary" }, 0,
    { id: 9, api_key: "vendor-write-key", echo: "caller-input-secret" }, "Refusing sensitive Vectra route"],
  ["showSecrets false", { showSecrets: false }, { password: HIDDEN, access_key: HIDDEN, client_id: HIDDEN, api_key: "", note: "ordinary" }, 1,
    { id: 9, api_key: HIDDEN, echo: HIDDEN }, "Refusing a route that returns secrets while secrets are hidden"],
  ["showSecrets true", { showSecrets: true }, hostedRead, 0,
    { id: 9, api_key: "vendor-write-key", echo: HIDDEN }, undefined],
] as const)("a hosted run with %s prints raw reads, raw write results and refusals as the table says", async (_, settings, read, notice, write, refusal) => {
  vi.stubEnv("VECTRA_AXI_HOSTED", "1");
  profiles({ ...settings, writes: { allowWrites: true, operations: [] } });
  const output = await run(["api", "get", "settings/future", "--profile", "lab"], fake(json(hostedRead)).transport);
  expect(output.result).toEqual(read);
  expect(notices(output)).toHaveLength(notice);
  const written = await run(["api", "post", "detections/7/notes", "--body", '{"password":"caller-input-secret"}', "--profile", "lab"],
    fake(json(hostedWrite)).transport);
  expect(written.response).toEqual(write);
  const secretRoute = await run(["api", "get", "sensor_token", "--profile", "lab"], fake(json({ token: "vendor-sensor-token" })).transport);
  if (refusal) expect(secretRoute).toMatchObject({ code: "OPERATION_BLOCKED", error: refusal });
  else expect(secretRoute).toMatchObject({ result: { token: "vendor-sensor-token" } });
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
  expect(await run(["api", "get", path, "--profile", "lab"], fake().transport)).toMatchObject({ code: "OPERATION_BLOCKED" });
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
