import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, afterEach, beforeEach, expect, it, vi } from "vitest";
import { decode } from "@toon-format/toon";
import { main } from "../src/cli.js";
import type { RawTransport } from "../src/session.js";

// The read/write contract: no setting allows reads and writes for file and
// environment profiles, present settings only restrict, VECTRA_AXI_READ_ONLY
// always wins, and a hosted run (VECTRA_AXI_HOSTED=1) keeps the earlier
// closed defaults for absent settings. Synthetic fixtures cite the QUX v2.5
// tagging routes GET and PATCH /api/v2.5/tagging/host/{id}.
const scratch = mkdtempSync(join(import.meta.dirname, ".access-contract-test-"));
const configPath = join(scratch, "config.json");
const journal = join(scratch, "writes.log");
const qux = { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" };
const environment = { VECTRA_AXI_KIND: "qux", VECTRA_AXI_ORIGIN: "https://fixture.invalid", VECTRA_AXI_API_VERSION: "2.5",
  VECTRA_AXI_AUTH: "token", VECTRA_AXI_TOKEN: "synthetic-env-token" };
const operation = "qux.host.tag.set";
type Reply = { status: number; bodyText: string };
type Call = { method: string; url: string; body?: string };

beforeEach(() => {
  vi.stubEnv("SENTINEL_TOKEN", "synthetic-token");
  for (const name of ["VECTRA_AXI_READ_ONLY", "VECTRA_AXI_HOSTED", "VECTRA_AXI_PROFILE", ...Object.keys(environment)]) vi.stubEnv(name, undefined);
  vi.stubEnv("VECTRA_AXI_WRITE_LOG", journal);
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  process.exitCode = 0;
  rmSync(journal, { force: true });
});
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

function profile(settings: Record<string, unknown> = {}): void {
  writeFileSync(configPath, JSON.stringify({ version: 1, profiles: { lab: { ...qux, ...settings } } }));
}

function fake(send: Reply = { status: 200, bodyText: '{"tags":["fresh"]}' }) {
  const calls: Call[] = [];
  const transport: RawTransport = async (request) => {
    calls.push({ method: request.method, url: request.url, ...(request.body === undefined ? {} : { body: request.body }) });
    return request.method === "GET" ? { status: 200, bodyText: '{"tags":[]}' } : send;
  };
  return { calls, transport, sends: () => calls.filter((call) => call.method !== "GET") };
}

async function run(argv: string[], transport: RawTransport, config = true): Promise<Record<string, unknown>> {
  const stdout = vi.spyOn(process.stdout, "write").mockReturnValue(true);
  await main([...argv, ...(config ? ["--config", configPath] : [])], transport);
  const output = decode(stdout.mock.calls.map(([chunk]) => chunk).join("")) as Record<string, unknown>;
  stdout.mockRestore();
  return output;
}

const tagSet = ["host", "tag", "set", "--id", "7", "--tags", "fresh"];
const executeTagSet = [...tagSet, "--execute", "--confirm", "host 7"];
const journalLines = () => existsSync(journal) ? readFileSync(journal, "utf8").trim().split("\n").map((line) => JSON.parse(line) as Record<string, unknown>) : [];

it.each([
  ["a file profile with no setting", {}, {}, false],
  ["allowWrites true without a list", { writes: { allowWrites: true } }, {}, false],
  ["a list that names the operation", { writes: { operations: [operation] } }, {}, false],
  ["an environment profile with no setting", {}, environment, true],
  ["an explicit read-only false", {}, { VECTRA_AXI_READ_ONLY: "false" }, false],
  ["the shape Artium passes for an allowed write in a hosted run", { writes: { allowWrites: true, operations: [operation] } },
    { VECTRA_AXI_HOSTED: "1", VECTRA_AXI_READ_ONLY: "false" }, false],
])("%s previews, then sends once with --execute and the exact confirmation", async (_name, settings, env, fromEnvironment) => {
  profile(settings);
  for (const [name, value] of Object.entries(env)) vi.stubEnv(name, value);
  const preview = fake();
  expect(await run(tagSet, preview.transport, !fromEnvironment)).toMatchObject({ operation, help: [expect.stringContaining("--confirm 'host 7'")] });
  expect(preview.sends()).toEqual([]);
  const unconfirmed = fake();
  expect(await run([...tagSet, "--execute"], unconfirmed.transport, !fromEnvironment)).toMatchObject({ code: "CONFIRM_REQUIRED" });
  expect(unconfirmed.sends()).toEqual([]);
  const sent = fake();
  expect(await run(executeTagSet, sent.transport, !fromEnvironment)).toMatchObject({ operation, tags: ["fresh"], audit: expect.any(String) });
  expect(sent.sends()).toEqual([{ method: "PATCH", url: "https://fixture.invalid/api/v2.5/tagging/host/7", body: '{"tags":["fresh"]}' }]);
  expect(journalLines().map((line) => [line.kind, line.outcome ?? null])).toEqual([["intent", null], ["outcome", "SUCCESS"]]);
});

it.each([
  ["read-only override", { writes: { allowWrites: true, operations: [operation] } }, { VECTRA_AXI_READ_ONLY: "true" }, "WRITES_DISABLED", /VECTRA_AXI_READ_ONLY/, false],
  ["read-only override on an environment profile", {}, { ...environment, VECTRA_AXI_READ_ONLY: "1" }, "WRITES_DISABLED", /VECTRA_AXI_READ_ONLY/, true],
  ["allowWrites false", { writes: { allowWrites: false } }, {}, "WRITES_DISABLED", /allowWrites is false/, false],
  ["allowWrites false with a list", { writes: { allowWrites: false, operations: [operation] } }, {}, "WRITES_DISABLED", /allowWrites is false/, false],
  ["a list without the operation", { writes: { allowWrites: true, operations: ["qux.host.note.add"] } }, {}, "OPERATION_NOT_WRITABLE", /outside the write scope/, false],
  ["an empty list", { writes: { operations: [] } }, {}, "WRITES_DISABLED", /writes.operations is empty/, false],
  ["a hosted run without a setting", {}, { VECTRA_AXI_HOSTED: "1" }, "WRITES_DISABLED", /hosted run/, false],
  ["a hosted run with allowWrites but no list", { writes: { allowWrites: true } }, { VECTRA_AXI_HOSTED: "1" }, "WRITES_DISABLED", /hosted run/, false],
  ["a hosted run with a list but no allowWrites", { writes: { operations: [operation] } }, { VECTRA_AXI_HOSTED: "true" }, "WRITES_DISABLED", /hosted run/, false],
  ["a hosted environment profile", {}, { ...environment, VECTRA_AXI_HOSTED: "1" }, "WRITES_DISABLED", /hosted run refuses writes from an environment profile/, true],
])("%s refuses the preview and the write before any change or journal", async (_name, settings, env, code, message, fromEnvironment) => {
  profile(settings);
  for (const [name, value] of Object.entries(env)) vi.stubEnv(name, value);
  for (const argv of [tagSet, executeTagSet]) {
    const { sends, transport } = fake();
    expect(await run(argv, transport, !fromEnvironment)).toMatchObject({ code, error: expect.stringMatching(message) });
    expect(sends()).toEqual([]);
  }
  expect(journalLines()).toEqual([]);
});

it.each([
  ["no setting", {}, {}, "all"],
  ["a list", { writes: { operations: [operation] } }, {}, operation],
  ["allowWrites false", { writes: { allowWrites: false } }, {}, "disabled"],
  ["read-only", {}, { VECTRA_AXI_READ_ONLY: "1" }, "disabled"],
  ["a hosted run without a setting", {}, { VECTRA_AXI_HOSTED: "1" }, "disabled"],
])("setup reports the write posture for %s", async (_name, settings, env, writes) => {
  profile(settings);
  for (const [name, value] of Object.entries(env)) vi.stubEnv(name, value);
  expect(await run(["setup"], fake().transport)).toMatchObject({ profile: { writes } });
});

it("refuses an invalid hosted marker before any request", async () => {
  profile();
  vi.stubEnv("VECTRA_AXI_HOSTED", "yes");
  const { calls, transport } = fake();
  expect(await run(executeTagSet, transport)).toMatchObject({ code: "CONFIG_INVALID", error: "Invalid VECTRA_AXI_HOSTED boolean" });
  expect(calls).toEqual([]);
});

it.each([
  ["an environment profile with no setting", environment, "POST"],
  ["a hosted environment profile, as before", { ...environment, VECTRA_AXI_HOSTED: "1" }, "POST"],
])("raw writes from %s are sent", async (_name, env, method) => {
  for (const [name, value] of Object.entries(env)) vi.stubEnv(name, value);
  const { calls, transport } = fake({ status: 201, bodyText: "{}" });
  expect(await run(["api", "post", "detections/7/notes", "--body", "{}"], transport, false)).toMatchObject({ status: 201 });
  expect(calls.map((call) => call.method)).toEqual([method]);
});

it.each([
  [401, "AUTH_FAILED"],
  [403, "ACCESS_DENIED"],
])("a named write answered with HTTP %i is refused, nothing changed, with the vendor's reason", async (status, code) => {
  profile();
  const { sends, transport } = fake({ status, bodyText: JSON.stringify({ detail: "Role lacks tag permission" }) });
  const output = await run(executeTagSet, transport);
  expect(output).toMatchObject({ error: `The API refused the write with HTTP ${status} and nothing was changed: Role lacks tag permission` });
  expect(process.exitCode).toBe(1);
  expect(sends()).toHaveLength(1);
  expect(journalLines().at(-1)).toMatchObject({ kind: "outcome", httpStatus: status, outcome: "FAILED" });
  const raw = fake({ status, bodyText: JSON.stringify({ detail: "Role lacks note permission" }) });
  expect(await run(["api", "post", "detections/7/notes", "--profile", "lab", "--body", "{}"], raw.transport))
    .toMatchObject({ code, error: `The API refused the write with HTTP ${status} and nothing was changed: Role lacks note permission` });
});

it("a refusal without a readable reason still says nothing was changed", async () => {
  profile();
  const { transport } = fake({ status: 403, bodyText: "<html>denied</html>" });
  expect(await run(executeTagSet, transport)).toMatchObject({ error: "The API refused the write with HTTP 403 and nothing was changed" });
});

it("other statuses and lost answers are never reported as refused", async () => {
  profile();
  const failed = fake({ status: 409, bodyText: JSON.stringify({ detail: "conflict" }) });
  expect(await run(executeTagSet, failed.transport)).toMatchObject({ error: "tag replace for host 7 was rejected with status 409" });
  rmSync(journal, { force: true });
  const lost: RawTransport = async (request) => {
    if (request.method === "GET") return { status: 200, bodyText: '{"tags":[]}' };
    throw new Error("socket hang up");
  };
  const output = await run(executeTagSet, lost);
  expect(JSON.stringify(output)).not.toContain("nothing was changed");
  expect(journalLines().at(-1)).toMatchObject({ outcome: "OUTCOME_UNKNOWN" });
});

it("a raw write whose credential fails before the request is handed off is reported as not sent", async () => {
  writeFileSync(configPath, JSON.stringify({ version: 1, profiles: { cloud: { kind: "rux", origin: "https://fixture.invalid",
    apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "UNSET_CLOUD_SECRET" } } }));
  const { calls, transport } = fake();
  const output = await run(["api", "post", "detections/7/notes", "--body", "{}"], transport);
  expect(output).toMatchObject({ code: "AUTH_REQUIRED", help: expect.arrayContaining(["The write was not sent and nothing was changed"]) });
  expect(calls).toEqual([]);
});

it("a refusal reason never echoes the tool's own credential in any encoding", async () => {
  profile();
  const secret = "synthetic-token";
  const forms = [secret, encodeURIComponent(secret), JSON.stringify(secret).slice(1, -1)].concat([0, 1, 2].flatMap((pad) => {
    const encoded = Buffer.from(`${"x".repeat(pad)}${secret}tail`).toString("base64");
    return [encoded, encoded.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "")];
  }));
  const { transport } = fake({ status: 403, bodyText: JSON.stringify({ detail: `rejected ${forms.join(" ")}` }) });
  const message = (await run(executeTagSet, transport)).error as string;
  expect(message).toMatch(/^The API refused the write with HTTP 403 and nothing was changed: rejected \*\*\*redacted\*\*\*/);
  expect(message).not.toContain(secret);
  for (const offset of [0, 1, 2]) {
    const core = Buffer.concat([Buffer.alloc(offset), Buffer.from(secret)]).toString("base64")
      .slice(Math.ceil(offset * 8 / 6), Math.floor((offset + secret.length) * 8 / 6));
    expect(message).not.toContain(core);
    expect(message).not.toContain(core.replaceAll("+", "-").replaceAll("/", "_"));
  }
});
