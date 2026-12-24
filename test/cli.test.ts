import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync, symlinkSync, renameSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { performance } from "node:perf_hooks";
import { afterAll, beforeAll, expect, it } from "vitest";
import { decode } from "@toon-format/toon";
import { catalogue } from "../src/catalogue.js";

const root = resolve(import.meta.dirname, "..");
const scratch = mkdtempSync(join(root, ".cli-test-"));
const home = join(scratch, "home");
const unpacked = join(scratch, "package");
const preload = pathToFileURL(join(root, "dist/test/network-guard.js")).href;
const version = JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version;
const env = { HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: join(home, ".config"),
  XDG_DATA_HOME: join(home, ".local/share"), XDG_CACHE_HOME: join(home, ".cache"),
  XDG_STATE_HOME: join(home, ".local/state"), APPDATA: join(home, "roaming"), LOCALAPPDATA: join(home, "local"),
  NODE_OPTIONS: `--import=${preload}`,
  SystemRoot: process.env.SystemRoot ?? "" };
let bin: string;

beforeAll(() => {
  mkdirSync(home);
  const archive = join(scratch, "vectra-axi.tgz");
  execFileSync(process.execPath, [process.env.npm_execpath!, "pack", "--out", archive], {
    cwd: root, env: { ...process.env, ...env, HOME: join(scratch, "pack-home"), USERPROFILE: join(scratch, "pack-home") },
    stdio: "pipe", timeout: 20_000,
  });
  execFileSync("tar", ["-xzf", archive, "-C", scratch], { timeout: 10_000 });
  symlinkSync(join(root, "node_modules"), join(unpacked, "node_modules"), "junction");
  const manifest = JSON.parse(readFileSync(join(unpacked, "package.json"), "utf8"));
  bin = join(unpacked, manifest.bin["vectra-axi"]);
}, 30_000);

afterAll(() => rmSync(scratch, { recursive: true, force: true }));

function invoke(args: string[], extraEnv: Record<string, string> = {}) {
  return spawnSync(process.execPath, [bin, ...args], {
    cwd: home, env: { ...env, ...extraEnv }, encoding: "utf8", input: "", timeout: 5_000,
  });
}

const guideCommands = readFileSync(join(root, "docs/agent-guide.md"), "utf8")
  .split("\n").filter((line) => line.startsWith("vectra-axi "));

const homeProfiles = [
  { kind: "qux", apiVersion: "2.5", auth: "token" },
  { kind: "qux", apiVersion: "2.5", auth: "oauth" },
  { kind: "rux", apiVersion: "3.4", auth: "oauth" },
];
const homeCases = [
  { scenario: "complete", status: "complete", exit: 0, shown: 1, total: 1, complete: true },
  { scenario: "empty", status: "empty", exit: 0, shown: 0, total: 0, complete: true },
  { scenario: "unknown-total", status: "complete", exit: 0, shown: 1, total: null, complete: true },
  { scenario: "windowed", status: "windowed", exit: 0, shown: 5, total: 6, complete: false },
  { scenario: "denied", status: "denied", exit: 1, shown: 0, total: null, complete: false, code: "ACCESS_DENIED" },
  { scenario: "unauthorized", status: "authentication_failed", exit: 1, shown: 0, total: null, complete: false, code: "AUTH_FAILED" },
  { scenario: "partial", status: "incomplete", exit: 1, shown: 1, total: 2, complete: false, code: "RESPONSE_INVALID" },
  { scenario: "inconsistent", status: "incomplete", exit: 1, shown: 0, total: 7, complete: false, code: "RESPONSE_INVALID" },
  { scenario: "unavailable", status: "unavailable", exit: 1, shown: 0, total: null, complete: false, code: "REQUEST_FAILED" },
];

it.each(homeProfiles.flatMap((profile) => homeCases.map((scenario) => ({ ...profile, ...scenario }))))
("packaged $kind $auth home reports $scenario with its original scope", ({ kind, apiVersion, auth, scenario, status, exit, shown, total, complete, ...failure }) => {
  const config = join(scratch, `home-${kind}-${auth}-${scenario}.json`);
  const trace = join(scratch, `home-${kind}-${auth}-${scenario}.jsonl`);
  writeFileSync(config, JSON.stringify({ version: 1, defaultProfile: "lab", profiles: { lab: {
    kind, apiVersion, auth, origin: "https://fixture.invalid",
    ...(auth === "token" ? { token: { env: "SENTINEL_TOKEN" } }
      : { clientId: "synthetic-client", clientSecret: { env: "SENTINEL_TOKEN" } }),
  } } }));
  const before = readdirSync(home);
  const fixtureEnv = { VECTRA_AXI_CONFIG: config, SENTINEL_TOKEN: "packaged-detection-token", HOME_CASE: scenario,
    DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const result = invoke([], fixtureEnv);
  expect(result.status).toBe(exit);
  expect(result.stderr).toBe("");
  const output = decode(result.stdout) as { live: { detections: unknown[]; help: string[] } };
  expect(output).toMatchObject({ state: "configured", profile: { name: "lab", kind, apiVersion, auth, origin: "https://fixture.invalid" },
    live: { status, shown, total, complete, ...failure, scope: "active detections only; entities and other detection states were not queried" } });
  expect(output.live.detections).toHaveLength(shown);
  expect(output.live.help.join("\n")).toContain(config);
  expect(output.live.help.join("\n")).toContain("--profile lab --state active --limit 20");
  expect(result.stdout.length).toBeLessThan(5000);
  expect(output).not.toHaveProperty("capabilities");
  expect(result.stdout).not.toMatch(/packaged-detection-token|packaged-rux-token|synthetic-client/);
  expect(readdirSync(home)).toEqual(before);
  const requests = readFileSync(trace, "utf8").trim().split("\n").map((line) => JSON.parse(line));
  expect(requests).toEqual([
    ...(auth === "oauth" ? [{ method: "POST", url: `https://fixture.invalid${kind === "rux" ? "" : "/api/v2.5"}/oauth2/token` }] : []),
    { method: "GET", url: `https://fixture.invalid/api/v${apiVersion}/detections${kind === "rux" ? "/" : ""}?state=active&page_size=5` },
  ]);
});

it("rejects configured home typos before exchanging OAuth credentials", () => {
  const config = join(scratch, "home-typo.json");
  const trace = join(scratch, "home-typo.jsonl");
  writeFileSync(config, JSON.stringify({ version: 1, profiles: { cloud: { kind: "rux", apiVersion: "3.4", auth: "oauth",
    origin: "https://fixture.invalid", clientId: "synthetic-client", clientSecret: { env: "SENTINEL_TOKEN" } } } }));
  const result = invoke(["--typo", "--config", config], { SENTINEL_TOKEN: "packaged-detection-token", HOME_CASE: "complete",
    DETECTION_TRACE: trace, NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` });
  expect(result.status).toBe(2);
  expect(decode(result.stdout)).toMatchObject({ code: "VALIDATION_ERROR", error: "Unknown flag: --typo" });
  expect(() => readFileSync(trace)).toThrow();
  expect(result.stderr).toBe("");
});

it.each([
  { kind: "rux", apiVersion: "3.4", auth: "token", token: { env: "SENTINEL_TOKEN" } },
  { kind: "qux", apiVersion: "2.4", auth: "token", token: { env: "SENTINEL_TOKEN" } },
  { kind: "unknown", apiVersion: "2.5", auth: "token", token: { env: "SENTINEL_TOKEN" } },
])("refuses unsupported home deployment $kind $apiVersion $auth before service access", (profile) => {
  const config = join(scratch, "unsupported-home.json");
  writeFileSync(config, JSON.stringify({ version: 1, profiles: { lab: { ...profile, origin: "https://fixture.invalid" } } }));
  const result = invoke(["home", "--config", config]);
  expect(result.status).toBe(1);
  expect(decode(result.stdout)).toMatchObject({ code: "CONFIG_INVALID", help: expect.arrayContaining([
    "Use kind qux with apiVersion 2.5, or kind rux with apiVersion 3.4 and auth oauth; QUX auth token uses token, OAuth requires clientId and clientSecret",
  ]) });
  expect(result.stderr).toBe("");
});

it("recovers the home window using the scoped list and its continuation cursor", () => {
  const config = join(scratch, "home-recovery.json");
  writeFileSync(config, JSON.stringify({ version: 1, profiles: { lab: { kind: "qux", apiVersion: "2.5", auth: "token",
    origin: "https://fixture.invalid", token: { env: "SENTINEL_TOKEN" } } } }));
  const fixtureEnv = { HOME_CASE: "windowed", SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: join(scratch, "home-recovery.jsonl"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const listed = invoke(["detection", "list", ...context, "--state", "active", "--limit", "2"], fixtureEnv);
  expect(listed.status).toBe(0);
  const first = decode(listed.stdout) as { cursor: string };
  expect(first).toMatchObject({ total: 6, complete: false, detections: [{ id: 1 }, { id: 2 }] });
  const resumed = invoke(["detection", "list", ...context, "--state", "active", "--cursor", first.cursor, "--limit", "20"], fixtureEnv);
  expect(resumed.status).toBe(0);
  expect(decode(resumed.stdout)).toMatchObject({ total: 6, complete: true, detections: [{ id: 3 }, { id: 4 }, { id: 5 }, { id: 6 }] });
  expect(resumed.stderr).toBe("");
});

it.each([
  { diagnosticCase: "html", args: ["detection", "list"] },
  { diagnosticCase: "schema", args: ["detection", "list"] },
  { diagnosticCase: "html", args: ["host", "show", "7"] },
  { diagnosticCase: "schema", args: ["host", "show", "7"] },
])("reports bounded diagnostics for $diagnosticCase on $args", ({ diagnosticCase, args }) => {
  const config = join(scratch, "diagnostics.json");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
  const result = invoke([...args, "--config", config, "--profile", "lab"], {
    SENTINEL_TOKEN: "packaged-detection-token", DIAGNOSTIC_CASE: diagnosticCase,
    DETECTION_TRACE: join(scratch, "diagnostics.jsonl"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}`,
  });
  expect(result.status).toBe(1);
  expect(result.stderr).toBe("");
  expect(decode(result.stdout)).toMatchObject({ code: "RESPONSE_INVALID", status: 200,
    contentType: diagnosticCase === "html" ? "text/html" : "application/json",
    shape: expect.arrayContaining([{ path: "$", type: diagnosticCase === "html" ? "undefined" : "object" }]),
    shapeTruncated: false });
  expect(result.stdout).not.toMatch(/synthetic-login-secret|synthetic-private-id|packaged-detection-token/);
});

it.each(["html", "schema"])("emits bounded diagnostics for a RUX threat-feed list with %s", (diagnosticCase) => {
  const config = join(scratch, "threat-feed-diagnostics.json");
  writeFileSync(config, JSON.stringify({ profiles: { cloud: { kind: "rux", origin: "https://fixture.invalid",
    apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "CLOUD_SECRET" } } }));
  const result = invoke(["threat-feed", "list", "--config", config, "--profile", "cloud"], {
    CLOUD_SECRET: "synthetic-secret", DIAGNOSTIC_CASE: diagnosticCase,
    DETECTION_TRACE: join(scratch, "threat-feed-diagnostics.jsonl"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}`,
  });
  expect(result.status).toBe(1);
  expect(result.stderr).toBe("");
  expect(decode(result.stdout)).toMatchObject({
    code: diagnosticCase === "html" ? "RESPONSE_INVALID" : "MALFORMED_RESPONSE", status: 200,
    contentType: diagnosticCase === "html" ? "text/html" : "application/json",
    shape: expect.arrayContaining([{ path: "$", type: diagnosticCase === "html" ? "undefined" : "object" }]),
    shapeTruncated: false,
  });
  expect(result.stdout).not.toMatch(/synthetic-login-secret|synthetic-private-id|synthetic-secret|packaged-rux-token/);
});

it("emits bounded diagnostics for a failed doctor profile", () => {
  const config = join(scratch, "doctor-diagnostics.json");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
  const result = invoke(["doctor", "--config", config, "--profile", "lab"], {
    SENTINEL_TOKEN: "packaged-detection-token", DIAGNOSTIC_CASE: "html",
    DETECTION_TRACE: join(scratch, "doctor-diagnostics.jsonl"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}`,
  });
  expect(result.status).toBe(1);
  expect(result.stderr).toBe("");
  expect(decode(result.stdout)).toMatchObject({ profiles: [{ status: "failed", code: "RESPONSE_INVALID",
    diagnostics: { status: 200, contentType: "text/html", shape: [{ path: "$", type: "undefined" }] },
  }] });
  expect(result.stdout).not.toMatch(/synthetic-login-secret|packaged-detection-token/);
});

it("emits accepted mutation diagnostics without replaying the write", () => {
  const config = join(scratch, "mutation-diagnostics.json");
  const trace = join(scratch, "mutation-diagnostics.jsonl");
  const journal = join(scratch, "mutation-diagnostics.log");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.detection.note.add"] } } } }));
  const result = invoke(["detection", "note", "add", "--config", config, "--profile", "lab", "--id", "42",
    "--note", "synthetic note", "--execute", "--confirm", "detection 42"], {
    SENTINEL_TOKEN: "packaged-detection-token", DIAGNOSTIC_CASE: "html", DIAGNOSTIC_MUTATION_ONLY: "1",
    DETECTION_TRACE: trace, VECTRA_AXI_WRITE_LOG: journal,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}`,
  });
  expect(result.status).toBe(0);
  expect(result.stderr).toBe("");
  expect(decode(result.stdout)).toMatchObject({ audit: expect.any(String), warnings: [{
    operation: "qux.detection.note.add", target: "detection 42", code: "RESPONSE_INVALID",
    status: 200, contentType: "text/html", shape: [{ path: "$", type: "undefined" }],
    help: [expect.stringContaining("without replaying")],
  }] });
  expect(readFileSync(trace, "utf8").trim().split("\n").map((line) => JSON.parse(line))
    .filter((request) => request.method === "POST")).toHaveLength(1);
  expect(readFileSync(journal, "utf8").trim().split("\n").map((line) => JSON.parse(line))).toEqual([
    expect.objectContaining({ kind: "intent" }), expect.objectContaining({ kind: "outcome", outcome: "SUCCESS" }),
  ]);
  expect(result.stdout).not.toMatch(/synthetic-login-secret|packaged-detection-token/);
});

it.each(guideCommands)("runs the published investigation example: %s", (command) => {
  const config = join(scratch, "agent-guide.json");
  writeFileSync(config, JSON.stringify({ profiles: {
    lab: { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" },
    cloud: { kind: "rux", origin: "https://fixture.invalid", apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "CLOUD_SECRET" },
  } }));
  const result = invoke(command.split(" ").slice(1), {
    VECTRA_AXI_CONFIG: config, VECTRA_AXI_READ_ONLY: "1",
    SENTINEL_TOKEN: "packaged-detection-token", CLOUD_SECRET: "synthetic-secret",
    DETECTION_TRACE: join(scratch, "agent-guide-requests.jsonl"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}`,
  });
  expect(result.status, result.stdout + result.stderr).toBe(0);
  expect(decode(result.stdout)).toBeTruthy();
});

it.each(["lab", "cloud"])("reads host detection details without per-detection requests on %s", (profile) => {
  const config = join(scratch, `agent-guide-${profile}.json`);
  writeFileSync(config, JSON.stringify({ profiles: {
    lab: { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" },
    cloud: { kind: "rux", origin: "https://fixture.invalid", apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "CLOUD_SECRET" },
  } }));
  const trace = join(scratch, `agent-guide-${profile}-requests.jsonl`);
  const result = invoke(["detection", "list", "--profile", profile, "--host-id", "7",
    "--fields", "id,summary,grouped_details", "--limit", "20"], {
    VECTRA_AXI_CONFIG: config, VECTRA_AXI_READ_ONLY: "1",
    SENTINEL_TOKEN: "packaged-detection-token", CLOUD_SECRET: "synthetic-secret", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}`,
  });
  expect(result.status, result.stdout + result.stderr).toBe(0);
  expect(decode(result.stdout)).toMatchObject({ detections: [{ id: 42,
    summary: { dst_ips: ["10.0.0.2"] },
    grouped_details: [{ dst_ips: ["10.0.0.2"], target_domains: ["example.test:443"] }],
  }] });
  const requests = readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line));
  expect(requests.filter((request) => request.method === "GET")).toEqual([
    { method: "GET", url: profile === "lab"
      ? "https://fixture.invalid/api/v2.5/detections?host_id=7&page_size=100"
      : "https://fixture.invalid/api/v3.4/detections/?host_id=7&page_size=100" },
  ]);
});

const hostNameSuccess = { complete: true, host: { id: 7, name: "synthetic-host-7" },
  detections: [{ id: 42, summary: { dst_ips: ["10.0.0.2"] },
    grouped_details: [{ dst_ips: ["10.0.0.2"], target_domains: ["example.test:443"] }] }],
};
it.each([
  { kind: "qux", scenario: "success", exit: 0, reads: 2, detectionReads: 1, exchanges: 0, expected: hostNameSuccess },
  { kind: "rux", scenario: "success", exit: 0, reads: 2, detectionReads: 1, exchanges: 1, expected: hostNameSuccess },
  { kind: "qux", scenario: "ambiguous", exit: 1, reads: 1, detectionReads: 0, exchanges: 0,
    expected: { complete: false, code: "HOST_AMBIGUOUS",
      hosts: [{ id: 7, name: "synthetic-host-7" }, { id: 8, name: "web-02" }],
      help: ["Use host list --name <text> to inspect matches, then detection list --host-id <id>"],
    } },
  { kind: "qux", scenario: "lookup-partial", exit: 1, reads: 2, detectionReads: 0, exchanges: 0,
    expected: { complete: false, code: "ACCESS_DENIED", hosts: [{ id: 7, name: "synthetic-host-7" }] } },
  { kind: "qux", scenario: "budget", exit: 1, reads: 10, detectionReads: 9, exchanges: 0,
    expected: { complete: false, code: "REQUEST_BUDGET_EXCEEDED", cursor: expect.any(String),
      detections: [{ id: 1 }, { id: 2 }, { id: 3 }, { id: 4 }, { id: 5 }, { id: 6 }, { id: 7 }, { id: 8 }, { id: 9 }],
    } },
  { kind: "qux", scenario: "detection-partial", exit: 1, reads: 3, detectionReads: 2, exchanges: 0,
    expected: { complete: false, code: "ACCESS_DENIED", cursor: expect.any(String),
      detections: [{ id: 42, summary: { dst_ips: ["10.0.0.2"] } }],
    } },
])("resolves host names through the packaged $kind CLI: $scenario", ({ kind, scenario, exit, reads, detectionReads, exchanges, expected }) => {
  const config = join(scratch, `host-name-${kind}-${scenario}.json`);
  const trace = join(scratch, `host-name-${kind}-${scenario}.jsonl`);
  writeFileSync(config, JSON.stringify({ profiles: { lab: kind === "qux"
    ? { kind, origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" }
    : { kind, origin: "https://fixture.invalid", apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "CLOUD_SECRET" },
  } }));
  const result = invoke(["detection", "list", "--config", config, "--profile", "lab",
    "--host-name", "web", "--fields", "id,summary,grouped_details", "--all"], {
    VECTRA_AXI_READ_ONLY: "1", HOST_NAME_CASE: scenario,
    SENTINEL_TOKEN: "packaged-detection-token", CLOUD_SECRET: "synthetic-secret", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}`,
  });
  expect(result.status, result.stdout + result.stderr).toBe(exit);
  expect(decode(result.stdout)).toMatchObject(expected);
  const requests = readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line));
  expect(requests.filter((request) => request.method === "GET")).toHaveLength(reads);
  expect(requests.filter((request) => new URL(request.url).pathname.includes("/detections"))).toHaveLength(detectionReads);
  expect(requests.filter((request) => request.method !== "GET" && new URL(request.url).pathname !== "/oauth2/token")).toEqual([]);
  expect(requests.filter((request) => request.method === "POST")).toHaveLength(exchanges);
});

it.each(["qux", "rux"])("shows every %s host field through the packaged CLI", (kind) => {
  const config = join(scratch, `host-detail-${kind}.json`);
  const profile = kind === "qux"
    ? { kind, origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" }
    : { kind, origin: "https://fixture.invalid", apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "CLOUD_SECRET" };
  writeFileSync(config, JSON.stringify({ profiles: { lab: profile } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", CLOUD_SECRET: "synthetic-secret",
    DETECTION_TRACE: join(scratch, `host-detail-${kind}-requests.jsonl`),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const args = ["host", "show", "--config", config, "--profile", "lab", "23"];
  const preview = invoke(args, fixtureEnv);
  expect(preview.status).toBe(0);
  expect(preview.stderr).toBe("");
  const shortened = `${"x".repeat(500)}\n... (truncated, 501 chars total)`;
  expect(decode(preview.stdout)).toMatchObject({
    profile: "lab", type: "host",
    host: {
      id: 23, ip: "192.0.2.23", mac_address: "02:00:00:00:00:23", tags: [],
      profile: "api-profile", type: "api-type", help: ["api-help"], note_summary: "api-summary",
      asset_category: null, is_key_asset: false, note: shortened,
      detection_set: [`https://fixture.invalid/api/v${kind === "qux" ? "2.5/detections/42" : "3.4/detections/42/"}`],
      future_field: { token_echo: "***redacted***", values: [null, false, 0, shortened] },
    },
    help: expect.arrayContaining([expect.stringContaining("--full")]),
  });
  const full = invoke([...args, "--full"], fixtureEnv);
  expect(full.status).toBe(0);
  expect(decode(full.stdout)).toMatchObject({ profile: "lab", type: "host", host: {
    profile: "api-profile", type: "api-type", help: ["api-help"], note_summary: "api-summary",
    note: "x".repeat(501),
    future_field: { token_echo: "***redacted***", values: [null, false, 0, "x".repeat(501)] } } });
  expect(full.stdout).not.toContain("packaged-detection-token");
  expect(full.stdout).not.toContain("packaged-rux-token");
});

it("previews and confirms Match enablement through the packaged CLI", () => {
  const config = join(scratch, "match.json");
  const trace = join(scratch, "match-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.match.enablement.set"] },
  } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: join(scratch, "match-writes.log"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}`,
  };
  const args = ["match", "enablement", "set", "--config", config, "--profile", "lab", "--device", "SYNTH0001", "--value", "true"];
  const preview = invoke(args, fixtureEnv);
  expect(preview.status).toBe(0);
  expect(preview.stdout).toContain("reboot");
  expect(preview.stdout).toContain("licence");
  expect(invoke([...args, "--execute"], fixtureEnv).stdout).toContain("CONFIRM_REQUIRED");
  const result = invoke([...args, "--execute", "--confirm", "match device SYNTH0001"], fixtureEnv);
  expect(result.status).toBe(0);
  expect(decode(result.stdout)).toMatchObject({ operation: "qux.match.enablement.set", state: "success" });
  const requests = readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line));
  expect(requests.filter((row) => row.method === "POST")).toEqual([
    { method: "POST", url: "https://fixture.invalid/api/v2.5/vectra-match/enablement", body: { device_serial: "SYNTH0001", desired_state: true } },
  ]);
});

const groups = [...new Set(Object.keys(catalogue).flatMap((leaf) => {
  const words = leaf.split(" ");
  return words.slice(1).map((_word, index) => words.slice(0, index + 1).join(" "));
}))];

it.each(groups)("provides scoped offline group help for %s", (group) => {
  const result = invoke([...group.split(" "), "--help", "--config", join(scratch, "absent.json")]);
  expect(result.status).toBe(0);
  expect(result.stderr).toBe("");
  const output = decode(result.stdout) as Record<string, unknown>;
  expect(output.command).toBe(`vectra-axi ${group}`);
  const children = Object.keys(output.commands as Record<string, string>);
  const expected = [...new Set(Object.keys(catalogue).filter((leaf) => leaf.startsWith(`${group} `))
    .map((leaf) => leaf.split(" ").slice(0, group.split(" ").length + 1).join(" ")))];
  expect(children).toEqual(expected);
  expect(output).toHaveProperty("examples");
});

it.each(groups.filter((group) => !Object.hasOwn(catalogue, group)))
("bounds incomplete %s errors to immediate choices", (group) => {
  const result = invoke([...group.split(" "), "--config", join(scratch, "absent.json")]);
  expect(result.status).toBe(2);
  expect(result.stderr).toBe("");
  expect(decode(result.stdout)).toMatchObject({
    error: `Unknown command: ${group}`, code: "VALIDATION_ERROR",
    help: [expect.stringContaining(`Available commands: ${group} `), `Run vectra-axi ${group} --help`],
  });
  expect(result.stdout.length).toBeLessThan(600);
});

it("uploads a threat feed through the packaged CLI and real multipart sender", () => {
  const config = join(scratch, "threat-feed.json");
  const trace = join(scratch, "threat-feed-requests.jsonl");
  const file = join(scratch, "neutral-stix.xml");
  const stix = '<stix:STIX_Package xmlns:stix="http://stix.mitre.org/stix-1" version="1.2"><stix:STIX_Header><stix:Title>Neutral café</stix:Title></stix:STIX_Header></stix:STIX_Package>';
  writeFileSync(file, stix);
  writeFileSync(config, JSON.stringify({ profiles: { lab: {
    kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.threat-feed.file.set"] },
  } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: join(scratch, "threat-feed.log"),
    NODE_OPTIONS: `--import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const args = ["threat-feed", "file", "set", "--config", config, "--profile", "lab", "--id", "3", "--file", file];
  const preview = invoke(args, fixtureEnv);
  expect(preview.status).toBe(0);
  expect(decode(preview.stdout)).toMatchObject({ operation: "qux.threat-feed.file.set", target: "threat feed 3" });
  expect(preview.stdout).not.toContain("STIX_Package");
  const applied = invoke([...args, "--execute", "--confirm", "threat feed 3"], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(decode(applied.stdout)).toMatchObject({ state: "success", operation: "qux.threat-feed.file.set" });
  const requests = readFileSync(trace, "utf8").trim().split("\n").map((line) => JSON.parse(line));
  expect(requests.map((request) => request.method)).toEqual(["GET", "GET", "GET", "POST"]);
  const upload = requests.at(-1);
  const boundary = upload.contentType.split("boundary=")[1];
  expect(Buffer.from(upload.multipart, "base64")).toEqual(Buffer.concat([
    Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="neutral-stix.xml"\r\nContent-Type: application/octet-stream\r\n\r\n`),
    Buffer.from(stix), Buffer.from(`\r\n--${boundary}--\r\n`),
  ]));
});

it.each(["syslog", "kafka"])("previews and executes %s export settings through the packaged CLI", (kind) => {
  const config = join(scratch, `${kind}-profile.json`);
  const file = join(scratch, `${kind}-export.json`);
  const trace = join(scratch, `${kind}-requests.jsonl`);
  const payload = { [`${kind}_servers`]: [{ server: "192.0.2.10", bootstrap_servers: "export.example.com:9092",
    port: 514, proto: "udp", cef: "cef", types: ["detection"], v2: true,
    filters: { triaged_detections: { enabled: false } }, password: "synthetic-export-password" }] };
  writeFileSync(file, JSON.stringify(payload));
  writeFileSync(config, JSON.stringify({ profiles: { lab: {
    kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: [`qux.setting.${kind}.set`] },
  } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: join(scratch, `${kind}-writes.log`),
    NODE_OPTIONS: `--import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const args = ["setting", kind, "set", "--config", config, "--profile", "lab", "--config-file", file];
  const preview = invoke(args, fixtureEnv);
  expect(preview.status).toBe(0);
  expect(decode(preview.stdout)).toMatchObject({ warning: expect.stringContaining("data egress"),
    before: { [`${kind}_servers`]: [] }, after: { [`${kind}_servers`]: [expect.objectContaining({ password: "***redacted***" })] } });
  expect(preview.stdout).not.toContain("synthetic-export-password");
  const applied = invoke([...args, "--execute", "--confirm", `${kind} export`], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(decode(applied.stdout)).toMatchObject({ operation: `qux.setting.${kind}.set`, audit: expect.any(String) });
  const requests = readFileSync(trace, "utf8").trim().split("\n").map((line) => JSON.parse(line));
  expect(requests.map((request) => request.method)).toEqual(["GET", "GET", "GET", "POST"]);
  expect(requests.at(-1)).toMatchObject({ url: `https://fixture.invalid/api/v2.5/settings/${kind}_config`, body: payload });
});

it("previews and creates a RUX destination through the packaged CLI without exposing webhook secrets", () => {
  const config = join(scratch, "notification-profile.json");
  const file = join(scratch, "notification-destination.json");
  const trace = join(scratch, "notification-requests.jsonl");
  const audit = join(scratch, "notification-writes.log");
  const sentinel = "SYNTHETIC_NOTIFICATION_CLI_SECRET";
  const payload = { destination_type: "teams_webhook", title: "Synthetic destination", enabled: true,
    config: { destination_params: { url: `https://example.test/${sentinel}?token=${sentinel}` } } };
  writeFileSync(file, JSON.stringify(payload));
  writeFileSync(config, JSON.stringify({ profiles: { lab: {
    kind: "rux", origin: "https://fixture.invalid", apiVersion: "3.4", auth: "oauth",
    clientId: "synthetic-client", secretEnv: "SENTINEL_SECRET",
    writes: { allowWrites: true, operations: ["rux.notification-destination.create"] },
  } } }));
  const fixtureEnv = { SENTINEL_SECRET: "synthetic-client-secret", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: audit,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const args = ["notification", "destination", "create", "--config", config, "--profile", "lab", "--config-file", file];
  const preview = invoke(args, fixtureEnv);
  expect(preview.status).toBe(0);
  expect(preview.stderr).toBe("");
  expect(decode(preview.stdout)).toMatchObject({ operation: "rux.notification-destination.create", target: "new notification destination" });
  expect(preview.stdout).not.toContain(sentinel);
  expect(preview.stdout).not.toContain("?token=");
  const applied = invoke([...args, "--execute", "--confirm", "new notification destination"], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(applied.stderr).toBe("");
  expect(decode(applied.stdout)).toMatchObject({ state: "success" });
  expect(applied.stdout).not.toContain(sentinel);
  expect(readFileSync(audit, "utf8")).not.toMatch(/SYNTHETIC_NOTIFICATION|payload|destination_params/);
  const requests = readFileSync(trace, "utf8").trim().split("\n").map((line) => JSON.parse(line));
  expect(requests.filter((request) => request.method === "POST" && request.url.includes("destinations")))
    .toEqual([{ method: "POST", url: "https://fixture.invalid/api/v3.4/notifications/destinations/", body: payload }]);
});

it("investigates a detection through the packaged list, show, full and resume commands", () => {
  const config = join(scratch, "investigation.json");
  const trace = join(scratch, "investigation-requests.jsonl");
  const profile = { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5",
    auth: "token", tokenEnv: "SENTINEL_TOKEN" };
  writeFileSync(config, JSON.stringify({ profiles: {
    lab: profile, other: { ...profile, origin: "https://other.invalid" },
  }, defaultProfile: "other" }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const listed = invoke(["detection", "list", ...context, "--state", "active", "--threat-gte", "70",
    "--fields", "id,state,threat", "--limit", "1"], fixtureEnv);
  expect(listed.status).toBe(0);
  expect(listed.stderr).toBe("");
  const listOutput = decode(listed.stdout) as Record<string, unknown>;
  expect(listOutput).toMatchObject({ profile: "lab", count: "1 of 2 detections", complete: false,
    detections: [{ id: 1, state: "active", threat: null }], cursor: expect.any(String) });
  const showHint = (listOutput.help as string[]).find((hint) => hint.startsWith("Run `"))!;
  const showCommand = /^Run `vectra-axi (detection show .*?)` for full detail$/.exec(showHint)![1]!;
  const showArgs = execFileSync("sh", ["-c", `set -- ${showCommand}; printf '%s\\n' "$@"`],
    { encoding: "utf8" }).trimEnd().split("\n");
  const shown = invoke(showArgs, fixtureEnv);
  expect(shown.status).toBe(0);
  expect(shown.stderr).toBe("");
  const showOutput = decode(shown.stdout) as Record<string, unknown>;
  expect(showOutput).toMatchObject({ profile: "lab", id: 1, threat: null,
    description: `${"synthetic detail ".repeat(100).slice(0, 1200)}\n... (truncated, 1700 chars total)` });
  const [fullHint] = showOutput.help as string[];
  const fullCommand = /^Run `vectra-axi (detection show .*? --full)` for the complete text$/.exec(fullHint!)![1]!;
  const fullArgs = execFileSync("sh", ["-c", `set -- ${fullCommand}; printf '%s\\n' "$@"`],
    { encoding: "utf8" }).trimEnd().split("\n");
  const full = invoke(fullArgs, fixtureEnv);
  expect(full.status).toBe(0);
  expect(full.stderr).toBe("");
  const fullOutput = decode(full.stdout) as Record<string, unknown>;
  expect(fullOutput).toEqual({ profile: "lab", id: 1, detection_type: "synthetic-type", state: "active",
    threat: null, certainty: 80, description: "synthetic detail ".repeat(100) });
  const cursor = listOutput.cursor as string;
  const resumed = invoke(["detection", "list", ...context, "--state", "active", "--threat-gte", "70",
    "--fields", "id,state,threat", "--cursor", cursor], fixtureEnv);
  expect(resumed.status).toBe(0);
  expect(resumed.stderr).toBe("");
  const resumedOutput = decode(resumed.stdout) as Record<string, unknown>;
  expect(resumedOutput).toMatchObject({ profile: "lab", detections: [{ id: 2, state: "active", threat: 72 }],
    complete: true });
  expect(resumedOutput).not.toHaveProperty("cursor");
  const requests = readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line));
  expect(requests).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections?state=active&threat_gte=70&page_size=100" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/1" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/1" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections?state=active&threat_gte=70&min_id=2" },
  ]);
}, 15_000);

it.each(["qux", "rux"])("renders %s detection timing and targets through the packaged CLI", (kind) => {
  const config = join(scratch, `timeline-${kind}.json`);
  writeFileSync(config, JSON.stringify({ profiles: { lab: kind === "qux"
    ? { kind, origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" }
    : { kind, origin: "https://fixture.invalid", apiVersion: "3.4", auth: "oauth",
      clientId: "synthetic-client", secretEnv: "CLOUD_SECRET" } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", CLOUD_SECRET: "synthetic-secret",
    DETECTION_TRACE: join(scratch, `timeline-${kind}.jsonl`),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const shown = invoke(["detection", "show", "--config", config, "--profile", "lab", "--id", "42", "--full"], fixtureEnv);
  expect(shown.status).toBe(0);
  expect(decode(shown.stdout)).toMatchObject({ id: 42, first_timestamp: "2026-10-01T12:00:00Z",
    last_timestamp: "2026-10-01T12:05:00Z", src_ip: "10.0.0.1",
    src_host: { name: "example.test" }, summary: { dst_ips: ["10.0.0.2"] },
    grouped_details: [{ dst_ips: ["10.0.0.2"], target_domains: ["example.test:443"] }] });
  const rejected = invoke(["api", "get", "--operation", `${kind}.detection.show`, "--path", "id=42", "--fields", "bogus"]);
  expect(rejected.status).toBe(2);
  expect(rejected.stdout).toContain("first_timestamp, last_timestamp, src_ip, src_host, summary, grouped_details");
});

it("reads allowlisted operations through the packaged api get command", () => {
  const config = join(scratch, "api-get.json");
  const trace = join(scratch, "api-get-requests.jsonl");
  const profile = { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5",
    auth: "token", tokenEnv: "SENTINEL_TOKEN" };
  writeFileSync(config, JSON.stringify({ profiles: { lab: profile } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const listed = invoke(["api", "get", ...context, "--operation", "qux.detection.list",
    "--query", "state=active&threat_gte=70", "--fields", "id,state", "--limit", "1"], fixtureEnv);
  expect(listed.status).toBe(0);
  expect(listed.stderr).toBe("");
  const listOutput = decode(listed.stdout) as Record<string, unknown>;
  expect(listOutput).toMatchObject({ profile: "lab", operation: "qux.detection.list",
    count: "1 of 2 rows", rows: [{ id: 1, state: "active" }], complete: false,
    cursor: expect.any(String) });
  const cursor = listOutput.cursor as string;
  const resumed = invoke(["api", "get", ...context, "--operation", "qux.detection.list",
    "--query", "state=active&threat_gte=70", "--fields", "id,state", "--cursor", cursor], fixtureEnv);
  expect(resumed.status).toBe(0);
  const resumedOutput = decode(resumed.stdout) as Record<string, unknown>;
  expect(resumedOutput).toMatchObject({ rows: [{ id: 2, state: "active" }], complete: true });
  const shown = invoke(["api", "get", ...context, "--operation", "qux.detection.show",
    "--path", "id=1"], fixtureEnv);
  expect(shown.status).toBe(0);
  const showOutput = decode(shown.stdout) as Record<string, unknown>;
  expect(showOutput).toMatchObject({ profile: "lab", operation: "qux.detection.show",
    result: { id: 1, state: "active" }, complete: true });
  expect(String((showOutput.result as Record<string, unknown>).description)).toContain("... (truncated, ");
  const blocked = invoke(["api", "get", ...context, "--operation", "qux.sensor-token.export"], fixtureEnv);
  expect(blocked.status).toBe(1);
  expect(blocked.stdout).toContain("OPERATION_BLOCKED");
  const feed = invoke(["api", "get", ...context, "--operation", "rux.detection.event.list"], fixtureEnv);
  expect(feed.status).toBe(2);
  expect(feed.stdout).toContain("not raw-addressable");
  const requests = readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line));
  expect(requests).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections?state=active&threat_gte=70&page_size=100" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections?state=active&threat_gte=70&min_id=2" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/1" },
  ]);
});

it("keeps the same numeric host and account IDs distinct through the entity facade", () => {
  const config = join(scratch, "entities.json");
  const trace = join(scratch, "entities-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const hostShown = invoke(["host", "show", ...context, "--id", "7"], fixtureEnv);
  expect(hostShown.status).toBe(0);
  expect(hostShown.stderr).toBe("");
  expect(decode(hostShown.stdout)).toMatchObject({ profile: "lab", type: "host", host: { id: 7, threat: 90 } });
  const accountShown = invoke(["account", "show", ...context, "--id", "7"], fixtureEnv);
  expect(accountShown.status).toBe(0);
  expect(accountShown.stderr).toBe("");
  expect(decode(accountShown.stdout)).toMatchObject({ profile: "lab", type: "account", id: 7, threat: 10 });
  const listed = invoke(["entity", "list", ...context, "--type", "host", "--threat-gte", "70"], fixtureEnv);
  expect(listed.status).toBe(0);
  expect(listed.stderr).toBe("");
  const listOutput = decode(listed.stdout) as Record<string, unknown>;
  expect(listOutput).toMatchObject({ profile: "lab", type: "host", count: "1 hosts",
    entities: [{ id: 7, name: "synthetic-host-7", threat: 90, certainty: 80 }], complete: true });
  expect((listOutput.entities as Record<string, unknown>[])[0]).not.toHaveProperty("state");
  const untyped = invoke(["entity", "list", ...context], fixtureEnv);
  expect(untyped.status).toBe(2);
  expect(untyped.stdout).toContain("--type");
  expect(untyped.stderr).toBe("");
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/hosts/7" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/accounts/7" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/hosts?t_score_gte=70&page_size=100" },
  ]);
});

it("shows every host field through the entity facade on the packaged CLI", () => {
  const config = join(scratch, "entity-host-show.json");
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token",
    DETECTION_TRACE: join(scratch, "entity-host-show-requests.jsonl"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
  const context = ["--config", config, "--profile", "lab"];
  const preview = invoke(["entity", "show", ...context, "--type", "host", "--id", "23"], fixtureEnv);
  expect(preview.status).toBe(0);
  expect(preview.stderr).toBe("");
  const shortened = `${"x".repeat(500)}\n... (truncated, 501 chars total)`;
  expect(decode(preview.stdout)).toMatchObject({
    profile: "lab", type: "host",
    host: {
      id: 23, ip: "192.0.2.23", mac_address: "02:00:00:00:00:23",
      profile: "api-profile", type: "api-type", help: ["api-help"], note_summary: "api-summary",
      future_field: { token_echo: "***redacted***", values: [null, false, 0, shortened] },
    },
    help: expect.arrayContaining([expect.stringContaining("--type host --id 23 --full")]),
  });
  const full = invoke(["entity", "show", ...context, "--type", "host", "--id", "23", "--full"], fixtureEnv);
  expect(full.status).toBe(0);
  expect(decode(full.stdout)).toMatchObject({ profile: "lab", type: "host",
    host: { id: 23, note: "x".repeat(501),
      future_field: { token_echo: "***redacted***", values: [null, false, 0, "x".repeat(501)] } } });
  expect(full.stdout).not.toContain("packaged-detection-token");
});

it("reads notes and tags through the packaged note, full and tag commands", () => {
  const config = join(scratch, "notes.json");
  const trace = join(scratch, "notes-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const noted = invoke(["detection", "note", "list", ...context, "--id", "42"], fixtureEnv);
  expect(noted.status).toBe(0);
  expect(noted.stderr).toBe("");
  const noteOutput = decode(noted.stdout) as Record<string, unknown>;
  expect(noteOutput).toMatchObject({ profile: "lab", type: "detection", id: 42, count: "2 notes",
    notes: [{ id: 1, note: `${"synthetic detail ".repeat(100).slice(0, 1200)}\n... (truncated, 1700 chars total)` },
      { id: 2, note: "short synthetic note" }],
    complete: true });
  const [noteHint] = noteOutput.help as string[];
  const fullCommand = /^Run `vectra-axi (detection note list .*? --full)` for the complete returned text$/.exec(noteHint!)![1]!;
  const fullArgs = execFileSync("sh", ["-c", `set -- ${fullCommand}; printf '%s\\n' "$@"`],
    { encoding: "utf8" }).trimEnd().split("\n");
  const full = invoke(fullArgs, fixtureEnv);
  expect(full.status).toBe(0);
  expect(full.stderr).toBe("");
  expect(decode(full.stdout)).toMatchObject({ profile: "lab", type: "detection", id: 42, count: "2 notes",
    notes: [{ id: 1, note: "synthetic detail ".repeat(100) }, { id: 2, note: "short synthetic note" }] });
  const tagged = invoke(["host", "tag", "list", ...context, "--id", "7"], fixtureEnv);
  expect(tagged.status).toBe(0);
  expect(tagged.stderr).toBe("");
  expect(decode(tagged.stdout)).toMatchObject({ profile: "lab", type: "host", id: 7,
    count: "1 tags", tags: ["synthetic-tag"], complete: true });
  const empty = invoke(["account", "note", "list", ...context, "--id", "7"], fixtureEnv);
  expect(empty.status).toBe(0);
  expect(empty.stderr).toBe("");
  expect(decode(empty.stdout)).toMatchObject({ profile: "lab", type: "account", id: 7,
    count: "0 notes", notes: "0 notes found for account 7", complete: true });
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/42/notes" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/42/notes" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/7" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/accounts/7/notes" },
  ]);
}, 15_000); // Sequential CLI startups can exceed Vitest's default under load.

it("previews and executes a gated tag replace through the packaged binary", () => {
  const config = join(scratch, "tagset.json");
  const trace = join(scratch, "tagset-requests.jsonl");
  const journal = join(scratch, "tagset-writes.log");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.host.tag.set"] } } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: journal,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const preview = invoke(["host", "tag", "set", ...context, "--id", "7",
    "--tags", "synthetic-tag,fresh"], fixtureEnv);
  expect(preview.status).toBe(0);
  expect(preview.stderr).toBe("");
  expect(decode(preview.stdout)).toMatchObject({ profile: "lab", type: "host", id: 7,
    current: ["synthetic-tag"], desired: ["synthetic-tag", "fresh"],
    added: ["fresh"], removed: "no tags to remove" });
  const unconfirmed = invoke(["host", "tag", "set", ...context, "--id", "7",
    "--tags", "synthetic-tag,fresh", "--execute"], fixtureEnv);
  expect(unconfirmed.status).toBe(1);
  expect(unconfirmed.stdout).toContain("code: CONFIRM_REQUIRED");
  expect(unconfirmed.stderr).toBe("");
  expect(() => readFileSync(journal, "utf8")).toThrow();
  const applied = invoke(["host", "tag", "set", ...context, "--id", "7",
    "--tags", "synthetic-tag,fresh", "--execute", "--confirm", "host 7"], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(applied.stderr).toBe("");
  const appliedOutput = decode(applied.stdout) as Record<string, unknown>;
  expect(appliedOutput).toMatchObject({ profile: "lab", type: "host", id: 7,
    tags: ["synthetic-tag", "fresh"], audit: expect.any(String) });
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/7" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/7" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/7" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/7" },
    { method: "PATCH", url: "https://fixture.invalid/api/v2.5/tagging/host/7",
      body: { tags: ["synthetic-tag", "fresh"] } },
  ]);
  expect(readFileSync(journal, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line)))
    .toEqual([
      expect.objectContaining({ kind: "intent", operation: "qux.host.tag.set", method: "PATCH",
        target: "host 7" }),
      expect.objectContaining({ kind: "outcome", operation: "qux.host.tag.set", httpStatus: 200,
        outcome: "SUCCESS" }),
    ]);
});

it("refuses a packaged tag replace in a hosted run without a write setting", () => {
  const config = join(scratch, "tagset-disabled.json");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: join(scratch, "tagset-disabled.jsonl"),
    VECTRA_AXI_WRITE_LOG: join(scratch, "tagset-disabled.log"), VECTRA_AXI_HOSTED: "1",
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const refused = invoke(["host", "tag", "set", "--config", config, "--profile", "lab",
    "--id", "7", "--tags", "fresh", "--execute"], fixtureEnv);
  expect(refused.status).toBe(1);
  expect(refused.stdout).toContain("code: WRITES_DISABLED");
  expect(refused.stderr).toBe("");
});

it("previews and executes a gated bulk tag set through the packaged binary", () => {
  const config = join(scratch, "tagbulk.json");
  const trace = join(scratch, "tagbulk-requests.jsonl");
  const journal = join(scratch, "tagbulk-writes.log");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.host.tag.bulk-set"] } } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: journal,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const preview = invoke(["host", "tag", "bulk-set", ...context, "--ids", "7,8",
    "--tags", "fresh"], fixtureEnv);
  expect(preview.status).toBe(0);
  expect(preview.stderr).toBe("");
  expect(decode(preview.stdout)).toMatchObject({ profile: "lab", type: "host",
    operation: "qux.host.tag.bulk-set", targets: "2 targets: host 7, host 8", count: 2 });
  const unconfirmed = invoke(["host", "tag", "bulk-set", ...context, "--ids", "7,8",
    "--tags", "fresh", "--execute"], fixtureEnv);
  expect(unconfirmed.status).toBe(1);
  expect(unconfirmed.stdout).toContain("code: CONFIRM_REQUIRED");
  expect(unconfirmed.stderr).toBe("");
  expect(() => readFileSync(journal, "utf8")).toThrow();
  const applied = invoke(["host", "tag", "bulk-set", ...context, "--ids", "7,8",
    "--tags", "fresh", "--execute", "--confirm", "2 targets: host 7, host 8"], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(applied.stderr).toBe("");
  const appliedOutput = decode(applied.stdout) as Record<string, unknown>;
  expect(appliedOutput).toMatchObject({ profile: "lab", type: "host",
    operation: "qux.host.tag.bulk-set", targets: "2 targets: host 7, host 8",
    summary: "2 applied, 0 unchanged, 0 failed, 0 unknown, 0 refused of 2 targets" });
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/7" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/8" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/7" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/8" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/7" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/8" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/7" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/7" },
    { method: "PATCH", url: "https://fixture.invalid/api/v2.5/tagging/host/7",
      body: { tags: ["synthetic-tag", "fresh"] } },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/8" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/tagging/host/8" },
    { method: "PATCH", url: "https://fixture.invalid/api/v2.5/tagging/host/8",
      body: { tags: ["synthetic-tag", "other", "fresh"] } },
  ]);
  expect(readFileSync(journal, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line)))
    .toEqual([
      expect.objectContaining({ kind: "intent", operation: "qux.host.tag.bulk-set", method: "PATCH",
        target: "host 7" }),
      expect.objectContaining({ kind: "outcome", operation: "qux.host.tag.bulk-set", httpStatus: 200,
        outcome: "SUCCESS", target: "host 7" }),
      expect.objectContaining({ kind: "intent", operation: "qux.host.tag.bulk-set", method: "PATCH",
        target: "host 8" }),
      expect.objectContaining({ kind: "outcome", operation: "qux.host.tag.bulk-set", httpStatus: 200,
        outcome: "SUCCESS", target: "host 8" }),
    ]);
});

it("previews and executes a gated note append through the packaged binary", () => {
  const config = join(scratch, "noteadd.json");
  const trace = join(scratch, "noteadd-requests.jsonl");
  const journal = join(scratch, "noteadd-writes.log");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.detection.note.add"] } } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: journal,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const preview = invoke(["detection", "note", "add", ...context, "--id", "42",
    "--note", "synthetic appended note"], fixtureEnv);
  expect(preview.status).toBe(0);
  expect(preview.stderr).toBe("");
  expect(decode(preview.stdout)).toMatchObject({ profile: "lab", type: "detection", id: 42,
    operation: "qux.detection.note.add", note: "synthetic appended note" });
  const unconfirmed = invoke(["detection", "note", "add", ...context, "--id", "42",
    "--note", "synthetic appended note", "--execute"], fixtureEnv);
  expect(unconfirmed.status).toBe(1);
  expect(unconfirmed.stdout).toContain("code: CONFIRM_REQUIRED");
  expect(unconfirmed.stderr).toBe("");
  expect(() => readFileSync(journal, "utf8")).toThrow();
  const applied = invoke(["detection", "note", "add", ...context, "--id", "42",
    "--note", "synthetic appended note", "--execute", "--confirm", "detection 42"], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(applied.stderr).toBe("");
  const appliedOutput = decode(applied.stdout) as Record<string, unknown>;
  expect(appliedOutput).toMatchObject({ profile: "lab", type: "detection", id: 42,
    operation: "qux.detection.note.add", note: "synthetic appended note", audit: expect.any(String) });
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/42/notes" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/42/notes" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/42/notes" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/42/notes" },
    { method: "POST", url: "https://fixture.invalid/api/v2.5/detections/42/notes",
      body: { note: "synthetic appended note" } },
  ]);
  expect(readFileSync(journal, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line)))
    .toEqual([
      expect.objectContaining({ kind: "intent", operation: "qux.detection.note.add", method: "POST",
        target: "detection 42" }),
      expect.objectContaining({ kind: "outcome", operation: "qux.detection.note.add", httpStatus: 200,
        outcome: "SUCCESS" }),
    ]);
  expect(readFileSync(journal, "utf8")).not.toContain("synthetic appended note");
});

it("previews and executes a gated note edit through the packaged binary", () => {
  const config = join(scratch, "noteedit.json");
  const trace = join(scratch, "noteedit-requests.jsonl");
  const journal = join(scratch, "noteedit-writes.log");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.detection.note.edit"] } } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: journal,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const preview = invoke(["detection", "note", "edit", ...context, "--id", "42", "--note-id", "2",
    "--note", "synthetic replacement"], fixtureEnv);
  expect(preview.status).toBe(0);
  expect(preview.stderr).toBe("");
  expect(decode(preview.stdout)).toMatchObject({ profile: "lab", type: "detection", id: 42, noteId: 2,
    operation: "qux.detection.note.edit", before: "short synthetic note", after: "synthetic replacement" });
  const unconfirmed = invoke(["detection", "note", "edit", ...context, "--id", "42", "--note-id", "2",
    "--note", "synthetic replacement", "--execute"], fixtureEnv);
  expect(unconfirmed.status).toBe(1);
  expect(unconfirmed.stdout).toContain("code: CONFIRM_REQUIRED");
  expect(unconfirmed.stderr).toBe("");
  expect(() => readFileSync(journal, "utf8")).toThrow();
  const applied = invoke(["detection", "note", "edit", ...context, "--id", "42", "--note-id", "2",
    "--note", "synthetic replacement", "--execute", "--confirm", "detection 42 note 2"], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(applied.stderr).toBe("");
  const appliedOutput = decode(applied.stdout) as Record<string, unknown>;
  expect(appliedOutput).toMatchObject({ profile: "lab", type: "detection", id: 42, noteId: 2,
    operation: "qux.detection.note.edit", after: "synthetic replacement", audit: expect.any(String) });
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/42/notes" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/42/notes" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/42/notes" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/42/notes" },
    { method: "PATCH", url: "https://fixture.invalid/api/v2.5/detections/42/notes/2",
      body: { note: "synthetic replacement" } },
  ]);
  expect(readFileSync(journal, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line)))
    .toEqual([
      expect.objectContaining({ kind: "intent", operation: "qux.detection.note.edit", method: "PATCH",
        target: "detection 42 note 2" }),
      expect.objectContaining({ kind: "outcome", operation: "qux.detection.note.edit", httpStatus: 200,
        outcome: "SUCCESS" }),
    ]);
  expect(readFileSync(journal, "utf8")).not.toContain("synthetic replacement");
});

it("previews and executes a gated note delete through the packaged binary", () => {
  const config = join(scratch, "notedelete.json");
  const trace = join(scratch, "notedelete-requests.jsonl");
  const journal = join(scratch, "notedelete-writes.log");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.detection.note.delete"] } } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: journal,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const preview = invoke(["detection", "note", "delete", ...context, "--id", "42", "--note-id", "2"], fixtureEnv);
  expect(preview.status).toBe(0);
  expect(preview.stderr).toBe("");
  expect(decode(preview.stdout)).toMatchObject({ profile: "lab", type: "detection", id: 42, noteId: 2,
    operation: "qux.detection.note.delete", note: "short synthetic note" });
  const applied = invoke(["detection", "note", "delete", ...context, "--id", "42", "--note-id", "2",
    "--execute", "--confirm", "detection 42 note 2"], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(applied.stderr).toBe("");
  const appliedOutput = decode(applied.stdout) as Record<string, unknown>;
  expect(appliedOutput).toMatchObject({ profile: "lab", type: "detection", id: 42, noteId: 2,
    operation: "qux.detection.note.delete", note: "short synthetic note", audit: expect.any(String) });
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/42/notes" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/42/notes" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections/42/notes" },
    { method: "DELETE", url: "https://fixture.invalid/api/v2.5/detections/42/notes/2", body: {} },
  ]);
  expect(readFileSync(journal, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line)))
    .toEqual([
      expect.objectContaining({ kind: "intent", operation: "qux.detection.note.delete", method: "DELETE",
        target: "detection 42 note 2" }),
      expect.objectContaining({ kind: "outcome", operation: "qux.detection.note.delete", httpStatus: 200,
        outcome: "SUCCESS" }),
    ]);
  expect(readFileSync(journal, "utf8")).not.toContain("short synthetic note");
});

it("previews and executes detection close through the packaged binary", () => {
  const config = join(scratch, "detection-close.json");
  const trace = join(scratch, "detection-close-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.detection.close"] } } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: join(scratch, "detection-close-writes.log"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const args = ["detection", "close", "--config", config, "--profile", "lab", "--id", "42", "--reason", "benign"];
  const preview = invoke(args, fixtureEnv);
  expect(preview.status).toBe(0);
  expect(decode(preview.stdout)).toMatchObject({ operation: "qux.detection.close", proposed: { reason: "benign" } });
  const unconfirmed = invoke([...args, "--execute"], fixtureEnv);
  expect(unconfirmed.status).toBe(1);
  expect(decode(unconfirmed.stdout)).toMatchObject({ code: "CONFIRM_REQUIRED" });
  const applied = invoke([...args, "--execute", "--confirm", "detection 42"], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(applied.stderr).toBe("");
  expect(decode(applied.stdout)).toMatchObject({ state: "closed", audit: expect.any(String) });
  const calls = readFileSync(trace, "utf8").trim().split("\n").map((line) => JSON.parse(line));
  expect(calls.filter((call) => call.method === "PATCH")).toEqual([
    { method: "PATCH", url: "https://fixture.invalid/api/v2.5/detections/42/close", body: { reason: "benign" } },
  ]);
});

it("previews and executes legacy detection fixed set through the packaged binary", () => {
  const config = join(scratch, "detection-fixed.json");
  const trace = join(scratch, "detection-fixed-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.detection.fixed.set"] } } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: join(scratch, "detection-fixed-writes.log"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const args = ["detection", "fixed", "set", "--config", config, "--profile", "lab", "--id", "42", "--value", "true"];
  const preview = invoke(args, fixtureEnv);
  expect(preview.status).toBe(0);
  expect(decode(preview.stdout)).toMatchObject({ operation: "qux.detection.fixed.set",
    proposed: { detectionIdList: [42], mark_as_fixed: true },
    warning: expect.stringContaining("close supersedes mark-fixed") });
  const applied = invoke([...args, "--execute", "--confirm", "detection 42"], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(applied.stderr).toBe("");
  expect(decode(applied.stdout)).toMatchObject({ mark_as_fixed: true, audit: expect.any(String) });
  const calls = readFileSync(trace, "utf8").trim().split("\n").map((line) => JSON.parse(line));
  expect(calls.filter((call) => call.method === "PATCH")).toEqual([
    { method: "PATCH", url: "https://fixture.invalid/api/v2.5/detections", body: { detectionIdList: [42], mark_as_fixed: true } },
  ]);
});

it("previews and executes full triage-rule writes through the packaged binary", () => {
  const config = join(scratch, "rule-write.json");
  const trace = join(scratch, "rule-write-requests.jsonl");
  const file = join(scratch, "rule.json");
  const rule = { description: "Example rule", detection_category: "COMMAND & CONTROL", triage_category: "Example category",
    detection: "Example detection", is_whitelist: false, source_conditions: null, additional_conditions: null };
  writeFileSync(file, JSON.stringify(rule));
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["create", "edit", "delete"].map((action) => `qux.triage-rule.${action}`) } } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: join(scratch, "rule-write.log"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const create = ["triage", "rule", "create", ...context, "--rule-file", file];
  expect(decode(invoke(create, fixtureEnv).stdout)).toMatchObject({ before: null, after: rule, risk: expect.stringContaining("org-wide") });
  const refused = invoke([...create, "--execute"], fixtureEnv);
  expect(refused.status).toBe(1);
  expect(decode(refused.stdout)).toMatchObject({ code: "CONFIRM_REQUIRED" });
  expect(invoke([...create, "--execute", "--confirm", "new triage rule"], fixtureEnv).status).toBe(0);
  const edit = ["triage", "rule", "edit", ...context, "--id", "7", "--rule-file", file];
  expect(decode(invoke(edit, fixtureEnv).stdout)).toMatchObject({ before: { id: 7 }, after: rule });
  expect(invoke([...edit, "--execute", "--confirm", "triage rule 7"], fixtureEnv).status).toBe(0);
  expect(invoke(["triage", "rule", "delete", ...context, "--id", "7", "--execute", "--confirm", "triage rule 7"], fixtureEnv).status).toBe(0);
  const sent = readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line));
  expect(sent.filter((call) => call.method !== "GET")).toEqual([
    { method: "POST", url: "https://fixture.invalid/api/v2.5/rules", body: rule },
    { method: "PUT", url: "https://fixture.invalid/api/v2.5/rules/7", body: rule },
    { method: "DELETE", url: "https://fixture.invalid/api/v2.5/rules/7", body: {} },
  ]);
}, 15_000);

it("reads, previews and replaces internal-network settings through the packaged binary", () => {
  const config = join(scratch, "settings-write.json");
  const trace = join(scratch, "settings-write-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.setting.internal-network.set"] } } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: join(scratch, "settings-write.log"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const shown = invoke(["setting", "internal-network", "show", ...context], fixtureEnv);
  expect(shown.status).toBe(0);
  expect(decode(shown.stdout)).toMatchObject({ include: [], exclude: [], drop: [] });
  const args = ["setting", "internal-network", "set", ...context, "--include", "198.51.100.0/24", "--exclude", "none", "--drop", "none"];
  const preview = invoke(args, fixtureEnv);
  expect(preview.status).toBe(0);
  expect(decode(preview.stdout)).toMatchObject({ before: { include: [], exclude: [], drop: [] },
    after: { include: ["198.51.100.0/24"], exclude: [], drop: [] }, warning: expect.stringContaining("High risk") });
  const applied = invoke([...args, "--execute", "--confirm", "internal network"], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(decode(applied.stdout)).toMatchObject({ audit: expect.any(String), operation: "qux.setting.internal-network.set" });
  const calls = readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line));
  expect(calls.map((call) => call.method)).toEqual(["GET", "GET", "GET", "GET", "POST"]);
  expect(calls.at(-1)).toEqual({ method: "POST", url: "https://fixture.invalid/api/v2.5/settings/internal_network",
    body: { include: ["198.51.100.0/24"], exclude: [], drop: [] } });
});

it("reads, previews and creates proxies through the packaged binary", () => {
  const config = join(scratch, "proxy-write.json");
  const trace = join(scratch, "proxy-write-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.proxy.create"] } } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: join(scratch, "proxy-write.log"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const listed = invoke(["proxy", "list", ...context], fixtureEnv);
  expect(listed.status).toBe(0);
  expect(decode(listed.stdout)).toMatchObject({ count: 0, proxies: [] });
  const shown = invoke(["proxy", "show", ...context, "--id", "proxy-1"], fixtureEnv);
  expect(shown.status).toBe(0);
  expect(decode(shown.stdout)).toMatchObject({ id: "proxy-1", address: "192.0.2.10", considerProxy: true });
  const create = ["proxy", "create", ...context, "--address", "192.0.2.10", "--consider", "true"];
  const preview = invoke(create, fixtureEnv);
  expect(preview.status).toBe(0);
  expect(decode(preview.stdout)).toMatchObject({ target: "new proxy 192.0.2.10",
    warning: "Proxy settings affect detection attribution.", proposed: { address: "192.0.2.10", considerProxy: true } });
  const applied = invoke([...create, "--execute", "--confirm", "new proxy 192.0.2.10"], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(decode(applied.stdout)).toMatchObject({ state: "success", operation: "qux.proxy.create" });
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/proxies" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/proxies/proxy-1" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/proxies" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/proxies" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/proxies" },
    { method: "POST", url: "https://fixture.invalid/api/v2.5/proxies", body: { proxy: { address: "192.0.2.10", considerProxy: true } } },
  ]);
});

it("previews and executes custom assignment outcome writes through the packaged binary", () => {
  const config = join(scratch, "outcome-write.json");
  const trace = join(scratch, "outcome-write-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.assignment-outcome.create", "qux.assignment-outcome.delete"] } } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: join(scratch, "outcome-write.log"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const create = ["assignment", "outcome", "create", ...context, "--title", "Example outcome", "--category", "internal"];
  const preview = invoke(create, fixtureEnv);
  expect(preview.status).toBe(0);
  expect(decode(preview.stdout)).toMatchObject({ target: "new assignment outcome", proposed: { title: "Example outcome", category: "internal" } });
  const applied = invoke([...create, "--execute", "--confirm", "new assignment outcome"], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(decode(applied.stdout)).toMatchObject({ state: "success", operation: "qux.assignment-outcome.create" });
  const refused = invoke(["assignment", "outcome", "delete", ...context, "--id", "1", "--execute", "--confirm", "assignment outcome 1"], fixtureEnv);
  expect(refused.status).toBe(1);
  expect(decode(refused.stdout)).toMatchObject({ code: "BUILTIN_OUTCOME" });
  const deleted = invoke(["assignment", "outcome", "delete", ...context, "--id", "5", "--execute", "--confirm", "assignment outcome 5"], fixtureEnv);
  expect(deleted.status).toBe(0);
  expect(decode(deleted.stdout)).toMatchObject({ state: "success", operation: "qux.assignment-outcome.delete" });
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "POST", url: "https://fixture.invalid/api/v2.5/assignment_outcomes", body: { title: "Example outcome", category: "internal" } },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/assignment_outcomes/1" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/assignment_outcomes/5" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/assignment_outcomes/5" },
    { method: "DELETE", url: "https://fixture.invalid/api/v2.5/assignment_outcomes/5", body: {} },
  ]);
});

it("previews and executes a gated assignment set through the packaged binary", () => {
  const config = join(scratch, "assignment-set.json");
  const trace = join(scratch, "assignment-set-requests.jsonl");
  const journal = join(scratch, "assignment-set-writes.log");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.host.assignment.create"] } } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    VECTRA_AXI_WRITE_LOG: journal,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const preview = invoke(["assignment", "set", ...context, "--host", "7", "--user", "3"], fixtureEnv);
  expect(preview.status).toBe(0);
  expect(preview.stderr).toBe("");
  expect(decode(preview.stdout)).toMatchObject({ profile: "lab", type: "host", id: 7,
    operation: "qux.host.assignment.create", current: "unassigned", desired: "user 3",
    action: "assign host 7 to user 3" });
  const unconfirmed = invoke(["assignment", "set", ...context, "--host", "7", "--user", "3",
    "--execute"], fixtureEnv);
  expect(unconfirmed.status).toBe(1);
  expect(unconfirmed.stdout).toContain("code: CONFIRM_REQUIRED");
  expect(unconfirmed.stderr).toBe("");
  expect(() => readFileSync(journal, "utf8")).toThrow();
  const applied = invoke(["assignment", "set", ...context, "--host", "7", "--user", "3",
    "--execute", "--confirm", "host 7"], fixtureEnv);
  expect(applied.status).toBe(0);
  expect(applied.stderr).toBe("");
  const appliedOutput = decode(applied.stdout) as Record<string, unknown>;
  expect(appliedOutput).toMatchObject({ profile: "lab", type: "host", id: 7,
    operation: "qux.host.assignment.create", assignment: "assigned host 7 to user 3",
    audit: expect.any(String) });
  const listUrl = "https://fixture.invalid/api/v2.5/assignments?hosts=7&resolved=false&page_size=100";
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: listUrl },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/users/3" },
    { method: "GET", url: listUrl },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/users/3" },
    { method: "GET", url: listUrl },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/users/3" },
    { method: "GET", url: listUrl },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/users/3" },
    { method: "POST", url: "https://fixture.invalid/api/v2.5/assignments",
      body: { assign_host_id: 7, assign_to_user_id: 3 } },
  ]);
  expect(readFileSync(journal, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line)))
    .toEqual([
      expect.objectContaining({ kind: "intent", operation: "qux.host.assignment.create", method: "POST",
        target: "host 7" }),
      expect.objectContaining({ kind: "outcome", operation: "qux.host.assignment.create", httpStatus: 201,
        outcome: "SUCCESS" }),
    ]);
});

it.each([
  { path: [] as string[], readOnly: "1", writes: "disabled" },
  { path: ["home"], readOnly: "1", writes: "disabled" },
  { path: ["setup"], readOnly: "1", writes: "disabled" },
  { path: ["home"], readOnly: "0", writes: "qux.host.tag.set" },
])("shows effective writes on $path with forced read-only=$readOnly", ({ path, readOnly, writes }) => {
  const config = join(scratch, "tagset-home.json");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN",
    writes: { allowWrites: true, operations: ["qux.host.tag.set"] } } } }));
  const result = invoke([...path, "--config", config], {
    SENTINEL_TOKEN: "packaged-detection-token", VECTRA_AXI_READ_ONLY: readOnly,
    HOME_CASE: "empty", DETECTION_TRACE: join(scratch, "home-writes.jsonl"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}`,
  });
  expect(result.status).toBe(0);
  expect(result.stdout).toContain(`writes: ${writes}`);
  expect(result.stderr).toBe("");
});

it("reads unresolved assignments, the outcome taxonomy and the assignee as distinct resources", () => {
  const config = join(scratch, "assignments.json");
  const trace = join(scratch, "assignments-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const listed = invoke(["assignment", "list", ...context, "--resolved", "false", "--limit", "1"], fixtureEnv);
  expect(listed.status).toBe(0);
  expect(listed.stderr).toBe("");
  const listOutput = decode(listed.stdout) as Record<string, unknown>;
  expect(listOutput).toMatchObject({ profile: "lab", count: "1 of 2 assignments", complete: false,
    assignments: [{ id: 11, host_id: 7, account_id: null, date_resolved: null, status: "unresolved" }],
    cursor: expect.any(String) });
  const resumed = invoke(["assignment", "list", ...context, "--resolved", "false",
    "--cursor", listOutput.cursor as string], fixtureEnv);
  expect(resumed.status).toBe(0);
  expect(resumed.stderr).toBe("");
  expect(decode(resumed.stdout)).toMatchObject({ profile: "lab", complete: true,
    assignments: [{ id: 12, host_id: null, account_id: 7,
      date_resolved: "2026-09-30T12:00:00Z", status: "resolved" }] });
  const outcomes = invoke(["assignment", "outcome", "list", ...context], fixtureEnv);
  expect(outcomes.status).toBe(0);
  expect(outcomes.stderr).toBe("");
  expect(decode(outcomes.stdout)).toMatchObject({ profile: "lab", count: "1 assignment outcomes",
    outcomes: [{ id: 1, title: "Benign True Positive", builtin: true }], complete: true });
  const outcome = invoke(["assignment", "outcome", "show", ...context, "--id", "1"], fixtureEnv);
  expect(outcome.status).toBe(0);
  expect(outcome.stderr).toBe("");
  expect(decode(outcome.stdout)).toMatchObject(
    { profile: "lab", id: 1, category: "benign_true_positive", builtin: true });
  const user = invoke(["user", "show", ...context, "--id", "3"], fixtureEnv);
  expect(user.status).toBe(0);
  expect(user.stderr).toBe("");
  expect(decode(user.stdout)).toMatchObject({ profile: "lab", id: 3, username: "soc-analyst" });
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/assignments?resolved=false&page_size=100" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/assignments?resolved=false&page=2" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/assignment_outcomes?page_size=100" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/assignment_outcomes/1" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/users/3" },
  ]);
});

it("reads groups, paged members and triage rules without implying benign verdicts", () => {
  const config = join(scratch, "groups.json");
  const trace = join(scratch, "groups-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const listed = invoke(["group", "list", ...context], fixtureEnv);
  expect(listed.status).toBe(0);
  expect(listed.stderr).toBe("");
  const listOutput = decode(listed.stdout) as Record<string, unknown>;
  expect(listOutput).toMatchObject({ profile: "lab", count: "1 groups", complete: true,
    groups: [{ id: 8, name: "synthetic-host-group", type: "host" }] });
  const memberHint = (listOutput.help as string[]).find((hint) => hint.startsWith("Run `"))!;
  const memberCommand = /^Run `vectra-axi (group member list .*?)` for paged membership$/.exec(memberHint!)![1]!;
  const memberArgs = execFileSync("sh", ["-c", `set -- ${memberCommand}; printf '%s\\n' "$@"`],
    { encoding: "utf8" }).trimEnd().split("\n");
  const members = invoke(memberArgs, fixtureEnv);
  expect(members.status).toBe(0);
  expect(members.stderr).toBe("");
  expect(decode(members.stdout)).toMatchObject({ profile: "lab", group: 8, count: "1 members",
    members: [{ id: 7, name: "synthetic-host-7" }], complete: true });
  const rule = invoke(["triage", "rule", "show", ...context, "--id", "7"], fixtureEnv);
  expect(rule.status).toBe(0);
  expect(rule.stderr).toBe("");
  const ruleOutput = decode(rule.stdout) as Record<string, unknown>;
  expect(ruleOutput).toMatchObject({ profile: "lab", id: 7, enabled: true,
    triage_category: "synthetic-triage", description: "Synthetic automation",
    detection: "synthetic-detection", is_whitelist: false,
    source_conditions: { OR: [] }, additional_conditions: null });
  expect(ruleOutput.help).toContain(
    "Rules describe triage automation; a matching rule is not evidence a detection is benign");
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/groups?page_size=100" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/groups/8/members?page_size=100" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/rules/7" },
  ]);
});

it("distinguishes an empty user window from a denied assignment window", () => {
  const config = join(scratch, "assignments-empty-denied.json");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token",
    DETECTION_TRACE: join(scratch, "assignments-empty-denied-requests.jsonl"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const empty = invoke(["user", "list", ...context, "--username", "nobody"], fixtureEnv);
  expect(empty.status).toBe(0);
  expect(empty.stderr).toBe("");
  expect(empty.stdout).toContain("0 users found");
  expect(empty.stdout).toContain("complete: true");
  const denied = invoke(["assignment", "list", ...context, "--resolved", "true"], fixtureEnv);
  expect(denied.status).toBe(1);
  expect(denied.stderr).toBe("");
  expect(denied.stdout).toContain("code: ACCESS_DENIED");
  expect(denied.stdout).toContain("complete: false");
});

it("reads audits in a bounded inclusive window with truthful empty and denied windows", () => {
  const config = join(scratch, "audits.json");
  const trace = join(scratch, "audits-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const listed = invoke(["audit", "list", ...context, "--start-date", "2026-10-01", "--end-date", "2026-10-02"], fixtureEnv);
  expect(listed.status).toBe(0);
  expect(listed.stderr).toBe("");
  expect(decode(listed.stdout)).toMatchObject({ profile: "lab",
    window: "2026-10-01 to 2026-10-02 (inclusive UTC days)", count: "2 audits", complete: true,
    audits: [{ user: "synthetic-admin", result: "success" }, { user: "synthetic-api-client", result: "failure" }] });
  const empty = invoke(["audit", "list", ...context, "--start-date", "2026-10-03", "--end-date", "2026-10-03"], fixtureEnv);
  expect(empty.status).toBe(0);
  expect(empty.stderr).toBe("");
  expect(empty.stdout).toContain("0 audits found");
  expect(empty.stdout).toContain("complete: true");
  const denied = invoke(["audit", "list", ...context, "--start-date", "2026-10-04", "--end-date", "2026-10-04"], fixtureEnv);
  expect(denied.status).toBe(1);
  expect(denied.stderr).toBe("");
  expect(denied.stdout).toContain("code: ACCESS_DENIED");
  const unbounded = invoke(["audit", "list", ...context, "--end-date", "2026-10-02"], fixtureEnv);
  expect(unbounded.status).toBe(2);
  expect(unbounded.stderr).toBe("");
  expect(unbounded.stdout).toContain("audit list requires --start-date");
  expect(unbounded.stdout).toContain("code: VALIDATION_ERROR");
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/audits?start=2026-10-01&end=2026-10-02" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/audits?start=2026-10-03&end=2026-10-03" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/audits?start=2026-10-04&end=2026-10-04" },
  ]);
});

it("reads health snapshots and checkpoint events with truthful empty and denied windows", () => {
  const config = join(scratch, "health.json");
  const trace = join(scratch, "health-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const cached = invoke(["health", "list", ...context], fixtureEnv);
  expect(cached.status).toBe(0);
  expect(cached.stderr).toBe("");
  expect(decode(cached.stdout)).toMatchObject({ profile: "lab", cached: true,
    health: { network: { status: "ok" } } });
  const fresh = invoke(["health", "list", ...context, "--fresh"], fixtureEnv);
  expect(fresh.status).toBe(0);
  expect(fresh.stderr).toBe("");
  expect(decode(fresh.stdout)).toMatchObject({ profile: "lab", cached: false });
  const shown = invoke(["health", "show", ...context, "--check", "cpu"], fixtureEnv);
  expect(shown.status).toBe(0);
  expect(shown.stderr).toBe("");
  expect(decode(shown.stdout)).toMatchObject({ profile: "lab", check: "cpu", cached: true });
  const unsupported = invoke(["health", "show", ...context, "--check", "battery"], fixtureEnv);
  expect(unsupported.status).toBe(2);
  expect(unsupported.stderr).toBe("");
  expect(unsupported.stdout).toContain("Unsupported health check");
  const connector = invoke(["health", "show", ...context, "--check", "edr"], fixtureEnv);
  expect(connector.status).toBe(2);
  expect(connector.stderr).toBe("");
  expect(connector.stdout).toContain("requires a RUX v3.4 cloud profile");
  const events = invoke(["health", "event", "list", ...context], fixtureEnv);
  expect(events.status).toBe(0);
  expect(events.stderr).toBe("");
  expect(decode(events.stdout)).toMatchObject({ profile: "lab", checkpoint: "chk-2",
    remaining_count: 0, count: "2 health events", complete: true });
  const continued = invoke(["health", "event", "list", ...context, "--from", "chk-2"], fixtureEnv);
  expect(continued.status).toBe(0);
  expect(continued.stderr).toBe("");
  expect(continued.stdout).toContain("0 health events found");
  expect(continued.stdout).toContain("complete: true");
  const denied = invoke(["health", "event", "list", ...context, "--from", "chk-9"], fixtureEnv);
  expect(denied.status).toBe(1);
  expect(denied.stderr).toBe("");
  expect(denied.stdout).toContain("code: ACCESS_DENIED");
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/health" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/health?cache=false" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/health/cpu" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/events/health" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/events/health?from=chk-2" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/events/health?from=chk-9" },
  ]);
}, 15_000);

it("reads host and account lockdown status without a lockdown action", () => {
  const config = join(scratch, "lockdown.json");
  const trace = join(scratch, "lockdown-requests.jsonl");
  const profile = { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5",
    auth: "token", tokenEnv: "SENTINEL_TOKEN" };
  writeFileSync(config, JSON.stringify({ profiles: { lab: profile,
    denied: { ...profile, origin: "https://denied.invalid" } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "lab"];
  const host = invoke(["lockdown", "list", ...context, "--type", "host"], fixtureEnv);
  expect(host.status).toBe(0);
  expect(host.stderr).toBe("");
  const hostOutput = decode(host.stdout) as Record<string, unknown>;
  expect(hostOutput).toMatchObject({ profile: "lab", type: "host", count: "1 host lockdowns",
    lockdowns: [{ host_id: 7, locked_by: "synthetic-admin", unlock_date: null }], complete: true });
  expect(hostOutput.help).toContain(
    "Lockdown status only; the CLI declares no lockdown execution leaf");
  expect(hostOutput.help).toContain(
    "Host lockdown status requires the configured Microsoft Defender ATP Lockdown integration");
  const account = invoke(["lockdown", "list", ...context, "--type", "account"], fixtureEnv);
  expect(account.status).toBe(0);
  expect(account.stderr).toBe("");
  expect(decode(account.stdout)).toMatchObject({ profile: "lab", type: "account",
    count: "0 account lockdowns", complete: true });
  expect(account.stdout).toContain("0 account lockdowns found");
  const denied = invoke(["lockdown", "list", "--config", config, "--profile", "denied",
    "--type", "host"], fixtureEnv);
  expect(denied.status).toBe(1);
  expect(denied.stderr).toBe("");
  expect(denied.stdout).toContain("code: ACCESS_DENIED");
  const untyped = invoke(["lockdown", "list", ...context], fixtureEnv);
  expect(untyped.status).toBe(2);
  expect(untyped.stdout).toContain("lockdown list requires --type");
  expect(untyped.stderr).toBe("");
  const execute = invoke(["lockdown", "execute", ...context, "--type", "host", "--id", "7"], fixtureEnv);
  expect(execute.status).toBe(2);
  expect(execute.stdout).toContain("Unknown command: lockdown execute");
  expect(execute.stderr).toBe("");
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/lockdown/host" },
    { method: "GET", url: "https://fixture.invalid/api/v2.5/lockdown/account" },
    { method: "GET", url: "https://denied.invalid/api/v2.5/lockdown/host" },
  ]);
}, 15_000);

it("checks profiles through the packaged doctor command", () => {
  const config = join(scratch, "doctor.json");
  const trace = join(scratch, "doctor-requests.jsonl");
  const profile = { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5",
    auth: "token", tokenEnv: "SENTINEL_TOKEN" };
  writeFileSync(config, JSON.stringify({ profiles: { lab: profile,
    denied: { ...profile, origin: "https://denied.invalid" } } }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const checked = invoke(["doctor", "--config", config, "--profile", "lab"], fixtureEnv);
  expect(checked.status).toBe(0);
  expect(checked.stderr).toBe("");
  expect(decode(checked.stdout)).toMatchObject({ count: "1 of 1 profiles ok", complete: true,
    profiles: [{ name: "lab", auth: "token", status: "ok", detail: "1 of 2 detections" }] });
  const refused = invoke(["doctor", "--config", config, "--profile", "denied"], fixtureEnv);
  expect(refused.status).toBe(1);
  expect(refused.stderr).toBe("");
  expect(decode(refused.stdout)).toMatchObject({ count: "0 of 1 profiles ok", complete: false,
    profiles: [{ name: "denied", auth: "token", status: "failed", code: "ACCESS_DENIED" }] });
  const invalid = invoke(["doctor", "--config", join(scratch, "absent.json")]);
  expect(invalid.status).toBe(1);
  expect(invalid.stderr).toBe("");
  expect(invalid.stdout).toContain("code: CONFIG_INVALID");
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections?page_size=100" },
    { method: "GET", url: "https://denied.invalid/api/v2.5/detections?page_size=100" },
  ]);
});

it("checks a cloud profile through the packaged doctor exchange", () => {
  const config = join(scratch, "rux-doctor.json");
  const trace = join(scratch, "rux-doctor-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { cloud: { kind: "rux", origin: "https://fixture.invalid",
    apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "RUX_SECRET" } } }));
  const fixtureEnv = { RUX_SECRET: "packaged-rux-secret", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const result = invoke(["doctor", "--config", config, "--profile", "cloud"], fixtureEnv);
  expect(result.status).toBe(0);
  expect(result.stderr).toBe("");
  expect(decode(result.stdout)).toMatchObject({ count: "1 of 1 profiles ok", complete: true,
    profiles: [{ name: "cloud", auth: "oauth", status: "ok", detail: "OAuth exchange ok" }] });
  expect(result.stdout).not.toContain("packaged-rux-secret");
  expect(result.stdout).not.toContain("packaged-rux-token");
  expect(result.stdout).not.toContain("packaged-rux-refresh");
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
  ]);
});

it("reads cloud detections, entities, notes and tags through the packaged RUX journey", () => {
  const config = join(scratch, "rux-reads.json");
  const trace = join(scratch, "rux-reads-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { cloud: { kind: "rux", origin: "https://fixture.invalid",
    apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "RUX_SECRET" } } }));
  const fixtureEnv = { RUX_SECRET: "packaged-rux-secret", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "cloud"];
  const listed = invoke(["detection", "list", ...context, "--state", "active"], fixtureEnv);
  expect(listed.status).toBe(0);
  expect(listed.stderr).toBe("");
  const listOutput = decode(listed.stdout) as Record<string, unknown>;
  expect(listOutput).toMatchObject({ profile: "cloud", count: "1 detections", complete: true,
    detections: [{ id: 1, detection_type: "synthetic-type", state: "active", threat: 71, certainty: 80 }] });
  const showHint = (listOutput.help as string[]).find((hint) => hint.startsWith("Run `"))!;
  const showCommand = /^Run `vectra-axi (detection show .*?)` for full detail$/.exec(showHint)![1]!;
  const showArgs = execFileSync("sh", ["-c", `set -- ${showCommand}; printf '%s\\n' "$@"`],
    { encoding: "utf8" }).trimEnd().split("\n");
  const shown = invoke(showArgs, fixtureEnv);
  expect(shown.status).toBe(0);
  expect(shown.stderr).toBe("");
  expect(decode(shown.stdout)).toMatchObject(
    { profile: "cloud", id: 1, description: "synthetic cloud detail" });
  const entities = invoke(["entity", "list", ...context, "--type", "host"], fixtureEnv);
  expect(entities.status).toBe(0);
  expect(entities.stderr).toBe("");
  expect(decode(entities.stdout)).toMatchObject({ profile: "cloud", type: "host", count: "1 hosts",
    entities: [{ id: 7, name: "synthetic-host-7", type: "host", urgency_score: 76, importance: 3 }] });
  const notes = invoke(["detection", "note", "list", ...context, "--id", "1"], fixtureEnv);
  expect(notes.status).toBe(0);
  expect(notes.stderr).toBe("");
  expect(decode(notes.stdout)).toMatchObject({ profile: "cloud", type: "detection", id: 1,
    count: "1 notes", notes: [{ id: 1, note: "synthetic cloud note" }], complete: true });
  const tags = invoke(["host", "tag", "list", ...context, "--id", "7"], fixtureEnv);
  expect(tags.status).toBe(0);
  expect(tags.stderr).toBe("");
  expect(decode(tags.stdout)).toMatchObject({ profile: "cloud", type: "host", id: 7,
    count: "1 tags", tags: ["synthetic-cloud-tag"], complete: true });
  expect(tags.stdout).not.toContain("packaged-rux-secret");
  expect(tags.stdout).not.toContain("packaged-rux-token");
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/detections/?state=active&page_size=100" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/detections/1/" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/entities/?type=host&page_size=100" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/detections/1/notes/" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/tagging/host/7/" },
  ]);
});

it("reads cloud detection events through the packaged RUX journey", () => {
  const config = join(scratch, "rux-events.json");
  const trace = join(scratch, "rux-events-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { cloud: { kind: "rux", origin: "https://fixture.invalid",
    apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "RUX_SECRET" } } }));
  const fixtureEnv = { RUX_SECRET: "packaged-rux-secret", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "cloud"];
  const events = invoke(["detection", "event", "list", ...context], fixtureEnv);
  expect(events.status).toBe(0);
  expect(events.stderr).toBe("");
  expect(decode(events.stdout)).toMatchObject({ profile: "cloud", checkpoint: 2,
    remaining_count: 1, count: "2 detection events", complete: true,
    events: [{ id: 201, detection_id: 1 }, { id: 202, detection_id: 1 }] });
  expect(events.stdout).toContain(`vectra-axi detection event list --config ${config} --profile cloud --from 2`);
  const continued = invoke(["detection", "event", "list", ...context, "--from", "2"], fixtureEnv);
  expect(continued.status).toBe(0);
  expect(continued.stderr).toBe("");
  expect(continued.stdout).toContain("0 detection events found");
  expect(continued.stdout).toContain("complete: true");
  const denied = invoke(["detection", "event", "list", ...context, "--from", "9"], fixtureEnv);
  expect(denied.status).toBe(1);
  expect(denied.stderr).toBe("");
  expect(denied.stdout).toContain("code: ACCESS_DENIED");
  expect(denied.stdout).not.toContain("packaged-rux-secret");
  expect(denied.stdout).not.toContain("packaged-rux-token");
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/events/detections/" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/events/detections/?from=2" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/events/detections/?from=9" },
  ]);
});

it("reads cloud entity scoring events through the packaged RUX journey", () => {
  const config = join(scratch, "rux-scoring.json");
  const trace = join(scratch, "rux-scoring-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { cloud: { kind: "rux", origin: "https://fixture.invalid",
    apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "RUX_SECRET" } } }));
  const fixtureEnv = { RUX_SECRET: "packaged-rux-secret", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "cloud", "--type", "host"];
  const events = invoke(["entity", "scoring", "list", ...context], fixtureEnv);
  expect(events.status).toBe(0);
  expect(events.stderr).toBe("");
  expect(decode(events.stdout)).toMatchObject({ profile: "cloud", checkpoint: 2,
    remaining_count: 1, count: "2 entity scoring events", complete: true,
    events: [{ id: 301, entity_id: 7 }, { id: 302, entity_id: 7 }] });
  expect(events.stdout).toContain(`vectra-axi entity scoring list --config ${config} --profile cloud --type host --from 2`);
  const continued = invoke(["entity", "scoring", "list", ...context, "--from", "2"], fixtureEnv);
  expect(continued.status).toBe(0);
  expect(continued.stderr).toBe("");
  expect(continued.stdout).toContain("0 entity scoring events found");
  expect(continued.stdout).toContain("complete: true");
  const denied = invoke(["entity", "scoring", "list", ...context, "--from", "9"], fixtureEnv);
  expect(denied.status).toBe(1);
  expect(denied.stderr).toBe("");
  expect(denied.stdout).toContain("code: ACCESS_DENIED");
  expect(denied.stdout).not.toContain("packaged-rux-secret");
  expect(denied.stdout).not.toContain("packaged-rux-token");
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/events/entity_scoring/?type=host" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/events/entity_scoring/?type=host&from=2" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/events/entity_scoring/?type=host&from=9" },
  ]);
});

it("reads cloud audit events through the packaged RUX journey", () => {
  const config = join(scratch, "rux-audit-events.json");
  const trace = join(scratch, "rux-audit-events-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { cloud: { kind: "rux", origin: "https://fixture.invalid",
    apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "RUX_SECRET" } } }));
  const fixtureEnv = { RUX_SECRET: "packaged-rux-secret", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "cloud"];
  const events = invoke(["audit", "list", ...context], fixtureEnv);
  expect(events.status).toBe(0);
  expect(events.stderr).toBe("");
  expect(decode(events.stdout)).toMatchObject({ profile: "cloud", checkpoint: 2,
    remaining_count: 1, count: "2 audit events", complete: true,
    events: [{ id: 301, event_action: "created" }, { id: 302, event_action: "updated" }] });
  expect(events.stdout).toContain(`vectra-axi audit list --config ${config} --profile cloud --from 2`);
  const continued = invoke(["audit", "list", ...context, "--from", "2"], fixtureEnv);
  expect(continued.status).toBe(0);
  expect(continued.stderr).toBe("");
  expect(continued.stdout).toContain("0 audit events found");
  expect(continued.stdout).toContain("complete: true");
  const denied = invoke(["audit", "list", ...context, "--from", "9"], fixtureEnv);
  expect(denied.status).toBe(1);
  expect(denied.stderr).toBe("");
  expect(denied.stdout).toContain("code: ACCESS_DENIED");
  expect(denied.stdout).not.toContain("packaged-rux-secret");
  expect(denied.stdout).not.toContain("packaged-rux-token");
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/events/audits/" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/events/audits/?from=2" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/events/audits/?from=9" },
  ]);
});

it("reads cloud groups, members and triage rules through the packaged RUX journey", () => {
  const config = join(scratch, "rux-groups.json");
  const trace = join(scratch, "rux-groups-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { cloud: { kind: "rux", origin: "https://fixture.invalid",
    apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "RUX_SECRET" } } }));
  const fixtureEnv = { RUX_SECRET: "packaged-rux-secret", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "cloud"];
  const listed = invoke(["group", "list", ...context], fixtureEnv);
  expect(listed.status).toBe(0);
  expect(listed.stderr).toBe("");
  const listOutput = decode(listed.stdout) as Record<string, unknown>;
  expect(listOutput).toMatchObject({ profile: "cloud", count: "1 groups", complete: true,
    groups: [{ id: 8, name: "synthetic-cloud-group", type: "account" }] });
  const memberHint = (listOutput.help as string[]).find((hint) => hint.startsWith("Run `"))!;
  const memberCommand = /^Run `vectra-axi (group member list .*?)` for paged membership$/.exec(memberHint)![1]!;
  const memberArgs = execFileSync("sh", ["-c", `set -- ${memberCommand}; printf '%s\\n' "$@"`],
    { encoding: "utf8" }).trimEnd().split("\n");
  const members = invoke(memberArgs, fixtureEnv);
  expect(members.status).toBe(0);
  expect(members.stderr).toBe("");
  expect(decode(members.stdout)).toMatchObject({ profile: "cloud", group: 8, count: "1 members",
    members: [{ uid: "synthetic-account@fixture.invalid" }] });
  const shown = invoke(["group", "show", ...context, "--id", "8"], fixtureEnv);
  expect(shown.status).toBe(0);
  expect(shown.stderr).toBe("");
  expect(decode(shown.stdout)).toMatchObject(
    { profile: "cloud", id: 8, type: "account", member_count: 1 });
  const rules = invoke(["triage", "rule", "list", ...context], fixtureEnv);
  expect(rules.status).toBe(0);
  expect(rules.stderr).toBe("");
  expect(decode(rules.stdout)).toMatchObject({ profile: "cloud", count: "1 triage rules",
    rules: [{ id: 7, enabled: true, triage_category: "synthetic-triage" }] });
  const ruleShown = invoke(["triage", "rule", "show", ...context, "--id", "7"], fixtureEnv);
  expect(ruleShown.status).toBe(0);
  expect(ruleShown.stderr).toBe("");
  expect(decode(ruleShown.stdout)).toMatchObject(
    { profile: "cloud", id: 7, detection: "synthetic-detection", is_whitelist: false });
  expect(ruleShown.stdout).not.toContain("packaged-rux-secret");
  expect(ruleShown.stdout).not.toContain("packaged-rux-token");
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/groups/?include_members=false&page_size=100" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/groups/8/members/?page_size=100" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/groups/8/?include_members=false" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/rules/?page_size=100" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/rules/7/" },
  ]);
}, 15_000);

it("reads cloud health and lockdown status through the packaged RUX journey", () => {
  const config = join(scratch, "rux-health.json");
  const trace = join(scratch, "rux-health-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { cloud: { kind: "rux", origin: "https://fixture.invalid",
    apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "RUX_SECRET" } } }));
  const fixtureEnv = { RUX_SECRET: "packaged-rux-secret", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const context = ["--config", config, "--profile", "cloud"];
  const listed = invoke(["health", "list", ...context], fixtureEnv);
  expect(listed.status).toBe(0);
  expect(listed.stderr).toBe("");
  expect(decode(listed.stdout)).toMatchObject({ profile: "cloud", cached: true,
    health: { network: { status: "ok" } } });
  const shown = invoke(["health", "show", ...context, "--check", "cpu"], fixtureEnv);
  expect(shown.status).toBe(0);
  expect(shown.stderr).toBe("");
  expect(decode(shown.stdout)).toMatchObject({ profile: "cloud", check: "cpu",
    health: { cpu: { status: "ok" } } });
  const edr = invoke(["health", "show", ...context, "--check", "edr",
    "--edr-type", "synthetic-edr"], fixtureEnv);
  expect(edr.status).toBe(0);
  expect(edr.stderr).toBe("");
  expect(decode(edr.stdout)).toMatchObject({ profile: "cloud", check: "edr",
    health: { edr: { status: "ok" } } });
  const ping = invoke(["health", "show", ...context, "--check", "network-brain-ping"], fixtureEnv);
  expect(ping.status).toBe(0);
  expect(ping.stderr).toBe("");
  expect(decode(ping.stdout)).toMatchObject({ profile: "cloud", check: "network-brain-ping",
    health: { ping: { status: "ok" } } });
  const events = invoke(["health", "event", "list", ...context], fixtureEnv);
  expect(events.status).toBe(0);
  expect(events.stderr).toBe("");
  expect(decode(events.stdout)).toMatchObject({ profile: "cloud", checkpoint: "102",
    count: "2 health events", complete: true });
  const continued = invoke(["health", "event", "list", ...context, "--from", "102"], fixtureEnv);
  expect(continued.status).toBe(0);
  expect(continued.stderr).toBe("");
  expect(decode(continued.stdout)).toMatchObject({ count: "0 health events", complete: true });
  const host = invoke(["lockdown", "list", ...context, "--type", "host"], fixtureEnv);
  expect(host.status).toBe(0);
  expect(host.stderr).toBe("");
  expect(decode(host.stdout)).toMatchObject({ profile: "cloud", type: "host",
    count: "1 host lockdowns", complete: true });
  const account = invoke(["lockdown", "list", ...context, "--type", "account"], fixtureEnv);
  expect(account.status).toBe(0);
  expect(account.stderr).toBe("");
  expect(decode(account.stdout)).toMatchObject({ profile: "cloud", type: "account",
    count: "0 account lockdowns", complete: true });
  expect(account.stdout).not.toContain("packaged-rux-secret");
  expect(account.stdout).not.toContain("packaged-rux-token");
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/health/" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/health/cpu/" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/health/edr/?edr_type=synthetic-edr" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/health/network_brain/ping/" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/events/health/" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/events/health/?from=102" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/lockdown/?type=host" },
    { method: "POST", url: "https://fixture.invalid/oauth2/token" },
    { method: "GET", url: "https://fixture.invalid/api/v3.4/lockdown/?type=account" },
  ]);
}, 15_000);

it("reports missing cloud credentials without claiming an empty live result", () => {
  const config = join(scratch, "rux-home.json");
  writeFileSync(config, JSON.stringify({ profiles: { cloud: { kind: "rux", origin: "https://fixture.invalid",
    apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "UNSET_RUX_SECRET" } } }));
  const result = invoke(["home", "--config", config]);
  expect(result.status).toBe(1);
  expect(decode(result.stdout)).toMatchObject({ live: { status: "authentication_failed", total: null, complete: false, code: "AUTH_REQUIRED" } });
  expect(result.stdout).toContain("kind: rux");
  expect(result.stdout).toContain("auth: oauth");
  expect(result.stdout).toContain("writes: all");
  expect(result.stdout).not.toContain("synthetic-client");
  expect(result.stderr).toBe("");
});

it("forwards inline descending ordering through the packaged list command", () => {
  const config = join(scratch, "ordering.json");
  const trace = join(scratch, "ordering-requests.jsonl");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
  const result = invoke(["detection", "list", "--config", config, "--profile", "lab", "--ordering=-id"], {
    SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: trace,
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}`,
  });
  expect(result.status).toBe(0);
  expect(result.stderr).toBe("");
  expect(decode(result.stdout)).toMatchObject({ profile: "lab", complete: true,
    detections: [{ id: 2 }, { id: 1 }] });
  expect(readFileSync(trace, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line))).toEqual([
    { method: "GET", url: "https://fixture.invalid/api/v2.5/detections?ordering=-id&page_size=100" },
  ]);
});

it.each([
  ["empty", 0, "0 detections found with state empty", "complete: true"],
  ["denied", 1, "code: ACCESS_DENIED", "complete: false"],
  ["malformed", 1, "code: RESPONSE_INVALID", "complete: false"],
] as const)("reports a packaged %s window with its exit status", (state, status, message, complete) => {
  const config = join(scratch, `detection-${state}.json`);
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
  const result = invoke(["detection", "list", "--config", config, "--profile", "lab", "--state", state], {
    SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: join(scratch, `requests-${state}.jsonl`),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}`,
  });
  expect(result.status).toBe(status);
  expect(result.stderr).toBe("");
  expect(result.stdout).toContain("profile: lab");
  expect(result.stdout).toContain(message);
  expect(result.stdout).toContain(complete);
});

it.each(["-v", "-V", "--version"])("prints only the package version for %s", (flag) => {
  const result = invoke([flag]);
  expect(result.status).toBe(0);
  expect(result.stdout).toBe(`${version}\n`);
  expect(result.stderr).toBe("");
});

it("shows a packaged token profile through offline setup without emitting its secret", () => {
  const config = join(scratch, "profile.json");
  const sentinel = "fake-secret-packaged-SENTINEL";
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN", applianceRelease: "9.4" } } }));
  const result = invoke(["setup", "--config", config], { SENTINEL_TOKEN: sentinel });
  expect(result.status).toBe(0);
  expect(result.stdout).toContain("state: configured");
  expect(result.stdout).toContain("name: lab");
  expect(result.stdout).toContain("writes: all");
  expect(result.stdout).not.toContain(sentinel);
  expect(result.stderr).toBe("");
});

it("inspects a hosted profile through the packaged credential commands without network access", () => {
  const config = join(scratch, "hosted-config.json");
  const secret = join(scratch, "hosted-secret.txt");
  const sentinel = "hosted-fake-secret";
  writeFileSync(secret, `\uFEFF${sentinel}\r\n`);
  writeFileSync(config, JSON.stringify({ version: 1, defaultProfile: "artium", profiles: {
    artium: { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", token: { file: secret } },
  } }));
  const context = ["--config", config];
  const status = invoke(["auth", "status", ...context]);
  expect(status.status).toBe(0);
  expect(status.stderr).toBe("");
  expect(decode(status.stdout)).toMatchObject({ profile: "artium", origin: "https://fixture.invalid", secrets: { token: { file: secret } }, status: "available" });
  expect(status.stdout).not.toContain(sentinel);
  const profiles = invoke(["profile", "list", ...context]);
  expect(profiles.status).toBe(0);
  expect(decode(profiles.stdout)).toMatchObject({ count: 1, profiles: [{ name: "artium", auth: "token" }] });
  const selectedPath = invoke(["config", "path", ...context]);
  expect(selectedPath.status).toBe(0);
  expect(decode(selectedPath.stdout)).toEqual({ config });
  const schema = JSON.parse(readFileSync(join(unpacked, "axi-credential.schema.json"), "utf8"));
  expect(schema.properties.token["x-secret"]).toBe(true);
  expect(schema.properties.clientSecret["x-secret"]).toBe(true);
  rmSync(secret);
  const unavailable = invoke(["auth", "status", ...context]);
  expect(unavailable.status).toBe(1);
  expect(decode(unavailable.stdout)).toMatchObject({ profile: "artium", secrets: { token: { file: secret } }, status: "unavailable", code: "AUTH_REQUIRED" });
}, 15_000);

it("uses the packaged env profile and refuses partial input or invalid read-only booleans", () => {
  const fields = { VECTRA_AXI_KIND: "qux", VECTRA_AXI_ORIGIN: "https://fixture.invalid", VECTRA_AXI_API_VERSION: "2.5",
    VECTRA_AXI_AUTH: "token", VECTRA_AXI_TOKEN: "env-profile-fake-secret" };
  const status = invoke(["auth", "status"], fields);
  expect(status.status).toBe(0);
  expect(decode(status.stdout)).toMatchObject({ profile: "env", source: "env-profile", secrets: { token: { env: "VECTRA_AXI_TOKEN" } } });
  expect(status.stdout).not.toContain(fields.VECTRA_AXI_TOKEN);
  const partial = invoke(["auth", "status"], { VECTRA_AXI_ORIGIN: fields.VECTRA_AXI_ORIGIN });
  expect(partial.status).toBe(1);
  expect(partial.stdout).toContain("code: CONFIG_INVALID");
  const invalidBoolean = invoke(["home"], { VECTRA_AXI_READ_ONLY: "yes" });
  expect(invalidBoolean.status).toBe(1);
  expect(invalidBoolean.stdout).toContain("code: CONFIG_INVALID");
});

it("reports packaged ambiguous-profile guidance", () => {
  const config = join(scratch, "ambiguous.json");
  const profile = { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" };
  writeFileSync(config, JSON.stringify({ profiles: { one: profile, two: profile } }));
  const result = invoke(["--config", config]);
  expect(result.status).toBe(1);
  expect(result.stdout).toContain("code: PROFILE_AMBIGUOUS");
  expect(result.stdout).toContain("Pass --profile <name>");
  expect(result.stderr).toBe("");
});

it("shows a packaged OAuth profile through offline setup without requiring a secret", () => {
  const config = join(scratch, "oauth.json");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "oauth", clientId: "synthetic-client", secretEnv: "UNSET_OAUTH_SECRET" } } }));
  const result = invoke(["setup", "--config", config]);
  expect(result.status).toBe(0);
  expect(result.stdout).toContain("state: configured");
  expect(result.stdout).toContain("auth: oauth");
  expect(result.stdout).toContain("writes: all");
  expect(result.stdout).not.toContain("synthetic-client");
  expect(result.stderr).toBe("");
});

it("scrubs known secrets from packaged profile output", () => {
  const config = join(scratch, "redaction.json");
  const sentinel = "fake-secret-profile-SENTINEL";
  writeFileSync(config, JSON.stringify({ profiles: { [sentinel]: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN", applianceRelease: sentinel } } }));
  const result = invoke(["setup", "--config", config], { SENTINEL_TOKEN: sentinel });
  expect(result.status).toBe(0);
  expect(result.stdout).toContain("***redacted***");
  expect(result.stdout).not.toContain(sentinel);
  expect(result.stderr).toBe("");
});

it("ignores repository-local credentials unless explicitly selected", () => {
  const local = join(home, "vectra-axi.config.json");
  writeFileSync(local, "malformed fake credential config");
  try {
    const result = invoke([]);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("state: unconfigured");
    expect(result.stderr).toBe("");
  } finally { rmSync(local); }
});

it("keeps help offline even with an invalid explicit config", () => {
  const result = invoke(["setup", "--help", "--config", join(scratch, "absent.json")]);
  expect(result.status).toBe(0);
  expect(result.stdout).toContain('"--config <path>"');
  expect(result.stderr).toBe("");
});

it("shows unconfigured state with closed stdin and a clean home", () => {
  const result = invoke([]);
  expect(result.status).toBe(0);
  expect(result.stdout).toContain("bin:");
  expect(result.stdout).toContain("vectra-axi.js");
  expect(result.stdout).toContain("state: unconfigured\nprofiles: 0");
  expect(result.stdout.length).toBeLessThan(1100);
  expect(decode(result.stdout)).not.toHaveProperty("capabilities");
  expect(decode(invoke(["--help"]).stdout)).toHaveProperty("commands");
  expect(result.stdout).not.toContain("src/");
  expect(result.stdout).not.toContain("skills/vectra-axi/SKILL.md");
  expect(result.stdout).toContain("Run vectra-axi setup for configuration and opt-in hooks");
  expect(result.stderr).toBe("");
  expect(readdirSync(home)).toEqual([]);
});

it.each([{ path: [] as string[], leaf: false }, { path: ["home"], leaf: true }, { path: ["setup"], leaf: true }])(
    "provides offline help for $path", ({ path, leaf }) => {
  const result = invoke([...path, "--help"]);
  expect(result.status).toBe(0);
  expect(result.stdout).toContain("examples[");
  expect(result.stdout).toContain('"--help": Show concise help; default false');
  expect(result.stdout).toContain('"--profile <name>": "Select a profile by name');
  expect(result.stdout).toContain("--help cannot be combined with --profile");
  if (leaf) expect(result.stdout).not.toContain("detection list");
  else expect(result.stdout).toContain("detection list");
  expect(result.stderr).toBe("");
});

it.each([
  { path: ["detection", "list"], flag: '"--state <state>"' },
  { path: ["detection", "show"], flag: '"--id <id>"' },
  { path: ["api", "get"], flag: '"--operation <id>"' },
  { path: ["host", "list"], flag: '"--threat-gte <score>"' },
  { path: ["entity", "show"], flag: '"--type <kind>"' },
  { path: ["detection", "note", "list"], flag: '"--id <id>"' },
  { path: ["host", "tag", "list"], flag: '"--id <id>"' },
  { path: ["assignment", "list"], flag: '"--resolved <bool>"' },
  { path: ["assignment", "outcome", "list"], flag: '"--limit <rows>"' },
  { path: ["assignment", "outcome", "show"], flag: '"--id <id>"' },
  { path: ["user", "list"], flag: '"--username <name>"' },
  { path: ["user", "show"], flag: '"--id <id>"' },
  { path: ["group", "list"], flag: '"--type <kind>"' },
  { path: ["group", "show"], flag: '"--id <id>"' },
  { path: ["group", "member", "list"], flag: '"--is-key-asset <bool>"' },
  { path: ["triage", "rule", "list"], flag: '"--contains <text>"' },
  { path: ["triage", "rule", "show"], flag: '"--id <id>"' },
  { path: ["lockdown", "list"], flag: '"--type <kind>"' },
  { path: ["detection", "event", "list"], flag: '"--from <checkpoint>"' },
  { path: ["entity", "scoring", "list"], flag: '"--type <kind>"' },
  { path: ["doctor"], flag: '"--profile <name>"' },
])("provides offline help for $path", ({ path, flag }) => {
  const result = invoke([...path, "--help"]);
  expect(result.status).toBe(0);
  expect(result.stdout).toContain("examples[");
  expect(result.stdout).toContain(flag);
  expect(result.stdout).toContain('"--profile <name>"');
  expect(result.stdout).toContain("--help cannot be combined with --profile");
  expect(result.stderr).toBe("");
});

it.each([
  ["list help with an invalid explicit config", ["detection", "list", "--help", "--config", join(scratch, "absent.json")]],
  ["show help with an invalid explicit config", ["detection", "show", "--help", "--config", join(scratch, "absent.json")]],
  ["list help with invalid fields", ["detection", "list", "--help", "--fields", "score"]],
  ["show help with an invalid ID", ["detection", "show", "--help", "--id", "nope"]],
  ["entity list help with an invalid explicit config", ["entity", "list", "--help", "--config", join(scratch, "absent.json")]],
  ["entity show help with an invalid ID", ["entity", "show", "--help", "--id", "nope"]],
  ["note list help with an invalid explicit config", ["detection", "note", "list", "--help", "--config", join(scratch, "absent.json")]],
  ["tag list help with an invalid ID", ["host", "tag", "list", "--help", "--id", "nope"]],
  ["doctor help with an invalid explicit config", ["doctor", "--help", "--config", join(scratch, "absent.json")]],
])("keeps %s offline", (_name, args) => {
  const result = invoke(args);
  expect(result.status).toBe(0);
  expect(result.stdout).toContain("examples[");
  expect(result.stderr).toBe("");
});

it("reports a missing profile for detection reads as a runtime error on stdout", () => {
  const result = invoke(["detection", "list", "--state", "active"]);
  expect(result.status).toBe(1);
  expect(result.stdout).toContain("code: PROFILE_REQUIRED");
  expect(result.stderr).toBe("");
});

it("accepts a positional host id through the packaged CLI", () => {
  const config = join(scratch, "positional-host.json");
  writeFileSync(config, JSON.stringify({ profiles: { lab: { kind: "qux", origin: "https://fixture.invalid",
    apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } }, defaultProfile: "lab" }));
  const fixtureEnv = { SENTINEL_TOKEN: "packaged-detection-token", DETECTION_TRACE: join(scratch, "positional-host.jsonl"),
    NODE_OPTIONS: `${env.NODE_OPTIONS} --import=${pathToFileURL(join(root, "dist/test/detection-transport.js")).href}` };
  const positional = invoke(["host", "show", "7", "--config", config], fixtureEnv);
  const flagged = invoke(["host", "show", "--id", "7", "--config", config], fixtureEnv);
  expect(positional.status).toBe(0);
  expect(positional.stdout).toBe(flagged.stdout);
  expect(positional.stderr).toBe("");
});

it("documents positional ids alongside the id flag", () => {
  const result = invoke(["host", "show", "--help"]);
  expect(result.status).toBe(0);
  expect(decode(result.stdout)).toMatchObject({
    arguments: { "<id>": expect.stringContaining("never both") },
    flags: { "--id <id>": expect.any(String) },
    examples: ["vectra-axi host show --profile <name> 19"],
  });
});

it.each(Object.entries(catalogue).filter(([, entry]) => entry.flags.id).map(([leaf]) => leaf))
("accepts one positional id for %s", (leaf) => {
  const positional = invoke([...leaf.split(" "), "19"]);
  const flagged = invoke([...leaf.split(" "), "--id", "19"]);
  expect(positional.status).toBe(flagged.status);
  expect(positional.stdout).toBe(flagged.stdout);
  expect(positional.stderr).toBe("");
});

it.each([
  { args: ["host", "show"], message: "host show requires --id" },
  { args: ["account", "show", "--id", "0"], message: "--id must be a positive integer" },
  { args: ["entity", "list"], message: "entity reads require --type" },
  { args: ["entity", "list", "--type", "host", "--threat-gte", "high"], message: "--threat-gte must be a number" },
  { args: ["entity", "show", "--type", "host"], message: "entity show requires --id" },
  { args: ["assignment", "list", "--resolved", "maybe"], message: "--resolved must be true or false" },
  { args: ["assignment", "list", "--account", "1.5"], message: "--account must be a non-negative integer" },
  { args: ["assignment", "list", "--fields", "urgency"], message: "Unknown --fields value: urgency" },
  { args: ["assignment", "outcome", "list", "--fields", "score"], message: "Unknown --fields value: score" },
  { args: ["assignment", "outcome", "show"], message: "assignment outcome show requires --id" },
  { args: ["assignment", "outcome", "show", "--id", "0"], message: "--id must be a positive integer" },
  { args: ["user", "list", "--fields", "role"], message: "Unknown --fields value: role" },
  { args: ["user", "show"], message: "user show requires --id" },
  { args: ["user", "show", "--id", "1.5"], message: "--id must be a positive integer" },
  { args: ["host", "list", "--fields", "urgency"], message: "Unknown --fields value: urgency" },
  { args: ["entity", "list", "--type", "host", "--fields", "state"], message: "Unknown --fields value: state" },
  { args: ["detection", "show", "--id", "0"], message: "--id must be a positive integer" },
  { args: ["detection", "show", "--id", "1.5"], message: "--id must be a positive integer" },
  { args: ["detection", "list", "--host-id", "1.5"], message: "--host-id must be a positive integer" },
  { args: ["detection", "list", "--min-id", "1.5"], message: "--min-id must be a positive integer" },
  { args: ["detection", "list", "--max-id", "1.5"], message: "--max-id must be a positive integer" },
  { args: ["detection", "list", "--certainty-gte", "high"], message: "--certainty-gte must be a number" },
  { args: ["detection", "list", "--threat-gte", "high"], message: "--threat-gte must be a number" },
  { args: ["detection", "list", "--limit", "0"], message: "--limit must be a positive integer" },
  { args: ["detection", "list", "--fields", "score"], message: "Unknown --fields value: score" },
  { args: ["detection", "list", "--fields", ","], message: "Unknown --fields value: (empty)" },
  { args: ["detection", "list", "--cursor", "opaque", "--fields", "score"], message: "Unknown --fields value: score" },
  { args: ["detection", "note", "list"], message: "detection note list requires --id" },
  { args: ["detection", "note", "list", "--id", "0"], message: "--id must be a positive integer" },
  { args: ["host", "tag", "list", "--id", "1.5"], message: "--id must be a positive integer" },
  { args: ["account", "note", "list", "--id", "7", "--limit", "5"], message: "Unknown flag: --limit" },
  { args: ["detection", "event", "list", "--limit", "0"], message: "--limit must be a positive integer" },
  { args: ["detection", "event", "list", "--from", "1", "--cursor", "opaque"], message: "cannot combine --from with --cursor" },
  { args: ["entity", "scoring", "list"], message: "entity scoring list requires --type" },
  { args: ["entity", "scoring", "list", "--type", "sensor"], message: "--type must be one of" },
  { args: ["entity", "scoring", "list", "--type", "host", "--limit", "0"], message: "--limit must be a positive integer" },
  { args: ["entity", "scoring", "list", "--type", "host", "--from", "1", "--cursor", "opaque"], message: "cannot combine --from with --cursor" },
  { args: ["lockdown", "list"], message: "lockdown list requires --type" },
  { args: ["lockdown", "list", "--type", "sensor"], message: "--type must be one of" },
].flatMap(({ args, message }) => [
  { context: "unconfigured", args, message },
  { context: "unreadable config", args: [...args, "--config", join(scratch, "absent.json")], message },
]))("validates $args before $context selection", ({ args, message }) => {
  const result = invoke(args);
  expect(result.status).toBe(2);
  expect(result.stderr).toBe("");
  const output = decode(result.stdout) as Record<string, unknown>;
  expect(output).toMatchObject({ code: "VALIDATION_ERROR", error: expect.stringContaining(message) });
});

it.each([
  ["unknown host flag", ["host", "list", "--state", "active"], "Unknown flag: --state"],
  ["facade range flag", ["entity", "list", "--type", "host", "--min-id", "1"], "Unknown flag: --min-id"],
  ["incomplete detection leaf", ["detection", "note"], "Unknown command: detection note"],
  ["unknown note verb", ["detection", "note", "show", "--id", "7"], "Unknown command: detection note show"],
  ["bare detection group", ["detection"], "Unknown command: detection"],
  ["unknown list flag", ["detection", "list", "--stat", "active"], "Unknown flag: --stat"],
  ["unknown show flag", ["detection", "show", "--id", "7", "--limit", "5"], "Unknown flag: --limit"],
  ["unknown detection event flag", ["detection", "event", "list", "--state", "active"], "Unknown flag: --state"],
  ["unknown entity scoring flag", ["entity", "scoring", "list", "--state", "active"], "Unknown flag: --state"],
  ["unknown doctor flag", ["doctor", "--limit", "1"], "Unknown flag: --limit"],
  ["unknown assignment flag", ["assignment", "list", "--state", "active"], "Unknown flag: --state"],
  ["unknown outcome leaf", ["assignment", "outcome", "unknown"], "Unknown command: assignment outcome unknown"],
  ["bare assignment outcome group", ["assignment", "outcome"], "Unknown command: assignment outcome"],
  ["lockdown execution leaf", ["lockdown", "execute", "--type", "host"], "Unknown command: lockdown execute"],
  ["bare lockdown group", ["lockdown"], "Unknown command: lockdown"],
])("rejects %s before any profile or network work", (_name, args, message) => {
  const result = invoke(args);
  expect(result.status).toBe(2);
  expect(result.stdout).toContain(message);
  expect(result.stdout).toContain("code: VALIDATION_ERROR");
  expect(result.stderr).toBe("");
});

it("reports a missing profile as a runtime error on stdout", () => {
  const result = invoke(["home", "--profile", "lab"]);
  expect(result.status).toBe(1);
  expect(result.stdout).toContain("code: PROFILE_REQUIRED");
  expect(result.stdout).toContain("Run vectra-axi setup");
  expect(result.stderr).toBe("");
});

it.each([
  ["unknown flag", ["home", "--profil", "lab"], "Unknown flag: --profil"],
  ["unknown flag beside help", ["setup", "--help", "--typo"], "Unknown flag: --typo"],
  ["missing selector value", ["home", "--profile"], "requires a non-empty value"],
  ["missing ordering before another flag", ["detection", "list", "--ordering", "--limit", "1"], "--ordering requires a non-empty value"],
  ["empty inline ordering", ["detection", "list", "--ordering="], "--ordering requires a non-empty value"],
  ["duplicate selector", ["home", "--profile=lab", "--profile=other"], "Repeated flag"],
  ["boolean value", ["setup", "--help=false"], "does not accept a value"],
  ["positional input", ["setup", "extra"], "Unexpected argument"],
  ["extra positional id", ["host", "show", "19", "20"], "Unexpected argument: 20"],
  ["positional id before flag id", ["host", "show", "19", "--id", "20"], "Positional id cannot be combined with --id"],
  ["flag id before positional id", ["host", "show", "--id=20", "19"], "Positional id cannot be combined with --id"],
  ["literal help", ["setup", "--", "--help"], "Unknown flag: --"],
  ["planned endpoint", ["lockdown", "show"], "Unknown command: lockdown show"],
  ["prototype command", ["constructor"], "Unknown command: constructor"],
  ["version combination", ["--version", "--help"], "Unknown flag: --version"],
  ["unknown flag before profile", ["home", "--typo", "--profile=lab"], "Unknown flag: --typo"],
])("rejects %s before any profile or network work", (_name, args, message) => {
  const result = invoke(args);
  expect(result.status).toBe(2);
  expect(result.stdout).toContain(message);
  expect(result.stdout).toContain("code: VALIDATION_ERROR");
  expect(result.stdout).toContain("--help");
  expect(result.stderr).toBe("");
});

it.each([
  ["--help", "--profile=lab"],
  ["--profile=lab", "--help"],
  ["--help", "--profile", "lab"],
  ["--profile", "lab", "--help"],
  ["home", "--help", "--profile=lab"],
  ["home", "--profile=lab", "--help"],
  ["home", "--help", "--profile", "lab"],
  ["home", "--profile", "lab", "--help"],
  ["setup", "--help", "--profile=lab"],
  ["setup", "--profile=lab", "--help"],
  ["setup", "--help", "--profile", "lab"],
  ["setup", "--profile", "lab", "--help"],
].map((args) => ({ args })))("rejects mutually exclusive flags for $args", ({ args }) => {
  const result = invoke(args);
  expect(result.status).toBe(2);
  expect(result.stdout).toContain("--help cannot be combined with --profile");
  expect(result.stdout).toContain("code: VALIDATION_ERROR");
  expect(result.stderr).toBe("");
});

it.each([
  { args: ["update"] },
  { args: ["update", "--help"] },
  { args: ["update", "--profile=lab"] },
])("rejects $args in the catalogue before SDK dispatch", ({ args }) => {
  const result = invoke(args);
  expect(result.status).toBe(2);
  expect(result.stdout).toContain("Unknown command: update");
  expect(result.stdout).toContain("code: VALIDATION_ERROR");
  expect(result.stdout).toContain("Available commands: home, setup, doctor, auth, profile, config, detection, host, account, entity, assignment, threat-feed, match, setting, notification, proxy, user, audit, group, triage, health, api, lockdown");
  expect(result.stdout).not.toContain("detection list");
  expect(result.stdout.length).toBeLessThan(600);
  expect(result.stderr).toBe("");
  expect(readdirSync(home)).toEqual([]);
});

it("answers version without loading the command graph", () => {
  const graph = join(unpacked, "dist/src/cli.js");
  renameSync(graph, `${graph}.disabled`);
  try {
    const result = invoke(["--version"]);
    expect(result.status).toBe(0);
    expect(result.stdout).toBe(`${version}\n`);
    expect(result.stderr).toBe("");
  } finally {
    renameSync(`${graph}.disabled`, graph);
  }
});

it("keeps version latency near the Node startup floor", () => {
  const elapsed = (args: string[]) => {
    const start = performance.now();
    const result = spawnSync(process.execPath, args, { env, encoding: "utf8", input: "", timeout: 5_000 });
    expect(result.status).toBe(0);
    return performance.now() - start;
  };
  const floor = Math.min(...Array.from({ length: 5 }, () => elapsed(["-e", "console.log(1)"])));
  const version = Math.min(...Array.from({ length: 5 }, () => elapsed([bin, "--version"])));
  expect(version).toBeLessThan(floor * 3);
});
