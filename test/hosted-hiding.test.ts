import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, afterEach, beforeEach, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import { SecretRedactor } from "../src/redact.js";
import type { RawTransport } from "../src/session.js";
import { SecretRedactor as FirstRedactor } from "./fixtures/released/redact-0.1.15.js";
import { SecretRedactor as LastRedactor } from "./fixtures/released/redact-0.2.1.js";

// A hosted run without showSecrets prints no vendor value that 0.1.15 hid,
// and no run prints one that 0.2.1 hid. 0.2.1 replaced one finding after
// another, so an early one could take away text a later rule needed.
const HIDDEN = "***redacted***";
const TOKEN = "synthetic-token-0123456789";
const scratch = mkdtempSync(join(import.meta.dirname, ".hosted-hiding-test-"));
const configPath = join(scratch, "config.json");

beforeEach(() => {
  vi.stubEnv("SENTINEL_TOKEN", TOKEN);
  for (const name of ["VECTRA_AXI_READ_ONLY", "VECTRA_AXI_SHOW_SECRETS", "VECTRA_AXI_PROFILE", "VECTRA_AXI_TOKEN"]) vi.stubEnv(name, undefined);
  vi.stubEnv("VECTRA_AXI_HOSTED", "1");
  writeFileSync(configPath, JSON.stringify({ version: 1, profiles: { lab: {
    kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", tokenEnv: "SENTINEL_TOKEN" } } }));
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  process.exitCode = 0;
});
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

async function run(argv: string[], ...bodies: unknown[]): Promise<string> {
  const transport: RawTransport = async () => {
    const body = bodies.shift();
    return typeof body === "number" ? { status: body, bodyText: "{}" } : { status: 200, bodyText: JSON.stringify(body) };
  };
  const stdout = vi.spyOn(process.stdout, "write").mockReturnValue(true);
  await main([...argv, "--profile", "lab", "--config", configPath], transport);
  const output = stdout.mock.calls.map(([chunk]) => chunk).join("");
  stdout.mockRestore();
  return output;
}

const encoded = (text: string): string => Buffer.from(text).toString("base64url");
const detection = (fields: object) => ({ id: 7, detection_type: "ordinary type", state: "active", threat: 1, certainty: 2, ...fields });
const show = ["detection", "show", "--id", "7", "--full"];

it.each(["", "a", "ab"].flatMap((lead) => [["hosted", "1", lead], ["direct", undefined, lead]] as const))(
  "hides a JWT whole when its payload holds the tool's own token, in a %s run (%s, %j before the token)", async (_name, hosted, lead) => {
    vi.stubEnv("VECTRA_AXI_HOSTED", hosted);
    const jwt = `eyJVENDORHEAD.eyJ${encoded(`${lead}${TOKEN}VENDORTAIL`)}.VENDORSIGNATURE`;
    const output = await run(show, detection({ description: `see ${jwt} now` }));
    expect(output).toContain(`description: see ${HIDDEN} now`);
    expect(await run(["api", "post", "detections/7/notes", "--body", "{}"], { note: `see ${jwt} now` })).toContain(`note: see ${HIDDEN} now`);
  });

it("hides encoded text behind a JWT when it holds the tool's own token", async () => {
  const output = await run(show, detection({ description: `see eyJHEAD.eyJBODY.SIGN${encoded(`${TOKEN}`)}VENDORTAIL now` }));
  expect(output).toContain(`description: see ${HIDDEN} now`);
});

it.each([["hosted", "1"], ["direct", undefined]])("hides a JWT that starts inside a longer dotted run, in a %s run", async (_name, hosted) => {
  vi.stubEnv("VECTRA_AXI_HOSTED", hosted);
  const output = await run(show, detection({ description: "see eyJa.eyJb.--.VENDORSECRET now" }));
  expect(output).not.toContain("VENDORSECRET");
  expect(output).toMatch(/description: see .* now/);
});

it("hides each echo of a secret-named value in a hosted run, however short it is", async () => {
  const output = await run(show, detection({ api_token: "S28x1", description: "use S28x1 here" }));
  expect(output).toContain(`description: use ${HIDDEN} here`);
  expect(output).toContain("detection_type: ordinary type");
});

it("hides the echo of a short credential in a webhook URL in a hosted run", async () => {
  const url = "https://ab7:cd8@fixture.invalid/?code=ef9";
  const output = await run(show, detection({ destination_params: { url }, description: "sent ab7 cd8 ef9 out" }));
  expect(output).toContain(`description: sent ${HIDDEN} ${HIDDEN} ${HIDDEN} out`);
});

it("hides both in the rows of a partial result, and keeps the error", async () => {
  const rows = [detection({ id: 1, api_token: "S28x1", detection_type: "type S28x1" }),
    detection({ id: 2, detection_type: `type eyJVENDORHEAD.eyJ${encoded(TOKEN)}.VENDORSIGNATURE` })];
  const output = await run(["api", "get", "--operation", "qux.detection.list", "--limit", "200"],
    { count: 200, next: "https://fixture.invalid/api/v2.5/detections?page=2&page_size=100", results: rows }, 403);
  expect(output.match(/type \*\*\*redacted\*\*\*/g)).toHaveLength(2);
  expect(output).not.toMatch(/S28x1|VENDOR/);
  expect(output).toContain("code: ACCESS_DENIED");
});

it("prints no cursor that carries a hidden value in a hosted run", async () => {
  const next = "https://fixture.invalid/api/v2.5/detections?page=2&page_size=1&state=VENDORSECRET";
  const output = await run(["detection", "list", "--limit", "1"], { count: 300, next, results: [detection({ api_token: "VENDORSECRET" })] });
  const cursor = /cursor: (\S+)/.exec(output)![1]!;
  expect(JSON.parse(Buffer.from(cursor, "base64url").toString()).page).toEqual({ page: "2", page_size: "1", state: HIDDEN });
});

it("keeps a placeholder whole when a one-letter secret stands in it", () => {
  const redactor = new SecretRedactor();
  redactor.legacy = true;
  expect(redactor.payload({ token: "e", secret: "long-vendor-secret", note: "tree long-vendor-secret" }))
    .toEqual({ [`tok${HIDDEN}n`]: HIDDEN, [`s${HIDDEN}cr${HIDDEN}t`]: HIDDEN, [`not${HIDDEN}`]: `tr${HIDDEN}${HIDDEN} ${HIDDEN}` });
});

it("stays fast when a hosted answer registers many short values", () => {
  // Processor time grows with the rows, not with their square, which would be 16 times as much.
  const hide = (rows: number): number => {
    const results = Array.from({ length: rows }, (_, id) => ({ id, api_token: `t${id}`, summary: `row used t${id} today` }));
    const redactor = new SecretRedactor();
    redactor.legacy = true;
    const started = process.cpuUsage();
    const output = redactor.text(JSON.stringify(redactor.payload({ results })));
    const { user } = process.cpuUsage(started);
    expect(output).not.toMatch(/used t\d/);
    return user;
  };
  hide(5_000);
  const once = Math.min(hide(5_000), hide(5_000));
  expect(Math.min(hide(20_000), hide(20_000)) / once).toBeLessThan(10);
}, 60_000);

// Seeded vendor answers and errors, each printed by a released version and by
// this one. The released rules are frozen copies in test/fixtures/released.
let seed = 20261224;
const random = (): number => {
  seed = seed + 0x6D2B79F5 | 0;
  let mixed = Math.imul(seed ^ seed >>> 15, 1 | seed);
  mixed = mixed + Math.imul(mixed ^ mixed >>> 7, 61 | mixed) ^ mixed;
  return ((mixed ^ mixed >>> 14) >>> 0) / 2 ** 32;
};
const below = (limit: number): number => Math.floor(random() * limit);
const pick = <T>(list: readonly T[]): T => list[below(list.length)]!;
const LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const word = (size: number): string => Array.from({ length: size }, () => LETTERS[below(62)]).join("");

type Sample = { credentials: string[]; answer: unknown; error: string; later: string; marks: string[]; registered: string[] };

function sample(): Sample {
  const marks: string[] = [], pool: string[] = [], registered: string[] = [];
  const mark = (): string => { const value = `Q${word(9)}Z`; marks.push(value); return value; };
  const credentials = [`${word(8 + below(24))}${pick(["", "+/", "\"q", "é", "%", "==", "-"])}`];
  if (random() < 0.4) credentials.push(credentials[0]!.slice(0, 6 + below(8)) + word(below(6)));
  if (random() < 0.2) credentials.push(word(4) + credentials[0]!.slice(-9));
  if (random() < 0.1) credentials.push(pick(["a-a-a", "AccountKey", "password", "eyJ"]));
  const own = (): string => pick(credentials);
  const base64 = (text: string): string => Buffer.from(text).toString(pick(["base64", "base64url"]));
  const lone = (): string => pick([mark, () => `S${word(1 + below(5))}`, () => pick(["x", "7", "eyJ", "sig", "a b"])])();
  const piece = (): string => pick([mark, own, () => base64(own()), () => base64(`user:${own()}`), () => encodeURIComponent(own()).toLowerCase(),
    () => `eyJ${mark()}.eyJ${base64(`${pick(["", "a", "ab"])}${own()}${mark()}`).replace(/[+/=]/g, "_")}.${mark()}`,
    () => `eyJ${mark()}.eyJ${mark()}.${pick(["--", "-", own()])}${pick(["", "."])}${mark()}`,
    () => `eyJ${mark()}.b.${pick(["AccountKey", "x?sig"])}=${mark()}`,
    () => `?sig=${mark()}#${mark()}`, () => `&sig=${own()}${mark()}`, () => `AccountKey=${pick(["", own()])}${mark()}${pick([";", "==", "&"])}`,
    () => `Authorization: Bearer ${mark()}`, () => `Authorization: Basic ${base64(`user:${own()}`)}`, () => `token=${mark()}`,
    () => `X-ApiKeys: accessKey=${mark()}; secretKey=${mark()}`,
    () => `-----BEGIN RSA PRIVATE KEY-----\n${mark()}${pick(["", own()])}${mark()}\n-----END ${pick(["RSA ", ""])}PRIVATE KEY-----`,
    () => `https://user:${mark()}@fixture.invalid/p?token=${mark()}&sig=${mark()}#${mark()}`, () => JSON.stringify({ password: mark() }),
    () => pool.length ? pick(pool) : mark(), () => pick([".", "-", "eyJ", "\"", "\n", "\\", HIDDEN, "%"])])();
  const text = (): string => Array.from({ length: 1 + below(5) }, piece).join(pick(["", " ", "\n", "\"", ";", "&", ".", ","]));
  const key = (): string => {
    const name = [pick(["", "api", "db", "webhook", "next", "is"]), pick(["token", "secret", "password", "authorization", "client_secret", "private_key", "api_key", "note"]) + pick(["", "_value", "_count", "2"])].filter(Boolean).join(pick(["_", "-", "."]));
    return pick([name, name.toUpperCase(), name.replace(/[_-](.)/g, (_, letter: string) => letter.toUpperCase())]);
  };
  const value = (name: string): unknown => {
    const made = pick<() => unknown>([mark, lone, text, () => 1e9 + below(1e9), () => true, () => null, () => [text(), mark()], () => ({ a: text() })])();
    if (typeof made === "string") pool.push(made);
    if (typeof made === "string" && made !== HIDDEN && /token|secret|password|authorization/i.test(name)) registered.push(made);
    return made;
  };
  const object = (depth: number): Record<string, unknown> => Object.fromEntries(Array.from({ length: 1 + below(4) }, (): [string, unknown] => {
    if (random() < 0.5) { const name = key(); return [name, value(name)]; }
    if (random() < 0.15) return ["destination_params", { url: `https://${lone()}:${lone()}@fixture.invalid/?a=${lone()}` }];
    return [pick(["note", "description", "name", "config"]) + word(2), depth && random() < 0.4 ? object(depth - 1) : depth && random() < 0.2 ? [object(depth - 1), text()] : text()];
  }));
  const answer = random() < 0.2 ? text() : object(3), later = `${pool.length ? pick(pool) : ""} ${text()}`;
  if (typeof answer === "object") answer.zmessage = later;
  // A later field of the same name replaces an earlier one, so only values that are still there count.
  const kept = JSON.stringify(answer);
  return { credentials, answer, error: text(), later, marks, registered: registered.filter((item) => item && kept.includes(`":${JSON.stringify(item)}`)) };
}

type Redactor = Pick<FirstRedactor, "add" | "payload" | "value" | "text" | "boundary"> & { addCredential?: (secret: string) => void; finishText?: (text: string) => string; legacy?: boolean; showSecrets?: boolean };
const printed = (redactor: Redactor, output: unknown): string => {
  const text = redactor.text(JSON.stringify(output));
  return redactor.finishText ? redactor.finishText(text) : text;
};
const caught = (redactor: Redactor, text: string): string => {
  try { redactor.boundary(() => { throw new Error(text); }); } catch (error) { return (error as Error).message; }
  throw new Error("the boundary did not throw");
};
const paths: Record<string, (redactor: Redactor, sample: Sample) => string> = {
  "an answer": (redactor, { answer }) => printed(redactor, redactor.payload(answer)),
  "an error": (redactor, { error }) => printed(redactor, redactor.value({ error: caught(redactor, error) })),
  "an error inside a partial result": (redactor, { answer, error, later }) => {
    const rows = redactor.payload(answer);
    return printed(redactor, { rows, ...redactor.value({ error: caught(redactor, later), details: { reason: error } }) as object });
  },
};
const ready = (redactor: Redactor, { credentials }: Sample, hosted: boolean, showSecrets: boolean): Redactor => {
  if (redactor.addCredential) Object.assign(redactor, { legacy: hosted, showSecrets });
  for (const secret of credentials) if (redactor.addCredential) redactor.addCredential(secret); else redactor.add(secret);
  return redactor;
};
const count = (text: string, part: string): number => text.split(part).length - 1;

it.each([
  ["0.1.15 in a hosted run", () => new FirstRedactor() as Redactor, true, false],
  ["0.2.1 in a hosted run", () => new LastRedactor() as Redactor, true, false],
  ["0.2.1 with showSecrets off", () => new LastRedactor() as Redactor, false, false],
  ["0.2.1 with showSecrets on", () => new LastRedactor() as Redactor, false, true],
] as const)("shows no text that %s hid, on seeded answers and errors", (name, released, hosted, showSecrets) => {
  let compared = 0, hidden = 0;
  for (let round = 0; round < 500; round++) {
    const made = sample();
    for (const [path, print] of Object.entries(paths)) {
      const before = print(ready(released(), made, hosted, showSecrets), made), now = print(ready(new SecretRedactor(), made, hosted, showSecrets), made);
      const shown = made.marks.flatMap((mark) => [mark, ...[0, 2, 5].map((at) => mark.slice(at, at + 6))]).filter((part) => count(now, part) > count(before, part));
      compared += count(before, "Q") > 0 ? 1 : 0;
      hidden += made.marks.filter((mark) => count(before, mark) === 0).length;
      expect(shown, `${path}: ${JSON.stringify(made)}`).toEqual([]);
      // 0.1.15 replaced each registered value wherever it stood, so none may stand outside a placeholder.
      if (name.startsWith("0.1.15") && path !== "an error") {
        const rest = now.split(HIDDEN).join("\0");
        expect(made.registered.filter((secret) => rest.includes(secret)), JSON.stringify(made)).toEqual([]);
      }
    }
  }
  expect(compared).toBeGreaterThan(500);
  expect(hidden).toBeGreaterThan(1_000);
}, 60_000);
