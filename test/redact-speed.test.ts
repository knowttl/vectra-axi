import { expect, it } from "vitest";
import { redactJwts, redactPrivateKeys, SecretRedactor } from "../src/redact.js";

// The regular expressions the redactor used before the linear scans.
const REDACTED = "***redacted***";
const oldPrivateKeys = (text: string) =>
  text.replace(/-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z]+ )*PRIVATE KEY-----/g, REDACTED);
const oldJwts = (text: string) => text.replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, REDACTED);

const pieces = ["-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----", "-----END PRIVATE KEY-----",
  "-----END EC PRIVATE KEY-----", "-----BEGIN CERTIFICATE-----", "eyJ", "eyJa", ".", "-", "_", "a", "Z", "9", " ", "\n", "x.y"];
let seed = 42;
const random = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
const sample = () => Array.from({ length: 1 + Math.floor(random() * 40) }, () => pieces[Math.floor(random() * pieces.length)]).join("");

it("hides at least what the old expressions hid, on random strings", () => {
  for (let i = 0; i < 20_000; i++) {
    const text = sample();
    const keys = redactPrivateKeys(text), jwts = redactJwts(text);
    expect(oldPrivateKeys(keys)).toBe(keys);
    expect(oldJwts(jwts)).toBe(jwts);
    if (oldPrivateKeys(text) !== text) expect(keys).not.toBe(text);
    if (oldJwts(text) !== text) expect(jwts).not.toBe(text);
  }
});

it("redacts private key blocks and JWTs in linear time on adversarial input", () => {
  const inputs = [
    "-----BEGIN PRIVATE KEY-----".repeat(20_000),
    "-----BEGIN A B C D E F G H I J K L M N O P ".repeat(20_000),
    "eyJa.".repeat(100_000),
    "eyJ".repeat(150_000),
    `${"eyJa-".repeat(50_000)}.b`,
  ];
  for (const input of inputs) {
    const started = performance.now();
    redactJwts(redactPrivateKeys(input));
    expect(performance.now() - started).toBeLessThan(1_000);
  }
});

it("keeps text replacement fast with many registered secrets", () => {
  const redactor = new SecretRedactor();
  for (let i = 0; i < 2_000; i++) redactor.addCredential(`synthetic-registered-secret-${i}`);
  const text = "ordinary text without any registered value ".repeat(20);
  const started = performance.now();
  for (let i = 0; i < 500; i++) redactor.text(text);
  expect(performance.now() - started).toBeLessThan(5_000);
  expect(redactor.text("synthetic-registered-secret-1999 and synthetic-registered-secret-7")).toBe(`${REDACTED} and ${REDACTED}`);
  redactor.add("synthetic-added-later");
  expect(redactor.text("synthetic-added-later")).toBe(REDACTED);
});

it("stays linear when an answer registers many different values", () => {
  const time = (count: number): number => {
    const results = Array.from({ length: count }, (_, id) => ({ id, name: `web-${id}`, api_token: `tok_shared_prefix_${id}`,
      reset_token: `${id}-2026-01-01T00:00:00Z?a=${id}`, summary: `row ${id} used tok_shared_prefix_${id} today` }));
    let best = Infinity;
    for (let pass = 0; pass < 3; pass++) {
      const started = performance.now();
      const output = JSON.stringify(new SecretRedactor().payload({ count, next: null, results }));
      best = Math.min(best, performance.now() - started);
      expect(output).not.toContain("tok_shared_prefix_");
    }
    return best;
  };
  time(500);
  expect(time(4_000) / time(500)).toBeLessThan(30);
}, 30_000);

it("finds every registered form, as a plain search does, and hides overlapping ones together", () => {
  const pick = (list: readonly string[]) => list[Math.floor(random() * list.length)]!;
  const parts = ["ab", "abc", "secret-1", "x/y", "%3a", "%3A", " ", "\"", "key=", "2026", "-", "q", "secret"];
  const text = (size: number) => Array.from({ length: 1 + Math.floor(random() * size) }, () => pick(parts)).join("");
  for (let round = 0; round < 3_000; round++) {
    const redactor = new SecretRedactor(), secrets = [text(4), text(6), text(8)].filter((secret) => secret.trim() !== "" && secret !== "-");
    for (const secret of secrets) redactor.add(secret);
    const sample = `${text(6)}|${pick(secrets.length ? secrets : ["none"])}|${text(10)}`, forms = secrets.flatMap((secret) => [secret, JSON.stringify(secret).slice(1, -1)]);
    const hidden = new Set<number>();
    for (const form of forms) for (let at = sample.indexOf(form); at !== -1; at = sample.indexOf(form, at + 1)) for (let i = 0; i < form.length; i++) hidden.add(at + i);
    const shown = redactor.text(sample);
    // Percent escapes may hide more, so the plain search is the least that is hidden.
    const kept = [...sample].filter((_, at) => !hidden.has(at)).join("");
    if (!secrets.some((secret) => /[%/ "]/.test(secret))) expect(shown.replaceAll(REDACTED, "")).toBe(kept);
    else expect(shown.replaceAll(REDACTED, "").length).toBeLessThanOrEqual(kept.length);
  }
});
