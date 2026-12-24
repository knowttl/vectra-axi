import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, afterEach, expect, it, vi } from "vitest";
import type { RawTransport } from "../src/session.js";

// A cursor is used in a later process, where the mark that stands for a hidden
// value is a new one. Fresh modules give each run its own mark.
const scratch = mkdtempSync(join(import.meta.dirname, ".event-feed-resume-test-"));
const configPath = join(scratch, "config.json");

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  process.exitCode = 0;
});
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

async function runInNewProcess(argv: string[], events: unknown[]): Promise<string> {
  vi.resetModules();
  const { main } = await import("../src/cli.js");
  const transport: RawTransport = async ({ url }) => ({ status: 200, bodyText: JSON.stringify(url.endsWith("/oauth2/token")
    ? { access_token: "synthetic-access-token", token_type: "Bearer", expires_in: 3600 } : { next_checkpoint: 9, remaining_count: 0, events }) });
  const stdout = vi.spyOn(process.stdout, "write").mockReturnValue(true);
  await main([...argv, "--config", configPath], transport);
  const output = stdout.mock.calls.map(([chunk]) => chunk).join("");
  stdout.mockRestore();
  return output;
}

const feeds = [["detection event list", "cloud"], ["entity scoring list", "cloud"], ["audit list", "cloud"], ["health event list", "cloud"], ["health event list", "lab"]] as const;
const modes = [["direct", undefined, {}], ["direct with showSecrets", undefined, { showSecrets: true }], ["hosted", "1", {}], ["hosted with showSecrets false", "1", { showSecrets: false }]] as const;

it.each(feeds.flatMap(([leaf, profile]) => modes.map(([mode, hosted, settings]) => [leaf, profile, mode, hosted, settings] as const)))(
  "resumes %s (%s) in a new process when an event holds a secret, %s", async (leaf, profile, _mode, hosted, settings) => {
    vi.stubEnv("SENTINEL_TOKEN", "synthetic-token-0123456789");
    vi.stubEnv("VECTRA_AXI_HOSTED", hosted);
    for (const name of ["VECTRA_AXI_READ_ONLY", "VECTRA_AXI_SHOW_SECRETS", "VECTRA_AXI_PROFILE"]) vi.stubEnv(name, undefined);
    writeFileSync(configPath, JSON.stringify({ version: 1, profiles: {
      lab: { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5", applianceRelease: "9.4", auth: "token", tokenEnv: "SENTINEL_TOKEN", ...settings },
      cloud: { kind: "rux", origin: "https://fixture.invalid", apiVersion: "3.4", auth: "oauth", clientId: "synthetic-client", secretEnv: "SENTINEL_TOKEN", ...settings } } }));
    const command = [...leaf.split(" "), "--profile", profile, ...leaf === "entity scoring list" ? ["--type", "host"] : []];
    const batch = (secret: string, second = "second event") => [{ id: 1, api_token: secret, note: `first ${secret}` }, { id: 2, api_token: secret, note: second }];
    const cursor = (output: string): string => /^cursor: (\S+)$/m.exec(output)![1]!;
    const first = await runInNewProcess([...command, "--from", "5", "--limit", "1"], batch("VENDORSECRET"));
    expect(first).toContain("first");
    const resumed = await runInNewProcess([...command, "--cursor", cursor(first)], batch("VENDORSECRET"));
    expect(resumed).toContain("second event");
    expect(resumed).not.toContain("code:");
    expect(await runInNewProcess([...command, "--cursor", cursor(first)], batch("VENDORSECRET", "changed event"))).toContain("changed since the cursor was issued");
    // A cursor that followed a hidden value would let it be guessed.
    const other = await runInNewProcess([...command, "--from", "5", "--limit", "1"], batch("OTHERSECRET1"));
    expect(cursor(other) === cursor(first)).toBe(!("showSecrets" in settings && settings.showSecrets));
  });
