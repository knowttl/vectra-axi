import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, it } from "vitest";

const root = resolve(import.meta.dirname, "..");

function runFixture(source: string, ...args: string[]) {
  const dir = mkdtempSync(join(root, ".cli-test-validation-"));
  try {
    mkdirSync(join(dir, "src"));
    writeFileSync(join(dir, "src/example.test.ts"), `import { describe, it } from "vitest";\n${source}`);
    const result = spawnSync(process.execPath, [
      join(root, "node_modules/vitest/vitest.mjs"), "run",
      "--config", join(root, "vitest.config.ts"), "--root", dir, ...args,
    ], { encoding: "utf8" });
    if (result.error) throw result.error;
    return { status: result.status, output: result.stdout + result.stderr };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

it("rejects nested skips, todo cases and runtime skips in colocated tests", () => {
  const run = runFixture(`
    describe("nested", () => {
      it.skip("disabled", () => {});
      it.todo("unfinished");
      it("conditional", (ctx) => ctx.skip());
    });
  `);
  expect(run.status, run.output).toBe(1);
  for (const name of ["disabled (skipped)", "unfinished (todo)", "conditional (skipped)"]) {
    expect(run.output).toContain(`nested > ${name}`);
  }
}, 30_000);

it("rejects a focused test even when it has no siblings", () => {
  const run = runFixture('it.only("focused", () => {});');
  expect(run.status, run.output).toBe(1);
  expect(run.output).toContain("Unexpected .only");
}, 30_000);

it("allows local test name filters to omit unrelated tests", () => {
  const run = runFixture('it("selected", () => {}); it("other", () => {});', "-t", "selected");
  expect(run.status, run.output).toBe(0);
}, 30_000);
