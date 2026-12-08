import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { describe, expect, it } from "vitest";

const root = resolve(import.meta.dirname, "..");
const gateName = /(?<![.\w/-])no-mistakes(?![\w-])/i;
const rootFiles = ["AGENTS.md", "CLAUDE.md", "CONTRIBUTING.md", "README.md"];

const markdownUnder = (directory: string): string[] =>
  readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      return path === join(root, "docs", "design") ? [] : markdownUnder(path);
    }
    return entry.name.endsWith(".md") && !/^CHANGELOG/i.test(entry.name) ? [path] : [];
  });

describe("retired gate name", () => {
  it("is absent from instruction files and docs, and its config file is gone", () => {
    const files = [
      ...rootFiles.map((name) => join(root, name)).filter((path) => existsSync(path)),
      ...(existsSync(join(root, "docs")) ? markdownUnder(join(root, "docs")) : []),
    ];
    const offenders = files.flatMap((file) =>
      readFileSync(file, "utf8").split("\n").flatMap((line, index) =>
        gateName.test(line) ? [`${relative(root, file)}:${index + 1}`] : []));
    if (existsSync(join(root, ".no-mistakes.yaml"))) offenders.push(".no-mistakes.yaml exists");
    expect(offenders, `retired gate referenced at: ${offenders.join(", ")}`).toEqual([]);
  });
});
