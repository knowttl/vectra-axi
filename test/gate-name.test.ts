import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { describe, expect, it } from "vitest";

const repoRoot = resolve(import.meta.dirname, "..");
const gateName = /(?<![\w/-])no-mistakes(?![\w-])/i;
const markdownName = /\.(md|markdown|mdown|mkdown|mkd|mkdn|mdwn)$/i;
const changelogName = /^CHANGELOG\.(md|markdown|mdown|mkdown|mkd|mkdn|mdwn)$/i;
const rootFiles = ["AGENTS.md", "CLAUDE.md", "CONTRIBUTING.md", "README.md"];

const markdownUnder = (root: string, directory: string): string[] =>
  readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      return path === join(root, "docs", "design") ? [] : markdownUnder(root, path);
    }
    return markdownName.test(entry.name) && !changelogName.test(entry.name) ? [path] : [];
  });

const offendersIn = (root: string): string[] => {
  const files = [
    ...rootFiles.map((name) => join(root, name)).filter((path) => existsSync(path)),
    ...(existsSync(join(root, "docs")) ? markdownUnder(root, join(root, "docs")) : []),
  ];
  const offenders = files.flatMap((file) =>
    readFileSync(file, "utf8").split("\n").flatMap((line, index) =>
      gateName.test(line) ? [`${relative(root, file)}:${index + 1}`] : []));
  if (existsSync(join(root, ".no-mistakes.yaml"))) offenders.push(".no-mistakes.yaml exists");
  return offenders;
};

const fixture = (files: Record<string, string>): string => {
  const root = mkdtempSync(join(tmpdir(), "gate-name-"));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), text);
  }
  return root;
};

describe("retired gate name", () => {
  it("is absent from instruction files and docs, and its config file is gone", () => {
    const offenders = offendersIn(repoRoot);
    expect(offenders, `retired gate referenced at: ${offenders.join(", ")}`).toEqual([]);
  });

  it("scans every markdown extension and changelog-like names but skips changelogs and design notes", () => {
    const line = "The no-mistakes gate runs here.\n";
    const root = fixture({
      "docs/Notes.MD": line,
      "docs/guide.markdown": line,
      "docs/Changelog-notes.md": line,
      "docs/CHANGELOG.md": line,
      "docs/design/history.md": line,
      "docs/dir.name/clean.md": "nothing\n",
    });
    try {
      expect(offendersIn(root).sort()).toEqual(["docs/Changelog-notes.md:1", "docs/Notes.MD:1", "docs/guide.markdown:1"]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("treats every markdown extension alike for changelog exemption and scanning", () => {
    const line = "The no-mistakes gate runs here.\n";
    const root = fixture({
      "docs/CHANGELOG.markdown": line,
      "docs/changelog.mkd": line,
      "docs/notes.mkd": line,
      "docs/notes.mdown": line,
    });
    try {
      expect(offendersIn(root).sort()).toEqual(["docs/notes.mdown:1", "docs/notes.mkd:1"]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("retired gate name after a dot and in mkdown", () => {
  it("flags the config filename in a scanned document", () => {
    const root = fixture({ "docs/setup.md": "Edit the .no-mistakes.yaml file.\n" });
    try {
      expect(offendersIn(root)).toEqual(["docs/setup.md:1"]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("scans mkdown and skips its changelog", () => {
    const line = "The no-mistakes gate runs here.\n";
    const root = fixture({ "docs/notes.mkdown": line, "docs/CHANGELOG.mkdown": line });
    try {
      expect(offendersIn(root)).toEqual(["docs/notes.mkdown:1"]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("check command", () => {
  it("installs dependencies before building in test:selective", () => {
    const manifest = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8")) as { scripts: Record<string, string> };
    expect(manifest.scripts["test:selective"] ?? "").toMatch(
      /^corepack pnpm install --frozen-lockfile --ignore-scripts --config\.confirm-modules-purge=false && corepack pnpm run build/,
    );
  });
});
