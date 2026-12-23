import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { computeSessionStartHookUpdate, installSessionStartHooks, type HookSettings, type InstallSessionStartHooksOptions } from "axi-sdk-js";

export type HookInstallOptions = Omit<InstallSessionStartHooksOptions, "homeDir" | "scope" | "projectDir" | "onError"> & { marker: string };

/** Where each agent's file lives. Defaults to the SDK's user-scope paths under `home`. */
export interface HookTargets {
  claude: string;
  codex: string;
  /** OpenCode plugin directory; the file name comes from the SDK. */
  openCodePlugins: string;
}

export function userHookTargets(home = homedir()): HookTargets {
  return {
    claude: join(home, ".claude", "settings.json"),
    codex: join(home, ".codex", "hooks.json"),
    openCodePlugins: join(home, ".config", "opencode", "plugins"),
  };
}

// The SDK installer also edits ~/.codex/config.toml and has no option to skip
// it. Run it against an empty temporary home only to learn the hook command and
// the OpenCode plugin it generates, then apply the SDK's own JSON update to the
// real files. Every update is prepared before the first write, and each file is
// read again just before it is written. By default one failure writes nothing;
// `independent` still writes the files whose own update succeeded.
export function installHooksWithoutCodexConfig(targets: HookTargets, options: HookInstallOptions, install = installSessionStartHooks, independent = false): string[] {
  const scratch = mkdtempSync(join(tmpdir(), `${options.marker}-hooks-`));
  const failures: string[] = [];
  let command: string | undefined;
  let plugin: { name: string; source: string } | undefined;
  try {
    install({ ...options, homeDir: scratch, onError: (message) => { failures.push(message.replaceAll(scratch, "<empty home>")); } });
    const codexHooks = join(scratch, ".codex", "hooks.json");
    if (existsSync(codexHooks)) {
      const settings = JSON.parse(readFileSync(codexHooks, "utf8")) as HookSettings;
      command = settings.hooks?.SessionStart?.flatMap(group => group.hooks ?? []).find(hook => hook.command?.includes(options.marker))?.command;
    }
    const plugins = join(scratch, ".config", "opencode", "plugins");
    const names = existsSync(plugins) ? readdirSync(plugins) : [];
    if (names.length === 1) plugin = { name: names[0]!, source: readFileSync(join(plugins, names[0]!), "utf8") };
  } catch (error) {
    failures.push(describe(error).replaceAll(scratch, "<empty home>"));
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
  if (failures.length > 0) return failures.map(message => `axi-sdk-js could not generate the hooks in an empty home: ${message}`);
  if (command === undefined || plugin === undefined) return [`axi-sdk-js installed no hooks for ${options.execPath ?? options.marker}. Nothing was written`];
  const managed = `axi-sdk-js managed opencode plugin: ${options.marker}`;
  if (!plugin.source.startsWith(`// ${managed}\n`)) return [`axi-sdk-js generated an OpenCode plugin without the "// ${managed}" header. Nothing was written`];

  const updates: { path: string; before: string | undefined; content: string }[] = [];
  const skipped: string[] = [];
  for (const path of [targets.claude, targets.codex, join(targets.openCodePlugins, plugin.name)]) {
    try {
      const before = read(path);
      let content = plugin.source;
      if (path.endsWith(".json")) {
        const [updated, changed] = computeSessionStartHookUpdate(before === undefined ? {} : JSON.parse(before) as HookSettings,
          { marker: options.marker, command, ...(options.timeoutSeconds === undefined ? {} : { timeoutSeconds: options.timeoutSeconds }) });
        content = changed ? `${JSON.stringify(updated, null, 2)}\n` : before ?? "";
      } else if (before !== undefined && !before.includes(managed)) {
        failures.push(`${path}: refusing to overwrite unmanaged OpenCode plugin`);
        skipped.push(path);
        continue;
      }
      if (content !== before) updates.push({ path, before, content });
    } catch (error) {
      failures.push(`${path}: ${describe(error)}`);
      skipped.push(path);
    }
  }
  if (failures.length > 0 && !independent) return [...failures, "Nothing was written"];

  const written: string[] = [];
  for (const { path, before, content } of updates) {
    try {
      if (read(path) !== before) {
        failures.push(`${path}: changed while setup was running`);
        break;
      }
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, content);
      written.push(path);
    } catch (error) {
      failures.push(`${path}: ${describe(error)}`);
    }
  }
  if (failures.length === 0) return [];
  const unwritten = [...skipped, ...updates.map(update => update.path).filter(path => !written.includes(path))];
  return [...failures, `Written: ${written.join(", ") || "none"}`, `Not written: ${unwritten.join(", ")}`, "Fix the cause, then run setup hooks again"];
}

function read(path: string): string | undefined {
  return existsSync(path) ? readFileSync(path, "utf8") : undefined;
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
