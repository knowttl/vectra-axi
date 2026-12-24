import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import { AxiError } from "axi-sdk-js";
import { z } from "zod";
import type { SecretRedactor } from "./redact.js";
import { configMoved, privateFiles, toolDirectory } from "./private-file.js";

const nonempty = z.string().trim().min(1);
const profileName = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/);
const originField = z.string().refine((value) => {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && value === url.origin && !url.username && !url.password;
  } catch { return false; }
});
// Optional write restrictions: absent settings allow what the credential's
// role allows (see profileAccess). The coordinator snapshots them at
// creation, so read flags and later raw reads cannot widen them.
const writePolicy = z.strictObject({
  allowWrites: z.boolean().optional(),
  operations: z.array(nonempty).optional(),
}).optional();
const quxFields = {
  kind: z.literal("qux"),
  origin: originField,
  apiVersion: z.literal("2.5"),
  applianceRelease: nonempty.optional(),
  caBundle: nonempty.optional(),
  writes: writePolicy,
  showSecrets: z.boolean().optional(),
};
// RUX-01: cloud profiles use OAuth only (no personal-token mode), pin API
// v3.4 and carry no appliance release; the cloud has no release gate.
const ruxFields = {
  kind: z.literal("rux"),
  origin: originField,
  apiVersion: z.literal("3.4"),
  caBundle: nonempty.optional(),
  // The write policy shape is shared so the coordinator compiles against
  // every generation; on RUX only the named note edit/delete operations
  // pass the coordinator scope, since no other cloud mutation family ships.
  writes: writePolicy,
  showSecrets: z.boolean().optional(),
};
const envReference = z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/);
export const secretRefSchema = z.union([
  z.strictObject({ env: envReference }),
  z.strictObject({ file: z.string().refine((path) => process.platform === "win32" ? /^[A-Za-z]:[\\/]/.test(path) : isAbsolute(path)) }),
  z.strictObject({ stored: z.literal(true) }),
]);
export type SecretRef = z.infer<typeof secretRefSchema>;
const clientId = z.string().min(1).refine((value) => value === value.trim() && !/[:\s]/.test(value));
// A plain union: qux and rux OAuth variants share the auth discriminator,
// so a discriminated union cannot tell them apart.
export const profileSchema = z.union([
  z.strictObject({ ...quxFields, auth: z.literal("token"), token: secretRefSchema.optional(), tokenEnv: envReference.optional() })
    .refine((p) => !(p.token && p.tokenEnv)),
  z.strictObject({ ...quxFields, auth: z.literal("oauth"), clientId, clientSecret: secretRefSchema.optional(), secretEnv: envReference.optional() })
    .refine((p) => !(p.clientSecret && p.secretEnv)),
  z.strictObject({ ...ruxFields, auth: z.literal("oauth"), clientId, clientSecret: secretRefSchema.optional(), secretEnv: envReference.optional() })
    .refine((p) => !(p.clientSecret && p.secretEnv)),
]);
const configSchema = z.strictObject({
  version: z.literal(1).optional(),
  defaultProfile: profileName.optional(),
  profiles: z.record(profileName, profileSchema),
}).refine((config) => config.defaultProfile === undefined || Object.hasOwn(config.profiles, config.defaultProfile));

export type Profile = z.infer<typeof profileSchema>;
export type Config = z.infer<typeof configSchema>;
export type LoadedConfig = { path: string; config: Config };
export type SelectedProfile = Profile & {
  name: string;
  source: "flag" | "env" | "env-profile" | "config-default" | "sole";
};

export function configPath(explicit?: string): string {
  const selected = explicit ?? process.env.VECTRA_AXI_CONFIG;
  return selected === undefined ? join(toolDirectory("config"), "config.json") : resolve(selected);
}

export function loadConfig(explicit?: string, redactor?: SecretRedactor, verifyAcl = false): LoadedConfig {
  const selected = explicit ?? process.env.VECTRA_AXI_CONFIG;
  const path = configPath(explicit);
  const legacy = join(homedir(), ".vectra-axi", "config.json");
  if (path === legacy) throw configMoved(legacy, join(toolDirectory("config"), "config.json"));
  if (selected === undefined && !existsSync(path) && existsSync(legacy)) {
    throw configMoved(legacy, path);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(privateFiles().read(path, false, verifyAcl));
  } catch (error) {
    if (error instanceof AxiError) throw error;
    if (selected === undefined && (error as NodeJS.ErrnoException).code === "ENOENT") {
      return { path, config: { profiles: {} } };
    }
    throw new AxiError("Cannot read profile configuration as JSON", "CONFIG_INVALID", [
      "Check the selected config file's path, permissions and JSON syntax", "Run vectra-axi setup --help",
    ]);
  }
  // Register references before validation: even an invalid profile must not leak its known secret.
  if (raw && typeof raw === "object" && "profiles" in raw && raw.profiles && typeof raw.profiles === "object") {
    for (const profile of Object.values(raw.profiles)) {
      if (profile && typeof profile === "object") {
        for (const field of ["tokenEnv", "secretEnv"] as const) {
          if (field in profile && typeof profile[field] === "string") redactor?.addCredential(process.env[profile[field]]);
        }
        for (const field of ["token", "clientSecret"] as const) {
          if (field in profile) {
            const ref = profile[field];
            if (typeof ref === "string") redactor?.addCredential(ref);
            if (ref && typeof ref === "object" && "env" in ref && typeof ref.env === "string") redactor?.addCredential(process.env[ref.env]);
          }
        }
      }
    }
  }
  const parsed = configSchema.safeParse(raw);
  // 0.1.15 refused a config with a partial write setting or an empty list, so a hosted run still does.
  const partialWrites = parsed.success && envBoolean(HOSTED_ENV) && Object.values(parsed.data.profiles)
    .some(({ writes }) => writes && (writes.allowWrites === undefined || !writes.operations?.length));
  if (!parsed.success || partialWrites) {
    throw new AxiError("Invalid profile configuration: check token and clientSecret SecretRefs and profile fields", "CONFIG_INVALID", [
      "Use kind qux with apiVersion 2.5, or kind rux with apiVersion 3.4 and auth oauth; QUX auth token uses token, OAuth requires clientId and clientSecret",
      "Remove mixed OAuth/token fields, inline secrets, UI-login fields and TLS bypass settings; RUX has no token mode or appliance release",
      "Check defaultProfile names an existing profile; run vectra-axi setup --help",
    ]);
  }
  if (parsed.data.version === undefined && Object.values(parsed.data.profiles).some((p) => !("tokenEnv" in p) && !("secretEnv" in p))) {
    throw new AxiError("Profile configuration requires version: 1", "CONFIG_INVALID", ["Add version: 1 to the config envelope"]);
  }
  return { path, config: parsed.data };
}

export function envProfile(): Profile | undefined {
  const fields = ["KIND", "ORIGIN", "API_VERSION", "AUTH", "CLIENT_ID", "CLIENT_SECRET", "TOKEN", "APPLIANCE_RELEASE", "CA_BUNDLE"];
  if (!fields.some((key) => process.env[`VECTRA_AXI_${key}`] !== undefined)) return undefined;
  const raw: Record<string, unknown> = {};
  for (const field of fields) {
    const value = process.env[`VECTRA_AXI_${field}`];
    if (value !== undefined) raw[field.toLowerCase().replace(/_([a-z])/g, (_, char: string) => char.toUpperCase())] =
      field === "TOKEN" || field === "CLIENT_SECRET" ? { env: `VECTRA_AXI_${field}` } : value;
  }
  const showSecrets = envBoolean(SHOW_SECRETS_ENV);
  if (showSecrets) raw.showSecrets = true;
  const parsed = profileSchema.safeParse(raw);
  const secret = raw.auth === "token" ? "TOKEN" : "CLIENT_SECRET";
  if (!parsed.success || !process.env[`VECTRA_AXI_${secret}`]?.trim()) {
    throw new AxiError("Incomplete or invalid VECTRA_AXI env profile", "CONFIG_INVALID", ["Set KIND, ORIGIN, API_VERSION, AUTH and TOKEN, or CLIENT_ID and CLIENT_SECRET, using the VECTRA_AXI_ prefix"]);
  }
  return parsed.data;
}

export const READ_ONLY_ENV = "VECTRA_AXI_READ_ONLY";
export const HOSTED_ENV = "VECTRA_AXI_HOSTED";
export const SHOW_SECRETS_ENV = "VECTRA_AXI_SHOW_SECRETS";

export function envBoolean(name: string, env: NodeJS.ProcessEnv = process.env): boolean {
  const value = env[name]?.toLowerCase();
  if (value === undefined || value === "0" || value === "false") return false;
  if (value === "1" || value === "true") return true;
  throw new AxiError(`Invalid ${name} boolean`, "CONFIG_INVALID", ["Use 1, true, 0 or false"]);
}

export type Access = { writes: boolean; operations?: readonly string[]; rawWrites: boolean; showSecrets: boolean; legacySecrets: boolean;
  forcedReadOnly: boolean; hosted: boolean };

/**
 * No setting allows reads and writes. Settings that are present only restrict.
 * Hosted runs keep the earlier closed defaults for absent settings, because Artium decides access there.
 * Raw writes keep their earlier rule in hosted runs: only VECTRA_AXI_READ_ONLY refuses them.
 */
export function profileAccess(profile: Pick<SelectedProfile, "writes" | "showSecrets" | "source">,
  env: NodeJS.ProcessEnv = process.env): Access {
  const forcedReadOnly = envBoolean(READ_ONLY_ENV, env);
  const hosted = envBoolean(HOSTED_ENV, env);
  const closed = hosted && profile.source === "env-profile";
  const writes = profile.writes ?? {};
  const operations = writes.operations ?? (hosted ? [] : undefined);
  return {
    writes: !forcedReadOnly && !closed && (writes.allowWrites ?? !hosted) && (operations === undefined || operations.length > 0),
    ...(operations ? { operations: Object.freeze([...operations]) } : {}),
    rawWrites: !forcedReadOnly && (hosted || writes.allowWrites !== false),
    showSecrets: !closed && profile.showSecrets === true, legacySecrets: hosted && (closed || profile.showSecrets === undefined), forcedReadOnly, hosted,
  };
}

// One summary for status views: disabled, all, or the listed operations.
export function writePosture(access: Access): string {
  return !access.writes ? "disabled" : access.operations ? access.operations.join(",") : "all";
}

export function secretReference(profile: Profile): SecretRef {
  return profile.auth === "token" ? profile.token ?? { env: profile.tokenEnv ?? "VECTRA_AXI_TOKEN" }
    : profile.clientSecret ?? { env: profile.secretEnv ?? "VECTRA_AXI_CLIENT_SECRET" };
}

export function selectProfile(config: Config, flag?: string): SelectedProfile {
  // The switch applies only to an environment profile, but a mistyped value fails closed everywhere.
  envBoolean(SHOW_SECRETS_ENV);
  const names = Object.keys(config.profiles);
  const env = process.env.VECTRA_AXI_PROFILE;
  if (flag === undefined && env === undefined) {
    const profile = envProfile();
    if (profile) return { ...profile, name: "env", source: "env-profile" };
  }
  const name = flag ?? env ?? config.defaultProfile ?? (names.length === 1 ? names[0] : undefined);
  if (names.length === 0 || name === undefined) {
    throw new AxiError(names.length ? "Several profiles are configured and none is selected" : "No profiles are configured",
      names.length ? "PROFILE_AMBIGUOUS" : "PROFILE_REQUIRED", [
        "Run vectra-axi setup", "Pass --profile <name>, set VECTRA_AXI_PROFILE or configure defaultProfile",
      ]);
  }
  if (!Object.hasOwn(config.profiles, name)) {
    throw new AxiError("Selected profile is not configured", "PROFILE_NOT_FOUND", [
      "Check --profile, VECTRA_AXI_PROFILE and defaultProfile; run vectra-axi setup",
    ]);
  }
  return { ...config.profiles[name]!, name,
    source: flag !== undefined ? "flag" : env !== undefined ? "env" : config.defaultProfile !== undefined ? "config-default" : "sole" };
}
