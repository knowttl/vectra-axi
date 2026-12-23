import { createHash } from "node:crypto";
import { AxiError } from "axi-sdk-js";
import { ResponseDiagnostics } from "./response-diagnostics.js";

const REDACTED = "***redacted***";

export function containsRedactedPlaceholder(value: unknown): boolean {
  if (typeof value === "string") return value.includes(REDACTED);
  if (Array.isArray(value)) return value.some(containsRedactedPlaceholder);
  if (value && typeof value === "object") return Object.entries(value).some(([key, child]) => key.includes(REDACTED) || containsRedactedPlaceholder(child));
  return false;
}

export const SHOW_SECRETS_HINT = "Secret values the API returned are shown as ***redacted***. Set showSecrets: true in the profile, or VECTRA_AXI_SHOW_SECRETS=true for an environment profile, to show them";

const EXPORT_SETTING_FIELD = /password|passwd|pass.?phrase|secret|token|credential|key|cert|auth|url|jaas|connection.?string|cookie|bearer|jwt|sasl/i;
const PAYLOAD_FIELD = /^(?:password|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|authorization|private[_-]?key|accountkey|sas[_-]?token)$/i;
// Raw reads hide every value whose field name marks it as a credential.
const CREDENTIAL_FIELD = /password|passwd|pass.?phrase|secret|token|api.?key|access.?key|private.?key|credential|authorization|connection.?string|accountkey|sas.?token|cookie|webhook.?url|jaas|hmac.?key|signing.?key|bearer|jwt|(?:^|[_-])(?:cert|certificate|pem)$/i;
const CLIENT_ID_FIELD = /^client.?id$/i;
const KEY_MATERIAL = /-----BEGIN [A-Z0-9 ]+-----/;
const PRIVATE_KEY_BEGIN = /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----/g;
const PRIVATE_KEY_END = /-----END (?:[A-Z]+ )*PRIVATE KEY-----/g;

// Each private key block ends at the first END marker after it. Once no END
// marker follows, none can follow a later BEGIN either, so the scan stops:
// one pass, linear in the text.
export function redactPrivateKeys(text: string): string {
  const begin = new RegExp(PRIVATE_KEY_BEGIN), close = new RegExp(PRIVATE_KEY_END);
  let result = "", end = 0;
  for (let match = begin.exec(text); match !== null; match = begin.exec(text)) {
    close.lastIndex = begin.lastIndex;
    if (!close.test(text)) break;
    result += text.slice(end, match.index) + REDACTED;
    end = begin.lastIndex = close.lastIndex;
  }
  return result + text.slice(end);
}

export function redactJwts(text: string): string {
  return text.replace(/\beyJ[\w-]+(\.[\w-]+\.[\w-]+)?/g, (run, rest?: string) => rest === undefined ? run : REDACTED);
}

const present = (value: unknown): boolean => value !== null && value !== undefined && value !== "" && value !== REDACTED;

// Export configurations can contain vendor-specific TLS and SASL credentials.
// Previews and the caller's own input always hide them, and `mark` records
// that a returned vendor value was hidden, for the one showSecrets notice.
export function redactExportSettings(value: unknown, redactor = new SecretRedactor(), mark = false): unknown {
  if (Array.isArray(value)) return value.map((child) => redactExportSettings(child, redactor, mark));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, child]) => [redactor.text(key),
    EXPORT_SETTING_FIELD.test(key) ? redactor.hide(child, mark) : redactExportSettings(child, redactor, mark)]));
  return redactor.payload(value, { hide: true, mark });
}

// Only values long enough to be unambiguous are registered for text
// replacement. Shorter ones are redacted by field name alone.
const MIN_REGISTERED_SECRET = 8;

export type VendorSecretOptions = { hide?: boolean; mark?: boolean };

// One invocation owns this registry, including secrets from every configured profile.
// The tool's own credentials and tokens are always replaced. Secret values the
// vendor returns are hidden unless the selected profile turns showSecrets on;
// private key blocks and JWTs stay hidden either way.
export class SecretRedactor {
  readonly responseDiagnostics = new ResponseDiagnostics(this, ["RESPONSE_INVALID", "MALFORMED_RESPONSE"]);
  readonly acceptedMutationDiagnostics: Record<string, unknown>[] = [];
  showSecrets = false;
  vendorHidden = false;
  private readonly secrets = new Set<string>();
  private sorted: string[] | undefined;
  private readonly notificationStates = new Map<string, string>();

  // Keep secret-only changes visible to the pre-send check without exposing raw state.
  notificationState(id: string): string | undefined {
    return this.notificationStates.get(id);
  }

  // Webhook URLs and destination parameters. The caller's own input is
  // always registered, and returned vendor values only while secrets are hidden.
  notificationSecrets(value: unknown, inParams = false, register = true, mark = false): void {
    if (!value || typeof value !== "object") return;
    const record = value as Record<string, unknown>;
    if (record.config && typeof record.config === "object" && "destination_params" in record.config
      && typeof record.id === "string") {
      this.notificationStates.set(record.id, createHash("sha256").update(JSON.stringify(value)).digest("hex"));
    }
    const keep = (secret: string): void => {
      if (!register || secret.length < MIN_REGISTERED_SECRET) return;
      this.add(secret);
      if (mark) this.vendorHidden = true;
    };
    for (const [key, child] of Object.entries(record)) {
      if (key === "destination_params" && child && typeof child === "object") {
        const params = child as Record<string, unknown>;
        if (typeof params.url === "string") {
          keep(params.url);
          try {
            const url = new URL(params.url);
            keep(url.username);
            keep(url.password);
            for (const token of url.searchParams.values()) keep(token);
          } catch { /* Malformed webhook URLs are still registered in full. */ }
        }
      }
      if (inParams && /token|secret|password|authorization/i.test(key) && typeof child === "string") keep(child);
      this.notificationSecrets(child, inParams || key === "destination_params", register, mark);
    }
  }

  // The caller's own credential-named input values, so an echo never shows them.
  callerSecrets(value: unknown): void {
    if (Array.isArray(value)) value.forEach((child) => this.callerSecrets(child));
    else if (value && typeof value === "object") for (const [key, child] of Object.entries(value)) {
      if (CREDENTIAL_FIELD.test(key) && typeof child === "string" && child.length >= MIN_REGISTERED_SECRET) this.add(child);
      else this.callerSecrets(child);
    }
  }

  add(secret: string | undefined): void {
    if (secret) {
      this.secrets.add(secret);
      this.secrets.add(JSON.stringify(secret).slice(1, -1));
      if (secret.isWellFormed()) this.secrets.add(encodeURIComponent(secret));
      this.sorted = undefined;
    }
  }

  // Base64 and base64url forms of the tool's own credential, in each of the
  // three byte alignments, so they are found inside longer encoded text too.
  addCredential(secret: string | undefined): void {
    this.add(secret);
    if (!secret || secret.length < MIN_REGISTERED_SECRET) return;
    const bytes = Buffer.from(secret);
    for (const offset of [0, 1, 2]) {
      const core = Buffer.concat([Buffer.alloc(offset), bytes]).toString("base64")
        .slice(Math.ceil(offset * 8 / 6), Math.floor((offset + bytes.length) * 8 / 6));
      this.secrets.add(core);
      this.secrets.add(core.replaceAll("+", "-").replaceAll("/", "_"));
    }
    this.sorted = undefined;
  }

  text(value: string): string {
    this.sorted ??= [...this.secrets].sort((a, b) => b.length - a.length);
    for (const secret of this.sorted) value = value.split(secret).join(REDACTED);
    return value;
  }

  value(value: unknown): unknown {
    if (typeof value === "string") return this.text(value);
    if (Array.isArray(value)) return value.map((child) => this.value(child));
    if (value && typeof value === "object") {
      return Object.fromEntries(Object.entries(value).map(([key, child]) => [this.text(key), this.value(child)]));
    }
    return value;
  }

  // A vendor value under a secret field: always the marker, with the notice
  // recorded only when a real value was hidden.
  hide(child: unknown, mark = true): string {
    if (mark && present(child)) this.vendorHidden = true;
    return REDACTED;
  }

  // Service payloads carry unknown secrets as well as registered credentials.
  payload(value: unknown, options: VendorSecretOptions = {}): unknown {
    const hide = options.hide ?? !this.showSecrets, mark = options.mark ?? true;
    this.notificationSecrets(value, false, hide, mark);
    return this.vendorPayload(value, hide, mark);
  }

  private vendorPayload(value: unknown, hide: boolean, mark: boolean): unknown {
    if (typeof value === "string") {
      const text = redactJwts(redactPrivateKeys(this.text(value)));
      if (!hide) return text;
      const hidden = text.replace(/(\bAccountKey=)[^;\s]+/gi, `$1${REDACTED}`).replace(/([?&]sig=)[^&\s]+/gi, `$1${REDACTED}`);
      if (mark && hidden !== text) this.vendorHidden = true;
      return hidden;
    }
    if (Array.isArray(value)) return value.map((child) => this.vendorPayload(child, hide, mark));
    if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, child]) => [this.text(key),
      hide && PAYLOAD_FIELD.test(key) ? this.hide(child, mark) : this.vendorPayload(child, hide, mark)]));
    return value;
  }

  // Raw reads: the payload rules plus every credential-named field, and a
  // client ID paired with one. Off while showSecrets is on.
  credentialFields(value: unknown): unknown {
    if (this.showSecrets) return value;
    if (Array.isArray(value)) return value.map((child) => this.credentialFields(child));
    if (typeof value === "string") return KEY_MATERIAL.test(value) ? this.hide(value) : value;
    if (value && typeof value === "object") {
      const entries = Object.entries(value);
      const paired = entries.some(([key, child]) => CREDENTIAL_FIELD.test(key) && (present(child) || child === REDACTED)
        && typeof child !== "boolean" && typeof child !== "number");
      return Object.fromEntries(entries.map(([key, child]) =>
        [key, CREDENTIAL_FIELD.test(key) && present(child) || paired && CLIENT_ID_FIELD.test(key) && present(child)
          ? this.hide(child) : this.credentialFields(child)]));
    }
    return value;
  }

  // The one notice, added only when the output holds a hidden vendor value.
  notice(output: unknown): string | undefined {
    return this.vendorHidden && containsRedactedPlaceholder(output) ? SHOW_SECRETS_HINT : undefined;
  }

  // Discard raw stacks/causes; the SDK only receives sanitized error metadata.
  boundary<T>(action: () => T): T {
    try { return action(); } catch (error) {
      const safe = error instanceof AxiError
        ? new AxiError(this.text(error.message), this.text(error.code), error.suggestions.map((hint) => this.text(hint)))
        : new Error(this.text(error instanceof Error ? error.message : String(error)));
      if (error && typeof error === "object" && "details" in error) {
        Object.assign(safe, { details: this.value(error.details) });
      }
      throw safe;
    }
  }
}
