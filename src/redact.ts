import { createHash, randomUUID } from "node:crypto";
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
// A hosted run without showSecrets keeps exactly these earlier rules.
const MAIN_PAYLOAD_FIELD = /^(?:password|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|authorization|private[_-]?key|accountkey|sas[_-]?token)$/i;
// Every string under such a name, at any depth of an answer.
const MAIN_SECRET_FIELD = /token|secret|password|authorization/i;
const PAYLOAD_FIELD = /^(?:password|passwd|pass[_-]?phrase|passcode|t?otp|one[_-]?time[_-]?code|mfa[_-]?code|verification[_-]?code|secret|client[_-]?secret|token|tokens|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|bearer[_-]?token|authorization|private[_-]?key|api[_-]?key|scanner[_-]?key|linking[_-]?key|accountkey|sas[_-]?token)$/i;
// Raw reads hide every value whose field name marks it as a credential.
const MAIN_CREDENTIAL_FIELD = /password|passwd|pass.?phrase|secret|token|api.?key|access.?key|private.?key|credential|authorization|connection.?string|accountkey|sas.?token|cookie|webhook.?url|jaas|hmac.?key|signing.?key|bearer|jwt|(?:^|[_-])(?:cert|certificate|pem)$/i;
const CREDENTIAL_FIELD = /password|passwd|pass.?phrase|passcode|(?:^|[_-])t?otp$|one.?time.?code|mfa.?code|verification.?code|secret|token|api.?key|access.?key|private.?key|scanner.?key|linking.?key|credential|authorization|connection.?string|accountkey|sas.?token|cookie|webhook.?url|jaas|hmac.?key|signing.?key|bearer|jwt|(?:^|[_-])(?:cert|certificate|pem)$/i;
// userOtp and userTOTP as well as user_otp.
const CAMEL_OTP = /[a-z0-9](?:Otp|OTP|Totp|TOTP)$/;
const credentialNamed = (key: string): boolean => CREDENTIAL_FIELD.test(key) || CAMEL_OTP.test(key);
// A bare `key` is a secret only in a scanner or linking key object, and a
// credentials object is searched field by field rather than hidden whole.
// A number is hidden only under a credential name that ends in a secret word,
// so counts such as token_count or api_key_count stay readable. Booleans are
// flags and always stay readable.
const SECRET_END = /(?:password|passwd|pass[_-]?phrase|passcode|secret|token|key|otp|code|authorization)$/i;
// A result or policy code beside a credential name, such as token_status_code.
const RESULT_CODE = /(?:status|error|policy)[_-]?code$/i;
// A paging cursor is not a credential, whatever its name ends in.
const PAGE_TOKEN = /page[_-]?token$/i;
// A field whose name says it holds a secret: a credential name whose last word is a secret word.
const secretNamed = (key: string, child: unknown): boolean => (typeof child === "string" || typeof child === "number")
  && credentialNamed(key) && SECRET_END.test(key) && !PAGE_TOKEN.test(key) && !RESULT_CODE.test(key);
const KEY_CONTEXT = /scanner|linking/i;
const CREDENTIALS_OBJECT = /^credentials?$/i;
// Secrets inside text and URLs. Each pattern starts at a literal, so every scan is linear.
const TEXT_SECRETS: readonly RegExp[] = [/(\bAccountKey=)[^;\s]+/gi, /([?&]sig=)[^&\s#]+/gi,
  /(\b(?:access_|id_|refresh_|auth_)?token=)[^&\s#;]+/gi, /(\bAuthorization:[ \t]*Bearer[ \t]+)[^\s,;]+/gi, /(\bX-ApiKeys:[ \t]*)[^\r\n]+/gi];
const MAIN_TEXT_SECRETS: readonly RegExp[] = [/(\bAccountKey=)[^;\s]+/gi, /([?&]sig=)[^&\s]+/gi];
const CLIENT_ID_FIELD = /^client.?id$/i;
const KEY_MATERIAL = /-----BEGIN [A-Z0-9 ]+-----/;
const PRIVATE_KEY_BEGIN = /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----/g;
const PRIVATE_KEY_END = /-----END (?:[A-Z]+ )*PRIVATE KEY-----/g;

// A place in a text to hide. Overlapping places are replaced once, by the replacement of the weightiest.
type Hit = { start: number; end: number; replacement: string; weight: number };

const joinHits = (hits: Hit[]): Hit[] => {
  const joined: Hit[] = [];
  for (const hit of hits.sort((a, b) => a.start - b.start)) {
    const last = joined.at(-1);
    if (!last || hit.start >= last.end) { joined.push({ ...hit }); continue; }
    last.end = Math.max(last.end, hit.end);
    if (hit.weight > last.weight) Object.assign(last, { weight: hit.weight, replacement: hit.replacement });
  }
  return joined;
};

function replaceHits(text: string, hits: Hit[], replacement = (hit: Hit): string => hit.replacement): string {
  if (hits.length === 0) return text;
  let result = "", from = 0;
  for (const hit of joinHits(hits)) {
    result += text.slice(from, hit.start) + replacement(hit);
    from = hit.end;
  }
  return result + text.slice(from);
}

// Hidden text for the rules that follow: of the same length, so every place
// they find is a place in the original, and matched as a placeholder is.
const MASK = "\u{F8FE}";
const maskHits = (text: string, hits: Hit[]): string => replaceHits(text, hits, ({ start, end }) => MASK.repeat(end - start));

// `seen` is the same text with what is already hidden masked.
type Finder = (text: string, seen?: string) => Hit[];
const hidden = (start: number, end: number, replacement = REDACTED, weight = end - start): Hit => ({ start, end, replacement, weight });

// Each private key block ends at the first END marker after it. Once no END
// marker follows, none can follow a later BEGIN either, so the scan stops:
// one pass, linear in the text.
const findPrivateKeys: Finder = (text) => {
  const begin = new RegExp(PRIVATE_KEY_BEGIN), close = new RegExp(PRIVATE_KEY_END), hits: Hit[] = [];
  for (let match = begin.exec(text); match !== null; match = begin.exec(text)) {
    close.lastIndex = begin.lastIndex;
    if (!close.test(text)) break;
    hits.push(hidden(match.index, close.lastIndex));
    begin.lastIndex = close.lastIndex;
  }
  return hits;
};

const JWT = /\beyJ[\w-]+(\.[\w-]+\.([\w-]+))?/g;
const findJwts: Finder = (text) => {
  const hits: Hit[] = [];
  for (const { 0: run, 1: rest, index } of text.matchAll(JWT)) if (rest !== undefined) hits.push(hidden(index, index + run.length));
  return hits;
};

// Finds exactly what /\beyJ[\w-]+\.[\w-]+\.[\w-]+\b/g of 0.1.15 found, in one
// pass: a JWT ends at a word character, and one that cannot may start again
// at its second part.
const findMainJwts: Finder = (text) => {
  const jwt = new RegExp(JWT), hits: Hit[] = [];
  for (let match = jwt.exec(text); match !== null; match = jwt.exec(text)) {
    const [run, rest, last] = match;
    if (rest === undefined || last === undefined) continue;
    let end = match.index + run.length;
    const lastStart = end - last.length;
    while (end > lastStart && text[end - 1] === "-") end--;
    if (end > lastStart) hits.push(hidden(match.index, end));
    jwt.lastIndex = end > lastStart ? end : match.index + run.length - rest.length;
  }
  return hits;
};

export const redactPrivateKeys = (text: string): string => replaceHits(text, findPrivateKeys(text));
export const redactJwts = (text: string): string => replaceHits(text, findJwts(text));

// The forms every registered secret has: plain, JSON-escaped and percent-encoded.
const plainForms = (secret: string): string[] => [secret, JSON.stringify(secret).slice(1, -1), ...secret.isWellFormed() ? [encodeURIComponent(secret)] : []];

// A form to find in text. Its percent escapes match with their hex digits in
// any case, every other character exactly. The search looks for the longest
// part without such digits, so the text itself is never rewritten to match.
type Form = { text: string; anyCase: Set<number>; anchor: string; offset: number };

const compiled = new Map<string, Form>();
function compileForm(text: string): Form {
  const known = compiled.get(text);
  if (known) return known;
  const anyCase = new Set<number>();
  for (const { index } of text.matchAll(/%[0-9a-f]{2}/gi)) {
    for (const at of [index + 1, index + 2]) if (/[a-f]/i.test(text[at]!)) anyCase.add(at);
  }
  let offset = 0, length = 0;
  for (let start = 0, at = 0; at <= text.length; at++) {
    if (at < text.length && !anyCase.has(at)) continue;
    if (at - start > length) { offset = start; length = at - start; }
    start = at + 1;
  }
  const form = { text, anyCase, anchor: text.slice(offset, offset + length), offset };
  compiled.set(text, form);
  return form;
}

// Whether the form stands at this place in the text.
function formAt(text: string, at: number, form: Form): boolean {
  const size = form.text.length;
  if (at < 0 || at + size > text.length) return false;
  for (let index = 0; index < size; index++) {
    const found = text[at + index]!, wanted = form.text[index]!;
    if (found !== wanted && !(form.anyCase.has(index) && found.toLowerCase() === wanted.toLowerCase())) return false;
  }
  return true;
}

// Registered forms by the first characters of their anchor, then by its length
// and the anchor itself. One pass over a text finds every form, however many
// are registered and however short they are. An exact index matches percent
// escapes only in the registered case.
const GRAM = 8;
type Entry = { form: Form; order: number };
type Place = { start: number; end: number; order: number; replacement: string };

class FormIndex {
  private readonly forms = new Map<string, string>();
  private readonly grams = new Map<number, Map<string, Map<number, Map<string, Entry[]>>>>();
  constructor(private readonly exact = false) {}

  get(text: string): string | undefined {
    return this.forms.get(text);
  }

  set(text: string, replacement: string): void {
    const known = this.forms.has(text);
    this.forms.set(text, replacement);
    if (known) return;
    const form = this.exact ? { text, anyCase: new Set<number>(), anchor: text, offset: 0 } : compileForm(text);
    const size = Math.min(GRAM, form.anchor.length), gram = form.anchor.slice(0, size);
    const grams = this.grams.get(size) ?? new Map<string, Map<number, Map<string, Entry[]>>>();
    const lengths = grams.get(gram) ?? new Map<number, Map<string, Entry[]>>();
    const anchors = lengths.get(form.anchor.length) ?? new Map<string, Entry[]>();
    const entries = anchors.get(form.anchor) ?? [];
    entries.push({ form, order: this.forms.size });
    this.grams.set(size, grams.set(gram, lengths.set(form.anchor.length, anchors.set(form.anchor, entries))));
  }

  // Every place a form stands, also where forms overlap.
  places(text: string): Place[] {
    const found: Place[] = [];
    for (const [size, grams] of this.grams) for (let at = 0; at + size <= text.length; at++) {
      const lengths = grams.get(text.slice(at, at + size));
      if (lengths) for (const [length, anchors] of lengths) for (const { form, order } of anchors.get(text.slice(at, at + length)) ?? []) {
        const start = at - form.offset;
        if (formAt(text, start, form)) found.push({ start, end: start + form.text.length, order, replacement: this.forms.get(form.text)! });
      }
    }
    return found;
  }
}

const placeHit = ({ start, end, replacement }: Place): Hit => hidden(start, end, replacement);

// The places 0.1.15 replaced: the longest form first, then in the order of
// registration, each only in text that no earlier one took. A taken place is
// at least as long as the next one, so one that overlaps it covers an end.
function longestFirst(text: string, places: Place[]): Hit[] {
  const taken = new Uint8Array(text.length), hits: Hit[] = [];
  for (const place of [...places].sort((a, b) => b.end - b.start - (a.end - a.start) || a.order - b.order || a.start - b.start)) {
    if (taken[place.start] || taken[place.end - 1]) continue;
    taken.fill(1, place.start, place.end);
    hits.push(placeHit(place));
  }
  return hits;
}

// Names a multi-value pattern such as X-ApiKeys: may carry before a placeholder.
const KNOWN_NAME = /^(?:accesskey|secretkey|token|(?:access|id|refresh|auth)_token|password|accountkey|sig)$/i;

// A text pattern leaves a value alone that is already hidden, from the
// vendor or by the registry, so the notice follows only new hidden values. A
// single value must be exactly a placeholder, optionally quoted. In a
// multi-value pattern every part must be a placeholder or a known name with
// one. Anything else is hidden as before.
const alreadyHidden = (value: string, parts: boolean): boolean => {
  const exact = (text: string): boolean => {
    const bare = text.length > 1 && (text[0] === "\"" || text[0] === "'") && text.at(-1) === text[0] ? text.slice(1, -1) : text;
    return bare === REDACTED || bare === VENDOR_MARK || ALL_MASKED.test(bare);
  };
  if (!parts) return exact(value);
  const pieces = value.split(/[\s;,]+/).filter(Boolean);
  return pieces.length > 0 && pieces.every((piece) => {
    const at = piece.indexOf("=");
    return exact(piece) || at > 0 && KNOWN_NAME.test(piece.slice(0, at)) && exact(piece.slice(at + 1));
  });
};

const ALL_MASKED = new RegExp(`^${MASK}+$`);

// What a text pattern matches after the name in its first group. In the rules
// of 0.1.15 (`main`) a value that is already hidden counts as well.
const findText = (pattern: RegExp, marker: string, main: boolean): Finder => (text, seen = text) => {
  const hits: Hit[] = [];
  for (const { 0: match, 1: prefix = "", index } of text.matchAll(pattern)) {
    const start = index + prefix.length, end = index + match.length;
    if (main || !alreadyHidden(seen.slice(start, end), /^X-ApiKeys/i.test(prefix))) hits.push(hidden(start, end, marker, Infinity));
  }
  return hits;
};

// Runs the finders in turn, as the released versions did. Each one sees what
// an earlier one hid as masked text.
function findInTurn(text: string, first: Hit[], finders: readonly Finder[]): { hits: Hit[]; masked: string } {
  const hits = [...first];
  let masked = maskHits(text, first);
  for (const find of finders) {
    const found = find(masked);
    for (const hit of found) hits.push(hit);
    masked = maskHits(masked, found);
  }
  return { hits, masked };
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

// Stands for a hidden vendor value until output is printed. It is new for
// each process, so vendor text cannot contain it and the notice follows only
// real hidden values.
const VENDOR_MARK = `\u{F8FF}${randomUUID()}\u{F8FF}`;

const MARK_ID = VENDOR_MARK.slice(1, -1);
// A piece this long cannot be vendor text by chance. A shorter piece counts
// only at the edge of a string, where a cut leaves it, and only with at least
// one character of the random part.
const MARK_PIECE = 4;

// Every vendor text cut goes through here. The cut never splits a hidden
// value, and a hidden value past the cut is still shown as hidden.
export function cut(value: string, limit: number): string {
  if (value.split(VENDOR_MARK).join(REDACTED).length <= limit) return value;
  let end = Math.min(limit, value.length);
  for (let pass = 0; pass < 2; pass++) for (const token of [VENDOR_MARK, REDACTED]) {
    const start = value.lastIndexOf(token, end - 1);
    if (start !== -1 && start + token.length > end) end = start + token.length;
  }
  const text = value.slice(0, end);
  return `${text}${!text.includes(VENDOR_MARK) && value.includes(VENDOR_MARK, end) ? VENDOR_MARK : ""}`;
}

// The preview every command prints for a long text.
export function shorten(value: string, limit: number): string | undefined {
  const length = value.split(VENDOR_MARK).join(REDACTED).length;
  return length <= limit ? undefined : `${cut(value, limit)}\n... (truncated, ${length} chars total)`;
}

// A piece of the mark that a cut elsewhere left behind is still a hidden
// value, so no part of the mark is ever printed.
function markPieces(text: string): { text: string; found: boolean } {
  let result = "", from = 0, found = false;
  for (let at = text.indexOf("\u{F8FF}"); at !== -1; at = text.indexOf("\u{F8FF}", at + 1)) {
    if (at < from) continue;
    let ahead = 0;
    while (ahead < MARK_ID.length && text[at + 1 + ahead] === MARK_ID[ahead]) ahead++;
    let behind = 0;
    while (behind < MARK_ID.length && at - 1 - behind >= from && text[at - 1 - behind] === MARK_ID[MARK_ID.length - 1 - behind]) behind++;
    const [start, end] = behind >= MARK_PIECE || behind > 0 && at === behind ? [at - behind, at + 1]
      : ahead >= MARK_PIECE || ahead > 0 && at + 1 + ahead === text.length ? [at, at + 1 + ahead] : [-1, -1];
    if (start === -1) continue;
    result += text.slice(from, start) + REDACTED;
    from = end;
    found = true;
  }
  return { text: result + text.slice(from), found };
}

// Only values long enough to be unambiguous are registered for text
// replacement. Shorter ones are redacted by field name alone. The rules of
// 0.1.15, which a hosted run keeps, register values of any length.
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
  // A hosted run without showSecrets prints everything as before: the earlier
  // rules and no notice.
  legacy = false;
  private readonly secrets = new FormIndex();
  // The forms 0.1.15 registered: its own credentials without the base64
  // forms, and secret values of any length. Read only in a legacy run.
  private readonly mainSecrets = new FormIndex(true);
  private readonly notificationStates = new Map<string, string>();

  // Keep secret-only changes visible to the pre-send check without exposing raw state.
  notificationState(id: string): string | undefined {
    return this.notificationStates.get(id);
  }

  // Webhook URLs, destination parameters and every secret-named field. The
  // caller's own input is always registered, and returned vendor values only
  // while secrets are hidden.
  notificationSecrets(value: unknown, inParams = false, register = true, mark = false): void {
    if (!value || typeof value !== "object") return;
    const record = value as Record<string, unknown>;
    if (record.config && typeof record.config === "object" && "destination_params" in record.config
      && typeof record.id === "string") {
      this.notificationStates.set(record.id, createHash("sha256").update(JSON.stringify(value)).digest("hex"));
    }
    const keepMain = (secret: string): void => { if (register) this.registerMain(secret); };
    const keep = (secret: string): void => {
      if (!register || secret.length < MIN_REGISTERED_SECRET) return;
      if (mark) this.register(secret, VENDOR_MARK);
      else this.add(secret);
    };
    for (const [key, child] of Object.entries(record)) {
      if (key === "destination_params" && child && typeof child === "object") {
        const params = child as Record<string, unknown>;
        if (typeof params.url === "string") {
          keepMain(params.url);
          keep(params.url);
          try {
            const url = new URL(params.url);
            for (const secret of [url.username, url.password, ...url.searchParams.values()]) {
              keepMain(secret);
              keep(secret);
            }
          } catch { /* Malformed webhook URLs are still registered in full. */ }
        }
      }
      if (typeof child === "string" && MAIN_SECRET_FIELD.test(key)) keepMain(child);
      if (typeof child === "string" && (this.legacy || inParams) && MAIN_SECRET_FIELD.test(key) || !this.legacy && (secretNamed(key, child) || PAYLOAD_FIELD.test(key) && (typeof child === "string" || typeof child === "number"))) keep(String(child));
      this.notificationSecrets(child, inParams || key === "destination_params", register, mark);
    }
  }

  // The caller's own credential-named input values, so an echo never shows them.
  callerSecrets(value: unknown): void {
    if (Array.isArray(value)) value.forEach((child) => this.callerSecrets(child));
    else if (value && typeof value === "object") for (const [key, child] of Object.entries(value)) {
      if (credentialNamed(key) && typeof child === "string" && child.length >= MIN_REGISTERED_SECRET) this.add(child);
      else this.callerSecrets(child);
    }
  }

  // The tool's own credential and the caller's own secrets.
  add(secret: string | undefined): void {
    this.registerMain(secret);
    this.register(secret, REDACTED);
  }

  private registerMain(secret: string | undefined): void {
    if (!secret || secret === REDACTED) return;
    for (const form of plainForms(secret)) this.mainSecrets.set(form, REDACTED);
  }

  // The caller's own secrets and the tool's credential win over a vendor
  // registration of the same text, so they never raise the notice.
  private register(secret: string | undefined, replacement: string): void {
    // A placeholder is no secret, and registering it would mark values that are already hidden.
    if (!secret || secret === REDACTED) return;
    for (const form of plainForms(secret)) {
      if (this.secrets.get(form) !== REDACTED) this.secrets.set(form, replacement);
    }
  }

  // Base64 and base64url forms of the tool's own credential, in each of the
  // three byte alignments, so they are found inside longer encoded text too,
  // also URL-encoded or JSON-escaped.
  // `main` says 0.1.15 registered it too.
  addCredential(secret: string | undefined, main = true): void {
    if (main) this.add(secret);
    else this.register(secret, REDACTED);
    if (!secret || secret.length < MIN_REGISTERED_SECRET) return;
    const bytes = Buffer.from(secret);
    for (const offset of [0, 1, 2]) {
      const core = Buffer.concat([Buffer.alloc(offset), bytes]).toString("base64")
        .slice(Math.ceil(offset * 8 / 6), Math.floor((offset + bytes.length) * 8 / 6));
      for (const form of [core, core.replaceAll("+", "-").replaceAll("/", "_"), encodeURIComponent(core), core.replaceAll("/", "\\/")]) {
        this.secrets.set(form, REDACTED);
      }
    }
  }

  text(value: string): string {
    return this.replace(value, this.registered(value));
  }

  private registered(value: string): Hit[] {
    const hits = this.secrets.places(value).map(placeHit);
    if (this.legacy) for (const place of this.mainSecrets.places(value)) hits.push(placeHit(place));
    return hits;
  }

  // A placeholder that already stands in the text stays whole when a short
  // secret matches a part of it.
  private replace(value: string, hits: Hit[]): string {
    if (hits.length === 0) return value;
    for (const [token, weight] of [[REDACTED, 0], [VENDOR_MARK, Infinity]] as const) {
      for (let at = value.indexOf(token); at !== -1; at = value.indexOf(token, at + token.length)) hits.push(hidden(at, at + token.length, token, weight));
    }
    return replaceHits(value, hits, ({ replacement }) => this.legacy ? REDACTED : replacement);
  }

  // Whether the text holds the tool's own credential or the caller's own secret.
  holdsOwn(value: string): boolean {
    return this.secrets.places(value).some(({ replacement }) => replacement === REDACTED);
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
  // recorded only when a real value was hidden. The tool's own or the
  // caller's secret stays the plain placeholder.
  hide(child: unknown, mark = true): string {
    return mark && !this.legacy && present(child) && !(typeof child === "string" && !child.includes(VENDOR_MARK) && this.text(child) === REDACTED) ? VENDOR_MARK : REDACTED;
  }

  // Service payloads carry unknown secrets as well as registered credentials.
  payload(value: unknown, options: VendorSecretOptions = {}): unknown {
    const hide = options.hide ?? !this.showSecrets, mark = options.mark ?? true;
    this.notificationSecrets(value, false, hide, mark);
    return this.vendorPayload(value, hide, mark);
  }

  private vendorPayload(value: unknown, hide: boolean, mark: boolean): unknown {
    if (typeof value === "string") return this.vendorText(value, hide, mark ? VENDOR_MARK : REDACTED);
    if (Array.isArray(value)) return value.map((child) => this.vendorPayload(child, hide, mark));
    // The added names hide only a value that is present, as the earlier names never needed to.
    // A hosted run without showSecrets hides every string 0.1.15 hid by its name.
    const secret = (key: string, child: unknown) => MAIN_PAYLOAD_FIELD.test(key) || present(child) && (this.legacy
      ? typeof child === "string" && MAIN_SECRET_FIELD.test(key) : PAYLOAD_FIELD.test(key) || secretNamed(key, child));
    if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, child]) => [this.text(key),
      hide && secret(key, child) ? this.hide(child, mark) : this.vendorPayload(child, hide, mark)]));
    return value;
  }

  // Every rule searches the original text and everything any of them finds is
  // hidden, so one rule can never take away text another one needs. The rules
  // also run in turn on masked text, as the released versions ran them: with
  // the forms registered today, and in a legacy run with those of 0.1.15.
  private vendorText(text: string, hide: boolean, marker: string): string {
    const patterns = !hide ? [] : (this.legacy ? MAIN_TEXT_SECRETS : TEXT_SECRETS).map((pattern) => findText(pattern, marker, this.legacy));
    const { hits, masked } = findInTurn(text, this.secrets.places(text).map(placeHit), [findPrivateKeys, findJwts, ...patterns]);
    const add = (found: Hit[]): void => { for (const hit of found) hits.push(hit); };
    for (const find of [findPrivateKeys, findJwts, findMainJwts, ...patterns]) add(find(text, masked).filter(({ start, end }) => !ALL_MASKED.test(masked.slice(start, end))));
    if (this.legacy) {
      const places = this.mainSecrets.places(text);
      add(places.map(placeHit));
      add(findInTurn(text, longestFirst(text, places), [findPrivateKeys, findMainJwts, ...patterns]).hits);
    }
    return this.replace(text, hits);
  }

  // Raw reads: the payload rules plus every credential-named field, and a
  // client ID paired with one. Off while showSecrets is on. `keyed` says the
  // value sits anywhere inside a scanner or linking object or list.
  credentialFields(value: unknown, keyed = false): unknown {
    if (this.showSecrets) return value;
    if (Array.isArray(value)) return value.map((child) => this.credentialFields(child, keyed));
    if (typeof value === "string") return KEY_MATERIAL.test(value) ? this.hide(value) : value;
    if (value && typeof value === "object") {
      const entries = Object.entries(value);
      const holdsValue = (child: unknown): boolean => child !== null && typeof child !== "boolean" && typeof child !== "number";
      if (this.legacy) {
        const paired = entries.some(([key, child]) => MAIN_CREDENTIAL_FIELD.test(key) && holdsValue(child));
        return Object.fromEntries(entries.map(([key, child]) => [key, (MAIN_CREDENTIAL_FIELD.test(key) || paired && CLIENT_ID_FIELD.test(key))
          && holdsValue(child) ? this.hide(child) : this.credentialFields(child)]));
      }
      const named = (key: string, child: unknown): boolean => credentialNamed(key) && child !== null
        && typeof child !== "boolean" && (typeof child !== "number" || SECRET_END.test(key));
      const paired = entries.some(([key, child]) => named(key, child));
      const inside = keyed || entries.some(([key]) => key !== "key" && KEY_CONTEXT.test(key));
      return Object.fromEntries(entries.map(([key, child]) => {
        const searched = CREDENTIALS_OBJECT.test(key) && child !== null && typeof child === "object" && !Array.isArray(child);
        const secret = !searched && named(key, child) && present(child) || key === "key" && inside && present(child)
          || paired && CLIENT_ID_FIELD.test(key) && holdsValue(child);
        return [key, secret ? this.hide(child) : this.credentialFields(child, keyed || KEY_CONTEXT.test(key))];
      }));
    }
    return value;
  }

  // Every printed or journaled value passes through here, which turns each
  // hidden vendor value into the placeholder and reports whether one is left.
  finish<T>(value: T): { value: T; hidden: boolean } {
    let hidden = false;
    const walk = (child: unknown): unknown => {
      if (typeof child === "string") {
        if (!child.includes("\u{F8FF}")) return child;
        const whole = child.split(VENDOR_MARK);
        const pieces = markPieces(whole.join(REDACTED));
        if (whole.length > 1 || pieces.found) hidden = true;
        return pieces.text;
      }
      if (Array.isArray(child)) return child.map(walk);
      if (child && typeof child === "object") return Object.fromEntries(Object.entries(child).map(([key, inner]) => [walk(key), walk(inner)]));
      return child;
    };
    return { value: walk(value) as T, hidden };
  }

  finishText(text: string): string {
    return this.finish(text).value;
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
