import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { AxiError, exitCodeForError, runAxiCli } from "axi-sdk-js";
import { encode } from "@toon-format/toon";
import { rawFields, rawLimit, rawOperation, rawPathParams, rawQuery,
  rawRoute, runApiGet, type LeafResult as ApiLeafResult } from "./api-get.js";
import { apiWriteRequest, isApiWriteLeaf, runApiWrite, type ApiWriteLeaf } from "./api-write.js";
import { runAuditEventList, type LeafResult as AuditEventLeafResult } from "./audit-events.js";
import { auditFlagShapes, runAuditList, type LeafResult as AuditLeafResult } from "./audits.js";
import { healthEventFlags, healthEventRelease, healthShowFlags, runHealthEventList, runHealthList,
  runHealthShow, type LeafResult as HealthLeafResult } from "./health.js";
import { runAssignmentSet } from "./assignment-set.js";
import { runAssignmentResolve } from "./assignment-resolve.js";
import { ASSIGNMENT_LIST_FIELDS, assignmentQuery, listFields as assignmentListFields, listLimit as assignmentListLimit,
  outcomeId, OUTCOME_LIST_FIELDS, runAssignmentList, runOutcomeList, runOutcomeShow, runUserList, runUserShow,
  RUX_USER_LIST_FIELDS, userId, USER_LIST_FIELDS, userQuery,
  type LeafResult as AssignmentLeafResult } from "./assignments.js";
import { GROUP_LIST_FIELDS, groupQuery, runGroupList, runGroupMemberList, runGroupShow,
  MEMBER_LIST_FIELDS, memberQuery, RULE_LIST_FIELDS, ruleQuery, runRuleList, runRuleShow,
  RUX_MEMBER_LIST_FIELDS, groupId, ruleId, listFields as groupListFields, listLimit as groupListLimit,
  type LeafResult as GroupLeafResult } from "./groups.js";
import { DESCRIPTION, help, parseInvocation } from "./catalogue.js";
import { detectionEventFlags, runDetectionEventList, type LeafResult as DetectionEventLeafResult } from "./detection-events.js";
import { entityScoringFlags, runEntityScoringList, type LeafResult as EntityScoringLeafResult } from "./entity-scoring.js";
import { listFields, listLimit, listQuery, runDetectionHome, runDetectionList, runDetectionShow, showFields, showId, type LeafResult } from "./detections.js";
import { doctorTargets, runDoctor } from "./doctor.js";
import { installHooksWithoutCodexConfig, userHookTargets } from "./hook-install.js";
import { stableHookTarget } from "./hook-target.js";
import { lockdownKind, runLockdownList, type LeafResult as LockdownLeafResult } from "./lockdown.js";
import { entityKind, listFields as entityListFields, listLimit as entityListLimit, listQuery as entityListQuery,
  runAccountList, runAccountShow, runEntityList, runEntityShow, runHostList, runHostShow,
  showId as entityShowId } from "./entities.js";
import { NOTE_KINDS, noteOwnerId, runNoteList, runTagList, type NoteKind } from "./notes.js";
import { runNoteAdd } from "./note-add.js";
import { runNoteBulk } from "./note-bulk.js";
import { runEntityClose } from "./entity-close.js";
import { noteEntryId, runNoteDelete, runNoteEdit } from "./note-edit.js";
import { configPath, envProfile, loadConfig, profileAccess, selectProfile, writePosture } from "./profiles.js";
import { SKILL_HINT_LINE, needsSkillHint } from "./skill-hint.js";
import { authStatus } from "./auth.js";
import { SecretRedactor, SHOW_SECRETS_HINT } from "./redact.js";
import { createSession, nodeTransport, type RawTransport } from "./session.js";
import { runTagBulk, type BulkTagAction } from "./tags-bulk.js";
import { runTagSet } from "./tags.js";
import { runDetectionState } from "./detection-state.js";
import { runDetectionTriage } from "./detection-triage.js";
import { runHostKeyAsset } from "./host-key-asset.js";
import { runGroupMemberWrite, runGroupWrite } from "./group-write.js";
import { runAssignmentOutcomeWrite } from "./assignment-outcome-write.js";
import { runTriageRuleWrite } from "./triage-rule-write.js";
import { proxyId, runProxyRead, runProxyWrite } from "./proxies.js";
import { runExportSettingSet, runInternalNetworkRead, runInternalNetworkSet } from "./settings.js";
import { runNotificationRead, runNotificationWrite } from "./notifications.js";
import { threatFeedId, runThreatFeedRead, runThreatFeedWrite } from "./threat-feeds.js";
import { runMatchRead, runMatchWrite, type MatchAction } from "./match.js";
import { createMutationCoordinator, readOnlyForced, refuseReadOnlyPassthrough } from "./writes.js";

const ASSIGNMENT_FIELDS = {
  "assignment list": ASSIGNMENT_LIST_FIELDS,
  "assignment outcome list": OUTCOME_LIST_FIELDS,
  "user list": USER_LIST_FIELDS,
} as const;

// Before profile selection, the user list accepts either generation's
// identity key; the runner validates fields against the selected
// generation, so QUX rejects RUX-only names and RUX rejects usernames.
const USER_LIST_PREFLIGHT_FIELDS = [...new Set([...USER_LIST_FIELDS, ...RUX_USER_LIST_FIELDS])];

// Module scope: the shell handler runs inside runAxiCli before main's body
// reaches any later declaration, so leaf field tables must not live there.
const GROUP_FIELDS = {
  "group list": GROUP_LIST_FIELDS,
  "group member list": MEMBER_LIST_FIELDS,
  "triage rule list": RULE_LIST_FIELDS,
} as const;

export async function main(argv = process.argv.slice(2), transport: RawTransport = nodeTransport()): Promise<void> {
  // Only the no-argument home view carries the skill-install hint; the
  // shell fallback below renders the same state without it.
  const bareHome = argv.length === 0;
  let invocation: ReturnType<typeof parseInvocation>;
  const redactor = new SecretRedactor();
  redactor.addCredential(process.env.VECTRA_AXI_TOKEN);
  redactor.addCredential(process.env.VECTRA_AXI_CLIENT_SECRET);
  const stdout = {
    write: (chunk: string) => process.stdout.write(redactor.finishText(redactor.text(chunk))),
    on: process.stdout.on.bind(process.stdout),
  };
  await runAxiCli({
    description: DESCRIPTION,
    // Route all input through the catalogue before SDK shortcuts or handlers.
    initialize: () => redactor.boundary(() => { invocation = parseInvocation(argv); }),
    argv: argv.length === 0 ? [] : ["shell"],
    topLevelHelp: "",
    stdout,
    formatError: (error) => ({
      output: `${encode(withNotice(redactor.value({
        error: error instanceof Error ? error.message : String(error),
        code: error instanceof AxiError ? error.code : "UNKNOWN",
        ...redactor.responseDiagnostics.forError(error),
        ...(redactor.acceptedMutationDiagnostics.length ? { warnings: redactor.acceptedMutationDiagnostics } : {}),
        help: error instanceof AxiError ? error.suggestions : [],
      }) as Record<string, unknown>))}\n`,
      exitCode: error instanceof AxiError ? exitCodeForError(error) : 1,
    }),
    home: () => guarded(async () => state()),
    commands: {
      // Leaf validation throws before any profile or transport work, so
      // unknown flags and invalid combinations never reach credentials.
      shell: () => guarded(async (): Promise<Record<string, unknown>> => {
        if (invocation.help) return help(invocation.home ? undefined : invocation.leaf);
        readOnlyForced();
        if (invocation.leaf === "config path") return { config: configPath(invocation.flags.get("config") as string | undefined) };
        if (invocation.leaf === "auth status" || invocation.leaf === "profile list") {
          const loaded = loadConfig(invocation.flags.get("config") as string | undefined, redactor, invocation.leaf === "auth status");
          if (invocation.leaf === "profile list") return { count: Object.keys(loaded.config.profiles).length,
            profiles: Object.entries(loaded.config.profiles).map(([name, p]) => ({ name, origin: p.origin, auth: p.auth })) };
          const status = authStatus(selectProfile(loaded.config, invocation.flags.get("profile") as string | undefined), redactor);
          if (status.status === "unavailable") process.exitCode = 1;
          return status;
        }
        if (invocation.leaf === "setup hooks") {
          return runSetupHooks();
        }
        if (invocation.leaf === "doctor") {
          return runDoctorLeaf(invocation.flags);
        }
        if (invocation.leaf === "detection list" || invocation.leaf === "detection show") {
          return runDetection(invocation.leaf, invocation.flags);
        }
        if (invocation.leaf === "detection event list") {
          return runDetectionEvents(invocation.flags);
        }
        if (invocation.leaf === "entity scoring list") {
          return runEntityScoring(invocation.flags);
        }
        if (invocation.leaf === "host list" || invocation.leaf === "host show"
          || invocation.leaf === "account list" || invocation.leaf === "account show"
          || invocation.leaf === "entity list" || invocation.leaf === "entity show") {
          return runEntity(invocation.leaf, invocation.flags);
        }
        if (invocation.leaf === "detection note list" || invocation.leaf === "detection tag list"
          || invocation.leaf === "host note list" || invocation.leaf === "host tag list"
          || invocation.leaf === "account note list" || invocation.leaf === "account tag list") {
          return runNotes(invocation.leaf, invocation.flags);
        }
        if (invocation.leaf === "detection tag set" || invocation.leaf === "host tag set"
          || invocation.leaf === "account tag set") {
          return runTagSets(invocation.leaf, invocation.flags);
        }
        if (invocation.leaf === "detection tag bulk-set" || invocation.leaf === "detection tag bulk-delete"
          || invocation.leaf === "host tag bulk-set" || invocation.leaf === "host tag bulk-delete"
          || invocation.leaf === "account tag bulk-set" || invocation.leaf === "account tag bulk-delete") {
          return runTagBulks(invocation.leaf, invocation.flags);
        }
        if (invocation.leaf === "detection note bulk-add" || invocation.leaf === "host note bulk-add"
          || invocation.leaf === "account note bulk-add") {
          const kind = invocation.leaf.split(" ")[0] as NoteKind;
          return runWrite(invocation.flags, (session, coordinator) => runNoteBulk(session, coordinator, invocation.flags, kind));
        }
        if (invocation.leaf === "detection note add" || invocation.leaf === "host note add"
          || invocation.leaf === "account note add") {
          return runNoteAdds(invocation.leaf, invocation.flags);
        }
        if (invocation.leaf === "detection note edit" || invocation.leaf === "host note edit"
          || invocation.leaf === "account note edit"
          || invocation.leaf === "detection note delete" || invocation.leaf === "host note delete"
          || invocation.leaf === "account note delete") {
          return runNoteEdits(invocation.leaf, invocation.flags);
        }
        if (invocation.leaf === "assignment list" || invocation.leaf === "assignment outcome list"
          || invocation.leaf === "assignment outcome show"
          || invocation.leaf === "user list" || invocation.leaf === "user show") {
          return runAssignment(invocation.leaf, invocation.flags);
        }
        if (invocation.leaf === "detection triage set" || invocation.leaf === "detection triage clear") {
          const action = invocation.leaf === "detection triage set" ? "set" : "clear";
          return runWrite(invocation.flags, (session, coordinator) => runDetectionTriage(session, coordinator, invocation.flags, action));
        }
        if (invocation.leaf === "detection close" || invocation.leaf === "detection open" || invocation.leaf === "detection fixed set") {
          const action = invocation.leaf === "detection fixed set" ? "fixed set" : invocation.leaf === "detection close" ? "close" : "open";
          return runWrite(invocation.flags, (session, coordinator) => runDetectionState(session, coordinator, invocation.flags, action));
        }
        if (invocation.leaf === "triage rule create" || invocation.leaf === "triage rule edit" || invocation.leaf === "triage rule delete") {
          const action = invocation.leaf === "triage rule create" ? "create" : invocation.leaf === "triage rule edit" ? "edit" : "delete";
          return runWrite(invocation.flags, (session, coordinator) => runTriageRuleWrite(session, coordinator, invocation.flags, action));
        }
        if (invocation.leaf === "threat-feed list" || invocation.leaf === "threat-feed show") {
          if (invocation.leaf === "threat-feed show") threatFeedId(invocation.flags);
          const loaded = loadConfig(invocation.flags.get("config") as string | undefined, redactor);
          const selected = selectProfile(loaded.config, invocation.flags.get("profile") as string | undefined);
          const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
          const result = await runThreatFeedRead(session, invocation.flags, invocation.leaf === "threat-feed list" ? "list" : "show");
          if (result.failed) process.exitCode = 1;
          return result.output;
        }
        if (["threat-feed create", "threat-feed edit", "threat-feed delete", "threat-feed file set", "threat-feed file delete"].includes(invocation.leaf)) {
          const action = invocation.leaf.slice("threat-feed ".length).replace(" ", ".") as "create" | "edit" | "delete" | "file.set" | "file.delete";
          return runWrite(invocation.flags, (session, coordinator) => runThreatFeedWrite(session, coordinator, invocation.flags, action));
        }
        if (["match enablement show", "match ruleset show", "match assignment list"].includes(invocation.leaf)) {
          const loaded = loadConfig(invocation.flags.get("config") as string | undefined, redactor);
          const selected = selectProfile(loaded.config, invocation.flags.get("profile") as string | undefined);
          const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
          return (await runMatchRead(session, invocation.flags, invocation.leaf.split(" ")[1] as "enablement" | "ruleset" | "assignment")).output;
        }
        if (["match enablement set", "match ruleset upload", "match ruleset delete", "match assignment set", "match assignment delete"].includes(invocation.leaf)) {
          const action = invocation.leaf.slice("match ".length).replace(" ", ".") as MatchAction;
          return runWrite(invocation.flags, (session, coordinator) => runMatchWrite(session, coordinator, invocation.flags, action));
        }
        if (invocation.leaf === "setting internal-network show") {
          const loaded = loadConfig(invocation.flags.get("config") as string | undefined, redactor);
          const selected = selectProfile(loaded.config, invocation.flags.get("profile") as string | undefined);
          const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
          return (await runInternalNetworkRead(session)).output;
        }
        if (invocation.leaf === "setting internal-network set") {
          return runWrite(invocation.flags, (session, coordinator) => runInternalNetworkSet(session, coordinator, invocation.flags));
        }
        if (invocation.leaf === "setting syslog set" || invocation.leaf === "setting kafka set") {
          const kind = invocation.leaf === "setting syslog set" ? "syslog" : "kafka";
          return runWrite(invocation.flags, (session, coordinator) => runExportSettingSet(session, coordinator, invocation.flags, kind));
        }
        if (invocation.leaf === "notification destination list" || invocation.leaf === "notification destination show") {
          const loaded = loadConfig(invocation.flags.get("config") as string | undefined, redactor);
          const selected = selectProfile(loaded.config, invocation.flags.get("profile") as string | undefined);
          const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
          return (await runNotificationRead(session, invocation.flags, invocation.leaf.endsWith("list") ? "list" : "show")).output;
        }
        if (["notification destination create", "notification destination edit", "notification destination delete"].includes(invocation.leaf)) {
          const action = invocation.leaf.split(" ")[2] as "create" | "edit" | "delete";
          return runWrite(invocation.flags, (session, coordinator) => runNotificationWrite(session, coordinator, invocation.flags, action, redactor));
        }
        if (invocation.leaf === "proxy list" || invocation.leaf === "proxy show") {
          if (invocation.leaf === "proxy show") proxyId(invocation.flags);
          const loaded = loadConfig(invocation.flags.get("config") as string | undefined, redactor);
          const selected = selectProfile(loaded.config, invocation.flags.get("profile") as string | undefined);
          const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
          const result = await runProxyRead(session, invocation.flags, invocation.leaf === "proxy list" ? "list" : "show");
          if (result.failed) process.exitCode = 1;
          return result.output;
        }
        if (invocation.leaf === "proxy create" || invocation.leaf === "proxy edit" || invocation.leaf === "proxy delete") {
          const action = invocation.leaf === "proxy create" ? "create" : invocation.leaf === "proxy edit" ? "edit" : "delete";
          return runWrite(invocation.flags, (session, coordinator) => runProxyWrite(session, coordinator, invocation.flags, action));
        }
        if (invocation.leaf === "assignment outcome create" || invocation.leaf === "assignment outcome edit"
          || invocation.leaf === "assignment outcome delete") {
          const action = invocation.leaf === "assignment outcome create" ? "create" : invocation.leaf === "assignment outcome edit" ? "edit" : "delete";
          return runWrite(invocation.flags, (session, coordinator) => runAssignmentOutcomeWrite(session, coordinator, invocation.flags, action));
        }
        if (invocation.leaf === "group create" || invocation.leaf === "group edit" || invocation.leaf === "group delete") {
          const action = invocation.leaf.split(" ")[1] as "create" | "edit" | "delete";
          return runWrite(invocation.flags, (session, coordinator) => runGroupWrite(session, coordinator, invocation.flags, action));
        }
        if (invocation.leaf === "group member add" || invocation.leaf === "group member remove" || invocation.leaf === "group member set") {
          const action = invocation.leaf.split(" ")[2] as "add" | "remove" | "set";
          return runWrite(invocation.flags, (session, coordinator) => runGroupMemberWrite(session, coordinator, invocation.flags, action));
        }
        if (invocation.leaf === "host key-asset set") {
          return runWrite(invocation.flags, (session, coordinator) => runHostKeyAsset(session, coordinator, invocation.flags));
        }
        if (invocation.leaf === "host close" || invocation.leaf === "account close") {
          const kind = invocation.leaf === "host close" ? "host" : "account";
          return runWrite(invocation.flags, (session, coordinator) => runEntityClose(session, coordinator, invocation.flags, kind));
        }
        if (invocation.leaf === "assignment set") {
          return runAssignmentSets(invocation.flags);
        }
        if (invocation.leaf === "assignment resolve") {
          return runWrite(invocation.flags, (session, coordinator) => runAssignmentResolve(session, coordinator, invocation.flags));
        }
        if (invocation.leaf === "audit list") {
          return runAudit(invocation.flags);
        }
        if (invocation.leaf === "lockdown list") {
          return runLockdown(invocation.flags);
        }
        if (invocation.leaf === "api get") {
          return runRaw(invocation.flags);
        }
        if (isApiWriteLeaf(invocation.leaf)) {
          return runRawWrite(invocation.leaf, invocation.flags);
        }
        if (invocation.leaf === "group list" || invocation.leaf === "group show"
          || invocation.leaf === "group member list"
          || invocation.leaf === "triage rule list" || invocation.leaf === "triage rule show") {
          return runGroups(invocation.leaf, invocation.flags);
        }
        if (invocation.leaf === "health list" || invocation.leaf === "health show"
          || invocation.leaf === "health event list") {
          return runHealth(invocation.leaf, invocation.flags);
        }
        return state();
      }),
    },
  });

  // One showSecrets notice, only when the output holds a hidden vendor value.
  function withNotice<T extends object>(output: T): T {
    const { value, hidden } = redactor.finish(output);
    if (!hidden || redactor.legacy) return value;
    const help = (value as { help?: unknown }).help;
    return Object.assign(value, { help: [...(Array.isArray(help) ? help : []), SHOW_SECRETS_HINT] });
  }

  // Await async failures before applying the synchronous redactor boundary,
  // so the SDK only receives scrubbed errors.
  async function guarded<T>(work: () => Promise<T>): Promise<T> {
    try {
      const result = await work();
      // Collection failures retain rows and return an error code instead of throwing.
      return result && typeof result === "object"
        ? withNotice(Object.assign(result, redactor.value({
          ...redactor.responseDiagnostics.forError(result),
          ...(redactor.acceptedMutationDiagnostics.length ? { warnings: redactor.acceptedMutationDiagnostics } : {}),
        }))) : result;
    } catch (error) {
      return redactor.boundary((): T => { throw error; });
    }
  }

  // One dispatch for every note/tag leaf: validate the owner ID, select the
  // profile, build the session on the injected transport, and return the
  // shaped single-response output.
  type NotesLeaf = "detection note list" | "detection tag list"
    | "host note list" | "host tag list" | "account note list" | "account tag list";
  async function runNotes(leaf: NotesLeaf, flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    const kind = leaf.split(" ")[0] as NoteKind;
    if (!(NOTE_KINDS as readonly string[]).includes(kind)) {
      throw new Error(`Unknown note/tag leaf: ${leaf}`);
    }
    noteOwnerId(flags, leaf, kind);
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor);
    const selected = selectProfile(loaded.config, flags.get("profile") as string | undefined);
    const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
    const result: LeafResult = leaf.endsWith("note list")
      ? await runNoteList(session, flags, kind)
      : await runTagList(session, flags, kind);
    if (result.failed) process.exitCode = 1;
    return result.output;
  }
  async function runWrite(
    flags: ReadonlyMap<string, string | boolean>,
    runner: (session: ReturnType<typeof createSession>, coordinator: ReturnType<typeof createMutationCoordinator>) => Promise<LeafResult>,
  ): Promise<Record<string, unknown>> {
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor);
    const selected = selectProfile(loaded.config, flags.get("profile") as string | undefined);
    const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
    const coordinator = createMutationCoordinator({ profile: selected, configPath: loaded.path, redactor, transport });
    const result = await runner(session, coordinator);
    if (result.failed) process.exitCode = 1;
    return result.output;
  }
  // One dispatch for every tag replace leaf: validate the owner ID, select
  // the profile, build the session and a WRITE-00 coordinator on the
  // injected transport, and run the desired-state replace through the full
  // gate pipeline. Reads stay on the session; the PATCH travels only with
  // a coordinator authorization after the gates pass.
  type TagSetLeaf = "detection tag set" | "host tag set" | "account tag set";
  async function runTagSets(leaf: TagSetLeaf, flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    const kind = leaf.split(" ")[0] as NoteKind;
    if (!(NOTE_KINDS as readonly string[]).includes(kind)) {
      throw new Error(`Unknown tag set leaf: ${leaf}`);
    }
    noteOwnerId(flags, leaf, kind);
    return runWrite(flags, (session, coordinator) => runTagSet(session, coordinator, flags, kind));
  }
  // One dispatch for every bulk tag leaf: select the profile, build the
  // session and a WRITE-00 coordinator on the injected transport, and run
  // the per-target fan-out through the full gate pipeline. Reads stay on
  // the session; each PATCH travels only with a coordinator authorization
  // after the whole-run gates pass. Targets come from --ids/--ids-file
  // only; RUX profiles are refused because no tag write route is evidenced.
  type TagBulkLeaf = "detection tag bulk-set" | "detection tag bulk-delete"
    | "host tag bulk-set" | "host tag bulk-delete"
    | "account tag bulk-set" | "account tag bulk-delete";
  async function runTagBulks(leaf: TagBulkLeaf, flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    const [kind, , action] = leaf.split(" ") as [NoteKind, string, BulkTagAction];
    if (!(NOTE_KINDS as readonly string[]).includes(kind)) {
      throw new Error(`Unknown bulk tag leaf: ${leaf}`);
    }
    return runWrite(flags, (session, coordinator) => runTagBulk(session, coordinator, flags, kind, action));
  }
  // One dispatch for every note append leaf: validate the owner ID, select
  // the profile, build the session and a WRITE-00 coordinator on the
  // injected transport, and run the action-shaped append through the full
  // gate pipeline. Reads stay on the session; the POST travels only with
  // a coordinator authorization after the gates pass.
  type NoteAddLeaf = "detection note add" | "host note add" | "account note add";
  async function runNoteAdds(leaf: NoteAddLeaf, flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    const kind = leaf.split(" ")[0] as NoteKind;
    if (!(NOTE_KINDS as readonly string[]).includes(kind)) {
      throw new Error(`Unknown note add leaf: ${leaf}`);
    }
    noteOwnerId(flags, leaf, kind);
    return runWrite(flags, (session, coordinator) => runNoteAdd(session, coordinator, flags, kind));
  }
  // One dispatch for every note edit/delete leaf: validate the owner and
  // note IDs, select the profile, build the session and a WRITE-00
  // coordinator on the injected transport, and run the desired-state edit
  // or delete through the full gate pipeline. Reads stay on the session;
  // the PATCH or DELETE travels only with a coordinator authorization
  // after the gates pass.
  type NoteEditLeaf = "detection note edit" | "host note edit" | "account note edit"
    | "detection note delete" | "host note delete" | "account note delete";
  async function runNoteEdits(leaf: NoteEditLeaf, flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    const kind = leaf.split(" ")[0] as NoteKind;
    if (!(NOTE_KINDS as readonly string[]).includes(kind)) {
      throw new Error(`Unknown note edit leaf: ${leaf}`);
    }
    noteOwnerId(flags, leaf, kind);
    noteEntryId(flags, leaf);
    return runWrite(flags, (session, coordinator) => leaf.endsWith("note edit")
      ? runNoteEdit(session, coordinator, flags, kind)
      : runNoteDelete(session, coordinator, flags, kind));
  }
  // One dispatch for every host/account/entity leaf: validate the kind and
  // flags, select the profile, build the session on the injected transport,
  // and report partial reads with their rows and a nonzero exit status.
  type EntityLeaf = "host list" | "host show" | "account list" | "account show" | "entity list" | "entity show";
  async function runEntity(leaf: EntityLeaf, flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    const facade = leaf.startsWith("entity ");
    if (facade) entityKind(flags);
    if (leaf.endsWith(" list")) {
      entityListQuery(flags, facade);
      entityListLimit(flags);
      // Before profile selection, accept either generation's field names.
      entityListFields(flags, facade, null);
    } else {
      entityShowId(flags, leaf);
    }
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor);
    const selected = selectProfile(loaded.config, flags.get("profile") as string | undefined);
    const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
    const result: LeafResult = leaf === "host list" ? await runHostList(session, flags)
      : leaf === "account list" ? await runAccountList(session, flags)
      : leaf === "entity list" ? await runEntityList(session, flags)
      : leaf === "host show" ? await runHostShow(session, flags)
      : leaf === "account show" ? await runAccountShow(session, flags)
      : await runEntityShow(session, flags);
    if (result.failed) process.exitCode = 1;
    return result.output;
  }
  // One dispatch for every detection leaf: validate flags, select the
  // profile, build the session on the injected transport, and report
  // partial reads with their rows and a nonzero exit status.
  async function runDetection(
    leaf: "detection list" | "detection show", flags: ReadonlyMap<string, string | boolean>,
  ): Promise<Record<string, unknown>> {
    if (leaf === "detection list") {
      listQuery(flags);
      listLimit(flags);
      listFields(flags);
    } else {
      showId(flags);
      showFields(flags);
    }
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor);
    const selected = selectProfile(loaded.config, flags.get("profile") as string | undefined);
    const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
    const result: LeafResult = leaf === "detection list"
      ? await runDetectionList(session, flags)
      : await runDetectionShow(session, flags);
    if (result.failed) process.exitCode = 1;
    return result.output;
  }
  // One dispatch for the RUX detection event leaf: validate the flags,
  // select the profile, build the session on the injected transport, and
  // return the shaped single-batch output. A repeated checkpoint fails
  // with its rows retained and a nonzero exit status, never a loop.
  async function runDetectionEvents(flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    detectionEventFlags(flags);
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor);
    const selected = selectProfile(loaded.config, flags.get("profile") as string | undefined);
    const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
    const result: DetectionEventLeafResult = await runDetectionEventList(session, flags);
    if (result.failed) process.exitCode = 1;
    return result.output;
  }
  // One dispatch for the RUX entity scoring leaf: validate the flags,
  // select the profile, build the session on the injected transport, and
  // return the shaped single-batch output. A repeated checkpoint fails
  // with its rows retained and a nonzero exit status, never a loop.
  async function runEntityScoring(flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    entityScoringFlags(flags);
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor);
    const selected = selectProfile(loaded.config, flags.get("profile") as string | undefined);
    const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
    const result: EntityScoringLeafResult = await runEntityScoringList(session, flags);
    if (result.failed) process.exitCode = 1;
    return result.output;
  }
  // One dispatch for every assignment/outcome/user leaf: validate the
  // flags, select the profile, build the session on the injected transport,
  // and report partial reads with their rows and a nonzero exit status.
  // The leaves handled here are read-only; assignment set/resolve use separate write dispatch.
  type AssignmentLeaf = "assignment list" | "assignment outcome list" | "assignment outcome show"
    | "user list" | "user show";
  async function runAssignment(leaf: AssignmentLeaf, flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    if (leaf === "assignment list") {
      assignmentQuery(flags);
      assignmentListLimit(flags);
      assignmentListFields(flags, ASSIGNMENT_FIELDS[leaf]);
    } else if (leaf === "assignment outcome list" || leaf === "user list") {
      if (leaf === "user list") userQuery(flags);
      assignmentListLimit(flags);
      // Before profile selection, accept either generation's user field
      // names; the runner validates fields against the selected generation.
      assignmentListFields(flags, leaf === "user list" ? USER_LIST_PREFLIGHT_FIELDS : ASSIGNMENT_FIELDS[leaf]);
    } else if (leaf === "assignment outcome show") {
      outcomeId(flags);
    } else {
      userId(flags);
    }
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor);
    const selected = selectProfile(loaded.config, flags.get("profile") as string | undefined);
    const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
    const result: AssignmentLeafResult = leaf === "assignment list" ? await runAssignmentList(session, flags)
      : leaf === "assignment outcome list" ? await runOutcomeList(session, flags)
      : leaf === "assignment outcome show" ? await runOutcomeShow(session, flags)
      : leaf === "user list" ? await runUserList(session, flags)
      : await runUserShow(session, flags);
    if (result.failed) process.exitCode = 1;
    return result.output;
  }
  // One dispatch for the assignment set leaf: select the profile, build
  // the session and a WRITE-00 coordinator on the injected transport, and
  // run the desired-state set through the full gate pipeline. Assignment
  // and user reads stay on the session; the POST, PUT or DELETE travels
  // only with a coordinator authorization after the gates pass. Resolving
  // stays a separate operation with no leaf here.
  async function runAssignmentSets(flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    return runWrite(flags, (session, coordinator) => runAssignmentSet(session, coordinator, flags));
  }
  // One dispatch for every health leaf: validate the flags, select the
  // profile, build the session on the injected transport, and return the
  // shaped output. Snapshots validate the check selector and report cached
  // versus fresh from the request; RUX-only connector/EDR selectors validate
  // their filter flags here and the runner refuses them on QUX with
  // generation guidance. The QUX event feed enforces its 9.4 release
  // gate and follows returned checkpoints. On a cloud profile the same
  // leaves run against the v3.4 routes with integer checkpoints normalized
  // to their decimal form. Denial propagates from the
  // session, never as an empty healthy result. No health mutation exists.
  type HealthLeaf = "health list" | "health show" | "health event list";
  async function runHealth(leaf: HealthLeaf, flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    if (leaf === "health show") {
      healthShowFlags(flags);
    } else if (leaf === "health event list") {
      healthEventFlags(flags);
    }
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor);
    const selected = selectProfile(loaded.config, flags.get("profile") as string | undefined);
    if (leaf === "health event list") healthEventRelease(selected);
    const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
    const result: HealthLeafResult = leaf === "health list" ? await runHealthList(session, flags)
      : leaf === "health show" ? await runHealthShow(session, flags)
      : await runHealthEventList(session, flags);
    if (result.failed) process.exitCode = 1;
    return result.output;
  }
  // One dispatch for the audit leaf: validate flag shapes, select the
  // profile, build the session on the injected transport, and return the
  // shaped output. On QUX the runner reads one bounded date window:
  // oversized or malformed windows throw instead of claiming completion.
  // On RUX the same leaf reads one audit checkpoint batch per call: --from
  // starts at a returned checkpoint, --start-date/--end-date expand to
  // whole-day timestamp bounds, and --limit caps the window with an opaque
  // --cursor for the remainder. A repeated checkpoint fails with its rows
  // retained and a nonzero exit status, never a loop. Denial propagates
  // from the session on either generation.
  async function runAudit(flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    auditFlagShapes(flags);
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor);
    const selected = selectProfile(loaded.config, flags.get("profile") as string | undefined);
    const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
    const result: AuditLeafResult | AuditEventLeafResult = selected.kind === "rux"
      ? await runAuditEventList(session, flags)
      : await runAuditList(session, flags);
    if (result.failed) process.exitCode = 1;
    return result.output;
  }
  // One dispatch for the raw read leaf: validate the operation and its
  // path/query/field policy before any configuration work, select the
  // profile, build the session on the injected transport, and return the
  // shaped output. Generation mismatches surface from the session before
  // any credential is attached; partial collection reads keep their rows
  // with a nonzero exit status.
  async function runRaw(flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    if (!rawRoute(flags)) {
      const record = rawOperation(flags);
      rawPathParams(record, flags);
      rawQuery(record, flags);
      rawFields(record, flags);
      rawLimit(record, flags);
    }
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor);
    const selected = selectProfile(loaded.config, flags.get("profile") as string | undefined);
    const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
    const result: ApiLeafResult = await runApiGet(session, flags);
    if (result.failed) process.exitCode = 1;
    return result.output;
  }
  async function runRawWrite(leaf: ApiWriteLeaf, flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    const request = apiWriteRequest(leaf, flags);
    refuseReadOnlyPassthrough(request.method);
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor);
    const selected = selectProfile(loaded.config, flags.get("profile") as string | undefined);
    refuseReadOnlyPassthrough(request.method, selected);
    return runApiWrite({ request, profile: selected, configPath: loaded.path, redactor, transport });
  }
  // One dispatch for the lockdown leaf: validate the status kind, select
  // the profile, build the session on the injected transport, and return
  // the shaped single-response output. On a cloud profile the kind selects
  // the v3.4 type selector, including the RUX-only traffic value; QUX keeps
  // its separate host/account status routes. Status only: no execution leaf
  // exists, and denial propagates from the session as an error.
  async function runLockdown(flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    lockdownKind(flags);
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor);
    const selected = selectProfile(loaded.config, flags.get("profile") as string | undefined);
    const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
    const result: LockdownLeafResult = await runLockdownList(session, flags);
    if (result.failed) process.exitCode = 1;
    return result.output;
  }
  // One dispatch for every group/member/rule leaf: validate the flags,
  // select the profile, build the session on the injected transport, and
  // report partial reads with their rows and a nonzero exit status.
  // These group and rule leaves are read-only; membership writes use runWrite.
  type GroupsLeaf = "group list" | "group show" | "group member list"
    | "triage rule list" | "triage rule show";
  async function runGroups(leaf: GroupsLeaf, flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    if (leaf === "group list") {
      groupQuery(flags);
      groupListLimit(flags);
      groupListFields(flags, GROUP_FIELDS[leaf]);
    } else if (leaf === "group member list") {
      groupId(flags, leaf);
      memberQuery(flags);
      groupListLimit(flags);
      // Before profile selection, accept either generation's member field
      // names; the runner validates fields against the selected generation.
      groupListFields(flags, [...new Set([...MEMBER_LIST_FIELDS, ...RUX_MEMBER_LIST_FIELDS])]);
    } else if (leaf === "triage rule list") {
      ruleQuery(flags);
      groupListLimit(flags);
      groupListFields(flags, GROUP_FIELDS[leaf]);
    } else if (leaf === "group show") {
      groupId(flags, leaf);
    } else {
      ruleId(flags);
    }
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor);
    const selected = selectProfile(loaded.config, flags.get("profile") as string | undefined);
    const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
    const result: GroupLeafResult = leaf === "group list" ? await runGroupList(session, flags)
      : leaf === "group show" ? await runGroupShow(session, flags)
      : leaf === "group member list" ? await runGroupMemberList(session, flags)
      : leaf === "triage rule list" ? await runRuleList(session, flags)
      : await runRuleShow(session, flags);
    if (result.failed) process.exitCode = 1;
    return result.output;
  }
  // One dispatch for the hook installer: resolve the sibling hook entry
  // point installed next to this binary and register it as the SessionStart
  // command for Claude Code, Codex and OpenCode through the SDK. No config,
  // profile, transport or network is involved; the hook itself prints the
  // local-only summary from src/hook.ts. Install failures throw loudly;
  // hook failures never do.
  function runSetupHooks(): Record<string, unknown> {
    const hookPath = join(dirname(process.argv[1] ?? ""), "vectra-axi-hook.js");
    if (!existsSync(hookPath)) {
      throw new AxiError("Cannot locate the vectra-axi-hook entry point", "HOOK_INSTALL_FAILED", [
        "Reinstall @knowttl/vectra-axi so bin/vectra-axi-hook.js sits next to the main entry point",
        "Run vectra-axi setup hooks again after reinstalling",
      ]);
    }
    const failures = installHooksWithoutCodexConfig(userHookTargets(), {
      marker: "vectra-axi-hook",
      execPath: stableHookTarget(hookPath),
      binaryNames: ["vectra-axi-hook"],
      distEntrypoints: ["bin/vectra-axi-hook.js"],
    }, undefined, true);
    if (failures.length > 0) {
      throw new AxiError("Failed to install vectra-axi agent hooks", "HOOK_INSTALL_FAILED", failures);
    }
    return {
      hooks: { status: "installed", integrations: "Claude Code, Codex, OpenCode" },
      help: ["Restart your agent session to receive vectra-axi ambient context"],
    };
  }
  // One dispatch for the doctor leaf: load the configuration, resolve the
  // explicit profile or every configured profile, and report the bounded
  // per-profile reads with a nonzero exit status when any profile fails.
  // Configuration errors throw before any HTTP; doctor --help stays offline.
  async function runDoctorLeaf(flags: ReadonlyMap<string, string | boolean>): Promise<Record<string, unknown>> {
    const loaded = loadConfig(flags.get("config") as string | undefined, redactor, true);
    const names = doctorTargets(loaded.config, flags.get("profile") as string | undefined);
    const result = await runDoctor({ loaded, names, redactor, transport, profileFlag: flags.get("profile") as string | undefined });
    if (result.failed) process.exitCode = 1;
    return result.output;
  }
  async function state(): Promise<Record<string, unknown>> {
    readOnlyForced();
    const loaded = loadConfig(invocation.flags.get("config") as string | undefined, redactor);
    const count = Object.keys(loaded.config.profiles).length;
    const selected = count || invocation.flags.has("profile") || process.env.VECTRA_AXI_PROFILE || envProfile()
      ? selectProfile(loaded.config, invocation.flags.get("profile") as string | undefined) : undefined;
    const identity = {
      ...(invocation.home ? {} : { command: `vectra-axi ${invocation.leaf}` }),
      state: selected ? "configured" : "unconfigured",
      profiles: count,
      ...(selected ? { profile: {
        name: selected.name, source: selected.source, kind: selected.kind, origin: selected.origin,
        apiVersion: selected.apiVersion, ...("applianceRelease" in selected && selected.applianceRelease
          ? { applianceRelease: selected.applianceRelease } : {}),
        auth: selected.auth, tls: selected.caBundle ? "verified with private CA" : "verified with system CAs",
        writes: writePosture(profileAccess(selected)), rawWrites: profileAccess(selected).rawWrites ? "allowed" : "disabled",
        secrets: profileAccess(selected).showSecrets ? "shown" : "hidden",
      } } : {}),
    };
    if (invocation.leaf === "home") {
      const help = ["Run vectra-axi --help for the command inventory",
        ...(bareHome && needsSkillHint(process.env) ? [SKILL_HINT_LINE] : [])];
      if (!selected) return { ...identity, help: ["Run vectra-axi setup for configuration and opt-in hooks", ...help] };
      const session = createSession({ profile: selected, configPath: loaded.path, redactor, transport });
      const result = await runDetectionHome(session, {
        config: existsSync(loaded.path) ? loaded.path : undefined,
        envProfile: selected.source === "env-profile",
      });
      if (result.failed) process.exitCode = 1;
      return { ...identity, live: result.output, help };
    }
    return { ...identity, setup: {
        config: loaded.path,
        guidance: "Hand-edit profiles in this user config or select --config <path>; secrets use token or clientSecret SecretRefs",
        example: { version: 1, defaultProfile: "lab", profiles: { lab: { kind: "qux", origin: "https://fixture.invalid", apiVersion: "2.5", auth: "token", token: { env: "VECTRA_AXI_TOKEN" } } } },
        integration: "Run vectra-axi setup hooks to install agent session hooks; setup itself writes nothing",
      },
      help: ["Run vectra-axi setup --help", "Run vectra-axi --help",
        ...(bareHome && needsSkillHint(process.env) ? [SKILL_HINT_LINE] : [])],
    };
  }
}
