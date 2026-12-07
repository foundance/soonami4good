// Panel manifest v1: validation and helpers. Pure ES module with no dependencies, used by
//   - the browser app (Scientific_Vote_App.html loads panels/<panel_id>/manifest.json and validates it), and
//   - CI (panels/validate-manifests.mjs, panels/test/panel-manifest.test.mjs).
// Format and field meanings: panels/README.md. Editor schema: panels/panel-manifest.v1.schema.json (this
// module is the enforcing validator; it also checks rules a JSON Schema cannot express).

export const MANIFEST_VERSION = 1;

/** Protocol v1 constants shared by every panel. The claim prefix is compiled into the circuit. */
export const PROTOCOL_V1 = Object.freeze({
  claim_subject_prefix: "SV-AI-2026-CLAIM:",
  enroll_subject_prefix: "SV-AI-2026-ENROLL:",
});

/** Per-lane seat capacity of the depth-10 panel tree (leaf index coi_flag * 512 + seat_id). */
export const MAX_SEAT_ID = 511;

export const PANEL_STATUSES = Object.freeze(["demo", "draft", "frozen"]);
export const SEAT_LIST_STATUSES = Object.freeze(["demo", "provisional", "frozen"]);
export const SELECTION_STATUSES = Object.freeze(["placeholder", "provided"]);
export const LANE_KEYS = Object.freeze(["sci", "stk", "gen"]);
export const ROLE_NAMES = Object.freeze(["academic", "think_tank", "public"]);
export const WEIGHT_KEYS = Object.freeze(["none", "sl", "mod", "con", "str"]);
export const DISCLOSURE_MODES = Object.freeze(["named_ballots_only", "every_ballot"]);
export const SUBMISSION_MODES = Object.freeze(["download_bundle", "relayer", "direct"]);
/** Who pays a ballot's gas: the DAO vault ("sponsored", batched) or the voter ("self_paid"). */
export const GAS_MODES = Object.freeze(["sponsored", "self_paid"]);
export const VAULT_KINDS = Object.freeze(["safe"]);
export const BATCH_CADENCES = Object.freeze(["hourly", "daily", "weekly", "manual"]);

const TOP_LEVEL_KEYS = [
  "$schema", "manifest_version", "panel_id", "revision", "status", "title", "topic", "description", "intro",
  "election_epoch", "protocol", "config", "answer_format", "questions", "lanes", "seat_lists", "invited_roles",
  "selection", "enrolment", "policies", "gas_policy", "kyc_policy", "results",
];
const PANEL_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const QUESTION_ID_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const FIELD_RE = /^(0x[0-9a-fA-F]{1,64}|[0-9]{1,78})$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/;
const ORCID_RE = /^\d{4}-\d{4}-\d{4}-\d{3}[\dX]$/;
/** Fields that must never appear in a seat or selection entry: the manifest is public. */
const FORBIDDEN_ENTRY_FIELDS = ["email", "address", "mailbox", "id_commitment", "commitment", "voter_secret", "secret", "nullifier", "addr_hash"];

const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const isInt = (x) => Number.isInteger(x);
const isNonEmptyString = (x, max = 500) => typeof x === "string" && x.trim().length > 0 && x.length <= max;

function isUrlOrPath(x, { allowRelative = true } = {}) {
  if (typeof x !== "string" || x.length === 0 || x.length > 2048) return false;
  if (allowRelative && !/^[a-z][a-z0-9+.-]*:/i.test(x)) return !x.startsWith("//") && !x.includes("..");
  try {
    const u = new URL(x);
    if (u.protocol === "https:") return true;
    return u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1");
  } catch {
    return false;
  }
}

function checkHref(errors, where, ref, { required = false } = {}) {
  if (ref === null || ref === undefined) {
    if (required) errors.push(`${where} is required`);
    return;
  }
  if (!isObj(ref)) return errors.push(`${where} must be { href, sha256 } or null`);
  if (ref.href !== null && !isUrlOrPath(ref.href)) errors.push(`${where}.href must be a relative path or an https URL`);
  if (ref.sha256 !== null && !(typeof ref.sha256 === "string" && SHA256_RE.test(ref.sha256))) errors.push(`${where}.sha256 must be 64 lower-case hex or null`);
  if ((ref.href === null) !== (ref.sha256 === null)) errors.push(`${where} needs both href and sha256, or neither`);
  if (required && ref.href === null) errors.push(`${where}.href is required`);
}

function checkEntryPrivacy(errors, where, entry) {
  for (const k of Object.keys(entry)) {
    if (FORBIDDEN_ENTRY_FIELDS.includes(k.toLowerCase())) errors.push(`${where}.${k}: the manifest is public; mail addresses, commitments and secrets do not belong in it`);
  }
}

function checkIsoPair(errors, where, a, b) {
  if (a === null && b === null) return;
  if (a === null || b === null) return errors.push(`${where} needs both dates or neither`);
  if (!ISO_RE.test(a) || !ISO_RE.test(b)) return errors.push(`${where} dates must be ISO 8601 with a time zone`);
  if (!(Date.parse(a) < Date.parse(b))) errors.push(`${where} closes before it opens`);
}

/**
 * Validates a parsed manifest. Returns { errors: string[], warnings: string[] }. A manifest with errors must
 * not be used: the app refuses to render it and CI fails.
 */
export function validatePanelManifest(m) {
  const errors = [];
  const warnings = [];
  if (!isObj(m)) return { errors: ["manifest must be a JSON object"], warnings };
  for (const k of Object.keys(m)) if (!TOP_LEVEL_KEYS.includes(k)) errors.push(`unknown top-level field ${k}`);

  if (m.manifest_version !== MANIFEST_VERSION) errors.push(`manifest_version must be ${MANIFEST_VERSION}`);
  if (!PANEL_ID_RE.test(String(m.panel_id ?? ""))) errors.push("panel_id must match ^[a-z0-9][a-z0-9-]{0,63}$");
  if (!isInt(m.revision) || m.revision < 1) errors.push("revision must be an integer >= 1");
  if (!PANEL_STATUSES.includes(m.status)) errors.push(`status must be one of ${PANEL_STATUSES.join(", ")}`);
  for (const k of ["title", "topic"]) if (!isNonEmptyString(m[k], 200)) errors.push(`${k} must be a non-empty string`);
  for (const k of ["description", "intro"]) if (m[k] !== undefined && !isNonEmptyString(m[k], 1000)) errors.push(`${k} must be a non-empty string`);
  if (!isInt(m.election_epoch) || m.election_epoch < 1 || m.election_epoch > 999999999999) errors.push("election_epoch must be a positive integer");

  // Protocol constants (v1: the same for every panel).
  if (!isObj(m.protocol)) errors.push("protocol is required");
  else {
    if (m.protocol.version !== 1) errors.push("protocol.version must be 1");
    for (const [k, v] of Object.entries(PROTOCOL_V1)) {
      if (m.protocol[k] !== v) errors.push(`protocol.${k} must be "${v}" (v1 protocol constant; a different claim prefix needs a circuit change and a new trusted setup)`);
    }
  }

  // Deployment config placeholders.
  const c = m.config;
  if (!isObj(c)) errors.push("config is required");
  else {
    if (c.chain_id !== null && !(isInt(c.chain_id) && c.chain_id > 0)) errors.push("config.chain_id must be a positive integer or null");
    for (const k of ["registry_address", "verifier_address"]) if (c[k] !== null && !ADDRESS_RE.test(String(c[k]))) errors.push(`config.${k} must be a 0x address or null`);
    for (const k of ["panel_merkle_root", "dkim_key_set_root"]) if (c[k] !== null && !FIELD_RE.test(String(c[k]))) errors.push(`config.${k} must be a field element (0x hex or decimal) or null`);
    checkHref(errors, "config.dkim_key_hashes", c.dkim_key_hashes);
    checkHref(errors, "config.dkim_key_snapshot", c.dkim_key_snapshot);
    if (c.voting_closes_at !== null && !(typeof c.voting_closes_at === "string" && ISO_RE.test(c.voting_closes_at))) errors.push("config.voting_closes_at must be ISO 8601 or null");
    if (c.relay_url !== null && !(isUrlOrPath(c.relay_url, { allowRelative: false }))) errors.push("config.relay_url must be an https URL (http only for localhost) or null");
    if (c.mail_domain !== null) {
      if (!(typeof c.mail_domain === "string" && HOST_RE.test(c.mail_domain))) errors.push("config.mail_domain must be a lower-case host name or null");
      else if (/\.eth$/.test(c.mail_domain)) errors.push("config.mail_domain cannot be an ENS name (it cannot receive mail)");
    }
    const a = c.artifacts;
    if (!isObj(a)) errors.push("config.artifacts is required");
    else {
      const urls = ["wasm_url", "zkey_url", "vkey_url", "snarkjs_url"];
      for (const k of urls) if (a[k] !== null && !isUrlOrPath(a[k])) errors.push(`config.artifacts.${k} must be a relative path or an https URL, or null`);
      const set = urls.filter((k) => a[k] !== null);
      if (set.length !== 0 && set.length !== urls.length) errors.push("config.artifacts: set all of wasm_url, zkey_url, vkey_url and snarkjs_url, or none");
      if (!isObj(a.sha256)) errors.push("config.artifacts.sha256 is required");
      else for (const k of ["wasm", "zkey", "vkey", "snarkjs"]) {
        if (a.sha256[k] !== null && !(typeof a.sha256[k] === "string" && SHA256_RE.test(a.sha256[k]))) errors.push(`config.artifacts.sha256.${k} must be 64 lower-case hex or null`);
        if (set.length && a.sha256[k] === null) errors.push(`config.artifacts.sha256.${k} is required when artifacts are configured`);
      }
    }
  }

  // Answer format and questions.
  const af = m.answer_format;
  if (!isObj(af)) errors.push("answer_format is required");
  else {
    if (!(Array.isArray(af.position_scale) && af.position_scale[0] === 1 && af.position_scale[1] === 10 && af.position_scale.length === 2)) errors.push("answer_format.position_scale must be [1, 10] in v1");
    if (!(Array.isArray(af.weights) && af.weights.join() === WEIGHT_KEYS.join())) errors.push(`answer_format.weights must be ${JSON.stringify(WEIGHT_KEYS)} in v1`);
  }
  if (!Array.isArray(m.questions) || m.questions.length === 0) errors.push("questions must be a non-empty array");
  else {
    if (m.questions.length > 50) errors.push("at most 50 questions");
    const ids = new Set();
    m.questions.forEach((q, i) => {
      const where = `questions[${i}]`;
      if (!isObj(q)) return errors.push(`${where} must be an object`);
      for (const k of Object.keys(q)) if (!["id", "text", "note"].includes(k)) errors.push(`${where}: unknown field ${k}`);
      if (!QUESTION_ID_RE.test(String(q.id ?? ""))) errors.push(`${where}.id must match ^[a-z0-9][a-z0-9-]{0,31}$`);
      else if (ids.has(q.id)) errors.push(`${where}.id ${q.id} is duplicated`);
      ids.add(q.id);
      if (!isNonEmptyString(q.text, 500)) errors.push(`${where}.text must be a non-empty string (max 500 chars)`);
    });
  }

  // Lanes and seat lists.
  const laneByKey = new Map();
  if (!Array.isArray(m.lanes) || m.lanes.length === 0) errors.push("lanes must be a non-empty array");
  else {
    const coi = new Set();
    m.lanes.forEach((l, i) => {
      const where = `lanes[${i}]`;
      if (!isObj(l)) return errors.push(`${where} must be an object`);
      if (!LANE_KEYS.includes(l.key)) errors.push(`${where}.key must be one of ${LANE_KEYS.join(", ")}`);
      else if (laneByKey.has(l.key)) errors.push(`${where}.key ${l.key} is duplicated`);
      laneByKey.set(l.key, l);
      for (const k of ["title", "summary"]) if (!isNonEmptyString(l[k], 300)) errors.push(`${where}.${k} must be a non-empty string`);
      if (l.in_circuit === true) {
        if (l.coi_flag !== 0 && l.coi_flag !== 1) errors.push(`${where}.coi_flag must be 0 or 1 for a lane in the circuit`);
        else if (coi.has(l.coi_flag)) errors.push(`${where}: two lanes with coi_flag ${l.coi_flag}`);
        coi.add(l.coi_flag);
        if (typeof l.seat_list !== "string") errors.push(`${where}.seat_list must name an entry of seat_lists`);
      } else if (l.in_circuit === false) {
        if (l.coi_flag !== null) errors.push(`${where}.coi_flag must be null for a lane outside the circuit`);
        if (l.seat_list !== null) errors.push(`${where}.seat_list must be null for a lane outside the circuit`);
        if (l.status !== "demo") errors.push(`${where}.status must be "demo": the general public lane has no personhood design yet`);
      } else errors.push(`${where}.in_circuit must be true or false`);
    });
    if (!laneByKey.has("sci") || laneByKey.get("sci").coi_flag !== 0) errors.push('lane "sci" (coi_flag 0) is required');
    if (laneByKey.has("stk") && laneByKey.get("stk").coi_flag !== 1) errors.push('lane "stk" must have coi_flag 1');
  }
  if (!isObj(m.seat_lists)) errors.push("seat_lists is required");
  else {
    for (const [name, list] of Object.entries(m.seat_lists)) {
      const where = `seat_lists.${name}`;
      if (!isObj(list)) { errors.push(`${where} must be an object`); continue; }
      const lane = [...laneByKey.values()].find((l) => l.seat_list === name);
      if (!lane) errors.push(`${where} is not used by any lane`);
      else if (list.coi_flag !== lane.coi_flag) errors.push(`${where}.coi_flag must equal its lane's coi_flag`);
      if (!SEAT_LIST_STATUSES.includes(list.status)) errors.push(`${where}.status must be one of ${SEAT_LIST_STATUSES.join(", ")}`);
      if (list.status === "demo" && m.status === "frozen") errors.push(`${where}: a frozen panel cannot use a demo seat list`);
      if (!isNonEmptyString(list.source, 500)) errors.push(`${where}.source must say where the list comes from`);
      checkHref(errors, `${where}.audit_list`, list.audit_list, { required: list.status === "frozen" });
      if (!Array.isArray(list.entries)) { errors.push(`${where}.entries must be an array`); continue; }
      const seen = new Set();
      list.entries.forEach((e, i) => {
        const w = `${where}.entries[${i}]`;
        if (!isObj(e)) return errors.push(`${w} must be an object`);
        checkEntryPrivacy(errors, w, e);
        if (!isInt(e.seat_id) || e.seat_id < 1 || e.seat_id > MAX_SEAT_ID) {
          errors.push(`${w}.seat_id must be an integer in 1..${MAX_SEAT_ID} (lane capacity of the depth-10 panel tree; more needs a circuit change)`);
        } else if (seen.has(e.seat_id)) errors.push(`${w}.seat_id ${e.seat_id} is duplicated in ${name}`);
        seen.add(e.seat_id);
        if (!isNonEmptyString(e.display_name, 200)) errors.push(`${w}.display_name must be a non-empty string`);
        if (e.institution !== undefined && e.institution !== null && !isNonEmptyString(e.institution, 200)) errors.push(`${w}.institution must be a string or null`);
        if (e.mail_domain !== undefined && e.mail_domain !== null && !(typeof e.mail_domain === "string" && HOST_RE.test(e.mail_domain))) errors.push(`${w}.mail_domain must be a lower-case host name or null`);
        if (e.orcid !== undefined && e.orcid !== null && !ORCID_RE.test(String(e.orcid))) errors.push(`${w}.orcid must be an ORCID iD (0000-0000-0000-000X) or null`);
      });
    }
    for (const l of laneByKey.values()) if (l.in_circuit === true && typeof l.seat_list === "string" && !m.seat_lists[l.seat_list]) errors.push(`lane ${l.key}: seat list ${l.seat_list} is missing`);
  }

  // Invited roles and their permitted voting weight (enforced by the relay's pledge counter).
  if (!isObj(m.invited_roles)) errors.push("invited_roles is required");
  else {
    const names = Object.keys(m.invited_roles).sort();
    if (names.join() !== [...ROLE_NAMES].sort().join()) errors.push(`invited_roles must define exactly ${ROLE_NAMES.join(", ")}`);
    for (const [name, r] of Object.entries(m.invited_roles)) {
      if (!isObj(r)) { errors.push(`invited_roles.${name} must be an object`); continue; }
      if (!isInt(r.permitted_weight) || r.permitted_weight < 0 || r.permitted_weight > 100) errors.push(`invited_roles.${name}.permitted_weight must be an integer in 0..100`);
      if (!laneByKey.has(r.default_lane)) errors.push(`invited_roles.${name}.default_lane must name a lane`);
    }
  }

  // Simon's selection result slot.
  const s = m.selection;
  if (!isObj(s)) errors.push("selection is required (use status \"placeholder\" until the selection result is provided)");
  else {
    if (!SELECTION_STATUSES.includes(s.status)) errors.push(`selection.status must be one of ${SELECTION_STATUSES.join(", ")}`);
    if (s.algorithm !== "simon-selection") errors.push('selection.algorithm must be "simon-selection"');
    if (s.status === "placeholder") {
      for (const k of ["source", "version", "produced_at", "list_ref"]) if (s[k] !== null) errors.push(`selection.${k} must be null while the selection is a placeholder`);
      if (!Array.isArray(s.entries) || s.entries.length !== 0) errors.push("selection.entries must be [] while the selection is a placeholder");
    } else if (s.status === "provided") {
      if (!isNonEmptyString(s.source, 500)) errors.push("selection.source is required (repository or archive the result came from)");
      if (!isNonEmptyString(s.version, 100)) errors.push("selection.version is required (tag or commit of the selection code)");
      if (!(typeof s.produced_at === "string" && ISO_RE.test(s.produced_at))) errors.push("selection.produced_at must be ISO 8601");
      checkHref(errors, "selection.list_ref", s.list_ref);
      const entries = Array.isArray(s.entries) ? s.entries : null;
      if (entries === null) errors.push("selection.entries must be an array");
      if ((entries === null || entries.length === 0) && (s.list_ref === null || s.list_ref === undefined)) errors.push("a provided selection needs entries or a list_ref");
      const ranks = new Set();
      (entries || []).forEach((e, i) => {
        const w = `selection.entries[${i}]`;
        if (!isObj(e)) return errors.push(`${w} must be an object`);
        checkEntryPrivacy(errors, w, e);
        if (!isInt(e.rank) || e.rank < 1) errors.push(`${w}.rank must be an integer >= 1`);
        else if (ranks.has(e.rank)) errors.push(`${w}.rank ${e.rank} is duplicated`);
        ranks.add(e.rank);
        if (!isNonEmptyString(e.display_name, 200)) errors.push(`${w}.display_name must be a non-empty string`);
        if (e.lane_hint !== undefined && e.lane_hint !== null && !["sci", "stk"].includes(e.lane_hint)) errors.push(`${w}.lane_hint must be "sci", "stk" or null`);
        if (e.orcid !== undefined && e.orcid !== null && !ORCID_RE.test(String(e.orcid))) errors.push(`${w}.orcid must be an ORCID iD or null`);
      });
    }
  }

  // Enrolment window (owner decision) and evidence channel.
  if (!isObj(m.enrolment) || !isObj(m.enrolment.window)) errors.push("enrolment.window is required (use null dates until the owner sets them)");
  else {
    checkIsoPair(errors, "enrolment.window", m.enrolment.window.opens_at ?? null, m.enrolment.window.closes_at ?? null);
    if (m.enrolment.window.opens_at === null && m.status === "frozen") errors.push("a frozen panel needs its enrolment window recorded");
  }

  // Policies.
  const p = m.policies;
  if (!isObj(p)) errors.push("policies is required");
  else {
    if (!isObj(p.stakeholder_disclosure) || !DISCLOSURE_MODES.includes(p.stakeholder_disclosure.mode)) errors.push(`policies.stakeholder_disclosure.mode must be one of ${DISCLOSURE_MODES.join(", ")}`);
    if (!isObj(p.submission) || !SUBMISSION_MODES.includes(p.submission.mode)) errors.push(`policies.submission.mode must be one of ${SUBMISSION_MODES.join(", ")}`);
    else {
      if (p.submission.relayer_url !== null && !isUrlOrPath(p.submission.relayer_url, { allowRelative: false })) errors.push("policies.submission.relayer_url must be an https URL or null");
      if (p.submission.mode === "relayer" && p.submission.relayer_url === null) errors.push('policies.submission.mode "relayer" needs relayer_url (the cast queue that takes sponsored ballots)');
      if (p.submission.mode === "download_bundle" && m.status !== "demo") warnings.push('policies.submission.mode "download_bundle": sealed ballots are only downloaded, never submitted');
      const d = p.submission.delay;
      if (!isObj(d) || !(d.min_hours === null || (isInt(d.min_hours) && d.min_hours >= 0)) || !(d.max_hours === null || (isInt(d.max_hours) && d.max_hours >= 0)) || typeof d.batch !== "boolean") {
        errors.push("policies.submission.delay must be { min_hours: int|null, max_hours: int|null, batch: boolean }");
      } else if (d.min_hours !== null && d.max_hours !== null && d.min_hours > d.max_hours) errors.push("policies.submission.delay.min_hours exceeds max_hours");
    }
  }

  // Gas policy: who pays a ballot's gas, and the DAO vault that pays sponsored ballots in batches.
  const g = m.gas_policy;
  if (!isObj(g)) errors.push("gas_policy is required (who pays the gas of each invited role, and the DAO vault)");
  else {
    if (!isObj(g.roles) || Object.keys(g.roles).sort().join() !== [...ROLE_NAMES].sort().join()) errors.push(`gas_policy.roles must define exactly ${ROLE_NAMES.join(", ")}`);
    else {
      for (const [role, r] of Object.entries(g.roles)) {
        if (!isObj(r) || !GAS_MODES.includes(r.mode)) errors.push(`gas_policy.roles.${role}.mode must be one of ${GAS_MODES.join(", ")}`);
      }
      if (isObj(g.roles.public) && g.roles.public.mode !== "self_paid") errors.push("gas_policy.roles.public.mode must be self_paid: the public always pays its own gas in v1");
      if (isObj(g.roles.academic) && g.roles.academic.mode !== "sponsored") errors.push("gas_policy.roles.academic.mode must be sponsored: invited academics are gasless in v1 (no pay-yourself option)");
    }
    const v = g.vault;
    if (!isObj(v)) errors.push("gas_policy.vault is required (use null address and chain_id until the vault exists)");
    else {
      if (!VAULT_KINDS.includes(v.kind)) errors.push(`gas_policy.vault.kind must be one of ${VAULT_KINDS.join(", ")}`);
      if (v.address !== null && !ADDRESS_RE.test(String(v.address))) errors.push("gas_policy.vault.address must be a 0x address or null");
      if (v.chain_id !== null && !(isInt(v.chain_id) && v.chain_id > 0)) errors.push("gas_policy.vault.chain_id must be a positive integer or null");
      if (isObj(c) && c.chain_id !== null && v.chain_id !== null && c.chain_id !== v.chain_id) errors.push("gas_policy.vault.chain_id must equal config.chain_id");
      if (!BATCH_CADENCES.includes(v.batch_cadence)) errors.push(`gas_policy.vault.batch_cadence must be one of ${BATCH_CADENCES.join(", ")}`);
    }
    const sponsoredRoles = isObj(g.roles) ? Object.entries(g.roles).filter(([, r]) => isObj(r) && r.mode === "sponsored").map(([k]) => k) : [];
    if (isObj(p) && isObj(p.submission)) {
      if (p.submission.mode === "direct" && sponsoredRoles.length) errors.push(`policies.submission.mode "direct" leaves no way to sponsor ${sponsoredRoles.join(", ")}: use "relayer"`);
      if (m.status === "frozen" && sponsoredRoles.length) {
        if (p.submission.mode !== "relayer") errors.push('a frozen panel with sponsored roles needs policies.submission.mode "relayer"');
        if (isObj(v) && (v.address === null || v.chain_id === null)) errors.push("a frozen panel with sponsored roles needs gas_policy.vault.address and chain_id");
      }
    }
  }

  // KYC placement only: not in v1.
  if (!isObj(m.kyc_policy)) errors.push("kyc_policy is required ({ required: false, provider: null } in v1)");
  else {
    if (m.kyc_policy.required !== false) errors.push("kyc_policy.required must be false: no KYC provider is implemented in v1");
    if (m.kyc_policy.provider !== null) errors.push("kyc_policy.provider must be null in v1");
  }

  if (!isObj(m.results)) errors.push("results is required");
  else {
    if (m.results.reveal_at !== null && !(typeof m.results.reveal_at === "string" && ISO_RE.test(m.results.reveal_at))) errors.push("results.reveal_at must be ISO 8601 or null");
    if (typeof m.results.sample_data !== "boolean") errors.push("results.sample_data must be a boolean");
  }

  if (m.status === "frozen") {
    for (const k of ["chain_id", "registry_address", "verifier_address", "panel_merkle_root", "dkim_key_set_root", "relay_url", "mail_domain"]) {
      if (isObj(c) && c[k] === null) errors.push(`a frozen panel needs config.${k}`);
    }
  } else if (m.status === "demo") {
    warnings.push("demo manifest: seat lists and config are placeholders, not a real panel");
  }
  return { errors, warnings };
}

/** Lane definitions with their seat entries, sorted by seat id. Assumes a validated manifest. */
export function lanesWithSeats(m) {
  return m.lanes.map((l) => ({
    ...l,
    seats: l.seat_list ? [...m.seat_lists[l.seat_list].entries].sort((a, b) => a.seat_id - b.seat_id) : [],
    seat_list_status: l.seat_list ? m.seat_lists[l.seat_list].status : null,
  }));
}

/** True when every prover artifact URL is configured (otherwise the app runs the labelled demo prover). */
export function proverArtifactsConfigured(m) {
  const a = m.config.artifacts;
  return Boolean(a.wasm_url && a.zkey_url && a.vkey_url && a.snarkjs_url);
}

/**
 * Who pays the gas of a member's ballot: "sponsored" (the DAO vault, in batches) or "self_paid". The relay
 * membership's `gas` is "self_paid" when the coordinator switched that invitation (think tanks only in v1),
 * otherwise "role_default", which means the manifest's gas_policy.roles decides. The public always pays.
 */
export function gasModeFor(m, role, invitationGas = "role_default") {
  if (role === "public") return "self_paid";
  if (role === "think_tank" && invitationGas === "self_paid") return "self_paid";
  const mode = m.gas_policy && m.gas_policy.roles && m.gas_policy.roles[role] && m.gas_policy.roles[role].mode;
  return GAS_MODES.includes(mode) ? mode : "self_paid";
}

/** Path of a panel's manifest relative to the app, for ?panel=<panel_id>. Throws on a malformed id. */
export function manifestPath(panelId) {
  if (!PANEL_ID_RE.test(String(panelId))) throw new Error("invalid panel id");
  return `panels/${panelId}/manifest.json`;
}
