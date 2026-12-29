# HE-002, HE-002B, HE-002C, HE-002S, HE-003A, HE-003B, HE-003C, HE-003D, HE-003A2, HE-004A, HE-003A3 and HE-004B1: model-defined and R10-defined behaviour

HE-002 implements the I05 v3 contract (harness-onion `a2eab93`, copied under `host-enforcement/contracts/`) from its
READMEs, schemas, tables and vectors (owner decision B (a)). Where the READMEs are silent, the pinned reference model
`scripts/i05_gate_channel_v3.py` (sha256 `2c7985b539c0ce8eb79eaabfa1f1ab7d43bdca7515defc590a76ecb1697ca959`) and the
validator `scripts/validate_admission_channel_v3.py` (sha256
`7bd762d3069ad6add891063c5b5cd16c75534adb88b1afa245f050b5856dc247`) were read as specification and never copied: the
two crates `i05-protocol` and `effect-gate` share no code or comment text with them (checked with an 8-word span search,
HE-002 PR review round 1, R1-1; the one shared span R10 had, a two-line hashing helper in `tools/gate.py` that HE-001
merged, was outside these crates, as `contracts/PROVENANCE.md` states, and HE-002C's rename of its parameter removed
it). Each such point is listed below with its file and lines at `a2eab93` ("model" and "validator" below), followed by
the behaviour R10 defines itself. The vectors decide every disagreement; all I05 v3 vectors pass.

HE-002B adds the I07 v3 PolicyGate (`effect-gate`: `policy`, `policy_gate`) the same way, from the I07 v1-v3 READMEs,
the I07 v3 schema, `policy-kinds.json` and vectors, with the pinned I07 v3 model `scripts/i07_policy_write_v3.py` (sha256
`6cc7ea0d3df0c7f2966184bb6d322189de3b49b5b02dfe2429911121973afe08`, "I07 model" below) read as specification where the
READMEs are silent and never copied; its points are N1-N19 and its R10-defined behaviour R13-R18 below. All I07 v3
vectors pass (79 kind, 7 render, 22 outcome checks and 62 transcripts on both frame paths).

HE-002C adds the durable stores (`effect-gate`: `frame`, `store`, `file_store`; the new crate `gate-sys`). The pinned
models keep their journal and marker in memory and define no byte format, so nothing in HE-002C is model-defined: its
rules are the R10-defined R19-R30 and the disclosures in the HE-002C section, each with the owner decision
that settled it (HE-002C design revision 4, §18).

HE-002S adds the EFFECT_GATE process seal (`effect-gate`: `seal`; `gate-sys`: `seal.rs` and `Dir::file_ro`). No pinned
model defines a seal, so nothing in it is model-defined: its sequence, accepted start states and checks are R10's, from
HE-002S design revision 4 with §18 and the owner decisions quoted in the HE-002S section at the end, which also records
the Rust 1.99.0 and musl 1.2.5 re-check (owner decision Q-HE2S-3 (a)).

HE-003A adds the effect gate's channel substrate (`effect-gate`: `substrate`, `peers`, `linux_os`; `gate-sys`:
`channel.rs`, `peer_wire.rs`, `Dir::sub`) and two R10-defined events (`Event::AnswerLate`, `PolicyEvent::WAnswerLate`).
No pinned model defines sockets, peer custody, the expiry clock or the answer bound, so nothing in HE-003A is
model-defined: its rules are R31-R42 in the HE-003A section at the end, from HE-003A design revision 3 with its §16
build amendment and the owner decisions quoted there. No existing event's answer changes.

HE-003B adds the effect gate's I04 server (the new crate `gate-tls`; `effect-gate`: `net`, `linux_net`,
`Event::Disconnect`, `Port::failure`, `LoopExit::Port`; `gate-sys`: `tcp.rs`, `inet.rs`) and vendors the TLS stack. No
pinned model defines TLS, HTTP framing or sockets, so nothing in HE-003B is model-defined: its rules are R43-R58 in the
HE-003B section at the end, from HE-003B's design (revision 3 with its build amendments §17-§20) and the owner decisions
quoted there. No existing event's answer changes.

HE-003C adds the effect gate's upstream apiserver client (`gate-tls`: `upstream`, `tls_client`, `http1`'s client side,
`exchange::write_response`; `effect-gate`: `net::ConnectNet`, `linux_net::LinuxConnector`, `GateView::forwarded_write`,
R16's loopback parse; `gate-sys`: `connect_tcp`, `connect_result`). No pinned model defines sockets, TLS or HTTP
framing, so nothing in HE-003C is model-defined: its rules are R59-R68 in the HE-003C section at the end and the R16
rewording below, from HE-003C design revision 2.1 and the owner decisions quoted there. No existing event's answer
changes.

HE-003D adds the effect gate binary (`planeon-gate`'s `main`; `effect-gate`: `gate_config`, `status`,
`FileStores::open_bound`; `gate-tls`: `signed_config`, `credentials`; `i05-protocol`: the embedded policy-kind table)
and the host-path solution for the vendored crates. No pinned model defines a binary, a configuration file, exit
statuses or a store binding, so nothing in HE-003D is model-defined: its rules are R69-R78 in the HE-003D section at
the end, with the R65 and R67 rewording below and the amendment of R19-R30 (Q-HE3D-13 (b)), from HE-003D design
revision 2.2 and the owner decisions quoted there. No existing event's answer changes.

HE-003A2 re-vendors the EFFECT_GATE seccomp programs from allowlists v4 (harness-onion MET-ENFORCE-029,
`contracts/seccomp-v4/`, which the seal now embeds) and adds the gate's writer executable check (`gate-sys`:
`Dir::read_link`, `ProcDir::exe`; `effect-gate`: `peers::writer_exe_buffer_len` and `writer_exe_matches`,
`Os::writer_exe_ok`, the required `LinuxOs` argument, configuration format v2's `enrolledWriter`). No pinned model defines
the executable read or the configuration, so nothing in HE-003A2 is model-defined: its rules are R79-R85 in the HE-003A2
section at the end, with the R36, R37, R38, R40, R69, R70, R72 and R77 amendments, from HE-003A2 design revision 2.1 and
the owner decisions quoted there. No event, answer, record, vector, schema, journal format or `FatalReason` changes.

HE-004A adds the policy observer's substrate: the OBSERVER process seal and the observer binary (the crate
`planeon-observer`, now a library, `seal` and `status`, and a binary), the vendored OBSERVER seccomp programs and the
gate rules for a second linked binary. No pinned model defines a seal or a binary, so nothing in HE-004A is
model-defined: its rules are R86-R90 in the HE-004A section at the end, from HE-004A design revision 2.1 and the owner
decisions quoted there; it records the open item OBSERVER-WRAPPER-INVENTORY. The effect gate's crates, binary and
behaviour do not change.

HE-004B1 adds the policy observer's data logic (the crate `planeon-observer`'s modules `inputs`, `rbac`, `snapshot`,
`operational`, `admission` and `contracts`): the observer's list inputs and their completeness, the effective-RBAC
producer with the R1-7 refusal (I06-3), the I06 RBAC snapshot check, the observer-checked operational rules OR02, OR05
and OR06, and ADM-4's directory hash, comparison and pre-ACTIVE record. The snapshot check and the directory hash follow
the pinned I06 v1/v2 and admission v3 models where the contracts are silent (points P1-P10); the inputs, the producer,
the OR predicates and the record are R10-defined. Its rules are R98-R105 in the HE-004B1 section at the end, from
HE-004B design revision 2.2 and the owner decisions quoted there. Nothing in `main` calls the new logic, so no binary's
behaviour changes; the effect gate's crates and binary do not change.

Correspondence (HE-002 PR review round 1, R1-2): `i05-protocol` has no counterpart in the model, which relies on CPython's
`json`, `jsonschema`, `base64` and `hashlib`. `effect-gate`'s `Gate` does follow the model's `Gate` class in its
decomposition into operations (BIND, ARM, ACTION_OUTCOME, CLOSE, GENERATION_STATUS, A1, the upstream, expiry, drain and
restart handlers, and the helpers for recording, denying and urgent closes) and in the order of the checks inside each
operation, because M17-M31 make refusal order, journal tuples and the restart rebuild normative and the vectors pin
them. The Rust types and data structures (typed events, requests, outcomes and journal records, the split of A1 into
admission and consumption) and the R10-defined paths (R1-R12) are R10's own. Owner decision Q-HE2-R1 (a), 2026-10-13
(via the lane monitor), verbatim: "Disclose and accept": MODEL_DEFINED.md and the packet text state that
effect-gate's Gate follows the pinned model's operation decomposition and per-operation order (normative under
M17-M31); the Rust stays independently written with no shared comment or code text once R1-1 is fixed.

The same holds for the PolicyGate (HE-002B). It follows the I07 model's decomposition into the four operations, the
writer, upstream and restart handlers, the maintenance settle, the abort and the session end, and the order of the checks
inside each, because the I07 v3 vectors make the `check_write` order, the WRITE_BEGIN and WRITE_OBJECT refusal orders,
the abort-before-end rule and the settle after every event normative. It differs from the model in three ways. It
**composes** rather than inherits: `PolicyGate` owns a `Gate` and reaches the journal, fence, drain, deny, urgent-close
and state steps through crate-private methods, so the I05 public API and `Config` are unchanged (the additive public
changes are the `Invalidation::WriterPeerDeviation` variant and the I07 `Record` variants). It replaces the model's
overridden rebuild with a **restart floor**: the I07 rebuild is a function of the journal alone (N10), and the base
restart takes `restart_with(Some(HELD))` when it finds an ambiguous write, while the public GATE_RESTART passes `None`.
And it has **its own output type**, `PolicyOutput`, so the I05 `Output` stays as it is (the I07 TIMEOUT answer has no
`aborted` member, unlike I05's). Owner decision Q-HE2B-1 (a), 2026-10-13 (via the lane monitor), verbatim:
"Disclosure covers it": PolicyGate follows the pinned I07 v3 model's operation decomposition and per-operation order, is
written independently in Rust with no shared comment or code text (the span check runs before the PR), and
MODEL_DEFINED.md gets an I07 section with every model-defined point and its model line.

## Wire codec and canonical form (`i05-protocol`: `json`, `frame`, `base64`)

| # | Behaviour | Source |
|---|---|---|
| M1 | The canonical encoding is Python `json.dumps(sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)` then UTF-8: keys in code-point order (not RFC 8785's UTF-16 order), `\" \\ \b \f \n \r \t` and other C0 characters as lowercase `\u00xx`, DEL and non-ASCII raw, integers in decimal, floats as Python `repr` (shortest round-trip digits, an exact tie between two shortest candidates to the even digit, fixed notation for exponents -4 to 15 with at least one fractional digit, otherwise `d[.ddd]e±XX`); a lone surrogate or a non-finite float has no encoding | model :58-59 |
| M2 | Digests are `"sha256:" + lowercase hex`; the all-zero previous digest is `"sha256:"` followed by 64 zeros | model :50, :62-67 |
| M3 | `decode_frame` order: not a byte string F07; more than 16384 bytes F02; UTF-8 over the whole datagram, then parse, then encode, any failure F06 except a refused constant (`NaN`, `Infinity`, `-Infinity`, F03 at its token) and a duplicate key (F05, found when its object closes), the first error in document order winning; then byte equality with the canonical encoding (F06); then `check_frame` | model :119-128, :174-194 |
| M4 | The parser accepts what CPython 3.12 `json.loads` accepts: whitespace (space, tab, LF, CR) around tokens, `-0` as the integer 0, at most 4300 integer digits (more is a decode error, F06), floats correctly rounded (`1e400` is infinite), raw control characters refused inside strings, escaped surrogate pairs joined and lone surrogates kept, a byte-order mark refused | model :180 (`json.loads`), :184-189 |
| M5 | `check_frame` order and codes: depth above 16 (a scalar is 0, an empty container 1) F01; any float F03; any string or member name with a character below U+0020 or DEL F04; the closed schema F00; canonical length above 16384 F02 | model :131-171 |
| M6 | A RecursionError from the decoder maps to F01; with CPython 3.12 no frame within 16 KiB reaches it, so R10's iterative parser has no such path (R6) | model :182-183, I05 v2 README P7 |
| M7 | The I05 frame checks compare the exact refusal text (`"F00 frame outside the closed schema"`, ...); the I07 frame and byte checks compare only the code (`F00` to `F07`) | validator :459-464, :571-576 |
| M8 | Byte-check inputs: base64 decoded strictly and required canonical (re-encoding gives the same text); `inputType` `bytes` stays bytes, `bytearray` and `str` (ASCII-decoded) are not byte strings, mapped to `Datagram::NotBytes` | validator :164-171, :417, :463 |
| M9 | Agreement mode (`objectBase64`): Python `base64.b64decode(data, validate=True)` (ASCII text only, standard alphabet, padding required, at most two `=` and only at the end, nothing after the padding, non-zero trailing bits accepted), then UTF-8, then the same parser (whitespace and floats allowed, duplicates and constants refused, the digit limit applies, lone surrogates accepted), an object at the top, depth at most 16; any failure means no object | model :209-219 |

## Schema subset (`i05-protocol`: `schema`, `regex`)

| # | Behaviour | Source |
|---|---|---|
| M10 | The schema is applied with Python `jsonschema` Draft 2020-12 semantics: each keyword only for its own instance type; booleans are neither integers nor numbers; `const`, `enum` and `uniqueItems` use `jsonschema`'s equality (`true` is not `1`, `1` equals `1.0`); `minimum`/`maximum` compare exactly; lengths count code points; `pattern` is a search (`re.search`) | model :170 (`jsonschema.Draft202012Validator`) |

## Outcome mapping (`i05-protocol`: `mapping`)

| # | Behaviour | Source |
|---|---|---|
| M11 | Row selection: rows of the verb or `*` with the outcome's classification; an exact `httpStatus` row first, otherwise status-class rows (`4xx`, `5xx`) minus `excludeStatus`; a null status only matches a null row; exactly one row or M02 | model :199-206, :230-235 |
| M12 | `check_agreement` order and wording M00 to M07, with Python `==` on the decoded values (a missing member reads as `None`, `True == 1`, `404.0 == 404`); the STATUS rule for DELETE bodies (`kind` `Status`, `status` `Success`, `details.name` and `details.kind` the resource plural, `details.uid` the observed UID, no observed resourceVersion) | model :222-264 |
| M13 | The plural table: Pod `pods`, ConfigMap `configmaps`, Service `services` | model :46 |

## Request rendering (`i05-protocol`: `render`)

| # | Behaviour | Source |
|---|---|---|
| M14 | The action template `planeon.internal.effect-gate-template/v1`: the canonical object `{schemaVersion, verb, apiVersion, kind, namespace, name, uid, manifestDigest}` (uid null except for DELETE), digested; ARM_ACTION's `requestTemplateDigest` must equal it, computed with the request's manifest digest | model :35, :75-79, :799-802 |
| M15 | `render_request` yields the head bytes and a body digest: CREATE posts with the manifest's signed digest and size as body digest and Content-Length; DELETE's body is the canonical DeleteOptions (`uid` null when absent) and its digest; GET has no body. A1 compares the request's head and body digest with this pair | model :82-103, :616-618 |
| M16 | `identity_of` is `kind/namespace/name` | model :70-72 |

## Gate (`effect-gate`: `gate`, `journal`, `config`)

| # | Behaviour | Source |
|---|---|---|
| M17 | Configuration refusals, in order and wording: a run manifest outside the signed profile; a manifest digest in more than one run; a manifest identity resolving to more than one manifest (within one run too); then `priorBindings` must be an object with exactly `executionIds`, `runNonces`, `manifestDigests`, `manifestIdentities`, each a list ("an incomplete priorBindings record"). The refusal vectors are applied as `dict(ACTIVE, **override)` | model :280-293; validator :466-469 |
| M18 | The journal tuples: `["BIND", executionId, runNonce, reservationDigest, sortedDigests, sortedIdentities]`, `["ARM", actionId, verb, manifestDigest, recordedUid, templateDigest]`, `["CONSUMED", id]`, `["TERMINAL", id, classification, afterInvalidation, details]` (details `{httpStatus, resultDigest, observedUid, observedResourceVersion}` delivered, `{httpStatus, resultDigest}` for an unknown mutation outcome, `{}` for a lost exchange or a failed TERMINAL write, `{aborted: "UPSTREAM_TIMEOUT"}`), `["SEALED", id, classification, afterInvalidation]` (the unmasked qualifier), `["DENIED", id]`, `["INVALIDATED", reason, state]`, `["CLOSED", reason, state]`, `["DRAINED", state]`, `["DRAIN_STARTED"]`, `["CHANNEL_ENDED", "ORDERLY" or "BEFORE_FIRST_FRAME"]`, `["EXPIRED", executionId]`, `["LATE_UPSTREAM", id]`, `["RESTARTED", state]`, and `["TORN"]` for a torn write; the marker record is `[generation, "STORAGE_FAILURE"]`; `journalDigest` is the digest of the canonical journal list | model :313-314, :330-345, :649, :671, :747, :772, :814 |
| M19 | Test injections: `STORAGE_FAIL_NEXT` queues one failure (torn only when `torn` is exactly true); `STORAGE_FAIL_AFTER {after: k}` counts down on every record attempt (failed ones and those inside the storage-failure path included) and, at zero, joins its failure to the back of the queue behind pending NEXT failures (R10-L02, R10-L02b; supplement S05, S06); a second AFTER replaces the first (R10-L01; supplement S01-S04); `MARKER_FAIL_NEXT` fails the next marker write, and a present marker is never rewritten | model :317-346, :514-524 |
| M20 | The storage-failure path: re-entry suppressed; the generation HELD; an in-flight action marked admitted before invalidation; the marker written (its result ignored); `["INVALIDATED", "STORAGE_FAILURE", "HELD"]` attempted; armed actions denied | model :348-359 |
| M21 | Deny order for each armed action: close its stamped, unconsumed connections (counted as flush closures), set it TERMINAL NOT_FORWARDED, then record DENIED; `deniedActionIds` and `denied` report the actions armed when the operation began that are TERMINAL when it ends | model :416-444 |
| M22 | Urgent close: the state becomes the target unless already HELD; an in-flight action is marked; INVALIDATED records the resulting state; armed actions are denied. A fatal channel failure closes the channel, closes urgently toward HELD and leaves HELD; its output is `{"fatal": reason}` with reasons `Fxx_INVALID_FRAME`, `DIRECTION`, `CHAIN_BROKEN`, `GENERATION_MISMATCH`, `OPENING_FRAME_REQUIRED`, `CHALLENGE_MISMATCH`, `PEER_QUALIFICATION_MISMATCH`, `PEER_LOST`, `PEER_CHANGED` | model :446-461, :540, :545, :714-726, :751 |
| M23 | Frame handling order: a closed channel answers `{"refusedChannel": "GENERATION_CHANNEL_USED"}` before any check; then `check_frame`; direction and odd sequence (DIRECTION); sequence and previous digest (CHAIN_BROKEN); generation; the opening frame (GENERATION_STATUS) records the challenge, later frames must carry it. The response envelope is `GATE_TO_BROKER` with sequence + 1 and the received frame's digest; the next broker frame must carry sequence + 2 and the response's digest | model :708-736 |
| M24 | Operation refusal order: BIND (peer digest fatal, NOT_ACTIVE, ACTION_OUTSTANDING, EXECUTION_REPLAY over this generation's and prior bindings, GENERATION_MISMATCH, UNKNOWN_BINDING, CERTIFICATE_MISMATCH, MANIFEST_REUSED, WORKER_NOT_OBSERVED, STORAGE_FAILURE); ARM (DRAIN_PENDING only while DRAINING else NOT_ACTIVE, EXECUTION_NOT_BOUND, EXECUTION_EXPIRED, ACTION_OUTSTANDING, ACTION_ID_OUT_OF_ORDER against the number of actions plus one, MANIFEST_OUTSIDE_CASE, UID_RULE, UID_NOT_CREATED, TEMPLATE_MISMATCH, MUTATION_KEY_REUSED, then the C2 flush, then STORAGE_FAILURE); ACTION_OUTCOME (EXECUTION_NOT_BOUND, UNKNOWN_ACTION, the seal, STORAGE_FAILURE); CLOSE (in CLOSED, INVALIDATED or HELD: RECONCILIATION_REQUIRED alone moves to HELD with an INVALIDATED record, then denies; NORMAL_DRAIN refused ACTION_IN_FLIGHT, otherwise CLOSED or HELD with a CLOSED record; other reasons urgent) | model :749-870 |
| M25 | The C2 flush counts every open unconsumed connection and every listen-backlog entry (each becomes a closed, unstamped connection) as flushed connections and flush closures; the caseManifestSetDigest is the digest of the canonical sorted digest list | model :766-778, :807-813 |
| M26 | A1 order: CONNECTION_CLOSED, PROTOCOL_VIOLATION (a second request), NOT_ACTIVE (not ACTIVE, a pending drain, no open channel or nothing bound), EXECUTION_EXPIRED, STAMP_NONE, STAMP_MISMATCH, ALREADY_CONSUMED, CERTIFICATE_MISMATCH, REQUEST_MISMATCH, then the CONSUMED record (STORAGE_FAILURE); correlationRefusals counts STAMP_NONE, CERTIFICATE_MISMATCH, REQUEST_MISMATCH, STAMP_MISMATCH and ALREADY_CONSUMED; a consumption closes the action's other stamped connections | model :583-627 |
| M27 | Upstream events: a response for a sealed action is LATE_UPSTREAM, never relayed; otherwise the TERMINAL record decides (a failed write leaves the action IO_AMBIGUOUS with no details and nothing relayed); IO_AMBIGUOUS holds the generation; a delivered CREATE 201 with a UID records a created UID for its manifest; the connection closes; the output is `{classification, relayed}`, plus `aborted` for the 900-second bound | model :629-675 |
| M28 | The drain: from ACTIVE or INSPECTING it is the gate's own normal drain (DRAINING); DRAIN_STARTED once; armed actions denied; the answer settled at once or PENDING. After every event a pending drain settles: DRAINING with nothing in flight becomes CLOSED or HELD (an ambiguous action), then a decided fence writes DRAINED and the settling event carries `drain` | model :488-495, :677-705 |
| M29 | Expiry: with nothing bound or already expired, `{"denied": []}`; otherwise EXPIRED, the in-flight qualifier and the deny. Channel end: before the first frame `{"channelEnd": "UNUSED"}`; orderly when CLOSED or INVALIDATED with every action sealed and none in flight; otherwise PEER_LOST. A second channel answers CHANNEL_EXISTS or GENERATION_CHANNEL_USED | model :529-545, :559-571 |
| M30 | The replay restart: actions rebuilt from the journal since the last BIND (state from the last INVALIDATED, CLOSED, DRAINED or RESTARTED record; clean only if every action is TERMINAL, sealed and not ambiguous; a consumed action without TERMINAL becomes IO_AMBIGUOUS admitted before the restart, an armed one NOT_FORWARDED); HELD with a marker or a torn record; connections closed without counting; backlog, channel and pending drain dropped; RESTARTED recorded; in-memory execution data (bound execution, expiry, counters, bound identifiers, created UIDs, mutation keys) kept | model :361-404, :546-557 |
| M31 | The snapshot shape: `state`, `drainPending`, `channel` (UNOPENED, OPEN, CLOSED), `boundExecutionId`, `actions` by id (`status`, `classification`, `admittedBeforeInvalidation` unmasked, `sealed`), `connections` by name (OPEN, CLOSED), `counters`, `journal`, `failureMarker`; outputs and snapshots compare exactly | model :476-485; validator :452-453 |
| M32 | Replay frames: the envelope a correct broker sends next (`schemaVersion`, the config's `generation` and `brokerChallenge`, the gate's next sequence and last digest, `BROKER_TO_GATE`, the event's operation and payload), then the event's `mutate` operations (`set`, `delete` at a path). Vector files are parsed duplicate-free without constants, so `201.0` (G07) and `1.0` (T24) stay floats | model :873-904; validator :56-67 |

## I07 PolicyGate (`effect-gate`: `policy`, `policy_gate`, the I07 records in `journal`; HE-002B)

Lines are the I07 model's (`scripts/i07_policy_write_v3.py` at `a2eab93`) unless the validator is named.

| # | Behaviour | Source |
|---|---|---|
| N1 | Classification: a writable row needs an equal group, version and resource; an effect-kind or non-writable row is recognised from group and resource alone, whatever the version; effect kinds are checked before non-writable kinds, and the first matching non-writable row's disposition gives ADMISSION_OBJECT_SEALED (SEALED_STATIC_MANIFEST) or POLICY_KIND_NOT_WRITABLE; anything else is KIND_OUTSIDE_TABLE. The api version is `<version>` for the core group and `<group>/<version>` otherwise | I07 model :50-51, :54-70 |
| N2 | `check_write` order: kind (N1), operation (VERB_NOT_ALLOWED), scope (SCOPE_MISMATCH: the request namespace equals the qualification namespace, or for the Namespace object a null namespace and the name equal to it), CREATE exactly when there is no prior (PRIOR_RULE), DELETE exactly when there is no object (OBJECT_RULE). A CREATE or UPDATE object then needs (all OBJECT_RULE): members only `apiVersion`, `kind`, `metadata` and the row's top-level keys; the row's api version and kind; a metadata object with members among `annotations`, `labels`, `name`, `namespace`, `resourceVersion`, `uid` and the request's name; the qualification namespace as metadata namespace, or no metadata namespace member at all for the Namespace object; labels and annotations, when present, objects of strings only; for CREATE no metadata uid or resourceVersion, for UPDATE exactly the prior's uid and resourceVersion. Comparisons are exact (a member of another type never equals text) | I07 model :40, :73-117 |
| N3 | `render_write`: root `/api/<version>` for the core group, else `/apis/<group>/<version>`; the collection `<root>/namespaces/<namespace>/<resource>`, or `<root>/<resource>` for the Namespace object; CREATE is `POST` of the canonical object to the collection, UPDATE `PUT` of it to `<collection>/<name>`, DELETE `DELETE` of `<collection>/<name>` with the canonical `{"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"resourceVersion":…,"uid":…}}` from the prior; the head is the request line `HTTP/1.1`, then `Host: <authority>`, `Accept: application/json`, `Content-Type: application/json`, `Content-Length: <body bytes>`, each ending CRLF, and an empty line; the body digest is the SHA-256 of the body | I07 model :120-141 |
| N4 | `requestDigest` is the digest of the canonical `{"bodyDigest": …, "head": …}`; a delivered status settles a write when it is the operation's success (CREATE 201, UPDATE 200 or 201, DELETE 200 or 202) or a 4xx other than 408 | I07 model :39, :144-154 |
| N5 | The kind and render checks use the validator's fixed qualification namespace `planeon-qual` and authority `127.0.0.1:6443`; the validator compares head and body digest (R10 compares the vectors' body bytes too); outcome checks compare `final` | validator :553, :556-566 |
| N6 | The maintenance settle after every event: PENDING becomes OPEN only when the fence is OPEN and the MAINT_OPEN record is durable; PENDING or OPEN becomes HELD when the fence is HELD, whatever the MAINT_HELD record's result; a failed MAINT_OPEN holds the generation, so the same settle then holds the maintenance and records MAINT_HELD | I07 model :177-185 |
| N7 | Event handling: a writer event is handled, then a pending I05 drain settles and its answer is attached as `drain`; an I05 event goes through the base gate, which settles its own drain; GATE_RESTART drops the outstanding write first and drops the session and adds `maintenance` to the output after; the maintenance settle (N6) follows every event. An event refused as invalid (R3, R14, R15) changes nothing, the settle included | I07 model :241-256 |
| N8 | The operations. MAINTENANCE_STATUS answers generation, gate state, maintenance, the in-flight I05 action, the write count, the sorted ambiguous write IDs and the digest of the one journal (I05 and I07 records). WRITE_BEGIN: GENERATION_MISMATCH, MAINTENANCE_ENDED; a first one notes the armed I05 actions, records MAINT_REQUESTED (STORAGE_FAILURE when it fails, with no `deniedActionIds`), makes the session the owner, sets PENDING, runs the I05 drain and drops the drain entry's own answer (so no `drain` member comes from it), and reports the noted actions now TERMINAL; every WRITE_BEGIN settles the maintenance (N6) before answering, so a repeat polls. WRITE_OBJECT: MAINTENANCE_HELD (maintenance HELD) or MAINTENANCE_NOT_OPEN (not OPEN), WRITE_ID_OUT_OF_ORDER (not the write count plus one), the table (N2), then WRITE_FORWARDED (STORAGE_FAILURE forwards nothing), the write FORWARDED and outstanding, output `{"forwarded": writeId}`. WRITE_END: MAINTENANCE_NOT_BEGUN, MAINTENANCE_ENDED, then MAINT_ENDED `WRITE_END`; when that record fails it answers STORAGE_FAILURE and the maintenance stays as it was | I07 model :187-188, :378-433 (:391, :395, :398, :428-430) |
| N9 | Sessions: a second W_CONNECT while one is connected is `{"refusedSession": "SESSION_EXISTS"}`; an accepted one starts UNOPENED at sequence 1 and the zero digest; a loss or a peer change without a session outputs `{}`. A session end records WRITER_SESSION_ENDED (`ENDED` or `FATAL`) first; only the owning session then ends a maintenance that is not ENDED, with MAINT_ENDED `SESSION_ENDED` or `SESSION_FATAL`, and the maintenance is ENDED whatever that record's result; the output is `{"sessionEnd": how, "maintenance": state}`. A writer loss or a fatal frame leaves the generation untouched unless a write is outstanding (N11) | I07 model :190-192, :258-275, :285-291 |
| N10 | The restart: the outstanding write is dropped before the base restart. The writes are rebuilt from the whole journal (WRITE_FORWARDED makes a write FORWARDED, WRITE_TERMINAL makes it TERMINAL with its classification, torn entries are skipped, a BIND resets nothing; a write still FORWARDED becomes IO_AMBIGUOUS) and replace the in-memory map; the maintenance is ENDED with the last MAINT_ENDED reason, else GATE_RESTART, when a MAINT_REQUESTED exists, and GENERATION_REBUILT otherwise; an ambiguous write makes the restart HELD (R10: the restart floor); no WRITER_SESSION_ENDED or MAINT_ENDED is written, the write counters (sessions included) survive, and no session survives. The rebuild reads the journal alone, so HE-002C's process restart can reuse it | I07 model :206-229, :249-254 |
| N11 | The abort of the outstanding write: WRITE_TERMINAL IO_AMBIGUOUS `{"aborted": reason}` is attempted first (its result changes nothing), then the write is TERMINAL IO_AMBIGUOUS and the generation HELD by a direct state change, with no INVALIDATED record of its own; reasons WRITER_CHANNEL_LOST (a loss), WRITER_PEER_DEVIATION (a peer change), WRITER_PROTOCOL_FAILURE (a fatal frame) | I07 model :194-204, :274, :278, :294 |
| N12 | A writer peer change with a session: the abort (N11), then the base urgent close toward HELD with WRITER_PEER_DEVIATION (`["INVALIDATED", "WRITER_PEER_DEVIATION", "HELD"]`, armed I05 actions denied), the generation HELD, the session end FATAL (N9), output `fatal: PEER_CHANGED`. Only this path records INVALIDATED for the writer side | I07 model :276-283 |
| N13 | W_FRAME checks in order: LOCKSTEP while a write is outstanding (before any frame check); the frame checks with the I07 v3 schema (`<code>_INVALID_FRAME`); DIRECTION (not `WRITER_TO_GATE`, or an even sequence); CHAIN_BROKEN (not the session's next sequence and last digest); OPENING_FRAME_REQUIRED (an unopened session's first frame must be MAINTENANCE_STATUS, which opens it and fixes its challenge); CHALLENGE_MISMATCH. Every one is fatal: the abort with WRITER_PROTOCOL_FAILURE, then the session end FATAL with `fatal: reason` | I07 model :293-297, :308-325 |
| N14 | The response envelope: the I07 v3 version, the session challenge, the request's sequence + 1, the request frame's digest as `previousDigest` (on the byte path the received datagram's, which is canonical), `GATE_TO_WRITER`, the request's operation and the payload; the next writer frame then carries sequence + 2 and the response's digest. A forwarded WRITE_OBJECT keeps its frame's sequence and digest and is answered by its upstream event | I07 model :299-306, :326-330 |
| N15 | Upstream outcomes: for a write that is not the outstanding one, WRITE_LATE_UPSTREAM if the gate forwarded it (`{"lateUpstream": "NOT_RELAYED"}`, never relayed), an invalid event otherwise (R14). For the outstanding one: LOST is IO_AMBIGUOUS with `{}`; TIMEOUT (the logical expiry of the 10-second bound; the real timer and the apiserver client are HE-003's by owner decision Q-HE2B-2 (a)) is IO_AMBIGUOUS `{"aborted": "UPSTREAM_TIMEOUT"}`; a status that does not settle the write (N4) is IO_AMBIGUOUS `{httpStatus, resultDigest}`; a settling one is DELIVERED_RESULT with `{httpStatus, resultDigest, observedUid, observedResourceVersion}`, the observed members null unless the status is the success (a rejection observes nothing). The WRITE_TERMINAL record comes first; when it fails the write is IO_AMBIGUOUS and the answer carries no details. IO_AMBIGUOUS holds the generation. The answer's `httpStatus`, `resultDigest` and observed members are null unless DELIVERED_RESULT; the output is `{classification, relayed: true, response}`, and with no session `{classification, relayed: false}` (R18) | I07 model :332-373 |
| N16 | Counters: `sessions` counts accepted W_CONNECTs; `writesForwarded` counts durable WRITE_FORWARDED records; `writesRefused` counts the maintenance, write-ID and table refusals of WRITE_OBJECT only (not STORAGE_FAILURE) | I07 model :174, :264, :402-411, :419 |
| N17 | The snapshot adds to the base snapshot (M31) `maintenance`, `maintenanceReason` (null until ENDED), `writerSession` (`UNOPENED`, `OPEN` or null), `pendingWriteId`, `writes` by ID (`status` FORWARDED or TERMINAL, `classification`) and `writeCounters` | I07 model :231-238 |
| N18 | Replay of W_FRAME events: the I07 v3 envelope with the challenge of the latest W_CONNECT event (refused or not), the current session's next sequence and last digest whether it opened or not (else 1 and the zero digest), `WRITER_TO_GATE`, the event's operation and payload, then its `mutate` operations; FRAME events as M32 with the base gate's chain | I07 model :436-459 |
| N19 | The I07 journal tuples, in the one journal: `["MAINT_REQUESTED", generation]`, `["MAINT_OPEN", state]`, `["MAINT_HELD", state]`, `["WRITE_FORWARDED", writeId, operation, apiVersion, kind, namespace or null, name, requestDigest, prior or null]` (the prior as received: `projectionDigest`, `resourceVersion`, `uid`), `["WRITE_TERMINAL", writeId, classification, details]` (details per N15 and N11), `["MAINT_ENDED", reason, writes, ambiguousWriteIds]`, `["WRITER_SESSION_ENDED", how]`, `["WRITE_LATE_UPSTREAM", writeId]`. A failed record takes the base storage-failure path (M20) | I07 model :179, :185, :192, :202, :288, :339, :358, :392, :415-416, :428 |

## R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R1 | A response that would leave the schema (a sequence past 2147483647 after a broker frame at the maximum, a counter past 2147483647, or any other response schema failure) closes the channel fatally with `RESPONSE_OUT_OF_BOUNDS`: HELD, journalled `["INVALIDATED", "RESPONSE_OUT_OF_BOUNDS", "HELD"]`, armed actions denied | DESIGN §10; the model raises there (:733) |
| R2 | Counters saturate at `u64::MAX` instead of overflowing; anything past 2147483647 is already refused by R1. No arithmetic can panic (`panic = "abort"`) | DESIGN §10 |
| R3 | An event outside the model's preconditions (ACCEPT outside the backlog, a request on an unaccepted connection, an upstream event or a timeout without a forwarded exchange, a second channel before the first) returns `EventError` and changes nothing; the model raises before any change (:542, :574, :585, :631, :669) | no panics on any input |
| R4 | A rebuild that meets a record for an action no ARM record introduced restarts HELD (the model would raise KeyError; unreachable from the gate's own journal) | fail closed for HE-002C's durable journal |
| R5 | Lookups of data validated earlier (the bound run, an armed action's manifest) fail closed with a refusal if they ever failed (unreachable) | no panics |
| R6 | The JSON parser, encoder, depth and equality walks and `Value`'s drop never recurse, so nesting costs heap only; the RecursionError clause (M6) has no counterpart | no stack overflow on any input |
| R7 | Production frames enter as bytes: a decode failure closes the channel fatally with `<code>_INVALID_FRAME`, the code from `decode_frame` (F02, F05, F06, F07 become reachable there); `Output` also carries the response frame's canonical bytes. The replay suite runs every transcript through both entries (DESIGN §13 E12) | the model's `_frame` takes values only |
| R8 | A schema-valid value without a canonical encoding is refused F06 in `check_frame` (unreachable: schema-valid strings are ASCII and floats are refused first) | the model would report a UnicodeEncodeError message |
| R9 | `check_agreement` with a non-numeric `httpStatus` where only status-class rows remain finds no row (M02); the model raises TypeError | no panics |
| R10 | Typed inputs: the agreement identity's kind and every configured manifest kind must be Pod, ConfigMap or Service; the mapping must name every kind's DELETE body; configuration fields of the wrong type, unknown fields (other than `brokerChallenge`, which the gate ignores), observed workers that are not integer pairs and prior-binding entries that are not text are refused before the model's checks | fail closed at load |
| R11 | The schema subset refuses any other keyword, a nested `$schema`, `$id` or `$defs`, a non-local `$ref` and any pattern outside the twelve-pattern subset at load; validation gives up after 512 nested evaluations and refuses the instance (never inverted by `not`); `$` is ECMA-262's (end of input only), a difference unreachable behind F04 | DESIGN §6 |
| R12 | Upstream responses are typed: an integer status, a body digest, an optional UID and resourceVersion | the substrate (HE-003) supplies them |
| R13 | Response bound (PolicyGate): a writer frame whose sequence + 1 would pass the I07 v3 schema's maximum (2147483647) ends the session fatally with `RESPONSE_OUT_OF_BOUNDS` after the chain and challenge checks and before its operation runs, so only WRITER_SESSION_ENDED (and the owning session's MAINT_ENDED) is recorded and a WRITE_OBJECT is never forwarded without a response that can be framed. Any other response outside the schema (unreachable: the v3 W1 constraints describe answers the gate never gives, and R15 keeps the upstream answer inside the patterns) ends the session the same way after the operation, and a deferred WRITE_OBJECT answer is then not relayed | HE-002B DESIGN §13; the I07 model forwards, records the outcome and then raises (:304) |
| R14 | Invalid events (PolicyGate): a W_FRAME without a session and a W_UPSTREAM naming a write the gate never forwarded return `EventError` with no state change; W_CONNECT, W_CHANNEL_LOST and W_PEER_CHANGED are always valid | the I07 model raises there (:269, :338) |
| R15 | Typed upstream outcomes (PolicyGate): `Lost`, `Timeout`, or a `Response` with an integer status 100-599, a body digest matching `^sha256:[0-9a-f]{64}$`, a uid null or matching `^[A-Za-z0-9-]{1,128}$` and a resourceVersion null or matching `^[A-Za-z0-9]{1,64}$` (the I07 v3 WRITE_OBJECT answer's patterns). Anything else is `EventError` before any state change: the write stays outstanding and nothing is recorded. Carried to HE-003: the substrate reports an apiserver response outside these patterns as LOST (IO_AMBIGUOUS), never as a Response | HE-002B DESIGN §13 (review C1); a relayed answer always stays inside the schema |
| R16 | Configuration (PolicyGate): `policyWriter` is required and parsed by PolicyGate itself: exactly `qualificationNamespace` (a DNS-1123 label of at most 63 characters) and `apiserverAuthority` (HE-003C, HE-002B R1-4, Q-HE3C-1 (a) amended: an IP literal with port as gate-sys's `parse_authority` reads it, at most 64 bytes and no name, and loopback: an IPv4 address in 127.0.0.0/8 or the IPv6 address ::1 exactly, IPv4-mapped forms such as `::ffff:127.0.0.1` refused; no valid literal reaches 64 bytes, the longest loopback literals being 47 and 21 bytes; parsed once and kept by PolicyGate, whose `apiserver_address()` gives the upstream port of both channels its one address, while the string itself stays the I07 requests' `Host`); a missing, unknown, mistyped or out-of-rule member refuses the configuration, and the rest goes to the unchanged I05 `Config`, which still refuses `policyWriter` itself. The policy-kind table is read into closed types: version `planeon.internal.i07-policy-kinds/v2`, writable rows with scope QUALIFICATION_NAMESPACE or QUALIFICATION_NAMESPACE_OBJECT (the retired CLUSTER scope is refused), operations among CREATE, UPDATE, DELETE, the three known dispositions; members the gate does not use are ignored | HE-002B DESIGN §13, B4; the I07 model reads both with dictionary lookups |
| R17 | Counters (PolicyGate) saturate at `u64::MAX` instead of overflowing; the writes map is bounded by the schema's write ID (1-256), so it never holds more than 256 writes | no panics |
| R18 | The upstream answer with no session (I07 model :370-371) is unreachable, because every session end aborts the outstanding write first (N9, N11) and GATE_RESTART drops it; it is kept as no-panic code (`{classification, relayed: false}`) and unit-tested on a constructed state. The other unreachable fallbacks fail closed the same way: a WRITE_OBJECT payload the schema passed but the gate cannot type is a fatal F00 frame, and a checked write that does not render is refused OBJECT_RULE | no panics (as R4, R5) |

## HE-002C: durable stores (`frame`, `store`, `file_store`, crate `gate-sys`)

The gate's one journal (I05 and I07 records) and its failure marker are files: `<generation>.journal` in the journal
directory, `<generation>.marker` in a marker directory on another device, and the generation index `generations` beside
the journals. Each record, marker and index entry is one frame, `FF 00 "HEJ1"`, the payload length in 8 lowercase hex
digits, the payload's SHA-256, the SHA-256 of the 80 header bytes before it, LF, the canonical tuple (the bytes
`journalDigest` covers), a status byte (`P`, `C` or `R`) and LF. Files are opened only by `openat` in
`gate-sys/src/openat.rs`, the one module of the workspace that holds `unsafe` code (the gate's lexical tripwire below);
the other system calls are std on the returned `File` (`pwrite64`, `pread64`, `fstat`, `fsync`, `flock`, `close`).
`Gate::new` and `PolicyGate::new` keep HE-002's in-memory stores and their behaviour; the injection queue moved
unchanged into `store::FaultPlan`. The in-process view of a file journal is its mirror, which every append changes
exactly as the in-memory journal does (a durable record added, a torn failure one TORN, a clean failure nothing), so
`journalDigest`, the snapshot and every replay restart are the in-memory gate's; the file is scanned only when the
stores open. The test suites run every I05 and I07 transcript through files with a fresh scan compared after every
event, and every transcript with a GATE_RESTART, as it is and extended by EXPIRE and by DRAIN_REQUEST, as a process
restart.

The source check in `tools/gate.py` is a lexical tripwire over the workspace's `.rs` files (`target/` excluded): it
matches text and does not parse Rust (HE-002C PR review rounds 1 and 2, R1-1 and R2-1). It refuses a list of std
modules and items; it is not an allowlist of std modules, so other std paths (`std::thread`, `std::sync`, `std::time`,
and so on) pass and are code review's. In the non-test sources of the crates
EFFECT_GATE will link (`effect-gate`, `gate-sys`, `i05-protocol`), read with the whitespace around every `::` removed,
it refuses `std::process`, `std::env`, `std::net` and `std::path`; the names `Path`, `PathBuf`, `DirBuilder`,
`OpenOptions`, `File::open`, `File::create`, `File::options`, `TryLockError` and `Metadata`; a `std::os::fd` item outside
`openat.rs`; any std `fs` item but `std::fs::File` and, where allowed, `std::os::unix::fs::FileExt` and `MetadataExt`;
any other `std::os` path (for example `std::os::unix::net`); a `use` of std that renames, and `std as` anywhere; a
top-level grouped or glob std import (`std::{`, `std::*`) and a nested std glob (`std::io::prelude::*`); a std path a
macro completes (`std::$`); and `extern crate`. In every workspace source, tests and binaries included, it refuses the
word `unsafe` outside `gate-sys/src/openat.rs`, a `path` attribute (also under `cfg_attr`), the word `include` (the
macro `include!` under any spelling; `include_str!` and `include_bytes!` are other words), a raw identifier (`r#process`)
and inline assembly (`asm!`, `global_asm!`, `naked_asm!`). It refuses any file under a crate's `src/` that is not a `.rs`
file, any symlink under `crates/`, and a crate manifest whose `[package]` names a `build` script or whose `lib`, `bin`,
`test`, `bench` or `example` target names a `path`. It also requires `#![forbid(unsafe_code)]` on the `effect-gate` and `i05-protocol` roots and
`#![deny(unsafe_code)]` on `gate-sys`'s (whose `openat` module allows it); for the first two crates the compiler, through
that attribute, enforces the rule against unsafe code, and the tripwire only checks the attribute is there. Anything
beyond the tripwire's forms, for example a comment between a path's tokens or inside an attribute, a `]` inside a
string in `cfg_attr`, or a macro that assembles a std path or an attribute from its arguments, is code review's.

| # | Behaviour | Why |
|---|---|---|
| R19 | A generation on file stores matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` and is not `generations`; any other name refuses `FileStores::open` before anything is created | store file names derive from it |
| R20 | A payload holds at most 1 MiB and a store file at most 64 MiB: a larger payload, or an append that would pass 64 MiB, fails clean (no bytes); a scan reads in 64 KiB chunks, holds at most one frame, and stops at 64 MiB with one TORN for the rest | bounded memory and work on any file |
| R21 | A committed frame whose digests match but whose payload is not UTF-8 JSON in canonical form, or not exactly one of the record tuples (checked by re-encoding the decoded record), is TORN; an index or marker frame is held to its own tuple the same way | only the gate's own bytes are records |
| R22 | Marker bytes other than one committed `["MARKER", generation, "STORAGE_FAILURE"]` of this generation count as a present marker, shown as `[[generation, "UNREADABLE"]]`; a failed marker write that left bytes is such a marker (stricter than the model, whose failed write leaves none; `MARKER_FAIL_NEXT` is clean, so no vector reaches it) | fail closed; owner decision Q-HE2C-4 (a), below |
| R23 | Every TORN or undecodable index entry is ignored; a committed earlier generation whose journal is missing refuses the open. An index or earlier journal that cannot be read whole (a read error, or past R20's bound) refuses the open too | an entry is appended only after its journal exists (R26); owner decision Q-HE2C-4 (a), below |
| R24 | The open refuses when the journal and marker directories report the same device (`fstat`'s `st_dev`; tests pass their own probe, E15). Necessary, not sufficient: the failure-domain proof is HE-008's and T04's | the marker's separate failure domain (I05 v2 P4) |
| R25 | The journal is `flock`ed (non-blocking) for the stores' life; a journal another holder has locked refuses the open | one writer per generation |
| R26 | Durability order: the index is created if new and the journal directory synced before the index's first append; a new journal is created and the journal directory synced before the generation's index entry, which comes before the first record; the marker file is created at the first marker write, then the marker directory is synced, then the frame is written. The syncs do not depend on which opening created a file (HE-002C PR review round 1, R1-3): every opening syncs the journal directory once the index is open, and once more when it created the journal or will append the generation's index entry (so a journal an earlier, failed opening created is synced before its entry), and the first marker write syncs the marker directory also when the marker file was already there. Per opening: one journal-directory sync for an indexed generation; two, plus the index append's two file syncs, for a new or unindexed one, and two for a committed generation whose own journal is missing and is recreated empty (design §7; unlike R23's missing earlier journal, which refuses); the first marker write adds one marker-directory sync and its frame's two. `FileStores::directory_syncs()` is a read-only count of these syncs, public for the tests that assert them | a crash never leaves an index entry without its journal, or a marker frame in an unsynced entry |
| R27 | Every I/O error and scan outcome is a value: a failed append is `Appended::Failed { torn }`, an unreadable rest of a journal is one TORN (the restart is then HELD), and no store code unwraps, indexes or does unchecked arithmetic on file-derived data | no panics (`panic = "abort"`) |
| R28 | A generation that is a committed index entry but not the last committed one cannot be opened | an older generation never runs beside a newer one |
| R29 | Two phases per append: the frame with status `P`, synced and read back; then the status byte `C`, synced and read back. A failure that left the file's length unchanged is clean; any other failure (or an unreadable length) is torn, and a frame whose `C` byte was written is rewritten to `R`, synced and read back. The mirror holds TORN either way | owner decision Q-HE2C-1 (a), below |
| R30 | The open refuses while an earlier generation's journal is locked by a live holder, so generations never overlap, also within one process (HE-003 drops a generation's stores before it opens the next) | that generation could still write BINDs this open cannot see |

HE-003D amends these rules (owner decision Q-HE3D-13 (b), R75): the gate binary opens its stores with
`FileStores::open_bound`, which also binds the generation to the signed configuration that started it, through a
`<generation>.document` file in the journal directory holding exactly one committed frame
`["DOCUMENT", generation, digest]`, written after the marker read and before the journal's creation (so R26's
directory syncs and their counts are unchanged) and compared at every later opening. `FileStores::open`, without the
binding, stays as HE-002C built it for its tests.

Opening (`FileStores::open`) runs every check before anything is appended and appends the generation's index entry
last, all under a blocking `flock` on the index: R19 and R24, the index (R23), R28, every earlier generation's journal
(R23, R30, its committed BIND records), the marker, the journal (created if new, R25, scanned into the mirror), then the
index entry; a failed index append fails the open. `Gate::create` and `PolicyGate::create` accept only stores whose
opening created the journal file and appended the index entry, with an empty journal and no marker file, and stores of
the configured generation (`GateError::NotFresh`, `GateError::GenerationMismatch`); everything else is reopened with
`open`, the process restart. A generation whose open failed after its journal was created is therefore restart-only
(HELD); the broker uses a new generation.

The process restart (`Gate::open`, `PolicyGate::open`) builds the gate from the files without a restart, then restarts
once: the bound execution is this journal's last BIND, its expiry an EXPIRED record for it after that BIND, the bound
execution IDs and run nonces this journal's BIND records, and the prior bindings the configuration's united with the
earlier generations' (Q-HE2C-2 (a)); PolicyGate then takes GATE_RESTART's I07 path (writes and maintenance rebuilt from
the journal, a HELD floor for an ambiguous write, RESTARTED appended once, no session), and the I05 gate alone takes the
same floor. Not kept, and unobservable after a restart because the generation's one channel never reopens and the
data-plane connections die with the process: the I05 counters, the connection table, the challenge and chain position,
the mutation keys and created UIDs, and the I07 write counters (zero after a process restart).

Notes from HE-002C PR review round 1. R1-5, carried to HE-008/T04 (which own the store directory and the failure-domain
proof): `Dir::file` opens without `O_NOCTTY` and checks for a regular file only after the open succeeds, so a device
node or FIFO planted at a store name (which needs write access to the store directory, and `mknod` for a device) is
opened before it is refused. R1-7 (1): `GateError` is not `#[non_exhaustive]`; its new variants `NotFresh` and
`GenerationMismatch` are additive (`Gate::new` never returns them) and no match in the workspace is exhaustive over it,
but an exhaustive match outside the workspace would need the two arms.

Owner decisions (2026-10-13, relayed by the lane monitor; quoted from HE-002C design revision 4, §18):

- **Q-HE2C-1 (a), the append protocol and its disclosed residual.** "two-phase append plus revocation (frame pending,
  sync and read-back; commit status byte, sync and read-back; revoke on failure). The residual window extends the
  disclosed I05 v2 P4 / v3 V3 residual by one case." The case: a record whose `C` byte was written but whose commit
  sync or read-back failed, after the frame's own sync and read-back had succeeded, is answered as a storage failure
  (HELD), and its revocation fails too. Without a reboot the scan then reads the page cache's `C`; after a reboot the
  medium may hold `C` without the `R`. Either way a process restart can read as durable a record the gate reported as
  failed, so a CLOSED record answered HELD can come back CLOSED. The read-back checks the kernel's view, not the medium.
  A torn status rewrite can also corrupt earlier short frames sharing its sector; they read as TORN (fail closed). The
  append-point tests assert this window as such (mirror TORN, scan a record).
- **Q-HE2C-2 (a), earlier bindings.** "the union of the configuration's priorBindings and the journal-derived earlier
  bindings." A BIND torn at write time was never granted and contributes nothing; a granted BIND corrupted later loses
  its derived bindings, which the configured priorBindings still cover.
- **Q-HE2C-3 (a), the E14 divergence.** "accept and disclose. Keep the model's order (expired set before the EXPIRED
  write) and amend HE-002 design §7's identical-journal claim for this case." `Gate::expire` sets `expired` before it
  attempts the EXPIRED record and keeps it when the write fails (R10-L02, R10-L02b); the process restart sees only
  durable records, so after such a failure a later EXPIRE journals `["EXPIRED", id]` again where the replay restart
  answers without a record. Outputs (`{"denied": []}`) and the generation's state are equal; the journal and its digest
  differ by that one record. The process-restart tests assert exactly this for R10-L02 and R10-L02b extended by EXPIRE,
  and journal equality for every other case.
- **Q-HE2C-4 (a), two points stricter than the design** (2026-10-13, relayed by the lane monitor). "Accept both, fail
  closed": R22 (a committed marker counts only with reason STORAGE_FAILURE, otherwise UNREADABLE) and R23 (an index or
  earlier-generation journal that can't be read whole refuses FileStores::open) stand as built and disclosed. Design
  revision 4 asked only for one committed marker of this generation (R22), and its R27 would have read the unread rest of
  an index or earlier journal as one ignored TORN entry (R23), which could hide a committed earlier BIND.

## HE-002S: the EFFECT_GATE process seal (`seal`, crate `gate-sys`: `seal.rs`, `Dir::file_ro`)

The seal implements HI-7's EFFECT_GATE row and SEC-4 for that role (HE-002S design revision 4, §2 as amended by §18's
consequence of owner decision Q-HE2S-9 (a)): uid and gid 0, no capability left, permitted = effective = inheritable =
bounding = ambient = {}, `no_new_privs` 1 before the filter, `RLIMIT_CORE` 0/0, and exactly the published EFFECT_GATE
program installed in mode 2. It is a library: `seal_stage1() -> Result<Stage1, SealError>` and
`seal_stage2(Stage1) -> Result<Sealed, SealError>`, Linux only, concrete over the Linux implementation of the
crate-private `SealOps` trait; the generic engine (`run_stage1`, `run_stage2`, `plan`) is crate-private, and `Stage1`
and `Sealed` have private fields and no `Clone`, `Copy` or `Default`, so no crate can obtain a token from a fake
(design review round 3, D6). HE-003's `main` calls stage 1 first, reads and checks only the signed configuration,
calls stage 2, and exits with a distinct status on any `SealError` (the library cannot exit). On other targets the two
public functions are absent; the engine, the plan and the portable helpers compile and are host-tested everywhere.

### The sequence, as built

| Step | Calls (each read-back compared with its target) | `SealStep` on failure |
|---|---|---|
| precondition | the `Threads:` line of the process's status file is 1 (`Dir::at("/proc/self")`, `file_ro("status")`, at most 64 KiB) | `Threads(One)` |
| precondition | `getresuid` and `getresgid`: all three ids 0 (`getuid` is killed by the filter, so this runs first) | `UserIds`, `GroupIds` |
| start sets | `capget` (version 3, pid 0); `PR_CAPBSET_READ` 0..=40, then `PR_CAPBSET_READ(41)`, which must fail with EINVAL | `StartCapabilities`, `StartBounding` |
| plan | the running architecture's program is 1 to 4096 whole instructions (checked before any change) | `Program` |
| 1 | `prlimit(0, RLIMIT_CORE, {0, 0}, &old)` (musl issues `prlimit64`); read back with a null new limit: 0/0 | `CoreLimit`, `CoreLimitReadBack` |
| 2 | `PR_CAP_AMBIENT_CLEAR_ALL`; read back with `PR_CAP_AMBIENT_IS_SET` 0..=40: empty | `AmbientClear`, `AmbientReadBack` |
| 3 | `PR_CAPBSET_DROP` of every present capability but CAP_SETPCAP, ascending; read back 0..=41: {CAP_SETPCAP} ∩ start bounding | `BoundingDrop(One, n)`, `BoundingReadBack(One)` |
| 4 | `capset` permitted = effective = {CAP_SETPCAP} ∩ start permitted, inheritable empty; `capget` read-back | `Capabilities(One)`, `CapabilitiesReadBack(One)` |
| 5 | `PR_SET_NO_NEW_PRIVS` 1; `PR_GET_NO_NEW_PRIVS` reads 1 | `NoNewPrivs`, `NoNewPrivsReadBack` |
| between | HE-003: only the signed configuration's read and check | |
| 6 | the `Threads:` line is 1 again | `Threads(Two)` |
| 7 | `PR_CAPBSET_DROP(CAP_SETPCAP)` if stage 1 left it in the bounding set; read back 0..=41: empty | `BoundingDrop(Two, 8)`, `BoundingReadBack(Two)` |
| 8 | `capset` all three sets empty; `capget` read-back | `Capabilities(Two)`, `CapabilitiesReadBack(Two)` |
| final state | `capget` (all empty), `PR_CAPBSET_READ` 0..=41 (empty), `PR_CAP_AMBIENT_IS_SET` 0..=40 (empty), `PR_GET_NO_NEW_PRIVS` (1), the core limit (0/0): the last reads, since the filter kills all of them (D4) | `FinalCapabilities` ... `FinalCoreLimit` |
| 9 | `syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog)` (317 on x86_64, 277 on aarch64; musl has no `seccomp` wrapper) with the running architecture's program; any return but 0 fails (a positive return is TSYNC's thread id, nothing installed) | `Filter` |

Every failure is a `SealError { step, failure }`: the OS error of a failed call, `InvalidCapability(n)` for EINVAL from
a capability read within 0..=40 (C9), `LastCapability` when `PR_CAPBSET_READ(41)` does not fail with EINVAL,
`NotABoolean` for a read that is neither 0 nor 1, `SetMismatch`, `CapabilitiesMismatch`, `CoreLimitMismatch` and
`NoNewPrivsUnset` for read-backs, `NotRoot`, `Threads(n)` and `StatusFormat` for the preconditions, `ProgramLength`,
and `TsyncThread(id)` or `Returned(value)` for the filter. The seal stops at the first one. With a full root start the
seal makes 309 calls (176 in stage 1, 133 in stage 2).

Accepted start states (§18): the full root set, or any superset of {CAP_SETPCAP}; or a start already within
{CAP_SETPCAP}, with nothing left to drop when CAP_SETPCAP is absent (HE-008's unit starts the gate in one of them).
Every target derives from the start sets, so the kernel itself refuses the others: `PR_CAPBSET_DROP` needs CAP_SETPCAP
effective even for an absent capability (EPERM at `BoundingDrop`), and `capset` can only shrink the permitted set.
The host tests run each start through a fake kernel that models both rules: full root (also with an inheritable and an
ambient capability), a superset of {CAP_SETPCAP}, {CAP_SETPCAP} only, {CAP_NET_BIND_SERVICE, CAP_SETPCAP}, empty, and
CAP_SETPCAP permitted and effective but not bounding all seal; CAP_NET_BIND_SERVICE without CAP_SETPCAP, a full
bounding set without capabilities, CAP_SETPCAP permitted but not effective, and CAP_SETPCAP only in the bounding set
fail at `BoundingDrop` with EPERM. Two starts outside the list's wording also seal, because nothing is left to drop from
their bounding sets and `capset` lowers the permitted set without a capability: a permitted set beyond the bounding set
(D4's example) and another permitted capability with an empty bounding set and no CAP_SETPCAP. Both end with every set
empty, which the final-state assertion checks, so HI-7's "bounding equal" holds for every start that seals.

### Code and audit

- `gate-sys/src/seal.rs` (Linux only; with `openat.rs` the only places of the workspace that may hold `unsafe`): one
  `unsafe extern "C"` block declaring exactly `prlimit`, `prctl`, `capget`, `capset`, `getresuid`, `getresgid` and
  `syscall`, private; each call in its own `unsafe` block with its own `// SAFETY:` argument, behind safe functions
  (`own_status`, `user_ids`, `group_ids`, `read_capabilities`, `write_capabilities`, `process_control`, `core_limit`,
  `install_filter`). `process_control` accepts only options 23, 24, 38, 39 and 47 with sub-option 1 or 4 (none of which
  takes a pointer) and always passes exactly four `c_ulong` arguments; `install_filter` checks that the stated
  instruction count is 1 to 4096 and exactly the program's size before the call, passes the program as a byte pointer
  in `sock_fprog` (never cast to a typed slice) and gives `syscall` six `c_long` or pointer arguments (D5).
  `read_capabilities` also refuses a header the kernel changed. Compile-time size, alignment and offset asserts cover
  `CapHeader` (8/4), `CapData` (12/4; two words 24), `Rlimit` (16/8) and `SockFprog` (16/8, pointer at 8), checked by
  both musl release builds.
- `Dir::file_ro(name)`: `O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK`, the store-name check before the call and the
  regular-file check (`fstat`) after it, as `Dir::file`; a missing name is `NotFound`. `O_NONBLOCK` (owner decision
  Q-HE2S-11 (a), 2026-10-13, via the lane monitor, verbatim: "add O_NONBLOCK to Dir::file_ro in HE-002S (no effect on
  regular files; a FIFO open returns at once and the fstat check refuses it), plus one host test that a FIFO is refused
  without blocking; §6 gains the flag. Dir::file's R1-5 stays carried to HE-003.") is 0o4000 on both Linux targets
  (musl's `pipe2` passes 2048 to `fcntl(F_SETFL)` in the pinned `libc.a`) and 0x4 on macOS. `Dir::at("/proc/self")` follows the `self`
  link, and `O_NOFOLLOW` applies to `status` (D3).
- `effect-gate/src/seal.rs` (safe; the root forbids `unsafe_code`): the plan, the engine, the typestate API, and the
  portable helpers `capability_words` and `capability_sets` (the two version-3 words, capabilities 32-40 in the second),
  `filter_length` (the `sock_fprog` length), `Prctl::arguments` (the option and its four arguments) and `status_threads`
  (exactly one line starting `Threads:`, optional tabs or spaces, decimal digits, nothing else, no overflow). Both
  programs are embedded with `include_bytes!` as `PROGRAM_X86_64` and `PROGRAM_AARCH64` on every target;
  `RUNNING_ARCH` (`cfg(target_arch)`) selects the one installed.
- `tools/gate.py`: the two programs among the contract files (15), pinned at the published digests; the word `unsafe`
  also allowed in `gate-sys/src/seal.rs`; the start-up lint's one exception, one occurrence of the expression
  `Dir::at("/proc/self")?.file_ro("status")` in that file (whitespace between its tokens ignored), removed before the
  scan, so a second occurrence, the bare literal `"/proc/self"`, a raw string, `concat!("/proc/self", ..)`, another
  name such as `file_ro("environ")`, `"/proc/self/status"`, a `/proc` in a comment or the expression in any other
  file still refuses (HE-002S PR review round 1, R1-5). The lint matches text: a `concat!` split so that no part spells
  `/proc` (for example `concat!("/pro", "c/self")`) passes it in any file, as it did before HE-002S; that form is code
  review's (PR review round 2, R2-2). The per-file foreign-item allowlist over the linked crates'
  sources (D8): `openat.rs` exactly `openat`, `seal.rs` exactly the seven symbols above, no other source an extern
  block with an item, no `pub` or `safe` item in one, no `link_name`. It reads each source with its comments removed
  and the contents of its string, raw-string and character literals emptied, so neither a comment nor a literal can
  hide a block or end one early; every `extern` must be an extern block, `extern crate` or a function's ABI
  (`extern "C" fn`); a block's body is read strictly (items ending in `;`, each a `fn`, `static` or `type` with its
  name; a `!`, `$`, `#`, `=` or brace in a body refuses); and `openat.rs` and `seal.rs` define no macro (the word
  `macro_rules`, or any `$` outside string and character literals). Anything the reader cannot lex or follow refuses,
  so "exactly" holds for every extern block in the linked sources: a block behind a comment between the ABI and the
  brace is read, a `}` in a comment or a literal does not end a block early, and a block a macro would generate is
  refused (R1-1). The post-seal tripwire covers
  `effect-gate`, `gate-sys` and `i05-protocol`, whose code also runs after the seal (no `i05-protocol` source named a
  listed API when it was added; R1-2), and refuses `set_nonblocking`, `read_dir`, `current_exe`, `uname`,
  `membarrier`, `set_len`, `set_permissions`, `set_times`, `set_modified`, `io::copy`, `is_terminal` and
  `IsTerminal` (the std openers stay LINKED_FORBIDDEN's). That is its whole scope: the refused list of HE-002S DESIGN
  §5 plus `set_modified` and `is_terminal`, over those three crates. A std API the list does not name (for example
  `Debug` of a `File`, in the table below) is code review's and T04's, whose steady-state trace is the proof. The
  linked-source tripwire also refuses, read with comments and literal contents removed, a `use` that renames (`as`)
  a path any of whose segments is `std` or a name some linked source imports from std (R1-2): the union over the
  three crates' sources, in any order, so `use std::io; use io as z;`, `use self::io as z;`, `use {std::io as z};`
  and a `crate::` or `super::` path through a re-exported std name refuse, and a `use` tree the reader cannot follow
  (a macro's `$crate`) refuses too. It is a rule over names, not over what a path resolves to: a crate-local item that
  shares a std-imported name cannot be renamed either. A glob (`*`) whose path goes through `std` or such a name
  refuses as well (PR review round 2, R2-1: `use std::io::{*};`, `use std::io; use io::*;`, `use std::io::{self, *};`
  and `pub use super::io::*;` would name std's items without spelling them). No source used any of those names or
  forms before the checks were added. HE-002C's carried R3-1 is closed for these forms (R1-4): in every workspace source the words
  `global_asm` and `naked_asm`, `asm!`, the word `asm` after `arch::` (also inside a group, as in
  `use core::arch::{asm as a};`) and before ` as` (`use core::arch::asm as a;`); and in the linked sources the word
  `asm` itself, so no macro or renaming import there can assemble a call to it. R3-4 (the duplicate `import tomllib`;
  the "allowlist" comment in `tools/test_gate.py`) is fixed; R3-2 and R3-3 stay HE-003's. Like the other tripwires
  these match text, not Rust, and any other form is code review's.

### The Rust 1.99.0 and musl 1.2.5 re-check (owner decision Q-HE2S-3 (a))

Sources. Rust: HE-001's evidence copy `tools/w03/he001/closure/evidence/rust-src-1.99.0.tar.xz` (owner decision C7),
sha256 `3f1f9b7ed48f4596fc87889b7b3c61747336a55c9c22db1ab0c697e0aadb77aa` re-hashed before use, read from a scratch
extraction of `library/std/src` and `library/backtrace/src`; paths below are relative to `library/std/src` unless they
name another directory. musl: the pinned toolchain's self-contained `libc.a`, sha256
`e699c64b0c6b427d89ad5bf767bf78beb30c19930c5dedff635951636e8f9f70` (x86_64, 6406314 bytes) and
`b03473b6f1efb72f700f561b4407a88885b37e0edb5cdb2a64de0df5499e813f` (aarch64, 6455370 bytes), both rows of the closure
table: the archive symbol index (2002 entries over 1347 members on each), the members' ELF symbol tables, and the
disassembly (llvm-objdump of the Command Line Tools) of the members named below. System call numbers are the
immediates loaded into the number register (`eax`, `x8`) or into the first argument of `__syscall_cp` (`edi`, `x0`).
The "After the seal" column is the vendored programs' own answer: each named call (with the argument that decides it,
such as `FIONBIO`, `F_DUPFD_CLOEXEC`, the clone flags, `mremap`'s flags or the socket type) was run through a
classic-BPF interpreter over `host-enforcement/contracts/seccomp-v3/`; "killed" is `SECCOMP_RET_KILL_PROCESS` and
`clone3` gets `ERRNO(ENOSYS)`. HE-003A2 re-ran it over `contracts/seccomp-v4/` (the programs the seal embeds since then;
allowlists v4 = v3 plus `readlinkat` with a non-negative dirfd): every row keeps its answer, and only `readlinkat`
changes, so aarch64's `readlink`, which musl issues as `readlinkat(AT_FDCWD, ..)`, is now killed by its argument rather
than unconditionally (the rows that say so below, and the `readlinkat` row). After the filter the seal's own calls are all killed (`capget`, `capset`, `getresuid`,
`getresgid`, `seccomp` and `prctl` options 23, 24, 38, 39 and 47, as are `getuid`, `setrlimit` and `getrlimit`) except
`prlimit64`, which is allowed for this process and for another (§2: bounded by the hard limit 0 and by SELinux).

Symbols (C5). Both archives define `prlimit` (prlimit.lo), `prctl` (prctl.lo), `capset` and `capget` (cap.lo),
`getresuid` (getresuid.lo), `getresgid` (getresgid.lo) and `syscall` (syscall.lo), each referencing only
`__syscall_ret`, and neither has `prlimit64`, `seccomp` or `clone3`. The wrappers issue: `prlimit` 302 (`prlimit64`) on
x86_64 and 261 on aarch64; `prctl` 157 and 167; `capget` 125 and 90, `capset` 126 and 91; `getresuid` 118 and 148;
`getresgid` 120 and 150.

| §5 item | Rust 1.99.0 | musl 1.2.5 (`libc.a`, x86_64 / aarch64) | After the seal |
|---|---|---|---|
| thread naming | `sys/thread/unix.rs:434-451`: Linux `set_name` is `pthread_setname_np(pthread_self(), name)`, truncated to 16 bytes; `thread/lifecycle.rs:144-146`: a spawned thread names itself before its closure runs; `sys/pal/unix/mod.rs:42-49`: the main thread is renamed only on Apple targets | `pthread_setname_np.lo` calls `prctl` with option 15 (`PR_SET_NAME`) for the calling thread; for another thread it opens and writes its `comm` file (it references `open` and `write`), which std never does | `prctl(PR_SET_NAME)` allowed; a thread names only itself |
| thread creation | `sys/thread/unix.rs:103`: `pthread_create`; no `clone3` anywhere in `library/std/src` | `pthread_create.lo` calls `__clone`; `clone.lo` issues `clone` (56 / 220) and `exit` (60 / 93); no member loads 435 (`clone3`) | `clone` with `CLONE_THREAD` allowed; no `clone3` issued |
| abort, raise | `sys/pal/unix/mod.rs:299-301`: `abort_internal` is `libc::abort()` | `abort.lo` calls `raise`; `raise.lo` issues `tkill` (200 / 130) | allowed |
| allocation | `sys/alloc/unix.rs:31`, `:53`, `:71`, `:99`: `malloc`, `calloc`, `realloc`, `posix_memalign` | mallocng's `realloc.lo` calls `__mremap` with flags 1 (`MREMAP_MAYMOVE`) on both; `mmap`, `munmap`, `brk` | allowed (`mremap` with flags 0 is killed: see `pthread_getattr_np` below) |
| stdio, time, randomness | `sys/fd/unix.rs:376`, `:393`: `write`, `writev`; `sys/pal/unix/time.rs:107`: `clock_gettime`; `sys/random/linux.rs:72-122` (`:113`, `:119`, `:122`): `getrandom` by raw system call, falling back to `/dev/urandom` (opened at `:157` with `File::open`) only on ENOSYS or EPERM, or on EAGAIN after EINVAL for GRND_INSECURE (a kernel before 5.6, which the seal's `PR_CAPBSET_READ(40)` check refuses) | | allowed; `getrandom` is allowed, so the fallback's open (killed on x86_64) is not reached |
| no `pthread_getattr_np` on the main thread | `sys/pal/unix/stack_overflow.rs:400-410` and `:447-452`: on musl the main-thread guard is `None`, without a call; `:246-253` and `:568-580`: a spawned thread calls `pthread_getattr_np(pthread_self())` on itself | `pthread_getattr_np.lo` calls `mremap` with flags 0 (the main-thread stack probe) | the probe is killed, but only the main thread would reach it and std never calls it there |
| `available_parallelism` | `sys/thread/unix.rs:152` | | refused in every workspace source by the start-up lint |
| `set_nonblocking` | `sys/fd/unix.rs:628-634` and `sys/net/connection/socket/unix.rs:591-595`: `ioctl(FIONBIO)` | `ioctl.lo`: 16 / 29 | killed; refused by the post-seal tripwire |
| std path openers | `sys/fs/unix.rs:30-39`: on musl std uses `open`, `stat`, `lstat`, `fstat` and `ftruncate`; `:1241` (`open64` is `open`), `:1914` (`readlink`), `:1977` (`stat`), `:1994` (`lstat`); `statx` is glibc only (`:9`, `:63`) | `open.lo`: `__syscall_cp(2)` / `__syscall_cp(56)` (`openat`); `stat.lo` and `lstat.lo` call `fstatat.lo`: 4, 6, 5 and 262 / 79 and 80; `readlink.lo`: 89 / 78 | opens killed on x86_64 only (aarch64's `openat` is allowed); `stat`, `lstat` and `readlink` killed on both (under v4 aarch64's `readlink`, 78 with `AT_FDCWD`, by its argument); LINKED_FORBIDDEN refuses `File::open`, `OpenOptions` and `std::path` |
| `read_dir` | `sys/fs/unix.rs:1847`: `opendir`; `:868`: `readdir` | `getdents.lo`: 217 / 61 (`getdents64`) | killed; refused |
| `current_exe` | `sys/paths/unix.rs:275-276`: `read_link("/proc/self/exe")` | `readlink.lo`: 89 / 78 | killed (under v4 on aarch64 by the `AT_FDCWD` argument); refused |
| HE-003A2: `readlinkat` on a directory descriptor | std's `fs::read_link`, `current_exe` and `canonicalize` reach `readlink` or musl's `realpath` (`sys/fs/unix.rs:1914`), never `readlinkat` with a descriptor | `readlinkat.lo`: 267 / 78, the dirfd sign-extended and otherwise unchanged, no fallback (the evidence next to R40) | under v4 allowed when the dirfd's low 32 bits are non-negative, killed for `AT_FDCWD` (both encodings) and every negative descriptor; the gate's one call is `Dir::read_link` on its retained peer process directory (R79) |
| `uname`, `membarrier` | no caller in `library/std/src` | `uname.lo`: 63 / 160; `membarrier.lo` is the only member loading 324 / 283 | killed; refused by name |
| `File::set_len`, `set_permissions`, `set_times`, `set_modified` | `fs.rs:1115`, `:1215`, `:1262`, `:1271`; `sys/fs/unix.rs:1463-1466` (`ftruncate`), `:1553-1555` (`fchmod`), `:1617` (`futimens`) | `ftruncate.lo`: 77 / 46; `fchmod.lo`: 91 / 52; `utimensat.lo`: 280 / 88 | killed; refused |
| `io::copy` between descriptors | `io/mod.rs:314` (re-exported from `alloc`'s io); `sys/io/kernel_copy/linux.rs:72-77` (the `File` specialization), `:295-332` (`copy_file_range`, then `sendfile` or `splice`), `:696-733` | `copy_file_range.lo`, `sendfile.lo`, `splice.lo` | killed; refused |
| `is_terminal` (`IsTerminal`) | `io/stdio.rs:1250` (the trait), `:1265` (`File`, the std streams and their locks), `os/fd/owned.rs:254` (`BorrowedFd`, `OwnedFd`); `sys/io/is_terminal/isatty.rs:5`: `libc::isatty` | `isatty.lo`: `ioctl` (16 / 29) with `TIOCGWINSZ` (0x5413) | killed; refused by the post-seal tripwire (HE-002S PR review round 1, R1-2) |
| `Debug` of a `File` | `fs.rs:1300` (std's `File` formats its inner file); `sys/fs/unix.rs:1771-1777`: `debug_path_fd` (`:286-315`), whose `get_path_from_fd` (`:317-322`) reads the link `/proc/self/fd/N` with `readlink` (`:1914`) | `readlink.lo`: 89 / 78 | killed (under v4 on aarch64 by the `AT_FDCWD` argument). `gate-sys`'s `Dir` (`openat.rs:105`) and `effect-gate`'s `FileStores` (`file_store.rs:105`) derive `Debug` over a `File`; no non-test source formats one today. Not on the post-seal list: carried to HE-003 (no `{:?}` of either after the seal, or a `Debug` impl that does not format the `File`; R1-2). Since HE-003A: both have manual impls, and `derive(Debug)` over a `File`-holding type is refused by the gate; direct formatting stays code review's (R38) |
| `try_clone` | `fs.rs:1177`; `sys/fd/unix.rs:654-656`; `os/fd/owned.rs:113-118`: `fcntl(F_DUPFD_CLOEXEC)` | | allowed |
| HE-003: `connect_timeout`, AF_UNIX streams, `socketpair` | `sys/net/connection/socket/unix.rs:167-173` (`set_nonblocking` around `connect`, then `poll` at `:207`); `os/unix/net/stream.rs:112`, `:147`, `os/unix/net/listener.rs:75`, `:141` (`AF_UNIX`, `SOCK_STREAM`); `os/unix/net/stream.rs:177` and `sys/net/connection/socket/unix.rs:131`, `:135` (`socketpair`) | | killed (only AF_UNIX `SOCK_SEQPACKET` is granted); carried to HE-003 |
| link hazard | | `pthread_create.lo` defines `__membarrier_init` WEAK; `membarrier.lo` defines it GLOBAL with `__membarrier` and a WEAK `membarrier`; no member references `membarrier` or `__membarrier` | absent unless something linked references them; HE-003's link check of the gate binary confirms it (HE-002S links no binary) |
| `RUST_BACKTRACE` | `panic.rs:509-522` reads it; `panicking.rs:287-292` prints a backtrace through `backtrace_rs`; `library/backtrace/src/symbolize/gimli/parse_running_mmaps_unix.rs:48` opens `/proc/self/maps`, `libs_dl_iterate_phdr.rs:48`, `:77` call `current_exe`, `gimli.rs:193` opens the object | | a panic with it set dies by SIGSYS; HE-008's unit leaves it unset, T04 records the death signal |

The post-seal tripwire refuses the rows marked refused above and nothing else: HE-002S DESIGN §5's list plus
`set_modified` and `is_terminal`, over `effect-gate`, `gate-sys` and `i05-protocol`. Anything that list does not name
is code review's and T04's; the Linux trace of the seal and of the steady state stays T04's.

### Carried

- HE-002C's R1-5 (a FIFO planted at a store name blocks `Dir::file`'s open until a writer appears) stays carried to
  HE-003; `Dir::file_ro` sets `O_NONBLOCK` (Q-HE2S-11 (a)), so the signed configuration's read cannot wait on one.
- HE-003: the call site (stage 1 first, only the configuration between the stages, stage 2, a distinct exit status on
  any `SealError`), a source check that no socket or thread is created before `Sealed`, an allowance or another
  mechanism for the exit if the binary crate joins the linked-source tripwire (D9), the refusal of a signed I04 port
  below 1024 (Q-HE2S-9 (a)), the socket items above, the gate binary's link check for `__membarrier`, the
  qualification of the broker without a ptrace-mode read (Q-HE2S-10 (a)), and `Debug` of a `File` (HE-002S PR review
  round 1, R1-2): no `{:?}` of a `gate-sys` `Dir` or an `effect-gate` `FileStores` (or of anything holding one) after
  the seal, or a `Debug` impl that does not format the `File`.
- HE-008: the uid, an accepted start state, the SELinux self permissions (`capability { setpcap }`,
  `process { setcap getcap setrlimit }`, and the status-file reads: `dir { search }` on `/proc` and the gate's own
  directory, `lnk_file { read }` on the `self` link, `dir { open read }` on the directory and `file { open read
  getattr }` on `status`; D2), no `process { setrlimit getrlimit }` on other domains, a `core_pattern` that is not a
  pipe or a helper that honours `RLIMIT_CORE` 0, the gate kept dumpable, no systemd seccomp option and `RUST_BACKTRACE`
  unset.
- T04: for every thread `CapInh`, `CapPrm`, `CapEff`, `CapBnd` and `CapAmb` 0, `NoNewPrivs: 1`, `Seccomp: 2` and
  `Seccomp_filters: 1`; the core limit 0/0; the installed filter equal to the published digest; SIGSYS on a refused
  call, and no core from a seccomp kill or a panic; the broker's and the inspector's reads of the gate; only the
  configuration's reads between the stages; the unit's start state; no AVC denial from the seal; the steady-state trace
  inside the program; and the cross-process `prlimit64` reach denied by SELinux. Two host-test gaps are T04's too
  (HE-002S PR review round 1, R1-7): gate-sys `seal.rs`'s own refusals (the `prctl` option allowlist, the filter length
  check, the `capget` header check) are Linux-only and exercised only on Linux, since the host `cargo test` does not
  compile the module; and `SealStep::Program` cannot be reached with the embedded programs, whose lengths are tested on
  their own (`filter_length`), so no engine test reaches it.

### Owner decisions (2026-10-13, via the lane monitor; quoted from HE-002S design revision 4, §11, §14, §15 and §18)

- **Q-HE2S-1 = (a):** a harness-onion meta packet publishes the compiled seccomp programs as data files; its layer recompiles them with the pinned v3 compiler and checks them against the published digests; R10 vendors EFFECT_GATE's two files byte-identically, gate.py pins their sha256, and the seal embeds them.
- **Q-HE2S-2 = (a), all 14:** a new small primary-lane meta packet publishes all 7 roles × 2 architectures plus edge registry record v2. It ALSO carries EDGE-2 (the R12 conformance-labs → harness-engineering edge record that rides the next registry-touching packet, owner A13) and W03-PLAN-AMEND-1 (the obligation-register amendment, owner Q-HE2B-2). HE-002S merges after it.
- **Q-HE2S-3 = (a):** HE-002S does the source re-check of the Rust 1.99.0 std paths the gate uses after the seal, recorded in MODEL_DEFINED with source lines; the Linux trace stays with T04.
- **Q-HE2S-4 = (a):** two-stage seal. Stage 1 before any input: core limit 0/0 with read-back, PR_SET_DUMPABLE 0, ambient cleared, bounding set and capset down to {CAP_SETPCAP, CAP_NET_BIND_SERVICE}. Between stages, only the signed configuration's read and check. Stage 2: drop to {kept}, no_new_privs, then the filter.
- **Q-HE2S-5 = (a):** the seal checks "Threads: 1" in /proc/self/status before stage 1, with a reviewed start-up-lint exception limited to gate-sys's seal.rs and that one path; HE-003's source check and T04's per-thread checks stay.
- **Q-HE2S-6 = (a):** download the official rust-src 1.99.0 component from static.rust-lang.org into the operator state dir and check it against the sha256 in the signed 1.99.0 channel manifest; operator-side evidence only, nothing enters R10. Conditions: unauthenticated HTTPS, a generic User-Agent, no personal data in any URL, header or UA, no token; record the URL, size, sha256 and manifest digest in a small manifest. Run it yourself, not via an agent, or with the PAUSE prefix if an agent runs it.
- **Amendment scope = yes:** add SEC-4 and HI-7 (+HE-003 call site, +HE-008 uid, unit start state and SELinux self-permissions) and SEC-QW4 (+HE-002S steady-state re-check) to W03-PLAN-AMEND-1 in slot 232, then one more light contract review round before adoption.
- **Q-HE2S-7 = (a) "Keep gate dumpable":** drop the PR_SET_DUMPABLE 0 step (amends Q-HE2S-4 (a)); keep the core limit at 0/0 with read-back. Carry to HE-008: core_pattern is not a pipe, or its helper honours RLIMIT_CORE 0. Carry to T04: a seccomp kill and a panic leave no core anywhere, and the broker's and inspector's reads of the gate succeed.
- **Q-HE2S-8 = (a):** move no_new_privs into stage 1, and repeat the "Threads: 1" check at the start of stage 2; HE-003's source check also covers the code between the stages.
- **C7 = use the existing copy:** skip the Q-HE2S-6 download and use HE-001's evidence copy tools/w03/he001/closure/evidence/rust-src-1.99.0.tar.xz (sha256 3f1f9b7e…, matching HE-001's evidence manifest; I re-checked it). Nothing is downloaded.
- **Q-HE2S-9 = (a):** require a signed I04 port ≥ 1024, so `kept` is always empty and the gate holds no capability after the seal; HE-003's configuration check refuses a lower port. Reflect it in the slot-232 carry list and the HE-003 carry.
- **Q-HE2S-10 = (a):** amend §4.3 so the gate qualifies the broker by label, cgroup, pidfd/start time and SO_PEERCRED; the broker's artifact identity comes from the observer's native-profile record (HE-004), not the gate's own /proc read. Carried to the HE-003 and HE-005 designs and to the §4.3 owner; the amendment vehicle is named later. Note: `architecture/host-interface-amendment*` is a parallel-lane ownedPath, so that packet needs my coordination. Don't create files there.
- **D2 = carried note** in slot 232's status.json (an adoption-metadata edit, no round 5); HE-008 completes the /proc/self list.

As built, Q-HE2S-7 (a) removed `PR_SET_DUMPABLE` from Q-HE2S-4 (a)'s stage 1, Q-HE2S-8 (a) moved `no_new_privs` into
it, C7 replaced Q-HE2S-6 (a)'s download, and Q-HE2S-9 (a) narrowed stage 1's set; the design's consequence for §2,
verbatim: "Stage 1 therefore reduces the bounding and permitted sets to {CAP_SETPCAP} ∩ start, stage 2 drops
CAP_SETPCAP and leaves every set empty, and the API takes no `kept` value."

Note (HE-003A3, Q-HE4-13 (a), 2026-10-16): Q-HE2S-10 (a)'s source for the broker's artifact identity, the observer's
native-profile record (HE-004), was superseded by HS43 §4.3: the broker's identity follows from its label, and HE-004
provides none. The quote above stays as given; `substrate.rs`'s module text says so now (`peers.rs`'s replaceable
expected-peer constants concern Q-HE3A-3, not the broker's identity, and are unchanged).

## HE-003A: the channel substrate (`substrate`, `peers`, `linux_os`; crate `gate-sys`: `channel.rs`, `peer_wire.rs`)

HE-003A (design revision 3 (sha256 `bc20dacc…`) with its §16 build amendment (sha256 `60e8d7da…`); design review
round 2 PASS_FOR_BUILD) builds I05-6 (the AF_UNIX SOCK_SEQPACKET listener, one channel per generation, per-frame kernel
custody, the 2-second answer bound), I07-5 (one writer session at a time on the maintenance socket, per-frame custody;
I07 v1 Channel 4's 2-second bound on MAINTENANCE_STATUS, WRITE_BEGIN and WRITE_END), SEL-5 (setsockcreate) and the
expiry clock (I05 Decision 9). It is a library: `Substrate<O: Os, I: I04Port, U: UpstreamPort>` over one `PolicyGate`,
generic over the `Os` (the system calls and the two clocks) and over two ports through which HE-003B's I04 events and
HE-003C's upstream events enter the same loop; `linux_os::LinuxOs` (Linux only) is the `Os` over gate-sys's `channel`
module, and its constructor takes `&Sealed`. No binary links it yet (HE-003D), so the ten binaries and SBOMs are
HE-002S's.

### The loop, as built

- **State** (§5.1). The substrate keeps only the connections it holds; the channel's state (`channel_state()`), the
  bound execution and its expiry (`bound_run()`), whether a writer session exists (`session_held()`), the I04
  connections' state (`connection_open()`) and the forwarded write (`pending_write()`) are read-only accessors of the
  model. After every event a held connection the model no longer holds is closed.
- **I05 connections** (§5.2): UNOPENED and none held: qualified (§4.2) and held, or a deviation before the first frame
  (R31); UNOPENED and one pending: the new one is closed unfed; OPEN: `SecondChannel` (CHANNEL_EXISTS); CLOSED (also
  after `PolicyGate::open`): `SecondChannel` (GENERATION_CHANNEL_USED). Each datagram: custody (§4.3), then the
  expiry check and the I04 port's backlog drain, then `Frame(Bytes(..))` (a truncated datagram as its first 16,385
  bytes; a zero-length one is a frame). `Eof` and any receive error are `ChannelLost`.
- **Peers** (§4.1-§4.3, `peers.rs`, owner decision Q-HE3A-3 (a)): the broker is `system_u:system_r:planeon_broker_t:s0`
  (selinux-matrix-v2 `domains[]`), uid 0 (spec §5.3), gid 0 (native-profile-v3's BROKER `gid` constant) and the cgroup
  v2 line `0::/planeon.slice/planeon-capacity-broker.service/broker` (native-profile-v3's BROKER `cgroup.path` constant
  without the cgroup filesystem's mount point; valid in the root cgroup namespace, HE-008); the writer is
  `system_u:system_r:planeon_policy_writer_t:s0`, uid 0, its gid and cgroup recorded at accept. Qualification at
  accept: SO_PEERCRED, SO_PEERSEC and SO_PEERPIDFD, then the peer's `/proc/<pid>` directory opened and read (`stat`
  field 22, the whole `cgroup` file, `attr/current`), then the pidfd must not have fired; then the process label and
  the socket label equal the expected label (one trailing NUL stripped), the uid, and for the broker the gid and the
  cgroup line set. On every frame: exactly one SCM_CREDENTIALS and one SCM_SECURITY (no MSG_CTRUNC, nothing else), its
  pid, uid and gid the qualified ones, its SCM_SECURITY byte-equal to the accept-time SO_PEERSEC bytes, the retained
  directory's start time, cgroup (expected for the broker, recorded for the writer) and process label unchanged, and
  the pidfd not fired. The control buffer is exactly `CMSG_SPACE(12) + CMSG_SPACE(L)` for the accept-time label length
  L, so a descriptor-passing message after the two is never installed (MSG_CTRUNC, a deviation).
- **The wake** (§5.6): the expiry, then the ports' due deadlines (the earlier port first); the I05 connection's
  datagrams until it would block; the I07 connection's; the pidfds (I05 then I07: the connection's datagrams are read
  first, and a connection still held whose process exited is a deviation); the ports' ready descriptors (I04 then
  upstream); the listeners (I05 then I07); then the ports register. The wait's timeout is the earliest deadline, rounded
  up to milliseconds, at most 1 second while an expiry is pending; EINTR is an empty wake.
- **Expiry** (§5.6, owner decision Q-HE3A-5 (a)): the bound run's lifetime end (`Lifetimes`, run nonce to seconds
  since the epoch) by the realtime clock, read at every check: at the start of every wake and right before any I05
  frame or I04 request is fed, `Expire` first when the clock has reached it. After `Expire` the model's `expired` is
  set and the deadline is gone (no spin); after `PolicyGate::open` the bound run and its expiry come from the journal's
  rebuild, so an expiry that passed while the gate was down is fed at the first wake.
- **Output tables** (§5.4): implemented as a `match` naming every `OutputKind` and `PolicyOutputKind` variant, so a new
  variant fails the build; every output goes to the I04 port's `apply`, then the upstream port's, then both ports'
  `sync` (with the `GateView` accessors). `RestartState` and `Restart` inside the loop stop it
  (`LoopExit::UnexpectedOutput`).
- **Exits** (§5.5): an `EventError` (the connection concerned closed first), a failed `accept4` other than EAGAIN or
  ECONNABORTED, a failed poller call or registration, an unregistered token, and a port token past 56 bits return a
  `LoopExit`; HE-003D exits the process with a distinct status, and the restart is deny-first.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R31 | A deviation before the first frame (at accept, or on the first datagram's custody, with the model's channel UNOPENED): the substrate feeds `PeerChanged`, which the model answers with nothing and which does not hold the generation, then `ChannelLost`, so `["CHANNEL_ENDED", "BEFORE_FIRST_FRAME"]` is journalled (output `{"channelEnd": "UNUSED"}`), the channel is CLOSED, the generation's state is kept and no later connection is accepted (the generation's one channel is used, as for a connection that ends before its first frame, T86) | DESIGN §5.3; owner decision Q-HE3A-4 (a) |
| R32 | An I07 writer connection that fails qualification at accept is closed without feeding the model (no `WConnect`, no session, nothing journalled). Sessions are one at a time, not one per generation, so a qualified writer may connect later | DESIGN §5.3, §5.8; Q-HE3A-4 (a) |
| R33 | ANSWER_LATE (I05): an answer is measured on the monotonic clock from the `recvmsg` that returned its request to its send and is never sent once 2 seconds have passed; the substrate feeds `Event::AnswerLate`, which on an OPEN channel closes it fatally with `ANSWER_LATE`: HELD in every state (an orderly CLOSED or INVALIDATED generation too, never the broker's orderly end), journalled `["INVALIDATED", "ANSWER_LATE", "HELD"]`, armed actions denied (as R1). On a channel that is not OPEN it is an `EventError` (R3's rule), which the substrate never feeds. Residual (not closed): the time a datagram waits in the socket queue before `recvmsg` is not counted; T04 measures the bound under load | DESIGN §5.7; owner decision Q-HE3A-2 (b) |
| R34 | ANSWER_LATE (I07): the answers to MAINTENANCE_STATUS, WRITE_BEGIN and WRITE_END (read from the response frame's `operation`; a frame the substrate cannot read is bounded too) carry the bound; a WRITE_OBJECT answer (a refusal, or the deferred outcome) does not (the write bound is the upstream port's). A late one is never sent; `PolicyEvent::WAnswerLate` then, in N12's order: the outstanding write aborted (none on these answers; with `WRITER_PROTOCOL_FAILURE`, as every other fatal session end aborts it), `INVALIDATED` with the gate's own reason (`["INVALIDATED", "ANSWER_LATE", "HELD"]`, not WRITER_PEER_DEVIATION), the generation HELD, `["WRITER_SESSION_ENDED", "FATAL"]` and, for an owning session whose maintenance has not ended, `MAINT_ENDED` `SESSION_FATAL`; output `{"sessionEnd": "FATAL", "maintenance": .., "fatal": "ANSWER_LATE"}` (`WriterFatal::AnswerLate`). Without a session it answers `{}` (as W_PEER_CHANGED) | DESIGN §5.7, B4; Q-HE3A-2 (b) |
| R35 | A failed send (B1): EAGAIN (under lockstep a full buffer means the peer stopped reading), EPIPE, ECONNRESET or any other errno is a peer failure; the answer is never retried: the connection is closed and `ChannelLost` (PEER_LOST and HELD outside an orderly state, `CHANNEL_ENDED ORDERLY` in one) or `WChannelLost` (the session ENDED) is fed. `MSG_NOSIGNAL` is set (std already ignores SIGPIPE) | DESIGN §3, §12 B1 |
| R36 | The liveness argument (A6): SO_PEERPIDFD gives a pidfd for the struct pid the kernel recorded at `connect`, with no window between the credentials and the pidfd; the `/proc/<pid>` directory opened by number names whatever process held that number at the open; the pidfd not having fired after the open proves the recorded process was still alive then, so the directory is that process's, and it stays bound to it (after the process is reaped, reads through it fail and never reach a process that reused the number). A frame read after its sender exited therefore fails the retained directory's reads (once the sender is reaped) or the pidfd probe (the pidfd fires at the exit), whatever pid its credentials carry, even the qualified number reused by another process (the argument does not rely on the pid the kernel reports for an exited sender; T04 may confirm the reported value): a broker that exits with a frame unread ends the channel fatally, never orderly (under lockstep it never does). A pidfd `ppoll` error, POLLERR or POLLNVAL counts as an exit (a deviation). HE-003A2 (R79, D1-11): the writer's `exe` link is read at check time through the same bound directory, after the label and uid comparison and before the probe, on accept and on every I07 frame, so the argument covers that read too. An exec by the holder keeps the pid and changes the link (and, on a domain transition, the label): caught on that frame. A zombie or reaped writer gives an error or an empty link (refused), and the pidfd then reports the exit. An exec away and back between a frame's send and its check is not seen by the check: it is bounded by matrix v5's `execute_no_trans` closure for `planeon_policy_writer_t` and the writer's no-exec duty (O-W03-WRITER-EXE). Replacing the binary under the same path is caught only through the kernel's rendering of the link (`" (deleted)"` or the new name): R37's residual | DESIGN §3, §4.2, §4.3 |
| R37 | The I07 custody gap: until the writer's executable check lands (owner decisions Q-HE3A-1 (c) and Q-HE3A-1b (a), below; decided, open), the writer is bound by the per-frame process label, cgroup, pidfd and start time, SO_PEERCRED and the per-frame credentials, while I07 v1 Channel 2 names the enrolled artefact. No HE-003A code reads a peer's executable. **Closed by HE-003A2** (R79-R83): the gate reads the writer's `exe` link with `readlinkat` on the retained process directory, on accept and on every I07 frame, and requires byte-exact equality with the enrolled path of the signed configuration (format v2); a failure at accept closes the connection unfed (R32), during a session it is N12. Residual: the check binds the path name the kernel renders for the running image (relative to the gate's root, through the writer's mount tree, symbolic links resolved, `" (deleted)"` after an unlink), not the file's contents; the fs-verity digest is enforced at enrollment (HS43 §4.3, `HOST_INTERFACE_SPEC.md:321-324`), and the conditions under which the enrolled path renders as itself are HE-007's and HE-008's (carried in the HE-003A2 section) | DESIGN §1, §4.3 |
| R38 | `Debug` and descriptors: `gate-sys`'s `Dir` and `effect-gate`'s `FileStores` have manual `Debug` impls (the type name; for `FileStores` also the generation), and `Listener`, `Conn`, `PidFd`, `Poller`, `ProcDir` and `SockCreate` print their type name only. `tools/gate.py` refuses `derive(Debug)` (also under `cfg_attr`) on a struct or enum of the linked crates whose field types mention `File`, `Dir`, `FileStores`, `Conn`, `Listener`, `Poller`, `PidFd` or `ProcDir` (field and variant names are not types); manual impls, direct formatting (`{:?}`, `expect_err`, `assert_eq!`) and a derived generic type instantiated with a hazard type (`#[derive(Debug)] struct Wrap<T> { inner: T }` used as `Wrap<File>`) are code review's. HE-003A2 (D1-10): for `Debug` of a std `File` this means the derive over a `File`-holding type is refused by the gate, and direct formatting stays code review's | DESIGN §8, A10 |
| R39 | Refused by the linked-source tripwire: a top-level std group or glob (`std::{..}`, `std::*`) and a nested std glob (`std::…::*`, as `std::io::prelude::*`), with the renames and the globs through a name imported from std (HE-002S PR review R1-2 and R2-1). Left to code review, besides the forms listed in the HE-002C and HE-002S sections: type aliases (`type F = File;`, for the `Debug` rule too) and qualified paths such as `<T>::f` (HE-002C PR review round 3, R3-3) | DESIGN §8 |
| R40 | musl's `accept4` falls back to the killed `accept` on EINVAL or ENOSYS (`accept4.lo`), so the gate issues `accept4` through `syscall` (288 on x86_64, 242 on aarch64) and never calls musl's `accept4`; musl's `socket` retries without the flags and then uses `fcntl` (allowed), and `epoll_pwait` falls back to `epoll_wait` only on ENOSYS (A14). HE-003A2 (D1-6): musl's `readlinkat` has no fallback, so `Dir::read_link` calls the wrapper itself (no `syscall` branch, so no new FOREIGN_ITEMS symbol beyond `readlinkat` and no Linux-only constant). Evidence, from the pinned `libc.a` read-only (members extracted with a stdlib `ar` reader, disassembled with the Command Line Tools' `llvm-objdump -dr`): `readlinkat.lo` (x86_64 member sha256 `e1da195a75319090…`, 3744 bytes; aarch64 `32cee367bb6a4383…`, 3784 bytes) sign-extends the dirfd and passes it otherwise unchanged (`movslq %edi,%rdi` / `sxtw x0, w0`), issues 267 (`movl $267,%eax; syscall`) / 78 (`mov x8, #78; svc #0`) and returns through `__syscall_ret`: no `AT_FDCWD` substitution, no call of `readlink`, not a cancellation point; a size of 0 is replaced by a 1-byte stack buffer whose positive count is returned as 0, a path `read_link` never takes (it refuses an empty buffer before the call). `readlink.lo` issues 89 on x86_64 and, on aarch64, 78 with `x0 = -100` (`AT_FDCWD`), which v4 kills by its argument | DESIGN §2, §3 |
| R41 | A bound run with no lifetime in the `Lifetimes` input, and a realtime clock that cannot be read, expire at once (`Expire` at the next check; fail closed). A backward step of the realtime clock never fires the expiry early, a forward step is acted on within the 1-second cap and before the next frame or request | DESIGN §5.6 |
| R42 | The journal file's decoder (`frame.rs`) knows `ANSWER_LATE` among the fatal reasons, so `["INVALIDATED", "ANSWER_LATE", "HELD"]` reads back as written after a process restart (not TORN), the restart is HELD, the state the record names, and the reopened journal's digest, over the records before the restart's own RESTARTED record, equals the digest before the restart (reworded by HE-003B: HE-003A PR review round 3, R3-1; `tests/answer_late.rs` digests the records before RESTARTED). `frame.rs` joined HE-003A's paths for this (the design's path list was amended after the build) | DESIGN §10 (amended) |

### Code and audit

- `gate-sys/src/channel.rs` (Linux only; with `openat.rs` and `seal.rs` the only places of the workspace that may hold
  `unsafe`): one private `unsafe extern "C"` block declaring exactly `socket`, `bind`, `listen`, `setsockopt`,
  `getsockopt`, `recvmsg`, `sendmsg`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `ppoll` and `syscall`; each call in
  its own `unsafe` block with its own `// SAFETY:` argument behind the safe functions `SockCreate::set` and `clear`,
  `listen_seqpacket`, `accept`, `peer`, `ProcDir::open` and `read`, `PidFd::exited`, `recv`, `send` and `Poller`'s
  `new`, `add`, `modify`, `delete` and `wait`. The sockcreate context is written with its trailing NUL in one `write`
  and cleared by one zero-length `File::write` (a guard clears on drop; an explicit `clear` reports a failure, which
  fails the listener). Compile-time size, alignment and offset asserts cover `sockaddr_un` (110/2), `ucred` (12/4),
  `iovec` (16/8), musl's `msghdr` (56/8; `msg_iovlen` at 24 and `msg_controllen` at 40, each 32-bit with padding),
  `epoll_event` (12/1 packed, data at 4, on x86_64; 16/8, data at 8, on aarch64), `pollfd` (8/4) and `timespec`
  (16/8), checked by both musl release builds. `gate-sys/src/peer_wire.rs` (portable, no `unsafe`) holds the control
  parser, the label rule, the `stat` and cgroup parsers and the buffer sizes, host-tested with fixed byte vectors.
- `Dir::file` opens `O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY` (owner decision Q-HE3-4 (a); HE-002C's R1-5 is
  closed): `O_NOCTTY` keeps the gate, a session leader under systemd, from acquiring a controlling terminal through a
  terminal node planted at a store name, and `O_NONBLOCK` keeps an open of a device node from waiting; neither changes
  `pread`, `pwrite`, `fsync` or `flock` on a regular file, and the regular-file check refuses anything else. The host
  tests pin the values and bits; the behaviour is T04's. `Dir::sub(name)` opens one directory component
  (`O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW`) with the store-name check.
- `tools/gate.py`: `channel.rs` joins the files allowed `unsafe` and has its foreign-symbol allowlist (the twelve
  above); the `std::os::fd` items are allowed in `openat.rs` and `channel.rs` only (effect-gate holds gate-sys's opaque
  types and names no descriptor); the start-up lint's exceptions are a per-file list of exact expressions, each removed
  once (`seal.rs`: the status read; `channel.rs`: `Dir::at("/proc/thread-self/attr")` and
  `Dir::at(&format!("/proc/{}", pid))`), so every other new file and its tests say "the proc filesystem" or "the cgroup
  filesystem"; the `derive(Debug)` rule of R38; and HE-002C PR review round 3's R3-2 (1)-(4): every workspace member is
  `crates/<name>`, `crates` is not a symlink, the crates effect-gate links (its path dependencies, transitively, with
  itself) are exactly effect-gate, gate-sys and i05-protocol, and the workspace edition is 2024 and every member
  inherits it (the unsafe tripwire relies on edition 2024's `unsafe extern` and `#[unsafe(no_mangle)]`), with no
  target table of a member manifest (`[lib]`, `[[bin]]`, `[[test]]`, `[[bench]]`, `[[example]]`) giving its own
  edition (HE-003A PR review round 1, R1-1). The contract table stays at 15 files.
- Departures from the design, besides R42: the `Os` trait has no random source (DESIGN §5 lists `getrandom` among what
  it wraps, but no substrate decision needs randomness: `WConnect`'s challenge is unused by the model); and a port
  registers its descriptors through `SourceId`s its `Os` gives it, since HE-003A's ports are the tests' fakes (the
  Linux `Os` refuses every port registration until HE-003B and HE-003C add their sources).

### Constants and their evidence (for T04)

From the pinned musl 1.2.5 `libc.a` (x86_64 sha256 `e699c64b…`, aarch64 `b03473b6…`), where its code shows the value
(llvm-objdump of the named members):

| Constant | x86_64 / aarch64 | Evidence |
|---|---|---|
| `accept4` system call | 288 / 242 | `accept4.lo` passes it to `__syscall_cp`, and falls back to `accept` on EINVAL or ENOSYS |
| `AF_UNIX` | 1 | `syslog.lo` (`__openlog`) calls `socket(1, 0x80002, 0)` |
| `SOCK_CLOEXEC`, `SOCK_NONBLOCK` (= `EPOLL_CLOEXEC`, `O_NONBLOCK`) | 0x80000, 0x800 | `socket.lo` and `accept4.lo` test exactly these bits (mask 0x80800) before their `fcntl(F_SETFD, FD_CLOEXEC)` and `fcntl(F_SETFL, 2048)` fallbacks |
| `MSG_NOSIGNAL` | 0x4000 | `res_msend.lo` passes 16384 to `sendto` and `sendmsg` |
| `MSG_DONTWAIT` | 0x40 | `netlink.lo` passes 64 to `recv` |
| `POLLNVAL` | 0x20 | `__libc_start_main.lo` (`__init_libc`) tests bit 5 of `revents` at offset 6 of `struct pollfd` |
| `O_NOCTTY` (`Dir::file`) | 0o400 (macOS 0x20000, SDK `sys/fcntl.h`) | `openpty.lo` opens the multiplexer with `O_RDWR|O_NOCTTY` = 0x102 |
| `struct msghdr` padding | offsets 28 and 44 | `recvmsg.lo` and `sendmsg.lo` zero them in their copy (and `sendmsg.lo` each `cmsghdr`'s padding at offset 4) |
| other system calls | `socket` 41 / 198, `bind` 49 / 200, `listen` 50 / 201, `setsockopt` 54 / 208, `getsockopt` 55 / 209, `recvmsg` 47 / 212, `sendmsg` 46 / 211, `epoll_create1` 291 / 20, `epoll_ctl` 233 / 21, `epoll_pwait` 281 / 22, `ppoll` 271 / 73 | the wrappers' immediates (for T04 and the EFFECT_GATE filter; the code names none of them) |

From the kernel UAPI (the code shows none of them; T04 confirms): `SOCK_SEQPACKET` 5 (`linux/net.h`); `SOL_SOCKET` 1,
`SO_PASSCRED` 16, `SO_PEERCRED` 17, `SO_PEERSEC` 31, `SO_PASSSEC` 34, `SO_PEERPIDFD` 77 (asm-generic `socket.h`, used by
both architectures; SO_PEERPIDFD needs Linux 6.5); `SCM_RIGHTS` 1, `SCM_CREDENTIALS` 2, `SCM_SECURITY` 3, `MSG_CTRUNC`
0x8, `MSG_TRUNC` 0x20, `MSG_CMSG_CLOEXEC` 0x40000000 (`linux/socket.h`); `EPOLL_CLOEXEC` 0x80000 (`linux/eventpoll.h`,
`O_CLOEXEC`), `EPOLL_CTL_ADD` 1, `EPOLL_CTL_DEL` 2, `EPOLL_CTL_MOD` 3, `EPOLLIN` 0x1, `EPOLLOUT` 0x4, `EPOLLERR` 0x8,
`EPOLLHUP` 0x10 (`linux/eventpoll.h`); `POLLIN` 0x1, `POLLERR` 0x8 (asm-generic `poll.h`). `struct epoll_event` is
packed on x86_64 only (the kernel's `EPOLL_PACKED`, musl's `__packed__`). `AT_FDCWD` is not used by `channel.rs`. The
socket contexts are `system_u:object_r:planeon_i05_socket_t:s0` and `system_u:object_r:planeon_i07_socket_t:s0`, the
paths `/run/planeon/live-proxy/effect-admission.sock` and `/run/planeon/maintenance/policy-write.sock` (contract
candidates).

### Carried

- HE-003D: one `PolicyGate` per process and a new generation only in a new process (R30's precondition); the production
  journal and marker directories; the process exit on a `LoopExit`; the mutual qualification record and how
  `peerQualificationDigest` relates to the identity the substrate keeps (`QualifiedIdentity`, §4.4); the `Lifetimes`
  input from the gate's own copy of the signed capacity inputs, with a configuration refused when a run has none. A
  standing duty (R42, built here): every later `FatalReason` joins `frame.rs`'s fatal-reason table (`FATAL_REASONS`).
- **Closed by HE-003A2** (R79-R85; HE-007's obligations (a)-(c) below stay carried, with the rest of the HE-003A2
  section's carried list). The writer's executable check (Q-HE3A-1 (c), Q-HE3A-1b (a); decided, open), after the chain the owner set: (1) a
  seccomp allowlist amendment adding the call to EFFECT_GATE with a first argument other than `AT_FDCWD` only (parallel
  lane, with or after the slot-234 §4.3 amendment); (2) republished EFFECT_GATE programs and edge record v3 (primary
  lane); (3) the R10 re-vendor and the check itself (HE-003D or HE-003A2). HE-007's obligations for it: (a) the writer's
  real, effective and saved uid and gid are 0; (b) it stays dumpable at every frame; (c) its permitted capability set is
  empty before it connects.
- HE-008: empty runtime directories at every start (`RuntimeDirectory=planeon/live-proxy planeon/maintenance`,
  `RuntimeDirectoryMode=0700`, `RuntimeDirectoryPreserve=no`, both `planeon_run_t`), `UMask=0177`, no private cgroup
  namespace for the gate's unit; the gate's own proc entries for its sockcreate attribute and `process setsockcreate`;
  the socket permissions on `planeon_i05_socket_t` and `planeon_i07_socket_t` and the two socket files' types; the
  peer reads (`process getattr` on `planeon_broker_t` and `planeon_policy_writer_t`, `attr/current` included) and
  whether the ignored ptrace-mode read check on that open is audited.
- Refinement of the HE-008 item above, which stays as history (HE-004B1, from the owner's decision "systemd cleans" and the lane monitor's Q-SOL-7 (a), both 2026-10-17):
  `RuntimeDirectory=` removal is per unit and not reference-counted, so a listener unit with
  `RuntimeDirectoryPreserve=no` would remove the other roles' live sockets in the shared directory. Instead a
  separate directory unit, ordered before the listeners and pulled in by each (`After=` and `Requires=` on it; ordering
  alone does not start it), owns `/run/planeon/live-proxy` (`RuntimeDirectory=`, `RuntimeDirectoryPreserve=yes`,
  mode 0700) and the gate's, broker's and observer's units do not list it; each
  listener unit removes only its own socket path in `ExecStartPre=` (`rm -f`), running as `init_t` under the grant
  the owner put into the matrix successor ("Into matrix v6"); `/run/planeon/maintenance` (I07, the gate only)
  follows the same pattern or is owned by the gate's unit alone; file contexts label `/run/planeon` and both
  subdirectories `planeon_run_t`. Every role still binds after its seal and never unlinks. T04's restart after a
  crash then checks the pre-start removal (as `init_t`, no transition) instead of empty runtime directories.
- T04: the listeners' labels as seen through SO_PEERSEC from a client and their 0600 mode; the real broker's and
  writer's custody; SCM_CREDENTIALS and SCM_SECURITY on every datagram (a zero-length one too); SO_PEERPIDFD;
  reading `attr/current` of the broker and the writer (no ptrace-mode check blocks it); an exec'd holder detected by
  the process label; the pidfd on exit; a refused second connection; the 2-second bound under load; a restart after a
  crash (empty runtime directories); the constants above; and that no killed call is reached (the steady-state trace).

### Owner decisions (2026-10-14, owner via the lane monitor; quoted from HE-003A design revision 3, §13)

- Q-HE3A-1 = (c) "readlink exe": the gate checks the I07 writer's executable by readlink of /proc/<pid>/exe. This was NOT your recommendation, and it needs a seccomp amendment: EFFECT_GATE's v3 program kills readlink, `architecture/seccomp*` is a parallel-lane path, and the compiled EFFECT_GATE programs from slot 232 would have to be recompiled, republished and re-vendored. Before folding it in, please check feasibility and send me: (1) the exact amendment chain (which packets, which lane, in what order, and whether it gates HE-003A's merge); (2) whether the readlink can succeed at all under the ptrace capability-subset rule (HE-002S D1). The sealed gate holds no capability (Q-HE2S-9), so if harness-policy-write's permitted set is non-empty, /proc/<pid>/exe is unreadable whatever seccomp allows. If (2) makes (c) infeasible, I'll take that back to the owner with the facts. Don't switch options on your own.
- Q-HE3A-2 = (b): new R10-defined fatal ANSWER_LATE; never sent late; the generation is HELD in every state; journalled as the gate's own failure.
- Q-HE3A-3 = (a): cited R10 constants (matrix-v2 labels, native-profile-v3 broker-leaf constant, spec §5.3 uids), passed as an argument so a signed or HE-004 source can replace them; T04 confirms them.
- Q-HE3A-4 = (a): a pre-first-frame deviation uses the one channel: PeerChanged then ChannelLost, CHANNEL_ENDED UNUSED, no reconnect, disclosed in MODEL_DEFINED; an I07 writer failing qualification at accept is closed without a session.
- Q-HE3A-5 = (a): a separate substrate input (run nonce → signed lifetime end) built by HE-003D from the signed capacity inputs, with one per run required.

"Fold Q-HE3A-2..5 into rev 2 now; hold Q-HE3A-1's part until (1) and (2) are answered."

- Q-HE3A-1b = (a) "No, merge HE-003A first". HE-003A merges with the writer bound by the per-frame process label, cgroup, pidfd and start time, SO_PEERCRED and per-frame credentials. The Q-HE3A-1 (c) exe check (readlinkat on the retained /proc/<pid> dir fd, "exe") is recorded as decided but open, and lands in the R10 packet after the chain. No readlinkat code goes into HE-003A. Record it verbatim and dated, and carry: the chain: (1) a seccomp allowlist amendment adding readlinkat to EFFECT_GATE (parallel lane, with or after the slot-234 §4.3 amendment that states the duty); (2) republished EFFECT_GATE programs plus edge record v3 (your lane); (3) the R10 re-vendor plus the writer exe check (HE-003D or HE-003A2); HE-007 obligations a-c: writer real/effective/saved uid and gid all 0; dumpable kept; permitted set empty before connect. T04 confirms. (2026-10-14, owner via the lane monitor.)

## HE-003B: the I04 TLS 1.3 mutual server (crate `gate-tls`; `effect-gate`: `net`, `linux_net`; `gate-sys`: `tcp.rs`, `inet.rs`)

HE-003B (design revision 3, sha256 `4274603c…`, with its build amendments §17 (Q-HE3B-26 (a)), §18 (Q-HE3B-27 (a)), §19
and §20; design review round 2 PASS_FOR_BUILD) builds the I04 server half of I05-3 and HI-10's connection stamping
C1-C7: the gate's KUBERNETES_API_PROXY listener (TLS 1.3 with mandatory client certificates), HTTP/1.1 framing that
hands the model the exact head, the body digest and the client certificate digest, and the exact rendering of the
response the I04 client receives. It is a library: `gate_tls::I04Server<N: StreamNet>` is the substrate's `I04Port`; no
binary links it yet (HE-003D), so the ten binaries and SBOMs are unchanged. HE-003C builds the upstream half.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R43 | Stamp at accept: every `accept4` on the I04 listener (at most 64 per readiness, and in the drain before every I05 frame) feeds `Backlog` and then `Accept` for the new connection before any TLS byte is read, so its stamp is the action armed when the kernel connection was accepted. The drain accepts until the queue is empty; if it cannot (an accept error other than EAGAIN, EINTR, ECONNABORTED and the TCP network errors, or more than 1,024 accepts in one drain), the loop stops with `LoopExit::Port` before the frame is fed. Over-cap connections drained before a frame are closed unfed. Residual: a connection that completes its TCP handshake after the drain and before the ARM record is accepted later with the new stamp; it cannot carry a buffered stale request, because with TLS 1.3, no early data, no resumption and no server-side TCP Fast Open (the listener sets none; HE-008 keeps the kernel's off) no request byte precedes the gate's handshake flight, which follows the accept. A request on it is a new send by the server, the resolved spec's §6.3 residual. A sustained connect flood during a pre-frame drain ends the generation: the loop stops, HE-003D exits, the restart is deny-first and the generation's single I05 channel is spent (fail closed; under the loopback-or-firewall assumption, HE-008; T04 measures it). Connection names are `i04-<n>`, never reused within a process | C2, C3; DESIGN §4.2, §6.3, §7.1 |
| R44 | `Event::Disconnect { conn }` (R10-defined): fed only when the I04 port closes, on its own, a model-held connection on which it fed no request (TLS refused, a deadline, an oversize head or a truncated request, EOF or reset, no client certificate). The model removes that connection's entry; no counter changes and nothing is journalled; output nothing. A connection the model closed itself (a flush, a deny) is closed by the port without a `Disconnect` and stays as a CLOSED entry, at most the 16-connection cap per flushing event; the model rule still accepts a closed entry with no request (a defensive branch the port never reaches). An unknown connection, or one with a request, is `EventError` (R3) | DESIGN §4.3; Q-HE3B-14 |
| R45 | At most 16 I04 connections are held; one accepted beyond that is closed at once and never fed: it has no stamp and never reaches TLS. Network exposure: the listener is meant for a loopback address or a firewalled one (HE-008); on a routable address mTLS, the cap, the accept bounds and the deadlines are its only protection. Under either assumption a sustained connect flood during a pre-frame drain ends the generation (fail closed, R43), which T04 measures | DESIGN §7.1, §7.4; Q-HE3B-21 |
| R46 | The TLS profile: TLS 1.3 only (no other version compiled in: gate-tls's registry lines are pinned and the gate refuses any member's `[features]` table, PR review R1-3); client authentication mandatory against the configured DER trust anchors, no CRLs; no session storage, no tickets, so no resumption; no early data and no half-RTT data; ALPN `http/1.1` only (a client offering none proceeds); the three TLS 1.3 suites and X25519, P-256, P-384 of the ring provider, set explicitly; no key log, no secret extraction; the server key PKCS#8 DER only. One builder serves production and the tests: `ServerConfig::builder_with_details(provider, time)` takes the time provider as an argument (§20) | C1; owner decisions Q-HE3B-5 (a), Q-HE3B-6 (a); Q-HE3B-20 |
| R47 | The certificate digest fed with a request is `sha256:` and the lowercase hex SHA-256 of the client's leaf certificate DER, as presented in the handshake that verified it; the model compares it with the run's `serverCertificateDigest` | C4; Q-HE3B-15 |
| R48 | Request framing: the head is the bytes through the first CRLF CRLF, at most 16,384; the body length comes from exactly one `Content-Length: <canonical decimal ≤ 16384>` line, or is zero with no length line (then the body digest is absent); any other length or Transfer-Encoding line makes the head unframeable, and it is fed at once without a body digest, so the model refuses and counts it. A head that is not UTF-8 is fed lossily. An oversize head, and a framed head whose body is truncated by the deadline, EOF or a reset, are refused as `Disconnect` and not counted (no request reached A1). This is the gate-side reading of MET-REPAIR-009's refusal of surplus and truncated data (:157-161). A manifest larger than 16,384 bytes can never be forwarded (HE-003D refuses one in the configuration) | I05 v3 Decision 4; MET-REPAIR-009 :157-162; Q-HE3B-25 |
| R49 | One request per connection: after the request is fed the port never gives the connection's bytes to rustls again; bytes after the request's end are discarded unparsed, and the connection closes after its one response (MET-REPAIR-009 :157-161, surplus data, read on the gate's side) | C1; Q-HE3B-17 |
| R50 | Deadlines on the monotonic clock: the handshake within 10 s of accept, the whole request within 10 s of the handshake, the relay and its linger within 10 s of the relay's start. A missed deadline closes the connection (`Disconnect` before a request; nothing after it). The upstream bound is HE-003C's | MET-REPAIR-009 :162-166; Q-HE3B-16, Q-HE3B-19 |
| R51 | Closing: a refused request gets TLS `close_notify` and no HTTP byte; a connection the model holds closed closes at the next sync, exactly once, except one relaying or lingering after its response; an upstream outcome that is not relayed (lost, timed out, aborted, late) closes the consumed connection without a byte; a client gone while its request is in flight is closed and its relay skipped. After a relayed response the gate sends `close_notify`, shuts its write side once rustls has nothing left to write (at the deadline it closes without), and reads and discards until EOF or the deadline within the per-wake read budget, so a client's unread surplus cannot turn the close into a reset that destroys the response | I05 v3 Decisions 1, 6, 12; HE-002B R1-1's I04 analogue; Q-HE3B-17, Q-HE3B-18 |
| R52 | The response rendering: `HTTP/1.1 <status> <reason>`, `Content-Type: application/json`, `Content-Length` (none for 204 and 304, which need an empty body), `Connection: close`, then the body unchanged; status 200-599; reason from a closed table of RFC 9110 §15's registered phrases, else empty; body at most 4,194,304 bytes; no upstream header is relayed; a status or size outside these closes without a byte | MET-REPAIR-009 :157-162; DESIGN §6.2 |
| R53 | The exchange board: the request staged when it is fed (an occupied slot is a port failure), confirmed by `Forward`, dropped by `Close`. The response is staged only through `stage_response`, which computes the body digest and builds the `UpstreamResponse` event from the staged status, digest, UID and resourceVersion, so the values the model journals are those of the bytes relayed. The I04 port relays it only on `Upstream { relayed: true }`, after checking that it names the connection in flight and that the body hashes to the staged digest; every `Upstream` output and `LateUpstream` remove it; at most one of each at a time | I05 v3 Decisions 1, 2; DESIGN §7.5 |
| R54 | Vendored crates (rustls 0.23.46, ring 0.17.14 and their closure) are outside the lexical tripwires and pinned file by file by the vendor table. gate-tls's own sources pass the TLS deny-list, matched case-sensitively and tolerant of whitespace around `=`, `(` and `::`, over the raw text (no `KeyLogFile`, `SSLKEYLOGFILE`, `KeyLog`, `key_log`, PEM reader, process-default provider or default-provider builder (`::builder(` and `builder_with_protocol_versions`; PR review R1-2), `danger` module, unauthenticated or no client authentication, session cache, `Ticketer`, secret extraction) and, read with comments removed, set `max_early_data_size = 0`, `send_tls13_tickets = 0`, `send_half_rtt_data = false` and `NoServerSessionStorage` exactly once, and `tls.rs` names `with_cert_resolver(` and `SingleCertAndKey::from(` exactly once each (§20). The build's inventory of the std paths and libc calls the 11 linked crates name, with each occurrence's reachability from gate-tls judged by hand from its rustls entry points, is recorded below; it is a review record, and T04's trace is the proof. Their run-time system calls on the gate's paths are `getrandom` and `clock_gettime` beside memory allocation. HE-003D adds a symbol inventory of the binary with justified exceptions | DESIGN §2.6, §2.9; G4, G10 |
| R55 | getrandom's file fallback is compiled out (`linux_disable_fallback`); the gate's randomness is the `getrandom` system call only, flags 0 | Q-HE3B-12 |
| R56 | Port failures: a port's `failure()` stops the loop with `LoopExit::Port(owner, reason)` after the event, call or wake step that set it: checked after every event's output has been applied, wired and synced, after every port call, and before every wait; before a drained I05 frame is fed. HE-003D exits the process, and the restart is deny-first | DESIGN §4.2; Q-HE3B-13 |
| R57 | Model-held connections: an accepted I04 connection counts as held by the model from the first sync that sees it open (the sync right after its `Accept`); the port's sync never closes a connection before that, and a wake that ends with one unconfirmed stops the loop. A `Fed` connection the model closes before its request is processed (an expiry fed first) is closed once and its request is refused CONNECTION_CLOSED | DESIGN §7.2; Q-HE3B-24 |
| R58 | The server key: `TlsServerInputs` holds it in `Zeroizing`, so every drop path clears it; the key is consumed first, moved (not copied) into rustls, whose ring provider zeroizes its own parsing copy; `TlsServerInputs` prints lengths only, and `derive(Debug)` is refused on it and on rustls's key and configuration types; gate-tls never formats them. Residual: ring's parsed key pair keeps the key for the process's life without zeroization; the gate dumps no core (RLIMIT_CORE 0/0) though it stays dumpable by design (Q-HE2S-7 (a)), and selinux-matrix-v2 assertion A34 (no domain ptraces `planeon_gate_t`) bounds live-memory reads | DESIGN §5.1, §20; D1-4 |

### Code and audit

- `gate-sys/src/tcp.rs` (Linux only; with `openat.rs`, `seal.rs` and `channel.rs` the only places of the workspace that
  may hold `unsafe`): one private `unsafe extern "C"` block declaring exactly `socket`, `setsockopt`, `bind`, `listen`,
  `recv`, `send`, `shutdown` and `syscall`, each call in its own `unsafe` block with its own `// SAFETY:` argument behind
  `listen_tcp` (port ≥ 1024 checked before any call; `SO_REUSEADDR`; `IPV6_V6ONLY` for IPv6; the exact address length;
  no other TCP option), `accept_tcp` (`accept4` through `syscall`, no peer address; EAGAIN empty, EINTR retried,
  ECONNABORTED and accept(2)'s network errors skipped, anything else a failure), `TcpConn::recv` (an empty buffer
  refused before the call), `send` (`MSG_DONTWAIT|MSG_NOSIGNAL`) and `shutdown_write`. `TcpListener` and `TcpConn` hold
  an `OwnedFd`, print their type name only, and give `channel.rs`'s poller the descriptor through a crate-private
  accessor (`Watched::TcpListener`, `Watched::TcpConn`: the only change to `channel.rs`). Compile-time asserts cover
  `sockaddr_in` (16/4; port at 2, address at 4) and `sockaddr_in6` (28/4; flowinfo 4, address 8, scope 24), checked by
  both musl release builds. `gate-sys/src/inet.rs` (portable, no `unsafe`) parses the literal authority (`a.b.c.d:port`
  or `[v6]:port`, RFC 4291 text forms, no zone, port 1-65535, at most 64 characters), host-tested.
- `effect-gate`: `net.rs` (portable) defines `StreamNet` (listener, accept, recv, send, `shutdown_write`, close,
  monotonic). `linux_net.rs` (Linux only) is the single-threaded stream table (`NetTable`, `SharedNet`) with source
  numbers never reused, `NetTable::listen_i04(&net, &Sealed, &address)` (backlog 16) and `LinuxStreams`; every
  `RefCell` borrow is a `try_borrow`. `LinuxOs::with_net` resolves a port's `SourceId` through the table and refuses one
  another owner holds; `LinuxOs::new` still refuses every port request. `Event::Disconnect` (R44), the provided
  `Port::failure` and `LoopExit::Port` (R56).
- `gate-tls`: `tls.rs` (`TlsServerInputs`, `server_config`, `certificate_digest`), `http1.rs` (`frame`,
  `render_response`), `exchange.rs` (the board) and `i04.rs` (`I04Server`). The root forbids `unsafe_code`.
- `tools/gate.py`: `check_cargo_config` (formerly `check_linker`: exactly `[net]`, `[target]`, `[source]` and `[env]`,
  `[env]` derived from `toolchain.json`'s `cToolchain`); the Command Line Tools' clang version and SDK, the pinned
  compiler and archiver, `xcode-select -p` and the first `cc` and `ar` on `PATH` as failing checks; `check_vendor`
  against the vendor table (`VENDOR_TABLE_SHA256`); `check_workspace` admitting gate-tls's three exact registry lines
  only and a lock whose registry packages are exactly the table's rows with their checksums and dependency lists, no
  `[patch]` or `[replace]`; `check_workspace_shape` over effect-gate's and gate-tls's closures; `tcp.rs` among the files
  allowed `unsafe` and `std::os::fd` items, with its eight foreign items; `TcpListener`, `TcpConn`, `NetTable` and the
  secret types in the `Debug` rule; `check_tls` (the deny-list and the exactly-once settings); `vendor/` skipped by the
  source scans; the SBOM rule for vendored components (none until HE-003D links gate-tls). `tools/test_gate.py` has a
  case per rule.
- Departures from the design, each within its intent: `StreamNet` gains `shutdown_write` (§7.1 needs it; §4.1 listed
  the other six methods); `NetTable::listen_i04` returns the listener's source; the substrate checks `failure()` after a
  `due` or `ready` call before feeding that call's events (as it does for the drain); the early-data test leg uses a
  test configuration with stateful tickets, because rustls 0.23.46 offers early data only with stateful tickets
  (`server/tls13.rs:669-671`); the port-failure tests reuse HE-003A's unchanged `substrate_support` module rather than
  a copy; the restart case of `i04_substrate.rs` uses the in-memory `GATE_RESTART` (deny-first) rather than a file-store
  `PolicyGate::open`.

### Vendored crates

The vendor table `host-enforcement/licenses/vendor-crates.json` (schema `planeon.internal.he-vendor-table/v1`, sha256
`32a6dc79a8bf47e04032b245cf2c6364e328074f3e81a2e2a3ee76f4fc19602e`) has 25 rows: 11 LINKED (cfg-if, getrandom, libc,
once_cell, ring, rustls, rustls-pki-types, rustls-webpki, subtle, untrusted, zeroize), 3 BUILD_HOST (cc, find-msvc-tools,
shlex), 11 LOCK_ONLY stubs (windows-sys, windows-targets, eight `windows_*`, wasi); 1,297 files. Each row records the
approved sha256, size and URL, the licence and its classification, the licence files, whether a build script exists,
the non-UTF-8 files (ring 32, rustls-pki-types 17, rustls-webpki 3; found by decoding), the suffix inventory, the
C-family, assembly and perl files (ring 176; cc's two compiler probes, §19), the file count, the tree digest and the
lock dependency list; ring's row also records the files its build script compiles (30 on x86_64, 24 on aarch64) and
the files they reach. Build scripts: libc, ring, rustls among the linked and build-host crates; the eight `windows_*`
stubs keep their `build.rs` (named by their manifests, never compiled for our targets). The stub rule (Q-HE3B-8 (a)):
`Cargo.toml`, the licence files and every file the manifest names kept byte-identical (45 files: the eight `build.rs`,
windows-sys's and windows-targets' `readme.md`, wasi's `README.md`, the manifests and licences), the library file empty,
284 files dropped; the rows list kept and dropped paths with their sha256. Five vendored crates ship a `.gitignore`
that hides five vendored files from `git add` (the `Cargo.lock` of cc, cfg-if, once_cell and shlex, untrusted's
`Cargo.toml.orig`); they are committed and pinned like every other file (§19). The first, full-form zero-bill scan's
hits (`(?i)LoadBalancer`, three files of windows-sys) are only in files the stub rule drops (§17); command 4 passes over
the committed tree. Custody is `UPSTREAM_PINNED` keyed by the crate sha256 (§2.8); `PORTING.yaml` stays the sentinel.
The C toolchain is the Command Line Tools' clang 14.0.3 and `ar` (`toolchain.json` `cToolchain`, a failing pin).

### Build confirmations (B6) and the inventory (B7)

- getrandom 0.2.17: `linux_disable_fallback` selects `linux_android.rs`, not the fallback (`src/lib.rs:261-305`); the
  call is `syscall(SYS_getrandom, buf, len, 0)` (`src/util_libc.rs:151-160`).
- rustls 0.23.46's ring provider: the three TLS 1.3 suites and X25519, P-256, P-384 (`src/crypto/ring/mod.rs:72-76,
  180-181`). `ServerConfig`'s defaults (`src/server/builder.rs:106-130`): an in-memory session cache under `std` and
  two tickets, both overridden; the never-producing ticketer, no early data, no half-RTT data, `NoKeyLog`, no secret
  extraction, no certificate compression without its features (`src/compress.rs:50-82`).
- The key is checked against the leaf by rustls itself (`CertifiedKey::from_der` → `keys_match`,
  `src/crypto/signer.rs:159-200`); ring's RSA, ECDSA and Ed25519 signing keys give their public key
  (`src/crypto/ring/sign.rs:130, 296, 392`), and the seed-only Ed25519 PKCS#8 form is accepted (`:364-377`), so the ring
  dev-dependency fallback of §9 was not needed.
- ALPN without overlap: a fatal `NoApplicationProtocol` alert; no ALPN offered: the handshake proceeds
  (`src/server/hs.rs:98-119`). `handshake_kind()` (`src/common_state.rs:188, 856`).
- pki-types 1.15.1 has no drop-zeroize (an explicit `Zeroize` only, `src/lib.rs:138, 331, 398, 466, 1050`); §20 holds
  the key in `Zeroizing` and hands it to rustls first. ring's key pairs do not zeroize. rustls's `Debug` impls print no
  key bytes (`ServerConnection` its name only; the ring signers their algorithm).
- Host-test outcomes: a serverAuth-only client leaf is refused `InvalidPurposeContext { required: ClientAuth, presented:
  [ServerAuth] }`; a `cA=true` client leaf `CaUsedAsEndEntity`; a TLS 1.2-only ClientHello
  `PeerIncompatible(SupportedVersionsExtensionRequired)` with an alert; a PSK offer gets a full handshake; offered early
  data is skipped and the handshake is full (none accepted or delivered).
- The R54 inventory (50 occurrences in the 11 linked crates' `src/`): only getrandom's `syscall(SYS_getrandom, .., 0)`
  is reached. Not reached: getrandom's `libc::open` (`use_file`, not compiled) and its `getrandom.rs`/`solaris.rs`;
  libc's Apple-only `spawn` re-exports; once_cell's test-only `spawn` (rustls uses `race::OnceBox` only);
  rustls's `key_log_file.rs` (`KeyLogFile`, refused by the deny-list), `stream.rs` and `message_test.rs` (tests) and
  the aws-lc-rs `hpke.rs` (not compiled); pki-types' PEM file reader (refused) and its `std::net` server-name
  conversions (a server builds none); webpki's test-only `ip_address.rs:678`.

### Constants and their evidence (for T04)

From the pinned musl 1.2.5 `libc.a` (x86_64 sha256 `e699c64b…`, aarch64 `b03473b6…`; llvm-objdump with relocations):

| Constant | x86_64 / aarch64 | Evidence |
|---|---|---|
| `recv` | `recvfrom` 45 / 207 | `recv.lo` zeroes the address arguments and jumps to `recvfrom`, which passes 45 / 207 |
| `send` | `sendto` 44 / 206 | `send.lo` likewise to `sendto` |
| `shutdown` | 48 / 210 | a direct system call |
| `AF_INET` | 2 | `res_msend.lo` (`__res_msend_rc`) calls `socket(2, 0x80802, 0)` with a 16-byte address |
| `AF_INET6` | 10 | `res_msend.lo` sets family 10 with a 28-byte address |
| `SOCK_STREAM` | 1 | `res_msend.lo`'s TCP fallback calls `socket(family, 0x80801, ..)` |
| `IPPROTO_TCP` | 6 | `res_msend.lo` calls `setsockopt(fd, 6, 30, ..)` |
| `IPPROTO_IPV6`, `IPV6_V6ONLY` | 41, 26 | `res_msend.lo` calls `setsockopt(fd, 41, 26, ..)` |

From the kernel UAPI (T04 confirms): `SOL_SOCKET` 1, `SO_REUSEADDR` 2 (the generic `socket.h`); `SHUT_WR` 1
(`linux/net.h`); errno (the generic `errno.h`): EINTR 4, EAGAIN 11, EINVAL 22, ENONET 64, EPROTO 71, ENOPROTOOPT 92,
EOPNOTSUPP 95, ENETDOWN 100, ENETUNREACH 101, ECONNABORTED 103, EHOSTDOWN 112, EHOSTUNREACH 113. Already recorded by
HE-003A: `socket` 41 / 198, `setsockopt` 54 / 208, `bind` 49 / 200, `listen` 50 / 201, `accept4` 288 / 242,
`SOCK_NONBLOCK` 0x800, `SOCK_CLOEXEC` 0x80000, `MSG_DONTWAIT` 0x40, `MSG_NOSIGNAL` 0x4000.

### Carried

- HE-003C: the upstream TLS client and its port; Decision 12's 900-second bound and I07's 10-second write bound as real
  deadlines; typed upstream responses (R12, R15, HE003-REQ-1); R1-4 (`gate_sys::inet` is there for it); `connect` on
  the stream table; the board's upstream side (take a staged request only when confirmed with the `Forward`'s action
  ID; build `UpstreamResponse` only through `stage_response`, which a lexical rule can keep to `exchange.rs`); the TLS
  deny-list's scope for client code (`danger`, `with_no_client_auth`; D2-2).
- HE-003D: `planeon-gate`'s `main`, the seal call site and the composition (`NetTable::new`, `listen_i04`,
  `LinuxOs::with_net`, `I04Server::new`); the configuration items (the I04 authority, the server chain and PKCS#8 key,
  the client CAs, all DER) and a manifest larger than 16,384 bytes refused; the key file's read-buffer hygiene; the
  deny-list and the secret-type rule over the gate binary's sources, with rustls's default time provider passed there;
  the symbol inventory of the binary; the vendored components in `planeon-gate`'s SBOM (§13.1 (ii)); and the
  vendored-source-path residual (§18, Q-HE3B-27 (a)): after `strip = "debuginfo"` the panic locations of the vendored
  crates keep their absolute source paths, so `check_binary` would refuse `planeon-gate` once it links `gate-tls`
  (choices: workspace path dependencies, `--remap-path-prefix`, or a reviewed gate exception).
- T04: the listener under the installed EFFECT_GATE filter (`socket`, `setsockopt`, `bind`, `listen`, `accept4`,
  `recvfrom`, `sendto`, `shutdown`, `close`), IPv4 and IPv6, `SO_REUSEADDR` after a crash; the real I04 client
  completing TLS 1.3 with its run certificate (ECDSA or RSA) and reading the rendered response, also after surplus bytes
  (no reset); the deadlines in real time; `getrandom` and `clock_gettime` under the filter and no blocking at start; C2
  and C3 under load and restart with the kernel's server-side TCP Fast Open off; the I05 answer bound with I04 traffic
  and under a connect flood; the constants above; the steady-state trace (no killed call reached by vendored code).
- HE-008: `planeon_gate_t`'s `tcp_socket` permissions, `name_bind` on `planeon_i04_port_t` and `node_bind` on the
  signed address's node type; `planeon_server_t`'s `name_connect` as the only local connector; the I04 port outside
  `net.ipv4.ip_local_port_range`; a loopback I04 address or a host firewall admitting only the server; the kernel's
  server-side TCP Fast Open bits off; `LimitNOFILE` headroom; the I04 server credential's files (root, 0400) and their
  SELinux type (the matrix names none: `planeon_gate_effect_cred_t` or a matrix amendment; §13.2).

### Owner decisions (verbatim as relayed, dated)

- 2026-10-14 (APPROVAL.md §4): Q-HE3B-1 = (a): download all 25 crates (11,430,251 bytes: the 14 used plus the 11 Windows/wasi ones never compiled) from static.crates.io/crates/<name>/<name>-<version>.crate, each verified against its sha256 in APPROVAL.md. Unauthenticated, generic UA, no personal data, no token; abort on any size or sha mismatch. The design decides vendored-as-is versus stubs for the 11. Q-HE3B-2 = (a): rustls 0.23.46. Q-HE3B-3 = (a): Command Line Tools clang 14.0.3 plus ar through the repository's [env], with a failing version pin in toolchain.json and the gate; no download, no root change. Q-HE3B-4 = (a): the x86_64 no-libc-headers flag line. Q-HE3B-5 = (a): TLS 1.3 only for HE-003B and HE-003C. Q-HE3B-6 = (a): DER-only CA input.
- 2026-10-14, on design revision 2 (sha256 `8bf0acb6…`): "Accept all recommended": Q-HE3B-7..Q-HE3B-25 = (a), including the reviewer-amended Q8, Q13, Q14, Q17, Q21 and Q22 and the new Q24 and Q25, and §13 (i) = yes (the sysroot closure table stays byte-identical and the crates get a separate vendor table); (ii) noted (SBOM evidence for the crates comes with HE-003D).
- 2026-10-14: "Q-HE3B-26 = (a): B1 is judged on the tree as it will be committed. GO to resume phase 1 in this order: 1. B3: build the stubs. 2. Re-run command 4 (ci/zero_bill_scan.py) over that exact committed tree. It must pass with zero hits. Any hit stops the build and comes back to me. 3. B2: the ring probe. Then stop and report. No ci/ change."
- 2026-10-15: "Q-HE3B-27 = (a): carry the host-path choice to HE-003D's design, and keep DESIGN §18 as written."
- Build amendments 3 and 4 (§19, §20) are the author's design-level amendments (cc's two compiler probes and ring's
  polyfill licences; who zeroizes the server key); they narrow nothing the owner decided.

## HE-003C: the upstream apiserver client (crate `gate-tls`: `upstream`, `tls_client`, `http1`'s client side, `exchange`; `effect-gate`: `net`, `linux_net`, `substrate`, `policy_gate`; `gate-sys`: `tcp.rs`)

HE-003C (design revision 2.1, sha256 `184922d6…`; design review round 2 PASS_FOR_BUILD with D2-1..D2-3 applied; owner
decisions Q-HE3C-1..7, quoted at the end) builds the upstream half of I05-3 and I07-6: the effect gate's apiserver
client over TLS 1.3 with the gate's two client identities, the real I05 upstream bound (I05-2, Decision 12's 900
seconds) and the real I07 write timer (v3 W2's 10 seconds, N15), typed upstream responses (R12, R15, HE003-REQ-1: an
answer outside the I07 v3 patterns reaches the model as LOST), `apiserverAuthority` parsed as a loopback address (HE-002B
R1-4) and the board's upstream side (HE-003B D2-4). It is a library: `gate_tls::UpstreamClient<C: ConnectNet>` is the
substrate's `UpstreamPort`; no binary links it yet (HE-003D), so the ten binaries and SBOMs are unchanged. No pinned
model defines sockets, TLS or HTTP framing, so nothing in HE-003C is model-defined: its rules are R59-R68 below and the
R16 rewording above. No answer, record or vector changes; the only existing test touched is R16's unit test.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R59 | The exchange (one port for both channels, at most one exchange open): `apply` and `sync` return no events, so a start only arms. I05: on `Forward { action_id }` the board's staged request is taken only when it was confirmed with that action ID; verb, kind and name come from the staged head's method, resource plural and path, which the model already matched against the consumed action (Decision 4). I07: in `sync`, when `pending_write()` names a write the port has not started, from the provided `GateView::forwarded_write()` (None by default, so HE-003A's and HE-003B's fakes are unchanged; `PolicyGate`'s outstanding write keeps its `RenderedWrite`); operation, resource plural and name come from the rendered head. A missing or unconfirmed request, a head outside the rendered forms, a pending write without its rendered request, or a start while an exchange is open is a port failure (`LoopExit::Port`, R56). The bound is anchored at the arming call on the connector's monotonic clock: 900 s for I05, 10 s for I07. The anchor follows the CONSUMED or WRITE_FORWARDED record of the same delivery, so the bound runs at least 900 s (10 s) from consumption, never less (the excess is the apply latency, the millisecond rounding of the wait and the wake's work). A start deadline at the anchor makes the next wait zero; that `due` connects | DESIGN §2.1; D1-1, D1-11, D2-4 |
| R60 | Connect and I/O: `socket(AF_INET or AF_INET6, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, IPPROTO_TCP)` and one `connect` to the one loopback apiserver address (R16). EINPROGRESS waits for writability, then SO_ERROR must be 0; a return of 0 proceeds as connected; any other errno (ECONNREFUSED, EMFILE, EINTR: no retry), an error or hang-up readiness during the connect, or a non-zero SO_ERROR is exactly one LOST, fed from that `due` or `ready`. I05 has a connect and a handshake phase deadline of 10 s each (R10-defined, from the I04 phase limits); I07 has none (its 10-second bound covers them). The interest follows rustls's `wants_read` and `wants_write` (writable only while connecting), so level-triggered epoll never spins; at most 64 KiB is read per wake. After an outcome every deadline is cleared and the descriptor is only closed: closing removes it from epoll, and a closed source is never deleted from the poller (an explicit delete would fail on Linux and stop the loop). A readiness for a closed exchange's token, or another token, feeds nothing | §2.2, §2.4, §2.6; D1-9, D2-1 |
| R61 | Deadlines (R1-9): `due` checks the bound first; when it has fallen due, `UpstreamTimeout { conn }` or `WUpstream { Timeout }` is fed and the exchange closed, whatever phase deadline is due too (so a tie is a TIMEOUT); a phase deadline gives LOST only when it is strictly earlier than the bound. Deadlines are fed before reads in a wake; an answer completed later in the same wake (or in any wake past the bound) first re-checks the bound on the connector's clock: past it nothing is fed, the descriptor closes and the TIMEOUT follows at the next (zero) wait. HE-003A's ordering of the two ports' due events suits this port: its deadlines concern one exchange | §2.5, §2.8; D1-2 |
| R62 | Outcomes, exactly one per exchange: Response; LOST (a refused or failed connect, a reset, EOF before a complete answer, a handshake failure including a protocol other than TLS 1.3, a refused answer (R63), a final answer whose identity cannot be read where the model journals it (R65), a board Status or Size refusal); or TIMEOUT. Seal and session end: when the model no longer holds the I05 connection open (it sealed the consumed action, Decision 1) or the I07 write pending (session end), `sync` closes the exchange at once, clears its deadlines and feeds nothing (a TIMEOUT fed then would be an `EventError`). Because the port closes the exchange at its outcome or the seal (Decisions 1 and 12 and I07 v3 W2 require it), it never receives a later response: the model's LATE_UPSTREAM and WRITE_LATE_UPSTREAM records are unreachable from R10's port, consistent with the contracts | §2.6, §2.7, §2.9; D1-11 |
| R63 | The answer's framing (`http1::ResponseReader`, incremental): the status line exactly `HTTP/1.1 SP 3DIGIT SP reason CRLF`, status 100-599, the reason holding tabs, spaces, visible bytes and obs-text only; 100, 102 and 103 skipped (at most four), 101 and 104-199 LOST; all heads together (interim and final) at most 16,384 bytes; field lines `token ":" value`, names case-insensitive, no obs-fold, bare CR or LF, or control byte other than a tab; one `Content-Length` of 1-7 ASCII digits at most 4 MiB, or one `Transfer-Encoding: chunked` (case-insensitive), never both and never duplicated; `Content-Encoding` only `identity`; 204 and 304 without a body (a `Transfer-Encoding` or a non-zero length LOST); every other status needs a length or `chunked` (no body delimited by the close; Q-HE3C-4 (a)). Chunked strictly: sizes of 1-7 hex digits without extensions or whitespace, CRLF after each chunk, the zero chunk then CRLF (no trailers), decoded at most 4 MiB and raw (framing included) at most 4 MiB + 64 KiB, which assumes chunks of about 0.5 KiB or more for a body near 4 MiB (T04 confirms the selected apiserver's chunk sizes). Surplus: any byte after the complete answer in the same read is LOST; "the same read" is the plaintext drained after the one `process_new_packets` that completed the answer. The rule is best-effort: bytes after the answer's last read are never read, since the exchange closes at once; a server `close_notify` after the answer is not surplus, nor are TLS post-handshake messages. The I04 answer is always re-rendered by `render_response` (exact, `Content-Length`), so I04 never sees chunked bytes; non-2xx and non-JSON bodies are relayed and digested byte-exact whatever their media type (the mapping's non-2xx rows use object ANY); the digest is over the decoded body | §4; Q-HE3C-4 (a); D1-5, D1-13, D2-4 |
| R64 | The TLS client profile (`tls_client.rs`): one builder `client_config(identity, roots, time)`, called once per identity: the gate effect identity (`planeon:effect-gate`) for I05 and the gate writer identity (`planeon:policy-writer`) for I07 (resolved spec §2.3, :405); `ClientConfig::builder_with_details(provider, time)` with `tls.rs`'s `provider()` (now `pub(crate)`: the three TLS 1.3 suites, X25519, P-256, P-384), TLS 1.3 only; `with_webpki_verifier(WebPkiServerVerifier::builder_with_provider(roots, provider))` over the configured apiserver serving CA (DER; Q-HE3C-2 (a): no custom verifier and no `danger` API); `with_client_auth_cert` with the identity's DER chain and its PKCS#8 DER key, held in `Zeroizing` until it is moved into rustls, which runs `CertifiedKey::from_der` and checks the key against the leaf; no session store (`Resumption::disabled()`), no early data, no SNI (rustls sends SNI only for a DNS name, `client/hs.rs:280-282`; set explicitly), ALPN `http/1.1`. The server name is the apiserver's literal IP: pki-types' own `Ipv4Addr` from the four octets or `Ipv6Addr` from the sixteen bytes read as eight big-endian pairs; the certificate must carry that IP SAN. `TlsClientIdentity` prints lengths only. Residual (as R58): each identity's ring key pair lives for the process | §3; Q-HE3C-2 (a), Q-HE3C-3 (a); D1-8, D1-12 |
| R65 | Identity fields, read only where the model journals them (Q-HE3C-6 (a) as amended): I05 GET 200, CREATE 201 and DELETE 200/202 (the mapping's IDENTITY_MATCH and DELETE_BODY_IF_PRESENT rows; other GET 2xx carry none), I07 `operation.is_success(status)`. There the body is pre-scanned for depth at most 16 (brackets outside strings, before any value is built), must be UTF-8, and is parsed by the agreement-mode decoder (whitespace and floats allowed, duplicates and NaN refused), an object at the top. Forms: the object (`metadata.uid` and `metadata.resourceVersion`; a body whose `kind` is `Status` is not an object); a v1 `Status` (`apiVersion` v1, `kind` Status, `status` Success, `details.name` equal to the request's name, `details.kind` equal to the resource plural, `details.uid`; resourceVersion None; `details.group` is not compared, the plural and name being the request's). I05 GET 200 and CREATE 201 take the object only; I05 DELETE the form `deleteResponseBody` names (Pod and Service: OBJECT; ConfigMap: STATUS; the other form, such as a ConfigMap answered by the object of a deletion that is not immediate, is LOST); I07 CREATE and UPDATE successes the object; an I07 DELETE success either form (Q-HE3C-7 (a), re-checked on the selected distribution in W03). Patterns: uid `^[A-Za-z0-9-]{1,128}$`, resourceVersion `^[A-Za-z0-9]{1,64}$` (I05 v3 ACTION_OUTCOME, identical to R15). A body that does not parse or whose fields fail is LOST (fail closed); every other status passes uid and resourceVersion None, so Decision 0's reconciliation path runs (status and digest kept, the response relayed). HE-003D (HE-003C PR R1-2, Q-HE3D-12 (a)): an I05 DELETE 200 or 202 without a body is LOST too, although the mapping's DELETE_BODY_IF_PRESENT row would accept it: fail closed, a liveness cost only, and the W03 distribution check confirms that the selected distribution sends a body | §4; Q-HE3C-6 (a), Q-HE3C-7 (a); D1-3, D1-4, D2-2; HE-003D §6 |
| R66 | The outcome events: an I05 answer goes through the board's `stage_response` and the port feeds exactly the event it returns (`BoardError::Status` or `Size` LOST, `Occupied` a port failure); an I07 answer goes through the free function `exchange::write_response(write_id, status, body, uid, resourceVersion)`, which computes the digest and checks R15's patterns (status 100-599, uid, resourceVersion) and returns `WUpstream { Lost }` when they fail (HE003-REQ-1); it never touches the board's request or response slots (I07 answers are not relayed through I04). Among gate-tls's non-test sources only `exchange.rs` constructs `UpstreamResponse {` (a gate rule; effect-gate's constructions are test-only). Then `close_notify` and the close | §2.5, §5; D1-13, HE-003B D2-4 |
| R67 | The gate (`tools/gate.py`): the TLS deny-list stays one global list over gate-tls's sources (Q-HE3C-5 (b)), kept whole and amended with the client hazards `in_memory_sessions`, `Resumption::store`, `ClientSessionMemoryCache`, `tls12_resumption`, `with_ech`, `EchMode` (ECH sends an outer SNI whatever `enable_sni` says), `with_client_cert_resolver` and `send_ticket_request`; the exactly-once settings gain `resumption = Resumption::disabled()`, `enable_early_data = false` and `enable_sni = false`; `tls_client.rs` names `with_client_auth_cert(` and `with_webpki_verifier(` exactly once each (HE-003D, HE-003C PR R1-1: the rule proves only what it counts, any mention of each in gate-tls's and the binary's sources read without comments, exactly once, in `tls_client.rs`; it does not see what a value handed out of a function can do); the secret types gain `ClientConfig`, `ClientConnection` and `TlsClientIdentity`, the Debug hazards `LinuxConnector`; `tcp.rs` declares exactly ten foreign items (with `connect` and `getsockopt`). Text, not Rust: a type alias, a renamed import or a macro could evade it, and code review stays. HE-003D (R1-1) narrows that gap for UpstreamResponse (outside `exchange.rs` no gate-tls or binary source names it at all, and neither crate defines a `macro_rules` macro) and adds `with_root_certificates` to the deny-list; the values `exchange.rs` hands out remain code review's | §5; D1-8; HE-003D §5 |
| R68 | The I04 port's side of the outcome (PR review R1-7, D1-11): an `Upstream` output takes the connection in flight (the relay or the not-relayed close clears it at once), and an `Upstream` output with no connection in flight is a port failure (fail closed) instead of being ignored | §6 |

### Code and audit

- `gate-sys/src/tcp.rs`: `connect_tcp(&InetAddress) -> Result<(TcpConn, Connecting), errno>` (the listener's `socket`
  call, then one `connect` with the exact `sockaddr_in` or `sockaddr_in6` length; 0 is `Connected`, EINPROGRESS
  `InProgress`, any other errno returned with the socket closed) and `connect_result(&TcpConn) -> Result<(), errno>`
  (`getsockopt(SOL_SOCKET, SO_ERROR)` into an `int`, its length checked), each call in its own `unsafe` block with its
  own `// SAFETY:` argument; `connect` and `getsockopt` join the private extern block (whose
  `#[allow(clashing_extern_declarations)]` covers it), `getsockopt` declared identically to `channel.rs:252`. The layouts
  were already asserted; the listener-only port rule does not apply to connect.
- `effect-gate`: `net.rs` gains the second trait `ConnectNet` (`connect`, `connect_result`, `recv`, `send`,
  `shutdown_write`, `close`, `monotonic`) and the portable `Connecting`, and re-exports gate-sys's `InetAddress` and
  `IpLiteral` for gate-tls (which depends on no new crate); `StreamNet` is unchanged. `linux_net.rs` gains
  `NetTable::connect(&net, &Sealed, &address)` and `LinuxConnector::new(&Sealed, net)` (no socket before the seal, as
  `listen_i04`), whose sources are owned by `Owner::Upstream`, so `LinuxOs::with_net` resolves them for the upstream port
  only. `substrate.rs`: the provided `GateView::forwarded_write` and its `PolicyGate` impl. `policy_gate.rs`: the
  outstanding write keeps its `RenderedWrite` (`PolicyGate::forwarded_write`), and R16's parse
  (`PolicyGate::apiserver_address`).
- `gate-tls`: `upstream.rs` (`UpstreamClient`, `UPSTREAM_BOUND`, `WRITE_BOUND`, `CONNECT_DEADLINE`,
  `HANDSHAKE_DEADLINE`), `tls_client.rs` (`TlsClientIdentity`, `client_config`, `server_name`), `http1.rs`
  (`ResponseReader`, `ResponseProgress`, `ResponseRefusal`, `INTERIM_LIMIT`, `CHUNKED_RAW_LIMIT`), `exchange.rs`
  (`write_response`, `is_uid`, `is_resource_version`), `i04.rs` (R68), `tls.rs` (`provider()` `pub(crate)`). The root
  forbids `unsafe_code`.
- Tests (host): `gate-tls/tests/upstream_port.rs`, `upstream_framing.rs`, `upstream_identity.rs`, `upstream_client.rs`,
  `upstream_substrate.rs`, `i04_outcome.rs` and the shared `upstream_support/mod.rs` (a fake `ConnectNet` on
  `tls_support`'s fake clock, a scripted rustls apiserver that verifies the client certificate, Ed25519 test PKI from
  fixed seeds); R16's unit test in `policy_gate.rs`; the gate's self-test cases for every new rule.
- Departures from the design, each within its intent: `client_config` takes the time provider as a third argument (as
  `server_config` does, §20 of HE-003B), and the serving CAs as a slice; the identity's key is moved into rustls at
  `with_client_auth_cert` (the last builder step, since the design's deny-list refuses `with_client_cert_resolver`), so
  every earlier refusal drops it inside its `Zeroizing`; `effect_gate::net` re-exports `InetAddress` and `IpLiteral` so
  gate-tls needs no new dependency; the I07 operation, plural and name are read from the rendered head (the design's
  `forwarded_write` returns the rendered write only); a v1 `Status` also needs `apiVersion` v1 and `kind` Status, and
  the object form refuses a body of kind Status; an error readiness during the handshake or the exchange is LOST after
  the reads (so a complete answer read in that wake still counts).

### Constants and their evidence (for T04)

From the pinned musl 1.2.5 `libc.a` (llvm-objdump with relocations; `tools/w03/he003c/CONSTANTS_EVIDENCE.md`):

| Constant | x86_64 / aarch64 | Evidence |
|---|---|---|
| `connect` | 42 / 203 | `connect.lo` passes it to `__syscall_cp` (a cancellation point; the gate is single-threaded and never cancelled, so it is the plain system call) |
| `getsockopt` | 55 / 209 | `getsockopt.lo` |
| `EINPROGRESS` | 115 | `res_msend.lo` compares errno with 115 right after its `connect` call |

From the kernel UAPI (T04 confirms): `SOL_SOCKET` 1 and `SO_ERROR` 4 (the generic `socket.h`, read by no musl object).

### Carried

- T04 (Linux under load): the client's calls under the installed EFFECT_GATE filter (`socket`, `connect`, `getsockopt`,
  `sendto`, `recvfrom`, `shutdown`, `close`) in the steady-state trace; Linux's immediate loopback connect results (0
  or ECONNREFUSED from a non-blocking connect); ECDSA and RSA apiserver certificates (the host tests use Ed25519); the
  selected apiserver's chunk sizes against the raw cap (R63) and its real chunked answers; the bounds in real time; the
  constants above.
- HE-008 (credentials and policy): the apiserver serving certificate carries the loopback IP SAN of
  `apiserverAuthority`, issued by a CA that issues no other certificate with that SAN (ideally a dedicated serving CA),
  since webpki accepts any certificate the configured CA issued for that IP; `planeon_gate_t`'s `name_connect` to
  `planeon_kubeapi_port_t` and the `tcp_socket` connect permissions; the two client credential files (root, 0400) and
  their SELinux type (matrix amendment, owner decision 2026-10-15 item 3); the clientAuth EKU and the RBAC of the two
  identities.
- W03 distribution check: real chunked answers and DELETE success bodies of the selected distribution (I05's
  `deleteResponseBody`, R65's I07 DELETE forms, `details.kind` the plural); DELETE success without a body (R65, fail
  closed: LOST; HE-003D, Q-HE3D-12 (a)); that the apiserver does not route on the
  forwarded I05 head's `Host` (the I04 endpoint).
- HE-003D (built; see its section): the composition (`LinuxConnector::new(&sealed, net)`, `UpstreamClient::new` with
  `PolicyGate::apiserver_address()` and the two `client_config` results, rustls's default time provider), the signed
  configuration's items (the apiserver serving CA and the two identities' DER chains and PKCS#8 keys), the key files'
  read-buffer hygiene, and the deny-list and secret-type rules over the binary's sources.

### Owner decisions (verbatim as relayed, 2026-10-15)

The lane monitor (owner-delegated, "reasonable logic"; the owner may override), recorded against DESIGN rev 2.1
(184922d6…):

- Q-HE3C-1 = (a), amended: one apiserverAuthority from HE-003D's signed config, parsed once as an IP:port literal and refused unless loopback (127.0.0.0/8 or exactly ::1; IPv4-mapped refused).
- Q-HE3C-2 = (a): standard webpki against the configured serving CA with an IP SAN; no custom verifier, no `danger` API. Carried to HE-008: a dedicated serving CA that issues no other certificate with the apiserver's loopback IP SAN.
- Q-HE3C-3 = (a): two identities (effect-gate for I05, policy-writer for I07), with the per-channel identity test.
- Q-HE3C-4 = (a): strict chunked on the gate→apiserver leg only, bounded at 4 MiB decoded plus the raw cap, re-rendered with Content-Length toward I04. T04 confirms it.
- Q-HE3C-5 = (b): one global deny-list, kept whole and amended with the client hazards and the exactly-once settings.
- Q-HE3C-6 = (a), amended: LOST only where the model journals the identity; None elsewhere, so I05 Decision 0's reconciliation still runs.
- Q-HE3C-7 = (a): accept the deleted object, or the v1 Status form I05 already pins, checked by name, plural and uid. It's re-checked on the selected distribution in W03.

## HE-003D: the gate binary (crate `planeon-gate`; `effect-gate`: `gate_config`, `status`, `FileStores::open_bound`; `gate-tls`: `signed_config`, `credentials`; `i05-protocol`: `contracts`)

HE-003D (design revision 2.2, sha256 `343a04dc…`; design reviews round 1 CHANGES_REQUIRED, round 2 CHANGES_REQUIRED with
text fixes, round 2 confirmation PASS_FOR_BUILD with N1-N3; phase 1 host-path probe PASS; owner decisions
Q-HE3D-1..13, quoted at the end) builds the effect gate binary: the EFFECT_GATE seal's call site (SEC-4 and HI-7,
HE-003's share), the source check that no socket or thread comes before `Sealed`, the `__membarrier` link check and the
symbol inventory, the binary's crate among the linked crates with one exit import, the R10-defined signed
configuration and its checks, the composition of HE-003A/B/C's parts and the event loop, a distinct exit status for
every failure point, and the host-path solution (the vendored crates as path packages). Its rules are R69-R78 below.
No answer, record or vector changes; no earlier test file changes.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R69 | The signed configuration (Q-HE3D-1 (a), R10-defined): `/etc/planeon/effect-gate/config.json` (1 byte to 1 MiB) and `config.json.sig` (exactly 64 raw bytes), fixed paths, no argv (Q-HE3D-5 (a)). Each is opened through gate-sys's `Dir::at` and `Dir::file_ro`, sized by `fstat` and read with a plain `read` loop into one buffer of size + 1 (a total other than the size, the file grew or shrank, is refused). The signer's Ed25519 public key is compiled in from `crates/gate-tls/config-signer.pub`, 0 or 32 bytes (a gate rule); empty means not yet set and every document is refused (status 12) until HE-008 generates the key and an R10 packet sets it (Q-HE3D-7 (d)); `load()` passes the key through `core::hint::black_box` before `check_key` (Q-HE3D-B1 (a)), an identity at run time, so that while the key is empty the optimiser cannot prove every document refused and drop the composition after the call: the shipped `planeon-gate` holds the composed gate, and its binary, host-path and inventory evidence (R76, R77) describe the real gate; a key of small order is refused at test time and at run time by libsodium's method (the sign bit cleared, compared with the seven small-order y values: 14 encodings, the non-canonical ones ring's decoder accepts included). The payload is `UTF8("planeon.effect-gate-config/v1") \|\| 0x00 \|\| document`, verified with ring's `UnparsedPublicKey::new(&ED25519, key).verify` (Q-HE3D-6 (a), one registry line `ring = "=0.17.14"` in gate-tls); verification comes first, so an unsigned or invalid document is never parsed. The format string is effect-gate's `gate_config::FORMAT` and the domain prefix is built from it, so they change together (`…/v2` for HE-003A2's writer path); a binary accepts exactly one version. What the signature protects under (d): a writer of `/etc/planeon/effect-gate/` (only `planeon_maint_t`, in maintenance) can deny service (status 12) or replay an older signed document (the generation binding, R75, stops replay within a generation; a signed document that was never deployed still starts a new generation, bounded only by its own lifetimes, a residual), but cannot forge one. Under option (a) (a key file beside the document, same label) the signature would only equal the label: one file written, status 12; document and signature, status 12 or replay; all three, full control (state, runs, manifests, lifetimes, endpoint, the I04 client CA, the serving CA, every credential pin). HE-003A2 (R83): the format is `planeon.effect-gate-config/v2`, so the payload's domain is `UTF8("planeon.effect-gate-config/v2")`; a v1 document or a signature over the v1 prefix is refused | §3.1; Q-HE3D-1/5/6/7; D1-1, D2-4, D2-7 |
| R70 | The document and its checks (`GateConfig::parse`, before stage 2, status 13). Canonical form: RFC 8785 JCS restricted to a subset on which it equals `i05_protocol::json::canonical`: ASCII only, strict JSON (no duplicate key, no NaN), depth at most 16, no float, integers 0..=2^53-1, and byte-equal to its canonical encoding (no whitespace, sorted keys, only the escapes JCS emits, no trailing newline); any standard JCS library can sign it (HO-D4). Schema, closed objects with unknown members refused: `format`, `gate` (the I05 `Config` members and `policyWriter`, passed unchanged to `PolicyGate`), `lifetimes` (run nonce to lifetime end, seconds since the epoch), `stores` (`journalDirectory`, `markerDirectory`) and `credentials` (`i04Server` and the two identities `{chain: 1 to 4 files, leaf first, key}`, `i04ClientCa`, `apiserverServingCa`; a file is `{path, sha256}`). Checks: `PolicyGate::new` on `gate` (the I05 `Config` and R16's loopback `apiserverAuthority`; an in-memory instance dropped at once); R19's generation form; the I04 `endpoint` a literal authority whose address is neither unspecified nor multicast (also in the IPv4-mapped form) and whose port is at least 1024 (O5, Q-HE2S-9 (a)); `observedWorkers` empty (Q-HE3D-2 (a): BIND is refused WORKER_NOT_OBSERVED until an I05 successor and a matrix grant let the gate observe the probe workers; HE-003A3 removed the rule: format v3's `gate` carries no `observedWorkers`, refused with I05 v4's C01 text, and the gate observes the probe worker at every BIND, R91-R94); `lifetimes` exactly the nonces of `gate.runs`, each 1..=2^53-1; at most 32 manifests, each keyed by its own R47 digest and at most 16,384 bytes (R48); every `serverCertificateDigest` in R47 form, distinct across runs, and not the pin of the gate's own leaf certificates (`i04Server`, `effectIdentity`, `writerIdentity` chain[0]); exactly one I04 client CA and one apiserver serving CA (R1-3, Q-HE3D-8 (a): Q-HE3C-2's condition, a dedicated serving CA that issues no other certificate with the apiserver's loopback IP SAN, holds for that one root); every path absolute and normalised (no empty, `.` or `..` component, no trailing `/`, no NUL), at most 255 bytes; every pin `sha256:` and 64 lowercase hex digits; the two store directories different. No pseudo-file-system prefix list: every file is pinned and must be a regular file of 1 to 65,536 bytes (R73), so a proc or sys entry cannot pass, and the gate's proc access is its own status, its two peers' and (HE-003A3, R94) the probe worker's `stat`; it reads the probe-worker leaf's `cgroup.procs` (matrix v5: READ on the leaf, search on its two parents, `/proc` access to the worker). The initial `state` may be any state the I05 model accepts on create (Q-HE3D-10 (a)); HE-008 records the production state it signs; a restart ignores it (`PolicyGate::open`, deny-first). `peerQualificationDigest` stays a signed configured value checked at BIND (Q-HE3D-9 (a)). HE-003A2 (R83): format v2 adds the top-level closed object `enrolledWriter` (`executable`, checked as R83 says) | §3.2, §3.3; Q-HE3D-2/8/9/10; D1-4, D1-5, D1-12, D2-3, N3 |
| R71 | Exit statuses (`effect_gate::status`, O7), distinct, never 0 (the loop has no normal end): 2 the non-Linux stub; 11 the configuration read; 12 the signature or the key; 13 the document's checks; 20 a credential or CA file; 21 the TLS configurations; 22 the stores (the generation binding included); 23 `PolicyGate::create` or `open`; 24 the socket setup (the I04 listener, the Linux `Os`); 25 `Substrate::new`; 26 the observation's two kernel roots (`KernelRoots::open_after_seal`, after the socket setup and before the stores; HE-003A3, R94); 30-35 the loop's exits (ModelPrecondition, UnexpectedOutput, Accept, Poll, PortToken, Port); 40-55 stage 1's steps (Threads(One) 40, UserIds 41, GroupIds 42, StartCapabilities 43, StartBounding 44, Program 45, CoreLimit 46, CoreLimitReadBack 47, AmbientClear 48, AmbientReadBack 49, BoundingDrop(One) 50, BoundingReadBack(One) 51, Capabilities(One) 52, CapabilitiesReadBack(One) 53, NoNewPrivs 54, NoNewPrivsReadBack 55); 60-70 stage 2's (Threads(Two) 60, BoundingDrop(Two) 61, BoundingReadBack(Two) 62, Capabilities(Two) 63, CapabilitiesReadBack(Two) 64, FinalCapabilities 65, FinalBounding 66, FinalAmbient 67, FinalNoNewPrivs 68, FinalCoreLimit 69, Filter 70). `status::seal_step` is one exhaustive match over both stages (a new `SealStep` variant fails the build; BoundingDrop's capability number is ignored). Nothing is printed (R78); a panic message (abort) may still reach fd 2, a residual | §4; O7; D1-13, D2-2 |
| R72 | The seal order and its source rules (O2): `main` (exactly one `#[cfg(target_os = "linux")]` one, plus a stub returning 2 elsewhere) starts with `let <name> = match seal_stage1() {`; between that call and the stage-2 statement the gate's grammar admits only `signed_config::load(`, `GateConfig::parse(`, `ExitCode::from(`, `status::seal(` (as `ExitCode::from`'s argument), the patterns `Ok(`, `Err(` and tuple-variant patterns, identifiers, paths, literals and `let`, `match`, `return`: no method call, closure, macro, `?` or other call. The second stage is exactly `let <n> = match seal_stage2(<the stage-1 binding>) { Ok(<x>) => <x>, Err(<e>) => return ExitCode::from(status::seal(&<e>)), };` (comments and whitespace tolerated), so nothing runs in its argument, before the second stage, or in either arm (PR review round 1, R1-1). `main.rs` imports exactly the pinned set (the top level's `ExitCode`, `status`, `seal_stage1`, `seal_stage2`, `GateConfig`, `Sealed`, `signed_config::{self, LoadError}`, and `serve`'s), with no rename or glob; it defines no item but the two `fn main` and `fn serve` (no mod, struct, enum, union, trait, type, impl, const, static, macro or extern); its only attributes are the crate's `forbid(unsafe_code)` and the two cfgs, and nothing but its cfg precedes the Linux main: so no code defined in `main.rs` runs between the stages under an allowed name (R1-2). Through the end of the stage-2 statement in `main.rs`, and anywhere in `gate_config.rs` and `signed_config.rs` (read without comments), none of `gate_sys` (except exactly one statement `use gate_sys::Dir;` at the start of a line in `signed_config.rs`, the read-only opener R69 needs, removed once before the scan; a second one, `pub use`, a group, a rename, another gate-sys path or a qualified `gate_sys::` expression refuses; departure A2, accepted 2026-10-15), `Poller`, `listen_`, `connect_`, `NetTable`, `LinuxOs`, `LinuxConnector`, `std::net`, `std::thread`, `thread::`; everything after the seal is in `serve`, below `main`. gate-sys's `channel` and `tcp` modules are reached (by use tree, groups, globs and renames included, or by qualified path) only from `linux_os.rs` and `linux_net.rs`, whose public constructors take `&Sealed` and which re-export nothing, and from gate-sys; a glob or rename of `gate_sys` elsewhere refuses. In those two files a text tripwire over names (comments removed; PR review rounds 1 and 2, R1-3 and R2-1): no `pub` (or `pub(..)`) type alias, const, static or fn signature, and no `pub` struct field, names a channel or tcp item, through an import, a module import or a qualified path, except the data types `ListenError`, `TcpListenError` and `Watched`, which create nothing (today's `listen_i04` and `watched` return them); no private type alias exists (so no alias chain hides an item); and no `pub` const, static or struct field has a fn-pointer type (so no pointer to a private fn is handed out). No linked source defines a macro (R78), so none can complete a socket path the reading does not see. Residual (code review's): the rule reads names, not types, so a wrapper type whose body or `impl` creates a socket item (for example a pub fn returning a struct built from `Poller::new`, or a trait impl's default) passes; so do what the functions called between the stages call in turn, and the bodies of the public functions of `linux_os.rs` and `linux_net.rs` (a new constructor without `&Sealed`, for example). HE-003A2 (HE-003D PR N1 and N2; Q-A2-9 (a), D1-3, D2-1; PR review round 1, R1-1, R1-2 and R1-4, Q-A2-R1 (a)): the parenthetical now holds for the forms the rule reads. No `pub` type alias, `pub` const or static type, or `pub` struct field (braced or tuple) has a fn-pointer type or an Fn-trait type, and no variant of a `pub` (or `pub(..)`) enum, tuple or named-field, has field types that name a channel or tcp item (the data types exempt) or are a fn pointer or an Fn-trait type. An Fn-trait type is any `Fn(`, `FnMut(` or `FnOnce(` (or `<`) in the typed text, however it is reached: after `dyn` or `impl`, path-qualified (`std::ops::Fn`, `core::ops::FnMut`, `::core::ops::FnOnce`), parenthesised (`dyn (Fn())`), higher-ranked (`for<'a>`), after other bounds, lifetimes or nested generic bounds. Only field types are read, never variant or field names; variants are split at commas outside parentheses, brackets and braces, so a discriminant such as `1 << 2` cannot merge the next variant, an explicit discriminant after a data variant is skipped, and field types with unbalanced angle brackets are refused; a private enum (`linux_net.rs`'s `Stream`) stays outside, like a private struct. N2: an associated type in a trait impl in these two files is refused as a private type alias (none exists; keeping the refusal keeps R2-1's alias closure). Residual, still code review's: trait-impl associated consts and items; the bodies and return types of pub fns; the generic parameters of pub structs, enums and aliases (default types such as `<T = Poller>`, bounds such as `<F: Fn()>` and where-clauses); and subtraits of Fn named by another trait (`trait Cbk: Fn(u8) {}` with `Box<dyn Cbk>`) | §5; O2; D1-3, D2-2, D2-6 |
| R73 | Credentials, after `Sealed` (`gate_tls::credentials`): each file the configuration names is opened with `Dir::file_ro` in its parent directory, sized by `fstat` (1 to 65,536 bytes), read with a plain `read` loop into one buffer of size + 1 allocated once (for a key a `Zeroizing<Vec<u8>>`, `KeyBytes`), never a growing one; a total other than the size is refused; the length is cut to the size without reallocation (zeroize 1.9.1 clears the spare capacity on drop); the bytes' sha256 must be the pin (status 20); then they move into `TlsServerInputs`, `TlsClientIdentity` or the one-root list with no other copy. `CredentialFile` and `KeyBytes` are secret types (no derived Debug). Residual (next to R58): the hasher's state over a key keeps its last block uncleared. gate-tls returns rustls's default time provider (`DefaultTimeProvider`) as `Arc<dyn TimeProvider>`, so `crates/gate` has no registry line (Q-HE3D-11 (a)) | §3.4; D1-7; Q-HE3D-11 |
| R74 | The I07 policy-kind table: `i05_protocol::contracts::I07_V3_POLICY_KINDS` embeds `contracts/i07-v3/policy-kinds.json` byte for byte (a unit test pins sha256 `4e427204…`, the value `tools/gate.py` registers); `GateConfig` parses it and `main` hands it to `PolicyGate` | §3.6; G3 |
| R75 | The generation binding (Q-HE3D-13 (b); amends R19-R30): `FileStores::open_bound(journal, marker, generation, document_digest, probe, plan)`, under the index lock, after the marker read and before the journal is created: for an indexed generation `<generation>.document` must hold exactly one committed R29 frame `["DOCUMENT", generation, digest]` with this digest; for an unindexed one the file is created and that frame appended (two-phase), or a file an earlier failed opening left is reused only when it already holds exactly that frame. Missing (indexed), empty, torn, uncommitted, revoked, extended or different is `OpenError::Document` (status 22), also for a new generation, since a torn file cannot be repaired after the seal (truncation is killed); a new generation is then needed. The name cannot collide with `<g>.journal`, `<g>.marker` or `generations`; R26's syncs and their counts are unchanged (the existing journal-directory sync covers the file); every I/O error is a value (R27); `StoreFile::Document` arms the file's fault points. `FileStores::open` (HE-002C, unbound) is unchanged, so no earlier test changes (departure A1, accepted 2026-10-15); a gate rule holds the binary to the bound opening: `crates/gate`'s sources (read without comments) call `FileStores::open_bound(` exactly once, name `::open` only as `PolicyGate::open`, and neither rename nor alias `FileStores` or `PolicyGate`; and no non-test source of a linked crate (`file_store.rs` included, whose `pub fn open` is the definition) spells a call of `FileStores::open` or, in `file_store.rs`, `Self::open` (PR review round 1, R1-4). Both are text tripwires over spellings (PR review round 2, R2-2): outside `crates/gate`, an import that renames `FileStores`, a type alias for it, or a new pub fn in `file_store.rs` that calls the private opener `FileStores::opening` without a digest would hand the binary an unbound opening and is code review's. Operational consequence (R1-5, carried to HE-008): an empty or torn `<generation>.document`, from a crash between the file's creation and its first write or a failed first write such as a full disk, wedges its generation for good (status 22 at every start); recovery is a re-signed configuration with a new generation | §3.3; Q-HE3D-13; D1-9, D2-5, N1, N2 |
| R76 | Host paths (Q-HE3B-27 (a), Q-HE3D-4 (a), phase 1): the workspace manifest maps the 11 LINKED vendored crates through `[patch.crates-io]` to `{ path = "vendor/<name>-<version>" }` (vendored bytes unchanged; the directory `[source]` stays for the build-host crates and the stubs), so cargo passes rustc workspace-relative source paths and `planeon-gate` carries no build-host path (vendored panic locations read `vendor/<crate>/src/…`). In `Cargo.lock` the patched packages have no `source` or `checksum`; the gate admits exactly that table and holds their names, versions and edges to the vendor rows, and the other 14 rows stay registry packages with their checksums. Cargo still loads every `.cargo-checksum.json` but no longer verifies a patched package's file digests, so `check_vendor` is their only file-level pin and the checksum files stay. The now-local vendored crates' lints run uncapped: ring's 11 (x86_64) or 9 (aarch64) `mismatched_lifetime_syntaxes` warnings, rustc's BSD-archive warning for ring's two static libraries and two `ranlib` build-script warnings per target, no error; a future toolchain could turn ring's live `deny`/`forbid` lints into errors (fallback: the `ci/` `--remap-path-prefix` wrapper, the owner's per-head approval) | §2, §5; phase 1 |
| R77 | `planeon-gate`'s symbol table (O3, C8; `tools/gate.py`), on both targets: symbols of gate-tls and rustls (a Rust path whose crate root is that crate, v0 or legacy mangling) and of ring's C and assembly core (`ring_core_0_17_14_…`) are present, so the binary holds the composed gate (Q-HE3D-B1 (a)); no `membarrier` or `__membarrier`; and every musl wrapper of `KILLED_WRAPPERS` it holds is in `WRAPPER_JUSTIFICATIONS`, the reviewed list below (an unlisted one fails). `KILLED_WRAPPERS` are the wrappers whose primary system call the pinned EFFECT_GATE programs kill on at least one target for every one of 147 argument vectors (a classic-BPF interpreter over `contracts/seccomp-v3/`); argument-filtered calls (`socket`, `prctl`, `mremap`, `fcntl`, …) are T04's trace. HE-003A2 (D1-13) re-derived the list over `contracts/seccomp-v4/` with a kept classifier, `tools/w03/he003a2/classify_wrappers.py` in the operator's state directory (sha256 `97cb5f2b90aa68ae73dd87cab4c67f89055aebb4dc4c736b3fcc9927d4c71ca0`; 90 argument vectors, sha256 `694dfd2daf4bc10083b71a242bb51c4ef0fa843f28a776f0f400b4fed2ed966c`, built from base values and one witness per feasible path of every argument-filtered body; every call number 0..1099, the x32 range and 0xffffffff swept on both versions): v3 and v4 decide differently only for 267 (x86_64) and 78 (aarch64), `readlinkat`, so `readlinkat` left (98 names) and nothing joined; `readlink` stays (x86_64's 89 is killed unconditionally) | §5; O3, C8; HE-003A2 §2, D1-13 |
| R78 | Other gate rules over the linked crates and the binary: `crates/gate` joins `LINKED_CRATES` and `POST_SEAL_CRATES`, its root forbids `unsafe_code`, and `std::process::ExitCode` is allowed only as the one `use std::process::ExitCode;` of `main.rs` (no `std::env`, no argv); no linked source (read without comments) defines a `macro_rules` macro or a `macro` item or carries `#[macro_export]` (PR review round 1, R1-3; none exists), names `std::thread` or `thread::` (the gate is single-threaded), `link_section`, `#[used]`, `init_array`, `no_mangle` or `export_name` (no code before `main`), `print!`, `println!`, `eprint!`, `eprintln!`, `dbg!`, or stdout or stderr in any case (nothing printed); the TLS deny-list and the exactly-once settings cover the binary's sources, `with_root_certificates` joins the list, and outside `exchange.rs` no gate-tls or binary source names `UpstreamResponse` or defines a `macro_rules` macro (R67); `CredentialFile` and `KeyBytes` join the secret types; `config-signer.pub` is 0 or 32 bytes | §4, §5; O4; D1-2, D1-10, D2-6 |

### The symbol inventory (R77)

Built from phase 2's actual set on the shipped binaries (the compiled-in key empty, `black_box` in `load()`: the
composed gate, 2,589,808 bytes on x86_64 and 2,297,624 on aarch64). Before `black_box`, LTO had proved that
`signed_config::load()` never succeeds with an empty key and dropped everything after it (about 478 KB, no rustls or
socket code); a scratch build with a 32-byte stand-in key held the composition and the same twelve wrappers as the
shipped binaries now do. No `membarrier` or `__membarrier`; no build-host path.

| Wrapper | Why it is present and unreachable on the gate's paths after the seal |
|---|---|
| `capget`, `capset` | the seal's own calls (gate-sys `seal.rs`), made only in stages 1 and 2 before the filter (step 9) |
| `getresuid`, `getresgid` | the seal's preconditions, before stage 1's first change |
| `open` | std's start-up before `main` (a closed fd 0-2 is reopened on `/dev/null`); on aarch64 musl's `open` is `openat` (allowed); no direct call in the composed text; the linked crates name no std opener |
| `readlink`, `getcwd` | called only by `realpath` (and std's `current_exe` and `current_dir`, refused by the start-up lint; std's `Debug` of a `File`, which no linked source formats after the seal) |
| `realpath`, `stat` | std's canonicalize, path metadata and backtrace paths; no direct call or jump in the composed text; `std::path` and `Path` are refused in the linked crates; a panic with `RUST_BACKTRACE` set dies by SIGSYS (HE-008 leaves it unset) |
| `dup` | std's runtime; no direct call or jump in the composed text; the gate duplicates no descriptor (`try_clone` is `fcntl(F_DUPFD_CLOEXEC)`, allowed) |
| `pause` | musl's or std's; no direct call or jump in the composed text; on aarch64 it is `ppoll` (allowed) |
| `sysinfo` | called only by musl's `sysconf` for the physical page counts; std asks `sysconf` only for the page size (from the auxiliary vector, no system call) |

### Code and audit

- `crates/gate/src/main.rs`: `main` (stage 1, `signed_config::load`, `GateConfig::parse`, stage 2), then `serve`:
  the credentials (all read, then `server_config` and the two `client_config`), `NetTable::new`, `listen_i04` with the
  configuration's parsed endpoint, `LinuxOs::with_net`, `FileStores::open_bound` with `fstat_device`, `PolicyGate::create`
  on a fresh journal (`journal_created && indexed_now && entries empty && no marker file`) or `PolicyGate::open` (its
  restart output dropped before the loop), `Exchange::shared`, `I04Server::new`, `LinuxConnector::new`,
  `UpstreamClient::new` with `gate.apiserver_address()` (R16 stays the single parser), `Substrate::new` and `run`. C1:
  the one `PolicyGate` on file stores in the process. `host-common` is no longer a dependency.
- `effect-gate`: `gate_config.rs` (`GateConfig::parse`, `FileRef`, `IdentityFiles`, `CredentialFiles`, `is_digest`,
  `is_normal_path`, `policy_kinds`), `status.rs`, `file_store.rs` (`open_bound`, `document_name`, `OpenError::Document`),
  `store.rs` (`StoreFile::Document`), and the root re-exports `gate_sys::inet::parse_authority` (so `gate_config.rs`
  names no gate-sys path). `gate-tls`: `signed_config.rs` (`verify`, `load_from(dir, key)`, `load`, `check_key`,
  `payload`, `fill`, `COMPILED_KEY`), `credentials.rs` (`CredentialFile`, `KeyBytes`, `read_certificate`, `read_key`,
  `server_inputs`, `client_identity`, `serving_roots`, `time_provider`), a path dependency on gate-sys and the ring line.
- Tests (host): `effect-gate/tests/gate_config.rs` (14), `gate_status.rs` (3), `stores_document.rs` (6);
  `gate-tls/tests/signed_config.rs` (7, a fixed-seed key from `Ed25519KeyPair::from_seed_unchecked`, test only) and
  `credentials.rs` (6); `i05-protocol`'s policy-kinds digest unit test; the gate's self-test cases for every new rule
  and bypass form. `main` itself runs on Linux only (T04); the host build compiles the stub.
- Accepted departures (2026-10-15, below): A1, the binding is `FileStores::open_bound` and `FileStores::open` keeps
  its signature, since changing it would change three earlier test files (the brief keeps them byte-identical), with
  the store opening rule of R75; A2, the `gate_sys` refusal in `signed_config.rs` excepts exactly one
  `use gate_sys::Dir;`, which the design's own read requires (R72). B1: `black_box` on the compiled-in key (R69, R77).
- Other departures, each within its intent:
  `parse_authority` is re-exported from effect-gate's root; the IPv4-mapped unspecified and multicast endpoints are
  refused too; a signature file other than 64 bytes is a read refusal (status 11); the credential helper's constructor
  is `CredentialFile::at` (the linked-source tripwire refuses the text `File::open`); `GateConfig` also carries the
  generation and the parsed kind table; the print rule ignores case; the TLS exactly-once counts include the binary.

### Carried

- T04 (Linux): `main` under the installed filter, with the key set (until then every start ends at status 12); the configuration's reads
  between the stages and nothing else; the symbol inventory on Linux and the steady-state trace (no killed call
  reached, the argument-filtered ones included); the immediate failures of the socket setup (a stale socket path, a
  busy port: status 24, the generation left fresh); every exit status as observed.
- HE-008: the off-host enrollment signer and its Ed25519 key; the R10 packet that sets `config-signer.pub` (T04 needs
  it set); the configuration and credential files (root, 0400) and their labels and SELinux types (the I04 key/cert
  type from SELINUX-MATRIX-I04-KEYCERT); the unit, `RUST_BACKTRACE` unset, core dumps, fds 0-2 open; the production
  initial `state` it signs; never two documents for one generation (R75 enforces it; a never-deployed signed document
  is the residual of R69); an empty or torn `<generation>.document` (a crash or a full disk at the first start) wedges
  that generation (status 22 at every start), and recovery is re-signing the configuration with a new generation (R75,
  PR review round 1, R1-5); every start gets empty runtime directories, also after exits 22-25, since the AF_UNIX
  socket paths then exist and the gate cannot unlink them.
- Refinement of the runtime-directory clause above, which stays as history (HE-004B1, from the owner's decision "systemd cleans" and the lane monitor's Q-SOL-7 (a), both 2026-10-17):
  after exits 22-25 or a crash, each listener unit's own `ExecStartPre=` removes its stale socket path as
  `init_t`; the shared directory itself is kept (the HE-003A section's refinement note gives the pattern).
- HE-003A2: the writer's executable check, its enrolled path in the configuration's next format (`…/v2`). **Closed by
  HE-003A2** (R79-R85).
- The I05 successor and the matrix grant (gate READ on the worker cgroup, procAccess to `planeon_worker_t`), then a
  later R10 packet, for `observedWorkers` (R70).
- A contract successor and HE-005: the mutual qualification record's canonical form (`peerQualificationDigest`).
- The next W03-plan meta packet: the W03-PLAN-AMEND-1 HE-003 share text ("kept … below 1024").
- Standing (R42): every later `FatalReason` joins `FATAL_REASONS`.

### Owner decisions (verbatim as relayed, 2026-10-15)

The lane monitor's first message, against the dossier:

> Owner:
> - Q-HE3D-1 = (a): an R10-defined signed configuration. One canonical JSON document with a detached Ed25519 signature (ring, already vendored) over a domain-separated payload, produced by HE-008's off-host enrollment signer and recorded in MODEL_DEFINED as R10-defined (Q-HE3A-3/-5 precedent).
> - Q-HE3D-2 = (a): fail closed now. The configured observedWorkers list is empty in production, so BIND is refused WORKER_NOT_OBSERVED. The real fix is an I05 successor plus a matrix grant (gate READ on the worker cgroup, procAccess to planeon_worker_t), then a later R10 packet. I'm routing the grant to the parallel lane's SELINUX-MATRIX-I04-KEYCERT and the I05 successor to the queue (parallel-owned paths).
> Monitor (owner-delegated):
> - Q-HE3D-3 = (a): the writer exe check isn't in HE-003D. It goes in HE-003A2 after the seccomp and programs chain merges; the enrolled path comes from the configuration (G4).
> - Q-HE3D-4 = (a): a two-phase build. Phase 1 is the scratch [patch] path-dependency probe (host paths, lint caps, OUT_DIR), stopping before any other code. Only if it fails does the ci/ wrapper come to the owner.

The second, against design revision 2.2 (343a04dc…):

> Owner:
> - Q-HE3D-7 = (d): the public key is compiled into the binary from crates/gate-tls/config-signer.pub. It's EMPTY until HE-008, so every document is refused until then (fail closed). Small-order keys are refused; rotation needs an R10 packet plus re-enrollment.
> - Q-HE3D-13 = (b): the store pins one document per generation (`<generation>.document` frame, compared on open; missing, torn or different → status 22). This explicitly amends HE-002C's owner-decided store rules R19-R30.
> Monitor (owner-delegated), all (a): Q-HE3D-5 fixed /etc/planeon/effect-gate/ paths; Q-HE3D-6 ring ED25519 via the one registry line; Q-HE3D-8 exactly one serving CA and one I04 client CA; Q-HE3D-9 signed peerQualificationDigest; Q-HE3D-10 any I05-accepted initial state; Q-HE3D-11 no registry lines in the binary; Q-HE3D-12 wording plus the W03 distribution check.

The third, on the build points B1, A1 and A2:

> Monitor (owner-delegated), 2026-10-15. Record verbatim.
> - Q-HE3D-B1 = (a): `core::hint::black_box` on the compiled key before check_key, so the shipped planeon-gate holds the composed gate, plus a gate rule that its .symtab contains gate_tls, rustls and ring symbols, with self-tests. Runtime behaviour is unchanged: every document is still refused until HE-008. The binary, host-path and inventory evidence must then describe the real gate.
> - A1 accepted: FileStores::open_bound carries §3.3, with a text rule that crates/gate names open_bound and never `FileStores::open(`.
> - A2 accepted: exactly one `use gate_sys::Dir;` is removed from signed_config.rs before the scan. Make the gate refuse any second or different gate_sys use there.

## HE-003A2: the v4 re-vendor and the writer executable check (`seal`, `peers`, `substrate`, `linux_os`, `gate_config`; crate `gate-sys`: `Dir::read_link`, `ProcDir::exe`)

HE-003A2 (design revision 2.1, sha256 `b4af83af…`; design reviews round 1 CHANGES_REQUIRED (D1-1..D1-13), round 2
PASS_FOR_BUILD with D2-1 applied in revision 2.1 and D2-2..D2-4 followed; owner decisions Q-A2-1, -2, -5, -6, -9, -10 and
-13, quoted at the end) is the third step of the chain the owner set for Q-HE3A-1 (c) with Q-HE3A-1b (a): seccomp
allowlists v4 (harness-onion MET-ENFORCE-027, `e7516160`), the republished EFFECT_GATE programs with edge record v3
(MET-ENFORCE-029, harness-onion `d2ef7083`, tree `611553ec`), then this packet (Q-HE3D-3 (a)). It re-vendors the v4
programs, which the seal now embeds, and adds the gate side of O-W03-WRITER-EXE (HS43 §4.2, §4.3, §5.3): the writer's
`exe` link, read with `readlinkat` on the retained process directory, must equal the enrolled writer path of the signed
configuration exactly, on accept and on every I07 frame. Its rules are R79-R85. No event, answer, record, vector,
schema, journal format or `FatalReason` changes (C5 is not triggered); the earlier test files change only on the
lines the design's §8 lists (R85).

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R79 | The writer executable check (`Os::writer_exe_ok`): for I07 connections only (the substrate decides; an erroneous call on an I05 connection fails closed, since the gate cannot read the broker's link, D2-4). At accept, in `qualify`: SO_PEERCRED, SO_PEERSEC and SO_PEERPIDFD, the process directory opened and read, the expected label and uid compared, **then the executable**, and the pidfd probe last (D1-8: no exe read is attempted for a peer that is not the writer domain); a failure closes the connection without feeding the model (R32). On every I07 frame, in `custody`: the control rules, the credentials, the socket label, the process directory's start time, cgroup and label, **then the executable**, and the pidfd probe last; a failure is `deviation(I07)`, `WPeerChanged`, so N12: the outstanding write aborted, `["INVALIDATED", "WRITER_PEER_DEVIATION", "HELD"]`, the session FATAL, `fatal: PEER_CHANGED`. The probe stays last, so R36's liveness argument covers the read (R36's HE-003A2 extension). The comparison is byte-exact on the count read: a `" (deleted)"` suffix, a prefix, a longer or truncated link and an empty one all fail. A replaced writer binary during a live session HELDs the generation (Q-A2-13 (a)): the writer session ends before any writer upgrade (carried) | DESIGN §4; HS43 §4.3; Q-HE3A-1 (c), Q-A2-13 (a); D1-8, D1-11, D2-4 |
| R80 | The read (`gate-sys`, owner decision Q-A2-2 (a)): `Dir::read_link(&self, name, buffer)` in `openat.rs`, the module that owns the descriptor, through musl's `readlinkat` wrapper (D1-6; the evidence is next to R40), on the `Dir`'s own descriptor, which is non-negative by construction (it comes only from a successful `openat`), so `AT_FDCWD` is never passed; the name passes the store-name check (1 to 255 bytes, one component, no `/`, `.`, `..` or NUL), so it is never absolute and the descriptor is never ignored. Refused: an empty buffer (before the call), any error, a count of 0 and a count equal to the buffer's length (the kernel truncates a longer link without an error). `ProcDir::exe(&self, buffer)` in `channel.rs` is `self.dir.read_link("exe", buffer)`, with no new `unsafe` there. `read_link` is `pub` for gate-sys's host tests (D1-9), so a gate rule pins its callers (R85). The std and musl routes that would kill the gate under v4 (`current_exe`, `fs::read_link`, `canonicalize`, `realpath`) stay refused by the existing rules (the start-up lint and the post-seal list, the fs-items rule, the exact FOREIGN_ITEMS); `Debug` of a `File` as R38 says (D1-10) | DESIGN §3; Q-A2-2 (a); D1-6, D1-9, D1-10, D2-2 |
| R81 | The sizing and the comparison are portable pure functions (D1-2), host-tested: `peers::writer_exe_buffer_len(expected)` is the enrolled path's length + 1 (HS43: a buffer longer than the enrolled path), and `peers::writer_exe_matches(link, expected)` is exact equality of two non-empty byte strings. `LinuxOs::writer_exe_ok` composes them with `ProcDir::exe` (a buffer of that size, the read, the comparison over the count read); no connection, no kept process directory or a refused read is false. Every mis-composition (a wrong size, the whole buffer compared) fails closed | DESIGN §3; D1-2 |
| R82 | The expected value is a **required** constructor argument (owner decision Q-A2-6 (a)): `LinuxOs::new(&Sealed, i05, i07, writer_executable)` and `LinuxOs::with_net(&Sealed, i05, i07, net, writer_executable)`, held privately; there is no `None` and no default, so the compiler forbids a production `Os` without it, and no test-only path exists in production code (`LinuxOs` is Linux-only and no test constructs it). `ExpectedPeers` and `r10()` are unchanged. `Os::writer_exe_ok` is a required trait method: `LinuxOs` implements it as R81 says; the substrate's own test `Os` (`Quiet`) and gate-tls's `LoopOs` (it accepts only I05) return false; effect-gate's `FakeOs` returns a per-peer `FakePeer::exe_ok` (true in `broker_peer` and `writer_peer`) and records `exe #N` in its trace, so the tests check the order. `main.rs` passes `config.writer_executable` to `LinuxOs::with_net` in `serve`, after the seal; its pinned imports and the seal-order grammar are unchanged | DESIGN §4; Q-A2-6 (a); D1-5, D2-3 |
| R83 | Configuration format v2 (`gate_config::FORMAT` = `planeon.effect-gate-config/v2`; the signing domain changes with it, and a binary accepts exactly one version: a v1 document, or a signature over the v1 prefix, is refused; nothing is deployed yet, the signer key is empty until HE-008). A new top-level closed object `enrolledWriter: { "executable": "<path>" }` (owner decision Q-A2-5 (a); named apart from `gate.policyWriter` and `credentials.writerIdentity`; JCS order `credentials` < `enrolledWriter` < `format`), parsed by `GateConfig` only (`gate`, R16 and `PolicyGate` unchanged), checked after the credentials: an absolute normalised path of at most 255 bytes (`is_normal_path`, which also refuses NUL), printable ASCII, and not ending in `" (deleted)"`. The canonical subset already refuses non-ASCII in any form (the canonical encoding writes non-ASCII raw, so an escaped character is not the canonical form, and a raw one is not ASCII); the ASCII test on the decoded string is defence in depth. The canonical form escapes the control characters 0x01-0x1f and writes 0x7f raw, so in those spellings they reach the path check, which refuses them (PR review round 1, R1-5); the other spellings (raw 0x01-0x1f, which is not even JSON, and escaped 0x7f) are refused by the canonical subset (an unlinked file at the enrolled path would otherwise match its own link); status 13 on any refusal. `GateConfig::writer_executable` carries its bytes. The production value `/opt/planeon/bin/harness-policy-write` is data in the signed document (a `HOST_PATHS` needle cannot be a binary constant) | DESIGN §5; Q-A2-5 (a); D1-1 |
| R84 | The re-vendor (owner decision Q-A2-1 (a)): `contracts/seccomp-v4/EFFECT_GATE.{aarch64,x86_64}.bpf` are edge record v3's two rows byte for byte (1512 B, 189 instructions, sha256 `8de80a2b…`; 1600 B, 200 instructions, sha256 `4e516f16…`; mode 100644; consumer packet `HE-003A2`), each MET-ENFORCE-025's v3 program with one 6-instruction block inserted (x86_64 at index 173 for 267, aarch64 at 34 for 78: `JEQ nr`, `LD arg0 low`, `AND 0x80000000`, `JEQ 0`, `RET ALLOW`, `RET KILL`); the seal embeds them (`include_bytes!`, length pins 200/189), the tests pin their digests, sizes and decode counts. The v3 files stay pinned but are no longer embedded (`CONTRACTS` 15 → 17), so edge record v3's carried HE-002S rows stay true. `readlinkat` left `KILLED_WRAPPERS` (98 names), re-derived by the kept classifier (R77); the "After the seal" column was re-run over v4 | DESIGN §2; Q-A2-1 (a); D1-7, D1-13 |
| R85 | Gate rules (`tools/gate.py`): `FOREIGN_ITEMS[openat.rs]` = {`openat`, `readlinkat`} (refused in any other linked source); `CONTRACTS` 17; `KILLED_WRAPPERS` without `readlinkat`; the `read_link` rule (D2-2): over the linked crates' non-test sources and the binary, read without comments and with literals kept, the word `read_link` occurs exactly twice, as its definition `fn read_link(` in `openat.rs` and as the one call `read_link("exe", ..)` in `channel.rs`, so a second call, a call elsewhere, another name and a reference without a call (a fn item) refuse; and the word `readlinkat` occurs exactly twice in `openat.rs` (read without comments, with literals kept and emptied alike), as its declaration inside the extern block and as the one call inside `read_link`'s body, and in no other linked source, so no second wrapper under another name can read a link (PR review round 1, R1-3); HE-003D PR N1 and N2 as R72 now says (D2-1's scope, widened by R1-1 and R1-2). The earlier test files change only on the §8 lines (Q-A2-10 (a)): `effect-gate/tests/seal.rs` :3, :60-61, :107-108, :121; `gate-tls/tests/signed_config.rs` :9, :68, :83 (the cross-version case v2 → v1), :84; `effect-gate/tests/gate_config.rs` the builder's `enrolledWriter` line and :275 (now :276, the other-version case v2 → v1); `effect-gate/tests/substrate_support/mod.rs` the `FakePeer::exe_ok` field, its `true` in `broker_peer` and `writer_peer`, and `FakeOs::writer_exe_ok`; `gate-tls/tests/tls_support/mod.rs` `LoopOs::writer_exe_ok`. New config tests are in `effect-gate/tests/gate_config_v2.rs` with their own builder | DESIGN §6, §8; Q-A2-9 (a), Q-A2-10 (a); D1-1, D1-3, D2-1, D2-2, D2-3 |

### Evidence

- The killed-wrapper classifier (D1-13), kept in the operator's state directory as `tools/w03/he003a2/classify_wrappers.py`
  (sha256 `97cb5f2b90aa68ae73dd87cab4c67f89055aebb4dc4c736b3fcc9927d4c71ca0`), with its vector set
  `classify_wrappers.vectors.json` (90 vectors, sha256 `694dfd2daf4bc10083b71a242bb51c4ef0fa843f28a776f0f400b4fed2ed966c`)
  and output `classify_wrappers.out.txt`: a classic-BPF interpreter (seccomp's subset) over the two v3 and the two v4
  programs. Vectors: the zero vector; for each argument position, 0, 1, 2, 3, 0x7fffffff, 0x80000000, `AT_FDCWD` in
  both encodings, -1 and three 64-bit values whose low word decides; the same values in every position; and one witness
  per feasible path of every argument-filtered body (each path's word constraints solved from its compared constants).
  A wrapper's primary call per target is its own name's call where the target defines it (the vendored libc crate's
  musl `SYS_` table), otherwise the call musl's wrapper issues (a recorded alias table: `open` → `openat` on aarch64,
  `readlink` and `realpath` → `readlinkat` on aarch64, `stat` → `newfstatat`, the spawning wrappers → `execve`, …);
  name-based where possible keeps the list conservative. Result: the v4 programs are v3 plus exactly the one block;
  over every call number 0..1099, the x32 range and 0xffffffff on both targets, v3 and v4 differ only for 267 (x86_64)
  and 78 (aarch64), 80 of 90 vectors from KILL to ALLOW (the 10 whose first argument's low word has bit 31 set stay KILL); the derived
  v3 list equals R10 `7743e55`'s 99 names, the derived v4 list the 98 of `KILLED_WRAPPERS` now; `readlinkat` left,
  nothing joined. aarch64's `readlink` and `realpath` are argument-filtered under v4 (78) but stay listed through
  x86_64 (89, unconditional).
- musl's `readlinkat.lo` on both targets: next to R40.
- The shipped `planeon-gate` links musl's `readlinkat` and `LinuxOs::writer_exe_ok` on both targets (2,592,824 bytes on
  x86_64, 2,300,888 on aarch64); its killed-call wrappers are the same twelve as HE-003D's (R77's table); no membarrier,
  no build-host path. The other eight binaries and their SBOMs are byte-identical to HE-003D's.

### Code and audit

- `gate-sys/src/openat.rs`: the `readlinkat` declaration in the one extern block, `Dir::read_link` (one `unsafe` block
  with its `// SAFETY:` argument; the module's third place of `unsafe`). `channel.rs`: `ProcDir::exe`.
- `effect-gate`: `peers.rs` (`writer_exe_buffer_len`, `writer_exe_matches`); `substrate.rs` (`Os::writer_exe_ok`, the
  order in `qualify` and `custody`, `Quiet`); `linux_os.rs` (the private `writer_executable`, both constructors,
  `writer_exe_ok`); `gate_config.rs` (`FORMAT` v2, `enrolledWriter`, `DELETED_SUFFIX`, `GateConfig::writer_executable`);
  `seal.rs` (the v4 `include_bytes!` and pins). `crates/gate/src/main.rs`: the argument to `LinuxOs::with_net`.
  `gate-tls/src/signed_config.rs`: its module documentation names the v2 payload (no code change).
- Tests (host): `gate-sys/tests/read_link_he003a2.rs` (4: real symbolic links; exact count with a byte to spare, a link
  filling the buffer, the `" (deleted)"` rendering against the enrolled buffer, an empty buffer, a missing name, a
  regular file and a directory, every refused name including an absolute one); `effect-gate/tests/writer_exe.rs` (3:
  the pure functions' exact, longer, truncated, `" (deleted)"`, empty, prefix and one-byte-off cases, and their
  composition with `Dir::read_link` on real links); `effect-gate/tests/substrate_writer_exe.rs` (6: accept match and
  mismatch closed unfed, the order with the probe after the read at accept and on every frame, no read for an
  unqualified peer, a per-frame mismatch to N12, broker peers never checked); `effect-gate/tests/gate_config_v2.rs` (6:
  valid, missing and extra members, relative, `.`, `..`, trailing `/`, NUL, `" (deleted)"`, 255 and 256 bytes,
  non-ASCII raw and escaped, control characters escaped and raw, a v1 document). The gate's self-test gains cases for
  every new rule and each N1 form (the reviewer's Q25-Q30, D2-1's three, and PR review round 1's path-qualified,
  parenthesised and higher-ranked Fn forms, shift and comparison discriminants, unbalanced angle brackets and a second
  `readlinkat` wrapper).
- Departures, each within the design's intent: `Dir::read_link` refuses an empty buffer before the call (the design's
  "buffer of length 0" case; musl would substitute a 1-byte buffer); `writer_exe_matches` also refuses an empty enrolled
  value; the ASCII test on the decoded `executable` (defence in depth) and the refusal of control characters (R1-5); `enrolledWriter` is checked after the credentials;
  `main.rs` binds the two listener plans to locals before the call; `FakeOs` records an `exe #N` trace entry; `Quiet`
  and `LoopOs` return false; `signed_config.rs`'s documentation (a stale v1 payload line) is updated, its code is not.

### Carried

- HE-007 (the writer side of O-W03-WRITER-EXE): the writer's real, effective and saved uid and gid 0; dumpable at every
  frame; its permitted capability set empty before its filter (the capset drop), with the host policy granting the
  writer `process setcap` on itself; the writer started by the enrolled canonical path, which holds no symbolic link in
  any component, in the host mount and user namespace (no `RootDirectory=`/chroot, bind mount or remap in either unit,
  no `PrivateUsers=`), so its `exe` link renders as the enrolled path; no exec away from the enrolled binary.
- HE-008: `/opt/planeon/bin` root-only, with no rename into place; a writer upgrade ends the writer session first
  (replacing the binary during a live session HELDs the generation, Q-A2-13 (a)); `/proc` with `hidepid=0` and no
  `ProtectProc=` that hides the writer from the gate; the gate's fsuid and fsgid 0 at start; the signed configuration's
  `enrolledWriter.executable` (`/opt/planeon/bin/harness-policy-write`) and the fs-verity digest at enrollment.
- T04: `readlinkat` on the writer's `exe` through the retained directory on the real kernel (the ptrace access-mode
  check under the conditions above, SELinux `lnk_file read` through matrix v5's `procAccess`), its errno set and its
  truncation without an error; the check on the real writer at accept and on every frame; a replaced binary HELDs the
  generation; the steady-state trace with `readlinkat` allowed for a non-negative dirfd and aarch64's `readlink` killed
  by its argument; the installed filter equal to the v4 digest.
- A later W03-plan meta packet registers HE-003A2 by name (MET-ENFORCE-029 R1-3); harness-onion's R1-2 is moot, since
  the v3 files stay (Q-A2-1 (a)).
- Standing (R42): every later `FatalReason` joins `FATAL_REASONS` (none added here).

### Owner decisions (verbatim as relayed, 2026-10-16)

> [lane monitor] HE-003A2: Q-A2-1, 2, 5, 6, 9, 10 and 13 = (a), as recommended and with the reviewer's agreement. Monitor (owner-delegated), 2026-10-16, against DESIGN rev 2.1 (b4af83af…). Record verbatim.
> - Q-A2-1: keep the seccomp-v3 EFFECT_GATE pinned but not embedded.
> - Q-A2-2: Dir::read_link via musl's wrapper, caller-pinned, plus ProcDir::exe.
> - Q-A2-5: a top-level enrolledWriter object.
> - Q-A2-6: a REQUIRED LinuxOs constructor argument, with no None.
> - Q-A2-9: extend N1 to Fn traits, fn pointers and enum variant fields.
> - Q-A2-10: the declared earlier-test departures.
> - Q-A2-13: a live writer replacement HELDs the generation; carried to HE-007/HE-008 as "end the writer session before any writer upgrade".
> The carried host preconditions and the path-not-content residual (fs-verity at enrollment) are noted.
> GO for the build under capped.zsh. It waits on HOLD_CARGO until PERF-040's measurements end; I'll lift it then. The sim and push go on my word.

## HE-004A: the observer substrate (crate `planeon-observer`: `seal`, `status`, the binary; `contracts/seccomp-v3/OBSERVER.*`)

HE-004A (design revision 2.1, sha256 `bc8d076e…`; design reviews round 1 CHANGES_REQUIRED (D1-1..D1-10), round 2
PASS_FOR_BUILD with D2-1 and D2-2 applied in revision 2.1 and D2-3..D2-5 followed; PR review round 1
CHANGES_REQUIRED (R1-1, R1-2 MINOR, R1-3..R1-5 NOTE), each applied; owner decisions Q-HE4A-1..7, Q-HE4A-B1
and Q-HE4A-B2, quoted at the end) is the first part of HE-004 under the owner's split (Q-HE4-2 (a): A substrate, then B
the I06/ADM-4 logic, C the apiserver client, D captures and NP-3). It holds SEC-4 and HI-7 for OBSERVER: the observer
installs exactly the published OBSERVER programs, and seals to uid/gid 0, exactly CAP_NET_ADMIN and CAP_BPF in permitted
= effective = bounding, ambient and inheritable empty, no_new_privs, RLIMIT_CORE 0/0 and seccomp mode 2 with TSYNC. No
configuration is read (Q-HE4A-1 (b): DESIGN-A rev 2.1 §10 option (b), which the monitor's "(a), as recommended" below
decided; the monitor confirmed that reading on 2026-10-16, quoted in the HE-003A3 section, which records it under D1-1);
nothing serves after the seal (Q-HE4A-2 (a)). Its rules are R86-R90. The effect
gate's crates and binary do not change; the earlier test files do not change.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R86 | The observer binary (`crates/observer/src/main.rs`) and its exit statuses (`status.rs`): on Linux `main` runs seal stage 1 as its first statement, seal stage 2 as the next statement with nothing between them, and then exits with `status::NOT_YET_SERVING` (10), the pinned tail; on other targets a stub exits with `status::NOT_LINUX` (2). No argv, no environment, nothing printed. Each failure point has its own status, distinct, non-zero and below 200 (systemd reserves 200-243): stage 1 in 40-54 (`Threads(One)` 40, `UserIds` 41, `GroupIds` 42, `StartCapabilities` 43, `StartBounding` 44, `StartAmbient` 45, `StartState` 46, `Program` 47, `CoreLimit` 48, `CoreLimitReadBack` 49, `Ambient` 50, `Capabilities` 51, `CapabilitiesReadBack` 52, `NoNewPrivs` 53, `NoNewPrivsReadBack` 54), stage 2 in 60-66 (`Threads(Two)` 60, `FinalCapabilities` 61, `FinalBounding` 62, `FinalAmbient` 63, `FinalNoNewPrivs` 64, `FinalCoreLimit` 65, `Filter` 66), one total mapping per `SealStep` variant. After a successful seal only the not-yet-serving exit runs under the filter: return from `main`, the runtime's cleanup and musl's exit (exit_group, munmap, sigaltstack, rt_sigprocmask, lseek, close and write on that path, each allowed by both OBSERVER programs per the design review's probes; T04 traces it). HE-008 must not deploy the unit with `Restart=` before HE-004B and HE-004C | DESIGN §5; Q-HE4A-2 (a); D1-10, D2-3 |
| R87 | The observer's seal (`crates/observer/src/seal.rs`, safe Rust over `gate_sys::seal`, unchanged and role-neutral). Preconditions: one thread (the `Threads:` line of the process's own status file) and real, effective and saved uid and gid 0. Start state: `capget`, `PR_CAPBSET_READ` 0..=40 with `PR_CAPBSET_READ(41)` failing with EINVAL, and `PR_CAP_AMBIENT_IS_SET` 0..=40; accepted only when the bounding set already equals {CAP_NET_ADMIN, CAP_BPF}, the permitted set holds both and the ambient set is empty, checked in that order before any write (`planeon_observer_t` has no `setpcap` in matrix v5, so a bounding drop is impossible and `PR_CAPBSET_DROP` is never called; a refused start makes no write). Stage 1: the core limit 0/0 read back (dumpability kept: nothing calls `PR_SET_DUMPABLE`, which gate-sys's `process_control` cannot reach); the ambient set asserted empty (not cleared); `capset` to permitted = effective = the two with inheritable empty, read back; no_new_privs 1, read back. Stage 2: one thread again; the final-state assertion (`capget`, the bounding and ambient sets, no_new_privs, the core limit), the last reads before the running architecture's OBSERVER program, installed with `SECCOMP_FILTER_FLAG_TSYNC` (a positive return is the id of a thread that could not be synchronised; any return but 0 fails). Nothing follows the install. Every step's failure and read-back mismatch is a typed `SealError`; the library never exits. The engine over the crate-private `SealOps` is crate-private and `seal_stage1`/`seal_stage2` are public only on Linux and concrete over gate-sys, so `Stage1` and `Sealed` are constructible only by the real stages (effect-gate's D6). The private helpers are copied from effect-gate's seal with its test cases (owner decision Q-HE4A-6 (a)); the observer's `Prctl` has no `BoundingDrop` and no `AmbientClearAll` variant (a departure accepted by the monitor, owner-delegated, 2026-10-16), so the seal engine cannot make either call; gate-sys's public `process_control` still accepts `PR_CAPBSET_DROP`, and the kernel refuses a bounding drop without CAP_SETPCAP, which `planeon_observer_t` lacks (PR review round 1, R1-5), and `PR_CAP_AMBIENT` with `PR_CAP_AMBIENT_CLEAR_ALL`, a no-op on the ambient set the seal asserts empty (HE-003A3, D1-2) | DESIGN §4; Q-HE4A-6 (a); D1-9, D2-4, D2-5; PR R1-5 |
| R88 | The programs (owner decision Q-HE4A-4 (a)): `contracts/seccomp-v3/OBSERVER.{aarch64,x86_64}.bpf` are edge records v2's and v3's two HE-004 rows byte for byte (harness-onion MET-ENFORCE-025, `5da1265`; read at `d2ef7083`; 1816 B, 227 instructions, sha256 `d31c8410…`; 1904 B, 238 instructions, sha256 `e793aae5…`; mode 100644), pinned in `CONTRACTS` (17 → 19) with their provenance in `contracts/PROVENANCE.md`. The seal embeds both on every target with `include_bytes!` into statics typed `&[u8; 1904]` and `&[u8; 1816]` (the length is pinned at compile time) and instruction counts 238 and 227 asserted at compile time and checked by `plan`; the tests pin their sha256, lengths and classic-BPF shape (five opcodes, argument low words only, one ERRNO(ENOSYS) return for clone3). `RUNNING_ARCH` selects the installed one | DESIGN §2, §4; Q-HE4A-4 (a); D1-10 |
| R89 | The crate's shape (owner decision Q-HE4A-7 (a)): `planeon-observer` has a library target (`src/lib.rs`: `seal`, `status`, both roots `#![forbid(unsafe_code)]`) and its binary; it depends on `gate-sys` by path and drops `host-common`; its SBOM's workspace set is {planeon-observer, gate-sys}. Its tests pin the programs' sha256 with i05-protocol's CAVP-tested SHA-256 through a test-only `[dev-dependencies]` path edge, not linked into the binary and not in its closure; `Cargo.lock`'s `planeon-observer` package therefore lists `gate-sys` and `i05-protocol` (a departure accepted by the monitor, owner-delegated, 2026-10-16) | DESIGN §3; Q-HE4A-7 (a); D1-5, D2-4 |
| R90 | Gate rules (`tools/gate.py`): `OBSERVER_LINKED_CRATES` = {crates/observer, crates/gate-sys} is exactly planeon-observer's closure (a path dependency outside it, effect-gate's crates included, refuses); crates/observer joins every linked-crate scan (`SCANNED_CRATES`: the linked-source tripwire, foreign items, Debug, socket modules, read_link, macros, code before main, prints, and the store-opening rule's unbound-open scan), and `CRATE_ROOTS` gains its `lib.rs` and `main.rs` with `#![forbid(unsafe_code)]`; its `main.rs` has the binary's one exit import (`use std::process::ExitCode;`, removed once before the refused-path scan); the seal-order grammar and the main.rs shape rules are parameterised by a site (main.rs, the files read before the seal, the calls allowed between the stages, the pinned imports and functions): the gate's is unchanged and the observer's (D2-3) has no configuration file, allows between the stages only `Ok`, `Err`, `ExitCode::from` and `status::seal` (the stage-1 statement's own arms), pins its four imports and two `fn main`, and requires the stage-1 statement exact, the exact stage-2 statement right after it (nothing between) and then exactly `ExitCode::from(status::NOT_YET_SERVING)` closing `main`; crates/observer (only it: gate-sys's own `Dir::file` and `Dir::sync` definitions stay) names none of `POST_SEAL_FORBIDDEN` and, in its code with comments and literal contents removed, none of the words `file`, `FileMode`, `sync`, `sync_all`, `sync_data`, `lock_shared`, `try_lock`/`try_lock_shared`, `unlock`, `lock` (Mutex::lock too, in the single-threaded observer), `write_at` and `write_all_at` (D2-2) in any form: method call, path call, function item, turbofish, type path or import, only `sync` followed by `::` passing as a module path segment (`std::sync::atomic`) (PR review round 1, R1-1), nor `Drop`, so no destructor defined in crates/observer runs under the filter (R1-4; gate-sys's one Drop impl, SockCreate's, is in the channel module, which the socket-module rule keeps from the observer); and each built `planeon-observer` has no `membarrier` or `__membarrier` symbol (D1-1: musl's wrapper passes no zero third argument, which the OBSERVER row's exact-argument rule kills; HE-004D, if it needs a fence, calls `SYS_membarrier` directly with all six arguments, and musl's `membarrier.lo` stays unlinked in every native binary) and holds its architecture's OBSERVER program bytes exactly once (D1-10, D2-5; SEC-4 evidence: stage 1 also names the program, so a dropped stage 2 is the seal-order grammar's to catch, PR review round 1, R1-3). No observer wrapper inventory (owner decision Q-HE4A-B2 (a); see below). The gate's own rules, lists and inventory (R77) are unchanged | DESIGN §6; D1-1..D1-3, D1-10, D2-2..D2-5; Q-HE4A-B2 (a); PR R1-1, R1-3, R1-4 |

### SEC-4 for OBSERVER, and the open item OBSERVER-WRAPPER-INVENTORY

SEC-4 for OBSERVER rests on: the digest- and length-pinned OBSERVER programs (R88), present exactly once in each built
`planeon-observer` (R90); the post-seal and linked-source rules over the observer's crates (R90), with the pinned tail
that leaves only the not-yet-serving exit under the filter (R86); and T04's proof on the real kernel that the installed
filter equals the OBSERVER digest.

OBSERVER-WRAPPER-INVENTORY (open): the design's symbol inventory for `planeon-observer` (DESIGN §6, D1-2, D2-1: musl
wrappers whose system call the OBSERVER filter kills for some argument vector, each present one with a reviewed
justification) is not part of HE-004A. It was dropped by owner decision Q-HE4A-B2 (a) after both classifier attempts
were stopped before any file was written; its later route is the owner's call (for example a human-curated list or a
T04 trace), with no agent tooling. Until it lands, `planeon-observer`'s symbol table is checked only for membarrier.

### Evidence

- Host tests, `planeon-observer`: 15 unit tests over a fake kernel in `src/seal.rs` (the planned calls in order, 222 for
  a seal; stage 1 alone; six accepted start states; eleven refused start states, each making only the 87 start reads and
  no write; uid/gid refusals; a second thread at either stage; every call failure at its own step; capset EPERM; C9's
  EINVAL for capabilities 0..=40 in five reads and capability 41 answered; every read-back mismatch; prctl values other
  than 0 and 1; TSYNC and other non-zero returns; the final-state assertion last before the filter and every ignored
  write caught by its read-back; and D2-5's three assertions, checked after every run and over 1346 runs: no
  `PR_CAPBSET_DROP`, no write for a refused start, nothing after the filter); `tests/observer_seal.rs` (6: the copied
  helpers against effect-gate's cases, the programs' sha256, lengths, counts and decode); `tests/observer_status.rs` (2:
  the table distinct, non-zero, below 200, in its ranges, `NOT_YET_SERVING` apart from every seal status).
- The gate's self-test gains cases for every new rule: the observer's seal grammar (nothing between the stages, the
  exact first stage, the pinned tail, imports, items, the gate's site unchanged), every linked-crate scan over
  crates/observer, the exit import, the post-seal list (each form, gate-sys's definitions allowed), the closure, the
  binary check (no membarrier, the program exactly once, not zero or more times, not truncated).
- Both musl builds of `planeon-observer` hold their own OBSERVER program exactly once; the x86_64 build does not hold the
  aarch64 bytes, the aarch64 build holds the x86_64 bytes once as well (both are compiled in; the rule is about each
  binary's own program).

### Code and audit

- `crates/observer/src/seal.rs`: no `unsafe`; the raw calls are gate-sys's `seal.rs`, unchanged (its module comment
  still names effect-gate as the only plan, now out of date by one; left unedited so planeon-gate stays byte-identical,
  D1-9). `status.rs`, `lib.rs`, `main.rs`: sequencing and tables only.
- `crates/observer/Cargo.toml` and `Cargo.lock` (only planeon-observer's edges); `contracts/seccomp-v3/OBSERVER.*` and
  `contracts/PROVENANCE.md`; `tools/gate.py` and `tools/test_gate.py`.
- Departures, each accepted (monitor, owner-delegated, 2026-10-16): the test-only `i05-protocol` dev-dependency (R89) and
  the smaller `Prctl` enum (R87). The wrapper inventory is not built (Q-HE4A-B2 (a)).

### Carried

- HE-008 (the observer's unit and host policy; G5-G7): uid and gid 0; the final bounding set {CAP_NET_ADMIN, CAP_BPF} at
  start (matrix v5 grants no `setpcap`); no `AmbientCapabilities=`; `RUST_BACKTRACE` unset; fds 0-2 open at start; no
  systemd seccomp option; `core_pattern`; the self-permissions `process setcap getcap setrlimit` and the reads of its own
  `/proc/self/status`; no `setrlimit`/`getrlimit` on other domains (`prlimit64` is unconditional in the OBSERVER row);
  dumpability kept; the RBAC grants; no `Restart=` before HE-004B and HE-004C (R86).
- T04: the installed filter equals the OBSERVER digest; `Seccomp_filters: 1`; the trace of the exit path after the seal;
  `PR_CAPBSET_READ(41)` returns EINVAL on the target kernel (CAP_LAST_CAP 40); TSYNC and dumpability at exec.
- HE-005..HE-007: a shared, role-neutral seal module extracted before they add their seals (Q-HE4A-6 (a)), so the
  observer's copied helpers do not become one of four copies.
- HE-004D: any membarrier fence as a direct six-argument system call (R90); captures, inspector policy and NP-3.
- The I05-v4 adoption packet takes STRUCT-ANGLE with both fixes (Q-HE4A-5 (a)): struct fields split at commas only where
  the depths of `(`, `[`, `{` and of generic angle brackets are all zero (`<`/`>` counted only as a generic argument list
  after a type path; shift and comparison operators inside brackets never affect the split), and the struct body found
  after the generic parameter list and any where-clause.
- OBSERVER-WRAPPER-INVENTORY (above): the owner's call.
- Out of HE-004A: I01 (after the OBSERVER listener seccomp successor, Q-HE4-1 (a)), the I06/ADM-4 logic (HE-004B), the
  apiserver client and the observer's signed configuration (HE-004C).

### Owner decisions (as relayed, 2026-10-16: Q-HE4A-1..7 and Q-HE4A-B2 verbatim, Q-HE4A-B1 in excerpt)

> [lane monitor] HE-004A: Q-HE4A-1 to Q-HE4A-7 = (a), as recommended and agreed by the reviewer. Monitor (owner-delegated), 2026-10-16, against DESIGN-A rev 2.1 (bc8d076e…). Record verbatim. The HE-008/T04 carried items are noted.

> [lane monitor] Owner decision Q-HE4A-B1 = (a), 2026-10-16: the table method with no disassembly automation, the same method HE-003A2's v1 used.
> […]
> Monitor (owner-delegated): both build departures accepted. i05-protocol is a dev-dependency for the digest-pin tests only (not linked; record the lock edge), and the Prctl enum has no BoundingDrop/AmbientClearAll variants.

> [lane monitor] Owner decision Q-HE4A-B2 = (a), 2026-10-16. Record verbatim, with both classifier stops.
> - Build the non-dependent parts of steps 5-7 now.
> - Drop the observer wrapper inventory from HE-004A and carry it as the explicit open item OBSERVER-WRAPPER-INVENTORY in MODEL_DEFINED.
> - SEC-4 for OBSERVER rests on: the digest- and length-pinned programs, present exactly once per binary; the post-seal and linked-source rules; and T04's installed-filter proof.
> - The inventory's later route is the owner's call (e.g. a human-curated list or a T04 trace). No agent attempts at any classifier or inventory tooling, by any route.
> Continue. The sim goes on my word.

Q-HE4A-B1's omitted lines describe the table method, which was not built (Q-HE4A-B2 (a)). The complete messages, with
their context (both classifier attempts stopped before any file was written, neither retried), are recorded in the
operator's `tools/w03/he004/OWNER_DECISIONS.md`.

## HE-003A3: the I05 gate channel v4, the gate's worker observation (`observation`, `fake_kernel`, `config`, `gate_config`, `gate`, `policy_gate`, `linux_os`, `status`; crate `gate-sys`: `KernelRoot`, `FixedPath`, `read_bounded`, `PidFd::open`, `PidFd::poll_zero`; the binary's `serve`)

HE-003A3 (design revision 2.2, sha256 `f487b168…`; design reviews round 1 CHANGES_REQUIRED (D1-1 MAJOR, D1-2..D1-10),
round 2 CHANGES_REQUIRED (D2-1..D2-8), round 3 PASS_FOR_BUILD with D3-1..D3-5 applied in revision 2.2; owner and
monitor decisions Q-A3-1..15 (a) and Q-HE4-13 (a), quoted at the end) adopts harness-onion's I05 gate channel v4
(MET-ENFORCE-030, merged as `fd362f9e`): the gate no longer looks the BIND's worker up in a static `observedWorkers` list
but observes the kernel at every BIND (v4's B1-B6), so R70's empty-list rule (Q-HE3D-2 (a)) is gone. The wire does not
change: frames stay `planeon.internal.effect-gate-frame/v3` and `i05-protocol` is byte-identical. The v4 README and
vectors are copied byte for byte (`contracts/i05-v4/`, registered for HE-003A3 by edge record v4, `c69e55f8`; provenance
in `contracts/PROVENANCE.md`); the v4 model `scripts/i05_gate_channel_v4.py` (sha256 `95c690cd…`, "v4 model" below) is
pinned by digest, read as specification only where the README is silent, and never copied. It also carries STRUCT-ANGLE
and the struct-body defect (Q-HE4A-5 (a)), HE-004A's D1-1 and D1-2, and Q-HE4-13's stale comment. Its rules are
R91-R97.

### Points taken from the v4 model (the README is silent; lines at `fd362f9e`)

| # | Point | v4 model |
|---|---|---|
| K1 | A configuration that holds `observedWorkers` is refused, whatever else it holds, before the kernel table is read; the refusal text is vector C01's | `:315-316` |
| K2 | The kernel table's closed shapes and their texts: exactly `{"processes": [..]}`, each process exactly `{pid, startTicks, cgroup}`, a positive integer pid not already live, a start time of at least 0, a cgroup path starting with `/` (C02-C09) | `:317-326`, `:365-369` |
| K3 | The model-only events: KERNEL_SPAWN, KERNEL_EXIT and KERNEL_MOVE with closed shapes and their refusals (M01-M05); OBSERVATION_FAIL_NEXT `{type, step}` with a step of the five, OBSERVATION_RACE_NEXT `{type, after, event}` with `after` one of the first four steps and a closed kernel event (M06-M09); each output `{}` | `:371-382`, `:663-678` |
| K4 | Where the injections land: a failure fails the read of its step before it is made; a race applies its kernel event right after its step's read (step 1) or after its step passed (steps 2-4); several races for one step apply in order; a pending injection waits for the next observation that reaches its step | `:385-396`, `:398-432` |
| K5 | KERNEL_EXIT is exit and reap together: after it the pid is gone for `pidfd_open` and `stat`, and a pid spawned again is another process (the held pidfd's poll reports the exit) | `:398-432` (README rule 1 states the real-kernel difference) |
| K6 | One log entry for every BIND that reaches the observation, written before the answer, kept when the BIND record then fails (O20); GATE_RESTART does not clear the log | `:903-912`, `:679-690` |
| K7 | v4's conversion of a v3 configuration: `observedWorkers` removed and each pair a live process in the probe-worker leaf; v3's configuration refusals are checked as the conversion of `dict(ACTIVE, **override)` | `:1025-1031`, `:1177-1180` |

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R91 | Configuration (owner decision Q-A3-1 (a)). The I05 `Config` lists no worker: `observed_workers` is gone, `FIELDS` holds eight members, and a document holding `observedWorkers` is refused with C01's text (`config::STATIC_WORKERS_REFUSED`, contract text) as the first check, before the unknown-field check, so the C01 vector answers C01 (D1-6). The signed configuration is format v3 (`planeon.effect-gate-config/v3`): its `gate` member carries no `observedWorkers` (one that does is refused by `PolicyGate::new`'s `Config`, a `GateConfigError::Gate` with C01's text), every other member is unchanged, gate-tls's signing domain is `FORMAT` and follows (R83), and v2 is refused as another format. No signed document exists to migrate (the signer key is empty until HE-008) | DESIGN §3; Q-A3-1 (a); D1-6 |
| R92 | The gate's seam (Q-A3-3, Q-A3-4 (a)). `observation::WorkerObserver::observe(pid, start_ticks) -> Observation` (`Observed`, or `NotObserved { step, cause }` with R10's own `Step` and `Cause`, never the vectors' labels, IR5-1). Every gate starts with `Unobserved`, which reads nothing and answers step 1 unreadable, so a gate built without an observer refuses every BIND (HE-003D's production behaviour); `Gate::with_observer` and `PolicyGate::with_observer` replace it; constructors keep their signatures. `Gate::bind` asks the observer once, at the place of HE-003D's list check: after every check through MANIFEST_REUSED and before the BIND record, and only for a BIND that passed them all (OB01-OB18; no earlier liveness check, IR5-1). `NotObserved` is the existing non-fatal, retryable `WORKER_NOT_OBSERVED`: the channel stays open, nothing durable is written and the snapshot is unchanged. The PolicyGate's BINDs reach the same `Gate::bind` and are observed identically (R10-defined; v4 is silent on I07). The local diagnostic log (Q-A3-7 (a)): `Gate::observation_log()`, the last 64 `(pid, start ticks, observation)` entries, oldest first, and a saturating count of the entries dropped to keep that bound; in memory only: not durable, not in the snapshot, not on the wire, never printed; not cleared by GATE_RESTART (K6), empty after a process restart. `Gate` and `PolicyGate` are not `Send`: the observer field is a `Box<dyn WorkerObserver>` without a `Send` bound, so `store.rs`'s `Stores: Send` bound no longer makes `Gate` `Send`; nothing needs it, since the gate is single-threaded (`tools/gate.py` refuses `std::thread` and `thread::` in the linked sources) and every test builds and drives its gate on one thread (a departure accepted by the monitor, recorded in `task-packets/HE-003A3.yaml`; PR review round 1, R1-6, carried to HE-004B1) | DESIGN §4; Q-A3-3, Q-A3-4, Q-A3-7 (a); IR5-1; PR R1-6 |
| R93 | The driver (Q-A3-13 (a), D1-1): `KernelObserver<K: KernelReads>` is the five-step observation, portable, host-tested and run by every replay; `KernelReads` is the four kernel calls only (`read_leaf_procs`, `pidfd_open(pid)`, `read_stat(pid)`, `poll_zero(&pidfd)` with the closed `PidState::{Alive, Exited}`), each failure a `KernelFail::{Os(errno), TooLong, NoErrno}` (D3-4: a failure without an errno maps to its step's cause, never a panic). Step 1: the member file read and parsed, `workerPid` listed; an unreadable, over-long (the driver re-checks 65,536 bytes) or malformed file is `Unreadable`, an unlisted pid `NotListed`; a `workerPid` that is not a `pid_t` of at least 1 is never listed (compared at full width; a `0` line never matches). Step 2: `pidfd_open`; ESRCH `Gone`, any other failure `OpenFailed`. Step 3: the `stat` file read and parsed (the driver re-checks 4,096 bytes); ENOENT or ESRCH `Gone`, any other failure or a refused parse `Unreadable`, a start time other than `workerStartTicks` `StartDiffers` (a negative `workerStartTicks` included; compared as `u64`). Step 4: the member file read afresh, with step 1's causes. Step 5: the zero-timeout poll; a failure `PollFailed`, any event `Exited`. The pidfd is a local of the observation and closes on every path when it is dropped. The parsers: `parse_leaf_procs` (each line newline-terminated ASCII digits, no sign, no leading zero, `0` itself allowed, duplicates and any order accepted, an empty file lists nothing, a number past `i32` refused) and `parse_stat_start`, a new strict parser beside HE-003A's (Q-A3-10 (a)): the fields after the last `)`, which a `(` precedes, each after exactly one space, holding no space or newline, the file ending in exactly one newline, the twentieth field ASCII digits within `u64`; HE-003A's `stat_start_time` and its peer qualification are unchanged | DESIGN §4; Q-A3-10, Q-A3-13 (a); D1-1, D1-7, D2-6, D3-4 |
| R94 | The Linux side (Q-A3-5, Q-A3-6, Q-A3-9, Q-A3-14, Q-A3-15 (a)). gate-sys `openat.rs`: `KernelRoot` (Linux only, a type of its own whose `Debug` prints its name) opened by `KernelRoot::open_kernel_root(absolute)` with `O_PATH\|O_DIRECTORY\|O_CLOEXEC` (no `open` or `read` of the directory, which matrix v5 does not grant); its only method `open_fixed(&FixedPath)` opens relative to it with `O_RDONLY\|O_CLOEXEC\|O_NOFOLLOW`. `O_PATH` is 0o10000000 on both Linux targets: the vendored libc 0.2.190's musl module (`src/unix/linux_like/linux/musl/mod.rs:522`, no architecture override), asserted at compile time; gate-sys gains no dependency (D2-7). `FixedPath` is 1-4 components of `[A-Za-z0-9._-]+`, none `.` or `..`, from a constant (`FixedPath::from_constant`) or `<pid>/stat` for a pid of at least 1 (`FixedPath::pid_stat`); its refusals are `InvalidInput` without an errno (`NoErrno` to the driver). `read_bounded(file, limit)`: plain `read` calls until one returns 0 into a buffer of `limit + 1` bytes, `None` for a longer file, nothing sized from metadata (I05 v4 rule 5); `file_ro` is unchanged (Q-A3-9 (a)). gate-sys `channel.rs`: `PidFd::open(pid)` is `pidfd_open(pid, 0)` through the existing `syscall` (no new foreign symbol; number 434 on both targets, the kernel's unified table, as the vendored libc 0.2.190's musl modules give it), its errno kept; `PidFd::poll_zero` is a zero-timeout `ppoll` for POLLIN that tells a poll error from an event (EINTR retries). effect-gate `linux_os.rs`: `KernelRoots::open_after_seal(&Sealed)` opens the cgroup2 mount's root and the proc filesystem's, the two exact calls of the start-up lint's exceptions; `LinuxKernelReads` holds exactly those two roots, opens each file afresh, caches nothing (no static or thread-local state in the file) and maps every failure to its errno or marker; its associated `Pidfd` is gate-sys's `PidFd` (D3-1: it creates no socket, and a `LinuxKernelReads` exists only after `open_after_seal(&Sealed)`). The binary's `serve`: right after `LinuxOs::with_net` and before `FileStores::open_bound`, `let Ok(kernel) = KernelRoots::open_after_seal(sealed) else { return status::OBSERVER_ROOTS };` (status 26, R71: nothing durable exists yet, so a failure leaves the generation fresh); right after the PolicyGate's create or open, `let gate = gate.with_observer(Box::new(KernelObserver::new(LinuxKernelReads::new(kernel))));`, before `Substrate::new`. Neither the substrate nor the `Os` trait is involved, so no test `Os` changes. R70's proc access gains the worker's `stat` and the leaf's `cgroup.procs` | DESIGN §5; Q-A3-5, Q-A3-6, Q-A3-9, Q-A3-14, Q-A3-15 (a); D1-3, D1-4, D2-2, D2-5, D2-7, D3-1, D3-4 |
| R95 | The fake kernel and v4's conversion (Q-A3-2 (a)): effect-gate's public, pure module `fake_kernel`, test support shared by effect-gate's and gate-tls's tests, kept out of production code by R96. `FakeKernel` implements `KernelReads` over the vectors' process table (pid -> start ticks, cgroup path and a counter value unique to each process), rendering the leaf's member file (one line per member, by pid) and a `stat` file as the kernel prints it (the start time field 22), so the replays run R93's steps and parsers; a clone shares the kernel, so the replay feeds K3's events to the one the gate observes through. It answers ESRCH for `pidfd_open` and ENOENT for `stat` of a pid it does not hold, and an injected failure with EIO (member file), EMFILE (`pidfd_open`), EACCES (`stat`) or ENOMEM (the poll); the member file's two reads are told apart by the pidfd (the second comes while the driver still holds the one last handed out); a race applies right after the next successful call at its step (K4; for steps 3 and 4 the fake cannot see the driver's comparison or recheck, so it applies right after the read, even when the pid is no longer listed at step 4, where the model applies it only after the recheck passed (v4 model `:421-426`): a difference no vector shows, since every replay consumes every injection; PR review round 1, R1-5, carried to HE-004B1). `fail_next` and `reply_next` let host tests inject any failure or content. Its refusal texts are the vectors' (K2, K3). `convert_v3_config` returns the configuration without `observedWorkers` and a fake kernel holding each pair in the leaf (K7). R10-defined: a pid is a `pid_t` of at least 1 (the model takes any positive integer) | DESIGN §3, §5; Q-A3-2 (a); D2-1; PR R1-5 |
| R96 | Gate rules (`tools/gate.py`). `CONTRACTS` 19 -> 21 (the v4 README and vectors). `STARTUP_EXCEPTIONS`: `KernelRoot::open_kernel_root("/sys/fs/cgroup")` and `KernelRoot::open_kernel_root("/proc")`, exact, once each, in `linux_os.rs`. The linked-source tripwire's `fs`-word rule has the single matching exception: that same exact `KernelRoot::open_kernel_root("/sys/fs/cgroup")` expression, removed once and only in `linux_os.rs` before the `fs` scan (`check_linked_sources`), so its path segment passes while any other `fs` word, a second such call, the call in another file or in a comment still refuses (PR review round 1, R1-7, carried to HE-004B1). The observation rules (`check_observation`, over the linked non-test sources): the words `open_kernel_root`, `open_after_seal`, `from_constant`, `pid_stat` and `open_fixed` occur only as their one definition and their exact calls (the two root opens inside `KernelRoots::open_after_seal`'s body; `KernelRoots::open_after_seal(sealed)` once in `main.rs`; `FixedPath::from_constant` with the probe-worker leaf's literal exactly once and `FixedPath::pid_stat(` once in `linux_os.rs`; `open_fixed` only as a method call there); every item-level impl header naming `WorkerObserver` or `KernelReads` is one of `impl WorkerObserver for Unobserved`, `impl<K: KernelReads> WorkerObserver for KernelObserver<K>` and `impl<K: KernelReads> KernelObserver<K>` (observation.rs), `impl KernelReads for LinuxKernelReads` (linux_os.rs) and `impl KernelReads for FakeKernel` (fake_kernel.rs), each exactly once (no other, blanket, generic, primitive or path-qualified impl; test-only observers live in integration tests, D3-2); `fake_kernel`, `FakeKernel` and `convert_v3_config` occur (comments removed, literal contents emptied) only in `fake_kernel.rs`, as `lib.rs`'s one `pub mod fake_kernel;` and inside strict in-source test modules (`#[cfg(test)]` alone on its line, directly above `mod tests {`, with no other attribute, D3-2); `fake_kernel.rs` re-exports nothing, defines no struct but `FakeKernel`, no enum, union or trait, no impl but its two, no type item but the one `type Pidfd` in its `KernelReads` impl (D3-1), and names neither observer (no wrapper); no linked source renames or aliases `WorkerObserver`, `KernelReads`, `KernelObserver`, `FakeKernel`, `KernelRoot`, `KernelRoots`, `FixedPath` or `LinuxKernelReads`; `LinuxKernelReads`'s fields are exactly two private `KernelRoot`s and `linux_os.rs` names no `static`, `thread_local!` or once or lazy cell (D3-4). The socket-module rule's private-alias refusal exempts exactly one `type Pidfd = PidFd;` inside `impl KernelReads for LinuxKernelReads` (D3-1). The wiring (`check_observer_wiring`): serve's two statements exactly once each, in the order `LinuxOs::with_net`, the roots, `FileStores::open_bound`, the observer, `Substrate::new(gate, ..)`; `with_observer`, `KernelRoots`, `LinuxKernelReads` and `KernelObserver` nowhere else in `main.rs` but its imports; exactly two `let gate` bindings, the second the observer's. `MAIN_USES` gains `effect_gate::linux_os::{KernelRoots, LinuxKernelReads}` and `effect_gate::KernelObserver`; `BEFORE_SEAL_REFUSED` gains `KernelRoots`; `DEBUG_HAZARDS` gains `KernelRoot`. `FOREIGN_ITEMS` is unchanged (a declared `pidfd_open` stays refused). STRUCT-ANGLE and the struct-body defect (Q-HE4A-5 (a), D1-5, D2-3, D3-3): `struct_fields` skips the generic parameter list and any where-clause with a context-aware bracket scanner (`bracket_scan`): in type position every `<` opens and every `>` closes an angle level (`>>` two, `->` none), so generic arguments, qualified paths and `for<'a>` nest; an array length after its `;` up to its matching `]` and every `{ }` block are expressions, where angles are operators; a `(` after the generics opens a tuple body (then only a where-clause and `;`), else the body is the `{` at depth 0 of all four kinds, or a unit struct ends at its `;`; fields split at commas at depth 0; a `=` at the body's depth 0 (a field default) refuses, as does anything the scanner cannot delimit. HE-004B1 hardens two of these rules (PR review round 1, R1-2 and R1-3; R104) | DESIGN §6; D1-5, D2-1, D2-2, D2-3, D2-5, D3-1..D3-4; PR R1-7 |
| R97 | Tests. The declared earlier-test departures (D1-2, D2-4): only the lines that build a configuration change, to v4's conversion and its fake kernel: `tests/support/mod.rs`, `replay_i05.rs` (the five v3 refusals checked through the conversion, K7), `robustness.rs`, `stores_restart.rs`, `stores_durable.rs`, `substrate_support/mod.rs`, `policy_support/mod.rs`, gate-tls `i04_substrate.rs` and `upstream_substrate.rs`, and, by amendment A1 (owner decision Q-A3-A1 (a), 2026-10-17: the design's list missed them), `file_support/mod.rs` (the gate-building lines of `Driven::memory`, `create` and `open`), `robustness_i07.rs`, `answer_late.rs` and `substrate.rs` (`replay_supplement.rs`, `local_vectors.rs`, `local_vectors_i07.rs`, `replay_i07.rs` and `stores_suites.rs` build through the support modules and need no change); the format tests `gate_config.rs` (the member removed; the removed-rule test now expects C01 for a list or an empty list), `gate_config_v2.rs` (the member removed; FORMAT v3; v2 refused as another version) and gate-tls `signed_config.rs:68` (the v3 domain); `gate_status.rs` (`STAGES` gains 26); the in-source test modules of `gate.rs`, `policy_gate.rs` and `substrate.rs`. Every other expectation is unchanged; every v3, supplement and I07 v3 replay keeps its expectations through the conversion. The v4 replay compares each observation as R10's `(pid, start ticks, observation)` through a test-side table from the vectors' labels (`tests/observation_support`), never as effect-gate text (IR5-1, D1-9) | DESIGN §3, §9; D1-2, D1-9, D2-4 |

### Evidence

- Host tests: `cargo test` runs 65 binaries and 452 tests, all passing (base `dcaf26f`: 62 and 427). The changes are
  exactly the new ones: effect-gate's unit tests 58 -> 60 (`observation.rs`: the log's bound and drop counter,
  `Unobserved`), and the new binaries `tests/observation.rs` (14), `tests/replay_i05_v4.rs` (6) and gate-sys's
  `tests/observation_reads.rs` (3); every earlier binary keeps its count. Every v3 replay keeps its expectations
  through v4's conversion and the fake kernel: the 120 transcripts on both frame paths (503 frames), the five
  configuration refusals (K7), S01-S06, the R10-local vectors, the 62 I07 v3 transcripts (21 BINDs) and the file-store,
  restart and robustness suites. `git diff --name-status dcaf26f -- '*/tests/*'` lists only R97's files as modified
  and the four new files as added.
- The v4 vectors (56 checks): O01-O20 on both frame paths, each with every output, the final snapshot and the local
  log equal to the vectors (each entry through the test-side table), every injection consumed, no race refused, and
  each of the 16 refused observations leaving the whole snapshot unchanged; together they give all 11 (step, cause)
  pairs and OBSERVED. OB01-OB18: the nine answers before the observation, each with both workers, nothing observed
  for the last BIND. C01 through `Config` and C02-C09 through `FakeKernel::from_table`, and M01-M09 through
  `FakeKernel::event`, each with the vectors' exact text. The vectors' pins of the four v3 files equal R10's bytes, and
  their three configurations are v3's converted plus the kernel table.
- IR5-1 (D1-9): for each of the nine answers before the observation, a BIND naming a worker that does not exist (pid
  9999) gets that answer and a counting observer records no call for it.
- Host tests of the driver and the Linux side's portable parts: every step and cause with each errno or marker the
  reads can return (ESRCH and ENOENT where they mean gone, others, `TooLong`, `NoErrno`), the bounds re-checked on
  over-long content, the numeric edges (a `0` line, pid 0, negative and past `i32`, a negative start, full-width
  comparison), a fresh read at every call, the pidfd closed on every path (the fake's step-4 test sees no pidfd left
  held), both parsers' grammar edges and overflows, `Unobserved` through a gate, and the gate's log (66 refused BINDs:
  64 kept, 2 dropped, the snapshot unchanged, then the named member binds); gate-sys: every `FixedPath` refusal (no
  errno) and the bounded read on host files (empty, exactly the bound, one byte past it, EISDIR).
- The gate's self-test: 183 tests (base 169), the new ones covering every R96 rule and its bypass forms (exact call
  forms, function items, renamed paths, second calls, calls elsewhere; blanket, generic, primitive, path-qualified,
  where-clause and nested impls and a test-module observer; the fake kernel named outside strict test blocks, the
  lenient attribute forms, a second `pub mod`, re-exports, wrappers, other items and a second `type Pidfd`; aliases;
  a cache field, a pub field, statics and lazy cells; serve's statements missing, doubled, reordered, with another
  observer or status, a rebinding; the start-up and `fs`-word exceptions once each and nowhere else; `KernelRoots`
  before the seal; the pinned imports; every STRUCT-ANGLE form of DESIGN §6 and D3-3, read field by field and with a
  private first field before a `pub p: Poller`, and the unreadable and field-default refusals).
- `gate.py` (both musl release builds): `he-gate: passed`; 21 contract files. planeon-broker, planeon-containment and
  planeon-writer are byte-identical to HE-004A's (`a34a429`) on both targets, binaries and SBOMs. planeon-gate changes
  (x86_64 sha256 `f534bd63…`, aarch64 `2d62ef0a…`) with the same twelve reviewed wrappers of killed calls and no
  membarrier; planeon-observer changes (x86_64 `997f01b4…`, aarch64 `d9dc2216…`: gate-sys's new code and the D1-1
  comment lines) and still holds its OBSERVER program exactly once.
- The 8-word span search (the files HE-003A3 adds or changes against the I05/I07 models and validators at `a2eab93`
  and the v4 model and its validator at `fd362f9e`, contract text excluded): 0 spans over 40 files.
- `crates/i05-protocol` is byte-identical (no wire change).

### Code and audit

- `crates/effect-gate/src/observation.rs` (new): the seam, the driver, the parsers, the log; no `unsafe` (the root
  forbids it). `fake_kernel.rs` (new): test support only, confined by R96. `config.rs`, `gate_config.rs`, `gate.rs`,
  `policy_gate.rs`, `status.rs`, `lib.rs`: R91, R92, R71. `linux_os.rs`: R94 (no new `unsafe`; gate-sys's calls only).
  `substrate.rs`: its in-source test module (R97) and Q-HE4-13's comment.
- `crates/gate-sys/src/openat.rs`: `KernelRoot`, `FixedPath`, `read_bounded` through the module's existing `openat` call
  and descriptor conversion (no new `unsafe` block); `channel.rs`: `PidFd::open` (one new `unsafe` block, the
  `syscall` call, with its `// SAFETY:` argument) and `PidFd::poll_zero` (one, the `ppoll` call).
- `crates/gate/src/main.rs`: serve's two statements and their imports (R94, R96).
- `crates/observer/src/seal.rs`, `lib.rs`: comments only (D1-1).
- `contracts/i05-v4/`, `contracts/PROVENANCE.md`; `tools/gate.py`, `tools/test_gate.py`; the tests of R97 and the new
  test files `tests/replay_i05_v4.rs`, `tests/observation.rs`, `tests/observation_support/mod.rs` (effect-gate) and
  `tests/observation_reads.rs` (gate-sys).

### Carried

- D1-1 (HE-004A's label citation): Q-HE4A-1 is DESIGN-A rev 2.1 §10 option (b), which the monitor's "(a), as
  recommended" decided; the monitor confirmed that reading on 2026-10-16 ("As recommended" governs, quoted in full in
  HE-004A's decision record). The HE-004A section text and the two crate comments now say so; the quote above and
  `task-packets/HE-004A.yaml` stay as history. D1-2: R87 names `PR_CAP_AMBIENT_CLEAR_ALL` beside `PR_CAPBSET_DROP`.
  Q-HE4-13: `substrate.rs`'s module text; `peers.rs` unchanged (D3-5); a note beside the Q-HE2S-10 quote.
- T04 (native): the observation on a real kernel (the pidfd and `stat` behaviour, rule 5's bounds, an exited but unreaped
  worker's real-kernel cause, README rule 1); the `O_PATH` open of the cgroup2 root needs dir search on `/`, `/sys` and
  `/sys/fs` (outside matrix v5) and the cgroup2 root's own type (host policy); cgroup2 is mounted at `/sys/fs/cgroup` and
  is the host's (rule 7: another root fails closed); the probe-worker leaf stays a domain cgroup with no threaded
  descendants (rule 2, the broker's obligation); one pid namespace and one time namespace or boottime offset; the
  gate's proc fd is that namespace's procfs; `hidepid=0` and the gate outside the mount's `gid=` group (rule 8).
- HE-005 (the broker): the probe worker runs in the leaf before its BIND and is a thread-group leader; the leaf's type.
- HE-008 (the unit and host policy): I05-8's preconditions above that are deployment (mounts, namespaces, `hidepid`,
  `ProtectProc=` unset for the gate), the signed v3 configuration, and the signer key.
- A later packet: the diagnostic log's durable storage, rotation and access control (README "Still open").
- Not in this packet's paths, left as found: gate-tls `src/signed_config.rs`'s module text still gives the v2 domain as
  its example (the code uses `FORMAT`); `tests/gate_config.rs:1-3` and `:34` still describe the document with an
  empty `observedWorkers`, and `tests/gate_config_v2.rs` keeps its v2 test name.

### Amendment A1 (owner decision Q-A3-A1 (a), 2026-10-17)

The build found that DESIGN §3's declared earlier-test departures missed four test files that build gates from
configurations carrying `observedWorkers`: `tests/file_support/mod.rs` (where `stores_suites.rs`, `stores_durable.rs` and
`stores_restart.rs` build their file-store gates), `tests/robustness_i07.rs`, `tests/answer_late.rs` and
`tests/substrate.rs`; without them 18 tests in 6 targets failed (the C01 refusal, or a BIND refused by the default
`Unobserved`). The owner approved recommendation (a): the four files join the declared departures under the same rule,
so only their gate-building lines change, to v4's conversion and its fake kernel (R97).

### Owner decisions (verbatim as relayed, 2026-10-16)

> [lane monitor] … 2. HE-003A3 rev 2.2 PASS_FOR_BUILD is noted. Monitor decisions (owner-delegated), all as recommended and agreed by the reviewer:
>    - Q-A3-1 to Q-A3-15 = (a);
>    - Q-HE4-13 (a): fix the substrate.rs:39 broker-identity comment in this packet; peers.rs is unchanged per D3-5.
>    Record them verbatim. The build waits for slot 245's merge and my GO.

> [lane monitor] Q-HE4A-1 confirmed, monitor decision (owner-delegated):
> - "As recommended" governs. Q-HE4A-1 = DESIGN-A rev 2.1 §10 option (b): no observer configuration in HE-004A; it arrives with HE-004C.
> - That is the substance your own question listed as the recommendation, and my "(a)" referred to that recommendation, not to DESIGN-A's (a) label.

## HE-004B1: the observer's RBAC snapshot, OR predicates and ADM-4 logic (crate `planeon-observer`: `inputs`, `rbac`, `snapshot`, `operational`, `admission`, `contracts`; `contracts/i06-v2/`, `contracts/i06-v1/`, `contracts/admission-v3/`)

HE-004B1 (HE-004B design revision 2.2, sha256 `b86b5c2d…`; design reviews round 1 CHANGES_REQUIRED (D1-1, D1-2 MAJOR,
D1-3..D1-18), round 2 CHANGES_REQUIRED (D2-1 MAJOR, D2-2..D2-7), round 3 PASS_FOR_BUILD with D3-1 and D3-2 applied in
revision 2.2; monitor and owner decisions Q-HE4B-0..12, quoted at the end) is the second part of HE-004 under the
owner's split (Q-HE4-2 (a)) and the first half of HE-004B (Q-HE4B-0 (a)); its other half, the I06 evidence composition
(I06-2), is folded into HE-004D (Q-HE4B-11 (b)). It carries the logic of I06-3 (R1-7: a non-resource-URL rule bound to
the loopback user refuses the snapshot) and of ADM-4 (the loaded manifest hash checked before ACTIVE; HE-008 binds the
record, Q-HE4-9 (a)). Everything is pure logic over parsed values and byte strings, exercised by host tests over the
vendored vectors and R10-local cases: nothing in `main` calls it (stage 1, stage 2, then `NOT_YET_SERVING`, unchanged),
so planeon-observer's behaviour does not change, while its bytes do (the new modules and the linked i05-protocol). The
ten contract files are copied byte for byte (edge record v4, rows 34-43; provenance in `contracts/PROVENANCE.md`); the
models `scripts/i06_backend_profile.py` (v1, sha256 `bea3c953…`), `scripts/i06_backend_profile_v2.py` (`58ceb7a6…`) and
`scripts/admission_semantics_v3.py` (`3db8f51a…`) are pinned by digest, read as specification only where the READMEs are
silent, and never copied. It also carries HE-003A3's PR review round 1 items R1-2 and R1-3 (gate rules, R104), R1-5,
R1-6 and R1-7 (the R95, R92 and R96 text above) and records R1-4 as a T04/HE-008 residual (below). Its rules are
R98-R105.

### Points taken from the pinned models (the READMEs are silent; lines at harness-onion `75669de`, the same bytes as at `3cba1171`)

| # | Point | Model |
|---|---|---|
| P1 | The snapshot check's order: the qualification namespace (a DNS label outside the system namespaces), the closed snapshot and its version; then, subject by subject in list order, the closed subject, its kind (User, Group, ServiceAccount), a text name, a boolean `exists` and a list of rules, the service-account prefix exactly for kind ServiceAccount, absence only for service accounts, no repeat, each rule closed; the policy-relevant grants (none: the next subject); a controller account marked absent is judged against its bootstrap grants and its closure entry (IC02); otherwise IC01 (not in the closure), IC02 (marked absent), IC03 (the first grant in sorted order outside the entry), IC04 (escalate and bind need named roles within the entry's); after every subject, IC05 over the closure entries in sorted order | `i06_backend_profile.py:598-647` |
| P2 | v2 adds, after v1's check, that the loopback user holds no rule at all | `i06_backend_profile_v2.py:39, 88-96` |
| P3 | The grant classification: `*` matches every resource, `*/x` any `<r>/x`, a `userextras/*` target any of its keys; verb `*` and `impersonate:<mode>`/`impersonate-on:<..>` count as special; a write verb is POLICY_WRITE on a policy pair, else STATUS_WRITE on a status pair; a workload verb counts only at CLUSTER or in a protected namespace | `:220-256` |
| P4 | An allowed row: ALL allows everything; otherwise category, resource and verb equal, and the row's scope (QUALIFICATION_NAMESPACE read as the namespace) equal to the grant's or CLUSTER | `:276-285` |
| P5 | A text: a non-empty string equal to its Python `strip()` (CPython 3.12's whitespace) | `:204-205` |
| P6 | The controller accounts: each inventory controller's non-empty `serviceAccount`, in kube-system | `:334-340` |
| P7 | The bootstrap baseline: each bootstrap subject's rules without their `binding`, by (kind, name) | `:343-364` |
| P8 | The nine tables (R100 pins their digests) | `:98-152` |
| P9 | The directory hash: names sorted; a lower-cased name ending in `.yaml`, `.yml` or `.json` with non-empty content is read; each read content and one NUL into SHA-256; `"sha256:"` and lowercase hex, or `""` | `admission_semantics_v3.py:481-490` |
| P10 | The A2 comparison: C21 when the loaded hash is not the pinned one (claims Q06, Q07) | `:528-579`, `:555` |

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R98 | The inputs (`inputs`; Q-HE4B-9 (a); D1-1, D2-1, D2-4, D3-1). The closed request specs are `Resource`'s 20 entries; `Resource::spec` is the request the apiserver client (HE-004C) must issue, exactly: the eighteen I07 v3 policy kinds, LimitRanges, Namespaces, ResourceQuotas and ServiceAccounts (core `v1`), NetworkPolicies (`networking.k8s.io/v1`), Roles, RoleBindings, ClusterRoles and ClusterRoleBindings (`rbac.authorization.k8s.io/v1`), the validating and mutating webhook configurations, MutatingAdmissionPolicies and their bindings, ValidatingAdmissionPolicies and their bindings (`admissionregistration.k8s.io/v1`), APIServices (`apiregistration.k8s.io/v1`), CustomResourceDefinitions (`apiextensions.k8s.io/v1`) and CertificateSigningRequests (`certificates.k8s.io/v1`), the namespaced ones over all namespaces and the others cluster-scoped, never with a label selector; and OR05's two Secret lists (core `v1` secrets over all namespaces, field selectors exactly `type=kubernetes.io/service-account-token` and `type=bootstrap.kubernetes.io/token`, answered as `PartialObjectMetadataList` of `meta.k8s.io/v1`). The I07 table gives versions only for its seven writable kinds; the other eleven are R10's choice, each kind's `v1`; an apiserver that serves the MutatingAdmissionPolicy kinds at another version only cannot answer the spec, so their pairs are missing and OR02 and OR06 refuse (fail closed). An input is a pair of a stated spec and a body (the list value, or NotServed: no version of the resource is served, attested by HE-004C's discovery over every served version of its group). `Inputs::new` refuses, pair by pair: a spec outside the set (another version, group or scope, a namespace, any label selector, any other field selector), a second pair for one entry, NotServed outside {MutatingAdmissionPolicies, MutatingAdmissionPolicyBindings}, and in a served answer: not an object; `kind` and `apiVersion` other than the entry's list kind (a list paired with another spec); `metadata` present but not an object, a `continue` present and not exactly `""` (any non-string included), any `remainingItemCount`; `items` not an array; an item without an object `metadata` holding a non-empty text `name`; a namespaced kind's item without a non-empty text namespace, a cluster-scoped kind's item with a `namespace` member; a repeated (namespace, name). A function's missing pair refuses (`InputError::Missing`), never an empty default, and NotServed never stands for a list a function needs served (the RBAC lists, OR05's). A name or namespace holding a lone surrogate is refused as malformed (an apiserver's JSON is UTF-8). HE-004C keeps: issuing exactly these requests (the pairing is its statement), watch continuity, one resourceVersion across the lists, restart invalidation (the readiness doc's completeness and continuity proof) | DESIGN-B §4.1; Q-HE4B-9 (a); D1-1, D2-1, D2-4, D3-1 |
| R99 | The effective-RBAC producer (`rbac::produce_snapshot`; Q-HE4B-3 (a) "Direct grants only"; D1-3, D1-18), no model. It reads the five RBAC lists (each refusal of R98 first), then every ClusterRole and every Role, bound or not: `rules` absent or null holds none, each rule's five lists absent or null are empty and otherwise lists of texts, and a rule with non-empty `nonResourceURLs` beside non-empty `resources` is Malformed (refusal 4). The bindings follow in a fixed order, the ClusterRoleBindings by name and then the RoleBindings by namespace and name, whatever the list order, each checked in turn: its `roleRef` (`apiGroup` `rbac.authorization.k8s.io`, `kind` ClusterRole, or Role in a RoleBinding only, a non-empty name; else Malformed); its subjects (absent or null: none; each an object with a non-empty text name and kind User, Group or ServiceAccount, else Malformed; a service account without a namespace, absent or empty, is in the RoleBinding's namespace and is Malformed in a ClusterRoleBinding); the role (a Role by the binding's namespace and name, a ClusterRole by name; none: DanglingRoleRef, refusal 3); OR03 (a ClusterRole with an `aggregationRule` key, of any value, bound by any ClusterRoleBinding or by a RoleBinding in the qualification namespace: AggregatedRole, refusal 2); R1-7 (a role holding a non-resource-URL rule bound by a binding whose subjects directly name {User, system:apiserver}: LoopbackNonResource, refusal 1; group membership is not reaching, so the stock bootstrap's non-resource roles bound to system:masters and system:authenticated are dropped). Each subject entry is one per (kind, name): a service account is `system:serviceaccount:<namespace>:<name>`, a User so named stays a User (IC00 judges it, S21), Groups are not expanded; it takes each binding's resource rules as `{apiGroups, resources, verbs, resourceNames, scope}` (`CLUSTER` for a ClusterRoleBinding, the binding's namespace for a RoleBinding) in binding and then rule order, duplicates kept; its non-resource-URL rules are dropped and counted once per (subject, rule) in `Produced::dropped_non_resource_rules`, which is not part of the snapshot. `exists` is true for Users and Groups and, for a service account, whether the ServiceAccount list holds it. The subjects come out sorted by (kind, name); a subject whose every rule was dropped is listed with none. Impersonation (D1-18): `impersonate`, `impersonate:<mode>`, `impersonate-on:<..>` and `serviceaccounts/token` create are ordinary rules with no path expansion, since the closure allows impersonation only to system:masters (ALL) and token creation only to system:kube-controller-manager, so any other holder refuses at IC01 or IC03. The texts are R10's (`ProduceError`'s Display) | DESIGN-B §4.2; Q-HE4B-3 (a); D1-3, D1-18, D2-6 |
| R100 | The snapshot check (`snapshot`; Q-HE4B-4 (a); D1-11, D2-2). `check_rbac_snapshot(snapshot, namespace)` reads the embedded closure, inventory and bootstrap (`Closure::embedded`, no caller-supplied closure) and runs v1 (P1) and then v2 (P2); `Closure::check_v1` is v1 alone. Disclosed (the Q-HE2-R1 precedent): it follows the models' decomposition and check order, which the vectors pin, and is written independently. The refusal texts the I06 v2 vectors pin are contract text and compared exactly; the unpinned ones (the closed snapshot, its version or subject list, a closed subject, a subject's fields, a closed rule, a present closure identity marked absent) are R10's texts with the models' codes, and the embedded data's own refusals (unreachable: the bytes are pinned) start with `IC`. R10-defined: a subject's kind or name, or a text of a rule, holding a lone surrogate is refused at IC00 where the model reads a text (no apiserver JSON holds one, and an R10 refusal text cannot carry it). With the embedded data the IC02 refusal of a present closure identity marked absent is unreachable: all 13 closure service accounts are inventory controller accounts, so a marked-absent one takes the bootstrap branch. The tables (P8) are transcribed as data, with group-name constants and R10's comments, and each table's canonical digest (the sha256 of the canonical JSON of the sorted `[group, resource]` pairs, of `[group, resource, [verbs in model order]]` for SPECIAL_TARGETS, or of the list in model order) is pinned: POLICY_RESOURCES 22 rows `00d07f87…`, STATUS_RESOURCES 7 `77441220…`, WORKLOAD_RESOURCES 9 `26981eea…`, SPECIAL_TARGETS 20 `ead65df5…`, KUBELET_VERBS 5 `b906f85c…`, WRITE_VERBS 5 `f862c1c7…`, WORKLOAD_VERBS 3 `a841aba1…`, PROTECTED_NAMESPACES 1 `93e8c6f8…`, SYSTEM_NAMESPACES 4 `df490723…` (the design's values, recomputed from the model at build) | DESIGN-B §4.3; Q-HE4B-4 (a); D1-11, D2-2 |
| R101 | The operational rules (`operational`; D1-5, D2-4, D3-1, D3-2), no model and no vector. OR02: `policy_kinds` re-checks i05-protocol's embedded `policy-kinds.json` against its registered digest (`4e427204…`) and reads the writable and then the not-writable kinds in table order, each mapped to its closed spec; every kind's pair must exist; a NotServed pair holds no object; an item's `metadata.ownerReferences` absent, null or an empty list passes and anything else refuses. OR05: both metadata-only Secret lists served and empty; no Secret data or `type` is read. OR06: the validating and mutating webhook configurations, MutatingAdmissionPolicies and their bindings, each a complete empty list or (the last two only) NotServed; OR02 and OR06 read the same pairs, so they cannot disagree about a kind. Each refusal names its rule | DESIGN-B §4.4; D1-5, D2-4, D3-1, D3-2 |
| R102 | ADM-4 (`admission`; Q-HE4-9 (a), Q-HE4B-8 (a), Q-HE4B-12 (a); D1-4, D1-16, D2-3). `manifest_directory_hash(entries)` is the reference derivation for HE-008's enrollment and the tests (P9): duplicate names refuse; names in byte order (Python's code-point order); a name is read when its ASCII-lower-cased form ends in `.yaml`, `.yml` or `.json` (no non-ASCII character lower-cases to one of those letters, so this equals the model's `str.lower()`) and its content is non-empty. `check_loaded_manifest(input)`: the caller supplies the pinned hash (from the signed configuration), the expected `plugin` label value (a caller input until HE-004C confirms the label), every sample it parsed of `apiserver_manifest_admission_config_controller_last_config_info` (`plugin`, `apiserver_id_hash`, `hash`), the Kubernetes version and the observation binding (`recordDigest` `sha256:` and 64 lowercase hex digits, or `nonce` of 32 to 64 lowercase hex digits; `windowStart` and `windowEnd` canonical UTC `YYYY-MM-DDTHH:MM:SSZ`, real calendar instants of years 0001-9999 without leap seconds, start before end), a malformed binding being an input error before any record. Verdicts: UNAVAILABLE unless the version is the accepted constant `v1.37.1` (the ALPHA-metric residual, changed only by a reviewed packet at each upgrade), for an empty expected plugin (R10 detail: an empty label value is an absent label), for any sample of another plugin, for zero or several samples of the expected plugin, and for a malformed or empty loaded or pinned hash (the model's empty-equals-empty is refused); otherwise MATCH when the one sample's hash equals the pinned hash and MISMATCH when it differs (Q06, Q07). The record `planeon.internal.observer-adm4/v1` (R10-defined): `{schemaVersion, metricName, plugin, apiserverIdHash, kubernetesVersion, observationBinding {recordDigest or nonce, windowStart, windowEnd}, pinnedHash, loadedHash, verdict}`, each hash (the apiserver id hash included, R10 detail) copied only when it is `sha256:` and 64 lowercase hex digits and otherwise null, the loaded hash and apiserver id hash taken from the one expected-plugin sample when exactly one exists; its canonical bytes are i05-protocol's encoding (sorted keys, no whitespace, UTF-8) and its digest `"sha256:" + hex`. The binding makes each record specific to one observation; the record alone does not prevent replay, so HE-008 checks the binding against the enrollment it signs and the window's freshness | DESIGN-B §4.5; Q-HE4-9 (a), Q-HE4B-8 (a), Q-HE4B-12 (a); D1-4, D1-16, D2-3 |
| R103 | The crate and its link (Q-HE4B-6 (a) "crates/observer"; D1-7, D1-14). The modules live in `crates/observer/src` under the crate root's `#![forbid(unsafe_code)]`; `i05-protocol` moves from `[dev-dependencies]` to `[dependencies]` for its strict parser, canonical encoder, `py_eq` and SHA-256 (`Cargo.lock` is byte-identical: it already listed the edge), so planeon-observer's closure and SBOM workspace set are {planeon-observer, gate-sys, i05-protocol}. `contracts.rs` is the observer's one module of embedded contract bytes: the identity closure, the writer inventory and the bootstrap RBAC, with their registered digests and the policy-kind table's. Maps and sets are `BTreeMap`/`BTreeSet`. The residual (accepted with Q-HE4B-6 (a)): once HE-004C calls this logic after the seal, i05-protocol's code runs under the OBSERVER filter: its `impl Drop for Value` (iterative, memory only: munmap and brk, in the OBSERVER row), its embedded I05/I07 contract data, and its parser's duplicate-key check through std's `HashSet` with the default hasher, whose first use per thread asks `getrandom` (in the OBSERVER row); so "no system call beyond memory allocation" holds for the logic modules' own code, while parsing through i05-protocol may add that one `getrandom` (T04's trace covers it). Re-checked at the build base `930fdc6`: i05-protocol's only observer-list word is `impl Drop for Value` (`json.rs:253`) and it names no std fs, io, time, thread or sync | DESIGN-B §3; Q-HE4B-6 (a); D1-7, D1-14 |
| R104 | Gate rules (`tools/gate.py`). `CONTRACTS` 21 -> 31 (edge record v4's ten HE-004 rows). `OBSERVER_LINKED_CRATES` gains `crates/i05-protocol` (the closure check, the linked-crate scans, which already read it, and the SBOM follow). The observer post-seal rule reads i05-protocol's sources too (`OBSERVER_POST_SEAL_CRATES`), with json.rs's one `impl Drop for Value` removed once from its code first; gate-sys stays outside. The logic modules (`check_observer_logic`, each required), read with comments removed, literal contents emptied and the whitespace around `::` removed: every use path and every crate-rooted code path (a leading `::`, or a first segment std, core, alloc, crate, self, super, i05_protocol, gate_sys or planeon_observer) starts with `crate::{inputs, rbac, snapshot, operational, admission, contracts}`, `self::` one of the five, `i05_protocol::{json, sha256, contracts}`, `std::collections::{BTreeMap, BTreeSet, VecDeque}` or `std::{cmp, fmt, string, vec, iter, ops, str, borrow, convert, option, result}`, so `crate::seal`, `crate::status`, gate-sys, `super::` and other `self::` paths refuse; globs and renaming imports refuse (`as` in a use declaration only, D3-2); the words HashMap, HashSet and RandomState and the include macros refuse; and outside strict `#[cfg(test)]` `mod tests` blocks `unwrap(`, `expect(`, `panic!`, `unreachable!`, `todo!`, `unimplemented!`, `assert!`, `assert_eq!`, `assert_ne!` and the `debug_assert` family refuse (indexing and overflow are code review's: every index guarded, saturating or checked arithmetic). The contracts module (`check_observer_includes`): `contracts.rs` exists, and every `include_bytes!`/`include_str!` of crates/observer is one plain literal naming a registered `CONTRACTS` file relative to its own file, only in `contracts.rs` and `seal.rs`, `seal.rs`'s only its two OBSERVER programs. Carried from HE-003A3's PR review round 1: R1-2, `check_observer_wiring` refuses any let pattern holding `gate` other than plain `gate` (`let (gate, ..)`, `let mut gate`, `let Some(gate)`, `let ref gate`), any assignment to `gate`, and after the observer's attach any `gate` other than `gate.apiserver_address()` and `Substrate::new(gate, ..)` (a shadowing `let gate` also fails the count of two); R1-3, `check_observation` refuses a module item in `observation.rs` outside its strict test module, requires `Unobserved` and `KernelObserver` defined exactly once each at its top level, and its pinned impls at its top level. `main.rs`'s grammar and tail and the program-bytes-once and no-membarrier checks are unchanged | DESIGN-B §6; D1-7, D2-5, D3-2; HE-003A3 PR R1-2, R1-3 |
| R105 | Tests. New files only (every earlier test file byte-identical): `tests/observer_contracts.rs` (the embedded and test-only contract bytes, the policy-kind table at this base), `observer_inputs.rs` (the closed set against the I07 table, every input refusal, the namespace-scoped RoleBinding list and selector-filtered ServiceAccount list, a paged ServiceAccount list missing a controller account refused rather than read as absent, NotServed for the two kinds only), `observer_rbac.rs` (every producer rule and refusal, the drop count, the order, and the model-derived consistency test over the bootstrap file: 57 rebuilt bindings, every subject's rules reproduced as a multiset, a subject without rules matching absence), `observer_snapshot.rs` (the nine digests, the positive, B01-B05, S01-S35 and H01-H03 with exact texts, X05 and X06 as v2 refusals the v1 check accepts, every table row wired), `observer_round_trip.rs` (the positive rebuilt as RBAC objects reproduces itself and is accepted; every IC refusal the producer's output can reach), `observer_operational.rs`, `observer_admission.rs` (H01-H04, the R10-local hash cases, every verdict, Q06 and Q07, the binding checks, the record's bytes and digest, the binding-only digest difference) and `observer_vector_loader.rs`, with the shared `tests/b1_support` (the I06 v2 loader: `set`, `delete`, `append`, the list-element selector under `py_eq`) and `tests/b1_rbac_support` | DESIGN-B §8 |

### Evidence

- Host tests: `cargo test` runs 73 binaries and 514 tests, all passing (base `930fdc6`: 65 and 452); every earlier
  binary keeps its count, and the eight new ones are planeon-observer's `observer_inputs` (13), `observer_rbac` (13),
  `observer_snapshot` (8), `observer_round_trip` (2), `observer_operational` (8), `observer_admission` (11),
  `observer_contracts` (3) and `observer_vector_loader` (4). `git diff --name-status 930fdc6 -- '*/tests/*'` lists only
  added files (the eight and the two support modules).
- The I06 v2 replays: the positive (61 subjects) is accepted by v1 and v2; B01-B05 are accepted; S01-S35 and H01-H03
  are each refused with the vectors' exact text; for X05 and X06 the v1 check accepts and v2 refuses with the exact text.
  The nine table digests equal the design's values, recomputed from the model at build; the wiring test makes 415 checks
  (every row of every table with each of its verbs and `*`, the constrained impersonation forms, every workload row at
  cluster scope, in kube-system and, accepted, in the qualification namespace, the non-policy reads accepted, and each
  system namespace refused as the qualification namespace).
- The producer: every rule and refusal of R99 by R10-local vectors; the bootstrap-derived consistency test rebuilds 57
  bindings (50 ClusterRoleBindings, 7 RoleBindings) from the file's 259 rules and reproduces the rules of all 55
  subjects that hold any, as multisets, with Group system:unauthenticated (no rule) absent. The round trips: the I06 v2
  positive rebuilt as RBAC objects reproduces itself exactly and is accepted; eleven refusals (IC00 four ways, IC01 two,
  IC02, IC03, IC04, IC05, and v2's IC03) are reached from RBAC objects.
- ADM-4: H01-H04 replay and the vendored manifest gives the pinned `sha256:5aa2cdec…`; Q06 gives MATCH and Q07 (C21)
  MISMATCH through the comparison; the record's canonical bytes and digests (`sha256:f9927afa…` for a MATCH,
  `sha256:6cdd65b2…` for an UNAVAILABLE with nulls) equal an independent computation with Python's `json.dumps(sort_keys,
  separators, ensure_ascii=False)` and `hashlib`.
- The gate's self-test: 193 tests (base 183), the new ones covering every R104 rule and its bypass forms (i05-protocol
  in the post-seal rule with the one exception; every refused import and code path, spaced and `::`-rooted, globs,
  renames, the words and the include macros; each panicking form and the lenient test-module forms; the include rule's
  unregistered, escaping, `concat!`, raw-string and escaped paths and other files; R1-2's binding, assignment and use
  forms; R1-3's nested module, second definition, non-top-level definition and impl).
- `gate.py` (both musl release builds): `he-gate: passed`; 31 contract files. planeon-gate (binary, symbols and SBOM),
  planeon-broker, planeon-containment and planeon-writer are byte-identical to HE-003A3's (`faa5cb18`, tree `c3d876c8`,
  this base) on both targets. planeon-observer changes (x86_64 sha256 `56f3fc20…`, SBOM `c7b80f9b…`; aarch64 `6386d7e5…`,
  SBOM `6b03bb88…`: its closure and SBOM gain i05-protocol) and still holds its OBSERVER program exactly once and no
  membarrier.
- The 8-word span search (the files HE-004B1 adds or changes against the I05/I07 models and validators at `a2eab93`, the
  I05 v4 model and validator at `fd362f9e`, and the I06 v1 and v2 models and validators and the admission v3 model and
  validator at `75669de`; contract text excluded): 0 spans over 22 files.
- `crates/i05-protocol`, `crates/effect-gate/src`, `crates/gate-sys`, `crates/gate`, `crates/gate-tls` and `Cargo.lock`
  are byte-identical to `930fdc6`.

### Code and audit

- `crates/observer/src/inputs.rs`, `rbac.rs`, `snapshot.rs`, `operational.rs`, `admission.rs` (new): R98-R102, pure logic,
  no `unsafe` (the root forbids it), held to R104's whitelist and no-panic rules. `contracts.rs` (new): R103. `lib.rs`:
  the six module declarations. `Cargo.toml`: the i05-protocol edge (R103).
- `contracts/i06-v2/`, `contracts/i06-v1/`, `contracts/admission-v3/` (ten files) and `contracts/PROVENANCE.md`;
  `tools/gate.py` and `tools/test_gate.py` (R104); this file (R92, R95 and R96's carried text, this section).
- The new test files of R105. No other crate changes: `crates/i05-protocol`, `crates/effect-gate/src`, `crates/gate-sys`,
  `crates/gate` and `crates/gate-tls` are byte-identical, and `Cargo.lock` too.

### Carried

- HE-004C (the apiserver client): the live inputs issued exactly per R98's request specs, each list paired with its
  spec, and the NotServed attestation by discovery over every served version; watch continuity, one resourceVersion
  across the lists and restart invalidation (the readiness doc's completeness and continuity proof); the expected
  `plugin` label value's confirmation and the metric's exposition parsing; the pinned hash from the observer's signed
  configuration; OR01 and OR07 (the apiserver's restart, `/readyz`); quota headroom; Q-HE4-5 (the client crate) and
  Q-HE4-6 (the read grants, which follow R98's specs exactly: all-namespace Roles, RoleBindings and ServiceAccounts,
  ClusterRoles and ClusterRoleBindings, the policy-kind lists, the four OR06 kinds and API discovery, OR05's two
  field-selected metadata-only Secret lists, the non-resource URLs `/metrics` and `/readyz`); the served versions of the
  two MutatingAdmissionPolicy kinds on v1.37.1 (R98's `v1` specs).
- HE-004D: `check_qualification` and the acceptance token (Q-HE4B-1 (a)); the I06 evidence half, B2 (Q-HE4B-11 (b)),
  with the design constraints of DESIGN-B §5; W02a caller obligations 2 (complete v1/v2 histories) and 3 (inspector
  rules, the plan's "inspector policy").
- HE-008 (enrollment and host policy): binding the ADM-4 record by digest and checking its `observationBinding` against
  the enrollment it signs and the window's freshness; the production pinned hash and the manifest enrollment; I06-4 / R2-4
  (distinct backend `verityDigest` values, or reliance on the captures); the OBSERVER-WRAPPER-INVENTORY obligation, a T04
  trace with seccomp audit records (owner decision 2026-10-16); the observer's RBAC read grants (G5-G7).
- T04/HE-008 residual from HE-003A3's PR review round 1, R1-4 (lane monitor, 2026-10-17): `KernelRoot::open_fixed` opens
  with `O_RDONLY|O_CLOEXEC|O_NOFOLLOW` only, without `O_NONBLOCK` or a regular-file check; on the host's cgroup2 and proc
  mounts that is harmless, but under I05 v4 rule 7's non-host root (a writable file system mounted at the cgroup2 path)
  a FIFO planted at the leaf would block the single-threaded gate instead of failing closed; it needs root-equivalent
  write access there. T04 and HE-008 keep cgroup2 mounted at its path as the host's, or a later packet adds `O_NONBLOCK`
  to the fixed flags.
- HE-008 (units), from the owner's decision "systemd cleans" and the lane monitor's Q-SOL-7 (a), both 2026-10-17: the directory unit owning `/run/planeon/live-proxy`
  (`RuntimeDirectoryPreserve=yes`, 0700), which every listener unit pulls in with `After=` and `Requires=`, and `/run/planeon/maintenance` (the same pattern, or the gate's unit alone);
  each listener unit's `ExecStartPre=` removal of its own socket path as `init_t`, the observer's I01 socket included;
  the `planeon_run_t` file contexts for `/run/planeon` and its subdirectories; the `init_t` grant comes from the matrix
  successor. T04: the pre-start step runs as `init_t` (no transition), the file contexts, and no unit's stop removes
  another role's live socket. The refinement notes beside the HE-003A and HE-003D carried items supersede their
  `RuntimeDirectoryPreserve=no` text.
- The I06 writer-name rule: moot for admission objects under admission v3 (none is writable); policy kinds are written
  only through I07's closed WRITE_OBJECT set.
- The ALPHA metric on v1.37.1 (Q-HE4-9 (a)): re-checked at every Kubernetes upgrade, with `ACCEPTED_KUBERNETES_VERSION`
  changed only by a reviewed packet.

### Owner decisions (verbatim as relayed, 2026-10-16 and 2026-10-17)

> [lane monitor] HE-004B rev 2.2 PASS_FOR_BUILD is noted. Monitor decisions (owner-delegated, 2026-10-16), all as recommended and agreed by the reviewer:
> - Q-HE4B-0 (a): HE-004B1 first; B2 per Q-HE4B-11.
> - Q-HE4B-1 (a): check_qualification and the acceptance token in HE-004D, bound to the record digest.
> - Q-HE4B-2 (c): test-side localisation with the existing is_valid, plus the listed prefix fallback.
> - Q-HE4B-4 (a): embedded digest-pinned bytes only.
> - Q-HE4B-5 (a): two private literals as exact expressions.
> - Q-HE4B-7 (a): the next operator edge record supersedes the current one by sha256, carries B1's 10 rows with full commits, and is published by W03-PLAN-AMEND-2. Include the I05-v4 rows in the same record if they are ready by then.
> - Q-HE4B-8 (a): B compares and defines the record; C parses and supplies the pinned hash; HE-008 binds by digest.
> - Q-HE4B-9 (a): closed request specs with completeness checks; the shared NotServed input (MutatingAdmissionPolicy kinds only); metadata-only OR05 lists; quota headroom goes to C.
> - Q-HE4B-10 (a)+(c): production returns Unavailable without touching the fixture path; the v2 halves of X02–X04 are replayed.
> - Q-HE4B-11 (b): fold B2 into HE-004D after native-profile v4 and the I06 successor, and split D so its v4-only captures aren't held.
> - Q-HE4-5 and Q-HE4-6 are decided with C; Q-HE4-7 and Q-HE4-8 go through Q-HE4B-10/11 and Q-HE4B-7 as listed.

> [lane monitor] OWNER DECISIONS 2026-10-16 (typed by the owner in the monitor chat), all as recommended. Record them verbatim:
> - Q-HE4B-3 (a) "Direct grants only":
>   - R1-7 on direct User system:apiserver bindings only;
>   - refuse OR03 and dangling role refs;
>   - drop and count other subjects' non-resource rules;
>   - no group expansion.
> - Q-HE4B-6 (a) "crates/observer":
>   - the modules go in crates/observer, linking i05-protocol (closure +1);
>   - the residual (i05-protocol Value's memory-only Drop) is accepted and recorded;
>   - the gate stays byte-identical.
> - Q-HE4B-12 (a) "Fields as proposed":
>   - the fields are metric name, plugin, apiserver_id_hash, Kubernetes version, observation binding (record digest or nonce, plus window), pinned and loaded hash, verdict;
>   - UNAVAILABLE unless the version is v1.37.1 and exactly one sample comes from the expected plugin;
>   - HE-008 checks the binding and freshness.

> [lane monitor] HE-003A3 PR review r1 PASS_FOR_PUSH is noted. Your carry is accepted: R1-2/3/5/6/7 go to HE-004B1, R1-4 to the T04/HE-008 residuals, and R1-1 is a process note.

The complete messages, with the sequencing parts not quoted here, are recorded in the operator's
`tools/w03/he004/OWNER_DECISIONS.md` and `tools/w03/i05v4/OWNER_DECISIONS.md`.

## HE-004C: the observer's apiserver client and live wiring (crate `planeon-observer`: `signed_config`, `config`, `credentials`, `tls`, `client`, `linux_net`, `http`, `exposition`, `watch`, `requests`, `quota`, `utc`, `observe`, `status` and the binary's `serve`)

HE-004C (DESIGN-C revision 4, sha256 `b8a580ec…`; owner decisions of 2026-10-18: Q-HE4-5 (a), Q-HE4-6 (a) with the
`list secrets` residual accepted, Q-HE4C-1..14 all (a)) gives the policy observer its apiserver read client and wires
the observation: after the seal, `serve` reads the observer's own signed configuration, its credentials and TLS
profile, opens its Linux wire and runs the observation epoch, which has no normal end. It answers HE-004B1's carried
list (the requests exactly per R98's specs, NotServed attested by discovery, watch continuity, one resourceVersion
across the lists, restart invalidation, the plugin label and the exposition, the pinned hash, OR01, OR07, quota
headroom, Q-HE4-5, Q-HE4-6, departure 1 and PR review R1-3). No pinned model defines sockets, TLS, HTTP, watches,
`/readyz`, the exposition or quota quantities, so all of it is R10-defined (the HE-003C precedent); the code copied from
gate-tls is R10's own (Q-HE4-5 (a)), and parity tests hold the copies to gate-tls. planeon-gate, planeon-broker,
planeon-containment and planeon-writer are byte-identical; B1's five logic modules and `contracts.rs` are unchanged. No
contract file is added or changed. Its rules are R106-R119.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R106 | The epoch and the binary (Q-HE4C-1, Q-HE4C-5). One observation epoch is the process's lifetime and keeps no durable state. `main` keeps HE-004A's grammar up to the stage-2 statement and ends with exactly `ExitCode::from(serve(&sealed))`. `serve` runs, in this order: `signed_config::load` (11, 12), `ObserverConfig::parse` (13), `config::check_lifetime` (14; 97 for an unusable wall clock), `credentials::observer_inputs` (20), `client_config` (21), `LinuxWire::new(sealed)` (24), `Closure::embedded()` once (22), then `observe::run`. The epoch: `S0` and OR07 (R112), then snapshots and watching (R111, R114) until an exit. The statuses are `status::SERVING` (11-14, 20-22, 24, 80-99), each distinct, non-zero, below 200 and outside 40-79, 2 and 10; `STAGES` keeps `[2, 10]` and `NOT_YET_SERVING` stays in the table, no longer reached; `status::observation` is one exhaustive match. Per snapshot the first refusal names the exit, in this order: `Inputs::new` (86), the weighted expansion guard (99), `produce_snapshot` and `Closure::check` (87; a `ProduceError::Input` is 86), OR02, OR05, OR06 (88; an `OperationalRefusal::Input` is 86), quota (89), ADM-4 (96, then 90 or 91). There is no status 0 and no normal end; HE-008 keeps the unit without `Restart=` until HE-004-I01 | DESIGN-C §2, §14; Q-HE4C-1 (a), Q-HE4C-5 (a); D1-1, D1-2 |
| R107 | The signed configuration (`signed_config`, `config`; Q-HE4C-3 (a) with (i), Q-HE4C-12 (a)). `/etc/planeon/policy-observer/config.json` (1 B to 1 MiB) and `config.json.sig` (64 raw bytes), fixed paths, read after the seal through gate-sys's read-only `Dir`, sized by `fstat` into size + 1 (the EOF probe). Ed25519 over `UTF8("planeon.observer-config/v1") || 0x00 || document`, the signature first; the observer's own key from `crates/observer/config-signer.pub`, 0 or 32 bytes and empty until HE-008 (every document refused, 12), small-order keys refused, the key passed through `core::hint::black_box` so the shipped binary holds the composed observer. The canonical subset is R70's (ASCII, strict JSON, depth at most 16, no float, integers 0 to 2^53-1, byte-equal to i05-protocol's canonical encoding); the closed schema `{format, generation, validity {notBefore, notAfter}, apiserverAuthority, qualificationNamespace, credentials {apiserverServingCa, observerIdentity {chain (1-4), key}}, admission {pinnedManifestHash, expectedPlugin}, enrollment {nonce}}`; the checks: R19's generation form, `0 < notBefore < notAfter <= 2^53-1`, the authority's address exactly `127.0.0.1` or `::1` (Q-HE4C-13 (a), native-profile v4's values) with a port, the namespace a DNS label outside B1's system namespaces, absolute normalised paths of at most 255 bytes and `sha256:` pins, the pinned hash a pin, the plugin 1-63 of `[A-Za-z0-9._-]`, the nonce 32-64 lowercase hex (13). The lifetime runs right after the parse: `notBefore <= now < notAfter` (14), a clock before the epoch or past 9999 is 97; reaching `notAfter` while running exits 94. The generation is kept for HE-004-I01's generation-equality rule | DESIGN-C §11; D1-1 |
| R108 | Credentials and the TLS client (`credentials`, `tls`; §4.3, HE-003C's R64). R73's reader: each named file opened in its parent directory, 1-65,536 B, one buffer allocated once (`Zeroizing` for the key, `ObserverKeyBytes`), pinned by sha256 (20); the copied identifier `file` renamed (the observer's post-seal word rule); exactly one serving CA. The profile is gate-tls's, copied: TLS 1.3 only through the ring provider's three suites and X25519, P-256, P-384; `WebPkiServerVerifier` over the one serving CA; the server name the authority's IP literal (its certificate needs that IP SAN); `with_client_auth_cert` with the `planeon:policy-observer` chain and PKCS#8 key; `Resumption::disabled()`, no early data, no SNI, ALPN `http/1.1`; one configuration for the process, one connection per TCP connection, `close_notify` and the close after each exchange. The ClientHello parity test compares the first flight with gate-tls's (versions, suites, groups, signature algorithms, ALPN; no `pre_shared_key`, `early_data` or `server_name`) | DESIGN-C §4.3, §11; D1-15 |
| R109 | Transport (`client`, `linux_net`; D1-14 (a), (d)). `client.rs`'s portable `Wire` (connect, connect_result, recv, send, shutdown_write, close, wait, now, wall_seconds) with its own types; `linux_net.rs`, the observer's one socket module, maps gate-sys's existing `tcp::connect_tcp`, `tcp::connect_result`, `TcpConn` transfers and `channel::Poller` (no new `unsafe`, foreign item or file). One exchange per connection: connect 10 s, handshake 10 s, 30 s from the request to the complete answer (or a watch's head); a watch stream with no byte for 300 s has ended. Interest follows rustls's `wants_read`/`wants_write`, 64 KiB read per connection per wake, a connection only closed (never deleted from the poller explicitly), readiness handled before deadlines; a `wait` failure other than an interrupted call is 95. That `LinuxWire::new` is the only constructor and takes `&Sealed` is code review's, as for the gate | DESIGN-C §4.4; D1-2, D1-14 |
| R110 | HTTP (`http`, `exposition`, `watch`; Q-HE4C-2 (a)). The request is `GET <target> HTTP/1.1` then exactly `Host: <authority>`, `User-Agent: planeon-observer`, `Accept` and `Connection: close`; no body, `Authorization` or `Accept-Encoding`. The Accept values: lists `application/json` (OR05's two `application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1`), watches `application/json` (OR05's two `…;as=PartialObjectMetadata;…`), discovery, `/version` and the progress read `application/json`, `/readyz` `text/plain`, `/metrics` `text/plain;version=0.0.4`. The readers keep gate-tls's R63 rules (heads at most 16 KiB, interim answers, field forms, one length or chunked, no coding but identity, strict chunking, surplus refused) with the bounds as parameters: 4 MiB per list and 64 KiB per small document (chunked raw at most the bound + 64 KiB), 16 MiB for one snapshot's list bodies together; `/metrics` streamed, raw at most 64 MiB, lines LF-terminated and at most 16 KiB, only the ADM-4 metric and `process_start_time_seconds` kept, at most 16 kept samples; a watch stream unbounded in total, one event per line, a line over 64 KiB a change. The `Content-Length` digit bound is max(7, the bound's digits). Media types compare the type and subtype only (`/metrics` also needs `version=0.0.4`); a 200 with another media type is a framing refusal; a `/metrics` or watch answer other than 200 ends at its head. Status mapping: §5.3 and §7.3 (R112, R114) | DESIGN-C §5; Q-HE4C-2 (a); D1-7, D1-15 |
| R111 | Requests (`requests`; departure 1, Q-HE4C-10 (a)). Each target is built only from `Resource::spec()`, so its list input is paired with that spec by construction (the round-trip test parses every rendered target back for all 20 entries in every mode): `/api/v1/<resource>` or `/apis/<group>/<version>/<resource>`, OR05's field selectors percent-encoded by RFC 3986, never a label selector, `limit` or `continue`. Outside the pairing, as "when" and not "which objects", after the field selector: none for the fresh list, `resourceVersion=<R>&resourceVersionMatch=Exact` for the others, `watch=true&allowWatchBookmarks=true&resourceVersion=<RV>` for watches, `limit=1` for the per-spec probes. One resourceVersion: the first served spec in `Resource::ALL` order is read fresh and its `metadata.resourceVersion` is `R` (decimal, 1-20 digits, at most 2^64-1, else 85); every other served spec is read `Exact` at `R` and must answer exactly `R` (85); `R` must be at least every earlier mark of the epoch (85); a 410 or 504 on an `Exact` list restarts the snapshot. This relies on one storage revision counter for the listed kinds and decimal resourceVersions (W03 distribution check and T04). Discovery runs first in each snapshot: the `APIGroup` of `admissionregistration.k8s.io` (its `groupVersion` values distinct and of the group, at most 16) and each version's `APIResourceList`; for the two MutatingAdmissionPolicy kinds `v1` listing the exact name gives the spec, no version listing it gives `ListBody::NotServed`, and only another version listing it gives no pair (B1's `Missing`, 86). Upstream data says both kinds are served at `admissionregistration.k8s.io/v1` on v1.37.1, GA since 1.36 and on by default (harness-onion `architecture/i06-backend-profile/upstream-facts-v1.37.1.json:2519-2521`, cited, not vendored), so R98's `v1` specs match and NotServed arises only with the feature gate off. Order per snapshot: discovery, the lists, `/version`, `/metrics`, sequential, one connection each, no watch open | DESIGN-C §6; Q-HE4C-10 (a); D2-3, D2-5 |
| R112 | OR07 and OR01 (§7; Q-HE4C-6 (a), Q-HE4C-11 (a)). The restart marker `S0` is the exact text of the single unlabelled `process_start_time_seconds` sample, read first; then `/readyz/poststarthook/rbac/bootstrap-roles` is polled every 1 s within 300 s until it answers 200 with `text/plain` and a body of exactly `ok` (another body 84, a 404 80 at once: RBAC is not an authorizer). Until the epoch's first 200 (from `/readyz` or the `S0` scrape) a 401 or 403 means "poll again"; at the end a last 401/403 exits 82, otherwise 80; after the first 200, 401 and 403 exit 82 at once everywhere. 429 and 5xx poll again; 410 and other statuses exit 84. The marker is read before OR07, at the end of every snapshot, by the restart check after every stream end, and in every 60 s cycle; another text exits 81, zero, several or malformed samples 84. The residual window from a snapshot's final scrape to its watches is closed within 60 s. `apiserver_id_hash` is not used (upstream derives it from the host name). §7.3's outcomes for the cycle and the end check: a valid answer carries on; 81, 82, 84 (malformed marker, a progress answer not a `NamespaceList` of `v1`), 85 (a progress resourceVersion missing or not decimal, an `F` or new `R` below an earlier mark), 90, 91, 96, 97 directly; any other status, a framing refusal, a transport failure or the 30 s deadline makes the view unavailable and runs a full snapshot | DESIGN-C §7; D1-4, D1-12, D2-3, D2-4 |
| R113 | ADM-4 inputs (§8; Q-HE4C-4 (a), Q-HE4C-8 (a)). The exposition rules of R110; each kept ADM-4 sample has exactly the labels {`plugin`, `apiserver_id_hash`, `hash`}, each once and in any order, values decoded for `\\`, `\"` and `\n` and valid UTF-8, the value exactly `1`, no timestamp; a repeated label set, more than 16 samples or a final line without LF exits 84; every sample goes to B1 unfiltered (a foreign plugin's sample gives UNAVAILABLE; one sample per configured plugin would make every verdict UNAVAILABLE, a distribution check item). `expectedPlugin` and the per-enrollment nonce come from the signed configuration, the version from `/version`'s `gitVersion` (1-64 printable ASCII; a distribution suffix gives UNAVAILABLE). The binding is `BindingId::Nonce`; `windowStart` is the floored wall second at the scrape's request start, `windowEnd` `max(end, start) + 1` from the floored second at its completion, formatted by `utc.rs` (a clock before the epoch or past 9999 exits 97; `Adm4InputError` 96). MATCH is required (MISMATCH 90, UNAVAILABLE 91), at every snapshot and on every 60 s cycle scrape, after the marker, with a fresh `Adm4Input` (the same pins, the scrape's samples, the snapshot's `gitVersion`, a new window); the newest record and its digest replace the previous ones. The nonce is not secret and does not prove where a record came from: the record's origin is authenticated by HE-004-I01's channel (carried) | DESIGN-C §8; D1-5, D1-11 |
| R114 | Watch continuity and the progress rule (§9; Q-HE4C-1 (a), Q-HE4C-14 (a)). One watch per served spec from `R` (20, or 18 with both MutatingAdmissionPolicy kinds NotServed), no `timeoutSeconds`. A line: exactly `type` and `object`, `object` of the stream's kind (`PartialObjectMetadata` for OR05's); `ADDED`, `MODIFIED`, `DELETED` or a line over 64 KiB is a change: every watch closes and a snapshot runs no sooner than 1 s after the last snapshot started; `BOOKMARK` with a decimal resourceVersion is the stream's mark when above it and is otherwise ignored (it neither lowers the resume point nor counts as progress); `ERROR`, another type or a malformed line is a gap (92). A stream that ends (final chunk, EOF, reset, TLS error, 300 s idle) makes the view unavailable, gets the restart check (a scrape, the marker `S0`) and is reopened from its mark; one check covers every stream that ended before it started. A reopen answered 410 is a gap (92); 429, 503, 504 and transport failures are failed opens, retried 1 s apart: the fourth in a row, or one more than 60 s after the first, exits 83. The first open after a snapshot answered 410 or 504 restarts the snapshot within that snapshot's deadline; 429, 503 and transport failures there count as failed opens. The cycle: each starts 60 s after the previous start (the first 60 s after the first snapshot's fresh-list stamp), or as soon as the previous ends if later; first the progress read `F` (`GET /api/v1/namespaces?limit=1`, never paired or fed to B1), stamped at its request start, then (behind `PER_SPEC_PROGRESS`, off) one consistent `limit=1` probe per served spec whose marks must be at least `F` (85), then the scrape. Marks never go backwards: `F` at least the previous `F` and the snapshot's `R`, a new `R` at least every `R`, `F` and passed bookmark of the epoch (85). Progress: within 150 s of `F`'s stamp every stream must deliver a bookmark at or beyond `F`, else the view is unavailable and a fresh snapshot runs; the third such staleness in a row with no `F` passed by every stream between them exits 98. `fresh_as_of` is the latest mark every stream has passed and its stamp (the snapshot's `R` with its fresh-list stamp first). The view is available only while every stream is established and `now - stamp(fresh_as_of) <= 210 s`, so while available it reflects every change up to a resourceVersion current at most 210 s earlier, whatever the cycle spacing or exchange time. Whether idle resources' bookmarks reach `F` within 150 s depends on each resource's watch cache reaching the current revision (etcd's watch-progress notifications, ConsistentListFromCache): T04 measures it, and if it fails a reviewed packet flips `PER_SPEC_PROGRESS` (about 21 reads a minute, OR05's Secret lists included), which goes to the owner through the lane monitor as an operations change under Q-HE4C-14 (a) | DESIGN-C §9; D1-3, D1-13, D2-2, D2-3, D2-5, D2-6, D3-2, D3-4 |
| R115 | Quota headroom (`quota`; Q-HE4C-7 (a)). Over the ResourceQuotas in the qualification namespace: settled (`status.hard` equals `spec.hard`, the same keys and exact values; otherwise the snapshot restarts, 89 at its deadline); `status.used` holds every key of `status.hard` and `used <= hard` for every key, exact integers at the 10^-9 scale in i128, no rounding (89); each of I01's six units bounded by at least one key of its R10-defined mapping (`pods`/`count/pods`, `configmaps`/`count/configmaps`, `services`/`count/services`, `requests.cpu`/`cpu`, `requests.memory`/`memory`, `requests.ephemeral-storage`/`ephemeral-storage`); per unit the minimum over the covering keys of `max(0, floor(hard) - ceil(used))` in the unit (whole counts, CPU millicores, bytes), the conservative rounding only there, each figure in 0 to 2^53-1 (89). Quantities: digits with an optional fraction, then `n`, `u`, `m`, `k`, `M`, `G`, `T`, `P`, `E`, `Ki`-`Ei` or a signed exponent (`E` alone is exa), exact at 10^-9; finer than `1n`, above 2^63 base units, a sign or a fraction of a count refuse. Requests versus limits is a W03 distribution check item; `limits.*` keys are still held to `used <= hard` | DESIGN-C §10; D1-8 |
| R116 | The read grants (Q-HE4-6 (a)). One ClusterRole and one ClusterRoleBinding to User `planeon:policy-observer`, named by the next I06 successor and provisioned by HE-008: `list` and `watch` on core `limitranges`, `namespaces`, `resourcequotas`, `serviceaccounts`, `secrets`; `networking.k8s.io` `networkpolicies`; `rbac.authorization.k8s.io` `roles`, `rolebindings`, `clusterroles`, `clusterrolebindings`; `admissionregistration.k8s.io` R98's six kinds; in `apiregistration.k8s.io` `apiservices`, in `apiextensions.k8s.io` `customresourcedefinitions` and in `certificates.k8s.io` `certificatesigningrequests`; and, in its own rule (B1's producer refuses a rule with both), `get` on `/metrics`, `/readyz/poststarthook/rbac/bootstrap-roles`, `/version`, `/apis/admissionregistration.k8s.io` and `/apis/admissionregistration.k8s.io/*`. No `get` on any resource and no `*`. `/version` counts under API discovery (OBS-RBAC-1 names B1's specs, API discovery, `/metrics` and `/readyz`; the stock `system:discovery` role groups it with the discovery URLs). The progress read uses `list namespaces`. A test binds this ClusterRole to the observer in B1's positive and `produce_snapshot` and the snapshot check accept it (list, watch and non-resource get are not policy-relevant; `secrets` is no special target). The Secret residual, accepted by the owner: RBAC has no metadata-only verb, so `list`/`watch secrets` also allow full Secret reads with this credential; C requests only field-selected metadata-only lists and watches, the custody is root 0400 (`planeon_observer_cred_t`) and before HE-004-I01 the process has no way out (no write, no listener, outbound only to the apiserver). Until the grants exist every read is refused and the epoch exits 82 at the end of OR07's cold start window | DESIGN-C §12; D1-9, D1-10 |
| R117 | Memory (Q-HE4C-2 (a), refined). The stated resident bound in the snapshot phase is about 172 MiB against the OBSERVER cgroup limit (native-profile v4's fixture 256 MiB): at most 1,000,000 parsed nodes at about 128 B (~122 MiB), the string payload once more (16 MiB), one in-flight body (4 MiB decoded + 4 MiB + 64 KiB raw), the produced snapshot (at most 40,000 weight units x 512 B, ~19.5 MiB), the embedded closure (a few MiB) and rustls buffers (under 1 MiB); in the watch phase 20 x 64 KiB line buffers and one 16 KiB exposition line; bodies are dropped once parsed, the inputs and the produced snapshot after the checks. The node-count cap: before a list body is parsed, one pass counts the structural tokens `{`, `[`, `:` and `,` outside string literals; one snapshot's lists together at most 1,000,000, else 84. The byte-aware weighted expansion guard (after `Inputs::new`, before `produce_snapshot`, in `observe.rs`, so B1 is unchanged): a rule weighs 1 + the sum over the elements of its `apiGroups`, `resources`, `verbs`, `resourceNames` and `nonResourceURLs` of (1 + its UTF-8 bytes / 64, rounded up); a binding contributes |subjects| x (1 + its role's weight, the role resolved as B1 resolves it); a missing or malformed piece counts 0 (B1 refuses it next); the sum over every ClusterRoleBinding and RoleBinding, checked, at most 40,000, else 99. Stock v1.37.1 bootstrap RBAC weighs 2,852 units (7.1%). The figures are estimates T04 measures (with managedFields-heavy maximal lists); an OOM kill is the residual | DESIGN-C §16 R117; D1-7, D2-1, D2-7, D3-1, D3-3 |
| R118 | Gate rules (`tools/gate.py`, §15). G1: `REGISTRY_LINES` gains `crates/observer`, each of its four lines equal to gate-tls's. G2: `OBSERVER_LINKED_CRATES` unchanged (the gate-tls dev-dependency is outside the closure, which reads `[dependencies]`). G3: `check_tls` reads two groups, gate-tls with the binary unchanged and crates/observer (the deny-list and a server-side list on raw text, `resumption`, `enable_early_data` and `enable_sni` once each, `with_client_auth_cert` and `with_webpki_verifier` once each in its `tls.rs`, no `macro_rules`), the counts per group. G4: the observer's `linux_net.rs` joins `SOCKET_FILES`. G5: the observer's tail `ExitCode::from(serve(&<the stage-2 binding>))`, functions main, main and serve, the pinned imports with `Sealed` and serve's in-body ones, and serve's eight calls once each in order. G6: the only extra include is `include_bytes!("../config-signer.pub")` in the observer's `signed_config.rs`; both signer key files are 0 or 32 bytes. G7 (B1's PR review R1-3): `contracts.rs` holds only `pub const NAME: &[u8] = include_bytes!("<registered file>");` and `pub const NAME: &str = "<registered pin>";`. G8: the no-panic tripwire covers the thirteen HE-004C modules, `main.rs` and `status.rs`. G9: each built planeon-observer holds a rustls `ClientConnection` symbol or, when LTO inlines it, the recorded substitute, and a `planeon_observer` client, http, watch or observe symbol. Recorded: on both musl builds LTO leaves no `ClientConnection` symbol, so the substitute applies, a symbol of rustls's client handshake modules `rustls::client::hs` or `rustls::client::tls13` (only the connection path keeps them; for example `rustls::client::hs::emit_client_hello_for_retry`). A symbol counts by its own path, the item path its v0 (or legacy) mangling names outside generic arguments, read by `symbol_path`: a `core` or `alloc` instantiation over a rustls or observer type does not count (the counts found are in the evidence below). G10: `SECRET_TYPES` gains `ObserverIdentity`, `ObserverKeyBytes`, `ObserverCredential`; `DEBUG_HAZARDS` gains `LinuxWire`. G11: the report lines. The SBOM's test-only lock path: `lock_closure` reads `Cargo.lock`, which records the gate-tls dev edge, so planeon-observer's lock closure also reaches gate-tls and effect-gate; its vendored set is still exactly the 11 LINKED crates it links directly, and its workspace set comes from `[dependencies]` only. What stays code review's: what a function serve calls in turn, new public functions in the socket modules (R72's residual) and the `&Sealed` constructor | DESIGN-C §3, §15; D1-6, D1-14, D2-8 |
| R119 | Tests. New files only (every earlier test file byte-identical except `tools/test_gate.py`, whose earlier cases change only where the observer's site, the TLS groups and the socket files change): `tests/c_support/mod.rs` (the test PKI from fixed seeds with the `127.0.0.1` and `::1` SANs, a fake `Wire` with fake monotonic and wall clocks, a scripted apiserver over a rustls server that verifies the client certificate) and `observer_config.rs`, `observer_signed_config.rs`, `observer_tls.rs`, `observer_http.rs`, `observer_parity.rs`, `observer_requests.rs`, `observer_exposition.rs`, `observer_watch.rs`, `observer_quota.rs`, `observer_observe.rs`, `observer_status_c.rs` (counts in the evidence below) | DESIGN-C §17 |

### Points settled at build (inside DESIGN-C's intent)

- A `/metrics` or watch answer whose status is not 200 is read only to its head; a 200 `/metrics` head without
  `text/plain` and `version=0.0.4`, or a 200 watch head without `application/json`, is a framing refusal, and so is a
  framing refusal on an established stream (84, as on the head).
- The watch phase is one event-driven poll loop: every stream, plus at most one cycle or end-check exchange in flight.
  The snapshot and OR07 issue their requests one after another with no watch open.
- At the 120 s snapshot deadline the exit follows the last restart's cause: 83 for a transport failure, 89 for an
  unsettled quota, otherwise 93. An initial-open 410 or 504 restarts within the deadline of the snapshot just ended,
  which is cleared once every stream is established, so a cache that never reaches `R` ends in 93.
- B1's `check_loaded_manifest` runs again on each 60 s cycle's scrape; a stream-end check reads only the marker. The
  staleness count of the progress rule resets only when every stream passes a cycle's `F` by bookmarks; a new snapshot's
  `R` does not reset it. The first cycle falls due 60 s after the first snapshot's fresh-list stamp, and the schedule
  carries across snapshots.
- A discovery `APIGroup` may list at most 16 versions; a per-spec probe may read up to the 4 MiB list bound, outside the
  16 MiB snapshot total. With `PER_SPEC_PROGRESS` on, the Namespaces probe repeats the progress read's request (21 reads a
  cycle, two of them the same); both are consistent reads held to `F`.
- Statuses 22 and 24 cannot occur on a development host (the closure's bytes are pinned; `linux_net` is Linux-only); the
  tests check their constants. Status 96 is reached with a configuration built directly, since a parsed configuration
  and the rendered window cannot make `check_loaded_manifest` refuse.

### Evidence

- Host tests: `cargo test` runs 84 binaries and 591 tests, all passing (base `ffa18d3`: 73 and 514); every earlier
  binary keeps its count, and the eleven new ones are planeon-observer's `observer_config` (6), `observer_signed_config`
  (8), `observer_tls` (5), `observer_http` (5), `observer_parity` (2), `observer_requests` (6), `observer_exposition` (8),
  `observer_watch` (9), `observer_quota` (5), `observer_observe` (21) and `observer_status_c` (2). `git diff
  --name-status ffa18d3 -- '*/tests/*'` lists only added files (the eleven and `c_support/mod.rs`).
- The epoch end to end, over the fake `Wire` and the scripted rustls apiserver on fake clocks: a MATCH snapshot, then
  watching until `notAfter` (94); every epoch status 80-99 reached; OR07's cold start (401 and 403 polled until the first
  200, then 82; `/readyz` absent 80 at once, never ready 80 at 300 s); the marker changed at each read point (81); an
  `Exact` answer at another resourceVersion, a non-decimal `R` and a new `R` below the highest mark (85); snapshot
  restarts within the deadline; a change re-snapshots no sooner than 1 s after the last start; each row of §7.3 for the
  cycle and for the stream-end check; the progress rule (a stuck stream re-snapshotted, 98 at the third); the view
  unavailable while a stream reopens and past 210 s after a slipped cycle, then available again; the per-spec probes
  with `PER_SPEC_PROGRESS`'s setting on in the test; the weighted guard at 40,000 and 40,001 (99), the node cap at
  1,000,000 and one over and one snapshot's list bodies at 16 MiB (84); R116's grants bound to the observer accepted by
  B1's producer and snapshot check; the ADM-4 window. Statuses 11-14, 20 and 21 are reached by their library calls; 22
  (the pinned closure) and 24 (the Linux-only poller) cannot be reached on the host, so the tests show their constants and
  that the embedded closure loads.
- The parts: gate-tls parity (the answer reader on the framing cases; the ClientHello's versions, suites, groups,
  signature algorithms and ALPN, without `pre_shared_key`, `early_data` or `server_name`); the TLS profile (the observer's
  identity seen by the server, `close_notify`, the `::1` literal, a wrong CA, a missing IP SAN and a TLS 1.2 ServerHello
  as transport failures); the request bytes of every kind, the bounds, codings, media types and the stream reader at
  every chunk boundary; the exposition (the kept metrics, the ADM-4 label set, the three escapes, the value `1`, 16
  samples, 16 KiB lines, the final LF, 64 MiB); the watch lines (each event type, 64 KiB, a lower bookmark ignored and not
  progress, the 300 s idle end, the reopen bound 83, an initial-open 410 or 504); every rendered target parsed back to its
  spec in every mode; the quantity parser and headroom; the configuration (canonical subset, every schema and check
  refusal, the authority, the lifetime) and the signed configuration (the empty compiled key refuses every document,
  small-order keys, the gate's domain, the size bounds, the EOF probe, no parse before verification).
- The gate's self-test: 221 tests (base 193); 28 new ones in ten classes cover G1-G10 and their bypass forms (G5's
  missing, swapped and doubled calls; G9 with real v0 names, each symbol missing and a `core`/`alloc` instantiation that
  only mentions a rustls or observer type); the earlier cases change only as R119 says.
- `gate.py` (both musl release builds): `he-gate: passed`; 31 contract files. planeon-gate (binary, symbols and SBOM),
  planeon-broker, planeon-containment and planeon-writer are byte-identical to the base's (`ffa18d3`, tree `330ed0fa`) on
  both targets. planeon-observer changes (x86_64 sha256 `240a9285…`, SBOM `e735ab8c…`; aarch64 `3a10d247…`, SBOM
  `732625c2…`; at the base `56f3fc20…`, `c7b80f9b…`, `6386d7e5…`, `6b03bb88…`), holds its OBSERVER program exactly once
  and no membarrier; its SBOM's vendored set is the 11 LINKED crates and its workspace set gate-sys, i05-protocol and
  planeon-observer.
- G9 on the built binaries: no `ClientConnection` symbol on either target; 51 substitute symbols on each (own paths in
  `rustls::client::hs` and `rustls::client::tls13`); 24 (x86_64) and 23 (aarch64) symbols whose own path is in the
  observer's client, http, watch or observe module (the gate reports `planeon_observer::client::flush` over `LinuxWire`).
- The 8-word span search (the files HE-004C adds or changes against the earlier packets' model and validator sets,
  every `scripts/*.py` at harness-onion `887cbe7` and the readiness document and two READMEs DOSSIER-C names; contract
  text, `vendor/`, `.json`, `.rsp` and `Cargo.lock` excluded) finds 0 spans in HE-004C's text over 35 files. It
  reports 19 spans in text unchanged from `ffa18d3` (earlier sections of this file, gate.py's import lines and helpers,
  two contract paths and quoted owner decisions that later harness-onion scripts also hold); each is present at the
  base. Three first-run spans of HE-004C were reworded: R116's group list, a loop variable in `check_observer_tls` and
  the manifest path in `c_support` (which now takes B1's pinned value, derived from the vendored bytes by
  `observer_admission.rs`).
- `crates/i05-protocol`, `crates/effect-gate/src`, `crates/gate-sys`, `crates/gate`, `crates/gate-tls`, `contracts/`,
  B1's five logic modules, `contracts.rs`, `seal.rs` and every earlier test file are byte-identical to `ffa18d3`;
  `Cargo.lock` gains only planeon-observer's five edges.

### Code and audit

- `crates/observer/src/signed_config.rs`, `config.rs`, `credentials.rs`, `utc.rs`, `tls.rs`, `client.rs`, `linux_net.rs`
  (Linux only), `http.rs`, `exposition.rs`, `watch.rs`, `requests.rs`, `quota.rs`, `observe.rs` (new): R106-R117, no
  `unsafe` (the root forbids it; `linux_net.rs` maps gate-sys's existing safe API), held to the observer post-seal word
  rule and G8's no-panic rule. `status.rs`: `SERVING` and the three mappings. `main.rs`: the serve tail and `serve`.
  `lib.rs`: the module declarations. `Cargo.toml`: the four registry lines and the gate-tls dev edge;
  `config-signer.pub` (new, empty).
- `tools/gate.py` and `tools/test_gate.py` (R118); this file (this section); `README.md` (the observer's row) and
  `NOTICE` (planeon-observer links the vendored crates).
- The new test files of R119. No contract file and no other crate changes.

### Carried

- HE-004-I01: the observation's wire form; the seven policy digests; the whole-run requested-headroom comparison; the
  generation-equality rule; the I01 clock rules (rollback refusals); a per-request fresh mark (the progress rule bounds
  staleness at 210 s, and I01's observation validity is at most 5 s); re-assessing the Secret residual when its AF_UNIX
  listener opens a channel; the ADM-4 record's origin authenticated by I01's peer custody, not by the nonce; revisiting
  the snapshot and scrape rate with a cache or a rate limit before the view is consumed.
- HE-004D2: cross-check `apiserverAuthority` against the enrolled record's `i06-apiserver` endpoint.
- The next I06 successor after v3: name R116's role, with `/version` under API discovery; a W03 meta packet records that
  packet's OBS-RBAC-1 share (C3-2).
- HE-008: the observer's signer key and its R10 packet (whether it equals the gate's is HE-008's call); the configuration
  with a per-enrollment nonce and generation; the credentials, with the subject exactly `CN=planeon:policy-observer`, no
  `O` values, and the clientAuth EKU, root 0400 of type `planeon_observer_cred_t`; a dedicated serving CA that issues no
  other certificate with that IP SAN (ECDSA/RSA apiserver certificates are T04's); the grants; the `tcp_socket` host
  policy; the unit, without `Restart=` until HE-004-I01; binding the ADM-4 record after HE-004-I01, its origin
  authenticated by that channel; the OBS-INV-1 host; signing the `expectedPlugin` the distribution check confirms;
  optionally an audit check flagging non-metadata Secret reads by the user.
- T04 and the W03 distribution check: the client's calls under the installed OBSERVER filter (OBS-INV-1's trace and
  coverage report; the open item OBSERVER-WRAPPER-INVENTORY stays the owner's trace route, with no classifier, table or
  inventory built by any route); the plugin label and one sample per apiserver; the exposition's content type and line
  forms; `process_start_time_seconds` changing on a restart and staying unchanged across a wall-clock step without one
  (fallback: the apiserver identity Lease, a further grant and a design delta); `apiserver_id_hash`'s stability; the
  `/readyz` body; 401/403 for the observer during apiserver start-up and whether a 429 can come before authorization;
  `Exact` lists and their resourceVersion, and a 504 `ResourceVersionTooLarge` on an `Exact` list or a first watch open;
  the one-revision-counter condition and decimal resourceVersions; watch framing and bookmark frequency; bookmark progress
  on idle resources within 150 s, with the etcd watch-progress interval and whether ConsistentListFromCache is on (if it
  fails, the per-spec probes through the owner); whether a watch cache sends a bookmark below the stream's opening
  resourceVersion; list and `/metrics` sizes against the bounds; the resident memory peak against the enrolled limit,
  with managedFields-heavy maximal lists, the bytes per node and per guard unit; chunk sizes; the `gitVersion` form; 403
  on reads outside the role; the port range; the IP SAN; requests versus limits in the quota mapping; the snapshot,
  handshake and scrape rates, with the acceptance bound of no exit 83 or 93 over the run and the CPU inside its cgroup
  quota without throttling-driven deadline misses.

### Owner decisions (verbatim as relayed, 2026-10-18)

> - Q-HE4-6 = (a): one closed ClusterRole, named by the next I06 successor and provisioned by HE-008; the client certificate is exactly CN=planeon:policy-observer with no O groups and the clientAuth EKU; a refused read exits 82. The owner ACCEPTS the residual that `list secrets` returns Secret data, to be re-assessed at HE-004-I01, with the optional audit check carried.
> - Q-HE4C-14 = (a): the progress rule (a fresh resourceVersion every 60 s; every stream must pass it within 150 s; exit 98 after 3 stale snapshots; a stated bound of 210 s; per-request freshness carried to I01).
> - Q-HE4-5 = (a): modules in crates/observer, with parity tests; planeon-gate stays byte-identical.
> - Q-HE4C-1..13 (except 14) = all (a), as recommended in rev 2.
> If design review r2 changes any recommendation, bring only that one back. Record all of these verbatim and dated. After an r2 PASS_FOR_BUILD, ask me for the build GO.

The subject was DESIGN-C revision 2 (sha256 `df6b0e19…`); design review rounds 2-4 changed no recommendation, and round 4
gave PASS_FOR_BUILD on revision 4. The complete messages are recorded in the operator's
`tools/w03/he004/OWNER_DECISIONS.md`.

## HE-004D1: the observer's kernel captures and NP-3 (crate `observer-sys`; `capture_schema`, `capture_check`, `kernel_text`, `enrolled`, `capture`, `linux_capture`; `contracts/native-profile-v4/`, `contracts/native-profile-v3/qualification.schema.json`)

The packet (DESIGN-D1 revision 4, sha256 `f8189354…`; dossier questions Q-HE4D1-1..12 all (a), and Q-HE4D1-D1 (c),
Q-HE4D1-D2 (a) and Q-HE4D1-D3 (a), quoted at the end) gives the sealed policy observer its kernel captures: once per
observation cycle, right after the cycle's scrape, it takes the five P1 role captures (WORKER first, inside the broker's
frozen bracket), the P5 lifecycle capture and one ENTRY_BOUND capture per backend component, checks each with R10's port
of native-profile v4's capture checks against the enrolled qualification record, and keeps the latest set in memory.
The kernel reads go through a new std-only crate, observer-sys, whose one foreign item is `syscall` with six calls
(`openat`, `getdents64`, `readlinkat`, `fstatfs`, the verity ioctl and three `bpf` commands); every open is read-only
(NP-3). A capture failure is a slot state and never ends the epoch. The four contract files are copied byte for byte
(edge record v5; provenance in `contracts/PROVENANCE.md`); the model `scripts/native_qualification_v4.py` (sha256
`f7c71807…`, harness-onion `887cbe7`) is pinned by digest, read as specification only where the README is silent, and
never copied. planeon-gate, planeon-broker, planeon-containment and planeon-writer are byte-identical; gate-sys,
effect-gate's sources, gate-tls, i05-protocol, `crates/gate`, B1's five logic modules, `seal.rs` and HE-004C's modules
other than `lib.rs`, `main.rs`, `status.rs`, `config.rs`, `contracts.rs` and `observe.rs` are unchanged. Its rules are
R120-R135.

### Points taken from the pinned model (the README is silent; lines of `native_qualification_v4.py` at `887cbe7`)

| # | Point | Model |
|---|---|---|
| P1 | The P1 check's order: version, the record's and capture's shapes, the role, the host, the even SELinux sequence with before equal to after, the booleans, the policy digest, hardening and boot entry, the binding, the window `a <= b < d`, `b - a <= 2000`, `d - a <= 900000`; the class's route fields; the custody fields; the cgroup without its hidden keys; uniform threads; the capability sets; the members; the task count; seccomp and the frozen bracket; no descendants; the broker's delegated children; the files; the image and maps; the hook programs; the empty census | `:510-628` |
| P2 | `capture_class`: OBSERVER is DECLARED_T04; BROKER, WORKER and a role holding CAP_NET_BIND_SERVICE are LABEL_BOUND; the others OBSERVED | `:482-489` |
| P3 | The member sets: each member keyed by (pid, start ticks) with its threads keyed by (tid, start ticks), no repeat; the set read first equal to the set read last (refusal: "member or thread set changed during the inspection"); the reported members exactly that set | `:491-508` |
| P4 | The hidden cgroup keys: `selinuxLabel` always, and `path` too in the observer's own capture | `:544-546` |
| P5 | The WORKER's capability sets (owner decision D5): a bounding set of distinct names, all among those the broker enrolled; its other four sets empty | `:548-556` |
| P6 | The task count: `pids.current` equals the members' thread total (the declared bound alone for the observer's own leaf) and is at most `pidsMax` | `:580-584` |
| P7 | The hooks and the census: the seven hooks in `HOOKS` order with their pinned programs (`pinLabel` declared), and the 22 `CENSUS_ATTACH_TYPES` in the model's order, each effective list empty | `:56-57`, `:98-104`, `:621-628` |
| P8 | The files (each enrolled path once, its entry and measurement, the set complete), the OBSERVED image (`exe` path, device and inode of the measured file) and the executable maps (equal, as sorted lists, to the enrolled executable segments) | `:603-620` |
| P9 | The lifecycle capture: the marker without its label, `runFsType`, the containment cgroup ABSENT or EMPTY, the booleans, no slice member, the census well formed and complete (every parent, every enrolled cgroup and the broker service), the containment subject not resident, no unenrolled populated cgroup, `nr_descendants` equal to the census less one | `:655-688` |
| P10 | The backend binding: the component recorded, its process label and cgroup path, the executable's path, content digest and verity digest equal to the record's | `:691-706` |

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R120 | Scope and the capture view (Q-HE4D1-6, -7, -10 (a)). One set per observation cycle, in memory only (`CaptureView`: a sequence, the record's digest, the five role slots in the model's order, the lifecycle slot, the backend slots in component order, the set's start in Unix milliseconds), replaced wholesale by each set. A slot is `Taken` (the canonical capture, its digest and its `observedAt`), `NotFrozen`, `Unavailable(reason)`, `Pending` (before `validFrom`) or `Expired` (from `expiresAt - 3 s`). No capture failure ends the epoch; no `ObserverExit` variant is added. **The declared host fields (Q-HE4D1-1 (a), owner-accepted vacuous equalities):** `host`, `selinuxBefore`, `selinuxAfter`, `kernelPolicyDigest`, `booleansObserved`, `hardeningObserved` and `bootEntryObserved` are copied from the record, never read; the view carries `DECLARED_HOST_FIELDS` and `HOST_FIELDS_OBSERVED = false`, so the model's equalities on them hold by construction until HE-008 and T04 supply real reads or a follow-up contract drops them. The capturer (§13.5): R10 states only that the observer builds each capture from its own reads and the record's declared host fields (D1-12); capturer authentication is HE-004-I01's | DESIGN-D1 §13; Q-HE4D1-1, -6, -7, -10 (a); D1-12 |
| R121 | Configuration v2 and the record's source (Q-HE4D1-2 (a)). `planeon.observer-config/v2` is v1's closed schema plus a ninth member, `qualificationRecord {path, sha256}`; the path must be in `/etc/planeon/policy-observer` (the configuration's own directory, `planeon_etc_t`), not the configuration or its signature, otherwise 13 (D1-3). The signature domain stays `planeon.observer-config/v1` (unchanged); v1 documents still parse as a library call and `serve` uses `parse_with_record`, which refuses them (13). `enrolled::load_record` opens the record read-only in that directory, sizes it by `fstat` (at most 262,144 bytes, `MAX_BYTES`), reads size + 1, checks the sha256 pin (26) and requires the canonical form, so the pin equals `qualificationDigest` (27) | DESIGN-D1 §5; Q-HE4D1-2 (a); D1-3 |
| R122 | The schema load and rewrite (Q-HE4D1-3 (a)). `CaptureSchema::embedded` takes the one embedded copy of the v4 schema (`NATIVE_PROFILE_V4_SCHEMA`, G-D1-9), checks the sha256 of its canonical encoding against the model's pin `3bf244b2…`, rewrites its closed set of `if`/`then`/`else` conditionals (exactly `$defs/capture/allOf/0` and `/3`) as `allOf` + `[{if, then}, {anyOf: [if, else]}]` (i05-protocol refuses `else`), and loads four validators (capture, lifecycle, backend and the record, the last dropped after enrollment); any refusal is 25. Evidence: the replay (R130) localises all 125 schema refusals with no prefix fallback | DESIGN-D1 §6; Q-HE4D1-3 (a) |
| R123 | The enrolled record (§7). `Enrolled::new`: the v4 identity, the data bound and the `record` variant (27); R10's read-path preconditions (28): every enrolled path in the read grammar (absolute and normalised), each `files` row at most 64 MiB and each `backendFiles` row at most 1 GiB (S1), at most 512 MiB of Planeon code and 4 GiB of backend code; the five role cgroups under the planeon slice with `pidsMax` at most 4,096, each `filePaths` entry a `files` row, the hook pins under the pin root; the containment cgroup and each backend component's cgroup under the cgroup2 root, each executable a `backendFiles` row; the seal marker's path; the window (29): `validFrom < expiresAt`, both canonical UTC, `expiresAt > now`; an unusable clock is 97. `CheckedRecord` holds the record value and its digest once, discharging the model's per-call record shape check | DESIGN-D1 §7; S1 |
| R124 | observer-sys (Q-HE4D1-4, -5 (a)). A std-only workspace crate without dependencies; its root denies `unsafe_code`; only `kernel.rs` (Linux) allows it, with one `// SAFETY:` block per call. The one foreign item `syscall`, six calls by number with six further `long` arguments: x86_64 `openat` 257, `getdents64` 217, `readlinkat` 267, `fstatfs` 138, `ioctl` 16, `bpf` 321; aarch64 56, 61, 78, 44, 29, 280 (the vendored libc 0.2.190's musl modules). Four named flag sets of `O_RDONLY`, `O_PATH`, `O_DIRECTORY`, `O_NOFOLLOW`, `O_CLOEXEC` and `O_NONBLOCK`, each asserted at compile time against the OBSERVER row's mask 0x400643; `struct statfs` (120 bytes), the verity reply (`FS_IOC_MEASURE_VERITY` 0xC0046686, capacity 32, algorithm 1), procfs, cgroup2 and tmpfs magic. **Under owner Q-HE4D1-D1 (c), cited by name from v6.12 `linux/bpf.h` and `linux/capability.h`, no fetch or vendoring:** `BPF_OBJ_GET` 7, `BPF_OBJ_GET_INFO_BY_FD` 15, `BPF_PROG_QUERY` 16, `BPF_F_RDONLY`, `BPF_F_ALLOW_OVERRIDE`, `BPF_F_ALLOW_MULTI`, `BPF_F_QUERY_EFFECTIVE`, the three attribute layouts (24, 16 and 64 bytes), `struct bpf_prog_info` (232 bytes and seven offsets), the 29 attach-type numbers and the 41 capability bits; compile-time asserts check what can be checked without the headers (29 distinct attach types, 41 distinct names over 0..=40, single-bit and distinct flags). Any query error makes the slot unavailable, never an empty list; every cited constant is a T04 check item; **the residual:** a value that is wrong but distinct and accepted by the kernel stays undetected until T04. No bpffs magic: the pin mount is not checked (D1-3). Bounds refuse and never truncate: listings (65,536 processes, 64 children, a 32 KiB buffer, each listing a fresh descriptor so no seek), reads past their limit, a translated program over 64 KiB, more than 16 map ids or 64 query ids | DESIGN-D1 §4; Q-HE4D1-4, -5 (a), -D1 (c); D1-4, D1-6 |
| R125 | The P1 capture (§8, §9). The window: the wall clock `a` and the monotonic start, the role cgroup held, the members before (`cgroup.procs`, each pid's directory held, `stat`, the task listing, each task's `stat`), the process reads through the held directories (`status`, `attr/current`, `cgroup`, each thread's `status` and `attr/current`; OBSERVED roles `maps`, `exe` and the four namespace links), the descriptor checks (each enrolled file's open, facts, verity and memo digest; the cgroup's inode, limits, `pids.current`, children and `cgroup.stat`; the broker's service directory; the seven hook programs with local and effective queries and the 22-type census), the OBSERVED role's second `maps`, the members after, and `b = a + elapsed`; over 2,000 ms is "inspection window exceeded". "Observe faithfully, let the port decide": the engine refuses early only for read failures, R10's bounds, the window, the bracket's start and the record's window. Each member's `cgroup` must name the role's cgroup (D1-12). The OBSERVER's own capture holds cgroup facts only, and its one member must be its own pid, read from the proc root's `self` link (R2-6; not `std::process::id()`, which the linked-source rule refuses); the link read is held by HE-002S-D2 and AMEND-3 OBS-HOSTPOL-1, and SAFETY item 3's six link names (R3-4). The mode is `%04o` of `st_mode & 0o7777` (D1-5); the call count counts `0x85` calls with source register 0 or 2 (D1-10). NP-3 is discharged structurally: no open can write (R124, G-D1-4) and no source names `cgroup.freeze`; the plan text is unchanged | DESIGN-D1 §8-§9; D1-5, D1-10, D1-12; R2-6, R3-4 |
| R126 | The WORKER frozen bracket (Q-HE4D1-9 (a), Q-HE4D1-D2 (a)). **WORKER-FIRST, D1's own obligation (C4-3):** the WORKER attempt is the set's first action, right after the scrape, before any hashing read or other capture (tested: the set's first access is the leaf's `cgroup.events`). It runs only when every WORKER file's digest is in the memo (else "content digest pending", with no read of the leaf) and only within 5 s of its cycle's scheduled start ("cycle late" past it). `cgroup.events` must read `frozen 1` at the start (else `NotFrozen`, nothing else read) and again after. **R10's NP-9 number: 70 s = 60 s cycle + 5 s scrape-to-set bound + 2 s window + 3 s margin, each term worst-case (C4-2).** The guarantee holds only within a running epoch, from the first set after the fill has covered the WORKER's files (the first set's attempt is never usable, R2-3; a restart costs availability, not safety); flipping `PER_SPEC_PROGRESS` re-checks the 5 s bound at T04 (R2-6); a shorter hold gives about `(H - 2)/60` attempts per freeze; how often is HE-005's | DESIGN-D1 §10; Q-HE4D1-9 (a), -D2 (a); C4-2, C4-3; R2-3, R2-6 |
| R127 | The lifecycle capture (§11). The seal marker read through its absolute path (mode `& 0o7777`, the run filesystem's type from `fstatfs`: `tmpfs` only); the containment cgroup's state (ABSENT, EMPTY or populated); the census walk under `planeon.slice` (breadth first, at most 1,024 cgroups and depth 8, emitted in path order); the domain scan: each set a fresh listing of the proc root, at most 65,536 entries and a 5 s deadline, each refusing and never truncating, with the lifecycle and every backend slot then unavailable ("process scan bound"); a process counts toward a Planeon domain by its `attr/current` type (P-a completeness), and the observer counts its own domain too. A `dontaudit` for the denials the scan meets is HE-008's recommendation, not a grant (D1-3, D1-4) | DESIGN-D1 §11; D1-3, D1-4 |
| R128 | Backend captures (§12). The candidates for a component are the scanned processes whose label is its `processLabel` and whose `cgroup` is its `cgroupPath`; over 4,096 refuses; the earliest by start ticks is captured (its executable path, content digest and verity from the memo and a fresh open), ENTRY_BOUND | DESIGN-D1 §12 |
| R129 | File measurement (Q-HE4D1-12 (a)). A per-epoch memo by path and (device, inode, size, ctime) holds the SHA-256 of exactly `size` bytes read through one no-follow read-only descriptor and then EOF, streamed in 64 KiB reads (i05-protocol's `Sha256`); every window opens the path afresh, checks its facts against the memo's key (another key drops the entry: "content digest stale") and measures verity, and the record's verity digest binds the content the memo hashed, which keeps the memo sound across inode reuse. Before any byte is read, the fresh open's size must equal the record row's: a file of another size is marked as differing and never read, and its capture refuses it ("file differs from its record row"), so the 512 MiB and 4 GiB totals bound the hashing (PR review round 1, R1-3). The budgeted fill runs after WORKER-FIRST: the WORKER's files first, then the other roles' and the backends' executables; a file the budget cuts keeps its one held descriptor and its partial hash, bound to its key, and resumes next set on that descriptor (no seek anywhere), restarting from byte 0 through a fresh open if the key changed (R2-3, R3-3). The page-cache charge and its stalls are T04 items (D1-9) | DESIGN-D1 §14; Q-HE4D1-12 (a); D1-9; R2-3, R3-3 |
| R130 | The port and the replay (Q-HE4D1-11 (a)). `capture_check.rs` ports `check_capture`, `check_lifecycle_capture` and `check_backend_capture` in the model's order with its refusal kinds; the 37 texts the vectors pin are compared exactly (contract text), the unpinned ones are R10's; equality is the model's (`py_eq`). The replay runs 312 checks: 70 positives, 7 accepted, 229 negatives (each the pinned text or a localised schema refusal: 125, of which 79 additionalProperties, 31 not, 11 required, 3 const, 1 uniqueItems; 119 capture, 4 lifecycle, 2 backend) and 6 cross-version cases (X09-X14, X12-X14 under the v3 schema's registered bytes); D§3.2's counts (229, 104) corrected | DESIGN-D1 §15; Q-HE4D1-11 (a) |
| R131 | Cadence and timing (Q-HE4D1-6 (a)). The set runs synchronously inside the cycle scrape's answer, after the marker check and the ADM-4 record, scheduled at the cycle's scheduled start (the previous cycle's start + 60 s); a cycle whose scrape escalates takes no set. Its order: WORKER-FIRST, the fill, the other four roles, the scan and the lifecycle capture, the backends. The budget ends at the scheduled start + 25 s; a capture not started by then is "set budget", every limit is checked between reads and each read has its size bound (R2-2). **The drain (R2-2, R3-2):** the set only marks the wire; `watch_loop` finishes the current poll's batch in order, then runs zero-timeout polls, each poll's events in order, until one returns no stream event, at most 8, before the next progress check; the mark is cleared when the watch phase ends (and again when one starts), so a trigger from the batch runs no drain poll and none carries over (R4-2). **The record window:** `Pending` before `validFrom`; the loop wakes at `expiresAt - 3 s` (the engine's wall clock) and turns every slot `Expired` at once, with no set after; `capture_view()` derives `Expired` at read time in every phase (R2-4) and latches the first observation, so a wall clock stepped back cannot revive the view (R3-6); each window first checks `a + 2,000 + 1,000 < expiresAt - 3 s` (D1-8). Times are Unix milliseconds | DESIGN-D1 §16; Q-HE4D1-6 (a); D1-8; R2-2, R2-4, R3-2, R3-6, R4-2 |
| R132 | Statuses and `serve` (Q-HE4D1-7 (a)). `status::CAPTURE_SETUP`, a table of its own: 25 the capture schema, 26 the record's read, 27 its form, 28 the read-path preconditions, 29 the window, 30 the capture roots; distinct, inside 25-39, apart from `SERVING`, `STAGES` and every seal status; `capture_setup` is one exhaustive match (an unusable clock stays 97); 31-39 stay free. `serve`'s twelve steps: `signed_config::load` (11, 12), `ObserverConfig::parse_with_record` (13), `config::check_lifetime` (14; 97), `credentials::observer_inputs` (20), `client_config` (21), `CaptureSchema::embedded` (25), `enrolled::load_record` (26, 27), `Enrolled::new` (27-29), `LinuxWire::new(sealed)` (24), `LinuxCapture::new(sealed)` (30), `Closure::embedded` (22), `observe::run` with the capture engine (80-99). The constructor is named `LinuxCapture::new`, mirroring `LinuxWire::new` (rev 2's `open_after_seal` is a word gate.py's `OBSERVATION_CALLERS` reserves, R2-1); it takes `&Sealed`, which is code review's, and is called once | DESIGN-D1 §17; Q-HE4D1-7 (a); R2-1 |
| R133 | Memory (§18). Resident for the epoch: three validators (about 3.6 MiB), the record (bytes and value, at most about 4.3 MiB), the memo, at most one held descriptor with its partial hash and one 64 KiB buffer, the view (at most 14 x 256 KiB); transient inside a set: one capture's value, two 1 MiB `maps` reads, the 32 KiB listing buffer and the 64 KiB program buffer; the parsed and rewritten schema values and the record validator are dropped before `observe::run`. At most about 19 MiB of the 84 MiB headroom. The page cache the hash pass charges to the cgroup is reclaimable; T04 measures both (D1-9) | DESIGN-D1 §18; D1-9 |
| R134 | Gate rules G-D1-1..16 (`tools/gate.py`, §19). G-D1-1: observer-sys in planeon-observer's closure and `SCANNED_CRATES`, its root `#![deny(unsafe_code)]`, no dependency. G-D1-2: `kernel.rs` in `UNSAFE_FILES` and `FD_FILES`, its foreign items exactly `{syscall}`, `MetadataExt` allowed in observer-sys. G-D1-3 (D1-6): one declaration, plain calls only (no path, rename, import or function pointer), seven arguments, the six numbers pinned per target with no shadow, openat's flags, ioctl's request and bpf's command single named constants, the request `FS_IOC_MEASURE_VERITY`, the commands 7, 15 and 16. G-D1-4: four read-only sets with their asserts, exactly seven cgroup file names, no `freeze`, no `write` in observer-sys. G-D1-5 (R3-1, R4-1): five exact private root constants excepted once each from the start-up lint and the `fs` scan (`FS_SCAN_EXCEPTIONS`). G-D1-6 (D1-12, R2-1): `observer_sys` only in `linux_capture.rs`, no `pub use`, no observer-sys type in a public item, `LinuxCapture::new(sealed)` once in `serve`, `BEFORE_SEAL_REFUSED` gains `observer_sys` and `LinuxCapture`, and a self-test that the existing `OBSERVATION_CALLERS` rule passes over D1's real sources and fails when one names `open_after_seal`. G-D1-7: `link_text` and `own_pid` pinned and called only in `linux_capture.rs`. G-D1-8: twelve wiring calls. G-D1-9 (R2-5): 35 contracts, one use site of `NATIVE_PROFILE_V4_SCHEMA` (its `pub static` fallback was not needed). G-D1-10: B1's logic rule for `capture_schema`, `capture_check` and `kernel_text`, `CRATE_PATH_ROOTS` gains `observer_sys`. G-D1-11: the no-panic rule over `enrolled`, `capture`, `linux_capture` and observer-sys's three sources (S8; a brace-free compile-time assert only, R1-1). **R1-2 (G-D1-3, G-D1-4, G-D1-7):** in `kernel.rs` no use declaration renames and no function body holds an item (fn, const, static, use, impl, mod, struct, enum, union, trait, type, extern or a macro); each flag set occurs exactly in its definition, its assert and the openat calls passing it, the verity request and each BPF command exactly in its definition and the calls passing it (as the `SYS_` names are counted); and `link_text`, `own_pid` and `link_at` name the free fn `name` and `link_at` only as pinned and bind no name `kernel.rs` defines at its top level, so neither a rename nor a shadow can rebind the flag words, a BPF command or the link-read path. G-D1-12: observer-sys joins the post-seal rule. G-D1-13: `Roots`, `CgroupDir`, `Opened`, `ProgFd` and `LinuxCapture` join the Debug hazards (`ProcDir` already was). **G-D1-14 (D1-7): planeon-observer's `.symtab` holds `observer_sys::kernel::Roots::open` and `planeon_observer::linux_capture::LinuxCapture::new`, both `#[inline(never)]`, each read by its whole item path (legacy, or v0 through the inherent impl's self type).** G-D1-15: the report lines. **G-D1-16 (owner Q-HE4D1-D3 (a)): for planeon-observer only, the pinned v4 schema bytes occur exactly once and the host-path scan runs on a copy with that one span blanked; a second copy, a changed byte or any needle outside the span fails; `HOST_PATHS` is unchanged for every binary; both targets pass, with the span recorded below (D1-1).** The rule inventory at `a602770` (57 rules) and the word lists are DESIGN-D1 §19's (R3-5). What stays code review's: that `LinuxCapture::new` takes `&Sealed`, what each `KernelView` method calls in turn, and the SAFETY arguments; and the qualified-path form `<LinuxCapture>::new(sealed)`, which G-D1-6's and G-D1-8's patterns do not match, as HE-004C's `<LinuxWire>::new` (PR review round 1, R1-5; carried below) | DESIGN-D1 §19; Q-HE4D1-D3 (a); D1-1, D1-6, D1-7, D1-12; R2-1, R2-5, R3-1, R3-5, R4-1, R4-2 |
| R135 | Tests (§20). New files only: observer-sys's `tests/dirent.rs`, and in `crates/observer/tests/` `d1_support/mod.rs` (`FakeHost`, a `KernelView` built from a native-profile v4 positive, every access logged, scripted hooks, delays and refusals, on its own clock or HE-004C's rig clock) and the nine files `observer_d1_contracts.rs`, `observer_config_v2.rs`, `observer_enrolled.rs`, `observer_capture_schema.rs`, `observer_kernel_text.rs`, `observer_capture_replay.rs`, `observer_capture.rs`, `observer_capture_epoch.rs` and `observer_status_d1.rs`. Every earlier test file is byte-identical except `tools/test_gate.py`, whose earlier cases change only where the observer's closure, the scanned and unsafe file lists, the foreign items, the start-up exceptions, the wiring order, the contracts count and the binary host-path check's one exempt span for planeon-observer (G-D1-16) change (R1-2; the list is in the PR body) | DESIGN-D1 §20, §23; R1-2 |

### Points settled at build (inside DESIGN-D1's intent)

- **S1.** §7's per-row bound reads "each file's `size` is at most 64 MiB", but the vectors' positives enroll backend
  executables larger than that, within the schema's own `backendFiles` maximum of 1 GiB: the bound is 64 MiB per
  `files` row and 1 GiB per `backendFiles` row, the totals (512 MiB and 4 GiB) unchanged, and the totals bound the
  hashing (R129, R1-3). Recorded in DESIGN-D1 §31.
- **S2.** The 41 capability names decode `status` masks in the portable engine (`kernel_text.rs`), with a compile-time
  proof that they are distinct; observer-sys holds no capability table.
- **S3.** `BPF_F_QUERY_EFFECTIVE` (a query flag) and `BPF_F_ALLOW_OVERRIDE` (an attach flag) are both bit 0, by the
  kernel's definition in different words; only the two attach flags are asserted distinct.
- **S4.** A directory entry's name that is not UTF-8 refuses the whole listing.
- **S5.** `CaptureSchema::embedded()` returns the capture validators and the record validator separately, so `serve`
  drops the latter after enrollment.
- **S6.** An unusable wall clock at the window check is `SetupError::Clock`, which `capture_setup` maps to 97.
- **S7.** A local query's flag word other than exactly `BPF_F_ALLOW_OVERRIDE` or `BPF_F_ALLOW_MULTI` (0 included) makes
  the capture unavailable ("foreign attach flag").
- **S8 (G-D1-11; DESIGN-D1 §31, accepted narrowly).** observer-sys's no-panic list removes each item-level
  compile-time assert, exactly `const _: () = assert!(..);` at brace depth 0 whose argument holds no `{` or `}`, before
  the scan: §4.2 and G-D1-4 require those asserts, and the compiler, not the running process, evaluates them. A form
  whose argument holds a block stays and is scanned, so its `assert!` refuses (PR review round 1, R1-1: a block can hold
  an item, an impl's runtime methods among them). Every other `assert!` still refuses, and crates/observer has no such
  exception. kernel.rs's 28 forms are all brace-free.
- The engine's own-pid method is `KernelView::observer_pid` (the word `own_pid` stays with `Roots::own_pid` and its one
  call, G-D1-7); attach types and the run filesystem's name travel by name, so every kernel ABI value stays in
  `kernel.rs`. The fill hashes the roles' files and the backends' executables (the files the captures report). A
  thread replaced before its per-thread reads gives "member gone"; the pinned "member or thread set changed during the
  inspection" arises when the change falls after the process reads. `sliceCgroups` are emitted in path order.
- The epoch's drain is cleared when a watch phase ends as well as when one starts (R4-2). The rig answers a wait's ready
  connections in handle order, so the "drain's place and order" test reopens a stream after the cycle scrape's link to
  put a stream event after the probe's in one batch. §20's blocked read of 40 s is placed after the budget's end inside
  a capture that started before it, the only place a 40 s block makes the next cycle late.
- G-D1 readings, each at least as strict as the text: observer-sys's manifest holds no dependency table of any kind;
  `SYS_` values in decimal; no `syscall` or `SYS_` name in other observer sources (R4-2); `freeze` and `observer_sys`
  matched in the raw text; `LinuxCapture` renamed or aliased nowhere; a small v0 path reader for G-D1-14.

### Evidence

- Host tests: `cargo test` runs 96 binaries and 662 tests, all passing (base `a602770`: 84 and 591); every earlier
  binary keeps its count, and the twelve new ones are observer-sys's library (0), `dirent` (5) and doc tests (0) and
  planeon-observer's `observer_d1_contracts` (2), `observer_config_v2` (5), `observer_enrolled` (11),
  `observer_capture_schema` (5), `observer_kernel_text` (10), `observer_capture_replay` (1 test, 312 checks),
  `observer_capture` (15), `observer_capture_epoch` (14) and `observer_status_d1` (2); `observer_enrolled` (12) pins both
  inventory totals, `observer_capture` that a file larger than its row is never read (R1-3, R1-4). `git diff --name-status a602770 --
  '*/tests/*'` lists only added files.
- The engine over the fake host: every capture of the five positives round-trips (14 per positive, the timing fields and
  the derived digests aside); the window's steps and refusals (a member gone, threads replaced, the 2 s window, bounds,
  the observer's own capture, NotFrozen, a pending or stale digest, a held descriptor resumed across sets, a replaced
  file). Inside HE-004C's epoch, on its unchanged rig: one set per cycle right after the scrape, WORKER-FIRST, "cycle
  late", the first set and the fill's order, no set after an escalated scrape, a 70 s freeze at every 5 s phase offset
  containing a WORKER window (a 30 s one between attempts not), no exit on capture failure (81 and 92 still reached), the
  budget from the scheduled start (an on-time set ends at +25 s, a set 12 s late gets 13 s, a 40 s read blocked after the
  budget's end makes the next cycle late), Pending before `validFrom`, the wake at `expiresAt - 3 s`, read-time Expired
  inside a snapshot phase and the latch (a wall clock stepped back in a watch phase and in a snapshot phase), the drain
  (a bookmark sent during a long set credited before its deadline is judged, `Stale(1)` without it; at most 8 polls; a
  trigger from the batch or from a drain poll ends the phase with the mark cleared, a scratch mutant without the clears
  fails). The replay: 70 positives, 7 accepted, 229 negatives (125 schema refusals localised with no prefix fallback),
  6 cross-version cases, the 37 pinned texts verbatim.
- The gate's self-test: 264 tests (base 221); 43 new ones in 18 classes cover G-D1-1..16 with their bypass forms (R4-1's
  cases, R2-1's `OBSERVATION_CALLERS` check over D1's real sources, one refusing fixture per word list, PR review round
  1's three R1-2 probes and its R1-1 block arguments); 69 earlier items change as R135 says, 56 of them only in the
  source counts their assertions expect.
- `gate.py` (both musl release builds): `he-gate: passed`; 35 contract files. planeon-gate (binary, symbols and SBOM),
  planeon-broker, planeon-containment and planeon-writer are byte-identical to the base's on both targets (x86_64
  `f534bd63…`, `3ae4f143…`, `77886c4b…`, `684149d7…`; aarch64 `2d62ef0a…`, `5508d7d5…`, `8fd74ad0…`, `cfb11b59…`; their
  SBOMs too). planeon-observer changes (x86_64 sha256 `b21d814a…`, SBOM `86c5c3ab…`; aarch64 `e9f7b439…`, SBOM
  `93f468da…`; at the base `240a9285…`, `e735ab8c…`, `3a10d247…`, `732625c2…`), holds its OBSERVER program exactly once
  and no membarrier, keeps G9's substitute and module symbols, and its SBOM's workspace set is gate-sys, i05-protocol,
  observer-sys and planeon-observer (the vendored set the 11 LINKED crates).
- G-D1-14 on the built binaries: `observer_sys::kernel::Roots::open` and
  `planeon_observer::linux_capture::LinuxCapture::new` are present on both targets (v0 names, read through the inherent
  impl's self type).
- G-D1-16 on the built binaries: the 93,041 bytes of the v4 schema occur exactly once, at offset 298,398 (x86_64) and
  237,704 (aarch64); with that span blanked no host path (`HOST_PATHS`, the build root, the home directory) is found.
- The 8-word span search (the files HE-004D1 adds or changes against the earlier packets' model and validator sets,
  every `scripts/*.py` at harness-onion `887cbe7` and the documents DOSSIER-C names; contract text, `vendor/`, `.json`
  and `.rsp` excluded) finds one span in HE-004D1's text, the edge record v5's file path in PROVENANCE (an identifier; the
  base cites v4's the same way), and 46 in text unchanged from `a602770`. First-run spans in new text were reworded: nine
  pinned texts in `capture_check.rs` are named constants (verbatim), a key list is in sorted order, and doc comments,
  a test loop variable, two gate.py patterns and three lines here were rephrased.
- `crates/i05-protocol`, `crates/effect-gate/src`, `crates/gate-sys`, `crates/gate`, `crates/gate-tls`, `vendor/`,
  `licenses/`, B1's five logic modules, `seal.rs` and every earlier test file are byte-identical to `a602770`;
  `Cargo.lock` gains observer-sys as a path package and planeon-observer's one edge to it.

### Code and audit

- `crates/observer-sys/` (new): `lib.rs` (the root, `#![deny(unsafe_code)]`), `dirent.rs` (the portable record parser),
  `kernel.rs` (Linux; the one foreign item, the four flag sets, the layouts and the safe API: `Roots`, `RelPath`,
  `ProcDir`, `CgroupDir`, `ProgFd`, `Opened`), each manual `Debug` printing the type name only.
- `crates/observer/src/`: `capture_schema.rs`, `capture_check.rs`, `kernel_text.rs` (logic modules, G-D1-10),
  `enrolled.rs`, `capture.rs` (the portable engine over `KernelView`) and `linux_capture.rs` (Linux; the only module that
  names observer-sys) are new; `config.rs` (v2), `contracts.rs` (the schema's two items), `observe.rs` (the set, the
  drain, the expiry wake and latch), `status.rs` (`CAPTURE_SETUP`), `main.rs` (`serve`'s twelve steps) and `lib.rs`
  change. No `unsafe` outside `kernel.rs`.
- `contracts/` (four files and PROVENANCE's section), `tools/gate.py`, `tools/test_gate.py` (R134), this section and
  `README.md`'s observer row; the workspace manifest and lock gain observer-sys as a path package and its one edge.

### Carried

- **T04 and the W03 distribution check:** OBS-INV-1 over every capture entry point (the six calls, the three BPF
  commands, the verity ioctl, std's reads and metadata, the `/proc/self` link read), with the coverage report and no
  inventory; OBS-HOSTPOL-1's five accesses (AMEND-3; "exactly"); the gate and the server without NBS dumpable, `/proc`
  without `hidepid`; a held `/proc/<pid>` descriptor failing once its process exits; **every constant cited by name under
  Q-HE4D1-D1 (c)** (the BPF flags, commands, layouts and offsets, the 7 hook and 22 census attach-type numbers, the 41
  capability bits) and the behaviours they rest on (a non-cgroup attach type refused by the query, `BPF_OBJ_GET` refusing
  a non-bpffs path, unredacted translated instructions with CAP_BPF, map-free programs, the helper and kfunc reading,
  query counts within 16 and 64; `BPF_OBJ_GET` with `BPF_F_RDONLY` on each hook's program pin returns a descriptor
  that `BPF_OBJ_GET_INFO_BY_FD` accepts, PR review round 1, R1-7), with R124's residual until then; the `maps` device equal to `fstat`'s `st_dev` on the
  enrolled filesystems (the rule itself to a later W03 plan amendment, AMEND-3 `carried[1]`); verity (algorithm 1) on
  every enrolled and backend file; the seal marker on tmpfs; one process per backend component or the earliest right;
  the content pass's duration, the set's duration against the loop (no 83, 93 or 98 caused), whether a pause in reading
  watch sockets ends a slow consumer's watch, how often cycles meet the 5 s scrape-to-set bound, the 5 s scan deadline on
  the enrolled host's process count, the longest single kernel read under load and how often the drain credits a
  bookmark after its deadline (D1-9, R2-2); the `PER_SPEC_PROGRESS` flip re-checking the 5 s bound and NP-9's 70 s
  (R2-6); the anonymous peak with D1's share and the page cache the hash pass charges, with reclaim stalls (D1-9); NP-9's
  T04 share (the broker's quiescent freeze holds `frozen 1` for at least 70 s, the WORKER capture inside it, no thaw of a
  leaf W1-W4 or W6 holds, no `cgroup.freeze` written by the observer); the vacuous host equalities until real reads.
- **HE-008:** sign `planeon.observer-config/v2` under the existing domain with `qualificationRecord`; install the record
  in `/etc/planeon/policy-observer` (recommended `qualification-record.json`, root, 0444, `planeon_etc_t`); keep the
  configuration's `notAfter` consistent with the record's `expiresAt`, or re-enroll; the observer's host-policy share
  (OBS-HOSTPOL-1); the `dontaudit` recommendation for the scan's denials (not a grant); the real reads of the seven host
  fields with the follow-up contract; the off-host measurement of the observer's own file (T04-OBSERVER-IDENTITY).
- **HE-004-I01:** the capture view's wire form, the declared-host-field mark on the wire, capturer authentication
  through its peer custody (Q-HE4D1-10 (a)), the per-request freshness of captures.
- **HE-004D2:** `check_record` on the same record before composing; `check_qualification` and the token, reusing
  `capture_schema.rs` and `capture_check.rs`; the cross-capture rules; retaining a capture across cycles (`previous`).
- **W03-PLAN-AMEND-3 and later amendments:** OBS-HOSTPOL-1 and NP-9 as adopted in candidate 5; WORKER-FIRST in HE-004D1's
  own NP-9 share and packet scope (C4-3); native-profile v4's other unregistered W03 items, the same-device rule for
  `maps` and `stat`, HE-008's and I01's hand-offs and the I06 successor for OBS-RBAC-1.
- **The follow-up contract (owner-accepted, Q-HE4D1-1):** a native-profile successor or errata that drops the seven host
  fields from captures.
- **S1 and S8:** recorded in DESIGN-D1 §31 (monitor, owner-delegated, 2026-10-19), S8 narrowed by PR review round 1's
  R1-1.
- **The qualified-path constructor form (PR review round 1, R1-5):** `<LinuxCapture>::new(sealed)`, like HE-004C's
  `<LinuxWire>::new(sealed)`, is not matched by the wiring and caller patterns; a later gate change matches
  `LinuxCapture\s*>?\s*::\s*new` (and `LinuxWire`'s) or counts every `LinuxCapture` token in `main.rs`. The `&Sealed`
  parameter keeps any extra call after the seal.

### Amendment A2 (HE-004D2 unit B1: native-profile v5)

HE-004D2's unit B1 (owner decision Q-HE4D2-2 (a); DESIGN-D2 §4) moves D1's captures onto native-profile v5 (edge v7,
harness-onion slot 252, MET-ENFORCE-038), whose captures no longer carry the seven host fields. The record contract,
its schema, its loader and its preconditions stay v4's. The rows above stay as history; this amendment states what
changed:

- **R120:** the declared host fields are gone. `DECLARED_HOST_FIELDS`, `HOST_FIELDS_OBSERVED`,
  `CaptureView.declared_host_fields` and the `Declared` copy are removed, and no capture carries `host`,
  `selinuxBefore`, `selinuxAfter`, `kernelPolicyDigest`, `booleansObserved`, `hardeningObserved` or
  `bootEntryObserved`. The rest of the row stands.
- **R122:** the load is split. `CaptureSchema::embedded` stays `serve`'s one call (any refusal is still 25) and names
  each embedded schema once (G-D2-3): `RecordSchema::from_bytes(NATIVE_PROFILE_V4_SCHEMA)` (the pin
  `RECORD_CANONICAL_PIN`, `3bf244b2…`; the closed rewrite, still needed for v4's two `else` objects; the record
  validator, dropped after enrollment) and `CaptureSchema::from_bytes(NATIVE_PROFILE_V5_SCHEMA)` (the pin
  `CAPTURE_CANONICAL_PIN`, `5f6703ca…`; the same closed rewrite of `$defs/capture/allOf/0` and `/3`; the capture,
  lifecycle and backend validators over v5's definitions). The v5 schema enters through `contracts.rs`
  (`NATIVE_PROFILE_V5_SCHEMA`, sha256 `70bda124…`); G-D1-16's one exempt span stays the v4 schema's, which the record
  validator still embeds.
- **R130:** the port follows the v5 model. The three type checks refuse with "not a v5 capture", "not a v5 lifecycle
  capture" and "not a v5 backend capture". The replay runs 330 checks: 70 positive captures, 7 accepted, 247 negatives
  (148 schema refusals, each localised: 102 additionalProperties, 31 not, 11 required, 3 const and 1 uniqueItems; 134
  capture, 10 lifecycle and 4 backend; and 99 pinned model texts) and 6 cross-version cases (X09-X11: v4's positive
  captures under the v5 checks; X12-X14: v5's positive captures under the registered v4 schema, both `mustInclude` pairs
  of each localised). The pinned texts are 35 (were 37). The localisation helpers moved to the shared
  `tests/schema_support/mod.rs`.
- **P1's order:** `check_capture` keeps v4's order (type, shape, binding, window, deadline, then the rest) without the
  host rules ("wrong boot/kernel", "active policy changed", "host lock state differs" and the boot entry; `boot_entry`
  has no caller left and is removed). The lifecycle and backend bindings check `qualificationDigest` only; the lifecycle
  check's booleans and boot-entry rules are gone. Under v4, "active policy changed" also refused a record whose SELinux
  status sequence was odd, its one part not copied from the record itself. That condition now lives only in
  `check_record` ("unstable policy epoch"), and `serve` does not run `check_record` until W02-PROD and HE-008 wire the
  composition, so until then nothing on the deployed observer's path refuses an odd sequence (PR review round 1, R1-3;
  carried below).
- **R134 (G-D1-9):** 46 contracts; the use-site rule counts `NATIVE_PROFILE_V4_SCHEMA` and `NATIVE_PROFILE_V5_SCHEMA`,
  each named once in `capture_schema.rs` and once in `contracts.rs` (G-D2-3).
- **R135:** four D1 test files change, and only for v5 (DESIGN-D2 §4.4, D2-6): `tests/d1_support/mod.rs` (the v5
  positives, no seal digest written into a capture's `hardeningObserved`), `tests/observer_capture.rs` (the
  `declared_host_fields` assertion goes), `tests/observer_capture_replay.rs` (above) and
  `tests/observer_capture_schema.rs` (the pin and rewrite tests once per schema, with each loader refusing the other's
  schema). `tests/observer_d1_contracts.rs` and every other earlier test file are byte-identical.
- **Carried, closed:** the vacuous host equalities are in no capture any more; what they stood for is T04's four host
  proofs under Q-NPE-3 (b), T04-HOST-BOOT, T04-POLICY-STABLE, T04-HOST-LOCKS and T04-BOOT-ENTRY. The follow-up contract
  (Q-HE4D1-1) is discharged by native-profile v5 (slot 252). HE-004-I01's declared-host-field mark on the wire is moot.

### Owner decisions (verbatim as relayed, 2026-10-18)

The dossier questions (subject DOSSIER-D1, sha256 prefix `ff9ace8e`):

> - Q-HE4D1-1 = (a): fill the host fields from the record's declared values, marked R10-side as not observed (a MODEL_DEFINED row); HE-008 and T04 keep the real reads. The owner accepts that those equalities are vacuous until a follow-up successor or errata drops them from captures.
> - Q-HE4D1-4 = (a): a new observer-sys crate; planeon-gate untouched.
> - Q-HE4D1-8 and -9 = (a): the next W03 plan amendment, a harness-onion meta packet, adds the observer's HE-008 host-policy share plus a T04 check, and the HE-005 quiescent-freeze obligation. D1 is designed alongside it, with the freeze bracket tested with fakes.
> - Q-HE4D1-2, 3, 5, 6, 7, 10, 11 and 12 = all (a), as in the dossier.
> Record all of these verbatim and dated. GO for the D1 design (light work), then independent review rounds.

Q-HE4D1-D1:

> 1. Owner Q-HE4D1-D1 = (c): cite linux/bpf.h and linux/capability.h (v6.12) by name and leave the value check to T04, following the gate-sys channel.rs precedent. No fetch, no vendoring. Record it verbatim and dated, and list the cited constants as a T04 check item.

Q-HE4D1-D2 and Q-HE4D1-D3:

> - Q-HE4D1-D2 = (a): keep the 60 s cadence (Q-HE4D1-6 (a)); the WORKER attempt goes first in each set, right after the scrape. NP-9's minimum becomes "one observer cycle plus the scrape-to-set bound plus one 2 s window, plus margin". R10 states the number, and HE-005 keeps how often. The owner accepts the longer probe-worker freeze.
> - Q-HE4D1-D3 = (a): the new gate rule G-D1-16, for planeon-observer only, with self-tests. The pinned v4 schema bytes occur exactly once; the host-path scan runs with that one span blanked; any /opt/planeon/ elsewhere, a second copy or a changed byte still fails. The host-path list stays unchanged for every binary.
> - Q-HE4D1-D1: (c) stands, with the no-fetch mitigations folded.

The complete messages are recorded in the operator's `tools/w03/he004/OWNER_DECISIONS.md`.

## HE-004D2: the I06 evidence composition, check_qualification and the acceptance token (`record_check`, `qualification`, `i06_evidence`, `composition`; `contracts/native-profile-v1/`, `-v2/`, `-v5/`, the v3 vectors, `contracts/i06-v3/`)

The packet (DESIGN-D2 revision 2, sha256 `8be61d58…`; owner decisions Q-HE4D2-1..11 all (a) and the monitor's Q-NPE-9 (a)
and Q-NPE-10, quoted at the end) adds the observer's qualification and acceptance logic as four pure modules that the
binary never reaches: R10's ports of native-profile v4's `check_record` and `check_migration`, native-profile v5's
`check_qualification`, and I06 v3's evidence check around I06 v1's SC00-SC15, each ending in an acceptance token, and the
composition of the two tokens, whose production entry answers unavailable until W02-PROD. Its first v5 unit (B1) moves
HE-004D1's captures onto native-profile v5; that change is the HE-004D1 section's Amendment A2. Eleven contract files
are copied byte for byte (edge records v6 and v7; provenance in `contracts/PROVENANCE.md`). The models are pinned by
digest, read as specification only where the READMEs are silent, and never copied: `native_qualification_v4.py`
(`f7c71807…`, harness-onion `887cbe7`, "NQ4"), `native_qualification_v5.py` (`d9926f4d…`, `27c54605`, "NQ5"),
`i06_backend_profile_v3.py` (`dfb00e90…`, `35b733b`, "I3M") and `i06_backend_profile.py` (`bea3c953…`, "I1M").
planeon-gate, planeon-broker, planeon-containment and planeon-writer are byte-identical; observer-sys, gate-sys,
i05-protocol, effect-gate's sources, gate-tls, `crates/gate`, B1's five logic modules, `seal.rs`, `main.rs`, `status.rs`,
`observe.rs`, `enrolled.rs`, `kernel_text.rs`, `linux_capture.rs` and HE-004C's modules are unchanged. Its rules are
R136-R147.

### Points taken from the pinned models (the READMEs are silent)

| # | Point | Model |
|---|---|---|
| Q1 | `check_record`'s order: the v4 identity; the shape step (data bound, canonical length, `record` variant); the profile binding; the boot entries; the scope and the window; the resource labels; the signed endpoints, their tuple, kinds and loopback; the policy epoch; the two inventories; per role ownership, cgroup inode, endpoints, capabilities and hook programs; executables and closures; the lifecycle subjects and the seal digest; the static closures and labels; the backend components, executables and the in-set census | NQ4 `:266-479` |
| Q2 | `check_migration`'s order: the shape step, the profile binding, the inputs' types, the attested-empty and retained-records rules, each predecessor in v1, v2, v3 order (version and validity, reboot, nonces), nonce reuse, then the nonce scan over every key and string of the profile and the record | NQ4 `:709-737` |
| Q3 | `check_qualification`'s order: `check_record`, the test-only rule, the role set, each role capture, the lifecycle capture, the backend set and each backend capture, the cross rules (process identity, inode and path identity, the worker's parent, the domain counts, the census against the role cgroups, the delegated service's two leaves, the populated flags), then `check_migration` | NQ5 `:243-298` |
| Q4 | I06 v3's wrapper: the fixture flag's type, the closed v2 record and its version, the closed W02a reference and its version, `check_record` (refusals prefixed), the reference digest, test-only agreement, the fixture gate, then I06 v1 on the projection with production meaning "not a fixture call" | I3M `:68-88` |
| Q5 | I06 v1's `check_evidence` order, SC00 to SC12's sealed set | I1M `:425-593` |
| Q6 | Python's readings the models rely on: `ipaddress.ip_address` and `str()` for endpoint and SC02 addresses (CPython 3.12.14); `str.split(" ")` for boot entries (empty words kept); `str.strip()`'s whitespace; `re.fullmatch` for the kernel-parameter and I06 v1 patterns | NQ4 `:73-76, 211-214`; I1M `:37, 183-184` |

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R136 | Scope and isolation (Q-HE4D2-4 (a), -5 (a)). No runtime wiring: no `serve` step, epoch hook, status, kernel read or system call. The four modules are unreachable from `serve` by construction (G-D2-5: their names occur outside them only as `lib.rs`'s four `pub mod` lines; the type names they define, derived at gate time, occur in no other observer source; every impl is `impl <own type> {`; no re-export; and, since PR review round 1 (R1-6), no child module: the crate's `src/` holds no directory and no logic module declares a module outside a strict test block, so nothing reaches a D2 module's items through `super::` from another file), with G-D2-7 (no planeon-observer symbol in a D2 module) and G-D1-16 as build-time corroboration (D2-4) | DESIGN-D2 §1, §9; Q-HE4D2-4, -5 (a); D2-4 |
| R137 | Contracts: 46 (edge record v6's five rows at A1, edge record v7's six at B1, three of them the v1-v3 history vectors, Q-HE4D2-3 (a)); `contracts.rs` embeds exactly five files (I06 v1's three, the v4 and v5 schemas; G-D2-2); every other registered file is read by the tests only | DESIGN-D2 §2; Q-HE4D2-3 (a) |
| R138 | Unit B1, native-profile v5 (Q-HE4D2-2 (a)): the schema load split (v4 for the record, v5 for the captures, each with its canonical pin), the v5 capture checks without the host rules, the producer without the seven host members; recorded as the HE-004D1 section's Amendment A2, D1's rows kept as history | DESIGN-D2 §4; Q-HE4D2-2 (a) |
| R139 | `check_record` (Q1): the schema's canonical pin is checked once, when `RecordSchema` is built, not per call; Python's `KeyError`, `TypeError` and `AttributeError` are `Refusal::Missing`; the IP text (`ip_text`, CPython 3.12.14's reading of the forms these contracts admit: four decimal octets without leading zeros, IPv6 groups with one `::` at most, a trailing dotted IPv4, a zone parsed then refused; RFC 5952's canonical text), the eleven kernel-parameter matchers (the `initrd=` class: letters, digits and `_ . / \ + -`, the backslash included) and the string walk are R10's own code; the in-set census's eight backend exec types are the table `BACKEND_EXEC_TYPES`, which a test holds equal to the vendored schema's constants (the model reads them from the schema; the check takes validators only); the three root literals (`CGROUP_ROOT`, `PIN_ROOT`, `INTERPRETER_TREE`) are private and exact (G-D2-6, G-D2-9). Times before 1970 refuse (D1's `utc_seconds`); a profile with no canonical encoding is `Missing`; an endpoint address given as a JSON number or boolean is "fixed canonical numeric endpoint", any other non-text R10's "not an IP address" | DESIGN-D2 §5; NQ4 `:463-464` |
| R140 | `PredecessorSchemas::from_bytes(v1, v2, v3)` checks the three canonical pins ("unreviewed vN schema") once, at construction, so the order differs from the model's only when a pin and an earlier rule fail together, which no vector does; `Histories` holds the three lists as JSON values, so "migration inputs" stays reachable; a pinned schema whose `record` variant does not load is R10's "predecessor schema does not load" | DESIGN-D2 §6.1-6.2 |
| R141 | `check_qualification(&QualificationInput, &CaptureSchema, &RecordSchema, &PredecessorSchemas, test_fixture)` in Q3's order, D1's three capture checks taking the `CheckedRecord` that `check_record` mints; on success only `QualificationAccepted { record_digest, valid_from, expires_at, fixture }`, the window in Unix seconds (parsed by the parser `check_record`'s window rule already applied). Settled at build: the test-only rule reads `testOnly` only without the fixture flag, with Python's truth value; in the two set rules a capture that is not an object is `Missing`, and a name that is not text is `Missing` when two or more captures meet the sort and the set rule's text when it is alone (Python sorts an all-numeric name list and then refuses with the text: both refuse); the backend names are `backendComponents`' keys; process, inode and path identity are compared with `py_eq` pairwise, `by_role` takes a role's last capture and the census lets a later row override, as Python's dicts do; the populated check's order cannot matter, since D1's lifecycle check already requires every cgroup it reads. The retained-capture rule (`previous`) is not ported (Q-HE4D2-8 (a)) | DESIGN-D2 §6.3-6.4; Q-HE4D2-8 (a) |
| R142 | `check_evidence` in Q4's then Q5's order, on the projection (the record without `w02aRecord`, at I06 v1's version), production meaning "not a fixture call"; `check_record`'s refusal wrapped with the prefix "SC00 W02a v4 refuses the backend record: "; I06 v1's two production-only rules ported though W02a v4 never reaches them (Q-HE4D2-10 (a)); SC02's loopback through `ip_text`, an IPv4-mapped loopback **not** loopback (stricter than CPython); `str.strip()` as R10's own copy of CPython 3.12's 29 whitespace code points; the implementation, path and digest patterns as hand-written matchers; the fixture flag's type rule is the boundary `fixture_flag(&Value)`, called before the check, which takes a `bool` (so G13, `testFixture: 1`, is replayed through R10 code); on success only `EvidenceAccepted { record_digest, evidence_digest, fixture }`. Five unpinned texts are R10's own words (DESIGN-D2 §21 counted four; the fifth, "SC00 the fixture implementation must be test-only", is seven words by spaces but nine by the span checker's tokens) | DESIGN-D2 §7, §21; Q-HE4D2-10 (a) |
| R143 | The composition (Q-HE4D2-6 (a)): `compose_fixture(EvidenceAccepted, QualificationAccepted)` consumes both tokens, refuses a token minted without the fixture flag (`ProductionTokenInFixture`) and two records (`RecordMismatch`), and makes `Composed { record_digest, evidence_digest, valid_from, expires_at }`; `compose_production(&, &)` refuses a fixture token (`FixtureTokenInProduction`) and otherwise answers `Production::Unavailable("W02-PROD")`. No production token can be made today: v4's schema admits only the test-only backend, so `check_qualification` without the flag refuses and I06 v3 refuses every production evidence record. Both entries decide through private helpers on booleans, which the module's own test drives through every branch without a token | DESIGN-D2 §8; Q-HE4D2-6 (a) |
| R144 | Caller obligations (Q-HE4D2-7 (a)): (1) a profile that the pinned proxy profile contract accepts and (2) complete v1-v3 histories are carried to W02-PROD and HE-008, D2 taking both only as test inputs; (3) the inspector obligation is D1's (NP-3); (4) the fixture flag is enforced by the tokens' flags and the two entries | DESIGN-D2 §8.3; Q-HE4D2-7 (a) |
| R145 | The replay: 413 checks. Native 262: `observer_record_replay` 216 (196 record negatives, 127 pinned texts over 44 and 69 schema refusals over 56; 11 accepted; X05-X08 and X15 under the registered v3 schema; X01-X04, the v3 vectors' positive records under `check_record`, "not a v4 record") and `observer_qualification_replay` 46 (the five v5 positives, accepted with the v1-v3 positives' records as histories, each token's digest, window and flag asserted; 19 qualification cases over 13 texts; native-profile v4's 22 migration cases). I06 151 (`observer_evidence_replay`). X01-X04 use the registered v3 positives, not R10-built values, because Q-HE4D2-3 (a) registers them (D2-2); I06 X01's v1 subject is built from the v3 positive; the v1 halves stay out. The 80 best-match refusals are localised by D1's rule, shared as `tests/schema_support`; twelve need its branch walk, because the v4 schema's `backendProfile` is a one-branch `oneOf` of constants that jsonschema's best match descends into: record R58, R59, V25, V28 and evidence E60, E61, E70, E71, G09, G10, X03, X04, each pinned by its replay | DESIGN-D2 §11; Q-HE4D2-3 (a), -10 (a); D2-2 |
| R146 | Gate rules G-D2-1..12 (`tools/gate.py`): 46 contracts (G-D2-1); the five embedded files (G-D2-2); both schema constants defined once in `contracts.rs` and named once in `CaptureSchema::embedded` (G-D2-3, G-D1-9 generalised); the four modules under B1's logic rule with D1's whitelist plus the four (G-D2-4); isolation (G-D2-5, R136); `/opt/planeon/` only in `INTERPRETER_TREE` (G-D2-6); no D2 symbol on either target (G-D2-7, item path and first crate root); the tokens (G-D2-8: one literal, in the minting function; private fields of `String`, `bool`, `u64`, `i64` or `&'static str`; no `Clone`, `Copy`, `Default`, `Hash` or serde derive, `cfg_attr` included; one impl of `&self` getters returning neither the token nor `Self`, each with the body `self.<name>` or `&self.<name>` of its own field; the token named in its file only by its struct, impl header, minting signature and literal; outside that impl, a token field reached only by its getter call (`.<field>(`), so no assignment, compound assignment, parenthesised place, `&mut`, method call or rebinding of a field (PR review round 1, R1-1); no `Self {` or `Self(` in the three token files (child modules are R136's rule, `check_observer_child_modules`); `compose_production`'s body naming none of `compose_fixture`, `Composed`, `check_qualification`, `check_evidence`; D2-1, R2-1); the two record_check roots among G-D1-5's exceptions (G-D2-9); observer-sys's `lib.rs`, `dirent.rs` and `Cargo.toml` pinned beside `kernel.rs` (G-D2-10, R4-1); the qualified constructor forms counted, empty generic arguments and a parenthesised type included, and each of `LinuxWire` and `LinuxCapture` named once in `serve`, renamed with `as` nowhere, named by no `type` item, and named in code only in its own file and inside `serve` (G-D2-11, R1-5; PR review round 1, R1-7; round 2, R2-1; round 3, R3-1); each type item read to its `;` at bracket depth 0 (round 4, R4-1); and the two home files, `linux_capture.rs` and `linux_net.rs`, pinned whole by sha256 beside the observer-sys pins (owner decision Q-D2-END), so no added associated fn, trait impl, alias, default or projection gives a second construction route (R2-2, R3-1, R4-2); these rules are textual, and `serve`'s own control flow around its one counted construction (a loop, or a closure or iterator calling it more than once) stays code review's (round 5, R5-1), beside R118's residual; the report lines (G-D2-12). `D2_LOGIC_BUILT` and `D2_TOKENS_BUILT` grew unit by unit, and G-D2-5 refuses a D2 file present before its unit builds it | DESIGN-D2 §12; D2-1, R2-1, R4-1, R1-5 |
| R147 | Tests (§15): new `d2_support`, `schema_support`, `observer_d2_contracts`, `observer_record_replay`, `observer_record_text`, `observer_evidence_replay`, `observer_qualification_replay`, `observer_composition` and `composition.rs`'s unit test. Every earlier test file is byte-identical except tools/test_gate.py and the four HE-004D1 test files that the native-profile v5 re-vendor changes (tests/d1_support/mod.rs, tests/observer_capture.rs, tests/observer_capture_replay.rs, tests/observer_capture_schema.rs) (the R1-2 wording; Amendment A2 says how each still exercises its intent) | DESIGN-D2 §15, §22 |

### Points settled at build (inside DESIGN-D2's intent)

- **The exec-type table (R139):** above; `observer_record_text` holds it equal to the vendored schema.
- **`tests/schema_support` (R145):** the localisation helpers became a shared test module in phase A for D2's replays,
  D1's rule unchanged as `localised`; B1 moved D1's capture replay onto it.
- **The twelve branch-walk localisations (R145):** listed above; each replay pins its list.
- **The fixture flag's boundary (R142):** `fixture_flag`, so G13 is replayed and counted in the 151.
- **The own-words texts (R142):** "SC00 test-only evidence refused in production" (I1M `:446`), "SC00 fixture identity
  refused in production" (`:447-448`), "SC08 W02a component keys out of range" (`:459`), "SC08 component executable not
  a canonical path: " and the name (`:469`), and "SC00 the fixture implementation must be test-only" (`:441`).
- **planeon-observer's change.** In phase A (no D2 code reachable) it changed on both targets only through link-time
  optimisation: no D2 symbol and no D2 word in any symbol; none of the D2 modules' string literals in the binary unless
  the base holds it too; the symbol differences are std and i05-protocol generic instances (`BTreeSet<String>`
  iteration emitted out of line, x86_64's `Vec<u8>::push_mut` inlined) and renumbered local suffixes and aarch64
  exception labels; `.rodata` keeps its size, `.text` -512 B (x86_64) and -128 B (aarch64). Unit B1 then changed it
  for D1's v5 re-vendor: the v5 schema's 46,190 bytes occur once, the v4 schema's still once (G-D1-16's span), the
  three "not a v5 …" texts replace v4's, the removed host texts are gone, and outside the two schema spans none of the
  seven host member names occurs. B2 and B3 left it byte-identical to B1's build.
- **B2 and B3:** `QualificationInput` holds owned values with public fields and no impl; the composition's two entries
  decide through private helpers on booleans; the logic rule's ban on `super::` and globs makes the module test import
  through `crate::composition::…`.
- **Readings of the gate rules, each at least as strict as the text:** G-D2-5's present-files rule; G-D2-7 also reads
  a symbol's first crate root; G-D2-8's field types are a closed list and `compose_production` must exist exactly once.

### Evidence

- Host tests: `cargo test` runs 102 binaries and 688 tests, all passing (base `1a0c529`: 96 and 662); the new binaries
  are `observer_d2_contracts` (5), `observer_record_replay` (2; 216 checks), `observer_record_text` (6),
  `observer_evidence_replay` (2; 151 checks), `observer_qualification_replay` (5; 46 checks) and `observer_composition`
  (4); planeon-observer's library tests go 15 → 17 (`composition`'s two). Every earlier binary keeps its count,
  `observer_capture_replay`'s one test now making 330 checks (Amendment A2).
- The gate's self-test: 317 tests (base 276; 307 before PR review round 1, whose fixes add five: R1-1's token forms,
  R1-6's three child-module cases and R1-7's spellings; round 2 adds R2-1's alias case, round 3 R3-1's forms and round 4
  R4-1's type items and Q-D2-END's two home-pin tests). Earlier items change only as the R1-2 wording says (the contracts count,
  the logic-module set and the fixtures that hold its files, the observer-sys pins, the schema constants, the root
  exceptions, the qualified constructor forms, the report lines).
- `gate.py` (both musl release builds): `he-gate: passed`; 46 contract files; 12 logic modules; 13 derived D2 type
  names; 3 tokens; G-D2-7: none of planeon-observer's 2,677 (x86_64) and 2,759 (aarch64) symbols is in a D2 module;
  G-D1-16: the v4 schema's 93,041 bytes once, at offset 298,407 (x86_64) and 237,769 (aarch64), no host path outside
  the span. planeon-gate, planeon-broker, planeon-containment and planeon-writer and their SBOMs are byte-identical to
  the base's; planeon-observer x86_64 `6300391b…` (SBOM `2a0e04ce…`), aarch64 `a2aa1000…` (SBOM `c0cd835d…`).
- The 8-word span search (every file the packet adds or changes, against the earlier packets' model and validator
  sets, every `scripts/*.py` at harness-onion `887cbe7`, `35b733b` and `27c54605`, and the documents DOSSIER-C names;
  spans also in the contracts' JSON or BPF data, `vendor/`, `.json` and `.rsp` excluded) finds, in added lines, only
  identifiers: I06 v1's ordered tables in `i06_evidence.rs`, the role-domain table in `qualification.rs`, the four T04
  proof names, contract or edge-record file paths, the packet's field names and one run of regex escapes in `gate.py`.
  Since PR review round 1 (R1-2) the contracts' README prose is no longer exempt; that exemption had hidden one comment in `record_check.rs` restating
  native-profile v4's README, now reworded with R144's phrase.
  First-run prose spans were reworded (doc comments in `record_check.rs` and `qualification.rs`, two comments in
  `capture_check.rs`); the refusal helper is `refuse_unless` and pinned texts whose neighbours matched are named
  constants.
- The §14 word list over every added or changed `.rs` line: no hit.

### Code and audit

- `crates/observer/src/`: `record_check.rs`, `i06_evidence.rs`, `qualification.rs` and `composition.rs` (logic modules,
  G-D2-4) are new; `lib.rs` (four `pub mod` lines), `contracts.rs` (the v5 schema), `capture_schema.rs`,
  `capture_check.rs` and `capture.rs` (unit B1) change. No `unsafe`, no `std::net`, no network or file access.
- `contracts/` (eleven files and PROVENANCE's section), `tools/gate.py`, `tools/test_gate.py` (R146), this section,
  Amendment A2 and `README.md`'s observer row. No manifest, lock, `vendor/`, `licenses/` or `ci/` change.

### Carried

- **HE-008 / W02-PROD:** the live composition and its inputs (the profile under the proxy profile contract; the signed
  endpoints; the complete v1-v3 histories and NP-2's ledger; the I06 evidence record), the production backend profile
  and the I06 successor bound to it, and the change to G-D2-7 when the composition is wired. Wiring it also puts
  `check_record`, and with it the record's even status sequence, on `serve`'s path (Amendment A2, R1-3).
- **HE-004-I01:** retaining a capture across cycles (the rule not ported) and per-request freshness; the capture view's
  wire form, now without a declared-field mark.
- **T04:** the four host proofs of Q-NPE-3 (b) (T04-HOST-BOOT, T04-POLICY-STABLE, T04-HOST-LOCKS, T04-BOOT-ENTRY); every
  earlier HE-004D1 T04 item stands.
- **The ClusterRole I06 successor** (its own slot, Q-NPE-5 (a)): if it re-binds the evidence, a later packet re-vendors
  D2's I06 files; if it only names the observer's grants, it changes B1's embedded closure.
- **What stays code review's:** every index guarded and every arithmetic step checked; the IP and grammar matchers equal
  to Python on inputs the vectors do not reach (their table tests are the evidence); the tokens' getters exposing nothing
  mutable.

### Owner decisions (verbatim as relayed, 2026-10-19)

> Monitor relay, owner decisions, 2026-10-19:
> - Q-HE4D2-3 = (a): widen edge v7 by 3 rows for the v1–v3 history vectors (62 rows), for the exact 413-check replay.
> - Q-HE4D2-1, 2 and 4–11 = all (a) as in DOSSIER-D2.md (b3e14e9b): build on v5, with the independent units on edge v6 now and a fallback to v4 if 252 slips; D2 carries D1's re-vendor as unit 1; no runtime wiring, and D2 stays unreachable from serve; the DESIGN-B token; caller obligations carried; the retained-capture rule not ported; I06 v3; the 413-check scope; fold in R4-1 and R1-5.
> Monitor decisions (contract details, owner-delegated; I'll tell the owner):
> - Q-NPE-9 (a): re-derive Q03 as an eighth case with its refusal unchanged, using the v5 SERVER capture. Record the scope miscount; this amends Q-NPE-4's "7" to 8.
> - Q-NPE-10: NATIVE-PROFILE-V5.

The complete messages are recorded in the operator's `tools/w03/he004/OWNER_DECISIONS.md`.

## HE-004-I01a: the observer's I01 listener, custody, request checks, quota pair and role pin (`client`, `linux_listen`, `linux_net`, `i01_service`, `i01_request`, `observer_rbac`, `enrolled`, `quota`, `observe`, `status`; gate-sys `listen_seqpacket_plain`; `contracts/seccomp-v5/`, `contracts/i06-v4/`)

The packet (DESIGN-I01A revision 6, sha256 `2d976d19…`; owner decisions Q-HE4I1-1..13 and Q-I01A-1..9, "Accept all",
recorded in the operator's `tools/w03/he004/OWNER_DECISIONS.md`, 2026-10-21) gives the observer its I01 listener and
everything that judges a peer and a request, and sends nothing: every request closes at the binding gate, which has no
binding until HE-008. Units U1-U6 also re-seal the observer with seccomp v5, keep a quota pair beside the headroom and
pin the observer's own role with I06 v4 on every snapshot. U7 (the `PV` replay) waits for edge v9. Four contract files
are copied byte for byte from edge record v8 (provenance in `contracts/PROVENANCE.md`). The I06 v4 model,
`scripts/i06_backend_profile_v4.py` (`7f97acfe…`, harness-onion `29c84b36`, "I4M"), is pinned by digest and read as
specification only. planeon-gate, planeon-broker, planeon-containment and planeon-writer are byte-identical;
observer-sys, i05-protocol, effect-gate's sources, gate-tls, `crates/gate`, B1's five logic modules and the D2 modules
are unchanged, and so are the D1 modules except `enrolled.rs`, which gains `server_identity()` (R152). Its rules are
R148-R160.

### Points taken from the pinned model (I06 v4; the design and the vectors are silent)

| # | Point | Model |
|---|---|---|
| P1 | The acceptance order: v3's IC00-IC05 on the snapshot, then RB05 on it, then RB01-RB04, RB06 and RB07 on the three lists of the same read | I4M `:248-277` |
| P2 | RB01's list reading: an object with exactly the three lists; every item an object whose metadata is an object with a plain-text name (all three lists read before the role is looked up) | I4M `:143-148`, `:188-193` |
| P3 | The shape reading shared by RB01 and RB03: unknown members (sorted, comma-joined) before `kind`/`apiVersion` (each checked only when present) before metadata beyond the name and the five server fields | I4M `:151-157` |
| P4 | RB02's reading: an absent or null `rules` is none; the count first; then rule by rule, its own reading (object, no unknown member, each list absent, null or an array of strings) and its five lists compared in the order apiGroups, resources, nonResourceURLs, verbs, resourceNames | I4M `:160-171`, `:203-212` |
| P5 | RB06 and RB07 walk the ClusterRoleBindings (the contract's skipped) and then the RoleBindings; per binding the subjects' reading, the observer named, the roleRef's reading, the contract role referenced; a RoleBinding's place carries its namespace only when that is a string | I4M `:220-236` |
| P6 | The aggregation reading: a null rule or a missing or null selector list is none; a selector matches an unlabelled object when it has no labels and every expression is NotIn or DoesNotExist; an unreadable selector refuses before a later one is read | I4M `:174-186`, `:237-246` |

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R148 | Scope. The observer listens on `/run/planeon/live-proxy/policy-observer.sock`, authenticates each peer, reads and checks each request, and closes every session: nothing is ever sent (`PeerOps` has no send; G-I01-5). New statuses 31-35 only (§14); every other I01 condition closes a session. Contracts: 50 (U1's two seccomp-v5 programs, U6's I06 v4 criteria and vectors) | DESIGN-I01A §0, §1, §14 |
| R149 | The listener. gate-sys `listen_seqpacket_plain` is `listen_seqpacket` without the sockcreate guard (the observer's socket is labelled by its own domain); no new foreign symbol. `I01Socket` (Linux, `linux_listen.rs`, pinned whole) is opened only inside `LinuxWire::new(&Sealed)` after the poller (24), its setup refusals mapped by one function to 31 (socket, address, options), 32 (bind), 33 (listen) and 34 (register). The observer never unlinks or renames a path (G-I01-1); a stale path makes `bind` refuse (32) until `ExecStartPre=` clears it as `init_t` | DESIGN-I01A §4; Q-HE4I1-5 (a) |
| R150 | The one wait. Every wire wait is `Client::wait_serving`'s (G-I01-2): it watches the service's plan (the listener only while no session is open and no backoff runs; else the session's peer), shortens the timeout to the plan's deadline, calls `serve_peer_step` once per ready I01 descriptor and `serve_peer_deadlines` once per wake. The service is attached to the client (`Option<Box<dyn PeerService>>`) and is handed the peer operations per call. One session at a time; the kernel backlog holds one more. I01 is not served during a capture set or a snapshot's CPU-bound tail | DESIGN-I01A §5; Q-HE4I1-6, Q-I01A-5 (a) |
| R151 | Listener faults: an accept error other than EAGAIN or ECONNABORTED, EPOLLERR or EPOLLHUP on the listener, or a failed re-add or removal. A fault takes the listener out of the wait for 5 s (the re-add is a deadline of the wait); an accept clears the count; the twelfth fault in a row ends the wait, the client names it, and the epoch exits 35 instead of the poller's 95. HE-008 must pair any `Restart=` with a start-rate limit | DESIGN-I01A §4, §14 |
| R152 | Custody, at accept, in HS43's order: SO_PEERCRED's uid and gid equal the record's SERVER row and SO_PEERSEC matches its `processLabel` (gate-sys `label_matches`, kernel bytes with their NUL); the pidfd is kept; `/proc/<pid>` is opened and kept, reading nothing; the pidfd is alive; through the kept directory, `stat`'s start time (the session's reference), `cgroup` equal to the line `0::/<cgroup_rel>\n` (gate-sys `same_lines`) and `attr/current` matching the record's label; an OBSERVED server's `exe` equal to `interpreterPath` exactly, and no `exe` read at all for a LABEL_BOUND one. Each message: SCM_CREDENTIALS the same pid, uid and gid, SCM_SECURITY byte-equal to SO_PEERSEC, exactly one of each control message (gate-sys `parse_control`), no truncation and no passed descriptor. Before and after each read the pidfd is alive and the start time, cgroup and label are unchanged. Every failure closes the session; none raises a status | DESIGN-I01A §6; Q-HE4I1-11, -12 (a) |
| R153 | The window. The clock is the wall second the client passes from `Wire::wall_seconds`; the interval is `[validFrom, expiresAt - 3 s)` (the capture engine's margin). Checked at accept and before each read: before `validFrom` the session closes with no latch; from `expiresAt - 3 s` any session is cut and the service stays closed until restart (a clock stepped back does not reopen it); no clock (`None`) closes without a latch. An open session is cut at the next read or deadline call, within the 2 s idle bound | DESIGN-I01A §6 |
| R154 | Not re-checked, and why: the listener's inode (no primitive; each peer is authenticated per connection, and only `init_t` can in practice unlink the path); the executable per message (SERVER's filter denies `execve` and `execveat`); the v1 inode-or-digest duty (path equality plus enrollment's fs-verity, the HS43 writer precedent) | DESIGN-I01A §6 |
| R155 | The request, in order (`i01_request`, a logic module): framing (one datagram of 1-16,384 bytes, not cut short; printable ASCII; one strict JSON value; depth at most 16 with the root at 0; no float; integers within 2^53 - 1; decoded strings printable ASCII; the bytes equal to their canonical encoding), the schema (exactly the seven members of `policy-observation-request/v1`, each in its form, `sequence` 1 to 2^53 - 1), the chain (a session's first request is sequence 1 after the all-zero digest; since nothing is answered, no later request can pass), then the binding gate, which refuses while no binding exists (I01a: always). Sessions: 2 s idle from the accept, 900 s outer. The refusal texts are R10's | DESIGN-I01A §7, §8; Q-I01A-3 (a) |
| R156 | The quota pair (`quota::quota`): per unit, the covering key with the least headroom (ties by the quota object's name, then the key's name), recorded as `floor(hard)` and `min(ceil(used), floor(hard))` in the unit's scale, so the pair never overstates the headroom and never shows `used > hard`; the chosen key's recorded values above 2^53 - 1 refuse the snapshot (89, "a recorded quota figure is above 2^53-1"), an unchosen key is never bound-checked; kept in `Observation.quota` beside `headroom` | DESIGN-I01A §9 |
| R157 | The role pin (`observer_rbac`, a logic module): in `check_snapshot`, right after `Closure::check` with only the three list bindings between and before `let dropped` and `drop(produced)` (G-I01-3), so before OR02, OR05 and OR06; a refusal is status 87 ("I06 v4's role pin refused"). The rule data is compiled in (the eight rules, the role and binding names, the API version, the roleRef, the one User subject, the five server metadata fields) and held to the vectors' `objectsPositive` by `tools/gate.py`. Pinned refusals are the vectors' texts; R10's words for the two no vector pins: "RB02 the observer ClusterRole's rules member is no array" and "RB02 the observer ClusterRole's rule N is not an object of text lists". Python's `==` on a constant text is an exact string match; the model's `_same` against the constants is exact JSON equality; `str.strip()` is R10's copy of CPython 3.12's whitespace; a lone surrogate in a name shows as U+FFFD in a refusal. RB05 on a snapshot `Closure::check` would refuse (unreachable in `observe.rs`) answers "absent" | DESIGN-I01A §10; Q-RBAC-4, Q-HE4I1-9, Q-I01A-4 (a) |
| R158 | Residuals (accepted). R116's "no way out" premise ends: a compromised observer now has a path to `planeon_server_t` (SELinux `connectto`, that domain only), although I01a sends nothing on it. A LABEL_BOUND server's executable is not checked (Q-HE4I1-11 (b), keeping the server without CAP_NET_BIND_SERVICE, is carried to HE-008 and T04). Per-connection containment rests on the cgroup line and the label; the cgroup's inode, limits, members, seccomp mode, `no_new_privs` and capabilities come from the last capture set (up to one cycle old). The pidfd and start time pin a process, not an identity. The Secret residual stays accepted; HE-008 seals an SC12 audit policy that flags an observer Secret request outside the two field-selected metadata forms, and T04 reads it (an audit event cannot see `Accept`); the `system:authenticated` limit is I06 v4's, carried to T04 | DESIGN-I01A §6, §11; Q-HE4I1-8, -13 (a) |
| R159 | Gate rules (`tools/gate.py`): 50 contracts; `OBSERVER_PROGRAMS` on seccomp v5; `linux_listen.rs` among the socket files and the whole-file pins (`linux_net.rs` re-pinned); `I01Socket` a Debug hazard; the no-panic list adds `linux_listen`, `i01_service`, `i01_request` and `observer_rbac`; `i01_request` and `observer_rbac` take B1's logic rule (`I01_LOGIC_PATHS`); `serve`'s wiring has thirteen calls (`enrolled.server_identity()` after `Enrolled::new`); G-I01-1 (no unlink, remove or rename spelling), G-I01-2 (the one wire wait and the one step call), G-I01-3 (the role pin's one call and its place), G-I01-4 (the I01 path only in `linux_listen.rs`'s constant), G-I01-5 (nothing leaves I01a), G-I01-6 (`I01Socket`'s two homes and one construction), and the role pin's constants against `objectsPositive`; each reported | DESIGN-I01A §12 |
| R160 | Tests (§15): `observer_status_i01`, `observer_i01_wait`, `observer_i01_request`, `observer_i01_service` (custody with a fake `PeerOps` and kernel-shaped labels), `observer_i01_quota`, `observer_i01_role_pin` (the 139-case I06 v4 replay: 96 of v4's own and v3's 43 snapshot cases on the v4 positive; the frozen inputs and constants; R10's texts; the rig's 87) and gate-sys's Linux-only `listen_plain`. Earlier test files change only where the design reaches them: the seal digests and counts, the fake wire's new `wait` and `PeerOps`, the quota edge of R156, and the rig's RBAC fixture (the observer's grants are now the contract role's alone) | DESIGN-I01A §15 |

### Points settled at build (inside DESIGN-I01A's intent)

- **The service's attachment (R150):** owned by the client (`serve_peers`) rather than lent per call; it still holds
  session state only. Deadlines are a second method, so `serve_peer_step` is spelled once and called once per ready
  descriptor.
- **Status 35's path (R151):** a listener failure reaches the epoch as a poll error that the client names
  (`listener_failed()`), read before the 95 mapping; a failed removal of the listener is a fault too, and any watch
  fault makes that wait zero-timeout.
- **The server identity (R152):** `Enrolled::server_identity()` refuses through `status::capture_setup` (27) for a row a
  schema-valid record cannot lack, so no new status.
- **The binding (R155):** never a service field; the gate is exercised with a test binding through `i01_request`
  directly. The idle bound runs from the accept only, since every first request closes the session.
- **The quota edge (R156):** HE-004C's `tests/observer_quota.rs` passed a pods hard of 2^53 + 2 whose headroom was
  exactly 2^53 - 1; under the chosen key's bound it now refuses with R156's text, and a hard of 2^53 - 1 passes beside
  it.
- **The role pin's object form (R157):** `object_lists` reads the vectors' (and HE-008's manifest's) three-list object;
  `observe.rs` passes the read's own lists, so that reading cannot refuse there. The composed replay reads the object
  form after the closure check and before RB05; no composed case has an unreadable form.
- **The rig's RBAC fixture (R160):** `tests/c_support`'s `positive_rbac` leaves out the observer's I06 v2 entry, so its
  grants come only from the contract role and binding the rig already adds; otherwise RB05 and RB06 refuse the rig's
  read.
- **G-I01-2 (R159):** every `wait` word counts, definitions aside (stricter than the call forms alone).
- **`ListenerSetup::Socket` (R149):** it also stands for gate-sys's two sockcreate steps, which the plain listener never
  reaches, so 31 covers every socket-stage refusal.
- **The quota tie-break (R156):** a quota object without a name sorts as the empty name.
- **`listen_plain` (R160), a departure from §15:** the test cannot accept a real peer, since a SEQPACKET client needs a
  raw `socket` call, which no test may hold; it binds, listens, sees no queued peer and EADDRINUSE on a second bind. It
  is Linux-only, and every run so far (the build host's `cargo test`, the sim and the verifier) is on macOS, where it
  holds 0 tests: the plain listener's bind, listen and EADDRINUSE behaviour has run nowhere yet. Both are carried to
  T04.

### Evidence

The heavy checkpoints ran in order under HOLD_CARGO sequencing, each on the lane monitor's word, on macOS:
- `cargo test`: 724 passed, 0 failed, in 109 test binaries. The new binaries: `observer_status_i01` 2,
  `observer_i01_wait` 7, `observer_i01_request` 4, `observer_i01_service` 11, `observer_i01_quota` 3,
  `observer_i01_role_pin` 9, and `listen_plain` 0 (Linux-only; see the settled points).
- Both musl release builds: rc 0.
- `gate.py`: the first run failed its self-test with 27 errors, all from one cause: U6's literal-aware bracket helper
  was a second module-level `bracket_end`, which replaced D1's two-argument helper. It was renamed `literal_bracket_end`
  (two lines; no other name is bound twice). After that: "he-gate: passed", self-test 332 OK, 50 contract files,
  G-I01-1..6 (G-I01-3 with 3 `let`s), the role constants (14), G-D1-16 and G-D2-7 on both targets.
- The sim (`./ci/verify-offline.sh` over the packet): rc 0, nine argv, the zero-bill scan passing, tracked files
  unchanged. planeon-gate, planeon-broker, planeon-containment and planeon-writer and their SBOMs are byte-identical to
  HE-004D2's; planeon-observer changes, by the I01a code and the seccomp-v5 programs.
- The 8-word span check against the three model files: shared spans only inside contract text (the vectors' pinned
  refusal texts and the rule data), byte-exact.

At build only `python3 -I -B` text checks ran: the contract digests and sizes, the seal constants and the BPF decode
shape, the gate-sys foreign symbols, independent mirrors of G-I01-1..6 and of the constants check over the real sources,
the serve wiring order, a python model of the request checks (56 cases), the quota choice, a python reading of
`observer_rbac.rs` over the vectors (67 object cases, 65 snapshot cases after the vectors' v3 results, 7 composed), the
8-word span check and the privacy scan.

### Code and audit

- `crates/observer/src/`: `linux_listen.rs`, `i01_service.rs`, `i01_request.rs` and `observer_rbac.rs` are new;
  `client.rs`, `linux_net.rs`, `status.rs`, `observe.rs`, `main.rs`, `lib.rs`, `enrolled.rs`, `quota.rs` and `seal.rs`
  change. gate-sys gains `listen_seqpacket_plain` in `channel.rs`. No new crate, no manifest or lock change, no
  `vendor/`, `licenses/` or `ci/` change.
- `contracts/` (four files and PROVENANCE's section), `tools/gate.py`, `tools/test_gate.py` (R159) and this section.

### Carried

- **I01b:** the response side (the answer, `observedAt` and the clock rules), generation equality across a reservation
  (HE-008's signed generation), the snapshot and scrape rate and the probe slot shared with per-request reads, the
  reuse window from the read's stamp, whether the latest SERVER capture slot feeds availability, and the idle bound's
  renewal on a request's receipt.
- **I01 successor or HE-008:** capturer authentication; per-request capture freshness and retention across cycles; the
  ADM-4 origin through I01 custody; the unavailable variant.
- **HE-008:** the binding (signed config successor); `Restart=` with a start-rate limit (status 35); `ExecStartPre=`
  clearing the socket path as `init_t`; `UMask=0177`; the I06 v4 role document and manifest check (RB00), whose objects
  carry no annotations; the SC12 audit policy; Q-HE4I1-11 (b).
- **W03 / T04:** the type transition labelling `policy-observer.sock` (without it `bind` refuses, 32); T04's checks of
  the residuals above, of the listener accepting a real peer, and a Linux run of `listen_plain` (bind, listen,
  EADDRINUSE), which no macOS run reaches.
- **The next re-pin or gate revision (PR review round 1's notes):** G-I01-5 and `check_socket_items` do not follow a
  crate alias (`use gate_sys as gs`), which only the two socket files' whole-file pins close today; the rules' textual
  limits (a split or escaped path literal, `serve_peer_deadlines` unpinned, no `unlinkat`/`renameat` words, a condition
  such as `cfg!(debug_assertions)` around the role pin's call); nothing pins that `serve` maps the wire's setup errors
  through `status::wire_setup` (31-34); the no-panic report line does not name the four I01 sources (its count, 25, is
  right).
- **What stays code review's:** every index guarded and every arithmetic step checked; the custody order inside
  `serve_peer_step`'s control flow beyond what the fake `PeerOps` records; `I01Socket`'s methods matching their
  `PeerOps` operations one to one.

## HE-004-I01A2: the I01 wire's request replay and four of HE-004-I01A's review notes (`contracts/i01-v1/`; `tests/observer_i01_pv_replay.rs`; `tools/gate.py`)

The packet is HE-004-I01a's unit U7 (DESIGN-I01A revision 6, sha256 `2d976d19…`, sections 3, 7 and 15; owner
decisions Q-HE4I1-10 (a) and Q-I01A-1; the lane monitor's Q-U7-1..3 (a) under owner delegation, 2026-10-22, recorded
in the operator's `tools/w03/he004/OWNER_DECISIONS.md`). It vendors the I01 wire's channel schema (`CS`) and vectors
(`PV`), which edge record v9 registers (harness-onion MET-ENFORCE-040), and replays `PV`'s request cases against
HE-004-I01A's request checks; with it come the cheap notes of HE-004-I01A's PR review rounds 1 and 2: R1-3, R1-5, R1-6
and R2-N5. No source under `crates/` changes: one test file is new, and `tools/gate.py`, `tools/test_gate.py`,
`contracts/` and this file change. Every binary, planeon-observer included, is expected byte-identical to
HE-004-I01A's. The validators `scripts/validate_policy_observation.py` (`ed0008be…`, "VPO") and
`scripts/validate_proxy_contract.py` (`13019446…`, "VPC") at harness-onion `6835a6ed` are pinned by digest and read as
specification only. Its rules are R161-R166.

### Points taken from the pinned validators (the design and the vectors are silent)

| # | Point | Validator |
|---|---|---|
| P1 | The binding a request names: its `bindingDigest` is `sha256:` and the SHA-256 of the binding document's canonical encoding, and its `runNonce` is the binding scope's `runNonce`. The replay's test binding is built from `PV`'s positive binding document this way | VPO `:110-111` |
| P2 | The canonical encoding: sorted keys, `,` and `:` separators and no whitespace, non-ASCII text unescaped (`ensure_ascii=False`), no non-finite number. R10's is i05-protocol's encoder, and the replay holds the two equal on the positive's binding document (the digest P1 names) | VPC `:29-30` |
| P3 | The request's own bounds beside the schema: its canonical encoding at most 16,384 bytes, depth at most 16 with the root at 0 (a member name counted one level below its object), integers within 2^53 - 1 in magnitude, only data values, and every text and member name printable ASCII. These are R155's framing rules, and on these bounds neither side is stricter for any request (an object at depth 16 with a member refuses on both); R10 also holds the bytes to their canonical encoding, which the validator, reading decoded values, does not see | VPO `:60-71`, `:87`; VPC `:104-114` |

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R161 | Scope. `contracts/i01-v1/channel.schema.json` (41,771 bytes) and `vectors.json` (14,486 bytes) are edge record v9's rows 67 and 68, byte for byte, mode 100644, at providerCommit `108e6195`, copied with `git show 6835a6ed:<providerPath>`; contracts: 52. `docs/alpha-2/POLICY_OBSERVATION_READINESS.md` is cited, not vendored (Q-EV9-1b (a)). Both files are read by the tests only: nothing in `crates/observer/src/` embeds them, and the I01 request checks (R155) are unchanged | DESIGN-I01A §3, §7; Q-HE4I1-10 (a), Q-I01A-1 |
| R162 | The replay (`observer_i01_pv_replay`, at unit level). The vendored bytes are the rows' sha256 and sizes, and `PV` holds 27 negatives: 5 on the request, 17 on the observation, 5 on the binding. `CS`'s `$defs.request` is the definition `i01_request` implements: exactly the seven members, `additionalProperties` false, the two constants, the three text forms and lengths, `sequence` from 1 to 2^53 - 1. The positive's request, encoded canonically, passes framing, the schema, a fresh session's chain and the binding gate with the test binding, and closes at the gate without one. Each request negative refuses at its own step, compared exactly: negative 1 (operation) at the schema, "another operation"; negatives 2 (`runNonce`) and 3 (`bindingDigest`) pass framing, the schema and the chain and refuse only at the gate, where a binding naming the changed member would pass them; negatives 4 (sequence 2) and 5 (a previous digest other than zero) at the chain, "a session's first request is sequence 1 after the zero digest", with the gate alone passing them. The whole check gives the same refusal with the test binding and without one. The positive's request in the vectors file's member order, with whitespace or with a line end refuses at framing (canonical form, printable bytes) | DESIGN-I01A §7, §15; review r2 I2-8, r3 I3-11 |
| R163 | The test binding's reach. `test_binding` is a function of the test binary only (`#[cfg(test)]` in `tests/observer_i01_pv_replay.rs`): it builds an `I01Binding` from `PV`'s positive binding document (P1, P2). Nothing in `crates/observer/src/` builds an `I01Binding`; the I01 service passes no binding (`i01_service.rs` calls `check_request(.., None)`) and `ObserverConfig` has no binding member, so through `serve` every request still closes at the gate (Q-I01A-3 (a)). `i01_request.rs` stays a child-free logic module (no test module is added to it) | DESIGN-I01A §7, §8; owner safety rule (2026-10-21) |
| R164 | Not replayed: `PV`'s 17 observation and 5 binding negatives, and the positive's observation and binding as documents. They also read the proxy profile, harness-onion `architecture/proxy-contract-inputs/vectors.json`, which no edge record registers (edge record v9's replay-scope note), and the observation side is I01b's. R10's own framing negatives (§15) were all built by HE-004-I01A: `observer_i01_request` (size, bytes, strict JSON, depth, floats, integers, decoded text, the non-canonical encodings, extra and missing members), `observer_i01_wait` (a datagram over 16,384 bytes cut short, other ancillary data, a passed descriptor) and `observer_i01_service` (each receive outcome closing the session); none is added | DESIGN-I01A §15; Q-EV9-1b (a) |
| R165 | Gate rules (`tools/gate.py`). Contracts: 52. R1-3: `resolved_uses` follows a source's own aliases (a rename of gate_sys itself, plain or braced, and a module or item bound under it, in chains); G-I01-5 reads the two observer socket files' use paths through it, so an import of `send` and a rename of the channel module through a crate alias refuse as their direct forms do, a `name::send` path through a name bound to the channel module refuses as `channel::send` does, and the two files hold no rename or glob of gate_sys and no `extern crate`; the socket-item rule (`check_socket_items`, all four socket files) reads its imports through `resolved_uses` and a gate_sys rename's qualified paths as gate_sys's. R1-5: `serve`'s wire construction is exactly `let wire = match LinuxWire::new(sealed) { Ok(wire) => wire, Err(error) => return status::wire_setup(&error), };` (`WIRE_SETUP_MATCH`), so its refusal keeps 24 and 31-34. R1-6: the no-panic rule's docstring and report line name the four I01 sources (`I01_NO_PANIC_BUILT`); its count is unchanged (25). Each reported | HE-004-I01A PR review r1 R1-3, R1-5, R1-6; Q-U7-2 (a) |
| R166 | Tests: the new binary `observer_i01_pv_replay` (5 tests). Self-tests: the contract table, D2's count and its missing, changed and unregistered files cover the two I01 files (52; the readiness document refuses if held); `test_g_i01_5_the_alias_forms_refuse` (the reviewer's probe and 17 kin, in both observer socket files), `test_items_through_a_crate_or_module_alias_refuse` (7 forms and a glob, in all four socket files) and `test_the_wire_s_refusal_maps_through_wire_setup` (7 departures and a spaced form); `GOOD_OBSERVER_MAIN` and `SERVE_STEPS` follow `main.rs`'s `match` form (R1-5). No earlier test binary changes | DESIGN-I01A §15 |

### Points settled at build (inside DESIGN-I01A's intent)

- **The test binding's source (R163):** it is built from the binding document rather than copied from the request, so
  the replay also checks that i05-protocol's canonical encoding is the one `PV` was written with (P2); the digest is
  `sha256:e10d89fd…`.
- **"Each negative's own refusal" (R162):** `PV` writes no refusal text, so each negative is held to the step and R10
  text of the request rule it changes, and to that step alone (the steps before it pass).
- **The validator's order (P1, R162):** VPO checks the request's binding, then the response's echo of the request, then
  the initial chain. Negatives 4 and 5 change only the request, so VPO's first failing check for them is the echo, while
  R10, which answers nothing in I01a, refuses them at the chain, the rule they target; both refuse. R10 runs its chain
  before the binding gate (DESIGN-I01A §0 item 2); no vector breaks both, so the order between the two is not replayed.
- **`#[cfg(test)]` (R163):** every `tests/` binary is built with `cfg(test)`, so the attribute only marks the test
  binding as test code; `i01_request.rs` has no test module because its logic rule keeps it child-free.
- **R1-3's form (R165):** both of the reviewer's options are taken for the observer's two socket files (aliases
  followed, and a gate_sys rename refused); effect-gate's two socket files keep their reading, with aliases followed and
  no new refusal, as no rule there named the alias forms. The real files hold no alias, so every count is unchanged.
- **R1-5's check (R165):** the optional textual check is added; it reads the whole `match` statement, so another status,
  another variable name or a changed arm refuses.
- **R2-N5:** six prose lines of the HE-004-I01a section were over 120 columns; they are reflowed with their words
  unchanged. Table rows and headings are not wrapped.

### Evidence

The heavy checkpoint (on the lane monitor's word, 2026-10-22, each step through `heavy.zsh`):
- `cargo test`: 110 binaries, 729 tests passing, 0 failing (HE-004-I01A: 109 and 724); `observer_i01_pv_replay` adds 5,
  and every earlier binary's count is unchanged.
- Both musl release builds pass. planeon-gate, planeon-broker, planeon-containment, planeon-writer and
  planeon-observer are byte-identical to HE-004-I01A's (binaries, symbols and SBOMs), as no crate source changed.
- `gate.py`: `he-gate: passed`, with 52 contract files matching the registered harness-onion bytes. Its self-test runs
  335 tests, all passing (HE-004-I01A's 332 and the three above).
- The sim: run on the packet head before the PR review (the lane monitor's word).
- The 8-word span check against VPO and VPC at `6835a6ed`, contract text excluded: 7 files, 7,517 words, no shared span.

At build only `python3 -I -B` text checks ran: the two files' sha256, sizes and modes against edge record v9's rows;
the binding document's canonical digest with the validators' encoding (`e10d89fd…`, the positive's `bindingDigest`); a
python model of the request checks over `PV`'s six request cases (the positive passing with the test binding and each
negative at the step R162 names); `CS`'s request definition against `i01_request`'s constants; `gate.py` and
`test_gate.py` parsed (335 test methods, no name bound twice); the new `WIRE_SETUP_MATCH` pattern on `main.rs`, the old
`let Ok(wire) = .. else` form and a spaced form, and `resolved_uses` and `gate_sys_aliases` on hand-made use paths; line
widths and the privacy scan.

### Code and audit

- `contracts/i01-v1/` (two files) and PROVENANCE's section; `crates/observer/tests/observer_i01_pv_replay.rs` (new);
  `tools/gate.py` and `tools/test_gate.py` (R165, R166); this section and the HE-004-I01a section's reflow. No source
  under `crates/`, no manifest or lock, no `vendor/`, `licenses/` or `ci/` change.

### Carried

- **HE-004-I01A's other review notes (Q-U7-2 (a)):** R1-4, the G-I01 rules' textual limits (a split or escaped path
  literal outside `linux_listen.rs`, a struct-literal `I01Socket` inside it, a type alias of `ConnId` or `Client` in
  `lib.rs` and a response module not named `i01_*`, `serve_peer_deadlines`' call sites, no `unlinkat`/`renameat`
  words, an `if false && ..` or `cfg!(debug_assertions)` condition around the role pin's call); R2-N2, the
  `listen_plain` point's "the verifier" among the runs so far; R2-N3, the operator's `BUILD-I01A.md` against
  MODEL_DEFINED; R2-N4, HE-004-I01A's evidence naming no commit.
- **A later edge record:** the binding and observation replays, which need `architecture/proxy-contract-inputs/` (the
  profile) registered first.
- **I01b, HE-008, W03 / T04:** unchanged from the HE-004-I01a section.
- **What stays code review's:** that no non-test source builds an `I01Binding` (no gate rule pins it; `i01_service.rs`
  passes `None`); aliases reached through another module (`crate::`, `super::` paths) are not followed, and stay closed
  by the socket-module rule, which refuses a gate_sys rename and any path to the socket modules outside the socket
  files, and by the socket files re-exporting nothing.

### Owner decisions (verbatim as relayed, 2026-10-22)

> [lane monitor] U7, monitor under owner delegation 2026-10-22, all (a):
> - Q-U7-1 (a): **HE-004-I01A2**, branch codex/he-004-i01a2-pv-replay.
> - Q-U7-2 (a): U7 as designed, plus the cheap NOTEs:
>   - R1-3, hardening G-I01 against the alias form, with self-tests;
>   - R1-5 and R1-6 docstrings;
>   - R2-N5 wraps.
>   R1-4 and R2-N2..N4 stay carried.
> - Q-U7-3 (a): the worktree on R10 main 12939ef3 via the standing ref-only R10 fetch from your own R10 worktree (log it). Write the build brief now, as light work.

The complete messages are recorded in the operator's `tools/w03/he004/OWNER_DECISIONS.md`.

## HE-004-I01B1: the I01 digest port (`contracts/i01-digests-v1/`, `contracts/i01-v1/proxy-contract-vectors.json`; `i01_digest`, `i01_admission_render`, `i01_gate`; three replays; `tools/gate.py`)

The packet is HE-004-I01b's first (DESIGN-I01B revision 3, sha256 `97bdefa6…`, sections 2, 6, 7.5 and 8; its I01B1
design section DESIGN-I01B1 revision 2, the section review's I1D-1 to I1D-12 binding; owner decision Q-HE4I1-2, the lane
monitor's Q-I01B-7..27 (a), the closure of DESIGN-I01B under Q-I01B-CAP with R-B3-A, R-B3-PIN and R-TEXT, the
HE-004-I01B1 build GO and MON-I01B1-A (a) and MON-I01B1-B (a), recorded in the operator's
`tools/w03/he004/OWNER_DECISIONS.md`). It vendors edge record v10's four rows (the I01 digest contract's definitions,
vectors and README, and the proxy-contract vectors; 56 contracts) and re-pins VPO, and it adds the contract's port as
three pure logic modules that nothing in `serve` reaches, three replays, and the I01B1 gate rules. The observer's
reachable code is unchanged, and neither musl build links the three modules (G-I01B-1's symbol check). The contract's
reference model `scripts/policy_observation_digests.py` (`01298fb5…`) and VPO (`3ac03636…`) at harness-onion `2043cc27`
are pinned by digest in PROVENANCE and read as specification only, never imported or run; VPC is not re-pinned (its
packet list changes with every packet, and the contract pins its helpers' behaviour by the helper vectors instead). Its
rules are R167-R175.

### Points taken from the pinned model (the contract's README and vectors are silent)

| # | Point | Model |
|---|---|---|
| P1 | A value holding a lone surrogate (an object's name or namespace, a member name or any document text) has no canonical encoding; the model refuses it as the key's malformed input when its canonical bytes are taken. R10 refuses it with that same text, earlier: at the first read of the value as text (`object_name`, `nonempty`) or at the digest | `projection`, `enforcement` (their `ValueError` arm) |
| P2 | The exactness walk: a float anywhere refuses first; then VPC's `_bounded` in its own order (depth first, each member's name before its value, members in document order), stopping at its first fault: a node deeper than 16, the 262,144 budget spent (a string or member name costs its code points, any other node one), or an integer past 2^53 - 1 in magnitude, checked after the node's cost. The first fault names the text | `document_bound`; VPC `_bounded` |
| P3 | Neither RBAC document can hold a number (B1 has checked every string and boolean), so the contract pins no float or integer text for `rbac` or `rbacClosureDigest`. R10 maps a float or an oversized integer there, which cannot occur, to the key's bound text | `refusal_texts`, `UNREACHABLE` |
| P4 | The model's "rbacClosureDigest: malformed input" for a missing or ill-shaped `i06` argument is unreachable in R10: the closure is I06 v1's typed, embedded closure (`Closure::embedded`), never an input | `_frozen_i06` |
| P5 | A render that yields nothing (the handed-in function returns `None`) is the key's malformed input, as an exception inside the model's render is | `projection`, `enforcement` |
| P6 | The capture gate's order: an unknown key, malformed capture data, no completed set, a required slot not `TAKEN` (for `hostPreflightDigest`, a record without a non-empty `backendComponents` object is malformed only once a completed set exists), then either age outside 0..90,000 ms | `capture_gate`, `required_slots`, `_capture` |
| P7 | The answer's composition: each projection and digest derived, the three gated values gated after they derive, each refusal or "<key>: differs from the signed value" (a projection's identity without its resourceVersion, a digest against `enforcementPins`), each text once, in key order | `observed`, `check_observation_digests` |

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R167 | Scope. `contracts/i01-digests-v1/{definitions.json, vectors.json, README.md}` and `contracts/i01-v1/proxy-contract-vectors.json` are edge record v10's rows 69-72, byte for byte, mode 100644; contracts: 56; none is embedded (`OBSERVER_EMBEDDED_CONTRACTS` stays at five). VPO is re-pinned at `2043cc27` (`3ac03636…`, replacing `ed0008be…`). Three logic modules are added, `i01_digest`, `i01_admission_render` and `i01_gate`, each a `pub mod` line in lib.rs and nothing else: no source of the observer names them or their types (G-I01B-1), so `serve` reaches none of them | DESIGN-I01B §2; Q-I01B-26 (a), Q-I01B-27 (a) |
| R168 | `i01_digest` (the contract's README sections 3-5): the seven projections and four enforcement digests from one snapshot (B1's checked lists, the read's resourceVersion, the configuration's values, ADM-4's loaded hash, the enrolled record) and the signed binding (read only for the bound names and the service-account subject). B1's producer runs first, so its refusals come first, in its order; the two RBAC documents are a second derivation over the same lists that keeps the non-resource rules B1 drops. The A2 render is handed in as a function (`&dyn Fn(&SealedAdmission) -> Option<Rendered>`), after the sealed values' checks and before the two hash equalities. Every refusal is one of the contract's 90 pinned texts, a `&'static str` written out in the module (P1-P5) | DESIGN-I01B §2; Q-I01B-16 (a); MON-I01B1-B (a) |
| R169 | `i01_gate`, the capture gate over plain data (README section 3.3, `captureGate`): the latest completed set (`LatestSet`: each slot with whether it is `TAKEN`, `scheduled_after_now`, `mono_age_ms: u64`, `wall_age_ms: i64`) or none. The required slots are `role/BROKER` (`mutationBroker`), `backend/NETWORK_POLICY_AGENT` (the network digest) and, for `hostPreflightDigest`, the five role slots, `lifecycle` and `backend/<component>` for each member of the record's `backendComponents`. A slot passes only if the set holds it and every entry of that name is taken; a component name with a lone surrogate never matches a slot. Both ages must lie in 0..=`GATE_BOUND_MS` (90,000); a start after the answer is `scheduled_after_now` and refuses. A key that is not capture-gated is its malformed input (the model's "unknown gated key" is no contract text). The texts are `i01_digest`'s (P6). The module also holds G-I01B-8's three literal pins: `ANSWER_LIMIT` 65,536 (VPO `:86-88`), `FRESHNESS_WINDOW_SECONDS` 5 (VPO `:128`) and `EXCHANGE_DEADLINE_SECONDS` 2 (Q-I01B-21 (a)); `CYCLE`, `SCRAPE_TO_SET` and `SET_BUDGET` stay in `observe.rs` and `capture.rs`. Building the facts from the capture view and the clocks is HE-004-I01B3's | DESIGN-I01B §2, §6 (G-I01B-8); F2.13; Q-I01B-13 (a), Q-I01B-21 (a) |
| R170 | `i01_admission_render`, the A2 render (Q-I01B-15 (a)): admission v3's `a2_objects` (one policy per qualification kind, the guard, one Deny binding each, in the model's order, the sealed values entering only the namespace selector, the Service allocation rule and the Pod tolerations rule), `manifest_file_bytes` (a v1 List, canonical JSON through i05-protocol's encoder) and the directory's hash over that one file named `planeon-a2.json`, reusing `admission::manifest_directory_hash`. No file is read: the observer renders | DESIGN-I01B §2; README §4.1, §5.1 |
| R171 | The replays. `observer_i01_digest_replay` (3 tests): the 16 helper vectors, the definitions pin and the 152 vectors with `i01_admission_render::render` handed in; the gate's 69 verdicts with the vectors' ms values as the ages (the replay's adapter checks the contract's capture data shape first; data of another shape, which R10's typed capture view cannot hold, is the key's malformed input, so G-20's three checks hold the adapter, not `i01_gate`); the 12 answer refusal lists and the complete I01 positive's 5 checks as the model composes them (P7), the comparison with the signed binding written in the test; 51 relations. Of the model's 320 checks, 318 are compared and 2 are refused earlier (R172). `observer_i01_render_replay` (4 tests): the render of admission v3's sealed values is the vendored `planeon-a2.json` byte for byte, with H01's and the pinned hash, and its items; each of the 9 `objects` vectors differs from it; the contract's 2 fence digests (P-UNIT, AF-01) and 3 `sealedObjects` documents (P-UNIT, AP-09, AP-11). `observer_i01_pv_replay` gains `PV_CASES`, PV's 22 binding and observation negatives as data (case, VPO rule, checker, packet), and a test holding its labels to negatives 6-27, each once; no row is replayed in I01B1 | DESIGN-I01B §2, §8.1; R-B1-13 (a); MON-I01B1-B (a) |
| R172 | RB-17's lists refuse earlier (MON-I01B1-A (a)). RB-17 deletes a ClusterRole's name; B1's `Inputs::new` refuses the lists (`ItemShape`, ClusterRoles item 1) before either RBAC value is derived, so R10 never reaches the producer's "rbac: malformed metadata", which the vector pins for `rbac` and `rbacClosureDigest`. Both are refusals and nothing is derived. The replay asserts the earlier refusal for those 2 checks | MON-I01B1-A (a) |
| R173 | Gate rules (`tools/gate.py`). G-I01B-2 (the four files' rows, PROVENANCE lines, mode and no embedding). G-I01B-1's I01B1 form: G-D2-5's construction, now one function over a module list (`module_isolation`, which G-D2-5 also calls with its own list and messages), over the three modules, with the symbol-table corroboration in G-D2-7's style (`check_i01b1_absent`). G-I01B-7: the `src/**/i01_*.rs` files are the five `I01_FILES_BUILT`, lib.rs declares exactly `OBSERVER_LIB_MODULES` (38: HE-004-I01A2's 35 and the three), each once and in file form, no other source declares a module, and the three take the logic and no-panic rules. G-I01B-8: `GATE_BOUND_MS` against `captureGate.boundMs` (the sum of its three parts), `CYCLE`, `SCRAPE_TO_SET` and `SET_BUDGET` read in place against those parts, the three literal pins with their citations, and the three modules' key-prefixed refusal texts exactly `refusalTexts`. R-B3-PIN: `check_i01b_guarded_pins` (R174). B3-1: `check_socket_module_aliases`, G-I01B-6 (e) as I1D-1 and I1D-2 state it: in every non-test source of effect-gate and the observer, a use path that is a socket module of its crate (renamed or not, its trailing `self` read as the module) or a glob through one refuses, a pub use naming one refuses, a use of a scope root alone refuses, a glob of a scope root refuses everywhere but at the top level of a crate's lib.rs (PR review round 1, R1-2), and an item import passes (today's three: effect-gate `linux_os.rs:39`, observer `linux_net.rs:35`, `main.rs:63`). The new checks run right after `check_observer_home_pins`, each printing its count | DESIGN-I01B §6; DESIGN-I01B1 §1, §2, §4; I1D-1..I1D-5, I1D-10, I1D-11 |
| R174 | R-B3-PIN in I01B1 (`I01B_GUARDED_PINS`): effect-gate's `linux_os.rs` (`88e70bf5…`) and `linux_net.rs` (`d452aa50…`) and the observer's `config.rs` (`bef5143c…`), `i01_request.rs` (`aee536e5…`), `i01_service.rs` (`b94f6daf…`) and `client.rs` (`2987e41d…`) are pinned whole at their `dd7422ed` bytes (each `cmp`-equal to `dd7422ed`, unchanged by I01B1); `linux_listen.rs` and `linux_net.rs` stay in `OBSERVER_HOME_PINS`, unchanged; `i01_answer.rs` has no directory entry (a file, a directory or a dangling symlink refuses). No entry of a guarded file's directory casefolds to a guarded name (pinned, absent or home-pinned) other than that name (`casefold_siblings`, read over each directory's listing, so its self-test runs on any file system: PR review round 1, R1-4). Each guarded module is declared once, in file form, in its crate's lib.rs (`pub mod config;`, `pub mod i01_request;`, `pub mod i01_service;`, `pub mod client;`, `pub mod linux_listen;`, `pub mod linux_net;`; effect-gate's `pub mod linux_os;`, `pub mod linux_net;`), and no source of either crate holds an inline `mod <one of them> {` (I1D-3) | R-B3-PIN; DESIGN-I01B1 §1; I1D-3, I1D-10 |
| R175 | The zero-bill allowlist (owner decision Q-I01B1-ZB, "Two exact allowlist entries"). `ci/zero_bill_scan.py`'s `CONTRACT_ALLOWLIST` gains, by exact path and sha256, `host-enforcement/contracts/i01-digests-v1/vectors.json` (`bd9f04bd…`, the vendored contract vectors, which carry the admission policy's rendered objects) and `host-enforcement/crates/observer/src/i01_admission_render.rs` (`2e23e488…`, the render, which writes the same rule text). Each is exempt from the scan's two service-type patterns only: every other pattern still applies, and a changed byte, or the same bytes at another path, fails as before. Any later edit of the render changes its bytes and must re-pin its entry in the same packet; the comment above the allowlist says so, beside Q-HE4B1-ZB's. It is the packet's one `ci/` change, and its transport and merge take the owner's approvals | Q-I01B1-ZB; MON-I01B1-FIX (iii) |

### Points settled at build (inside DESIGN-I01B's intent)

- **The closure digest re-runs the closure check and the role pin (R168):** `rbacClosureDigest` exists only after I06's
  closure check and I06 v4's role pin pass on B1's snapshot of the same lists, so `i01_digest` runs `Closure::check` and
  `observer_rbac::check_observer_snapshot` itself, as `observe.rs` runs them; the epoch's own calls are unchanged.
- **`crate::observer_rbac` under the I01 whitelist (R168):** the role pin is an I01 logic module, so `I01_LOGIC_PATHS`
  admits `crate::observer_rbac` in `i01_digest` without widening the whitelist.
- **`&'static str` refusals (R168, R169):** every refusal is a contract text written out once in `i01_digest`, including
  the capture gate's and "differs from the signed value" texts (`DigestKey::capture_not_passed`, `capture_too_old`,
  `differs`), which `i01_gate` and HE-004-I01B3 use rather than write again; G-I01B-8 holds the set to `refusalTexts`.
- **The pins (R167):** the contract's reference model is pinned in PROVENANCE (`01298fb5…`) and read as text; VPC is not
  re-pinned.
- **The capture gate's plain data (R169):** the design's `mono_age_ms: u64` cannot hold a start after the answer, so
  `scheduled_after_now` carries it (DESIGN-I01B §4.1's `CaptureFacts` field of that name); no completed set is `None`,
  and an Expired view is a set whose slots are all not taken (README section 3.3).
- **The literal pins' home (R169):** DESIGN-I01B places none of `ANSWER_LIMIT`, the freshness window and the exchange
  deadline, so all three are in `i01_gate.rs`, which G-I01B-8 reads.
- **The answer lists in the replay (R171):** the model's `check_observation_digests` is a composition (derive, gate,
  compare), so the replay writes the comparison itself over the port's values; HE-004-I01B3's `i01_answer` (windows,
  rollback, self-check, assembly, the bound) is not built, and its comparison must agree with these 12 lists and the
  complete positive.
- **G-I01B-6 (e)'s spellings (R173):** a glob through a socket module refuses beside the module itself (an item import
  is a path that continues to an item, not `self` or `*`); a `pub(crate)` use is a `pub` use; in main.rs the library's
  name is read as a scope root, so `use planeon_observer as po;` refuses. A glob of a scope root refuses everywhere but
  at the top level of a crate's lib.rs, beyond I1D-1's list of scope-root renames (PR review round 1, R1-2). The I1D-11
  matrix holds 128 cases, the unrenamed module import among its spellings (R1-7).
- **The BROKER lists' order (MON-I01B1-SPAN-2 (a); PR review round 1, R1-5):** BROKER_MEMBERS (i01_digest.rs:61) and
  BROKER_DOCUMENT (:69) list the v4 record's 20 BROKER row members and the mutationBroker document's 14 members in
  code-point order, the canonical encoding's order, not README section 4.6's (MON-I01B1-SPAN-2 (a)). Only membership
  counts: the row is checked as a closed set, and the document's members are encoded with sorted keys, so the order
  changes no refusal, no byte and no digest; CGROUP_MEMBERS keeps the README's order for the same reason.
- **G-I01B-7 (b) in file form (R173):** both of I1D-3's readings are taken: lib.rs's declarations are read only in file
  form, and `check_i01b_guarded_pins` holds the eight guarded declarations to the line-anchored form.
- **The casefold clause (R174):** it reads the pinned, the absent and the two home-pinned observer socket files' names,
  so all nine guarded names are covered.
- **`I01_FILES` (R173):** it lists the five sources and `I01_FILES_BUILT` equals it, as in HE-004-I01a; G-I01-5 reads
  the five, and its base self-test's refusal of `src/i01_digest.rs` becomes a pass, with `src/i01_answer.rs` refused in
  its place.

### Evidence

At build only `python3 -I -B` text checks ran: the four files and the guarded files against their rows and pins (each
guarded file `cmp`-equal to `dd7422ed`); the render's 17 CEL validation texts, decoded from the Rust literals and
formatted for admission v3's sealed values, against the vendored `planeon-a2.json`; the vector selections the replays
count (the 9 `objects` vectors, the 2 fence digests and 3 documents, the 22 PV labels); the new gate rules re-stated as
text and applied to the real sources (the socket-module alias rule over 60 sources with the three item imports, the five
i01_ sources and 38 lib.rs modules, the guarded pins, the 7 constants, the 90 refusal texts, the 11 type names of the
I01B1 isolation) and to the alias matrix's 120 cases; `gate.py` and `test_gate.py` parsed (361 test methods, no name
bound twice; HE-004-I01A2's 335, part 1's 6 in `I01bContractFileTests` and 20 new, in `I01b1IsolationTests` 5,
`I01b1SymbolTests` 1, `I01SourceRuleTests` 3, `I01bConstantTests` 3, `I01bGuardedPinTests` 5 and
`SocketModuleAliasTests` 3); line widths and the privacy scan.

The heavy checkpoint, on the lane monitor's word (Q-I01B1-RERUN), at `99c014ca`: `cargo test` 737 passed, 0 failed, in
112 binaries, with only the vendored ring warnings; the gate's self-test, 361 tests, OK; both musl release builds;
`he-gate: passed`, with 56 contracts and no symbol of the three I01B1 modules among planeon-observer's 2740 (x86_64) and
2822 (aarch64) symbols; the span check, 0 shared spans outside contract text and 207 in contract text. The packet commit
`6d579782` changes only the YAML. The fix for PR review round 1 (MON-I01B1-FIX) adds two self-tests,
`test_the_casefold_clause_on_a_listing` and `test_scope_root_globs_refuse_outside_a_crate_root` (363 in all, B3-11 (e)'s
count), grows the I1D-11 matrix to 128 cases and adds R175's allowlist entries. The sim and zero-bill evidence of the
final head is recorded in the PR body.

The span check's limits (PR review round 1, R1-3): three of its eight baselines are byte-identical to vendored contract
files (the digest contract's README.md and definitions.json, and admission v3's README.md), so every span they share is
contract text and they can never report one; its 0 is meaningful against VPO, the reference model, RD,
`admission_semantics_v3.py` and VPC. It reads only `host-enforcement/`, so `task-packets/` is not scanned.

### Code and audit

- `crates/observer/src/i01_digest.rs`, `i01_admission_render.rs` and `i01_gate.rs` (new) and lib.rs's three `pub mod`
  lines; `crates/observer/tests/observer_i01_digest_replay.rs` and `observer_i01_render_replay.rs` (new) and
  `observer_i01_pv_replay.rs` (the PV table); `contracts/i01-digests-v1/` and
  `contracts/i01-v1/proxy-contract-vectors.json` with PROVENANCE's section; `tools/gate.py` and `tools/test_gate.py`
  (R173, R174); `ci/zero_bill_scan.py`'s `CONTRACT_ALLOWLIST` and the comment above it (R175); the packet YAML; this
  section. No other source under `crates/`, no guarded file, no manifest or lock, no `vendor/` or `licenses/` change,
  and no other `ci/` change.

### Stated residuals

- **R-TEXT** (the monitor, verbatim): "accepted as the stated residual, in R5-1's class, recorded in MODEL_DEFINED.
  Every PR review of a pinned file must read the whole re-pinned file, not just the diff." The textual rules are
  tripwires; the pinned bytes and the PR review of the exact bytes are the guarantee. The pinned files from I01B1 on:
  effect-gate's `linux_os.rs` and `linux_net.rs`, the observer's `config.rs`, `i01_request.rs`, `i01_service.rs` and
  `client.rs` (`I01B_GUARDED_PINS`), `linux_listen.rs` and `linux_net.rs` (`OBSERVER_HOME_PINS`), and `i01_answer.rs`
  absent until HE-004-I01B3 pins it.
- **B3-12, beside R1-3's tripwire residual (R165).** Design review round 3 of DESIGN-I01B
  (`reviews/design-review-I01B-round3.json`, `f6508f2a…`), verbatim: "Not counted against the bar: these are not
  own-scope forms and lie outside G-I01B-6 (a)-(d). In effect-gate's unpinned socket files, two pre-existing R1-3
  tripwire limits pass check_socket_items. One is `pub trait Leak { fn leak(&self) -> &Conn; }`: trait items carry no
  `pub`, so PUB_ITEM never reads them. The other is `pub struct Holder<T = Conn> { pub inner: T }`: a generic default is
  not field text. The rule's docstring keeps 'a wrapper type' as code review's." Its required change: "For the monitor's
  awareness: carry them to the next gate change, or record them beside R1-3's tripwire residual. No change to I01b is
  required." Both forms stay outside `check_socket_items`; from I01B1 on each needs a change to a pinned effect-gate
  file (R174), so the whole-file pins close them, and `I01bGuardedPinTests` plants both.

### Carried

- **HE-004-I01A's PR review round 1, R1-4** (`reviews/pr-review-I01A-round1.json`, `b27fc75f…`; the monitor: "R1-4 and
  R2-N2..N4 stay carried", Q-U7-2 (a)), verbatim: "Textual limits, each closed elsewhere or harmless: G-I01-4 passes a
  split (concat!) or escaped (\x2e) socket path outside linux_listen.rs (no file but the socket files may reach
  gate_sys::channel); G-I01-6 counts only open calls, so a struct-literal I01Socket construction inside linux_listen.rs
  passes (pinned whole); G-I01-5's name rules pass a lib.rs type alias for ConnId/Client used by an i01_ file and a
  response module not named i01_*; G-I01-2 does not pin serve_peer_deadlines' call sites (it neither waits nor sends);
  G-I01-1's list omits unlinkat/renameat words (no std or gate-sys API by those names; seccomp v5 refuses the calls);
  G-I01-3 passes `if false && ..` and `if cfg!(debug_assertions) && ..` around the call. The first is caught by the
  rig's 87 tests; the debug_assertions form would pass debug-built tests and drop the pin from release binaries, a
  general class no gate rule refuses in observer sources." From I01B1 on, "a response module not named i01_*" refuses
  (G-I01B-7 (b): lib.rs's modules are exactly `OBSERVER_LIB_MODULES`), and `linux_listen.rs` stays pinned whole; the
  rest stands as stated, `serve_peer_deadlines`' call sites going to HE-004-I01B3 (G-I01B-5 (h)).
- **HE-004-I01A's PR review round 2, R2-N2..R2-N4** (`reviews/pr-review-I01A-round2.json`, `57a51248…`), verbatim:
  - R2-N2: "'every run so far (the build host's cargo test, the sim and the verifier) is on macOS' lists the verifier
    among runs so far, but this head is unpushed and the verifier has not run it. The packet's form ('which every macOS
    run, the verifier's included, skips') is exact. It understates nothing and overstates no coverage."
  - R2-N3: "R1-2's required change also asked for the accept part to be recorded as a departure in the build record. The
    in-tree record (MODEL_DEFINED) now does; BUILD-I01A.md (sha256 62cc4b70.., last written before round 1) still says
    U2 'No departure' and that the Linux-only listen_plain test runs in the sim."
  - R2-N4: "No sim has run on 574a1e2: the simmed packet is 94daf57's (sha256 e1f8212a.., the sim's packet= line), the
    new one is 63fa7b17... The delta is text only: MODEL_DEFINED.md is read by no gate rule, cargo target or
    zero_bill_scan (.md is outside its suffix set); the packet's one changed line passes zero_bill_scan's patterns
    statically and the other 15 fields are byte-identical. So the recorded results carry. Also, the Evidence names no
    commit: cargo test and both builds ran on 83272dd, gate.py's pass and the sim on 94daf57. Between those heads only
    the packet file and the two-line gate.py rename changed."
- **R2-N2..R2-N4's standing:** none asks for a change; each is recorded here as carried, and this section's evidence
  names its heads.
- **HE-004-I01A2's PR review round 1, R1-4** (`reviews/pr-review-I01A2-round1.json`, `e9859871…`; the monitor: "R1-4 →
  I01b's MODEL_DEFINED"), a different item from HE-004-I01A's R1-4, so both are carried; verbatim: "The packet YAML
  names both I01b carries: the gate rule pinning I01Binding construction to #[cfg(test)] or the production path, marked
  required (the monitor's ruling (3)), and the chain-versus-binding refusal order. In MODEL_DEFINED's HE-004-I01A2
  section, the I01Binding pin appears only under 'What stays code review's' ('no gate rule pins it'), and the refusal
  order appears only as a settled point. The in-tree record of carried items therefore does not show the ruling that the
  rule is required for I01b. Today nothing in crates/observer/src builds an I01Binding (git grep), and i01_service.rs
  passes None." Its required change: "None for the push, since the YAML and the PR body (the monitor's ruling) name it.
  I01b's packet and its MODEL_DEFINED section should record the rule as the required item." Recorded: the I01Binding pin
  is a **required** I01b item, bound as gate rules G-I01B-3 and G-I01B-4 (Q-I01B-19, binding) in HE-004-I01B2, and
  `i01_request.rs` is pinned whole from I01B1 on (R174); the chain-versus-binding order becomes unobservable in
  HE-004-I01B3, where the chain advances only after a successful send and every refusal closes (Q-I01B-20 (a)).
- **The other B3 rules** bind HE-004-I01B2 (B3-2, B3-3, B3-8, B3-9 (a), B3-11 (a) and (c)) and HE-004-I01B3 (B3-4, B3-5,
  B3-6, B3-7, B3-9 (b) and (c), B3-10, B3-11 (b) and (d)), each with round 3's `requiredChange` text as its binding
  wording (DESIGN-I01B1 section 2).
- **PR review round 1, R1-6** (`reviews/pr-review-I01B1-round1.json`, `cd8c8e9b…`), carried to HE-004-I01B3: its design
  section requires the replay to drive these 12 answer lists and the complete positive through `i01_answer` itself, not
  through the test's composition (R171).
- **Not here:** SR-1, the capture.rs entry and the SERVER-slot statement belong to HE-004-I01B3; the cfg(test)
  correction belongs to HE-004-I01B2.
- **I01B2, I01B3, HE-008, T04:** unchanged from DESIGN-I01B sections 3, 4, 5 and 8.

### Owner and monitor decisions (verbatim as relayed, 2026-10-22 and 2026-10-23)

> **2. HE-004-I01b design r3 (f6508f2a), my decision as monitor under owner delegation 2026-10-22: closed under Q-I01B-CAP, with the structural closure.**
> - **R-B3-A:** accepted. B3-1 to B3-12 are binding build rules, as proposed.
> - **B3-3:** accepted, the stricter form: `serve` occurs exactly twice in main.rs.
> - **R-B3-PIN:** accepted and binding. Each I01B packet pins by sha256, whole, every guarded file: effect-gate's linux_os.rs and linux_net.rs, and the observer's config.rs, i01_request.rs, i01_service.rs, client.rs and i01_answer.rs, beside linux_listen.rs and linux_net.rs. The textual rules become tripwires, and the pinned bytes plus PR review of the exact bytes are the guarantee.
> - **R-TEXT:** accepted as the stated residual, in R5-1's class, recorded in MODEL_DEFINED. Every PR review of a pinned file must read the whole re-pinned file, not just the diff.
> - **No r4.** I01B1's design-section review checks every B3 fix and the pins.

> [lane monitor] HE-004-I01A2 PR review r1 PASS_FOR_PUSH (e9859871) is noted. The carries are accepted, monitor under owner delegation 2026-10-22:
> - R1-4 → I01b's MODEL_DEFINED.

> - **HE-004-I01B1 build: GO**, at -j 2 with memory caps. It is cargo-heavy, so it waits for any HOLD_CARGO and runs one heavy job at a time.

> Monitor on HE-004-I01B1 part 1 (WIP a210af75, tree 6fec4209), under the owner's delegation:
> - **A, MON-I01B1-A (a):** B1's earlier `Inputs::new` refusal of RB-17's lists is accepted as R10-defined behaviour. Record it in part 2's MODEL_DEFINED, and the replay asserts it for those 2 checks.
> - **B, MON-I01B1-B (a):** the replay scope is split. Part 1 asserts the 110 checks as deferred, part 2 compares them, and the render comes in as a function.

The complete messages are recorded in the operator's `tools/w03/he004/OWNER_DECISIONS.md`.

## HE-004-I01B4: the I01 digest contract v2 re-vendor (`contracts/i01-digests-v2/`, `contracts/admission-v4/`, `contracts/i01-v2/proxy-profile-v2-vectors.json`; `i01_admission_render` on admission v4, `i01_digest` on v2; three replays; `tools/gate.py`; `ci/zero_bill_scan.py`)

The packet is LPK-1's step S3 with W3 (DESIGN-I01B4 revision 2, sha256 `3324993c…`, its section review's I4D-1 to I4D-14
binding; the lane monitor's Q-I01B4-1..12, MON-I01B4-FAMILY, Q-I01B4D-1 (a) and Q-I01B4D-2 (a), the owner's Q-I01B4-ZB
and the HE-004-I01B4 build GO, recorded in the operator's `tools/w03/he004/OWNER_DECISIONS.md`). It vendors edge record
v11's seven rows 73-79 (the I01 digest contract v2's definitions, vectors and README, admission v4's README, vectors and
sealed `planeon-a2.json`, and profile v2's vectors; 63 contracts) and re-pins VPO; it moves the A2 render to admission v4
and the digest port's schema version to v2, both in place; it moves the digest and render replays to v2 and v4, which
retires v1's, and derives W3's wire cases in the PV replay; and it adds G-I01B4-1. The three I01 modules stay unreachable
from `serve` and absent from both binaries (G-I01B-1), so no reachable code changes. The v2 model
`scripts/policy_observation_digests_v2.py` (`e1ba63d9…`, at harness-onion `f9882c1a`) and admission v4's model
`scripts/admission_semantics_v4.py` (`4da5a71d…`, at `675daccb`) are pinned by digest in PROVENANCE beside VPO
(`bbd1048a…`), read as specification only, never imported or run. Its rules are R176-R183.

### Points taken from the pinned model (P1-P7 against the v2 model)

P1-P7 (the HE-004-I01B1 section) hold against the v2 model at `e1ba63d9…` [I4D-12]: the functions they cite
(`projection`, `enforcement`, `document_bound` with VPC's `_bounded`, `refusal_texts`, `UNREACHABLE`, `_frozen_i06`,
`_capture`, `required_slots`, `capture_gate`, `observed`, `check_observation_digests`) are each defined in it under the
same name (checked as text), and the v2 model is v1's edited in eight places outside them (the contract v2's README
section 0; DOSSIER-I01B4 F2.1-F2.2). None moved, so none is re-cited. The model's three new `_check_complete` checks are
R179's.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R176 | Scope. `contracts/i01-digests-v2/{definitions.json, vectors.json, README.md}`, `contracts/admission-v4/{README.md, vectors.json, admission-manifests/planeon-a2.json}` and `contracts/i01-v2/proxy-profile-v2-vectors.json` are edge record v11's rows 73-79 (sha256 `9188980f…`, read by exact path at `f9882c1a`; its first 72 rows equal edge record v10's), byte for byte, mode 100644, each row compared key by key before any byte was copied (I4D-5); all seven were copied with `git show f9882c1a:<providerPath>`, and rows 76-79's bytes equal `675daccb`'s, their `providerCommit`. Contracts: 63; none is embedded (`OBSERVER_EMBEDDED_CONTRACTS` stays at five). VPO is re-pinned at `f9882c1a` (`bbd1048a…`, replacing `3ac03636…`, whose PROVENANCE line stays as written): only the packet list changed (against `675daccb`, as against `2043cc27`, only line 147 and the summary print at line 187 differ, and `:86-88` and `:128` read the same), and VPO stays pinned by digest (Q-I01B4-8). The held files and their readers [I4D-14]: v1's three digest files (rows 69-71), no crate test (v1's replays are retired, Q-I01B4-2), held by G-I01B-2 and the gate self-tests, and `vectors.json` also by the zero-bill test (Q-I01B4D-2 (a)); the proxy-contract vectors (row 72), no crate test, held by G-I01B-2 and the gate self-tests; admission v3's `vectors.json` (edge row 41), ADM-4's tests, the contract-bytes test and the zero-bill test; its `README.md` (row 42), the contract-bytes test; its `planeon-a2.json` (row 43), ADM-4's tests, the contract-bytes test, the zero-bill test and the render replay's v3 → v4 diff (R180). Profile v1 stays the wire's profile until W1-W4 land (profile v2's README; Q-LPK1-R2-1). R-B3-PIN in I01B4 [I4D-12]: no guarded file changes; the pins are R174's, each of the six `I01B_GUARDED_PINS` files and the two `OBSERVER_HOME_PINS` socket files `cmp`-equal to `a5d07979`, and `i01_answer.rs` has no directory entry | DESIGN-I01B4 §1, §6; Q-I01B4-2, Q-I01B4-8; I4D-5, I4D-6, I4D-12, I4D-14 |
| R177 | The render on admission v4 (§2.1; Q-I01B4-11: in place, no second module). `validations`' Pod arm changes in exactly two places: A2-POD-PULL-POLICY's two `'Always'` read `'Never'`, and a last row is appended to the Pod arm, every emptyDir bounded, `!has(object.spec.volumes) \|\| object.spec.volumes.all(v, !has(v.emptyDir) \|\| (has(v.emptyDir.sizeLimit) && !has(v.emptyDir.medium)))` (A2-POD-EMPTYDIR), each `{expression, message, reason: "Forbidden"}` as admission v4's model writes them (`:463-466`): 18 CEL rows, the Pod policy 10. The doc comments that named admission v3, its model or `2043cc27` as the rendering's source name admission v4, its model at `675daccb` and the v2 README. `render`, `manifest_file_bytes`, `a2_objects`, `SealedAdmission`, `sealed_admission` and the constants are unchanged, as are G-I01B-1's form and G-I01B-7's set. The file is re-pinned in the zero-bill allowlist (R183), so R-TEXT applies: the PR review reads it whole | DESIGN-I01B4 §2.1; Q-I01B4-11 |
| R178 | The v2 port (§3). `SCHEMA_VERSION` is `planeon.internal.policy-observation-digests/v2`; `CLOSURE_VERSION` stays `planeon.internal.policy-observation-rbac-closure/v1`, as v2's model keeps it. `i01_digest.rs`'s doc comments name the v2 README (harness-onion `f9882c1a`, edge record v11's row 75), the v2 model by digest, and admission v4's render and sealed values; "the I01 v1 answer" stays, since the wire is still I01 v1. No projection, digest, gate rule, refusal text or vector id changes: the module's diff is the constant and comment lines. `i01_gate.rs` changes in comments only, exactly I4D-11's three: the README path at :3 (`contracts/i01-digests-v2/README.md`, whose section 3.3 is still the capture gate) and "at `2043cc27`" → "at `f9882c1a`" at :30 and :34, each citation on one line and once in the file; G-I01B-8's citation strings and `I01B_LITERAL_PINS` are unchanged | DESIGN-I01B4 §3; I4D-11 |
| R179 | The digest replay on v2 (`observer_i01_digest_replay`, 4 tests; §4.1). Its inputs are rows 73-75 and 79 (`ROWS`, each sha256 and size), and its header and pin test say edge record v11's rows 73-75 and 79 [I4D-8]. The vectors' `schemaVersion` is `planeon.internal.policy-observation-digests-vectors/v2`, their `contract.path` is `architecture/policy-observation-digests-v2/definitions.json` and `contract.canonicalSha256` is `5f170f30…`, the definitions' canonical digest; the port's `SCHEMA_VERSION` is the definitions' `schemaVersion`; 90 refusal texts. The 16 helper vectors and 152 vectors replay with the v4 render handed in. The complete positive is on `qual` with 6 checks, v1's five and the sealed-namespace equality (the snapshot's `qualificationNamespace` is `planeon-qual`, the v2 model's `SEALED_NAMESPACE`, `:63`); its `binding.profileDigest` is `sha256:c212b038…` and its `request.bindingDigest` and `observation.bindingDigest` are `sha256:6e745318…`. The tally (Q-I01B4-5): (projections, enforcements, relations) = (119, 45, 51), (gates, answers, complete) = (69, 12, 6), B1's earlier refusals 2 (R172, unchanged in v2), (compared, refused earlier) = (319, 2), and 321 = 16 + 1 + 298 + 6. Outside the 321, R10-defined: profile v2's positive (row 79) equals the complete positive's profile in every member but exactly ten, the seven `policy.*Digest` and the three `capacityEntries.preexistingResourceRefs[0..2].observedDigest`, each present on both sides and differing, the members the positive's `replaced` list names for the profile; that gives row 79 its one reader (row 72 had only a pin table). Not run in R10 (the contract v2's README section 11, MON-I01S-C2-1-WORDING): the profile-schema load (`_profile_schema`), profile v2's `validate` and `precondition`, and the frozen-model file pins (`_frozen`'s FROZEN_MODELS loop, `scripts/proxy_profile_v2.py` included); so of the model's 323 checks R10's replay counts 321, and of `_check_complete`'s eight it runs six. Also not mirrored, as under v1: the model's uncounted FROZEN_INPUTS digest loop and I06 identity check (R10 embeds those bytes, G-D2-2) and its DESIGN_TEXTS coverage check; the v2 layer test's W1 assertions (VPO, profile v2 validate and precondition, P10) are harness-side (HO README section 10) | DESIGN-I01B4 §4.1; Q-I01B4-2, Q-I01B4-5; I4D-1, I4D-8 |
| R180 | The render replay on v4 (`observer_i01_render_replay`, 5 tests; §4.2). Every assertion of I01B1's v3 replay is kept with v4's values [I4D-9]: the pins (rows 77, 78 and 74, and the held v3 sealed file, `1096b3cc…`, 8,126 bytes); the render fits `i01_digest`'s render argument; the render of admission v4's sealed values {`planeon-qual`, IPv4, `10.96.0.0/12`, 300} is the vendored `planeon-a2.json` byte for byte, its hash is the pinned `manifestDirectoryHash`, H01's and H02's (`sha256:9b1ddc10…`), and its 8 objects are the file's items, 4 policies and 4 bindings; another sealed value renders other bytes and another hash; each of v4's 11 `objects` vectors (S01, S02, S03, S03b, S03c, S04, S05, S06, S06b, S06c, S06d) differs from the render; the contract v2's 2 fence digests (P-UNIT, AF-01) and 3 `sealedObjects` documents (P-UNIT, AP-09, AP-11) hold the render; the `unit` fixture's `pinnedManifestHash` and `adm4LoadedHash` are the render at `unit-namespace` (`sha256:8004085f…`), and, new, the `qual` fixture's are the render at `planeon-qual` (`9b1ddc10…`). The head layer's analogue: v4's `sealed.namespace` and `pinned.namespace` are both `planeon-qual`, the literal R179's sixth check uses. Test 5, the edit's extent: the v4 render differs from the held v3 file only in the Pod policy's validations (every other item, and every other member of the Pod policy, equal; its first 9 rows v3's, except that A2-POD-PULL-POLICY's two `'Always'` read `'Never'`; its tenth A2-POD-EMPTYDIR). Test 5 documents §2.1's extent against pinned data; it is not an independent check of the render [I4D-9] | DESIGN-I01B4 §4.2; I4D-9 |
| R181 | W3 (`observer_i01_pv_replay`, 8 tests; §4.3; Q-I01B4-4): R10-defined, with no harness-onion vector set and no edge record v12. The source is S1's complete triple (`complete` in row 74's file, pinned by its sha256 and size; HO vectors.json:23910-24559), whose `now`, `previous` (null), scope window, nonces and challenge are PV's. The derivation rule: for each of PV's negatives 6-27 (`document` observation or binding), the derived case is the triple with exactly that negative's one change, its `value` at its `path` in its `document`; nothing is recomputed, as PV's own negatives are the positive with one change and as `request_negatives` builds the request cases; the label stays PV's, and the rule label, checker and packet stay `PV_CASES`' row. The 22 derived cases are the table below. Structure checks only in I01B4 (one test): the derived cases are exactly `PV_CASES`' 22 labels, in order; each path exists in the triple's document; each value differs from the triple's value there; each derived document equals the triple's but at that one path. That each derived case still breaks the same VPO rule, and only it, is not shown: that would be harness-onion's VPO proof (Q-I01B4-4's (a), not chosen). No derived case runs against a checker in I01B4, because none exists yet. Carried [I4D-3]: W3's derived cases (R181): negative-27 is replayed against the load-time check (status 13) in HE-004-I01B2, and the 18 rows whose packet is HE-004-I01B3 against their checkers in HE-004-I01B3, each as the derived case on S1's v2 triple (row 74), with the derivation rule unchanged; each packet's design section states it and whether PV's v1 cases are also replayed. The request side (Q-I01B4D-1 (a), with I4D-4's rationale): the triple's request equals PV's positive request except at `bindingDigest` (`6e745318…` against PV's `e10d89fd…`); it passes framing, the schema, a fresh chain and `binding_gate` with the test binding built from the triple's binding (its canonical digest `6e745318…`, and the scope's `runNonce`), and PV's own test binding refuses it at the gate; PV's five request negatives, applied to the triple by the same rule, each have a value other than the triple's, and each refuses at its own step: the operation at the schema, `runNonce` and `bindingDigest` at `binding_gate`, the sequence and the previous digest at the chain. R10's canonical digest of the v2 binding is already asserted by R179's check 5; this adds framing, the schema, the chain and `binding_gate` on the triple's request | DESIGN-I01B4 §4.3, §8; Q-I01B4-4, Q-I01B4D-1 (a); I4D-3, I4D-4, I4D-13 |
| R182 | Gate rules (`tools/gate.py`). G-I01B-2's I01B4 set: `I01B_EDGE_V11_ROWS` (rows 73-79, in `I01B_EDGE_V10_ROWS`' tuple form); `check_i01b_contracts` holds both tables' files, each refusal naming its record (v10 or v11) and row, the embedding refusal covering both, and returns 11; its say line names both records; `CONTRACTS` holds 63. `I01B_DEFINITIONS` is `contracts/i01-digests-v2/definitions.json`: the section's own choice, which the rulings do not name, so that G-I01B-8 reads the file the port now reads; it changes no outcome, since v2's `refusalTexts`, `captureGate` and eleven keys equal v1's (checked), so G-I01B-8's counts stay 90 and 90,000 [I4D-10]. G-I01B4-1, the absence clause (Q-I01B4-5; I4D-1, I4D-2), `check_i01b4_replay_scope`, run right after `check_i01b_contracts` and printing its count: (a) no CONTRACTS path and no file or directory under `contracts/` has the basename `profile.schema.json` (casefolded), and no CONTRACTS digest and no file under `contracts/` is profile v2's schema by its sha256 (`e5ef3c3d…`, the v2 model's `PROFILE_SCHEMA`, `:150-151`); every `.rs` file under `crates/*/src` and `crates/*/tests` is read without comments, literals kept, and one the reader cannot lex refuses; (b) its `include_bytes!`/`include_str!` literals resolve as `check_i01b_contracts` resolves them (`posixpath.normpath` against the source's directory): exactly one, in `crates/observer/tests/observer_i01_digest_replay.rs`, resolves to row 79's file, and none in another source; row 79's file name occurs in the digest replay only in that literal, and in no other source (a `concat!` form or a runtime read included); (c) no `fn` or `mod` is named `validate_profile` or `precondition`, or has `profile_v2` in its name; (c1) no `fn`, `mod`, `struct`, `enum`, `trait`, `type`, `const`, `static` or `macro_rules` identifier, a leading `r#` stripped, casefolded with underscores removed, is `validateprofile`, `precondition` or `preconditions`, or contains `proxyprofilev2`; in (c) and (c1) a `const` followed by `fn`, `unsafe`, `extern` or `async` is a qualifier, so `[pub] const [unsafe|extern ".."] fn NAME` is read as the `fn` NAME (PR review round 1, R1-1, with a self-test for `const fn validate_profile`, `pub const fn precondition`, `pub const unsafe fn validate_profile` and `const fn preconditions`); (c2) no part of a source's path below its crate (each directory, and the file's stem), read the same way with hyphens also removed, contains `profilev2` unless it also contains `nativeprofile`; (c3) no source but the digest replay holds one of row 79's 28 distinct negative `expect` texts (read from the vendored file) or the schema's sha256. The real tree passes all of (a), (b), (c) and (c1)-(c3), and section 4.1's new test names hold no `profile_v2`. Self-tests: `I01bContractFileTests` over the eleven files (its seven `== 4` read 11; the row-number and provider-path assertions gain v11's; its docstring); the six 56 → 63 assertions with their comments; `I01B_V11_CONTRACTS`; `D2ContractCountTests` over the seven, with the v2 model as the unregistered file beside the contract v2's own; the three new prefix dicts; and `I01b4ReplayScopeTests`, 6 tests (the tree and the real files pass; the schema by name, by a CONTRACTS digest and by bytes; row 79's one reader, the include removed, doubled or beside a runtime read, and a `concat!` form; clause (c) in a src and a tests file and I4D-1's forms (1)-(5); a const fn read as its fn (the four forms in a src and a tests file) and a const still read as a const (PR review round 1, R1-1); clause (c3)). gate.py's module docstring gains an HE-004-I01B4 paragraph [I4D-10] | DESIGN-I01B4 §5; Q-I01B4-5; I4D-1, I4D-2, I4D-10 |
| R183 | The zero-bill allowlist (owner decision Q-I01B4-ZB, "Exact entries (Recommended)"), in Q-I01B1-ZB's form. `ci/zero_bill_scan.py`'s `CONTRACT_ALLOWLIST` gains, by exact path and sha256, `host-enforcement/contracts/i01-digests-v2/vectors.json` (`68eab470…`), `host-enforcement/contracts/admission-v4/vectors.json` (`5706b1a8…`) and `host-enforcement/contracts/admission-v4/admission-manifests/planeon-a2.json` (`92c21612…`), and the render's entry is re-pinned to its edited bytes (`fe856578…`, was `2e23e488…`). v1's and admission v3's entries stay while those files are held: seven entries. Each is exempt from the scan's two service-type patterns only (each of the three new files names both; v2's definitions and row 79's file name neither, and READMEs are not scanned): every other pattern still applies, and a changed byte, or the same bytes at another path, fails as before. The comment above the allowlist cites Q-I01B4-ZB beside Q-HE4B1-ZB and Q-I01B1-ZB and keeps the rule that any later edit of the render re-pins its entry in the same packet. Its test, `tests/verify/test_zero_bill_scan.py` (Q-I01B4D-2 (a)): `CONTRACTS` lists all seven files (admission v3's two first, so `CONTRACTS[1]` stays the file the exemption test rewrites; then v1's vectors, the render at its re-pinned bytes and the three new files), each passing at its pinned bytes and refusing a changed byte with both patterns; the `admission-v4/vectors.json` path with v3's bytes stays as a cross-entry case, beside the new `admission-v5/vectors.json` path no entry names [I4D-14]. It is the packet's one `ci/` change, and its transport and merge take the owner's approvals | Q-I01B4-ZB; Q-I01B4D-2 (a); I4D-14 |

### W3's derived cases (R181)

Each derived case is S1's triple with PV's one change. Digests are shortened to their first eight hex digits; `"x"×64`
is a text of 64 letters x.

| # | Label | Document: path | PV's value | The triple's value | PV_CASES' rule label (not a VPO result) | Checker | Packet |
|---|---|---|---|---|---|---|---|
| 6 | negative-6-observation-challenge | observation: challenge | `"c"×64` | `"a"×64` | response substitution | R10: i01_answer's self-check | HE-004-I01B3 |
| 7 | negative-7-observation-runNonce | observation: runNonce | `"other-run"` | `"unit-nonce"` | response substitution | R10: i01_answer's self-check | HE-004-I01B3 |
| 8 | negative-8-observation-bindingDigest | observation: bindingDigest | `"sha256:"` + `"0"×64` | `"sha256:6e745318…"` | response substitution | R10: i01_answer's self-check | HE-004-I01B3 |
| 9 | negative-9-observation-sequence | observation: sequence | `2` | `1` | response substitution | R10: i01_answer's self-check | HE-004-I01B3 |
| 10 | negative-10-observation-previousObservationDigest | observation: previousObservationDigest | `"sha256:"` + `"1"×64` | `"sha256:"` + `"0"×64` | response substitution | R10: i01_answer's self-check | HE-004-I01B3 |
| 11 | negative-11-observation-observedAt | observation: observedAt | `"2026-09-08T00:00:03Z"` | `"2026-09-08T00:00:01Z"` | stale or future | R10: self-check window | HE-004-I01B3 |
| 12 | negative-12-observation-expiresAt | observation: expiresAt | `"2026-09-08T00:00:02Z"` | `"2026-09-08T00:00:05Z"` | stale or future | R10: self-check window | HE-004-I01B3 |
| 13 | negative-13-observation-expiresAt | observation: expiresAt | `"2026-09-08T00:00:07Z"` | `"2026-09-08T00:00:05Z"` | freshness window | R10: self-check window | HE-004-I01B3 |
| 14 | negative-14-observation-namespace.uid | observation: namespace.uid | `"other-uid"` | `"unit-namespace-uid"` | observed namespace | R10: snapshot comparison and self-check | HE-004-I01B3 |
| 15 | negative-15-observation-projections.resourceQuota.projectionDigest | observation: projections.resourceQuota.projectionDigest | `"sha256:"` + `"0"×64` | `"sha256:7be2919c…"` | observed identity or digest | R10: snapshot comparison and self-check | HE-004-I01B3 |
| 16 | negative-16-observation-projections.rbac.uid | observation: projections.rbac.uid | `"other"` | `"0510ce35…"` | observed identity or digest | R10: snapshot comparison and self-check | HE-004-I01B3 |
| 17 | negative-17-observation-quota.used.configMaps | observation: quota.used.configMaps | `3` | `0` | used <= hard | R10: self-check | HE-004-I01B3 |
| 18 | negative-18-observation-quota.hard.configMaps | observation: quota.hard.configMaps | `0` | `1` | requested <= hard - used | HE-008, profile-side | `-` |
| 19 | negative-19-observation-quota.used.cpuMillis | observation: quota.used.cpuMillis | `true` | `0` | shape | R10: self-check shape | HE-004-I01B3 |
| 20 | negative-20-observation-quota.hard.cpuMillis | observation: quota.hard.cpuMillis | `9007199254740992` | `500` | shape | R10: self-check shape | HE-004-I01B3 |
| 21 | negative-21-observation-enforcement.policyGeneration | observation: enforcement.policyGeneration | `"c"×64` | `"b"×64` | enforcement proof mismatch | R10: self-check | HE-004-I01B3 |
| 22 | negative-22-observation-enforcement.hostPreflightDigest | observation: enforcement.hostPreflightDigest | `"sha256:"` + `"0"×64` | `"sha256:7d39e768…"` | enforcement proof mismatch | R10: self-check, and the snapshot comparison | HE-004-I01B3 |
| 23 | negative-23-binding-scope.tenantId | binding: scope.tenantId | `"other-tenant"` | `"unit-tenant"` | profile scope | HE-008, profile-side | `-` |
| 24 | negative-24-binding-profileDigest | binding: profileDigest | `"sha256:"` + `"0"×64` | `"sha256:c212b038…"` | profile digest | HE-008, profile-side | `-` |
| 25 | negative-25-binding-namespace.uid | binding: namespace.uid | `"other"` | `"unit-namespace-uid"` | namespace binding | R10: the snapshot comparison; HE-008 holds the profile-side half | HE-004-I01B3 |
| 26 | negative-26-binding-projections.serviceAccount.uid | binding: projections.serviceAccount.uid | `"other"` | `"unit-service-account-uid"` | policy identity | R10: the snapshot comparison; HE-008 holds the profile-side half | HE-004-I01B3 |
| 27 | negative-27-binding-scope.namespace | binding: scope.namespace | `"other"` | `"planeon-qual"` | namespace binding | R10: load-time check (status 13) | HE-004-I01B2 |

Cases 18, 23 and 24 have packet column `-` (checker: HE-008, profile-side) and are never replayed in R10 [I4D-13]. The
rule column is `PV_CASES`' label, not a VPO result. For negative-27, VPO's first failing check is the scope rule at
VPO:92 (`binding["scope"] == scope`, "independent profile scope"), in PV and in the derived case alike. As for PV's own
cases 23-27, a derived binding case changes the binding's digest, so a request naming the triple's digest fails the
gate; that is not counted as the case's checker.

### Points settled at build (inside DESIGN-I01B4's intent)

- **G-I01B4-1's readings (R182), each stricter than I4D-1's and I4D-2's text, never looser:** the schema's basename is
  casefolded; a path part drops hyphens as well as underscores, and each directory below the crate counts beside the
  file's stem (a `tests/<name>/main.rs` test root); the digest replay holds row 79's file name only in its one include
  literal, so its pin table names that file `i01-v2/, row 79`; test sources are lexed by `rust_code` as src sources are.
- **I4D-1's five forms (R182):** the self-tests plant, for form (1), `tests/profile_v2_check.rs` holding
  `fn validate(profile: &Value) -> Vec<String>` (clause (c2)), and the same under `tests/proxy-profile-v2/main.rs` and
  `src/ProfileV2.rs`; for form (2), `fn preconditions` (c1); for form (3), `fn r#precondition` (clause (c), the `r#`
  stripped); for form (4), `struct ProxyProfileV2` with `impl ProxyProfileV2 { fn validate(..) }` (c1); for form (5),
  `macro_rules! validate_profile` (c1); and `enum PRE_CONDITIONS` (c1). Not refused, as I4D-1 words the clause
  (equality for the precondition names, `proxyprofilev2` for the substring), and so stated as tripwire limits in
  R-TEXT's class: `fn check_precondition`, `fn validate_proxy_profile`, a bare `struct ProfileV2`, and a
  `let validate_profile = |..| ..;` closure, which is no item; and, among others, as (c1)-(c3), I4D-2 and the source
  glob read them, `type ProfileV2`, trait and impl names of that form, `fn check_preconditions_v2`, a negative text or
  the file name split across `concat!` pieces, and sources outside `crates/*/src` and `crates/*/tests` such as
  `build.rs` or `benches/` (PR review round 1, R1-3: the list is partial; round 2, R2-3). The review chose equality so
  that today's `LOOP_MODEL_PRECONDITION` and `events_outside_the_preconditions_change_nothing` pass; the fixture
  holds both.
- **The schema-bytes self-test (R182):** R10 holds no copy of profile v2's schema (it is not registered), so the test
  patches `PROFILE_V2_SCHEMA_SHA256` to a planted file's digest and refuses that file.
- **The render replay's pins (R180):** `PINS` holds the held v3 sealed file beside rows 77, 78 and 74, for test 5.
- **The PV replay's request steps (R181):** one function, `refuses_at_its_own_step`, holds a request negative to its own
  step, with the same assertions PV's test made inline; PV's and the triple's request negatives both call it, and
  `request_negatives_on` applies PV's request negatives to either request.
- **W3's structure test (R181)** also asserts that the triple's `now`, `previous`, scope window (`validFrom`,
  `expiresAt`), nonces (`runNonce`, `capacityNonce`) and the request's and observation's `challenge` are PV's
  (DOSSIER-I01B4 F5.6).
- **`check_i01b_contracts`' count (R182)** is the number of distinct files in its two tables, 11.

### Evidence

At build, `python3 -I -B` text checks: the base check (edge record v11's sha256 `9188980f…` and size, rows 73-79 key
by key against DESIGN-I01B4 section 1.1, each size against README-v11's table and the bytes, the first 72 rows equal
to v10's), before any byte was copied; the seven files' sha256, sizes and modes after, and rows 76-79's bytes equal at
`675daccb`; the two models' and VPO's digests and VPO's line diff; v1's and v2's definitions (`refusalTexts`,
`captureGate` and the eleven keys equal); the v3 and v4 sealed files (R180's extent); the v2 vectors (the complete
positive's digests and `replaced` list, row 79's ten differing members and 28 negative texts); W3's 22 paths and values
and the request side; each allowlisted file against both service-type patterns; and the word check (no email address,
absolute local path or legacy term in any added line outside the vendored contract files).

The heavy evidence, through `capped.zsh` at `-j 2`, one step at a time, on U5's tree (U4's head `dba40dbb` with U5's
edits), before the round-1 fix: `cargo test` 741 passed, 0 failed, in 112 binaries (the base: 737 in 112; the digest
replay 3 → 4 tests, the render replay 4 → 5, the PV replay 6 → 8), with only the vendored ring warnings; both musl
release builds (planeon-observer `d3b07259…` on x86_64 and `e61b7f02…` on aarch64, planeon-gate `f534bd63…` and
`2d62ef0a…`); `he-gate: passed`, with 63 contracts, G-I01B4-1 over 202 crate sources, and no symbol of the three I01
modules among planeon-observer's 2740 (x86_64) and 2822 (aarch64) symbols, the counts I01B1 recorded; the gate's
self-test, 368 tests (the base's 363 and `I01b4ReplayScopeTests`' 5), OK; the zero-bill scan passed; `tests/verify`, 13
tests, OK. The first gate run refused the word `include` in a digest-replay comment (`check_included_code`, which reads
comments too); the comment now names `include_bytes!`, and the sequence was re-run from `cargo test`. The span check
reads commits, so it runs on the head that holds U5; its first run, on U4's head, found three 8-word spans in the render
replay (A2-POD-EMPTYDIR's rule id written next to its CEL text, as admission v4's model writes the row), and the two are
now separate constants. On the round-1 fix's files (`f2aec1cf`): the gate's self-test, 369 tests (the base's 363 and
`I01b4ReplayScopeTests`' 6), OK; `he-gate: passed`, with 63 contracts and G-I01B4-1 over 202 crate sources; the
zero-bill scan passed; `tests/verify`, 13 tests, OK; the span check found no shared span; the sim: rc 0, 741 passed in
112 binaries, 187 s. The sim, the verify and their timings are the author's.

### Code and audit

- `contracts/i01-digests-v2/`, `contracts/admission-v4/` and `contracts/i01-v2/proxy-profile-v2-vectors.json` (seven
  files, new) with PROVENANCE's section; `crates/observer/src/i01_admission_render.rs` (R177),
  `i01_digest.rs` (`SCHEMA_VERSION` and comments, R178) and `i01_gate.rs` (three comment edits, R178);
  `crates/observer/tests/observer_i01_digest_replay.rs`, `observer_i01_render_replay.rs` and
  `observer_i01_pv_replay.rs` (R179-R181); `tools/gate.py` and `tools/test_gate.py` (R182); `ci/zero_bill_scan.py` and
  `tests/verify/test_zero_bill_scan.py` (R183); this section; the packet YAML (the author's). No guarded file, no
  `lib.rs`, `main.rs`, `observe.rs` or `capture.rs`, no `observer_admission.rs`, `observer_contracts.rs` or `c_support/`,
  no held v1 or admission v3 file, no manifest or lock, no `vendor/` or `licenses/` change, and no other `ci/` change.

### Stated residuals

- **R-TEXT** applies to the one re-pinned file I01B4 has, the render (R177, R183): the PR review reads
  `i01_admission_render.rs` whole, not only its diff. The guarded files keep R174's pins (R176).
- **G-I01B4-1's textual limits (R182):** the names and forms the clause does not read (above) stay code review's; the
  guarantee that R10 runs no profile v2 validator is the replay scope itself, R179's tally and the PR review.

### Carried

- **ADM-4's loaded hash.** It stays admission v3's (`5aa2cdec…`) in `observer_admission.rs` and `c_support`. Once
  HE-004-I01B3 makes the render live, `admissionPolicy` refuses "rendered hash differs" against a directory still loaded
  at v3 until M1 or M3 (DOSSIER-I01B4 F3.9). HE-004-I01B3's section and HE-008 carry the activation.
- **The three HE-008 cases** (18, 23 and 24) and HE-008's profile-side checks.
- **W3's derived cases [I4D-3]:** W3's derived cases (R181): negative-27 is replayed against the load-time check (status
  13) in HE-004-I01B2, and the 18 rows whose packet is HE-004-I01B3 against their checkers in HE-004-I01B3, each as the
  derived case on S1's v2 triple (row 74), with the derivation rule unchanged; each packet's design section states it
  and whether PV's v1 cases are also replayed.
- **R1-6 now reads v2 [I4D-12]:** HE-004-I01B3 drives the 12 answer lists and the complete positive (on `qual`, six
  checks) through `i01_answer`.
- **The contract v2's README section 12, carried items [I4D-12]**, quoted from
  HO:architecture/policy-observation-digests-v2/README.md:657-661:
  - "D3-1 and C1-7 (the capture gate's inputs) and Q-CB-11 (a) (no record digest in the capture verdicts) go to the
    HE-004-I01B family (R10), whose v2-file consumer is HE-004-I01B4, unchanged in substance, since the capture gate is
    v1's." They go to HE-004-I01B3, with the capture gate's inputs, unchanged in substance.
  - "Section 6's configuration successor goes to HE-004-I01B and HE-008, with HE-008 computing the three sealed
    admission values with this (v2) model at enrollment." It goes to HE-004-I01B2 and HE-008 (MON-I01B4-FAMILY).
- **W4:** its own step (Q-I01B4-10).
- **C1 and C2** gate ACTIVE, not the sealed bytes (DOSSIER-I01B4 F7.4).
- **MON-I01B4-FAMILY:** HE-004-I01B2 and HE-004-I01B3 keep the live parts, against v2's files; where DESIGN-I01B's text
  names v1 or admission v3 for them (DIB:182, DIB:716), their own sections read v2 and v4.
- **The vendored status lines:** the three vendored READMEs' status lines lag their `status.json` (DOSSIER-I01B4 F2.15,
  F9.6); they are vendored as they are, since the edge binds bytes.

### Owner and monitor decisions (verbatim as relayed, 2026-10-25)

> - **Q-1:** I01B4 next, before I01B3.
> - **Q-2:** keep v1's files held and pinned, and retire the v1 digest and render replays. Admission v3 stays for ADM-4.
> - **Q-3:** one packet.
> - **Q-4:** R10 derives W3's cases in test code from S1's triple, records them R10-defined in MODEL_DEFINED, and replays each in the packet that builds its checker. No harness-onion vector set or edge v12 for now.
> - **Q-5:** the tally assertion (compared, refused earlier) = (319, 2), plus the absence clause for profile.schema.json and any profile v2 validator.
> - **Q-6:** measure at the heavy checkpoint against I01B1's 737/112 and 201 s.
> - **Q-7, OWNER:** "Exact entries (Recommended)". ci/zero_bill_scan.py gains exact-bytes entries for contracts/i01-digests-v2/vectors.json, contracts/admission-v4/vectors.json and contracts/admission-v4/admission-manifests/planeon-a2.json, plus the render's re-pin, in Q-I01B1-ZB's form. Each is exempt from the two service-type patterns only, and the v1 and v3 entries stay while those files are held. Ref Q-I01B4-ZB. Record it verbatim.
> - **Q-8:** (a) re-pin VPO at f9882c1a (bbd1048a…), stating that only the packet list changed. The standing rule is unchanged: keep pinning VPO by digest. Stopping is a policy change I won't make in passing.
> - **Q-9:** the family reading. Record it as monitor note MON-I01B4-FAMILY.
> - **Q-10:** W4 is out of I01B4. MON-I01S-D3's note now reads "S3 with W3".
> - **Q-11:** edit the Pod rows in place, with no second module.
> - **Q-12:** a DESIGN-I01B4 section in DESIGN-I01B1's form, with its own design review through me.
> - **Every brief from now on** carries MON-I01B-DOSSIER-LIST's "no `git grep -l -e ''` listing" rule.
> - **I01B4 is gate material in R10,** because ci/zero_bill_scan.py is touched, so the owner's per-PR merge applies.

**MON-I01B4-FAMILY (monitor note, Q-9):** README section 11's live-port duties (`HO:architecture/policy-observation-digests-v2/README.md`)
are the I01B family's as a whole, as v1's README was read: I01B4 takes the v2 files, the v4 render and the replays;
I01B2 (configuration v3 and the binding) and I01B3 (the answer and the send) keep the live parts.

> - Q-I01B4D-1: (a). Also replay, now, the v2 triple's request and PV's 5 request negatives against I01A's existing checks.
> - Q-I01B4D-2: (a). The zero-bill test covers all 7 allowlist entries, including I01B1's two.

> - Q-I01B4D-1 stands as (a) with I4D-4's corrected rationale. The digest replay's complete check 5 already asserts R10's canonical digest of the v2 binding. What (a) adds is framing, the schema, the chain and binding_gate on a request that differs from PV's positive only in bindingDigest. It carries both extra assertions: (1) the triple's request equals PV's positive request except bindingDigest; (2) each of the 5 derived values differs from the triple's.
> - Q-I01B4D-2 (a) is unchanged.

> Note for later: i01_gate.rs is gate material even for comment-only edits, so the merge stays the owner's head-bound approval.

The complete messages, and the section review's I4D-1 to I4D-14 (`reviews/design-review-I01B4-round1.json`,
`e2d0c558…`), are recorded in the operator's `tools/w03/he004/` files.

## HE-004-I01B2: configuration v3 and the binding (`config.rs`, `i01_request.rs`, `i01_service.rs`, `observe.rs`, `main.rs`; five test binaries and `c_support`; `tools/gate.py`)

The packet is DESIGN-I01B rev 3's section 1 item 2 and section 3 (`97bdefa6…`, closed under Q-I01B-CAP), built as
DESIGN-I01B2 revision 3 states it (sha256 `020727f2…`): its section 2 carries round 3's B3-2, B3-3, B3-8, B3-9 (a) and
B3-11 (a) and (c) verbatim, and its sections 13 and 14 carry the two section reviews' I2D-1 to I2D-14
(`reviews/design-review-I01B2-round1.json`, `a9377d99…`) and I2E-1 to I2E-7 (`-round2.json`, `d7232e80…`) as binding
build rules, with the monitor's Q-I01B2D-1..4, its rulings on both rounds and the build GO (the operator's
`tools/w03/he004/OWNER_DECISIONS.md`, 2026-10-25). It is the first I01B packet that changes planeon-observer's reachable
code, in five places: `serve` (the v3 parse and the one `from_config` statement), `config.rs` (configuration v3, its
load-time checks and the private binding with its accessor), `i01_request.rs` (the closed binding), `i01_service.rs`
(the service holding it, `NotAnswered`) and `observe::run` (its seventh argument). planeon-gate's sources are untouched,
as are the I01 logic modules of I01B1 (G-I01B-1 keeps its I01B1 form). Every request still closes, and nothing is sent.
Its rules are R184-R196.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R184 | Configuration v3 (`planeon.observer-config/v3`, `config::FORMAT_V3`), the observer configuration successor: v2's nine members and `sealedAdmission` and `binding`, eleven, closed; signed under the unchanged domain `planeon.observer-config/v1`. v2's members keep v2's checks (`fn members`, the record's reference as `parse_with_record` checks it), with `generation` narrowed to 64 lowercase hex (`is_generation_v3`, inside R19's store-name form). `binding` is the release-listed binding document inline; since the whole configuration must be its own canonical encoding, the member is byte for byte its canonical form. `ObserverConfig::parse_v3(document: &[u8]) -> Result<(ObserverConfig, FileRef), ConfigError>` (B3-11 (c)) is the only parse `serve` calls; v1 and v2 documents refuse there (Schema, status 13: their member sets and formats differ), and a v3 document refuses in `parse` and `parse_with_record`, which stay unchanged for their tests and leave the binding `Value::Null` and `sealed` `None`. HE-008 signs v3 with the binding's expected values and the three sealed admission values, which it computes with the v2 model at enrollment; R10 parses and checks them, and compares the values from HE-004-I01B3 on | DESIGN-I01B2 §3; DIB §3.1; B3-11 (c) |
| R185 | The load-time checks, each status 13 with its own `ConfigError::Check` text (a pub constant, so a test attributes each refusal), in `parse_v3` after v2's checks and in this order, the namespaces first [I2D-8]: (1) `binding.scope.namespace` and `binding.namespace.name` both equal `qualificationNamespace` (a missing or non-text one refuses here too); (2) the binding against CS's `$defs.binding` (`contracts/i01-v1/channel.schema.json`): `config::BINDING_FORM`, a typed table written from CS's text (every object closed with each member required, the one constant `planeon.internal.policy-observation-binding/v1`, each text's code-point bounds and pattern, each projection's `namespace` a label text or null), the patterns written by hand (`TextPattern::matches`, `$` only at the end as in ECMA-262), the refusal naming the member; (3) `binding.scope.serviceAccountSubject` is `system:serviceaccount:<qualificationNamespace>:<name>`, the name of CS's class `[a-z0-9.-]+`; (4) the sealed values' forms [I2D-10], `sealedAdmission` closed: `ipFamily` exactly `IPv4` or `IPv6` (the two `ipFamilies` values the Service API has and A2-SVC-ALLOCATION compares, admission v4's model at `f9882c1a`, `:444-447`); `serviceCIDR` a network of that family in canonical text, `/` and a decimal prefix without a leading zero, every host bit zero (the v4 model's strict `ip_network`, `:346`): IPv4 as gate-sys's `parse_ipv4` reads four decimal octets without leading zeros, prefix 0..32; IPv6 in RFC 5952's lowercase compressed form, prefix 0..128, the text equal to the address's own rendering (no dotted tail); `defaultTolerationSeconds` an integer in 0..2^53-1 (the canonical subset already holds every integer there). R10-defined: the v2 model (`:282-283`, types only) and admission v4 state no form. The check names no `i01_digest` item (G-I01B-1) | DESIGN-I01B2 §4; Q-I01B2D-1 (a); I2D-8, I2D-10 |
| R186 | The binding's provenance in config.rs [B2-11 (f), B3-2, I2D-1..3, I2D-13, I2E-3, I2E-7]: a private field `binding: Value` and `pub fn binding(&self) -> &Value`, whose body is exactly `&self.binding`; the one `ObserverConfig {` literal, in `fn members`, sets `binding: Value::Null` and `sealed: None`; in `parse_v3` the local `binding` is bound once, `let binding = match root.get("binding") { .. }`, from the checked member after every load-time check, and assigned once, `config.binding = binding;`, as statements of its outermost block; config.rs names no other field or method `binding`, the checks read the member, never `config.binding()`, and config.rs names no `Self`. `ObserverConfig` derives exactly `Clone, Debug` (I2D-2; i05-protocol's `Value` derives only those), and nothing compares whole configurations (the build compiled every test so). `pub sealed: Option<SealedValues>` (Q-I01B2D-2 (a)), `SealedValues { ip_family, service_cidr, default_toleration_seconds }` deriving `Clone, Debug, PartialEq, Eq` and never `Default`, set after the checks. `c_support::config_for` builds its configuration with `ObserverConfig::parse` over a v1 test document carrying the same values and lifetime | DESIGN-I01B2 §3; Q-I01B2D-2 (a) |
| R187 | The closed binding (G-I01B-3): `#[derive(Debug, PartialEq, Eq)] pub struct I01Binding { signed_digest: String, signed_nonce: String }`, renamed from `binding_digest`/`run_nonce` (neither new word occurred in the observer before); one `impl I01Binding {` with `pub fn from_config(binding: &Value) -> Option<I01Binding>` (B3-11 (a)) and the getters `signed_digest()` and `signed_nonce()`. `from_config` gives `sha256:` and the hex SHA-256 of i05-protocol's canonical encoding of the member and its `scope.runNonce`, and `None` when the encoding fails or `scope.runNonce` is not text (status 13 in `serve`; it does not occur after R185, which requires that member). `binding_gate(request: &I01Request, binding: Option<&I01Binding>) -> Result<(), RequestRefusal>` and `check_request(bytes: &[u8], truncated: bool, chain: &mut Chain, binding: Option<&I01Binding>) -> Result<I01Request, RequestRefusal>` keep their signatures (B3-8; the `None` tests stay) and compare through the getters. `i01_request.rs` stays a logic module with its whitelist unchanged (`i05_protocol::sha256` was on it) | DESIGN-I01B2 §6; DIB §3.4; B3-8, B3-11 (a) |
| R188 | The service: `I01Service` holds a private `binding: I01Binding`, `pub fn new(server: ServerIdentity, binding: I01Binding) -> I01Service`; the gate arm calls `check_request(bytes, false, &mut session.chain, Some(&self.binding))`: a refusal closes as `Closed::Request(refusal)`, as before, and a request that passes closes as the new `Closed::NotAnswered`. Nothing is answered or sent (no send path exists until HE-004-I01B3; G-I01-5 stands). `observe::run` takes `binding: I01Binding` seventh and hands it to `I01Service::new(server, binding)`. Q-I01A-3 (a)'s comment is replaced | DESIGN-I01B2 §6; B3-9 (a) |
| R189 | `serve`'s wiring, fourteen calls in order: `signed_config::load(`, `ObserverConfig::parse_v3(`, `config::check_lifetime(`, `I01Binding::from_config(`, `credentials::observer_inputs(`, `client_config(`, `CaptureSchema::embedded(`, `enrolled::load_record(`, `Enrolled::new(`, `enrolled.server_identity(`, `LinuxWire::new(`, `LinuxCapture::new(`, `Closure::embedded(`, `observe::run(`. Call 1 is the statement `let document = match signed_config::load() { Ok(document) => document, Err(error) => return status::config_load(&error), };`, call 2 `let Ok((config, record_ref)) = ObserverConfig::parse_v3(&document) else { return status::CONFIG_CHECK };`, followed by `drop(document);`, and call 4 `let Some(binding) = I01Binding::from_config(config.binding()) else { return status::CONFIG_CHECK };`, each a statement of `serve`'s outermost block; `observe::run(wire, config, tls, closure, captures, server, binding)`; `serve` imports `planeon_observer::i01_request::I01Binding` | DESIGN-I01B2 §5; DIB §3.3; I2D-4 (1), I2E-1, I2E-2 |
| R190 | Gate rule G-I01B-3, `check_i01b_binding` (6 clauses, each its own function, over the observer's non-test sources as `observer_code` reads them): (i) one `struct I01Binding` in i01_request.rs, its fields exactly the two private texts, its attributes exactly one derive of {Debug, PartialEq, Eq}; (iii) every impl header naming I01Binding is i01_request.rs's one `impl I01Binding {`, holding exactly `from_config` and the two getters with bodies `&self.signed_digest` and `&self.signed_nonce`, and no const, type or static; (ii) `\bI01Binding(?:::\s*<\s*>)?\s*\{` once outside the definition and the impl header, inside `fn from_config`, no `Self {` or `Self(` in i01_request.rs, and in no other source; (iv) outside that impl, `.signed_digest` and `.signed_nonce` only as getter calls; (v) no `as` rename and no `type` item naming it; (vi) the word six times, at `struct`, `impl`, and the three exact signatures (from_config's position 3, binding_gate's and check_request's positions 5 and 6) and the one literal. Its say line prints the count | DIB §6 G-I01B-3; B3-8, B3-11 (a) |
| R191 | Gate rule G-I01B-4, `check_i01b_constructor` (13 clauses; each of (b1)-(b6) and (c1)-(c4) its own function, so that exactly one can be disabled): (a) the word `from_config` twice in the crate (`fn from_config(` inside `impl I01Binding {`; `serve`'s pinned statement, outermost); (b) in main.rs `\bserve\s*\(` twice (B2-10) and the word `serve` twice (B3-3), and `observe::run(`'s seven arguments (the fourteen calls, the refused v1 and v2 parses and the imports stay `check_observer_serve`'s and the seal-order grammar's); (b1) the pinned load statement once [I2E-1]; (b2) `document` 5 times: 3 in the outermost statement holding `signed_config::load(`, 1 in the outermost statement holding `parse_v3`, 1 in `drop(document);`, an outermost statement after it [I2E-2 (i)]; (b3) `config` not before `::` 5 times: once each in the outermost statement holding `parse_v3`, `config::check_lifetime(&config, `, the from_config statement's `config.binding()`, `credentials::observer_inputs(&config.credentials)` and `observe::run(`'s second argument [I2E-2 (ii)]; (b4) every match of the load and parse pins an outermost statement, load before parse [I2E-2 (iii)]; (b5) the pinned parse statement once [I2D-4 (1)]; (b6) `parse_v3` twice over every observer source with use declarations kept, its definition inside `impl ObserverConfig {` and once inside `serve` [I2E-2 (iv)]; (c) the private field, the accessor and its body, and `\bObserverConfig(?:::\s*<\s*>)?\s*\{` once outside the definition and impl headers, inside `fn members`, holding `binding: Value::Null` [B3-2]; (c1) no use declaration renames ObserverConfig with `as` and no `type` item at any nesting (associated types included) names it, crate-wide [I2D-1, I2E-5]; (c2) the dot form `\.\s*(?:r#)?binding\b` twice in config.rs, once in the accessor's body and once in `parse_v3`'s [I2D-13]; (c3) in `parse_v3`'s body the word `binding`, dot forms and `field:` names in struct expressions and patterns set aside, twice: the pattern of the one outermost `let binding = ..;` and the right side of the one outermost `config.binding = binding;` after it [I2D-3, I2E-3]; (c4) no word `Self` in config.rs [I2E-7]. Its say line prints the count | DIB §6 G-I01B-4; DESIGN-I01B2 §5, §7; B3-2, B3-3; I2D-1, I2D-3, I2D-4 (1), I2D-13; I2E-1..3, I2E-5, I2E-7 |
| R192 | The self-tests (388, the base's 369 and 19): `I01BindingRuleTests` (18) over a fixture of main.rs's `serve`, config.rs's accessor and `parse_v3`, i01_request.rs's closed binding and the two sources that carry it: the fixture and the real sources pass; DIB §7.1's P3-1..P3-7, SR-2, N2-1, N2-1b and round 3's X3-1..X3-4 refuse under G-I01B-3; §7.2's P4-1..P4-6, N2-2, N2-2b, the two positives and the two wiring cases, and round 3's X4-1, X4-2, X4-3, X4-3b, X4-4, X4-5, X4-6 under G-I01B-4; the 35 NEW-n and H-n rows (`I01B2_ROWS`), one test per sub-clause, each refused with its own sub-clause's message (I2E-4); and the records' own spellings where a row departs from them. `ObserverServeV1ParseTests` gains the v2 parse's refusal (1). I2D-9's sites: `SERVE_STEPS` (fourteen, the wire step `SERVE_STEPS[10]`), the five `check_observer_serve(..) == 14`, the name list, `GOOD_OBSERVER_MAIN`'s parse line, from_config statement, `observe::run(` line and import, the v1 refusal, and `I01bGuardedPinTests`' digests. The mutation proof (the build's scratch `mutation_proof.py`, reading `I01B2_ROWS` and the fixture through `i01b2_tree`) shows each of the 35 refused by the full G-I01B-4 with its own sub-clause's message and passing with only that sub-clause's function a no-op | DESIGN-I01B2 §7; I2D-9, I2D-12; I2E-4 |
| R193 | R-B3-PIN in I01B2: `config.rs` (`173b7adf…`), `i01_request.rs` (`e87c1e44…`) and `i01_service.rs` (`56a07477…`) are re-pinned in `I01B_GUARDED_PINS` at I01B2's bytes; effect-gate's `linux_os.rs` and `linux_net.rs`, `client.rs`, and `OBSERVER_HOME_PINS`' `linux_listen.rs` and `linux_net.rs` keep their pins and bytes; `i01_answer.rs` stays absent. R-TEXT: the PR review reads the three re-pinned files whole, and `serve` and `observe::run` whole beside them | DESIGN-I01B2 §1; R-B3-PIN; R-TEXT |
| R194 | The cfg(test) correction (DIB §8.5, §3.4): test code inside `src/` lives only in strict `#[cfg(test)] mod tests` blocks, which `observer_code` blanks; any other `cfg(test)` item is read as non-test code, so a non-strict `#[cfg(test)] fn` calling `from_config` counts (P4-6), and a call in a strict block passes (the positive) | DESIGN-I01B2 §6, §9 |
| R195 | PV case 27 replayed (Q-I01B2D-3 (a), `observer_config_v3`): PV's own case and W3's derived case on S1's v2 triple (row 74, R181's derivation rule unchanged: the triple's binding with PV's one change, `scope.namespace` → `"other"`), each as a v3 document for its qualification namespace (`unit-namespace`, `planeon-qual`): the unmutated document parses; the mutated one refuses with the namespace check's own text; with the form and the sealed values also broken, it still refuses there, and the same document unmutated refuses at the form (the namespaces first); each document's `qualificationNamespace` equals its binding's `namespace.name`, and the subject's namespace segment matches. `PV_CASES`' row stays; the PV replay's carried sentence says I01B2 replayed case 27. I01B4's carried obligation for negative-27 is discharged | DESIGN-I01B2 §8; Q-I01B2D-3 (a); I2D-8; R181 |
| R196 | The sealed values fail closed (Q-I01B2D-2 (a), judged in round 1): a forged sealed value changes only the A2 render's hash, and HE-004-I01B3 accepts the render only if its hash equals both anchors, ADM-4's loaded hash (from the `Adm4Record`) and the binding's `enforcementPins.admissionFenceDigest` (now from the signed configuration through `config.binding()`); `pinnedManifestHash` is not an anchor, since it is a pub field. Nothing reads `config.sealed` in I01B2 | DESIGN-I01B2 §3; Q-I01B2D-2 (a); I2D-5 |

### Superseded and discharged [I2D-11]

- **R163 is superseded:** `I01Binding` is closed and no test builds it from fields; every binding comes from
  `I01Binding::from_config`, and `serve` builds the production one from the signed configuration's checked member; the
  service passes `Some(&self.binding)`, so a request naming the configuration's binding passes the gate and closes as
  `NotAnswered`.
- **HE-004-I01A2's PR review round 1, R1-4 is discharged:** the required I01Binding pin is G-I01B-3 and G-I01B-4 (R190,
  R191). The chain-versus-binding order stays as recorded (unobservable from HE-004-I01B3).
- **I01B4's other carried items stand** (ADM-4's loaded hash, the HE-008 cases, the 18 W3 rows, R1-6 on v2, W4, C1 and
  C2, the vendored status lines). Of README section 11's live-port duties, MON-I01B4-FAMILY reads: "I01B2 (configuration
  v3 and the binding) and I01B3 (the answer and the send) keep the live parts". I01B2 takes the configuration successor
  (R184) and the binding's pin (R187-R191); the rest are I01B3's.

### Points settled at build (inside DESIGN-I01B2's intent)

- **The 35 rows' spellings (R192):** each row plants its record's form so that only its own sub-clause refuses it, as
  the mutation proof requires; where the record's own spelling also breaks another place, the row keeps that place and
  `test_the_review_records_own_spellings_refuse` holds the record's spelling refused by G-I01B-4: H1 keeps `Ok(document)`
  and reads it once in the arm that returns the literal (the record's `Ok(_)` also drops a `document` word, (b2)); H2 and
  H2b write `let mut document = document;` after the pinned load statement (the record's `let mut document = match ..`
  also breaks the load pin, (b1)); H2c rewrites `Ok(mut document)` in a second match after the pinned load statement;
  NEW-3a parses a literal chosen by `document.is_empty()` (the record's `parse_v3(b"..")` also drops a `document` word);
  H10 wraps the pinned parse statement alone in a bare block (the record's `let (config, record_ref) = { .. }` also adds
  `config` words, (b3)); NEW-4a is the helper alone and NEW-4b the rebinding alone (I2E-4). Some rows do not compile as
  Rust; the rules are textual.
- **The positional counts (R191):** (b2) and (b3) locate the load and parse statements as the outermost statements
  holding `signed_config::load(` and `parse_v3`, so each count is independent of the pins (b1), (b5); with them, the five
  places are the pinned ones. (b4) is vacuous for a pin that does not match, which (b1) or (b5) refuses.
- **(c3)'s readings:** a `field:` name is a `binding` followed by one `:` and preceded by `{` or `,` (I2E-4); a `binding`
  after a dot, with or without `r#`, is (c2)'s. A closure parameter after another, `|x, binding: T|`, reads as a field
  name; it can only stand beside a nested assignment, which (c3)'s outermost-statement clause or (c2)'s count refuses.
- **(c1)'s reading:** renames are read in use declarations crate-wide (`ObserverConfig as` in the use tree), type items at
  any nesting; a qualified path `<T as Trait>` is not a rename.
- **The table's keywords:** CS's `$defs.binding` uses nine keyword names (`type`, `additionalProperties`, `required`,
  `properties`, `const`, `minLength`, `maxLength`, `pattern`, `oneOf`) and seven distinct patterns; `observer_config_v3`
  holds the table to them all. The design's "eight keywords" reads `required` and `properties` as one closed object.
- **G-I01B-3's order:** (i), (iii), (ii), (iv), (v), (vi), so an impl naming I01Binding in another file refuses at (iii)
  (P3-3's message) before (ii) reads its header as a literal.
- **N2-2b's second planting** (a second `config.binding = v;` outside `parse_v3`) refuses at (c2), the dot-form clause the
  restated (c) splits out; its other two refuse at (c).
- **I2D-3's test** asserts `from_config`'s digest and nonce from U2 on, when the closed binding exists; U1 asserted the
  member's identity alone.
- **`from_config` over a non-object, or without `scope.runNonce` text, gives `None`** (`observer_i01_request` holds five
  such values).

### Evidence

At build, `python3 -I -B` text checks: the brief's and the design's digests; CS's `$defs.binding` (nine keyword names,
seven patterns), PV's positive binding and negative 27, S1's triple's binding and admission v4's `sealed`, read before
the test held them; the inventory (`git diff --stat 330e9d83` names exactly the fourteen paths of this section's code
list); and the word check (no email address, absolute local path or legacy term in any of the packet's 2461 added
lines, 2477 with this paragraph).

The heavy evidence, through `capped.zsh` at `-j 2`, one step at a time, on U4's tree (U3's head `d651be4a` with this
section): `cargo test` 753 passed, 0 failed, in 113 binaries (the base: 741 in 112; `observer_config_v3`'s 12 are new,
and the `NotAnswered` case sits in an existing service test), 77 s (143 s at U2, with the compile), with only the
vendored ring warnings; both musl release builds; `he-gate: passed`, with 63 contracts, G-I01B-3's 6 and G-I01B-4's 13
clauses, the fourteen wiring calls, no symbol of the three I01 logic modules among planeon-observer's 2755 (x86_64) and
2837 (aarch64) symbols (G-I01B-1), and G-D1-16's exempt span once on each target; planeon-observer `6a800325…` (x86_64)
and `b2c37007…` (aarch64), planeon-gate `f534bd63…` and `2d62ef0a…`, the values I01B4 recorded; the gate's self-test,
388 tests (the base's 369 and 19), OK; the mutation proof, 35 of 35 rows refused by the full G-I01B-4 with their own
sub-clause's message and passing with only that sub-clause's function a no-op. The span check reads commits, so it runs
on this unit's head, beside the zero-bill scan and `tests/verify`; their results are in the build record. The sim, the
verify and their timings are the author's.

### Code and audit

- `crates/observer/src/config.rs` (R184-R186), `i01_request.rs` (R187), `i01_service.rs` and `observe.rs` (R188),
  `main.rs` (R189); `crates/observer/tests/observer_config_v3.rs` (new, 12 tests), `observer_i01_request.rs`,
  `observer_i01_pv_replay.rs`, `observer_i01_service.rs`, `observer_i01_wait.rs` and `c_support/mod.rs`;
  `tools/gate.py` and `tools/test_gate.py` (R190-R193); this section. No other test file, no `lib.rs`, `capture.rs`,
  `client.rs`, socket file or I01 logic module but `i01_request.rs`, no contract, no `ci/` path, no manifest or lock.
  planeon-gate's sources are untouched.

### Stated residuals

- **R-TEXT** for the three re-pinned files and for `serve` and `observe::run`: the PR review reads them whole. H4e (the
  one `let binding` bound from a value other than the member) is R-TEXT's and I2D-3's test's (I2E-6), and so is an
  input-triggered substitution inside `parse_v3`.
- **The textual rules' limits:** G-I01B-3 and G-I01B-4 read text, not Rust; what they do not read stays code review's in
  R5-1's class, beside the whole-file pins.

### Carried

- **To HE-004-I01B3:** I2D-5's four conditions on the sealed values, verbatim: "(i) the sealed values reach only
  i01_digest's rendered, through DigestSnapshot.configuration built in the pinned derive statement, and nothing else
  reads config.sealed or calls sealed_admission; (ii) adm4_loaded_hash comes from the Adm4Record, never from config;
  (iii) derive compares AdmissionFenceDigest with config.binding()'s enforcementPins.admissionFenceDigest; (iv) `sealed:
  None` maps to an absent sealedAdmission member (malformed, refused), never to a default." Also the 18 W3 rows, B3-4..B3-7,
  B3-9 (b) and (c), B3-10, B3-11 (b) and (d), SR-1, the SERVER-slot statement, the capture.rs entry, the sealed values'
  use (DIB:306) and R1-6 on v2.
- **To HE-008:** signing configuration v3, the binding's expected values and the three sealed values; cases 18, 23 and 24.

### Owner and monitor decisions (verbatim as relayed, 2026-10-25)

> Ruling, monitor under the owner's 2026-10-22 delegation; record it verbatim: **GO (a).** Write the DESIGN-I01B2 section yourself, in DESIGN-I01B1/I01B4's form, from:
> - DIB rev 3 §2-§3;
> - round 3's B3 texts, carried verbatim per I1D-9;
> - I01B4's Carried list.

> - **Q-I01B2D-1: (a).** A typed check in config.rs from CS's $defs.binding, held by a test to CS's text. No new embedded contract; G-D2-2 is unchanged.
> - **Q-I01B2D-2: (a).** `pub sealed: Option<SealedValues>`, None in `fn members`, set in parse_v3. The review must judge your fail-closed argument explicitly: a forged value changes only the render hash, which fails closed. If it finds a path where a forged sealed value is accepted, that's MAJOR, and the choice comes back to me.
> - **Q-I01B2D-3: (a).** Replay both PV's own case 27 and W3's derived case 27, each as a v3 document refused at 13.
> - **Q-I01B2D-4: (a).** Gate material: the owner's per-PR, head-bound merge. On transport approval: if the verifier asks for the owner's approval on the PR head, as it did for #25 and #26, I'll put it to the owner then, whether or not ci/ changes.

> - **I2D-1, I2D-2 and I2D-3 adopted as you recommend:**
>   - the alias/`type` clause, with self-tests X4-7 and X4-8;
>   - the derive is exactly `Clone, Debug`;
>   - `binding` is bound once, with its test.
> - **I2D-4: option (1).** Pin serve's parse statement whole (spacing free). The word parse_v3 occurs exactly twice in the non-test sources, and `document` and `config` are each bound once in serve's body, with self-tests for NEW-3 and NEW-4. It widens gate material by two clauses, which is in scope for this gate-material packet, and it closes an unsigned-binding route at the binary's root.
> - **Q-D1:** add the reviewer's point. The test holds the check's whole table to CS's text, each pattern tested at its boundaries.
> - **I2D-5..14:** fold them as build rules. I2D-14's drop is right; transport approval stays my call if the verifier asks.

> - **I2E-1 and I2E-3:** adopted as written.
> - **I2E-2:** the positional word-count form: (i) document 5, (ii) config-not-followed-by-:: 5 at the named places, (iii) both pinned statements outermost and in order, (iv) the parse_v3 count over observer_code with use declarations kept.
> - **I2E-4..7:** folded as build rules. I2E-5: associated types count as type items, and renames are read crate-wide. I2E-7: "no Self" is a gate check in config.rs.
> - **Self-tests:** every NEW-n and H-n form is a mandatory self-test, each refused with its own clause's message, in one row per sub-clause. Each one must also be proven to pass against the gate without its clause, as R1-1's test was, so every refusal is shown to come from its own clause. H4e stays with R-TEXT and I2D-3's test, as §13 says.

> GO for the HE-004-I01B2 build.

The complete messages are recorded in the operator's `tools/w03/he004/OWNER_DECISIONS.md`.

## HE-004-I01B3: the answer logic, unreachable (`i01_answer.rs`, `lib.rs`; three test binaries; `tools/gate.py`)

The packet is DESIGN-I01B rev 3's section 4 as the owner's Q-I01B3-SPLIT divides it: HE-004-I01B3 is `i01_answer` and the
derivations, still unreachable (I01B1's shape: no new reachable source, and, as in HE-004-I01B1, planeon-observer's bytes
change through the optimiser; R206); HE-004-I01B5 is the pushes, the send path and
the five re-pins (I01B2's shape). It is built as DESIGN-I01B3 revision 4 states it (sha256 `78a0ae38…`): its section 2
carries round 3's B3-6 (3), B3-7's `Derived` half and the signature and fields B3-6 (1) and (2) will pin, and its
sections 14-16 carry the three section reviews' I3D-1 to I3D-12 (`reviews/design-review-I01B3-round1.json`,
`b6534197…`), I3E-1 to I3E-10 (`-round2.json`, `1fc81f5a…`) and I3F-1 to I3F-7 (`-round3.json`, `33e8fa97…`) as binding
build rules, with the monitor's Q-I01B3-1..13, Q-I01B3D-1..3, its rulings on the three rounds and the build GO (the
operator's `tools/w03/he004/OWNER_DECISIONS.md`, 2026-10-25). `i01_answer` is a pure logic module that nothing in `serve`
reaches (G-I01B-1's I01B3 form); planeon-observer's reachable code and planeon-gate's sources are unchanged. Its rules are
R197-R210.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R197 | `i01_answer`'s derivations and whitelist. `derive(inputs: &Inputs, resource_version: &Value, configuration: &Value, adm4_loaded_hash: &Value, record: &Value, closure: &Closure, binding: &Value, quota: &Value, generation: &str, not_before: u64, not_after: u64) -> Result<Derived, &'static str>` (Q-1c (a)) takes plain data, each input named from its live source in HE-004-I01B5's pinned statement; it builds one `DigestSnapshot` and derives every projection and enforcement digest (`i01_admission_render::render` handed in), each kept as its value or its refusal text, and compares nothing (Q-I01B3D-1 (a)). `Derived` also holds the namespace member `{name, uid, resourceVersion}` (the one Namespace that `configuration.qualificationNamespace` names, its metadata's name and uid, the read's resourceVersion text [I3D-9 (d)]); the signed binding with its digest (`sha256::prefixed` of its canonical bytes) and its `scope.runNonce`, computed as `I01Binding`'s constructor computes them without naming it (B3-6 (3), so G-I01B-4 (a) still counts that word twice); the record and its `host.bootId`; the quota pair; the generation; and the scope, record and configuration windows. `derive` refuses only a `Derived` it cannot build [I3D-9 (a)]: a binding without canonical bytes or a text `scope.runNonce` ("request binding"); a binding or record scope window missing or not canonical UTC text ("answer outside its windows"); a record without a text `host.bootId` (VPO's generic text, since no observation can be assembled); a namespace member that cannot be composed ("observed namespace"). The module's whitelist is `I01_LOGIC_PATHS` plus exactly `crate::kernel_text::utc_text` and `crate::kernel_text::utc_seconds` (Q-1e (a)), in its own `LOGIC_MODULES` entry; `I01_LOGIC_NAMES` does not gain it [I3D-9 (e)] | DESIGN-I01B3 §3, §3.1; Q-1c, Q-1e (a); Q-I01B3D-1 (a); I3D-9 |
| R198 | `CaptureFacts { completed, expired, scheduled_after_now, slots, mono_age_ms, wall_age_ms, record_digest }` keeps DIB's fields for B3-6 (2)'s pin in I01B5, and is mapped to `i01_gate::capture_gate`'s input (Q-1 (a)): `completed` false gives `None`; `expired` gives a set whose slots are all not taken (the contract's README section 3.3); otherwise a `LatestSet` over the slots, `scheduled_after_now` and the two ages. The record `Value` is `Derived`'s. `record_digest` is no gate input (Q-CB-11 (a)); the answer compares it (R199) | §3.2; Q-1 (a) |
| R199 | `refusals(derived: &Derived, facts: &CaptureFacts) -> Vec<&'static str>` is the one composition of the answer lists (Q-1d (a); R1-6), the model's `observed` followed by `check_observation_digests`: per key in key order, the derivation's refusal; else, for a gated key, the capture gate's; else "<key>: differs from the signed value" (the identity without `resourceVersion` against `projections`, Python equality; the digest against `enforcementPins`); each text once. `answer(derived: &Derived, checked: &I01Request, facts: &CaptureFacts, wall_ms: u64, last_observed: Option<u64>) -> Result<Vec<u8>, &'static str>` runs DIB section 4.3 step 6 in this order, each refusal closing: (1) `checked`'s `bindingDigest` and `runNonce` are `Derived`'s ("request binding"; B3-6 (3)); (2) the first text of `refusals`; (3) `facts.record_digest` is the derived `hostPreflightDigest`, which is the signed pin ("capture record digest differs"); (4) one reading `W` = `wall_ms` and `now` = `W` / 1000: `observedAt` = `utc_text(now)`, at or after the scope's, the record's and the configuration's starts, and `expiresAt` = min(`observedAt` + `i01_gate::FRESHNESS_WINDOW_SECONDS`, the scope's end, the record's end less `RECORD_EXPIRY_MARGIN_SECONDS`, the configuration's `notAfter`), after `observedAt` ("answer outside its windows"); `RECORD_EXPIRY_MARGIN_SECONDS` = 3 is R10-defined (DIB section 4.3 step 6's 3 s) [I3D-9 (c)]; (5) `observedAt` not before `last_observed`, both whole seconds ("answer clock rollback") [I3D-9 (b)]; (6) the 14 members, `schemaVersion` CS's const `planeon.internal.policy-observation/v1` [I3E-9], `observerBootId` the record's `host.bootId`, `policyGeneration` the generation; (7) VPO's observation rules without the chain rules (R200's rule function in `Skip` mode) on `Derived`'s signed binding at `now` [I3D-1, I3D-5, I3E-7]; (8) the canonical bytes, at most `i01_gate::ANSWER_LIMIT` ("observation bytes exceeded"). The chain is the session's in I01B5 (`Chain` plus `session.sent`): the skip covers "initial chain", "chain gap" and "restart, drift or reused challenge", and step 5 replaces "clock rollback". DIB section 4.3 step 7's pinned statement is unchanged for I01B5 | §3.3, §3.4; Q-1d (a); I3D-1, I3D-5, I3D-9, I3E-7..9 |
| R200 | `self_check(observation: &Value, request: &I01Request, binding: &Value, now: u64, previous: Option<&Value>) -> Result<(), &'static str>` keeps VPO's decision and rule order exactly, for `previous` absent or given (the monitor's ruling on revision 3), over VPO's observation rules (`validate_messages`' observation side, harness-onion `scripts/validate_policy_observation.py:107-134` at `f9882c1a`). One private rule function, shared with `answer`, takes `(observation, request, binding, now, mode)`, its mode the private `ChainMode::Vpo(Option<&Value>)` or `ChainMode::Skip`. Its order: the shape in `_shape`'s order (VPC's `_bounded`, read as `i01_digest::exactness`, which decides as it does, floats refused; `_ascii_fields`; the canonical bytes at most 65,536, with that rule's label; `$defs.observation`, written by hand from CS, `format` unasserted as VPO's validator leaves it); "observed identity or digest"; "observed namespace"; "request binding"; "response substitution"; the chain rules by mode (`previous` shaped first, then "chain gap", "restart, drift or reused challenge" and "clock rollback"; or "initial chain"; or none); "stale or future"; "freshness window"; "enforcement proof mismatch"; the `used <= hard` half of "actual quota headroom". The binding's `scope` stands for VPO's profile scope, which VPO holds equal to it (:91-92); the profile-side rules (the `requested` half, the profile scope and digest, "policy identity", :90-106) stay HE-008's. VPO's public outcome for every failing rule is its generic text (VPC's `_require` raises `ValueError`, which `validate_messages` catches, :136-138); R10 returns the first failing rule's `_require` label (13 of the 14 texts), and VPO's generic text for every shape failure and every value VPO would fail to read (a missing member, a time `_time` does not read). The decision equals VPO's on every input whose binding, request and profile pass VPO's other rules: the signed binding is CS-checked at load (R185) and the request by its schema | §3.4; Q-I01B3D-2 (a); I3D-1, I3E-2, I3E-7; the monitor's rulings on revision 3 and round 3 |
| R201 | The 17 texts (G-I01B-8; I3D-7, I3E-3), each a line-anchored `pub const <NAME>_TEXT: &str` in `i01_answer.rs` with its citation in the doc comment above it: VPO's 14, cited by their line ranges at `f9882c1a` (:77, :138 for the generic text, :107-108, :109, :110-111, :112-113, :114-115, :116-121, :122-124, :125, :126-127, :128, :129-130, :131-134); and three R10-defined texts, each with its reason: "capture record digest differs" (step 3: the capture set's record digest is not the derived and signed `hostPreflightDigest`); "answer outside its windows" (step 4: no instant lies inside every window, or a window cannot be read at derive); "answer clock rollback" (step 5: `observedAt` before the session's last one; distinct from VPO's "clock rollback", which needs `previous`) | §5; Q-I01B3D-2 (a); I3D-7, I3E-2, I3E-3 |
| R202 | VPC's `_time` (`scripts/validate_proxy_contract.py:98-101`): `strptime` with the form `%Y-%m-%dT%H:%M:%SZ`, its `strftime` required to give the value back, reads, on the reference reading (VPO with `%Y` zero-padded to four digits, as on macOS, the verifier's platform), every canonical UTC text of the years 0001 to 9999, before 1970 included. The residual platform dependence (PR review round 1's R1-3): where `%Y` is not zero-padded (glibc with an older CPython), `strftime` writes the years 0001-0999 without their leading zeros, so VPO refuses them and R10 accepts them; this is reachable only through a binding `scope.validFrom` or a previous `observedAt` before year 1000. `kernel_text::utc_seconds` reads 1970 to 9999, so `i01_answer` reads an earlier year (1 to 1969) 2,000 years later with `utc_seconds` (five 400-year Gregorian cycles, 730,485 days, keep every date's validity and every difference) and moves it back; a time is i64 seconds from the epoch. Without it a scope or a previous observation dated before 1970 would be VPO's pass and R10's refusal, a decision difference the monitor's ruling makes MAJOR. `derive` reads the windows the same way | §3.4's decision rule; settled at build |
| R203 | The key consts and the non-text literals [I3F-2, I3F-3]: 37 line-anchored `pub const KEY_<NAME>: &str`, each pinned with its value (`I01B3_KEY_CONSTS`): the observation's 14 members, the namespace member's and a projection's six, the quota pair's two and its six units, `policyGeneration`, the binding's `scope`, `validFrom` and `enforcementPins`, the record's `host` and `bootId`, the configuration's `qualificationNamespace`, a listed object's `metadata`, and `schemaVersion`'s value. The `sha256:` prefix comes only from `sha256::prefixed`, and the digest form from `crate::i01_request::ZERO_DIGEST`'s own bytes; the patterns' character classes are written with byte literals, no string. The stated limit [I3F-1]: a text that reaches a refusal through a local (a `KEY_` value, a slice or str method of a text, `Default::default()`) is R-TEXT's and the tests' expected texts, and so are the two forms PR review round 1 left inside it: H8-11, a helper other than the rule helper returning `Err(<param>)`, called with a `KEY_` const, and H8-15, the `?` operator on an I01B1 result whose error is a contract text; the PR review reads every refusal path whole and confirms each text is the pinned one | §5; I3F-1..3; the monitor's ruling on round 3 |
| R204 | Gate rule G-I01B-9, `check_i01b_derived` (7 clauses, each its own function, over the observer's non-test sources as `observer_code` reads them, `r#<name>` read as `<name>`): (i) one `struct Derived {` at the top level, the brace directly after the name, its fields exactly `DERIVED_FIELDS` in order (`policy_values`, `digest_values`, `namespace_member`, `binding_member`, `bound_digest`, `bound_nonce`, `enrolled_record`, `boot_id`, `quota_pair`, `generation_hex`, `scope_window`, `record_window`, `config_window`, each distinct from every field of `I01Request`, `ProjectionValue`, `EnforcementValue`, `DigestSnapshot`, `CaptureFacts` and `LatestSet`) with no visibility or attribute, its attributes exactly `#[derive(Debug)]`; (ii) `\bDerived(?:::\s*<\s*>)?\s*\{` once outside the struct and impl headers, as `Ok(Derived { .. })`, the tail of `derive`'s outermost block (`outermost_statements`, `block_end`), no `Self {` or `Self(`, no `Derived(` call form (the struct header excluded), and no literal in another source; (iii) one `impl Derived {`, in `i01_answer.rs`, of one getter per field (body `&self.<field>` or `self.<field>`) and nothing else, and no other impl naming `Derived`; (iv) G-I01B-3 (iv)'s regex finds no `.<field>` outside that impl but a getter call; (v) no `as` rename and no type item naming it; (vi) the word six times, at the struct, the impl, the literal and the three exact signatures (`derive`'s return type, `refusals`' and `answer`'s `derived: &Derived`), each signature at brace depth 0; (vii) every impl in `i01_answer.rs` at its top level, and no module | §4; I3D-3, I3E-1, I3E-5, I3E-6, I3F-4..6 |
| R205 | G-I01B-8's I01B3 checks, `check_i01b3_texts` (each its own function; run in the order (t1), (t6), (t2), (t9), (t3), (t4), (t8), (t5), (t7), (t10) and, from HE-004-I01B5, (t11) (R222; round 3's NOTE on the "(t1)-(t10)" wording), so that a key-prefixed literal, which only a const line can hold, refuses with (t6)'s message, and a str const or `type` alias that reaches a refusal with (t2)'s or (t9)'s): (t1) `pinned_constant`, extended to `&str` (`STR_FORM`, printable ASCII without `"` or `\`), pins the 17 texts with their citations and the 37 key consts with their values; (t2) every const item whose type text names `str` as a word (`\bstr\b`: `&str`, `&'static str`, `&(str)`, `&'static (str)`, a const array or `Option` of them; PR review round 1's R1-2 (a)), at any depth, is a listed name, defined once, top-level and line-anchored, the values distinct, no key value a text or a contract refusal text, no R10 text a VPO or contract text; (t3) no `"` outside the pinned const lines, in the code read without comments with literals kept; (t4) none of `stringify!`, `concat!`, `include_str!`, `include_bytes!`, `env!`, `option_env!`, `format_args!`, `file!`, `module_path!`, `leak`, `from_utf8`, `from_utf8_unchecked`, `transmute`; (t5) every `Err(`, `ok_or(`, `ok_or_else(` and `map_err(` argument (a closure's body), the rule helper `require(`'s text argument and every `.push(` argument, each word called past an optional turbofish (`call_opening`, `::<..>` with its angle brackets balanced; R1-1 (a)), is one pinned text const, one lower-case binding that no `fn`, `const` or `static` item of `i01_answer.rs` names (R1-2 (c); each item name read so that no qualifier hides it, fn names with `\bfn\s+(name)` whatever precedes `fn`, as in `const fn`, `pub const fn`, `unsafe fn` or `async fn`, and const and static names with `\b(?:const|static)\s+(name)\s*[:=]`, PR review round 2's R2-1), or one of `malformed`, `bound_exceeded` and `differs` (each `pub fn <name>(self) -> &'static str` in `i01_digest.rs`, read at check time) on such a binding; the arguments of `map_err(` (R1-1 (d)) and `ok_or_else(` (R2-1) are closures, never fn items (`I01B3_CLOSURE_ONLY`); and refusals' list (R1-1 (c), tightened by R2-3 as `refusals_list_names`, U6's `refusals_list_positions` renamed since it no longer returns positions): `refusals` declares it once in its outermost block as `let mut <list>: Vec<&'static str> = Vec::new();` and returns it as its tail, and inside `refusals` names it only there and as the receiver of `.push(` (a position read as every `.push(` is) or `.contains(`, so the list's `.extend(`, `.insert(`, `Vec::push(&mut <list>, ..)`, a helper taking `&mut <list>` (a module fn named `push` included) and any other naming refuse; `.extend(` and `.insert(` outside `refusals` stay legal (the shipped file uses them on a traversal stack and on objects); (t6) no key-prefixed literal, an empty set checked on its own; (t7) no `static`, in `LINUX_OS_STATE`'s form; (t8) calls only (R1-1 (b), `answer_texts_t8_calls_only`, in `OBSERVER_LOGIC_WORDS`' form): the words `Err`, `require`, `ok_or`, `ok_or_else` and `map_err` occur only as a call, past an optional turbofish, so `Err` or the rule helper as a function value is refused (an `Err(` pattern and `fn require(` are call-shaped); (t9) no `type` item whose right side names `str` (R1-2 (b), `answer_texts_t9_no_str_alias`); (t10) no early exit from `refusals` (R2-2, `answer_texts_t10_refusals_no_return`): the word `return` occurs nowhere in `refusals`' span, so its list leaves only as its tail. The order is (t1), (t6), (t2), (t9), (t3), (t4), (t8), (t5), (t7), (t10) since U7 | §5; I3D-7, I3E-3, I3F-1..3; PR review round 1's R1-1, R1-2; round 2's R2-1..R2-3 (MON-I01B3-R2) |
| R206 | G-I01B-1's I01B3 form, `check_i01b_isolation`, replacing the I01B1 form [I3D-4, I3E-4]: (a)-(d) are `module_isolation`'s union construction, unchanged, over `i01_digest`, `i01_admission_render`, `i01_gate` and `i01_answer`; (e), `i01b_direction`, its own function with its own message: the three I01B1 files name neither `i01_answer` nor a name of its type set (`Derived`, `CaptureFacts`, `ChainMode`), and each of the four files' impl headers names only a type that file defines. The symbol check (`check_i01b1_absent`) covers the four, and retires in I01B5 (Q-8). **The proof that `i01_answer` adds no reachable code, in four parts (I3D-11 as re-ruled, MON-I01B3-BIN (2)):** (i) G-I01B-1's source isolation, above; (ii) the four-module symbol check, as proof, as in HE-004-I01B1: no symbol of the four modules among planeon-observer's symbols on either target; (iii) planeon-gate byte-identical to HE-004-I01B2's sim on both targets, binaries and SBOMs; (iv) the removal diagnostic: this packet's tree with only lib.rs's `pub mod i01_answer;` removed builds planeon-observer byte-identical to HE-004-I01B2's sim on both targets (Evidence), so planeon-observer's difference comes from the unreachable module's presence alone. planeon-observer's bytes change, as they did in HE-004-I01B1 (Stated residuals). G-I01B-7: six `i01_*` sources, lib.rs's 39 modules, and `i01_answer` on the logic and no-panic lists; G-I01-5's `I01_FILES` gains `i01_answer.rs`, so its refused words apply to it [I3D-10]. R-B3-PIN: `i01_answer.rs`'s absence becomes its pin in `I01B_GUARDED_PINS` at I01B3's bytes, with I1D-3's file form (lib.rs's one line-anchored `pub mod i01_answer;`, no inline `mod i01_answer {`) and I1D-10's casefold clause; effect-gate's `linux_os.rs` and `linux_net.rs`, `config.rs`, `i01_request.rs`, `i01_service.rs`, `client.rs` and `OBSERVER_HOME_PINS`' `linux_listen.rs` and `linux_net.rs` keep their pins and bytes. R-TEXT: the PR review reads `i01_answer.rs` whole | §0, §1, §6; Q-4, Q-8; I3D-4, I3D-10, I3D-11 (re-ruled, MON-I01B3-BIN), I3E-4, I3F-7 |
| R207 | The self-tests (398, the base's 388 and 10; 401 after U6's three: the record's short H8 spellings, `call_opening` and refusals' list): `I01b1IsolationTests` in the I01B3 form, each I01B1 case kept, with DIB section 7.6's N2-9 forms, round 3's X1-1 and X1-2 and the section's two planted forms in observe.rs refused at (a), and (e)'s three union-only rows (`I01B3_DIRECTION_ROWS`), each refused by (e) alone; `I01b1SymbolTests`' planted `planeon_observer::i01_answer::` symbols; `I01SourceRuleTests`' 39 modules and six sources, P7-5's I01B1 five then I01B3 six, and `i01_answer` off either list; `I01bGuardedPinTests`' presence cases, the file form and the casefold sibling; `ObserverLogicTests`' whitelist rows (`crate::utc::`, `std::time::`, `crate::client::` and `crate::kernel_text::utc_millis` refused in `i01_answer.rs`, the two items refused in other I01 modules); G-I01-5's `i01_answer.rs` row turned into an allowance, keeping its intent; `AnswerModuleRuleTests` over G-I01B-9's 23 rows (`I01B3_DERIVED_ROWS`) and `I01b3TextTests` over G-I01B-8's 31 rows (41 after U6's H8-1 to H8-10, PR review round 1's forms, and 46 after U7's N-10, N-10b, M-1, M-1b and M-2, round 2's, each refused by its own clause) (`I01B3_TEXT_ROWS`), each refused with its own sub-clause's message. The mutation proof (the build's scratch `mutation_proof.py`, reading the three tables and their fixtures) records each row's actual refusing set: every set holds its named sub-clause, and every G-I01B-9 set equals section 4's; a one-member set passes with that sub-clause's function a no-op, and a larger set passes with all of its sub-clauses no-ops and is refused with each one's message when it alone is enabled ("each alone") | §8; I3E-1, I3F-5, I3F-7; the monitor's ruling on revision 3 |
| R208 | R1-6 discharged on v2: `observer_i01_digest_replay`'s 12 answer lists and the complete positive's six checks run through `i01_answer::derive` and `refusals`; the test's own `observed` and `check_observation` composition is removed, and the tally (319, 2) = 321 is unchanged. W3's 18 rows replayed (Q-3 (a)), each as the derived case on S1's triple against its checker (`I01B3_ROWS`): rows 6-13, 17 and 19-21 by `self_check` (VPO's label, or the generic text for the shape rows 19 and 20); rows 14-16 and 22 by `self_check`'s text and, for 15, 16 and 22, the snapshot comparison's half, the changed value applied to the binding's member and `refusals` giving exactly the contract's differs text (the namespace has no differs text, so row 14's half is `self_check`'s alone); row 25 by `self_check` with the derived binding ("observed namespace"); row 26 by `refusals` ("serviceAccount: differs from the signed value"). PV's v1 cases are replayed for the 12 document-level rows on PV's own positive; the snapshot-comparison rows are not, since their v1 positive has no snapshot fixture. Cases 18, 23 and 24 stay HE-008's | §7; Q-3 (a); I3D-5; R171, R181 |
| R209 | The complete positive through `answer`, Q-I01B3D-3 re-ruled to (a') [I3D-2, I3E-9]: `derive` and `answer` on the `qual` snapshot and the `passing` capture, with the triple's request and generation and `wall_ms` the triple's `observedAt`, give the triple's canonical observation with exactly two members replaced: `observerBootId` by the fixture record's `host.bootId` (Q-I01B-10's source; the triple's is PV v1's) and `expiresAt` by `observedAt` + 5 s, `2026-09-08T00:00:06Z` (the triple's `00:00:05Z` is PV v1's `observedAt` + 4 s). The configuration window (`00:00:00Z` to `00:10:00Z`) and the quota pair (the triple's `observation.quota`) are stated test inputs, so the quota's equality is by input: `derive`'s `quota` comes from `quotas.pairs` in I01B5, outside the whitelist, and the `qual` ResourceQuota's `spec.hard` is in Kubernetes quantities. The namespace's `resourceVersion` is the read's (`100`, not the Namespace object's `41`); `self_check` passes on the answer with the triple's `now` and `previous` null | §7; Q-I01B3D-3 (a'); I3D-2, I3E-9 |
| R210 | The SERVER-slot statement (DIB section 8.2): "No separate SERVER-slot rule: `hostPreflightDigest`'s capture gate requires `role/SERVER` `TAKEN` in the latest completed set, within 90 s, at every answer." The ADM-4 activation (Q-12 (a)): once I01B5 makes the answer live, `admissionPolicy` refuses "rendered hash differs" against a directory still loaded at admission v3 until M1 or M3; the live answer fails closed there, and the activation is carried to HE-008 and T04 | §9; DIB §8.2; Q-12 (a) |

### Superseded and discharged [I3D-5]

- **DIB section 4.1's "derive compares"** and I2D-5 (iii)'s "derive compares AdmissionFenceDigest …" now read
  "refusals compares at answer time" (Q-I01B3D-1 (a)). A differing value refuses at the answer, which closes the session:
  every path from a mismatch ends refused, and no snapshot-time accept remains. The namespace's name and uid are compared
  only by the observation rules, at `answer` step 7.
- **R1-6 is discharged** on v2 (R208), and so are **W3's 18 carried rows** (R181, R208).
- **G-I01B-1's I01B1 form is replaced** by its I01B3 form (R206), as the I01B1 form's own text said it would be.

### Points settled at build (inside DESIGN-I01B3's intent)

- **`_time`'s reading (R202):** VPO's decision rule needs every year `_time` reads. Python's `strptime` and `strftime`
  read the years 0001 to 9999; whether VPO itself accepts the years 0001-0999 rests on CPython's `strftime` zero-padding
  `%Y`, the reading R10 follows.
- **`derive`'s refusal texts (R197):** the design names the cases, not their texts; each case takes the §5 text of the
  rule it stands for.
- **The getters** are `pub fn <field>(&self) -> ..`, as `I01Binding`'s are, so the tests read `Derived` through them.
- **(t2)'s types:** at U3, "a type that names str" was read as the two str spellings, `&str` and `&'static str`, a
  const array of texts left to (t5); since U6 (PR review round 1's R1-2 (a)), it is read as `\bstr\b`, so a const array
  of texts is (t2)'s too, and (t9) refuses a `type` alias of str.
- **(t5)'s positions:** an `Err(` pattern constructs nothing and is not read; every `.push(` in the file is read (two,
  both bindings), a superset of the answer list's one push; the rule helper is `require`, after VPC's `_require`. Since
  U6, refusals' list is identified by its one declaration and its tail; since U7 (R2-3), every naming of it inside
  `refusals` other than those and the `.push(` and `.contains(` receivers is refused there (R205), while `.extend(` and
  `.insert(` stay legal outside `refusals`, where the shipped file uses them.
- **The rows' plantings (R207):** G-I01B-9's and G-I01B-8's rows plant into a copy of the real `i01_answer.rs`, so each
  row changes the shipped text only at its own place; (e)'s rows plant into the I01B1 isolation fixture with a small
  `i01_answer.rs`. Some rows do not compile as Rust; the rules are textual.

### Evidence

At build, `python3 -I -B` text checks: the brief's and the design's digests; VPO's rules and texts and VPC's `_time` and
`_bounded` at `f9882c1a`, CS's `$defs.observation`, PV's and S1's fixtures, read before the tests held them; the (a')
comparison (exactly `observerBootId` and `expiresAt` differ from the triple's observation); the quoted decisions below,
each line found in the operator's record; the inventory (`git diff --stat 47522704` names exactly the eight paths of
this section's code list); and the word check (no email address, absolute local path or legacy term in any of the
packet's 3062 added lines before this paragraph).

The heavy evidence, through the build's `heavy.zsh`, one step at a time, on U4's tree (U3's head `e24e8903` with this
section): `cargo test` 767 passed, 0 failed, in 114 binaries (the base: 753 in 113; `observer_i01_answer`'s 12 are new
and `observer_i01_pv_replay` gains its two I01B3 replays), 75 s (150 s at U2, with the compile), with only the vendored
ring warnings; both musl release builds; `he-gate: passed`, with 63 contracts, G-I01B-9's 7 clauses, G-I01B-1's I01B3
form over the four modules and their 14 type names, six `i01_` sources and 39 modules (G-I01B-7), G-I01B-8's 54 I01B3
pins and 75 (t5) positions, the guarded pins' 7 entries, no symbol of the four I01 logic modules among
planeon-observer's 2755 (x86_64) and 2837 (aarch64) symbols, and G-D1-16's exempt span once on each target; the gate's
self-test, 398 tests (the base's 388 and 10), OK; the mutation proof, 57 of 57 rows holding (G-I01B-9's 23, each
actual set equal to section 4's; G-I01B-8's 31; (e)'s 3), no stop. The span check reads commits, so it runs on this
unit's head, beside the zero-bill scan and `tests/verify`; their results are in the build record. The sim, the verify
and their timings are the author's.

The binaries against HE-004-I01B2's sim (whose host-enforcement tree is the base's): planeon-gate `f534bd63…` (x86_64)
and `2d62ef0a…` (aarch64), with their SBOMs, equal the sim's lines. planeon-observer does not: `a4fcaee5…` (x86_64) and
`21117a26…` (aarch64) against the sim's `6a800325…` and `b2c37007…`, and both SBOMs differ. Its symbol counts, its
capture symbols and the crate hashes in them are the sim's, and G-D1-16's span lies 16 bytes later on both targets
(offset 306059 against 306043, 240933 against 240917). Section 0's byte-identity expectation did not hold, and the
monitor re-ruled section 0's proof to R206's four parts (MON-I01B3-BIN).

**The removal diagnostic (MON-I01B3-BIN (1), the author's, after U4):** a scratch tree at U4's head with only lib.rs's
`pub mod i01_answer;` removed, built with the same environment and flags into its own fresh target directory (x86_64
24 s, aarch64 21 s); nothing from it was committed, and the scratch tree was removed.

| Binary | Module removed | HE-004-I01B2's sim | This packet (module present) |
|---|---|---|---|
| x86_64 planeon-observer | `6a8003257632e8e7db6e1e1af6b27911e86aaf7223337d14e4acbaedfcce5d6a` | the same | `a4fcaee5d7d83c94e8028dd5c65d4cd7ed36102c9dca22a67ab0ffd32f37e4be` |
| aarch64 planeon-observer | `b2c3700742f66a28c1084afefa940183d2e8f5fed7bf42c15dce067282d5d050` | the same | `21117a2636100bbb5fdd5e1acafe7cb9f87fdef01721fccc00cafc93bfb9dd67` |
| x86_64 planeon-gate | `f534bd636594df87548792ba82c2921a3e28ac5d682fd98a4382c89f8f26b5ef` | the same | the same |
| aarch64 planeon-gate | `2d62ef0a94c41b86a8d412278ee94f3d5c311c2f32e3f8837e792128fa00d31e` | the same | the same |

**The SBOM lines, derived:** gate.py's `sbom` is a function of the binary's digest, the licence rows, the workspace
crates in the binary's closure and its vendored components. This packet changes no manifest, lock, vendored or licence
file, and its planeon-gate SBOM lines equal the sim's, so with the binary digests equal the module-removed
planeon-observer's SBOM lines are the sim's (`894b9a829f31a76ac148a593036d3a3f05c00e055df33c99aa20894648313d39` and
`0e77d4d76c2846f391077043d450dbc2c1c2943ae444ad0543809c17dc99ab48`). They are derived, not re-run: the gate refuses the
module-removed tree by design, since lib.rs lacks the pinned line.

**U6 (PR review round 1's R1-1 and R1-2, on the YAML commit `1c8a6a03`):** `tools/gate.py`, `tools/test_gate.py` and
this section only; `i01_answer.rs` is byte-unchanged, so its pin holds. Through the build's `heavy.zsh`, one step at a
time: the gate's self-test, 401 tests (U4's 398 and 3), OK; `he-gate: passed` on U4's binaries (no Rust source
changed), with G-I01B-8's 54 I01B3 pins and 75 (t5) positions, as at U4, and (t8) and (t9) added; the mutation proof,
67 of 67 rows holding (G-I01B-9's 23; G-I01B-8's 41, the ten H8 rows among them; (e)'s 3), no stop. H8-1, H8-2, H8-3,
H8-6, H8-7 and H8-8 are refused by (t5) alone; H8-4 and H8-5 by (t8) alone; H8-9 by {(t2), (t5)}, and H8-10 by
{(t9), (t5)}, each alone. U3's const-array row moves from {(t5)} to {(t2), (t5)}, named (t2), since (t2) now reads its
`[&str; 1]`; every other row's set is U4's. No cargo step: the re-sim runs the gate. The span check runs on U6's head,
and its result is in the build record.

**U7 (PR review round 2's R2-1..R2-3, MON-I01B3-R2, on the YAML commit `1d505e5f`):** `tools/gate.py`,
`tools/test_gate.py` and this section only; `i01_answer.rs` is byte-unchanged, so its pin holds. Through the build's
`heavy.zsh`, one step at a time: the gate's self-test, 401 tests, OK (U7's rows run in the existing row tests, and the
list test is rewritten for R2-3); `he-gate: passed` on U4's binaries, with G-I01B-8's 54 I01B3 pins and 75 (t5)
positions, as at U4 and U6, and (t10) added; the mutation proof, 72 of 72 rows holding (G-I01B-9's 23; G-I01B-8's 46;
(e)'s 3), no stop. N-10, N-10b and M-2 are refused by (t5) alone, M-1 and M-1b by (t10) alone; every U6 row's set is
unchanged, H8-7 and H8-8 now refused by the tightened list rule, still (t5). The span check runs on U7's head, and its
result is in the build record.

### Code and audit

- `crates/observer/src/i01_answer.rs` (new; R197-R203) and `lib.rs`'s one line `pub mod i01_answer;`;
  `crates/observer/tests/observer_i01_answer.rs` (new, 12 tests), `observer_i01_digest_replay.rs` and
  `observer_i01_pv_replay.rs` (R208, R209); `tools/gate.py` and `tools/test_gate.py` (R204-R207); this section. No other
  file: no guarded file but `i01_answer.rs`'s new pin, no I01B1 module, no contract, no `ci/` path, no manifest or lock.
  planeon-gate's sources are untouched.

### Stated residuals

- **R-TEXT** for `i01_answer.rs`: the PR review reads it whole, and every refusal path in it (R203's stated limit).
- **The textual rules' limits:** G-I01B-9, G-I01B-8 and G-I01B-1 read text, not Rust; what they do not read stays code
  review's in R5-1's class, beside the whole-file pin.
- **R2-4 (NOTE, PR review round 2; MON-I01B3-R2 (4)):** (t2)'s `\bstr\b` reading would refuse a const generic in a fn
  signature (`fn pick<const N: usize>(texts: [&'static str; N])` reads as "the str const N"), which fails closed; the
  shipped file has no const generics. HE-004-I01B5 may skip a `const` inside generic angle brackets.
- **The profile-side half of VPO's rules** is HE-008's (R200); `self_check`'s decision is VPO's on inputs whose binding,
  request and profile pass VPO's other rules.
- **planeon-observer's bytes [MON-I01B3-BIN]:** the machine code of reachable functions may differ through optimiser
  effects, with no new reachable source. The observer library is optimised with `i01_answer`'s public functions live,
  before the final link drops them, which is the likely mechanism; R206's four parts hold, and the removal diagnostic
  shows the difference comes from the module's presence alone (Evidence). The owner's merge question says so, as
  HE-004-I01B1's bytes changed too.

### Carried

- **I01B2's R1-1 (Q-2):** at the next config.rs re-pin, tighten G-I01B-4 (c) so that `binding: Value::Null` counts only
  as the field's own value, and promote I2E-7's "no other `binding` field in config.rs" to a gate check.
- **R1-5:** HE-008's signer writes `serviceCIDR` in RFC 5952 text.
- **To HE-004-I01B5:** the derive placement with ADM-4 moved up (Q-1b); the pinned derive and `CaptureFacts` statements
  (B3-6 (1) and (2)); `CaptureView.scheduled: Option<Instant>` (Q-9); `CaptureCycle::record`; the pushes and the request
  round with its minimum spacing (Q-13); `respond` and the send path; `Closed::NotServed` and `Answer` replacing
  `NotAnswered` (Q-11); G-I01B-5; G-I01B-6 (a) and (c) (Q-7) with B3-4's extension (Q-6); G-I01-5's rewrite; B3-5,
  B3-9 (b) and (c), B3-10, B3-11 (b) and (d); SR-1; the capture.rs entry; the five re-pins; and the symbol check's
  retirement (Q-8). Also [I3D-8] the configuration `Value` writes the `u64` toleration as an exact i05 integer (bounded
  0..2^53-1 at load), and `check_snapshot` gains the read's resourceVersion text; [I3D-12] in B3-6 (2)'s pin,
  `scheduled_after_now` is exactly `scheduled > N`, and `mono_age_ms` is read only when it is false; [I3D-6] the
  session-level continuation cases (`Chain`, `session.sent`, the answer through `respond`).
- **To HE-008 and T04:** as DIB sections 8.3 and 8.4, with the ADM-4 activation (R210).

### Owner and monitor decisions (verbatim as relayed, 2026-10-25)

> **Owner decisions, 2026-10-25, verbatim via AskUserQuestion. Record them as owner decisions (Q-I01B3-SPLIT):**
> - "Split (Recommended)": this changes Q-I01B-27's three-packet split.
> - Naming "I01B3 + I01B5 (Recommended)":
>   - HE-004-I01B3 = (i) i01_answer and the derivations, still unreachable, binary unchanged (I01B1's shape);
>   - HE-004-I01B5 = (ii) the pushes, the send path and the five re-pins (I01B2's shape).
>
> **Monitor rulings, under the owner's 2026-10-22 delegation; record them verbatim:**
> - **(1) The dossier is KEEP:** 0ad1ab59, 1080 lines, 0 path or user-name hits. Its disclosures are accepted as procedural.
> - **(3) Q-1..Q-13 are all (a), adjusted to the split:**
>   - Q-1, Q-1b, Q-1c, Q-1d, Q-1e, Q-3, Q-6, Q-7, Q-9, Q-10, Q-11, Q-12 and Q-13: (a) as recommended. Each lands in the packet that touches its code. ADM-4's move and the derive statement (Q-1b, Q-1c) and Closed::NotServed/Answer (Q-11) land in I01B5. CaptureFacts mapping, the refusal list and the whitelist (Q-1, Q-1d, Q-1e) land in I01B3.
>   - **Q-2:** no config.rs change. R1-1 and R1-5 go into MODEL_DEFINED's carried list in I01B3, the next packet that edits it.
>   - **Q-4:** I01B3 replaces i01_answer.rs's absence rule with its pin (I1D-3's file form), read whole. I01B5 re-pins client.rs, i01_service.rs, i01_request.rs, linux_listen.rs and linux_net.rs, each in the commit that changes it, each read whole.
>   - **Q-8:** check_i01b1_absent retires in I01B5, which makes the modules reachable. I01B3 extends G-I01B-1's isolation to the fourth unreachable module, in a form the I01B3 design section defines.
>   - **Q-5:** settled by the owner, above.

> - **Q-I01B3D-1: (a).** Comparisons move to answer time, as the one composition (Q-1d (a)). derive errs only for an unbuildable Derived. The review must judge explicitly that a differing value can never reach an answered close: every path from a mismatch ends refused, and there is no snapshot-time "accept" left behind. Any fail-open path is MAJOR, and it comes back to me.
> - **Q-I01B3D-2: (a).** self_check's VPO texts are literal pins with VPO line citations, in G-I01B-8's form.

> - **(1) I3D-1: the reviewer's option.**
>   - answer applies self_check's observation rules without the chain rules: initial chain, chain gap, and restart/drift/reused challenge.
>   - The chain stays the session's in I01B5 (Chain plus session.sent), and the rollback is answer step 5.
>   - The public self_check keeps VPO's semantics for previous None and Some.
>   - One private rule function shares the texts.
>   - Add a unit test: a sequence-2 request is not refused by the chain rules.
>   - DIB §4.3 step 7's pinned statement stays unchanged for I01B5.
> - **(2) Q-I01B3D-3 is re-ruled to (a').** This replaces (a), whose byte equality cannot hold because of fixture facts.
>   - answer's bytes equal the triple's canonical observation with exactly two members replaced: observerBootId by the record's host.bootId (Q-I01B-10's source), and expiresAt by observedAt + 5 s (00:00:06Z).
>   - The configuration window is a stated, non-binding test input, and the generation is the triple's.
>   - Every other member is byte-equal, the namespace's resourceVersion is the read's, and §3.1 states that.
>   - The public self_check passes on answer's output with the triple's `now` and previous null.
>   - MODEL_DEFINED records the two replaced members and why.
>   - Any further difference stops the build and comes to me.
> - **(3) I3D-3..7 adopted, and I3D-8..12 folded as build rules,** with I3D-8 and I3D-12 on I01B5's carried list.
>   - G-I01B-9 becomes the full construction, each sub-clause its own function, with forms (1)-(3) as rows. Every row gets the mutation proof, as in I01B2.
>   - Q-I01B3D-2's pins carry VPO line ranges, a stated shape text, and "request binding" settled.

> 1. **Adopt I3E-1..10 into rev 3.** For I3E-1, take both:
>    - (a) the literal is a statement or tail of derive's outermost block (G-I01B-4 (c3)'s construction), and every impl in i01_answer.rs sits at the top level (R1-3's construction);
>    - (b) a (vi) name count of Derived at the exact named places (G-I01B-3 (vi)'s construction);
>
>    each its own function and message. NEW-1, NEW-2, NEW-3 and NEW-10 become self-test rows with the mutation proof. X9-1 is re-planted with where clauses, and form (3) is split into 3a and 3b (I3E-5).
>
>    I3E-3's const form is adopted:
>    - VPO and R10 texts as pinned `pub const &str`, cited;
>    - pinned_constant extended to &str;
>    - every refusal naming a const;
>    - G-I01B-8 holding the const set exactly;
>    - plus the empty-set key-prefixed clause.

> - **The VPO fact check:** your reading is confirmed. "Keeps VPO's semantics" means VPO's decision and rule order, exactly: accept and refuse identical on every input. R10 returns the first failing rule's `_require` label, and shape failures return VPO's generic text. MODEL_DEFINED records the mapping. This is no change to the I3D-1 ruling, which bound the decision, not the outward text. If round 3 finds an input where R10's decision differs from VPO's, that is MAJOR.
> - **The "each alone" mutation-proof variant is accepted.** Each row records its exact set of refusing sub-clauses. A one-member set takes the single-clause proof; a larger set passes with all of its clauses disabled and is refused with each one alone.

> - **The widened (t5) limit is confirmed:** "any text that reaches a refusal through a local" stays with R-TEXT and the tests' expected texts, given:
>   - the positive (t5) argument rule;
>   - the no-static rule;
>   - the pinned key consts;
>   - (t3)'s no-`"` rule.
>
>   The PR review must name it as a check: read every refusal path whole and confirm each text is the pinned one.
> - **The fact-check caveat is accepted.** 13 of 14 texts are `_require` labels, the shape text is :138's generic return, and the shape order follows VPO's `_shape`. The decision is unchanged.
> - **I3F-3 non-text literals:** sourced from sha256::prefixed and ZERO_DIGEST only. Any other need stops the build and comes to me via you.

> GO for the HE-004-I01B3 build. Rev 4 is verified: 78a0ae38, 1059 lines, rev 3 kept at ec0fc0c5. No decision changed, so the pre-ruled outcome applies.

> - **(2) I3D-11 is re-ruled.** §0's proof becomes I01B1's form plus the diagnostic, in four parts:
>   - (i) G-I01B-1's source isolation;
>   - (ii) the four-module symbol check, as proof, as in I01B1;
>   - (iii) planeon-gate byte-identical on both targets;
>   - (iv) the removal diagnostic showing that planeon-observer's difference comes from the unreachable module's presence alone.
>
>   §0, R206, the PR body and MODEL_DEFINED say so, and record the residual: machine code of reachable functions may differ through optimiser effects, with no new reachable source. I'll tell the owner plainly in the merge question that planeon-observer's bytes change, as they did in I01B1.

> The removal diagnostic is accepted. With the module removed, planeon-observer equals I01B2's sim byte for byte on both targets (6a800325 and b2c37007), and planeon-gate is identical throughout. MON-I01B3-BIN (2)(iv) is proven.

The complete messages are recorded in the operator's `tools/w03/he004/OWNER_DECISIONS.md`.

## HE-004-I01B5: the pushes, the send path and the re-pins (`observe.rs`, `capture.rs`, `utc.rs`, `client.rs`, `i01_service.rs`, `i01_request.rs`, `linux_listen.rs`, `linux_net.rs`; seven test binaries and `c_support`; `tools/gate.py`)

The packet is HE-004-I01B5 as the owner's Q-I01B3-SPLIT names it: the pushes, the send path and the five re-pins
(I01B2's shape), the first packet that sends an I01 answer. planeon-observer's reachable code and bytes change; planeon-gate
is unchanged. It is built as DESIGN-I01B5 revision 5 states it (sha256 `2e79e9b7…`; rev 4, `77f0c2f0…`, corrected by
MON-I01B5-STOPS' two facts with no design round): its section 2 carries round 3's B3-4 to B3-11, and its sections 14-16
the three section reviews' I5D-1 to I5D-17 (`reviews/design-review-I01B5-round1.json`, `4be49be9…`), I5E-1 to I5E-10
(`-round2.json`, `70d382fd…`) and I5F-1 to I5F-11 (`-round3.json`, `1f60ecc4…`) as binding build rules, with the
monitor's MON-I01B5-PLAN, the re-ruled Q-I01B5-CFG, Q-I01B5D-1..5, its rulings on the three rounds, the build GO and
MON-I01B5-STOPS (the operator's `tools/w03/he004/OWNER_DECISIONS.md`, 2026-10-26). Its rules are R211-R225.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R211 | **The derive placement and the pinned statements.** `check_snapshot(pairs, samples, window, resource_version: &str, mark, stamp) -> Result<(Observation, SnapshotView), Stop>` keeps B1's producer, the closure check, the role pin, `drop(produced)`, OR02/OR05/OR06 and the quota match in order; directly after the quota match come four adjacent outermost statements: ADM-4's `let (record, digest) = self.adm4(samples, window).map_err(Stop::Exit)?;` (moved up from after `drop(inputs);`, Q-1b (a); the statuses keep their order, quota 89 before ADM-4's), the configuration Value (`object([..])` of exactly `qualificationNamespace` ← `self.config.namespace`, `pinnedManifestHash` ← `self.config.pinned_manifest_hash` and, when the sealed values are present, `sealedAdmission` of exactly `i01_digest::SEALED_VALUES`' three members `ipFamily`, `serviceCIDR` and `defaultTolerationSeconds` ← `Value::int(sealed.default_toleration_seconds as i64)`, exact since config.rs bounds it at load; none writes no member, I2D-5 (iv); the namespace stays top-level, rev 5), the quota Value (`{hard, used}`, each `quota_side(&quotas.pairs, ..)` under `quota::UNITS`' member names) and the one derive statement, `crate::i01_answer::derive(&inputs, &Value::str(resource_version), &configuration, &record.loaded_hash().map_or(Value::Null, Value::str), cycle.record(), &self.closure, self.config.binding(), &quota, &self.config.generation, self.config.not_before, self.config.not_after)` with `cycle` from `self.captures.as_deref()`, else `Err(NO_CAPTURE_ENGINE_TEXT)` ("no capture engine", Q-I01B5D-4 (a)); then `drop(inputs);`. ADM-4's argument is the ADM-4-bound record's **loaded hash** (the hash `rendered` compares with the rendered directory hash and the pin; `None` becomes `Null`, which refuses); the record's own `digest` stays the Observation's (HE-008's), rev 5. `snapshot_once` passes the fresh list's resourceVersion text (Q-1c, I3D-8) and, after `Ok`, pushes the `SnapshotView` literal `SnapshotView { phase: self.phase, mark, fresh_stamp: stamp, derived }` and clears the failed-round latch | DESIGN-I01B5 §3.1; Q-1b, Q-1c (a); B3-6 (1); B3-7; I3D-8; I5D-3, I5D-11, I5D-12; I5E-2; MON-I01B5-STOPS |
| R212 | **The capture engine and the clocks.** `CaptureView` gains `scheduled: Option<Instant>`, `None` in `CaptureEngine::new` and set by `capture_set` to the set's own scheduled start beside `set_started_ms`; `CaptureCycle` gains `record(&self) -> &Value`, the enrolled record's value, which the derive statement passes (B3-9 (b): the epoch tests' `Recorder` fake gains it). `utc::wall_millis()` is `SystemTime::now()` since the epoch in whole milliseconds, `None` before it; `Wire::wall_millis` (`LinuxWire`'s is `utc::wall_millis()`), and `wait_serving` reads `(self.wire.wall_millis(), self.wire.now())` once per wake. `CaptureGate::from_view(view: &CaptureView, expired: bool) -> CaptureGate` is client.rs's one constructor: `scheduled`, `set_started_ms` and `record_digest` copied, each slot named as `i01_gate` names it (`CAPTURE_ROLE_SLOTS`, `CAPTURE_LIFECYCLE_SLOT`, `CAPTURE_BACKEND_SLOT_PREFIX`, R10-defined literal pins equal to `i01_gate`'s, which client.rs may not name) and `true` only for `Slot::Taken { .. }`, and the latch's `expired`. The push `if let Some(captures) = self.captures.as_deref() { self.client.push_capture_view(CaptureGate::from_view(captures.view(), self.capture_expired.get())); }` stands once in `check_capture_expiry` after the latch and once in `capture_cycle` after the set. `expired` is advisory: the latch can also be set by `capture_view()` without a push, and answer step 4's record window refuses from `expiresAt - 3 s` on regardless | §3.2, §3.4; Q-9 (a); B3-9 (b); F5.11; I5D-4, I5D-14, I5D-17; I5E-3, I5E-7 |
| R213 | **The request round.** At each watch-loop pass the epoch queues one `Task::Request` (at the front of the one probe slot's queue, Q-I01B5D-2 (a)) when `Client::pending_since()` reports a receipt, no round is in flight or queued, the failed-round latch is clear and the last round started at least `REQUEST_ROUND_SPACING` (1 s, `COALESCE`'s source; Q-I01B5D-1 (a)) ago. The round records itself as `self.request_round = Some(RequestRound { started, deadline: after(started, REQUEST_ROUND_DEADLINE), mark: None });` with `started` its own `self.client.now()` (`REQUEST_ROUND_DEADLINE`, 2 s, equal to `i01_gate::EXCHANGE_DEADLINE_SECONDS`) and issues `requests::progress()`. Its list's mark `M` (`mark: Option<u64>`; `Passed`'s `mark: u64`, I5F-9) is kept apart from `self.pending`, so the progress rule's escalation never sees it; it raises `highest_mark` and leaves `last_f` alone, so a later snapshot whose R is below `M` exits 85 (Consistency), as a `Progress` probe's mark makes it (I5E-10). The answer classes: 401 and 403 keep the epoch's exit 82 (Q-I01B5D-5 (a)); every other outcome (another status, a transport or framing failure, another media type, a mark error, a mark below `F`, the round's deadline) fails the round: never 85, never an escalation. The pass rule: every stream `Established` in the current phase and every stream's delivered mark at or above `M`; then `let passed = self.request_round.take().and_then(\|round\| round.mark.map(\|mark\| Passed { started: round.started, mark, stamp: self.client.now() }));` and the push that carries it. The failed-round latch `round_failed` is set on `Failed` and cleared when the next snapshot's view is pushed; while it is set no round is queued and `Availability` carries `Failed`, never `Passed`. While a receipt is pending, `wake()` includes the spacing's end and the in-flight round's deadline. A watch phase's end fails an in-flight round and pushes a non-established availability | §3.3; Q-13; Q-I01B5D-1, -2, -5 (a); I5D-4..6; I5E-3, I5E-10; I5F-2, I5F-9 |
| R214 | **The pushes and the pending query.** `Client` gains `push_snapshot_view`, `push_availability`, `push_capture_view` and `pending_since`; `PeerService` the matching `peer_snapshot_view(SnapshotView)`, `peer_availability(Availability)`, `peer_capture_view(CaptureGate)` and `peer_pending(&self) -> Option<Instant>`. None takes `PeerOps`. Each push replaces its kind's earlier value wholesale. `Availability { phase, established, fresh, round: Option<Round> }`: the epoch's watch-phase counter (advanced at each snapshot), every stream established in it, the fresh mark within `FRESHNESS_BOUND`, and `Round::Passed(Passed { started, mark, stamp })` only in the push right after the round passed, `Round::Failed` while the latch holds, `None` otherwise. `SnapshotView { phase, mark, fresh_stamp, derived: Result<crate::i01_answer::Derived, &'static str> }` derives exactly `Debug` (B3-7) | §3.4; B3-7; I5D-4, I5D-11, I5D-17 |
| R215 | **The service's session, wake and bounds.** A request that passes `check_request` with the held binding is held as `pending: Option<(I01Request, Instant)>` with its receipt `t_r`; while one is pending, any datagram read closes the session `Pipelined` (a refusal, nothing sent; I5D-1 (a)). The bounds: with nothing pending, the idle bound (2 s, from the accept or the last send) and the outer bound; while a request is pending, `t_r + I01_EXCHANGE_DEADLINE` (2 s, equal to `i01_gate::EXCHANGE_DEADLINE_SECONDS`, named apart from client.rs's 30 s `EXCHANGE_DEADLINE`) replaces the idle bound, and `session.sent` restores it. Ready: a pending request, `now < t_r + I01_EXCHANGE_DEADLINE` and `now <` the outer bound, an `Availability` holding `Passed { started, .. }` with `started >= t_r`, a `SnapshotView` of that availability's phase, and a `CaptureGate`. `peer_plan` returns `now` while ready. `serve_peer_deadlines`, after the backoff: the window; then the exchange deadline (`NotServed`) and the bounds (`Bound`), one statement; then, when ready, its one `self.respond(` (B3-4); every outcome of `respond` but a send closes the session (B3-10). No answer is sent from a wake whose monotonic reading is at or after `t_r` + 2 s or past the outer bound (I5F-8) | §4.1, §4.2; B3-4, B3-10; I5D-1 (a), I5D-2; I5E-1; I5F-4, I5F-8, I5F-9 |
| R216 | **`fn respond`, in order, each refusal closing:** (1) the process unchanged, `unchanged(ops, session)`, else `Changed` (I5D-15); (2) the views (the `SnapshotView`'s `derived` is `Ok` and of the availability's phase, every stream established, the fresh mark in its bound), then freshness, `if now >= after(received, I01_EXCHANGE_DEADLINE) \|\| now >= session.outer { return Some(Closed::NotServed); }`, directly before (3) the one clock statement `let wall_ms = match wall_ms { Some(ms) => ms, None => return Some(Closed::Window) };` (`now` the wake's monotonic reading; no other `let` binds either); (4) the `crate::i01_answer::CaptureFacts` literal: `completed: gate.scheduled.is_some()`, `expired: gate.expired`, `scheduled_after_now: gate.scheduled > Some(now)`, `slots: gate.slots.clone()`, `mono_age_ms: gate.scheduled.filter(\|at\| *at <= now).map_or(0, \|at\| ms(now - at))`, `wall_age_ms: wall_ms as i64 - gate.set_started_ms as i64`, `record_digest: gate.record_digest.clone()` (B3-6 (2); I3D-12); (5) the answer statement `let bytes = match crate::i01_answer::answer(derived, &checked, &facts, wall_ms, session.last_observed) { Ok(bytes) => bytes, Err(refusal) => return Some(Closed::Answer(refusal)), };`; (6) the self-check statement: those exact bytes, `::std::str::from_utf8` and `::i05_protocol::json::parse` (spelled in full, I5E-5, I5F-6), passed by the public `crate::i01_answer::self_check(&observation, &checked, derived.binding_member(), wall_ms / 1000, session.previous.as_ref())`, else `Answer(refusal)`, unparseable bytes `NotServed`; (7) the send statement `match ops.peer_send(session.peer, &bytes) { PeerSent::Sent => session.sent(&checked, &bytes, observation, wall_ms), PeerSent::Failed(_) => return Some(Closed::NotServed), }`. `session.sent` records `wall_ms / 1_000` as `last_observed` and the observation as `previous`, calls `self.chain.answered(checked.sequence, &checked.challenge, &sha256::prefixed(bytes))`, clears the pending request and renews the idle bound from the wake. `Closed` is `Window`, `Custody`, `Changed`, `Credentials`, `Receive`, `Request(..)`, `NotServed`, `Answer(&'static str)`, `Pipelined`, `Bound` and `Watch` (Q-11 (a)) | §4.3, §4.4; B3-6 (2); Q-11 (a); SR-1 amend; I3D-12; I5D-13 (ii), I5D-15; I5E-5, I5E-6; I5F-4..7 |
| R217 | **The chain, keyed to the last answered request.** `Chain { last_answer: Option<(u64, String, String)> }` (sequence, challenge, digest of the last answered request; the design's field `answered`, spelled `last_answer` so that the word `answered` names only the method, G-I01B-5 (i)), set only by `Chain::answered(sequence, challenge, digest)`, called only from `session.sent`. `check` records nothing: with no answer yet, sequence 1 after the zero digest; after an answer, the answered sequence + 1, a challenge other than the answered one's and `previousObservationDigest` equal to the answered digest ("a request out of sequence", "a challenge repeated", "previousObservationDigest is not the last answer's digest"). The order (framing, schema, chain, binding gate) is unchanged; `check_request` keeps `chain: &mut Chain` (G-I01B-3 (vi)'s exact signature). So a pipelined sequence-3 request after a pending sequence-2 refuses (and closes `Pipelined` first), and a reused challenge of the last answer refuses (Q-I01B5D-3 (a)). The reuse rule is pairwise, as VPO's is (I5E-8): a challenge two answers back passes the chain and `self_check`, as it passes VPO; it cannot replay an older answer, since the sequence must be the answered + 1 and the digest the answered one, so only the newest answer can be continued. The session-level continuation (I3D-6): a sequence-2 request after a sent answer is answered with the first answer's digest and self-checked with the first observation as `previous`; a gap, a reused challenge and a clock rollback each close; a changed boot id or generation cannot arise within a process | §4.5; I3D-6; Q-I01B5D-3 (a); I5D-1 (b); I5E-8 |
| R218 | **The send path.** `PeerOps` gains `fn peer_send(&mut self, peer: PeerId, bytes: &[u8]) -> PeerSent;` (no default body) and client.rs `pub enum PeerSent { Sent, Failed(i32) }`; `LinuxWire`'s `peer_send` is exactly `self.i01.send_answer(peer, bytes)`; `I01Socket::send_answer` holds the observer's only `channel::send(&held.conn, bytes)`, the bytes unchanged: no peer held is `Failed(NO_PEER)` (EBADF), an error `Failed(errno(&error))` (a short send is `WriteZero`, -1). gate-sys's send is one `sendmsg(MSG_DONTWAIT \| MSG_NOSIGNAL)`, EINTR retried, never waiting (R10:gate-sys/src/channel.rs). No write interest: linux_net.rs registers the listener and the peer readable only; the OBSERVER seccomp-v5 row already allows `sendmsg` (F6.12), so no syscall is added. The module docs that said "nothing is sent" state the one send | §5; F6.1-F6.12; I5D-7 |
| R219 | **Gate: G-I01B-1's I01B5 form and G-I01B-5.** `check_i01b_isolation` (rule "I01B5 isolation, G-I01B-1"): `module_isolation` with `places` (I01B5_ANSWER_PLACES), so `i01_answer` is named outside its file only at observe.rs's `crate::i01_answer::derive(`, client.rs's `crate::i01_answer::Derived`, and i01_service.rs's `crate::i01_answer::CaptureFacts {`, `crate::i01_answer::answer(` and `crate::i01_answer::self_check(`, each present and allowed once, every other occurrence (a use or pub use declaration, a second call, another spelling) refused at (a), `Derived` and `CaptureFacts` named only there; (e) stays. The symbol check (`check_i01b1_absent`) retires with its gate line (Q-8 (a)), which settles the carried "corroboration" label; G-D2-7 stays. `check_i01b5_send` (G-I01B-5, nine clauses, each its own function): (a) `peer_send` three times, PeerOps' declaration and LinuxWire's fn matched whole inside their trait and impl, and the one `ops.peer_send(` in i01_service.rs; (b) `send_answer` twice, its fn matched whole inside `impl I01Socket {`, and LinuxWire's body; (c) `channel::send` once, inside `send_answer` (G-I01-5's clause as a count); (d) in the two socket files, read in their own scope, no use path ending in `send`, no rename of a path ending in `channel`, no glob; (e) `PeerOps` in `pub trait PeerService {` only in the two signatures (each matched whole), renamed and aliased nowhere, named by no type item, and in no trait header read whole to its `{` with `bracket_scan` (supertraits and where clauses included); (f) the answer, self-check and send statements matched whole and adjacent in `respond`'s outermost block, and `respond` twice: `fn respond(` and one `self.respond(` inside `serve_peer_deadlines` in `impl PeerService for I01Service {` (`Self::respond` refused, X5-5); (g) no `writable: true`, every `readable` binding `channel::Interest { readable: true, writable: false }`, every I01 `.add(` passing it last, every `.modify(` a TcpConn's; (h) `serve_peer_deadlines` once outside its definitions, as `.serve_peer_deadlines(` inside `wait_serving`, no `::serve_peer_deadlines` path; (i) `answered` once outside its definition, as `.answered(` inside `fn sent`; `sent` once outside `fn sent`, as `.sent(` in the send statement; the session's `chain`, `previous` and `last_observed` named only at their four fixed places each, reads included | §6.1, §6.2; DIB §6; B3-4, B3-5, B3-11 (b), (d); Q-6 (a), Q-8 (a); I5D-7..9; I5E-4; I5F-5 |
| R220 | **Gate: G-I01B-6 (a), (c) and G-I01-5's rewrite.** (a) `own_scope_path`: in `resolved_uses(uses, own)` a leading `self`, and in a socket file a leading `crate::<own>` or `super::<own>` (its stem), is dropped when something follows, so its paths resolve through the file's own bindings; `check_socket_items` and G-I01-5 read the socket files that way. (c) `own_scope_strip`: `check_socket_items` removes `self::`, `crate::<own>::` and `super::<own>::` from pub item, field and variant text before `hazards()`. (b) and (d) stay held by G-I01B-6 (e), G-I01B-7 (c) and the pins (F6.8): every DIB 7.4 row runs against the gate, naming the clause that refuses it. G-I01-5 (`check_observer_no_send`): its "no `peer_send`" and "no `channel::send` path" clauses become G-I01B-5 (a) and (c)'s counts (F6.5); its other clauses stay | §6.3; DIB §6; Q-7 (a); F6.5, F6.8 |
| R221 | **Gate: the pinned statements, SnapshotView closed, round 3's folds and the literal pins.** `check_i01b5_statements` (nine clauses, `pinned_pattern`, `WIRE_SETUP_MATCH`'s spacing-free construction over the sources as `observer_code` reads them): (s1) the quota match, then the four statements, then `drop(inputs);`, outermost and adjacent, the configuration Value matched once more with literals kept (its member names), and the `object` and `quota_side` helpers matched whole (I5D-12); (s2) the `SnapshotView` literal, once, in `check_snapshot`'s tail; (s3) the capture push at its two sites; (s4) the `Passed` statement once, in `push_availability`, directly followed by the push that carries it; (s5) the round-start statement directly after `let started = self.client.now();`; (s6) `CaptureGate::from_view` whole, its format text with literals kept; (s7) the freshness statement directly before the one clock statement; (s8) the `CaptureFacts` statement; (s9) `serve_peer_deadlines`' closing statement before its respond statement. `check_i01b5_snapshot_view` (five clauses): one definition deriving exactly `Debug`, one literal outside headers, no impl, no rename or type item, named only at its fixed places (client.rs's three, observe.rs's signature and literal beside its use declaration, i01_service.rs). `check_i01b5_folds` (thirteen clauses): I5F-1 (1) `check_snapshot`'s `inputs` 12, `quotas` 9, `resource_version` 2, `samples` 1, `window` 1, `record` 4 (rev 5's shape); (2) is (s1)'s anchor; (3) `snapshot_once`'s destructuring and call matched whole, `resource_text` twice; (4) `adm4`'s `Verdict::Match` arm matched whole; I5F-2 (2) the `RequestRound` and `Passed` literals once (i01_service.rs's read-only `Round::Passed(Passed {` patterns aside), (3) `request_round` at its seven places (the field, the Epoch literal's `None`, the round's start, its one read `round_state()`, the failed round's clear, the mark's record and the `Passed` statement's take), (4) `passed` twice; I5F-3 (1) `push_capture_view` and `from_view` three times each and `peer_capture_view` at its three places, (2) `captures` counted by enclosing fn and `with_captures` at its definition and run's one call, (3) the `CaptureView` literal only in capture.rs and `CaptureGate`'s only in `from_view`; I5F-7 `wall_ms` and `now` in `respond` only inside its pinned statements. PR review round 1's R1-1 (MON-I01B5-R1), over observe.rs's non-test code: `self.config` and `self.closure` and their fields are never the left side of `=`, compound forms included, read back to the statement's boundary as G-I01B-4 (c3) reads it (R1-1 (1)), never borrowed `&mut` (R1-1 (2)) and never an argument of `std::mem`'s `swap`, `replace` or `take` (R1-1 (3)); the reading is textual, so an implicit mutable borrow (a `&mut self` method on a field, a `ref mut` binding, a destructured `self`) stays code review's. `check_i01b5_constants` (G-I01B-8's form, seven): `REQUEST_ROUND_SPACING` (1 s, also equal to `COALESCE`), `REQUEST_ROUND_DEADLINE` and `I01_EXCHANGE_DEADLINE` (2 s, equal to `EXCHANGE_DEADLINE_SECONDS`), `NO_CAPTURE_ENGINE_TEXT`, and the three slot names (equal to `ROLE_SLOTS`, `LIFECYCLE_SLOT`, `BACKEND_SLOT_PREFIX`), each with its citation; `pinned_constant` reads an array kind as its text | §6.4, §6.5, §6.8; B3-6, B3-7; I5D-3, I5D-4, I5D-11, I5D-12; I5E-2, I5E-3, I5E-6, I5E-7; I5F-1..4, I5F-7; PR R1-1, MON-I01B5-R1 |
| R222 | **Gate: R1-1's two clauses and HE-004-I01B3's carries.** G-I01B-4 (c) counts `binding: Value::Null` only as the ObserverConfig literal's own top-level field (`literal_fields`; HUNT-22's nested `W { binding: Value::Null }`, HUNT-24's `Value::Null.forged()` and a shorthand refuse); (c5), I2E-7 as a gate check: no struct, enum or union body in config.rs (D2_TYPE_ITEM's kinds) declares a `binding` field but ObserverConfig's, once; both accept today's config.rs, whose bytes and pin are unchanged (Q-I01B5-CFG re-ruled; closes I01B2's HUNT-22 carry). G-I01B-8 (t11), R3-1: `answer`'s step 2 is exactly `if let Some(&<b>) = refusals(derived, facts).first() { return Err(<b>); }`, one statement of its outermost block, and `refusals` is named only there and at its definition (rows S1, S2). Round 3's NOTEs: the "(t1)-(t10)" wording (R205); a row each that only one of R2-1's two changes refuses; R2-4: (t2) skips a `const` inside generic angle brackets (`generic_parameter`); and `static mut <name>`, not read as an item name, needs no action, since (t7) refuses every static | §6.6, §6.7; Q-I01B5-CFG; HUNT-22; I5D-10, I5D-16; R3-1; round 3's NOTEs |
| R223 | **The five re-pins (R-B3-PIN, Q-4).** `client.rs`, `i01_service.rs` and `i01_request.rs` in `I01B_GUARDED_PINS`, and `linux_listen.rs` and `linux_net.rs` in `OBSERVER_HOME_PINS`, re-pinned at I01B5's bytes, each in the commit that changes it, each read whole by the PR review (R-TEXT); effect-gate's `linux_os.rs` and `linux_net.rs`, the observer's `config.rs`, `i01_answer.rs` and `linux_capture.rs` keep their pins and bytes. The base self-tests' hard-coded digests change with their files, keeping their intent | §1; Q-4; R-B3-PIN |
| R224 | **The self-tests and the mutation proof.** 420 tests (the base's 401, U1's 9, U4's 10): `I01b1IsolationTests` in the I01B5 form (N2-9's forms, a use and a pub use, a second `self_check(`, another spelling, a missing place, the compiled spelling must-pass) and its I01B3 cases kept, the fixture holding the five places; `I01b1SymbolTests` removed; `I01ListenerRuleTests`' G-I01-5 `peer_send` and `channel::send` rows turned into allowances there, their intent kept as G-I01B-5's rows; `I01b5RuleTests` over the real sources with G-I01B-5's 43 rows (P5-1..P5-5, the three extras, N2-3, N2-3b, N2-4, N2-5, N2-5b, X5-1..X5-5, `send_answer`'s loop and bytes, a default `peer_send` body, a where-clause supertrait, `let f = Chain::answered;`, a second `.sent(`, the self-check altered and moved, E1-E5, the json and std renames), the pinned statements' 26 (D-1, D-2 and each `CaptureFacts` initialiser, ADM-4 after the derive, A1, a fourth or namespace `sealedAdmission` member, the loaded hash from config, another no-engine text, the two helpers, the forged local and local round, a second clock reading, a swapped slot name, a slot true for another variant, `Passed` and the round from another clock, a changed `SnapshotView` initialiser, step 2 removed, the order swapped), the folds' 17 (A2-A4, the forged text at the call, the config digest in adm4's arm, C2, C3, C5-C7, a `CaptureGate` literal in observe.rs, G1, G2, and R1-1's R-P6..R-P9), SnapshotView closed's 5, the seven literal pins, and G-I01B-6's 24 rows (P6-1..P6-10, N2-6, N2-7 in the four files, each with the clause and message that refuse it; P6-10 in effect-gate's files held by the pins). Each row is refused by its rule and, with every other clause disabled, by its named sub-clause's message. The mutation proof (the build's scratch `mutation_proof.py`, reading every table) records each row's actual refusing set: each holds its named sub-clause; a one-member set passes with that clause disabled, a larger set passes with all of its clauses disabled and is refused with each one alone | §8; I5D-7..11; I5E-4..7; I5F-1..7; PR R1-1 |
| R225 | **I5D-13 (ii)'s reading,** confirmed by the monitor: "passed through `self_check`" is the public `self_check`, VPO's observer-knowable observation rules (DESIGN-I01B3 §3.4; DIB §8.1), chain included, run on the exact bytes parsed back with the previous sent observation, beside `answer`'s step 7; any refusal closes without sending. **The SERVER-slot statement** (DIB §8.2, F5.10): "No separate SERVER-slot rule: `hostPreflightDigest`'s capture gate requires `role/SERVER` `TAKEN` in the latest completed set, within 90 s, at every answer." **SR-1** (DIB §7.7): "**SR-1 is amended and accepted by the monitor.** The in-function loop is caught by N2-5. What remains is the call graph: `respond`'s one call made inside a loop or a closure, or recursion through another function. This is R5-1's class, code review's. A second send cannot forge a value, because the chain advances after each send. MODEL_DEFINED records it, and the packet review reads the `respond` call site and its control flow." **The ADM-4 activation** (§0; Q-I01B3-12 (a)): until M1 or M3 loads admission v4, every snapshot's `admissionPolicy` refuses "rendered hash differs", so no answer is served; recorded, not changed | §0, §9; DIB §7.7, §8.2; F5.10; I5D-13 (ii); I5E-9 |

### Superseded and discharged

- **RB1 R1-4/R1-5's "the chain records the request before the gate"** now reads "the chain records only answered
  requests" (R217).
- **I01B2's `Closed::NotAnswered`** is replaced by `NotServed`, `Answer(&'static str)` and `Pipelined` (Q-11 (a));
  its tests are rewritten, keeping their intent.
- **G-I01B-1's I01B3 form** is replaced by its I01B5 form, and **the symbol check retires** (Q-8 (a)), as R206 said.
- **G-I01-5's** "no `peer_send`" and "no `channel::send` path" clauses become G-I01B-5 (a) and (c)'s counts (F6.5).
- **I01B2's R1-1 (HUNT-22)** is closed gate-side (R222); **R3-1** and **round 3's NOTEs** are discharged (R222).
- **I3D-6, I3D-8, I3D-12, Q-1b, Q-1c, Q-9, Q-11 and Q-13**, carried from HE-004-I01B3, land here (R211-R217).

### Points settled at build (inside DESIGN-I01B5's intent)

- **The Chain field's name** is `last_answer`, not the design's `answered`, so that G-I01B-5 (i)'s count of the word
  `answered` (its definition aside, exactly once as `.answered(` in `fn sent`) holds (R217).
- **respond's step 2:** the views' checks come first and freshness last, directly before the clock statement, so that
  I5F-4's "the outermost statement before the clock statement" reads as adjacency; every step-2 refusal is
  `NotServed`, so the order changes no outcome (R216).
- **The configuration and quota Values** are built through two observe.rs helpers, `object` and `quota_side`, the
  crate's spelling of "one i05 JSON object"; both are pinned whole beside the statements (s1), I5D-12's live sources
  named in them.
- **`Availability.round`** carries `Passed` only in the push right after the pass, `Failed` while the latch holds and
  `None` otherwise; `Task::Request` goes to the front of the queue; the round's in-flight state is read through one
  helper, `round_state()`, `request_round`'s one read and its seventh fixed place.
- **`Session.woke`** holds the wake's `now`, so that `session.sent`, whose pinned call has no `now`, renews the idle
  bound from it.
- **A watch phase's end** fails an in-flight round and pushes a non-established availability, so no answer is served
  from a closed phase.
- **G-I01B-5 (d)** reads the backstops as: no use path whose last segment is `send`, no renamed path whose last segment
  (a trailing `self` read as its module) is `channel`, no glob. P5-5's `use super::channel::send;` is also a
  `channel::send` path, so its set is {(c), (d)}, named (c), which runs first.
- **G-I01B-5 (g)** is a tripwire beside linux_net.rs's pin: no `writable: true`, every `readable` binding the readable-only
  interest, every I01 `.add(` passing it, every `.modify(` a TcpConn's.
- **G-I01B-6 (a)** includes the leading `self` that `resolved_uses` already dropped, so its rows' sets are taken with
  the whole reading undone.
- **The answered-path service tests** are in the new `observer_i01_send.rs` (the end-to-end positive, MON-I01B5-STOPS'
  conditions, the exact boundary, the continuation and the refusals), beside `observer_i01_service.rs`'s unanswered
  cases; the round's are in the new `observer_i01_round.rs`.
- **The rows' plantings (R224):** G-I01B-5's, the statements', the folds', SnapshotView's and G-I01B-6's rows plant into
  copies of the real sources; some do not compile as Rust; the rules are textual.

### Evidence

At build, `python3 -I -B` text checks: the brief's and the design's digests (rev 5, `2e79e9b7…`); MON-I01B5-STOPS'
two facts re-read at `d4eab237` (`rendered` compares the rendered directory hash with the pin and `adm4_loaded_hash`,
i01_digest.rs:1023-1037; `loaded_hash()` at admission.rs:175-177 and `digest()` at :212-215; `SEALED_VALUES`' three
members at i01_digest.rs:56); the quoted decisions below, each copied from the operator's record; the inventory (`git
diff --stat d4eab237` names exactly the 18 paths of this section's code list); and the word check (no name token, legacy
term, absolute local path or email address in the packet's 4072 added lines before this paragraph).

MON-I01B5-STOPS' four conditions are tests in `observer_i01_send.rs`: (i) the end-to-end positive, with a v4-loaded
ADM-4 record, sends exactly `answer`'s bytes, which the public `self_check` passes; (ii) a record whose `loaded_hash()` is
`None` makes the render refuse, nothing sent; (iii) a loaded hash other than the pin refuses `RENDERED_HASH_DIFFERS`,
nothing sent; (iv) a four-member `sealedAdmission`, or one with a `namespace` member, refuses as malformed.

The heavy evidence, through the build's `heavy.zsh`, one step at a time, on U5's tree: `cargo test` 787 passed, 0
failed, in 116 binaries (the base: 767 in 114; the new `observer_i01_round` 8 and `observer_i01_send` 7, beside
`observer_capture_epoch` 15, `observer_i01_service` 15, `observer_i01_wait` 7 and `observer_i01_request` 4), 109 s, with
only the vendored ring warnings; both musl release builds; `he-gate: passed`, with 63 contracts, G-I01B-1's I01B5 form
over the four modules' 14 type names and the five listed places, G-I01B-5's 9 clauses, the pinned statements' 9, the
folds' 13, SnapshotView closed's 5, the 7 new literal pins, G-I01B-4's 14 clauses, G-I01B-8's 54 I01B3 pins with (t11),
the guarded pins' 7 entries and the home pins' 3, and G-D1-16's exempt span once on each target; the gate's self-test,
420 tests (the base's 401, U1's 9 and U4's 10), OK; the mutation proof, 240 of 240 rows holding (G-I01B-4's 42,
G-I01B-8's 52, G-I01B-9's 23, G-I01B-1's 8, G-I01B-5's 43, the pinned statements' 26, the folds' 17, SnapshotView
closed's 5, G-I01B-6's 24), each actual set holding its named sub-clause, with R2-1's and R2-4's six carry checks, no
stop; the gate, its self-test and the mutation proof re-ran on R1-1's fold (MON-I01B5-R1). The span check reads commits,
so it runs on this unit's head, beside the zero-bill scan and `tests/verify`; their results are in the build record. The
sim, the verify and their timings are the author's.

The binaries against HE-004-I01B3's sim (`sim/out-i01b3-193baf9.log`): planeon-gate (`f534bd63…`, `2d62ef0a…`), and
broker's, containment's and writer's, with their SBOMs, equal the sim's lines on both targets. planeon-observer's do not,
as section 0 states, since its reachable code now answers: `d7225132…` (x86_64) and `45412bf4…` (aarch64), against the
sim's `a4fcaee5…` and `21117a26…`.

### Code and audit

- `crates/observer/src/observe.rs`, `capture.rs`, `utc.rs`, `client.rs`, `i01_service.rs`, `i01_request.rs`,
  `linux_listen.rs` and `linux_net.rs` (R211-R218); `crates/observer/tests/c_support/mod.rs`,
  `observer_capture_epoch.rs`, `observer_i01_request.rs`, `observer_i01_service.rs` and `observer_i01_wait.rs`, and the
  new `observer_i01_round.rs` and `observer_i01_send.rs`; `tools/gate.py` and `tools/test_gate.py` (R219-R224); this
  section and R205's order. No other file: `config.rs`, `i01_answer.rs`, `main.rs`, `linux_capture.rs`, the I01B1
  modules, effect-gate's and planeon-gate's sources, the contracts, `ci/` and the manifests and lock are untouched.

### Stated residuals

- **R-TEXT** for the five re-pinned files: the PR review reads each whole, not just the diff.
- **SR-1's call graph** (R225): `respond`'s one call inside a loop or a closure, or recursion through another function,
  stays code review's; the chain advances after each send.
- **The failed-round window** (DIB §8.2): while the latch holds, a pending request waits for the next snapshot's view
  and may close `NotServed` at its exchange deadline.
- **I5F-10, in I5D-4 option 2's words:** the round's pass-rule conditions, `Availability`'s other members and capture.rs
  are outside every pin and read whole by the PR review, observe.rs's and capture.rs's diffs included.
- **The textual rules' limits:** G-I01B-1, G-I01B-5, G-I01B-6, the pinned statements and the folds read text, not Rust;
  what they do not read stays code review's in R5-1's class, beside the whole-file pins.

### Carried

- **To HE-008:** the signing; the profile-side rules of VPO (R200); R1-5 (the signer writes `serviceCIDR` in RFC 5952
  text); and the ADM-4 record's origin note (the Observation's `digest` is the record's own, R211).
- **To T04:** the send path on Linux with a real peer; the inventory trace with `sendmsg`; the probe load and the 2 s
  budget, with the wake-to-send trail (I5F-8); and the failed-round window.
- **Round 3's NOTE:** `static mut <name>` is not read as an item name by (t2)'s or (t5)'s item reading; no action is
  needed, since (t7) refuses every static.

### Owner and monitor decisions (verbatim as relayed, 2026-10-26)

> Rulings, monitor under the owner's 2026-10-22 delegation. Record them verbatim (MON-I01B5-PLAN):
> - **Option A:** one packet, with the DESIGN-I01B5 section written directly in DESIGN-I01B3's form. No dossier: the reachable targets are unchanged since 47522704, and the built API is in hand. List those two facts in §10's re-read table at d4eab237, so the reviewer can check them.
>   - §0 says plainly that planeon-observer's reachable code and bytes change, that the first I01 answer is sent, and that planeon-gate is unchanged.
>   - Build units U1-U5 as listed.
> - **Q-I01B5-CFG: (a).** The u64 toleration bound applies at load in config.rs (status 13, beside I2D-10's sealed forms). This brings R1-1 in: (c) is tightened, and I2E-7's "no other binding field" becomes a gate check. config.rs is the sixth re-pin, read whole.
> - **The convergence rule is adopted for every design and PR round of I01B5.**
>   - **Blocking (comes to me):** a defect in reachable or shipped bytes; any route that sends other than through respond's one statement; a VPO-decision or chain issue; a fail-open path; or a form that passes the pins and R-TEXT too.
>   - **Everything else in the same textual class**, behind whole-file pins: folded as rows if an existing gate.py construction closes it, or carried to the next packet, with no new round.
>   - **One addition for this packet:** the PR review must trace the send path end to end. Every byte the observer sends is an answer built by `answer` and passed through `self_check`, and nothing else reaches `channel::send`. Any other byte reaching the socket is blocking.
> - **The carries** R3-1 (with rows S1/S2), round 3's NOTEs, I3D-6, I3D-8, I3D-12, Q-1b, Q-1c, Q-9, Q-11, Q-13 and the "corroboration" label: all in, as listed.
>
> **GO for DESIGN-I01B5 rev 1, light,** then its design review through me. The merge is the owner's per-PR, head-bound approval, and the owner's question will say this is the first packet that sends an I01 answer.

> The correction is confirmed. config.rs at d4eab237 already has SEALED_SECONDS_REFUSAL (:91-92) applied in sealed_values (:649-651), at status 13.
>
> Q-I01B5-CFG is re-ruled by the monitor under the owner's 2026-10-22 delegation. Record it verbatim; it replaces the earlier (a) in MON-I01B5-PLAN:
> - **No config.rs change.** I3D-8's live half lands in observe.rs's pinned derive statement (the bounded u64 written as an exact i05 integer) and in check_snapshot (the read's resourceVersion text). The re-pins stay at five.
> - **R1-1: (a), gate-side only.**
>   - G-I01B-4 (c) is tightened so `binding: Value::Null` counts only as the field's own value.
>   - I2E-7's "no other binding field in config.rs" becomes a gate check.
>   - Both get rows and mutation rows.
>   - config.rs's bytes and pin stay unchanged, and both new clauses must accept today's config.rs. The self-test shows they don't refuse it.
>
>   This closes I01B2's HUNT-22 carry.
>
> The rest of MON-I01B5-PLAN stands. Carry on with DESIGN-I01B5 rev 1.

> DESIGN-I01B5 rev 1 and design review round 1 are acknowledged, and your digests match my reads: the design is ff49fe50 (524 lines) and the brief 6d3ecd74.
>
> Rulings, monitor under the owner's 2026-10-22 delegation. Record them verbatim in .pending:
> - **Q-I01B5D-1: (a).** REQUEST_ROUND_SPACING is 1 s, sourced from COALESCE, as a literal pin.
> - **Q-I01B5D-2: (a).** A new Task::Request in the one probe slot.
> - **Q-I01B5D-3: (a).** After a sent answer, the session stays open with its idle bound renewed and the chain continued, per DIB §4.3. The review checks that the continued chain can't accept a reused challenge, per VPO :114-125.
> - **Q-I01B5D-4: (a).** With no capture engine, SnapshotView.derived is Err (Unavailable, with no default record), and that branch's spelling is pinned.
>
> The two build-time stops stand as stated: ADM-4's digest must be the loaded hash `rendered` compares, and the sealedAdmission member names must be i01_digest's. Either stops the build and comes to me. If a round-1 finding contradicts a ruling, bring it to me first. The convergence rule applies.

> The I01B5 round-1 reviewer's ECONNRESET interruption and same-agent resume are accepted as procedural, not voided, with the disclosure in the record. Adding the Q-I01B5D-3 reused-challenge check to the resumed reviewer is right. Send the verdict when it lands.

> DESIGN-I01B5 round 1 is accepted. The record is 4be49be9, CHANGES_REQUIRED: I5D-1 MAJOR, I5D-2..5 MINOR, I5D-7..11 FOLD and 7 NOTEs. No second route to the socket was found. I5D-1 was a real chain hole; good catch.
>
> Rulings, monitor under the owner's 2026-10-22 delegation. Record them verbatim:
> 1. **I5D-1..5 are adopted as given:**
>    - I5D-1: (a) any datagram while a request is pending closes the session; (b) Chain is keyed to the last *answered* request, set only by `answered()`, with the tests including the pipelined sequence-3 case;
>    - I5D-2: the exchange deadline replaces the idle bound while a request is pending, and `sent` restores it;
>    - I5D-3: one pinned outermost derive statement with `cycle.record()`, and the None branch's named R10 text pinned under G-I01B-8;
>    - I5D-4: the pinned-constructor route, not the residual. CaptureGate is built in a pinned file, reading only `Slot::Taken {..}`, from one pinned statement per push site, and the Passed literal is pinned with `started` from the round's own start;
>    - I5D-5: the named latch, with its test.
> 2. **I5D-7..11 are folded** with their existing constructions.
> 3. **Every NOTE is folded as text in rev 2,** including I5D-15 (the `unchanged()` re-check before the send) and I5D-14 (utc.rs added to scope if touched).
> 4. **I5D-13: (ii).** respond calls the public `crate::i01_answer::self_check(...)` on the exact bytes, parsed back, with `previous` set to the last *sent* observation stored by `session.sent`, as a pinned statement between answer and send. Any refusal closes the session without sending. VPO's full observation rules, chain included, run on every sent byte. G-I01B-1's occurrence table gains the call.
> 5. **A light round 2,** scoped to I5D-1..5's fixes, the new pinned statements and (ii), under the convergence rule. The send-path end-to-end trace is repeated on rev 2.
>
> **The reviewer disclosures are accepted as procedural.** One reminder for all briefs: name tokens are never typed literally, even in a command line. Scans use the unpublished digest file through privacy_hits.

> DESIGN-I01B5 rev 2 and round 2 are acknowledged, and your digests match my reads: rev 2 is 2520fa21 (676 lines) and the brief eb7faa3f. The privacy_scan.py tool is a good standing form.
>
> Ruling, monitor under the owner's 2026-10-22 delegation; record it verbatim in .pending: **Q-I01B5D-5: (a).** A 401 or 403 on a request round keeps the epoch's exit 82, as every apiserver request does. Authorization loss is epoch-wide, and DIB §4.2's "never 85, never escalates" covers list errors, timeouts and marks below F only. The round-2 reviewer checks that no 401/403 path on the request round can lead to a sent answer.
>
> The convergence rule applies. Send the verdict when it lands.

> DESIGN-I01B5 round 2 is accepted: the record is 70d382fd, CHANGES_REQUIRED, with I5E-1..3 MINOR, I5E-4..6 FOLD and I5E-7..10 NOTE. I5D-1 is closed, the 401/403 check holds, and the send-path trace is clean.
>
> Rulings, monitor under the owner's 2026-10-22 delegation. Record them verbatim:
> 1. **Adopt I5E-1..3 as given.**
>    - I5E-1 matters most: no answer is sent at or after t_r + 2 s or past the outer bound. Ready includes both conditions, the ordering is window, then deadline and bounds, then ready, and the exact-boundary test closes NotServed with nothing sent.
>    - I5E-2: the four adjacent outermost statements, with a row.
>    - I5E-3: each pinned statement binds from the field, with the push form at both sites and Passed's `started` from the round's own record.
> 2. **Fold I5E-4..6** as given, with I5E-5's full path.
> 3. **Fold the NOTEs as text in rev 3.**
>    - I5E-7: R10-defined literal pins with a gate equality check against i01_gate's values, and a swapped-name row.
>    - I5E-8: the pairwise reuse rule stays VPO's. Rev 3 states why an older challenge can't replay: sequence must be answered + 1, and previousObservationDigest must be the answered digest. No stricter rule is needed.
>    - I5E-9 and I5E-10 as written.
> 4. **Round 3's outcome is pre-ruled as you proposed.** It is narrow: I5E-1..3, the folds, and the send-path trace repeated.
>    - no class (A) → build GO from rev 3's digest;
>    - a class (A) closable by an existing construction → fold into rev 4, and build GO from rev 4's digest;
>    - only a class (A) needing a new construction or a design change comes back to me.
>
>    Either way, send me the final digest and the round-3 record before the build starts.
> 5. **The reviewer disclosures are accepted as procedural.**

> DESIGN-I01B5 round 3 is accepted. The record is 1f60ecc4, CHANGES_REQUIRED, with I5F-1..3 MINOR (each closed by an existing construction), I5F-4..7 FOLD and I5F-8..11 NOTE. The pre-ruled outcome applies: rev 4 is 77f0c2f0 (894 lines), rev 3 is kept at 8e8fff65, and there is no round 4. The reviewer disclosures are accepted as procedural.
>
> **GO for the HE-004-I01B5 build. The heavy slot is yours:** no cargo, pre-check, dry run or verify is running. Conditions:
> - the ref-only fetch, logged, and a new worktree from d4eab237;
> - i01b5-tools, plus handover_step_i01b5.zsh;
> - BUILD_BRIEF_I01B5.md with U1-U5 (§13) and §14-§16 binding;
> - the two build-time stops (ADM-4's digest is the loaded hash `rendered` compares; the sealedAdmission member names are i01_digest's), and the stop rules;
> - the privacy scan via privacy_scan.py;
> - capped -j 2, PAUSE/HOLD waits, one heavy job at a time, never run_held.sh, no network.
>
> The agent stops after U5 and reports:
> - commit and tree;
> - the unit results;
> - the mutation proof with per-row sets;
> - the coverage map (I5D, I5E, I5F, B3 and the carries);
> - the send-path end-to-end test result;
> - planeon-gate byte-identical.
>
> Send the brief digest at launch.
>
> **Heavy-slot note:** the parallel lane's slot-267 pre-check comes after its PACKET r1. When it's ready, I'll fit it between your cargo steps or ask you for a HOLD_HEAVY window, as before.

> Both stops fired correctly, and I confirmed the facts myself at d4eab237:
> - `rendered` compares the directory hash to pinnedManifestHash and `snapshot.adm4_loaded_hash` (i01_digest.rs:1023-1037);
> - Adm4Record::digest() is the record's own canonical digest (admission.rs:212-215), and loaded_hash() is :175-177;
> - SEALED_VALUES has three members (i01_digest.rs:56).
>
> Rulings, monitor under the owner's 2026-10-22 delegation. Record them verbatim (MON-I01B5-STOPS):
> - **Rev 5 is a factual correction of pinned text against the built API, with no new design round.**
>   - Stop 1: the derive statement passes `&record.loaded_hash().map_or(Value::Null, Value::str)` from the ADM-4-bound record. `digest` stays for the Observation (HE-008), and `record` joins the (b2)/(c3) count list at its fixed places.
>   - Stop 2: sealedAdmission is written with exactly the three SEALED_VALUES members, and the namespace stays top-level `qualificationNamespace`.
>   - §10's re-read table adds both facts with their lines.
> - **Conditions, as build assertions and tests:**
>   - (i) the §7 end-to-end positive passes with a v4-loaded record;
>   - (ii) a record whose loaded_hash is None makes derive refuse (Null), with nothing sent;
>   - (iii) a loaded hash different from the pin refuses RENDERED_HASH_DIFFERS, with nothing sent;
>   - (iv) a four-member sealedAdmission, or one with a namespace member, refuses as malformed.
>
>   The PR review reads observe.rs's statements against i01_digest.rs and admission.rs, line by line.
> - **Resume the same build agent** with a one-line amendment pointing at rev 5's digest. Send me rev 5's digest and the 2-point diff summary when you resume.
> - **The agent's departures are accepted as procedural.** The extra reads weren't forbidden, and the git commands were read-only.

The complete messages are recorded in the operator's `tools/w03/he004/OWNER_DECISIONS.md`.

## HE-005A0: the role-seal extraction (`crates/role-seal`; the observer's `seal.rs`, `lib.rs`'s doc and `Cargo.toml`; the workspace manifest and lock; `tools/gate.py`)

HE-005A0 is step A0 of DESIGN-HE005 revision 5 §4 HE-005A (sha256 `0335ce2d…`, closed under MON-HE005-CLOSE), with the
scope notes of `DESIGN-HE005.NOTES.md` (MON-HE005A-PLAN: A0 and A are two packets, each with its own verify, owner merge
question and binary statement). It is the first packet of HE-005, the capacity broker, and it is a move: the observer's
role-neutral seal code goes into a new safe crate, `crates/role-seal`, with no change of behaviour (O16; Q-HE5-11 (a)).
planeon-observer's bytes change, since crate-qualified symbols move, and its re-pin is declared; planeon-gate,
planeon-broker, planeon-containment and planeon-writer are unchanged; effect-gate's seal is untouched. Its rules are
R226-R232.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R226 | **The move.** `crates/role-seal` (`Cargo.toml`, `src/lib.rs`): std only, `#![forbid(unsafe_code)]`, one path dependency (gate-sys), no registry crate, build script or feature, nothing embedded. It receives the observer seal's role-neutral helpers with their tokens: the capability words (`capability_words`, `capability_sets`, `CapabilitySets`), `filter_length` with `BPF_MAXINSNS` and `INSTRUCTION_BYTES`, `status_threads`, `Prctl` (no `BoundingDrop` and no `AmbientClearAll`, R87's departure), the bounding and ambient reads with `CAP_LAST_CAP` (C9) and the TSYNC return; the types `Stage`, `SealStep`, `SealFailure` and `SealError`; the crate-private `SealOps`, its Linux implementation over gate-sys and the engine (`accept_start`, `plan`, `run_stage1`, `run_stage2` and their helpers) with its 15 fake-kernel tests; the concrete Linux stages `seal_stage1(spec: RoleSpec)` and `seal_stage2(stage1)`; and the tokens `Stage1` and `Sealed`. The role specification `RoleSpec { bounding, kept, program, instructions }` (public fields, `Copy`) holds the bounding set the start state must equal (also the final one: no capability is dropped), the kept set (permitted = effective after stage 1, held by the start permitted set) and the role's published program for the running architecture with its pinned count, which `plan` checks before any change. The engine reads the specification where R87 read the observer's constants: `KEPT` as `spec.bounding` (the acceptance's and the final-state bounding set) and `spec.kept` (the acceptance's permitted set, `kept_sets`), `arch.program()` as `spec.program`, `arch.instructions()` as `spec.instructions`; the specification travels from stage 1 to stage 2 in `Stage1`'s private `Plan { spec, length }`. R86's statuses and R87's stages, order, checks, read-backs and `SealStep`s are unchanged | DESIGN-HE005 §4 HE-005A A0; O16; Q-HE5-11 (a); MON-HE005A-PLAN |
| R227 | **The observer's seal.rs** keeps `CAP_NET_ADMIN`, `CAP_BPF`, `KEPT`, the two `include_bytes!` OBSERVER programs (R88's include rule unchanged: exactly the two), `Arch`, `RUNNING_ARCH`, the instruction counts and their compile-time asserts (now naming `role_seal::INSTRUCTION_BYTES`); its private instance `observer_spec()`, `RoleSpec { bounding: KEPT, kept: KEPT, program: RUNNING_ARCH.program(), instructions: RUNNING_ARCH.instructions() }`, built inside the stage-1 wrapper (a pure match, no system call); its public `seal_stage1()` and `seal_stage2(stage1)`, one-line wrappers over role-seal's stages with their signatures unchanged; and `pub use role_seal::{..}` of the 14 public names its users import (`capability_sets`, `capability_words`, `filter_length`, `status_threads`, `CapabilitySets`, `Prctl`, `BPF_MAXINSNS`, `CAP_LAST_CAP`, `SealError`, `SealFailure`, `SealStep`, `Sealed`, `Stage`, `Stage1`). `CAP_LAST_CAP` moved with the reads that use it and is re-exported. `main.rs`, `status.rs`, `linux_listen.rs`, `linux_net.rs`, `linux_capture.rs`, every pinned file and both test files (`observer_seal.rs`, `observer_kernel_text.rs`) are byte-identical; `lib.rs` changes only its module doc's engine sentence. `Stage1`'s derived `Debug` now shows the `RoleSpec`; nothing formats it (R230) | §4 A0; MON-HE005A0-U1 (addendum 2, 3) |
| R228 | **D6.** role-seal's `SealOps` engine is crate-private; the public stages are concrete over its Linux implementation, present only on Linux, and the only makers of `Stage1` and `Sealed` (private fields; no `Clone`, `Copy` or `Default`). `RoleSpec`, though public, only parameterises those real stages, so no crate can obtain a token from a fake. check_role_seal (b) holds the public item set (R231), proven by its own failing rows | effect-gate's D6; §4 A0; MON-HE005A-PLAN |
| R229 | **The pure-move proof, by script** (MON-HE005A-PLAN; the brief's addenda 1 and 2): the build's scratch `pure_move.py`, lexing with `gate.py`'s `rust_code` (comments removed, literals kept), lists every item of the base `seal.rs` (120: 68 top-level, 52 in the test module) and of the two new files (role-seal 115, the observer 18). No item is added or dropped outside the listed exceptions (the two `pub use` re-export lines, `RoleSpec`, `observer_spec`, the two observer wrappers) and exception 4, the tests' fixture: seven items under `#[cfg(test)]` (`CAP_NET_ADMIN`, `CAP_BPF`, `KEPT`, `PROGRAM_X86_64`, `PROGRAM_AARCH64`, `Arch`, `impl Arch`). Every moved or kept item's tokens are equal but for 2 qualifiers (`role_seal::` on `INSTRUCTION_BYTES` in the two asserts), 1 visibility (`INSTRUCTION_BYTES` `pub`), 9 specification fields and 29 carriers (5 parameters, 6 arguments, 5 Plan fields, 13 `.spec()` calls; each only adds or threads the specification), with 0 other: PURE. The values, parsed from the source: `KEPT` = 549755817984 (0x8000001000) at `f4b05e9c`, equal to the OBSERVER instance's `bounding` and `kept` (6 sites); `arch.program()` (`arch` bound to `RUNNING_ARCH`) = `OBSERVER.x86_64.bpf`, 2024 B, `a20d2a95…`, and `OBSERVER.aarch64.bpf`, 1936 B, `887bf078…`, equal to its `program` (2 sites); `arch.instructions()` = 253 and 242, equal to its `instructions`. The fixture's constants and counts equal the observer's (12, 39, `KEPT`, 253, 242, 2024 and 1936 bytes); its program bytes are zero-filled stand-ins, since role-seal embeds nothing, and the observer's `tests/observer_seal.rs` still pins the real bytes (`the_embedded_programs_are_the_published_bytes`, beside the decode and length tests) | MON-HE005A-PLAN; MON-HE005A0-LAUNCH; MON-HE005A0-U1 |
| R230 | **Gate: role-seal joins the observer's rules.** `OBSERVER_LINKED_CRATES` (the exact set; the SBOM's workspace set for planeon-observer becomes {gate-sys, i05-protocol, observer-sys, planeon-observer, role-seal}), `SCANNED_CRATES` (the linked-source tripwire, foreign items, Debug, socket modules, read_link, macros, code before main, prints), `OBSERVER_POST_SEAL_CRATES`, `OBSERVER_NO_PANIC` (its `lib.rs` outside the strict test block) and `CRATE_ROOTS` (`#![forbid(unsafe_code)]`); `role_seal` joins `CRATE_PATH_ROOTS`, so no observer logic module reaches it. The workspace shape has 12 members; `OBSERVER_SEAL_RS`'s include rule is unchanged. A `Stage1` is printed nowhere: the print rule refuses printing it in every linked source, role-seal included; in `main.rs` the seal-order grammar refuses formatting it between the stages or in another function; the no-panic list refuses a panic carrying it through `unwrap` or `expect` in role-seal and `main.rs`. `format!` into a `String`, and `unwrap_err` or `expect_err` (which the panic list does not name) outside `main.rs`'s pinned grammar, stay code review's (R3) | §4 A0 (H5E-8); MON-HE005A0-U1 (addendum 2, 3 and 4) |
| R231 | **Gate: check_role_seal** (D6; exception 4), four clauses, each its own function: (a) role-seal's `src/` holds only `lib.rs`; (b) read without comments and literal contents, outside its strict `#[cfg(test)] mod tests` block, its public items are exactly 18 (`CAP_LAST_CAP`, `BPF_MAXINSNS`, `INSTRUCTION_BYTES`, `RoleSpec`, `CapabilitySets`, `capability_words`, `capability_sets`, `filter_length`, `status_threads`, `Prctl`, `Stage`, `SealStep`, `SealFailure`, `SealError`, `Stage1`, `Sealed`, `seal_stage1`, `seal_stage2`), its pub methods exactly `Prctl::arguments`, `SealError::step` and `SealError::failure`, and its pub fields exactly `RoleSpec`'s four and `CapabilitySets`' three; a `pub` the clause cannot place refuses; (c) outside that block, no `include_bytes!` or `include_str!`, no const or static whose type names `u8`, no `RoleSpec` literal and none of the fixture's names; (d) its manifest's one dependency is gate-sys by path, with no dev-, build- or target table | D6; MON-HE005A-PLAN; MON-HE005A0-U1 (addendum 2, 2) |
| R232 | **The self-tests.** `LINKED_TREE` gains role-seal's root, so every tree built on it counts one more linked and workspace source (each moved count is in the build record, with its reason). New rows: role-seal in every linked-crate scan, the post-seal list and the print rule's two `Stage1` forms (16, beside the root's `deny` row); the logic modules naming `role_seal` (4 forms in each of two modules); role-seal's no-panic (4, beside the strict block passing); the closure (role-seal reaching effect-gate; the HE-004D1 shape without role-seal); and `RoleSealRuleTests` over a copy of the real `lib.rs` and manifest: the real copy passes, (a) 3 rows, (b) D6's 14 failing rows (a public `run_stage1`, `run_stage2`, `SealOps`, `plan`, `LinuxOps` or `Plan`, a public `seal_with` over `SealOps`, a `pub use` of the engine, a pub field and a pub constructor of `Stage1`, a listed item made private, and three `pub`s the clause cannot place), (c) 13 rows and (d) 7 rows. The gate's self-test: 428 tests (the base's 420 and these 8), OK. The mutation proof (the build's scratch `mutation_proof.py`, reading the rows from these tests): 68 of 68 rows hold, each actual refusing set holding its named sub-clause: check_role_seal's 37 ((a) 3, D6's 14 in (b), (c) 13, (d) 7; each set one member, the removed `lib.rs` {a, b, c}), the linked-crate 17, the logic-module 8, the no-panic 4 and the closure 2; with A0's membership taken out of the gate's tables, every existing-rule row passes but the two rooted `::role_seal` forms, the `unsafe` row (a workspace-wide rule) and role-seal reaching effect-gate | §4 A0; MON-HE005A-PLAN; MON-HE005A0-U4 |

### Binaries

Declared up front (DESIGN-HE005 §4 A0): moving reachable seal code into a new crate changes crate-qualified symbols, so
**planeon-observer is re-pinned**: x86_64 sha256 `a317a7b5be9a360dddb02cbbc2eab5534a2c0fc72caf2275a93baf4b6c057fb1`
(SBOM `4d7e713e0f6fe85671cf6f194f0ba3f5b7765f5e1218a6615b5e2954b0c5ff47`) and aarch64
`daa9482a5a77e1d4ca27e926e795aec72935b2c1e77a786be719207f988cf825` (SBOM
`380f35cc38e6fd4e6439c362630c86e9b4efcaff1d043a8e7eaa429f9dde4086`), against HE-004-I01B5's `d7225132…` and `45412bf4…`,
with the source diff showing only the move; its SBOM's workspace set gains role-seal. MON-I01B3-BIN's identical branch is
not claimed. planeon-gate, planeon-broker, planeon-containment and planeon-writer are byte-identical to the base's, the
values this file records for them (HE-004D1's evidence, carried through HE-004-I01B5's): x86_64 planeon-gate `f534bd63…`,
planeon-broker `3ae4f143…`, planeon-containment `77886c4b…`, planeon-writer `684149d7…`; aarch64 `2d62ef0a…`,
`5508d7d5…`, `8fd74ad0…`, `cfb11b59…`. Their SBOMs (x86_64 `d7e372f0…`, `53960f97…`, `87527c4d…`, `b2444475…`; aarch64
`e1b8156b…`, `65c158e8…`, `2c413832…`, `3d525136…`) follow from inputs A0 does not change: each binary's sha256, the
closure table, its workspace set and its vendored set. `Cargo.lock` gains path entries only: the role-seal path package
and planeon-observer's edge to it.

### Superseded and discharged

- **R87's location:** the observer's seal engine, its helpers and its 15 fake-kernel tests are role-seal's (R226-R228);
  R87's behaviour, statuses and residuals stand as written.
- **HE-004A's carried "HE-005..HE-007: a shared, role-neutral seal module extracted before they add their seals"
  (Q-HE4A-6 (a))** is discharged for the observer; effect-gate's copy stays carried (R2, below).

### Evidence

At build, light (`python3 -I -B` text checks, no cargo): the brief's, its three addenda's and the design's digests
(`8b98fecc…`, `8f433a86…`, `835ec8af…`, `dfe36016…`, `0335ce2d…`); the pure-move proof, PURE (R229); every
source-text check `main()` calls, run over the worktree by importing `tools/gate.py` read-only, passing (check_role_seal 18 public items; the linked
sources 92; the observer post-seal sources 55; the no-panic sources 30; the workspace shape 12 members); the planted
copies refused by check_role_seal's clauses (b) and (c) and by the print, seal-order and no-panic rules (R230); the word
check over the packet's added lines (no name token, legacy term, absolute local path or email address: every count 0);
and the zero-bill scan, light, passed (rc 0).

The heavy evidence, through the build's `heavy.zsh`, one step at a time, on the monitor's word (MON-HE005A0-U4), on
U3's tree: `cargo test` 787 passed, 0 failed, in 118 test binaries (the base's 787 in 116: role-seal's unit tests, 15,
and its doc-tests join, and the observer's library unit tests go from 17 to 2), 161 s, with only the vendored ring
warnings; both musl release builds (28 s and 24 s); `he-gate: passed` (52 s) with 63 contracts, the workspace shape's
12 members, the linked sources 92, the observer post-seal sources 55, the no-panic sources 30 and check_role_seal's 18
public items, and the binary lines above; the gate's self-test, 428 tests, OK (45 s); the mutation proof, 68 of 68 rows
holding (R232); the span check, 8 words against `f4b05e9c` over the 10 files the packet changes: 15051 words read, 0
shared spans; `tests/verify`, 13 tests, OK. The sim, the verify and their timings are the author's.

### Code and audit

- `crates/role-seal/Cargo.toml` and `src/lib.rs` (new; R226, R228); `crates/observer/src/seal.rs` (R227),
  `crates/observer/src/lib.rs` (its module doc's engine sentence) and `crates/observer/Cargo.toml` (the path dependency);
  `Cargo.toml` (one member) and `Cargo.lock` (path entries only); `tools/gate.py` and `tools/test_gate.py` (R230-R232);
  this section. No other file: effect-gate's sources and seal, gate-sys, the observer's other sources and tests, the
  contracts, `ci/` and the vendored crates are untouched.

### Stated residuals

- **R3, the textual reading's limits:** check_role_seal reads text, not Rust; a form it does not read (a public path
  reached through a macro, a `format!` of a token, an `unwrap_err`) stays code review's, beside the whole-file pins.
- **Two Stage1-format forms, not refused** (R3's class, unchanged by A0; no rule is widened in a pure move,
  MON-HE005A0-U4): `format!` into a `String` inside role-seal, and `unwrap_err` or `expect_err` carrying a `Stage1`
  outside `main.rs`'s pinned grammar. HE-005A carries clause (e): role-seal's and the broker's non-test code refuse
  `format!`, `write!` and `{:?}` of `Stage1` or `Sealed`.
- **The tests' stand-in programs:** role-seal's engine tests run against zero-filled programs of the published lengths;
  the published bytes are pinned by the observer's own tests, and each built planeon-observer holds its program exactly
  once (R90).

### Carried

- **R2, the remaining seal copy** (DESIGN-HE005 §8; MON-HE005-R2): effect-gate's `seal.rs` keeps its own copy of the
  role-neutral helpers beside role-seal until its successor, the next packet that edits effect-gate's seal or HE-008's
  seal-configuration pass, whichever comes first. That packet moves effect-gate onto role-seal, with planeon-gate under
  MON-I01B3-BIN's proof or a declared re-pin.
- **To HE-005A** (on A0's merged base): the broker's seal over role-seal with BROKER's specification, the four programs
  vendored (CONTRACTS 63 → 67) and the I02 listener; role-seal's second user.
- **To T04:** R87's items stand unchanged (the installed filter equal to the OBSERVER digest, `Seccomp_filters: 1`,
  `PR_CAPBSET_READ(41)` EINVAL, TSYNC and dumpability at exec).

### Owner and monitor decisions (verbatim as relayed, 2026-10-26)

> MON-HE005-CLOSE: ruled (a). DESIGN-HE005 closes at rev 5 (0335ce2d). Apply it to DESIGN-HE005.md as class B folds of a passed round, with no further round.
>
> What I checked:
> - the round-4 record's sha256 is 7fbdd791, verdict PASS_FOR_BUILD: 2 class B and 3 NOTEs, privacy 0;
> - rev4 is 6e7a2bb8, kept;
> - the rev4 → rev5 diff, read in full, is text only: H5G-1 marks the superseded post-exec read, H5G-2 drops startDeadlineSeconds and names the deadline, H5G-3 is all-ones and the widened pinned span, H5G-4 is STARTED before exec plus its vector, and H5G-5 is the not-on-R1 sentence. Privacy 0.
>
> The round-4 reviewer disclosures are noted, with no action.
>
> Next, HE-005A0 and HE-005A:
> - **Allowed now (light):**
>   - the build brief and task-packet YAML;
>   - writing code from rev 5;
>   - light checks: gate.py dry text checks with no cargo, the zero-bill scan, and the privacy scan.
> - **Waits for the heavy slot:** any cargo build or test, a sim, or a mutation proof. The slot comes after slot 268's dry run and verify; I'll tell you when it's free.
> - **Plan to send me before any agent launch:**
>   - A0 and A as one packet or two;
>   - each one's binary statement: A0 declares the observer re-pin up front; in A, only planeon-broker's bytes change and the other four stay identical;
>   - CONTRACTS 63 → 67 for the seccomp-v3 first vendor;
>   - the gate rules each adds;
>   - the agent caps and the PAUSE/HOLD checks.
> - **Slot 269:** EDGE-V12, the I02/I03 registration plus H5E-10's errata list, without the (a) matrix item. It is assigned after 268 merges.

> MON-HE005A-PLAN: your plan is approved. Go ahead with the light preparation.
>
> Rulings (owner delegation):
> - **Packet count: two.** HE-005A0 (role-seal extraction and the observer re-pin) is one PR. HE-005A (the broker's seal, programs and listener) follows on A0's merged base. Each has its own verify and its own owner merge question, with one binary statement each.
> - **Q-HE5A-1: (a).** Following Q-HE4A-1 (b)'s precedent, A seals with nothing between the stages.
>   - §3.1's signed configuration (ring with its pinned registry line, and the black_box) and the HOLD derivation move to HE-005C, where they are first consumed.
>   - BROKER_LINKED_CRATES stays exactly {broker, role-seal, gate-sys}, and A's Cargo.lock gains path entries only.
>   - Record this in the design notes as a scope move with no design change. A's listener closes every connection unanswered, so nothing is lost before C.
>
> The binary statements, CONTRACTS 63 → 67 (vendored byte-identical, BROKER embedded in A, WORKER vendored now and embedded in C), the gate rules for A0 and A, and the agent kit and rules are all accepted as written.
>
> One addition for A0: the PR must show the move is pure by script, not by eye:
> - every moved item's tokens are equal before and after, apart from the path or crate qualifiers;
> - no item is added or dropped;
> - D6's private engine is proven by the item-set rule's own failing test.
>
> Now (light):
> - BUILD_BRIEF_HE005A0.md, the A0 YAML, the worktree mas-harness-operator-he005a0 from f4b05e9c, and the kit;
> - then the agent launch prompt, sent to me with its digest before launch.
> The agent may write code and run light checks. Cargo, musl builds, the gate run, the self-test, the mutation proof and the sim all wait for my heavy-slot word. Slot 268's dry run is running now, and its verify follows.

MON-HE005A0-LAUNCH (the A0 build agent's launch, with the pure-move proof's value equality) is cited by its id and the
launch prompt's digest, `cc3183e4…`, not quoted. MON-HE005A0-LAUNCH's value equality, MON-HE005A0-U1 (the NOT PURE
amendment: the carrier kind, exception 4 and the build's departures, accepted) and MON-HE005A0-U4 (the heavy GO: clause
(d)'s failing rows in the mutation proof, the two Stage1-format forms as a stated residual) are the build brief's addenda
1, 2 and 3 (`8f433a86…`, `835ec8af…`, `dfe36016…`). The complete messages are recorded in the operator's
`tools/w03/he005/OWNER_DECISIONS.md`.

## HE-005A: the broker's seal, programs and I02 listener (`crates/broker`; the four `contracts/seccomp-v3/` BROKER and WORKER programs and `contracts/PROVENANCE.md`; `Cargo.lock`; `tools/gate.py`)

HE-005A is the rest of DESIGN-HE005 revision 5 §4 HE-005A after step A0 (sha256 `0335ce2d…`), with the scope notes of
`DESIGN-HE005.NOTES.md` (Q-HE5A-1 (a): nothing between the stages; §3.1's signed configuration and the HOLD derivation
move to HE-005C), built as the HE-005A plan (`427eb860…`) states it under MON-HE005A-PLAN2, on A0's merged base
`ebc22393`. It is HE-005's second packet and role-seal's second user. It vendors edge record v11's four seccomp-v3 BROKER
and WORKER programs (CONTRACTS 63 → 67; BROKER embedded, WORKER held for HE-005C); it turns HE-001's planeon-broker
scaffold into a library and a binary in the observer's form, sealed by role-seal's two stages with the broker's role
specification and a start-state pre-check of its own; after the seal it binds the I02 listener and closes every
connection unanswered. It meets the five blocking obligations HE-005A0 carried (clause (e), R1-1, R1-2, R1-3 and R1-5;
MON-HE005A0-U4, MON-HE005A0-PUSH) as gate rules with failing rows. It holds no broker logic: the configuration, HOLD,
the lifecycle W1-W6 and every I02, I03 and I05 frame are HE-005B's to HE-005D's. Only planeon-broker's bytes are to
change; role-seal's code is untouched. Its rules are R233-R245.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R233 | **The four programs vendored.** `contracts/seccomp-v3/BROKER.aarch64.bpf`, `BROKER.x86_64.bpf`, `WORKER.aarch64.bpf` and `WORKER.x86_64.bpf`, mode 100644, each written with `git show "d7a3cda5:architecture/compiled-filter-programs/programs/<file>"` from harness-onion and checked against its edge record v11 row (`operator-harness-engineering-v11.json`, sha256 `9188980f…`, 41534 bytes; the rows labelled HE-005, REGISTERED_BEFORE_USE, BYTE_IDENTICAL, provider packet MET-ENFORCE-025, null `providerCommit`): BROKER aarch64 `bc9c5a37…` (2488 bytes, 311 instructions), BROKER x86_64 `95221bd0…` (2608, 326), WORKER aarch64 `cc04a471…` (1376, 172), WORKER x86_64 `5616c909…` (1496, 187). `CONTRACTS` registers the four, 63 → 67. `contracts/PROVENANCE.md` gains one section, "Compiled BROKER and WORKER programs (HE-005A)", after the HE-004-I01B4 section and before the NIST vectors, with the four lines in the file's line form; no existing line changes (MON-HE005A-PROV). Only BROKER is embedded (R235); the WORKER programs are vendored only, for HE-005C's worker filter | DESIGN-HE005 §2, §4 HE-005A; MON-HE005A0-MERGED; MON-HE005A-PROV |
| R234 | **planeon-broker, a library and a binary,** in the observer's form: `src/lib.rs` (`#![forbid(unsafe_code)]`; the modules `seal`, `status` and, on Linux only, `linux_listen`; `ListenerError`; the `I02Listener` seam and `serve_unanswered`, R238), `src/seal.rs` (R235, R236), `src/status.rs` (R237), `src/linux_listen.rs` (R238) and `src/main.rs` (`#![forbid(unsafe_code)]`; R235). Its manifest drops `host-common` (H5D-12) and depends on gate-sys and role-seal by path, nothing else: planeon-broker links exactly {crates/broker, crates/role-seal, crates/gate-sys} (`BROKER_LINKED_CRATES`), with no registry crate, build script or feature. `Cargo.lock` changes only planeon-broker's dependency list (host-common out, gate-sys and role-seal in): path entries only | §4 HE-005A; H5D-12; the notes (Q-HE5A-1 (a)); MON-HE005A0-MERGED |
| R235 | **The broker's seal** (`seal.rs`, `main.rs`). `CAP_SETGID` 6, `CAP_SETUID` 7, `CAP_NET_ADMIN` 12 and `CAP_BPF` 39, and `KEPT`, their four bits (HI-7's BROKER row, O4); the two BROKER programs embedded with `include_bytes!` as `&[u8; 2608]` (x86_64) and `&[u8; 2488]` (aarch64), with their counts 326 and 311 pinned by compile-time asserts against `role_seal::INSTRUCTION_BYTES`; `Arch`, `RUNNING_ARCH`; and `spec(arch)`, `RoleSpec { bounding: KEPT, kept: KEPT, program: arch.program(), instructions: arch.instructions() }`. Bounding = kept: the start bounding set must already equal the four, permitted must hold them and ambient must be empty, and no capability is dropped. The stages are role-seal's (R226-R228; R87's steps, checks and read-backs unchanged): the public `seal_stage1()` runs the pre-check (R236) and then `role_seal::seal_stage1(spec(RUNNING_ARCH))`; `seal_stage2(stage1)` is `role_seal::seal_stage2(stage1)`. Both return the broker's own `SealError` (`Start(StartCheck)` or `Seal(role_seal::SealError)`), so `main` maps either through one `status::seal`. `main.rs` runs stage 1 as its first statement and stage 2 as the next, with nothing between them (Q-HE5A-1 (a)), then `ExitCode::from(serve(&sealed))`; `serve` builds the Linux listener from `&Sealed` and returns `status::listener(&serve_unanswered(..))`. On other targets the stub exits with `NOT_LINUX` | O1, O4, O15; §4 HE-005A; Q-HE5A-1 (a) |
| R236 | **The start-state pre-check.** role-seal checks one thread, real, effective and saved uid and gid 0 (`getresuid`, `getresgid`) and the capability sets, not the filesystem ids (O-W03-PEER-EXE) or the supplementary groups (SEC-5, A1-GROUPS). So the broker's `seal_stage1` first makes one read of the process's own status (`gate_sys::seal::own_status`), and `pre_check` requires, in this order: the read succeeded (36); the one `Uid:` line holds exactly four decimal fields and the fourth, the filesystem uid, is 0 (37); the same for the one `Gid:` line and the filesystem gid (38); the one `Groups:` line lists nothing, only tabs and spaces after its prefix (39). A missing or repeated line refuses. It makes no write, and a refusal makes no write; role-seal's stage 1 runs only after it passes. role-seal's code is unchanged, and the gate's seal-order site still sees `seal_stage1()` first. `StartCheck` (`Status`, `FsUid`, `FsGid`, `Groups`) is the broker's own type, and `status::start` maps it to 36-39, outside the seal's ranges (40-59 for stage 1, 60-79 for stage 2). Each refusal has a failing test (R244) | O2, O11; MON-HE005A-LAUNCH |
| R237 | **The exit statuses** (`status.rs`): one distinct, non-zero status below 200 per failure point, and no status 0. `seal_step` is the observer's table, token for token (stage 1 40-54, stage 2 60-66; R243's text rule); `NOT_LINUX` 2 (the non-Linux stub) and `NOT_YET_SERVING` 10, kept as the observer's (`main` does not reach it, since it serves); the pre-check's `START_STATUS` 36, `START_FS_UID` 37, `START_FS_GID` 38 and `START_GROUPS` 39; and **the listener error, `LISTENER` 24**, for every `ListenerError` (`Listen`, `Register`, `Wait`, `Accept`). No status is held in a byte array (R241's broker form). The monitor's ruling: "The statuses (pre-check 36-39, listener 24) are noted for MODEL_DEFINED." (MON-HANDOVER-8-PRI) | Q-HE5A-2 (a); Q-HE5A-3 (a); MON-HANDOVER-8-PRI |
| R238 | **`serve`, unanswered.** `I02Listener` (in `lib.rs`) offers `listen`, `wait`, `accept` (a connection's number, or none queued) and `close`, and no read or write. `serve_unanswered`, single-threaded, calls `listen` once, then loops: a wait, one accept, and an accepted connection closed at once; it returns only a listener error. `linux_listen.rs`, the one broker file that names gate-sys's `channel`, holds `LinuxI02` (private fields, no `Debug`, built only by `new(&Sealed)`): `listen` binds `/run/planeon/live-proxy/capacity-broker.sock` through `channel::listen_seqpacket_plain`, after the seal, and registers it alone with a `Poller` for readability; `wait` waits with no timeout; `accept` is gate-sys's `accept`, holding at most one connection; `close` drops it, with no `sendmsg` and no `recvmsg` made on it. The broker never unlinks the path: an existing one fails `bind` (24), and HE-008's unit clears it before the start (owner: systemd cleans sockets). Nothing reads a peer's credentials or bytes, and no frame is written | O12; Q-HE5A-3 (a); MON-HE005A-PLAN2 |
| R239 | **Blocking obligation 1, clause (e), as built:** `check_role_seal` (e), `role_seal_formatting`. Outside strict test blocks, role-seal's `lib.rs` and every `crates/broker/src` source hold, read without comments and with literal contents emptied, none of `format!`, `format_args!`, `write!`, `writeln!`, the word `fmt`, `unwrap_err` and `expect_err`, and no string literal holds a Debug format specifier (`{:?}`, `{:#?}`, `{:x?}` and any `{..:..?}`). This is stricter than written ("`format!`, `write!` and `{:?}` of `Stage1` or `Sealed`"): a text rule cannot tell a token's value from another's, so it refuses each form in both crates. The tokens have no impl at all (R240 (iv)), so with the print rule and the no-panic rules this leaves neither crate a way to put a token's Debug text anywhere. Ruled: "Clause (e) built stricter than written is accepted." (MON-HANDOVER-8-PRI). It closes A0's stated residual, the two Stage1-format forms | MON-HE005A0-U4; MON-HANDOVER-8-PRI |
| R240 | **Blocking obligation 2, R1-1, the tokens closed:** `check_seal_tokens`, check_i01b_binding's constructions over role-seal's `lib.rs` (its strict test block aside) and the observer's and the broker's non-test sources, five clauses, each its own function. (i) The definitions: `struct Stage1` and `struct Sealed` once each, their fields exactly `plan: Plan` and `_sealed: ()` with no visibility, their attributes exactly `#[derive(Debug)]` and `#[must_use]`, so neither is a unit or tuple struct and neither derives `Default`, `Clone`, `Copy` or another trait. (ii) No `Self {` or `Self(` in role-seal's `lib.rs`; each token's literal exactly once there, inside `fn seal_stage1` and `fn seal_stage2` respectively, and in no observer or broker source. (iii) The exact signatures `pub fn seal_stage1(spec: RoleSpec) -> Result<Stage1, SealError>` and `pub fn seal_stage2(stage1: Stage1) -> Result<Sealed, SealError>`, each once, concrete (not generic over `SealOps`), each name once. (iv) No impl header names either token: no `impl From<..> for`, no other trait impl and no inherent impl. (v) Neither is renamed with `as` or named by a type alias | MON-HE005A0-PUSH; HE-005A0 PR review round 1, R1-1 |
| R241 | **Blocking obligations 3 and 4, R1-2 and R1-3.** `check_role_seal` (f), `role_seal_type_items` (R1-2): outside the strict test block, role-seal's `lib.rs` holds no `type` item naming `u8` (read to its `;` at bracket depth 0) and renames `u8` in no use path, beside clause (c)'s const and static rule. `check_broker_bytes`, R1-2's broker form: outside `seal.rs`, the broker's non-test sources hold no const or static whose type names `u8` other than a lone `u8` (an exit status), no such `type` item and no `u8` rename, so the program bytes live in `seal.rs` alone, under its include rule (R243). `check_role_seal` (g), `role_seal_byte_functions` (R1-3, by a rule): no fn of role-seal's `lib.rs` whose return type names `u8` holds an array expression or a byte-string literal in its body | MON-HE005A0-PUSH; MON-HE005A-PLAN2 |
| R242 | **Blocking obligation 5, R1-5, the stage calls confined:** `check_role_seal_stage_calls`, over the observer's and the broker's non-test sources, in check_observer_no_send's item form with `resolved_uses` rooted at `role_seal` (H5E-12's form): (a) no use path imports the role_seal crate itself (`role_seal`, `role_seal::{self}` or `::role_seal`; renamed or not; `pub`, `pub(crate)` or private), holds `role_seal` as a segment after its head (`crate::seal::role_seal`, `self::role_seal`, `super::seal::role_seal`), renames or globs `role_seal`, or imports either stage; imports of role-seal's other items stay allowed; (b) no `role_seal::seal_stage1` or `role_seal::seal_stage2` path, whatever precedes it (`::`, a path segment or nothing), outside each role's `seal.rs`; (c) in each of the two `seal.rs`, each stage named exactly once, whatever precedes it, as a call inside its own fn of the same name. As built at U2, (b) and (c) skipped a stage path preceded by `::` and (a) read only use paths headed by `role_seal`, so a `seal.rs` re-exporting the crate (`pub(crate) use role_seal;`) let another source call `crate::seal::role_seal::seal_stage1(..)`: HE-005A PR review round 1's R1-1 (class A), fixed in U6 (MON-HE005A-R1). `resolved_uses` gains an optional root (its default, gate-sys's, unchanged), and `MAIN_LIBRARY_ROOTS` names each binary's library for the alias rule | MON-HE005A0-PUSH; H5E-12; MON-HE005A-R1 |
| R243 | **The broker's other gate rules.** crates/broker joins `SCANNED_CRATES` (the linked-source tripwire, foreign items, Debug, socket modules, macros, code before main, prints), the gate's post-seal list (`POST_SEAL_CRATES`), `CRATE_ROOTS` (`lib.rs` and `main.rs`, `#![forbid(unsafe_code)]`) and its own no-panic list (`BROKER_NO_PANIC`, its five sources, the two length asserts aside); `LINKED_EXCEPTIONS` allows `main.rs`'s one `use std::process::ExitCode;`. `check_workspace_shape` holds planeon-broker's closure to exactly `BROKER_LINKED_CRATES`. `BROKER_SEAL_SITE` holds `main.rs` to the seal-order grammar with the observer's parameters: stage 1 first and exact, nothing between, the exact stage-2 statement, the exact tail `ExitCode::from(serve(&<the stage-2 binding>))`, its pinned imports, two `fn main` and `fn serve`. `linux_listen.rs` is the broker's one socket file (`SOCKET_FILES`, `SOCKET_CRATE_MODULES`), re-exporting nothing. `check_broker_includes`: only `seal.rs` embeds, exactly the two BROKER programs, with `include_bytes!`. `check_broker_status_table` (Q-HE5A-2 (a)): the broker's `seal_step`, `NOT_LINUX` and `NOT_YET_SERVING` equal the observer's token for token. And, for each built planeon-broker, `check_broker_binary`: its architecture's BROKER bytes exactly once, no `membarrier` or `__membarrier`, and none of §3.5's `__synccall`, `setresuid`, `setresgid`, `setuid`, `setgid`, `pthread_create`, `fork` and `posix_spawn` in its `.symtab` (the MEMBARRIER form). Folded from HE-005A PR review round 1 (MON-HE005A-R1): `check_broker_never_unlinks` (R1-4, G-I01-1's form): the broker's non-test sources, read without comments, literal contents or strict test blocks, name none of `I01_REMOVALS`' `unlink`, `remove_file`, `remove_dir`, `remove_dir_all`, `rename` and `hard_link`, so the I02 path is never removed by the broker (O12); and `check_broker_serve` (R1-5, G5's form, as `check_observer_serve` reads the observer's serve), two clauses: (a) `serve`'s body names `status::listener`, `serve_unanswered` and `LinuxI02` exactly once each, in that order; (b) the body is token for token `{ status::listener(&serve_unanswered(&mut LinuxI02::new(sealed))) }`, so `serve` reaches the listener seam once and returns only its status (Q-HE5A-3 (a)) | §3.5; §4 HE-005A; MON-HE005A-PLAN2; MON-HE005A0-MERGED; MON-HE005A-R1 |
| R244 | **The tests.** Under `crates/broker/tests/`: `broker_seal.rs` (the test's own SHA-256 against published vectors, so no dev-dependency joins; the embedded programs are the published bytes, by sha256, length and count; the specification's values; the pre-check's passing root start state, its four refusals and their order); `broker_status.rs` (the seal table in its stage ranges, the pre-check's own statuses outside them, the one listener status, every status distinct, non-zero and below 200); `broker_listener.rs` (over a recording fake: every accepted connection closed with nothing written or read; a listen failure ends serving before any wait or accept; an accept failure ends it with nothing open; a wake with nothing queued only waits again). In `tools/test_gate.py`: `He005aObligationTests`, each blocking obligation's failing rows over copies of the real sources (clause (e) e1-e12, (f) f1-f6, (g) g1-g6; R1-1 t1-t23; R1-5 s1-s24; R1-2's broker form b1-b5), with the disabled-clause proof (`HE005A_PROOF_RULES`, which the build's scratch `mutation_proof.py` reads); `BrokerRuleTests`, `BrokerLinkedTests`, `BrokerClosureTests` and `BrokerBinaryTests` for R243. U6 (MON-HE005A-R1) adds R1-5's s15-s24 (the PR review round 1 probes p1, p1b, p1c and p2, each through a `seal.rs` re-exporting the crate; the re-export forms `pub(crate) use role_seal;`, `pub use role_seal;`, `pub(crate) use role_seal::{self};` and a private rooted rename; an item imported through another path; a second stage path after a segment in a `seal.rs`), the never-unlink rows u1-u6 (the round's probe p4 and the other five removal words) and the serve rows w1-w6 (the round's probe p5, the seam skipped, run twice, looped, its status discarded, branched), with `test_r1_4_and_r1_5_folds`; `test_the_tables` now counts 24 stage rows, 6 and 6, and 116 proof rows. Every moved self-test count (the broker's sources join `LINKED_TREE`; containment's `main.rs` becomes the unlinked binary) is in the build record with its reason. The runs: `cargo test` 804 passed, 0 failed, 0 ignored, in 123 test binaries (the broker's 17 tests among them: 9, 4 and 4); the gate's self-test, 447 tests, OK (446 at U5 and U6's one); the mutation proof, 116 of 116 rows killed, 103 with a one-clause refusing set and 13 with two (clause (e), (f) and (g) 24, R1-1 23, R1-5 24; and, each check its own one clause, R1-2's broker form b1-b5 5, the broker's seal-order site 8, its include rule 6, its status-table text rule 6 and the channel home 8, the socket-module rule 5 and its alias rule 3; and U6's never-unlink rule 6, one clause, and serve rule 6, two clauses: s15, s16, s18 and w1-w3 refuse under two clauses each). Three groups stay self-test rows only, since `he005a_tree` edits only files `HE005A_TREE` holds and can add or remove none. `BrokerLinkedTests`' 8 rows (their tree needs every crate root) are set-membership entries, crates/broker in `SCANNED_CRATES` and its `lib.rs` and `main.rs` in `CRATE_ROOTS`, in the linked-crate scans whose membership form HE-005A0's proof covered (R230, R232: "the linked-crate 17"); its `main.rs`'s `LINKED_EXCEPTIONS` entry, the exit-import allowance, has no recorded mutation proof. `BrokerClosureTests`' rows (dependency maps for `check_workspace_shape`, which reads the workspace manifest) test the broker's exact-set block, new in HE-005A in the form of the observer's block that HE-005A0's proof covered (R232: "the closure 2"), so no earlier proof covers the broker's own block. The include rule's missing-`seal.rs` case trips `check_broker_includes`' first clause (`seal.rs` must be a file); the rule is new in HE-005A and its proof rows are i1-i6 above, so that clause has only the self-test row | MON-HE005A-PLAN2; MON-HE005A-LAUNCH; MON-HE005A0-PUSH |
| R245 | **The observer answer** (MON-HE005A-LAUNCH's item: whether O-W03-PEER-EXE and SEC-5/A1-GROUPS bind the observer's start state too). Read by exact path at harness-onion `d7a3cda5`: `architecture/w03-plan-v2/plan.json:666-670`, SEC-5: "The broker runs with no supplementary groups."; the same file `:784-788`, A1-GROUPS: "The broker runs with no supplementary groups; W3 checks an empty Groups: line."; `architecture/host-interface-amendment-hs43/amendment.json:362-366`, O-W03-PEER-EXE (owner "W03 (the gate, the broker and the host policy's file contexts)"), its fs-id clause: "run the broker with filesystem uid and gid 0, equal to the gate's uids and gids". Each names the broker (W3 is the broker's check of its child; O-W03-PEER-EXE's other clauses bind the gate's dumpability and ids, the broker's peer pidfds and the broker's label), and none names the observer or binds the observer's start state. No finding is carried for the observer; its seal (R227) is unchanged | MON-HE005A-LAUNCH |

### Binaries

The binary statement (MON-HE005A0-MERGED; the plan): **planeon-broker's bytes change**, as HE-001's scaffold becomes the
sealed broker: x86_64 and aarch64 sha256 and SBOMs (x86_64 `b7601d51f7616e0e6cdf23ada16618bee0d2200d764ee30c6cb5fea2d3002078`, SBOM `370d0938167ef7d75d91e36a5fb36107d3d16e08403d8ef152bfd201871beff5`; aarch64 `0a5c446aaae15e15a702d465f557da0a28072b50779476a970ab74777537ab05`, SBOM `c4d04134fa70c35ba963d56b01a839bead387b5068e4d7128185eeea4190080f`; against HE-001's `3ae4f143…` and `5508d7d5…`), each holding its BROKER program exactly once
with none of §3.5's symbols (R243) (the gate's per-binary lines: the 2608 and 2488 BROKER bytes exactly once, no `membarrier` or `__membarrier`, none of the eight symbols). planeon-gate, planeon-observer (at `ebc22393`'s bytes: x86_64
`a317a7b5…`, aarch64 `daa9482a…`), planeon-containment and planeon-writer stay byte-identical with their SBOMs: nothing
they link changes, since role-seal's code is untouched and the gate's changes are text rules (the gate's binary lines equal the A0 sim's at `f85a3c9b`, binary and SBOM, on both targets: x86_64 `f534bd63…`, `a317a7b5…`, `77886c4b…`, `684149d7…`; aarch64 `2d62ef0a…`, `daa9482a…`, `8fd74ad0…`, `cfb11b59…`).
`Cargo.lock` gains path entries only (R234).

### Superseded and discharged

- **HE-005A0's carried "To HE-005A"** (the broker's seal over role-seal with BROKER's specification, the four programs
  vendored with CONTRACTS 63 → 67, the I02 listener; role-seal's second user): built (R233-R238).
- **HE-005A0's stated residual "Two Stage1-format forms, not refused"** (`format!` into a `String` inside role-seal;
  `unwrap_err` or `expect_err` carrying a `Stage1`): closed by clause (e) (R239).
- **MON-HE005A0-PUSH's blocking obligations** R1-1, R1-2, R1-3 and R1-5, with MON-HE005A0-U4's clause (e): each met by a
  rule with failing rows (R239-R242); the mutation proof over those rows is 116 of 116 killed (U5, MON-HE005A-U5 and MON-HE005A-U5-1; then U6, MON-HE005A-R1, which closed R1-5's re-export route; three groups are self-test rows only, R244).
- **HE-001's broker scaffold** (its `host-common` dependency) is replaced by R234's library and binary.

### Evidence

At build, light (`python3 -I -B` text checks, no cargo): the brief's, its addendum 1's, the plan's and the design's
digests (`fe553305…`, `b788a783…`, `427eb860…`, `0335ce2d…`); the four programs' sha256, lengths, instruction counts and
modes against edge record v11's rows, and each `cmp`-equal to `git show "d7a3cda5:<provider path>"` (R233), and the four
PROVENANCE.md lines re-checked against the files by script; every source-text check taking only the tree, 68, run over
the worktree at U2 by importing `tools/gate.py` read-only, passing (among them check_contracts 67, check_role_seal 18
public items, check_seal_tokens 5 clauses, check_role_seal_stage_calls 2 sites, check_broker_includes 2,
check_broker_bytes 4, check_broker_no_panic 5, check_broker_status_table 22 arms and the three seal-order sites), and
check_contracts (67) and check_i01b_contracts (11) again at U3, after the PROVENANCE.md section; the privacy scan
(`privacy_scan.py`, harness-onion's `scripts/review_record.py` `privacy_hits` at `f9882c1a`) over the 18 files the
packet changes and over their added lines: every count 0 in the added lines (name tokens, the legacy term, absolute home
paths, e-mail shapes), and each whole-file count that is not 0 (`contracts/PROVENANCE.md` names 3, `tools/gate.py`
absolute paths 3, `tools/test_gate.py` absolute paths 7) equal to the same file's at `ebc22393`, older lines kept under
"Record, no scrub" (MON-PRI-CORR); and the zero-bill scan, light (`ci/zero_bill_scan.py`), passed (rc 0).

The heavy evidence, through the build's `heavy.zsh`, one step at a time, on the monitor's word: `cargo test`, both musl
release builds, `he-gate: passed` with its contracts, workspace shape and binary lines, the gate's self-test, the
mutation proof, the span check and `tests/verify`: `cargo test` 804 passed, 0 failed, 0 ignored, in 123 test binaries (A0's 787 in 118, with the broker's 17 tests in 6 binaries in place of its scaffold's 1), 156 s, with only the vendored ring warnings; both musl release builds (22 s and 21 s); `he-gate: passed` (60 s) with 67 contracts, the workspace shape's 12 members (planeon-broker linking exactly crates/broker, crates/role-seal and crates/gate-sys), the linked sources 97, the post-seal sources 52, the observer post-seal sources 55, check_role_seal's 18 public items, the seal tokens' 5 clauses, the stage calls' 2 sites, the broker's includes 2, bytes 4, no-panic 5 and status table 22 arms, the three seal-order sites, and the binary lines above; the gate's self-test, 446 tests (A0's 428 and these 18), OK (54 s); the mutation proof, 94 of 94 rows killed, 87 with a one-clause refusing set and 7 with two (26 s; at U4 61 of 61 in 24 s, before U5's 33 rows), and the self-test re-run after U5, 446 tests, OK (53 s); after U6 (MON-HE005A-R1), the whole gate passed again (62 s; its binary lines equal U4's, since no Rust source changed), the self-test 447 tests, OK (54 s), and the mutation proof 116 of 116 rows killed, 103 with a one-clause refusing set and 13 with two (30 s); the span check, 8 words, 13 files read at HEAD (the vendored contract files skipped) against 13 baselines at `2043cc27` and `f9882c1a`: 21880 words read, 0 shared spans; `tests/verify`, 13 tests, OK. The sim, the verify and their timings are the
author's.

### Code and audit

- `contracts/seccomp-v3/BROKER.aarch64.bpf`, `BROKER.x86_64.bpf`, `WORKER.aarch64.bpf` and `WORKER.x86_64.bpf` (new) and
  `contracts/PROVENANCE.md` (one new section) (R233); `crates/broker/Cargo.toml`, `src/lib.rs`, `src/seal.rs`,
  `src/status.rs`, `src/linux_listen.rs` and `src/main.rs` (R234-R238); `crates/broker/tests/broker_seal.rs`,
  `broker_status.rs` and `broker_listener.rs` (new; R244); `Cargo.lock` (path entries only); `tools/gate.py` and
  `tools/test_gate.py` (R239-R244); this section. No other file: role-seal's code, the observer, effect-gate's sources,
  gate-sys, every other contract, `ci/` and the vendored crates are untouched.

### Stated residuals

- **R3, the textual reading's limits** (DESIGN-HE005 §8): clause (e) and R1-1 to R1-5 read text, not Rust. A form they
  do not read stays code review's, beside the whole-file pins: for example a fn of role-seal building bytes by a loop or
  a `Vec`'s pushes (R1-3's rule refuses only an array expression or a byte-string literal).
- **Clause (e) is a whole-crate form:** it refuses `format!`, `write!`, `fmt` and Debug specifiers in all of the broker's
  non-test code, not only on a token; a later broker packet whose non-test code needs one of them changes the rule in
  its own packet, with failing rows.
- **The pre-check reads text:** the `Uid:`, `Gid:` and `Groups:` lines of the process's own status, parsed strictly. A
  real start state (filesystem ids 0 and an empty `Groups:` line under HE-008's unit) is first seen on Linux (T04).
- **The binary symbols:** whether the static musl link leaves out every one of §3.5's symbols is first shown by the
  builds (both U4 builds: none of the eight is in either planeon-broker's `.symtab`, R243).

### Carried

- **HE-005B** (after slot 270 (EDGE-V12; renumbered from 269, MON-SLOT-269-GOV005) merges): I02's and I03's codec and
  checks against the registered schema and vectors, the I05 client's frames and the gate's qualification as pure
  functions; `BROKER_LINKED_CRATES` gains `i05-protocol`, unchanged. **Slot 270 (EDGE-V12; renumbered from 269,
  MON-SLOT-269-GOV005)** (MON-EV12-PLAN): edge record v12's two broker-handoff-v1 rows (Q-HE5-1's registration) and
  `architecture/host-interface-amendment-he5/` with H5E-10's errata list.
- **LINKED-EXCEPTIONS-PROOF** (MON-HE005A-U5-2): a mutation-proof form for the `LINKED_EXCEPTIONS` allowance across the
  gate, the observer and the broker; it predates the proofs for every binary. Successor: the next packet that edits
  gate.py's linked scans, or HE-008's pass. Under it, HE-005A PR review round 1's R1-6: loosening the allowance's
  regular expression (to `std::process::\w+`, say) goes undetected by the self-test, though the allowance refuses the
  reviewer's seven fixtures. The PR body also names R244's two items: the broker's closure block (gate.py's
  `check_workspace_shape`) and the broker `main.rs`'s allowance.
- **HE-005A PR review round 1's R1-2 and R1-3** (CARRY, R3's textual class): R1-2's broker form refuses only u8-typed
  items, so a `&str` constant, or on paper a `[u16; N]` or `[i8; N]`, holding program-like bytes outside `seal.rs`
  passes (the round's probe p3); and literal program bytes in either role's `seal.rs`, used by its specification, pass
  the include and bytes rules (probe p8). The per-binary check proves the BROKER bytes present once, not installed (O1
  stays T04's). The round's suggested forms: pin each specification's program to the included statics, and allow
  outside `seal.rs` only the lone-u8 statuses and named items.
- **HE-005C:** §3.1's signed configuration (ring with its pinned registry line, and R69's `black_box`) and the HOLD
  derivation (§3.4), moved from A by Q-HE5A-1 (a); the WORKER programs embedded for W4; broker-sys and the lifecycle.
- **HE-005D:** the live wiring, the I02 frames answered and the start-reference decision (O21).
- **T04:** the installed BROKER filter (`Seccomp_filters: 1`) and its start-up traces; O-T04-AMEND (`Groups:` empty, a
  pidfd signal fails); the broker's real start state through its pre-check (filesystem ids 0, an empty `Groups:` line);
  TR-SETXID's trace; and R87's items for the broker's seal (`PR_CAPBSET_READ(41)` EINVAL, TSYNC and dumpability at
  exec).
- **HE-008:** the broker's unit: started with uid, gid and filesystem ids 0, no supplementary group and the four
  capabilities; the `ExecStartPre=` removal of its stale socket; `StandardInput=null`, `StandardOutput=null` and
  `StandardError=null` (H5E-11).
- **R2, the remaining seal copy** (DESIGN-HE005 §8): effect-gate's `seal.rs` keeps its copy beside role-seal until its
  successor (HE-005A0's carried item, unchanged).

### Owner and monitor decisions (verbatim as relayed, 2026-10-26 and 2026-10-27)

> MON-HE005A0-PUSH: push HE-005A0 at f85a3c9b and open the PR with the body exactly as hashed.
>
> What I checked:
> - the record is d0351f1c, PASS_FOR_PUSH, with 2 FOLD, 1 CARRY and 4 NOTE; privacy 0;
> - the worktree head is f85a3c9b;
> - PR_BODY_HE005A0.md is 3fe87f5b. I read it in full: privacy 0, no placeholders. It states the re-pin and its symbol-path-only proof, the other four binaries identical, gate material, the pure-move table and the carried forms.
>
> Rulings:
> - **R1-1, R1-2 and R1-3 carry to HE-005A,** as the lane and the reviewer recommend. None is in A0's code, A0 is a pure move, and HE-005A extends the same role-seal rules. In HE-005A they are named obligations with failing rows, and they block it: R1-1 with the I01B binding constructions on Stage1, Sealed and the stages; R1-2 with `type` items; R1-3 by stated argument or a rule.
> - **R1-5:** HE-005A also carries an item rule confining calls to role_seal's stages to the one seal.rs per role (H5E-12's form).
> - R1-4, R1-6 and R1-7 are noted, with no action.
> - Add all of these to DESIGN-HE005.NOTES.md beside clause (e), as you planned.
>
> Then do your steps: push, `gh pr create --body-file`, check the head and the JSON-string body hash, bind, record, checkpoint, and send me the PR number. The verify runs at override 12/10. If the verifier asks for a transport approval, I take it to the owner. The merge is the owner's, bound to the head.

> MON-HE005A0-MERGED: R10 PR #30 is merged as ebc22393, on the owner's head-bound approval ("Merge (Recommended)", gate material).
>
> - The verify passed 9/9 in 244 s (check run 121656305380), and no transport approval was requested.
> - The new main's parent is f4b05e9c and its tree is dbbc047b, the approved tree.
> - Merge record: handoff/merge-decisions/2026-10-26-mas-harness-operator-PR30.json, checkpointed as 2492a44d and pushed.
>
> Next:
> 1. Update LANE-PRIMARY and your memory, editing only your own lines. Do a ref-only fetch in your worktree and check that origin/main is ebc22393.
> 2. **HE-005A** goes on A0's merged base ebc22393. Send me its plan before any agent launch:
>    - the brief's blocking obligations: clause (e), R1-1, R1-2, R1-3 and R1-5, each with failing rows;
>    - CONTRACTS 63 → 67, the four seccomp-v3 files vendored byte-identical, with only BROKER embedded;
>    - BROKER_LINKED_CRATES exactly {broker, role-seal, gate-sys}, and the seal with nothing between the stages (Q-HE5A-1 (a));
>    - the binary statement: only planeon-broker's bytes change, and gate, observer (at ebc22393's bytes), containment and writer stay identical;
>    - the symbol absences, and the broker's channel use from one file.
>    Light work can start now. Heavy steps wait for my word.
> 3. **Slot 269's contract text** (light) can go on in parallel.

> MON-HE005A-PLAN2: the HE-005A plan (427eb860, privacy 0) is accepted. Q-HE5A-2 and Q-HE5A-3 are both ruled (a) under the owner's delegation.
>
> - **Q-HE5A-2 (a):** the broker has its own status.rs with the observer's SealStep → 40-59 numbers, plus NOT_LINUX 2 and NOT_YET_SERVING 10. Pin it by a gate rule that compares the broker's table with the observer's by text, so the two can't drift without a refusal.
> - **Q-HE5A-3 (a):** serve returns only on a listener error, with a distinct status, and closes every connection unanswered with no frame and no read of the peer's bytes. State the status number in MODEL_DEFINED. Add a test that a connection is closed with nothing written.
> - **The readiness doc:** carried and byte-identical, on your cited rule (FROZEN_PATHS :390-397, the sha256 pin at :493, HS53's SUPERSEDED precedent). That is correct for slot 269.
> - **R1-3:** a rule, as you recommend.
>
> The stop rules stand as written. A forced role-seal code change is a stop, not a fold, because the observer's bytes would move.
>
> Write BUILD_BRIEF_HE005A.md, the YAML draft, the worktree mas-harness-operator-he005a from ebc22393, the kit and the launch prompt. Send me their digests before launch. Light units only until my heavy word.

> MON-HE005A-LAUNCH: launch the HE-005A build agent for the light units only. Stop and report before any heavy step.
>
> What I checked:
> - the brief is fe553305, the YAML draft 627f6572, the launch prompt 300000f6;
> - names, legacy term and e-mails are 0 in the brief and the prompt, and the absolute paths are operating paths only;
> - the worktree is at ebc22393 and clean;
> - the kit's counts match the accepted A0 and I01B5 kits.
>
> On the design point: the broker's wrapper pre-check is accepted.
> - seal_stage1 does one read of its own status before role-seal's stage 1, requiring fsuid and fsgid 0 (the fourth field of Uid:/Gid:) and an empty Groups: line, with no write.
> - Its refusals get their own statuses outside 40-59, stated in MODEL_DEFINED, each with a failing test.
> - role-seal stays unchanged, so the observer's bytes stay put.
>
> Add one item to the build's report: say whether O-W03-PEER-EXE (fsuid/fsgid) and SEC-5/A1-GROUPS bind the observer's start state too. Cite the obligation text.
> - If they do, the observer has the same gap today. Record it as a carried finding, not a fix in A: it belongs to role-seal's successor, with the observer's re-pin or a wrapper like the broker's.
> - If they don't, say so with the citation.
>
> The broker test files' exact names are fixed at the YAML commit: accepted. The heavy slot is free, no verify is queued, and the parallel lane is on light design work. I'll give the heavy word when you report the light units.

> MON-HANDOVER-8-PRI: verified. he005a is at 8b13085e (tree 1440481b), clean, with U1 1b44c931 and U2 8b13085e. edgev12 is at d7a3cda5 (tree 70fb659e), clean. Your LANE-PRIMARY section goes into my handover checkpoint.
>
> One ruling now, so the next session doesn't wait: **MON-HE005A-PROV.** contracts/PROVENANCE.md joins HE-005A's allowedPaths, carrying the four provenance lines for the seccomp-v3 files. This follows the vendoring packets #26, #25, #24 and #23, which all edited it. Record it verbatim on resume. It is also in STATE.md's HANDOVER 8 block.
>
> Clause (e) built stricter than written is accepted. The statuses (pre-check 36-39, listener 24) are noted for MODEL_DEFINED. Stay idle until the owner resumes you.

MON-HE005A0-U4 (clause (e) carried to HE-005A as a named obligation with a failing row) is cited by its id, as the
HE-005A0 section cites it (the HE-005A0 build brief's addendum 3, `dfe36016…`). MON-H8-PRIMARY-GO
(2026-10-28: the light GO for U3, with the stop rule standing: any role-seal code change stops) is cited by its id and
the HE-005A build brief's addendum 1 (`b788a783…`), which records it. The build brief is `fe553305…`. Cited by id
(all 2026-10-28): MON-HE005A-U4-GO (the heavy GO for U4 on
`e700062d`); MON-HE005A-U5 and MON-HE005A-U5-1 (U5's proof rows; three groups self-test rows only, R244);
MON-HE005A-U5-2 (R244's two items accepted, LINKED-EXCEPTIONS-PROOF carried, the sim on `594b7623`);
MON-SLOT-269-GOV005 (EDGE-V12 renumbered to slot 270); and MON-HE005A-R1 (PR review round 1's R1-1 fixed and R1-4 and
R1-5 folded in U6, the build brief's addendum 5). The complete messages are recorded in the operator's
`tools/w03/he005/OWNER_DECISIONS.md`.

## HE-005B: I02's and I03's codec and checks, the I05 client's frames and the gate's qualification (`crates/broker/src/i02.rs`, `i03.rs`, `i05_client.rs`, `gate_peer.rs`; `contracts/broker-handoff-v1/`; `tools/gate.py`)

HE-005B is DESIGN-HE005 revision 5 §1 (O10-O14, O18, O20, O21), §3.1, §3.3 and §4 HE-005B (sha256 `0335ce2d…`), built as
the HE-005B plan (`02d778ed…`) states it under MON-HE005B-PLAN (Q-HE5B-1..6 (a), with two conditions) and the plan's
rulings file (`4afb4be2…`), by the build brief (`3cf3206f…`) and its addendum 1 (`33205801…`), on HE-005A's merged base
`abde6fc5`. It vendors edge record v12's two broker handoff rows (CONTRACTS 67 → 69) and adds four pure logic modules to
crates/broker: I02's codec and checks (`i02.rs`), I03's START (`i03.rs`), the broker's side of I05 (`i05_client.rs`) and
the gate's qualification (`gate_peer.rs`). Each is pure (no I/O, no system call, safe Rust only, no panic) and
unreachable: nothing in `main`, `serve`, `seal.rs`, `status.rs` or `linux_listen.rs` names it, so planeon-broker's
behaviour stays HE-005A's. planeon-broker's closure gains i05-protocol, unchanged. B goes before C as a consequence of
the owner's pause of HE-005C, not as a design change (R305). Its rules are R246-R307.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R246 | **The two vendored rows.** `contracts/broker-handoff-v1/channel.schema.json` (sha256 `e7e9558f…56f9`, 42,572 bytes) and `vectors.json` (`80d8da95…03c4`, 47,254 bytes), mode 100644, written with `git show "dd000fef:<provider path>"`, byte-identical to edge record v12's rows 80 and 81 (BYTE_IDENTICAL, REGISTERED_BEFORE_USE, consumer HE-005B, provider commit `8f3cc3a8`, no provider packet). CONTRACTS 67 → 69 with their digests; `contracts/PROVENANCE.md` gains their section. The schema is embedded once, by `i02.rs`; the vectors are read only under `crates/broker/tests/`. `crates/broker/Cargo.toml` gains `i05-protocol = { path = "../i05-protocol" }` and `Cargo.lock`'s planeon-broker entry the one dependency name, written by hand, offline; `BROKER_LINKED_CRATES` becomes exactly crates/broker, crates/role-seal, crates/gate-sys and crates/i05-protocol | Q-HE5-1 (a); edge record v12 (`operator-harness-engineering-v12.json`, `3587488b…`); §4 HE-005B (H5D-12); MON-R10-HE005B-U1 |
| R247 | **The schemas.** `Schemas::embedded()` loads the one embedded `channel.schema.json` (`include_bytes!` inside the function, so no byte-typed item lies outside `seal.rs`) three ways: the whole channel schema, and its `binding` and `workerStart` definitions, each as a document whose root is a `$ref` to the definition beside the same `$defs`, the subset i05-protocol's `Schema` reads. The schema's 19 keywords and 5 patterns lie inside that subset (checked by script) | The plan's checks at plan time; i05-protocol `schema.rs:4-10` |
| R248 | **I02's decode** (`decode_datagram`): one received datagram under a size limit and a schema, in i05-protocol's `decode_frame` order (`frame.rs:64-85`, then its `check_structure`), built from its public primitives unchanged: the size limit (F02), UTF-8 (F06), `json::parse` (F03 for a refused constant, F05 for a duplicate key, F06 otherwise), `json::canonical` compared byte for byte (F06), depth at most 16 (F01), no float (F03), no control character (F04), the schema (F00); it returns i05-protocol's `FrameError`. Production (`decode`) fixes the limit at 65,536 and the schema at the embedded one, then the kind limit (R249). The differential test (`tests/i02_differential.rs`, condition 1) runs it with the limit 16,384 against `decode_frame` with the same schema: the same canonical value or the same code on every frame of the three I05 vector files (34 frame rows, 14 byte rows, and 988, 50 and 180 frames built from the transcripts' events and responses as effect-gate's replay support builds them), on every message of the broker handoff vectors (22), on one case of each named form built from a vector frame of each contract (oversize, truncated, trailing byte, not UTF-8, duplicate key, float, control character, depth 17, schema miss), and on the digest-mismatch form (decode_frame followed by the test's own check over `check_frame_encoded`'s bytes; one changed `previousDigest` at each frame of the two I02 transcripts, 18 cases, each refused at that frame by both). **The one difference allowed:** a valid frame of 16,385 to 65,536 bytes, which `decode_frame` refuses F02 only (pinned at exactly 16,385 bytes and at the largest valid RECEIPT_CHUNK) | Q-HE5B-3 (a) and its condition (MON-HE005B-PLAN); MON-R10-KIT (a); the build brief's condition 1; MON-R10-HE005B-U2-OK, departure 2 |
| R249 | **The kind limit is a backstop that cannot fire through decode.** After the schema step, a DISPATCH or a RESOURCE_ACTION of more than 16,384 canonical bytes is refused F02 (`check_control_size`). But both are closed and bounded by the schema (a DISPATCH is at most about 750 bytes, a RESOURCE_ACTION about 1,000), so a 16,385-byte one is refused F00 by the schema step first; and no schema-valid I02 message reaches 65,536 bytes (the largest, a RECEIPT_CHUNK of 32,768 base64 characters, is about 33.7 KB). The pinned limit cases: a 65,536-byte datagram passes the size step and is refused F00 by the schema, and one of 65,537 bytes F02; under a schema that admits anything, 65,536 bytes are admitted; a 16,385-byte DISPATCH and RESOURCE_ACTION are each refused F00, and `check_control_size` refuses each F02 at 16,385 and passes it at 16,384 | O21 (readiness guide :197); MON-R10-HE005B-U2-OK, departure 1 |
| R250 | **The DISPATCH and its binding** (`check_dispatch`, Q-HE5B-2 (a)): the datagram through `decode`; a DISPATCH (else `NotDispatch`; a refused datagram is `Frame(code)` and nothing can echo it, so nothing is answered); then the binding document, an input, decoded under `$defs/binding` with I02's limits (canonical, at most 64 KiB, depth 16), its SHA-256 equal to the DISPATCH's `bindingDigest`, and its four broker and worker digests equal to `ConfiguredDigests` (a plain value the signed configuration fills, HE-005C); any difference is `Authority(echo)`, answered REFUSED INVALID_AUTHORITY. Only the four are compared: the profile and observation-binding digests are not among §3.1's members. A checked `Dispatch` holds the echo and the bound case's resource set; nothing in it selects a file, a uid or an executable | §3.1 (O19); Q-HE5B-2 (a); readiness guide :76-80 |
| R251 | **The transcript** (`Transcript`), a pure state machine over both directions: one execution id chosen by the caller; the sequence from 1, plus 1 per frame in either direction; the all-zero previous digest first and the previous frame's canonical SHA-256 after; every frame echoing the DISPATCH's eight fields; the direction by kind (the broker's STARTED, RESOURCE_ACTION, RECEIPT_CHUNK, TERMINAL and REFUSED; the server's RESOURCE_RESULT, CLEANUP_RECORDED and ABORT); the first frame STARTED or REFUSED; RESOURCE_RESULT answering the outstanding action; no action outstanding when another action, a chunk, CLEANUP_RECORDED or TERMINAL arrives; chunk indexes contiguous from 0, each canonical base64 of at most 24 KiB decoded, at most 171 chunks and 4 MiB in all; CLEANUP_RECORDED once, with the chunks complete; TERMINAL only after it, binding the receipt's size and SHA-256 and echoing its cleanup digest, with `workerReaped` true; nothing after TERMINAL or REFUSED; at most one ABORT. Any breach (`Breach`) ends the transcript, and every later frame is `Ended`, with no repair or retry | The plan's item 2; O12, O20, O21; readiness guide :155, :174-193, :202 |
| R252 | **A RESOURCE_ACTION stays in the bound case:** its manifest digest must be in the DISPATCH's case set, the binding's `caseResourceDigests` entry for its `caseId` (`ManifestOutsideCase`); with an empty set (zero-resource mode) every RESOURCE_ACTION is refused | Readiness guide :181-182 ("one manifestDigest in that case's already-bound set") and :213-214 (zero-resource mode refuses every RESOURCE_ACTION); U2 choice, MON-R10-HE005B-U2-OK |
| R253 | **No RESOURCE_ACTION after the server's ABORT** (`ActionAfterAbort`); a RESOURCE_RESULT may still answer an action outstanding at the ABORT, and chunks, CLEANUP_RECORDED and TERMINAL may follow it | R10-defined, fail-closed: readiness guide :202-203 (one ABORT, the broker still enforcing expiry and invalidation); U2 choice |
| R254 | **Nothing new after CLEANUP_RECORDED:** no RESOURCE_ACTION (`ActionAfterCleanup`) and no RECEIPT_CHUNK (`ChunkAfterCleanup`); only ABORT and TERMINAL may follow it | Readiness guide :193 ("extra frames cannot complete the operation") and :234 (CLEANUP_RECORDED only once no action is outstanding and the chunks are complete); U2 choice |
| R255 | **CLEANUP_RECORDED needs at least one chunk** (`ChunksIncomplete`): the chunks are complete only when there are some, since TERMINAL's `receiptSize` has the schema's minimum 1 | The receiptSize floor (`channel.schema.json`, TERMINAL's `receiptSize` minimum 1); readiness guide :234; U2 choice |
| R256 | **A refusing transcript and the execution id's form:** a DISPATCH refused at its binding check gets `Transcript::refusing`, whose one frame is REFUSED (STARTED is `FirstFrame`); a transcript's execution id must be 64 lowercase hexadecimal digits (`ExecutionIdForm`) | Readiness guide :174 (a 256-bit execution id chosen by the broker) and :179 (the first frame); the schema's `executionId` pattern; U2 choice |
| R257 | **The builders:** STARTED, RESOURCE_ACTION, RECEIPT_CHUNK (the next index), TERMINAL (status; size, digest and cleanup digest from the transcript) and REFUSED, each built canonical and taken through `Transcript::accept` before it is returned, so it passes the same checks; the vectors' broker frames are rebuilt byte for byte | The plan's item 2 |
| R258 | **The refusal map, HOLD at step 1 or step 4's re-read** (`Failure::Held`) → REFUSED CAPACITY_HELD | §3.3 step 1, §3.4; H5E-4 |
| R259 | **The refusal map, the DISPATCH's binding check** (`BindingMismatch`) → REFUSED INVALID_AUTHORITY | §3.1, §3.3 step 1; Q-HE5B-2 (a); H5E-4 |
| R260 | **The refusal map, the gate's qualification** (`GateQualification`, step 2; O10, O11) → REFUSED UNAVAILABLE | §3.3 step 2; H5E-4 (before step 5: UNAVAILABLE, INVALID_AUTHORITY or CAPACITY_HELD) |
| R261 | **The refusal map, the I05 channel's opening exchange** (`GateChannel`, step 2: GENERATION_STATUS failed or was refused) → REFUSED UNAVAILABLE | §3.3 step 2; H5E-4 |
| R262 | **The refusal map, the W5 check** (`ScriptCheck`, step 3) → REFUSED UNAVAILABLE | §3.3 step 3; H5E-4 |
| R263 | **The refusal map, W1** (`LeafCheck`, step 4) → REFUSED UNAVAILABLE | §3.3 step 4; H5E-4 |
| R264 | **The refusal map, W2 and W3** (`Spawn`, steps 5 and 6, the leaf then shown empty by W6) → REFUSED UNAVAILABLE | §3.3 failure rules; H5E-4 (from step 5 up to STARTED: UNAVAILABLE once W6 has shown the leaf empty) |
| R265 | **The refusal map, BIND_EXECUTION refused NOT_ACTIVE** (step 7) → REFUSED UNAVAILABLE | H5E-4; Q-HE5B-U2-1 (a) (every BIND refusal maps to UNAVAILABLE) |
| R266 | **The refusal map, BIND_EXECUTION refused ACTION_OUTSTANDING** → REFUSED UNAVAILABLE | H5E-4; Q-HE5B-U2-1 (a) |
| R267 | **The refusal map, BIND_EXECUTION refused EXECUTION_REPLAY** → REFUSED UNAVAILABLE | H5E-4; Q-HE5B-U2-1 (a) |
| R268 | **The refusal map, BIND_EXECUTION refused GENERATION_MISMATCH** → REFUSED UNAVAILABLE | H5E-4; Q-HE5B-U2-1 (a) |
| R269 | **The refusal map, BIND_EXECUTION refused UNKNOWN_BINDING** → REFUSED UNAVAILABLE | H5E-4; Q-HE5B-U2-1 (a) |
| R270 | **The refusal map, BIND_EXECUTION refused CERTIFICATE_MISMATCH** → REFUSED UNAVAILABLE | H5E-4; Q-HE5B-U2-1 (a) |
| R271 | **The refusal map, BIND_EXECUTION refused MANIFEST_REUSED** → REFUSED UNAVAILABLE | H5E-4; Q-HE5B-U2-1 (a) |
| R272 | **The refusal map, BIND_EXECUTION refused WORKER_NOT_OBSERVED** → REFUSED UNAVAILABLE | H5E-4; Q-HE5B-U2-1 (a) |
| R273 | **The refusal map, BIND_EXECUTION refused STORAGE_FAILURE** → REFUSED UNAVAILABLE | H5E-4; Q-HE5B-U2-1 (a) |
| R274 | **The refusal map, no valid BIND_EXECUTION answer** (`BindChannel`, step 7) → REFUSED UNAVAILABLE | H5E-4 |
| R275 | **The refusal map, the leaf not shown empty** (`LeafNotEmpty`, from step 5) → nothing: the broker enters HOLD and sends no frame | §3.4 (HOLD sends nothing); H5E-4 |
| R276 | **REFUSED REPLAY: decoded, never built by the broker (H5E-4).** The transcript accepts it as a frame kind and `RefusedReason` names it, but no failure class maps to it | Q-HE5B-U2-1 (a); MON-R10-HE005B-U2-OK |
| R277 | **REFUSED GENERATION_MISMATCH: decoded, never built by the broker (H5E-4).** As R276 | Q-HE5B-U2-1 (a); MON-R10-HE005B-U2-OK |
| R278 | **I03's START** (`i03::start`): built only from a checked `Dispatch` and the broker's execution id: `planeon.internal.broker-worker/v1`, operation START, and exactly `executionId`, `bindingDigest`, `caseId`, `requestDigest` and `generation`; canonical, at most 16 KiB, and valid under `$defs/workerStart` before it is returned, or the refusal its check gives. It is no I02 frame (`NotFrame`) | O13, O21 (readiness guide :110-112, "START carries only the closed execution/case/binding/request/generation identifiers", and :197); the plan's item 3 |
| R279 | **The I05 client** (`I05Client`): one gate generation's channel from the broker's side, over i05-protocol's `i05_v3_schema()` (loaded by `open`; nothing embedded) and `decode_frame` as they are. The opening request is GENERATION_STATUS with sequence 1, the all-zero digest, and the caller's generation and fresh 256-bit challenge (each 64 lowercase hexadecimal digits, else `Form`); odd sequences the broker's, even the gate's, one response per request, no unsolicited gate frame; the builders for GENERATION_STATUS, BIND_EXECUTION (`Bind`, with `peerQualificationDigest` and the worker's pid and start ticks), ARM_ACTION, ACTION_OUTCOME and CLOSE_GENERATION, each checked by `decode_frame` before it is returned; each response decoded by `decode_frame`, then its direction, sequence, chain, generation, challenge and operation checked. Any deviation is the channel's end (`ChannelEnd`); a refused BIND's reason feeds the refusal map (`Response::bind_refusal`). The I05 vectors replay from the broker's side: v3 491 requests reached and 485 answered, the supplement 25 and 25, v4 92 and 88 | O14, O18; i05-v3 README :44-76 ("The broker verifies the gate's frames the same way"); the plan's item 4 |
| R280 | **An OK answer repeats its request's ids:** BIND_EXECUTION's `executionId`, and ARM_ACTION's and ACTION_OUTCOME's `actionId`, else `Answer` | The i05-v3 README's Operations table (each OK response names its request's execution or action); every vector answer does (checked by script); U3 choice, MON-R10-HE005B-EARLY-GO |
| R281 | **A request that fails its own check ends the channel,** as a bad response does: the broker sends nothing it could not have received | i05-v3 README :76 (any deviation is peer failure); U3 choice |
| R282 | **GENERATION_STATUS may be sent again after the opening** | The i05-v3 vectors (136 GENERATION_STATUS requests across 120 transcripts); README :82; U3 choice |
| R283 | **The client reuses i02.rs's `Verb`, `BindRefusal` and `ZERO_DIGEST`** rather than copies | G-HE5B-1 (the four modules name each other); U3 choice |
| R284 | **START's execution-id form is left to `$defs/workerStart`** (F00), not checked before | The schema's `executionId` pattern; U3 choice |
| R285 | **`Bind` is a plain value;** where the server certificate digest comes from is HE-005D's and HE-008's | The plan's "Not B's"; U3 choice |
| R286 | **The broker-side replay's channel boundaries:** one client per channel, a channel ending at a CHANNEL_LOST, PEER_CHANGED or GATE_RESTART event, a mutated frame or a request the gate does not answer (the five requests the client refuses to build are all ones the gate leaves unanswered, checked by script); a config naming no generation or broker challenge (the supplement's) takes v3 ACTIVE's | effect-gate's replay support (`tests/support/mod.rs`); U3 choice |
| R287 | **The gate's qualification** (`qualify_gate`), over observed values (`GateObservation`: SO_PEERCRED, the socket pidfd's origin, the `exe` link, `attr/current`, the `cgroup` file, the `stat` line, and whether the pidfd fired after the reads) and the signed `gateExecutablePath`, in effect-gate's own qualification order: SO_PEERCRED's pid (positive), uid and gid; the label; the cgroup; the executable; the `stat` line's pid (equal to SO_PEERCRED's) and start time; last, the pidfd not fired. The pidfd is the socket's only (O11): `SocketPidfd` has SO_PEERPIDFD and SCM_PIDFD variants and none for a `pidfd_open` of SO_PEERCRED's pid | O10, O11; HS53 §4.3 (:304-312); hs43 H1 (:134); the plan's item 5 |
| R288 | **The token and the per-frame comparison** (condition 2): `GateQualified` is minted only by `qualify_gate`; it has private fields `pid: i64` and `start_ticks: u64`, exactly `#[derive(Debug)]` and `#[must_use]`, and no impl at all, so no Clone, Copy, Default, From or getter; `compare_start_time(&GateQualified, stat, exited)` is a free function comparing a later frame's `stat` pid and start time and the pidfd. G-HE5B-5 holds this in the source (R300) | Q-HE5B-5 (a) and its condition (MON-HE005B-PLAN); the build brief's condition 2; HS53 §4.3 |
| R289 | **The expected label, ids and cgroup are R10 constants** in effect-gate's `peers.rs` form: `system_u:system_r:planeon_gate_t:s0`, uid 0, gid 0, and the cgroup line `0::/planeon.slice/planeon-effect-gate.service`; `tests/gate_peer.rs` reads them from the vendored schema. T04 confirms them on the real gate | native-profile v4's EFFECT_GATE role constants (`contracts/native-profile-v4/qualification.schema.json`, `$defs/roles`); hs43 H1 (uids and gids 0); §3.1 holds only `gateExecutablePath`; U4 choice 1, MON-R10-HE005B-U4-OK |
| R290 | **The token has no impl, so no getters**: D reads nothing from it but the per-frame comparison | The build brief's condition 2, clause (iv), over G-D2-8's getter form; U4 choice 2 |
| R291 | **The four readers are pure copies of gate-sys's** (`label_matches`, `line_set`, `same_lines`, `stat_start_time`), since the module names no gate-sys item; `tests/gate_peer_parity.rs` compares each with gate-sys's original on shared inputs (9 labels against 4 expected, 12 cgroup texts pairwise, 16 `stat` lines) | G-HE5B-2; U4 choice 3 with its condition, met in U5 (MON-R10-HE005B-U5-OK) |
| R292 | **The `stat` line's pid equals SO_PEERCRED's at qualification;** each later frame compares the pid, the start time and the pidfd | HS53 §4.3 (a reference taken without a race at the first frame); U4 choice 4 |
| R293 | **The `exe` link equals the signed path byte for byte:** a ` (deleted)` suffix, another path and an empty signed path are each refused | HS53 §4.3 (the artifact check reads the gate's exe link); §3.1; U4 choice 5 |
| R294 | **The label is read from `attr/current` only;** SO_PEERSEC is carried to HE-005D/HE-008 | Q-HE5B-U4-1 (a) (MON-R10-HE005B-U4-OK) |
| R295 | **Per frame, the pid, the start time and the pidfd only:** no SCM_CREDENTIALS per frame | Q-HE5B-U4-2 (a) (MON-R10-HE005B-U4-OK); HS53 §4.3 ("A peer's start time is compared on every frame") |
| R296 | **G-HE5B-1, isolation** (`check_broker_isolation`, module_isolation's construction with `resolved_uses`): (a) the four module files present and their names outside them only in lib.rs's four line-anchored `pub mod` lines; (b) their type set (28 names) defined once among them and named in no other broker source; (c) every impl in them `impl <own type> {`; (d) no `pub use` in them, and no use path of theirs through the modules or their types renamed or globbed, aliases of crate paths followed | The plan's G-HE5B-1; G-D2-5, G-I01B-1 |
| R297 | **G-HE5B-2, pure** (`check_broker_pure`; the four files join `BROKER_NO_PANIC`): (a) no `std::fs`, `std::net`, `std::os`, `std::io`, `std::process`, `std::thread`, `gate_sys`, `role_seal`, `extern` or `unsafe` outside strict test blocks; (b) condition 1's order clause, `check_broker_serve`'s order form: `decode_datagram` names its twelve steps once each in `decode_frame`'s order, `MAX_DATAGRAM_BYTES` 65,536, `MAX_CONTROL_BYTES` 16,384 and `MAX_DEPTH` 16 are each defined once, `decode` runs `decode_datagram` under the datagram bound and then the kind limit, and `check_control_size` compares with `MAX_CONTROL_BYTES` and refuses F02; (c) the presence clause: `tests/i02_differential.rs` exists, calls `decode_frame` and `decode_datagram`, and names each of the ten forms as a string literal. From PR review round 1 (R1-3, R1-4), the observer logic-module construction the plan cites, folded in by reference with its items unchanged: (d) none of `OBSERVER_LOGIC_WORDS`' getrandom words (HashMap, HashSet, RandomState; its include entry stays G-HE5B-4's); (e) `check_observer_logic`'s path whitelist (`allowed_logic_path` with `CRATE_PATH_ROOTS`) with B's own `HE005B_LOGIC_PATHS`: every use path has no rename or glob, and every use path and crate-rooted code path starts with `crate::` or `self::` and one of the four modules, i05-protocol's `json`, `sha256`, `base64`, `schema`, `FrameError`, `decode_frame`, `i05_v3_schema` or `Datagram`, std's `BTreeMap`, `BTreeSet` or `VecDeque`, or `std::str`; so `std::time`, std's hashed collections, `super::` paths and the broker's own seal, listener and lib.rs items are refused | The plan's G-HE5B-2; the build brief's condition 1; PR review round 1, R1-3 and R1-4; Q-HE5B-R1-2 (a) (MON-R10-HE005B-R1) |
| R298 | **G-HE5B-3, the closure** (`check_workspace_shape`'s broker block): planeon-broker links exactly the four crates; the block takes proof rows for the first time, over a manifest fixture (A's three crates, an added crate, a crate reached through role-seal, role-seal dropped) | The plan's G-HE5B-3; Q-HE5B-6 (a) |
| R299 | **G-HE5B-4, the contracts and the include rule** (`check_contracts`, 69; `check_broker_includes`, `BROKER_EMBEDS`): `seal.rs` embeds exactly the two BROKER programs and `i02.rs` exactly the channel schema, once each with `include_bytes!`, both files required; no other broker source embeds anything; no broker source names `vectors.json` in code or a literal | The plan's G-HE5B-4; the build brief |
| R300 | **G-HE5B-5, the token** (`check_he005b_token`): R240's five clauses in G-D2-8's form with `resolved_uses`: (i) one `struct GateQualified`, in `gate_peer.rs`, named private fields of `TOKEN_FIELD_TYPES`, exactly `#[derive(Debug)]` and `#[must_use]`; (ii) no `Self {` or `Self(` there and its one literal inside `qualify_gate`, none in another source; (iii) the exact signature `pub fn qualify_gate(observed: &GateObservation, gate_executable_path: &str) -> Result<GateQualified, GateRefusal>` once, concrete; (iv) no impl header naming it; (v) no `as` rename, no type alias, and no `pub use` through `gate_peer` or naming it | Q-HE5B-5 (a) and its condition; R240, R242; G-D2-8 |
| R301 | **G-HE5B-6, the symbol check** (`check_he005b_absent`, check_d2_absent's form), in the gate's per-binary path for planeon-broker: no `.symtab` symbol has an item path or a first-crate-root path in `planeon_broker::<one of the four modules>`; A's per-binary rules (`check_broker_binary`) are unchanged | The plan's G-HE5B-6; G-D2-7 |
| R302 | **The rows.** Self-test rows refused by each rule and, with every other clause off, by their own clause, and the same rows as proof rows (`HE005B_PROOF_RULES`, read by the build's `mutation_proof.py`): G-HE5B-1 14, G-HE5B-2 34 (the order clause's: two steps swapped twice, the comparison dropped, the schema step dropped, a mapping changed, the kind limit raised, compared with the datagram bound or not run, the datagram bound raised; the presence clause's: the test removed, a named form removed, the digest-mismatch form removed; and since PR review round 1, (d)'s 3 and (e)'s 9, the reviewer's three escape forms among them: a HashSet, `Instant::now` and `SystemTime::now`, and `crate::seal_stage1`, `crate::linux_listen::LinuxI02::new` and `crate::serve_unanswered`), G-HE5B-3 5, G-HE5B-4 9, G-HE5B-5 19 (every forgery form condition 2 lists): 81 (69 at U5). G-HE5B-6's are self-test rows only (5 refused and 7 passing symbols): the fixture holds no binary. U1's contract and closure rows stay self-test rows | The build brief's U5; MON-R10-HE005B-U5-OK |
| R303 | **HE-005A's count pins moved by the four new broker sources:** `check_broker_bytes` 4 → 8, `check_role_seal`'s clause (e) 6 → 10, `check_broker_never_unlinks` 5 → 9, `check_broker_includes` 2 → 3 (i02.rs's schema), `check_broker_no_panic` 5 → 9 (twice); no HE-005A rule changed but `check_broker_includes`, extended as R299 states | MON-R10-HE005B-U5-OK, departure 1 |
| R304 | **The tests** under `crates/broker/tests/`: `i02_codec.rs`, `i02_differential.rs`, `i03_start.rs`, `i05_client.rs`, `gate_peer.rs` and `gate_peer_parity.rs`; the vectors are read only there | The plan's item 6 |
| R305 | **B before C** (Q-HE5B-1 (a)): HE-005B is built while HE-005C stays paused; this follows from the owner's "Keep paused (Recommended)", not from a design change, and §4's order text stays A → C → B → D. If C resumes, it rebases on B's merge | Q-HE5B-1 (a), MON-HE005B-PLAN; the owner's decision on HE-005C (2026-10-28) |
| R306 | **START only** (Q-HE5B-4 (a)): edge record v12 registers only the broker's START (`$defs/workerStart`); the worker's own leg on FD3 is not registered, and its registered shape is R00's, queued by the monitor as a prerequisite of HE-005D | Q-HE5B-4 (a), MON-HE005B-PLAN; readiness guide :184-185 (the plan's :185-186, read at slot 270's c2) |
| R307 | **The H5G-4 conflict: an exec failure after STARTED** (PR review round 1, R1-2). DESIGN-HE005 §3.3 step 10 and H5G-4 say such a run (the worker never execs, so it sends no receipt) ends through steps 12-14, with a vector. The registered I02 schema makes that ending unreachable: TERMINAL's `receiptSize` has minimum 1 and RECEIPT_CHUNK's `dataBase64` minLength 4, so no TERMINAL without a receipt can be built, and B's transcript requires a chunk before CLEANUP_RECORDED (R255). ABORT is the server's frame only, and a REFUSED after STARTED is refused, so neither is the broker's ending. The vector `h5g4_exec_failure_after_started` (`i02_codec.rs`) pins today's behaviour: after STARTED with no chunk, CLEANUP_RECORDED is refused (`ChunksIncomplete`); TERMINAL is refused before it, built with any status or received (`TerminalBeforeCleanup`); REFUSED is refused, built or received (`RefusedNotFirst`); so the broker's only ending is closing the channel without a TERMINAL, the lost-terminal path. The contract question ("TERMINAL for a run with no receipt") went to the visionary through the monitor; its answer, ruled (a) minimal, is harness-onion's planned schema revision EDGE-V13: TERMINAL may carry `receiptSize` 0 only with status FAILED or UNAVAILABLE, its `receiptDigest` then the digest of zero bytes, with zero RECEIPT_CHUNK frames, and COMPLETED keeps `receiptSize` ≥ 1. R00 schedules it ahead of HE-005D's live wiring; the full H5G-4 vector through steps 12-14 is carried to HE-005D | DESIGN-HE005 §3.3 step 10, H5E-4, H5G-4; the registered schema (TERMINAL, RECEIPT_CHUNK); Q-HE5B-R1-1 (a) (MON-R10-HE005B-R1); MON-R10-HE005B-H5G4 (the visionary's answer `d8c35523`) |

### R10 negatives (the plan's item 6: one failing case each)

| Case | Refused as | Test |
|---|---|---|
| An oversize datagram (65,537 bytes) | F02, in the transcript and at the DISPATCH | `i02_codec.rs`, `i02_differential.rs` |
| An oversize frame (a DISPATCH or RESOURCE_ACTION of 16,385 bytes) | F00 through `decode` (R249); F02 by `check_control_size` | `i02_codec.rs`, `i02_differential.rs` |
| Non-canonical bytes | F06 | `i02_codec.rs` |
| A duplicate key | F05 | `i02_codec.rs` |
| A float | F03 | `i02_codec.rs` |
| A control character | F04 | `i02_codec.rs` |
| Depth 17 | F01 | `i02_codec.rs` |
| A broken chain (each frame of the 14-frame vector) | `Chain` | `i02_codec.rs` |
| A skipped sequence | `Sequence` | `i02_codec.rs` |
| A repeated sequence | `Sequence` | `i02_codec.rs` |
| The wrong direction (either peer's kind from the other) | `Direction` | `i02_codec.rs` |
| A changed generation | `Echo` | `i02_codec.rs` |
| A changed challenge | `Echo` | `i02_codec.rs` |
| A changed execution id | `Execution` | `i02_codec.rs` |
| An action outstanding at a chunk | `ActionOutstanding` | `i02_codec.rs` |
| A chunk gap | `ChunkIndex` | `i02_codec.rs` |
| An oversize chunk (24,577 bytes decoded) | F00: the schema's base64 bound (`ChunkSize` stays behind it) | `i02_codec.rs` |
| A 172nd chunk (index 171) | F00: the schema's index bound (`ChunkCount` stays behind it) | `i02_codec.rs` |
| More than 4 MiB (the 171st full chunk) | `ReceiptTooLarge` | `i02_codec.rs` |
| TERMINAL before CLEANUP_RECORDED (received and built) | `TerminalBeforeCleanup` | `i02_codec.rs` |
| A receipt size mismatch | `ReceiptSize` | `i02_codec.rs` |
| A receipt digest mismatch | `ReceiptDigest` | `i02_codec.rs` |
| A cleanup digest mismatch | `CleanupDigest` | `i02_codec.rs` |
| A frame after TERMINAL | `Ended` | `i02_codec.rs` |
| A second ABORT | `SecondAbort` | `i02_codec.rs` |
| A REFUSED that is not first | `RefusedNotFirst` | `i02_codec.rs` |
| An exec failure after STARTED, with no receipt (H5G-4, R307): CLEANUP_RECORDED, TERMINAL (built with any status, or received) and a REFUSED, each after STARTED with no chunk; the run's only ending is the channel's close without a TERMINAL | `ChunksIncomplete`, `TerminalBeforeCleanup`, `RefusedNotFirst` | `i02_codec.rs` (`h5g4_exec_failure_after_started`) |
| The DISPATCH's `bindingDigest` not the binding's SHA-256 | `Authority` (REFUSED INVALID_AUTHORITY) | `i02_codec.rs` |
| `brokerManifestDigest` not the configured one | `Authority` | `i02_codec.rs` |
| `brokerExecutableDigest` not the configured one | `Authority` | `i02_codec.rs` |
| `workerManifestDigest` not the configured one | `Authority` | `i02_codec.rs` |
| `workerArtifactDigest` not the configured one | `Authority` | `i02_codec.rs` |
| A binding whose bytes are not canonical | `Authority` | `i02_codec.rs` |
| A binding outside `$defs/binding` (with its own digest in the DISPATCH) | `Authority` | `i02_codec.rs` |
| SO_PEERCRED's pid not positive | `GateRefusal::Pid` | `gate_peer.rs` |
| Another uid | `GateRefusal::Uid` | `gate_peer.rs` |
| Another gid | `GateRefusal::Gid` | `gate_peer.rs` |
| Another label (another type or level, two NULs, a newline, empty) | `GateRefusal::Label` | `gate_peer.rs` |
| Another cgroup (another unit, a child, a second line, empty) | `GateRefusal::Cgroup` | `gate_peer.rs` |
| Another executable (another path, ` (deleted)`, an empty signed path) | `GateRefusal::Executable` | `gate_peer.rs` |
| An unreadable `stat` line | `GateRefusal::Stat` | `gate_peer.rs` |
| A `stat` pid other than SO_PEERCRED's (or, per frame, the qualified one) | `GateRefusal::StatPid` | `gate_peer.rs` |
| The pidfd fired after the reads (at qualification or per frame) | `GateRefusal::Exited` | `gate_peer.rs` |
| A later frame's start time changed | `GateRefusal::StartTime` | `gate_peer.rs` |

### Obligations (HE-005B's share)

- **O10, O11:** the gate's qualification and the socket-only pidfd, as pure functions (R287-R295); reading the values is HE-005D's.
- **O12, O20, O21:** I02's codec, the transcript, the limits and TERMINAL's binding of the receipt and the cleanup
  digest, with `workerReaped` true (R246-R277); the I02 sockets, the clocks and the sticky HELD are HE-005D's.
- **O13:** I03's START (R278); the worker's own leg stays R00's (R306).
- **O14, O18:** the I05 client's frames, BIND carrying the worker's pid and start ticks and `peerQualificationDigest`
  (R279-R286); the reaping and the live worker are HE-005C's and HE-005D's.

### Binaries

The binary statement (MON-I01B3-BIN's four-part form; the plan, with addendum 1's (iv)):
- (i) G-HE5B-1's source isolation (R296): the four modules are named only by each other and lib.rs's `pub mod` lines.
- (ii) G-HE5B-6's symbol check, as proof, on both targets: no symbol of the four modules among planeon-broker's 951
  `.symtab` symbols on x86_64 and 1,061 on aarch64 (the gate's per-binary lines at `b638f700`).
- (iii) planeon-gate, planeon-observer, planeon-containment and planeon-writer byte-identical, sha256 and SBOM, to
  HE-005A's on both targets (the build kit's `reference-binlines-HE005A.txt`, compared by the kit's
  `binstatement_b.py`): **PASS**: x86_64 `f534bd63…`, `a317a7b5…`, `77886c4b…`, `684149d7…`; aarch64 `2d62ef0a…`,
  `daa9482a…`, `8fd74ad0…`, `cfb11b59…`.
- (iv) planeon-broker's binary sha256, on both targets, against the reference's two broker lines (addendum 1's form):
  **the binary differs**: x86_64 `18589a172ec196477138c341028a4b14804e3ac3d2dfb9701bd36317c1a24f5d` (HE-005A's
  `b7601d51f7616e0e6cdf23ada16618bee0d2200d764ee30c6cb5fea2d3002078`), aarch64
  `dbd3293d5d32cf26d224b61393c33110017e9323dbc413acd4781eff2f571747` (HE-005A's
  `0a5c446aaae15e15a702d465f557da0a28072b50779476a970ab74777537ab05`). So addendum 1's SBOM check does not apply, and
  the binary-differs path ran: the removal diagnostic (the kit's `removal_diag.zsh`, `5fd2b0e3…`), in a `git archive`
  export of `b638f700`, removed the four `pub mod` lines, the i05-protocol edge and B's comment lines (`lib.rs`,
  `crates/broker/Cargo.toml` and `Cargo.lock` then byte-equal to `abde6fc5`'s; `.cargo/config.toml` byte-equal to
  `b638f700`'s), and the rebuilt planeon-broker is `b7601d51…` on x86_64 and `0a5c446a…` on aarch64: byte identity
  restored on both targets.

The residual, in I01B3's form (MON-R10-HE005B-DIAG-OK, accepted as written): planeon-broker at `b638f700` differs from
HE-005A's on both targets, by the digests above; with the four `pub mod` lines and the i05-protocol edge removed, the build
is byte-identical to HE-005A's on both targets; there is no new reachable source (G-HE5B-1, R296; G-HE5B-6, R301); the
difference comes from the new edge and the unreachable modules (crate metadata and symbol hashes, and reachable
functions' machine code may differ through optimiser effects; the run does not say which). Reproducibility: "a second
clean build of B's broker gives the same two digests": **PASS** (MON-R10-HE005B-SIM-OK). The sim of `98f51cfd` (the
packet YAML commit; packet digest `dc9d58c8…`) ran rc 0 with all nine inherited commands passing; its clean build gave
planeon-broker x86_64 `18589a172ec196477138c341028a4b14804e3ac3d2dfb9701bd36317c1a24f5d` and aarch64
`dbd3293d5d32cf26d224b61393c33110017e9323dbc413acd4781eff2f571747`, the same as the heavy slot's, and all ten binary
lines, sha256 and SBOM, identical to the heavy slot's (the kit's redacted sim log `sim/out-b-98f51cf.log`, sha256
`137b5c32d0682d7a827bb2803733667077346e68cb64e8e11ff4df4095c42fba`).

### Superseded and discharged

- **HE-005A's carried "HE-005B"** (I02's and I03's codec and checks against the registered schema and vectors, the I05
  client's frames and the gate's qualification as pure functions; `BROKER_LINKED_CRATES` gaining i05-protocol): built
  (R246-R306).
- **The broker closure block's missing proof rows** (HE-005A's R244 item, carried uncited at `gate.py`'s
  `check_workspace_shape` broker block): taken by G-HE5B-3's rows (R298, Q-HE5B-6 (a)).

### Evidence

At build, light (`python3 -I -B` text checks, no cargo): the brief's, addendum 1's, the plan's, the rulings file's and the
design's digests (`3cf3206f…`, `33205801…`, `02d778ed…`, `4afb4be2…`, `0335ce2d…`); the two vendored files' sha256,
lengths and modes against edge record v12's rows 80 and 81 (key by key), their bytes at `8f3cc3a8` equal to those at
`dd000fef`, and v12's first 79 rows equal to v11's (R246); the schema's keywords and patterns inside i05-protocol's subset
(R247); every source-text check taking only the tree, run over the worktree by importing `tools/gate.py` read-only: 72
passing at U5 (among them check_contracts 69, check_broker_includes 3,
check_broker_no_panic 9, check_broker_isolation 28 type names, check_broker_pure 4, check_he005b_token 5,
check_seal_tokens 5, check_broker_bytes 8), and at U1 check_vendor, check_workspace and check_workspace_shape (12
members, planeon-broker linking exactly the four crates); every one of the 69 proof rows built in memory with its anchors found once;
and the privacy scan (`privacy_scan.py`) over each unit's added lines, every count 0 (U1's whole-file counts that are
not 0, `contracts/PROVENANCE.md` names 3, `tools/gate.py` absolute paths 3 and `tools/test_gate.py` absolute paths 7,
equal to the same files' at `abde6fc5`). The early check (MON-R10-HE005B-EARLY-GO, on the macOS host, at `feab7088`):
`cargo check --offline -p planeon-broker --all-targets` rc 0, and `cargo test --offline -p planeon-broker` rc 0, 60
passed, 0 failed, 0 warnings (i02_codec 22, i02_differential 8, i03_start 3, i05_client 10), the lockfile unchanged.

The heavy evidence, through the build's `heavy.zsh`, offline, on the monitor's word (MON-R10-HE005B-HEAVY-GO), at
`b638f700`: `cargo test` rc 0, 854 passed, 0 failed, 0 ignored, in 129 test binaries (301 s), with warnings only in the
vendored ring 0.17.14; both musl release builds rc 0 (x86_64 53 s, aarch64 56 s), warnings only in the vendored ring;
`he-gate: passed` (69 s), with G-HE5B-1's 4 modules and 28 type names, G-HE5B-2, the broker's includes 3, G-HE5B-5's 5
clauses and G-HE5B-6's per-binary lines (no HE-005B symbol among 951 on x86_64 and 1,061 on aarch64); the gate's
self-test, 453 tests, OK (62 s); the mutation proof, 69 of 69 rows killed, 65 with a one-clause refusing set and 4 with
larger sets, 0 failures; `tests/verify`, 13 tests, OK; and the binary statement (iii) PASS and (iv) with its removal
diagnostic, as the Binaries section states (MON-R10-HE005B-DIAG-OK). The logs are the build's `logs/` files. The sim and
the verify are the author's.

PR review round 1's fixes (R1-2 to R1-5; MON-R10-HE005B-R1, MON-R10-HE005B-H5G4) change no file under
`crates/broker/src/` (checked by `git diff`), so planeon-broker's sources are those of the binaries above. At build,
light: the source-text checks taking only the tree, 72, all passing (check_broker_pure 4 with its clauses (d) and (e),
check_observer_logic 18, unchanged); the 81 proof rows each built in memory with its anchors found once.

The round-1 heavy slot (MON-R10-HE005B-R1-HEAVY-GO), through the build's `heavy.zsh`, offline, at `24fb2967`:
`cargo test` rc 0, 855 passed (the 854 above and `h5g4_exec_failure_after_started`), 0 failed, 0 ignored, in 129 test
binaries (86 s), with warnings only in the vendored ring; `he-gate: passed` (64 s, 0 FAILED), its ten binary lines,
sha256 and SBOM, identical to the heavy slot's and the sim's (the kit's `reference-binlines-HE005B`), so the binaries are
unchanged: no broker source, lock, manifest or `.cargo` change since `b638f700`; the gate's self-test, 453 tests, OK
(58 s); the mutation proof, 81 of 81 rows killed, 67 with a one-clause refusing set and 14 with larger sets, 0 failures
(6 s). The logs are the build's `r1-test.log`, `r1-gate.log`, `r1-selftest.log` and `r1-mutation.log`.

### Code and audit

- `contracts/broker-handoff-v1/channel.schema.json` and `vectors.json` (new) and `contracts/PROVENANCE.md` (one new
  section) (R246); `Cargo.lock` (planeon-broker's one dependency name); `crates/broker/Cargo.toml` (the path dependency
  and its comment); `crates/broker/src/lib.rs` (the four `pub mod` lines and their comment); `crates/broker/src/i02.rs`,
  `i03.rs`, `i05_client.rs` and `gate_peer.rs` (new; R247-R295); `crates/broker/tests/i02_codec.rs`,
  `i02_differential.rs`, `i03_start.rs`, `i05_client.rs`, `gate_peer.rs` and `gate_peer_parity.rs` (new; R304);
  `tools/gate.py` and `tools/test_gate.py` (R296-R303); this section. No other file: i05-protocol, gate-sys, role-seal,
  effect-gate's sources, the gate, gate-tls, the observer, observer-sys, containment, writer, every other contract, `ci/`
  and the vendored crates are untouched.

### Stated residuals

- **R3, the textual reading's limits** (DESIGN-HE005 §8): G-HE5B-1, -2, -4 and -5 read text, not Rust; a form they do not
  read stays code review's (the order clause pins each step's expression and order, and the differential test the codes).
- **The backstops behind the schema:** the kind limit (R249), `ChunkSize` and `ChunkCount` cannot fire through `decode`,
  since the schema refuses first; each is kept and its own case is pinned.
- **The I05 transcript frames are built, not read:** the I05 vector files hold events and response payloads, so the
  differential test and the broker-side replay build each frame as effect-gate's replay support does (R248, R286); a byte
  row's bytearray and str inputs are compared on their bytes, since the I02 decode takes bytes only.
- **The early check ran on macOS only;** the Linux and musl paths ran in the heavy slot and again in the sim, with the
  same digests.

### Carried

- **The worker's leg on FD3** (Q-HE5B-4 (a)): a registered shape for it is R00's item, queued by the monitor as a
  prerequisite of HE-005D (R306).
- HE-005D adopts EDGE-V13's no-receipt TERMINAL before live wiring, and replaces the channel-close vector with steps 12-14.
  (H5G-4, R307; MON-R10-HE005B-R1, MON-R10-HE005B-H5G4.)
- **The binding bytes' source and the server certificate digest:** HE-005D's and HE-008's (R250, R285).
- **SO_PEERSEC** (Q-HE5B-U4-1 (a)): carried to HE-005D/HE-008 as a named item: D may add it as a further observed input,
  compared with the same label, if the BROKER seccomp row admits `getsockopt(SO_PEERSEC)`. Its sources: HS53 §4.3's
  text and effect-gate's two-input form (the process and the socket label).
- **LINKED-EXCEPTIONS-PROOF and R1-3's pin:** HE-005C's (Q-HE5C-5 (a)).
- **HE-005A PR review round 1's R1-2 and round 2's R2-1:** carried, unchanged.
- **The HE5 citation for C's resumption brief** (MON-R10-HE005B-U1): carried with HE-005C.
- **HE-005C** (paused by the owner): §3.1's signed configuration, which fills `ConfiguredDigests`, the HOLD derivation,
  broker-sys and the lifecycle W1-W6.
- **HE-005D:** the live wiring: the I02 sockets and the transcript in `serve`, the gate's qualification read from the
  kernel, the I05 client over its socket, O21's start-reference decision, the 2-second and 900-second clocks and the
  sticky HELD.
- **T04:** the gate's real label, cgroup line and ids against R289's constants.

### Owner and monitor decisions (verbatim as relayed, 2026-10-28)

> Monitor: owner decision on HE-005C after the second classifier stop (2026-10-28, via the lane monitor), verbatim: "Keep paused (Recommended)". Record it as owner (via lane monitor).
> - HE-005C stays PAUSED. No agent attempts the raw layer again, and the he005c worktree stays clean at abde6fc5 (keep it; don't delete it).
> - R10 does light work only: HE-005B plan prep against slot 270's edge record v12 (R00's EDGE-V12, now at c2 in contract review). HE-005B still waits for 270's merge before any build.
> - No agent launch, heavy step or push without my word. Send me one message when the HE-005B plan is ready.

> Monitor: HE-005B plan rulings (MON-HE005B-PLAN), recorded as "lane monitor (owner delegation 2026-10-22)": Q-HE5B-1..6 are all (a), with two conditions. No reviewer has disagreed on any of them.
> - Checked: the plan is 02d778ed…9231. Folded into the checkpoint now: your LANE-PRIMARY bullet.
> - Q-HE5B-1 (a): B builds once 270 merges, with C paused. Record the departure from §4's order as following from the owner's "Keep paused", not as a design change.
> - Q-HE5B-3 (a), condition: the 64 KiB I02 decode path needs a differential test. On every vector frame of 16 KiB or less it must agree with decode_frame, and it must refuse everything decode_frame refuses, including the oversize, truncated, trailing-byte and digest-mismatch forms. Add proof rows for its gate rule. The PR review brief names it as an explicit check.
> - Q-HE5B-5 (a), condition: the minted token must not be constructible outside the module. Apply the R1-1 no-pub forgery-form rule, with failing rows.
> - Q-HE5B-2, -4, -6 (a). For Q-HE5B-4, I've queued "a registered shape for the worker leg on FD3" as an R00 item (prerequisite of HE-005D) and will raise it with R00 after 270.
> - At 270's merge: re-read both v12 rows on merged main before the brief, as you planned, and send me the brief, kit and launch prompt digests before any launch.

Cited by id: MON-HE005A-MERGED (2026-10-28: HE-005A merged as `abde6fc5`, HE-005B to wait for EDGE-V12) and
MON-R10-PRESTAGE (2026-10-29: the brief, kit and launch prompt pre-staged, light); MON-R10-KIT and MON-R10-SCRATCH
(2026-10-29: the kit accepted, the digest-mismatch reference and the scratch rules); the slot renumbering of 2026-10-29
(EDGE-V12 moved to slot 271); MON-R10-HE005B-GO (slot 271 merged as `dd000fef`); MON-R10-HE005B-U1 (Cargo.lock offline
only); MON-R10-HE005B-U1-OK (Q-HE5B-U1-1 (a) and Q-HE5B-U1-2 (a), addendum 1); MON-R10-HE005B-ADD1 (`sbom()` emits
components only); MON-R10-HE005B-U2-OK (Q-HE5B-U2-1 (a); departures 1-3); MON-R10-HE005B-EARLY-CHECK,
MON-R10-HE005B-EARLY-GO and MON-R10-HE005B-EARLY-OK (U3 accepted, the early check); MON-R10-HE005B-U4-OK
(Q-HE5B-U4-1 (a), Q-HE5B-U4-2 (a)); and MON-R10-HE005B-U5-OK (departures 1-6, the parity condition met). All are
2026-10-30 unless dated above. The complete messages are recorded in the operator's `tools/w03/he005/OWNER_DECISIONS.md`.

## HE-GATE-001: the CODE_PATH colon-form fix and the observer's gate_sys crate check (`tools/gate.py`, `tools/test_gate.py`)

HE-GATE-001 is a small R10 gate packet, ruled by the monitor as Q-R10-NEXT (a) under the owner's delegation, built as its
design revision 3 (sha256 `4a484dbc…`) states it, by the build brief (`05bdf88f…`), on HE-005B's merged base `b732b940`
(tree `d0d68b60`). It carries out the owner's decision on HE-005B's PR review round 2, "Push, carry R2-1 (Recommended)":
R2-1 and R2-2 become one fix of CODE_PATH, shared by both of its readers (Fix A). It also folds HE-005A's carried PR
review round 2 R2-1, the `gate_sys` re-export form (Fix B). It changes only `tools/gate.py`, `tools/test_gate.py`, this
section and its packet YAML: no Rust source, contract, lock, manifest, vendored package, `ci/` or `.github/` path, and
no other rule. Its rules are R308-R314.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R308 | **Fix A, CODE_PATH's colon form.** CODE_PATH (`tools/gate.py:1314` at `b732b940`) was `(?<![\w:])(::)?([A-Za-z_]\w*)((?:::[A-Za-z_]\w*)+)`. Its lookbehind stopped a match after any colon, so in the text both readers scan (after `rust_code`, PATH_SPACE and `USE_DECLARATION.sub`) no crate-rooted path written right after a lone colon was read: a parameter (`t:std::time::SystemTime`), a let, static or const type, a field or a struct-literal value, a closure parameter, a bound or where-clause, and the spaced leading `t: ::std::time::SystemTime`, which PATH_SPACE turns into `t:::std::time::SystemTime`. It is now `(?<!\w)(?<!::)(::)?([A-Za-z_]\w*)((?:::[A-Za-z_]\w*)+)`: a match still never starts inside a path (after a word character or after `::`), and a path after a lone colon is read as any other code path. Its two readers, `check_observer_logic` and `pure_e_paths` (G-HE5B-2 (e)), are unchanged but for one docstring sentence each | HE-005B PR review round 2, R2-1 and R2-2; the owner's "Push, carry R2-1 (Recommended)"; Q-R10-NEXT (a); design §1 (HG-D1-2, HG-D1-6, HG-D2-3) |
| R309 | **Fix A's reach in today's tree: none.** Design review round 1, over `git archive` copies of `b732b940` with only CODE_PATH replaced: `check_observer_logic` 18, `check_broker_pure` 4 and `check_observer_no_send` 41 under both patterns; the readers' scanned text 1,700 = 1,700 matches; all 225 `crates/**/*.rs` files 15,035 = 15,035, the old matches a subset of the new and none new-only, so no colon-adjacent path exists today. Each colon-adjacent plant outside the whitelist, the `: ::` and `:::` forms included, passes under the old pattern and is refused under the new, in both readers; whitelisted and unrooted forms pass under both | Design review round 1 (`117b71bd…`); design review round 2 (`9a448bb2…`), the monitor's probe (2) |
| R310 | **The other `(?<![\w:])` lookbehinds, reviewed and unchanged:** gate.py's patterns at `:649-656`, `:4318`, `:5493`, `:5497`, `:7846` and `:8218-8222` (at `b732b940`) carry the same lookbehind. Design review round 1 read each, without probing: most are presence or exact-count patterns, so a missed form fails closed; `:4318` is `own_scope_strip`'s prefix strip; `:7846` (`<alias>::send`) sits behind `:7849`, which refuses any rename of the channel module. They stay unchanged; a further sweep is the monitor's to carry if it wants one | Design §1 (HG-D1-6) |
| R311 | **Fix B, `check_observer_gate_sys_crate`** (new, beside `check_observer_no_send`, and called once from the gate's main sequence right after it, its count printed). It makes its own `observer_code(base, rule)` reading of crates/observer's non-test sources (comments removed, literal contents emptied, the whitespace around `::` removed, strict test blocks blanked), never `check_observer_no_send`'s literals-kept reading, and reads every use declaration with `use_paths`. Three clause functions, each with its own message tag, in `check_seal_tokens`' named-clause pattern: (i) `observer_gate_sys_bare`: in every observer source except `linux_net.rs` and `linux_listen.rs`, no use path is `gate_sys` or `gate_sys::{self}` (`use gate_sys;`, `use gate_sys::{self};`, `use ::gate_sys;`, `use ::{gate_sys};`, `use gate_sys::{Dir, self};`), renamed or not, at any visibility; (ii) `observer_gate_sys_after_head`: in every observer source, the socket files included, no use path holds `gate_sys` after its head (`crate::wire::gate_sys::Dir`, `self::gate_sys`, `super::gate_sys`, `crate::client::gate_sys::channel::{send}`), which closes the socket-file route through a re-export elsewhere; (iii) `observer_gate_sys_readable`: in every observer source, a use declaration `use_paths` cannot read (`use r#gate_sys;`) refuses. (i) and (ii) read only the declarations `use_paths` can read and leave every other one to (iii). Imports of gate_sys's items and modules stay allowed (`use gate_sys::Dir;`, `use gate_sys::inet::{self};`): the real tree's 41 sources pass | HE-005A PR review round 2, R2-1 (its successor clause: refuse importing gate_sys itself outside the socket files, as R1-1's fix does for role_seal); design §2 (HG-D1-1, HG-D1-4, HG-D2-1) |
| R312 | **Fix B's stated bounds,** refused by existing rules, not by it: `extern crate gate_sys`, at any visibility, by `check_linked_sources` (LINKED_FORMS) in every observer source; a glob of gate_sys and imports of its socket modules outside the socket files by `check_socket_modules`, which reads `gate_sys` at any path position. Inside a socket file a re-export is already impossible (`check_socket_modules` refuses every `pub use` there, and `check_observer_no_send` refuses any rename of gate_sys), so (i) does not refuse a private, unrenamed `use gate_sys;` there | Design §2 (HG-D1-1, HG-D1-5) |
| R313 | **`check_observer_no_send` is byte-identical,** its messages unchanged, so `test_g_i01_5_the_alias_forms_refuse` keeps its 36 forms and messages and is itself unchanged: Fix B is a separate check, not a clause inside it | Design §2 (HG-D1-1); Q-HG-CAP (a), the monitor's probe (1) |
| R314 | **The rows.** Self-tests (`HeGateTests`, over copies of the real sources). Fix A: its nine forms (the static and the const planted apart, so ten plants) in `rbac.rs` through `check_observer_logic`, and in the broker's `i03.rs` through `check_broker_pure`, each broker plant naming a path only (e) refuses (`std::time`, `std::sync`, `std::cell`, `crate::seal`, `crate::linux_listen`); each is refused with the new CODE_PATH and passes with the old pattern patched into `gate.CODE_PATH`, so every Fix A refusal test fails with the fix reverted; a whitelisted and an unrooted colon-adjacent path pass under both patterns in both readers; the two patterns give equal match lists on `a::b::c`, `Foo::<T>::bar::baz`, `<std::time::Instant>::now()` and `::std::time::Instant::now()`. Fix B: (i)'s six forms, (ii)'s five and (iii)'s one, each refused with its own clause's message; the real files, a private `use gate_sys;` in `linux_net.rs`, `pub(crate) use gate_sys::Dir;`, `use gate_sys::inet::{self};`, and a literal and a comment holding `pub(crate) use gate_sys;` pass; and `pub(crate) extern crate gate_sys;` stays refused by `check_linked_sources`. The proof rows (`HEGATE_PROOF_RULES`, in `HE005B_PROOF_RULES`' 8-field shape, read by the build's `mutation_proof.py` after `HE005B_PROOF_RULES`, whose 81 rows keep their results): "HE-GATE-001 Fix A (observer)" and "HE-GATE-001 Fix A (broker)", one clause each, `(colon)`, switched off by `codepath_patches` (the old pattern patched into `gate.CODE_PATH`), and "HE-GATE-001 Fix B", its three clause functions switched off by name. HG1 `fn p(t:std::time::SystemTime) -> bool { true }` in `rbac.rs` and HG2 the same in `i03.rs` (`(colon)`); HG3 `pub(crate) use gate_sys;` in `client.rs` ((i)); HG4 `use crate::wire::gate_sys::Dir;` in `client.rs` ((ii)); HG5 `use r#gate_sys;` in `config.rs` ((iii)). `HeGateTests` also reads the table: each row refused by its rule, by its own clause alone, and passing with its clause off | Design §3 and §4 (HG-D1-2, HG-D1-3, HG-D2-2) |

### Binaries

All ten binary lines must equal HE-005B's (the kit's `reference-binlines-HE005B`): the packet changes no crate source, and
design review round 1 found gate.py and test_gate.py named by no crate source or workspace file outside comment lines (40
files, 0 non-comment hits). The statement, at the heavy slot (3297555d): the ten `he-gate:` binary lines are byte-identical
to the reference, in the same order (`cmp` equal; both files sha256 e95c12fb).

### Superseded and discharged

- **HE-005B PR review round 2's R2-1 and R2-2** (carried by the owner's "Push, carry R2-1 (Recommended)" to one gate-wide
  colon-form fix): closed by Fix A (R308).
- **HE-005A PR review round 2's R2-1** (the bare `pub(crate) use gate_sys;` form in a non-socket observer source, carried
  in HE-005B's Carried list): closed by Fix B (R311).

### Evidence

At build, light (`python3 -I -B` text checks, no cargo), on `b732b940`'s worktree: the brief's and the design's digests
(`05bdf88f…`, `4a484dbc…`) and the two review records' (`117b71bd…`, `9a448bb2…`); `check_observer_no_send`,
`observer_code`, `use_paths`, `source_uses`, `resolved_uses`, `gate_sys_aliases`, `check_socket_modules`,
`check_linked_sources`, `check_broker_pure` and `check_seal_tokens` source-identical to `b732b940`'s (AST source
segments), and `check_observer_logic` and `pure_e_paths` identical but for their docstrings; the three targeted unit
tests, each run alone from `tools/` as `python3 -I -B -m unittest discover -s . -p test_gate.py -q -k <name>` (isolated
mode leaves the current directory off `sys.path`, so the plain `-m unittest <name>` form cannot import the module):
`test_gate.HeGateTests` 12 tests OK, `test_gate.I01ListenerRuleTests.test_g_i01_5_the_alias_forms_refuse` 1 test OK,
`test_gate.He005bRuleTests` 4 tests OK.

The heavy evidence, through the build's `heavy.zsh`, offline, on the monitor's word: the nine inherited argv, `cargo
test` and both musl release builds, at 3297555d (2026-10-30): cargo test rc 0, 855 passed, 0 failed, 0 ignored, in 129
test binaries (298 s); both release builds rc 0 (x86_64 30 s, aarch64 28 s), 0 errors. `he-gate: passed`, rc 0, 0 FAILED
lines (87 s), with the line "observer gate_sys crate (HE-GATE-001 ...): 41 sources" and the ten binary lines equal to
HE-005B's. The gate's self-test: 465 tests, OK (83 s). The mutation proof: `HE005B_PROOF_RULES`' 81 rows (67 with a
one-clause refusing set, 14 with more) and `HEGATE_PROOF_RULES`' 5 rows (5 one-clause), 86 rows, 0 failures. The
zero-bill scan and `tests/verify` rc 0. The sim and the verify are the author's.

### Code and audit

- `tools/gate.py`: CODE_PATH and its comment (R308); one docstring sentence each in `check_observer_logic` and
  `pure_e_paths`; `gate_sys_crate_uses`, `observer_gate_sys_bare`, `observer_gate_sys_after_head`,
  `observer_gate_sys_readable` and `check_observer_gate_sys_crate` (new; R311); one main-sequence line.
- `tools/test_gate.py`: `HeGateTests`, `HEGATE_PROOF_RULES` and their helpers (new; R314); no existing test changes.
- This section, and `task-packets/HE-GATE-001.yaml` at the repository root. No other file: every crate source, contract,
  lock, manifest, `ci/` and `.github/` path and the vendored crates are untouched.

### Stated residuals

- **The textual reading's limits:** CODE_PATH and Fix B read text, not Rust; a form they do not read stays code review's.
- **Fix B's bounds** (R312) rest on `check_linked_sources` and `check_socket_modules`.
- **The other lookbehinds** (R310) were read, not probed.

### Carried

- **LINKED-EXCEPTIONS-PROOF:** still open, out of this packet's scope as ruled (HE-005C's, Q-HE5C-5 (a)).
- **HE-005A PR review round 1's R1-2 and R1-3:** still open, out of this packet's scope as ruled.
- **MON-HG-BROKER-CARRY, as widened, an HE-005D carry.** Q-HG-1 = no: there is no broker twin of Fix B in this packet,
  since the ruling scoped it to HE-005A's observer-only R2-1. Design review round 1 found a real broker path: none of the
  broker rules it ran refuses `use gate_sys::channel::{send};` in the broker's `linux_listen.rs`, whether written
  directly or reached through a `pub(crate) use gate_sys;` re-export in `status.rs`. The interim stop rule covers the
  whole broker crate: any packet before HE-005D that adds `channel::send`, `.send(` or any other write path anywhere in
  the broker crate, `serve_unanswered` (`lib.rs:69`) and `LinuxI02`'s methods included, stops and goes to the monitor;
  until HE-005D, `check_broker_serve`'s pin that serve closes every connection unanswered stays in force. That pin
  covers `main.rs`'s `fn serve` body, not `serve_unanswered`'s body or `LinuxI02`'s methods (HG-D2-4). HE-005D's carried
  no-send rule must refuse `use gate_sys::channel::{send}` in the broker's `linux_listen.rs`, directly and through a
  `pub(crate) use gate_sys;` re-export, cover the whole crate except its one reviewed send path, and pin
  `serve_unanswered`'s and `LinuxI02`'s bodies or prove them send-free. It sits on HE-005D's carried list beside
  SO_PEERSEC, R1-8/R1-9, H5G-4 and R2-3.

### Owner and monitor decisions

Cited by id, all 2026-10-30, by the lane monitor under the owner's delegation of 2026-10-22: Q-R10-NEXT (a) and
GO-HEGATE-DESIGN; Q-HG-1 = no, the four allowedPaths accepted, and MON-KIT-BASETEMP; MON-HG-DR1-KEEP, Q-HG-CAP (a) and
MON-HG-BROKER-CARRY; MON-HG-DR2-KEEP, Q-HG-CAP2 (a) (the design closed at revision 3), GO-HEGATE-BUILD, MON-HG-BROKER-CARRY
widened, and the standing kit rules (MON-KIT-BASETEMP, MON-KIT-YAML-MASK v2, MON-KIT-OPERATOR-TESTS, MON-KIT-RESIDUAL,
MON-KIT-SIZE-ONLY). The complete messages are recorded in the operator's `tools/w03/hegate/OWNER_DECISIONS.md`.

## HE-005C: the broker's lifecycle W1-W6, the child path, HOLD and NP-9, the signed configuration and the startup run (`crates/broker-sys`; `crates/broker/src/config.rs`, `signed_config.rs`, `lifecycle/`, `main.rs`, `status.rs`, `lib.rs`; `crates/broker/config-signer.pub`; `tools/gate.py`, `tools/test_gate.py`)

HE-005C is DESIGN-HE005 revision 5 §1 (O1, O3-O9, O11, O15, O19, O20, O22), §3.1-§3.6 and §4 HE-005C (sha256
`0335ce2d…`), built as the HE-005C plan (`6cf3bcc7…`) states it under MON-HE005C-PLAN (Q-HE5C-1..5 (a)), with delta C3
revision 2 (`f7a14996…`, reachability), over the frozen seam note DESIGN-HE005.SEAM-C revision 4 (`ad6d3a75…`) and its
errata file (`eb2b44de…`: MON-SEAM-E1, -E2 and -E3), on HE-GATE-001's merged base `dc9cbd3e`. It adds `crates/broker-sys`,
the raw side, written by hand by the Build-R10 session (R315), and on the agent side the broker's signed configuration
(R319-R321), the lifecycle over the seam (R322-R326) and delta C3's startup run (R327), with the gate rules G-HE5C-1..13
and their rows (R328-R345). In C the run is reachable to the compiler but never runs: the gate's qualification is a
stand-in answering `Unavailable`, and while the key is empty (until HE-008) every configuration is refused between the
seal's stages. Its rules are R315-R345.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R315 | **broker-sys, the raw side, written by hand.** The Build-R10 session wrote every byte of `crates/broker-sys`, its tests included, in its main session, from the frozen seam note; no agent and no subagent wrote any of it, and there is no classifier wrapper of any kind. Its crate root is `#![deny(unsafe_code)]`; its one audited module, `src/raw.rs`, is the only `#![allow(unsafe_code)]`; it is std only, with one foreign item, `syscall`, in observer-sys's G-D1-3 form, issuing every call by number through one wrapper; it holds the H5F-5 raw-call trait, its production implementation, the recording fake and broker-sys's own host tests, and gives the agent side seam §2's safe API only. Its commits are `89cd8235` (U1) and `2f470d6e` (the round-1 fix), the session's own; no agent unit changed a byte under `crates/broker-sys` (the handover script's guard) | The owner (2026-10-30): "Hand-written raw module (Recommended)" (Q-HE5D-UNBLOCK) and "Build-R10 session writes it (Recommended)"; seam note §1, §2, §8 |
| R316 | **The two review records and U1's cargo results.** Round 1 (`raw-review-round1.json`, `3abf8e4b…`): CHANGES_REQUIRED, every disposition (a) (MON-RAW-R1-KEEP), the fixes written by hand in `2f470d6e`, with the host tests over the fake that fail each of the 72 checked calls in turn. Round 2 (`raw-review-round2.json`, `d15bdaa9…`): PASS_FOR_T04 (MON-RAW-R2-KEEP), its NOTEs RAW-R2-1..4 (a). U1's cargo (GO-HE5C-U1-CARGO-2, through the build's `heavy.zsh`): check rc 0 on both musl targets, host tests 11, then 15 after the fix, 0 warnings | MON-RAW-R1-KEEP, MON-RAW-R2-KEEP (2026-10-31) |
| R317 | **Every syscall against the BROKER row** (seam §5; allowlists v5 at harness-onion `dd000fef`, `879909a8…`, `roles.BROKER`, on both targets with each target's open flags). Raw side: `openat` for the leaf directory (O_RDONLY\|O_DIRECTORY\|O_CLOEXEC\|O_NOFOLLOW), the descriptor directory and the control-file opener (O_WRONLY\|O_CLOEXEC\|O_NOFOLLOW, duty 17 only), `write` (one control byte), `close`, `ioctl` (FS_IOC_MEASURE_VERITY 0xC0046686), `socketpair` (AF_UNIX, SOCK_SEQPACKET\|SOCK_CLOEXEC), `fcntl` (F_DUPFD_CLOEXEC, 5), `newfstatat`, `getdents64`, `rt_sigprocmask`, `rt_sigaction`, `clone3` (CLONE_PIDFD\|CLONE_INTO_CGROUP, no namespace flag), `dup3`, `close_range`, `setresgid`, `setresuid`, `capset`, `prctl` (PR_SET_NO_NEW_PRIVS), `seccomp` (SECCOMP_SET_MODE_FILTER, flags 0), `execveat` (4, "", AT_EMPTY_PATH), `exit_group` (127), `waitid` (P_PIDFD, WEXITED\|WNOHANG) and `clock_nanosleep` (CLOCK_MONOTONIC, relative). gate-sys and std: `openat` (`Dir::at`, `file_ro`, `sub`), `read`, `fstat`/`statx`, `clock_gettime` and the allocator's calls. Each is admitted with its masks; no call or argument form outside the row. The WORKER row's admission of `execveat` and `exit_group` after step 7 is T04's and W02d's | Seam note §5; the stop rule carried from A (every syscall stays in the BROKER row); MON-HE005C-LAUNCH |
| R318 | **The child path** (§3.5; seam §2): the parent's block of every signal, `clone3` into the leaf, the child path on its return-0 branch and the restore directly after (`clone_span`); the child's block, the reset of every disposition but SIGKILL's and SIGSTOP's (`RESET_SIGNALS`, 1..64 without 9 and 19), `dup3` of the channel to 3 and of the script to 4, `close_range` from 5, the unblock as the statement directly before `setresgid`, `setresgid` and `setresuid` to the signed uid, `capset` to empty sets, no_new_privs, the WORKER filter (no TSYNC), `execveat` of fd 4, and `exit_group(127)` on any failure (`child_path`, `-> !`). Raw calls only, no allocation, lock, unwind or index; generic over the H5F-5 trait, so the host tests run the same text over the recording fake | DESIGN-HE005 §3.5, H5E-3, H5E-16, H5G-3; TR-SETXID (O6) |
| R319 | **The signed configuration** (§3.1). `signed_config.rs` is the observer's file token for token, `PRODUCTION_DIR` (`/etc/planeon/capacity-broker`) aside; `load()` is exactly `load_from(PRODUCTION_DIR, core::hint::black_box(COMPILED_KEY))`; ring and getrandom by their registry lines, equal to gate-tls's. `config.rs`: format `planeon.capacity-broker-config/v1`, a closed object of 13 members (`MEMBERS`), the worker uid in 10,000..=2,147,483,647, the bracket period 140..=3,600 s, the operation deadline 1..=900 s, paths of at most 255 bytes, digests `sha256:` and 64 hex, verity algorithm 1 (SHA-256). It is read between the seal's stages; a read, signature or check refusal exits with `CONFIG_READ` 11, `CONFIG_SIGNATURE` 12 or `CONFIG_CHECK` 13, as the gate's and the observer's do, and the document is dropped before `serve` | Q-HE5C-1 (a), Q-HE5C-2 (a) (MON-HE005C-PLAN); delta C3's run, step 1 (C3-6) |
| R320 | **The BrokerConfig shape** (no gate rule): it derives `Clone`, `Debug`, `PartialEq` and `Eq`, and `Clone` copies a checked value only; its fields are private and read through its accessors; its one maker is `BrokerConfig::parse(document: &[u8]) -> Result<BrokerConfig, ConfigError>` in `config.rs`, whose body holds the type's one literal; that maker is called once, in `main.rs`, between the seal's stages (`let config = match BrokerConfig::parse(&document) {`), and the value moves into `serve` | Addendum 1 §4, the construction pin = (b): "No new rule; MODEL_DEFINED records the shape."; PR review round 1, R1-5 |
| R321 | **The broker's key file** `crates/broker/config-signer.pub`: created empty (0 bytes) and kept empty until HE-008; `COMPILED_KEY` is the observer's line byte for byte, `include_bytes!("../config-signer.pub")`; the key file joins `SIGNER_KEYS` (0 or 32 bytes) and `BROKER_EMBEDS` (R336) | D-U2-1 (a) (addendum 1 §2) |
| R322 | **The lifecycle over the seam** (`lifecycle/`, seam §3 exactly): `LeafOps`, `SpawnOps` and `Clock`, with the Linux implementations over broker-sys's safe API, gate-sys's `Dir` and std, statically dispatched (no `dyn`, C3-1). The run: step 1 the standing HOLD; step 2 the gate's qualification (a stand-in in C); W5 (open, measure, compare with `workerScriptVerityDigest`, the socketpair: a failure spawns nothing and leaves the leaf untouched); the HOLD derivation; W1 (`domain`, `populated 0`, no procs, the bounded wait for `frozen 1`, the failure-thaw only after re-reading `populated 0`); W2 (the plan with the signed uid and WORKER for `RUNNING_ARCH`, `spawn`, the mask restored); W3 (membership, Uid and Gid 0, `Groups:` empty, the label, the start ticks, the sorted descriptor table against `W3Expect` and S_IFSOCK); step 7 BIND (a stand-in in C); W4's thaw; NP-9; the worker's end or the deadline; W6. Each outcome is seam §6's `Outcome`, each failure its `Step` | DESIGN-HE005 §3.3; seam note §3, §4, §6 |
| R323 | **HOLD** (§3.4): derived from the leaf at start and before every W1, a read failure counting as HOLD (C3-5); the standing HOLD flag, read at step 1 and kept by `serve` with any kept child, cleared only by a restart; every `Held` and `CapacityHeld` outcome that wrote a freeze keeps it unreleased, and the broker never writes the leaf again while it holds | DESIGN-HE005 §3.4; seam note §6 (SM-R2-1, SM-R3-1, SM-R3-6) |
| R324 | **NP-9** (§3.6): one bracket after W4, holding `frozen 1` for at least `NP9_HOLD_MS` 70,000 ms; skipped when fewer than the hold and `NP9_RESERVE_MS` remain before the deadline; it thaws only its own freeze and never past the deadline; a failure goes to W6. In C it runs in the window before the worker's end, with no frame (C3-8). `bracketPeriodSeconds` (P) is parsed and bounded but unused in C: the one startup run takes its bracket after W4 whenever enough time remains, and the per-period bookkeeping is HE-005D's | DESIGN-HE005 §3.6, O9; R126; PR review round 1, R1-6 |
| R325 | **W6 and its bound:** entry on the deadline, a failure from step 5 on, or the worker's early end; freeze, kill through `cgroup.kill` only, then the `populated 0` wait and the WNOHANG reap together within `W6_BOUND_MS` 10,000 ms from W6's entry, never from the operation's deadline; the release; `Held` with the standing HOLD when the leaf cannot be shown empty, the reap misses the bound or the release fails. After a release the outcome follows W6's entry: a failure ends `Cleaned` and the worker's end or the deadline `Ended` (SM-R3-9's two arms), and the Binder's `Unavailable` ends `Outcome::Unavailable`, the third arm (delta C3's C3-7; seam §6's enum comment) | DESIGN-HE005 §3.3 step 13; seam note §6 (SM-R2-8 (a)); O5; PR review round 1, R1-3 |
| R326 | **The mapping choices, R10-defined:** W1's non-`domain` type maps to `W1NotEmpty`; C's NP-9 bracket runs after W4, in the window before the worker's end, with no frame; the clock's origin is the startup run's start; `POLL_MS` 100, `FREEZE_WAIT_MS` 2,000 (2 s), `NP9_RESERVE_MS` 12,000 (12 s), and 4 KiB reads (`LEAF_READ_LIMIT`, `PROC_READ_LIMIT`) | Addendum 2 §3, the mapping choices = (a) |
| R327 | **Delta C3's run.** `main` in the configured site form (R341); `serve` opens the leaf (`open_leaf`), derives HOLD (`derive_hold`), runs one startup run (`startup_run`) with C's two stand-ins, `QualifierStandIn` and `BinderStandIn`, each answering `core::hint::black_box(<Unavailable by its full path>)`, then serves A's I02 listener unchanged (every connection closed unanswered); the run's result is never returned. **What changes at runtime against HE-005A (C3-6):** the lifecycle never runs in C (step 2 answers `Unavailable`, so the run ends before step 3 and spawns nothing); C adds, between the stages and before the BROKER filter, a read-only open, `fstat` and read of the configuration directory's two files through gate-sys `openat`; and an exit with 11, 12 or 13 before stage 2, so no BROKER filter is installed and no I02 listener is bound, and a client gets a connect failure where under A its connection was accepted and closed. Both expose strictly less than A; a restart loop is HE-008's | Delta C3 revision 2 (`f7a14996…`), steps 1-4; DESIGN-HE005 §4 HE-005C, H5D-13 |
| R328 | **Seam §1's lint exceptions:** `raw.rs` joins `UNSAFE_FILES`, `FD_FILES` and `FOREIGN_ITEMS` (`{syscall}` only); `STARTUP_EXCEPTIONS` gains exactly three per-file expressions, `lifecycle/proc.rs`'s `Dir::at(&format!("/proc/{}", pid))` (PEER_DIR), `raw.rs`'s `format!("/proc/{}/fd", pid)` and, through `ROOT_CONSTANTS` (and so `FS_SCAN_EXCEPTIONS`), `lifecycle/leaf.rs`'s `LEAF_PATH`; broker-sys joins `SCANNED_CRATES` and `BROKER_LINKED_CRATES` (the linked, start-up, thread and macro scans), `CRATE_ROOTS` (`#![deny(unsafe_code)]`) and `BROKER_NO_PANIC` with the configuration's two and the lifecycle's fourteen files; `REGISTRY_LINES` gains `crates/broker`. MON-SEAM-E2: `check_role_seal`'s clause (e) blanks proc.rs's one PEER_DIR expression, matched by PEER_DIR's regex, before it reads; nothing else there and no other file is excepted | Seam note §1 (SM-R1-10, SM-R2-12); MON-SEAM-E2 |
| R329 | **MON-SEAM-E3 and its narrow reading:** G-HE5B-1 (b) reads each broker source with only its own file's path-qualified seam forms blanked (`seam_qualified_blanked`): `type ChannelEnd;` and `Self::ChannelEnd` in `ops.rs`, `S::ChannelEnd` in `run.rs`, `type ChannelEnd = broker_sys::ChannelEnd;` and `broker_sys::ChannelEnd` in `spawn.rs` (whose import U4 rewrote), the one `enum Step`'s unit variant `Bind` in `outcome.rs`, and `Step::Bind` in the lifecycle's files only, never after another `::`. The narrow reading of "elsewhere" refuses more, never less: (b) reads only `crates/broker/src` non-test, where `Step::Bind` occurs only in `run.rs` | MON-SEAM-E3; Q-U4-2 (a) |
| R330 | **broker-sys joins `POST_SEAL_CRATES`:** its code runs after the seal, under the broker's filter, so it names none of `POST_SEAL_FORBIDDEN`'s std APIs either (`check_post_seal_sources` passes with it over the worktree, light); the G-HE5C-7 list rule names the list. Counts moved: the gate's post-seal count over `LINKED_TREE` 11 → 12 (twice) and over the observer tree 16 → 18, and `check_he005c_lists` 10 → 11 | Q-U4-1 (a) (2026-10-31) |
| R331 | **G-HE5C-1..3, the span** (`check_child_span`): (1) `clone_span` and `child_path`, each from its attributes to its closing brace as LINK_TOKEN tokens, start `#[inline(never)] fn <name><` and hash to `SPAN_PINS`; (2) the raw calls are exactly `SPAN_CALLS` in order, the reset is the one call in the one `for signal in RESET_SIGNALS {`, `RESET_SIGNALS` is 1..64 without 9 and 19, the unblock directly precedes `setresgid`, clone3's result is `pid` with the child path on its return-0 branch before the restore, and `SPAN_CONSTANTS` hold their values; (3) only `raw.call(<pinned number>, [<six>])` and the one `child_path(raw, values)`, no index, slice, arithmetic, cast, macro or allocation. Scope: `raw.rs`'s code; (1) literals kept, the whole file; (2) and (3) non-test | The plan's G-HE5C-1..3; H5E-3, H5E-16, H5G-3 |
| R332 | **G-HE5C-4, the measured exec across the seam** (`check_measured_exec`): (a) clone3 and execveat each at one call site of `raw.rs`'s non-test code, in the span (call sites, not names in the numbers modules, the tests or comments); (b) the raw half: the exec's descriptor is the plan's script; (c) the agent half: W5's opened script is the one it measures and the one W2's plan takes, bound once and never rebound. Scope: code, non-test, literal contents emptied | The plan's G-HE5C-4; SM-R1-22; RAW-R1-4 |
| R333 | **G-HE5C-5, W4's thaw** (`check_w4_thaw`): (a) `w4_thaw` exactly, taking W3's pass and BIND's ticket; (b) `W3Passed` closed and made only by `w3`, and no broker source but `seams.rs`'s definitions writes a `BindTicket` or (R1-1) a `GateTicket` literal (`SEAM_TICKETS`), so step 2's ticket comes from the qualifier's answer; (c) one call, in `startup`, after W3's pass and BIND's ticket are bound and before NP-9's bracket, and `LeafWrite::Thaw` written only at its four sites (`w1_failure`, `w4_thaw`, W6's `sequence`, NP-9's `bracket` twice); and (R1-1) each of `w5`, `w1`, `w2` and `w3` called once and `after_w6` eight times, only in `startup`, and `startup` once, only in `startup_run` (`RUN_CALL_SITES`: each name counted over the broker's sources is its fn plus exactly those calls, each in its pinned enclosing fn, as the code at `48cd924f` has them), so no other fn runs a W-step before step 2 or around it. Scope: `crates/broker/src` code, non-test | The plan's G-HE5C-5; H5D-10; PR review round 1, R1-1 (Q-HE5C-R1-1 (a)); Q-U6-1 (a), the eight-call pin |
| R334 | **G-HE5C-6, the control opener** (`check_control_opener`): (a) `raw.rs`'s raw text names `cgroup.freeze` and `cgroup.kill` once each, on their pinned const lines; (b) its non-test code holds `CONTROL_FLAGS` exactly (O_WRONLY\|O_CLOEXEC\|O_NOFOLLOW with its compile-time assert), one opener in the function that maps the leaf writes to the two names and their bytes, `O_WRONLY` defined once as 1, and no `O_CREAT`, `O_TRUNC`, `O_RDWR` or `O_TMPFILE`; (c) no other `.rs` file under `crates/broker` or `crates/broker-sys`, src and tests, names either file in its raw text. The `O_TMPFILE` refusal is stricter than the plan's three flags | The plan's G-HE5C-6; H5E-2; RAW-R2-3; MON-HE5C-U4-KEEP |
| R335 | **G-HE5C-7, broker-sys in the lists and G-D1-3's form** (`check_he005c_lists`, `check_broker_sys_calls`): the memberships of R328 and R330, the three start-up exceptions exactly, and SM-R1-20 (`LEAF_PATH` is `PROBE_WORKER_LEAF`'s leaf under `/sys/fs/cgroup`); the existing scans' rows over broker-sys and the lifecycle (start-up lint, unsafe, foreign items, linked sources, socket modules and threads, the crate root); and the calls as Q-RAW-R1-3 states them: (a) `syscall` declared once and called once, as `syscall(number, first, ..., sixth)`, the trait's number; (b) one numbers module per target holding exactly its 21 pinned call numbers and two open flags; (c) outside them every `raw.call(` and `sys(` passes a pinned `SYS_` name first, and no `SYS_` name or number stands anywhere else in non-test code; (d) no other broker or broker-sys file names `syscall` or a `SYS_` name; and the closure block with broker-sys (five crates). Scope: the gate's lists; code ((a) with tests, (b) literals kept, (c) non-test, (d) src and tests) | The plan's G-HE5C-7; Q-RAW-R1-3 (MON-RAW-R1-KEEP); seam note §1 |
| R336 | **G-HE5C-8, the key and the includes:** `check_broker_includes` with `BROKER_EMBEDS` gaining `lifecycle/spawn.rs` (the two WORKER programs) and `signed_config.rs` (the key); `check_broker_bytes` admitting outside `seal.rs` only `BROKER_BYTES_ALLOWED`'s named items, once each (the two WORKER statics, `COMPILED_KEY`, `SMALL_ORDER_Y`); `check_signer_key` for the broker's key. R1-3's pin (`check_role_programs`): in the observer's and the broker's `seal.rs`, `fn program` exactly, its two statics named only at their definitions and in its arms, the one RoleSpec literal's program the arch's `program()`, and the argument-free `.program()` once per crate. Scope: code, non-test | The plan's G-HE5C-8; D-U2-1 (a); Q-HE5C-5 (a) |
| R337 | **G-HE5C-9, the markers** (C3-1). Text (`check_he005c_markers`): each marker, `broker_sys::raw::clone_span`, `child_path` and `measure_verity` (past step 2) and `lifecycle::run::w4_thaw` and `lifecycle::np9::bracket` (past step 7), is `#[inline(never)]`, defined once and called once, from its arm's file, named in no use declaration but `pub use raw::measure_verity;`; the WORKER statics are exactly their pinned lines and named only in `ChildPlan::new`'s argument, exactly the arch's arm. Binary, per built planeon-broker: `check_broker_markers` (each marker by its whole item path, a v0 generic instance read by its own path; a `ring_core_0_17_14_` symbol; a symbol in `planeon_broker::signed_config` or `::config`) and `check_broker_worker` (the WORKER program bytes exactly once), beside A's rules | Delta C3's G-HE5C-9; the plan's G-HE5C-9 |
| R338 | **G-HE5C-10, the stand-ins** (`check_he005c_seams`, C3-2): (i) `GateQualifier` and `Binder` exactly, one method each, no default body; (ii) `GateTicket`, `GateAnswer`, `BindTicket` and `BindAnswer` exactly (concrete, non-zero-sized, inhabited); (iii) the stand-ins and their `black_box` bodies exactly; (iv) their two impls the only ones naming a trait or a stand-in, and (R2-1) no impl header naming a seam ticket; (v) no `as` rename, glob or type alias of a trait, a stand-in, `Outcome` or its variants, or (R2-1) a seam ticket (`SEAM_TICKETS`); (vi) no `dyn` of either trait; (vii) `const W6_BOUND_MS: u64 = 10_000;` pinned by text. Scope: code, non-test ((i)-(iii) literals kept; (vii) w6.rs's raw text) | Delta C3's G-HE5C-10; PR review round 2, R2-1 (Q-HE5C-R2 (a)) |
| R339 | **G-HE5C-11, serve** (`check_broker_serve`): (a) `open_leaf`, `derive_hold`, `startup_run`, `status::listener`, `serve_unanswered` and `LinuxI02` named once each, in that order; (b) the body exactly `BROKER_SERVE_BODY`, and (R1-1) `lifecycle/run.rs`'s `startup_run` and `derive_hold` bodies exactly `RUN_ENTRY_BODIES`' (`STARTUP_RUN_BODY`, `DERIVE_HOLD_BODY`), token for token in the same form, and (R2-2) `startup`'s body beginning with exactly `STARTUP_BODY_PREFIX`'s tokens, from its `{` through step 2's statement; (c) the lifecycle reached only through serve (`serve_c_isolation`, module_isolation's form): the word only in lib.rs's `pub mod lifecycle;` and main.rs's pinned imports, the three entries named once in main and only by their own `fn` inside the lifecycle | Delta C3's G-HE5C-11 (C3-5); PR review round 1, R1-1 (Q-HE5C-R1-1 (a)); PR review round 2, R2-2 (Q-HE5C-R2 (a)) |
| R340 | **G-HE5C-12, the key through `black_box`** (`check_broker_load`): (a) `load` exactly, the key line exactly, `COMPILED_KEY` only there and in load, `black_box` only in load and the two stand-ins; (b) the file's tokens equal the observer's, `PRODUCTION_DIR`'s value aside | Delta C3's G-HE5C-12 (C3-4); Q-HE5C-2 (a) |
| R341 | **G-HE5C-13, the configured seal site** (`configured_site_tail` in `check_seal_order`, `BROKER_SEAL_SITE`): stage 1 exactly; then exactly `let <d> = match signed_config::load() {...}` and `let <c> = match BrokerConfig::parse(&<d>) {...}` with their three statuses; nothing else before stage 2; four distinct bindings; then exactly `drop(<d>); ExitCode::from(serve(&<stage-2 binding>, <c>))`, closing main; the before-files `config.rs` and `signed_config.rs`, the one `use gate_sys::Dir;` exception the site's own | Delta C3's G-HE5C-13 (C3-3); Q-HE5C-1 (a) |
| R342 | **LINKED-EXCEPTIONS-PROOF:** each main's one `use std::process::ExitCode;` is the only `std::process` path the linked scan removes; another `std::process` import beside it, in the gate's, the observer's and the broker's main, refuses, and a loosened allowance would pass each of those rows (the self-test shows it), so the rows test the exception's exactness | HE-005A's carried item (MON-HE005A-U5-2, R1-6); Q-HE5C-5 (a) |
| R343 | **The rows.** `HE005C_PROOF_RULES`, 23 rules and 145 rows (125 at U4; PR review round 1 added 13, round 2 seven), each refused by its rule and, with every other clause off, by its own clause, read by the build's `mutation_proof.py`: the span 12, the measured exec 8, W4's thaw 10, the opener 9, the lists 2, the start-up lint 5, unsafe 2, foreign items 2, linked sources 2, socket modules and threads 3, the calls 10, the closure 2, the includes 3, the bytes 3, R1-3's pin 5, the markers 8, the stand-ins 16, serve 11, the key 6, the configured site 8, MON-SEAM-E2 4, MON-SEAM-E3 8, LINKED-EXCEPTIONS-PROOF 6. Round 1's rows: R1-1's two planted forms, startup_run running W5, W1 and W2 in a new private fn before its call of `startup` (W4's thaw (c) and serve (b)) and step 2's `Unavailable` arm forging `GateTicket { generation: 0 }` (W4's thaw (b)), and derive_hold's body changed (serve (b)); R1-2's nine, each in the clause that already refused its form: a listed E3 form after another `::`, a second identical PEER_DIR expression in proc.rs, raw.rs's descriptor-directory path changed, a `LeafWrite::Thaw` in `startup`, an `O_RDWR` const, an expression as `sys`'s call number, a `black_box` in run.rs, a statement between the parse and stage 2, and `fn program`'s arms fully swapped. Round 2's rows: R2-1's O6c (`impl Default for GateTicket where u64: Copy` in seams.rs, used in step 2's arm) and O8b (`impl GateTicket where u64: Copy`), refused by the stand-ins' (iv), and O7b (a `GateTicket` literal through `type Ticket = crate::lifecycle::seams::GateTicket;` in step 2's arm) and O7d (a `BindTicket` literal through a type alias), by (v); R2-2's O10 (W5, the HOLD derivation, W1 and W2 moved before step 2), O11 (`after_w6` in step 2's `Unavailable` arm, two Bracket arms merged so the count stays eight) and O18 (`w6::sequence` in `startup` before step 2), by serve's (b). Self-test only: the list memberships dropped one at a time (10), the root's deny, the forms the rules pass, and the binary half (the markers and the WORKER bytes) | The build brief's U4; addenda 1-3 |
| R344 | **Count pins moved** by broker-sys and the new broker sources: `LINKED_TREE` gains broker-sys's root (+1 in its trees) and `FOREIGN_TREE` `raw.rs` (+2 in its trees); HE-005A's and HE-005B's real-tree pins: `check_broker_bytes` 8 → 24, `check_role_seal`'s clause (e) 10 → 26, `check_broker_never_unlinks` 9 → 25, `check_broker_serve` 3 → 6, `check_broker_includes` 3 → 6, `check_broker_no_panic` 9 → 27, the broker seal site's calls, `BROKER_LINKED_CRATES` with broker-sys (the closure fixtures 7 → 8 and 8 → 9) | The build brief's U4 |
| R345 | **The tests** under `crates/broker/tests/`: `broker_config.rs`, `broker_signed_config.rs`, `broker_status.rs`'s additions, `lifecycle.rs` (over the fakes: `startup_run_stops_at_gate_qualification`; with C's `Binder` stand-in and a success qualifier fake, the run reaches W3 and ends `Unavailable` through W6 with no thaw; success fakes for both seams through W1-W6 and every failure path) and `lifecycle_text.rs`; broker-sys's own tests (`child_path_signal_order` and the rest) stay in `raw.rs` | Delta C3's tests; seam note §8 |

### Obligations (HE-005C's share)

- **O1:** the WORKER programs embedded once each, in `lifecycle/spawn.rs`, named only in `ChildPlan::new`'s argument and
  installed by the child at step 7 (R336, R337); the installed filter is T04's.
- **O3:** W3 refuses any group in the frozen child's `Groups:` line (R322).
- **O4, the worker's share:** `setresgid`, `setresuid` to the signed uid, `capset` to empty sets and no_new_privs in the
  child path (R318); the broker's own row is A's and HE-008's.
- **O5:** W1-W6 as §3.3 orders them, W6's kill through `cgroup.kill` only, and HOLD as §3.4 states (R322-R325).
- **O6:** the child path makes raw async-signal-safe calls only (R318, R331).
- **O7:** the WORKER filter installed at step 7 with no TSYNC (R318); its admission of W5's `execveat` form is T04's.
- **O8:** the broker writes only `cgroup.freeze` and `cgroup.kill` (R334), never `cgroup.type` or
  `cgroup.subtree_control`, and creates no cgroup; W1 checks `domain` (R322).
- **O9:** NP-9 (R324).
- **O11:** the child's pidfd comes from `clone3`'s CLONE_PIDFD, never `pidfd_open` (R317).
- **O15:** single-threaded: the THREADS rule reads broker-sys too (R335).
- **O19:** the signed configuration (R319-R321).
- **O20, C's share:** W6 shows the leaf empty and the worker reaped (R325); TERMINAL is HE-005D's.
- **O22 and HE5's O-R10-HE005 "W3-W5 as amended", HE-005C's share:** fd 4 is the verity-checked O_RDONLY script, the one
  W5 measured (R332); `dup3` to 3 and 4 in the child, `close_range` from 5, and no `/proc` read after the exec (R318);
  the set {0..4} is checked at W3 (R322). HE-005D's share stays carried.

### Binaries

The binary statement (the plan): planeon-broker's bytes change; planeon-gate, planeon-observer, planeon-containment and
planeon-writer, with their SBOMs, stay byte-identical to the base's (`dc9cbd3e`; HE-GATE-001 changed no binary input).
The statement at the heavy slot (92f235a8, 2026-10-31; the kit's `c-tools/binstatement_c.py` over the gate log, rc 0):
planeon-gate, planeon-observer, planeon-containment and planeon-writer are byte-identical, sha256 and SBOM, to
HE-GATE-001's lines on both targets (the kit's `reference-binlines-HE005B`, which HE-GATE-001's lines equal).
planeon-broker changes: x86_64 static-pie, sha256 `eef71595a0d0595e8361ff619bcd25b05740467a56700eaf8dfafe06d26a07c5`,
SBOM `90eefb12…`; aarch64 static, sha256 `06e7547152952bf7534dd23e70dadb817a0fa36f771062fa2417949102eaf3fe`, SBOM
`64d90c5b…`; its SBOM holds 36 components, with the workspace crates broker-sys (new), gate-sys, i05-protocol,
planeon-broker and role-seal. The per-binary lines for planeon-broker, on both targets: the BROKER program exactly once
(2608 bytes on x86_64, 2488 on aarch64) and none of A's refused symbols; the WORKER program exactly once (1496 and 1376
bytes; G-HE5C-8 and G-HE5C-9); the five markers present (G-HE5C-9); none of its symbols (1144 and 1298) has a path in
HE-005B's four modules (G-HE5B-6).

### Superseded and discharged

- **HE-005A's carried "HE-005C"** (§3.1's signed configuration, the HOLD derivation, the WORKER programs embedded for W4,
  broker-sys and the lifecycle): built (R315-R345).
- **LINKED-EXCEPTIONS-PROOF and R1-3's pin** (HE-005A's carries, taken by Q-HE5C-5 (a)): R342 and R336.
- **HE-005B's carried "HE5 citation for C's resumption brief"** (MON-R10-HE005B-U1): cited in C's brief; C's share met
  (Obligations, O22).
- **The colon-form fix** on the extract's carried list: discharged earlier by HE-GATE-001 (R308-R314).

### Evidence

At build, light (`python3 -I -B` text checks, no cargo): the brief's, addenda 1-3's, the errata file's, the plan's, the
design's, delta C3's and the seam note's digests; every source-text check taking only the tree, run over the worktree by
importing `tools/gate.py` read-only, each passing; each proof row of the three tables built in memory with its anchors
found once; the privacy scan over each unit's added lines. Their counts: 109 check calls, each passing (84 single-tree
checks, the workspace check and its shape, the three seal sites, the signer keys and the HE-005C rules), with the
author's own re-run of the 84 single-tree checks passing at U4 and at U5; the proof rows of HE-005A's (116), HE-005B's
(81) and HE-005C's (125 at U5; 138 after PR review round 1's fold, at U6; 145 after round 2's, at U7) tables with 0 anchor failures; every unit's privacy scan 0 for names, the legacy term, absolute
paths and e-mails. U1's cargo results are R316's.

The heavy evidence, through the build's `heavy.zsh` (the author's run), offline, on the monitor's word (GO-HE5C-HEAVY,
2026-10-31), at 92f235a8: cargo test rc 0, 909 passed, 0 failed, 0 ignored, in 135 test binaries (167 s), among them
broker-sys's 15 and the broker's new `broker_config` 5, `broker_signed_config` 8, `broker_status` 5, `lifecycle` 16 and
`lifecycle_text` 9; both musl release builds rc 0 (x86_64 23 s, aarch64 21 s), 0 errors, every warning the vendored
ring's. `he-gate: passed`, rc 0, 0 FAILED lines (90 s), contracts 69, with the HE-005C lines (after PR review round 1's fold, at 7fcd358d on the monitor's word, GO-HE5C-HEAVY2: rc 0, 0 FAILED lines (120 s), the ten binary lines unchanged; after round 2's fold, at 09be32f6, GO-HE5C-HEAVY3: rc 0, 0 FAILED lines (91 s), the ten binary lines unchanged). The gate's self-test: 475 tests, OK (83 s), after U5-F1's count-only fix (Q-U5-1
(a)) (after the fold: 475 tests, OK (125 s); after round 2's fold: 475 tests, OK (83 s)). The mutation proof over every proof table (the author's
`mutation_proof_all.py`, one table per step through `heavy.zsh mutationall`, the lane's row logic for each table's
shape): `HE005C_PROOF_RULES`' 125 rows (111 with a one-clause refusing set, 14 with more; 138 rows after the fold: 124 and 14, 0 failures, each of the 125 earlier rows' refusing sets unchanged; 145 rows after round 2's fold: 131 and 14, 0 failures, each of the 138 earlier rows' refusing sets unchanged), `HEGATE_PROOF_RULES`' 5 (5,
0), `HE005B_PROOF_RULES`' 81 (67, 14), `HE005A_PROOF_RULES`' 116 (103, 13) and `I01B5_PROOF_RULES`' 115 (99, 16, each
stated set equal to its actual set): 442 rows, 0 failures (455 rows after the fold, 0 failures; 462 after round 2's fold, 0 failures). The zero-bill scan and `tests/verify` (13 tests) rc 0. The
binary statement as above. The sim at 414ea76f (the packet YAML's commit): the nine argv, rc 0 (292 s), `he-gate:
passed`, tracked files unchanged, planeon-broker's two digests reproduced and the ten binary lines equal to the heavy
slot's; the sim at 48cd924f (round 1's head): rc 0 (322 s), the same; the sim at 1485d42c (round 2's head): rc 0 (293 s), the same; after round 2's fold it reruns at the head that carries this record before the push. MON-HE5C-R2-CLOSE (2), the author's run at 09be32f6: round 2's 40 forms (its 3 planted variants and 37 own forms, rebuilt from its record, which reproduce its result at 1485d42c: 30 refused, 10 passing), read by all 84 single-tree checks: the unmodified tree passes, and all 40 are refused. The verify is the owner-operated
verifier's.

### Code and audit

- `crates/broker-sys/` (new; the Build-R10 session's; R315-R318).
- `crates/broker/Cargo.toml` (ring, getrandom, broker-sys) and `Cargo.lock` (planeon-broker's edges only);
  `crates/broker/config-signer.pub` (new, 0 bytes); `crates/broker/src/config.rs`, `signed_config.rs` and `lifecycle/`
  (new; R319-R327); `main.rs` (the configured site and serve's body), `status.rs` (11-13), `lib.rs`
  (`pub mod config; pub mod signed_config; pub mod lifecycle;`); the tests (R345).
- `tools/gate.py` and `tools/test_gate.py` (R328-R344); this section. No other file: gate-sys, role-seal, effect-gate's
  sources, the gate, gate-tls, i05-protocol, the observer, observer-sys, containment, writer, every contract, `ci/` and
  the vendored crates are untouched.

### Stated residuals

- **R3, the textual reading's limits** (DESIGN-HE005 §8): G-HE5C-1..13 read text, not Rust; a form they do not read stays
  code review's, beside the span's hash pins.
- **The run never runs in C** (R327): the code past each stand-in is reachable to the compiler and exercised by the fakes'
  tests, and its presence in the binary is G-HE5C-9's markers; it runs on Linux first in HE-005D and T04.
- **The host tests run on macOS:** the Linux-only paths (the `syscall` wrapper and every function calling it) are
  checked on the musl targets and traced by T04.

### Carried

- **R1, the post-exec state** (DESIGN-HE005 §8; O22): the worker's state after its exec, and **R2, the remaining seal
  copy** (effect-gate's `seal.rs`), unchanged.
- **The signed-configuration extraction successor** (Q-HE5C-2 (a)): the third copy of `signed_config.rs` stays until a
  shared crate replaces the three, carried beside R2.
- **HE-005A PR review round 1's R1-2 and round 2's R2-1:** carried, unchanged (Q-HE5C-5 (a)).
- **T04-RAW:** the plan approved by the owner, verbatim "Approve as planned (Recommended)" (plan `feeb6630…`); the harness
  built by the author; the run sheet sent to the monitor; the owner's run pending, its results recorded after the run.
- **SM-R1-15 and SM-R2-5** (seam §2), to HE-005D_PLAN's next revision: how each opaque descriptor reaches gate-sys's
  `from_fd`, and how D both waits and reaps if W6's wait moves onto the Poller. **SM-R3-4**, to HE-008: a HOLD only the
  flag shows is visible only in the `CAPACITY_HELD` refusals, carried with §3.4's unit health check.
- **HE-005D** replaces C's two stand-ins and the startup run with the I05 client and DISPATCH; its own rules then take over
  from G-HE5C-10 and the run (delta C3). On HE-005D's list beside it, from the extract's carried list: SO_PEERSEC;
  `GateObservation`'s construction confined to the kernel-reading socket file (R1-8); `Transcript::refused` tied to
  `answer()` (R1-9); the full H5G-4 vector through steps 12-14 after EDGE-V13's no-receipt TERMINAL; getrandom in the
  BROKER row (R2-3); HE5's O-R10-HE005, D's share; and **MON-HG-BROKER-CARRY**, as widened: C adds no `channel::send`,
  `.send(` or other client write path anywhere in the broker crate, and `check_broker_serve`'s pin that serve closes every
  connection unanswered stays in force.
- **HE-008:** the configuration's key (until then every document is refused), the broker's unit and its restart policy
  (C3-6), and SM-R3-4.

### Owner and monitor decisions (verbatim as relayed, 2026-10-28 to 2026-10-31)

> Monitor: **OWNER (2026-10-30), verbatim: "Hand-written raw module (Recommended)"** for Q-HE5D-UNBLOCK. It follows the visionary's recommendation, route (b) from Oct 28.
> - broker-sys's raw module is written by hand, by the owner or a session they direct. **No agent writes it**, and there is no classifier wrapper of any kind (owner rule Oct 16).
> - Agents build only the safe lifecycle, HOLD, NP-9 and the signed configuration over a seam contract, LeafOps/SpawnOps, which must be fixed first.
> - The hand-written module gets the same two independent review rounds plus the T04 check as agent code, and its author is named in the PR's carried list.

> Monitor: **OWNER (2026-10-30), verbatim: "Build-R10 session writes it (Recommended)".** You write crates/broker-sys yourself, in your main session, from the frozen seam note. No subagent writes any byte of it. **Stop rule:** if the classifier stops you, stop at once. No retry, rewording, splitting or workaround of any kind (owner rule Oct 16). Report to me and the work goes back to the owner.

> Monitor: HE-005C plan rulings (MON-HE005C-PLAN), recorded as "lane monitor (owner delegation 2026-10-22)". All five are your recommendation (a); no reviewer has disagreed on any security point.
> - Q-HE5C-1 (a): the config is read between the stages, as §3.1 says. BROKER_SEAL_SITE gains the load, in the gate's form.
> - Q-HE5C-2 (a): a third copy in the observer's form, plus a text-parity rule; the extraction successor is carried next to R2.
> - Q-HE5C-3 (a): a narrow design delta, one light independent review round on reachability only, which names the run's trigger and why LTO can't fold it.
> - Q-HE5C-4 (a): one packet, built in units.
> - Q-HE5C-5 (a): C takes LINKED-EXCEPTIONS-PROOF and R1-3's pin; R1-2 and R2-1 stay carried.

- **MON-SEAM-E1, -E2 and -E3** (2026-10-31), recorded in the errata file (`eb2b44de…`) under the frozen note `ad6d3a75…`,
  whose content is unchanged: E1, units 2-5 in parallel with T04 (sequencing only; Q-HE5C-T04-2 (a)); E2, the owner's
  "Exact one-file exception (Recommended)" for Q-SEAM-E2 (R328); E3, the owner's "Exact qualified-form exception
  (Recommended)" for Q-U3-1 (R329).
- **D-U2-1 (a)** (addendum 1 §2), verbatim: "A brief addendum adds the one empty file crates/broker/config-signer.pub to
  the allowed paths. U3 switches to the observer's include_bytes! line, and G-HE5C-8 pins it as the gate's and observer's
  keys are pinned." (R321)
- **The BrokerConfig construction pin = (b)** (addendum 1 §4), verbatim: "No new rule; MODEL_DEFINED records the shape."
  (R320)
- **The mapping choices = (a)** (addendum 2 §3), each R10-defined (R326).
- **Q-U4-1 = (a)** (addendum 3 §3): broker-sys joins `POST_SEAL_CRATES` (R330). **Q-U4-2 = (a)** (addendum 3 §4): E3's
  narrow reading stands (R329). **MON-HE5C-U4-KEEP:** the stricter `O_TMPFILE` refusal kept (R334).
- **T04-RAW:** the owner's "Approve as planned (Recommended)" for plan `feeb6630…` (Carried).
- **PR review round 1** (`pr-review-HE005C-round1.json`, `84d8cdf0…`, PASS_FOR_PUSH): Q-HE5C-R1-1 (a), R1-1 folded
  before the push (R333, R339, R343); MON-HE5C-PR1-KEEP; R1-3, R1-5 and R1-6 recorded (R325, R320, R324); R1-2's
  rows added (R343), with no rule changed; R1-4 (`Step::HoldStanding` cannot occur in production: a flag-only HOLD
  reports its originating step, both mapping to `CAPACITY_HELD`) and R1-7 (W3's cgroup comparison assumes the root
  cgroup namespace; T04 and HE-008's unit confirm) recorded with no change.
- **PR review round 2** (`pr-review-HE005C-round2.json`, `2d657ee6…`, PASS_FOR_PUSH): Q-HE5C-R2 (a), R2-1 and R2-2
  folded (R338, R339, R343); MON-HE5C-PR2-KEEP; MON-HE5C-R2-CLOSE; R2-3 (the gate's printed statement for G-HE5C-5
  (b) names both tickets), R2-4 (Q-U6-1 (a) cited beside R333, MON-HE5C-U6-KEEP below) and R2-5 (two round-1
  survivors with no isolating row, no change) recorded.

Cited by id: MON-HE005A-MERGED and MON-HE005C-LAUNCH (2026-10-28); the owner's "Keep paused (Recommended)" after the
second classifier stop (2026-10-28), superseded by the hand-written route; MON-SCRATCH-COPY and the owner's "Test it, do
not ask" (2026-10-29); MON-R10-HE005B-U1 (the HE5 carried note); GO-HE5C-SEAM, GO-SEAM-REVIEW and Q-SEAM-1..5,
MON-SEAM-FREEZE and GO-HE5C-RAW-TEXT (2026-10-30); MON-RAW-R1-KEEP, its round-1 dispositions and GO-HE5C-U1-CARGO-2;
MON-RAW-R2-KEEP, Q-HE5C-T04-1 (a) and Q-HE5C-T04-2 (a); MON-HE5C-U2-KEEP, MON-HE5C-U3-KEEP, MON-HE5C-U4-KEEP and MON-HE5C-U6-KEEP
(2026-10-31). The complete messages are recorded in the operator's `tools/w03/he005/OWNER_DECISIONS.md`.

## HE-GATE-002: the interior-self fold in HE-GATE-001's (i) and R1-5 (a) (`tools/gate.py`, `tools/test_gate.py`)

HE-GATE-002 is a small R10 gate packet, R10's next after HE-005C's merge (`980d42d6`), ruled by the monitor under the
owner's delegation (Q-R10-INTERIM (b); Q-HG2-1..4 (a)) and built as its plan revision 1 (`hegate/HE-GATE-002_PLAN.md`,
sha256 `5c8d9df1…`) states it, after a paper design review (`hegate/reviews/design-review-HG2-round1.json`, `3fbe0c89…`,
PASS_FOR_BUILD). It closes HE-GATE-001's carried HG-R1-1, carried by the owner's "Push, carry HG-R1-1 (Recommended)",
with HE-005A PR review round 1's R1-1 role_seal twin, and folds HE-GATE-001's NOTEs HG-R1-3 and HG-R1-6. It changes
only `tools/gate.py`, `tools/test_gate.py`, this section and its packet YAML: no Rust source, contract, lock, manifest,
vendored package, `ci/` or `.github/` path, and no other rule. Its rules are R346-R350.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R346 | **The fold, `use_path_self_folded`** (new, beside `gate_sys_aliases`): a use path with every `self` segment after its head removed, and one trailing `self` kept where the path ended in `self`; a path of one segment or none returned unchanged. So `("gate_sys", "self", "self")` folds to `("gate_sys", "self")`, `("gate_sys", "self", "channel", "Poller")` to the item import `("gate_sys", "channel", "Poller")`, and `("gate_sys", "inet", "self")` stays as it is. `use_paths` and `resolved_uses` are unchanged | HG-R1-1's required change ("drop every 'self' segment after the head, here and in R1-1's role_seal clause"); Q-HG2-1 (a): two clauses only; design review G2-7 (short paths) |
| R347 | **HE-GATE-001's (i) compares the folded path:** outside the two socket files, `use gate_sys::{self::{self}};`, its renamed form `{self::{self as g}}` and its deeper forms import the gate_sys crate itself and refuse. (i) stays rename-blind (it compares every path, renamed or not); (ii) and (iii) are unchanged | HG-R1-1; design review G2-3 (no rename check in (i)) |
| R348 | **R1-5 (a)'s role_seal checks compare the folded path:** the crate-itself check (raw paths) and the rename check (role_seal's aliases followed) refuse `use role_seal::{self::{self}};`, `{self::{self as r}}` and their deeper forms in every observer and broker source. The glob, after-head and stage checks are unchanged, so `use role_seal::self::seal_stage1;` stays refused by the stage check, and `use role_seal::self::RoleSpec;` stays allowed | HE-005A PR review round 1's R1-1 twin, named in MON-HG-RUSTC-PROBE |
| R349 | **The rows.** `HEGATE2_PROOF_RULES`, a new table in `HE005B_PROOF_RULES`' 8-field shape, so `HEGATE_PROOF_RULES`' HG1-HG5 and `HE005A_PROOF_RULES`' 116-row pins do not move: (i)'s HG2-1..HG2-3 (the plain, renamed and depth-3 gate_sys forms) and R1-5 (a)'s HG2-4..HG2-8 (the plain form in the broker and in the observer, renamed, depth 3, and the interior-self stage import), 8 rows, each refused by its rule and by its own clause alone and passing with its clause off. Self-tests (`HeGate2Tests`, over copies of the real sources): the fold's cases; each row's message; the valid imports passing (`use gate_sys::self::channel::Poller;` and `use gate_sys::channel::Poller;` through `check_observer_gate_sys_crate` alone, `use gate_sys::inet::{self};`, `use gate_sys::{self};` in a socket file, and `use role_seal::self::RoleSpec;`); and the fold-revert self-test: each of HG2-1..HG2-7 passes with `use_path_self_folded` patched to the identity, so the fold refuses those rows, not only the clause | Design review G2-4 (rows), G2-5 (the table, approved), G2-6 (the Poller row's wording) |
| R350 | **The records folds of HE-GATE-001's NOTEs,** stated here, its own section unchanged (Q-HG2-3 (a)). HG-R1-3: R312's stated bounds also include `check_included_code`, which refuses a path-attribute module (`#[path = …] mod gate_sys;`), and `check_socket_modules`' bound does not read an interior `self` (carried, G2-2 below). HG-R1-6: HE-GATE-001's decisions also include MON-HG-BUILD-KEEP, GO-HEGATE-HEAVY, GO-HEGATE-EVIDENCE and GO-HEGATE-SIM | MON-HG-PR-R1-KEEP: "HG-R1-3 and HG-R1-6's citations fold into the next records edit" |

### Binaries

All ten binary lines must equal HE-005C's (`980d42d6`): the packet changes only the gate's tools, this file and its packet
YAML, HE-GATE-001's file set, whose Binaries section measured all ten lines equal (design review G2-9). The statement at
the heavy slot (e07902fb, 2026-10-31): the ten `he-gate:` binary lines are byte-identical to HE-005C's, in the same order
(`cmp` equal to the kit's `hegate/hg2-tools/reference-binlines-HE005C.txt`, `d6e8f505…`, HE-005C's final sim lines),
and the sim at e07902fb reproduced them.

### Superseded and discharged

- **HE-GATE-001's HG-R1-1** (carried by the owner's "Push, carry HG-R1-1 (Recommended)"): closed by R346-R347.
- **HE-005A PR review round 1's R1-1 role_seal twin** (MON-HG-RUSTC-PROBE): closed by R348.
- **HE-GATE-001's HG-R1-3 and HG-R1-6** (MON-HG-PR-R1-KEEP): folded by R350.

### Evidence

At build, light (no cargo, no gate run, no mutation proof), on the worktree of `980d42d6`: the targeted unit tests for the
changed rules, run from `tools/` as `python3 -I -B -m unittest discover -s . -p test_gate.py -k <name>` (MON-MECH-TARGETED):
`HeGate2Tests` 6 tests, `HeGateTests` 12, `RoleSealRuleTests` 5 and `He005aObligationTests` 9, 32 tests OK; the R10
zero-bill scan, light: passed; the privacy scan over the unit's added lines: names, the legacy term, absolute paths and
e-mails all 0.

The heavy evidence, through the build's `heavy.zsh` (the kit's `hegate/hg2-tools`, the author's run), offline, on the
monitor's word (GO-HG2-HEAVY, with Q-HG2-BUILD (a)), at e07902fb: the gate's self-test, 481 tests, OK (88 s); the
mutation proof over every proof table (`mutation_proof_all.py`, one table per step), `HEGATE2_PROOF_RULES`' 8 rows (8
with a one-clause refusing set), `HE005C_PROOF_RULES`' 145 (131, 14), `HEGATE_PROOF_RULES`' 5 (5, 0),
`HE005B_PROOF_RULES`' 81 (67, 14), `HE005A_PROOF_RULES`' 116 (103, 13) and `I01B5_PROOF_RULES`' 115 (99, 16): 470 rows,
0 failures; both musl release builds rc 0 (x86_64 23 s, aarch64 21 s), 0 errors; `he-gate: passed`, rc 0, 0 FAILED
lines (96 s), contracts 69, with both folded checks' printed lines; the zero-bill scan and `tests/verify` rc 0; the
binary statement as above. The sim at e07902fb (the packet YAML's commit): the nine argv, rc 0 (294 s), `he-gate:
passed`, 135 test suites passing, tracked files unchanged, planeon-broker's two digests reproduced and the ten binary
lines equal to HE-005C's; it reruns at the head that carries this record before the PR review. The verify is the
owner-operated verifier's.

### Code and audit

- `tools/gate.py`: `use_path_self_folded` (new; R346); `observer_gate_sys_bare`'s comparison and docstring (R347);
  `stage_calls_a_uses`' crate-itself and rename comparisons and docstring (R348); the two checks' printed lines.
- `tools/test_gate.py`: `HEGATE2_FIX_B_ROWS`, `HEGATE2_STAGE_ROWS`, `HEGATE2_FOLD_ROWS`, `HEGATE2_PROOF_RULES` and
  `HeGate2Tests` (new; R349); no existing test changes.
- This section, and `task-packets/HE-GATE-002.yaml` at the repository root. No other file.

### Stated residuals

- **The textual reading's limits:** the two clauses read text, not Rust; a form they do not read stays code review's.
- **The fold's reach:** two clauses only (Q-HG2-1 (a)). `super` or `crate` in a non-start position is not normalised
  (design review G2-8); like the interior-self forms, rustc 1.99.0 rejects such paths.

### Carried

- **G2-1, to HE-GATE-003 (observer/socket-module fold), unscheduled** (Q-HG2-4 (a)): in the two socket files, which (i)
  skips, `use gate_sys::{self::{self as g}};` passes `check_observer_no_send`'s `gate_sys_aliases` (which refuses its
  folded meaning `{self as g}`), `check_socket_items`, `send_d`'s channel rename and `resolved_uses`' binding. A
  rustc-rejected form.
- **G2-2, to HE-GATE-003 (observer/socket-module fold), unscheduled** (Q-HG2-4 (a)): R312's bound `check_socket_modules`
  reads the segment right after gate_sys, so `gate_sys::self::*` and `gate_sys::self::channel::Poller` pass it. A
  rustc-rejected form.

### Owner and monitor decisions

Cited by id, all 2026-10-31, by the lane monitor under the owner's delegation of 2026-10-22: Q-R10-INTERIM (b); the
HE-GATE-002 name confirmed with Q-HG2-1 (a), Q-HG2-2 (a) and Q-HG2-3 (a), and GO-HG2-DESIGN-R1; the design review's KEEP
with Q-HG2-4 (a), G2-5 approved and GO-HG2-PLAN-R1; GO-HG2-LIGHT-UNIT. The owner's "Push, carry HG-R1-1 (Recommended)" and
MON-HG-RUSTC-PROBE (2026-10-30) carried the work here. The complete messages are recorded in the operator's
`tools/w03/hegate/OWNER_DECISIONS.md`.

## HE-GATE-003: R351, the interior-self check (`tools/gate.py`, `tools/test_gate.py`)

HE-GATE-003 is a small R10 gate packet, R10's next after HE-GATE-002's merge (`2908a12d`), ruled by the monitor under the
owner's delegation (MON-C15-R10, tier FULL) and built as its design note revision 5 (`hegate/DESIGN-HG3.md`, sha256
`6250939e…`) states it. That revision closed by script-checked claims after two paper design reviews:
`hegate/reviews/design-review-HG3-round1.json` (`d8362fbc…`) and `-round2.json` (`77e998a7…`), both CHANGES_REQUIRED
with no MAJOR, and every finding disposed of as ruled. Packet review round 1
(`hegate/reviews/pr-review-HG3-round1.json`, `3a6e48da…`, CHANGES_REQUIRED with no MAJOR) is folded as ruled
(MON-HG3-PR1-RULE).

The packet closes HE-GATE-002's carried G2-1 and G2-2 and its PR review's HG2-R1-1. It also closes four gaps found live at
main (three by the design probes, one by packet review round 1), and folds HE-GATE-002's NOTEs HG2-R1-3 and HG2-R1-5. It changes only `tools/gate.py`,
`tools/test_gate.py`, this section and its packet YAML: no Rust source, contract, lock, manifest, vendored package,
`ci/` or `.github/` path, and no other rule. Its rule is R351.

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R351 | **The interior-self check, `check_interior_self`** (new). It runs right after `check_linked_sources` and before every reader of use paths or code text. (d) and (c) read every workspace source (`workspace_sources`: every .rs outside target/ and vendor/, tests and binaries included, 247 at main); (a) and (b) read every non-test source of SCANNED_CRATES (`linked_sources`, 119), test blocks included. Four named clause functions run in this order. **(d) `source_text`:** read as bytes, no source starts with `#!` other than an inner attribute (`#!`, optional whitespace, `[`), has a frontmatter fence `---` at the start of its first non-blank line, holds a BOM, or holds a CR not followed by LF. **(a) `interior_self_uses`:** no use path (`source_uses`) holds `self` other than as its first or last segment. **(b) `interior_self_text`:** read with comments removed, literal contents emptied and the whitespace around `::` removed, no source names `::self` followed by a word boundary. **(c) `ascii_code`:** read with comments removed and literal contents emptied, every workspace source is ASCII. Each message names its clause: "(interior-self check, R351 (x))". | G2-1, G2-2 (HE-GATE-002 design review) and HG2-R1-1 (its PR review): the readers of use paths take the segment after a crate name, and ROLE_SEAL_STAGE_PATH and SOCKET_TEXT read text, so an interior `self` hid from them. Four gaps were found live at main (F2b, F4 and F5 by probe, F6 by the in-process measurement after packet review round 1): **F2b**, `use gate_sys::self::*;` and `use gate_sys::{self::*};`, which rustc 1.99.0 compiles as the glob of gate_sys; **F4**, a U+200E or U+200F inside a path, which rustc reads as whitespace and Python's `\s` does not; **F5**, a leading shebang line holding `"`, `/*` or `r#"`, which rustc strips and `rust_code` lexes as a literal or comment start, hiding the code before the matching delimiter; **F6**, F5's shape in a broker integration test, which `check_broker_sys_calls` (d) reads and R351's first head did not. (d) runs first because (a)-(c) read `rust_code`, which reads a source as rustc does only when (d) holds. Refusing the class once, before every reader, leaves every reader and its rows unchanged (Q-HG3-1 (a), Q-HG3-8 (a), Q-HG3-9 (a)). |

**R351 deliberately refuses some valid Rust:**
- the glob after `self` (`a::self::*`, `a::{self::*}`);
- `::self` inside macro token input, such as `stringify!(gate_sys::self::x)`;
- non-ASCII identifiers and any other non-ASCII code outside comments and literals;
- a BOM anywhere (inside a comment or literal included), a bare CR (including one inside a line comment), a leading
  shebang that is not an inner attribute (including `#!`, a comment, then `[`, which rustc reads as an inner attribute),
  and a `---` at the start of the first non-blank line;
- possibly `pub(in crate::inner::self)` (not probed).

At `2908a12d`, SCANNED_CRATES' 119 sources hold none of these. By the packet's script checks (`scan_self.py`,
`nonascii.py`, `textcheck.py`), there are 0 interior-self use paths, 0 `::self` text hits, 0 non-ASCII code characters
(all 249 sit in comments and literals), and 0 leading shebangs, `#![` lines, `---` fences, BOMs or bare CRs. Over all
247 workspace sources (measured after packet review round 1, `F6_SUMMARY.md`): 0 non-ASCII code characters and 0 leading shebangs, `---`
fences, BOMs or bare CRs.

### The rows

`HEGATE3_PROOF_RULES` is a new table in the 8-field shape. Its rows have four fields: label, named clause, refusing
set, plantings. The named clause is the first of the set in run order, so its message is the rule's. The 30 rows are
HG3-X1..X13, X15, X21..X26 and X31..X40.
- **Single-clause rows:** (a) X1, X2, X6, X11; (b) X7-X10, X15; (c) X21-X24, X26; (d) X31-X33, X35-X40.
- **Two-clause rows:** X3, X4, X5, X12, X13 carry {(a), (b)}; X25 carries {(b), (c)}; X34 carries {(d), (c)}.

Each row is refused with its named clause's message, by each clause of its set alone, and with any one clause of a
two-clause set off. It passes only with its whole set off.

`HeGate3Tests`:
- the real sources pass (every workspace source);
- the accepted forms pass: last-position and start-position `self`, `Self`, `self_named` identifiers, comments and
  literals holding `::self` or non-ASCII text, `use gate_sys::{self as g};`, and the inner attributes `#![…]` and
  `#! [ … ]` on line 1;
- each live form (X3, X11, X21-X23, X31, X32, X37) passes the reader it hid from (`check_socket_modules`,
  `check_role_seal_stage_calls` or `check_broker_sys_calls`), and R351 refuses it.

`HEGATE_PROOF_RULES`' 5 rows, `HE005A_PROOF_RULES`' 116 rows and `HEGATE2_PROOF_RULES`' labels do not move.

### The gaps closed

All four were latent at `2908a12d` (the script checks above: F2b over the 119 linked sources, F4-F6 over the 247
workspace sources). The owner
was told the same day each was found.
- **F2b:** `use gate_sys::self::*;` and its brace form compiled and passed `check_socket_modules` in every linked
  non-socket source, from HE-003D until this packet. In the observer's two socket files, `send_d_use_paths`' glob clause
  refused them. The other three SOCKET_FILES may glob gate_sys anyway.
- **F4:** a U+200E or U+200F inside a path hid `gate_sys::channel` from SOCKET_TEXT and `role_seal::seal_stage1` from
  ROLE_SEAL_STAGE_PATH; rustc 1.99.0 compiles those paths.
- **F5:** a leading shebang line hid the code before a matching delimiter from every reader of `rust_code`, in crate
  roots and module files alike; rustc 1.99.0 compiles both.
- **F6** (packet review round 1, HG3-R1-1): F5's shape in a broker integration test, which is a crate root, hid a SYS_
  name from `check_broker_sys_calls` (d), which reads every .rs under crates/broker and crates/broker-sys. Measured
  in-process (`F6_SUMMARY.md`); rustc's side is P1d's crate-root result.

### Correction note (HE-GATE-002's section, which stays unchanged)

- **G2-2's carry** labelled `gate_sys::self::*` "a rustc-rejected form". The probe shows rustc 1.99.0 compiles it (F2b),
  so the label was wrong.
- **HE-GATE-002's second stated residual** (HG2-R1-3, folded). HE-GATE-002's text is: "`super` or `crate` in a
  non-start position is not normalised (design review G2-8); like the interior-self forms, rustc 1.99.0 rejects such
  paths." It now reads: "`super` or `crate` after a non-keyword segment is not normalised (design review G2-8);
  rustc 1.99.0 is expected to reject such paths (not probed)." There are three changes: "in a non-start position"
  becomes "after a non-keyword segment"; the premise "like the interior-self forms" is dropped; and "rejects" becomes
  "is expected to reject (not probed)". R351 refuses `super` and `crate` in no interior position.
- **R312's stated bound:** `check_socket_modules`' interior-self limit, carried as G2-2, is closed by R351.

### Binaries

All ten binary lines must equal HE-GATE-002's (`2908a12d`), which equal HE-005C's: the packet changes only the gate's
tools, this file and its packet YAML. At the re-heavy gate run (2026-11-15), the ten `he-gate:` binary lines
are byte-identical to HE-GATE-002's, in the same order. They are `cmp` equal to the kit's
`hegate/hg3-tools/reference-binlines-HE005C.txt` (`d6e8f505…`), HE-005C's lines, which HE-GATE-002's record measured
equal to its own. They come from the first heavy run's builds; every later change is to the gate's tools and this
file only.

### Superseded and discharged

- **HE-GATE-002's G2-1 and G2-2** (Q-HG2-4 (a), carried to this packet): closed by R351 (a) and (b).
- **HE-GATE-002 PR review round 1's HG2-R1-1** (the owner's "Push, carry HG2-R1-1 (Recommended)"): closed by R351 (b).
- **HE-GATE-002's NOTEs HG2-R1-3 and HG2-R1-5:** folded here. HG2-R1-3 is the correction note above. For HG2-R1-5,
  HE-GATE-002's decisions also include Q-HG2-SIM2 (a), GO-HG2-SIM2 and GO-HG2-PR-R1.

### Evidence

At build, light, on the worktree of `2908a12d` (MON-HG3-REV5-OK; again after packet review round 1's folds). Light
means no cargo, no gate run, no test run and no mutation proof; every test run is heavy here, by MON-C15-R10.
- `gate.py` and `test_gate.py` parse.
- `check_interior_self`, run in-process from a scratch copy of the changed `gate.py` over git-archive copies of main's
  tree, passes main's 247 workspace sources. It refuses each live-gap variant by its clause: F2b by (a), F4 by (c), and
  F5 and F6 by (d).
- The R10 zero-bill scan, light, passed.
- The privacy scan over the packet's final 451 added lines: names, the legacy term, absolute paths and e-mails all 0.
  Closed tokens: 0.
- This file at `2908a12d` is a byte-identical prefix of this file; the packet deletes no line.

The heavy evidence comes from the kit's `heavy.zsh` (`hegate/hg3-tools`, the author's run), offline. Each step ran
separately under C17 (`lockf` on the lane-guard heavy lock), inside holdwatch2, after the per-start gate.

**The first run** (MON-HG3-UHEAVY-GO), on `gate.py` `099a1766…` and `test_gate.py` `dacd22b2…`:
- the targeted tests, 22 OK;
- the self-test, 485 OK;
- the mutation proof over every proof table, 496 rows, 0 failures: `HEGATE3_PROOF_RULES` 26 (19, 7); `HEGATE2` 8 (8, 0);
  `HEGATE` 5 (5, 0); `HE005A` 116 (103, 13); `HE005B` 81 (67, 14); `HE005C` 145 (131, 14); `I01B5` 115 (99, 16);
- both musl release builds rc 0 (x86_64 24 s, aarch64 21 s), 0 errors;
- the gate run `he-gate: passed`, 0 FAILED lines;
- the zero-bill scan passed; `tests/verify` 13 OK;
- the sim at the first head `779d84b6`: rc 0, `he-gate: passed`, 135 test suites passing, tracked files unchanged,
  the ten binary lines equal.

**The re-heavy after packet review round 1's folds** (MON-HG3-PR1-RULE), on `gate.py` `49128412…` and `test_gate.py`
`8a0400e7…`:
- the targeted tests (`HeGate3Tests`, `HeGate2Tests`, `HeGateTests`), 22 OK (41 s);
- the self-test, 485 OK (122 s);
- the mutation proof of `HEGATE3_PROOF_RULES`: 30 rows (23 with a one-clause refusing set, 7 larger), 0 failures
  (36 s). The other six tables' rules and rows are unchanged since the first run.
- the gate run: `he-gate: passed`, rc 0, 0 FAILED lines (128 s), contracts 69, with R351's printed line (247 workspace
  sources, 119 linked). The binary statement is as above.

The sim at the packet YAML's final commit and the verify by the owner-operated verifier follow.

### Code and audit

- `tools/gate.py`: `INTERIOR_SELF_RULE`, `INTERIOR_SELF_TEXT`, `SOURCE_SHEBANG`, `SOURCE_BARE_CR`, `SOURCE_FENCE`, `source_text`,
  `interior_self_uses`, `interior_self_text`, `ascii_code` and `check_interior_self` (new; R351); `main`'s printed
  line.
- `tools/test_gate.py`: `HEGATE3_FUNCTIONS`, `HEGATE3_HEAD`, `_EG_TYPES`, `_EG_LIB`, `_BTEST`, `_CMAIN`,
  `HEGATE3_TREE`, `HEGATE3_SHEBANG`, `hegate3_tree`, `HEGATE3_ROWS`, `HEGATE3_LIVE`, `HEGATE3_ACCEPTED`,
  `HEGATE3_PROOF_RULES` and `HeGate3Tests` (new). No existing test changes.
- This section, and `task-packets/HE-GATE-003.yaml` at the repository root. No other file.

### Stated residuals

- **The textual reading's limits:** (a) reads `use_paths`' tokens and (b) reads text, not Rust. A dependency macro that
  takes token input could emit a use tree or path that neither clause reads (design review G3-13).
- **`super` and `crate` in interior positions** (Q-HG3-5 (a)): not refused. The reviewer's reading, not probed, is that
  rustc's rules for them have no last-position exception.
- **`pub(in …::self)`:** possibly valid, and refused by (b).
- **Files outside `workspace_sources`:** target/ and vendor/ are not read; vendor/ is pinned byte for byte by
  `check_vendor`.

### Owner and monitor decisions

Cited by id, all 2026-11-15, by the lane monitor under the owner's delegation of 2026-10-22, with the owner's "apply A,
B and D" (C14-C16):
- MON-C15-R10;
- MON-HG3-RULE (Q-HG3-1..5 (a), the P1 GO);
- MON-HG3-LIVE (Q-HG3-6/7 (a); the owner told at once);
- MON-HG3-R1-RULE (Q-HG3-8 (a), the review r1 dispositions, the G3-4 GO);
- MON-PACE-HOLD and MON-PACE-RESUME (C17);
- MON-HG3-R2-RULE (Q-HG3-9/10 (a), the G3R2-2 GO);
- MON-HG3-REV5-OK (rev 5 accepted, the `---` refusal kept, GO for the light unit);
- MON-HG3-UHEAVY-GO (the heavy run, the commits, the sim and the packet review);
- MON-HG3-PR1-RULE (Q-HG3-11/12 (a), the F6 GO, the packet review round 1 folds).

The complete messages are recorded in the operator's HE-GATE decisions record (`hegate/OWNER_DECISIONS.md`).

## HE-003A4: several cases under one run nonce, I05 v5 (effect-gate, the gate program)

The gate moves from I05 v4 to I05 v5 (`contracts/i05-v5/`, MET-035). Before, a run nonce was one case; now it holds one
or more, and each binds once, all in one generation. A process restart compares its journal with the signed
configuration before it writes a record or the failure marker (R356). The wire is unchanged: v3's frames, schema and
outcome table, v4's observation. The READMEs of v3, v4 and v5 decide; the v5 model
(`scripts/i05_gate_channel_v5.py`, pinned in `contracts/PROVENANCE.md`) was read as specification only.

### Points taken from the v5 model

| # | Point |
|---|---|
| K8 | The order of steps 1 to 4 (README section 2) has the kernel table before `runs`. The production `Config` has no kernel table (R91), so there `kernel` is an unknown field; the test side reads the table first, as the model does |
| K9 | `convert_v4_config` gives each nonce one case and changes nothing else; a v3 configuration goes through `convert_v3_config` first. Its one refusal text is R10-defined: a configuration without `runs`, a run that is no object, one without `caseId`, `requestDigest` or `manifests`, or a `caseId` that is no text gets it, and not v4's own text. Test support only |

### R10-defined behaviour

| # | Behaviour | Why |
|---|---|---|
| R352 | **Configuration.** `Run` holds `binding_digest`, `server_certificate_digest` and `cases` (caseId to `Case { request_digest, manifests }`). The refusals are README section 2's, text for text and in its order. `runs` that is absent or no object answers right after the static worker list. Then come, R10-defined, an unknown field and any other field of a wrong type; then steps 5 to 9. A nonce or a caseId that is not text (a lone surrogate), or a member of a `priorBindings` list that is no text, is refused with a text of ours | The contract orders its own faults only; the unknown-field check stays where R91 has it, except that step 4 is before it |
| R353 | **The bound case** is kept as the nonce and the case's sorted manifest digests, the list that its BIND record holds; the record does not name the case. Inside one nonce no two cases share a digest, and only a nonce's single case may have none, so the list names exactly one case | Memory and journal hold the same key, so a restart needs no other source |
| R354 | **BIND** follows README section 3, steps 1 to 10. MANIFEST_REUSED looks at every case of the nonce; the record, `caseManifestSetDigest` and ARM at the bound case only. The end of a run's time is a set of nonces: a nonce enters it when its EXPIRED record is durable, not before | Section 4: the rule follows from the journal alone, not from a clock |
| R355 | **A restart, in memory or of the process, knows what the journal says and nothing more.** The bound execution, its expiry, the used executionIds, the bound cases, the expired nonces, the actions and the state are recomputed from it. The state counts every action of the generation, each known by its BIND and its number; the action list shows those since the last BIND. The last record of an action decides, a DENIED too. A SEALED alone makes it terminal and sealed | README sections 5.4 to 5.6 |
| R356 | **The comparison** (README section 5.2) stands in `Gate::reopened`, which every process restart passes, `PolicyGate::open`'s included, before a record or the failure marker is written. The stores are open by then: for a generation that the index does not name, their opening has written its document file, if that was not there, and its index entry, and both stay after the refusal. So that generation is the newest from then on, and an earlier one does not start again (R28 of HE-002C). For a generation that the index names, a refused start changes no file. It answers `GateError::JournalMisfit`, text `gate::JOURNAL_MISFIT`. A journal with a torn record is not compared. The restart in memory does not compare: its entries are ones that this gate wrote, that `reopened` compared, or torn. `status::gate_open` gives this error the exit status 27 and every other error of `open` its 23; `STAGES` gains 27 | The number alone says that a record did not fit (section 5.1). A first start has an empty journal, so `create` has nothing to compare |
| R357 | **The closed forms.** `frame::decode_record` checks every value of README section 6: the ranges, the state that belongs to each reason, the details that belong to each classification, and the rising list of MAINT_ENDED. What differs is no record and counts as torn, in this generation and in an earlier one. The gate writes no such value itself: the frames' schema and the upstream checks bound what it records | Section 5.3. Before, the decoder checked the shape and the names, not the ranges |
| R358 | **The signed file** is `planeon.effect-gate-config/v4`; the signing domain changes with it, and v3 is refused. This v4 counts the signed file's formats and holds I05 v5's form of `runs`; the "v4 file" that README section 2 refuses is one in I05 v4's form. Two refusals join `GateConfig::parse` (status 13): an identity in the signed profile with an empty part or a `/` in one, and one `bindingDigest` for two nonces. The limit of 32 manifests stays and counts all cases together. `lifetimes` stays keyed by the nonce: one end for all its cases | README section 2, "The gate program". Nothing is deployed, and the signer key is empty until HE-008 |
| R359 | **Gate rules** (`tools/gate.py`). `CONTRACTS` 69 -> 71 (v5's README and vectors). The rule that keeps the fake kernel out of production code (R96) names both converters | R96 |

### Superseded

- M24: EXECUTION_REPLAY over this generation's nonces is now over its pairs of nonce and case (R354). The other steps
  and their order stay.
- M30: the replay restart that kept the bound execution, its expiry and the used IDs from memory (R355); the actions
  "since the last BIND" as what the state counts.
- Q-HE2C-3 (a), the one stated difference between a replay restart and a process restart: it ends. After an EXPIRED
  write that failed, both restarts know no expiry, and a later EXPIRE writes the record. `stores_restart.rs` now asks for
  equal journals in every case. The order that the decision kept stays: `expired` is set before the EXPIRED write. The
  decision is the owner's; see "Owner and monitor decisions" below.
- R83's format, version 3 since R91: version 4 (R358). R71's table of statuses gains 27 (R356).
- The unit tests' records in `frame.rs` that held a free text, a number out of its range or a state that does not
  belong to its kind or reason: they hold allowed values now, the pinned frames with new digests.

### Tests

- `replay_i05_v5.rs` (new): V01-V60 and OB01-OB18 on both frame paths; V01-V60 again on file stores, where GATE_RESTART
  is a process restart; C01-C63; M01-M09; the 201 starts on real files, each torn entry written in two ways, with the 23
  end states; a refused start of a generation that the index names leaves both folders byte for byte;
  `PolicyGate::open` refuses the same way, status 27. For a generation that the index does not name, the document file
  and the index entry are new after the refusal, and no record and no marker is.
- The tests of v3 and v4 keep their vectors and expected answers: only the lines that build a configuration gain
  `convert_v4_config`. Three exceptions: `stores_restart.rs` (Q-HE2C-3 (a) ends, README sections 4 and 5.6); the
  fixtures of `gate_config.rs` and `gate_config_v2.rs`, where run-two gets its own binding digest (README section 2);
  and `test_gate.py`'s count of registered contract files, 69 to 71.
- Three more earlier expectations follow R352 to R359: `frame.rs`'s unit tests took records with free texts, with numbers
  out of range (action numbers 0 and 65535, httpStatus -1), and with states that do not belong to their kind or reason
  (INVALIDATED for RESPONSE_OUT_OF_BOUNDS, INSPECTING for RECONCILIATION_REQUIRED, DRAINED with DRAINING, RESTARTED
  with ACTIVE). README section 6 counts all three sorts as torn, so the values are allowed ones now, and 257 is refused;
  `gate_status.rs`'s list of statuses gains 27; the format's name in `gate_config_v2.rs` and `signed_config.rs` is v4.
- `gate_config.rs`, `gate_config_v2.rs`, `gate_status.rs`, `signed_config.rs` and `test_gate.py`: rows for R356, R358 and
  R359.
- An author outside the packet wrote tests from the contract's text and a list of public names, without the code: the
  seven files `outside_i05_v5_*.rs`, 52 tests, and their helper `outside_support`. In their first run 47 passed. Five
  stopped in the helper that builds the signed file, because the list of names left out two facts of the file's form
  (`chain` is a list; `gate` keeps `brokerChallenge`). The author got these facts and corrected the helper; no
  expectation changed, and all 52 pass.

### Evidence

On 30 December 2026, offline, on a Mac, on the working tree of this packet before its commit:
- effect-gate, gate-tls and gate: 354 tests of the packet and its base; the outside author's 52; the other crates' 566;
  0 failed.
- After the first round of the packet's review, with its repairs in texts and one new test: the three crates again, 407
  passed (355 and the author's 52), 0 failed. After the second round, a new reader's, with texts and two more rows in one
  test: the same 407, and `gate.py`'s self-test, 485 tests, OK.
- The two release builds, then `gate.py`: `he-gate: passed`, 153 s together. Self-test 485 tests, OK; contracts 71; 256
  workspace sources.
- `planeon-gate` is new: x86_64 e8b1b0d2691b2d66fc56c75e39ff43388187dc0faa82daf3db5ccef2d7aee1d0, aarch64
  e1f84abf7eb626a4c0a7e0e8718d0dd0d8058a26a05cbdd2bfb6bd0e41fb7b03. The other four binaries of each target are
  byte-identical to the base's.
- One run before that ended red by a wrong set-up: `gate.py` was started without the two builds whose files it reads.
- Not run: anything on Linux, with a real server or on a cluster.

### Stated residuals

- README section 9: the gate binds the next case while an object of the last one is left, and then nothing can delete it.
  The server prevents that, not the gate.
- An end of time that nobody recorded does not refuse a BIND. It succeeds and expires before the next frame (section 4).
- One fault ends the next start with 27 and not with HELD: a BIND's last byte is on the disk, but its sync and its
  revocation both fail (the window of Q-HE2C-1). The gate is HELD and still holds the case before. If that case's
  EXPIRED is recorded then, the disk shows a whole BIND and an EXPIRED of another execution. Nobody can bind or write
  in that generation either way.
- The closed forms (R357) also hold for records of an earlier generation: a BIND with an identity that has an empty part
  is torn there and blocks nothing. Nothing is deployed, so no such journal exists; one that did would need
  `priorBindings` (README section 5.1).
- The file store and the signed file at a real gate, and the end of a run seen before the next frame, are for the live
  test on Linux (section 10).
- The two waits of section 7 and the short object of section 8 bind the server and the campaign's client; nothing here
  changes for them.

### Owner and monitor decisions

- The owner's answers of 24 and 26 December 2026 on the two waits stand in the contract (section 7).
- ORC-R10-GATE-CASE-RULED (30 December 2026): the build word for this packet and its place, first of four.
- **Open when this was written: the end of Q-HE2C-3 (a).** The owner accepted the difference of one record on 13 October
  2026. I05 v5's README (sections 4 and 5.6) leaves no room for it, but the question to the owner for the merge of v5
  (harness-onion's PR 311) did not name the exception. So its end is the owner's to confirm, in the question for
  publishing this packet.
