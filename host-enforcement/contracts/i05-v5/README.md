# I05 broker-gate channel v5: several cases under one run nonce

Status: **PUBLISHED as data** with MET-035; `status.json` governs and has the date. DATA_CHECK_ONLY: no gate was
started, no socket was opened, and nothing here is enforced. Edge record v15
(`architecture/artifact-edges/operator-harness-engineering-v15.json`) registers this README and `vectors.json` for the
operator repository's HE-003A4.

v5 stands beside I05 v3, its supplement and v4, which stay byte for byte. It changes one rule: a run nonce no longer
binds once, but **once for each of its cases.** The wire does not change: v3's schema, version string
(`planeon.internal.effect-gate-frame/v3`), outcome mapping and list of reasons stay in force, and BIND_EXECUTION names
the case already. What this text does not name is as in v3 and v4.

| File | What it is |
|---|---|
| `vectors.json` | the vectors; it tells its own form |
| `status.json` | the states, and the digests of the published files that v5 builds on |
| `coverage.json` | the alternatives that no vector reaches, each with the test that does |
| `scripts/i05_gate_channel_v5.py` | the model, with the converter for v3's and v4's configurations |
| `scripts/validate_i05_gate_channel_v5.py`, `tests/test_i05_gate_channel_v5.py` | the checker and its test |

## 1. The change
- **An executionId binds once, ever. A pair of run nonce and case binds once, ever.** All cases of a nonce bind in one
  generation: a later generation refuses the nonce whole.
- The base contract counts this way already: the broker consumes "(run binding, caseId, requestDigest)", and one binding
  document lists the resource sets of all cases.
- **Four published sentences that v5 reads anew.** The first two stand in
  `docs/alpha-2/BROKER_HANDOFF_READINESS.md`, the other two in v3's README, "Durable journal and failure marker".

| The sentence | How v5 reads it |
|---|---|
| "consumed nonces/cases never reopen" | A pair that was bound never opens again, and neither does a nonce that an earlier generation had bound. A case that was never bound is not consumed; it can still bind in the generation of its nonce |
| "Empty resources require all ten sets empty" | v5 is stricter. A nonce with several cases has a manifest in each of them, so a run without any manifest can only have one case |
| EXPIRED is durable before "any later decision for that execution" | Now also before every later BIND of its nonce |
| A restart asks whether "every action is sealed and terminal and none is ambiguous", and takes the qualifier "from the TERMINAL and SEALED records" | Every action means all actions of the generation, not only those since the last BIND. And the last record of an action decides, a DENIED too (section 5.4) |

**A case with an empty set of manifests cannot stand beside others under one nonce.** If the binding document has such a
case in a run with several cases, that case does not stand in the gate's configuration and is not bound at the gate.

## 2. The gate's configuration
`runs` is an object with one member for each run nonce. Everything else in the configuration has v4's form.

| Member | Holds |
|---|---|
| `runs.<nonce>` | exactly `bindingDigest`, `serverCertificateDigest`, `cases` |
| `runs.<nonce>.cases` | an object with one member for each case, at least one; the member's name is the caseId |
| `runs.<nonce>.cases.<caseId>` | exactly `requestDigest` and `manifests`, a list of manifest digests |

There is one end time for each nonce, and it does not stand here: the gate program's signed file has it beside the
configuration. A member for it below `runs` is unknown, so it is refused. The model knows no time; it gets the end as an
event.

**The refusals, in the order in which the gate looks.** Each step looks at the whole configuration before the next one
begins. The nonces come in the order of their bytes, and so do the cases inside a nonce. The first fault in this order
gives the text.

| Step | Fault | Text |
|---|---|---|
| 1 | a static worker list | `v4 observes the kernel; a static observedWorkers list is refused (convert_v3_config)` |
| 2 | the kernel table is not closed | `a closed kernel process table` |
| 3 | a process in it is not closed; in the order of the list | `a closed kernel process` |
| 4 | `runs` is absent or no object | `configuration field runs is not an object` |
| 5 | one of the five rows of the next table: from top to bottom for one nonce, then for the next | the row's text |
| 6 | a manifest of a case is not in the signed profile | `a run manifest is not in the signed profile` |
| 7 | (7a) a manifest digest stands in cases of two nonces; or (7b) it stands twice in one case | `a manifest digest resolves to more than one run` |
| 8 | two manifests of cases have one identity, in one case or in two | `a manifest identity resolves to more than one manifest` |
| 9 | the priorBindings record is incomplete or absent | `an incomplete priorBindings record` |

| Step 5: the configuration is refused if | Text |
|---|---|
| a run has a missing or unknown member, or no case; so a v4 file is refused, never guessed | `a run is not a closed v5 run` |
| a case has a missing or unknown member | `a case is not a closed v5 case` |
| two cases of one nonce have the same request digest | `a request digest belongs to more than one case` |
| a nonce with several cases has a case without a manifest | `a run with several cases has a case without a manifest` |
| a manifest digest stands in two cases of one nonce | `a manifest digest belongs to more than one case` |

- **New in v5** are the texts of steps 4 and 5. The other steps have the texts and the order of v3's and v4's models.
- **A member of a wrong type counts as not closed.** The run's text: a run that is no object, `cases` that is no object,
  `bindingDigest` or `serverCertificateDigest` that is no text. The case's text: a case that is no object,
  `requestDigest` that is no text, `manifests` that is no list of texts.
- `runs` itself that is no object gets the gate program's text of today, the one of step 4. An absent `runs` is no
  object either. The gate program refuses such a file while it reads it, before every other rule.
- **An absent `priorBindings` is an incomplete one.** v3's and v4's models end there in a program error.
- **Step 8 looks only at manifests that stand in a case.** An identity that stands twice in the signed profile is not
  refused if no more than one of its manifests stands in a case.
- **Not refused here,** as in v3 and v4:
    - a requestDigest, a bindingDigest or a serverCertificateDigest that is a text but no digest; an unknown caseId; a
      member of `runs` whose name is no nonce. They match no request, so their case is never bound. Their manifests
      still count in the steps above.
    - an identity of another form than section 6 has, for example with an empty name; and a name in the signed profile
      that is no digest. A BIND record with one of them counts as torn at the next start.
    - two nonces with one binding digest. A correct signed file never has them.
- **The gate program** checks the names in the signed profile and the certificate's digest already. The refusals of an
  identity with an empty part or a `/` in it, and of one binding digest for two nonces, come with its packet for v5.
- A nonce with one case may have an empty one. I05 sets no limit for the number of manifests.
- The request digest is compared inside one nonce only. A correct request names its nonce and its case, so two equal
  digests in one nonce are a mistake in the file.
- **The converter** brings an older configuration into this form: `convert_v4_config` gives each nonce of a v4
  configuration one case with the run's caseId, request digest and list of manifests. Nothing else changes. It sorts,
  drops and repairs nothing, so what v4 refuses is refused with the same text. A v3 configuration goes through v4's
  `convert_v3_config` first.

## 3. BIND_EXECUTION, in this order
The first step that applies gives the answer. The letters name the alternatives of a step; all of one step give the same
answer.

| Step | Answer | When |
|---|---|---|
| 1 to 3 | | peer, state and open actions, as in v3 |
| 4 | EXECUTION_REPLAY | (4a) the executionId was used; (4b) this pair of nonce and case was bound; or (4c) an earlier generation had bound the nonce |
| 5 | | the generation, as in v3 |
| 6 | UNKNOWN_BINDING | (6a) the nonce is unknown. For a known nonce: (6b) another binding digest; (6c) a case that the nonce does not list; (6d) for a case that it lists, a request digest that is not this case's, be it another case's or nobody's; or (6e) EXPIRED is recorded for one of the nonce's cases |
| 7 | | the certificate, as in v3 |
| 8 | MANIFEST_REUSED | an earlier generation had bound a manifest of the nonce: (8a) a digest or (8b) an identity of this case; (8c) a digest or (8d) an identity of another case of the nonce |
| 9 | | the worker's observation, as in v4 |
| 10 | | the BIND record, with the manifests of the bound case only |

- **"Had bound" means** a BIND record in an earlier generation's journal, or an entry in the configuration's
  `priorBindings`. A nonce that was only signed for an earlier generation is in neither.
- **Step 8 looks at the whole nonce,** because a run that cannot be finished should not begin. Manifests that this
  generation has bound do not count.
- **Step 10: the BIND record holds the digests and the identities of the bound case, and nothing of the nonce's other
  cases.** It does not name the case; its manifests do. Each list is sorted on its own, so place n of one says nothing
  about place n of the other. `caseManifestSetDigest` in the OK answer is taken over the same list of digests. This
  changes v3's record table, which says "the run's manifest digests and identities". For a nonce with one case both are
  the same bytes.
- After a BIND only that case's manifests can be armed. Actions count from 1 again, and a DELETE takes only UIDs that
  this case created. A refused BIND uses up nothing.

## 4. The end of a run's time
The end time belongs to the nonce. **Once EXPIRED is recorded for one case, every further case of the nonce gets
UNKNOWN_BINDING.** The rule follows from the journal alone, not from a clock.
- If the end passes before the nonce's first BIND, or while another nonce is bound, nobody has recorded it. Then the
  BIND succeeds and expires before the next frame, so nothing can be armed.
- Between two cases the gate notices the end too, because the last case stays bound.
- A refused BIND leaves no record, and the server does not learn the reason.

## 5. A start on a journal that is already there
It is a restart, as in v3: the gate is never ACTIVE again in that generation, its channel is closed, and the journal
gets one RESTARTED record.

### 5.1 Which start, and in which order
- **What a first start is.** All of these hold: this start made the journal file and the index entry, the journal is
  empty, and there is no failure marker. **Everything else is a restart,** also an indexed generation whose own journal
  is missing, and a journal that the index does not name.
- **The model's start on a journal is always a restart, also on an empty one.** Then it is HELD and writes one RESTARTED
  record. What tells the two apart is the file store's to know, not the model's.
- **The order:** the configuration; then the index and the files; then the comparison of the records (5.2). The first
  fault ends the start. The gate program ends with its status 13, 22 or 27, in this order; 27 is a status of its own, so
  the number alone says that a record did not fit.
- **The index and the files are the file store's rule.** Each generation has a journal of its own, and an index names
  the generations in their order. The start is refused if the index names the generation but not as its last entry, or
  if the journal of an earlier indexed generation is missing, is held by a gate that still runs, or cannot be read
  whole, by a read error or because it has more than 64 MiB.
- **A record of an earlier generation is not compared with the configuration.** It only blocks its executionId, its
  nonce and its manifests. A torn record there blocks nothing and does not stop a new generation: the gate answers a
  BIND with OK only after its record is durable, so a record torn while it was written never let a worker run. Damage
  that came later is not covered by this; the signed `priorBindings` are the second net.

### 5.2 The comparison with the signed configuration
**New: a record of the present generation that does not fit the signed configuration refuses the start.** The gate ends
before it accepts a connection and before it writes a record or the failure marker. Its text is
`a journal record does not fit the signed configuration`. Nobody can bind or write in that generation any more; a new
generation can start.

| Record | It fits when |
|---|---|
| BIND | (Ba) its nonce and its two lists are those of exactly one case: the case's digests, each once and sorted, and their identities, sorted. (Bb) No other BIND of this journal has the same case. (Bc) No other BIND of this journal has the same executionId |
| ARM | its manifest is one of the last BIND before it |
| EXPIRED | its executionId is that of the last BIND before it |
| every other record | is not compared |

- **The comparison asks one thing: does each record lead to exactly one case of the signed configuration?** It does not
  ask whether the gate kept its own steps. So a BIND after an EXPIRED of its nonce, a second EXPIRED, an ARM after an
  EXPIRED, and a BIND that an earlier generation had blocked all fit.
- **A journal with a torn record is not compared. It restarts HELD.** The torn record may be the BIND that the whole
  records after it need.
- The failure marker does not change the comparison. With a marker and a record that does not fit, the start is refused.
- The gate keeps the digest of the signed configuration beside each generation's journal, and another configuration ends
  the start before this comparison. So it only meets a journal that was exchanged or changed, or a fault of the gate.

### 5.3 Whole or torn
- **A malformed record counts as torn.** The form of every kind stands in section 6. That table is closed: what differs
  from it in any way is malformed, a value out of its range too. For example: an unknown kind; too few or too many
  members; a wrong type; a name of a state, classification, reason or verb that does not exist; another spelling of the
  same content. These five are examples, not the list.
- **Form and comparison are two questions.** Whether a record is whole is decided by its own form alone, without the
  configuration.
    - In the two lists of a BIND the order of the members, and whether one stands twice, belong to the comparison. A
      BIND whose list is not sorted is whole; it does not fit, and the start is refused.
    - In the list of a MAINT_ENDED the rising order belongs to the form. A list that does not rise, or that holds a
      number twice, makes the record torn, so the start is HELD.

### 5.4 The actions
- **All actions of the present generation's journal count, not only those since the last BIND.** v3's and v4's models
  look only at those since the last BIND.
- **An action is known by its BIND and its number,** because the numbers begin again at each BIND. An ARM begins it. Its
  later records are the CONSUMED, TERMINAL, DENIED and SEALED with its number, up to the next BIND; a LATE_UPSTREAM
  changes nothing. A second ARM with the same number after the same BIND begins the action anew.
- **It is terminal** when the last of its records is TERMINAL, DENIED or SEALED, **sealed** when one of them is SEALED,
  and **ambiguous** when the last of them gives IO_AMBIGUOUS. So a SEALED alone makes an armed or a consumed action both
  terminal and sealed.
- **A record of an action that no ARM introduced since the last BIND** (CONSUMED, TERMINAL, DENIED, SEALED) makes the
  restart HELD. A LATE_UPSTREAM without an ARM is no reason for HELD.
- **An ambiguous write of the policy writer (I07) means HELD.** Of the records WRITE_FORWARDED and WRITE_TERMINAL with
  one write number the last one decides: it is a WRITE_FORWARDED, or a WRITE_TERMINAL with IO_AMBIGUOUS. A
  WRITE_LATE_UPSTREAM changes nothing, and a later BIND does not clear an ambiguous write. An open maintenance alone is
  no reason; what becomes of it stands in `architecture/i07-policy-write-v3/README.md`, "Durable journal", and in no
  state of this model.

### 5.5 The state
**It is HELD if one of these holds:**
- the failure marker is there;
- a record is torn;
- an action is not terminal, not sealed, or ambiguous;
- a record of an action has no ARM (5.4);
- a policy write is ambiguous;
- the last recorded state is not CLOSED or INVALIDATED;
- the RESTARTED record cannot be written.

**Otherwise it is the last recorded state.** INVALIDATED, CLOSED, DRAINED and RESTARTED record a state; MAINT_OPEN and
MAINT_HELD carry one that does not count. No journal ends the model in a program error.

**The state counts all actions of the generation, so a start can be HELD for an action that the list of actions no
longer shows** (5.6).

### 5.6 The end state
It has v4's nine members: `state`, `drainPending`, `channel`, `boundExecutionId`, `actions`, `connections`, `counters`,
`journal` and `failureMarker`. Each has v4's form. After a start on a journal:
- the bound executionId, and whether it has expired, come from the last BIND and what follows it. No member says the
  second; only the EXPIRED record in `journal` shows it;
- the counters are zero, the channel is closed, and there is no pending drain and no connection;
- with a marker `failureMarker` is one pair, the generation and `STORAGE_FAILURE`; without one it is empty;
- `journal` is the journal as it was given, a torn record too, with the RESTARTED record after it;
- `actions` is an object, the number is the key. It has the actions since the last BIND that an ARM began. An entry has
  four members:

| Member | After a start |
|---|---|
| `status` | `TERMINAL` in every entry, also for an action that was only armed or consumed |
| `sealed` | true if one of the action's records is a SEALED |
| `classification`, `admittedBeforeInvalidation` | from the action's last record, by the next table |

| The last record | Classification | Admitted |
|---|---|---|
| TERMINAL, SEALED | the record's | the record's; with NOT_FORWARDED never |
| DENIED | NOT_FORWARDED | never |
| CONSUMED | IO_AMBIGUOUS | yes |
| ARM | NOT_FORWARDED | never |

- **That the last record decides, a DENIED too, is v5's own rule.** v3's text says nothing of a DENIED after another
  record of the same action. v3's and v4's models give NOT_FORWARDED there as well, but leave the qualifier as the
  records before it made it.
- Only two storage faults in a row can leave a DENIED after a CONSUMED, two SEALED for one action, or a SEALED with
  IO_AMBIGUOUS after a TERMINAL with DELIVERED_RESULT. The gate records such a fault as INVALIDATED with HELD or sets
  the marker, so the start is HELD. If it could write neither, the records that are there decide.
- The model's event GATE_RESTART inside a transcript is the same restart. There the counters and the connections of
  before, all closed, stay in the end state, as in v4's published answers.

## 6. The record kinds
A record is one list in canonical JSON: the name of its kind first, then its members in this order. Canonical means
sorted object keys, no blanks, UTF-8, and a whole number without a point or an exponent. How a store wraps a record on
the disk stays open, as in v3. **There are 22 kinds and no other.** These 14 are I05's:

| Kind | Members after the name, in order | Allowed |
|---|---|---|
| `BIND` | executionId, runNonce, reservationDigest, manifest digests, manifest identities | an execution ID; a nonce; a digest; a list of digests; a list of identities. A list may be empty |
| `ARM` | actionId, verb, manifestDigest, recordedUid, template digest | an action number; `CREATE`, `GET` or `DELETE`; a digest; a UID with `DELETE` and null with the two others; a digest |
| `CONSUMED` | actionId | an action number |
| `TERMINAL` | actionId, classification, admittedBeforeInvalidation, details | an action number; `DELIVERED_RESULT` or `IO_AMBIGUOUS`; true or false; one of the four objects below |
| `SEALED` | actionId, classification, admittedBeforeInvalidation | an action number; `NOT_FORWARDED`, `DELIVERED_RESULT` or `IO_AMBIGUOUS`; true or false |
| `DENIED` | actionId | an action number |
| `INVALIDATED` | reason, state | one of the pairs below |
| `CLOSED` | reason, state | `NORMAL_DRAIN`; `CLOSED` or `HELD` |
| `DRAIN_STARTED` | none | |
| `DRAINED` | state | `CLOSED`, `INVALIDATED` or `HELD` |
| `CHANNEL_ENDED` | how | `BEFORE_FIRST_FRAME` or `ORDERLY` |
| `EXPIRED` | executionId | an execution ID |
| `LATE_UPSTREAM` | actionId | an action number |
| `RESTARTED` | state | `CLOSED`, `INVALIDATED` or `HELD` |

| The details of `TERMINAL` | Classification | Members, exactly these |
|---|---|---|
| a delivered answer | `DELIVERED_RESULT` | `httpStatus`, 100 to 599; `resultDigest`, a digest; `observedUid`, a UID or null; `observedResourceVersion`, a version or null |
| the answer was lost | `IO_AMBIGUOUS` | none: the empty object |
| the outcome of a CREATE or DELETE is unknown | `IO_AMBIGUOUS` | `httpStatus`, 100 to 599, but no 4xx other than 408; `resultDigest`, a digest |
| the 900 seconds ended | `IO_AMBIGUOUS` | `aborted`, always `UPSTREAM_TIMEOUT` |

**The other eight are the policy writer's (I07), in the same journal.** Their members and the order stand in
`architecture/i07-policy-write/README.md` and `architecture/i07-policy-write-v3/README.md`, each under "Durable
journal". None of the eight is compared with the configuration. What the two papers do not say:

| Kind | Allowed, in the order of its members |
|---|---|
| `MAINT_REQUESTED` | a generation |
| `MAINT_OPEN` | `CLOSED` or `INVALIDATED` |
| `MAINT_HELD` | `HELD` |
| `WRITE_FORWARDED` | a write number; `CREATE`, `UPDATE` or `DELETE`; a text; a text; a text or null; a text; a digest; null, or an object with exactly `projectionDigest` (a digest), `resourceVersion` (a version) and `uid` (a UID) |
| `WRITE_TERMINAL` | a write number; `DELIVERED_RESULT` or `IO_AMBIGUOUS`; one of the four objects above. Its `aborted` is `WRITER_CHANNEL_LOST`, `WRITER_PEER_DEVIATION`, `WRITER_PROTOCOL_FAILURE` or `UPSTREAM_TIMEOUT` |
| `MAINT_ENDED` | `WRITE_END`, `SESSION_ENDED` or `SESSION_FATAL`; a whole number, 0 to 256; a list of write numbers, rising, each once |
| `WRITER_SESSION_ENDED` | `ENDED` or `FATAL` |
| `WRITE_LATE_UPSTREAM` | a write number |

| The reason of `INVALIDATED` | State |
|---|---|
| `REVOCATION`, `EXPIRY`, `PEER_FAILURE`, `OBSERVATION_FAILURE` | `INVALIDATED` |
| `STORAGE_FAILURE` | `INVALIDATED` if the broker closed with this reason, `HELD` if the gate's own write failed |
| `RECONCILIATION_REQUIRED` | `HELD` |
| `PEER_LOST`, `PEER_CHANGED`, `PEER_QUALIFICATION_MISMATCH`, `WRITER_PEER_DEVIATION`, `RESPONSE_OUT_OF_BOUNDS`, `ANSWER_LATE`, `DIRECTION`, `CHAIN_BROKEN`, `GENERATION_MISMATCH`, `OPENING_FRAME_REQUIRED`, `CHALLENGE_MISMATCH`, and `F00_INVALID_FRAME` to `F07_INVALID_FRAME` | `HELD` |

| Value | Form |
|---|---|
| execution ID, generation | 64 signs 0-9, a-f |
| nonce | 1 to 63 signs a-z, 0-9, point and hyphen; the first is a letter or a digit |
| digest | `sha256:` and 64 signs 0-9, a-f |
| identity | kind, namespace and name with a `/` between them; the kind is `Pod`, `ConfigMap` or `Service`, and no part is empty or has a `/` |
| action number, write number | a whole number, 1 to 256 |
| UID | 1 to 128 signs A-Z, a-z, 0-9 and hyphen |
| version | 1 to 64 signs A-Z, a-z, 0-9 |

- `NORMAL_DRAIN` never stands in an INVALIDATED, and no other reason in a CLOSED.
- **A number is a whole number and nothing else:** `true` and `1.0` are none. `1` is not true, and `0` is not false.
- **The form does not ask whether a value is the right one.** A template digest that belongs to another action, or an
  action number out of its turn, is whole.
- v3's and v4's models write a torn record as `["TORN"]`. That is their sign and no kind; by this table it counts as
  torn.
- **The failure marker is no journal record.** It counts by being there. What that means on the disk is the file store's
  to say; the model gets yes or no.

## 7. Two waits that may last as long as the run
`docs/alpha-2/PROXY_CONTRACT_READINESS.md` says "Connect/handshake/header phases are additionally capped at 10 seconds
each.", and for the server's leg to the gate "Reuse the same literal-IP/TLS/size/deadline/custody protections." **On two
legs, and on no other, the wait for the first byte of the answer ends with the run's remaining time instead, at most 900
seconds:**

| Leg | Why |
|---|---|
| the server to the gate | a client that gives up before the gate makes the run HELD |
| the campaign's client to the server | the server answers only when the whole case has ended. The price: the silent death of the other machine is noticed only when the run ends |

- On both legs connection and handshake keep 10 seconds each, and so does the header from its first byte on. The total
  time of a run does not change. The owner allowed both waits, on 24 and 26 December 2026.
- **Sending is as before.** The gate has 10 seconds for sending its answer to the server, the close and the wait after
  it, all together. The server's whole request must be at the gate 10 seconds after the handshake. Towards the API
  server, sending has no limit of its own, only the 900 seconds of the whole exchange.
- Neither wait is a rule of the gate's model.

## 8. The object in the server's RESOURCE_RESULT
It may be a short one: canonical JSON with exactly these fields, which are the ones that the broker compares.

| Object | Fields |
|---|---|
| Pod, ConfigMap, Service | `apiVersion`, `kind`, and in `metadata` `name`, `namespace`, `resourceVersion`, `uid` |
| a deleted ConfigMap | a Status: `apiVersion`, `kind`, `status` with `Success`, and in `details` `kind`, `name`, `uid`. There `details.kind` is the resource, `configmaps` |

A GET that is answered 201, 202 or 3xx has no row in v3's outcome mapping, and gets none: the server says AMBIGUOUS, and
the run is held.

## 9. What a journal shows
These lines are no rules of the gate. They say what a reader can take from a journal.
- **Which case:** each BIND record lists the manifests of exactly one case of the signed configuration.
- **That a created object is gone:** for each UID from a CREATE with 201, a DELETE with exactly this UID, answered 200,
  202 or 404; then, as the last action for this manifest, a GET answered 404. Both before the next BIND.
- **No action of the case is ambiguous.** One that ended with IO_AMBIGUOUS says nothing about its object.
- **The gate does not enforce this.** It also binds the next case while an object is left, and then nothing can delete
  that object any more. The server prevents it: without a clean receipt it starts no further case. If the server fails
  there, the journal shows it.

## 10. Not claimed
No enforcement and no live result. The vectors do not show the gate's file store, its signed file, the ranges of section
6 at a real gate, or that a real gate notices the end of a run before the next frame; these are tests of the operator
repository.
