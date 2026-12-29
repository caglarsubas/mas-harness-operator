#!/usr/bin/env python3
"""HE-001 gate: toolchain pin, workspace and lock, closure table, crt objects, binaries, start-up lint and SBOM.

HE-002C adds three lexical tripwires over the workspace's Rust sources: no refused std path in the sources linked into
EFFECT_GATE (a list of refused modules and items, not an allowlist of std modules), the word `unsafe` only in gate-sys's
openat module, and no code included from a file the scans do not read. They match text, not Rust: the compiler's `#![forbid(unsafe_code)]` on the effect-gate and
i05-protocol roots enforces those crates' unsafe rule, and any form the tripwires do not refuse is code review's.

HE-002S (the EFFECT_GATE process seal) pins the two published EFFECT_GATE seccomp programs among the contract files,
allows the word `unsafe` in gate-sys's seal module too, excepts one occurrence of the one expression that opens the
process's own status file in that module from the start-up lint, and adds two lexical tripwires over the linked
sources: a per-file allowlist of the foreign symbols each may declare (read with comments and literal contents removed,
every `extern` read or refused), and none of a list of std APIs that reach a system call the EFFECT_GATE filter kills
after the seal (HE-002S DESIGN section 5's list plus set_modified and is_terminal).

HE-003A (the effect gate's channel substrate) allows the word `unsafe` in gate-sys's channel module too, with its own
foreign-symbol allowlist, and the std::os::fd items there as in the openat module; turns the start-up lint's exception
into a per-file list of exact expressions, each excepted once (the channel module's two openings in the proc
filesystem); refuses `derive(Debug)`, also under `cfg_attr`, on a struct or enum of the linked crates whose field types
mention a type whose `Debug` would format a `File` or a descriptor; and checks the workspace's shape (HE-002C PR review
round 3, R3-2: members under crates/, crates not a symlink, the crates effect-gate links, edition 2024 inherited and
not overridden by a target table).

HE-003B (the effect gate's I04 TLS server; DESIGN sections 2, 19 and 20) vendors 25 crates under host-enforcement/vendor/
(rustls 0.23.46, ring 0.17.14 and their closure; 11 of them lock-only stubs) and pins them file by file against the
vendor table (check_vendor), which the source scans therefore skip; the cargo configuration gains the vendored source
replacement and the C toolchain's [env] (check_cargo_config, derived from toolchain.json's cToolchain, and the Command
Line Tools' version becomes a failing pin); the lock names exactly the vendored packages with their checksums and
edges; gate-tls joins the linked crates, gate-sys's tcp module the files allowed `unsafe` with its eight foreign items;
derive(Debug) is refused on the secret-holding types; gate-tls's sources pass a TLS deny-list and name the closed
settings exactly once; and the SBOM lists the vendored crates a binary links (none until HE-003D).

HE-003C (the upstream apiserver client; DESIGN section 5, Q-HE3C-5 (b)) keeps the TLS deny-list one global list over
gate-tls's sources and amends it with the client hazards; the client's three closed settings join the exactly-once
rule, tls_client.rs names with_client_auth_cert( and with_webpki_verifier( exactly once each, and among gate-tls's
sources only exchange.rs constructs `UpstreamResponse {`; gate-sys's tcp module gains connect and getsockopt; the
client's configuration, connection and identity types join the secret types and its connector the Debug hazards.

HE-003D (the gate binary; DESIGN sections 2, 3.1 and 5) admits exactly one [patch] table (the 11 LINKED vendored crates
as path packages, so planeon-gate carries no build-host path) and gate-tls's ring line; the binary's crate joins the
linked crates with one exit import; main.rs follows the seal-order grammar and names no socket or thread before the
second stage (nor do the configuration's two modules); gate-sys's socket modules are reached only from effect-gate's
two Linux modules; no linked source names threads, code before main or printing; the TLS rules cover the binary, count
any mention and refuse every UpstreamResponse mention outside exchange.rs; the signer key file is 0 or 32 bytes; and
planeon-gate's symbol table has no membarrier and only reviewed wrappers of killed calls.

HE-004A (the observer substrate; DESIGN-A rev 2.1 sections 2, 3 and 6) pins the two OBSERVER programs among the contract
files; planeon-observer's crates (crates/observer and gate-sys) must be exactly its closure, and its library and main.rs
roots forbid unsafe_code; every linked-crate scan (linked sources, foreign items, Debug, socket modules, read_link,
macros, code before main, prints) reads crates/observer too, and main.rs has the binary's one exit import; the seal-order
grammar is parameterised by file and allowed calls, and the observer's main.rs holds stage 1 first, nothing between, the
exact stage-2 statement and the pinned tail `ExitCode::from(status::NOT_YET_SERVING)`; crates/observer's sources name
none of the gate's post-seal APIs nor the method calls the OBSERVER filter kills that the gate's allows; and each built
planeon-observer has no membarrier symbol and holds its architecture's OBSERVER program bytes exactly once. Its wrapper
inventory is not in HE-004A (owner decision Q-HE4A-B2 (a), open item OBSERVER-WRAPPER-INVENTORY in MODEL_DEFINED).

HE-003A3 (the I05 gate channel v4 adoption; DESIGN rev 2.2 sections 2, 5 and 6) pins the v4 README and vectors among
the contract files; excepts the observation's two root opens in linux_os.rs from the start-up lint; pins the callers of
the observation's openers by exact call forms (open_kernel_root, open_after_seal, FixedPath's two constructors and
open_fixed), the implementations of the observation's traits by (trait, type) pairs, the fake kernel's names to its
own module and strict #[cfg(test)] blocks, its module's shape, the two exempted `type Pidfd` bindings, LinuxKernelReads's
two root fields and linux_os.rs's lack of static state; refuses renames and aliases of the observation's types; pins
serve's two statements (the kernel roots before the stores, the Linux observer after the PolicyGate, before the
substrate) with their imports and the stage-2 refusal of KernelRoots; adds KernelRoot to the Debug hazards; and reads
struct bodies with the STRUCT-ANGLE rule (owner decision Q-HE4A-5 (a)): the generic list and any where-clause skipped
with a context-aware bracket scanner, angles nesting in type position and ignored in expressions.

HE-004B1 (the observer's RBAC snapshot, OR predicates and ADM-4 logic; DESIGN-B rev 2.2 section 6, owner decisions
Q-HE4B-0..12) pins edge record v4's ten I06 v2, I06 v1 and admission v3 files among the contract files; planeon-observer
links i05-protocol too (its closure and SBOM follow); the observer post-seal rule also reads i05-protocol's sources, with
the single memory-only `impl Drop for Value` in json.rs excepted once; the observer's five logic modules (inputs, rbac,
snapshot, operational, admission) name only whitelisted path roots (their own modules and the embedded contracts,
i05-protocol's json, sha256 and contracts, std's ordered collections and pure modules), no super:: or foreign self::
path, glob, renaming import, HashMap, HashSet or RandomState, no include macro, and no panicking macro or call outside
strict #[cfg(test)] blocks; every include_bytes!/include_str! of the observer's sources is one plain literal naming a
registered contract file, only in contracts.rs (and seal.rs's two OBSERVER programs). Carried from HE-003A3's PR review
(R1-2, R1-3): serve binds gate in no other let pattern and assigns it nowhere, and after the observer's attach names it
only in gate.apiserver_address() and Substrate::new(gate, ..); observation.rs defines no module outside its strict test
module and Unobserved and KernelObserver exactly once each at its top level.

HE-004C (the observer's apiserver read client and live wiring; DESIGN-C rev 4 section 15, owner decisions Q-HE4-5,
Q-HE4-6 and Q-HE4C-1..14, all (a)) gives crates/observer its own registry lines, each equal to gate-tls's (G1), and keeps
planeon-observer's closure (G2; the gate-tls dev-dependency is outside it); check_tls reads two groups, gate-tls with the
binary unchanged and crates/observer with the whole deny-list, a server-side list, its three client settings exactly
once and the client authentication and webpki verifier once each in its tls.rs (G3); the observer's linux_net.rs joins
the socket modules (G4); the observer's main.rs ends with exactly `ExitCode::from(serve(&<the stage-2 binding>))`, holds
fn serve with its pinned imports, and serve calls the configuration's load, parse and lifetime, the credentials, the TLS
configuration, the wire, the embedded closure and the epoch each exactly once in that order (G5); the observer's signed
configuration includes its own signer key, and both key files are 0 or 32 bytes (G6); contracts.rs holds only pinned
constant items (G7, R1-3); the no-panic tripwire covers every new observer module, main.rs and status.rs (G8); each built
planeon-observer holds a rustls client-connection symbol and an observer client, http, watch or observe symbol (G9); the
observer's secret types and its wire join the Debug rules (G10). No wrapper inventory (owner rule Q-HE4A-B2).

HE-004D1 (the observer's kernel captures and NP-3; DESIGN-D1 rev 4 section 19, owner decisions Q-HE4D1-1..12 (a),
Q-HE4D1-D1 (c), -D2 (a) and -D3 (a)) adds observer-sys, a std-only crate without dependencies, to planeon-observer's
closure and every linked-crate scan (G-D1-1); its kernel.rs is the one file of it allowed `unsafe`, std::os::fd items and
MetadataExt, and declares exactly the foreign item syscall (G-D1-2), whose calls are pinned: six numbers, seven
arguments, named constants in the checked positions, one ioctl request and three bpf commands, and no other route to the
item (G-D1-3); the open flags are four named sets of read-only flags each with its compile-time assert, the cgroup file
names are exactly seven, no observer source names freeze and observer-sys names no write (G-D1-4, NP-3); five exact
private root constants are excepted once each from the start-up lint and from the linked-source `fs` scan (G-D1-5,
R3-1, R4-1); observer_sys is named only in linux_capture.rs, which re-exports nothing and whose public items name no
observer-sys type, and its constructor is called once, as LinuxCapture::new(sealed) in serve (G-D1-6); link_text and
own_pid are pinned to their reads and called only in linux_capture.rs (G-D1-7); serve's wiring has twelve calls
(G-D1-8); the four native-profile contract files are pinned and the embedded schema has one use site (G-D1-9); three new
logic modules take B1's logic rule (G-D1-10); the no-panic, post-seal and Debug rules cover the new sources and handles
(G-D1-11..13); planeon-observer's symbol table holds the two not-inlined constructors (G-D1-14); and its host-path scan
exempts exactly one span, the pinned v4 schema's bytes, which must occur once (G-D1-16; HOST_PATHS unchanged).

HE-004D2 (the observer's qualification and acceptance logic; DESIGN-D2 rev 2 section 12, owner decisions Q-HE4D2-1..11,
all (a)) registers edge record v6's five HE-004D2 rows among the contract files (G-D2-1, 40 files); contracts.rs may embed
only the files OBSERVER_EMBEDDED_CONTRACTS names (G-D2-2); observer-sys's lib.rs, dirent.rs and Cargo.toml join kernel.rs
among the whole-file pins (G-D2-10, R4-1); and serve's two Linux constructors are counted in their qualified forms too
(G-D2-11, R1-5). Unit B1 registers edge record v7's six rows (46 files), lets contracts.rs embed native-profile v5's
schema for the capture validators, and holds both schema constants to one use site each (G-D2-3). The acceptance tokens
(EvidenceAccepted from A3) are minted only by their one function and never changed or copied (G-D2-8, with design review
round 2's R2-1 field-type and cfg_attr rules). Its logic modules (record_check in phase A's A2, then i06_evidence and
qualification; composition in phase B) take B1's logic rule with D1's whitelist plus the four modules (G-D2-4); none
of their names, nor any type they define, occurs in another crates/observer source, and they implement nothing on another
type (G-D2-5, the source-level proof that serve cannot reach them); /opt/planeon/ occurs only in record_check.rs's one
interpreter-tree constant (G-D2-6), whose two root constants join G-D1-5's exceptions (G-D2-9); and planeon-observer's
symbol table holds no symbol of the four modules on either target (G-D2-7, build-time corroboration).

HE-004-I01a (the observer's I01 listener, custody, request checks, quota pair and role pin; DESIGN-I01A revision 6
section 12, owner decisions Q-HE4I1-1..13 and Q-I01A-1..9) registers edge record v8's two seccomp-v5 OBSERVER programs
among the contract files and points OBSERVER_PROGRAMS at them, the v3 ones held but no longer embedded (unit U1, 48).
Unit U4: the I01 service and its request checks are exactly the i01_ sources, the checks a logic module
(I01_LOGIC_PATHS), both on the no-panic list, and serve's wiring has thirteen calls (the server identity after
Enrolled::new). Unit U3: the observer's I01 listener file joins the socket files, the whole-file pins (with linux_net.rs re-pinned),
the no-panic list and, through I01Socket, the Debug hazards; the observer names no unlink, remove or rename call
(G-I01-1); every wire wait is the one inside Client::wait_serving, beside linux_net.rs's poller wait, and the service
step is called once, there (G-I01-2); the I01 path lives only in linux_listen.rs's constant (G-I01-4); nothing leaves
I01a: no peer_send, no channel send reachable from the socket files, only the built i01_ sources, naming none of the
client's words, and PeerOps without a supertrait (G-I01-5); I01Socket is named only in its two files and built once,
inside LinuxWire::new (G-I01-6). Unit U6 registers edge record v8's two I06 v4 rows (50 files); the role pin
(observer_rbac.rs) is a logic module on the no-panic list, its rule constants match the v4 vectors' objectsPositive,
and observe.rs calls it once, right after the closure check with only let statements between, before `let dropped`
and drop(produced) (G-I01-3).

HE-004-I01A2 (HE-004-I01a's unit U7; DESIGN-I01A revision 6 sections 3, 7 and 15, owner decisions Q-HE4I1-10 (a),
Q-I01A-1 and Q-U7-1..3 (a)) registers edge record v9's two I01 wire rows, the channel schema and the vectors the
request replay reads (52 files). With it, three of HE-004-I01a's PR review round 1 notes: G-I01-5 and the socket-item
rule follow a source's own aliases of gate_sys and of its socket modules (resolved_uses), and G-I01-5 refuses a rename
or glob of gate_sys and an extern crate in the observer's two socket files (R1-3); serve's wire construction is the one
match mapping its refusal through status::wire_setup (R1-5); the no-panic rule names the four I01 sources (R1-6).

HE-004-I01B1 (the I01 digest port; DESIGN-I01B rev 3 sections 2 and 6 and DESIGN-I01B1 rev 2, closed under Q-I01B-CAP;
the monitor's Q-I01B-7..27, R-B3-A, R-B3-PIN and MON-I01B1-A/B) registers edge record v10's four rows, the I01 digest
contract's definitions, vectors and README and the proxy-contract vectors (G-I01B-2, 56 files, none embedded). Its three
logic modules (i01_digest, i01_admission_render, i01_gate) take the I01 logic and no-panic rules, are the i01_ sources
beside the service and its request checks, and are reachable from no source but each other and lib.rs's pub mod lines
(G-I01B-1's I01B1 form, G-D2-5's construction; their symbols absent from planeon-observer's symbol table); lib.rs
declares exactly OBSERVER_LIB_MODULES in file form and no other source declares a module (G-I01B-7); the gate bound
and the three R10 constants it sums match definitions.json, ANSWER_LIMIT, the freshness window and the exchange
deadline are literal pins with their citations, and the modules' refusal texts are exactly the contract's (G-I01B-8).
R-B3-PIN pins the six guarded files not yet pinned (effect-gate's two socket files, the observer's config.rs,
i01_request.rs, i01_service.rs and client.rs) whole, keeps i01_answer.rs absent, refuses a casefolded sibling of a
guarded name and an inline module in place of a guarded one; and no use declaration of either crate aliases a socket
module, re-exports through one, names a scope root alone or globs one outside a crate root (B3-1, G-I01B-6 (e); PR
review round 1, R1-2). The casefold clause reads a directory listing, so its self-test runs on any file system (R1-4).

HE-004-I01B4 (LPK-1's S3 with W3, the I01 digest contract v2 re-vendor; DESIGN-I01B4 rev 2 sections 1, 5 and 11; the
monitor's Q-I01B4-1..12 and the owner's Q-I01B4-ZB) registers edge record v11's seven rows, the contract v2's
definitions, vectors and README, admission v4's README, vectors and sealed planeon-a2.json, and profile v2's vectors
(G-I01B-2 over both records' rows, 63 files, none embedded); v1's four files and admission v3's three stay held and
pinned. G-I01B-8 reads the contract v2's definitions, whose texts and bound equal v1's. G-I01B4-1, the absence clause
(Q-I01B4-5; I4D-1, I4D-2): no registered or held contract file is profile v2's schema, by name or by bytes; row 79's file
is included only by the digest replay, exactly once, and named in no other crate source; and no crate source declares
an item under the names clauses (c) and (c1) read (validate_profile, precondition or a proxy_profile_v2 item; a const
fn is read as its fn), names a file after profile v2, or
holds row 79's negative texts or the schema's digest outside the digest replay. R-B3-PIN is unchanged: I01B4 changes
no guarded file.

HE-004-I01B2 (configuration v3 and the binding; DESIGN-I01B2 rev 3 sections 1, 5 and 7, with DESIGN-I01B rev 3 section
6's G-I01B-3 and G-I01B-4, round 3's B3-2, B3-3, B3-8 and B3-11 (a), and the section reviews' I2D-1..14 and I2E-1..7;
the monitor's Q-I01B2D-1..4) gives serve fourteen calls, configuration v3's parse in place of the v2 parse and
I01Binding::from_config fourth, refuses the v2 parse in serve beside the v1 parse and adds I01Binding to serve's pinned
imports. G-I01B-3 (check_i01b_binding) holds I01Binding closed: one definition with two private fields and the one
derive, one inherent impl of from_config and two getters, its one literal inside from_config, the fields read only
through the getters, no rename or alias, and its six named positions at three exact signatures. G-I01B-4
(check_i01b_constructor) holds its one construction: from_config twice; serve twice in main.rs; observe::run('s seven
arguments; serve's load and parse statements pinned whole, outermost and in order, document and config each counted at
their places, parse_v3 twice in the crate; and in config.rs the private field, its accessor and the one ObserverConfig
literal, no rename or type item naming ObserverConfig, the dot form twice, parse_v3's local binding bound once and
assigned once, and no Self. Each sub-clause is its own function. R-B3-PIN re-pins config.rs, i01_request.rs and
i01_service.rs at I01B2's bytes.

HE-004-I01B5 (the pushes, the send path and the re-pins; DESIGN-I01B5 rev 5, with round 3's B3-4..B3-11, the section
reviews' I5D-1..17, I5E-1..10 and I5F-1..11, the monitor's Q-I01B5D-1..5 and MON-I01B5-STOPS) sends the first I01
answer: G-I01B-1's I01B5 form lets i01_answer be named at five listed places, each once, and the symbol check retires;
G-I01B-5 (check_i01b5_send) holds one send path: peer_send three times, send_answer twice and channel::send once, each
at its pinned place, the socket files' use-path backstops, PeerOps only in PeerService's two signatures, respond's
answer, self-check and send statements adjacent and its one call inside serve_peer_deadlines, readable-only
registrations, serve_peer_deadlines called once, and the chain's words at their places; G-I01B-6 (a) and (c) read a
socket file's paths in its own scope (resolved_uses, check_socket_items); G-I01-5 keeps its clauses but the two that
became G-I01B-5's counts. The pinned statements (check_i01b5_statements), round 3's folds (check_i01b5_folds, with
PR review round 1's R1-1: observe.rs never assigns, borrows &mut or exchanges self.config and self.closure), SnapshotView
closed (check_i01b5_snapshot_view) and the new literal pins (check_i01b5_constants) hold the epoch's
pushes and the service's answer to their reviewed texts. G-I01B-4 (c) counts `binding: Value::Null` only as the
ObserverConfig literal's own field, (c5) refuses another binding field in config.rs, and G-I01B-8 (t11) reads answer's
step 2 exactly. R-B3-PIN re-pins client.rs, i01_service.rs and i01_request.rs, and OBSERVER_HOME_PINS linux_listen.rs
and linux_net.rs, at I01B5's bytes.

HE-005A0 (the role-seal extraction; DESIGN-HE005 revision 5 section 4, HE-005A step A0; owner decision Q-HE5-11 (a);
MON-HE005A-PLAN and MON-HE005A0-U1) moves the observer's role-neutral seal helpers and engine into crates/role-seal, a
std-only crate over gate-sys. It joins planeon-observer's closure (OBSERVER_LINKED_CRATES, so the SBOM's workspace set),
every linked-crate scan (SCANNED_CRATES: the linked-source tripwire, foreign items, Debug, socket modules, read_link,
macros, code before main and prints), the observer post-seal rule, the no-panic list and CRATE_ROOTS
(`#![forbid(unsafe_code)]`); role_seal joins CRATE_PATH_ROOTS, so no observer logic module reaches it. Its own rule
(check_role_seal, D6): its src/ holds only lib.rs; its public items, pub methods and pub fields are exactly the listed
ones, so the SealOps engine stays crate-private; outside its strict test block it holds no embedded file, no u8-typed
const or static, no RoleSpec literal and none of the tests' fixture names; its one dependency is gate-sys by path. The
observer's seal.rs keeps its include rule: exactly the two OBSERVER programs.

HE-005A (the broker's seal, programs and I02 listener; DESIGN-HE005 revision 5 section 4, HE-005A, with the scope notes;
MON-HE005A-PLAN2, MON-HE005A0-PUSH, MON-HE005A-LAUNCH; owner decisions Q-HE5A-1..3 (a)) registers edge record v11's four
seccomp-v3 BROKER and WORKER programs (67 files; BROKER embedded, WORKER held). crates/broker becomes planeon-broker's
library and binary: its closure is exactly BROKER_LINKED_CRATES (itself, role-seal and gate-sys, and since HE-005B
i05-protocol: four crates); it joins every linked-crate scan (SCANNED_CRATES), the gate's post-seal list, CRATE_ROOTS
(lib.rs and main.rs forbid unsafe_code) and its
own no-panic list; its main.rs holds the seal-order grammar with BROKER_SEAL_SITE (the observer's form); its linux_listen.rs
is its one socket file (SOCKET_FILES, SOCKET_CRATE_MODULES), re-exporting nothing; its seal.rs embeds exactly the two
BROKER programs and no other broker source embeds anything (check_broker_includes); outside seal.rs no const, static or
type item holds bytes (check_broker_bytes, R1-2's broker form); its status.rs's SealStep table, NOT_LINUX and
NOT_YET_SERVING equal the observer's by text (check_broker_status_table, Q-HE5A-2 (a)); and each built planeon-broker holds
its BROKER program once, no membarrier and none of DESIGN-HE005 section 3.5's symbols (check_broker_binary). The blocking
obligations carried from HE-005A0 (MON-HE005A0-U4, MON-HE005A0-PUSH): check_role_seal gains clause (e), no formatting of
the seal's tokens in role-seal's or the broker's non-test code; (f), R1-2's type items and u8 renames; and (g), R1-3's
fn returning a byte-array literal. check_seal_tokens holds Stage1 and Sealed closed in check_i01b_binding's
constructions (R1-1), and check_role_seal_stage_calls confines the calls of role-seal's two stages to the one seal.rs
per role, aliases followed (R1-5, check_observer_no_send's item form). HE-005A's PR review round 1 (MON-HE005A-R1):
R1-1 closes the stage-call rule's re-export route (no source imports the role_seal crate itself or reaches it through
another path, and every role_seal::<stage> counts, whatever precedes it); R1-4 folds G-I01-1's never-unlink form over
crates/broker (check_broker_never_unlinks); R1-5 folds G5's form over the broker's serve (check_broker_serve).

HE-005B (I02's and I03's codec and checks, the I05 client's frames and the gate's qualification; DESIGN-HE005 revision 5
sections 1, 3.1, 3.3 and 4, HE-005B; MON-HE005B-PLAN, Q-HE5B-1..6 (a) with its two conditions) registers edge record v12's
two broker handoff rows 80 and 81 (69 files; the channel schema embedded by i02.rs, the vectors read by the tests only),
and adds four pure logic modules to crates/broker, i02, i03, i05_client and gate_peer (HE005B_MODULES), unreachable from
main, serve, seal.rs, status.rs and linux_listen.rs. G-HE5B-1 (check_broker_isolation, module_isolation's form with
resolved_uses): the modules are named only by each other and by lib.rs's four `pub mod` lines, their types by no other
broker source, with no alias, re-export or glob. G-HE5B-2 (check_broker_pure): they name no I/O, system-call or foreign
item and join the no-panic list; i02.rs's decode keeps decode_frame's order under I02's limits (condition 1's order
clause), and tests/i02_differential.rs is present with every named form (its presence clause); PR review round 1
(R1-3, R1-4) folds in the observer logic-module words and path whitelist (HE005B_LOGIC_PATHS). G-HE5B-3: planeon-broker's
closure is exactly the four crates (check_workspace_shape; Cargo.lock's one path edge). G-HE5B-4 (check_broker_includes):
seal.rs embeds exactly the two BROKER programs and i02.rs exactly the channel schema, once each with include_bytes!, and
no broker source names vectors.json. G-HE5B-5 (check_he005b_token): GateQualified is closed in R240's five clauses, in
G-D2-8's form with resolved_uses (condition 2). G-HE5B-6 (check_he005b_absent, check_d2_absent's form): no symbol of a
built planeon-broker has a path in the four modules, A's per-binary rules unchanged.

HE-005C (the broker's lifecycle W1-W6, the child path, HOLD and NP-9, the signed configuration and the startup run over
the frozen seam's stand-ins; DESIGN-HE005 sections 3.2-3.5; the frozen seam note DESIGN-HE005.SEAM-C rev 4 with errata
MON-SEAM-E1..E3; delta C3) adds crates/broker-sys (the raw side, written by hand: one audited module, raw.rs, the only
`#[allow(unsafe_code)]`) and the broker's signed configuration and lifecycle modules. The seam note's lint exceptions:
raw.rs joins UNSAFE_FILES, FD_FILES and FOREIGN_ITEMS ({syscall}); STARTUP_EXCEPTIONS gains three per-file expressions
(proc.rs's process directory, raw.rs's descriptor directory, leaf.rs's LEAF_PATH root constant); broker-sys joins
SCANNED_CRATES, BROKER_LINKED_CRATES, CRATE_ROOTS and the no-panic list; check_role_seal (e) excepts proc.rs's one
PEER_DIR expression (MON-SEAM-E2), and G-HE5B-1 (b) the seam's path-qualified ChannelEnd and Step::Bind forms
(MON-SEAM-E3). The rules, each stating its reading scope: G-HE5C-1..3 (check_child_span: the span pinned by hash, its
signal order, its calls and operations); G-HE5C-4 (check_measured_exec: one clone3 and one execveat site, the measured
script is the exec's, across the seam); G-HE5C-5 (check_w4_thaw: W4's thaw only after W3's pass and BIND's ticket);
G-HE5C-6 (check_control_opener: the O_WRONLY opener and the two control-file names in raw.rs only); G-HE5C-7
(check_he005c_lists, check_broker_sys_calls: the list memberships and G-D1-3's form per Q-RAW-R1-3); G-HE5C-8
(check_broker_includes with the WORKER programs in the one spawn file, check_signer_key for the broker's key, and
R1-3's pin, check_role_programs); G-HE5C-9 (check_he005c_markers, and per built planeon-broker check_broker_worker and
check_broker_markers); G-HE5C-10 (check_he005c_seams: the stand-ins); G-HE5C-11 (check_broker_serve (a)-(c)); G-HE5C-12
(check_broker_load: the key through black_box and the observer's parity); G-HE5C-13 (check_seal_order's configured site,
configured_site_tail). check_broker_bytes admits the named byte items of BROKER_BYTES_ALLOWED only.

The owner-operated verifier runs it as `python3 -I -B host-enforcement/tools/gate.py` from the repository root, after
the two musl release builds. Stdlib only. Every line it prints starts with "he-gate: ", so no line starts with one of the
verifier's evidence prefixes. It fails closed on the first violation (exit 1).
"""
from __future__ import annotations

import hashlib
import io
import json
import posixpath
import re
import shutil
import struct
import subprocess
import sys
import tomllib
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HE = ROOT / "host-enforcement"
PREFIX = "he-gate: "
VERSION = "0.1.0"
BINARIES = ("planeon-containment", "planeon-broker", "planeon-observer", "planeon-gate", "planeon-writer")
TABLE = HE / "licenses/closure-1.99.0.json"
TABLE_SHA256 = "e085f1b784c1635b609734575d23d858beaffdd5b8b63a7fce585a38984e54a1"
# HE-003B DESIGN section 2.7: the vendor table (one row per vendored crate), pinned like the sysroot table.
VENDOR = HE / "vendor"
VENDOR_TABLE = HE / "licenses/vendor-crates.json"
VENDOR_TABLE_SHA256 = "32a6dc79a8bf47e04032b245cf2c6364e328074f3e81a2e2a3ee76f4fc19602e"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
# HE-003B DESIGN sections 2.4 and 20: the only registry dependency lines of the workspace, all in gate-tls's
# [dependencies] (the ring dev-dependency fallback of section 9 was not needed, B6). HE-003D DESIGN section 3.1
# (Q-HE3D-6 (a)): ring's Ed25519 for the signed configuration, `ring = "=0.17.14"` exactly in that form.
GATE_TLS_REGISTRY_LINES = {
    "rustls": {"version": "=0.23.46", "default-features": False, "features": ["ring", "std"]},
    "getrandom": {"version": "=0.2.17", "default-features": False, "features": ["linux_disable_fallback"]},
    "zeroize": {"version": "=1.9.1", "default-features": False, "features": ["alloc"]},
    "ring": "=0.17.14",
}
# HE-004C DESIGN-C sections 3 and 15 (G1; owner decision Q-HE4-5 (a)): the observer's apiserver client links the same
# vendored crates through its own entry, each of its four lines equal to gate-tls's (no package is added; Cargo.lock
# gains only planeon-observer's edges). Its gate-tls dev-dependency is a path edge, outside REGISTRY_LINES and outside
# the closure, which reads [dependencies] only.
# HE-005C (DESIGN-HE005 section 3.1, moved by the scope notes; the HE-005C plan's Q-HE5C-2 (a)): the broker's signed
# configuration links ring through its own entry, and getrandom, which ring's pinned version depends on, each line equal
# to gate-tls's and the observer's (no package is added; Cargo.lock gains only planeon-broker's edges).
REGISTRY_LINES = {"crates/gate-tls": GATE_TLS_REGISTRY_LINES, "crates/observer": dict(GATE_TLS_REGISTRY_LINES),
                  "crates/broker": {name: GATE_TLS_REGISTRY_LINES[name] for name in ("getrandom", "ring")}}
# HE-003D DESIGN sections 2 and 5 (phase 1): the workspace manifest's only [patch] table maps exactly these 11 LINKED
# vendored crates to their vendor/ directories (path packages inside the workspace root, so rustc receives
# workspace-relative paths and planeon-gate carries no build-host path); in Cargo.lock they are path packages (no
# source, no checksum) whose names, versions and edges are their vendor rows'. check_vendor stays their file-level pin
# (cargo no longer verifies a patched package's .cargo-checksum.json digests, phase 1).
PATCH_CRATES = (("cfg-if", "1.0.5"), ("getrandom", "0.2.17"), ("libc", "0.2.190"), ("once_cell", "1.21.4"),
                ("ring", "0.17.14"), ("rustls", "0.23.46"), ("rustls-pki-types", "1.15.1"), ("rustls-webpki", "0.103.15"),
                ("subtle", "2.6.1"), ("untrusted", "0.9.0"), ("zeroize", "1.9.1"))
# DESIGN sections 2.2 and 19: C-family, assembly and perl suffixes; only ring holds such files, and cc its two
# compiler-probe sources, each pinned by path and sha256.
NATIVE_SUFFIXES = {".c", ".h", ".inl", ".inc", ".cpp", ".cc", ".hpp", ".S", ".s", ".asm", ".pl", ".pm"}
CC_PROBES = {"src/detect_compiler_family.c": "97ca4b021495611e828becea6187add37414186a16dfedd26c2947cbce6e8b2f",
             "src/detect_cpp_stdlib.cpp": "b2ef811b2eaec1bfa305241d3a2ba26ed4c9898dc3a5a076a4ec6fcab8410540"}
# DESIGN section 2.6: among the linked and build-host crates, exactly these have a build script.
BUILD_SCRIPTS = {"libc", "ring", "rustls"}
# harness-onion contract files R10 holds, byte-exact, registered in harness-onion's operator -> harness-engineering
# buildArtifact edge record (owner decision Q-HE2-A; the two EFFECT_GATE programs in its record v2, MET-ENFORCE-025,
# pinned at the published digests); provenance in contracts/PROVENANCE.md. HE-003A2 (DESIGN section 2, owner decision
# Q-A2-1 (a)): the seccomp-v4 EFFECT_GATE programs of its record v3 (MET-ENFORCE-029) join them and are the ones the seal
# embeds; the seccomp-v3 ones stay pinned, held but no longer embedded (17 files). HE-004A (DESIGN section 2, owner
# decision Q-HE4A-4 (a)): the two OBSERVER programs its record v2 and v3 register for HE-004 (MET-ENFORCE-025), which
# the observer's seal embeds (19 files). HE-003A3 (DESIGN section 2, owner decisions Q-A3-1..15 (a)): the I05 gate
# channel v4 README and vectors its record v4 registers for HE-003A3 (MET-ENFORCE-030, merged as fd362f9e), 21 files.
# HE-004B1 (DESIGN-B section 2, owner decision Q-HE4B-7 (a)): the ten I06 v2, I06 v1 and admission v3 files record v4
# registers for HE-004 (rows 34-43), 31 files. HE-004D1 (DESIGN-D1 section 2, G-D1-9): edge record v5's three HE-004D1
# rows (native-profile v4's schema, vectors and README) and its native-profile v3 schema row, held under the byte rule
# for the cross-version cases X12-X14 (owner decision Q-HE4D1-11 (a)), 35 files. HE-004D2 (DESIGN-D2 section 2, G-D2-1):
# edge record v6's five HE-004D2 rows (the native-profile v1 and v2 schemas, which check_migration pins, and I06 v3's
# vectors, criteria and README), read by the tests only, 40 files. HE-004D2 unit B1 (DESIGN-D2 sections 2 and 4, G-D2-1;
# owner decision Q-HE4D2-3 (a)): edge record v7's six HE-004D2 rows (native-profile v5's schema, which the capture
# validators load, its vectors and README, and the native-profile v1, v2 and v3 vectors the history replay reads), 46.
# HE-004-I01a unit U1 (DESIGN-I01A sections 3 and 12): edge record v8's two seccomp-v5 OBSERVER rows (harness-onion
# compiled filter programs v3, MET-ENFORCE-036), which the observer's seal embeds from now on; the seccomp-v3 OBSERVER
# programs stay pinned, held but no longer embedded (Q-P2-3 (a)), 48. Unit U6 (DESIGN-I01A section 10, Q-I01A-4 (a)):
# edge record v8's two I06 v4 rows (harness-onion MET-ENFORCE-039, the backend profile v4's criteria and vectors), read
# by the tests and by the role pin's constants check, 50. HE-004-I01A2, HE-004-I01a's unit U7 (DESIGN-I01A sections 3 and
# 7, Q-HE4I1-10 (a), Q-I01A-1): edge record v9's two rows (harness-onion MET-ENFORCE-040, the I01 wire's channel schema
# and vectors at providerCommit 108e6195), read by the tests only (the request replay), 52. HE-004-I01B1 (DESIGN-I01B rev
# 3 section 2, G-I01B-2; Q-I01B-26 (a)): edge record v10's four rows 69-72 (I01B_EDGE_V10_ROWS: the I01 digest contract's
# definitions, vectors and README, published by MET-ENFORCE-041 and merged at 2043cc27, and the proxy-contract vectors at
# providerCommit 33de300c), read by the tests only (the digest replay), none embedded, 56. HE-004-I01B4 (DESIGN-I01B4
# rev 2 sections 1.1 and 1.2, G-I01B-2; Q-I01B4-2 and Q-I01B4-3): edge record v11's seven rows 73-79
# (I01B_EDGE_V11_ROWS: the I01 digest contract v2's definitions, vectors and README, published by MET-ENFORCE-042 and
# merged at f9882c1a, and admission v4's README, vectors and sealed planeon-a2.json and profile v2's vectors at
# providerCommit 675daccb), read by the tests only (the digest, render and PV replays); v10's rows 69-72 and admission
# v3's rows 41-43 stay held and pinned; none embedded, 63. HE-005A (DESIGN-HE005 revision 5 sections 2 and 4; MON-HE005A-
# PLAN2): edge record v11's four seccomp-v3 rows for HE-005 (artifacts 17, 18, 29 and 30: harness-onion compiled filter
# programs, MET-ENFORCE-025, BYTE_IDENTICAL, REGISTERED_BEFORE_USE), the BROKER programs the broker's seal embeds
# (BROKER_PROGRAMS) and the WORKER programs held for HE-005C, 67. HE-005B (DESIGN-HE005 revision 5 section 4, HE-005B;
# MON-HE005B-PLAN): edge record v12's two rows 80 and 81 (harness-onion MET-REPAIR-014's broker handoff inputs at
# providerCommit 8f3cc3a8, BYTE_IDENTICAL, REGISTERED_BEFORE_USE, consumer HE-005B), the I02/I03 channel schema, which
# crates/broker/src/i02.rs embeds, and its vectors, read by the tests only, 69. HE-003A4: edge record v15's two rows, I05
# v5's README and vectors (harness-onion MET-035, BYTE_IDENTICAL, REGISTERED_BEFORE_USE), read by the tests only, 71.
CONTRACTS = {
    "contracts/i05-v1/README.md": "dc9aa22017b2cdf71f886fb7890aff3f6e7095b9afc25bd37645cb0dee23b498",
    "contracts/i05-v2/README.md": "1cb07cef90b0881c42370d8bbaeea08c6abc48478bed3939286b651601d2cca3",
    "contracts/i05-v3/README.md": "f82f43330125640d3ac946d2afc9a1804a21e5e60a7ac4b94e5d6cb6ed2ea3aa",
    "contracts/i05-v3/channel.schema.json": "3bfee13c9d32e82fe5ab908eb6f716bc11881f9d57b324f8ea4a21a3ad35356f",
    "contracts/i05-v3/outcome-mapping.json": "4466f379f1cc669e047cffd8afa5fa88b2cc7648a51e2d38b17f0bd5e2252a3a",
    "contracts/i05-v3/vectors.json": "ab75d86fe54ade7ee2695ef84b200d0473e14e4112e64e7702032593658763ed",
    "contracts/i05-v3-supplement/vectors.json": "1c00bdb3ea112af6098a09158cce3e4a7a6098c9670f490ead4ca65d8bdbb5ac",
    "contracts/i05-v4/README.md": "b0af1f8784c7e9bcdd3793a1002d1000e222a13e5a7613b50b04ce5a116ed04d",
    "contracts/i05-v4/vectors.json": "f314610f7ee3feb08533cb535f0a4c19fc991384b852b99a50a1646b0739b1e9",
    "contracts/i05-v5/README.md": "1c301d53ae03734e2a9b1023ddc7c156f530515bbc49482dccb56da19458dfb6",
    "contracts/i05-v5/vectors.json": "5ef9725e6331ffeae69dce5b20a57c8d7aba3425d37ee55aa5a6fa00cd910e52",
    "contracts/i07-v1/README.md": "9e5cb3d1023bc12b9e2643ae42dde5a87640cf04fc8ac1aa88350c65b12ba2dc",
    "contracts/i07-v2/README.md": "cde20d7fee8661cd9314350849870fe5b0838b7914a60237d0eeb1f5dca39d39",
    "contracts/i07-v3/README.md": "a8c51a725b99d84351aba7a326196e7078c239ba4e28d3eaec1cf09fb3dca43d",
    "contracts/i07-v3/channel.schema.json": "c68721a1002fccc7d6e59eeee9016a0a0f4a7428fad714e5a3d90a362d30ce09",
    "contracts/i07-v3/policy-kinds.json": "4e427204b89959cb855d8641c3fa6f95d358b0b6a6a7730bfc7776adc4a173c0",
    "contracts/i07-v3/vectors.json": "c4c24c5ff15618aa2f0fe0f016011359bc4316220c6e40d5168f9ee24b6f736d",
    "contracts/seccomp-v3/EFFECT_GATE.aarch64.bpf": "0ccbd7d090212fe52d366a2d68515670de40557cbc6fd07531653b404bb7105a",
    "contracts/seccomp-v3/EFFECT_GATE.x86_64.bpf": "ee85e9d225ad687aec82f83cb7d7c1be95f16df5f68eec5b56ee913d6cd86115",
    "contracts/seccomp-v4/EFFECT_GATE.aarch64.bpf": "8de80a2b597b84d9f5ace818e76ef15d4b15a5b02013bb479ca4fdf73df3d044",
    "contracts/seccomp-v4/EFFECT_GATE.x86_64.bpf": "4e516f1682098c90edd568f8f214d3de01b404a2c144104596fc4e3262f6e7a3",
    "contracts/seccomp-v3/OBSERVER.aarch64.bpf": "d31c841042de456bb784e8412f61429be7700aea2ffa508af2637283ebcb3707",
    "contracts/seccomp-v3/OBSERVER.x86_64.bpf": "e793aae5ad04a7c82a67d3f102b837064e645a585b83ace0586169a1746eb25a",
    "contracts/seccomp-v5/OBSERVER.aarch64.bpf": "887bf07824d7c1e6ec6db991473935d31500e0c78fac345058972a0f777ad184",
    "contracts/seccomp-v5/OBSERVER.x86_64.bpf": "a20d2a956393b3af72799eaad5fa2c4a3cd82f38bf3842c0dea7c42012e525b9",
    "contracts/i06-v2/vectors.json": "1a5e168f0d8fff233f5072b1440e75a633b38e428f87b2893a96e579122a430e",
    "contracts/i06-v2/criteria.json": "026206c57d3025c0f0129b6615e46c83d5a8000ddc3288f000a1fe4570050cda",
    "contracts/i06-v2/README.md": "553880b957586dbfa50eabc4a99d51735eef2a1b0a82641ea51d8e3ea8cf72eb",
    "contracts/i06-v1/identity-closure.json": "0a9b82ffa2d63bf48a8850574cdf3ece02bf1913f33a72cbb96ed30a40f1f3bb",
    "contracts/i06-v1/writer-inventory.json": "8e6b3b7565cfc93a61162b84d740cffb2871eb66ab85e8c4e80ac813f1af3077",
    "contracts/i06-v1/upstream-bootstrap-rbac-v1.37.1.json":
        "7529c2a713af2fb90163175924c264d95f4242d7e0c26b1452c77febb13ed50e",
    "contracts/i06-v1/README.md": "ccf952d40b4f6229c0cdea79f976253cd4abb19438c1eebc5794e748a708e4b7",
    "contracts/admission-v3/vectors.json": "a3e2dc9818742ae2188e0e83cf91bb833be836115975b3fb23d5f280f6928cc1",
    "contracts/admission-v3/README.md": "c3106482b4ff79649cbef7c65797c6fcd6b64f8419e871ae7d89eecad3ff98ab",
    "contracts/admission-v3/admission-manifests/planeon-a2.json":
        "1096b3cc71c4fe6b5a17ed61e8bf8c17ee17fcf52b192503534d60aed9ce4741",
    "contracts/native-profile-v4/qualification.schema.json":
        "c3e91c087ebc6a13e8a96a066f80710ac968c8def434d1d1b97415811715ed10",
    "contracts/native-profile-v4/vectors.json": "dede64ab3202a9e28094f062b5dad868c13ca02423e2380af8666ecf2e7a86e6",
    "contracts/native-profile-v4/README.md": "a4205a5388dc83827bb39670bcc9477b030f29829128abf19f7578321c170174",
    "contracts/native-profile-v3/qualification.schema.json":
        "ae5cbb6aa39f4edfa2d9919f25e55bad9ab214a99ca927c5afe7e2d943946ac5",
    "contracts/native-profile-v1/qualification.schema.json":
        "bef248bfa82b234124c014f98e40c5791bced3171bb118b7ed1bb7b8daaf95c3",
    "contracts/native-profile-v2/qualification.schema.json":
        "55bd641fd229f21e04ec00813bcfe600890584e982e290a210720ac5cb160ab0",
    "contracts/i06-v3/vectors.json": "4752b648abdd82d21ea622a1b26c721143577478c0a2491204e0d584c1d6f081",
    "contracts/i06-v3/criteria.json": "752533c57b5f93e4c4158a9c17b52eb88d236a3632ab0b66b669e8f8041f57c7",
    "contracts/i06-v3/README.md": "9ee406f43060f266a7b5dd2679aa8352f0815584c45e33d0ab193ea7f90c0c77",
    "contracts/native-profile-v5/qualification.schema.json":
        "70bda12463cee83301bc10fa6285023dc0e07b281a87ca70d44ec746cf262113",
    "contracts/native-profile-v5/vectors.json": "b630c362b20bfa7b362bb2ee28734a403303a0dc54b2d627c11a332b226333a1",
    "contracts/native-profile-v5/README.md": "76b584ca769f0afdd5142fcf3f96e3b5b2d053a172d5713f970dc77594e77692",
    "contracts/native-profile-v1/vectors.json": "cd1be009b721bb596887335184a33ab8e1f24aed8215477b63e28f058110748f",
    "contracts/i06-v4/criteria.json": "10aa3a8fe08a930e3a4a13f7a11b38404cd82bd1a12164a40ef13141af37d09a",
    "contracts/i06-v4/vectors.json": "27aba3bf7296a08b90adef1663d6498fda9ae98499707d0c0950aa6c4ba14eb7",
    "contracts/native-profile-v2/vectors.json": "6d58d1f36b7bce5739b94dd89512d358b96878c70e1de7cf8f399050b881b396",
    "contracts/native-profile-v3/vectors.json": "14af47a69c972039294be8659c31332acd5326bfb0a3a38384a2c6bf9d11fe6d",
    "contracts/i01-v1/channel.schema.json": "fb69b77201d9b6275a19667a5f5770537f382ddb11309095733628c8430bdc0e",
    "contracts/i01-v1/vectors.json": "1bfb46776636f800e38ab6a8f94a0989aa38513fb4a28ef18e61e732a115c124",
    "contracts/i01-digests-v1/definitions.json": "086692065cfc9da101f770fa39c50af2e2650a169595526e9860fc805478c2aa",
    "contracts/i01-digests-v1/vectors.json": "bd9f04bd04fcccc584bcab341ec649bcead567fe349c57e30958eaaf2ea64f84",
    "contracts/i01-digests-v1/README.md": "e393dd11c75f527829bb6522c5643cb593b6dc67e2788f5e280ce9de0f4166ae",
    "contracts/i01-v1/proxy-contract-vectors.json": "edf32ddf992e06e8786fd331affdb4d2ecd5538ca874d52c37439386793a8eb7",
    "contracts/i01-digests-v2/definitions.json": "fef08fddfb94e06eeff5bc4bdaf37246f9142fd072dd6427f629350c8d5cb2f2",
    "contracts/i01-digests-v2/vectors.json": "68eab4709431f73ce6f977aad7e5a087dccf9b5635c4ce04b8c08387bdce2594",
    "contracts/i01-digests-v2/README.md": "fbb28445c5ec35bbf65bec5d852bd94de8b7c4acf8d2c239ee234e00c10d6090",
    "contracts/admission-v4/README.md": "f7794aa857aa50800f05b651f7b0a56eda7407f67855bc2f0437b27b3fe297fa",
    "contracts/admission-v4/vectors.json": "5706b1a8df5cabd978caa219400b40a9c4ef6cbdbca8ea2f7c6f69b69474301c",
    "contracts/admission-v4/admission-manifests/planeon-a2.json":
        "92c21612304cb704d13b506c1ae885d62a47c01f0ed0d284affe563aa1868e32",
    "contracts/i01-v2/proxy-profile-v2-vectors.json":
        "011a650bcd2a11f2eaeba531693f3e7ee9c30c1f6ede2d5ecf87919f206affcc",
    "contracts/seccomp-v3/BROKER.aarch64.bpf": "bc9c5a3797277ca753b5168e8e55132e1878fed2a726de361fd7d80e0fababf8",
    "contracts/seccomp-v3/BROKER.x86_64.bpf": "95221bd0db753aa22ead2eb49eeac8dae3d24c3dad72811de86c9392f4894dcc",
    "contracts/seccomp-v3/WORKER.aarch64.bpf": "cc04a4710495d3794b0d295613a2f2bd330524a328cb6963a819565bac2acb40",
    "contracts/seccomp-v3/WORKER.x86_64.bpf": "5616c9099324e441674f8e589b6c705ae95f6a4a697f10e761565d0735689d45",
    "contracts/broker-handoff-v1/channel.schema.json":
        "e7e9558fb50b7ba804222065734d1d4fb4694327bb2427a34ef8dffc945d56f9",
    "contracts/broker-handoff-v1/vectors.json": "80d8da953c41ef544ecf0cd4a0f62b98316b018bfbdc39c550c320f68ab603c4",
}
# HE-004-I01B1 DESIGN-I01B rev 3 sections 2 and 6 (G-I01B-2): edge record v10's rows 69-72, each file's row, provider
# path and sha256 (status REGISTERED_BEFORE_USE, relation BYTE_IDENTICAL, mode 100644, consumer packet HE-004-I01B).
I01B_EDGE_V10_ROWS = {
    "contracts/i01-digests-v1/definitions.json":
        (69, "architecture/policy-observation-digests/definitions.json",
         "086692065cfc9da101f770fa39c50af2e2650a169595526e9860fc805478c2aa"),
    "contracts/i01-digests-v1/vectors.json":
        (70, "architecture/policy-observation-digests/vectors.json",
         "bd9f04bd04fcccc584bcab341ec649bcead567fe349c57e30958eaaf2ea64f84"),
    "contracts/i01-digests-v1/README.md":
        (71, "architecture/policy-observation-digests/README.md",
         "e393dd11c75f527829bb6522c5643cb593b6dc67e2788f5e280ce9de0f4166ae"),
    "contracts/i01-v1/proxy-contract-vectors.json":
        (72, "architecture/proxy-contract-inputs/vectors.json",
         "edf32ddf992e06e8786fd331affdb4d2ecd5538ca874d52c37439386793a8eb7"),
}
# HE-004-I01B4 DESIGN-I01B4 rev 2 sections 1.1 and 5 (G-I01B-2, the I01B4 set): edge record v11's rows 73-79, in
# I01B_EDGE_V10_ROWS' form (status REGISTERED_BEFORE_USE, relation BYTE_IDENTICAL, mode 100644, consumer packet
# HE-004-I01B4).
I01B_EDGE_V11_ROWS = {
    "contracts/i01-digests-v2/definitions.json":
        (73, "architecture/policy-observation-digests-v2/definitions.json",
         "fef08fddfb94e06eeff5bc4bdaf37246f9142fd072dd6427f629350c8d5cb2f2"),
    "contracts/i01-digests-v2/vectors.json":
        (74, "architecture/policy-observation-digests-v2/vectors.json",
         "68eab4709431f73ce6f977aad7e5a087dccf9b5635c4ce04b8c08387bdce2594"),
    "contracts/i01-digests-v2/README.md":
        (75, "architecture/policy-observation-digests-v2/README.md",
         "fbb28445c5ec35bbf65bec5d852bd94de8b7c4acf8d2c239ee234e00c10d6090"),
    "contracts/admission-v4/README.md":
        (76, "architecture/admission-semantics-v4/README.md",
         "f7794aa857aa50800f05b651f7b0a56eda7407f67855bc2f0437b27b3fe297fa"),
    "contracts/admission-v4/vectors.json":
        (77, "architecture/admission-semantics-v4/vectors.json",
         "5706b1a8df5cabd978caa219400b40a9c4ef6cbdbca8ea2f7c6f69b69474301c"),
    "contracts/admission-v4/admission-manifests/planeon-a2.json":
        (78, "architecture/admission-semantics-v4/admission-manifests/planeon-a2.json",
         "92c21612304cb704d13b506c1ae885d62a47c01f0ed0d284affe563aa1868e32"),
    "contracts/i01-v2/proxy-profile-v2-vectors.json":
        (79, "architecture/proxy-profile-v2/vectors.json",
         "011a650bcd2a11f2eaeba531693f3e7ee9c30c1f6ede2d5ecf87919f206affcc"),
}
# HE-004-I01B4 G-I01B4-1, the absence clause (DESIGN-I01B4 rev 2 section 5; Q-I01B4-5; I4D-1, I4D-2): profile v2's
# schema by name and by file sha256 (the v2 model's PROFILE_SCHEMA, harness-onion
# scripts/policy_observation_digests_v2.py:150-151, not registered and not vendored); row 79's file, its one reader
# and the number of its distinct negative expect texts; and the names a profile v2 validator would take: clause (c)'s
# fn and mod names, clause (c1)'s identifiers and clause (c2)'s file-name part, each read case-insensitively with
# underscores removed (and hyphens, in a path). A `const` followed by `fn`, `unsafe`, `extern` or `async` is a qualifier,
# not an item, so `[pub] const [unsafe|extern ".."] fn NAME` is read as the fn NAME (PR review round 1, R1-1).
PROFILE_V2_SCHEMA_NAME = "profile.schema.json"
PROFILE_V2_SCHEMA_SHA256 = "e5ef3c3d112bce97d94da4b465b52feb69935a144f26dd711440acd6c67ad592"
I01B4_ROW79 = "contracts/i01-v2/proxy-profile-v2-vectors.json"
I01B4_ROW79_READER = "crates/observer/tests/observer_i01_digest_replay.rs"
I01B4_ROW79_TEXTS = 28
I01B4_FN_MOD_NAMES = ("validate_profile", "precondition")
I01B4_FN_MOD_PART = "profile_v2"
I01B4_ITEM_NAMES = ("validateprofile", "precondition", "preconditions")
I01B4_ITEM_PART = "proxyprofilev2"
I01B4_PATH_PART, I01B4_PATH_EXEMPT = "profilev2", "nativeprofile"
I01B4_ITEM = re.compile(r"\b(?:(fn|mod|struct|enum|trait|type|const(?!\s+(?:fn|unsafe|extern|async)\b)|static)\s+"
                        r"(?:mut\s+)?|(macro_rules)\s*!\s*)(?:r#)?([A-Za-z_]\w*)")
# HE-004D2 DESIGN-D2 section 2 (G-D2-2): the registered files crates/observer/src/contracts.rs may embed (I06 v1's
# closure, inventory and bootstrap RBAC, B1's; native-profile v4's schema, D1's, G-D1-16's one exempt span, now the record
# validator's; native-profile v5's schema, unit B1's, the capture validators'). Every other registered file is read by
# the tests only.
OBSERVER_EMBEDDED_CONTRACTS = ("contracts/i06-v1/identity-closure.json", "contracts/i06-v1/writer-inventory.json",
                               "contracts/i06-v1/upstream-bootstrap-rbac-v1.37.1.json",
                               "contracts/native-profile-v4/qualification.schema.json",
                               "contracts/native-profile-v5/qualification.schema.json")
# HE-004D2 DESIGN-D2 sections 4.1 and 12 (G-D2-3, G-D1-9 generalised): the schema constants of contracts.rs, each defined
# there once and named once in capture_schema.rs, inside CaptureSchema::embedded, and nowhere else.
NATIVE_PROFILE_SCHEMAS = ("NATIVE_PROFILE_V4_SCHEMA", "NATIVE_PROFILE_V5_SCHEMA")
ACCEPTED = ("ACCEPTED_AND", "ACCEPTED_OR", "ALLOWED_EXCEPTION_EXPRESSION", "DEFAULT_ALLOWED")
MACHINE = {"x86_64-unknown-linux-musl": 62, "aarch64-unknown-linux-musl": 183}
RELATIVE = {"x86_64-unknown-linux-musl": 8, "aarch64-unknown-linux-musl": 1027}
FORBIDDEN_SOURCE = ("available_parallelism", "current_exe", "current_dir", "env::var", "var_os", "vars", "/proc", "/sys")
HOST_PATHS = (b"/Users/", b"/opt/planeon/", b"/private/tmp/", b"/private/var/")
# HE-002C DESIGN section 9: the crates EFFECT_GATE will link, checked over their non-test sources (src/). HE-003D
# DESIGN section 5 (O4): the gate binary's own crate joins them.
LINKED_CRATES = ("crates/effect-gate", "crates/gate-sys", "crates/i05-protocol", "crates/gate-tls", "crates/gate")
# HE-004A DESIGN-A section 6 (D2-4): planeon-observer links exactly its own crate and gate-sys (a closure check), and the
# observer's crate joins every scan of the linked crates' sources (gate-sys is already among them). HE-004B1 DESIGN-B
# sections 3 and 6 (owner decision Q-HE4B-6 (a)): it links i05-protocol too, which every linked-crate scan already
# reads (LINKED_CRATES); the closure check and the SBOM's workspace set follow.
OBSERVER_CRATE = "crates/observer"
# HE-004D1 DESIGN-D1 sections 3 and 19 (G-D1-1; owner decision Q-HE4D1-4 (a)): observer-sys, the observer's std-only
# kernel-read crate, joins planeon-observer's closure and every linked-crate scan; its manifest has no dependency.
OBSERVER_SYS = "crates/observer-sys"
OBSERVER_SYS_LIB = "crates/observer-sys/src/lib.rs"
OBSERVER_SYS_KERNEL = "crates/observer-sys/src/kernel.rs"
# HE-005A0 (DESIGN-HE005 revision 5 section 4, HE-005A step A0; owner decision Q-HE5-11 (a); MON-HE005A-PLAN): role-seal,
# the observer's role-neutral seal helpers and engine moved into their own std-only crate over gate-sys, joins
# planeon-observer's closure (so the SBOM's workspace set too), every linked-crate scan, the observer post-seal rule, the
# no-panic list and CRATE_ROOTS, and has its own rule (check_role_seal).
ROLE_SEAL = "crates/role-seal"
ROLE_SEAL_LIB = "crates/role-seal/src/lib.rs"
OBSERVER_LINKED_CRATES = (OBSERVER_CRATE, "crates/gate-sys", "crates/i05-protocol", OBSERVER_SYS, ROLE_SEAL)
# HE-005A (DESIGN-HE005 revision 5 section 4, HE-005A; H5D-12; MON-HE005A-PLAN2): planeon-broker, a library and a binary
# in the observer's form, links exactly its own crate, role-seal and gate-sys (an exact-set check, check_workspace_shape),
# and its crate joins every linked-crate scan; its five sources are named here. HE-005B (DESIGN-HE005 revision 5
# section 4, HE-005B; H5D-12; MON-HE005B-PLAN, Q-HE5B-6 (a)): i05-protocol joins the closure, unchanged, for its
# JSON, SHA-256, base64 and schema items in the broker's pure I02, I03 and I05-client modules (no client codec goes
# into it), so the set is exactly crates/broker, crates/role-seal, crates/gate-sys and crates/i05-protocol.
BROKER_CRATE = "crates/broker"
BROKER_LIB = "crates/broker/src/lib.rs"
BROKER_MAIN = "crates/broker/src/main.rs"
BROKER_SEAL_RS = "crates/broker/src/seal.rs"
BROKER_STATUS = "crates/broker/src/status.rs"
BROKER_LINUX_LISTEN = "crates/broker/src/linux_listen.rs"
# HE-005C (DESIGN-HE005 revision 5 section 4, HE-005C; the frozen seam note DESIGN-HE005.SEAM-C revision 4 section 1,
# with its errata MON-SEAM-E1..E3; the HE-005C plan's G-HE5C-7): broker-sys, the hand-written raw module (std only, one
# audited file raw.rs, one foreign item), joins planeon-broker's closure and every linked-crate scan; the broker's
# signed configuration (config.rs, signed_config.rs, the key file) and its lifecycle files are named here.
BROKER_SYS_CRATE = "crates/broker-sys"
BROKER_SYS_LIB = "crates/broker-sys/src/lib.rs"
BROKER_SYS_RAW = "crates/broker-sys/src/raw.rs"
BROKER_CONFIG = "crates/broker/src/config.rs"
BROKER_SIGNED_CONFIG = "crates/broker/src/signed_config.rs"
BROKER_SIGNER_KEY = "crates/broker/config-signer.pub"
BROKER_LIFECYCLE = "crates/broker/src/lifecycle"
BROKER_OPS = "crates/broker/src/lifecycle/ops.rs"
BROKER_OUTCOME = "crates/broker/src/lifecycle/outcome.rs"
BROKER_SEAMS = "crates/broker/src/lifecycle/seams.rs"
BROKER_RUN = "crates/broker/src/lifecycle/run.rs"
BROKER_LEAF = "crates/broker/src/lifecycle/leaf.rs"
BROKER_PROC = "crates/broker/src/lifecycle/proc.rs"
BROKER_SPAWN = "crates/broker/src/lifecycle/spawn.rs"
BROKER_CLOCK = "crates/broker/src/lifecycle/clock.rs"
BROKER_W6 = "crates/broker/src/lifecycle/w6.rs"
BROKER_NP9 = "crates/broker/src/lifecycle/np9.rs"
BROKER_LIFECYCLE_NAMES = ("mod", "outcome", "ops", "seams", "text", "wait", "hold", "w6", "np9", "run", "leaf", "proc",
                          "spawn", "clock")
BROKER_LIFECYCLE_FILES = tuple("%s/%s.rs" % (BROKER_LIFECYCLE, name) for name in BROKER_LIFECYCLE_NAMES)
BROKER_LINKED_CRATES = (BROKER_CRATE, ROLE_SEAL, "crates/gate-sys", "crates/i05-protocol", BROKER_SYS_CRATE)
SCANNED_CRATES = LINKED_CRATES + (OBSERVER_CRATE, OBSERVER_SYS, ROLE_SEAL, BROKER_CRATE, BROKER_SYS_CRATE)
OBSERVER_MAIN = "crates/observer/src/main.rs"
OBSERVER_LIB = "crates/observer/src/lib.rs"
GATE_MAIN = "crates/gate/src/main.rs"
GATE_CONFIG = "crates/effect-gate/src/gate_config.rs"
SIGNED_CONFIG = "crates/gate-tls/src/signed_config.rs"
# HE-003D DESIGN section 5 (O4, the STARTUP_EXCEPTIONS pattern): the binary's exit, std::process::ExitCode, is allowed
# only as this one use declaration of main.rs (whitespace around its tokens ignored), removed once before the
# LINKED_FORBIDDEN scan; a second one, another std::process item or another file still refuses. No std::env (no argv).
EXIT_USE = "use std::process::ExitCode;"
LINKED_EXCEPTIONS = {GATE_MAIN: ((EXIT_USE, re.compile(r"\buse\s+std::process::ExitCode\s*;")),),
                     # HE-004A DESIGN-A section 6: the observer binary's exit, the same single allowance.
                     OBSERVER_MAIN: ((EXIT_USE, re.compile(r"\buse\s+std::process::ExitCode\s*;")),),
                     # HE-005A: the broker binary's exit, the same single allowance.
                     BROKER_MAIN: ((EXIT_USE, re.compile(r"\buse\s+std::process::ExitCode\s*;")),)}
# HE-003D DESIGN section 5 (O2; D1-3, D2-2): the seal-order grammar over main.rs read without comments. Exactly one
# `#[cfg(target_os = "linux")] fn main() -> ExitCode` (and at most one non-Linux stub that only returns status::NOT_LINUX);
# its body starts with `let <name> = match seal_stage1() {`; between that `seal_stage1(` and the single `seal_stage2(`
# only identifiers, paths, literals, `::`, `=>`, `=`, `&`, `,`, `;`, braces and parentheses, the keywords let, match and
# return, the calls below (status::seal( only as the argument of ExitCode::from( ), the patterns Ok( and Err(, and
# tuple-variant patterns (an upper-case last segment whose parentheses close straight into `=>`): no method call,
# closure, macro, `?` or other call.
SEAL_CALLS = ("signed_config::load", "GateConfig::parse", "ExitCode::from", "status::seal", "Ok", "Err")
LINUX_MAIN = re.compile(r'#\s*\[\s*cfg\s*\(\s*target_os\s*=\s*"linux"\s*\)\s*\]\s*fn\s+main\s*\(\s*\)\s*->\s*ExitCode\s*\{')
LINUX_MAIN_CODE = re.compile(r'#\s*\[\s*cfg\s*\(\s*target_os\s*=\s*""\s*\)\s*\]\s*fn\s+main\s*\(\s*\)\s*->\s*ExitCode\s*\{')
OTHER_MAIN = re.compile(r'#\s*\[\s*cfg\s*\(\s*not\s*\(\s*target_os\s*=\s*"linux"\s*\)\s*\)\s*\]\s*fn\s+main\s*\(\s*\)\s*->\s*'
                        r'ExitCode\s*\{\s*ExitCode\s*::\s*from\s*\(\s*status\s*::\s*NOT_LINUX\s*\)\s*\}')
FN_MAIN = re.compile(r"\bfn\s+main\b")
STAGE1_BINDING = re.compile(r"\s*let\s+([A-Za-z_]\w*)\s*=\s*match\s+seal_stage1\s*\(\s*\)\s*\{")
# PR review round 1, R1-1 (Q-HE3D-R1 (a)): the whole stage-2 statement, exactly (comments removed, whitespace free):
# `let <n> = match seal_stage2(<stage-1 binding>) { Ok(<x>) => <x>, Err(<e>) => return ExitCode::from(status::seal(&<e>)), };`
# so no code runs in its argument (before the second stage) or in either arm.
STAGE2_STATEMENT = re.compile(
    r"\blet\s+([A-Za-z_]\w*)\s*=\s*match\s+seal_stage2\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\{\s*Ok\s*\(\s*([A-Za-z_]\w*)\s*\)\s*=>"
    r"\s*([A-Za-z_]\w*)\s*,\s*Err\s*\(\s*([A-Za-z_]\w*)\s*\)\s*=>\s*return\s+ExitCode\s*::\s*from\s*\(\s*status\s*::\s*seal\s*"
    r"\(\s*&\s*([A-Za-z_]\w*)\s*\)\s*\)\s*,?\s*\}\s*;")
# R1-2: main.rs's exact imports (path, rename) as a multiset: the top level's and serve's in-body ones; its only items
# are the Linux main, the non-Linux stub and serve; its only attributes are these three (whitespace removed).
MAIN_USES = tuple(sorted(
    [(("std", "process", "ExitCode"), None), (("effect_gate", "status"), None)]
    + [(("effect_gate", name), None) for name in ("seal_stage1", "seal_stage2", "GateConfig", "Sealed")]
    + [(("gate_tls", "signed_config", "self"), None), (("gate_tls", "signed_config", "LoadError"), None)]
    + [(("effect_gate", "file_store", "fstat_device"), None), (("effect_gate", "linux_os", "LinuxOs"), None)]
    # HE-003A3 (DESIGN section 5, D2-2): the observation's roots, its Linux reads and the driver.
    + [(("effect_gate", "linux_os", "KernelRoots"), None), (("effect_gate", "linux_os", "LinuxKernelReads"), None),
       (("effect_gate", "KernelObserver"), None)]
    + [(("effect_gate", "linux_net", name), None) for name in ("LinuxConnector", "LinuxStreams", "NetTable")]
    + [(("effect_gate", name), None) for name in ("ExpectedPeers", "FileStores", "ListenerPlan", "Owner", "PolicyGate",
                                                  "Stores", "Substrate")]
    + [(("gate_tls", name), None) for name in ("client_config", "credentials", "server_config", "Exchange", "I04Server",
                                               "UpstreamClient")]))
MAIN_FUNCTIONS = ["main", "main", "serve"]
MAIN_ATTRIBUTES = ("#![forbid(unsafe_code)]", '#[cfg(target_os="linux")]', '#[cfg(not(target_os="linux"))]')
MAIN_ITEMS = re.compile(r"(?<!')\b(mod|struct|enum|union|trait|type|impl|const|static|macro_rules|macro|extern)\b")
# HE-004A DESIGN-A sections 5 and 6 (D2-3): the observer's main.rs is held to the same grammar with its own parameters
# (check_seal_order's `site`): no configuration file, between the stages only the stage-1 statement's own arms
# (SEAL_CALLS without the configuration's two calls), its own pinned imports, two `fn main` and no other function. Beyond
# the gate's rules (`adjacent`): the stage-1 statement is exact, `let <n> = match seal_stage1() { Ok(<x>) => <x>, Err(<e>)
# => return ExitCode::from(status::seal(&<e>)), };`, the stage-2 statement follows it with nothing between, and after it
# comes exactly the tail OBSERVER_TAIL, which closes main: nothing but the not-yet-serving exit runs under the filter.
STAGE1_STATEMENT = re.compile(
    r"\s*let\s+([A-Za-z_]\w*)\s*=\s*match\s+seal_stage1\s*\(\s*\)\s*\{\s*Ok\s*\(\s*([A-Za-z_]\w*)\s*\)\s*=>\s*"
    r"([A-Za-z_]\w*)\s*,\s*Err\s*\(\s*([A-Za-z_]\w*)\s*\)\s*=>\s*return\s+ExitCode\s*::\s*from\s*\(\s*status\s*::\s*seal\s*"
    r"\(\s*&\s*([A-Za-z_]\w*)\s*\)\s*\)\s*,?\s*\}\s*;")
# HE-004C DESIGN-C sections 14 and 15 (G5, D1-1): the tail becomes exactly `ExitCode::from(serve(&<the stage-2
# binding>))`, which closes main (the binding is the stage-2 statement's own name, filled in at check time); main.rs's
# functions are the two main and serve, and its pinned imports gain Sealed (serve's signature) and serve's in-body ones.
OBSERVER_TAIL = r"\s*ExitCode\s*::\s*from\s*\(\s*serve\s*\(\s*&\s*%s\s*\)\s*\)\s*\}"
OBSERVER_SEAL_CALLS = ("ExitCode::from", "status::seal", "Ok", "Err")
OBSERVER_MAIN_USES = tuple(sorted(
    [(("std", "process", "ExitCode"), None), (("planeon_observer", "status"), None)]
    + [(("planeon_observer", name), None) for name in ("seal_stage1", "seal_stage2", "Sealed")]
    + [(("planeon_observer", "config", "self"), None), (("planeon_observer", "config", "ObserverConfig"), None)]
    + [(("planeon_observer", name), None) for name in ("credentials", "observe", "signed_config", "utc")]
    + [(("planeon_observer", "linux_net", "LinuxWire"), None), (("planeon_observer", "snapshot", "Closure"), None)]
    + [(("planeon_observer", "tls", name), None) for name in ("client_config", "time_provider")]
    # HE-004D1 DESIGN-D1 section 17.3 (G-D1-8): serve's in-body imports of the capture setup.
    + [(("planeon_observer", "capture", "CaptureEngine"), None), (("planeon_observer", "capture_schema", "CaptureSchema"), None),
       (("planeon_observer", "enrolled", "self"), None), (("planeon_observer", "enrolled", "Enrolled"), None),
       (("planeon_observer", "linux_capture", "LinuxCapture"), None)]
    # HE-004-I01B2 (DESIGN-I01B2 rev 3 section 5): serve's import of the closed binding.
    + [(("planeon_observer", "i01_request", "I01Binding"), None)]))
GATE_SEAL_SITE = {"main": GATE_MAIN, "before": (GATE_CONFIG, SIGNED_CONFIG), "calls": SEAL_CALLS, "uses": MAIN_USES,
                  "functions": MAIN_FUNCTIONS, "adjacent": False, "dir_file": SIGNED_CONFIG}
OBSERVER_SEAL_SITE = {"main": OBSERVER_MAIN, "before": (), "calls": OBSERVER_SEAL_CALLS, "uses": OBSERVER_MAIN_USES,
                      "functions": ["main", "main", "serve"], "adjacent": True}
# HE-005A (DESIGN-HE005 revision 5 section 4, HE-005A: "a BROKER seal-order site (D2-3 form)"; Q-HE5A-1 (a)): the broker's
# main.rs under the observer's parameters: stage 1 first and exact, nothing between the stages, the exact stage-2
# statement, then exactly `ExitCode::from(serve(&<the stage-2 binding>))`, which closes main; no configuration file read
# before the seal; its pinned imports, serve's two in-body ones included (the Linux listener and the unanswered loop);
# two fn main and fn serve. Both stages of the broker's seal.rs return its one SealError, so status::seal maps either.
# HE-005C (delta C3's G-HE5C-13, C3-3; Q-HE5C-1 (a)): a third site form beside the gate's and HE-005A's adjacent one.
# Stage 1's statement is exact; between the stages only the broker's configuration calls (BROKER_SEAL_CALLS), as exactly
# two statements, `let <d> = match signed_config::load() { Ok(<x>) => <x>, Err(LoadError::Read) => return
# ExitCode::from(status::CONFIG_READ), Err(LoadError::Signature(_)) => return ExitCode::from(status::CONFIG_SIGNATURE), };`
# and `let <c> = match BrokerConfig::parse(&<d>) { Ok(<y>) => <y>, Err(_) => return ExitCode::from(status::CONFIG_CHECK),
# };`, and nothing else; stage 2's statement is exact; then exactly `drop(<d>); ExitCode::from(serve(&<stage-2
# binding>, <c>))`, which closes main (the configured form). The broker's config.rs and signed_config.rs are its
# before-files, the latter with the site's one `use gate_sys::Dir;`. The imports gain the configuration's and serve's
# lifecycle ones.
BROKER_SEAL_CALLS = ("signed_config::load", "BrokerConfig::parse", "ExitCode::from", "status::seal", "Ok", "Err")
BROKER_MAIN_USES = tuple(sorted(
    [(("std", "process", "ExitCode"), None), (("planeon_broker", "status"), None)]
    + [(("planeon_broker", name), None) for name in ("seal_stage1", "seal_stage2", "Sealed", "serve_unanswered")]
    + [(("planeon_broker", "linux_listen", "LinuxI02"), None)]
    + [(("planeon_broker", "config", "BrokerConfig"), None), (("planeon_broker", "signed_config", "self"), None),
       (("planeon_broker", "signed_config", "LoadError"), None)]
    + [(("planeon_broker", "lifecycle", "leaf", "open_leaf"), None),
       (("planeon_broker", "lifecycle", "run", "derive_hold"), None),
       (("planeon_broker", "lifecycle", "run", "startup_run"), None),
       (("planeon_broker", "lifecycle", "seams", "BinderStandIn"), None),
       (("planeon_broker", "lifecycle", "seams", "QualifierStandIn"), None)]))
BROKER_SEAL_SITE = {"main": BROKER_MAIN, "before": (BROKER_CONFIG, BROKER_SIGNED_CONFIG), "calls": BROKER_SEAL_CALLS,
                    "uses": BROKER_MAIN_USES, "functions": ["main", "main", "serve"], "adjacent": False,
                    "configured": True, "dir_file": BROKER_SIGNED_CONFIG}
CONFIG_LOAD_STATEMENT = re.compile(
    r"\s*let\s+([A-Za-z_]\w*)\s*=\s*match\s+signed_config::load\s*\(\s*\)\s*\{\s*Ok\s*\(\s*([A-Za-z_]\w*)\s*\)\s*=>\s*"
    r"([A-Za-z_]\w*)\s*,\s*Err\s*\(\s*LoadError::Read\s*\)\s*=>\s*return\s+ExitCode::from\s*\(\s*status::CONFIG_READ\s*\)"
    r"\s*,\s*Err\s*\(\s*LoadError::Signature\s*\(\s*_\s*\)\s*\)\s*=>\s*return\s+ExitCode::from\s*\(\s*"
    r"status::CONFIG_SIGNATURE\s*\)\s*,?\s*\}\s*;")
CONFIG_PARSE_STATEMENT = (r"\s*let\s+([A-Za-z_]\w*)\s*=\s*match\s+BrokerConfig::parse\s*\(\s*&\s*%s\s*\)\s*\{\s*Ok\s*\(\s*"
                          r"([A-Za-z_]\w*)\s*\)\s*=>\s*([A-Za-z_]\w*)\s*,\s*Err\s*\(\s*_\s*\)\s*=>\s*return\s+"
                          r"ExitCode::from\s*\(\s*status::CONFIG_CHECK\s*\)\s*,?\s*\}\s*;")
CONFIGURED_TAIL = r"\s*drop\s*\(\s*%s\s*\)\s*;\s*ExitCode::from\s*\(\s*serve\s*\(\s*&\s*%s\s*,\s*%s\s*\)\s*\)\s*\}"
# G5's wiring rule (D1-1): in serve, read without comments and use declarations, the whitespace around `::` removed, each
# of these calls appears exactly once, in this order. HE-004D1 DESIGN-D1 section 17.3 (G-D1-8): twelve calls, the v2
# parse with the record's reference in place of the v1 parse, the capture schema, the record's read, the enrolled record
# and the capture roots joining them. HE-004-I01a DESIGN-I01A sections 6 and 12: thirteen, the enrolled record's server
# identity (`enrolled.server_identity(`) right after Enrolled::new and before the record moves into the capture engine
# (the I01 service's identity, which observe::run takes). HE-004-I01B2 (DESIGN-I01B2 rev 3 section 5, DIB section 3.3):
# fourteen, configuration v3's parse in place of the v2 parse, and the binding's one constructor fourth, right after the
# lifetime.
OBSERVER_WIRING = tuple((re.compile(pattern), name) for pattern, name in (
    (r"\bsigned_config::load\s*\(", "signed_config::load("),
    (r"\bObserverConfig::parse_v3\s*\(", "ObserverConfig::parse_v3("),
    (r"(?<![\w:])config::check_lifetime\s*\(", "config::check_lifetime("),
    (r"\bI01Binding::from_config\s*\(", "I01Binding::from_config("),
    (r"\bcredentials::observer_inputs\s*\(", "credentials::observer_inputs("),
    (r"(?<![\w:])client_config\s*\(", "client_config("), (r"\bCaptureSchema::embedded\s*\(", "CaptureSchema::embedded("),
    (r"(?<![\w:])enrolled::load_record\s*\(", "enrolled::load_record("), (r"\bEnrolled::new\s*\(", "Enrolled::new("),
    (r"(?<![\w:.])enrolled\s*\.\s*server_identity\s*\(", "enrolled.server_identity("),
    (r"\bLinuxWire::new\s*\(", "LinuxWire::new("), (r"\bLinuxCapture::new\s*\(", "LinuxCapture::new("),
    (r"\bClosure::embedded\s*\(", "Closure::embedded("), (r"(?<![\w:])observe::run\s*\(", "observe::run(")))
# The v1 parse no longer appears in serve (G-D1-8), nor, since HE-004-I01B2 (DIB section 3.3), the v2 parse.
OBSERVER_V1_PARSE = re.compile(r"\bObserverConfig::parse\s*\(")
OBSERVER_V2_PARSE = re.compile(r"\bObserverConfig::parse_with_record\s*\(")
# HE-004-I01A2 (HE-004-I01a PR review round 1, R1-5): serve maps LinuxWire::new's refusal through status::wire_setup (24
# for the poller, 31-34 for the I01 listener's steps) in exactly this match, so a return to one status for every setup
# refusal refuses (read without comments, the whitespace around `::` removed, any other spacing allowed).
WIRE_SETUP_MATCH = re.compile(r"\blet\s+wire\s*=\s*match\s+LinuxWire::new\s*\(\s*sealed\s*\)\s*\{\s*Ok\s*\(\s*wire\s*\)\s*"
                              r"=>\s*wire\s*,\s*Err\s*\(\s*error\s*\)\s*=>\s*return\s+status::wire_setup\s*\(\s*&\s*"
                              r"error\s*\)\s*,?\s*\}\s*;")
# HE-004D2 (G-D2-11; HE-004D1 PR review round 1, R1-5): the two Linux constructors in the spellings of a path to `new`:
# `LinuxWire::new`, `<LinuxWire>::new`, `< LinuxCapture >::new`, and (HE-004D2 PR review round 1, R1-7) empty generic
# arguments and a parenthesised type, `LinuxWire::<>::new`, `<(LinuxWire)>::new`, `<LinuxCapture<>>::new`, spaces allowed.
# serve also names each type only once (check_observer_serve); in the whole crate neither type is renamed with `as`,
# no `type` item names either (R2-1, R3-1), and each is named in code only in its own file and inside main.rs's serve
# (check_observer_capture_callers, R3-1), so no other spelling of the type's path reaches `new` a second time. A type
# item is read to its `;` at bracket depth 0 (R4-1). The two home files are pinned whole (OBSERVER_HOME_PINS, owner
# decision Q-D2-END), so no added associated fn, trait impl, alias, default or projection can give another route there
# (R2-2, R3-1, R4-2), and outside them and main.rs's serve the naming rule refuses any code naming either type. These
# rules are textual: serve's own control flow around its one counted construction (a loop, or a closure or iterator
# calling it more than once) is not read by them and stays code review's (PR review round 5, R5-1), beside R118's residual.
def constructor_call(name: str) -> re.Pattern:
    return re.compile(r"\b%s\b(?:\s*<\s*>)?(?:\s*\))*(?:\s*>)?(?:\s*::\s*<\s*>)?\s*::\s*new\b" % name)


LINUX_CAPTURE_NEW = constructor_call("LinuxCapture")
QUALIFIED_CONSTRUCTORS = ((constructor_call("LinuxWire"), "LinuxWire"), (LINUX_CAPTURE_NEW, "LinuxCapture"))
FN_SERVE = re.compile(r"\bfn\s+serve\s*\(")
SEAL_TOKEN = re.compile(r"\s*(::|=>|b\"\"|\"\"|''|[A-Za-z_]\w*|[0-9]\w*|[(){},;=&])")
SEAL_KEYWORDS = {"let", "match", "return"}
RUST_KEYWORDS = {"as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern", "fn",
                 "for", "gen", "if", "impl", "in", "loop", "mod", "move", "mut", "pub", "ref", "self", "Self", "static",
                 "struct", "super", "trait", "type", "union", "unsafe", "use", "where", "while", "yield", "box", "try",
                 "macro", "become", "do", "final", "override", "priv", "typeof", "unsized", "virtual", "abstract"}
# The socket and thread names refused in main.rs before `seal_stage2(` and in all of gate_config.rs and
# signed_config.rs (comments removed, whitespace around `::` removed). signed_config.rs reads its two files through
# gate-sys's read-only opener (DESIGN section 3.1; departure A2, accepted 2026-10-15), so exactly one statement
# `use gate_sys::Dir;` at the start of a line is removed there first; a second one, `pub use`, a group, a rename,
# another gate-sys path or a qualified `gate_sys::` expression still refuses.
BEFORE_SEAL_REFUSED = (r"\bgate_sys\b", r"\bPoller\b", r"\blisten_", r"\bconnect_", r"\bNetTable\b", r"\bLinuxOs\b",
                       r"\bLinuxConnector\b", r"\bstd::net\b", r"\bstd::thread\b", r"\bthread::",
                       # HE-003A3 (DESIGN section 5, D2-2): the observation's roots exist only after the seal.
                       r"\bKernelRoots\b",
                       # HE-004D1 DESIGN-D1 section 17.3 (G-D1-6): the capture roots too.
                       r"\bobserver_sys\b", r"\bLinuxCapture\b")
SIGNED_CONFIG_DIR = re.compile(r"(?m)^[ \t]*use\s+gate_sys::Dir\s*;")
# HE-003D DESIGN section 5 (D1-3, D2-6): gate-sys's socket modules are reached only from effect-gate's linux_os.rs and
# linux_net.rs (whose public constructors take &Sealed), which re-export nothing (no `pub use`), and from gate-sys.
# HE-004C DESIGN-C section 15 (G4, D1-14 (a) and (d)): the observer's one socket module, whose only constructor takes the
# observer's &Sealed (code review's, as for the gate); every other crates/observer source still refuses gate-sys's socket
# modules, which is why client.rs's Wire has its own portable types.
OBSERVER_LINUX_NET = "crates/observer/src/linux_net.rs"
# HE-004-I01a DESIGN-I01A sections 4 and 12 (Q-HE4I1-5 (a)): the observer's I01 listener file, the second socket file
# of the observer, built only inside LinuxWire::new (G-I01-6) and pinned whole (OBSERVER_HOME_PINS). Its pub(crate)
# API names only client.rs's portable types, Sealed and the data type Watched, so the R1-3 socket-item rule passes
# unchanged (Q-HE3D-R1 (a)).
OBSERVER_LINUX_LISTEN = "crates/observer/src/linux_listen.rs"
# HE-005A (DESIGN-HE005 revision 5 section 4, HE-005A: "the listener reached from one broker file"; MON-HE005A-PLAN2):
# the broker's I02 listener file is its one socket file, under the same rules (no pub use, the socket-item rule), so every
# other broker source refuses gate-sys's socket modules; SOCKET_CRATE_MODULES names it for the alias rule.
SOCKET_FILES = ("crates/effect-gate/src/linux_os.rs", "crates/effect-gate/src/linux_net.rs", OBSERVER_LINUX_NET,
                OBSERVER_LINUX_LISTEN, BROKER_LINUX_LISTEN)
SOCKET_MODULES = ("channel", "tcp")
SOCKET_TEXT = re.compile(r"\bgate_sys::(?:channel|tcp)\b")
PUB_USE = re.compile(r"\bpub\s*(?:\([^)]*\)\s*)?use\b")
# PR review round 1, R1-3 (Q-HE3D-R1 (a)): in SOCKET_FILES no `pub` (or `pub(..)`) type alias, const, static or fn
# signature names a gate-sys channel or tcp item (through an import, a module import or a qualified path), except these
# data types, which create nothing: the two listen errors and the borrowed view of an existing descriptor (today's
# `NetTable::listen_i04` returns a TcpListenError and `NetTable::watched`, pub(crate), a Watched).
SOCKET_DATA_TYPES = ("ListenError", "TcpListenError", "Watched")
PUB_ITEM = re.compile(r"\bpub\s*(?:\([^)]*\)\s*)?(?:(?:unsafe|const|async|extern)\s+(?:\"\"\s*)?)*(fn|type|const|static)\b")
# PR review round 2, R2-1 (Q-HE3D-R2 (a)): also in SOCKET_FILES, no private type alias (an alias chain would hide a
# socket item from a pub one; none exists), no pub struct field whose type names a channel or tcp item (other than
# SOCKET_DATA_TYPES) or is a fn pointer, and no pub const or static of a fn-pointer type (a pointer to a private fn).
TYPE_ITEM = re.compile(r"\btype\s+[A-Za-z_]\w*")
PUB_PREFIX = re.compile(r"\bpub\s*(?:\([^)]*\)\s*)?$")
STRUCT_ITEM = re.compile(r"\bstruct\s+[A-Za-z_]\w*")
FN_POINTER = re.compile(r"\bfn\s*\(|\bextern\s*(?:\"\"\s*)?fn\b")
# HE-003D PR review round 2 confirmation, N1 (HE-003A2 DESIGN section 6, owner decision Q-A2-9 (a), D1-3, D2-1): the
# R2-1 rule also reads Fn-trait types, `dyn` or `impl` followed by Fn, FnMut or FnOnce (after other bounds, a lifetime
# or a higher-ranked `for<..>`), next to fn pointers, in pub type aliases, the types of pub consts and statics, and pub
# struct fields (braced and tuple); and it reads the variants of `pub` (or `pub(..)`) enums, tuple and named-field,
# through their field types only (never a variant or field name), for gate-sys socket items (SOCKET_DATA_TYPES exempt),
# fn pointers and Fn-trait types. A private enum (linux_net.rs's Stream) stays outside, like a private struct. N2 is
# documentation: an associated type in a socket file is refused as a private alias (R72). PR review round 1, R1-1
# (Q-A2-R1 (a)): the trait may be path-qualified (`std::ops::Fn`, `core::ops::FnMut`, `::core::ops::FnOnce`) and
# parenthesised (`dyn (Fn())`), also higher-ranked and after nested generic bounds; any `Fn(`, `FnMut(` or `FnOnce(`
# (or `<`) in the typed text refuses, whatever precedes it. Residual (code review's, R72): trait-impl associated consts
# and items, pub fn bodies and return types, generic parameters (defaults, bounds, where-clauses) and subtraits of Fn.
FN_TRAIT = re.compile(r"\b(?:dyn|impl)\s+(?:(?:for\s*<[^>]*>|'\w+|\??(?:::)?[A-Za-z_][\w:]*(?:\s*<[^<>]*>)?)\s*\+\s*)*"
                      r"\(?\s*(?:for\s*<[^>]*>\s*)?(?:::)?(?:[A-Za-z_]\w*::)*(?:Fn|FnMut|FnOnce)\b"
                      r"|\b(?:Fn|FnMut|FnOnce)\s*[(<]")
PUB_ENUM = re.compile(r"\bpub\s*(?:\([^)]*\)\s*)?enum\s+[A-Za-z_]\w*")
# R1-3: no macro in any linked crate's non-test sources or the binary (a macro could complete a gate-sys socket path
# that neither the use-tree reading nor the text scan sees): macro_rules, a `macro` item, #[macro_export].
MACROS = ((re.compile(r"\bmacro_rules\b"), "macro_rules"), (re.compile(r"(?<![\w$])macro\s+[A-Za-z_]"), "a macro item"),
          (re.compile(r"#\s*!?\s*\[\s*macro_export\b"), "#[macro_export]"))
THREADS = (re.compile(r"\bstd::thread\b"), re.compile(r"\bthread::"))
# HE-003D departure A1 (accepted 2026-10-15): the binary opens its stores only with FileStores::open_bound (the
# generation binding of DESIGN section 3.3); in crates/gate's sources (comments removed, whitespace around `::`
# removed) `FileStores::open_bound(` appears exactly once, `::open` appears only as `PolicyGate::open`, and neither
# FileStores nor PolicyGate is renamed, aliased or used as a rename's name.
OPEN_BOUND = re.compile(r"\bFileStores::open_bound\s*\(")
# PR review round 1, R1-4: no linked source (file_store.rs included, whose `pub fn open` is the definition) calls
# FileStores::open, so a library wrapper cannot hand the binary an unbound opening; file_store.rs not `Self::open` either.
UNBOUND_OPEN = re.compile(r"\bFileStores\s*>?::open\b")
SELF_OPEN = re.compile(r"\bSelf\s*>?::open\b")
FILE_STORE = "crates/effect-gate/src/file_store.rs"
POLICY_OPEN = re.compile(r"(?<![\w>])PolicyGate::open\b")
ANY_OPEN = re.compile(r"::open\b")
STORE_ALIASES = (re.compile(r"\b(?:FileStores|PolicyGate)\s+as\b"), re.compile(r"\bas\s+(?:FileStores|PolicyGate)\b"),
                 re.compile(r"\btype\s+\w+\s*(?:<[^>]*>)?\s*=\s*[\w:<> ]*\b(?:FileStores|PolicyGate)\b"),
                 re.compile(r"\btype\s+(?:FileStores|PolicyGate)\b"))
# DESIGN section 5 (D1-3): no code that runs before main, in any linked crate or the binary.
PRE_MAIN = ((re.compile(r"\blink_section\b"), "link_section"), (re.compile(r"#\s*!?\s*\[\s*used\b"), "#[used]"),
            (re.compile(r"\binit_array\b"), "init_array"), (re.compile(r"\bno_mangle\b"), "no_mangle"),
            (re.compile(r"\bexport_name\b"), "export_name"))
# DESIGN sections 4 and 5 (D1-10, D2-6): nothing printed; any mention of stdout or stderr (any case) refuses.
PRINTS = ((re.compile(r"\bprint\s*!"), "print!"), (re.compile(r"\bprintln\s*!"), "println!"),
          (re.compile(r"\beprint\s*!"), "eprint!"), (re.compile(r"\beprintln\s*!"), "eprintln!"),
          (re.compile(r"\bdbg\s*!"), "dbg!"), (re.compile(r"(?i)\bstd(?:out|err)\b"), "stdout or stderr"))
# DESIGN section 3.1 (Q-HE3D-7 (d)): the compiled-in signer key file holds exactly 0 (not yet set) or 32 bytes.
SIGNER_KEY = "crates/gate-tls/config-signer.pub"
# HE-004C DESIGN-C sections 11 and 15 (G6, Q-HE4C-3 (i)): the observer's own compiled-in key, empty until HE-008, under
# the same rule; the gate run reads both.
OBSERVER_SIGNER_KEY = "crates/observer/config-signer.pub"
# HE-005C (G-HE5C-8; D-U2-1 (a)): the broker's own compiled-in key, empty until HE-008, under the same rule.
SIGNER_KEYS = (SIGNER_KEY, OBSERVER_SIGNER_KEY, BROKER_SIGNER_KEY)
# HE-003D DESIGN section 5 (O3, C8): planeon-gate's symbol inventory. MEMBARRIER must be absent (musl's membarrier.lo
# defines both; its __membarrier_init is WEAK in pthread_create.lo and harmless). KILLED_WRAPPERS are the musl 1.2.5
# wrappers whose system call the pinned EFFECT_GATE programs kill unconditionally on at least one target: each name's
# primary system call number (x86_64, aarch64) run through a classic-BPF interpreter over contracts/seccomp-v4/ with
# every argument vector SECCOMP_RET_KILL_PROCESS (argument-filtered calls such as socket, prctl, mremap and fcntl are not
# listed; T04's steady-state trace stays the proof). HE-003A2 (DESIGN section 2, D1-13) re-derived it over the v4
# programs with the kept classifier tools/w03/he003a2/classify_wrappers.py (sha256
# 97cb5f2b90aa68ae73dd87cab4c67f89055aebb4dc4c736b3fcc9927d4c71ca0; 90 argument vectors, sha256
# 694dfd2daf4bc10083b71a242bb51c4ef0fa843f28a776f0f400b4fed2ed966c; HE-003D's was over contracts/seccomp-v3/ with 147):
# readlinkat left (allowed under v4 with a non-negative dirfd on both targets); readlink stays (x86_64's call 89 is
# killed unconditionally). A present one must be in WRAPPER_JUSTIFICATIONS, the
# reviewed list built from phase 2's actual set (both targets of the shipped binary, which holds the composed gate
# since Q-HE3D-B1 (a); the same twelve as a scratch build with a 32-byte stand-in key) and recorded in MODEL_DEFINED
# (R77).
MEMBARRIER = ("membarrier", "__membarrier")
# Owner decision Q-HE3D-B1 (a): the shipped planeon-gate holds the composed gate (signed_config::load passes the
# compiled-in key through core::hint::black_box, so LTO cannot drop what follows it while the key is empty). Its
# .symtab must hold symbols of gate-tls and rustls (a Rust path whose crate root is that crate, legacy or v0 mangling)
# and of ring's C and assembly core (the ring_core_0_17_14_ prefix).
CRATE_SYMBOLS = (("gate_tls", re.compile(r"(?:^_ZN|C(?:s[0-9A-Za-z]*_)?)8gate_tls(?=[0-9A-Z]|$)")),
                 ("rustls", re.compile(r"(?:^_ZN|C(?:s[0-9A-Za-z]*_)?)6rustls(?=[0-9A-Z]|$)")),
                 ("ring", re.compile(r"^ring_core_0_17_14_")))
KILLED_WRAPPERS = ("__membarrier", "accept", "access", "capget", "capset", "chdir", "chmod", "chown", "chroot",
                   "clock_settime", "copy_file_range", "creat", "dup", "dup2", "dup3", "eventfd", "execv", "execve",
                   "execvp", "faccessat", "fchdir", "fchmod", "fchmodat", "fchown", "fexecve", "fork", "ftruncate",
                   "futimens", "getcwd", "getdents", "getegid", "geteuid", "getgid", "getpriority", "getresgid",
                   "getresuid", "getuid", "inotify_init1", "ioctl", "isatty", "kill", "link", "lstat", "lstat64",
                   "membarrier", "memfd_create", "mkdir", "mkdirat", "mknod", "mlock", "mount", "msync", "open",
                   "open64", "pause", "personality", "pipe", "pipe2", "popen", "posix_spawn", "process_vm_readv",
                   "ptrace", "readdir", "readlink", "realpath", "rename", "renameat", "rmdir",
                   "sched_setaffinity", "seccomp", "sendfile", "setgid", "setpgid", "setpriority", "setrlimit",
                   "setsid", "settimeofday", "setuid", "shmget", "signalfd", "socketpair", "splice", "stat",
                   "stat64", "statx", "symlink", "sysinfo", "system", "tcgetattr", "tee", "timerfd_create",
                   "truncate", "uname", "unlink", "unlinkat", "utimensat", "utimes", "vfork")
WRAPPER_JUSTIFICATIONS = {
    "capget": "the seal's own read (gate-sys seal.rs), made only before the filter is installed (stage 2 step 9)",
    "capset": "the seal's own write (gate-sys seal.rs), made only in stages 1 and 2 before the filter",
    "getresuid": "the seal's precondition (gate-sys seal.rs), before stage 1's first change",
    "getresgid": "the seal's precondition (gate-sys seal.rs), before stage 1's first change",
    "open": "std's start-up, before main (a closed fd 0-2 is reopened on /dev/null); on aarch64 musl's open is openat, "
            "allowed; the linked crates name no std opener (LINKED_FORBIDDEN); no direct call in the composed text",
    "readlink": "called only by realpath; std's File Debug and current_exe paths (no File is formatted after the seal, "
                "DEBUG_HAZARDS; current_exe is refused by the start-up lint)",
    "realpath": "std's canonicalize and backtrace paths; no direct call or jump in the composed text; std::path and Path "
                "are refused in the linked crates; a panic with RUST_BACKTRACE set dies by SIGSYS (HE-008 leaves it unset)",
    "getcwd": "called only by realpath (and std's current_dir, refused by the start-up lint)",
    "stat": "std's path-based metadata (std::path and Path are refused in the linked crates); no direct call in the "
            "composed text",
    "dup": "linked from std's runtime, no direct call or jump in the composed text; the gate's code duplicates no "
           "descriptor (try_clone is fcntl F_DUPFD_CLOEXEC, allowed)",
    "pause": "linked from musl or std, no direct call or jump in the composed text; on aarch64 it is ppoll, allowed",
    "sysinfo": "called only by musl's sysconf for _SC_PHYS_PAGES and _SC_AVPHYS_PAGES; std asks sysconf only for the page "
               "size (from the auxiliary vector, no system call)",
}
# HE-004A DESIGN-A section 6 (D1-10, D2-5): each target's planeon-observer must hold this contract file's bytes exactly
# once. HE-004-I01a (DESIGN-I01A sections 3 and 12): the seccomp-v5 programs, which give the sealed observer bind,
# listen and accept4 for its I01 listener (seal.rs pins their sizes, 2,024 and 1,936 bytes, and their instruction counts,
# 253 and 242); seal.rs may embed only these two (check_observer_includes).
OBSERVER_PROGRAMS = {"x86_64-unknown-linux-musl": "contracts/seccomp-v5/OBSERVER.x86_64.bpf",
                     "aarch64-unknown-linux-musl": "contracts/seccomp-v5/OBSERVER.aarch64.bpf"}
# HE-005A (DESIGN-HE005 revision 5 sections 2, 3.5 and 4, HE-005A): each target's planeon-broker must hold this contract
# file's bytes exactly once (seal.rs pins their sizes, 2,608 and 2,488 bytes, and their counts, 326 and 311, and may embed
# only these two, check_broker_includes), no MEMBARRIER symbol, and none of BROKER_ABSENT_SYMBOLS, in the MEMBARRIER form:
# the setxid and process-creation wrappers whose use DESIGN section 3.5 keeps to raw calls in HE-005C's child path
# (musl's setresuid, setresgid, setuid and setgid run __synccall), and pthread_create (the broker is single-threaded).
BROKER_PROGRAMS = {"x86_64-unknown-linux-musl": "contracts/seccomp-v3/BROKER.x86_64.bpf",
                   "aarch64-unknown-linux-musl": "contracts/seccomp-v3/BROKER.aarch64.bpf"}
BROKER_ABSENT_SYMBOLS = ("__synccall", "setresuid", "setresgid", "setuid", "setgid", "pthread_create", "fork",
                         "posix_spawn")
# HE-005C (DESIGN-HE005 O1 and O7; the HE-005C plan's G-HE5C-8 and G-HE5C-9; delta C3): the two vendored WORKER programs
# (edge record v11), embedded once each in lifecycle/spawn.rs, the one spawn file; each built planeon-broker holds its
# architecture's WORKER program bytes exactly once (check_broker_worker).
BROKER_WORKER_PROGRAMS = {"x86_64-unknown-linux-musl": "contracts/seccomp-v3/WORKER.x86_64.bpf",
                          "aarch64-unknown-linux-musl": "contracts/seccomp-v3/WORKER.aarch64.bpf"}
# HE-004C DESIGN-C section 15 (G9, D1-6, D2-8; owner decision Q-HE4C-12 (a)): symbols only the path after the
# configuration keeps, so the shipped planeon-observer holds the composed client while its key is empty (the compiled
# key passes core::hint::black_box). A symbol counts by its own path: the mangled name (legacy `_ZN` or v0 `_R`) is read
# down its first path component to its first crate root (symbol_path), so a generic instantiation of another crate's
# item (core's drop glue of a rustls type, alloc's B-tree over an observer type) or the instantiating-crate suffix never
# counts. The client symbol: a rustls symbol naming ClientConnection (the length-prefixed identifier); LTO inlines every
# one in both shipped builds, so the recorded substitute applies: a rustls symbol of the client handshake modules
# (rustls::client::hs or rustls::client::tls13: emit_client_hello_for_retry, handle_server_hello, the Expect* states),
# which only a client connection drives. The module symbol: a planeon_observer symbol of its client, http, watch or
# observe module. Verified on both musl builds and recorded in MODEL_DEFINED R118. No wrapper inventory (owner rule
# Q-HE4A-B2).
OBSERVER_CLIENT_CONNECTION = re.compile(r"(?<!\d)16ClientConnection(?![a-z])")
OBSERVER_CLIENT_MODULES = (("rustls", "client", "hs"), ("rustls", "client", "tls13"))
OBSERVER_MODULES = ("client", "http", "watch", "observe")
SYMBOL_IDENT = re.compile(r"(\d+)_?")
OPENAT = "crates/gate-sys/src/openat.rs"
SEAL = "crates/gate-sys/src/seal.rs"
CHANNEL = "crates/gate-sys/src/channel.rs"
TCP = "crates/gate-sys/src/tcp.rs"
GATE_TLS = "crates/gate-tls"
# The workspace sources where the word unsafe may appear (HE-002C DESIGN section 3, HE-002S DESIGN section 6, HE-003A
# DESIGN section 8, HE-003B DESIGN section 3; HE-004D1 DESIGN-D1 section 4.4, G-D1-2: observer-sys's kernel.rs).
# HE-005C (the frozen seam note section 1; G-HE5C-7): broker-sys's one audited module, raw.rs.
UNSAFE_FILES = (OPENAT, SEAL, CHANNEL, TCP, OBSERVER_SYS_KERNEL, BROKER_SYS_RAW)
# The linked sources that may name std::os::fd items (HE-003A DESIGN section 8): effect-gate holds gate-sys's opaque
# types and names no descriptor. HE-004D1 (G-D1-2): observer-sys's kernel.rs. HE-005C (seam note section 1): raw.rs,
# whose opaque descriptors keep their OwnedFd private; crates/broker names no fd item.
FD_FILES = (OPENAT, CHANNEL, TCP, OBSERVER_SYS_KERNEL, BROKER_SYS_RAW)
# HE-002S DESIGN section 6 (owner decision Q-HE2S-5 (a), D3; PR review round 1, R1-5) and HE-003A DESIGN section 8:
# the start-up lint's exceptions, a per-file list of exact expressions (whitespace between their tokens ignored), each
# removed once before the scan: in gate-sys's seal module the expression that opens the process's own status file, in
# its channel module the two that open the thread's own attribute directory and a peer's process directory. Any other
# /proc (a second occurrence, a raw string, concat!, another file name, another file) still refuses.
STATUS_READ = 'Dir::at("/proc/self")?.file_ro("status")'
SOCKCREATE_DIR = 'Dir::at("/proc/thread-self/attr")'
PEER_DIR = 'Dir::at(&format!("/proc/{}", pid))'
PEER_DIR_CALL = re.compile(r'\bDir\s*::\s*at\s*\(\s*&\s*format\s*!\s*\(\s*"/proc/\{\}"\s*,\s*pid\s*\)\s*\)')
# HE-005C (the frozen seam note section 1, SM-R2-12): broker-sys's descriptor-directory path, its one start-up exception.
FD_DIR_FORMAT = 'format!("/proc/{}/fd", pid)'
FD_DIR_FORMAT_CALL = re.compile(r'\bformat\s*!\s*\(\s*"/proc/\{\}/fd"\s*,\s*pid\s*\)')
# HE-003A3 (DESIGN sections 5 and 6, D2-5): the observation's two root opens, each exactly once in linux_os.rs (the
# observation rules pin both inside KernelRoots::open_after_seal).
LINUX_OS = "crates/effect-gate/src/linux_os.rs"
CGROUP_ROOT = 'KernelRoot::open_kernel_root("/sys/fs/cgroup")'
PROC_ROOT = 'KernelRoot::open_kernel_root("/proc")'
CGROUP_ROOT_CALL = re.compile(r'\bKernelRoot\s*::\s*open_kernel_root\s*\(\s*"/sys/fs/cgroup"\s*\)')
PROC_ROOT_CALL = re.compile(r'\bKernelRoot\s*::\s*open_kernel_root\s*\(\s*"/proc"\s*\)')
# HE-004D1 DESIGN-D1 section 19 (G-D1-5; B1's pattern for a record module, Q-HE4B-5 (a)): five exact private root
# constants, each removed once in its own file. A pattern ignores whitespace between the tokens and is anchored to a line
# start with only spaces or tabs before `const`, so a `pub`, `pub(crate)` or same-line attribute form is not removed and
# still refuses; a raw string, concat!, a comment between the tokens or a changed string is not the expression either.
OBSERVER_ENROLLED = "crates/observer/src/enrolled.rs"
OBSERVER_CAPTURE_CHECK = "crates/observer/src/capture_check.rs"


def root_constant(name: str, value: str) -> tuple[str, re.Pattern]:
    """The exact item `const <name>: &str = "<value>";` and its anchored, whitespace-tolerant pattern (G-D1-5)."""
    return ('const %s: &str = "%s";' % (name, value),
            re.compile(r'(?m)^[ \t]*const\s+%s\s*:\s*&\s*str\s*=\s*"%s"\s*;' % (name, re.escape(value))))


D1_ROOT_CONSTANTS = {
    OBSERVER_SYS_KERNEL: (root_constant("PROC_ROOT", "/proc"), root_constant("CGROUP_ROOT", "/sys/fs/cgroup")),
    OBSERVER_ENROLLED: (root_constant("CGROUP_ROOT", "/sys/fs/cgroup"), root_constant("PIN_ROOT", "/sys/fs/bpf/planeon")),
    OBSERVER_CAPTURE_CHECK: (root_constant("CGROUP_ROOT", "/sys/fs/cgroup"),),
}
# HE-004D2 DESIGN-D2 section 5.4 (G-D2-9; B2's two, Q-HE4B-5 (a)): record_check.rs's two private root constants, under
# the same anchored patterns.
OBSERVER_RECORD_CHECK = "crates/observer/src/record_check.rs"
D2_ROOT_CONSTANTS = {
    OBSERVER_RECORD_CHECK: (root_constant("CGROUP_ROOT", "/sys/fs/cgroup"), root_constant("PIN_ROOT", "/sys/fs/bpf/planeon")),
}
# HE-005C (the frozen seam note section 1, Q-SEAM-1 (a); G-HE5C-7): lifecycle/leaf.rs's one private root constant, the
# probe-worker leaf, under the same anchored pattern.
LEAF_PATH = "/sys/fs/cgroup/planeon.slice/planeon-capacity-broker.service/probe-worker"
HE5C_ROOT_CONSTANTS = {BROKER_LEAF: (root_constant("LEAF_PATH", LEAF_PATH),)}
ROOT_CONSTANTS = {**D1_ROOT_CONSTANTS, **D2_ROOT_CONSTANTS, **HE5C_ROOT_CONSTANTS}
# HE-004D2 DESIGN-D2 sections 5.4 and 9 (G-D2-6): the one /opt/planeon/ text of crates/observer's sources.
INTERPRETER_TREE = root_constant("INTERPRETER_TREE", "/opt/planeon/python/")
STARTUP_EXCEPTIONS = {
    LINUX_OS: ((CGROUP_ROOT, CGROUP_ROOT_CALL), (PROC_ROOT, PROC_ROOT_CALL)),
    SEAL: ((STATUS_READ,
            re.compile(r'\bDir\s*::\s*at\s*\(\s*"/proc/self"\s*\)\s*\?\s*\.\s*file_ro\s*\(\s*"status"\s*\)')),),
    CHANNEL: ((SOCKCREATE_DIR, re.compile(r'\bDir\s*::\s*at\s*\(\s*"/proc/thread-self/attr"\s*\)')),
              (PEER_DIR, PEER_DIR_CALL)),
    # HE-005C (the frozen seam note section 1, SM-R2-12): three per-file exact expressions, each in its own file, in
    # PEER_DIR's form: the lifecycle's process-directory open, broker-sys's descriptor-directory path, and (through
    # ROOT_CONSTANTS, merged last) leaf.rs's root constant.
    BROKER_PROC: ((PEER_DIR, PEER_DIR_CALL),),
    BROKER_SYS_RAW: ((FD_DIR_FORMAT, FD_DIR_FORMAT_CALL),),
    **ROOT_CONSTANTS,
}
# HE-004D1 DESIGN-D1 section 19 (G-D1-5, R3-1): the linked-source scan refuses the word fs in the raw text of every
# non-test source, so the same five expressions are removed once each, in their own files, before that scan (as R96's
# one cgroup2-root open in linux_os.rs); the PROC_ROOT one holds no fs. Any other fs word still refuses.
FS_SCAN_EXCEPTIONS = ROOT_CONSTANTS
# HE-002S DESIGN section 6 (D8): the foreign symbols each linked source declares, exactly; no other linked source
# declares a foreign item. Extern items are private, none is declared `safe`, and no linked source names link_name.
# PR review round 1, R1-1: the sources are read with comments removed and literal contents emptied (rust_code), every
# `extern` must be a block, `extern crate` or a function's ABI, a block's body must hold only items the reader follows,
# and the files allowed `unsafe` define no macro; anything else refuses. HE-003A DESIGN section 3: the channel module's
# twelve symbols (accept4 only through syscall). HE-003A2 DESIGN section 3 (Q-A2-2 (a), D1-6): the openat module's
# readlinkat (Dir::read_link, through musl's wrapper, which passes the dirfd unchanged and has no fallback), refused in
# any other linked source.
FOREIGN_ITEMS = {OPENAT: {"openat", "readlinkat"},
                 SEAL: {"prctl", "capset", "capget", "prlimit", "getresuid", "getresgid", "syscall"},
                 CHANNEL: {"socket", "bind", "listen", "setsockopt", "getsockopt", "recvmsg", "sendmsg", "epoll_create1",
                           "epoll_ctl", "epoll_pwait", "ppoll", "syscall"},
                 # HE-003B DESIGN section 3.1: the I04 listener's eight (accept4 only through syscall); HE-003C DESIGN
                 # sections 5 and 6: the upstream client's connect and getsockopt (SO_ERROR), ten in all.
                 TCP: {"socket", "setsockopt", "bind", "listen", "connect", "getsockopt", "recv", "send", "shutdown",
                       "syscall"},
                 # HE-004D1 DESIGN-D1 section 4.1 (G-D1-2; owner decision Q-HE4D1-5 (a)): observer-sys's one item.
                 OBSERVER_SYS_KERNEL: {"syscall"},
                 # HE-005C (the frozen seam note section 1; G-HE5C-7): broker-sys's one item, in G-D1-3's form.
                 BROKER_SYS_RAW: {"syscall"}}
# HE-004D1 DESIGN-D1 sections 4.1 and 19 (G-D1-3, D1-6): kernel.rs's calls of its one foreign item. Read without comments
# and with literals kept: the word syscall is its extern declaration `fn syscall(` once and otherwise only a plain call
# `syscall(` (not after `::` or `.`); every call has exactly seven arguments, the first one of the six SYS_ constants;
# each SYS_ constant is defined once per target module with its pinned value, there is no other, and the names occur
# only there and as a call's first argument; the checked positions (openat's flags, the fourth argument; ioctl's
# request, the third; bpf's command, the second) are single named constants, the request FS_IOC_MEASURE_VERITY and
# the command one of the three BPF commands, each defined once with its pinned value. In observer's and observer-sys's
# other sources neither syscall nor a SYS_ name occurs (R4-2).
SYS_NUMBERS = {"x86_64": {"SYS_OPENAT": 257, "SYS_GETDENTS64": 217, "SYS_READLINKAT": 267, "SYS_FSTATFS": 138,
                          "SYS_IOCTL": 16, "SYS_BPF": 321},
               "aarch64": {"SYS_OPENAT": 56, "SYS_GETDENTS64": 61, "SYS_READLINKAT": 78, "SYS_FSTATFS": 44,
                           "SYS_IOCTL": 29, "SYS_BPF": 280}}
SYS_CHECKED = {"SYS_OPENAT": 3, "SYS_IOCTL": 2, "SYS_BPF": 1}
IOCTL_REQUESTS = {"FS_IOC_MEASURE_VERITY": 0xC0046686}
BPF_COMMANDS = {"BPF_OBJ_GET": 7, "BPF_OBJ_GET_INFO_BY_FD": 15, "BPF_PROG_QUERY": 16}
SYS_NAME = re.compile(r"\bSYS_[A-Za-z0-9_]+\b")
SYSCALL_WORD = re.compile(r"\bsyscall\b")
NUMBERS_MODULE = re.compile(r'#\s*\[\s*cfg\s*\(\s*target_arch\s*=\s*"(x86_64|aarch64)"\s*\)\s*\]\s*mod\s+numbers\s*\{')
# G-D1-4 (NP-3): every openat call's flags are one of these sets, each built only from the read-only flags and each
# asserted against the OBSERVER row's write-and-create mask; the cgroup file names are exactly these seven, each once;
# no observer or observer-sys source names freeze (code) or holds "cgroup.freeze" (literals), and observer-sys's code
# names no write, Write or write_all.
OPEN_FLAG_SETS = ("ROOT_PATH_FLAGS", "DIR_FLAGS", "READ_FLAGS", "TARGET_FLAGS")
READ_ONLY_FLAGS = ("O_RDONLY", "O_PATH", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK")
WRITE_MASK = "0x400643"
CGROUP_FILE_NAMES = ("cgroup.procs", "cgroup.events", "cgroup.stat", "memory.max", "pids.max", "pids.current", "cpu.max")
DOTTED_NAME = re.compile(r'"([0-9A-Za-z_]+(?:\.[0-9A-Za-z_]+)+)"')
FREEZE_WORD = re.compile(r"\bfreeze\b")
WRITE_WORDS = re.compile(r"\b(?:write|Write|write_all)\b")
# G-D1-7: link_text is defined once in kernel.rs and reads only ProcLink's five names; Roots::own_pid reads the proc
# root's `self` link, the one other link name; link_at, their one helper, is called exactly in those two places; and
# link_text and own_pid are called (among the observer's and observer-sys's sources) only in linux_capture.rs.
OBSERVER_LINUX_CAPTURE = "crates/observer/src/linux_capture.rs"
PROC_LINK_NAMES = ("exe", "ns/user", "ns/mnt", "ns/pid", "ns/net")
LINK_TEXT_CALL = re.compile(r"\blink_at\s*\(\s*&\s*self\s*\.\s*handle\s*,\s*&\s*name\s*\(\s*which\s*\.\s*name\s*\(\s*\)\s*\)")
OWN_PID_CALL = re.compile(r'\blink_at\s*\(\s*&\s*self\s*\.\s*proc_root\s*,\s*&\s*name\s*\(\s*"self"\s*\)')
# PR review round 1, R1-2: the names kernel.rs's pins read are bound once. No item inside a function body (the `const`
# of a `*const` pointer type and of `&raw const` is not an item), and on the link-read path each function names the free
# fn `name` exactly so: (free calls, method calls, other words); `link_at`'s one other word is its parameter's use.
BODY_ITEM = re.compile(r"\b(?:fn|static|use|impl|mod|struct|enum|union|trait|type|extern|macro_rules|macro)\b"
                       r"|(?<!\*)(?<!raw\s)\bconst\b")
LINK_PATH_NAMES = {"link_text": (1, 1, 0), "own_pid": (1, 0, 0), "link_at": (0, 0, 1)}
# PR review round 2, R2-1 (G-D1-7): the link-read path's three functions, pinned exactly. Each is read from kernel.rs
# without comments and with literals kept, from its visibility to its closing brace, as tokens (a whole string literal,
# an identifier, a number or one other character) joined by single spaces, so whitespace and comments do not count and
# any other text refuses: neither a rebound or retyped `which`, an added or retyped parameter, a generic parameter, a
# changed visibility nor a changed body can move a link read off ProcLink's five names and the proc root's `self`.
LINK_TOKEN = re.compile(r'''"(?:[^"\\]|\\.)*"|[A-Za-z_]\w*|\d\w*|'\w+|\S''')
LINK_PATH_PINS = {
    'link_text': (
        'pub fn link_text ( & self , which : ProcLink , buffer : & mut [ u8 ] ) - > io : : Result < usize > { let '
        'limit = buffer . len ( ) . min ( LINK_BUFFER ) ; let buffer = buffer . get_mut ( . . limit ) . '
        'ok_or_else ( | | refusal ( "a link buffer" ) ) ? ; link_at ( & self . handle , & name ( which . name ( ) '
        ') ? , buffer ) }'),
    'own_pid': (
        'pub fn own_pid ( & self ) - > io : : Result < i32 > { let mut buffer = [ 0u8 ; 32 ] ; let count = '
        'link_at ( & self . proc_root , & name ( "self" ) ? , & mut buffer ) ? ; let text = std : : str : : '
        'from_utf8 ( buffer . get ( . . count ) . unwrap_or_default ( ) ) . map_err ( | _ | refusal ( "the self '
        'link" ) ) ? ; number ( text ) . ok_or_else ( | | refusal ( "the self link is not a process number" ) ) }'),
    'link_at': (
        'fn link_at ( dir : & File , name : & CStr , buffer : & mut [ u8 ] ) - > io : : Result < usize > { if '
        'buffer . is_empty ( ) { return Err ( refusal ( "a link buffer must hold at least one byte" ) ) ; } let '
        'size = c_long : : try_from ( buffer . len ( ) ) . map_err ( | _ | refusal ( "a link buffer\'s length" ) ) '
        '? ; let value = unsafe { syscall ( SYS_READLINKAT , raw ( dir ) , name . as_ptr ( ) , buffer . '
        'as_mut_ptr ( ) , size , ZERO , ZERO ) } ; match counted ( value ) ? { 0 = > Err ( refusal ( "a link read '
        'back empty" ) ) , count if count < buffer . len ( ) = > Ok ( count ) , _ = > Err ( refusal ( "a link '
        'filled its buffer and may be longer" ) ) , } }'),
}
# PR review round 3, R3-1 (monitor decision (a)): observer-sys's kernel.rs pinned whole by sha256, checked like CONTRACTS,
# alongside the lexical rules above, which stay for intent and clear refusals. The pinned link-read functions' callees
# (the free fn `name`, and ProcLink's name() in any impl, through an alias or a trait impl) cannot change without a new
# pin; any change to the file refuses. HE-004D2 (DESIGN-D2 section 12, G-D2-10; HE-004D1 PR review round 4, R4-1): the
# crate's other two sources and its manifest are pinned the same way, so no module can be added to observer-sys (an
# inline `pub mod` in lib.rs included) and no dependency or target can join it; kernel.rs's pin is unchanged.
OBSERVER_SYS_PINS = {
    "crates/observer-sys/src/kernel.rs": "0b3d0151c9eaf1f44dd56436795aefd8cb7140ce9f4d16fe5f4eaf7130e61d43",
    "crates/observer-sys/src/lib.rs": "e718fc32fc13a28b4bfc58d6917cd9ac88479e2f5779ab9d351fdc5723f19029",
    "crates/observer-sys/src/dirent.rs": "133b05b3b231757078efd6c62259dcdafcd3b60f0f9fbae0ba0c0653c15ef510",
    "crates/observer-sys/Cargo.toml": "4d1299774cccfd74a5a8f7e353c47afde7c6014cc7eb04deadad3d05e5d6fcc4",
}
# HE-004D2 PR review round 4, owner decision Q-D2-END (a): the two Linux constructors' home files pinned whole, as kernel.rs
# was in HE-004D1, so no alias, default, projection or further constructor route can be written where naming the type is
# allowed. With the naming rule (each type named in code only in its own file and inside main.rs's serve), no alias or
# added route to a second construction remains outside these reviewed bytes; serve's own control flow around its one
# counted construction stays code review's (R5-1).
# HE-004-I01a DESIGN-I01A section 12 (G-I01-6): the I01 listener file is pinned whole too, and linux_net.rs re-pinned
# after its I01 changes (the listener's registration, the I01 watch of each wait, PeerOps).
# HE-004-I01B5 (DESIGN-I01B5 rev 5 section 1; R-B3-PIN; Q-4): linux_net.rs (LinuxWire's peer_send and wall_millis) and
# linux_listen.rs (I01Socket::send_answer, the one channel::send) re-pinned at I01B5's bytes, each read whole (R-TEXT).
OBSERVER_HOME_PINS = {
    "crates/observer/src/linux_capture.rs": "77e50074e81eefc782ba287fad874ba83c3a5c01225ee6a1d5c69407b0be1862",
    "crates/observer/src/linux_net.rs": "d0ba15d46f21c43195f9c50e2b0440f36bce58555842f960c3e4f215750b20e4",
    "crates/observer/src/linux_listen.rs": "f64acf69dbe1870356ce5aaa7b576e837859bc09371a8af29ef4cc16ee535d2b",
}
# HE-004-I01B1 R-B3-PIN (the monitor's ruling closing DESIGN-I01B under Q-I01B-CAP; DESIGN-I01B1 rev 2 section 1): every
# guarded file is pinned whole by sha256. The six not yet pinned are pinned here at their dd7422ed bytes (I01B1 changes
# none of them); linux_listen.rs and linux_net.rs stay in OBSERVER_HOME_PINS; i01_answer.rs must be absent (no directory
# entry, lexists) until I01B3 replaces the absence with its pin. Each guarded module is declared only in file form, once,
# in its crate's lib.rs (I1D-3), and no entry of a guarded file's directory casefolds to a guarded name but that name
# (I1D-10).
EFFECT_GATE_CRATE = "crates/effect-gate"
I01B_GUARDED_PINS = {
    "crates/effect-gate/src/linux_os.rs": "88e70bf599f0b3cb733aa018c0ea08da6b973ccd21aea8b1b15e3d1cfa7475a6",
    "crates/effect-gate/src/linux_net.rs": "d452aa507f1325028ce4dd62c77d5dfa808a5e18a77dc1cb1e5036db209e6fbd",
    # HE-004-I01B2 (DESIGN-I01B2 rev 3 section 1): these three re-pinned at I01B2's bytes (configuration v3, its
    # load-time checks and the private binding with its accessor; the closed I01Binding and from_config; the service
    # holding the binding and closing a passing request as NotAnswered).
    "crates/observer/src/config.rs": "173b7adf575c946e55fb3384467bcb37377f0505a41d36d21308c04c458624da",
    # HE-004-I01B5 (DESIGN-I01B5 rev 5 section 1; Q-4): i01_request.rs (the chain keyed to the last answered request),
    # i01_service.rs (one request at a time, the views, respond and its one send) and client.rs (the pushes, PeerSent,
    # peer_send, wall_millis, CaptureGate::from_view) re-pinned at I01B5's bytes, each read whole (R-TEXT); config.rs
    # and i01_answer.rs keep their pins and bytes.
    "crates/observer/src/i01_request.rs": "7d3b6951a5082fddf7313a7a94a4bb96b2eccf63003d1e605dcb2549c316d7af",
    "crates/observer/src/i01_service.rs": "11b921cfa316eca65ff3259e992f2330734d3e8423bc9a10514db469f608e298",
    "crates/observer/src/client.rs": "9c496052b5c05cf59fe21867f689aa68d74b30671d37ad77e52837e3f9b45c35",
    # HE-004-I01B3 (DESIGN-I01B3 rev 4 section 1; Q-4): i01_answer.rs's absence becomes its pin, at I01B3's bytes, with
    # I1D-3's file form and I1D-10's casefold clause; the other guarded files keep their pins and bytes.
    "crates/observer/src/i01_answer.rs": "3ee5fb683bc6bcbc13a39db985782038915f4851d825a75f02c26f0409764736",
}
I01B_ABSENT = ()
I01B_FILE_FORM = {"crates/observer/src/lib.rs": ("config", "i01_request", "i01_service", "client", "linux_listen",
                                                 "linux_net", "i01_answer"),
                  "crates/effect-gate/src/lib.rs": ("linux_os", "linux_net")}
# HE-004-I01B1 B3-1 (G-I01B-6 (e); DESIGN-I01B1 rev 2 sections 2 and 6, I1D-1 and I1D-2): each crate's socket modules, the
# scope roots a use path's head may hold, and the binary's library root (main.rs only).
SOCKET_CRATE_MODULES = {EFFECT_GATE_CRATE: ("linux_os", "linux_net"), OBSERVER_CRATE: ("linux_net", "linux_listen"),
                        # HE-005A: the broker's one socket module.
                        BROKER_CRATE: ("linux_listen",)}
# Each binary's main.rs and the name its library takes there (a root, like `crate`, for the alias rule).
MAIN_LIBRARY_ROOTS = {OBSERVER_MAIN: "planeon_observer", BROKER_MAIN: "planeon_broker"}
SCOPE_ROOTS = ("crate", "self", "super")
# HE-003A2 DESIGN section 3 (Q-A2-2 (a), D1-9, D2-2): Dir::read_link is pub (gate-sys's host tests call it), so among
# the linked crates' non-test sources, read without comments and with literals kept, the word read_link appears exactly
# twice: its definition `fn read_link(` in openat.rs and the one call `read_link("exe",` in channel.rs (ProcDir::exe).
# A second call, a call in another file or with another name, and a reference without a call (a fn item) refuse.
READ_LINK = re.compile(r"\bread_link\b")
READ_LINK_DEFINITION = re.compile(r"\bfn\s+read_link\s*\(")
READ_LINK_CALL = re.compile(r'\bread_link\s*\(\s*"exe"\s*,')
# PR review round 1, R1-3 (Q-A2-R1 (a)): the word readlinkat occurs exactly twice in openat.rs (read without comments,
# literals kept and emptied alike), as its declaration inside the extern block and as the one call inside read_link's
# body, and nowhere in another linked source, so no second wrapper under another name can read a link.
READLINKAT = re.compile(r"\breadlinkat\b")
READLINKAT_DECLARATION = re.compile(r"\bfn\s+readlinkat\s*\(")
# HE-003A3 (DESIGN sections 4-6; D2-1, D2-5, D3-1, D3-2, D3-4): the observation's rules over the linked crates'
# non-test sources. Callers: each distinctive opener or constructor word occurs only as its definition and its exact
# calls (read without comments, literals kept). Implementations: every impl header naming WorkerObserver or KernelReads
# is one of OBSERVATION_IMPLS, each exactly once in its file (no other, blanket, generic or primitive impl). The fake
# kernel: its module name and its two names occur only in fake_kernel.rs, lib.rs's one `pub mod fake_kernel;` and
# strict `#[cfg(test)] mod tests { .. }` blocks; fake_kernel.rs defines no other type, alias, re-export or wrapper.
# Renames and aliases of OBSERVATION_TYPES refuse anywhere. LinuxKernelReads's only fields are two KernelRoots, and
# linux_os.rs holds no static or thread-local state.
OBSERVATION_RS = "crates/effect-gate/src/observation.rs"
FAKE_KERNEL = "crates/effect-gate/src/fake_kernel.rs"
EFFECT_GATE_LIB = "crates/effect-gate/src/lib.rs"
PROBE_WORKER_LEAF = "planeon.slice/planeon-capacity-broker.service/probe-worker/cgroup.procs"
OBSERVATION_CALLERS = (
    # (word, the definition's file, the definition, the calling file, the exact call forms in it, exactly or at least)
    ("open_kernel_root", OPENAT, r"\bfn\s+open_kernel_root\s*\(", LINUX_OS, (CGROUP_ROOT_CALL, PROC_ROOT_CALL), "exactly"),
    ("open_after_seal", LINUX_OS, r"\bfn\s+open_after_seal\s*\(", GATE_MAIN,
     (re.compile(r"\bKernelRoots\s*::\s*open_after_seal\s*\(\s*sealed\s*\)"),), "exactly"),
    ("from_constant", OPENAT, r"\bfn\s+from_constant\s*\(", LINUX_OS,
     (re.compile(r'\bFixedPath\s*::\s*from_constant\s*\(\s*"%s"\s*\)' % re.escape(PROBE_WORKER_LEAF)),), "exactly"),
    ("pid_stat", OPENAT, r"\bfn\s+pid_stat\s*\(", LINUX_OS, (re.compile(r"\bFixedPath\s*::\s*pid_stat\s*\("),), "exactly"),
    ("open_fixed", OPENAT, r"\bfn\s+open_fixed\s*\(", LINUX_OS, (re.compile(r"\.\s*open_fixed\s*\("),), "at least"),
)
OBSERVATION_IMPLS = {
    "impl WorkerObserver for Unobserved": OBSERVATION_RS,
    "impl < K : KernelReads > WorkerObserver for KernelObserver < K >": OBSERVATION_RS,
    "impl < K : KernelReads > KernelObserver < K >": OBSERVATION_RS,
    "impl KernelReads for LinuxKernelReads": LINUX_OS,
    "impl KernelReads for FakeKernel": FAKE_KERNEL,
}
OBSERVATION_TRAITS = re.compile(r"\b(?:WorkerObserver|KernelReads)\b")
IMPL_WORD = re.compile(r"\bimpl\b")
HEADER_TOKEN = re.compile(r"[A-Za-z_]\w*|'\w+|\S")
FAKE_NAMES = re.compile(r"\b(?:fake_kernel|FakeKernel|convert_v[34]_config)\b")
FAKE_MOD = re.compile(r"\bpub\s+mod\s+fake_kernel\s*;")
CFG_TEST_LINE = re.compile(r"(?m)^[ \t]*#[ \t]*\[[ \t]*cfg[ \t]*\([ \t]*test[ \t]*\)[ \t]*\][ \t]*\n[ \t]*mod[ \t]+tests[ \t]*\{")
OBSERVATION_TYPES = ("WorkerObserver", "KernelReads", "KernelObserver", "FakeKernel", "KernelRoot", "KernelRoots",
                     "FixedPath", "LinuxKernelReads")
OBSERVATION_ALIASES = (re.compile(r"\b(?:%s)\s+as\b" % "|".join(OBSERVATION_TYPES)),
                       re.compile(r"\bas\s+(?:%s)\b" % "|".join(OBSERVATION_TYPES)),
                       re.compile(r"\btype\s+\w+\s*(?:<[^>]*>)?\s*=\s*[\w:<> ]*\b(?:%s)\b" % "|".join(OBSERVATION_TYPES)),
                       re.compile(r"\btype\s+(?:%s)\b" % "|".join(OBSERVATION_TYPES)))
PIDFD_TYPE = {LINUX_OS: (re.compile(r"\bimpl\s+KernelReads\s+for\s+LinuxKernelReads\s*\{"),
                         re.compile(r"\btype\s+Pidfd\s*=\s*PidFd\s*;")),
              FAKE_KERNEL: (re.compile(r"\bimpl\s+KernelReads\s+for\s+FakeKernel\s*\{"),
                            re.compile(r"\btype\s+Pidfd\s*=[^;]*;"))}
LINUX_OS_STATE = ((re.compile(r"(?<!')\bstatic\b"), "static"), (re.compile(r"\bthread_local\b"), "thread_local!"),
                  (re.compile(r"\b(?:OnceLock|OnceCell|LazyLock|LazyCell)\b"), "a lazy or once cell"))
ROOT_FIELD = re.compile(r"\s*[a-z_]\w*\s*:\s*KernelRoot\s*")
# DESIGN section 5 (D1-3, D2-2): serve's two statements, each exactly once and in this order: LinuxOs::with_net, the
# roots, FileStores::open_bound, the PolicyGate's observer, Substrate::new (which takes that `gate`).
ROOTS_STATEMENT = re.compile(r"\blet\s+Ok\s*\(\s*kernel\s*\)\s*=\s*KernelRoots\s*::\s*open_after_seal\s*\(\s*sealed\s*\)\s*else"
                             r"\s*\{\s*return\s+status\s*::\s*OBSERVER_ROOTS\s*;?\s*\}\s*;")
OBSERVER_STATEMENT = re.compile(r"\blet\s+gate\s*=\s*gate\s*\.\s*with_observer\s*\(\s*Box\s*::\s*new\s*\(\s*KernelObserver\s*::"
                                r"\s*new\s*\(\s*LinuxKernelReads\s*::\s*new\s*\(\s*kernel\s*\)\s*\)\s*\)\s*\)\s*;")
WIRING_ORDER = (re.compile(r"\bLinuxOs\s*::\s*with_net\s*\("), ROOTS_STATEMENT, re.compile(r"\bFileStores\s*::\s*open_bound\s*\("),
                OBSERVER_STATEMENT, re.compile(r"\bSubstrate\s*::\s*new\s*\(\s*gate\s*,"))
# HE-003A3 PR review round 1, R1-2 and R1-3 (carried to HE-004B1): serve's other binding forms of gate, and the
# observation module's own shape.
LET_WORD = re.compile(r"\blet\b")
GATE_ASSIGNMENT = re.compile(r"\bgate\s*=(?![=>])")
AFTER_ATTACH_USES = (re.compile(r"\bgate\s*\.\s*apiserver_address\s*\(\s*\)"),
                     re.compile(r"\bSubstrate\s*::\s*new\s*\(\s*(gate)\s*,"))
MODULE_ITEM = re.compile(r"\bmod\s+[A-Za-z_]\w*")
OBSERVATION_HOME_TYPES = ("Unobserved", "KernelObserver")
# HE-003A DESIGN section 8: the types whose Debug would format a std File (whose own Debug reads the descriptor's link
# with a call the EFFECT_GATE program kills) or print a descriptor. derive(Debug), also under cfg_attr, is refused on a
# struct or enum of the linked crates whose field types mention one of them anywhere (Option<File> included); manual
# impls and direct formatting are code review's.
DEBUG_HAZARDS = ("File", "Dir", "FileStores", "Conn", "Listener", "Poller", "PidFd", "ProcDir", "TcpListener", "TcpConn",
                 "NetTable", "LinuxConnector",
                 # HE-003A3 (DESIGN section 5, D2-7): the observation's O_PATH root handle.
                 "KernelRoot",
                 # HE-004C DESIGN-C section 15 (G10): the observer's wire holds the poller and its TCP connections.
                 "LinuxWire",
                 # HE-004D1 DESIGN-D1 section 19 (G-D1-13): observer-sys's handles (its ProcDir shares gate-sys's name,
                 # already listed) and the observer's capture view over them.
                 "Roots", "CgroupDir", "Opened", "ProgFd", "LinuxCapture",
                 # HE-004-I01a DESIGN-I01A section 12 (G-I01-6, R4-6): the I01 listener and its held peer.
                 "I01Socket")
# HE-003B DESIGN section 2.6 (D1-4): the types that hold the server key or rustls's key and configuration objects;
# derive(Debug) is refused on an item named one of them and on an item whose field types mention one.
SECRET_TYPES = ("TlsServerInputs", "PrivateKeyDer", "PrivatePkcs8KeyDer", "CertifiedKey", "ServerConfig",
                "ServerConnection", "ClientConfig", "ClientConnection", "TlsClientIdentity",
                # HE-003D DESIGN section 3.4 (D1-7): the credential read's helper and key holder.
                "CredentialFile", "KeyBytes",
                # HE-004C DESIGN-C section 15 (G10): the observer's identity, key holder and credential helper.
                "ObserverIdentity", "ObserverKeyBytes", "ObserverCredential")
DEBUG_HAZARD = re.compile(r"\b(?:%s)\b" % "|".join(DEBUG_HAZARDS + SECRET_TYPES))
OUTER_ATTRIBUTE = re.compile(r"#\s*\[")
ITEM_AFTER_ATTRIBUTES = re.compile(r"\s*(?:#\s*\[|(?:pub\s*(?:\([^)]*\)\s*)?)?(struct|enum|union)\s+([A-Za-z_]\w*))")
FIELD_NAME = re.compile(r"\b[A-Za-z_]\w*\s*:(?!:)")
TYPE_TOKEN = re.compile(r"#\s*\[[^\]]*\]|[A-Za-z_]\w*|\S")
# HE-002C PR review round 3, R3-2 (1)-(4): the workspace's shape.
WORKSPACE_MEMBER = re.compile(r"crates/[A-Za-z0-9_-]+")
WORKSPACE_EDITION = "2024"
EXTERN_WORD = re.compile(r"\bextern\b")
EXTERN_BLOCK = re.compile(r'\bextern\s*(?:""\s*)?\{')
EXTERN_OTHER = re.compile(r'\bextern\s*(?:crate\b|(?:""\s*)?fn\b)')
FOREIGN_ITEM = re.compile(r"\s*(?:unsafe\s+)?(?:fn\s+([A-Za-z_]\w*)\s*\(|static\s+(?:mut\s+)?([A-Za-z_]\w*)\s*:"
                          r"|type\s+([A-Za-z_]\w*)\s*$)")
# The lexer's literals: a character or byte literal (one character or one escape), a raw string's opening, a lifetime
# or label (any other quote is not Rust).
CHAR_LITERAL = re.compile(r"""'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f_]{1,8}\}|[nrt\\0'"])|[^\\'\n\r\t])'""")
RAW_STRING = re.compile(r'(?<![\w])(?:br|cr|r)(#*)"')
LIFETIME = re.compile(r"'(?:r#)?[^\W\d]\w*")
# HE-002S DESIGN section 5 (D7): std APIs that reach a system call the EFFECT_GATE filter kills, so the code that runs
# after the seal must not name them; matched with the whitespace around `::` removed. The std path openers are
# LINKED_FORBIDDEN's. try_clone (fcntl F_DUPFD_CLOEXEC) is allowed. PR review round 1, R1-2: i05-protocol's code runs
# after the seal too, and is_terminal (musl's isatty: ioctl TIOCGWINSZ) joins the list. It is a list, not a proof:
# anything it does not name is code review's and T04's (the steady-state trace).
# HE-005A (DESIGN-HE005 revision 5 section 4, HE-005A; MON-HE005A-PLAN2): the broker's crate joins the list, so its code,
# which runs after the BROKER filter, names none of these std APIs either (a list, not a proof of the BROKER row: T04's
# trace stays the proof).
# HE-005C, Q-U4-1 (a) (2026-10-31): broker-sys joins too, since its code runs after the seal, under the broker's filter.
POST_SEAL_CRATES = ("crates/effect-gate", "crates/gate-sys", "crates/i05-protocol", "crates/gate-tls", "crates/gate",
                    BROKER_CRATE, BROKER_SYS_CRATE)
POST_SEAL_FORBIDDEN = ((r"\bset_nonblocking\b", "set_nonblocking (ioctl FIONBIO)"),
                       (r"\bread_dir\b", "read_dir (getdents64)"),
                       (r"\bcurrent_exe\b", "current_exe (readlink, readlinkat)"),
                       (r"\buname\b", "uname"),
                       (r"\bmembarrier\b", "membarrier"),
                       (r"\bset_len\b", "set_len (ftruncate)"),
                       (r"\bset_permissions\b", "set_permissions (fchmod)"),
                       (r"\bset_times\b", "set_times (utimensat)"),
                       (r"\bset_modified\b", "set_modified (utimensat)"),
                       (r"\bio::copy\b", "io::copy (copy_file_range, sendfile, splice)"),
                       (r"\bio::\{[^}]*\bcopy\b", "io::copy in a grouped import"),
                       (r"\bis_terminal\b", "is_terminal (isatty: ioctl TIOCGWINSZ)"),
                       (r"\bIsTerminal\b", "IsTerminal (isatty: ioctl TIOCGWINSZ)"))
# HE-004A DESIGN-A section 6 (D1-3, D2-2): crates/observer's sources (only them: gate-sys's own Dir::file and Dir::sync
# definitions stay, and the observer reaches gate-sys only through this rule and the socket-module rule) name none of
# POST_SEAL_FORBIDDEN and none of these names, which reach a system call the OBSERVER filter kills and the EFFECT_GATE
# filter allows: gate-sys's O_RDWR opener (file, FileMode) and Dir::sync (fsync), std's sync_all and sync_data (fsync,
# fdatasync), the lock family (flock; lock also refuses Mutex::lock in the single-threaded observer), and positioned
# writes (pwrite64). PR review round 1, R1-1: they are matched as words in the code with comments and literal contents
# removed and the whitespace around `::` removed, so a method call, a path call (`Dir::sync(d)`, `File::lock(f)`), a
# function item (`let s = Dir::sync;`), a turbofish, a type path (`FileMode::Existing`) and an import are each refused;
# only sync followed by `::` (other than a turbofish) is a module path segment and passes (`std::sync::atomic`). R1-4:
# Drop joins them, so no destructor defined in crates/observer runs under the filter (gate-sys's own Drop impls are
# role-neutral: SockCreate's, in the channel module, which the socket-module rule keeps from the observer).
OBSERVER_POST_SEAL_FORBIDDEN = tuple(
    (r"\b%s\b%s" % (word, r"(?!::(?!<))" if word == "sync" else ""), "%s (%s)" % (word, calls)) for word, calls in (
    ("file", "gate-sys's O_RDWR opener"), ("FileMode", "gate-sys's O_RDWR or O_CREAT opener"),
    ("sync", "gate-sys's Dir::sync: fsync"), ("sync_all", "fsync"), ("sync_data", "fdatasync"),
    ("lock_shared", "flock"), ("try_lock", "flock"), ("try_lock_shared", "flock"), ("unlock", "flock"),
    ("lock", "flock; also Mutex::lock"), ("write_at", "pwrite64"), ("write_all_at", "pwrite64"),
    ("Drop", "a destructor run under the filter, R1-4")))
# HE-004B1 DESIGN-B sections 3 and 6 (owner decision Q-HE4B-6 (a)): i05-protocol, linked into planeon-observer since
# HE-004B1, joins the observer post-seal rule (gate-sys stays outside it). Its one observer-list word, the memory-only
# `impl Drop for Value` in json.rs (a parsed value freed iteratively: munmap and brk, both in the OBSERVER row; a recorded
# residual), is removed once from that file's code before the word scan; a second one, another type's Drop, or the impl
# in another file still refuses.
# HE-004D1 DESIGN-D1 section 19 (G-D1-12): observer-sys's code runs after the seal too. HE-005A0: role-seal, whose
# stage 2 ends with the install, takes the coverage the observer's seal code had.
OBSERVER_POST_SEAL_CRATES = (OBSERVER_CRATE, "crates/i05-protocol", OBSERVER_SYS, ROLE_SEAL)
I05_JSON = "crates/i05-protocol/src/json.rs"
OBSERVER_DROP_EXCEPTIONS = {I05_JSON: re.compile(r"\bimpl\s+Drop\s+for\s+Value\b")}
# HE-004B1 DESIGN-B section 6 (D1-7, D2-5, D3-2): the observer's five logic modules. Read with comments removed, literal
# contents emptied and the whitespace around `::` removed, every path rooted at a crate (a leading `::`, or a first
# segment in CRATE_PATH_ROOTS), in a use declaration or in the code, starts with one of OBSERVER_LOGIC_PATHS: the logic
# modules and the embedded contracts, i05-protocol's json, sha256 and contracts, std's ordered collections and its pure
# modules. Refused there besides: super:: paths and self:: paths to anything but the logic modules (neither is in the
# whitelist), globs and renaming imports (`as` inside a use declaration only: casts are not imports, D3-2), the words
# HashMap, HashSet and RandomState (std's default hasher asks getrandom), include_bytes!/include_str! (the embedded
# contracts live in contracts.rs), and, outside strict #[cfg(test)] mod tests blocks, the panicking macros and calls
# (the i05-protocol precedent: every input gets an error). The claim is "no system call beyond memory allocation" for
# these modules' own code; indexing and arithmetic overflow are code review's (each index guarded, checked arithmetic).
OBSERVER_LOGIC_NAMES = ("inputs", "rbac", "snapshot", "operational", "admission")
OBSERVER_LOGIC = tuple("crates/observer/src/%s.rs" % name for name in OBSERVER_LOGIC_NAMES)
OBSERVER_CONTRACTS = "crates/observer/src/contracts.rs"
OBSERVER_SEAL_RS = "crates/observer/src/seal.rs"
# HE-004D1 (G-D1-10): observer_sys is a crate root too, so a logic module naming it names a rooted path and refuses.
# HE-005A0 (MON-HE005A0-U1): so is role_seal, so no observer logic module reaches it.
CRATE_PATH_ROOTS = ("std", "core", "alloc", "crate", "self", "super", "i05_protocol", "gate_sys", "planeon_observer",
                    "observer_sys", "role_seal")
OBSERVER_LOGIC_PATHS = (tuple(("crate", name) for name in OBSERVER_LOGIC_NAMES + ("contracts",))
                        + tuple(("self", name) for name in OBSERVER_LOGIC_NAMES)
                        + (("i05_protocol", "json"), ("i05_protocol", "sha256"), ("i05_protocol", "contracts"))
                        + tuple(("std", "collections", name) for name in ("BTreeMap", "BTreeSet", "VecDeque"))
                        + tuple(("std", name) for name in ("cmp", "fmt", "string", "vec", "iter", "ops", "str", "borrow",
                                                           "convert", "option", "result")))
# HE-004D1 DESIGN-D1 section 19 (G-D1-10): the capture checks' three logic modules take B1's rule with the whitelist
# extended by i05-protocol's schema module and the three modules themselves (B1's five keep theirs).
D1_LOGIC_NAMES = ("capture_schema", "capture_check", "kernel_text")
D1_LOGIC = tuple("crates/observer/src/%s.rs" % name for name in D1_LOGIC_NAMES)
D1_LOGIC_PATHS = (OBSERVER_LOGIC_PATHS + (("i05_protocol", "schema"),)
                  + tuple(("crate", name) for name in D1_LOGIC_NAMES) + tuple(("self", name) for name in D1_LOGIC_NAMES))
# HE-004D2 DESIGN-D2 section 12 (G-D2-4): the four D2 logic modules take B1's rule with D1's whitelist plus their own
# paths; each joins LOGIC_MODULES as its unit adds it (D2_LOGIC_BUILT). D1's rule already refuses, among others,
# crate::capture, crate::observe, crate::enrolled, gate_sys, observer_sys, i05_protocol::regex and std::net there.
D2_LOGIC_NAMES = ("record_check", "qualification", "i06_evidence", "composition")
D2_LOGIC_BUILT = ("record_check", "i06_evidence", "qualification", "composition")
D2_LOGIC = tuple("crates/observer/src/%s.rs" % name for name in D2_LOGIC_BUILT)
D2_LOGIC_PATHS = (D1_LOGIC_PATHS + tuple(("crate", name) for name in D2_LOGIC_NAMES)
                  + tuple(("self", name) for name in D2_LOGIC_NAMES))
# HE-004-I01a DESIGN-I01A section 12: the I01 request checks (i01_request, the pure part of the I01 service, unit U4)
# and the role pin (observer_rbac, unit U6) take B1's logic rule with B1's whitelist plus their own paths, each as its
# unit adds it (I01_LOGIC_BUILT); they reach neither the I01 service, the wire nor D2's modules.
# HE-004-I01B1 (DESIGN-I01B rev 3 section 2; G-I01B-7 (d)): the digest port's three logic modules join them, the
# whitelist gaining their crate:: and self:: paths; none reaches the capture engine, the epoch, the configuration, the
# enrolled record's loader, the quota pair or std::time, and none is reachable from serve (G-I01B-1).
I01B1_MODULES = ("i01_digest", "i01_admission_render", "i01_gate")
# HE-004-I01B3 (DESIGN-I01B3 rev 4 sections 3 and 6; Q-1e (a); I3D-9 (e)): the answer logic, the fourth unreachable I01
# module, joins I01_LOGIC_BUILT and I01_NO_PANIC_BUILT and takes its own LOGIC_MODULES entry, I01_LOGIC_PATHS plus
# exactly kernel_text's two pure items utc_text and utc_seconds; I01_LOGIC_NAMES does not gain it, so no other
# module's whitelist widens (and none may name crate::i01_answer).
I01_ANSWER_NAME = "i01_answer"
I01_ANSWER = "crates/observer/src/i01_answer.rs"
I01B3_MODULES = I01B1_MODULES + (I01_ANSWER_NAME,)
I01_LOGIC_NAMES = ("i01_request", "observer_rbac") + I01B1_MODULES
I01_LOGIC_BUILT = ("i01_request", "observer_rbac") + I01B3_MODULES
I01_LOGIC = tuple("crates/observer/src/%s.rs" % name for name in I01_LOGIC_BUILT)
I01_LOGIC_PATHS = (OBSERVER_LOGIC_PATHS + tuple(("crate", name) for name in I01_LOGIC_NAMES)
                   + tuple(("self", name) for name in I01_LOGIC_NAMES))
I01_ANSWER_PATHS = I01_LOGIC_PATHS + (("crate", "kernel_text", "utc_text"), ("crate", "kernel_text", "utc_seconds"))
LOGIC_MODULES = (tuple((rel, OBSERVER_LOGIC_PATHS) for rel in OBSERVER_LOGIC) + tuple((rel, D1_LOGIC_PATHS) for rel in D1_LOGIC)
                 + tuple((rel, D2_LOGIC_PATHS) for rel in D2_LOGIC)
                 + tuple((rel, I01_ANSWER_PATHS if rel == I01_ANSWER else I01_LOGIC_PATHS) for rel in I01_LOGIC))
# G-D2-5: the items whose names make the D2 type set, and a use declaration's `pub` form.
D2_TYPE_ITEM = re.compile(r"\b(?:struct|enum|union|trait|type)\s+([A-Za-z_]\w*)")
PUB_USE_DECLARATION = re.compile(r"\bpub\s*(?:\([^)]*\)\s*)?use\b([^;]*);")
# HE-GATE-001 (HE-005B PR review round 2, R2-1 and R2-2): a match never starts inside a path (after a word character or
# after `::`), and a path right after a lone colon (`t:std::..`, and `t:::std::..`, PATH_SPACE's form of `t: ::std::..`)
# is read.
CODE_PATH = re.compile(r"(?<!\w)(?<!::)(::)?([A-Za-z_]\w*)((?:::[A-Za-z_]\w*)+)")
OBSERVER_LOGIC_WORDS = ((re.compile(r"\b(?:HashMap|HashSet|RandomState)\b"), "HashMap, HashSet or RandomState (getrandom)"),
                        (re.compile(r"\binclude_(?:bytes|str)\s*!"), "include_bytes! or include_str! (only contracts.rs embeds)"))
PANICS = tuple((re.compile(pattern), name) for pattern, name in (
    (r"\bunwrap\s*\(", "unwrap("), (r"\bexpect\s*\(", "expect("), (r"\bpanic\s*!", "panic!"),
    (r"\bunreachable\s*!", "unreachable!"), (r"\btodo\s*!", "todo!"), (r"\bunimplemented\s*!", "unimplemented!"),
    (r"\bassert\s*!", "assert!"), (r"\bassert_eq\s*!", "assert_eq!"), (r"\bassert_ne\s*!", "assert_ne!"),
    (r"\bdebug_assert(?:_eq|_ne)?\s*!", "debug_assert!")))
# The contracts module (DESIGN-B section 6, D2-5): in crates/observer's sources every include_bytes!/include_str! is one
# plain string literal (no escape, no raw string, no concat!) naming, relative to its file, a registered CONTRACTS file;
# only contracts.rs and seal.rs hold one, and seal.rs only its two OBSERVER programs.
OBSERVER_INCLUDE = re.compile(r"\binclude_(?:bytes|str)\s*!")
# HE-004C DESIGN-C section 15 (G6): exactly one more include, the observer's signer key in its signed_config.rs.
OBSERVER_SIGNED_CONFIG = "crates/observer/src/signed_config.rs"
OBSERVER_KEY_INCLUDE = "../config-signer.pub"
# HE-004C DESIGN-C section 15 (G7; HE-004B1 PR review R1-3): contracts.rs, read without comments and with literals kept,
# holds only these two item forms (doc comments are comments): the bytes of a registered contract file, and a registered
# CONTRACTS pin as 64 lowercase hex. A fn, a use (pub or not), a static, another type, an unpinned value, an attribute or a
# mod refuses.
CONTRACT_BYTES_ITEM = re.compile(r'\bpub\s+const\s+[A-Z][A-Z0-9_]*\s*:\s*&\s*\[\s*u8\s*\]\s*=\s*include_bytes\s*!\s*\(\s*'
                                 r'"([^"\\]*)"\s*\)\s*;')
CONTRACT_PIN_ITEM = re.compile(r'\bpub\s+const\s+[A-Z][A-Z0-9_]*\s*:\s*&\s*str\s*=\s*"([^"\\]*)"\s*;')
# HE-004C DESIGN-C section 15 (G8, D1-14 (c)): the no-panic tripwire also covers every HE-004C module and the changed
# main.rs and status.rs (seal.rs and the logic modules keep their own rules).
OBSERVER_C_NAMES = ("signed_config", "config", "credentials", "tls", "http", "exposition", "watch", "requests", "quota",
                    "utc", "client", "linux_net", "observe")
OBSERVER_C_MODULES = tuple("crates/observer/src/%s.rs" % name for name in OBSERVER_C_NAMES)
OBSERVER_STATUS = "crates/observer/src/status.rs"
# HE-004D1 DESIGN-D1 section 19 (G-D1-11): the capture engine, the enrolled record and the Linux capture view join it;
# observer-sys's three sources have their own list, where only an item-level compile-time assert, `const _: () =
# assert!(..);` at brace depth 0 (evaluated by the compiler, which fails the build instead of panicking), is removed
# before the scan, and only when its argument holds no `{` or `}` (PR review round 1, R1-1: a block argument can hold an
# item, an impl's runtime methods among them, so it stays and is scanned); an assert! anywhere else still refuses.
# HE-004-I01a DESIGN-I01A section 12: the I01 listener joins it (unit U3); the I01 service, its request checks and
# the role pin as their units add them (I01_NO_PANIC_BUILT). HE-004-I01B1 (G-I01B-7 (d)): the digest port's three.
# HE-004-I01B3 (G-I01B-7 (d)): the answer logic too.
I01_NO_PANIC_BUILT = ("linux_listen", "i01_service", "i01_request", "observer_rbac") + I01B3_MODULES
# HE-005A0: role-seal's one source joins it (its strict test block aside), the seal code's coverage moving with it.
OBSERVER_NO_PANIC = OBSERVER_C_MODULES + (OBSERVER_MAIN, OBSERVER_STATUS) + tuple(
    "crates/observer/src/%s.rs" % name for name in ("enrolled", "capture", "linux_capture") + I01_NO_PANIC_BUILT) + (
    ROLE_SEAL_LIB,)
OBSERVER_SYS_NO_PANIC = (OBSERVER_SYS_LIB, "crates/observer-sys/src/dirent.rs", OBSERVER_SYS_KERNEL)
CONST_ASSERT = re.compile(r"\bconst\s+_\s*:\s*\(\s*\)\s*=\s*assert\s*!\s*\(")
OBSERVER_INCLUDE_FORM = re.compile(r'\binclude_(?:bytes|str)\s*!\s*\(\s*"([^"\\]*)"\s*\)')
CRATE_ROOTS = {"crates/i05-protocol/src/lib.rs": "#![forbid(unsafe_code)]",
               "crates/effect-gate/src/lib.rs": "#![forbid(unsafe_code)]",
               "crates/gate-sys/src/lib.rs": "#![deny(unsafe_code)]",
               "crates/gate-tls/src/lib.rs": "#![forbid(unsafe_code)]",
               GATE_MAIN: "#![forbid(unsafe_code)]",
               # HE-004A DESIGN-A section 3 (D2-4): the observer's library and binary roots.
               OBSERVER_LIB: "#![forbid(unsafe_code)]",
               OBSERVER_MAIN: "#![forbid(unsafe_code)]",
               # HE-004D1 DESIGN-D1 section 4 (G-D1-1): observer-sys's root denies unsafe_code; kernel.rs allows it.
               OBSERVER_SYS_LIB: "#![deny(unsafe_code)]",
               # HE-005A0 (DESIGN-HE005 section 4, A0): role-seal's root forbids it.
               ROLE_SEAL_LIB: "#![forbid(unsafe_code)]",
               # HE-005A (DESIGN-HE005 section 4, HE-005A): the broker's library and binary roots forbid it.
               BROKER_LIB: "#![forbid(unsafe_code)]",
               BROKER_MAIN: "#![forbid(unsafe_code)]",
               # HE-005C (the frozen seam note section 1): broker-sys's root denies unsafe_code; raw.rs alone allows it.
               BROKER_SYS_LIB: "#![deny(unsafe_code)]"}
# HE-005A0 (DESIGN-HE005 section 4, A0: effect-gate's D6; MON-HE005A-PLAN; MON-HE005A0-U1, exception 4): role-seal's
# rule (check_role_seal), each clause its own function. (a) Its src/ holds only lib.rs. (b) Read without comments and
# literal contents, outside the strict #[cfg(test)] mod tests block, its public items are exactly ROLE_SEAL_PUBLIC
# (kind, name), its pub methods exactly ROLE_SEAL_PUBLIC_METHODS and its pub fields exactly ROLE_SEAL_PUBLIC_FIELDS:
# the concrete Linux stages, the tokens, the error and step types, the role specification and the helpers the observer
# re-exports (with INSTRUCTION_BYTES, which its compile-time asserts name), so SealOps and the engine stay crate-private
# and no Stage1 or Sealed token comes from a fake; a `pub` the clause cannot place refuses. (c) Outside that block, no
# program bytes (a const or static whose type names u8, or a RoleSpec literal: each role's crate gives its own), no
# include_bytes! or include_str!, and none of the tests' fixture names (ROLE_SEAL_FIXTURE_NAMES). (d) Its manifest's one
# dependency is gate-sys by path, with no other dependency table (std only, no registry crate).
ROLE_SEAL_PUBLIC = frozenset({("const", "CAP_LAST_CAP"), ("const", "BPF_MAXINSNS"), ("const", "INSTRUCTION_BYTES"),
                              ("struct", "RoleSpec"), ("struct", "CapabilitySets"), ("fn", "capability_words"),
                              ("fn", "capability_sets"), ("fn", "filter_length"), ("fn", "status_threads"),
                              ("enum", "Prctl"), ("enum", "Stage"), ("enum", "SealStep"), ("enum", "SealFailure"),
                              ("struct", "SealError"), ("struct", "Stage1"), ("struct", "Sealed"), ("fn", "seal_stage1"),
                              ("fn", "seal_stage2")})
ROLE_SEAL_PUBLIC_METHODS = frozenset({("Prctl", "arguments"), ("SealError", "step"), ("SealError", "failure")})
ROLE_SEAL_PUBLIC_FIELDS = frozenset({("RoleSpec", "bounding"), ("RoleSpec", "kept"), ("RoleSpec", "program"),
                                     ("RoleSpec", "instructions"), ("CapabilitySets", "effective"),
                                     ("CapabilitySets", "permitted"), ("CapabilitySets", "inheritable")})
ROLE_SEAL_FIXTURE_NAMES = ("CAP_NET_ADMIN", "CAP_BPF", "KEPT", "PROGRAM_X86_64", "PROGRAM_AARCH64", "Arch")
ROLE_SEAL_DEPENDENCIES = {"gate-sys": {"path": "../gate-sys"}}
ROLE_SEAL_PUB = re.compile(r"\bpub\b(?!\s*\()")
ROLE_SEAL_ITEM = re.compile(r"pub\s+(?:(?:const|unsafe|async)\s+(?=fn\b))?"
                            r"(fn|struct|enum|union|trait|type|const|static|mod|use|macro)\b\s*(?:mut\s+)?([A-Za-z_]\w*)?")
ROLE_SEAL_FIELD = re.compile(r"pub\s+([A-Za-z_]\w*)\s*:(?!:)")
ROLE_SEAL_IMPL = re.compile(r"\bimpl\s*([A-Za-z_]\w*)\s*$")
ROLE_SEAL_STRUCT = re.compile(r"\bstruct\s+([A-Za-z_]\w*)\s*$")
ROLE_SEAL_BYTES_ITEM = re.compile(r"\b(?:const|static)\s+(?:mut\s+)?([A-Za-z_]\w*)\s*:([^=;]*)")
ROLE_SEAL_SPEC_LITERAL = re.compile(r"(?<!struct )\bRoleSpec\s*\{")
# HE-005A, check_role_seal (e) (MON-HE005A0-U4: "role-seal and broker non-test code refuse format!, write! and {:?} of
# Stage1 or Sealed, with a failing row"; A0's two recorded gaps, `format!` into a String and unwrap_err/expect_err):
# outside strict test blocks, role-seal's lib.rs and every crates/broker/src source hold none of these words in their
# code and no Debug format specifier (`{..:..?}`, `{:#?}` and `{:x?}` among them) in a string literal. The tokens have no
# Display impl (check_seal_tokens refuses every impl naming them), so with the print rule (print!, eprintln!, dbg!) and
# the no-panic rules (panic!, assert!, unwrap(, expect() these are every way either crate could put a token's Debug text
# anywhere. The form is stricter than "of Stage1 or Sealed": a text rule cannot tell a token's value from another's.
ROLE_SEAL_FORMATTING = tuple((re.compile(pattern), name) for pattern, name in (
    (r"\bformat\s*!", "format!"), (r"\bformat_args\s*!", "format_args!"), (r"\bwrite\s*!", "write!"),
    (r"\bwriteln\s*!", "writeln!"), (r"\bfmt\b", "fmt (a Debug or Display impl or call)"),
    (r"\bunwrap_err\b", "unwrap_err"), (r"\bexpect_err\b", "expect_err")))
DEBUG_SPECIFIER = re.compile(r"\{[^{}]*:[^{}]*\?\}")
# HE-005A, check_role_seal (f) (R1-2, MON-HE005A0-PUSH: ROLE_SEAL_BYTES_ITEM extended to `type` items, so bytes cannot hide
# behind an alias; probe E-1): outside the strict test block, role-seal's lib.rs holds no type item whose text names u8
# (read to its `;` at bracket depth 0) and no use path renaming u8. check_broker_bytes applies the same form, with
# clause (c)'s const and static rule, to the broker's sources outside its seal.rs.
TYPE_WORD = re.compile(r"\btype\b")
U8_WORD = re.compile(r"\bu8\b")
# HE-005A, check_role_seal (g) (R1-3; MON-HE005A-PLAN2: "a rule, as you recommend"; probe E-2): outside the strict test
# block, no fn of role-seal's lib.rs whose return type names u8 holds an array expression (`[`) or a byte-string literal
# (`b""`, its contents emptied) in its body, so no fn hands out a byte-array literal for a RoleSpec's program.
BYTE_LITERAL_FORMS = ("[", 'b""')
# HE-005A, check_seal_tokens (R1-1, MON-HE005A0-PUSH: "R1-1 with the I01B binding constructions on Stage1, Sealed and the
# stages"; HE-005A0 PR review round 1): each token's exact private fields and the stage whose body holds its one literal,
# the tokens' exact attributes (one derive of Debug, and must_use), and the two stages' exact signatures (concrete over
# role-seal's Linux implementation, so not generic over SealOps).
SEAL_TOKENS = {"Stage1": (["plan: Plan"], "seal_stage1"), "Sealed": (["_sealed: ()"], "seal_stage2")}
SEAL_TOKEN_ATTRIBUTES = ("#[derive(Debug)]", "#[must_use]")
SEAL_STAGE_SIGNATURES = (
    (re.compile(r"\bpub\s+fn\s+seal_stage1\s*\(\s*spec\s*:\s*RoleSpec\s*\)\s*->\s*Result\s*<\s*Stage1\s*,\s*SealError\s*>"
                r"\s*\{"), "pub fn seal_stage1(spec: RoleSpec) -> Result<Stage1, SealError>"),
    (re.compile(r"\bpub\s+fn\s+seal_stage2\s*\(\s*stage1\s*:\s*Stage1\s*\)\s*->\s*Result\s*<\s*Sealed\s*,\s*SealError\s*>"
                r"\s*\{"), "pub fn seal_stage2(stage1: Stage1) -> Result<Sealed, SealError>"))
# HE-005A, check_role_seal_stage_calls (R1-5, MON-HE005A0-PUSH: "an item rule confining calls to role_seal's stages to the
# one seal.rs per role (H5E-12's form)"): the two stages, each role's seal.rs, and a role_seal::<stage> path in code.
# HE-005A PR review round 1, R1-1 (class A; MON-HE005A-R1): the path counts whatever precedes `role_seal` (`::`, a path
# segment or nothing), so `crate::seal::role_seal::seal_stage1` through a re-export is counted as `role_seal::seal_stage1`
# is; only a longer identifier ending in role_seal (`my_role_seal`) is another name.
ROLE_SEAL_STAGES = ("seal_stage1", "seal_stage2")
ROLE_SEAL_SITES = (OBSERVER_SEAL_RS, BROKER_SEAL_RS)
ROLE_SEAL_STAGE_PATH = re.compile(r"\brole_seal::(seal_stage1|seal_stage2)\b")
# HE-005A: the broker's no-panic list (its five sources, each read with its item-level compile-time asserts removed, as
# observer-sys's are), and the status items whose text the broker's status.rs shares with the observer's (Q-HE5A-2 (a)).
# HE-005B (DESIGN-HE005 revision 5 section 4, HE-005B; G-HE5B-2; MON-HE005B-PLAN): the broker's four pure logic modules,
# I02's codec and checks, I03's START, the I05 client's frames and the gate's qualification, join the no-panic list.
HE005B_MODULES = ("i02", "i03", "i05_client", "gate_peer")
HE005B_FILES = tuple("crates/broker/src/%s.rs" % name for name in HE005B_MODULES)
BROKER_I02 = "crates/broker/src/i02.rs"
# HE-005C (the HE-005C plan; the frozen seam note section 1): the signed configuration's two files, the lifecycle's files
# and broker-sys's two join the list (raw.rs's item-level compile-time asserts removed first, as seal.rs's are).
BROKER_NO_PANIC = ((BROKER_LIB, BROKER_MAIN, BROKER_SEAL_RS, BROKER_STATUS, BROKER_LINUX_LISTEN) + HE005B_FILES
                   + (BROKER_CONFIG, BROKER_SIGNED_CONFIG) + BROKER_LIFECYCLE_FILES + (BROKER_SYS_LIB, BROKER_SYS_RAW))
BROKER_STATUS_CONSTANTS = ("NOT_LINUX", "NOT_YET_SERVING")
# HE-005A PR review round 1, R1-5 (folded under MON-HE005A-R1; Q-HE5A-3 (a)): the broker's serve in G5's form
# (check_observer_serve): its body, read as serve_body reads the observer's, names each of these exactly once and in this
# order (a), and is token for token BROKER_SERVE_BODY (b), so serve reaches the listener seam once and returns only the
# listener's status. HE-005C (delta C3's G-HE5C-11, C3-5; the frozen seam note SM-R2-2, SM-R3-6): the order begins with
# lifecycle/leaf.rs's opening function, then the HOLD derivation and the one startup run, then the listener's three
# names; the body constructs C's two stand-ins as exact expressions; the run's outcome is never returned, so serve still
# returns only the listener's status (24).
BROKER_SERVE_CALLS = tuple((re.compile(pattern), name) for pattern, name in (
    (r"\bopen_leaf\b", "open_leaf"), (r"\bderive_hold\b", "derive_hold"), (r"\bstartup_run\b", "startup_run"),
    (r"\bstatus::listener\b", "status::listener"), (r"\bserve_unanswered\b", "serve_unanswered"),
    (r"\bLinuxI02\b", "LinuxI02")))
BROKER_SERVE_BODY = ("{ let leaf = open_leaf(); let mut standing = derive_hold(&leaf); "
                     "startup_run(&leaf, &config, &mut standing, QualifierStandIn, BinderStandIn); "
                     "status::listener(&serve_unanswered(&mut LinuxI02::new(sealed))) }")
# HE-005C PR review round 1, R1-1 (Q-HE5C-R1-1 (a), folded before the push): G-HE5C-11 (b) pins, in the same form, the
# bodies of the two run entries serve reaches in lifecycle/run.rs, so neither can run a W-step before the startup run's
# one call of `startup` with serve's two seams: startup_run's (a failed leaf open holds; the clock's origin; the one call)
# and derive_hold's (the derivation over the opened leaf, a failed open counting as HoldRead, with no write).
STARTUP_RUN_BODY = ("{ let Ok(handles) = opened else { standing.hold(Step::HoldRead); return "
                    "Outcome::CapacityHeld(Step::HoldRead); }; let clock = MonotonicClock::start(); let mut spawn = "
                    "LinuxSpawn::new(handles.leaf_dir(), config.worker_script_path()); startup(&mut handles.leaf_ops(), "
                    "&mut spawn, &clock, qualifier, binder, config, standing) }")
DERIVE_HOLD_BODY = ("{ let mut standing = Standing::new(); let found = match opened { Ok(handles) => "
                    "hold::derive(&mut handles.leaf_ops(), false), Err(_) => Some(Step::HoldRead), }; if let Some(step) = "
                    "found { standing.hold(step); } standing }")
RUN_ENTRY_BODIES = {"startup_run": STARTUP_RUN_BODY, "derive_hold": DERIVE_HOLD_BODY}
# PR review round 2, R2-2 (Q-HE5C-R2 (a)): startup's body from its { through step 2's statement, as a token prefix.
STARTUP_BODY_PREFIX = ("{ let start_ms = clock.now_ms(); if let Some(step) = standing.held() { return "
                       "Outcome::CapacityHeld(step); } let gate = match qualifier.qualify() { "
                       "GateAnswer::Qualified(ticket) => ticket, GateAnswer::Unavailable => return Outcome::Unavailable, };")
BROKER_SERVE_TOKEN = re.compile(r"[A-Za-z_]\w*|::|\S")
# HE-005B (the HE-005B plan's gate rules G-HE5B-1..6; MON-HE005B-PLAN; the build brief's conditions 1 and 2):
# G-HE5B-4, the include rule's two files: seal.rs embeds exactly the two BROKER programs, and i02.rs exactly the vendored
# I02 channel schema (edge record v12, row 80), once, with include_bytes!; no other broker source embeds anything, and none
# names a vectors.json path in code or a literal (the vectors are read only under tests/).
BROKER_I02_SCHEMA = "contracts/broker-handoff-v1/channel.schema.json"
# HE-005C (G-HE5C-8; addendum 1's D-U2-1 (a)): lifecycle/spawn.rs embeds exactly the two WORKER programs, and
# signed_config.rs exactly the broker's key file (`include_bytes!("../config-signer.pub")`, the observer's include
# form), once each; no other broker source embeds anything.
BROKER_EMBEDS = {BROKER_SEAL_RS: tuple(sorted(BROKER_PROGRAMS.values())), BROKER_I02: (BROKER_I02_SCHEMA,),
                 BROKER_SPAWN: tuple(sorted(BROKER_WORKER_PROGRAMS.values())), BROKER_SIGNED_CONFIG: (BROKER_SIGNER_KEY,)}
BROKER_VECTORS_NAME = re.compile(r"vectors\.json")
# G-HE5B-2's decode-order clause (Q-HE5B-3 (a), condition 1): i02.rs's decode function, read as the token rules read a
# source, names each step exactly once and in decode_frame's order (frame.rs:64-85, then its check_structure); i02.rs's
# three limits are these exact constants; and decode runs decode_datagram under the datagram bound, then the kind limit,
# which compares the canonical length with the 16 KiB bound and refuses F02.
HE005B_DECODE_FUNCTION = "decode_datagram"
HE005B_DECODE_STEPS = tuple((re.compile(pattern), name) for pattern, name in (
    (r"\braw\.len\(\)\s*>\s*limit\b", "the size limit"),
    (r"\bstd::str::from_utf8\(\s*raw\s*\)", "UTF-8"),
    (r"\bjson::parse\(", "the strict parse"),
    (r"\bParseError::Constant\s*=>\s*FrameError::F03\b", "a refused constant as F03"),
    (r"\bParseError::Duplicate\s*=>\s*FrameError::F05\b", "a duplicate key as F05"),
    (r"\bParseError::Syntax\s*=>\s*FrameError::F06\b", "any other parse error as F06"),
    (r"\bjson::canonical\(\s*&\s*value\s*\)", "the canonical re-encoding"),
    (r"\bencoded\s*!=\s*raw\b", "the byte comparison"),
    (r"\bjson::depth\(\s*&\s*value\s*\)\s*>\s*MAX_DEPTH\b", "depth at most 16"),
    (r"\bjson::contains_float\(", "no float"),
    (r"\bjson::contains_control\(", "no control character"),
    (r"\bschema\.is_valid\(", "the schema")))
HE005B_LIMITS = tuple((re.compile(pattern), name) for pattern, name in (
    (r"\bpub\s+const\s+MAX_DATAGRAM_BYTES\s*:\s*usize\s*=\s*65_?536\s*;", "MAX_DATAGRAM_BYTES = 65,536"),
    (r"\bpub\s+const\s+MAX_CONTROL_BYTES\s*:\s*usize\s*=\s*16_?384\s*;", "MAX_CONTROL_BYTES = 16,384"),
    (r"\bpub\s+const\s+MAX_DEPTH\s*:\s*usize\s*=\s*16\s*;", "MAX_DEPTH = 16")))
HE005B_KIND_LIMIT = (
    ("decode", ((re.compile(r"\bdecode_datagram\(\s*raw\s*,\s*MAX_DATAGRAM_BYTES\s*,"), "decode_datagram under MAX_DATAGRAM_BYTES"),
                (re.compile(r"\bcheck_control_size\("), "the kind limit"))),
    ("check_control_size", ((re.compile(r"\bcanonical_length\s*>\s*MAX_CONTROL_BYTES\b"), "the 16 KiB comparison"),
                            (re.compile(r"\bFrameError::F02\b"), "F02"))))
# G-HE5B-2's presence clause: the differential test exists, calls decode_frame and the decode function, and names each
# form condition 1 lists, as a string literal.
HE005B_DIFFERENTIAL = "crates/broker/tests/i02_differential.rs"
HE005B_DIFFERENTIAL_CALLS = (re.compile(r"\bdecode_frame\s*\("), re.compile(r"\bdecode_datagram\s*\("))
HE005B_FORMS = ("oversize", "truncated", "trailing byte", "not UTF-8", "duplicate key", "float", "control character",
                "depth 17", "schema miss", "digest mismatch")
# G-HE5B-2's names clause: what the four modules never name, read without comments and literal contents and outside
# strict test blocks.
HE005B_REFUSED_NAMES = tuple((re.compile(pattern), name) for pattern, name in (
    (r"\bstd::fs\b", "std::fs"), (r"\bstd::net\b", "std::net"), (r"\bstd::os\b", "std::os"), (r"\bstd::io\b", "std::io"),
    (r"\bstd::process\b", "std::process"), (r"\bstd::thread\b", "std::thread"), (r"\bgate_sys\b", "gate_sys"),
    (r"\brole_seal\b", "role_seal"), (r"\bextern\b", "extern (a foreign item)"), (r"\bunsafe\b", "unsafe")))
# HE-005B PR review round 1, R1-3 and R1-4 (Q-HE5B-R1-2 (a), MON-R10-HE005B-R1): G-HE5B-2 folds the observer
# logic-module construction the plan cites (check_observer_logic's, by reference, its items unchanged: the first entry of
# OBSERVER_LOGIC_WORDS, CRATE_PATH_ROOTS, CODE_PATH and allowed_logic_path) over the four modules, with B's own
# whitelist: crate:: and self:: paths only to the four modules themselves, i05-protocol's items they use (the plan's
# json, sha256, base64 and schema, the brief's FrameError, and i05_client's decode_frame, i05_v3_schema and Datagram),
# std's ordered collections and std::str. So std::time, std's hashed collections, super:: paths and the broker's own
# seal, listener and lib.rs items are refused. OBSERVER_LOGIC_WORDS' include entry stays G-HE5B-4's (i02.rs embeds).
HE005B_LOGIC_PATHS = (tuple(("crate", name) for name in HE005B_MODULES) + tuple(("self", name) for name in HE005B_MODULES)
                      + tuple(("i05_protocol", name) for name in ("json", "sha256", "base64", "schema", "FrameError",
                                                                    "decode_frame", "i05_v3_schema", "Datagram"))
                      + tuple(("std", "collections", name) for name in ("BTreeMap", "BTreeSet", "VecDeque"))
                      + (("std", "str"),))
HE005B_LOGIC_WORDS = OBSERVER_LOGIC_WORDS[:1]
# G-HE5B-5 (Q-HE5B-5 (a), condition 2): the gate-qualification token, its one file and its one minting function, with
# that function's exact signature (R240's clauses in G-D2-8's form).
HE005B_TOKEN = "GateQualified"
HE005B_TOKEN_HOME = "crates/broker/src/gate_peer.rs"
HE005B_TOKEN_MINT = "qualify_gate"
HE005B_TOKEN_SIGNATURE = (
    re.compile(r"\bpub\s+fn\s+qualify_gate\s*\(\s*observed\s*:\s*&\s*GateObservation\s*,\s*gate_executable_path\s*:\s*&"
               r"\s*str\s*\)\s*->\s*Result\s*<\s*GateQualified\s*,\s*GateRefusal\s*>\s*\{"),
    "pub fn qualify_gate(observed: &GateObservation, gate_executable_path: &str) -> Result<GateQualified, GateRefusal>")
# HE-003B DESIGN section 2.6 (D1-5, D2-1): the TLS deny-list over gate-tls's non-test sources, raw text with comments,
# each a case-sensitive regular expression tolerant of whitespace around `=`, `(` and `::`. HE-003C DESIGN section 5
# (D1-8, Q-HE3C-5 (b)): one global list, kept whole and amended with the client hazards (session stores and TLS 1.2
# resumption, ECH, which sends an outer SNI whatever enable_sni says, a client certificate resolver, ticket requests).
TLS_FORBIDDEN = tuple((re.compile(pattern), name) for pattern, name in (
    (r"KeyLogFile", "KeyLogFile"), (r"SSLKEYLOGFILE", "SSLKEYLOGFILE"), (r"KeyLog", "KeyLog"), (r"key_log", "key_log"),
    (r"PemObject", "PemObject"), (r"pem\s*::", "pem::"), (r"from_pem", "from_pem"),
    (r"install_default", "install_default"), (r"get_default", "get_default"), (r"::\s*builder\s*\(", "::builder("),
    (r"builder_with_protocol_versions", "builder_with_protocol_versions"),
    (r"danger", "danger"), (r"allow_unauthenticated", "allow_unauthenticated"),
    (r"with_no_client_auth", "with_no_client_auth"), (r"NoClientAuth", "NoClientAuth"),
    (r"ServerSessionMemoryCache", "ServerSessionMemoryCache"), (r"Ticketer", "Ticketer"),
    (r"ticketer\s*=(?!=)", "ticketer ="), (r"enable_secret_extraction", "enable_secret_extraction"),
    (r"dangerous_extract_secrets", "dangerous_extract_secrets"),
    (r"in_memory_sessions", "in_memory_sessions"), (r"Resumption\s*::\s*store", "Resumption::store"),
    (r"ClientSessionMemoryCache", "ClientSessionMemoryCache"), (r"tls12_resumption", "tls12_resumption"),
    (r"with_ech", "with_ech"), (r"EchMode", "EchMode"), (r"with_client_cert_resolver", "with_client_cert_resolver"),
    (r"send_ticket_request", "send_ticket_request"),
    # HE-003D DESIGN section 5 (HE-003C PR R1-1, D1-2): a second way to set the client's trust anchors.
    (r"with_root_certificates", "with_root_certificates")))
# The settings gate-tls's sources (read with comments removed and literal contents emptied) name exactly once, each as
# this assignment; and, in tls.rs, the certificate resolver of DESIGN section 20.
TLS_SETTINGS = (("max_early_data_size", r"\bmax_early_data_size\s*=\s*0\b"),
                ("send_tls13_tickets", r"\bsend_tls13_tickets\s*=\s*0\b"),
                ("send_half_rtt_data", r"\bsend_half_rtt_data\s*=\s*false\b"),
                ("session_storage", r"\bsession_storage\s*=\s*Arc\s*::\s*new\s*\(\s*NoServerSessionStorage\s*\{\s*\}\s*\)"),
                # HE-003C DESIGN section 5: the client's positive settings, each counted once across gate-tls too.
                ("resumption", r"\bresumption\s*=\s*Resumption\s*::\s*disabled\s*\(\s*\)"),
                ("enable_early_data", r"\benable_early_data\s*=\s*false\b"),
                ("enable_sni", r"\benable_sni\s*=\s*false\b"))
TLS_RESOLVER = ((r"\bwith_cert_resolver\s*\(", "with_cert_resolver("),
                (r"\bSingleCertAndKey\s*::\s*from\s*\(", "SingleCertAndKey::from("))
# HE-003C DESIGN section 5 (D1-8): the client's authentication and its webpki verifier, each named exactly once, in
# tls_client.rs (mirroring TLS_RESOLVER). HE-003D DESIGN section 5 (HE-003C PR R1-1, D1-2): any mention counts (read
# without comments), over gate-tls's and the binary's sources together.
TLS_CLIENT_AUTH = ((r"\bwith_client_auth_cert\b", "with_client_auth_cert"),
                   (r"\bwith_webpki_verifier\b", "with_webpki_verifier"))
# HE-003C DESIGN section 5 (D2-4 of HE-003B): among gate-tls's non-test sources only exchange.rs constructs an
# UpstreamResponse (stage_response and write_response build it from the bytes they digest). Effect-gate's constructions
# are test-only, and its non-test mentions are the definition and patterns, so the rule is scoped to gate-tls. HE-003D
# DESIGN section 5 (R1-1, D1-2): outside exchange.rs no gate-tls source and no source of the binary names it at all
# (read without comments: a use, a rename, an alias, a where-clause, a clone are all mentions), and neither defines a
# macro (macro_rules), which could assemble the name.
UPSTREAM_RESPONSE = re.compile(r"\bUpstreamResponse\b")
UPSTREAM_RESPONSE_HOME = "crates/gate-tls/src/exchange.rs"
MACRO_RULES = re.compile(r"\bmacro_rules\b")
# The crates check_tls reads: gate-tls (which must have sources) and the binary (HE-003D DESIGN section 5, C7).
TLS_CRATES = (GATE_TLS, "crates/gate")
# HE-004C DESIGN-C section 15 (G3; D1-14 (b)): check_tls's group O, crates/observer, a client only. Its non-test sources
# hold none of TLS_FORBIDDEN nor of this server-side list in their raw text (comments included); read with comments
# removed and literal contents emptied they set resumption, enable_early_data and enable_sni exactly once each, as the
# closed setting, name with_client_auth_cert and with_webpki_verifier exactly once each, in crates/observer/src/tls.rs,
# and define no macro_rules macro. The counts are per group, so planeon-gate's sources and counts stay as they are.
OBSERVER_TLS = "crates/observer/src/tls.rs"
OBSERVER_TLS_FORBIDDEN = tuple((re.compile(name), name) for name in (
    "ServerConfig", "ServerConnection", "WebPkiClientVerifier", "with_cert_resolver", "with_single_cert",
    "max_early_data_size", "send_tls13_tickets", "send_half_rtt_data", "session_storage", "NoServerSessionStorage",
    "SingleCertAndKey", "ResolvesServerCert"))
OBSERVER_TLS_SETTINGS = tuple(setting for setting in TLS_SETTINGS if setting[0] in ("resumption", "enable_early_data",
                                                                                     "enable_sni"))
# The linked-source patterns below are matched against the source with the whitespace around every `::` removed
# (PATH_SPACE), so `std :: process` is `std::process` to them.
PATH_SPACE = re.compile(r"\s*::\s*")
# std's own openers and the modules no linked crate names; the workspace's Gate::create, Gate::open,
# PolicyGate::create, PolicyGate::open and FileStores::open do not match. TryLockError and Metadata are never named.
LINKED_FORBIDDEN = (r"std::process", r"std::env", r"std::net", r"std::path", r"\bPath\b", r"\bPathBuf\b", r"DirBuilder",
                    r"OpenOptions", r"File::open", r"File::create", r"File::options", r"\bTryLockError\b", r"\bMetadata\b")
# Forms that would name std's modules without spelling their paths: a top-level grouped or glob std import (a nested
# group such as std::collections::{..} is still read), a std path a macro completes, and an extern crate (an alias).
LINKED_FORMS = ((re.compile(r"\bextern\s+crate\b"), "declares an extern crate"),
                (re.compile(r"std::[{*]"), "imports a top-level group or glob of std"),
                (re.compile(r"std(?:::\w+)+::\*"), "imports a nested glob of std"),
                (re.compile(r"\bstd\s+as\b"), "renames std"),
                (re.compile(r"std::\$"), "completes a std path in a macro"),
                # PR review round 1, R1-4: the word asm at all (inline assembly needs the asm macro named somewhere in
                # the crate, so no macro or renaming import can call it from a linked source).
                (re.compile(r"\basm\b"), "names asm (inline assembly)"))
# PR review round 1, R1-2: a use declaration (not `use<..>`, precise capturing), read with comments removed and literal
# contents emptied, and its tree's tokens; a tree holding anything else refuses.
USE_DECLARATION = re.compile(r"\buse\b(?!\s*<)([^;]*);")
USE_TOKEN = re.compile(r"\s*(::|[A-Za-z_]\w*|[{},*])")
# The std::os paths a linked source may name besides the fs items: the fd items, in FD_FILES only (HE-003A adds the
# channel module).
OPENAT_FD_PATH = re.compile(r"std::os::fd::\w+")
FD_ITEMS = re.compile(r"std::os::fd|\b(?:FromRawFd|AsRawFd|IntoRawFd|RawFd|OwnedFd|BorrowedFd|AsFd)\b")
# The only std fs items a linked source may name, each where it may (longest first): any other occurrence of the word
# fs (another item, a module import, a grouped import of these) refuses.
# HE-004D1 (G-D1-2): MetadataExt also in observer-sys (kernel.rs reads its own descriptors' device, inode and mode).
FS_ITEMS = (("std::os::unix::fs::MetadataExt", lambda rel: rel.startswith(("crates/gate-sys/", "crates/observer-sys/"))),
            ("std::os::unix::fs::FileExt",
             lambda rel: rel.startswith("crates/gate-sys/") or rel == "crates/effect-gate/src/file_store.rs"),
            ("std::fs::File", lambda rel: True))
STD_USE = re.compile(r"\buse\b\s*(?:::)?std\b[^;]*;", re.S)
UNSAFE = re.compile(r"\bunsafe\b")
# Code from a file the scans do not read: a path attribute on a module (also under cfg_attr), and the macro include!
# under any spelling (the word include: include!, a path to it, an import renaming it; include_str! and include_bytes!
# are other words).
INCLUDED_CODE = ((re.compile(r"#\s*!?\s*\[\s*(?:path\b|cfg_attr\s*\([^\]]*\bpath\s*=)"), "has a path attribute"),
                 (re.compile(r"\binclude\b"), "names include"),
                 # Forms the other patterns cannot read: a raw identifier (r#process, r#path) and inline assembly
                 # (asm!, and the words global_asm and naked_asm, so a renaming import is refused too: HE-002C PR
                 # review round 3, R3-1; the word asm after arch:: (also in a group) and before `as`: HE-002S PR
                 # review round 1, R1-4).
                 (re.compile(r"\br#[A-Za-z_]"), "uses a raw identifier"),
                 (re.compile(r"\b(?:global_asm|naked_asm)\b|\basm\s*!|\barch\s*::\s*(?:\{[^}]*)?\basm\b|\basm\s+as\b"),
                  "uses inline assembly"))
# Cargo target tables whose path key would compile a file the scans do not read, and the package's build-script key.
MANIFEST_TARGETS = ("lib", "bin", "test", "bench", "example")
CRT_OBJECTS = ("crtbegin.o", "crtbeginS.o", "crtend.o", "crtendS.o")
CRT_MARKERS = {"crtbegin": ({"__do_init", "__do_fini"}, {"frame_dummy", "__do_global_dtors_aux"}),
               "crtend": ({"__EH_FRAME_LIST_END__"}, {"__FRAME_END__", "__TMC_END__"})}
ET_EXEC, ET_DYN = 2, 3
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO = 1, 2, 3, 0x6474E551, 0x6474E552
PF_X, PF_W = 1, 2
SHT_SYMTAB = 2
DT_NULL, DT_NEEDED, DT_RELA, DT_RELASZ, DT_RELAENT, DT_REL, DT_JMPREL, DT_RELR = 0, 1, 7, 8, 9, 17, 23, 36
DT_FLAGS_1, DF_1_PIE = 0x6FFFFFFB, 0x08000000


class GateError(Exception):
    pass


def say(message: str) -> None:
    for line in str(message).splitlines() or [""]:
        print(PREFIX + line, flush=True)


def require(condition: object, message: str) -> None:
    if not condition:
        raise GateError(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def run(argv: list[str]) -> str:
    return subprocess.run(argv, capture_output=True, text=True, check=True, timeout=120).stdout


# --- ELF ----------------------------------------------------------------------------------------------

def elf_header(raw: bytes) -> dict:
    require(len(raw) >= 64 and raw[:4] == b"\x7fELF" and raw[4] == 2 and raw[5] == 1, "not a little-endian ELF64 file")
    e_type, e_machine = struct.unpack_from("<HH", raw, 16)
    e_phoff, e_shoff = struct.unpack_from("<QQ", raw, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", raw, 54)
    return {"type": e_type, "machine": e_machine, "phoff": e_phoff, "shoff": e_shoff, "phentsize": e_phentsize,
            "phnum": e_phnum, "shentsize": e_shentsize, "shnum": e_shnum, "shstrndx": e_shstrndx}


def program_headers(raw: bytes, header: dict) -> list[tuple]:
    require(header["phentsize"] == 56 and header["phoff"] + header["phnum"] * 56 <= len(raw), "program header table")
    return [struct.unpack_from("<IIQQQQQQ", raw, header["phoff"] + index * 56) for index in range(header["phnum"])]


def sections(raw: bytes, header: dict) -> list[tuple[str, tuple]]:
    """(name, header) pairs in section order; header = (name, type, flags, addr, offset, size, link, info, align, entsize)."""
    require(header["shentsize"] == 64 and header["shoff"] + header["shnum"] * 64 <= len(raw), "section header table")
    require(header["shstrndx"] < header["shnum"], "section name table index")
    entries = [struct.unpack_from("<IIQQQQIIQQ", raw, header["shoff"] + index * 64) for index in range(header["shnum"])]
    names = entries[header["shstrndx"]]
    strtab = raw[names[4]:names[4] + names[5]]
    return [(strtab[entry[0]:strtab.index(b"\0", entry[0])].decode("ascii", "replace"), entry) for entry in entries]


def section_bytes(raw: bytes, entry: tuple) -> bytes:
    require(entry[4] + entry[5] <= len(raw), "section outside the file")
    return raw[entry[4]:entry[4] + entry[5]]


def symbol_names(raw: bytes) -> set[str]:
    """Every symbol name in .symtab, local ones included (the crt markers are static symbols)."""
    table = sections(raw, elf_header(raw))
    symtabs = [entry for _, entry in table if entry[1] == SHT_SYMTAB]
    require(len(symtabs) == 1, "no single .symtab")
    symtab = symtabs[0]
    require(symtab[6] < len(table) and symtab[9] == 24, "symbol table layout")
    strings = section_bytes(raw, table[symtab[6]][1])
    entries = section_bytes(raw, symtab)
    names = set()
    for offset in range(0, len(entries) - len(entries) % 24, 24):
        name_offset = struct.unpack_from("<I", entries, offset)[0]
        names.add(strings[name_offset:strings.index(b"\0", name_offset)].decode("ascii", "replace"))
    names.discard("")
    return names


def vaddr_offset(phdrs: list[tuple], vaddr: int) -> int:
    for p_type, _, offset, address, _, filesz, _, _ in phdrs:
        if p_type == PT_LOAD and address <= vaddr < address + filesz:
            return offset + (vaddr - address)
    raise GateError("address outside every PT_LOAD")


def comment_markers(pin: dict) -> tuple[bytes, bytes]:
    """The .comment lines every binary must carry: rustc's release and commit, and LLD of rustc's LLVM version."""
    return (("rustc version %s (%s " % (pin["rustc"]["release"], pin["rustc"]["commit"][:9])).encode(),
            ("Linker: LLD %s " % pin["rustc"]["llvm"]).encode())


def check_binary(raw: bytes, target: str, shape: str, markers: tuple[bytes, bytes],
                 host_paths: tuple[bytes, ...] = HOST_PATHS, exempt: bytes = b"") -> int:
    """The shape, the .comment markers and no build-host path. HE-004D1 (G-D1-16; owner decision Q-HE4D1-D3 (a)): with
    `exempt` (planeon-observer's embedded native-profile v4 schema), those bytes must occur exactly once, and the host-path
    scan reads a copy with that one span blanked (zero bytes of the same length); every needle outside it still fails.
    The span's offset, or -1 without `exempt`."""
    header = elf_header(raw)
    require(header["machine"] == MACHINE[target], "wrong e_machine")
    phdrs = program_headers(raw, header)
    types = [p[0] for p in phdrs]
    require(PT_INTERP not in types, "PT_INTERP present")
    stacks = [p for p in phdrs if p[0] == PT_GNU_STACK]
    require(len(stacks) == 1 and not stacks[0][1] & PF_X, "PT_GNU_STACK missing or executable")
    require(not any(p[0] == PT_LOAD and p[1] & PF_W and p[1] & PF_X for p in phdrs), "a writable and executable PT_LOAD")
    if shape == "static-pie":
        require(header["type"] == ET_DYN, "static-pie must be ET_DYN")
        require(PT_GNU_RELRO in types, "PT_GNU_RELRO missing")
        dynamic = [p for p in phdrs if p[0] == PT_DYNAMIC]
        require(len(dynamic) == 1 and dynamic[0][2] + dynamic[0][5] <= len(raw), "static-pie needs exactly one PT_DYNAMIC")
        tags: dict[int, int] = {}
        for offset in range(dynamic[0][2], dynamic[0][2] + dynamic[0][5] - 15, 16):
            tag, value = struct.unpack_from("<qQ", raw, offset)
            if tag == DT_NULL:
                break
            require(tag != DT_NEEDED, "DT_NEEDED in a static binary")
            require(tag not in (DT_REL, DT_JMPREL, DT_RELR), "relocations other than RELA")
            tags[tag] = value
        require(tags.get(DT_FLAGS_1, 0) & DF_1_PIE, "DF_1_PIE missing")
        if DT_RELA in tags:
            require(tags.get(DT_RELAENT) == 24, "RELA entry size")
            start = vaddr_offset(phdrs, tags[DT_RELA])
            require(start + tags.get(DT_RELASZ, 0) <= len(raw), "RELA table outside the file")
            for offset in range(start, start + tags.get(DT_RELASZ, 0), 24):
                info = struct.unpack_from("<Q", raw, offset + 8)[0]
                require(info & 0xFFFFFFFF == RELATIVE[target], "a non-relative relocation")
    else:
        require(shape == "static" and header["type"] == ET_EXEC and PT_DYNAMIC not in types,
                "static must be ET_EXEC without PT_DYNAMIC")
    comments = [entry for name, entry in sections(raw, header) if name == ".comment"]
    require(len(comments) == 1, ".comment missing")
    lines = section_bytes(raw, comments[0]).split(b"\0")
    for marker in markers:
        require(any(line.startswith(marker) for line in lines), ".comment does not name %s" % marker.decode().strip())
    offset, scanned = -1, raw
    if exempt:
        count = raw.count(exempt)
        require(count == 1, "the exempt span (the embedded schema) occurs %d times, not exactly once (G-D1-16)" % count)
        offset = raw.find(exempt)
        scanned = raw[:offset] + bytes(len(exempt)) + raw[offset + len(exempt):]
    for needle in host_paths:
        require(needle not in scanned, "a build-host path is in the binary")
    return offset


# HE-004D1 DESIGN-D1 section 19 (G-D1-16): the one binary with an exempt span, and the contract file whose bytes it is.
EXEMPT_SPANS = {"planeon-observer": "contracts/native-profile-v4/qualification.schema.json"}


def binary_exempt(binary: str, base: Path) -> bytes:
    """The bytes check_binary exempts for `binary` (G-D1-16): planeon-observer's embedded schema, read from `base` and
    checked against its CONTRACTS pin first; nothing for every other binary."""
    rel = EXEMPT_SPANS.get(binary)
    if rel is None:
        return b""
    data = (base / rel).read_bytes()
    require(sha256(data) == CONTRACTS[rel], "%s differs from its registered bytes (G-D1-16)" % rel)
    return data


def check_crt_symbols(name: str, names: set[str]) -> None:
    required, forbidden = CRT_MARKERS["crtbegin" if name.startswith("crtbegin") else "crtend"]
    require(required <= names and not forbidden & names, "%s is not compiler-rt's crt object" % name)


# --- toolchain, workspace, table, sources ---------------------------------------------------------------

def check_toolchain(pin: dict) -> str:
    fields = dict(line.split(": ", 1) for line in run(["rustc", "-vV"]).splitlines()[1:] if ": " in line)
    require(fields.get("release") == pin["rustc"]["release"] and fields.get("commit-hash") == pin["rustc"]["commit"]
            and fields.get("host") == pin["host"] and fields.get("LLVM version") == pin["rustc"]["llvm"],
            "rustc is not the pinned toolchain")
    require(run(["cargo", "-V"]).strip() == pin["cargo"], "cargo is not the pinned toolchain")
    sysroot = run(["rustc", "--print", "sysroot"]).strip()
    require(sysroot == pin["sysroot"], "rustc's sysroot is not the pinned tree")
    for target in pin["targets"]:
        libdir = run(["rustc", "--print", "target-libdir", "--target", target]).strip()
        require(libdir == "%s/lib/rustlib/%s/lib" % (sysroot, target), "target libdir for " + target)
    tools = Path(pin["commandLineTools"]["path"])
    clang = tools / "usr/bin/clang"
    settings = tools / "SDKs/MacOSX.sdk/SDKSettings.json"
    require(clang.is_file() and settings.is_file(), "the Command Line Tools are missing")
    found = run([str(clang), "--version"]).splitlines()[0]
    sdk = json.loads(settings.read_text(encoding="utf-8"))["Version"]
    say("toolchain: rustc %s (%s), %s; Command Line Tools: %s, SDK %s"
        % (fields["release"], fields["commit-hash"][:9], pin["cargo"], found, sdk))
    # HE-003B DESIGN section 2.5 (owner decision Q-HE3B-3 (a)): ring's C and assembly in the effect gate are compiled by
    # this clang, so a different clang version or SDK fails; the pinned compiler and archiver are the Command Line
    # Tools' own, xcode-select names them (so the /usr/bin/cc shim of the darwin build resolves to the same clang), and
    # nothing earlier on PATH shadows cc or ar (Q-HE3B-23 (a)).
    require((found, sdk) == (pin["commandLineTools"]["clang"], pin["commandLineTools"]["sdk"]),
            "the Command Line Tools differ from toolchain.json (clang %r, SDK %r)" % (found, sdk))
    c_toolchain = pin["cToolchain"]
    require(c_toolchain["compiler"] == str(clang), "the pinned C compiler is not the Command Line Tools' clang")
    require(c_toolchain["archiver"] == str(tools / "usr/bin/ar") and Path(c_toolchain["archiver"]).is_file(),
            "the pinned archiver is not the Command Line Tools' ar")
    require(run(["xcode-select", "-p"]).strip() == str(tools), "xcode-select does not name the pinned Command Line Tools")
    require(shutil.which("cc") == "/usr/bin/cc" and shutil.which("ar") == "/usr/bin/ar",
            "the first cc and ar on PATH are not /usr/bin/cc and /usr/bin/ar")
    return sysroot


def cargo_env(pin: dict) -> dict:
    """The cargo config's [env], derived from toolchain.json's cToolchain (HE-003B DESIGN section 2.3): the pinned
    compiler and archiver for both musl targets and the x86_64 flag line, each in its `force = true` form."""
    c_toolchain = pin["cToolchain"]
    env = {}
    for target in pin["targets"]:
        key = target.replace("-", "_")
        env["CC_" + key] = {"value": c_toolchain["compiler"], "force": True}
        env["AR_" + key] = {"value": c_toolchain["archiver"], "force": True}
        if c_toolchain["cflags"].get(target):
            env["CFLAGS_" + key] = {"value": c_toolchain["cflags"][target], "force": True}
    return env


VENDORED_SOURCE = {"crates-io": {"replace-with": "vendored-sources"},
                   "vendored-sources": {"directory": "host-enforcement/vendor"}}


def check_cargo_config(pin: dict, root: Path) -> None:
    """The repository-root cargo config (HE-003B DESIGN section 2.6, formerly check_linker): exactly [net], [target],
    [source] and [env]; it links both musl targets through the wrapper, and the wrapper execs the pinned rust-lld with
    the pinned sysroot's lib/ on the dylib search path (so a pin change cannot miss the wrapper); crates.io is replaced
    by the vendored directory source; [env] is the table derived from cToolchain."""
    config = tomllib.loads((root / ".cargo/config.toml").read_text(encoding="utf-8"))
    require(set(config) == {"net", "target", "source", "env"},
            "the cargo config must hold only [net], [target], [source] and [env]")
    require(config.get("net") == {"offline": True}, "the cargo config must set [net] offline = true and nothing else")
    flags = ["-C", "link-self-contained=yes", "-C", "target-feature=+crt-static"]
    require(set(config.get("target", {})) == set(pin["targets"]), "the cargo config must name exactly the pinned targets")
    for target in pin["targets"]:
        require(config["target"][target] == {"linker": pin["linkerWrapper"], "rustflags": flags},
                "the cargo config for %s is not the wrapper with the static flags" % target)
    require(config.get("source") == VENDORED_SOURCE, "the cargo config's [source] is not the vendored directory source")
    require(config.get("env") == cargo_env(pin), "the cargo config's [env] is not the table toolchain.json pins")
    lines = (root / pin["linkerWrapper"]).read_text(encoding="utf-8").splitlines()
    require(lines[:1] == ["#!/bin/sh"], "the linker wrapper must start with #!/bin/sh")
    commands = [line for line in lines if line and not line.startswith("#")]
    require(commands == ["DYLD_FALLBACK_LIBRARY_PATH=%s/lib" % pin["sysroot"], "export DYLD_FALLBACK_LIBRARY_PATH",
                         'exec %s/lib/rustlib/%s/bin/rust-lld "$@"' % (pin["sysroot"], pin["host"])],
            "the linker wrapper does not exec the pinned rust-lld")


def check_contracts(base: Path) -> int:
    """Every registered harness-onion contract file is present byte-exact, and contracts/ holds nothing else."""
    root = base / "contracts"
    found = {path.relative_to(base).as_posix() for path in root.rglob("*") if path.is_file() or path.is_symlink()}
    require(found == set(CONTRACTS) | {"contracts/PROVENANCE.md"}, "contracts/ holds exactly the registered files")
    for path, expected in CONTRACTS.items():
        require(not (base / path).is_symlink() and sha256((base / path).read_bytes()) == expected,
                "a contract file differs from its registered bytes: " + path)
    return len(CONTRACTS)


def linked(dependencies: dict, name: str) -> set:
    """The workspace crates in a crate's dependency closure, the crate included."""
    seen, todo = set(), [name]
    while todo:
        crate = todo.pop()
        if crate not in seen:
            seen.add(crate)
            todo.extend(dependencies[crate])
    return seen


def patch_table() -> dict:
    """The one [patch] table the workspace manifest may hold (HE-003D DESIGN section 2)."""
    return {"crates-io": {name: {"path": "vendor/%s-%s" % (name, version)} for name, version in PATCH_CRATES}}


def check_workspace(base: Path, vendor: list[dict] | None = None) -> dict:
    """The workspace members, each with its direct workspace (path) dependencies. HE-003B DESIGN section 2.6: besides
    path dependencies, only REGISTRY_LINES (gate-tls's exact registry lines); no [replace]; in Cargo.lock the packages
    with a source are exactly the vendor table's rows (`vendor`) that are not patched, each from crates.io with the row's
    checksum and dependency list. HE-003D DESIGN sections 2 and 5: when the vendor table has LINKED rows, they must be
    exactly PATCH_CRATES, the manifest's [patch] must be exactly patch_table(), and the packages without a source are
    exactly the workspace crates plus those rows, each patched package with the row's version and dependency list and
    no checksum; without LINKED rows (the self-tests' tables) no [patch] is allowed."""
    workspace = tomllib.loads((base / "Cargo.toml").read_text(encoding="utf-8"))
    patched = {(row["name"], row["version"]) for row in (vendor or []) if row.get("role") == "LINKED"}
    require("replace" not in workspace, "the workspace manifest has a [patch] or [replace]")
    if patched:
        require(patched == set(PATCH_CRATES), "the vendor table's LINKED crates are not the [patch] table's")
        require(workspace.get("patch") == patch_table(),
                "the workspace manifest's [patch] or [replace] is not exactly the vendored path table")
    else:
        require("patch" not in workspace, "the workspace manifest has a [patch] or [replace]")
    names, paths = {}, {}
    manifests = []
    for member in workspace["workspace"]["members"]:
        manifest = tomllib.loads((base / member / "Cargo.toml").read_text(encoding="utf-8"))
        package = manifest["package"]
        require("build" not in package and not (base / member / "build.rs").exists(), "a build script in " + member)
        library = manifest.get("lib", {})
        require(not library.get("proc-macro") and not library.get("proc_macro"), "a proc-macro crate in " + member)
        require("build-dependencies" not in manifest and "target" not in manifest, "build or target dependencies in " + member)
        # A feature could enable a registry crate's features (rustls/tls12) without changing Cargo.lock (PR review R1-3).
        require("features" not in manifest, "a [features] table in " + member)
        names[package["name"]] = set()
        paths[(base / member).resolve()] = package["name"]
        manifests.append((member, package["name"], manifest))
    for member, name, manifest in manifests:
        lines = REGISTRY_LINES.get(member, {})
        for table in ("dependencies", "dev-dependencies"):
            for dependency, spec in manifest.get(table, {}).items():
                if table == "dependencies" and dependency in lines:
                    require(spec == lines[dependency], "the registry dependency %s of %s is not its pinned line"
                            % (dependency, member))
                    continue
                require(type(spec) is dict and set(spec) == {"path"} and (base / member / spec["path"]).resolve() in paths
                        and paths[(base / member / spec["path"]).resolve()] == dependency,
                        "a dependency outside the workspace in " + member)
                if table == "dependencies":
                    names[name].add(dependency)
    packages = tomllib.loads((base / "Cargo.lock").read_text(encoding="utf-8"))["package"]
    local = [package for package in packages if "source" not in package]
    is_patched = lambda package: (package["name"], package.get("version")) in patched
    require(sorted(package["name"] for package in local if not is_patched(package)) == sorted(names)
            and all("checksum" not in package for package in local),
            "Cargo.lock does not list exactly the workspace crates")
    rows = {(row["name"], row["version"]): row for row in (vendor or [])}
    require(sorted((package["name"], package["version"]) for package in local if is_patched(package)) == sorted(patched),
            "Cargo.lock does not list exactly the patched vendored crates as path packages")
    for package in local:
        if is_patched(package):
            require(sorted(package.get("dependencies", [])) == rows[(package["name"], package["version"])]["dependencies"],
                    "Cargo.lock's dependencies of the patched %s are not the vendor table's" % package["name"])
    registry = [package for package in packages if "source" in package]
    require(len(registry) == len(rows) - len(patched)
            and all(package["source"] == REGISTRY and (package["name"], package["version"]) in rows
                    and not is_patched(package) for package in registry),
            "Cargo.lock names a registry or git package outside the vendor table")
    for package in registry:
        row = rows[(package["name"], package["version"])]
        require(package.get("checksum") == row["sha256"], "Cargo.lock's checksum of %s is not the approved one" % row["name"])
        require(sorted(package.get("dependencies", [])) == row["dependencies"],
                "Cargo.lock's dependencies of %s are not the vendor table's" % row["name"])
    return names


def load_table(raw: bytes, expected: str) -> list[dict]:
    require(sha256(raw) == expected, "the closure table is not the reviewed table")
    table = json.loads(raw)
    require(table["acceptedOutcomes"] == list(ACCEPTED), "accepted outcomes changed")
    keys = [(row["target"], row["path"]) for row in table["rows"]]
    require(len(set(keys)) == len(keys), "duplicate closure rows")
    require(all(row["outcome"] in ACCEPTED for row in table["rows"]), "an outcome that is not accepted")
    return table["rows"]


def check_tree(rows: list[dict], sysroot: Path, targets: list[str]) -> None:
    for target in targets:
        base = sysroot / "lib/rustlib" / target
        files = {}
        for path in base.rglob("*"):
            require(not path.is_symlink(), "a symbolic link in the toolchain tree")
            if path.is_file():
                files[path.relative_to(base).as_posix()] = sha256(path.read_bytes())
        expected = {row["path"]: row["sha256"] for row in rows if row["target"] == target}
        require(files and set(files) == set(expected), "the shipped files of %s differ from the closure table" % target)
        require(all(files[path] == expected[path] for path in files), "a shipped file of %s differs from its row" % target)


def check_sources(base: Path) -> int:
    """The start-up lint: no workspace source contains a forbidden token, except one occurrence of each expression
    STARTUP_EXCEPTIONS allows in its file (removed before the scan, so a second occurrence or any other form still
    refuses)."""
    count = 0
    for path in sorted(base.rglob("*.rs")):
        if path.relative_to(base).parts[0] in ("target", "vendor"):   # the build directory; the pinned vendored crates
            continue
        rel = path.relative_to(base).as_posix()
        text = path.read_text(encoding="utf-8")
        for _, expression in STARTUP_EXCEPTIONS.get(rel, ()):
            text = expression.sub("", text, count=1)
        for token in FORBIDDEN_SOURCE:
            require(token not in text, "%s uses %s (start-up lint)" % (rel, token))
        count += 1
    return count


def workspace_sources(base: Path) -> list[Path]:
    """Every .rs file of the workspace outside the build directory and the vendored crates (tests and binaries
    included). HE-003B DESIGN section 2.1: vendor/ is excluded because check_vendor pins every file under it."""
    return [path for path in sorted(base.rglob("*.rs")) if path.relative_to(base).parts[0] not in ("target", "vendor")]


def check_included_code(base: Path) -> int:
    """A lexical tripwire: no workspace source takes code from a file the other scans do not read (a path attribute,
    include!, a crate manifest's target path or build key, a symlink under crates/) or uses a form the other patterns
    cannot read (a raw identifier, inline assembly), and a crate's src/ holds only .rs files."""
    for path in sorted((base / "crates").rglob("*")):
        require(not path.is_symlink(), "%s is a symlink under crates/" % path.relative_to(base).as_posix())
    for manifest in sorted(base.glob("crates/*/Cargo.toml")):
        table = tomllib.loads(manifest.read_text(encoding="utf-8"))
        rel = manifest.relative_to(base).as_posix()
        require("build" not in table.get("package", {}), "%s names a build script" % rel)
        for kind in MANIFEST_TARGETS:
            targets = table.get(kind, [])
            for target in targets if isinstance(targets, list) else [targets]:
                require(not isinstance(target, dict) or "path" not in target, "%s gives a %s target a path" % (rel, kind))
    for directory in sorted(base.glob("crates/*/src")):
        for path in sorted(directory.rglob("*")):
            require(path.is_dir() and not path.is_symlink() or path.suffix == ".rs",
                    "%s is not a .rs file but lies under a crate's src/" % path.relative_to(base).as_posix())
    count = 0
    for path in workspace_sources(base):
        text = path.read_text(encoding="utf-8")
        for pattern, form in INCLUDED_CODE:
            require(not pattern.search(text), "%s %s (code from a file the scans do not read)"
                    % (path.relative_to(base).as_posix(), form))
        count += 1
    return count


def rust_code(text: str, comments: bool = False, literals: bool = False) -> str:
    """A source as the lexical checks read it (HE-002S PR review round 1, R1-1): line and nested block comments become
    one space (kept as they are with `comments`), string, byte-string and C-string literals keep only their quotes and
    prefix (`""`, `b""`), raw-string literals become `""`, and character and byte literals become `''` (`b''`);
    lifetimes and labels stay; with `literals` (HE-003D, the seal-order grammar's cfg attributes) every literal is
    kept as written. Anything it cannot lex
    refuses: an unterminated block comment or literal, or a quote that starts neither a character literal nor a
    lifetime."""
    out, index, length = [], 0, len(text)
    while index < length:
        char = text[index]
        if text.startswith("//", index):
            end = text.find("\n", index)
            end = length if end < 0 else end
            out.append(text[index:end] if comments else " ")
            index = end
        elif text.startswith("/*", index):
            depth, cursor = 1, index + 2
            while depth:
                require(cursor < length, "an unterminated block comment")
                if text.startswith("/*", cursor):
                    depth, cursor = depth + 1, cursor + 2
                elif text.startswith("*/", cursor):
                    depth, cursor = depth - 1, cursor + 2
                else:
                    cursor += 1
            out.append(text[index:cursor] if comments else " ")
            index = cursor
        elif char in "bcr" and (raw := RAW_STRING.match(text, index)):
            end = text.find('"' + raw.group(1), raw.end())
            require(end >= 0, "an unterminated raw string literal")
            out.append(text[index:end + 1 + len(raw.group(1))] if literals else '""')
            index = end + 1 + len(raw.group(1))
        elif char == '"':
            cursor = index + 1
            while True:
                require(cursor < length, "an unterminated string literal")
                if text[cursor] == "\\":
                    cursor += 2
                elif text[cursor] == '"':
                    break
                else:
                    cursor += 1
            out.append(text[index:cursor + 1] if literals else '""')
            index = cursor + 1
        elif char == "'":
            literal = CHAR_LITERAL.match(text, index)
            if literal:
                out.append(literal.group(0) if literals else "''")
                index = literal.end()
            else:
                lifetime = LIFETIME.match(text, index)
                require(lifetime, "a quote that starts neither a character literal nor a lifetime")
                out.append(lifetime.group(0))
                index = lifetime.end()
        else:
            out.append(char)
            index += 1
    return "".join(out)


def use_paths(tree: str) -> list[tuple[tuple[str, ...], str | None]]:
    """The paths of a use declaration's tree (the text between `use` and `;`), each with its rename or None; a leading
    `::` is dropped, and `self` stays a segment. A tree holding anything but identifiers, `::`, braces, commas and `*`,
    or not in use-tree form, refuses."""
    tokens, index = [], 0
    while tree[index:].strip():
        token = USE_TOKEN.match(tree, index)
        require(token, "a use declaration the linked-source check cannot read")
        tokens.append(token.group(1))
        index = token.end()
    paths: list[tuple[tuple[str, ...], str | None]] = []

    def at(position: int) -> str:
        require(position < len(tokens), "a use declaration the linked-source check cannot read")
        return tokens[position]

    def identifier(token: str) -> bool:
        return token not in ("::", "{", "}", ",", "*", "as")

    def read(position: int, prefix: tuple[str, ...]) -> int:
        if not prefix and at(position) == "::":
            position += 1
        path = prefix
        while True:
            token = at(position)
            if token == "*":
                paths.append((path + ("*",), None))
                return position + 1
            if token == "{":
                position += 1
                while at(position) != "}":
                    position = read(position, path)
                    if at(position) == ",":
                        position += 1
                    else:
                        require(at(position) == "}", "a use declaration the linked-source check cannot read")
                return position + 1
            require(identifier(token), "a use declaration the linked-source check cannot read")
            path, position = path + (token,), position + 1
            if position < len(tokens) and tokens[position] == "::":
                position += 1
                continue
            rename = None
            if position < len(tokens) and tokens[position] == "as":
                rename = at(position + 1)
                require(identifier(rename), "a use declaration the linked-source check cannot read")
                position += 2
            paths.append((path, rename))
            return position

    require(read(0, ()) == len(tokens), "a use declaration the linked-source check cannot read")
    return paths


def source_uses(rel: str, raw: str) -> list[tuple[tuple[str, ...], str | None]]:
    """Every path (with its rename) of a source's use declarations, read with comments and literal contents removed;
    a source or declaration the reader cannot follow refuses, naming the file."""
    try:
        return [path for declaration in USE_DECLARATION.finditer(rust_code(raw))
                for path in use_paths(declaration.group(1))]
    except GateError as error:
        raise GateError("%s: %s (linked-source tripwire)" % (rel, error)) from None


def own_scope_path(path: tuple[str, ...], own: str | None) -> tuple[str, ...]:
    """HE-004-I01B5 G-I01B-6 (a) (DESIGN-I01B5 rev 5 section 6.3; DIB section 6; Q-7 (a)): a use path read in its file's
    own scope: a leading `self`, and in a socket file whose own module is `own` (its file stem; its `super` is the crate
    root) a leading `crate::<own>` or `super::<own>`, dropped when something follows."""
    for prefix in (("self",),) + ((("crate", own), ("super", own)) if own else ()):
        if path[:len(prefix)] == prefix and len(path) > len(prefix):
            return path[len(prefix):]
    return path


def resolved_uses(uses: list[tuple[tuple[str, ...], str | None]],
                  own: str | None = None, root: str = "gate_sys") -> list[tuple[tuple[str, ...], str | None]]:
    """HE-004-I01A2 (HE-004-I01a PR review round 1, R1-3; Q-U7-2 (a)): a source's use paths (source_uses) with the
    source's own aliases followed. A name one of its use paths binds under gate_sys (a rename of gate_sys itself, as
    `use gate_sys as gs;` or `use gate_sys::{self as gs};`, or the last segment or rename of a path below it, as
    `use gs::channel as c;` once gs is known) stands for that gate_sys path: a path starting with it (after a leading
    `self`) is read as the gate_sys path and its remaining segments, again until nothing changes, so a chain of aliases
    resolves. Each path keeps its rename; globs bind nothing. HE-004-I01B5 G-I01B-6 (a): with `own`, a socket file's
    paths through `crate::<own>` or `super::<own>` are read in its own scope too (own_scope_path), so
    `use crate::linux_listen::channel::{send};` in linux_listen.rs imports gate-sys's channel send as
    `use channel::send;` does. HE-005A (R1-5): `root` names the crate whose aliases are followed, gate_sys by default and
    role_seal for check_role_seal_stage_calls."""
    paths = [(own_scope_path(path, own), rename) for path, rename in uses]
    for _ in range(len(paths) + 1):
        bound = {}
        for path, rename in paths:
            if path[:1] != (root,) or path[-1] == "*":
                continue
            target = path[:-1] if path[-1] == "self" else path
            name = rename or target[-1]
            if name != root:
                bound[name] = target
        resolved = [(bound[path[0]] + path[1:], rename) if path and path[0] in bound else (path, rename)
                    for path, rename in paths]
        if resolved == paths:
            break
        paths = resolved
    return paths


def use_path_self_folded(path: tuple[str, ...]) -> tuple[str, ...]:
    """HE-GATE-002 (HE-GATE-001 PR review round 1, HG-R1-1, with HE-005A PR review round 1's R1-1 role_seal twin;
    Q-HG2-1 (a)): a use path with every `self` segment after its head removed, and one trailing `self` kept where the
    path ended in `self`, so `gate_sys::{self::{self}}` reads as `gate_sys::{self}` and `gate_sys::self::channel::Poller`
    as `gate_sys::channel::Poller`. A path of one segment or none is returned unchanged (design review G2-7). Applied
    only where a clause compares a crate-itself path: HE-GATE-001's (i) and R1-5 (a)'s role_seal checks."""
    if len(path) <= 1:
        return path
    kept = (path[0],) + tuple(segment for segment in path[1:] if segment != "self")
    return kept + ("self",) if path[-1] == "self" else kept


def gate_sys_aliases(uses: list[tuple[tuple[str, ...], str | None]]) -> set[str]:
    """HE-004-I01A2 (R1-3): the names resolved use paths (resolved_uses) bind to gate_sys itself."""
    return {rename for path, rename in uses if rename is not None and path in (("gate_sys",), ("gate_sys", "self"))}


def std_names(uses: list[tuple[tuple[str, ...], str | None]]) -> set[str]:
    """`std` and every name the given use paths bind from a std path: the rename, the last segment, or the module
    before a `self` (renames and globs of std are refused by the linked-source checks themselves)."""
    names = {"std"}
    for path, rename in uses:
        if path[0] == "std" and path[-1] != "*":
            names.add(rename or (path[-2] if path[-1] == "self" and len(path) > 1 else path[-1]))
    return names


def check_linked_sources(base: Path) -> int:
    """A lexical tripwire over the non-test sources of the crates EFFECT_GATE will link and of planeon-observer's crate
    (SCANNED_CRATES, HE-004A), with the whitespace around `::` removed first: none names a refused std path (LINKED_FORBIDDEN; the fd items outside FD_FILES; std fs items
    other than the allowed ones; std::os paths other than those), renames a std module or item, or uses a form that
    names std's modules without spelling their paths or the word asm (LINKED_FORMS); and their crate-root attributes.
    A rename is refused in a use of std and, read from the source with comments and literal contents removed, in any
    use whose renamed path has a segment that is `std` or a name some linked source imports from std (the union over
    the three crates, whatever the order, so a `crate::`, `self::` or `super::` path through such a name refuses too;
    HE-002S PR review round 1, R1-2); a glob is refused through the same names (round 2, R2-1). Other std paths pass: it refuses a list, it is not an allowlist of std modules. It
    matches text, not Rust: the compiler's `#![forbid(unsafe_code)]` enforces the roots' rule, and any other form is
    code review's."""
    for root, attribute in CRATE_ROOTS.items():
        require(attribute in (base / root).read_text(encoding="utf-8").splitlines(), "%s lacks %s" % (root, attribute))
    sources = [(path.relative_to(base).as_posix(), path.read_text(encoding="utf-8"))
               for crate in SCANNED_CRATES for path in sorted((base / crate / "src").rglob("*.rs"))]
    uses = {rel: source_uses(rel, raw) for rel, raw in sources}
    from_std = std_names([path for paths in uses.values() for path in paths])
    count = 0
    for rel, raw in sources:
        text = PATH_SPACE.sub("::", raw)
        scanned = text
        for _, expression in LINKED_EXCEPTIONS.get(rel, ()):   # HE-003D (O4): the binary's one exit import
            scanned = expression.sub("", scanned, count=1)
        for pattern in LINKED_FORBIDDEN:
            require(not re.search(pattern, scanned), "%s names %s (linked-source tripwire)" % (rel, pattern.replace("\\b", "")))
        require(rel in FD_FILES or not FD_ITEMS.search(text),
                "%s names a std::os::fd item outside %s" % (rel, " and ".join(FD_FILES)))
        # HE-003A3 (R96): the cgroup2 root's one exact open in linux_os.rs holds the path segment `fs`, excepted once
        # there, as in the start-up lint; any other `fs` word still refuses.
        rest = CGROUP_ROOT_CALL.sub(" ", text, count=1) if rel == LINUX_OS else text
        # HE-004D1 (G-D1-5, R3-1): the file's own root constants, each removed once.
        for _, expression in FS_SCAN_EXCEPTIONS.get(rel, ()):
            rest = expression.sub(" ", rest, count=1)
        for item, allowed in FS_ITEMS:
            if allowed(rel):
                rest = re.sub(re.escape(item) + r"(?!\w)", "", rest)
        require(not re.search(r"\bfs\b", rest),
                "%s names a std fs item other than its allowed ones, one item per use line (linked-source tripwire)" % rel)
        if rel in FD_FILES:
            rest = OPENAT_FD_PATH.sub("", rest)
        require(not re.search(r"std::os\b", rest),
                "%s names a std::os item other than its allowed ones (linked-source tripwire)" % rel)
        for use in STD_USE.finditer(text):
            require(not re.search(r"\sas\s", use.group(0)), "%s renames a std item in a use statement" % rel)
        for pattern, form in LINKED_FORMS:
            require(not pattern.search(text), "%s %s (linked-source tripwire)" % (rel, form))
        for path, rename in uses[rel]:
            require(rename is None or not from_std & set(path),
                    "%s renames a std module or item through a use of a name imported from std (linked-source "
                    "tripwire)" % rel)
            # HE-002S PR review round 2, R2-1: a glob through std or a name imported from std would name std's items
            # without spelling them.
            require(path[-1] != "*" or not from_std & set(path[:-1]),
                    "%s imports a glob through std or a name imported from std (linked-source tripwire)" % rel)
        count += 1
    return count


# HE-GATE-003 (design note DESIGN-HG3 rev 5; design reviews r1 and r2; MON-HG3-RULE, MON-HG3-LIVE, MON-HG3-R1-RULE,
# MON-HG3-R2-RULE): R351, the interior-self check, run right after check_linked_sources and before every reader of use
# paths or code text. Its four clauses are named functions (HEGATE3_FUNCTIONS in test_gate.py), (d) first, because
# (a)-(c) read rust_code, which reads a source as rustc does only when (d) holds.
INTERIOR_SELF_RULE = "interior-self check, R351"
INTERIOR_SELF_TEXT = re.compile(r"::self\b")
SOURCE_SHEBANG = re.compile(rb"#!(?!\s*\[)")
SOURCE_BARE_CR = re.compile(rb"\r(?!\n)")
SOURCE_FENCE = re.compile(rb"\s*---")


def source_text(base: Path, sources: list[tuple[str, str]], rule: str) -> None:
    """HE-GATE-003 R351 (d) (design review r2, G3R2-1/G3R2-2; Q-HG3-9 (a); packet review r1, HG3-R1-1/HG3-R1-3,
    Q-HG3-11/12 (a)): read as bytes, no workspace source starts with `#!` other than an inner attribute (`#!`, optional
    whitespace, `[`), has a frontmatter fence `---` at the start of its first non-blank line, holds a BOM or holds a CR
    not followed by LF. rustc strips a leading shebang and a BOM and keeps a bare CR inside a line comment, where
    rust_code would read a literal or comment start, a code character or a line end, so the code after could be hidden
    from every reader of rust_code's text, the readers of tests and binaries included."""
    for rel, _ in sources:
        data = (base / rel).read_bytes()
        require(not SOURCE_SHEBANG.match(data) and not SOURCE_FENCE.match(data) and b"\xef\xbb\xbf" not in data
                and not SOURCE_BARE_CR.search(data),
                "%s has a leading shebang, BOM, bare CR or frontmatter fence that rustc and rust_code read differently "
                "(%s (d))" % (rel, rule))


def interior_self_uses(base: Path, sources: list[tuple[str, str]], rule: str) -> None:
    """HE-GATE-003 R351 (a) (G2-1, G2-2; the live F2b, `use gate_sys::self::*;` and `use gate_sys::{self::*};`): no use
    path of a linked source (source_uses) holds `self` other than as its first or last segment. rustc accepts a glob
    after `self` as the glob of the path before it and rejects every other interior `self`; the readers of use paths
    take the segment after a crate name, so either form would pass them."""
    for rel, raw in sources:
        for path, _ in source_uses(rel, raw):
            require("self" not in path[1:-1], "%s holds `self` inside a use path (%s (a))" % (rel, rule))


def interior_self_text(base: Path, sources: list[tuple[str, str]], rule: str) -> None:
    """HE-GATE-003 R351 (b) (HG2-R1-1, G2-2's text form): read with comments removed, literal contents emptied and the
    whitespace around `::` removed, no linked source names `::self` followed by a word boundary, so no expression,
    type or pattern path such as `role_seal::self::seal_stage1(spec)` hides from ROLE_SEAL_STAGE_PATH or SOCKET_TEXT.
    It also refuses `::self` inside macro token input (stringify!), which a text tripwire cannot tell from a path."""
    for rel, raw in sources:
        require(not INTERIOR_SELF_TEXT.search(PATH_SPACE.sub("::", rust_code(raw))),
                "%s names `::self` in a path (%s (b))" % (rel, rule))


def ascii_code(base: Path, sources: list[tuple[str, str]], rule: str) -> None:
    """HE-GATE-003 R351 (c) (design review r1, G3-1/G3-4, the live F4; Q-HG3-8 (a); Q-HG3-11 (a)): read with comments
    removed and literal contents emptied, every workspace source is ASCII. rustc reads U+200E and U+200F as whitespace
    and Python's \\s does not, so a path split by either hid from PATH_SPACE's readers; non-ASCII identifiers are refused
    with them."""
    for rel, raw in sources:
        try:
            code = rust_code(raw)
        except GateError as error:
            raise GateError("%s: %s (%s (c))" % (rel, error, rule)) from None
        require(code.isascii(), "%s holds a non-ASCII character outside comments and literals (%s (c))" % (rel, rule))


def check_interior_self(base: Path) -> int:
    """HE-GATE-003 R351: (d) every workspace source's bytes read as rustc reads them, then (a) no interior `self` in a
    use path and (b) no `::self` in code, over every non-test source of SCANNED_CRATES (linked_sources, test blocks
    included, the files the readers of use paths and of interior-self text read), and (c) ASCII outside comments and
    literals over every workspace source (workspace_sources: every .rs outside target/ and vendor/, tests and binaries
    included, a superset of what any reader of rust_code reads; packet review r1, HG3-R1-1, Q-HG3-11 (a)). The number
    of workspace sources."""
    workspace = [(path.relative_to(base).as_posix(), path.read_text(encoding="utf-8"))
                 for path in workspace_sources(base)]
    sources = linked_sources(base)
    source_text(base, workspace, INTERIOR_SELF_RULE)
    interior_self_uses(base, sources, INTERIOR_SELF_RULE)
    interior_self_text(base, sources, INTERIOR_SELF_RULE)
    ascii_code(base, workspace, INTERIOR_SELF_RULE)
    return len(workspace)


def extern_blocks(text: str) -> list[str]:
    """The bodies of a source's extern blocks, read from the source with comments removed and literal contents emptied
    (rust_code), so neither can hide a block or end one early: from each block's opening brace to its matching one.
    Every other `extern` must be `extern crate` or a function's ABI (`extern "C" fn`); any other form refuses, since
    the check could not read it (HE-002S PR review round 1, R1-1)."""
    code = rust_code(text)
    blocks = []
    for word in EXTERN_WORD.finditer(code):
        block = EXTERN_BLOCK.match(code, word.start())
        if block is None:
            require(EXTERN_OTHER.match(code, word.start()), "an extern the foreign-item check cannot read")
            continue
        depth, index = 1, block.end()
        while depth and index < len(code):
            depth += {"{": 1, "}": -1}.get(code[index], 0)
            index += 1
        require(depth == 0, "an extern block without its closing brace")
        blocks.append(code[block.end():index - 1])
    return blocks


def foreign_items(body: str) -> set[str]:
    """The symbols an extern block's body (from extern_blocks) declares, read strictly: items ending in `;` outside
    parentheses and brackets, each a `fn` (also `unsafe fn`), `static` (also `mut`) or `type` with its name. A body
    holding anything the reader does not follow (a macro call or metavariable, `!` or `$`; an attribute, `#`; a brace;
    an initialiser, `=`) or an item of another form refuses."""
    require(not any(char in body for char in "$!#{}="), "an extern block the foreign-item check cannot read")
    names, depth, start = set(), 0, 0
    for index, char in enumerate(body):
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
            require(depth >= 0, "an extern block the foreign-item check cannot read")
        elif char == ";" and depth == 0:
            item = FOREIGN_ITEM.match(body[start:index])
            require(item, "an extern block the foreign-item check cannot read")
            names.add(next(name for name in item.groups() if name))
            start = index + 1
    require(depth == 0 and not body[start:].strip(), "an extern block the foreign-item check cannot read")
    return names


def check_foreign_items(base: Path) -> int:
    """A lexical tripwire over the non-test sources of the linked crates and the observer's (SCANNED_CRATES, HE-004A;
    HE-002S DESIGN section 6, D8): each file of
    FOREIGN_ITEMS declares exactly its foreign symbols, no other linked source declares one, no extern item is public or
    declared `safe`, and no linked source names link_name. The sources are read with comments removed and literal
    contents emptied; every `extern` is an extern block, read strictly (foreign_items), `extern crate` or a function's
    ABI; and the files allowed `unsafe` define no macro (`macro_rules`, or any `$` outside string and character
    literals). Anything the check cannot read refuses, so it reads every extern block of these sources (HE-002S PR
    review round 1, R1-1)."""
    count = 0
    for crate in SCANNED_CRATES:
        for path in sorted((base / crate / "src").rglob("*.rs")):
            rel = path.relative_to(base).as_posix()
            text = path.read_text(encoding="utf-8")
            require(not re.search(r"\blink_name\b", text), "%s names link_name (foreign-item check)" % rel)
            try:
                if rel in UNSAFE_FILES:
                    kept = rust_code(text, comments=True)
                    require(not re.search(r"\bmacro_rules\b", kept) and "$" not in kept,
                            "defines a macro (macro_rules or $), which the check cannot read")
                blocks = extern_blocks(text)
            except GateError as error:
                raise GateError("%s: %s (foreign-item check)" % (rel, error)) from None
            declared = set()
            for body in blocks:
                require(not re.search(r"\bpub\b", body), "%s declares a public foreign item (foreign-item check)" % rel)
                require(not re.search(r"\bsafe\b", body), "%s declares a safe foreign item (foreign-item check)" % rel)
                try:
                    declared |= foreign_items(body)
                except GateError as error:
                    raise GateError("%s: %s (foreign-item check)" % (rel, error)) from None
            allowed = FOREIGN_ITEMS.get(rel, set())
            require(declared == allowed, "%s declares the foreign items %s, not exactly %s (foreign-item check)"
                    % (rel, sorted(declared), sorted(allowed)))
            count += 1
    for rel in FOREIGN_ITEMS:
        require((base / rel).is_file(), "%s is missing (foreign-item check)" % rel)
    return count


def check_post_seal_sources(base: Path) -> int:
    """A lexical tripwire over the non-test sources of effect-gate, gate-sys and i05-protocol, whose code runs after the
    seal, with the whitespace around `::` removed: none of the std APIs of POST_SEAL_FORBIDDEN (HE-002S DESIGN section
    5's list plus set_modified and is_terminal), each of which reaches a system call the EFFECT_GATE filter kills. A
    std API the list does not name is code review's and T04's (HE-002S PR review round 1, R1-2)."""
    count = 0
    for crate in POST_SEAL_CRATES:
        for path in sorted((base / crate / "src").rglob("*.rs")):
            rel = path.relative_to(base).as_posix()
            text = PATH_SPACE.sub("::", path.read_text(encoding="utf-8"))
            for pattern, name in POST_SEAL_FORBIDDEN:
                require(not re.search(pattern, text), "%s names %s (post-seal check)" % (rel, name))
            count += 1
    return count


def check_observer_post_seal(base: Path) -> int:
    """HE-004A DESIGN-A section 6 (D1-3, D2-2): crates/observer's non-test sources (and only theirs), with the whitespace
    around `::` removed, name none of POST_SEAL_FORBIDDEN (in the raw text, as for the gate's crates) and, in the code
    with comments and literal contents removed, none of OBSERVER_POST_SEAL_FORBIDDEN's words in any form (method call,
    path call, function item, turbofish, import; PR review round 1, R1-1) nor Drop (R1-4), each of which reaches a system
    call the OBSERVER filter kills or would run code under it. In HE-004A only the not-yet-serving exit runs after the
    seal; the rule settles the list before HE-004B..D add code. A list, not a proof: T04's steady-state trace stays the
    proof. HE-004B1 DESIGN-B section 6: i05-protocol's sources too (OBSERVER_POST_SEAL_CRATES), json.rs's one `impl Drop
    for Value` removed once from its code first (OBSERVER_DROP_EXCEPTIONS). The number of sources."""
    count = 0
    for crate in OBSERVER_POST_SEAL_CRATES:
        found = 0
        for path in sorted((base / crate / "src").rglob("*.rs")):
            rel = path.relative_to(base).as_posix()
            raw = path.read_text(encoding="utf-8")
            text, code = PATH_SPACE.sub("::", raw), PATH_SPACE.sub("::", rust_code(raw))
            if rel in OBSERVER_DROP_EXCEPTIONS:
                code = OBSERVER_DROP_EXCEPTIONS[rel].sub(" ", code, count=1)
            for pattern, name in POST_SEAL_FORBIDDEN:
                require(not re.search(pattern, text), "%s names %s (observer post-seal check)" % (rel, name))
            for pattern, name in OBSERVER_POST_SEAL_FORBIDDEN:
                require(not re.search(pattern, code), "%s names %s (observer post-seal check)" % (rel, name))
            found += 1
        require(found or crate != OBSERVER_CRATE, "%s has no sources (observer post-seal check)" % OBSERVER_CRATE)
        count += found
    return count


def allowed_logic_path(path: tuple[str, ...], rooted: bool, prefixes: tuple = OBSERVER_LOGIC_PATHS) -> bool:
    """Whether a path of an observer logic module passes the whitelist: a path not rooted at a crate (its first segment
    a local name, or an imported module or type) passes; a rooted one must start with an entry of `prefixes`
    (OBSERVER_LOGIC_PATHS for B1's modules, D1_LOGIC_PATHS for D1's)."""
    if not rooted and path[0] not in CRATE_PATH_ROOTS:
        return True
    return any(path[:len(prefix)] == prefix for prefix in prefixes)


def check_observer_logic(base: Path) -> int:
    """HE-004B1 DESIGN-B section 6 (D1-7, D2-5, D3-2) over the observer's logic modules (OBSERVER_LOGIC, each required),
    read with comments removed, literal contents emptied and the whitespace around `::` removed: every use path (no
    rename, no glob) and every crate-rooted code path starts with an OBSERVER_LOGIC_PATHS entry; none of
    OBSERVER_LOGIC_WORDS; and, outside strict #[cfg(test)] mod tests blocks, none of PANICS. HE-004D1 (G-D1-10): D1's
    three logic modules too, each path starting with a D1_LOGIC_PATHS entry (LOGIC_MODULES). HE-GATE-001: a crate-rooted
    path right after a lone colon (a parameter, let, static, const or field type, a struct-literal value, a closure
    parameter, a bound, or the spaced leading `: ::path` or `:::path`) is read as any other code path. The number of
    modules."""
    for rel, _ in LOGIC_MODULES:
        require((base / rel).is_file(), "%s is missing (observer logic rules)" % rel)
    for rel, prefixes in LOGIC_MODULES:
        raw = (base / rel).read_text(encoding="utf-8")
        try:
            code = PATH_SPACE.sub("::", rust_code(raw))
        except GateError as error:
            raise GateError("%s: %s (observer logic rules)" % (rel, error)) from None
        for path, rename in source_uses(rel, raw):
            require(rename is None, "%s renames an import (observer logic rules)" % rel)
            require(path[-1] != "*", "%s imports a glob (observer logic rules)" % rel)
            require(allowed_logic_path(path, False, prefixes), "%s imports %s, outside the observer logic whitelist (observer logic "
                    "rules)" % (rel, "::".join(path)))
        for match in CODE_PATH.finditer(USE_DECLARATION.sub(" ", code)):
            leading, root, tail = match.groups()
            path = (root,) + tuple(tail.split("::")[1:])
            require(allowed_logic_path(path, bool(leading), prefixes), "%s names %s%s, outside the observer logic whitelist "
                    "(observer logic rules)" % (rel, leading or "", "::".join(path)))
        for pattern, name in OBSERVER_LOGIC_WORDS:
            require(not pattern.search(code), "%s names %s (observer logic rules)" % (rel, name))
        scanned = code
        for start, end in reversed(cfg_test_blocks(scanned)):
            scanned = scanned[:start] + " " + scanned[end:]
        for pattern, name in PANICS:
            require(not pattern.search(scanned), "%s names %s outside a strict #[cfg(test)] mod tests block (observer "
                    "no-panic tripwire)" % (rel, name))
    return len(LOGIC_MODULES)


def check_observer_includes(base: Path) -> int:
    """HE-004B1 DESIGN-B section 6 (D2-5): crates/observer/src/contracts.rs exists; in crates/observer's sources (read
    without comments, literals kept) every include_bytes!/include_str! is OBSERVER_INCLUDE_FORM, one plain literal that
    names, relative to its file, a registered CONTRACTS file; only contracts.rs and seal.rs hold one, seal.rs only the
    OBSERVER programs. The number of embedded files."""
    require((base / OBSERVER_CONTRACTS).is_file(), "%s is missing (observer contracts rule)" % OBSERVER_CONTRACTS)
    count = 0
    for path in sorted((base / OBSERVER_CRATE / "src").rglob("*.rs")):
        rel = path.relative_to(base).as_posix()
        raw = path.read_text(encoding="utf-8")
        try:
            code, kept = rust_code(raw), rust_code(raw, literals=True)
        except GateError as error:
            raise GateError("%s: %s (observer contracts rule)" % (rel, error)) from None
        forms = OBSERVER_INCLUDE_FORM.findall(kept)
        require(len(OBSERVER_INCLUDE.findall(code)) == len(forms) == len(OBSERVER_INCLUDE.findall(kept)),
                "%s holds an include_bytes! or include_str! that is not one plain path literal (observer contracts rule)"
                % rel)
        if not forms:
            continue
        # HE-004C (G6): the signed configuration's one include is the observer's own signer key, and nothing else there.
        if rel == OBSERVER_SIGNED_CONFIG:
            require(forms == [OBSERVER_KEY_INCLUDE] and re.search(r"\binclude_bytes\s*!", code),
                    "%s embeds something other than exactly include_bytes!(\"%s\") (observer contracts rule)"
                    % (rel, OBSERVER_KEY_INCLUDE))
            continue
        require(rel in (OBSERVER_CONTRACTS, OBSERVER_SEAL_RS), "%s embeds a file; only %s embeds contract bytes "
                "(observer contracts rule)" % (rel, OBSERVER_CONTRACTS))
        for literal in forms:
            target = posixpath.normpath(posixpath.join(posixpath.dirname(rel), literal))
            require(target in CONTRACTS, "%s embeds %s, which is not a registered contract file (observer contracts rule)"
                    % (rel, literal))
            require(rel != OBSERVER_SEAL_RS or target in OBSERVER_PROGRAMS.values(),
                    "%s embeds %s, not an OBSERVER program (observer contracts rule)" % (rel, literal))
        count += len(forms)
    return count


def serve_body(base: Path, rule: str, rel: str = OBSERVER_MAIN) -> str:
    """The observer's main.rs fn serve body as check_observer_serve reads it (HE-004C; shared with G-I01B-4 since
    HE-004-I01B2): comments removed, literal contents emptied, the whitespace around `::` removed, and the body from its
    `{` to its `}` with every use declaration replaced by one space. One fn serve with a body, or it refuses (`rule`).
    HE-005A (R1-5): `rel` names the main.rs, the observer's by default and the broker's for check_broker_serve."""
    require((base / rel).is_file(), "%s is missing (%s)" % (rel, rule))
    try:
        code = PATH_SPACE.sub("::", rust_code((base / rel).read_text(encoding="utf-8")))
    except GateError as error:
        raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
    found = list(FN_SERVE.finditer(code))
    require(len(found) == 1, "%s does not hold exactly one fn serve (%s)" % (rel, rule))
    opening = code.find("{", found[0].end())
    require(opening >= 0, "%s's fn serve has no body (%s)" % (rel, rule))
    return USE_DECLARATION.sub(" ", code[opening:block_end(code, opening)])


def check_observer_serve(base: Path) -> int:
    """HE-004C DESIGN-C sections 14 and 15 (G5's wiring rule, D1-1): the observer's main.rs holds one fn serve, and in its
    body, read without comments and use declarations and with the whitespace around `::` removed, each OBSERVER_WIRING
    call appears exactly once, in that order: load, parse, lifetime, credentials, TLS configuration, wire, embedded closure,
    epoch. HE-004D1 (G-D1-8): the twelve calls of DESIGN-D1 section 17.3, and no v1 parse; HE-004-I01a: thirteen, the
    server identity after Enrolled::new. HE-004D2 (G-D2-11; HE-004D1
    PR review round 1, R1-5): the two Linux constructors are also counted in their qualified forms (`<LinuxWire>::new`,
    `< LinuxCapture >::new`, and since HE-004D2 PR review round 1, R1-7, `LinuxWire::<>::new`, `<(LinuxWire)>::new` and
    `<LinuxCapture<>>::new`), each exactly once in serve, and serve names each of the two types only once; with neither
    type renamed with `as` or named by a `type` item anywhere in the crate, and each named in code only in its own file
    and in serve (G-D1-6, R2-1, R3-1, R4-1, check_observer_capture_callers), a second construction in any spelling of the
    type's path refuses. The two home files are pinned whole (check_observer_home_pins, owner decision Q-D2-END), so no
    added associated fn, trait impl, alias, default or projection gives another route (R2-2, R3-1, R4-2); the pinned
    bytes hold no constructor call besides each type's own `fn new`. The rules are textual: serve's own control flow
    around its one counted construction (a loop, or a closure or iterator calling it more than once) is not read and
    stays code review's (R5-1), as what any other called function does in turn. HE-004-I01A2 (HE-004-I01a PR review
    round 1, R1-5): the wire's construction is exactly once WIRE_SETUP_MATCH, `let wire = match LinuxWire::new(sealed)
    { Ok(wire) => wire, Err(error) => return status::wire_setup(&error), };`, so its refusal keeps the statuses 24 and
    31-34. HE-004-I01B2 (DESIGN-I01B2 rev 3 section 5; DIB section 3.3): fourteen calls, `ObserverConfig::parse_v3(` in
    place of the v2 parse and `I01Binding::from_config(` fourth, and serve calls neither the v1 nor the v2 parse (G-I01B-4
    (b)'s refused parses; the rest of G-I01B-4 is check_i01b_constructor's). The number of calls."""
    body = serve_body(base, "observer wiring order")
    require(not OBSERVER_V1_PARSE.search(body), "serve calls the v1 ObserverConfig::parse( (observer wiring order, G-D1-8)")
    require(not OBSERVER_V2_PARSE.search(body), "serve calls the v2 ObserverConfig::parse_with_record( (observer wiring "
            "order, HE-004-I01B2)")
    positions = []
    for pattern, name in OBSERVER_WIRING:
        calls = list(pattern.finditer(body))
        require(len(calls) == 1, "serve does not call %s exactly once (observer wiring order)" % name)
        positions.append(calls[0].start())
    require(positions == sorted(positions), "serve does not call %s in this order (observer wiring order)"
            % ", ".join(name for _, name in OBSERVER_WIRING))
    for pattern, name in QUALIFIED_CONSTRUCTORS:
        require(len(pattern.findall(body)) == 1, "serve constructs %s other than exactly once, counting its qualified "
                "forms (observer wiring order, G-D2-11)" % name)
        require(len(re.findall(r"\b%s\b" % name, body)) == 1, "serve names %s other than once, in its one construction "
                "(observer wiring order, G-D2-11, R1-7)" % name)
    require(len(WIRE_SETUP_MATCH.findall(body)) == 1, "serve does not map LinuxWire::new's refusal exactly once as `let "
            "wire = match LinuxWire::new(sealed) { Ok(wire) => wire, Err(error) => return status::wire_setup(&error), };` "
            "(observer wiring order, HE-004-I01A2, R1-5)")
    return len(OBSERVER_WIRING)


def check_observer_contracts_module(base: Path) -> int:
    """HE-004C DESIGN-C section 15 (G7; HE-004B1 PR review R1-3): crates/observer/src/contracts.rs, read without comments
    and with literals kept, holds only CONTRACT_BYTES_ITEM items naming a registered contract file (relative to it) and
    CONTRACT_PIN_ITEM items whose text is one of the CONTRACTS pins; nothing else (no fn, use, static, other type,
    attribute, mod or unpinned value). HE-004D2 (G-D2-2): each embedded file is one of OBSERVER_EMBEDDED_CONTRACTS; any
    other registered file (a predecessor schema, a vector set, I06 v3's files) is the tests' to read. The number of
    items."""
    rel = OBSERVER_CONTRACTS
    require((base / rel).is_file(), "%s is missing (contracts pin)" % rel)
    try:
        code = rust_code((base / rel).read_text(encoding="utf-8"), literals=True)
    except GateError as error:
        raise GateError("%s: %s (contracts pin)" % (rel, error)) from None
    items = 0
    for item in CONTRACT_BYTES_ITEM.finditer(code):
        target = posixpath.normpath(posixpath.join(posixpath.dirname(rel), item.group(1)))
        require(target in CONTRACTS, "%s embeds %s, which is not a registered contract file (contracts pin)"
                % (rel, item.group(1)))
        require(target in OBSERVER_EMBEDDED_CONTRACTS, "%s embeds %s, a registered contract file it may not embed; only "
                "the tests read it (contracts pin, G-D2-2)" % (rel, item.group(1)))
        items += 1
    pins = set(CONTRACTS.values())
    for item in CONTRACT_PIN_ITEM.finditer(code):
        require(re.fullmatch(r"[0-9a-f]{64}", item.group(1)) and item.group(1) in pins,
                "%s holds the text %r, which is not a registered contract pin (contracts pin)" % (rel, item.group(1)[:16]))
        items += 1
    rest = CONTRACT_PIN_ITEM.sub(" ", CONTRACT_BYTES_ITEM.sub(" ", code)).strip()
    require(not rest, "%s holds %r, not only pinned constant items (contracts pin)" % (rel, rest[:40]))
    require(items, "%s holds no item (contracts pin)" % rel)
    return items


def const_asserts(code: str) -> list[tuple[int, int]]:
    """The item-level compile-time asserts of a source read without comments and with literal contents emptied: each
    `const _: () = assert!(..);` at brace depth 0 whose argument holds no `{` or `}`, as (start, end) through its `;`
    (G-D1-11; PR review round 1, R1-1). A form whose argument holds a brace is not returned, so it is scanned whole and
    its `assert!` refuses."""
    spans = []
    for match in CONST_ASSERT.finditer(code):
        if brace_depth(code, match.start()) != 0:
            continue
        depth, index = 1, match.end()
        while depth and index < len(code):
            depth += {"(": 1, ")": -1}.get(code[index], 0)
            index += 1
        rest = re.match(r"\s*;", code[index:])
        require(depth == 0 and rest, "a compile-time assert the no-panic tripwire cannot read")
        if "{" in code[match.end():index] or "}" in code[match.end():index]:
            continue
        spans.append((match.start(), index + rest.end()))
    return spans


def check_observer_no_panic(base: Path) -> int:
    """HE-004C DESIGN-C section 15 (G8, D1-14 (c)): each of OBSERVER_NO_PANIC (the HE-004C modules, main.rs and
    status.rs; HE-004D1, G-D1-11: enrolled.rs, capture.rs and linux_capture.rs; HE-004-I01a, I01_NO_PANIC_BUILT: the
    four I01 sources linux_listen.rs, i01_service.rs, i01_request.rs and observer_rbac.rs, named here since HE-004-I01A2,
    R1-6, and HE-004-I01B1's i01_digest.rs, i01_admission_render.rs and i01_gate.rs, G-I01B-7 (d)) exists and, read
    with comments removed, literal contents emptied and the whitespace around `::` removed, names
    no panicking macro or call (PANICS) outside strict #[cfg(test)] mod tests blocks. HE-004D1: observer-sys's three
    sources (OBSERVER_SYS_NO_PANIC) too, after their item-level compile-time asserts are removed (const_asserts). The
    number of sources."""
    for rel in OBSERVER_NO_PANIC + OBSERVER_SYS_NO_PANIC:
        require((base / rel).is_file(), "%s is missing (observer no-panic tripwire)" % rel)
    for rel in OBSERVER_NO_PANIC + OBSERVER_SYS_NO_PANIC:
        try:
            code = PATH_SPACE.sub("::", rust_code((base / rel).read_text(encoding="utf-8")))
            if rel in OBSERVER_SYS_NO_PANIC:
                for start, end in reversed(const_asserts(code)):
                    code = code[:start] + " " + code[end:]
        except GateError as error:
            raise GateError("%s: %s (observer no-panic tripwire)" % (rel, error)) from None
        for start, end in reversed(cfg_test_blocks(code)):
            code = code[:start] + " " + code[end:]
        for pattern, name in PANICS:
            require(not pattern.search(code), "%s names %s outside a strict #[cfg(test)] mod tests block (observer "
                    "no-panic tripwire)" % (rel, name))
    return len(OBSERVER_NO_PANIC) + len(OBSERVER_SYS_NO_PANIC)


def role_seal_code(base: Path, rule: str) -> str:
    """role-seal's lib.rs as check_role_seal's clauses (b) and (c) read it: comments removed, literal contents emptied,
    its strict #[cfg(test)] mod tests block removed. The file is required."""
    rel = ROLE_SEAL_LIB
    require((base / rel).is_file(), "%s is missing (%s)" % (rel, rule))
    try:
        code = rust_code((base / rel).read_text(encoding="utf-8"))
    except GateError as error:
        raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
    for start, end in reversed(cfg_test_blocks(code)):
        code = code[:start] + " " + code[end:]
    return code


def role_seal_sources(base: Path) -> int:
    """check_role_seal (a): crates/role-seal/src holds exactly lib.rs, so the clauses read the whole crate."""
    rule = "role-seal rule (a)"
    source = base / ROLE_SEAL / "src"
    present = sorted(path.relative_to(base).as_posix() for path in source.rglob("*")) if source.is_dir() else []
    require(present == [ROLE_SEAL_LIB], "%s/src holds %s, not exactly lib.rs (%s)" % (ROLE_SEAL, present, rule))
    return len(present)


def role_seal_public(base: Path) -> int:
    """check_role_seal (b), D6: outside the strict test block, every bare `pub` (a `pub(..)` is crate-private) is placed:
    a top-level item (kind, name), a pub fn of an inherent `impl <Type> {` (Type, name) or a pub field of a
    `struct <Name> {` (Name, field); each set must equal its listed one. A `pub` the clause cannot place refuses. The
    number of public items."""
    rule = "role-seal rule (b), D6"
    code = role_seal_code(base, rule)
    items, methods, fields = set(), set(), set()
    for match in ROLE_SEAL_PUB.finditer(code):
        at = match.start()
        item = ROLE_SEAL_ITEM.match(code, at)
        depth = brace_depth(code, at)
        if depth == 0 and item and item.group(2):
            items.add((item.group(1), item.group(2)))
            continue
        if depth == 1:
            level, opening = 0, at
            while opening > 0:
                opening -= 1
                if code[opening] == "}":
                    level += 1
                elif code[opening] == "{":
                    if level == 0:
                        break
                    level -= 1
            header = code[max(code.rfind(";", 0, opening), code.rfind("}", 0, opening), code.rfind("{", 0, opening)) + 1:
                          opening]
            owner = ROLE_SEAL_IMPL.search(header)
            if owner and item and item.group(1) == "fn" and item.group(2):
                methods.add((owner.group(1), item.group(2)))
                continue
            owner, field = ROLE_SEAL_STRUCT.search(header), ROLE_SEAL_FIELD.match(code, at)
            if owner and field:
                fields.add((owner.group(1), field.group(1)))
                continue
        raise GateError("%s holds a pub the item-set rule cannot place: %r (%s)"
                        % (ROLE_SEAL_LIB, " ".join(code[at:at + 60].split()), rule))
    for found, listed, what in ((items, ROLE_SEAL_PUBLIC, "public items"),
                                (methods, ROLE_SEAL_PUBLIC_METHODS, "pub methods"),
                                (fields, ROLE_SEAL_PUBLIC_FIELDS, "pub fields")):
        require(found == listed, "%s's %s are not exactly the listed ones: not listed %s, missing %s (%s)"
                % (ROLE_SEAL_LIB, what, sorted(found - listed), sorted(listed - found), rule))
    return len(items)


def role_seal_no_fixture(base: Path) -> int:
    """check_role_seal (c), exception 4 (MON-HE005A0-U1): outside the strict test block, no include_bytes! or
    include_str!, no program bytes (a const or static whose type names u8, or a RoleSpec literal: each role's crate
    gives its own specification), and none of the tests' fixture names. The number of names."""
    rule = "role-seal rule (c), exception 4"
    code = PATH_SPACE.sub("::", role_seal_code(base, rule))
    require(not OBSERVER_INCLUDE.search(code), "%s embeds a file with include_bytes! or include_str! (%s)"
            % (ROLE_SEAL_LIB, rule))
    for match in ROLE_SEAL_BYTES_ITEM.finditer(code):
        require(not re.search(r"\bu8\b", match.group(2)), "%s holds program bytes: %s's type names u8 (%s)"
                % (ROLE_SEAL_LIB, match.group(1), rule))
    require(not ROLE_SEAL_SPEC_LITERAL.search(code), "%s builds a RoleSpec outside its tests (%s)" % (ROLE_SEAL_LIB, rule))
    for name in ROLE_SEAL_FIXTURE_NAMES:
        require(not re.search(r"\b%s\b" % name, code), "%s names the tests' fixture %s outside its strict test block (%s)"
                % (ROLE_SEAL_LIB, name, rule))
    return len(ROLE_SEAL_FIXTURE_NAMES)


def role_seal_manifest(base: Path) -> int:
    """check_role_seal (d): crates/role-seal/Cargo.toml's one dependency is gate-sys by path, with no dev-, build- or
    target dependency (std only, no registry crate)."""
    rule = "role-seal rule (d)"
    path = base / ROLE_SEAL / "Cargo.toml"
    require(path.is_file(), "%s/Cargo.toml is missing (%s)" % (ROLE_SEAL, rule))
    table = tomllib.loads(path.read_text(encoding="utf-8"))
    require(table.get("dependencies") == ROLE_SEAL_DEPENDENCIES
            and not any(key in table for key in ("dev-dependencies", "build-dependencies", "target")),
            "%s/Cargo.toml's dependencies are not exactly gate-sys by path (%s)" % (ROLE_SEAL, rule))
    return len(ROLE_SEAL_DEPENDENCIES)


def blank_test_blocks(code: str) -> str:
    """`code` (read without comments) with each strict test block (cfg_test_blocks) blanked in place."""
    for start, end in reversed(cfg_test_blocks(code)):
        code = code[:start] + " " * (end - start) + code[end:]
    return code


def masked_literals(kept: str) -> str:
    """`kept` (rust_code with literals kept) with every character and string literal's contents replaced by `_` (the
    character literals first, so a `'"'` opens no string), its length and positions kept, so a brace inside a literal
    does not count as a block's."""
    text = CHAR_LITERAL.sub(lambda match: "'" + "_" * (len(match.group(0)) - 2) + "'", kept)
    return RUST_STRING.sub(lambda match: '"' + "_" * len(match.group(1)) + '"', text)


def role_seal_formatting(base: Path) -> int:
    """check_role_seal (e), HE-005A's clause (e) (MON-HE005A0-U4; blocking obligation 1): outside strict test blocks,
    role-seal's lib.rs (required) and every crates/broker/src source hold, read without comments and with literal
    contents emptied, none of ROLE_SEAL_FORMATTING (format!, format_args!, write!, writeln!, the word fmt, unwrap_err and
    expect_err), and, with literals kept, no string literal holding a Debug format specifier (DEBUG_SPECIFIER). The test
    blocks are found on a copy whose literal contents are masked, so a brace in a literal moves no block. The number of
    sources read."""
    rule = "role-seal rule (e), clause (e)"
    require((base / ROLE_SEAL_LIB).is_file(), "%s is missing (%s)" % (ROLE_SEAL_LIB, rule))
    sources = [ROLE_SEAL_LIB] + sorted(path.relative_to(base).as_posix()
                                       for path in (base / BROKER_CRATE / "src").rglob("*.rs"))
    for rel in sources:
        raw = (base / rel).read_text(encoding="utf-8")
        if rel == BROKER_PROC:
            # HE-005C, MON-SEAM-E2 (the owner's "Exact one-file exception (Recommended)"): the seam note's one
            # process-directory open, matched by PEER_DIR's own regex, is blanked once before this clause reads proc.rs;
            # nothing else in that file and no other file is excepted.
            raw = PEER_DIR_CALL.sub(" ", raw, count=1)
        try:
            code, kept = rust_code(raw), rust_code(raw, literals=True)
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
        code = blank_test_blocks(code)
        kept = CHAR_LITERAL.sub(lambda match: "'" + "_" * (len(match.group(0)) - 2) + "'", kept)
        for start, end in reversed(cfg_test_blocks(masked_literals(kept))):
            kept = kept[:start] + " " * (end - start) + kept[end:]
        for pattern, name in ROLE_SEAL_FORMATTING:
            require(not pattern.search(code), "%s names %s; neither role-seal nor the broker formats a seal token or "
                    "unwraps an error carrying one (%s)" % (rel, name, rule))
        for literal in RUST_STRING.finditer(kept):
            found = DEBUG_SPECIFIER.search(literal.group(1))
            require(not found, "%s holds the Debug format specifier %s in a string literal (%s)"
                    % (rel, found.group(0) if found else "", rule))
    return len(sources)


def bytes_aliases(rel: str, code: str, rule: str) -> int:
    """R1-2's form over one source's code (comments removed, literal contents emptied, test blocks removed): no type item
    (read to its `;` at bracket depth 0) whose text names u8, and no use path renaming u8. The number of type items."""
    items = 0
    for found in TYPE_WORD.finditer(code):
        try:
            text = item_text(code, found.start(), "type")
        except GateError:
            raise GateError("%s holds a type item the bytes rule cannot read (%s)" % (rel, rule)) from None
        require(not U8_WORD.search(text), "%s holds bytes behind a type alias: `%s` names u8 (%s)"
                % (rel, " ".join(text.split())[:60], rule))
        items += 1
    for declaration in USE_DECLARATION.finditer(code):
        try:
            paths = use_paths(declaration.group(1))
        except GateError:
            raise GateError("%s holds a use declaration the bytes rule cannot read (%s)" % (rel, rule)) from None
        for path, rename in paths:
            require(rename is None or path[-1] != "u8", "%s renames u8 as %s (%s)" % (rel, rename, rule))
    return items


def role_seal_type_items(base: Path) -> int:
    """check_role_seal (f), R1-2 (MON-HE005A0-PUSH; HE-005A0 PR review round 1, probe E-1): outside the strict test
    block, role-seal's lib.rs holds no type item naming u8 and renames u8 in no use path (bytes_aliases), beside clause
    (c)'s const and static rule. The number of type items read."""
    rule = "role-seal rule (f), R1-2"
    return bytes_aliases(ROLE_SEAL_LIB, PATH_SPACE.sub("::", role_seal_code(base, rule)), rule)


def return_type(signature: str) -> str:
    """The return type of a fn signature (its text from after the name to the body's `{` or the `;`): what follows the
    parameter list's `->`, up to a where-clause; "" without one. A generic list is skipped with bracket_scan."""
    stripped = signature.lstrip()
    index = len(signature) - len(stripped)
    if stripped.startswith("<"):
        index = bracket_scan(signature, index + 1, ">", "a fn's generic list the byte-function rule")[0] + 1
    opening = signature.find("(", index)
    if opening < 0:
        return ""
    depth = 0
    for position in range(opening, len(signature)):
        depth += {"(": 1, ")": -1}.get(signature[position], 0)
        if depth == 0:
            arrow = re.match(r"\s*->(.*)", signature[position + 1:], re.S)
            return re.split(r"\bwhere\b", arrow.group(1), maxsplit=1)[0] if arrow else ""
    return ""


def role_seal_byte_functions(base: Path) -> int:
    """check_role_seal (g), R1-3 (MON-HE005A-PLAN2; HE-005A0 PR review round 1, probe E-2): outside the strict test block,
    every fn of role-seal's lib.rs with a body whose return type (return_type) names u8 holds no array expression or
    byte-string literal there (BYTE_LITERAL_FORMS, literal contents emptied), so no fn returns a byte-array literal for a
    RoleSpec's program. Bytes built otherwise (a loop, a Vec's pushes) stay code review's (R3's textual limits). The number
    of fns whose return type names u8."""
    rule = "role-seal rule (g), R1-3"
    code = role_seal_code(base, rule)
    found = 0
    for match in re.finditer(r"\bfn\s+([A-Za-z_]\w*)", code):
        stop = bracket_scan(code, match.end(), "{;", "%s: a fn signature the byte-function rule" % ROLE_SEAL_LIB)[0]
        if code[stop] != "{" or not U8_WORD.search(return_type(code[match.end():stop])):
            continue
        body = code[stop:block_end(code, stop)]
        literal = next((form for form in BYTE_LITERAL_FORMS if form in body), None)
        require(literal is None, "%s's fn %s returns a type naming u8 and holds %s in its body: a byte-array literal (%s)"
                % (ROLE_SEAL_LIB, match.group(1), literal, rule))
        found += 1
    return found


ROLE_SEAL_CLAUSES = (("a", role_seal_sources), ("b", role_seal_public), ("c", role_seal_no_fixture),
                     ("d", role_seal_manifest), ("e", role_seal_formatting), ("f", role_seal_type_items),
                     ("g", role_seal_byte_functions))


def check_role_seal(base: Path) -> int:
    """HE-005A0 (DESIGN-HE005 section 4, A0, D6; MON-HE005A-PLAN; MON-HE005A0-U1): role-seal's rule, its clauses
    (ROLE_SEAL_CLAUSES) in order. HE-005A adds three blocking obligations as clauses: (e), no formatting of the seal's
    tokens in role-seal's or the broker's non-test code (MON-HE005A0-U4); (f), R1-2's type items; (g), R1-3's byte-array
    fns (MON-HE005A0-PUSH). The number of public items (clause (b))."""
    results = {name: clause(base) for name, clause in ROLE_SEAL_CLAUSES}
    return results["b"]


# HE-005A, R1-1: role-seal's tokens closed (check_i01b_binding's constructions on Stage1, Sealed and the stages).

def seal_token_codes(base: Path, rule: str) -> dict[str, str]:
    """role-seal's lib.rs (required) and the observer's and the broker's non-test sources as the token and stage-call
    rules read them: comments removed, literal contents emptied, the whitespace around `::` removed, strict test blocks
    blanked in place."""
    require((base / ROLE_SEAL_LIB).is_file(), "%s is missing (%s)" % (ROLE_SEAL_LIB, rule))
    sources = [(ROLE_SEAL_LIB, (base / ROLE_SEAL_LIB).read_text(encoding="utf-8"))]
    codes = {}
    for rel, raw in sources + observer_sources(base, (OBSERVER_CRATE, BROKER_CRATE)):
        try:
            codes[rel] = blank_test_blocks(PATH_SPACE.sub("::", rust_code(raw)))
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
    return codes


def tokens_i_definition(codes: dict[str, str], rule: str) -> None:
    """R1-1 (i), closed_binding_i_definition's construction: role-seal's lib.rs defines struct Stage1 and struct Sealed
    once each, their fields exactly SEAL_TOKENS' (`plan: Plan` and `_sealed: ()`), with no visibility, and their
    attributes exactly SEAL_TOKEN_ATTRIBUTES (one derive of Debug, and must_use), so neither is a unit or tuple struct
    and neither derives Default, Clone, Copy or another trait (no cfg_attr either)."""
    code = codes[ROLE_SEAL_LIB]
    for token, (expected, _) in SEAL_TOKENS.items():
        structs = list(re.finditer(r"\bstruct\s+%s\b" % token, code))
        require(len(structs) == 1, "%s does not define struct %s exactly once (%s (i))" % (ROLE_SEAL_LIB, token, rule))
        fields = [re.sub(r"\s+", " ", field.strip()) for field in struct_fields(code, structs[0].end())]
        require(not any(re.match(r"pub\b", field) for field in fields),
                "%s holds a field of %s with a visibility (%s (i))" % (ROLE_SEAL_LIB, token, rule))
        require(fields == expected, "%s's %s fields are %s, not exactly %s (%s (i))"
                % (ROLE_SEAL_LIB, token, fields, expected, rule))
        start = re.search(r"(?:\bpub\s*(?:\([^)]*\)\s*)?)?\bstruct\s+%s\b" % token, code).start()
        attributes = sorted(re.sub(r"\s+", "", attribute) for attribute in token_attributes(code, start))
        require(attributes == sorted(SEAL_TOKEN_ATTRIBUTES), "%s's %s carries the attributes %s, not exactly %s (%s (i))"
                % (ROLE_SEAL_LIB, token, attributes, " and ".join(SEAL_TOKEN_ATTRIBUTES), rule))


def tokens_ii_construction(codes: dict[str, str], rule: str) -> None:
    """R1-1 (ii), closed_binding_ii_construction's: in role-seal's lib.rs neither `Self {` nor `Self(` occurs, and each
    token's literal (`<token> {`, empty generics allowed) occurs exactly once outside its definition, inside the body of
    the stage that makes it (Stage1's in fn seal_stage1, Sealed's in fn seal_stage2); no observer or broker source writes
    either literal."""
    code = codes[ROLE_SEAL_LIB]
    found = SELF_LITERAL.search(code)
    require(not found, "%s writes `Self{` or `Self(`; each token's one literal names its type (%s (ii))"
            % (ROLE_SEAL_LIB, rule))
    for token, (_, stage) in SEAL_TOKENS.items():
        literal = re.compile(r"\b%s(?:::\s*<\s*>)?\s*\{" % token)
        excluded = {match.start(1) for match in re.finditer(r"\b(?:struct|impl)\s+(%s)\b" % token, code)}
        literals = [match.start() for match in literal.finditer(code) if match.start() not in excluded]
        span = function_span(code, stage)
        require(len(literals) == 1 and span is not None and span[0] < literals[0] < span[1],
                "%s writes the %s literal other than once, in fn %s (%s (ii))" % (ROLE_SEAL_LIB, token, stage, rule))
        for rel, other in sorted(codes.items()):
            if rel != ROLE_SEAL_LIB:
                require(not literal.search(other), "%s writes the %s literal; only %s's fn %s does (%s (ii))"
                        % (rel, token, ROLE_SEAL_LIB, stage, rule))


def tokens_iii_signatures(codes: dict[str, str], rule: str) -> None:
    """R1-1 (iii), BINDING_SIGNATURES' exact-signature form: role-seal's lib.rs holds each of SEAL_STAGE_SIGNATURES exactly
    once (concrete: no generic parameter, so neither stage is generic over SealOps), and the words seal_stage1 and
    seal_stage2 occur there once each, at those definitions (no second definition or call)."""
    code = codes[ROLE_SEAL_LIB]
    for pattern, signature in SEAL_STAGE_SIGNATURES:
        require(len(pattern.findall(code)) == 1, "%s does not hold `%s` exactly once (%s (iii))"
                % (ROLE_SEAL_LIB, signature, rule))
    for stage in ROLE_SEAL_STAGES:
        require(len(re.findall(r"\b%s\b" % stage, code)) == 1, "%s names %s other than once, at its exact signature "
                "(%s (iii))" % (ROLE_SEAL_LIB, stage, rule))


def tokens_iv_impls(codes: dict[str, str], rule: str) -> None:
    """R1-1 (iv), closed_binding_iii_impls' construction: no impl header (impl_headers) in role-seal's lib.rs, the
    observer's or the broker's sources names Stage1 or Sealed, so there is no `impl From<..> for` either, no Default,
    Clone or other trait impl and no inherent impl: the derive is the tokens' only trait."""
    for rel, code in sorted(codes.items()):
        for _, header in impl_headers(rel, code):
            names = sorted(set(header.split()) & set(SEAL_TOKENS))
            require(not names, "%s holds an impl naming %s, `%s` (%s (iv))" % (rel, " and ".join(names), header, rule))


def tokens_v_names(codes: dict[str, str], rule: str) -> None:
    """R1-1 (v), closed_binding_v_names': Stage1 and Sealed are renamed with `as` nowhere and named by no type item (read
    to its `;` at bracket depth 0) in role-seal's lib.rs, the observer's or the broker's sources, so (ii)'s literal
    count cannot be met under another name."""
    for rel, code in sorted(codes.items()):
        try:
            type_items = [item_text(code, found.start(), "type") for found in TYPE_WORD.finditer(code)]
        except GateError:
            raise GateError("%s holds a type item the token rule cannot read (%s (v))" % (rel, rule)) from None
        for token in SEAL_TOKENS:
            require(not re.search(r"\b%s\s+as\b|\bas\s+%s\b" % (token, token), code)
                    and not any(re.search(r"\b%s\b" % token, text) for text in type_items),
                    "%s renames or aliases %s (%s (v))" % (rel, token, rule))


def check_seal_tokens(base: Path) -> int:
    """HE-005A, R1-1 (MON-HE005A0-PUSH; HE-005A0 PR review round 1: a unit-struct Sealed, a Default derive, `impl From`
    and a stage generic over SealOps forge a token with no `pub` word): role-seal's Stage1 and Sealed closed in
    check_i01b_binding's constructions over role-seal's lib.rs (its strict test block aside) and the observer's and the
    broker's non-test sources (seal_token_codes), each clause its own function: (i) the definitions, (ii) the one literal
    of each inside its stage and no `Self` literal, (iii) the stages' exact signatures, (iv) no impl naming either, (v) no
    rename or alias. The macro rule and `#![forbid(unsafe_code)]` stand beside it. The number of clauses."""
    rule = "seal tokens closed, R1-1"
    codes = seal_token_codes(base, rule)
    tokens_i_definition(codes, rule)
    tokens_ii_construction(codes, rule)
    tokens_iii_signatures(codes, rule)
    tokens_iv_impls(codes, rule)
    tokens_v_names(codes, rule)
    return 5


# HE-005A, R1-5: the calls of role-seal's stages confined to each role's seal.rs.

def stage_calls_a_uses(codes: dict[str, str], rule: str) -> None:
    """R1-5 (a): no use path of the observer's or the broker's sources, read with each source's aliases of role_seal
    followed (resolved_uses with root role_seal, check_observer_no_send's item form), renames role_seal itself, globs it,
    or imports seal_stage1 or seal_stage2 from it; so a stage is spelled only as a role_seal::<stage> path, which (b) and
    (c) count. HE-005A PR review round 1, R1-1 (MON-HE005A-R1): and none imports the role_seal crate itself (`role_seal`,
    `role_seal::{self}` or `::role_seal`; renamed or not; pub, pub(crate) or private), so no source re-exports it, and
    none holds role_seal as a segment after its head (`crate::seal::role_seal`, `self::role_seal`, `super::..`), so no
    path reaches role-seal through another module. Imports of role-seal's items stay allowed, but for the stages.
    HE-GATE-002 (R1-1's twin of HG-R1-1): the crate-itself and rename checks compare each path folded
    (use_path_self_folded), so `use role_seal::{self::{self}};` and its renamed and deeper forms refuse too."""
    for rel, code in sorted(codes.items()):
        if rel == ROLE_SEAL_LIB:
            continue
        uses = []
        for declaration in USE_DECLARATION.finditer(code):
            try:
                uses.extend(use_paths(declaration.group(1)))
            except GateError:
                raise GateError("%s holds a use declaration the stage-call rule cannot read (%s (a))" % (rel, rule)) from None
        for path, _ in uses:
            require("role_seal" not in path[1:], "%s reaches role_seal through another path, `%s` (%s (a))"
                    % (rel, "::".join(path), rule))
            require(use_path_self_folded(path) not in (("role_seal",), ("role_seal", "self")),
                    "%s imports the role_seal crate itself (%s (a))" % (rel, rule))
        for path, rename in resolved_uses(uses, root="role_seal"):
            if path[:1] != ("role_seal",):
                continue
            require(rename is None or use_path_self_folded(path)[1:] not in ((), ("self",)),
                    "%s renames role_seal (%s (a))" % (rel, rule))
            require(path[-1] != "*", "%s imports a glob of role_seal (%s (a))" % (rel, rule))
            stages = sorted(set(path[1:]) & set(ROLE_SEAL_STAGES))
            require(not stages, "%s imports role-seal's %s (%s (a))" % (rel, " and ".join(stages), rule))


def stage_calls_b_elsewhere(codes: dict[str, str], rule: str) -> None:
    """R1-5 (b): outside each role's seal.rs (ROLE_SEAL_SITES), no observer or broker source names a role_seal::<stage>
    path (ROLE_SEAL_STAGE_PATH), called or not, whatever precedes it (since HE-005A PR review round 1, R1-1: `::`, a
    path segment such as `crate::seal::` or `super::seal::`, or nothing)."""
    for rel, code in sorted(codes.items()):
        if rel == ROLE_SEAL_LIB or rel in ROLE_SEAL_SITES:
            continue
        found = ROLE_SEAL_STAGE_PATH.search(code)
        require(not found, "%s names role-seal's %s; only each role's seal.rs calls the stages (%s (b))"
                % (rel, found.group(1) if found else "", rule))


def stage_calls_c_sites(codes: dict[str, str], rule: str) -> None:
    """R1-5 (c): each role's seal.rs (ROLE_SEAL_SITES, each required) names each stage's role_seal::<stage> path exactly
    once, as a call (`role_seal::<stage>(`), inside the body of its own fn of the same name, so the one call of each of
    role-seal's stages is that role's wrapper's, with that role's specification. Since HE-005A PR review round 1, R1-1,
    every occurrence counts, whatever precedes it."""
    for rel in ROLE_SEAL_SITES:
        require(rel in codes, "%s is missing (%s (c))" % (rel, rule))
        code = codes[rel]
        for stage in ROLE_SEAL_STAGES:
            found = [match for match in ROLE_SEAL_STAGE_PATH.finditer(code) if match.group(1) == stage]
            span = function_span(code, stage)
            require(len(found) == 1 and re.match(r"\s*\(", code[found[0].end():]) and span is not None
                    and span[0] < found[0].start() < span[1],
                    "%s does not call role_seal::%s exactly once, inside its own fn %s (%s (c))" % (rel, stage, stage, rule))


def check_role_seal_stage_calls(base: Path) -> int:
    """HE-005A, R1-5 (MON-HE005A0-PUSH; HE-005A0 PR review round 1: a non-logic observer module could call role_seal's
    stage 1 with another RoleSpec), in H5E-12's item form: over the observer's and the broker's non-test sources
    (seal_token_codes), each clause its own function: (a) no use path, its aliases of role_seal followed, renames or globs
    role_seal or imports a stage; (b) no role_seal::<stage> path outside each role's seal.rs; (c) in each, each stage
    called exactly once, inside its own wrapper. HE-005A PR review round 1, R1-1 (class A; MON-HE005A-R1): a seal.rs that
    re-exported the role_seal crate let another source call `crate::seal::role_seal::seal_stage1(..)`, which (b) and (c)
    skipped; now (a) refuses importing the crate itself or reaching it through another path, and (b) and (c) count every
    role_seal::<stage>, whatever precedes it. The number of seal.rs sites."""
    rule = "role-seal stage calls, R1-5"
    codes = seal_token_codes(base, rule)
    stage_calls_a_uses(codes, rule)
    stage_calls_b_elsewhere(codes, rule)
    stage_calls_c_sites(codes, rule)
    return len(ROLE_SEAL_SITES)


# HE-005A: the broker's own rules.

def check_broker_includes(base: Path) -> int:
    """HE-005A (DESIGN-HE005 revision 5 section 4, HE-005A: BROKER_SEAL_RS's include rule): crates/broker/src/seal.rs
    exists, and in crates/broker's sources (read without comments, literals kept) every include_bytes!/include_str! is one
    plain literal (OBSERVER_INCLUDE_FORM); only seal.rs holds any, two include_bytes! naming, relative to it, exactly
    BROKER_PROGRAMS' two files. The WORKER programs are vendored, not embedded, until HE-005C. HE-005B (G-HE5B-4;
    MON-HE005B-PLAN): BROKER_EMBEDS adds crates/broker/src/i02.rs (required too), which embeds exactly the vendored I02
    channel schema, once, with include_bytes!; no other broker source embeds anything; and no broker source names a
    vectors.json path in code or a literal, so the I02 vectors are read only under tests/. The number of embedded
    files."""
    rule = "broker includes"
    for rel in BROKER_EMBEDS:
        require((base / rel).is_file(), "%s is missing (%s)" % (rel, rule))
    count = 0
    for path in sorted((base / BROKER_CRATE / "src").rglob("*.rs")):
        rel = path.relative_to(base).as_posix()
        raw = path.read_text(encoding="utf-8")
        try:
            code, kept = rust_code(raw), rust_code(raw, literals=True)
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
        forms = OBSERVER_INCLUDE_FORM.findall(kept)
        require(len(OBSERVER_INCLUDE.findall(code)) == len(forms) == len(OBSERVER_INCLUDE.findall(kept)),
                "%s holds an include_bytes! or include_str! that is not one plain path literal (%s)" % (rel, rule))
        require(not BROKER_VECTORS_NAME.search(kept), "%s names vectors.json; the I02 vectors are read only under tests/ "
                "(%s)" % (rel, rule))
        expected = BROKER_EMBEDS.get(rel)
        if expected is None:
            require(not forms, "%s embeds a file; only %s embed, their listed files (%s)"
                    % (rel, " and ".join(BROKER_EMBEDS), rule))
            continue
        targets = sorted(posixpath.normpath(posixpath.join(posixpath.dirname(rel), literal)) for literal in forms)
        require(targets == sorted(expected) and len(re.findall(r"\binclude_bytes\s*!", code)) == len(expected),
                "%s embeds %s, not exactly %s with include_bytes! (%s)" % (rel, targets, sorted(expected), rule))
        count += len(forms)
    return count


def check_broker_bytes(base: Path) -> int:
    """HE-005A, R1-2's broker form (MON-HE005A0-PUSH; the HE-005A plan's obligation 3): outside seal.rs, crates/broker's
    non-test sources, read without comments, with literal contents emptied and strict test blocks blanked, hold no const
    or static whose type names u8 other than a lone `u8` (an exit status), no type item naming u8 and no use path
    renaming u8 (bytes_aliases), so the broker's program bytes live in seal.rs alone, under its include rule. HE-005C:
    besides, each file holds exactly its BROKER_BYTES_ALLOWED items (name and type head), once each: the WORKER programs
    in the one spawn file and the signed configuration's key and small-order table. The number of sources read."""
    rule = "broker bytes, R1-2"
    count = 0
    for path in sorted((base / BROKER_CRATE / "src").rglob("*.rs")):
        rel = path.relative_to(base).as_posix()
        if rel == BROKER_SEAL_RS:
            continue
        try:
            code = blank_test_blocks(PATH_SPACE.sub("::", rust_code(path.read_text(encoding="utf-8"))))
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
        allowed = BROKER_BYTES_ALLOWED.get(rel, {})
        seen = []
        for match in ROLE_SEAL_BYTES_ITEM.finditer(code):
            typed = " ".join(match.group(2).split())
            if allowed.get(match.group(1)) == typed:
                seen.append(match.group(1))
                continue
            require(typed == "u8" or not U8_WORD.search(typed), "%s holds bytes outside %s: %s's type `%s` names u8 (%s)"
                    % (rel, BROKER_SEAL_RS, match.group(1), typed, rule))
        require(sorted(seen) == sorted(allowed), "%s holds its named byte items %s, not exactly %s once each (%s)"
                % (rel, sorted(seen), sorted(allowed), rule))
        bytes_aliases(rel, code, rule)
        count += 1
    return count


def check_broker_no_panic(base: Path) -> int:
    """HE-005A (DESIGN-HE005 section 4, HE-005A; MON-HE005A-PLAN2: the broker joins the no-panic lists): each of
    BROKER_NO_PANIC exists and, read with comments removed, literal contents emptied and the whitespace around `::`
    removed, its item-level compile-time asserts removed (const_asserts, seal.rs's two length pins) and its strict test
    blocks aside, names no panicking macro or call (PANICS). The number of sources."""
    rule = "broker no-panic tripwire"
    for rel in BROKER_NO_PANIC:
        require((base / rel).is_file(), "%s is missing (%s)" % (rel, rule))
    for rel in BROKER_NO_PANIC:
        try:
            code = PATH_SPACE.sub("::", rust_code((base / rel).read_text(encoding="utf-8")))
            for start, end in reversed(const_asserts(code)):
                code = code[:start] + " " + code[end:]
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
        code = blank_test_blocks(code)
        for pattern, name in PANICS:
            require(not pattern.search(code), "%s names %s outside a strict #[cfg(test)] mod tests block (%s)"
                    % (rel, name, rule))
    return len(BROKER_NO_PANIC)


def status_table(base: Path, rel: str, rule: str) -> tuple[list[str], int]:
    """One status.rs's `pub fn seal_step` (one, required) and its NOT_LINUX and NOT_YET_SERVING items (`pub const <name>:
    ..;`, one each), read without comments and with literals kept, as tokens (LINK_TOKEN), so whitespace and comments
    do not count; and the number of the fn's match arms."""
    require((base / rel).is_file(), "%s is missing (%s)" % (rel, rule))
    try:
        code = rust_code((base / rel).read_text(encoding="utf-8"), literals=True)
    except GateError as error:
        raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
    found = list(re.finditer(r"\bpub\s+fn\s+seal_step\s*\(", code))
    require(len(found) == 1, "%s does not define pub fn seal_step exactly once (%s)" % (rel, rule))
    opening = code.find("{", found[0].end())
    require(opening >= 0, "%s's fn seal_step has no body (%s)" % (rel, rule))
    text = code[found[0].start():block_end(code, opening)]
    tokens = LINK_TOKEN.findall(text)
    for name in BROKER_STATUS_CONSTANTS:
        items = re.findall(r"\bpub\s+const\s+%s\s*:[^;]*;" % name, code)
        require(len(items) == 1, "%s does not define pub const %s exactly once (%s)" % (rel, name, rule))
        tokens += LINK_TOKEN.findall(items[0])
    return tokens, len(re.findall(r"=>", text))


def check_broker_status_table(base: Path) -> int:
    """HE-005A, Q-HE5A-2 (a) (MON-HE005A-PLAN2: "pin it by a gate rule that compares the broker's table with the observer's
    by text, so the two can't drift without a refusal"): the broker's status.rs's `pub fn seal_step` (the SealStep
    table, 40-59 and 60-66) and its NOT_LINUX (2) and NOT_YET_SERVING (10) items equal the observer's, token for token
    (status_table). The number of the table's arms."""
    rule = "broker status table, Q-HE5A-2"
    observer, arms = status_table(base, OBSERVER_STATUS, rule)
    broker, _ = status_table(base, BROKER_STATUS, rule)
    require(broker == observer, "%s's seal_step table, NOT_LINUX or NOT_YET_SERVING differs from %s's (%s)"
            % (BROKER_STATUS, OBSERVER_STATUS, rule))
    return arms


def check_broker_never_unlinks(base: Path) -> int:
    """HE-005A PR review round 1, R1-4 (folded under MON-HE005A-R1; DESIGN-HE005 O12): the broker form of G-I01-1
    (check_observer_never_unlinks). crates/broker's non-test sources (its linux_listen.rs required), read as observer_code
    reads the observer's (comments removed, literal contents emptied, the whitespace around `::` removed, strict test
    blocks blanked), name none of I01_REMOVALS' words: unlink, remove_file, remove_dir, remove_dir_all, rename and
    hard_link. The broker binds its I02 path after the seal and never removes it: HE-008's unit clears it before the start
    (owner: systemd cleans sockets), and the BROKER row has no unlinkat. The number of sources."""
    rule = "broker never unlinks, R1-4"
    require((base / BROKER_LINUX_LISTEN).is_file(), "%s is missing (%s)" % (BROKER_LINUX_LISTEN, rule))
    sources = observer_sources(base, (BROKER_CRATE,))
    for rel, raw in sources:
        try:
            code = blank_test_blocks(PATH_SPACE.sub("::", rust_code(raw)))
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
        found = I01_REMOVALS.search(code)
        require(not found, "%s names %s; the broker never removes or renames a path (%s)"
                % (rel, found.group(0) if found else "", rule))
    return len(sources)


def serve_a_calls_once(body: str, rule: str) -> None:
    """R1-5 (a), G5's call-exactly-once construction (check_observer_serve): the broker's serve body names each of
    BROKER_SERVE_CALLS (status::listener, serve_unanswered, LinuxI02) exactly once, called or not, and in that order."""
    positions = []
    for pattern, name in BROKER_SERVE_CALLS:
        found = list(pattern.finditer(body))
        require(len(found) == 1, "the broker's serve names %s other than exactly once (%s (a))" % (name, rule))
        positions.append(found[0].start())
    require(positions == sorted(positions), "the broker's serve does not name %s in this order (%s (a))"
            % (", ".join(name for _, name in BROKER_SERVE_CALLS), rule))


def serve_b_body_exact(body: str, rule: str, base: Path | None = None) -> None:
    """R1-5 (b): the broker's serve body is token for token (BROKER_SERVE_TOKEN) BROKER_SERVE_BODY, so serve runs the
    listener seam once and returns only its status: no statement before or after it, no loop, branch or closure around
    it, and no other value returned. HE-005C PR review round 1, R1-1: with `base`, lifecycle/run.rs's startup_run and
    derive_hold bodies (code, comments removed, literal contents emptied, the whitespace around `::` removed, non-test)
    are token for token RUN_ENTRY_BODIES' too."""
    require(BROKER_SERVE_TOKEN.findall(body) == BROKER_SERVE_TOKEN.findall(BROKER_SERVE_BODY),
            "the broker's serve body is not exactly `%s` (%s (b))" % (BROKER_SERVE_BODY, rule))
    if base is None:
        return
    require((base / BROKER_RUN).is_file(), "%s is missing (%s (b))" % (BROKER_RUN, rule))
    try:
        run = blank_test_blocks(PATH_SPACE.sub("::", rust_code((base / BROKER_RUN).read_text(encoding="utf-8"))))
    except GateError as error:
        raise GateError("%s: %s (%s (b))" % (BROKER_RUN, error, rule)) from None
    for name, pinned in RUN_ENTRY_BODIES.items():
        spans = [span for span in function_bodies(run) if span[0] == name]
        require(len(spans) == 1 and BROKER_SERVE_TOKEN.findall(run[spans[0][2]:spans[0][3]])
                == BROKER_SERVE_TOKEN.findall(pinned), "%s's %s body is not exactly `%s` (%s (b))"
                % (BROKER_RUN, name, pinned, rule))
    # PR review round 2, R2-2: startup's body begins with exactly STARTUP_BODY_PREFIX's tokens.
    prefix = BROKER_SERVE_TOKEN.findall(STARTUP_BODY_PREFIX)
    spans = [span for span in function_bodies(run) if span[0] == "startup"]
    require(len(spans) == 1 and BROKER_SERVE_TOKEN.findall(run[spans[0][2]:spans[0][3]])[:len(prefix)] == prefix,
            "%s's startup body does not begin with exactly `%s` (%s (b))" % (BROKER_RUN, STARTUP_BODY_PREFIX, rule))


def check_broker_serve(base: Path) -> int:
    """HE-005A PR review round 1, R1-5 (folded under MON-HE005A-R1; Q-HE5A-3 (a)): the broker's main.rs holds one fn
    serve, read as serve_body reads the observer's (comments removed, literal contents emptied, the whitespace around
    `::` removed, use declarations dropped), and each clause is its own function: (a) its body names status::listener,
    serve_unanswered and LinuxI02 exactly once each, in that order (G5's form); (b) its body is exactly BROKER_SERVE_BODY.
    Its imports are BROKER_SEAL_SITE's pinned set and main calls it once, as the tail. HE-005C (G-HE5C-11): (a)'s order
    begins with the opening function, the HOLD derivation and the startup run, (b)'s body is serve's new one, and (c)
    holds the lifecycle reachable only through serve (serve_c_isolation). PR review round 1, R1-1: (b) also pins
    startup_run's and derive_hold's bodies (RUN_ENTRY_BODIES). The number of named calls."""
    rule = "broker serve, R1-5"
    body = serve_body(base, rule, BROKER_MAIN)
    serve_a_calls_once(body, rule)
    serve_b_body_exact(body, rule, base)
    serve_c_isolation(base, rule)
    return len(BROKER_SERVE_CALLS)


SERVE_ENTRIES = ("open_leaf", "derive_hold", "startup_run")
LIFECYCLE_DECLARATION = re.compile(r"(?m)^[ \t]*pub\s+mod\s+lifecycle\s*;")


def serve_c_isolation(base: Path, rule: str) -> None:
    """HE-005C, G-HE5C-11's isolation (delta C3, C3-5; module_isolation's construction, G-I01B-1): over crates/broker's
    non-test sources (comments removed, literal contents emptied, the whitespace around `::` removed, strict test blocks
    aside), outside the lifecycle's files the word lifecycle occurs only as lib.rs's one line-anchored `pub mod
    lifecycle;` and in main.rs's imports (BROKER_SEAL_SITE's pinned set); main.rs, its imports aside, names each of
    SERVE_ENTRIES (the opening function, the HOLD derivation, the run's entry) exactly once, in serve; and inside the
    lifecycle's files each is named only by its own `fn`. So no other route reaches the run or a W-step."""
    codes = he005b_codes(base, rule)
    for rel, code in sorted(codes.items()):
        if rel in BROKER_LIFECYCLE_FILES:
            continue
        rest = blank_test_blocks(code)
        if rel == BROKER_LIB:
            require(len(LIFECYCLE_DECLARATION.findall(rest)) == 1, "%s does not declare `pub mod lifecycle;` exactly once, "
                    "on its own line (%s (c))" % (rel, rule))
            rest = LIFECYCLE_DECLARATION.sub(" ", rest)
        if rel == BROKER_MAIN:
            rest = USE_DECLARATION.sub(" ", rest)
        require(not re.search(r"\blifecycle\b", rest), "%s names the lifecycle module other than lib.rs's `pub mod "
                "lifecycle;` and main.rs's pinned imports (%s (c))" % (rel, rule))
    require(BROKER_MAIN in codes, "%s is missing (%s (c))" % (BROKER_MAIN, rule))
    main = USE_DECLARATION.sub(" ", blank_test_blocks(codes[BROKER_MAIN]))
    inside = " ".join(blank_test_blocks(codes[rel]) for rel in BROKER_LIFECYCLE_FILES if rel in codes)
    for name in SERVE_ENTRIES:
        require(len(re.findall(r"\b%s\b" % name, main)) == 1, "main.rs names %s other than exactly once, in serve "
                "(%s (c))" % (name, rule))
        require(len(re.findall(r"\b%s\b" % name, inside)) == 1 and re.search(r"\bfn\s+%s\b" % name, inside),
                "the lifecycle names %s other than by its own fn (%s (c))" % (name, rule))


# HE-005C (the plan's G-HE5C-8; delta C3's G-HE5C-9, "WORKER's static named only in the child path's parent-side
# preparation (check_broker_bytes' form)"; Q-HE5C-2 (a)): outside seal.rs, the broker's only named byte items, each in
# its one file with its exact type head (ROLE_SEAL_BYTES_ITEM's text up to `=` or `;`) and each once: the two WORKER
# programs in the one spawn file (their lines pinned by check_he005c_markers), and the signed configuration's compiled
# key and small-order table, the observer's items token for token (check_broker_load (b)).
BROKER_BYTES_ALLOWED = {BROKER_SPAWN: {"WORKER_X86_64": "&[u8", "WORKER_AARCH64": "&[u8"},
                        BROKER_SIGNED_CONFIG: {"COMPILED_KEY": "&[u8]", "SMALL_ORDER_Y": "[[u8"}}
# HE-005C, MON-SEAM-E3 (2026-10-31; the owner's "Exact qualified-form exception (Recommended)" for Q-U3-1): the seam's
# ChannelEnd (seam sections 2 and 3) and the outcome's Step::Bind (seam section 6) are spelled like two of HE-005B's type
# names, which G-HE5B-1 (b) refuses as words in every other broker source. (b) excepts only these path-qualified forms,
# each in its named file, blanked before it reads: in lifecycle/ops.rs `type ChannelEnd;` and `Self::ChannelEnd`; in
# lifecycle/run.rs `S::ChannelEnd`; in lifecycle/spawn.rs `type ChannelEnd = broker_sys::ChannelEnd;` and
# `broker_sys::ChannelEnd`; in lifecycle/outcome.rs the one `enum Step`'s unit variant `Bind`; elsewhere, read as the
# lifecycle's other files, `Step::Bind`. No qualified form follows another `::`. A bare name, any other form, or a listed
# form in another file is still refused; (a), (c) and (d) are unchanged.
SEAM_QUALIFIED_FORMS = {
    BROKER_OPS: (re.compile(r"\btype\s+ChannelEnd\s*;"), re.compile(r"(?<!::)\bSelf::ChannelEnd\b")),
    BROKER_RUN: (re.compile(r"(?<!::)\bS::ChannelEnd\b"),),
    BROKER_SPAWN: (re.compile(r"\btype\s+ChannelEnd\s*=\s*broker_sys::ChannelEnd\s*;"),
                   re.compile(r"(?<!::)\bbroker_sys::ChannelEnd\b")),
}
STEP_ENUM = re.compile(r"\benum\s+Step\s*\{")
STEP_BIND_VARIANT = re.compile(r"(?<=[{,])\s*Bind(?=\s*[,}])")
STEP_BIND_PATH = re.compile(r"(?<!::)\bStep::Bind\b")


def seam_qualified_blanked(rel: str, code: str) -> str:
    """MON-SEAM-E3: `code` (a broker source read as he005b_codes reads it) with exactly the qualified forms its own file
    may hold replaced by spaces of their length: SEAM_QUALIFIED_FORMS, outcome.rs's one `enum Step`'s one unit variant
    `Bind`, and `Step::Bind` in the lifecycle's files. Anything else stays for G-HE5B-1 (b) to read."""
    def blank(match: re.Match) -> str:
        return " " * len(match.group(0))
    for pattern in SEAM_QUALIFIED_FORMS.get(rel, ()):
        code = pattern.sub(blank, code)
    if rel == BROKER_OUTCOME:
        enums = list(STEP_ENUM.finditer(code))
        if len(enums) == 1:
            opening = enums[0].end() - 1
            end = block_end(code, opening)
            variants = list(STEP_BIND_VARIANT.finditer(code, opening, end))
            if len(variants) == 1:
                code = code[:variants[0].start()] + blank(variants[0]) + code[variants[0].end():]
    if rel in BROKER_LIFECYCLE_FILES:
        code = STEP_BIND_PATH.sub(blank, code)
    return code


def configured_site_tail(code: str, body: int, statement: re.Match, rel: str) -> int:
    """HE-005C, G-HE5C-13 (delta C3, C3-3; Q-HE5C-1 (a)), the configured site form of check_seal_order: from main's body
    at `body` (main.rs read without comments, literal contents emptied), the stage-1 statement exactly; then exactly the
    two configuration statements, CONFIG_LOAD_STATEMENT (binding the document) and CONFIG_PARSE_STATEMENT over that
    document (binding the configuration); nothing else before the stage-2 `statement`; four distinct bindings; then
    exactly CONFIGURED_TAIL, `drop(<document>); ExitCode::from(serve(&<stage-2 binding>, <configuration>))`, closing
    main. Returns the index after main's closing brace."""
    first = STAGE1_STATEMENT.match(code, body)
    require(first and first.group(2) == first.group(3) and first.group(4) == first.group(5),
            "the first stage is not exactly `let <name> = match seal_stage1() { Ok(<x>) => <x>, Err(<e>) => return "
            "ExitCode::from(status::seal(&<e>)), };` (seal-order grammar)")
    load = CONFIG_LOAD_STATEMENT.match(code, first.end())
    require(load and load.group(2) == load.group(3),
            "after the first stage %s does not load the signed configuration with exactly `let <d> = match "
            "signed_config::load() { Ok(<x>) => <x>, Err(LoadError::Read) => return ExitCode::from(status::CONFIG_READ), "
            "Err(LoadError::Signature(_)) => return ExitCode::from(status::CONFIG_SIGNATURE), };` (seal-order grammar)"
            % rel)
    document = load.group(1)
    parse = re.compile(CONFIG_PARSE_STATEMENT % re.escape(document)).match(code, load.end())
    require(parse and parse.group(2) == parse.group(3),
            "after the load %s does not parse the document with exactly `let <c> = match BrokerConfig::parse(&<d>) { "
            "Ok(<y>) => <y>, Err(_) => return ExitCode::from(status::CONFIG_CHECK), };` (seal-order grammar)" % rel)
    config = parse.group(1)
    require(statement.start() >= parse.end() and not code[parse.end():statement.start()].strip(),
            "%s runs something between the configuration's parse and the second stage (seal-order grammar)" % rel)
    require(len({first.group(1), document, config, statement.group(1)}) == 4,
            "the configured site's four bindings (the two stages, the document, the configuration) are not distinct "
            "names (seal-order grammar)")
    tail = re.compile(CONFIGURED_TAIL % (re.escape(document), re.escape(statement.group(1)), re.escape(config))).match(
        code, statement.end())
    require(tail, "after the second stage %s does not end main with exactly `drop(<the document>); ExitCode::from(serve("
            "&<the stage-2 binding>, <the configuration>))` (seal-order grammar)" % rel)
    return tail.end()


# HE-005C (the frozen seam note sections 1-3 and 3.5; the HE-005C plan's G-HE5C-1..8; delta C3's G-HE5C-9..13; the build
# brief's addenda 1 and 2): the rules over broker-sys's audited module and the broker's lifecycle, each clause its own
# function, so the mutation proof can name it. Each rule states its reading scope (RAW-R1-4, RAW-R2-3): code (comments
# removed, the whitespace around `::` removed, literal contents emptied unless it says literals kept) or raw text; strict
# test blocks blanked (non-test) or kept (tests included).

def he005c_raw(base: Path, rule: str) -> tuple[str, str, str, str]:
    """raw.rs as (raw text, code with tests, code without tests, code with literals kept and tests): comments removed,
    the whitespace around `::` removed, literal contents emptied in the two middle forms."""
    rel = BROKER_SYS_RAW
    require((base / rel).is_file(), "%s is missing (%s)" % (rel, rule))
    raw = (base / rel).read_text(encoding="utf-8")
    try:
        code_all = PATH_SPACE.sub("::", rust_code(raw))
        return raw, code_all, blank_test_blocks(code_all), PATH_SPACE.sub("::", rust_code(raw, literals=True))
    except GateError as error:
        raise GateError("%s: %s (%s)" % (rel, error, rule)) from None


def he005c_codes(base: Path, crates: tuple[str, ...], rule: str, literals: bool = False,
                 tests: bool = False) -> dict[str, str]:
    """The src/ sources of `crates` (observer_sources), comments removed and the whitespace around `::` removed: literal
    contents emptied (kept with `literals`), strict test blocks blanked (kept with `tests`)."""
    codes = {}
    for rel, raw in observer_sources(base, crates):
        try:
            code = PATH_SPACE.sub("::", rust_code(raw, literals=literals))
            codes[rel] = code if tests else blank_test_blocks(code)
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
    return codes


def he005c_tokens(code: str, start: int, end: int) -> str:
    """pinned_text's form: `code` from where the item before `start` ends (the previous `}`, `;` or `{`) to `end`, as
    LINK_TOKEN tokens joined by single spaces, so the item's attributes count and whitespace does not."""
    prefix = max(code.rfind("}", 0, start), code.rfind(";", 0, start), code.rfind("{", 0, start)) + 1
    return " ".join(LINK_TOKEN.findall(code[prefix:end]))


def he005c_fn(code: str, rel: str, name: str, rule: str) -> tuple[int, int, int]:
    """(the start of `fn`, its body's `{`, the index after its `}`) of the one fn `name` in `code`; none or several
    refuse."""
    spans = [span for span in function_bodies(code) if span[0] == name]
    require(len(spans) == 1, "%s does not define exactly one fn %s (%s)" % (rel, name, rule))
    return spans[0][1], spans[0][2], spans[0][3]


def he005c_fn_text(code: str, rel: str, name: str, rule: str) -> str:
    """The one fn `name` of `code`, attributes and signature included, as he005c_tokens reads it."""
    start, _, end = he005c_fn(code, rel, name, rule)
    return he005c_tokens(code, start, end)


def he005c_item_text(code: str, rel: str, pattern: re.Pattern, rule: str, what: str) -> str:
    """The one item `pattern` finds in `code` (a struct, enum, trait or impl), from its attributes to its closing `}` or
    `;`, as he005c_tokens reads it; none or several refuse."""
    found = list(pattern.finditer(code))
    require(len(found) == 1, "%s does not hold exactly one %s (%s)" % (rel, what, rule))
    start = found[0].start()
    brace, semi = code.find("{", found[0].end() - 1), code.find(";", found[0].end() - 1)
    require(brace >= 0 or semi >= 0, "%s's %s does not end (%s)" % (rel, what, rule))
    end = semi + 1 if semi >= 0 and (brace < 0 or semi < brace) else block_end(code, brace)
    return he005c_tokens(code, start, end)


# The plan's G-HE5C-1 (H5E-16, H5G-3): the span, clone_span (the parent's block-all, clone3, the child path on its
# return-0 branch, the restore) and child_path (the child's path to its last call), each pinned by the sha256 of its
# text from its attributes to its closing brace, read without comments and with literals kept, as LINK_TOKEN tokens
# joined by single spaces (G-D1-7's form, hashed); any edit refuses and needs a new pin. G-HE5C-2 (H5E-3) restates the
# order the pins hold, and G-HE5C-3 the calls and operations they may hold, so each refusal names its reason.
SPAN_PINS = {"clone_span": "f3487c636d0ac7b133617e9d2f6491ce8a71bf575ba5f75aa184ff3bc9091570",
             "child_path": "0a9684c3eb62eb4770692265882f11ae137521c83158ee108025b792a6209f0c"}
SPAN_CALLS = {
    "clone_span": (
        ("SYS_RT_SIGPROCMASK", ("SIG_SETMASK", "values.all_signals", "values.saved_mask", "SIGSET_BYTES", "0", "0")),
        ("SYS_CLONE3", ("values.clone_args", "CLONE_ARGS_BYTES", "0", "0", "0", "0")),
        ("SYS_RT_SIGPROCMASK", ("SIG_SETMASK", "values.saved_mask", "0", "SIGSET_BYTES", "0", "0"))),
    "child_path": (
        ("SYS_RT_SIGPROCMASK", ("SIG_SETMASK", "values.all_signals", "0", "SIGSET_BYTES", "0", "0")),
        ("SYS_RT_SIGACTION", ("signal", "values.default_action", "0", "SIGSET_BYTES", "0", "0")),
        ("SYS_DUP3", ("values.channel", "WORKER_CHANNEL_FD", "0", "0", "0", "0")),
        ("SYS_DUP3", ("values.script", "WORKER_SCRIPT_FD", "0", "0", "0", "0")),
        ("SYS_CLOSE_RANGE", ("FIRST_FREE_FD", "CLOSE_RANGE_LAST", "0", "0", "0", "0")),
        ("SYS_RT_SIGPROCMASK", ("SIG_SETMASK", "values.no_signals", "0", "SIGSET_BYTES", "0", "0")),
        ("SYS_SETRESGID", ("values.worker_id", "values.worker_id", "values.worker_id", "0", "0", "0")),
        ("SYS_SETRESUID", ("values.worker_id", "values.worker_id", "values.worker_id", "0", "0", "0")),
        ("SYS_CAPSET", ("values.cap_header", "values.cap_data", "0", "0", "0", "0")),
        ("SYS_PRCTL", ("PR_SET_NO_NEW_PRIVS", "1", "0", "0", "0", "0")),
        ("SYS_SECCOMP", ("SECCOMP_SET_MODE_FILTER", "0", "values.worker_program", "0", "0", "0")),
        ("SYS_EXECVEAT", ("WORKER_SCRIPT_FD", "values.empty_path", "values.argv", "values.envp", "AT_EMPTY_PATH", "0")),
        ("SYS_EXIT_GROUP", ("EXIT_STATUS", "0", "0", "0", "0", "0"))),
}
SPAN_CONSTANTS = {"SIG_SETMASK": 2, "SIGSET_BYTES": 8, "CLONE_ARGS_BYTES": 88, "WORKER_CHANNEL_FD": 3,
                  "WORKER_SCRIPT_FD": 4, "FIRST_FREE_FD": 5, "CLOSE_RANGE_LAST": 0xFFFF_FFFF, "PR_SET_NO_NEW_PRIVS": 38,
                  "SECCOMP_SET_MODE_FILTER": 1, "AT_EMPTY_PATH": 0x1000, "EXIT_STATUS": 127}
SPAN_CALLEES = ("call", "child_path")
SPAN_FORBIDDEN = re.compile(r"[-+*/%^|&?!]|\.\.|\b(?:as|unsafe|Box|Vec|String)\b")
RAW_CALL = re.compile(r"(?<![\w.])raw\.call\s*\(")
RESET_SIGNALS_ITEM = re.compile(r"\bconst\s+RESET_SIGNALS\s*:\s*\[\s*c_long\s*;\s*62\s*\]\s*=\s*\[([^\]]*)\]\s*;")
RESET_LOOP = re.compile(r"\bfor\s+signal\s+in\s+RESET_SIGNALS\s*\{")
UNBLOCK_BEFORE_SETRESGID = re.compile(
    r"\bif\s+raw\.call\s*\(\s*SYS_RT_SIGPROCMASK\s*,\s*\[\s*SIG_SETMASK\s*,\s*values\.no_signals\s*,[^\]]*\]\s*\)\s*<\s*0\s*"
    r"\{\s*break\s+'steps\s*;\s*\}\s*if\s+raw\.call\s*\(\s*SYS_SETRESGID\s*,")
CLONE3_BINDING = re.compile(r"\blet\s+pid\s*=\s*raw\.call\s*\(\s*SYS_CLONE3\s*,")
CHILD_PATH_BRANCH = re.compile(r"\bif\s+pid\s*==\s*0\s*\{\s*child_path\s*\(\s*raw\s*,\s*values\s*\)\s*;\s*\}")


def span_calls(body: str) -> list[tuple[str, tuple[str, ...]]]:
    """Each `raw.call(<number>, [<six>])` of a span body (literal contents emptied), as (the number, the array's
    arguments); a call of another shape gives an empty tuple."""
    calls = []
    for match in RAW_CALL.finditer(body):
        arguments = call_arguments(body, match.end() - 1)
        array = arguments[1] if len(arguments) == 2 else ""
        calls.append((arguments[0] if arguments else "", tuple(call_arguments(array, 0)) if array.startswith("[") else ()))
    return calls


def check_child_span(base: Path) -> int:
    """HE-005C, the plan's G-HE5C-1..3 (H5E-3, H5E-16, H5G-3; the frozen seam note section 3.5): broker-sys's span, each
    clause its own function: (1) span_1_pinned, (2) span_2_order, (3) span_3_calls. Reading scope: raw.rs's code; (1)
    with literals kept over the whole file, (2) and (3) with literal contents emptied and strict test blocks blanked.
    The number of raw calls in the span."""
    rule = "child-path span, G-HE5C-1..3"
    _, _, code, kept = he005c_raw(base, rule)
    span_1_pinned(kept, rule)
    span_2_order(code, rule)
    return span_3_calls(code, rule)


def span_1_pinned(kept: str, rule: str) -> None:
    """G-HE5C-1: clone_span and child_path, each read from its attributes to its closing brace (he005c_fn_text), start
    `#[inline(never)] fn <name><` (G-HE5C-9's marker form) and hash to SPAN_PINS."""
    for name, digest in SPAN_PINS.items():
        text = he005c_fn_text(kept, BROKER_SYS_RAW, name, rule)
        require(text.startswith("# [ inline ( never ) ] fn %s <" % name), "%s's %s is not directly `#[inline(never)] "
                "fn %s<` (%s (1))" % (BROKER_SYS_RAW, name, name, rule))
        require(sha256(text.encode()) == digest, "%s's %s differs from its pinned text (sha256 %s) (%s (1))"
                % (BROKER_SYS_RAW, name, digest, rule))


def span_2_order(code: str, rule: str) -> None:
    """G-HE5C-2 (H5E-3): each span function's raw calls are exactly SPAN_CALLS, in order (the parent's block-all, clone3
    and restore; the child's block-all, the reset of every disposition but SIGKILL's and SIGSTOP's, the two dup3s,
    close_range, the unblock, setresgid, setresuid, capset, no_new_privs, the WORKER filter, execveat of fd 4 and
    exit_group); the reset is the one call inside the one `for signal in RESET_SIGNALS {`, and RESET_SIGNALS, defined
    once, is 1..64 without 9 and 19; the unblock's statement directly precedes setresgid's; clone3's result is `pid`,
    and `if pid == 0 { child_path(raw, values); }` lies between clone3 and the restore; SPAN_CONSTANTS are each defined
    once with their pinned values."""
    rel = BROKER_SYS_RAW
    bodies = {}
    for name, expected in SPAN_CALLS.items():
        _, opening, end = he005c_fn(code, rel, name, rule)
        bodies[name] = code[opening:end]
        found = span_calls(bodies[name])
        require(found == list(expected), "%s's %s makes the raw calls %s, not exactly %s with their pinned arguments, in "
                "this order (%s (2))" % (rel, name, [number for number, _ in found], [number for number, _ in expected],
                                         rule))
    child = bodies["child_path"]
    loops = list(RESET_LOOP.finditer(child))
    require(len(loops) == 1, "%s's child_path does not hold exactly one `for signal in RESET_SIGNALS {` (%s (2))"
            % (rel, rule))
    inside = child[loops[0].end() - 1:block_end(child, loops[0].end() - 1)]
    require([number for number, _ in span_calls(inside)] == ["SYS_RT_SIGACTION"],
            "%s's reset loop does not hold exactly the one rt_sigaction call (%s (2))" % (rel, rule))
    signals = RESET_SIGNALS_ITEM.findall(code)
    require(defined_once(code, "RESET_SIGNALS") and len(signals) == 1
            and [value.strip() for value in signals[0].split(",") if value.strip()]
            == [str(signal) for signal in range(1, 65) if signal not in (9, 19)],
            "%s's RESET_SIGNALS is not defined once as exactly 1..64 without 9 and 19 (%s (2))" % (rel, rule))
    require(len(UNBLOCK_BEFORE_SETRESGID.findall(child)) == 1,
            "%s's unblock is not the statement directly before setresgid (%s (2))" % (rel, rule))
    clone = bodies["clone_span"]
    binding, branch = list(CLONE3_BINDING.finditer(clone)), list(CHILD_PATH_BRANCH.finditer(clone))
    restores = [match.start() for match in re.finditer(r"\braw\.call\s*\(\s*SYS_RT_SIGPROCMASK\b", clone)]
    require(len(binding) == 1 and len(branch) == 1 and len(restores) == 2
            and binding[0].start() < branch[0].start() < restores[1],
            "%s's clone_span does not bind clone3's result as `pid` and run `if pid == 0 { child_path(raw, values); }` "
            "between clone3 and the restore (%s (2))" % (rel, rule))
    for name, value in SPAN_CONSTANTS.items():
        require(defined_once(code, name, value), "%s does not define %s once as %#x (%s (2))" % (rel, name, value, rule))


def span_3_calls(code: str, rule: str) -> int:
    """G-HE5C-3 (H5E-16): in each span body every call is `raw.call(<n>, [<six>])` with <n> one of the call numbers
    pinned for both targets (BROKER_SYS_NUMBERS) or clone_span's one `child_path(raw, values)`; every `[` is a raw call's
    argument array (no index or slice); and it holds no `+ - * / % ^ | & ? !`, `..`, `as`, `unsafe`, Box, Vec or String
    (no arithmetic, conversion, macro or other operation that can panic or allocate). The number of raw calls."""
    rel = BROKER_SYS_RAW
    numbers = set(BROKER_SYS_NUMBERS["x86_64"]) & set(BROKER_SYS_NUMBERS["aarch64"])
    total, children = 0, 0
    for name in SPAN_CALLS:
        _, opening, end = he005c_fn(code, rel, name, rule)
        body = code[opening:end]
        callees = re.findall(r"([A-Za-z_]\w*)\s*\(", body)
        require(set(callees) <= set(SPAN_CALLEES), "%s's %s calls %s; the span calls only raw.call and the child path "
                "(%s (3))" % (rel, name, ", ".join(sorted(set(callees) - set(SPAN_CALLEES))), rule))
        raw_calls = len(RAW_CALL.findall(body))
        require(raw_calls == callees.count("call"), "%s's %s calls `call` other than as raw.call (%s (3))"
                % (rel, name, rule))
        for number, arguments in span_calls(body):
            require(number in numbers and len(arguments) == 6, "%s's %s makes a raw call with %r and %d array "
                    "arguments, not a pinned call number and six (%s (3))" % (rel, name, number[:40], len(arguments), rule))
        require(body.count("[") == raw_calls and body.count("]") == raw_calls, "%s's %s holds a `[` other than a raw "
                "call's argument array (an index or a slice) (%s (3))" % (rel, name, rule))
        found = SPAN_FORBIDDEN.search(body)
        require(not found, "%s's %s holds `%s`, which the span may not hold (%s (3))"
                % (rel, name, found.group(0) if found else "", rule))
        children += callees.count("child_path")
        total += raw_calls
    require(children == 1, "the span calls child_path other than once (%s (3))" % rule)
    return total


# The plan's G-HE5C-4 (DESIGN-HE005 section 3.2; SM-R1-22: it spans the seam; RAW-R1-4): clone3 and execveat are each
# called at exactly one site of raw.rs's non-test code, in the span (call sites, not names in the numbers modules, the
# tests or comments). The raw half: the exec's descriptor is the script the plan carries (EXEC_RAW_FORMS once each,
# ChildValues' shorthand field `script,`, `values.script` only as the dup3 to WORKER_SCRIPT_FD, execveat of
# WORKER_SCRIPT_FD by SPAN_CALLS). The agent half: the script W5 opens is the one it measures and the one W2's plan
# takes, bound once and never rebound (EXEC_AGENT_FORMS once each in their functions, which name `script` exactly
# EXEC_SCRIPT_WORDS times; spawn.measure, spawn.open_script and spawn.plan once each in run.rs).
EXEC_ONCE = {"SYS_CLONE3": "clone_span", "SYS_EXECVEAT": "child_path"}
NUMBERS_MODULE_CODE = re.compile(r'#\s*\[\s*cfg\s*\(\s*target_arch\s*=\s*""\s*\)\s*\]\s*mod\s+numbers\s*\{')
EXEC_RAW_FORMS = (
    re.compile(r"\blet\s+script\s*=\s*plan\.script\.fd\.as_raw_fd\s*\(\s*\)\s+as\s+c_long\s*;"),
    re.compile(r"\bChildValues\s*\{[^{}]*\bscript\s*,"),
    re.compile(r"\blet\s+values\s*=\s*ChildValues::of\s*\(\s*&\s*mut\s+plan\s*\)\s*;"),
    re.compile(r"\bclone_span\s*\(\s*&\s*mut\s+Kernel\s*,\s*&\s*values\s*\)"),
)
EXEC_AGENT_FORMS = (
    (BROKER_RUN, "w5", re.compile(r"\blet\s+script\s*=\s*spawn\.open_script\s*\(\s*\)\s*\.map_err\s*\(\s*\|\s*_\s*\|\s*"
                                  r"Step::W5Open\s*\)\s*\?\s*;")),
    (BROKER_RUN, "w5", re.compile(r"\blet\s*\(\s*algorithm\s*,\s*digest\s*\)\s*=\s*spawn\.measure\s*\(\s*&\s*script\s*\)\s*"
                                  r"\.map_err\s*\(\s*\|\s*_\s*\|\s*Step::W5Measure\s*\)\s*\?\s*;")),
    (BROKER_RUN, "w5", re.compile(r"\bOk\s*\(\s*\(\s*script\s*,\s*pair\s*\)\s*\)")),
    (BROKER_RUN, "startup", re.compile(r"\blet\s*\(\s*script\s*,\s*\(\s*_parent_end\s*,\s*child_end\s*\)\s*\)\s*=\s*match\s+"
                                       r"w5\s*\(\s*spawn\s*,\s*config\s*\)\s*\{")),
    (BROKER_RUN, "startup", re.compile(r"\bw2\s*\(\s*spawn\s*,\s*config\.worker_uid\s*\(\s*\)\s*,\s*child_end\s*,\s*script\s*"
                                       r"\)")),
    (BROKER_RUN, "w2", re.compile(r"\bspawn\.plan\s*\(\s*worker_uid\s*,\s*child_end\s*,\s*script\s*\)")),
    (BROKER_SPAWN, "measure", re.compile(r"^\{\s*broker_sys::measure_verity\s*\(\s*script\s*\)\s*\}$")),
    (BROKER_SPAWN, "plan", re.compile(r"\bChildPlan::new\s*\(\s*worker_uid\s*,\s*match\s+RUNNING_ARCH\s*\{[^{}]*\}\s*,\s*"
                                      r"child_end\s*,\s*script\s*,?\s*\)")),
)
EXEC_SCRIPT_WORDS = {(BROKER_RUN, "w5"): 3, (BROKER_RUN, "startup"): 2, (BROKER_RUN, "w2"): 1, (BROKER_SPAWN, "measure"): 1,
                     (BROKER_SPAWN, "plan"): 1}
EXEC_RUN_METHODS = ("open_script", "measure", "plan")


def numbers_blanked(code: str) -> str:
    """`code` (literal contents emptied) with each numbers module's body (NUMBERS_MODULE_CODE) blanked."""
    for module in reversed(list(NUMBERS_MODULE_CODE.finditer(code))):
        end = block_end(code, module.end() - 1)
        code = code[:module.end()] + " " * (end - 1 - module.end()) + code[end - 1:]
    return code


def check_measured_exec(base: Path) -> int:
    """HE-005C, the plan's G-HE5C-4, each clause its own function: (a) exec_a_once, (b) exec_b_raw, (c) exec_c_agent.
    Reading scope: code, literal contents emptied, non-test (raw.rs for (a) and (b); crates/broker's src for (c)). The
    number of pinned forms."""
    rule = "measured exec, G-HE5C-4"
    _, _, code, _ = he005c_raw(base, rule)
    exec_a_once(code, rule)
    exec_b_raw(code, rule)
    exec_c_agent(he005c_codes(base, (BROKER_CRATE,), rule), rule)
    return len(EXEC_ONCE) + len(EXEC_RAW_FORMS) + len(EXEC_AGENT_FORMS)


def exec_a_once(code: str, rule: str) -> None:
    """G-HE5C-4 (a) (RAW-R1-4): outside the numbers modules, each of clone3's and execveat's numbers is named once, as the
    first argument of the one raw.call or sys call that names it, and that call lies in its span function."""
    rel = BROKER_SYS_RAW
    outside = numbers_blanked(code)
    for number, function in EXEC_ONCE.items():
        sites = list(re.finditer(r"(?:(?<![\w.])raw\.call|(?<![\w.:])sys)\s*\(\s*%s\s*," % number, outside))
        require(len(sites) == 1 and len(re.findall(r"\b%s\b" % number, outside)) == 1,
                "%s's non-test code calls %s other than at exactly one site (%s (a))" % (rel, number, rule))
        _, opening, end = he005c_fn(code, rel, function, rule)
        require(opening < sites[0].start() < end, "%s's one %s call is not in %s (%s (a))" % (rel, number, function, rule))


def exec_b_raw(code: str, rule: str) -> None:
    """G-HE5C-4 (b), the raw half: EXEC_RAW_FORMS once each (ChildValues::of's script from the plan, its shorthand
    field, spawn's one ChildValues and one clone_span), and `values.script` once (span_2_order pins it as the dup3 to
    WORKER_SCRIPT_FD, and execveat of WORKER_SCRIPT_FD)."""
    rel = BROKER_SYS_RAW
    for pattern in EXEC_RAW_FORMS:
        require(len(pattern.findall(code)) == 1, "%s does not hold exactly one `%s` (%s (b))"
                % (rel, pattern.pattern[:60], rule))
    require(len(re.findall(r"\bvalues\.script\b", code)) == 1,
            "%s names values.script other than once, as the dup3 to WORKER_SCRIPT_FD (%s (b))" % (rel, rule))


def exec_c_agent(codes: dict[str, str], rule: str) -> None:
    """G-HE5C-4 (c), the agent half: each of EXEC_AGENT_FORMS once in its function's body, which names `script` exactly
    EXEC_SCRIPT_WORDS times; spawn.open_script, spawn.measure and spawn.plan once each in run.rs."""
    for rel, _, _ in EXEC_AGENT_FORMS:
        require(rel in codes, "%s is missing (%s (c))" % (rel, rule))
    for rel, function, pattern in EXEC_AGENT_FORMS:
        _, opening, end = he005c_fn(codes[rel], rel, function, rule)
        body = codes[rel][opening:end]
        require(len(pattern.findall(body.strip() if pattern.pattern.startswith("^") else body)) == 1,
                "%s's %s does not hold exactly one `%s` (%s (c))" % (rel, function, pattern.pattern[:60], rule))
    for (rel, function), count in EXEC_SCRIPT_WORDS.items():
        _, opening, end = he005c_fn(codes[rel], rel, function, rule)
        require(len(re.findall(r"\bscript\b", codes[rel][opening:end])) == count,
                "%s's %s names script other than its %d pinned times (a rebinding or another use) (%s (c))"
                % (rel, function, count, rule))
    for method in EXEC_RUN_METHODS:
        require(len(re.findall(r"\bspawn\.%s\s*\(" % method, codes[BROKER_RUN])) == 1,
                "%s calls spawn.%s other than once (%s (c))" % (BROKER_RUN, method, rule))


# The plan's G-HE5C-5 (H5D-10), a rule over the state machine (and the startup tests): (a) W4's thaw is exactly
# W4_THAW_TEXT, taking W3's pass and the accepted BIND's ticket; (b) W3Passed is closed (W3_PASSED_TEXT: private, no
# derive), named only by W3_PASSED_FORMS in run.rs, made only by w3's one literal, and no broker source but seams.rs's
# definition writes a BindTicket literal, so the ticket comes from the binder; (c) w4_thaw is called once, in startup,
# after W3's pass and BIND's ticket are bound and before NP-9's bracket, and the leaf's thaw (LeafWrite::Thaw) is written
# only in THAW_SITES: w4_thaw, W1's failure-thaw of the empty leaf, W6's release of the empty leaf and NP-9's bracket.
W4_THAW_TEXT = ("# [ inline ( never ) ] fn w4_thaw < L : LeafOps > ( leaf : & mut L , _passed : & W3Passed , _bound : & "
                "BindTicket ) - > io : : Result < ( ) > { leaf . write ( LeafWrite : : Thaw ) }")
W3_PASSED_TEXT = "struct W3Passed { start_ticks : u64 , }"
W3_PASSED_FORMS = (re.compile(r"\bstruct\s+W3Passed\s*\{"), re.compile(r"->\s*Result\s*<\s*W3Passed\s*,\s*Step\s*>"),
                   re.compile(r"\bOk\s*\(\s*W3Passed\s*\{\s*start_ticks\s*\}\s*\)"),
                   re.compile(r"\b_passed\s*:\s*&\s*W3Passed\b"))
THAW_SITES = {(BROKER_RUN, "w1_failure"): 1, (BROKER_RUN, "w4_thaw"): 1, (BROKER_W6, "sequence"): 1,
              (BROKER_NP9, "bracket"): 2}
# HE-005C PR review round 1, R1-1 (Q-HE5C-R1-1 (a)): (c)'s call-site construction for the run's other steps. Each name,
# counted over the broker's sources (comments removed, literal contents emptied, non-test), is its fn in run.rs plus
# exactly its calls there, each inside its one pinned enclosing fn, as the code at 48cd924f has them: W5, W1, W2 and W3
# once each and W6's entry (after_w6) eight times, all in startup, and startup once, in startup_run. So no other fn
# runs a W-step before the run's step 2, or around it. (b)'s literal rule covers both seam tickets (SEAM_TICKETS).
RUN_CALL_SITES = {"w5": ("startup", 1), "w1": ("startup", 1), "w2": ("startup", 1), "w3": ("startup", 1),
                  "after_w6": ("startup", 8), "startup": ("startup_run", 1)}
SEAM_TICKETS = ("BindTicket", "GateTicket")
W4_CALL = re.compile(r"\bw4_thaw\s*\(\s*leaf\s*,\s*&\s*passed\s*,\s*&\s*bound\s*\)")
W3_BINDING = re.compile(r"\blet\s+passed\s*=\s*match\s+w3\s*\(")
BIND_BINDING = re.compile(r"\blet\s+bound\s*=\s*match\s+binder\.bind\s*\(\s*&\s*gate\s*,\s*pid\s*,\s*passed\.start_ticks\s*\)"
                          r"\s*\{")
NP9_CALL = re.compile(r"\bnp9::bracket\s*\(")


def check_w4_thaw(base: Path) -> int:
    """HE-005C, the plan's G-HE5C-5, each clause its own function: (a) thaw_a_exact, (b) thaw_b_pass, (c) thaw_c_order.
    Reading scope: crates/broker's src, code, non-test; literals kept for (a), literal contents emptied for (b) and (c).
    The number of thaw sites."""
    rule = "W4 thaw, G-HE5C-5"
    codes = he005c_codes(base, (BROKER_CRATE,), rule)
    require(BROKER_RUN in codes, "%s is missing (%s)" % (BROKER_RUN, rule))
    thaw_a_exact(he005c_codes(base, (BROKER_CRATE,), rule, literals=True)[BROKER_RUN], rule)
    thaw_b_pass(codes, rule)
    thaw_c_order(codes, rule)
    return sum(THAW_SITES.values())


def thaw_a_exact(kept: str, rule: str) -> None:
    """G-HE5C-5 (a): run.rs's w4_thaw, attributes to closing brace, is exactly W4_THAW_TEXT."""
    require(he005c_fn_text(kept, BROKER_RUN, "w4_thaw", rule) == W4_THAW_TEXT,
            "%s's w4_thaw is not exactly `#[inline(never)] fn w4_thaw<L: LeafOps>(leaf: &mut L, _passed: &W3Passed, "
            "_bound: &BindTicket) -> io::Result<()> { leaf.write(LeafWrite::Thaw) }` (%s (a))" % (BROKER_RUN, rule))


def thaw_b_pass(codes: dict[str, str], rule: str) -> None:
    """G-HE5C-5 (b): W3Passed is exactly W3_PASSED_TEXT, named in run.rs only by W3_PASSED_FORMS (once each; its one
    literal inside w3) and in no other broker source; the only `BindTicket {` is seams.rs's definition. PR review round
    1, R1-1: likewise the only `GateTicket {` (SEAM_TICKETS), so step 2's ticket comes from the qualifier's answer."""
    run = codes[BROKER_RUN]
    require(he005c_item_text(run, BROKER_RUN, re.compile(r"\bstruct\s+W3Passed\b"), rule, "struct W3Passed")
            == W3_PASSED_TEXT, "%s's W3Passed is not exactly `struct W3Passed { start_ticks: u64, }` (%s (b))"
            % (BROKER_RUN, rule))
    require(all(len(pattern.findall(run)) == 1 for pattern in W3_PASSED_FORMS)
            and len(re.findall(r"\bW3Passed\b", run)) == len(W3_PASSED_FORMS),
            "%s names W3Passed other than its definition, w3's return type, w3's one literal and w4_thaw's parameter "
            "(%s (b))" % (BROKER_RUN, rule))
    _, opening, end = he005c_fn(run, BROKER_RUN, "w3", rule)
    require(W3_PASSED_FORMS[2].search(run[opening:end]), "W3Passed's one literal is not in %s's w3 (%s (b))"
            % (BROKER_RUN, rule))
    for rel, code in sorted(codes.items()):
        require(rel == BROKER_RUN or not re.search(r"\bW3Passed\b", code), "%s names W3Passed (%s (b))" % (rel, rule))
        for ticket in SEAM_TICKETS:
            literals = len(re.findall(r"\b%s\s*\{" % ticket, code))
            require(literals == (1 if rel == BROKER_SEAMS else 0)
                    and (rel != BROKER_SEAMS or re.search(r"\bstruct\s+%s\s*\{" % ticket, code)),
                    "%s writes a %s literal; only its seam's answer carries one (%s (b))" % (rel, ticket, rule))


def thaw_c_order(codes: dict[str, str], rule: str) -> None:
    """G-HE5C-5 (c): w4_thaw is named only in run.rs, as its fn and one W4_CALL in startup, after startup's one
    W3_BINDING and one BIND_BINDING and before its one NP9_CALL; LeafWrite::Thaw is written exactly at THAW_SITES (by
    enclosing fn), and the word Thaw occurs nowhere else. PR review round 1, R1-1: each of RUN_CALL_SITES is named only
    in run.rs, as its one fn and exactly its pinned number of calls, each inside its pinned enclosing fn."""
    run = codes[BROKER_RUN]
    for rel, code in sorted(codes.items()):
        require(len(re.findall(r"\bw4_thaw\b", code)) == (2 if rel == BROKER_RUN else 0),
                "%s names w4_thaw other than run.rs's fn and its one call (%s (c))" % (rel, rule))
    spans = function_bodies(run)
    for name, (owner, count) in RUN_CALL_SITES.items():
        calls = [match for match in re.finditer(r"\b%s\s*\(" % name, run)
                 if not re.search(r"\bfn\s+$", run[:match.start()])]
        owners = [([span[0] for span in spans if span[2] < match.start() < span[3]] or [""])[-1] for match in calls]
        total = sum(len(re.findall(r"\b%s\b" % name, code)) for code in codes.values())
        require(len([span for span in spans if span[0] == name]) == 1 and len(calls) == count
                and owners == [owner] * count and total == 1 + count,
                "the broker names %s other than as run.rs's fn and exactly %d call%s in %s (%s (c))"
                % (name, count, "" if count == 1 else "s", owner, rule))
    _, opening, end = he005c_fn(run, BROKER_RUN, "startup", rule)
    body = run[opening:end]
    found = [list(pattern.finditer(body)) for pattern in (W3_BINDING, BIND_BINDING, W4_CALL, NP9_CALL)]
    require(all(len(matches) == 1 for matches in found) and len(W4_CALL.findall(run)) == 1
            and found[0][0].start() < found[1][0].start() < found[2][0].start() < found[3][0].start(),
            "%s's startup does not call `w4_thaw(leaf, &passed, &bound)` once, after `let passed = match w3(` and `let "
            "bound = match binder.bind(&gate, pid, passed.start_ticks) {` and before np9::bracket (%s (c))"
            % (BROKER_RUN, rule))
    sites: dict[tuple[str, str], int] = {}
    for rel, code in sorted(codes.items()):
        spans = function_bodies(code)
        for match in re.finditer(r"\bLeafWrite::Thaw\b", code):
            owners = [name for name, _, opening, end in spans if opening < match.start() < end]
            key = (rel, owners[-1] if owners else "")
            sites[key] = sites.get(key, 0) + 1
        if rel not in {site for site, _ in THAW_SITES}:
            require(not re.search(r"\bThaw\b", code), "%s names Thaw (%s (c))" % (rel, rule))
    require(sites == THAW_SITES and sum(len(re.findall(r"\bThaw\b", codes.get(rel, ""))) for rel in
                                        {site for site, _ in THAW_SITES}) == sum(THAW_SITES.values()),
            "the broker writes LeafWrite::Thaw at %s, not exactly %s, or names Thaw otherwise (%s (c))"
            % (sorted(sites.items()), sorted(THAW_SITES.items()), rule))


# The plan's G-HE5C-6 (H5E-2; RAW-R2-3): the O_WRONLY opener lives in broker-sys's audited module only. (a) raw.rs's raw
# text (comments and tests included) names `cgroup.freeze` and `cgroup.kill` once each, on their pinned const lines;
# (b) raw.rs's non-test code holds CONTROL_FLAGS exactly (O_WRONLY|O_CLOEXEC|O_NOFOLLOW, with its compile-time assert),
# one opener call with it, inside the function whose match maps Freeze, Thaw and Kill to the two names and their bytes
# exactly, names each item only there, and names no O_CREAT, O_TRUNC, O_RDWR or O_TMPFILE; (c) no other broker or
# broker-sys file, src and tests, raw text, names either file.
CONTROL_FILE_LINES = {"cgroup.freeze": 'const CGROUP_FREEZE: &[u8] = b"cgroup.freeze\\0";',
                      "cgroup.kill": 'const CGROUP_KILL: &[u8] = b"cgroup.kill\\0";'}
CONTROL_FLAGS_LINE = re.compile(r"\bconst\s+CONTROL_FLAGS\s*:\s*c_long\s*=\s*O_WRONLY\s*\|\s*O_CLOEXEC\s*\|\s*O_NOFOLLOW\s*;")
CONTROL_ASSERT = re.compile(r"\bconst\s+_\s*:\s*\(\s*\)\s*=\s*assert!\s*\(\s*CONTROL_FLAGS\s*&\s*CREATE_MASK\s*==\s*0\s*&&\s*"
                            r"CONTROL_FLAGS\s*&\s*WRITE_AND_CREATE_MASK\s*!=\s*0\s*\)\s*;")
CONTROL_OPEN = re.compile(r"\blet\s+control\s*=\s*owned\s*\(\s*sys\s*\(\s*SYS_OPENAT\s*,\s*\[\s*leaf\s*,\s*name\.as_ptr\s*\(\s*\)"
                          r"\s+as\s+c_long\s*,\s*CONTROL_FLAGS\s*,\s*0\s*,\s*0\s*,\s*0\s*\]\s*\)\s*\?\s*\)\s*;")
CONTROL_MATCH = (r"\blet\s*\(\s*name\s*,\s*byte\s*\)\s*:\s*\(\s*&\s*\[\s*u8\s*\]\s*,\s*&\s*\[\s*u8\s*;\s*1\s*\]\s*\)\s*=\s*match\s+"
                 r"what\s*\{\s*LeafWrite::Freeze\s*=>\s*\(\s*CGROUP_FREEZE\s*,\s*%s\s*\)\s*,\s*LeafWrite::Thaw\s*=>\s*\(\s*"
                 r"CGROUP_FREEZE\s*,\s*%s\s*\)\s*,\s*LeafWrite::Kill\s*=>\s*\(\s*CGROUP_KILL\s*,\s*%s\s*\)\s*,?\s*\}\s*;")
CONTROL_COUNTS = {"CONTROL_FLAGS": 4, "CGROUP_FREEZE": 3, "CGROUP_KILL": 2, "O_WRONLY": 2}
OPEN_WRITE_FLAGS = re.compile(r"\bO_(?:CREAT|TRUNC|RDWR|TMPFILE)\b")


def check_control_opener(base: Path) -> int:
    """HE-005C, the plan's G-HE5C-6, each clause its own function: (a) opener_a_names, (b) opener_b_site, (c)
    opener_c_elsewhere. Reading scope: (a) raw.rs's raw text, tests included; (b) raw.rs's code, non-test, literal
    contents emptied (the match's bytes read with literals kept); (c) the raw text of every other .rs file under
    crates/broker and crates/broker-sys, src and tests. The number of files (c) reads."""
    rule = "control opener, G-HE5C-6"
    raw, _, code, kept = he005c_raw(base, rule)
    opener_a_names(raw, rule)
    opener_b_site(code, kept, rule)
    return opener_c_elsewhere(base, rule)


def opener_a_names(raw: str, rule: str) -> None:
    """G-HE5C-6 (a): each control file name occurs once in raw.rs's raw text, on its pinned line (CONTROL_FILE_LINES)."""
    lines = [line.strip() for line in raw.splitlines()]
    for name, line in CONTROL_FILE_LINES.items():
        require(raw.count(name) == 1 and lines.count(line) == 1, "%s names %s other than once, as exactly `%s` (%s (a))"
                % (BROKER_SYS_RAW, name, line, rule))


def opener_b_site(code: str, kept: str, rule: str) -> None:
    """G-HE5C-6 (b): CONTROL_FLAGS_LINE, CONTROL_ASSERT and CONTROL_OPEN once each in raw.rs's non-test code, the opener
    inside the one function that also holds CONTROL_MATCH (its bytes `b"1"`, `b"0"` and `b"1"` read with literals kept);
    O_WRONLY defined once as 1; CONTROL_COUNTS' names occur exactly so often; no O_CREAT, O_TRUNC, O_RDWR or O_TMPFILE."""
    rel = BROKER_SYS_RAW
    for pattern, what in ((CONTROL_FLAGS_LINE, "const CONTROL_FLAGS: c_long = O_WRONLY | O_CLOEXEC | O_NOFOLLOW;"),
                          (CONTROL_ASSERT, "CONTROL_FLAGS' compile-time assert"), (CONTROL_OPEN, "control-file open")):
        require(len(pattern.findall(code)) == 1, "%s does not hold exactly one %s (%s (b))" % (rel, what, rule))
    require(len(re.findall(CONTROL_MATCH % ('b"1"', 'b"0"', 'b"1"'), kept)) == 1,
            "%s does not map Freeze, Thaw and Kill to exactly (CGROUP_FREEZE, b\"1\"), (CGROUP_FREEZE, b\"0\") and "
            "(CGROUP_KILL, b\"1\") once (%s (b))" % (rel, rule))
    opener = CONTROL_OPEN.search(code).start()
    owners = [(opening, end) for _, _, opening, end in function_bodies(code) if opening < opener < end]
    require(owners and re.search(CONTROL_MATCH % ('b""', 'b""', 'b""'), code[owners[-1][0]:owners[-1][1]]),
            "%s's control-file open is not in the function that maps the leaf writes to the two names (%s (b))"
            % (rel, rule))
    require(defined_once(code, "O_WRONLY", 1), "%s does not define O_WRONLY once as 1 (%s (b))" % (rel, rule))
    for name, count in CONTROL_COUNTS.items():
        require(len(re.findall(r"\b%s\b" % name, code)) == count, "%s names %s other than its %d pinned times (%s (b))"
                % (rel, name, count, rule))
    found = OPEN_WRITE_FLAGS.search(code)
    require(not found, "%s names %s (%s (b))" % (rel, found.group(0) if found else "", rule))


def opener_c_elsewhere(base: Path, rule: str) -> int:
    """G-HE5C-6 (c) (RAW-R2-3): no .rs file under crates/broker or crates/broker-sys but raw.rs, src and tests, names
    either control file in its raw text. The number of files read."""
    count = 0
    for crate in (BROKER_CRATE, BROKER_SYS_CRATE):
        for path in sorted((base / crate).rglob("*.rs")):
            rel = path.relative_to(base).as_posix()
            if rel == BROKER_SYS_RAW:
                continue
            text = path.read_text(encoding="utf-8")
            for name in CONTROL_FILE_LINES:
                require(name not in text, "%s names %s; only %s opens the leaf's control files (%s (c))"
                        % (rel, name, BROKER_SYS_RAW, rule))
            count += 1
    return count


# The plan's G-HE5C-7 and the frozen seam note section 1 (SM-R1-10, SM-R2-12, SM-R1-20): broker-sys's list memberships
# (check_he005c_lists), and its one foreign item in G-D1-3's form as Q-RAW-R1-3 states it (check_broker_sys_calls): the
# one `syscall(` call passes the raw-call trait's `number` (the H5F-5 single wrapper), so the pinned SYS_ names
# (BROKER_SYS_NUMBERS, with the two open flags of BROKER_SYS_FLAGS, per target) appear only in the two numbers modules,
# as the first argument of `raw.call(` and `sys(`, and in raw.rs's tests; a SYS_ name or a number anywhere else refuses.
BROKER_SYS_NUMBERS = {
    "x86_64": {"SYS_WRITE": 1, "SYS_RT_SIGACTION": 13, "SYS_RT_SIGPROCMASK": 14, "SYS_IOCTL": 16, "SYS_SOCKETPAIR": 53,
               "SYS_FCNTL": 72, "SYS_SETRESUID": 117, "SYS_SETRESGID": 119, "SYS_CAPSET": 126, "SYS_PRCTL": 157,
               "SYS_GETDENTS64": 217, "SYS_CLOCK_NANOSLEEP": 230, "SYS_EXIT_GROUP": 231, "SYS_WAITID": 247,
               "SYS_OPENAT": 257, "SYS_NEWFSTATAT": 262, "SYS_DUP3": 292, "SYS_SECCOMP": 317, "SYS_EXECVEAT": 322,
               "SYS_CLONE3": 435, "SYS_CLOSE_RANGE": 436},
    "aarch64": {"SYS_DUP3": 24, "SYS_FCNTL": 25, "SYS_IOCTL": 29, "SYS_OPENAT": 56, "SYS_GETDENTS64": 61, "SYS_WRITE": 64,
                "SYS_NEWFSTATAT": 79, "SYS_CAPSET": 91, "SYS_EXIT_GROUP": 94, "SYS_WAITID": 95, "SYS_CLOCK_NANOSLEEP": 115,
                "SYS_RT_SIGACTION": 134, "SYS_RT_SIGPROCMASK": 135, "SYS_SETRESUID": 147, "SYS_SETRESGID": 149,
                "SYS_PRCTL": 167, "SYS_SOCKETPAIR": 199, "SYS_SECCOMP": 277, "SYS_EXECVEAT": 281, "SYS_CLONE3": 435,
                "SYS_CLOSE_RANGE": 436}}
BROKER_SYS_FLAGS = {"x86_64": {"O_DIRECTORY": 0o200000, "O_NOFOLLOW": 0o400000},
                    "aarch64": {"O_DIRECTORY": 0o40000, "O_NOFOLLOW": 0o100000}}
SYSCALL_FORWARD = ["number", "first", "second", "third", "fourth", "fifth", "sixth"]
CALL_SPLIT = re.compile(r"\blet\s*\[\s*first\s*,\s*second\s*,\s*third\s*,\s*fourth\s*,\s*fifth\s*,\s*sixth\s*\]\s*=\s*args\s*;")
KERNEL_FORWARD = re.compile(r"\bKernel\.call\s*\(\s*number\s*,\s*args\s*\)")
NUMBERS_GLOB = re.compile(r"(?m)^[ \t]*use\s+numbers::\*\s*;")
NUMBERS_FALLBACK = re.compile(r'#\s*\[\s*cfg\s*\(\s*not\s*\(\s*any\s*\(\s*target_arch\s*=\s*""\s*,\s*target_arch\s*=\s*""\s*\)\s*'
                              r'\)\s*\)\s*\]\s*compile_error!\s*\(\s*""\s*\)\s*;')
NUMBERS_ITEM = re.compile(r"\bpub\s+const\s+((?:SYS|O)_[A-Z0-9_]+)\s*:\s*c_long\s*=\s*(0[oO][0-7_]+|0[xX][0-9A-Fa-f_]+|[0-9_]+)\s*;")
SYS_CALL_SITE = re.compile(r"(?:(?<![\w.])raw\.call|(?<![\w.:])sys)\s*\(")
HE005C_LIST_MEMBERS = (("SCANNED_CRATES", BROKER_SYS_CRATE), ("BROKER_LINKED_CRATES", BROKER_SYS_CRATE),
                       ("UNSAFE_FILES", BROKER_SYS_RAW), ("FD_FILES", BROKER_SYS_RAW),
                       # Q-U4-1 (a) (2026-10-31): the post-seal list too.
                       ("POST_SEAL_CRATES", BROKER_SYS_CRATE))


def check_he005c_lists(base: Path) -> int:
    """HE-005C, the plan's G-HE5C-7 and the frozen seam note section 1: broker-sys is in SCANNED_CRATES and
    BROKER_LINKED_CRATES (so the linked, start-up, thread and macro scans read it) and, Q-U4-1 (a), POST_SEAL_CRATES,
    raw.rs in UNSAFE_FILES and FD_FILES,
    FOREIGN_ITEMS gives raw.rs exactly {syscall}, CRATE_ROOTS gives lib.rs `#![deny(unsafe_code)]`, and BROKER_NO_PANIC
    holds both broker-sys sources, the configuration's two and the lifecycle's; STARTUP_EXCEPTIONS holds, among broker
    and broker-sys files, exactly the three per-file expressions (proc.rs's PEER_DIR, raw.rs's FD_DIR_FORMAT, leaf.rs's
    root constant through ROOT_CONSTANTS), each file present; and SM-R1-20: LEAF_PATH is PROBE_WORKER_LEAF's leaf under
    /sys/fs/cgroup. Reading scope: the gate's own lists and the files' presence. The number of memberships checked."""
    rule = "broker-sys lists, G-HE5C-7"
    lists = globals()
    for name, member in HE005C_LIST_MEMBERS:
        require(member in lists[name], "%s does not hold %s (%s)" % (name, member, rule))
    require(FOREIGN_ITEMS.get(BROKER_SYS_RAW) == {"syscall"}, "FOREIGN_ITEMS does not give %s exactly {syscall} (%s)"
            % (BROKER_SYS_RAW, rule))
    require(CRATE_ROOTS.get(BROKER_SYS_LIB) == "#![deny(unsafe_code)]", "CRATE_ROOTS does not give %s "
            "`#![deny(unsafe_code)]` (%s)" % (BROKER_SYS_LIB, rule))
    wanted = {BROKER_SYS_LIB, BROKER_SYS_RAW, BROKER_CONFIG, BROKER_SIGNED_CONFIG} | set(BROKER_LIFECYCLE_FILES)
    require(wanted <= set(BROKER_NO_PANIC), "BROKER_NO_PANIC lacks %s (%s)" % (sorted(wanted - set(BROKER_NO_PANIC)), rule))
    expected = {BROKER_PROC: [(PEER_DIR, PEER_DIR_CALL.pattern)], BROKER_SYS_RAW: [(FD_DIR_FORMAT, FD_DIR_FORMAT_CALL.pattern)],
                BROKER_LEAF: [(text, pattern.pattern) for text, pattern in (root_constant("LEAF_PATH", LEAF_PATH),)]}
    found = {rel: [(text, pattern.pattern) for text, pattern in entries] for rel, entries in STARTUP_EXCEPTIONS.items()
             if rel.startswith((BROKER_CRATE + "/", BROKER_SYS_CRATE + "/"))}
    require(found == expected, "STARTUP_EXCEPTIONS holds %s among broker and broker-sys files, not exactly the three "
            "per-file expressions %s (%s)" % (sorted(found), sorted(expected), rule))
    for rel in sorted(set(expected) | {BROKER_SYS_LIB}):
        require((base / rel).is_file(), "%s is missing (%s)" % (rel, rule))
    require(LEAF_PATH + "/cgroup.procs" == "/sys/fs/cgroup/" + PROBE_WORKER_LEAF,
            "LEAF_PATH %s is not PROBE_WORKER_LEAF's leaf under /sys/fs/cgroup (SM-R1-20) (%s)" % (LEAF_PATH, rule))
    return len(HE005C_LIST_MEMBERS) + 3 + len(expected)


def check_broker_sys_calls(base: Path) -> int:
    """HE-005C, the plan's G-HE5C-7 in G-D1-3's form (Q-RAW-R1-3, MON-RAW-R1-KEEP), each clause its own function: (a)
    broker_sys_syscall, (b) broker_sys_numbers, (c) broker_sys_positions, (d) broker_sys_elsewhere. Reading scope:
    code; (a) raw.rs with tests, (b) raw.rs with literals kept, (c) raw.rs non-test, (d) every other .rs file under
    crates/broker and crates/broker-sys, src and tests. The number of raw-call and sys call sites."""
    rule = "broker-sys calls, G-HE5C-7 (G-D1-3's form, Q-RAW-R1-3)"
    _, code_all, code, kept = he005c_raw(base, rule)
    broker_sys_syscall(code_all, code, rule)
    broker_sys_numbers(kept, code, rule)
    sites = broker_sys_positions(code, rule)
    broker_sys_elsewhere(base, rule)
    return sites


def broker_sys_syscall(code_all: str, code: str, rule: str) -> None:
    """(a): the word syscall is its extern declaration `fn syscall(` once, inside an extern block, and otherwise exactly
    one plain call (not after `::`, `.`, `as` or `use`) whose arguments are exactly `number, first, ..., sixth`, after
    the non-test code's one `let [first, second, third, fourth, fifth, sixth] = args;`; sys forwards through exactly one
    `Kernel.call(number, args)`."""
    rel = BROKER_SYS_RAW
    blocks = [(block.end() - 1, block_end(code_all, block.end() - 1)) for block in EXTERN_BLOCK.finditer(code_all)]
    declarations, calls = 0, []
    for word in SYSCALL_WORD.finditer(code_all):
        before, after = code_all[:word.start()], code_all[word.end():]
        if re.match(r"\s*\(", after) and re.search(r"\bfn\s+$", before):
            require(any(start < word.start() < end for start, end in blocks),
                    "%s defines fn syscall( outside its extern block (%s (a))" % (rel, rule))
            declarations += 1
            continue
        require(re.match(r"\s*\(", after) and not re.search(r"(?:::|\.|\bas|\buse)\s*$", before),
                "%s names syscall other than as its extern declaration and plain calls (%s (a))" % (rel, rule))
        calls.append(call_arguments(code_all, code_all.index("(", word.end())))
    require(declarations == 1, "%s does not declare fn syscall( exactly once (%s (a))" % (rel, rule))
    require(calls == [SYSCALL_FORWARD], "%s calls syscall other than exactly once as `syscall(%s)`, the trait's number "
            "and its six arguments (%s (a))" % (rel, ", ".join(SYSCALL_FORWARD), rule))
    require(len(CALL_SPLIT.findall(code)) == 1 and len(KERNEL_FORWARD.findall(code)) == 1,
            "%s does not split the six arguments once and forward sys through one `Kernel.call(number, args)` (%s (a))"
            % (rel, rule))


def broker_sys_numbers(kept: str, code: str, rule: str) -> None:
    """(b): one numbers module per target (NUMBERS_MODULE, literals kept), each holding exactly its BROKER_SYS_NUMBERS
    and BROKER_SYS_FLAGS as `pub const <name>: c_long = <value>;`, once each, besides its one `use std::ffi::c_long;`
    and nothing else; one `use numbers::*;`; and the compile_error! for any other architecture."""
    rel = BROKER_SYS_RAW
    found = {}
    for module in NUMBERS_MODULE.finditer(kept):
        arch = module.group(1)
        require(arch not in found, "%s holds two numbers modules for %s (%s (b))" % (rel, arch, rule))
        body = kept[module.end():block_end(kept, module.end() - 1) - 1]
        items = NUMBERS_ITEM.findall(body)
        numbers = {}
        for name, value in items:
            try:
                numbers[name] = int(value.replace("_", ""), 0)
            except ValueError:
                numbers[name] = None
        rest = re.sub(r"\buse\s+std::ffi::c_long\s*;", " ", NUMBERS_ITEM.sub(" ", body), count=1)
        require(len(items) == len(numbers) and numbers == {**BROKER_SYS_NUMBERS[arch], **BROKER_SYS_FLAGS[arch]}
                and not rest.strip(), "%s's %s numbers module is not exactly its pinned call numbers and open flags, "
                "once each (%s (b))" % (rel, arch, rule))
        found[arch] = numbers
    require(set(found) == set(BROKER_SYS_NUMBERS), "%s does not define the numbers in one module per target (%s (b))"
            % (rel, rule))
    require(len(NUMBERS_GLOB.findall(code)) == 1 and len(NUMBERS_FALLBACK.findall(code)) == 1,
            "%s does not hold one `use numbers::*;` and the compile_error! for other architectures (%s (b))" % (rel, rule))


def broker_sys_positions(code: str, rule: str) -> int:
    """(c): outside the numbers modules, every `raw.call(` and `sys(` call (fn sys's definition aside) passes one of the
    pinned SYS_ names as its first argument (not a number or any other expression), every SYS_ name is such a first
    argument, no SYS_ name is bound, and `.call(` occurs otherwise only as KERNEL_FORWARD. The number of call sites."""
    rel = BROKER_SYS_RAW
    names = set(BROKER_SYS_NUMBERS["x86_64"]) | set(BROKER_SYS_NUMBERS["aarch64"])
    outside = numbers_blanked(code)
    sites = 0
    for match in SYS_CALL_SITE.finditer(outside):
        if re.search(r"\bfn\s+$", outside[:match.start()]):
            continue
        arguments = call_arguments(outside, match.end() - 1)
        require(arguments and arguments[0] in names, "%s calls %s with %r first, not a pinned SYS_ name (%s (c))"
                % (rel, match.group(0).rstrip("( "), (arguments or [""])[0][:40], rule))
        sites += 1
    require(len(SYS_NAME.findall(outside)) == sites, "%s names a SYS_ constant other than in its numbers modules and as "
            "a raw.call or sys call's first argument (%s (c))" % (rel, rule))
    require(not re.search(r"\b(?:let|static|const)\s+(?:mut\s+)?SYS_", outside),
            "%s binds a SYS_ name outside its numbers modules (%s (c))" % (rel, rule))
    require(len(re.findall(r"\.\s*call\s*\(", outside)) == len(RAW_CALL.findall(outside)) + 1,
            "%s calls `.call(` other than as raw.call and sys's one Kernel.call (%s (c))" % (rel, rule))
    return sites


def broker_sys_elsewhere(base: Path, rule: str) -> None:
    """(d): no other .rs file under crates/broker or crates/broker-sys, src and tests, names syscall or a SYS_ name in
    its code."""
    for crate in (BROKER_CRATE, BROKER_SYS_CRATE):
        for path in sorted((base / crate).rglob("*.rs")):
            rel = path.relative_to(base).as_posix()
            if rel == BROKER_SYS_RAW:
                continue
            try:
                code = rust_code(path.read_text(encoding="utf-8"))
            except GateError as error:
                raise GateError("%s: %s (%s (d))" % (rel, error, rule)) from None
            require(not SYSCALL_WORD.search(code) and not SYS_NAME.search(code),
                    "%s names syscall or a SYS_ constant; only %s calls the foreign item (%s (d))"
                    % (rel, BROKER_SYS_RAW, rule))


# HE-005A PR review round 1, R1-3, carried to C (the plan's Q-HE5C-5 (a)): each role spec's program is its included
# static. In the observer's and the broker's seal.rs (non-test code; the fn read with literals kept), fn program is
# exactly ROLE_PROGRAM_TEXT, its two statics are named only at their definitions and in its arms (and in no other source
# of the crate), the one RoleSpec literal (a return type aside) has its program field exactly the site's call, and the
# argument-free `.program()` occurs once in the crate's sources.
ROLE_PROGRAM_TEXT = ("pub fn program ( self ) - > & 'static [ u8 ] { match self { Arch : : X86_64 = > PROGRAM_X86_64 . "
                     "as_slice ( ) , Arch : : Aarch64 = > PROGRAM_AARCH64 . as_slice ( ) , } }")
ROLE_PROGRAM_SITES = ((BROKER_SEAL_RS, BROKER_CRATE, "arch.program()"),
                      (OBSERVER_SEAL_RS, OBSERVER_CRATE, "RUNNING_ARCH.program()"))
ROLE_PROGRAM_STATICS = ("PROGRAM_X86_64", "PROGRAM_AARCH64")


def check_role_programs(base: Path) -> int:
    """HE-005C, R1-3's pin (ROLE_PROGRAM_SITES). Reading scope: each crate's src, code, non-test; fn program with literals
    kept, the rest with literal contents emptied. The number of sites."""
    rule = "role programs, R1-3"
    for seal, crate, value in ROLE_PROGRAM_SITES:
        codes = he005c_codes(base, (crate,), rule)
        require(seal in codes, "%s is missing (%s)" % (seal, rule))
        try:
            kept = blank_test_blocks(PATH_SPACE.sub("::", rust_code((base / seal).read_text(encoding="utf-8"),
                                                                    literals=True)))
        except GateError as error:
            raise GateError("%s: %s (%s)" % (seal, error, rule)) from None
        require(he005c_fn_text(kept, seal, "program", rule) == ROLE_PROGRAM_TEXT,
                "%s's fn program is not exactly `pub fn program(self) -> &'static [u8] { match self { Arch::X86_64 => "
                "PROGRAM_X86_64.as_slice(), Arch::Aarch64 => PROGRAM_AARCH64.as_slice(), } }` (%s)" % (seal, rule))
        for name in ROLE_PROGRAM_STATICS:
            for rel, code in sorted(codes.items()):
                require(len(re.findall(r"\b%s\b" % name, code)) == (2 if rel == seal else 0),
                        "%s names %s other than %s's definition and program arm (%s)" % (rel, name, seal, rule))
        specs = [match for match in ROLE_SEAL_SPEC_LITERAL.finditer(codes[seal])
                 if not re.search(r"->\s*(?:[A-Za-z_]\w*::)*$", codes[seal][:match.start()])]
        require(len(specs) == 1, "%s does not hold exactly one RoleSpec literal (a return type aside) (%s)" % (seal, rule))
        literal = codes[seal][specs[0].end() - 1:block_end(codes[seal], specs[0].end() - 1)]
        fields = re.findall(r"\bprogram\s*:\s*([^,}]+)", literal)
        require(len(fields) == 1 and re.sub(r"\s+", "", fields[0]) == value,
                "%s's RoleSpec program is not exactly `%s` (%s)" % (seal, value, rule))
        require(sum(len(re.findall(r"\.\s*program\s*\(\s*\)", code)) for code in codes.values()) == 1,
                "%s's sources call .program() other than once, in the RoleSpec (%s)" % (crate, rule))
    return len(ROLE_PROGRAM_SITES)


# Delta C3's G-HE5C-9 (C3-1), the text half: each marker fn (G-D1-14's form) is `#[inline(never)]` and defined once in its
# file, named in no use declaration but MARKER_USES, and otherwise called exactly once, from its arm's file (past step 2:
# the span's entry, the child path and W5's measure; past step 7: W4's thaw and NP-9's bracket); the WORKER statics are
# exactly WORKER_STATIC_LINES and named only there and in ChildPlan::new's argument, exactly WORKER_ARM, in the one
# spawn file (after step 2). The binary half: check_broker_markers and check_broker_worker, per built planeon-broker.
HE005C_MARKERS = ((BROKER_SYS_RAW, "clone_span", BROKER_SYS_RAW), (BROKER_SYS_RAW, "child_path", BROKER_SYS_RAW),
                  (BROKER_SYS_RAW, "measure_verity", BROKER_SPAWN), (BROKER_RUN, "w4_thaw", BROKER_RUN),
                  (BROKER_NP9, "bracket", BROKER_RUN))
MARKER_USES = {(BROKER_SYS_LIB, "measure_verity"): "useraw::measure_verity;"}
WORKER_STATIC_LINES = {
    "WORKER_X86_64": 'static WORKER_X86_64: &[u8; 1496] = include_bytes!("../../../../contracts/seccomp-v3/WORKER.x86_64.bpf");',
    "WORKER_AARCH64": 'static WORKER_AARCH64: &[u8; 1376] = include_bytes!("../../../../contracts/seccomp-v3/WORKER.aarch64.bpf");'}
WORKER_ARM = "match RUNNING_ARCH { Arch::X86_64 => WORKER_X86_64.as_slice(), Arch::Aarch64 => WORKER_AARCH64.as_slice(), }"
BROKER_MARKER_SYMBOLS = (("broker_sys", "raw", "clone_span"), ("broker_sys", "raw", "child_path"),
                         ("broker_sys", "raw", "measure_verity"), ("planeon_broker", "lifecycle", "run", "w4_thaw"),
                         ("planeon_broker", "lifecycle", "np9", "bracket"))
BROKER_CONFIG_MODULES = (("planeon_broker", "signed_config"), ("planeon_broker", "config"))


def check_he005c_markers(base: Path) -> int:
    """HE-005C, delta C3's G-HE5C-9 text half, each clause its own function: (a) markers_a_defined, (b) markers_b_once,
    (c) markers_c_worker. Reading scope: crates/broker's and crates/broker-sys's src, code, non-test, literal contents
    emptied; (c)'s static lines in spawn.rs's raw text. The number of markers."""
    rule = "broker markers, G-HE5C-9"
    codes = he005c_codes(base, (BROKER_CRATE, BROKER_SYS_CRATE), rule)
    markers_a_defined(codes, rule)
    markers_b_once(codes, rule)
    markers_c_worker(base, codes, rule)
    return len(HE005C_MARKERS)


def markers_a_defined(codes: dict[str, str], rule: str) -> None:
    """G-HE5C-9 (a): each marker is defined once in its file, `#[inline(never)]` among its attributes."""
    for rel, name, _ in HE005C_MARKERS:
        require(rel in codes, "%s is missing (%s (a))" % (rel, rule))
        text = he005c_fn_text(codes[rel], rel, name, rule)
        head = re.match(r"(.*?)\bfn %s\b" % name, text)
        require(head and "# [ inline ( never ) ]" in head.group(1), "%s's fn %s is not #[inline(never)] (%s (a))"
                % (rel, name, rule))


def markers_b_once(codes: dict[str, str], rule: str) -> None:
    """G-HE5C-9 (b): a use declaration names a marker only as MARKER_USES; outside use declarations each marker's name
    occurs exactly twice among the sources, its fn and one call in its caller's file."""
    for rel, code in sorted(codes.items()):
        for use in USE_DECLARATION.finditer(code):
            for _, name, _ in HE005C_MARKERS:
                if re.search(r"\b%s\b" % name, use.group(0)):
                    require(MARKER_USES.get((rel, name)) == re.sub(r"\s+", "", use.group(0)),
                            "%s's use declaration names the marker %s other than as `pub use raw::measure_verity;` in %s "
                            "(%s (b))" % (rel, name, BROKER_SYS_LIB, rule))
    plain = {rel: USE_DECLARATION.sub(" ", code) for rel, code in codes.items()}
    for home, name, caller in HE005C_MARKERS:
        total = sum(len(re.findall(r"\b%s\b" % name, code)) for code in plain.values())
        calls = [match for match in re.finditer(r"\b%s\s*\(" % name, plain.get(caller, ""))
                 if not re.search(r"\bfn\s+$", plain[caller][:match.start()])]
        require(total == 2 and len(calls) == 1 and re.search(r"\bfn\s+%s\b" % name, plain[home]),
                "the marker %s is named other than as its fn in %s and one call in %s (%s (b))" % (name, home, caller, rule))


def markers_c_worker(base: Path, codes: dict[str, str], rule: str) -> None:
    """G-HE5C-9 (c): spawn.rs's raw text holds each of WORKER_STATIC_LINES once; each WORKER static is named twice in its
    code, at its definition and in the second argument of the one `ChildPlan::new(`, which is exactly WORKER_ARM; no
    other source names either."""
    require((base / BROKER_SPAWN).is_file(), "%s is missing (%s (c))" % (BROKER_SPAWN, rule))
    lines = [line.strip() for line in (base / BROKER_SPAWN).read_text(encoding="utf-8").splitlines()]
    for name, line in WORKER_STATIC_LINES.items():
        require(lines.count(line) == 1, "%s does not hold exactly `%s` once (%s (c))" % (BROKER_SPAWN, line, rule))
        for rel, code in sorted(codes.items()):
            require(len(re.findall(r"\b%s\b" % name, code)) == (2 if rel == BROKER_SPAWN else 0),
                    "%s names %s other than its definition and ChildPlan::new's argument (%s (c))" % (rel, name, rule))
    spawn = codes.get(BROKER_SPAWN, "")
    news = list(re.finditer(r"\bChildPlan::new\s*\(", spawn))
    require(len(news) == 1, "%s does not call ChildPlan::new exactly once (%s (c))" % (BROKER_SPAWN, rule))
    arguments = call_arguments(spawn, news[0].end() - 1)
    require(len(arguments) == 4 and BROKER_SERVE_TOKEN.findall(arguments[1]) == BROKER_SERVE_TOKEN.findall(WORKER_ARM),
            "%s's ChildPlan::new does not take exactly `%s` as its program (%s (c))" % (BROKER_SPAWN, WORKER_ARM, rule))


def marker_path(name: str) -> tuple[str, ...]:
    """item_path's reading of a symbol, and for a v0 generic instance (`_RI<path><arguments>E`) its generic function's
    own path (v0_path over the name without the `I`; the arguments are not read, and a misread backref gives a path
    that matches no marker)."""
    path = item_path(name)
    if path or not name.startswith("_RI"):
        return path
    return v0_path("_R" + name[3:])


def check_broker_markers(names: set[str]) -> list[str]:
    """HE-005C, delta C3's G-HE5C-9 (C3-1), the binary half in G-D1-14's form: planeon-broker's .symtab holds, each by
    its whole item path (marker_path), a symbol of every BROKER_MARKER_SYMBOLS function, so the arms past each stand-in
    are linked as built; a ring_core_0_17_14_ symbol (CRATE_SYMBOLS' ring pattern); and a symbol whose own path lies in
    the broker's signed_config or config module, so the configuration path is linked. A closure inside a marker, or a
    name that only mentions it, does not count. The symbols found, one per item."""
    found = []
    for wanted in BROKER_MARKER_SYMBOLS:
        matches = sorted(name for name in names if marker_path(name) == wanted)
        require(matches, "planeon-broker's symbol table holds no %s symbol: that arm is not linked as built (broker "
                "markers, G-HE5C-9)" % "::".join(wanted))
        found.append(matches[0])
    ring = sorted(name for name in names if dict(CRATE_SYMBOLS)["ring"].search(name))
    require(ring, "planeon-broker's symbol table holds no ring_core_0_17_14_ symbol: the configuration's verification is "
            "not linked (broker markers, G-HE5C-9)")
    config = sorted(name for name in names if len(marker_path(name)) > 2 and marker_path(name)[:2] in BROKER_CONFIG_MODULES)
    require(config, "planeon-broker's symbol table holds no symbol in planeon_broker::signed_config or ::config: the "
            "configuration path is not linked (broker markers, G-HE5C-9)")
    return found + [ring[0], config[0]]


def check_broker_worker(raw: bytes, program: bytes) -> int:
    """HE-005C, delta C3's G-HE5C-9 and the plan's G-HE5C-8: planeon-broker (`raw`) holds its architecture's WORKER
    program bytes exactly once. The program's size."""
    require(program, "an empty WORKER program (program-bytes check, G-HE5C-9)")
    count = raw.count(program)
    require(count == 1, "planeon-broker holds its WORKER program %d times, not exactly once (program-bytes check, "
            "G-HE5C-9)" % count)
    return len(program)


# Delta C3's G-HE5C-10 (C3-2): the stand-ins. Over seams.rs (non-test, literals kept): the two traits exactly (one method,
# an exact signature, no default body, no other item), the success payloads and answers exactly (concrete, non-zero-sized,
# inhabited, exact fields), the stand-ins and their impls exactly (each body `core::hint::black_box(<the Unavailable
# value's full path>)`); over every crates/broker src source, main.rs included (non-test): the stand-ins' impls are the
# only impls naming either trait or either stand-in, no `as` rename, glob or type alias of a trait, a stand-in, Outcome
# or its variants, no `dyn` of either trait; and w6.rs pins `const W6_BOUND_MS: u64 = 10_000;` by text.
SEAM_TEXTS = (
    ("i", r"\btrait\s+GateQualifier\b", "pub trait GateQualifier { fn qualify ( & mut self ) - > GateAnswer ; }"),
    ("i", r"\btrait\s+Binder\b",
     "pub trait Binder { fn bind ( & mut self , gate : & GateTicket , pid : i32 , start_ticks : u64 ) - > BindAnswer ; }"),
    ("ii", r"\bstruct\s+GateTicket\b",
     "# [ derive ( Clone , Copy , Debug , PartialEq , Eq ) ] pub struct GateTicket { pub generation : u64 , }"),
    ("ii", r"\benum\s+GateAnswer\b",
     "# [ derive ( Clone , Copy , Debug , PartialEq , Eq ) ] pub enum GateAnswer { Qualified ( GateTicket ) , Unavailable , }"),
    ("ii", r"\bstruct\s+BindTicket\b",
     "# [ derive ( Clone , Copy , Debug , PartialEq , Eq ) ] pub struct BindTicket { pub pid : i32 , pub start_ticks : u64 , }"),
    ("ii", r"\benum\s+BindAnswer\b",
     "# [ derive ( Clone , Copy , Debug , PartialEq , Eq ) ] pub enum BindAnswer { Bound ( BindTicket ) , Unavailable , }"),
    ("iii", r"\bstruct\s+QualifierStandIn\b", "pub struct QualifierStandIn ;"),
    ("iii", r"\bstruct\s+BinderStandIn\b", "pub struct BinderStandIn ;"),
    ("iii", r"\bimpl\s+GateQualifier\s+for\b",
     "impl GateQualifier for QualifierStandIn { fn qualify ( & mut self ) - > GateAnswer { core : : hint : : black_box ( "
     "crate : : lifecycle : : seams : : GateAnswer : : Unavailable ) } }"),
    ("iii", r"\bimpl\s+Binder\s+for\b",
     "impl Binder for BinderStandIn { fn bind ( & mut self , _gate : & GateTicket , _pid : i32 , _start_ticks : u64 ) - > "
     "BindAnswer { core : : hint : : black_box ( crate : : lifecycle : : seams : : BindAnswer : : Unavailable ) } }"),
)
SEAM_TRAITS = ("GateQualifier", "Binder")
SEAM_IMPL_HEADERS = ("impl GateQualifier for QualifierStandIn", "impl Binder for BinderStandIn")
SEAM_IMPL_WORDS = re.compile(r"\b(?:GateQualifier|Binder|QualifierStandIn|BinderStandIn)\b")
SEAM_DYN = re.compile(r"\bdyn\s+(?:GateQualifier|Binder)\b")
W6_BOUND_LINE = "const W6_BOUND_MS: u64 = 10_000;"
TYPE_ALIAS = re.compile(r"\btype\s+[A-Za-z_]\w*\s*(?:<[^=;]*>)?\s*=\s*([^;]*);")


def check_he005c_seams(base: Path) -> int:
    """HE-005C, delta C3's G-HE5C-10, each clause its own function: (i) seams_i_traits, (ii) seams_ii_payloads, (iii)
    seams_iii_standins, (iv) seams_iv_impls, (v) seams_v_aliases, (vi) seams_vi_dyn, (vii) seams_vii_bound. Reading
    scope: code, non-test; (i)-(iii) seams.rs with literals kept; (iv)-(vi) every crates/broker src source with literal
    contents emptied; (vii) w6.rs's raw text and code. The number of clauses."""
    rule = "seam stand-ins, G-HE5C-10"
    codes = he005c_codes(base, (BROKER_CRATE,), rule)
    require(BROKER_SEAMS in codes and BROKER_OUTCOME in codes and BROKER_W6 in codes,
            "%s, %s or %s is missing (%s)" % (BROKER_SEAMS, BROKER_OUTCOME, BROKER_W6, rule))
    kept = he005c_codes(base, (BROKER_CRATE,), rule, literals=True)[BROKER_SEAMS]
    seams_i_traits(kept, codes, rule)
    seams_ii_payloads(kept, rule)
    seams_iii_standins(kept, rule)
    seams_iv_impls(codes, rule)
    seams_v_aliases(codes, rule)
    seams_vi_dyn(codes, rule)
    seams_vii_bound(base, codes, rule)
    return 7


def seam_texts(kept: str, clause: str, rule: str) -> None:
    """The SEAM_TEXTS items of `clause`, each read from seams.rs as he005c_item_text reads it, equal their pins."""
    for which, pattern, text in SEAM_TEXTS:
        if which == clause:
            found = he005c_item_text(kept, BROKER_SEAMS, re.compile(pattern), rule, pattern.replace("\\b", "").replace(
                "\\s+", " "))
            require(found == text, "%s's %s is not exactly its pinned text `%s` (%s (%s))"
                    % (BROKER_SEAMS, pattern.replace("\\b", "").replace("\\s+", " "), text, rule, clause))


def seams_i_traits(kept: str, codes: dict[str, str], rule: str) -> None:
    """G-HE5C-10 (i): the two traits exactly, each defined once among the broker's sources."""
    seam_texts(kept, "i", rule)
    for name in SEAM_TRAITS:
        require(sum(len(re.findall(r"\btrait\s+%s\b" % name, code)) for code in codes.values()) == 1,
                "the broker defines trait %s other than once (%s (i))" % (name, rule))


def seams_ii_payloads(kept: str, rule: str) -> None:
    """G-HE5C-10 (ii): GateTicket, GateAnswer, BindTicket and BindAnswer exactly."""
    seam_texts(kept, "ii", rule)


def seams_iii_standins(kept: str, rule: str) -> None:
    """G-HE5C-10 (iii): the two stand-ins and their two impls exactly."""
    seam_texts(kept, "iii", rule)


def seams_iv_impls(codes: dict[str, str], rule: str) -> None:
    """G-HE5C-10 (iv): every impl header naming a trait or a stand-in is one of SEAM_IMPL_HEADERS, each once."""
    seen = []
    for rel, code in sorted(codes.items()):
        for _, header in impl_headers(rel, code):
            # PR review round 2, R2-1: no impl header names a seam ticket (their derives are attributes).
            require(not re.search(r"\b(?:%s)\b" % "|".join(SEAM_TICKETS), header), "%s has the impl header `%s`, "
                    "which names a seam ticket (%s (iv))" % (rel, header, rule))
            if SEAM_IMPL_WORDS.search(header):
                require(header in SEAM_IMPL_HEADERS, "%s has the impl header `%s`; only the stand-ins implement the two "
                        "traits, by exactly `%s` (%s (iv))" % (rel, header, "` and `".join(SEAM_IMPL_HEADERS), rule))
                seen.append(header)
    require(sorted(seen) == sorted(SEAM_IMPL_HEADERS), "the broker holds the stand-ins' impls %s, not exactly once each "
            "(%s (iv))" % (sorted(seen), rule))


def outcome_variants(code: str) -> tuple[str, ...]:
    """The variant names of outcome.rs's one `enum Outcome` (none if it is not there once)."""
    found = list(re.finditer(r"\benum\s+Outcome\s*\{", code))
    if len(found) != 1:
        return ()
    body = code[found[0].end():block_end(code, found[0].end() - 1) - 1]
    while re.search(r"\([^()]*\)|\{[^{}]*\}", body):
        body = re.sub(r"\([^()]*\)|\{[^{}]*\}", " ", body)
    return tuple(re.findall(r"(?:^|,)\s*([A-Za-z_]\w*)", body))


def seams_v_aliases(codes: dict[str, str], rule: str) -> None:
    """G-HE5C-10 (v): no use declaration renames (`as`) or globs (`*`) a trait, a stand-in, Outcome or one of its
    variants, or globs the seams or outcome module; no type alias names one."""
    names = (SEAM_TRAITS + ("QualifierStandIn", "BinderStandIn", "Outcome") + outcome_variants(codes[BROKER_OUTCOME])
             + SEAM_TICKETS)  # PR review round 2, R2-1
    words = re.compile(r"\b(?:%s)\b" % "|".join(names))
    for rel, code in sorted(codes.items()):
        for use in USE_DECLARATION.finditer(code):
            text = use.group(0)
            require(not ((words.search(text) or re.search(r"\b(?:seams|outcome)\b", text))
                         and (re.search(r"\bas\b", text) or "*" in text)),
                    "%s's `%s` renames or globs a seam trait, a stand-in or the outcome (%s (v))"
                    % (rel, " ".join(text.split()), rule))
        for alias in TYPE_ALIAS.finditer(code):
            require(not words.search(alias.group(1)), "%s aliases %s with a type item (%s (v))"
                    % (rel, " ".join(alias.group(1).split()), rule))


def seams_vi_dyn(codes: dict[str, str], rule: str) -> None:
    """G-HE5C-10 (vi): no `dyn` of either trait."""
    for rel, code in sorted(codes.items()):
        require(not SEAM_DYN.search(code), "%s names dyn of a seam trait; the run is statically dispatched (%s (vi))"
                % (rel, rule))


def seams_vii_bound(base: Path, codes: dict[str, str], rule: str) -> None:
    """G-HE5C-10 (vii): w6.rs's raw text holds W6_BOUND_LINE once, and its code binds W6_BOUND_MS once, as that const."""
    lines = [line.strip() for line in (base / BROKER_W6).read_text(encoding="utf-8").splitlines()]
    require(lines.count(W6_BOUND_LINE) == 1 and len(re.findall(r"\b(?:const|static|let)\s+(?:mut\s+)?W6_BOUND_MS\b",
                                                               codes[BROKER_W6])) == 1
            and all(not re.search(r"\b(?:const|static|let)\s+(?:mut\s+)?W6_BOUND_MS\b", code)
                    for rel, code in codes.items() if rel != BROKER_W6),
            "%s does not pin exactly `%s` once (%s (vii))" % (BROKER_W6, W6_BOUND_LINE, rule))


# Delta C3's G-HE5C-12 (C3-4): the key through black_box. (a) signed_config.rs's load is exactly LOAD_TEXT, its key line
# exactly KEY_LINE, COMPILED_KEY named only there and in load, and black_box only in load and the two stand-ins
# (BLACK_BOX_SITES); (b) Q-HE5C-2 (a)'s parity: the file's non-test code with literals kept equals the observer's token for
# token, PRODUCTION_DIR's value aside (the broker's is BROKER_PRODUCTION_DIR).
LOAD_TEXT = ("pub fn load ( ) - > Result < Vec < u8 > , LoadError > { load_from ( PRODUCTION_DIR , core : : hint : : "
             "black_box ( COMPILED_KEY ) ) }")
KEY_LINE = 'pub const COMPILED_KEY: &[u8] = include_bytes!("../config-signer.pub");'
BLACK_BOX_SITES = {BROKER_SIGNED_CONFIG: 1, BROKER_SEAMS: 2}
BROKER_PRODUCTION_DIR = "/etc/planeon/capacity-broker"
PRODUCTION_DIR_VALUE = re.compile(r'(\bconst\s+PRODUCTION_DIR\s*:\s*&\s*str\s*=\s*)"((?:[^"\\]|\\.)*)"')


def check_broker_load(base: Path) -> int:
    """HE-005C, delta C3's G-HE5C-12, each clause its own function: (a) load_a_exact, (b) load_b_parity. Reading scope:
    code, non-test; (a) signed_config.rs's load with literals kept, its key line in raw text, the names over every
    crates/broker src source with literal contents emptied; (b) both signed_config.rs files with literals kept. The
    number of tokens compared."""
    rule = "broker key through black_box, G-HE5C-12"
    load_a_exact(base, rule)
    return load_b_parity(base, rule)


def load_a_exact(base: Path, rule: str) -> None:
    """G-HE5C-12 (a): load exactly, the key line exactly, COMPILED_KEY twice in signed_config.rs and nowhere else, and
    black_box exactly at BLACK_BOX_SITES."""
    rel = BROKER_SIGNED_CONFIG
    codes = he005c_codes(base, (BROKER_CRATE,), rule)
    require(rel in codes, "%s is missing (%s (a))" % (rel, rule))
    kept = he005c_codes(base, (BROKER_CRATE,), rule, literals=True)[rel]
    require(he005c_fn_text(kept, rel, "load", rule) == LOAD_TEXT, "%s's load is not exactly `pub fn load() -> "
            "Result<Vec<u8>, LoadError> { load_from(PRODUCTION_DIR, core::hint::black_box(COMPILED_KEY)) }` (%s (a))"
            % (rel, rule))
    lines = [line.strip() for line in (base / rel).read_text(encoding="utf-8").splitlines()]
    require(lines.count(KEY_LINE) == 1, "%s does not hold exactly `%s` once (%s (a))" % (rel, KEY_LINE, rule))
    for other, code in sorted(codes.items()):
        require(len(re.findall(r"\bCOMPILED_KEY\b", code)) == (2 if other == rel else 0),
                "%s names COMPILED_KEY other than its definition and load's black_box (a renamed key or an alias) "
                "(%s (a))" % (other, rule))
        require(len(re.findall(r"\bblack_box\b", code)) == BLACK_BOX_SITES.get(other, 0),
                "%s names black_box other than load's one and the two stand-ins' (%s (a))" % (other, rule))


def load_b_parity(base: Path, rule: str) -> int:
    """G-HE5C-12 (b), Q-HE5C-2 (a): the broker's signed_config.rs and the observer's, read without comments, with
    literals kept and strict test blocks blanked, are LINK_TOKEN-equal once each PRODUCTION_DIR's one value is emptied,
    and the broker's value is BROKER_PRODUCTION_DIR. The number of tokens."""
    tokens = []
    for rel in (BROKER_SIGNED_CONFIG, OBSERVER_SIGNED_CONFIG):
        require((base / rel).is_file(), "%s is missing (%s (b))" % (rel, rule))
        try:
            kept = blank_test_blocks(PATH_SPACE.sub("::", rust_code((base / rel).read_text(encoding="utf-8"),
                                                                    literals=True)))
        except GateError as error:
            raise GateError("%s: %s (%s (b))" % (rel, error, rule)) from None
        values = PRODUCTION_DIR_VALUE.findall(kept)
        require(len(values) == 1, "%s does not define PRODUCTION_DIR once (%s (b))" % (rel, rule))
        if rel == BROKER_SIGNED_CONFIG:
            require(values[0][1] == BROKER_PRODUCTION_DIR, "%s's PRODUCTION_DIR is not %s (%s (b))"
                    % (rel, BROKER_PRODUCTION_DIR, rule))
        tokens.append(LINK_TOKEN.findall(PRODUCTION_DIR_VALUE.sub(r'\1""', kept)))
    require(tokens[0] == tokens[1], "%s differs from %s beyond PRODUCTION_DIR's value (%s (b))"
            % (BROKER_SIGNED_CONFIG, OBSERVER_SIGNED_CONFIG, rule))
    return len(tokens[0])


# HE-005B (DESIGN-HE005 revision 5 section 4, HE-005B; the HE-005B plan's gate rules; MON-HE005B-PLAN): G-HE5B-1, -2 and -5
# over crates/broker's non-test sources, each clause its own function, so the mutation proof can name it.

def he005b_codes(base: Path, rule: str) -> dict[str, str]:
    """crates/broker's non-test sources (src/), read without comments, literal contents emptied and the whitespace around
    `::` removed; each clause sets the strict test blocks aside where it reads."""
    codes = {}
    for rel, raw in observer_sources(base, (BROKER_CRATE,)):
        try:
            codes[rel] = PATH_SPACE.sub("::", rust_code(raw))
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
    return codes


def he005b_definitions(codes: dict[str, str]) -> list[tuple[str, str]]:
    """(name, file) of every struct, enum, union, trait and type item the four modules' files define at any depth outside
    strict test blocks (D2_TYPE_ITEM, module_isolation's type set)."""
    return [(item.group(1), rel) for rel in HE005B_FILES if rel in codes
            for item in D2_TYPE_ITEM.finditer(blank_test_blocks(codes[rel]))]


def isolation_a_names(codes: dict[str, str], rule: str) -> None:
    """G-HE5B-1 (a), module_isolation's (a): the four modules' files are present, and outside them the module names occur
    only in lib.rs, each exactly as its line-anchored `pub mod <name>;`, so main.rs (serve included, and its library-root
    paths), seal.rs, status.rs and linux_listen.rs name none of them."""
    for rel in HE005B_FILES:
        require(rel in codes, "%s is missing (%s (a))" % (rel, rule))
    words = re.compile(r"\b(?:%s)\b" % "|".join(HE005B_MODULES))
    for rel, code in sorted(codes.items()):
        if rel in HE005B_FILES:
            continue
        rest = code
        if rel == BROKER_LIB:
            for name in HE005B_MODULES:
                declaration = re.compile(r"(?m)^[ \t]*pub\s+mod\s+%s\s*;" % name)
                require(len(declaration.findall(rest)) == 1, "%s does not declare `pub mod %s;` exactly once, on its own "
                        "line (%s (a))" % (rel, name, rule))
                rest = declaration.sub(" ", rest)
        found = words.search(rest)
        require(not found, "%s names the HE-005B module %s other than in lib.rs's one `pub mod` line (%s (a))"
                % (rel, found.group(0) if found else "", rule))


def isolation_b_types(codes: dict[str, str], rule: str) -> None:
    """G-HE5B-1 (b), module_isolation's (b): each name of the four modules' type set is defined once among them, and none
    occurs in another broker source, whatever it is there. HE-005C, MON-SEAM-E3: each source is read with only its own
    file's path-qualified seam forms blanked (seam_qualified_blanked)."""
    defined: dict[str, str] = {}
    for name, rel in he005b_definitions(codes):
        require(name not in defined, "%s defines %s, which %s defines too (%s (b))" % (rel, name, defined.get(name), rule))
        defined[name] = rel
    if not defined:
        return
    words = re.compile(r"\b(?:%s)\b" % "|".join(re.escape(name) for name in sorted(defined)))
    for rel, code in sorted(codes.items()):
        if rel in HE005B_FILES:
            continue
        code = seam_qualified_blanked(rel, code)
        hit = words.search(code)
        require(not hit, "%s names %s, a type the HE-005B module %s defines (%s (b))"
                % (rel, hit.group(0) if hit else "", defined.get(hit.group(0)) if hit else "", rule))


def isolation_c_impls(codes: dict[str, str], rule: str) -> None:
    """G-HE5B-1 (c), module_isolation's (c): every impl header in the four modules' files is exactly `impl <a name of
    their type set> {` (no trait, no `for`, no generic parameter)."""
    defined = {name for name, _ in he005b_definitions(codes)}
    for rel in HE005B_FILES:
        if rel not in codes:
            continue
        for _, header in impl_headers(rel, codes[rel]):
            form = re.fullmatch(r"impl ([A-Za-z_]\w*)", header)
            require(form is not None and form.group(1) in defined, "%s has the impl header `%s`; every impl in an HE-005B "
                    "module is exactly `impl <a type it defines> {` (%s (c))" % (rel, header, rule))


def isolation_d_uses(codes: dict[str, str], rule: str) -> None:
    """G-HE5B-1 (d), no alias, re-export or glob: the four modules' files hold no `pub use`, and no use path of theirs,
    read with the file's own aliases of crate paths followed (resolved_uses rooted at `crate`), that runs through one of
    the four modules or names one of their types renames it with `as` or ends in a glob."""
    defined = {name for name, _ in he005b_definitions(codes)}
    for rel in HE005B_FILES:
        if rel not in codes:
            continue
        code = blank_test_blocks(codes[rel])
        require(not PUB_USE.search(code), "%s re-exports with pub use (%s (d))" % (rel, rule))
        uses = []
        for declaration in USE_DECLARATION.finditer(code):
            try:
                uses.extend(use_paths(declaration.group(1)))
            except GateError:
                raise GateError("%s holds a use declaration the isolation rule cannot read (%s (d))" % (rel, rule)) from None
        for path, rename in resolved_uses(uses, root="crate"):
            if not set(path) & (set(HE005B_MODULES) | defined):
                continue
            require(rename is None, "%s renames %s with `as` (%s (d))" % (rel, "::".join(path), rule))
            require(path[-1] != "*", "%s imports a glob through %s (%s (d))" % (rel, "::".join(path), rule))


def check_broker_isolation(base: Path) -> int:
    """HE-005B G-HE5B-1 (MON-HE005B-PLAN; G-D2-5's and G-I01B-1's construction, module_isolation's, over crates/broker):
    the four pure logic modules (HE005B_MODULES) are named only by each other and by lib.rs's four `pub mod` lines, with
    no alias, re-export or glob, so nothing in main.rs, serve, seal.rs, status.rs or linux_listen.rs reaches them and
    planeon-broker's behaviour stays HE-005A's: (a) the names, (b) the type set, (c) the impl headers, (d) the uses. The
    number of type names."""
    rule = "HE-005B isolation, G-HE5B-1"
    codes = he005b_codes(base, rule)
    isolation_a_names(codes, rule)
    isolation_b_types(codes, rule)
    isolation_c_impls(codes, rule)
    isolation_d_uses(codes, rule)
    return len({name for name, _ in he005b_definitions(codes)})


def pure_a_names(codes: dict[str, str], rule: str) -> None:
    """G-HE5B-2 (a): outside strict test blocks, the four modules' files name none of HE005B_REFUSED_NAMES (std::fs,
    std::net, std::os, std::io, std::process, std::thread, gate_sys, role_seal, extern, unsafe): no I/O, no system call,
    no foreign item. The linked-source tripwire, the foreign-item check and the unsafe tripwire stand beside it."""
    for rel in HE005B_FILES:
        require(rel in codes, "%s is missing (%s (a))" % (rel, rule))
        code = blank_test_blocks(codes[rel])
        for pattern, name in HE005B_REFUSED_NAMES:
            require(not pattern.search(code), "%s names %s (%s (a))" % (rel, name, rule))


def ordered_once(body: str, steps: tuple, what: str, rule: str) -> None:
    """Each of `steps` ((pattern, name)) occurs exactly once in `body`, and in that order (G5's form)."""
    positions = []
    for pattern, name in steps:
        found = list(pattern.finditer(body))
        require(len(found) == 1, "%s names %s other than exactly once (%s (b))" % (what, name, rule))
        positions.append(found[0].start())
    require(positions == sorted(positions), "%s does not name %s in this order (%s (b))"
            % (what, ", ".join(name for _, name in steps), rule))


def pure_b_decode_order(codes: dict[str, str], rule: str) -> None:
    """G-HE5B-2 (b), condition 1's decode-order clause (check_broker_serve's order form): i02.rs's fn decode_datagram
    names each of HE005B_DECODE_STEPS exactly once, in decode_frame's order (the size limit, UTF-8, the strict parse and
    its three refusal mappings, the canonical re-encoding, the byte comparison, depth, no float, no control character,
    the schema); i02.rs defines each of HE005B_LIMITS exactly once (65,536, 16,384, 16); fn decode runs decode_datagram
    under MAX_DATAGRAM_BYTES, then the kind limit; and fn check_control_size compares the canonical length with
    MAX_CONTROL_BYTES and refuses F02."""
    require(BROKER_I02 in codes, "%s is missing (%s (b))" % (BROKER_I02, rule))
    code = blank_test_blocks(codes[BROKER_I02])
    for function, steps in ((HE005B_DECODE_FUNCTION, HE005B_DECODE_STEPS),) + HE005B_KIND_LIMIT:
        span = function_span(code, function)
        require(span is not None, "%s does not hold exactly one fn %s (%s (b))" % (BROKER_I02, function, rule))
        ordered_once(code[span[0]:span[1]], steps, "%s's fn %s" % (BROKER_I02, function), rule)
    for pattern, name in HE005B_LIMITS:
        require(len(pattern.findall(code)) == 1, "%s does not define %s exactly once (%s (b))" % (BROKER_I02, name, rule))


def pure_c_presence(base: Path, rule: str) -> None:
    """G-HE5B-2 (c), condition 1's presence clause: tests/i02_differential.rs exists, calls decode_frame and
    decode_datagram (read without comments, literal contents emptied), and names each of HE005B_FORMS as a string
    literal (read without comments, literals kept)."""
    rel = HE005B_DIFFERENTIAL
    require((base / rel).is_file(), "%s is missing (%s (c))" % (rel, rule))
    raw = (base / rel).read_text(encoding="utf-8")
    try:
        code, kept = PATH_SPACE.sub("::", rust_code(raw)), rust_code(raw, literals=True)
    except GateError as error:
        raise GateError("%s: %s (%s (c))" % (rel, error, rule)) from None
    for pattern in HE005B_DIFFERENTIAL_CALLS:
        require(pattern.search(code), "%s does not call %s (%s (c))" % (rel, pattern.pattern, rule))
    literals = set(re.findall(r'"((?:[^"\\]|\\.)*)"', kept))
    for form in HE005B_FORMS:
        require(form in literals, "%s does not name the form %r (%s (c))" % (rel, form, rule))


def pure_d_words(codes: dict[str, str], rule: str) -> None:
    """G-HE5B-2 (d), check_observer_logic's words (HE-005B PR review round 1, R1-3): no module of the four names HashMap,
    HashSet or RandomState (HE005B_LOGIC_WORDS, OBSERVER_LOGIC_WORDS' first entry: std's default hasher asks getrandom),
    read as check_observer_logic reads a logic module."""
    for rel in HE005B_FILES:
        require(rel in codes, "%s is missing (%s (d))" % (rel, rule))
        for pattern, name in HE005B_LOGIC_WORDS:
            require(not pattern.search(codes[rel]), "%s names %s (%s (d))" % (rel, name, rule))


def pure_e_paths(codes: dict[str, str], rule: str) -> None:
    """G-HE5B-2 (e), check_observer_logic's path whitelist (HE-005B PR review round 1, R1-3 and R1-4): in each of the four
    modules, read as check_observer_logic reads a logic module (comments removed, literal contents emptied, the whitespace
    around `::` removed), every use path has no rename and no glob and every use path and every crate-rooted code path
    starts with an HE005B_LOGIC_PATHS entry (allowed_logic_path with CRATE_PATH_ROOTS, unchanged). HE-GATE-001: a
    crate-rooted path right after a lone colon (a parameter, let, static, const or field type, a struct-literal value, a
    closure parameter, a bound, or the spaced leading `: ::path` or `:::path`) is read as any other code path."""
    for rel in HE005B_FILES:
        require(rel in codes, "%s is missing (%s (e))" % (rel, rule))
        code = codes[rel]
        for declaration in USE_DECLARATION.finditer(code):
            try:
                uses = use_paths(declaration.group(1))
            except GateError:
                raise GateError("%s holds a use declaration the logic rule cannot read (%s (e))" % (rel, rule)) from None
            for path, rename in uses:
                require(rename is None, "%s renames an import (%s (e))" % (rel, rule))
                require(path[-1] != "*", "%s imports a glob (%s (e))" % (rel, rule))
                require(allowed_logic_path(path, False, HE005B_LOGIC_PATHS), "%s imports %s, outside the HE-005B logic "
                        "whitelist (%s (e))" % (rel, "::".join(path), rule))
        for match in CODE_PATH.finditer(USE_DECLARATION.sub(" ", code)):
            leading, root, tail = match.groups()
            path = (root,) + tuple(tail.split("::")[1:])
            require(allowed_logic_path(path, bool(leading), HE005B_LOGIC_PATHS), "%s names %s%s, outside the HE-005B "
                    "logic whitelist (%s (e))" % (rel, leading or "", "::".join(path), rule))


def check_broker_pure(base: Path) -> int:
    """HE-005B G-HE5B-2 (MON-HE005B-PLAN; Q-HE5B-3 (a), condition 1): the four pure logic modules join BROKER_NO_PANIC
    (check_broker_no_panic) and (a) name no I/O, system-call or foreign item; (b) i02.rs's decode keeps decode_frame's
    order and I02's limits; (c) the differential test is present with every named form. HE-005B PR review round 1, R1-3
    and R1-4 (Q-HE5B-R1-2 (a)): the observer logic-module construction folded in, (d) its words and (e) its path
    whitelist with HE005B_LOGIC_PATHS. The number of modules."""
    rule = "HE-005B pure, G-HE5B-2"
    codes = he005b_codes(base, rule)
    pure_a_names(codes, rule)
    pure_b_decode_order(codes, rule)
    pure_c_presence(base, rule)
    pure_d_words(codes, rule)
    pure_e_paths(codes, rule)
    return len(HE005B_FILES)


def gate_token_i_definition(codes: dict[str, str], rule: str) -> None:
    """G-HE5B-5 (i), R240's (i) in G-D2-8's form: among the broker's non-test sources, struct GateQualified is defined
    exactly once, in gate_peer.rs; its fields are named, none with a visibility, each of a type in TOKEN_FIELD_TYPES, at
    least one; its attributes are exactly SEAL_TOKEN_ATTRIBUTES; so it is no unit or tuple struct and derives no Default,
    Clone, Copy or other trait."""
    found = [(rel, match) for rel, code in sorted(codes.items())
             for match in re.finditer(r"\bstruct\s+%s\b" % HE005B_TOKEN, blank_test_blocks(code))]
    require(len(found) == 1 and found[0][0] == HE005B_TOKEN_HOME, "the broker's sources do not define struct %s exactly "
            "once, in %s (%s (i))" % (HE005B_TOKEN, HE005B_TOKEN_HOME, rule))
    code = blank_test_blocks(codes[HE005B_TOKEN_HOME])
    names = []
    for field in struct_fields(code, found[0][1].end()):
        require(not re.match(r"\s*pub\b", field), "%s's %s holds a field with a visibility (%s (i))"
                % (HE005B_TOKEN_HOME, HE005B_TOKEN, rule))
        form = re.fullmatch(r"\s*([a-z_]\w*)\s*:\s*(.+?)\s*", field, re.S)
        require(form, "%s's %s has a field the token rule cannot read: %r (%s (i))"
                % (HE005B_TOKEN_HOME, HE005B_TOKEN, field.strip(), rule))
        require(re.sub(r"\s+", "", form.group(2)) in TOKEN_FIELD_TYPES, "%s's %s field %s is of type %s, outside %s (%s (i))"
                % (HE005B_TOKEN_HOME, HE005B_TOKEN, form.group(1), form.group(2), ", ".join(TOKEN_FIELD_TYPES), rule))
        names.append(form.group(1))
    require(names, "%s's %s has no named field (%s (i))" % (HE005B_TOKEN_HOME, HE005B_TOKEN, rule))
    start = re.search(r"(?:\bpub\s*(?:\([^)]*\)\s*)?)?\bstruct\s+%s\b" % HE005B_TOKEN, code).start()
    attributes = sorted(re.sub(r"\s+", "", attribute) for attribute in token_attributes(code, start))
    require(attributes == sorted(SEAL_TOKEN_ATTRIBUTES), "%s's %s carries the attributes %s, not exactly %s (%s (i))"
            % (HE005B_TOKEN_HOME, HE005B_TOKEN, attributes, " and ".join(SEAL_TOKEN_ATTRIBUTES), rule))


def gate_token_ii_literal(codes: dict[str, str], rule: str) -> None:
    """G-HE5B-5 (ii): gate_peer.rs writes no `Self {` or `Self(`, and the token's literal (`GateQualified {` or `(`,
    empty generics allowed) occurs there exactly once outside its definition, inside fn qualify_gate's body, and in no
    other broker source."""
    code = blank_test_blocks(codes[HE005B_TOKEN_HOME])
    require(not SELF_LITERAL.search(code), "%s writes `Self{` or `Self(`; the token's one literal names its type (%s (ii))"
            % (HE005B_TOKEN_HOME, rule))
    literal = re.compile(r"\b%s(?:::\s*<\s*>)?\s*[{(]" % HE005B_TOKEN)
    excluded = {match.start(1) for match in re.finditer(r"\b(?:struct|impl)\s+(%s)\b" % HE005B_TOKEN, code)}
    literals = [match.start() for match in literal.finditer(code) if match.start() not in excluded]
    span = function_span(code, HE005B_TOKEN_MINT)
    require(len(literals) == 1 and span is not None and span[0] < literals[0] < span[1],
            "%s writes the %s literal other than once, in fn %s (%s (ii))"
            % (HE005B_TOKEN_HOME, HE005B_TOKEN, HE005B_TOKEN_MINT, rule))
    for rel, other in sorted(codes.items()):
        if rel != HE005B_TOKEN_HOME:
            require(not literal.search(blank_test_blocks(other)), "%s writes the %s literal; only %s's fn %s does (%s (ii))"
                    % (rel, HE005B_TOKEN, HE005B_TOKEN_HOME, HE005B_TOKEN_MINT, rule))


def gate_token_iii_signature(codes: dict[str, str], rule: str) -> None:
    """G-HE5B-5 (iii): gate_peer.rs holds the minting function's exact signature (HE005B_TOKEN_SIGNATURE) exactly once,
    concrete (no generic parameter), and names qualify_gate only there."""
    code = blank_test_blocks(codes[HE005B_TOKEN_HOME])
    pattern, signature = HE005B_TOKEN_SIGNATURE
    require(len(pattern.findall(code)) == 1, "%s does not hold `%s` exactly once (%s (iii))"
            % (HE005B_TOKEN_HOME, signature, rule))
    require(len(re.findall(r"\b%s\b" % HE005B_TOKEN_MINT, code)) == 1, "%s names %s other than once, at its exact "
            "signature (%s (iii))" % (HE005B_TOKEN_HOME, HE005B_TOKEN_MINT, rule))


def gate_token_iv_impls(codes: dict[str, str], rule: str) -> None:
    """G-HE5B-5 (iv): no impl header (impl_headers) of a broker source names GateQualified: no `impl From<..> for`, no
    Default or other trait impl and no inherent impl; the per-frame comparison is a free function."""
    for rel, code in sorted(codes.items()):
        for _, header in impl_headers(rel, blank_test_blocks(code)):
            require(HE005B_TOKEN not in header.split(), "%s holds an impl naming %s, `%s` (%s (iv))"
                    % (rel, HE005B_TOKEN, header, rule))


def gate_token_v_names(codes: dict[str, str], rule: str) -> None:
    """G-HE5B-5 (v), with resolved_uses rooted at `crate`: no broker source renames GateQualified with `as`, names it in a
    type item, or re-exports it or gate_peer's items (a `pub use` whose path, the file's own aliases of crate paths
    followed, runs through gate_peer or names the token, a glob included); lib.rs's one `pub mod gate_peer;` is the
    exception, as it is no use."""
    for rel, raw_code in sorted(codes.items()):
        code = blank_test_blocks(raw_code)
        require(not re.search(r"\b%s\s+as\b|\bas\s+%s\b" % (HE005B_TOKEN, HE005B_TOKEN), code),
                "%s renames %s (%s (v))" % (rel, HE005B_TOKEN, rule))
        try:
            type_items = [item_text(code, found.start(), "type") for found in TYPE_WORD.finditer(code)]
        except GateError:
            raise GateError("%s holds a type item the token rule cannot read (%s (v))" % (rel, rule)) from None
        require(not any(re.search(r"\b%s\b" % HE005B_TOKEN, text) for text in type_items),
                "%s aliases %s in a type item (%s (v))" % (rel, HE005B_TOKEN, rule))
        uses = []
        for declaration in USE_DECLARATION.finditer(code):
            try:
                uses.extend(use_paths(declaration.group(1)))
            except GateError:
                raise GateError("%s holds a use declaration the token rule cannot read (%s (v))" % (rel, rule)) from None
        aliases = dict(zip(uses, resolved_uses(uses, root="crate")))
        for declaration in PUB_USE_DECLARATION.finditer(code):
            for path in use_paths(declaration.group(1)):
                resolved = aliases.get(path, path)[0]
                require(not {"gate_peer", HE005B_TOKEN} & set(resolved), "%s re-exports %s (%s (v))"
                        % (rel, "::".join(resolved), rule))


def check_he005b_token(base: Path) -> int:
    """HE-005B G-HE5B-5 (MON-HE005B-PLAN, Q-HE5B-5 (a), condition 2): HE-005A R1-1's no-pub forgery-form rule applied to
    the gate-qualification token: R240's five clauses (check_seal_tokens, with check_i01b_binding's constructions) in
    G-D2-8's form (the token, its one file and its one minting function), with R242's resolved_uses for use paths, over
    crates/broker's non-test sources: (i) the definition, (ii) the one literal, (iii) the minting function's exact
    signature, (iv) no impl, (v) no other name. The number of clauses."""
    rule = "gate-qualification token, G-HE5B-5"
    codes = he005b_codes(base, rule)
    require(HE005B_TOKEN_HOME in codes, "%s is missing (%s)" % (HE005B_TOKEN_HOME, rule))
    gate_token_i_definition(codes, rule)
    gate_token_ii_literal(codes, rule)
    gate_token_iii_signature(codes, rule)
    gate_token_iv_impls(codes, rule)
    gate_token_v_names(codes, rule)
    return 5


def check_unsafe(base: Path) -> int:
    """A lexical tripwire: the word unsafe appears in no workspace source but gate-sys's openat, seal and channel modules
    (tests and binaries included)."""
    count = 0
    for path in workspace_sources(base):
        rel = path.relative_to(base).as_posix()
        if rel not in UNSAFE_FILES:
            require(not UNSAFE.search(path.read_text(encoding="utf-8")),
                    "%s contains unsafe outside %s" % (rel, " and ".join(UNSAFE_FILES)))
        count += 1
    return count


def bracket_end(code: str, start: int) -> int:
    """The index after the `]` that closes the `[` at or after `start` (literal contents are already emptied)."""
    depth = 0
    for index in range(code.index("[", start), len(code)):
        if code[index] == "[":
            depth += 1
        elif code[index] == "]":
            depth -= 1
            if depth == 0:
                return index + 1
    raise GateError("an attribute without its closing bracket")


def item_rest(code: str, start: int) -> str:
    """An item's text from `start` (after its name) to its end: the `}` that closes its body, or the `;` at depth 0
    (a tuple or unit struct). Anything else refuses."""
    depth = 0
    for index in range(start, len(code)):
        char = code[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            require(depth >= 0, "an item the Debug check cannot read")
            if depth == 0 and char == "}":
                return code[start:index + 1]
        elif char == ";" and depth == 0:
            return code[start:index]
    raise GateError("an item the Debug check cannot read")


def field_types(kind: str, rest: str) -> str:
    """The text of an item's field types: its generics, body and payloads with the field names removed and, for an
    enum, the variant names (the first identifier after the body's `{` or a `,` at the body's depth) removed too."""
    text = FIELD_NAME.sub(" ", rest)
    if kind != "enum":
        return text
    kept, depth, at_variant = [], 0, False
    for match in TYPE_TOKEN.finditer(text):
        token = match.group(0)
        if token.startswith("#"):
            continue
        if token in ("(", "[", "{"):
            depth += 1
            at_variant = depth == 1 and token == "{"
        elif token in (")", "]", "}"):
            depth -= 1
            at_variant = False
        elif token == ",":
            at_variant = depth == 1
        elif at_variant and re.match(r"[A-Za-z_]", token):
            at_variant = False
            continue
        kept.append(token)
    return " ".join(kept)


def check_debug_derives(base: Path) -> int:
    """A lexical tripwire over the sources of the crates EFFECT_GATE will link and the observer's (SCANNED_CRATES,
    HE-004A; HE-003A DESIGN section 8), read with
    comments removed and literal contents emptied: an outer attribute that derives Debug (`derive(.. Debug ..)`, also
    inside `cfg_attr`) must be followed, after other attributes and a visibility, by a struct, enum or union whose field
    types mention none of DEBUG_HAZARDS (field and variant names are not types). An attribute or item the check cannot
    read refuses. Manual impls and direct formatting are code review's."""
    count = 0
    for crate in SCANNED_CRATES:
        for path in sorted((base / crate / "src").rglob("*.rs")):
            rel = path.relative_to(base).as_posix()
            try:
                code = rust_code(path.read_text(encoding="utf-8"))
                for attribute in OUTER_ATTRIBUTE.finditer(code):
                    end = bracket_end(code, attribute.start())
                    body = code[attribute.start():end]
                    if not (re.search(r"\bderive\s*\(", body) and re.search(r"\bDebug\b", body)):
                        continue
                    cursor = end
                    while True:
                        item = ITEM_AFTER_ATTRIBUTES.match(code, cursor)
                        require(item, "a derive(Debug) on something the Debug check cannot read")
                        if item.group(1) is None:   # another attribute first
                            cursor = bracket_end(code, item.end() - 1)
                            continue
                        break
                    require(item.group(2) not in SECRET_TYPES, "%s derives Debug on %s %s, a secret type (Debug check)"
                            % (rel, item.group(1), item.group(2)))
                    types = field_types(item.group(1), item_rest(code, item.end()))
                    hazard = DEBUG_HAZARD.search(types)
                    require(not hazard, "%s derives Debug on %s %s, whose field types mention %s (Debug check)"
                            % (rel, item.group(1), item.group(2), hazard.group(0) if hazard else ""))
            except GateError as error:
                if "(Debug check)" in str(error):
                    raise
                raise GateError("%s: %s (Debug check)" % (rel, error)) from None
            count += 1
    return count


def check_workspace_shape(base: Path, workspace: dict) -> int:
    """HE-002C PR review round 3, R3-2 (1)-(4): every workspace member is `crates/<name>`; `crates` itself is not a
    symlink; the crates effect-gate, gate-tls and planeon-gate link (their path dependencies, transitively, with
    themselves) are exactly LINKED_CRATES;
    the workspace edition is 2024 and every member inherits it (the unsafe tripwire relies on edition 2024's `unsafe
    extern` and `#[unsafe(no_mangle)]`), and no target table of a member manifest ([lib], [[bin]], [[test]], [[bench]],
    [[example]]) overrides the edition (HE-003A PR review round 1, R1-1); and, when planeon-observer is a member, it links
    exactly OBSERVER_LINKED_CRATES (HE-004A), and when planeon-broker is, exactly BROKER_LINKED_CRATES (HE-005A).
    `workspace` is check_workspace's result."""
    require(not (base / "crates").is_symlink(), "crates is a symlink (workspace shape)")
    manifest = tomllib.loads((base / "Cargo.toml").read_text(encoding="utf-8"))
    members = manifest.get("workspace", {}).get("members", [])
    for member in members:
        require(type(member) is str and WORKSPACE_MEMBER.fullmatch(member),
                "the workspace member %r is not crates/<name> (workspace shape)" % (member,))
    require(manifest.get("workspace", {}).get("package", {}).get("edition") == WORKSPACE_EDITION,
            "the workspace edition is not %s (workspace shape)" % WORKSPACE_EDITION)
    names = {}
    for member in members:
        table = tomllib.loads((base / member / "Cargo.toml").read_text(encoding="utf-8"))
        package = table.get("package", {})
        require(package.get("edition") == {"workspace": True},
                "%s does not inherit the workspace edition (workspace shape)" % member)
        for kind in MANIFEST_TARGETS:
            targets = table.get(kind, [])
            for target in targets if isinstance(targets, list) else [targets]:
                require(not isinstance(target, dict) or "edition" not in target,
                        "%s gives a %s target its own edition (workspace shape)" % (member, kind))
        names[package.get("name")] = member
    require("effect-gate" in names and "effect-gate" in workspace, "no effect-gate member (workspace shape)")
    # HE-003B DESIGN section 2.6: the linked crates are the union of effect-gate's and gate-tls's closures (gate-tls
    # depends on effect-gate, not the reverse). HE-003D DESIGN section 5: and planeon-gate's, the binary's.
    roots = ["effect-gate"] + [name for name in ("gate-tls", "planeon-gate") if name in names and name in workspace]
    closure = {names.get(name) for root in roots for name in linked(workspace, root)}
    require(closure == set(LINKED_CRATES), "the crates effect-gate, gate-tls and planeon-gate link are %s, not %s "
            "(workspace shape)" % (sorted(str(path) for path in closure), sorted(LINKED_CRATES)))
    # HE-004A DESIGN-A section 6 (D2-4): planeon-observer, a member, links exactly its own crate and gate-sys (its
    # path dependencies, transitively; a dev-dependency is not linked and not in `workspace`). HE-004B1 (Q-HE4B-6 (a)):
    # and i05-protocol.
    if "planeon-observer" in names:
        require("planeon-observer" in workspace, "no planeon-observer crate in the workspace (workspace shape)")
        observer = {names.get(name) for name in linked(workspace, "planeon-observer")}
        require(observer == set(OBSERVER_LINKED_CRATES), "planeon-observer links %s, not %s (workspace shape)"
                % (sorted(str(path) for path in observer), sorted(OBSERVER_LINKED_CRATES)))
    # HE-005A (DESIGN-HE005 revision 5 section 4, HE-005A; H5D-12; MON-HE005A-PLAN2): planeon-broker, a member, links
    # exactly BROKER_LINKED_CRATES, its own crate, role-seal and gate-sys (host-common dropped). HE-005B (section 4,
    # HE-005B; G-HE5B-3; MON-HE005B-PLAN, Q-HE5B-6 (a)): and i05-protocol, unchanged, the one path edge it adds; a
    # missing or any further workspace crate in the closure refuses.
    if "planeon-broker" in names:
        require("planeon-broker" in workspace, "no planeon-broker crate in the workspace (workspace shape)")
        broker = {names.get(name) for name in linked(workspace, "planeon-broker")}
        require(broker == set(BROKER_LINKED_CRATES), "planeon-broker links %s, not %s (workspace shape)"
                % (sorted(str(path) for path in broker), sorted(BROKER_LINKED_CRATES)))
    # HE-004D1 DESIGN-D1 section 3 (G-D1-1): observer-sys is std-only, its manifest names no dependency of any kind.
    if OBSERVER_SYS in members:
        table = tomllib.loads((base / OBSERVER_SYS / "Cargo.toml").read_text(encoding="utf-8"))
        require(not any(key in table for key in ("dependencies", "dev-dependencies", "build-dependencies", "target")),
                "observer-sys has a dependency; it is std-only (workspace shape, G-D1-1)")
    return len(members)


def printable_path(rel: str) -> bool:
    return all(0x20 <= ord(char) <= 0x7E for char in rel)


def build_script(manifest: dict, files: set[str]) -> bool:
    """Whether a crate has a build script: the file its manifest's `build` names, or an implicit build.rs."""
    build = manifest.get("package", {}).get("build")
    if isinstance(build, str):
        return build in files
    return build is not False and "build.rs" in files


def check_vendor(base: Path, raw: bytes, expected: str = VENDOR_TABLE_SHA256) -> tuple[list[dict], int]:
    """HE-003B DESIGN sections 2.2, 2.6, 17 and 19: the vendor table is the reviewed one; vendor/ holds exactly one
    directory per row, and every file under it is pinned. Per crate: no symlink, no executable bit, printable-ASCII and
    letter-case-distinct paths; .cargo-checksum.json's package is the approved sha256 and its files are exactly the files
    present with their sha256; the tree digest and file count are the row's; the manifest's name and version are the
    row's and it is no proc-macro; it has a build script exactly when the row says so, and among the linked and
    build-host crates exactly libc, ring and rustls do; the non-UTF-8 files (found by decoding), the suffix inventory
    and the C-family, assembly and perl files are the row's, and only ring and cc (its two compiler probes, pinned
    here) have any of the last; a stub holds exactly its kept files, its empty library file and the checksum file. The
    rows and the number of files."""
    require(sha256(raw) == expected, "the vendor table is not the reviewed table")
    table = json.loads(raw)
    require(table["acceptedOutcomes"] == list(ACCEPTED), "the vendor table's accepted outcomes changed")
    rows = table["rows"]
    require(all(row["outcome"] in ACCEPTED for row in rows), "a vendored crate's outcome is not accepted")
    names = ["%s-%s" % (row["name"], row["version"]) for row in rows]
    require(len(set(names)) == len(names), "duplicate vendor rows")
    vendor = base / "vendor"
    require(vendor.is_dir() and not vendor.is_symlink(), "vendor/ is missing or a symlink")
    require(sorted(entry.name for entry in vendor.iterdir()) == sorted(names) and all(
        (vendor / name).is_dir() and not (vendor / name).is_symlink() for name in names),
        "vendor/ does not hold exactly one directory per vendor row")
    with_scripts = set()
    files_seen = 0
    for row, name in zip(rows, names):
        root = vendor / name
        files: dict[str, bytes] = {}
        for path in sorted(root.rglob("*")):
            rel = path.relative_to(root).as_posix()
            require(not path.is_symlink(), "%s/%s is a symlink (vendor check)" % (name, rel))
            require(printable_path(rel), "%s holds a path that is not printable ASCII (vendor check)" % name)
            if path.is_file():
                require(not path.stat().st_mode & 0o111, "%s/%s is executable (vendor check)" % (name, rel))
                files[rel] = path.read_bytes()
            else:
                require(path.is_dir(), "%s/%s is neither a file nor a directory (vendor check)" % (name, rel))
        require(len({rel.lower() for rel in files}) == len(files), "%s holds paths that differ in case only" % name)
        files_seen += len(files)
        digests = {rel: sha256(data) for rel, data in files.items()}
        require(".cargo-checksum.json" in files, "%s has no .cargo-checksum.json (vendor check)" % name)
        checksum = json.loads(files[".cargo-checksum.json"])
        require(checksum.get("package") == row["sha256"], "%s's checksum package is not the approved sha256" % name)
        require(checksum.get("files") == {rel: digest for rel, digest in digests.items() if rel != ".cargo-checksum.json"},
                "%s's .cargo-checksum.json does not list exactly its files (vendor check)" % name)
        require(sha256(canonical(digests)) == row["treeDigest"] and len(files) == row["fileCount"],
                "%s's files differ from its vendor row (vendor check)" % name)
        manifest = tomllib.loads(files["Cargo.toml"].decode("utf-8"))
        require((manifest["package"]["name"], manifest["package"]["version"]) == (row["name"], row["version"]),
                "%s's manifest names another crate (vendor check)" % name)
        library = manifest.get("lib", {})
        require(not library.get("proc-macro") and not library.get("proc_macro"), "%s is a proc-macro crate" % name)
        script = build_script(manifest, set(files))
        require(script == row["buildScript"], "%s's build script differs from its vendor row (vendor check)" % name)
        if script and row["role"] in ("LINKED", "BUILD_HOST"):
            with_scripts.add(row["name"])
        non_utf8 = []
        for rel, data in files.items():
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                non_utf8.append({"path": rel, "sha256": digests[rel]})
        require(non_utf8 == row["nonUtf8"], "%s's non-UTF-8 files differ from its vendor row (vendor check)" % name)
        suffixes: dict[str, int] = {}
        for rel in files:
            suffix = Path(rel).suffix
            suffixes[suffix] = suffixes.get(suffix, 0) + 1
        require(suffixes == row["suffixes"], "%s's suffix inventory differs from its vendor row (vendor check)" % name)
        native = [{"path": rel, "sha256": digests[rel]} for rel in files if Path(rel).suffix in NATIVE_SUFFIXES]
        require(native == row["nativeFiles"], "%s's C-family, assembly or perl files differ from its row" % name)
        if row["name"] == "cc":
            require({entry["path"]: entry["sha256"] for entry in native} == CC_PROBES,
                    "cc holds C-family files other than its two compiler probes (vendor check)")
        elif row["name"] != "ring":
            require(not native, "%s holds a C-family, assembly or perl file (vendor check)" % name)
        if row["form"] == "STUB":
            stub = row["stub"]
            expected_files = {entry["path"] for entry in stub["kept"]} | {stub["emptyLibrary"], ".cargo-checksum.json"}
            require(set(files) == expected_files and files[stub["emptyLibrary"]] == b"",
                    "%s is not exactly its stub (vendor check)" % name)
            require(all(digests[entry["path"]] == entry["sha256"] for entry in stub["kept"]),
                    "%s's kept files differ from its vendor row (vendor check)" % name)
            require(row["role"] == "LOCK_ONLY", "%s is a stub but not lock-only" % name)
        else:
            require(row["form"] == "FULL" and row["role"] in ("LINKED", "BUILD_HOST"), "%s's role or form" % name)
        require(all(digests.get(entry["path"]) == entry["sha256"] for entry in row["licenseFiles"]) and row["licenseFiles"],
                "%s's licence files differ from its vendor row (vendor check)" % name)
    require(with_scripts == BUILD_SCRIPTS, "the linked and build-host crates with a build script are %s, not %s"
            % (sorted(with_scripts), sorted(BUILD_SCRIPTS)))
    return rows, files_seen


def check_tls(base: Path) -> int:
    """HE-003B DESIGN sections 2.6 and 20 (D1-5, D2-1): gate-tls's non-test sources hold none of TLS_FORBIDDEN in their
    raw text (comments included); read with comments removed and literal contents emptied, they name each of the
    closed settings exactly once, as its assignment, and tls.rs names the certificate resolver exactly once each.
    HE-003C DESIGN section 5: the list and the settings include the client's, tls_client.rs names TLS_CLIENT_AUTH
    exactly once each, and no source but exchange.rs constructs an UpstreamResponse. HE-003D DESIGN section 5 (C7,
    HE-003C PR R1-1): the binary's sources join every one of these rules (TLS_CRATES); TLS_CLIENT_AUTH counts any
    mention; outside exchange.rs no source names UpstreamResponse at all, and none defines a macro (macro_rules); the
    list gains with_root_certificates. Text, not Rust: what a renamed import, an alias or a macro could do is refused by
    the any-mention and macro rules, and code review stays for values handed out of exchange.rs."""
    sources = [(path.relative_to(base).as_posix(), path.read_text(encoding="utf-8"))
               for crate in TLS_CRATES for path in sorted((base / crate / "src").rglob("*.rs"))]
    require(any(rel.startswith(GATE_TLS + "/") for rel, _ in sources), "gate-tls has no sources (TLS deny-list)")
    code = ""
    for rel, text in sources:
        for pattern, name in TLS_FORBIDDEN:
            require(not pattern.search(text), "%s names %s (TLS deny-list)" % (rel, name))
        try:
            source_code = rust_code(text)
        except GateError as error:
            raise GateError("%s: %s (TLS deny-list)" % (rel, error)) from None
        require(rel == UPSTREAM_RESPONSE_HOME or not UPSTREAM_RESPONSE.search(source_code),
                "%s names UpstreamResponse outside %s (TLS deny-list)" % (rel, UPSTREAM_RESPONSE_HOME))
        require(not MACRO_RULES.search(source_code), "%s defines a macro with macro_rules (TLS deny-list)" % rel)
        code += source_code + "\n"
    for name, assignment in TLS_SETTINGS:
        require(len(re.findall(r"\b%s\b" % name, code)) == 1 and len(re.findall(assignment, code)) == 1,
                "gate-tls does not set %s exactly once, as the closed setting (TLS deny-list)" % name)
    tls = base / GATE_TLS / "src/tls.rs"
    require(tls.is_file(), "gate-tls has no tls.rs (TLS deny-list)")
    tls_code = rust_code(tls.read_text(encoding="utf-8"))
    for pattern, name in TLS_RESOLVER:
        require(len(re.findall(pattern, tls_code)) == 1, "tls.rs does not name %s exactly once (TLS deny-list)" % name)
    client = base / GATE_TLS / "src/tls_client.rs"
    require(client.is_file(), "gate-tls has no tls_client.rs (TLS deny-list)")
    client_code = rust_code(client.read_text(encoding="utf-8"))
    for pattern, name in TLS_CLIENT_AUTH:
        require(len(re.findall(pattern, code)) == 1 and len(re.findall(pattern, client_code)) == 1,
                "gate-tls and the binary do not mention %s exactly once, in tls_client.rs (TLS deny-list)" % name)
    return len(sources) + check_observer_tls(base)


def check_observer_tls(base: Path) -> int:
    """HE-004C DESIGN-C section 15 (G3; D1-14 (b)): check_tls's group O, crates/observer's non-test sources (which must
    exist), a client only: none of TLS_FORBIDDEN or OBSERVER_TLS_FORBIDDEN in their raw text (comments included); read
    with comments removed and literal contents emptied, OBSERVER_TLS_SETTINGS each set exactly once as the closed setting,
    TLS_CLIENT_AUTH each mentioned exactly once, in crates/observer/src/tls.rs, and no macro_rules. The group's own counts,
    so group G's stay as they are. The number of its sources."""
    sources = [(source.relative_to(base).as_posix(), source.read_text(encoding="utf-8"))
               for source in sorted((base / OBSERVER_CRATE / "src").rglob("*.rs"))]
    require(sources, "crates/observer has no sources (TLS deny-list, group O)")
    code = ""
    for rel, text in sources:
        for pattern, name in TLS_FORBIDDEN + OBSERVER_TLS_FORBIDDEN:
            require(not pattern.search(text), "%s names %s (TLS deny-list, group O)" % (rel, name))
        try:
            source_code = rust_code(text)
        except GateError as error:
            raise GateError("%s: %s (TLS deny-list, group O)" % (rel, error)) from None
        require(not MACRO_RULES.search(source_code), "%s defines a macro with macro_rules (TLS deny-list, group O)" % rel)
        code += source_code + "\n"
    for name, assignment in OBSERVER_TLS_SETTINGS:
        require(len(re.findall(r"\b%s\b" % name, code)) == 1 and len(re.findall(assignment, code)) == 1,
                "crates/observer does not set %s exactly once, as the closed setting (TLS deny-list, group O)" % name)
    tls = base / OBSERVER_TLS
    require(tls.is_file(), "crates/observer has no tls.rs (TLS deny-list, group O)")
    tls_code = rust_code(tls.read_text(encoding="utf-8"))
    for pattern, name in TLS_CLIENT_AUTH:
        require(len(re.findall(pattern, code)) == 1 and len(re.findall(pattern, tls_code)) == 1,
                "crates/observer does not mention %s exactly once, in tls.rs (TLS deny-list, group O)" % name)
    return len(sources)


def call_end(tokens: list[str], start: int) -> int:
    """The index after the `)` that closes the `(` at `start`."""
    depth = 0
    for index in range(start, len(tokens)):
        depth += {"(": 1, ")": -1}.get(tokens[index], 0)
        if depth == 0:
            return index + 1
    raise GateError("a call without its closing parenthesis (seal-order grammar)")


def check_seal_order(base: Path, site: dict = GATE_SEAL_SITE) -> str:
    """HE-003D DESIGN section 5 (O2; D1-3, D2-2): the seal-order grammar over the binary's main.rs read without
    comments (SEAL_CALLS and the patterns above), then the socket and thread names of BEFORE_SEAL_REFUSED in main.rs
    up to `seal_stage2(` and in all of gate_config.rs and signed_config.rs (one `use gate_sys::Dir;` excepted in the
    latter). What the functions called between the stages call in turn, and new public functions in linux_os.rs and
    linux_net.rs, stay code review's (MODEL_DEFINED R72). HE-004A DESIGN-A section 6 (D2-3): parameterised by `site`,
    the main.rs, the files read before the seal, the calls allowed between the stages, the pinned imports and functions
    (GATE_SEAL_SITE by default, OBSERVER_SEAL_SITE for the observer); with `adjacent`, the stage-1 statement is exact,
    the stage-2 statement follows it with nothing between, and OBSERVER_TAIL follows that and closes main. Returns the
    calls found between the stages."""
    main_rel = site["main"]
    for rel in (main_rel,) + tuple(site["before"]):
        require((base / rel).is_file(), "%s is missing (seal-order grammar)" % rel)
    raw = (base / main_rel).read_text(encoding="utf-8")
    try:
        written, code = rust_code(raw, literals=True), rust_code(raw)
    except GateError as error:
        raise GateError("%s: %s (seal-order grammar)" % (main_rel, error)) from None
    linux = list(LINUX_MAIN.finditer(written))
    others = list(OTHER_MAIN.finditer(written))
    require(len(linux) == 1 and len(LINUX_MAIN_CODE.findall(code)) == 1 and len(others) <= 1
            and len(FN_MAIN.findall(code)) == 1 + len(others),
            "%s must hold exactly one #[cfg(target_os = \"linux\")] fn main() -> ExitCode and at most a non-Linux stub "
            "returning status::NOT_LINUX (seal-order grammar)" % main_rel)
    body = LINUX_MAIN_CODE.search(code).end()
    binding = STAGE1_BINDING.match(code, body)
    require(binding, "main does not start with `let <name> = match seal_stage1() {` (seal-order grammar)")
    require(len(re.findall(r"\bseal_stage1\s*\(", code)) == 1 and len(re.findall(r"\bseal_stage2\s*\(", code)) == 1,
            "%s does not call seal_stage1 and seal_stage2 exactly once each (seal-order grammar)" % main_rel)
    stage2 = re.search(r"\bseal_stage2\s*\(", code).start()
    require(stage2 > binding.end(), "seal_stage2 comes before seal_stage1 (seal-order grammar)")
    statements = [match for match in STAGE2_STATEMENT.finditer(code)]
    statement = next((match for match in statements if match.start(2) > stage2 > match.start()), None)
    require(statement and len(statements) == 1,
            "the second stage is not exactly `let <name> = match seal_stage2(<stage-1 binding>) { Ok(<x>) => <x>, "
            "Err(<e>) => return ExitCode::from(status::seal(&<e>)), };` (seal-order grammar)")
    require(statement.group(2) == binding.group(1) and statement.group(3) == statement.group(4)
            and statement.group(5) == statement.group(6),
            "the second stage's argument or arms are not the stage-1 binding and the bound names (seal-order grammar)")
    check_main_shape(raw, written, code, linux[0], site)
    end = statement.end()
    closes = site["adjacent"] or bool(site.get("configured"))
    if site.get("configured"):
        end = configured_site_tail(code, body, statement, main_rel)
    if site["adjacent"]:
        first = STAGE1_STATEMENT.match(code, body)
        require(first and first.group(2) == first.group(3) and first.group(4) == first.group(5),
                "the first stage is not exactly `let <name> = match seal_stage1() { Ok(<x>) => <x>, Err(<e>) => return "
                "ExitCode::from(status::seal(&<e>)), };` (seal-order grammar)")
        require(not code[first.end():statement.start()].strip(),
                "%s runs something between the seal's stages (seal-order grammar)" % main_rel)
        tail = re.compile(OBSERVER_TAIL % re.escape(statement.group(1))).match(code, end)
        require(tail, "after the second stage %s does not end main with exactly `ExitCode::from(serve(&<the stage-2 "
                "binding>))` (seal-order grammar)" % main_rel)
        end = tail.end()
    depth = 1
    for index in range(body, end):
        depth += {"{": 1, "}": -1}.get(code[index], 0)
        require(depth > 0 or index == end - 1 and closes, "seal_stage2 is not called inside main (seal-order "
                "grammar)")
    require(not closes or depth == 0, "the pinned tail does not close main (seal-order grammar)")
    segment = code[re.search(r"\bseal_stage1\s*\(", code).end():statement.start()]
    tokens, index = [], 0
    while segment[index:].strip():
        token = SEAL_TOKEN.match(segment, index)
        require(token, "main names %r between the seal's stages, which the seal-order grammar does not allow"
                % segment[index:].strip()[:24])
        tokens.append(token.group(1))
        index = token.end()
    calls, patterns = set(), set()
    position = 0
    while position < len(tokens):
        token = tokens[position]
        if not re.match(r"[A-Za-z_]", token):
            position += 1
            continue
        require(token not in RUST_KEYWORDS or token in SEAL_KEYWORDS,
                "main uses the keyword %s between the seal's stages (seal-order grammar)" % token)
        path, cursor = [token], position + 1
        while cursor + 1 < len(tokens) and tokens[cursor] == "::" and re.match(r"[A-Za-z_]", tokens[cursor + 1]):
            path.append(tokens[cursor + 1])
            cursor += 2
        name = "::".join(path)
        if cursor < len(tokens) and tokens[cursor] == "(":
            end_call = call_end(tokens, cursor)
            rest = end_call
            while rest < len(tokens) and tokens[rest] == ")":
                rest += 1
            pattern = path[-1][:1].isupper() and rest < len(tokens) and tokens[rest] == "=>"
            require(name in site["calls"] or pattern,
                    "main calls %s( between the seal's stages (seal-order grammar)" % name)
            if name == "status::seal":
                require(tokens[max(0, position - 4):position] == ["ExitCode", "::", "from", "("],
                        "status::seal( is not the argument of ExitCode::from( (seal-order grammar)")
            (calls if name in site["calls"] else patterns).add(name)
        position = cursor
    for rel, text in ((main_rel, code[:statement.end()]),) + tuple((rel, None) for rel in site["before"]):
        if text is None:
            try:
                text = rust_code((base / rel).read_text(encoding="utf-8"))
            except GateError as error:
                raise GateError("%s: %s (seal-order grammar)" % (rel, error)) from None
        text = PATH_SPACE.sub("::", text)
        if rel == site.get("dir_file"):
            # HE-005C (G-HE5C-13; C3-3): the one `use gate_sys::Dir;` exception is the site's own: gate-tls's
            # signed_config.rs for the gate, the broker's for the broker, none for the observer.
            text = SIGNED_CONFIG_DIR.sub("", text, count=1)
        for pattern in BEFORE_SEAL_REFUSED:
            require(not re.search(pattern, text), "%s names %s before the seal (seal-order grammar)"
                    % (rel, pattern.replace("\\b", "")))
    return "%s (and the tuple-variant patterns %s)" % (", ".join(sorted(calls)), ", ".join(sorted(patterns)) or "none")


def check_main_shape(raw: str, written: str, code: str, linux: re.Match, site: dict = GATE_SEAL_SITE) -> None:
    """PR review round 1, R1-2 (Q-HE3D-R1 (a)): main.rs (read without comments) imports exactly MAIN_USES (no rename,
    no glob, nothing else), defines no item but the two `fn main` and `fn serve` (no mod, struct, enum, union, trait,
    type, impl, const, static, macro or extern), carries only MAIN_ATTRIBUTES, and nothing but its cfg precedes the
    Linux main. So no code defined in main.rs runs between the stages under an allowed name. HE-004A (D2-3): the imports
    and functions are the site's (the observer's: OBSERVER_MAIN_USES, two `fn main` and nothing else)."""
    uses = source_uses(site["main"], raw)
    for path, rename in uses:
        require(rename is None, "main.rs renames an import (seal-order grammar)")
        require(path[-1] != "*", "main.rs imports a glob (seal-order grammar)")
    require(tuple(sorted(uses)) == site["uses"], "main.rs's imports are not exactly the pinned set (seal-order grammar)")
    item = MAIN_ITEMS.search(code)
    require(not item, "main.rs defines a %s item (the keyword); only %s are allowed (seal-order grammar)"
            % (item.group(1) if item else "", " and ".join("fn " + name for name in sorted(set(site["functions"])))))
    require(sorted(re.findall(r"\bfn\s+([A-Za-z_]\w*)", code)) == site["functions"],
            "main.rs defines functions other than %s (seal-order grammar)"
            % " and ".join("fn " + name for name in sorted(set(site["functions"]))))
    for attribute in OUTER_ATTRIBUTE.finditer(written):
        text = re.sub(r"\s+", "", written[attribute.start():bracket_end(written, attribute.start())])
        require(text in MAIN_ATTRIBUTES, "main.rs carries the attribute %s (seal-order grammar)" % text)
    for inner in re.finditer(r"#\s*!\s*\[", written):
        text = re.sub(r"\s+", "", written[inner.start():bracket_end(written, inner.start())])
        require(text in MAIN_ATTRIBUTES, "main.rs carries the attribute %s (seal-order grammar)" % text)
    require(not written[:linux.start()].rstrip().endswith("]"),
            "an attribute other than its cfg precedes the Linux main (seal-order grammar)")


def linked_sources(base: Path) -> list[tuple[str, str]]:
    """(relative path, text) of every non-test source of the linked crates (the binary included) and, since HE-004A,
    of planeon-observer's crate (SCANNED_CRATES), for the socket-module, store-opening, read_link, macro, code-before-main
    and print rules."""
    return [(path.relative_to(base).as_posix(), path.read_text(encoding="utf-8"))
            for crate in SCANNED_CRATES for path in sorted((base / crate / "src").rglob("*.rs"))]


def check_socket_modules(base: Path) -> int:
    """HE-003D DESIGN section 5 (D1-3, D2-6): read from every linked source's use trees (groups, globs and renames
    included), a path through gate_sys to channel or tcp, a glob of gate_sys and a rename of gate_sys itself appear
    only in SOCKET_FILES and gate-sys; the fully qualified gate_sys::channel and gate_sys::tcp (read without comments,
    whitespace around `::` removed) likewise; SOCKET_FILES re-export nothing (no `pub use`); and no linked source names
    std::thread or `thread::` (the gate is single-threaded)."""
    sources = linked_sources(base)
    for rel in SOCKET_FILES:
        require((base / rel).is_file(), "%s is missing (socket-module check)" % rel)
    for rel, raw in sources:
        try:
            code = PATH_SPACE.sub("::", rust_code(raw))
        except GateError as error:
            raise GateError("%s: %s (socket-module check)" % (rel, error)) from None
        for pattern in THREADS:
            require(not pattern.search(code), "%s names std::thread or thread:: (socket-module check)" % rel)
        if rel in SOCKET_FILES:
            require(not PUB_USE.search(code), "%s re-exports with pub use (socket-module check)" % rel)
            check_socket_items(rel, raw, code)
            continue
        if rel.startswith("crates/gate-sys/"):
            continue
        for path, rename in source_uses(rel, raw):
            if "gate_sys" not in path:
                continue
            rest = path[path.index("gate_sys") + 1:]
            require(not rest or rest[0] not in SOCKET_MODULES + ("*",),
                    "%s imports gate-sys's socket modules (socket-module check)" % rel)
            require(rename is None or rest not in ((), ("self",)), "%s renames gate_sys (socket-module check)" % rel)
        require(not SOCKET_TEXT.search(code), "%s names gate_sys::channel or gate_sys::tcp (socket-module check)" % rel)
    return len(sources)


def check_gate_stores(base: Path) -> int:
    """HE-003D departure A1 (accepted 2026-10-15): crates/gate's sources, read without comments and with the whitespace
    around `::` removed, call FileStores::open_bound exactly once, name `::open` only as PolicyGate::open, and neither
    rename nor alias FileStores or PolicyGate (as far as text allows: a call through a value the binary does not name
    stays code review's). The number of sources."""
    sources = [(path.relative_to(base).as_posix(), path.read_text(encoding="utf-8"))
               for path in sorted((base / "crates/gate/src").rglob("*.rs"))]
    calls = 0
    for rel, raw in sources:
        try:
            code = PATH_SPACE.sub("::", rust_code(raw))
        except GateError as error:
            raise GateError("%s: %s (store opening rule)" % (rel, error)) from None
        calls += len(OPEN_BOUND.findall(code))
        require(not ANY_OPEN.search(POLICY_OPEN.sub("", code)),
                "%s names ::open other than PolicyGate::open, so not only FileStores::open_bound (store opening rule)" % rel)
        for pattern in STORE_ALIASES:
            require(not pattern.search(code), "%s renames or aliases FileStores or PolicyGate (store opening rule)" % rel)
    require(calls == 1, "crates/gate calls FileStores::open_bound %d times, not exactly once (store opening rule)" % calls)
    for rel, raw in linked_sources(base):
        try:
            code = PATH_SPACE.sub("::", rust_code(raw))
        except GateError as error:
            raise GateError("%s: %s (store opening rule)" % (rel, error)) from None
        require(not UNBOUND_OPEN.search(code) and not (rel == FILE_STORE and SELF_OPEN.search(code)),
                "%s calls FileStores::open, the unbound opening (store opening rule)" % rel)
    return len(sources)


def item_text(code: str, start: int, kind: str) -> str:
    """An item's text from `start`: a fn up to its body's `{` (or `;`), anything else up to its `;`, at depth 0."""
    depth = 0
    for index in range(start, len(code)):
        char = code[index]
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        elif char == "{":
            if kind == "fn" and depth == 0:
                return code[start:index]
            depth += 1
        elif char == "}":
            depth -= 1
        elif char == ";" and depth == 0:
            return code[start:index]
    raise GateError("an item the socket-module check cannot read")


def bracket_scan(code: str, index: int, stops: str, what: str, body: bool = False) -> tuple[int, list[int], list[int]]:
    """HE-003A3 (STRUCT-ANGLE, owner decision Q-HE4A-5 (a), DESIGN section 6, D1-5, D2-3, D3-3): walks `code` from
    `index` in type position with an empty bracket stack until one of `stops` at depth 0 (the stack empty); returns
    that index and the positions of the commas and of the `=` at depth 0. In type position every `(`, `[` and `<` opens
    and every `)`, `]` and `>` closes its own kind (`>>` is two closers, `->` is no bracket), so a generic argument list,
    a qualified path `<u8 as Tr<u8, u8>>::A` and a higher-ranked `for<'a>` all nest; an array length after its `;` up
    to the matching `]` and every `{ .. }` block are expression contexts, where `<` and `>` (and `<<`, `>>`, `<=`, `>=`)
    are operators and everything nested is an expression too. In a struct `body`, a `=` at depth 0 (a field default)
    makes the rest of that field an expression context too, up to the next comma at depth 0 (D3-3), so the caller sees
    the `=` and refuses it; generic defaults are types and keep the type rule. A closer of the wrong kind, a `>` with
    no open angle or the end of the code refuses (`what` names the reader)."""
    stack: list[list[str]] = []
    commas, equals = [], []
    default = False
    while index < len(code):
        char = code[index]
        if code.startswith("->", index):
            index += 2
            continue
        if not stack and char in stops:
            return index, commas, equals
        mode = stack[-1][1] if stack else ("expr" if default else "type")
        if char in "([{":
            stack.append([char, "expr" if mode == "expr" or char == "{" else "type"])
        elif char == "<" and mode == "type":
            stack.append(["<", "type"])
        elif char == ">" and mode == "type":
            require(stack and stack[-1][0] == "<", "%s cannot read" % what)
            stack.pop()
        elif char in ")]}":
            require(stack and stack[-1][0] == {")": "(", "]": "[", "}": "{"}[char], "%s cannot read" % what)
            stack.pop()
        elif char == ";" and stack and stack[-1] == ["[", "type"]:
            stack[-1][1] = "expr"
        elif char == "," and not stack:
            commas.append(index)
            default = False
        elif char == "=" and not stack:
            equals.append(index)
            default = body
        index += 1
    raise GateError("%s cannot read" % what)


def struct_fields(code: str, start: int) -> list[str]:
    """The field texts of the struct whose name ends at `start` (HE-003A3, the STRUCT-ANGLE rule and the struct-body
    defect, Q-HE4A-5 (a)): the generic parameter list is skipped with `bracket_scan`'s angle rule (so `S<F: Fn(u8) ->
    (u8, u8)>` or a default `{ 1 << 2 }` never ends it early); then a `(` opens a tuple body, after which only an
    optional where-clause and `;` may follow; otherwise an optional where-clause is skipped up to the `{` at depth 0 of
    all four bracket kinds (braces inside a where-clause or a generic default are nested, never the body), or a unit
    struct ends at its `;` at depth 0 after any where-clause. The body is split at its commas at depth 0 of `(`, `[`,
    `{` and `<` under the same rule. A `=` at the body's depth 0 (a field default) refuses, so no default expression
    can hide a field; so does anything the reader cannot delimit."""
    what = "a struct the socket-module check"
    index = start
    while index < len(code) and code[index].isspace():
        index += 1
    if code.startswith("<", index):
        index = bracket_scan(code, index + 1, ">", what)[0] + 1
    rest = re.compile(r"\s*").match(code, index).end()
    if code.startswith("(", rest):
        close, commas, equals = bracket_scan(code, rest + 1, ")", what, body=True)
        tail = re.compile(r"\s*").match(code, close + 1).end()
        if re.match(r"where\b", code[tail:]):
            tail = bracket_scan(code, tail, ";{", what)[0]
        require(code.startswith(";", tail), "%s cannot read" % what)
        body, opening = code[rest + 1:close], rest + 1
    else:
        require(code.startswith(("{", ";"), rest) or re.match(r"where\b", code[rest:]), "%s cannot read" % what)
        stop = bracket_scan(code, rest, "{;", what)[0]
        if code[stop] == ";":
            return []
        close, commas, equals = bracket_scan(code, stop + 1, "}", what, body=True)
        body, opening = code[stop + 1:close], stop + 1
    require(not equals, "%s cannot read (a field default)" % what)
    fields, begin = [], 0
    for comma in commas:
        fields.append(body[begin:comma - opening])
        begin = comma - opening + 1
    fields.append(body[begin:])
    return [field for field in fields if field.strip()]


def enum_variant_types(code: str, start: int) -> list[str]:
    """HE-003A2 (N1, D2-1): the field types of each variant of the enum whose name ends at `start`: a tuple variant's
    parenthesised types and a named-field variant's field types with the names removed (unit variants and
    discriminants have none). Variant names are never returned. A body the reader cannot close or a variant it cannot
    read refuses."""
    opening = code.find("{", start)
    require(opening >= 0 and ";" not in code[start:opening], "an enum the socket-module check cannot read")
    depth, index = 0, opening
    while index < len(code):
        depth += {"{": 1, "}": -1}.get(code[index], 0)
        if depth == 0:
            break
        index += 1
    require(depth == 0, "an enum the socket-module check cannot read")
    body = code[opening + 1:index].replace("->", "  ")
    # PR review round 1, R1-2: variants are split at commas outside parentheses, brackets and braces only (a
    # discriminant such as `1 << 2` holds angle brackets that are no generics), and each variant's field types must
    # hold balanced angle brackets, or the reader refuses.
    variants, depth, begin = [], 0, 0
    for position, char in enumerate(body):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            require(depth >= 0, "an enum the socket-module check cannot read")
        elif char == "," and depth == 0:
            variants.append(body[begin:position])
            begin = position + 1
    variants.append(body[begin:])
    types = []
    for variant in variants:
        text = re.sub(r"#\s*\[[^\]]*\]", " ", variant).strip()
        if not text:
            continue
        shape = re.match(r"[A-Za-z_]\w*\s*(.*)$", text, re.S)
        require(shape, "an enum variant the socket-module check cannot read")
        rest = shape.group(1).strip()
        if rest[:1] in ("(", "{"):
            # The fields up to their closing bracket; after it only an explicit discriminant (`= <expr>`) may follow.
            level, close = 0, -1
            for position, char in enumerate(rest):
                level += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(char, 0)
                if level == 0:
                    close = position
                    break
            tail = rest[close + 1:].strip() if close > 0 else "?"
            require(close > 0 and (tail == "" or tail.startswith("=")),
                    "an enum variant the socket-module check cannot read")
            inner = rest[1:close]
            types.append(inner if rest[0] == "(" else FIELD_NAME.sub(" ", inner))
        else:
            require(rest == "" or rest.startswith("="), "an enum variant the socket-module check cannot read")
            continue
        angle = 0
        for char in types[-1]:
            angle += {"<": 1, ">": -1}.get(char, 0)
            require(angle >= 0, "an enum variant the socket-module check cannot read (unbalanced angle brackets)")
        require(angle == 0, "an enum variant the socket-module check cannot read (unbalanced angle brackets)")
    return types


def block_end(code: str, opening: int) -> int:
    """The index after the `}` that closes the `{` at `opening` (comments removed, literal contents emptied)."""
    depth = 0
    for index in range(opening, len(code)):
        depth += {"{": 1, "}": -1}.get(code[index], 0)
        if depth == 0:
            return index + 1
    raise GateError("a block without its closing brace")


def own_scope_strip(text: str, own: str) -> str:
    """HE-004-I01B5 G-I01B-6 (c) (DESIGN-I01B5 rev 5 section 6.3; DIB section 6; Q-7 (a)): a socket file's item text
    (comments removed, `::` spacing removed) with every `self::`, `crate::<own>::` and `super::<own>::` path prefix
    removed, `own` the file's stem, so a path in the file's own scope is read as its remainder."""
    return re.sub(r"(?<![\w:])(?:self|crate::%s|super::%s)::" % (re.escape(own), re.escape(own)), "", text)


def check_socket_items(rel: str, raw: str, code: str) -> None:
    """R1-3: in a SOCKET_FILES source (code read without comments, `::` spacing removed), no `pub` type alias, const,
    static or fn signature names a gate-sys channel or tcp item other than SOCKET_DATA_TYPES; no glob of those modules.
    R2-1: no private type alias, no pub const or static of a fn-pointer type, and no pub struct field whose type names
    such an item or is a fn pointer. HE-003A2 (N1): no pub type alias, pub const or static type or pub struct field of
    a fn-pointer or Fn-trait type, and no variant of a pub enum whose field types name such an item or are a fn pointer
    or an Fn-trait type. A text tripwire over names: a wrapper type or a pub fn's body stays code review's. HE-004-I01A2
    (HE-004-I01a PR review round 1, R1-3): the use paths are read with the source's aliases followed (resolved_uses), so
    an import through a rename of gate_sys (`use gate_sys as gs; use gs::channel::{Conn};`) or of a socket module
    (`use gs::channel as c; use c::Conn;`) binds its items as the direct form does, and a gate_sys rename's qualified
    paths (`gs::channel::Conn`) are read as gate_sys's. HE-004-I01B5 G-I01B-6 (a) and (c) (DESIGN-I01B5 rev 5 section 6.3;
    Q-7 (a)): the use paths are read in the file's own scope (resolved_uses with its stem), and each pub item's, field's
    and variant's text is read with `self::`, `crate::<own>::` and `super::<own>::` removed (own_scope_strip), so
    `-> &crate::linux_os::Conn` or `pub type T = self::channel::Conn;` names the socket item as `-> &Conn` does."""
    modules, items = set(), {}
    own = posixpath.basename(rel)[:-3]
    uses = resolved_uses(source_uses(rel, raw), own)
    for path, rename in uses:
        if len(path) < 2 or path[0] != "gate_sys" or path[1] not in SOCKET_MODULES:
            continue
        require(path[-1] != "*", "%s imports a glob of gate-sys's socket module (socket-module check)" % rel)
        if len(path) == 2 or path[2:] == ("self",):
            modules.add(rename or path[1])
        else:
            items[rename or path[-1]] = path[-1]
    crates = gate_sys_aliases(uses)

    def hazards(text: str) -> list[str]:
        text = own_scope_strip(text, own)
        named = set(re.findall(r"\bgate_sys::(?:channel|tcp)::(\w+)", text))
        for alias in crates:
            named |= set(re.findall(r"(?<!::)\b%s::(?:channel|tcp)::(\w+)" % re.escape(alias), text))
        for module in modules:
            named |= set(re.findall(r"(?<!::)\b%s::(\w+)" % re.escape(module), text))
        named |= {original for binding, original in items.items() if re.search(r"(?<!::)\b%s\b" % re.escape(binding), text)}
        return sorted(named - set(SOCKET_DATA_TYPES))

    for item in PUB_ITEM.finditer(code):
        text = item_text(code, item.start(), item.group(1))
        found = hazards(text)
        require(not found, "%s has a pub item naming gate-sys's socket items %s (socket-module check)" % (rel, found))
        if item.group(1) in ("const", "static", "type"):
            typed = text if item.group(1) == "type" else text.split("=", 1)[0]
            require(not FN_POINTER.search(typed),
                    "%s has a pub %s of a fn-pointer type (socket-module check)" % (rel, item.group(1)))
            require(not FN_TRAIT.search(typed),
                    "%s has a pub %s of an Fn-trait type (socket-module check)" % (rel, item.group(1)))
    exempt = pidfd_binding(rel, code, "socket-module check", required=False)
    for alias in TYPE_ITEM.finditer(code):
        if alias.start() == exempt:
            continue
        require(PUB_PREFIX.search(code[:alias.start()]), "%s defines a private type alias (socket-module check)" % rel)
    for struct in STRUCT_ITEM.finditer(code):
        for field in struct_fields(code, struct.end()):
            if not re.match(r"\s*(?:#\s*\[[^\]]*\]\s*)*pub\b", field):
                continue
            found = hazards(field)
            require(not found, "%s has a pub field naming gate-sys's socket items %s (socket-module check)" % (rel, found))
            require(not FN_POINTER.search(field), "%s has a pub field of a fn-pointer type (socket-module check)" % rel)
            require(not FN_TRAIT.search(field), "%s has a pub field of an Fn-trait type (socket-module check)" % rel)
    for enum in PUB_ENUM.finditer(code):
        for types in enum_variant_types(code, enum.end()):
            found = hazards(types)
            require(not found, "%s has a pub enum variant naming gate-sys's socket items %s (socket-module check)"
                    % (rel, found))
            require(not FN_POINTER.search(types), "%s has a pub enum variant of a fn-pointer type (socket-module check)"
                    % rel)
            require(not FN_TRAIT.search(types), "%s has a pub enum variant of an Fn-trait type (socket-module check)"
                    % rel)


def check_read_link(base: Path) -> int:
    """HE-003A2 DESIGN section 3 (D2-2): over the linked crates' non-test sources (the binary included), read without
    comments and with literals kept, the word read_link occurs exactly twice: once in openat.rs as its definition
    (`fn read_link(`) and once in channel.rs as the call `read_link("exe", ..)`. The number of occurrences."""
    found = {}
    for rel, raw in linked_sources(base):
        try:
            code = rust_code(raw, literals=True)
        except GateError as error:
            raise GateError("%s: %s (read_link rule)" % (rel, error)) from None
        if READ_LINK.search(code):
            found[rel] = code
    for rel in found:
        require(rel in (OPENAT, CHANNEL), "%s names read_link; only openat.rs defines it and channel.rs calls it "
                "(read_link rule)" % rel)
    definition, call = found.get(OPENAT, ""), found.get(CHANNEL, "")
    require(len(READ_LINK.findall(definition)) == 1 and READ_LINK_DEFINITION.search(definition),
            "%s does not name read_link exactly once, as its definition (read_link rule)" % OPENAT)
    require(len(READ_LINK.findall(call)) == 1 and READ_LINK_CALL.search(call),
            "%s does not name read_link exactly once, as the call read_link(\"exe\", ..) (read_link rule)" % CHANNEL)
    # R1-3: readlinkat, twice in openat.rs (the declaration in the extern block, the one call in read_link's body).
    for rel, raw in linked_sources(base):
        if rel != OPENAT:
            require(not READLINKAT.search(rust_code(raw, literals=True)),
                    "%s names readlinkat; only openat.rs declares it and calls it in read_link (read_link rule)" % rel)
    raw = (base / OPENAT).read_text(encoding="utf-8")
    code, kept = rust_code(raw), rust_code(raw, literals=True)
    message = "%s does not name readlinkat exactly twice, as its declaration and one call in read_link (read_link rule)"
    positions = [match.start() for match in READLINKAT.finditer(code)]
    require(len(positions) == 2 and len(READLINKAT.findall(kept)) == 2, message % OPENAT)
    declaration = READLINKAT_DECLARATION.search(code)
    blocks = [(block.end() - 1, block_end(code, block.end() - 1)) for block in EXTERN_BLOCK.finditer(code)]
    require(declaration and any(start < declaration.start() < end for start, end in blocks), message % OPENAT)
    named = declaration.start() + declaration.group(0).index("readlinkat")
    definition = READ_LINK_DEFINITION.search(code)
    opening = code.find("{", definition.end()) if definition else -1
    require(opening >= 0, message % OPENAT)
    body = (opening, block_end(code, opening))
    calls = [position for position in positions if position != named]
    require(named in positions and len(calls) == 1 and body[0] < calls[0] < body[1]
            and re.match(r"readlinkat\s*\(", code[calls[0]:]), message % OPENAT)
    return sum(len(READ_LINK.findall(code)) for code in found.values())


def pidfd_binding(rel: str, code: str, rule: str, required: bool = True) -> int:
    """HE-003A3 (DESIGN section 5, D3-1): the position of the one associated `type Pidfd = ..;` binding a file may
    hold, inside its `impl KernelReads for <its type>` block (`type Pidfd = PidFd;` in linux_os.rs, any one type in
    fake_kernel.rs); -1 for any other file, and (unless `required`) for a file without that block. More than one such
    block, or a block without exactly one such binding, refuses. The binding in linux_os.rs exposes gate-sys's PidFd,
    which creates no socket, from a LinuxKernelReads that exists only after open_after_seal(&Sealed)."""
    if rel not in PIDFD_TYPE:
        return -1
    header, binding = PIDFD_TYPE[rel]
    blocks = list(header.finditer(code))
    if not blocks and not required:
        return -1
    require(len(blocks) == 1, "%s does not hold exactly one KernelReads impl block (%s)" % (rel, rule))
    opening = blocks[0].end() - 1
    inside = [match for match in binding.finditer(code) if opening < match.start() < block_end(code, opening)]
    require(len(inside) == 1, "%s does not bind exactly one type Pidfd in its KernelReads impl (%s)" % (rel, rule))
    return inside[0].start()


def impl_headers(rel: str, code: str) -> list[tuple[int, str]]:
    """Each item-level impl header of a source (read without comments, literal contents emptied) as (position, its
    tokens joined by single spaces), from `impl` to the `{` or `;` at depth 0 of the STRUCT-ANGLE scanner. An item-level
    `impl` starts the file or follows `{`, `}`, `;`, an attribute's `]` or `unsafe`; `impl Trait` in a parameter or
    return type (after `:`, `(`, `,`, `<`, `&` or `->`) is a type, not an implementation."""
    headers = []
    for word in IMPL_WORD.finditer(code):
        before = code[:word.start()].rstrip()
        if before and before[-1] not in "{};]" and not re.search(r"\bunsafe$", before):
            continue
        end = bracket_scan(code, word.end(), "{;", "%s: an impl header the observation rules" % rel)[0]
        headers.append((word.start(), " ".join(HEADER_TOKEN.findall(code[word.start():end]))))
    return headers


def cfg_test_blocks(code: str) -> list[tuple[int, int]]:
    """The strict in-source test modules of a source read without comments (D3-2): `#[cfg(test)]` alone on its line,
    directly above `mod tests {`, with no other attribute on the line above it; each as (start, end) of the block."""
    blocks = []
    for match in CFG_TEST_LINE.finditer(code):
        before = code[:match.start()].rstrip()
        if before.endswith("]"):
            continue
        blocks.append((match.start(), block_end(code, match.end() - 1)))
    return blocks


def brace_depth(code: str, index: int) -> int:
    """The brace depth at `index` of a source read without comments and with literal contents emptied."""
    return code.count("{", 0, index) - code.count("}", 0, index)


def check_observation(base: Path) -> int:
    """HE-003A3 DESIGN sections 4-6 (D2-1, D2-5, D3-1, D3-2, D3-4) over the linked crates' non-test sources:
    - callers: each OBSERVATION_CALLERS word occurs (read without comments, literals kept) only as its one definition
      in its file and its exact calls in the calling file (exactly those, or at least one for open_fixed); the two
      root opens lie inside KernelRoots::open_after_seal's body;
    - implementations: every impl header naming WorkerObserver or KernelReads is one of OBSERVATION_IMPLS, in its file,
      each exactly once (no other, blanket, generic, primitive or path-qualified impl);
    - the fake kernel: fake_kernel, FakeKernel, convert_v3_config and convert_v4_config occur (read without comments,
      literal contents emptied) only in fake_kernel.rs, as lib.rs's one `pub mod fake_kernel;` and inside strict
      #[cfg(test)] mod tests blocks; fake_kernel.rs re-exports nothing, defines no struct but FakeKernel, no enum,
      union or trait, no impl but `impl FakeKernel` and `impl KernelReads for FakeKernel`, no type item but its one `type Pidfd`, and names neither
      KernelObserver nor WorkerObserver (no wrapper);
    - no linked source renames or aliases OBSERVATION_TYPES;
    - linux_os.rs: LinuxKernelReads's only fields are two KernelRoots, and the file names no static, thread_local! or
      once or lazy cell.
    The number of sources."""
    sources = linked_sources(base)
    rule = "observation rules"
    for rel in (OBSERVATION_RS, FAKE_KERNEL, EFFECT_GATE_LIB, LINUX_OS, OPENAT, GATE_MAIN):
        require((base / rel).is_file(), "%s is missing (%s)" % (rel, rule))
    kept, codes = {}, {}
    for rel, raw in sources:
        try:
            kept[rel], codes[rel] = rust_code(raw, literals=True), rust_code(raw)
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
    for word, home, definition, caller, calls, how in OBSERVATION_CALLERS:
        pattern = re.compile(r"\b%s\b" % word)
        for rel, code in kept.items():
            if rel not in (home, caller):
                require(not pattern.search(code), "%s names %s; only %s defines it and %s calls it (%s)"
                        % (rel, word, home, caller, rule))
        own = kept[home]
        require(len(pattern.findall(own)) == 1 and re.search(definition, own),
                "%s does not name %s exactly once, as its definition (%s)" % (home, word, rule))
        found = kept[caller]
        exact = [match for call in calls for match in call.finditer(found)]
        if how == "exactly":
            require(len(pattern.findall(found)) == len(calls) and len(exact) == len(calls)
                    and all(len(call.findall(found)) == 1 for call in calls),
                    "%s does not name %s exactly as its pinned calls (%s)" % (caller, word, rule))
        else:
            require(exact and len(pattern.findall(found)) == len(exact),
                    "%s names %s other than as a method call (%s)" % (caller, word, rule))
    definition = re.search(r"\bfn\s+open_after_seal\s*\(", kept[LINUX_OS])
    opening = kept[LINUX_OS].find("{", definition.end())
    body = (opening, block_end(kept[LINUX_OS], opening))
    for call in (CGROUP_ROOT_CALL, PROC_ROOT_CALL):
        position = call.search(kept[LINUX_OS]).start()
        require(body[0] < position < body[1], "%s opens a kernel root outside KernelRoots::open_after_seal (%s)"
                % (LINUX_OS, rule))
    seen = {header: 0 for header in OBSERVATION_IMPLS}
    for rel, code in codes.items():
        for _, header in impl_headers(rel, code):
            if not OBSERVATION_TRAITS.search(header):
                continue
            require(OBSERVATION_IMPLS.get(header) == rel, "%s holds the impl `%s`, not one of the observation's pinned "
                    "(trait, type) pairs (%s)" % (rel, header, rule))
            seen[header] += 1
    require(all(count == 1 for count in seen.values()), "the observation's impls are not each exactly once: %s (%s)"
            % (sorted(header for header, count in seen.items() if count != 1), rule))
    # HE-003A3 PR review round 1, R1-3 (carried to HE-004B1): the observers are pinned by path, not only by type name.
    # observation.rs defines no module outside its strict test module, Unobserved and KernelObserver each exactly once at
    # its top level, and its pinned impls lie at its top level, so no nested module holds a second observer type.
    own = codes[OBSERVATION_RS]
    for start, end in reversed(cfg_test_blocks(own)):
        own = own[:start] + " " + own[end:]
    require(not MODULE_ITEM.search(own), "%s defines a module outside its strict test module (%s, R1-3)"
            % (OBSERVATION_RS, rule))
    for name in OBSERVATION_HOME_TYPES:
        found = list(re.finditer(r"\b(?:struct|enum|union|type|trait)\s+%s\b" % name, own))
        require(len(found) == 1 and brace_depth(own, found[0].start()) == 0,
                "%s does not define %s exactly once at its top level (%s, R1-3)" % (OBSERVATION_RS, name, rule))
    for position, header in impl_headers(OBSERVATION_RS, own):
        require(header not in OBSERVATION_IMPLS or brace_depth(own, position) == 0,
                "%s holds `%s` below its top level (%s, R1-3)" % (OBSERVATION_RS, header, rule))
    for rel, code in codes.items():
        for pattern in OBSERVATION_ALIASES:
            require(not pattern.search(PATH_SPACE.sub("::", code)), "%s renames or aliases an observation type (%s)"
                    % (rel, rule))
        if rel == FAKE_KERNEL:
            continue
        rest = code
        if rel == EFFECT_GATE_LIB:
            require(len(FAKE_MOD.findall(rest)) == 1, "%s does not declare pub mod fake_kernel; exactly once (%s)"
                    % (rel, rule))
            rest = FAKE_MOD.sub(" ", rest, count=1)
        for start, end in reversed(cfg_test_blocks(rest)):
            rest = rest[:start] + " " + rest[end:]
        require(not FAKE_NAMES.search(rest), "%s names the fake kernel outside a strict #[cfg(test)] mod tests block "
                "(%s)" % (rel, rule))
    fake = codes[FAKE_KERNEL]
    require(not PUB_USE.search(fake) and not re.search(r"\buse\s+(?:self|super|crate)::fake_kernel\b", fake),
            "%s re-exports (%s)" % (FAKE_KERNEL, rule))
    require([match.group(0).split()[-1] for match in STRUCT_ITEM.finditer(fake)] == ["FakeKernel"],
            "%s defines a struct other than FakeKernel (%s)" % (FAKE_KERNEL, rule))
    require(not re.search(r"\b(?:enum|union|trait)\s+[A-Za-z_]", fake), "%s defines another type (%s)" % (FAKE_KERNEL, rule))
    require(sorted(header for _, header in impl_headers(FAKE_KERNEL, fake))
            == ["impl FakeKernel", "impl KernelReads for FakeKernel"],
            "%s holds an impl other than FakeKernel's two (%s)" % (FAKE_KERNEL, rule))
    exempt = pidfd_binding(FAKE_KERNEL, fake, rule)
    require([match.start() for match in TYPE_ITEM.finditer(fake)] == [exempt],
            "%s defines a type item other than its one type Pidfd (%s)" % (FAKE_KERNEL, rule))
    require(not re.search(r"\b(?:KernelObserver|WorkerObserver)\b", fake),
            "%s names an observer (a wrapper) (%s)" % (FAKE_KERNEL, rule))
    linux = codes[LINUX_OS]
    structs = [match for match in STRUCT_ITEM.finditer(linux) if match.group(0).split()[-1] == "LinuxKernelReads"]
    require(len(structs) == 1, "%s does not define LinuxKernelReads exactly once (%s)" % (LINUX_OS, rule))
    fields = struct_fields(linux, structs[0].end())
    require(len(fields) == 2 and all(ROOT_FIELD.fullmatch(field) for field in fields),
            "LinuxKernelReads's fields are not exactly two private KernelRoots (%s)" % rule)
    for pattern, name in LINUX_OS_STATE:
        require(not pattern.search(linux), "%s names %s (no cache for the observation's reads) (%s)" % (LINUX_OS, name, rule))
    return len(sources)


# --- HE-004D1: observer-sys's calls and NP-3, the capture wiring (DESIGN-D1 section 19) ---------------------------------

def observer_sources(base: Path, crates: tuple[str, ...] = (OBSERVER_CRATE, OBSERVER_SYS)) -> list[tuple[str, str]]:
    """(relative path, text) of every non-test source of crates/observer and observer-sys (or of `crates`)."""
    return [(path.relative_to(base).as_posix(), path.read_text(encoding="utf-8"))
            for crate in crates for path in sorted((base / crate / "src").rglob("*.rs"))]


def call_arguments(code: str, opening: int) -> list[str]:
    """The top-level arguments of the call whose `(` is at `opening` in a source read with literal contents emptied,
    each stripped (a trailing comma adds none)."""
    depth, start, arguments = 0, opening + 1, []
    for index in range(opening, len(code)):
        char = code[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                arguments.append(code[start:index].strip())
                return arguments[:-1] if arguments[-1] == "" else arguments
        elif char == "," and depth == 1:
            arguments.append(code[start:index].strip())
            start = index + 1
    raise GateError("a call without its closing parenthesis")


def body_of(code: str, definition: re.Pattern, what: str) -> tuple[int, int]:
    """(start, end) of the body of the one function `definition` finds in `code`; none or several refuse, naming
    `what`."""
    found = list(definition.finditer(code))
    require(len(found) == 1, "%s: not exactly one such function" % what)
    opening = code.find("{", found[0].end())
    require(opening >= 0, "%s: the function has no body" % what)
    return opening, block_end(code, opening)


def kernel_code(base: Path, rule: str) -> tuple[str, str, str]:
    """observer-sys's kernel.rs as (raw, code with literal contents emptied, code with literals kept), comments removed
    and the whitespace around `::` removed."""
    rel = OBSERVER_SYS_KERNEL
    require((base / rel).is_file(), "%s is missing (%s)" % (rel, rule))
    raw = (base / rel).read_text(encoding="utf-8")
    try:
        return raw, PATH_SPACE.sub("::", rust_code(raw)), PATH_SPACE.sub("::", rust_code(raw, literals=True))
    except GateError as error:
        raise GateError("%s: %s (%s)" % (rel, error, rule)) from None


def syscall_calls(code: str, rule: str) -> list[list[str]]:
    """The arguments of every call of the foreign item syscall in kernel.rs's code (literal contents emptied), after
    checking that the word occurs exactly once as its extern declaration and otherwise only as plain calls (G-D1-3)."""
    rel = OBSERVER_SYS_KERNEL
    blocks = [(block.end() - 1, block_end(code, block.end() - 1)) for block in EXTERN_BLOCK.finditer(code)]
    declarations, calls = 0, []
    for word in SYSCALL_WORD.finditer(code):
        before, after = code[:word.start()], code[word.end():]
        if re.match(r"\s*\(", after) and re.search(r"\bfn\s+$", before):
            require(any(start < word.start() < end for start, end in blocks),
                    "%s defines fn syscall( outside its extern block (%s)" % (rel, rule))
            declarations += 1
            continue
        require(re.match(r"\s*\(", after) and not re.search(r"(?:::|\.|\bas|\buse)\s*$", before),
                "%s names syscall other than as its extern declaration and plain calls (a reference, path, import or "
                "rename) (%s)" % (rel, rule))
        calls.append(call_arguments(code, code.index("(", word.end())))
    require(declarations == 1, "%s does not declare fn syscall( exactly once (%s)" % (rel, rule))
    return calls


def defined_once(code: str, name: str, value: int | None = None) -> bool:
    """Whether `name` is bound exactly once (a const, static or let) and, with `value`, as `const <name>: c_long =
    <value>;` (decimal, octal or hexadecimal, underscores allowed)."""
    bindings = re.findall(r"\b(?:const|static|let)\s+(?:mut\s+)?%s\b" % name, code)
    if len(bindings) != 1:
        return False
    if value is None:
        return True
    found = re.search(r"\bconst\s+%s\s*:\s*c_long\s*=\s*(0[xX][0-9A-Fa-f_]+|0[oO][0-7_]+|[0-9_]+)\s*;" % name, code)
    return bool(found) and int(found.group(1).replace("_", ""), 0) == value


def check_observer_sys_calls(base: Path) -> int:
    """HE-004D1 DESIGN-D1 sections 4.1 and 19 (G-D1-3, D1-6): kernel.rs's calls of syscall. The word syscall is its
    extern declaration once and otherwise only plain calls; every call has exactly seven arguments, the first one of the
    six SYS_ constants; each SYS_ constant is defined once in each target's numbers module with its pinned value, no
    other exists, and the names occur only there and as calls' first arguments (a shadowing let or const refuses);
    openat's flags (the fourth argument), ioctl's request (the third) and bpf's command (the second) are single named
    constants, the request FS_IOC_MEASURE_VERITY and the command one of the three BPF commands, each defined once with
    its pinned value. No other observer or observer-sys source names syscall or a SYS_ constant (R4-2). The number of
    calls."""
    rule = "observer-sys calls, G-D1-3"
    rel = OBSERVER_SYS_KERNEL
    raw, code, kept = kernel_code(base, rule)
    calls = syscall_calls(code, rule)
    names = set(SYS_NUMBERS["x86_64"])
    found = {}
    for module in NUMBERS_MODULE.finditer(kept):
        arch = module.group(1)
        require(arch not in found, "%s holds two numbers modules for %s (%s)" % (rel, arch, rule))
        body = kept[module.end():block_end(kept, module.end() - 1) - 1]
        numbers = {}
        for item in re.finditer(r"\bconst\s+(SYS_[A-Za-z0-9_]+)\s*:\s*c_long\s*=\s*([0-9_]+)\s*;", body):
            require(item.group(1) not in numbers, "%s defines %s twice for %s (%s)" % (rel, item.group(1), arch, rule))
            numbers[item.group(1)] = int(item.group(2).replace("_", ""))
        require(numbers == SYS_NUMBERS[arch], "%s's %s call numbers are %s, not the pinned %s (%s)"
                % (rel, arch, sorted(numbers.items()), sorted(SYS_NUMBERS[arch].items()), rule))
        found[arch] = numbers
    require(set(found) == set(SYS_NUMBERS), "%s does not define the call numbers in one numbers module per target (%s)"
            % (rel, rule))
    words = [match.group(0) for match in SYS_NAME.finditer(code)]
    require(set(words) <= names, "%s names %s, not one of the six calls' numbers (%s)"
            % (rel, sorted(set(words) - names), rule))
    require(len(re.findall(r"\bconst\s+SYS_", code)) == 2 * len(names) and not re.search(r"\b(?:let|static)\s+(?:mut\s+)?SYS_",
                                                                                          code),
            "%s binds a SYS_ name outside its numbers modules (a shadow) (%s)" % (rel, rule))
    require(len(words) == 2 * len(names) + len(calls),
            "%s names a SYS_ constant other than in its definitions and as a call's first argument (%s)" % (rel, rule))
    for arguments in calls:
        require(len(arguments) == 7, "%s calls syscall with %d arguments, not seven (%s)" % (rel, len(arguments), rule))
        number = arguments[0]
        require(number in names, "%s calls syscall with the number %r, not one of the six SYS_ constants (%s)"
                % (rel, number[:40], rule))
        if number in SYS_CHECKED:
            value = arguments[SYS_CHECKED[number]]
            require(re.fullmatch(r"[A-Za-z_]\w*", value), "%s's %s call passes %r in its checked position, not a named "
                    "constant (%s)" % (rel, number, value[:40], rule))
            allowed = {"SYS_OPENAT": OPEN_FLAG_SETS, "SYS_IOCTL": tuple(IOCTL_REQUESTS), "SYS_BPF": tuple(BPF_COMMANDS)}
            require(value in allowed[number], "%s's %s call passes %s, not one of %s (%s)"
                    % (rel, number, value, ", ".join(allowed[number]), rule))
    for name, value in list(IOCTL_REQUESTS.items()) + list(BPF_COMMANDS.items()):
        require(defined_once(code, name, value), "%s does not define %s once as %#x (%s)" % (rel, name, value, rule))
    for other, text in observer_sources(base):
        if other == rel:
            continue
        try:
            other_code = rust_code(text)
        except GateError as error:
            raise GateError("%s: %s (%s)" % (other, error, rule)) from None
        require(not SYSCALL_WORD.search(other_code) and not SYS_NAME.search(other_code),
                "%s names syscall or a SYS_ constant; only %s calls the foreign item (%s)" % (other, rel, rule))
    return len(calls)


def check_observer_read_only(base: Path) -> int:
    """HE-004D1 DESIGN-D1 sections 4.5, 9.4 and 19 (G-D1-4, NP-3): in kernel.rs every openat call's flags are one of the
    four named sets, each defined once from the read-only flags only and carrying its compile-time assert against the
    OBSERVER row's write-and-create mask 0x400643; kernel.rs's cgroup file names (its dotted string literals) are
    exactly the seven of section 4.5, each once; no observer or observer-sys source names freeze (raw text, so
    "cgroup.freeze" too); and observer-sys's code names no write, Write or write_all. The number of openat calls."""
    rule = "observer read-only rule, G-D1-4 (NP-3)"
    rel = OBSERVER_SYS_KERNEL
    raw, code, kept = kernel_code(base, rule)
    for other, text in observer_sources(base):
        require(not FREEZE_WORD.search(text), "%s names freeze (%s)" % (other, rule))
    for name in OPEN_FLAG_SETS:
        definitions = list(re.finditer(r"\bconst\s+%s\s*:\s*c_long\s*=\s*([^;]*);" % name, code))
        require(len(definitions) == 1 and defined_once(code, name), "%s does not define %s exactly once (%s)"
                % (rel, name, rule))
        terms = [term.strip() for term in definitions[0].group(1).split("|")]
        require(all(term in READ_ONLY_FLAGS for term in terms), "%s's %s is built from %s, not only the read-only flags "
                "%s (%s)" % (rel, name, " | ".join(terms), ", ".join(READ_ONLY_FLAGS), rule))
        squeezed = "".join(code.split())
        asserts = squeezed.count("const_:()=assert!(%s&%s==0);" % (name, WRITE_MASK))
        require(asserts == 1, "%s lacks %s's compile-time assert against %s (%s)" % (rel, name, WRITE_MASK, rule))
    opens = [arguments for arguments in syscall_calls(code, rule) if arguments[:1] == ["SYS_OPENAT"]]
    for arguments in opens:
        require(len(arguments) > 3 and arguments[3] in OPEN_FLAG_SETS, "%s opens with %r, not one of the named sets %s "
                "(%s)" % (rel, arguments[3][:40] if len(arguments) > 3 else "", ", ".join(OPEN_FLAG_SETS), rule))
    names = DOTTED_NAME.findall(kept)
    require(sorted(names) == sorted(CGROUP_FILE_NAMES), "%s's cgroup file names are %s, not exactly the seven %s, each once "
            "(%s)" % (rel, sorted(names), ", ".join(CGROUP_FILE_NAMES), rule))
    for other, text in observer_sources(base):
        if other.startswith(OBSERVER_SYS + "/"):
            try:
                other_code = rust_code(text)
            except GateError as error:
                raise GateError("%s: %s (%s)" % (other, error, rule)) from None
            require(not WRITE_WORDS.search(other_code), "%s names write, Write or write_all (%s)" % (other, rule))
    return len(opens)


def check_observer_capture_callers(base: Path) -> int:
    """HE-004D1 DESIGN-D1 sections 17.3 and 19 (G-D1-6, D1-12, R2-1): among crates/observer's sources only
    linux_capture.rs names observer_sys (raw text); linux_capture.rs re-exports nothing and no pub fn, type, const or
    static, pub struct field or pub enum variant of it names an observer-sys type (the R1-3 socket-item shape); read
    without comments and with the whitespace around `::` removed, LinuxCapture::new occurs only as the one call
    `LinuxCapture::new(sealed)` inside main.rs's serve, `impl LinuxCapture` (with its `fn new(`) and `struct
    LinuxCapture` only in linux_capture.rs, and LinuxCapture is renamed or aliased nowhere. HE-004D2 (G-D2-11, R1-5): the
    constructor is counted in its qualified forms too (`<LinuxCapture>::new`, `< LinuxCapture >::new`). HE-004D2 PR review
    round 2 (R2-1): LinuxWire is renamed or aliased nowhere either, and a parenthesised aliased type counts. Round 3
    (R3-1): no `type` item names either type, with any whitespace (a parenthesised, defaulted, where-clause or projected
    alias), and each type is named in code only in its own file (linux_capture.rs, linux_net.rs) and inside main.rs's fn
    serve. The number of sources."""
    rule = "capture callers, G-D1-6"
    sources = observer_sources(base, (OBSERVER_CRATE,))
    for rel in (OBSERVER_LINUX_CAPTURE, OBSERVER_MAIN):
        require((base / rel).is_file(), "%s is missing (%s)" % (rel, rule))
    for rel, raw in sources:
        require(rel == OBSERVER_LINUX_CAPTURE or not re.search(r"\bobserver_sys\b", raw),
                "%s names observer_sys; only %s does (%s)" % (rel, OBSERVER_LINUX_CAPTURE, rule))
        try:
            code = PATH_SPACE.sub("::", rust_code(raw))
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
        # R2-1: LinuxWire as well, so serve's one naming of each type is its one counted construction (an alias elsewhere
        # in the crate would let serve construct it again under another name; serve's own control flow is R5-1's).
        # R3-1: a `type` item naming either type anywhere up to its `;` is an alias, whatever its whitespace, bounds,
        # defaults or projection. R4-1: the item is read to its `;` at bracket depth 0 (item_text), so a `;` inside an
        # array type or a block does not end it early.
        try:
            type_items = [item_text(code, found.start(), "type") for found in re.finditer(r"\btype\b", code)]
        except GateError:
            raise GateError("%s holds a type item the alias rule cannot read (%s)" % (rel, rule)) from None
        for constructed in ("LinuxCapture", "LinuxWire"):
            named = re.compile(r"\b%s\b" % constructed)
            require(not re.search(r"\b{0}\s+as\b|\bas\s+{0}\b".format(constructed), code)
                    and not any(named.search(text) for text in type_items),
                    "%s renames or aliases %s (%s)" % (rel, constructed, rule))
        calls = list(LINUX_CAPTURE_NEW.finditer(code))
        impls = list(re.finditer(r"\bimpl\s+LinuxCapture\s*\{", code))
        structs = list(re.finditer(r"\bstruct\s+LinuxCapture\b", code))
        if rel == OBSERVER_MAIN:
            serve = body_of(code, FN_SERVE, "%s's fn serve (%s)" % (rel, rule))
            exact = list(re.finditer(r"\bLinuxCapture::new\(\s*sealed\s*\)", code))
            require(len(calls) == 1 and len(exact) == 1 and exact[0].start() == calls[0].start()
                    and serve[0] < calls[0].start() < serve[1],
                    "%s does not call LinuxCapture::new exactly once, as LinuxCapture::new(sealed) in serve (%s)"
                    % (rel, rule))
        else:
            require(not calls, "%s names LinuxCapture::new; only main.rs's serve calls it (%s)" % (rel, rule))
        if rel == OBSERVER_LINUX_CAPTURE:
            require(len(impls) == 1 and len(structs) == 1, "%s does not define LinuxCapture and its impl exactly once (%s)"
                    % (rel, rule))
            opening = impls[0].end() - 1
            require(re.search(r"\bfn\s+new\s*\(", code[opening:block_end(code, opening)]),
                    "%s's impl LinuxCapture has no fn new (%s)" % (rel, rule))
            require(not PUB_USE.search(code), "%s re-exports with pub use (%s)" % (rel, rule))
            check_observer_sys_items(rel, raw, code, rule)
        else:
            require(not impls and not structs, "%s defines LinuxCapture or its inherent impl; only %s does (%s)"
                    % (rel, OBSERVER_LINUX_CAPTURE, rule))
        # R3-1: each type is named in code only in its own file and inside main.rs's serve (its import and its one
        # construction), which also closes a generic default or projection naming it in any other file.
        for constructed, home in (("LinuxCapture", OBSERVER_LINUX_CAPTURE), ("LinuxWire", OBSERVER_LINUX_NET)):
            if rel == home:
                continue
            named = [found.start() for found in re.finditer(r"\b%s\b" % constructed, code)]
            if rel == OBSERVER_MAIN:
                serve = body_of(code, FN_SERVE, "%s's fn serve (%s)" % (rel, rule))
                named = [at for at in named if not serve[0] < at < serve[1]]
            require(not named, "%s names %s outside %s and main.rs's serve (%s, R3-1)" % (rel, constructed, home, rule))
    return len(sources)


def check_observer_sys_items(rel: str, raw: str, code: str, rule: str) -> None:
    """The R1-3 shape for linux_capture.rs (G-D1-6): no pub fn signature, type, const or static, pub struct field or pub
    enum variant names an observer-sys item (by a qualified path, an imported module or an imported name)."""
    modules, items = {"observer_sys"}, {}
    for path, rename in source_uses(rel, raw):
        if path[0] != "observer_sys":
            continue
        require(path[-1] != "*", "%s imports a glob of observer-sys (%s)" % (rel, rule))
        if path[-1] == "self":
            modules.add(rename or path[-2])
        else:
            items[rename or path[-1]] = path[-1]

    def hazards(text: str) -> list[str]:
        named = set()
        for module in modules:
            named |= set(re.findall(r"(?<!::)\b%s::(\w+)" % re.escape(module), text))
        named |= {original for binding, original in items.items() if re.search(r"(?<!::)\b%s\b" % re.escape(binding), text)}
        return sorted(named)

    for item in PUB_ITEM.finditer(code):
        found = hazards(item_text(code, item.start(), item.group(1)))
        require(not found, "%s has a pub item naming observer-sys's items %s (%s)" % (rel, found, rule))
    for struct in STRUCT_ITEM.finditer(code):
        for field in struct_fields(code, struct.end()):
            if re.match(r"\s*(?:#\s*\[[^\]]*\]\s*)*pub\b", field):
                found = hazards(field)
                require(not found, "%s has a pub field naming observer-sys's items %s (%s)" % (rel, found, rule))
    for enum in PUB_ENUM.finditer(code):
        for types in enum_variant_types(code, enum.end()):
            found = hazards(types)
            require(not found, "%s has a pub enum variant naming observer-sys's items %s (%s)" % (rel, found, rule))


def check_observer_links(base: Path) -> int:
    """HE-004D1 DESIGN-D1 sections 4.5, 9.1 and 19 (G-D1-7, R2-6): in kernel.rs (read without comments, literals kept)
    link_text is named once, as its definition; ProcLink has five variants and its name table exactly the five names
    exe, ns/user, ns/mnt, ns/pid and ns/net; own_pid is named once, as its definition; their one helper link_at is
    named three times, its definition, the call on ProcLink's name inside link_text and the call on the proc root's
    `self` link inside own_pid. Among the observer's and observer-sys's other sources only linux_capture.rs names
    link_text and own_pid, as method calls. gate-sys's read_link and readlinkat rules stay as they are. The number of
    link reads."""
    rule = "link reads, G-D1-7"
    rel = OBSERVER_SYS_KERNEL
    raw, code, kept = kernel_code(base, rule)
    for word in ("link_text", "own_pid"):
        require(len(re.findall(r"\b%s\b" % word, kept)) == 1 and re.search(r"\bfn\s+%s\s*\(" % word, kept),
                "%s does not name %s exactly once, as its definition (%s)" % (rel, word, rule))
    enum = re.search(r"\benum\s+ProcLink\s*\{", code)
    require(enum, "%s defines no enum ProcLink (%s)" % (rel, rule))
    variants = re.findall(r"[A-Za-z_]\w*", code[enum.end():block_end(code, enum.end() - 1) - 1])
    require(len(variants) == len(PROC_LINK_NAMES), "%s's ProcLink has %d variants, not %d (%s)"
            % (rel, len(variants), len(PROC_LINK_NAMES), rule))
    table = list(re.finditer(r"\bimpl\s+ProcLink\s*\{", kept))
    require(len(table) == 1, "%s does not hold exactly one impl ProcLink (%s)" % (rel, rule))
    opening = table[0].end() - 1
    literals = re.findall(r'"([^"\\]*)"', kept[opening:block_end(kept, opening)])
    require(sorted(literals) == sorted(PROC_LINK_NAMES), "%s's ProcLink names are %s, not exactly %s (%s)"
            % (rel, sorted(literals), ", ".join(PROC_LINK_NAMES), rule))
    require(len(re.findall(r"\blink_at\b", kept)) == 3 and re.search(r"\bfn\s+link_at\s*\(", kept),
            "%s does not name link_at exactly as its definition and its two calls (%s)" % (rel, rule))
    for function, call in (("link_text", LINK_TEXT_CALL), ("own_pid", OWN_PID_CALL)):
        start, end = body_of(kept, re.compile(r"\bfn\s+%s\s*\(" % function), "%s's fn %s (%s)" % (rel, function, rule))
        found = list(call.finditer(kept))
        require(len(found) == 1 and start < found[0].start() < end, "%s's %s does not read exactly its one pinned link "
                "(%s)" % (rel, function, rule))
    calls = 0
    for other, text in observer_sources(base):
        if other == rel:
            continue
        try:
            other_kept = rust_code(text, literals=True)
        except GateError as error:
            raise GateError("%s: %s (%s)" % (other, error, rule)) from None
        for word in ("link_text", "own_pid"):
            named = len(re.findall(r"\b%s\b" % word, other_kept))
            if other == OBSERVER_LINUX_CAPTURE:
                method_calls = len(re.findall(r"\.\s*%s\s*\(" % word, other_kept))
                require(named and named == method_calls, "%s names %s other than as a method call (%s)"
                        % (other, word, rule))
                calls += method_calls
            else:
                require(not named, "%s names %s; only %s calls it (%s)" % (other, word, OBSERVER_LINUX_CAPTURE, rule))
    return calls


def function_bodies(code: str) -> list[tuple[str, int, int, int]]:
    """Each function with a body in a source read without comments and with literal contents emptied: (its name, the
    start of `fn`, its body's opening brace, the index after its closing brace). Extern declarations end with `;`."""
    found = []
    for match in re.finditer(r"\bfn\s+([A-Za-z_]\w*)", code):
        depth, index = 0, match.end()
        while index < len(code):
            char = code[index]
            if char in "([":
                depth += 1
            elif char in ")]":
                depth -= 1
            elif depth == 0 and char in "{;":
                break
            index += 1
        if index < len(code) and code[index] == "{":
            found.append((match.group(1), match.start(), index, block_end(code, index)))
    return found


def check_observer_sys_names(base: Path) -> int:
    """HE-004D1 PR review round 1, R1-2 (G-D1-3, G-D1-4, G-D1-7): the names the observer-sys pins read cannot be rebound
    in kernel.rs (read without comments, literal contents emptied, the whitespace around `::` removed). No use declaration
    renames (`use .. as`); no function body holds an item (BODY_ITEM: fn, const, static, use, impl, mod, struct, enum,
    union, trait, type, extern, macro_rules or macro); each of the four flag sets occurs exactly in its definition, its
    assert and the openat calls passing it, and the verity request and each BPF command exactly in its definition and
    the calls passing it (counted as G-D1-3 counts the SYS_ names); and on the link-read path (LINK_PATH_NAMES) the
    free function `name` and `link_at` are named exactly as pinned in `link_text`, `own_pid` and `link_at`, whose `let`
    patterns and closure parameters bind no name kernel.rs defines at its top level. PR review round 2, R2-2: the
    no-rename rule covers every observer-sys source (lib.rs's re-exports included). The number of function bodies."""
    rule = "observer-sys pinned names, R1-2"
    rel = OBSERVER_SYS_KERNEL
    raw, code, kept = kernel_code(base, rule)
    # PR review round 2, R2-2: no renaming use (a `pub use .. as` re-export included) in any observer-sys source.
    for source, text in observer_sources(base, (OBSERVER_SYS,)):
        for path, rename in source_uses(source, text):
            require(rename is None, "%s renames %s as %s in a use declaration (%s)" % (source, "::".join(path), rename, rule))
    bodies = function_bodies(code)
    for function, _, opening, end in bodies:
        item = BODY_ITEM.search(code, opening + 1, end - 1)
        require(not item, "%s holds an item (%s) inside fn %s's body (%s)" % (rel, item.group(0) if item else "", function,
                                                                          rule))
    calls = syscall_calls(code, rule)
    counted = [(name, 2, "SYS_OPENAT", 3) for name in OPEN_FLAG_SETS]
    counted += [(name, 1, "SYS_IOCTL", 2) for name in IOCTL_REQUESTS]
    counted += [(name, 1, "SYS_BPF", 1) for name in BPF_COMMANDS]
    for name, fixed, number, position in counted:
        passed = sum(1 for arguments in calls if arguments[:1] == [number] and len(arguments) > position
                     and arguments[position] == name)
        found = len(re.findall(r"\b%s\b" % name, code))
        require(found == fixed + passed, "%s names %s %d times, not exactly %d (its definition%s and the %d calls passing "
                "it) (%s)" % (rel, name, found, fixed + passed, " and assert" if fixed == 2 else "", passed, rule))
    require(len(re.findall(r"\blink_at\b", code)) == 3, "%s does not name link_at exactly as its definition and its two "
            "calls (%s)" % (rel, rule))
    top = {name for name in re.findall(r"\b(?:const|static)\s+(?:mut\s+)?([A-Za-z_]\w*)\s*:", code) if name != "_"}
    top |= {match.group(1) for match in re.finditer(r"\bfn\s+([A-Za-z_]\w*)", code) if brace_depth(code, match.start()) == 0}
    top |= {"syscall"}
    free = [match.start() for match in re.finditer(r"\bfn\s+name\s*\(", code) if brace_depth(code, match.start()) == 0]
    require(len(free) == 1, "%s does not define the free fn name exactly once at its top level (%s)" % (rel, rule))
    for function, (free_calls, method_calls, plain) in LINK_PATH_NAMES.items():
        spans = [(start, opening, end) for name, start, opening, end in bodies if name == function]
        require(len(spans) == 1, "%s does not define fn %s exactly once (%s)" % (rel, function, rule))
        start, opening, end = spans[0]
        body = code[opening + 1:end - 1]
        words = [match for match in re.finditer(r"\bname\b", body)]
        found = (sum(1 for match in words if re.match(r"\s*\(", body[match.end():])
                     and not re.search(r"\.\s*$", body[:match.start()])),
                 sum(1 for match in words if re.match(r"\s*\(", body[match.end():]) and re.search(r"\.\s*$", body[:match.start()])),
                 sum(1 for match in words if not re.match(r"\s*\(", body[match.end():])))
        require(found == (free_calls, method_calls, plain), "%s's %s names `name` as %d calls, %d method calls and %d other "
                "words, not %d, %d and %d (%s)" % (rel, function, *found, free_calls, method_calls, plain, rule))
        signature = code[start:opening]
        require(len(re.findall(r"\bname\b", signature)) == (1 if plain else 0),
                "%s's %s binds `name` in its signature other than as pinned (%s)" % (rel, function, rule))
        bound = []
        for word in re.finditer(r"\blet\b", body):
            bound += re.findall(r"[A-Za-z_]\w*", let_pattern(body, word.end()))
        for closure in re.finditer(r"(?:(?<=[(,=])|(?<=\bmove))\s*\|([^|]*)\|", body):
            bound += re.findall(r"[A-Za-z_]\w*", closure.group(1))
        shadowed = sorted(set(bound) & top)
        require(not shadowed, "%s's %s binds %s, which kernel.rs defines at its top level (%s)"
                % (rel, function, ", ".join(shadowed), rule))
    return len(bodies)


def pinned_text(kept: str, function: str, rule: str) -> str:
    """The one function `function` of a source read without comments and with literals kept, from its visibility (the
    text after the previous item's `}`, `;` or the enclosing `{`) to its closing brace, as LINK_TOKEN tokens joined by
    single spaces."""
    spans = [span for span in function_bodies(kept) if span[0] == function]
    require(len(spans) == 1, "%s: not exactly one fn %s (%s)" % (OBSERVER_SYS_KERNEL, function, rule))
    _, start, _, end = spans[0]
    prefix = max(kept.rfind("}", 0, start), kept.rfind(";", 0, start), kept.rfind("{", 0, start)) + 1
    return " ".join(LINK_TOKEN.findall(kept[prefix:end]))


def check_observer_link_pins(base: Path) -> int:
    """HE-004D1 PR review round 2, R2-1 (G-D1-7): kernel.rs's `link_text`, `own_pid` and `link_at`, signatures and bodies,
    equal their pinned token texts (LINK_PATH_PINS) after whitespace normalisation; any edit refuses. The number of
    pinned functions."""
    rule = "link-read path pinned, R2-1"
    rel = OBSERVER_SYS_KERNEL
    _, _, kept = kernel_code(base, rule)
    for function, pinned in LINK_PATH_PINS.items():
        require(pinned_text(kept, function, rule) == pinned,
                "%s's fn %s differs from its pinned signature and body (%s)" % (rel, function, rule))
    return len(LINK_PATH_PINS)


def check_observer_sys_pins(base: Path) -> int:
    """HE-004D1 PR review round 3, R3-1: every OBSERVER_SYS_PINS file is present, not a symlink, and byte-exact (its
    sha256 equals its pin). The number of pinned files."""
    for rel, expected in OBSERVER_SYS_PINS.items():
        path = base / rel
        require(path.is_file() and not path.is_symlink(), "%s is missing or a symlink (observer-sys pin, R3-1)" % rel)
        require(sha256(path.read_bytes()) == expected, "%s differs from its pinned bytes (observer-sys pin, R3-1)" % rel)
    return len(OBSERVER_SYS_PINS)


def check_observer_home_pins(base: Path) -> int:
    """HE-004D2 owner decision Q-D2-END (a): every OBSERVER_HOME_PINS file is present, not a symlink, and byte-exact (its
    sha256 equals its pin). The number of pinned files."""
    for rel, expected in OBSERVER_HOME_PINS.items():
        path = base / rel
        require(path.is_file() and not path.is_symlink(), "%s is missing or a symlink (constructor home pin, Q-D2-END)" % rel)
        require(sha256(path.read_bytes()) == expected,
                "%s differs from its pinned bytes (constructor home pin, Q-D2-END)" % rel)
    return len(OBSERVER_HOME_PINS)


def check_i01b_contracts(base: Path) -> int:
    """HE-004-I01B1 G-I01B-2 (DESIGN-I01B rev 3 sections 2 and 6, DESIGN-I01B1 rev 2 section 4): edge record v10's rows
    69-72 (I01B_EDGE_V10_ROWS). Each file is registered in CONTRACTS at its row's sha256; it is present, a regular file
    and not a symlink, of mode 100644 (no execute bit), and its bytes have that sha256; contracts/PROVENANCE.md holds
    exactly one provenance line for it (the file, `from` its provider path, its sha256 and `<length> bytes`, in the
    section's form), with its row's provider path and sha256 and its length; and it is not embedded: it is not in
    OBSERVER_EMBEDDED_CONTRACTS, and
    no crate source under crates/*/src holds an include_bytes! or include_str! literal that resolves to it. The number of
    files.

    HE-004-I01B4 (DESIGN-I01B4 rev 2 section 5): the same rule over edge record v11's rows 73-79 (I01B_EDGE_V11_ROWS),
    each refusal naming its record (v10 or v11) and row; the embedding refusal covers both tables. 4 + 7 = 11 files."""
    rule = "the I01 digest contract files, G-I01B-2"
    provenance_path = base / "contracts/PROVENANCE.md"
    require(provenance_path.is_file() and not provenance_path.is_symlink(),
            "contracts/PROVENANCE.md is missing or a symlink (%s)" % rule)
    provenance = provenance_path.read_text(encoding="utf-8")
    tables = (("v10", I01B_EDGE_V10_ROWS), ("v11", I01B_EDGE_V11_ROWS))
    for record, rows in tables:
        for rel, (row, provider, expected) in rows.items():
            require(CONTRACTS.get(rel) == expected,
                    "%s is not registered at edge record %s's row %d sha256 (%s)" % (rel, record, row, rule))
            path = base / rel
            require(path.is_file() and not path.is_symlink(), "%s is missing or a symlink (%s)" % (rel, rule))
            require(not path.stat().st_mode & 0o111, "%s is not mode 100644 (%s)" % (rel, rule))
            data = path.read_bytes()
            require(sha256(data) == expected, "%s differs from edge record %s's row %d (%s)" % (rel, record, row, rule))
            lines = re.findall(r"(?m)^- `%s` from `([^`]*)`, sha256 `([0-9a-f]{64})`, (\d+) bytes$" % re.escape(rel),
                               provenance)
            require(lines == [(provider, expected, str(len(data)))],
                    "%s has not exactly one PROVENANCE.md line with its provider path, sha256 and length (%s)"
                    % (rel, rule))
            require(rel not in OBSERVER_EMBEDDED_CONTRACTS, "%s is embedded (%s)" % (rel, rule))
    held = {rel for _, rows in tables for rel in rows}
    for path in sorted((base / "crates").glob("*/src/**/*.rs")):
        source = path.relative_to(base).as_posix()
        for literal in OBSERVER_INCLUDE_FORM.findall(path.read_text(encoding="utf-8")):
            target = posixpath.normpath(posixpath.join(posixpath.dirname(source), literal))
            require(target not in held, "%s embeds %s (%s)" % (source, target, rule))
    return len(held)


def i01b4_folded(name: str) -> str:
    """G-I01B4-1's reading of a name: casefolded, with underscores and hyphens removed."""
    return name.casefold().replace("_", "").replace("-", "")


def check_i01b4_replay_scope(base: Path) -> int:
    """HE-004-I01B4 G-I01B4-1, the absence clause (DESIGN-I01B4 rev 2 section 5; Q-I01B4-5; the section review's I4D-1
    and I4D-2): R10 replays the I01 digest contract v2's 321 checks and runs no profile v2 validator.
    - (a) No CONTRACTS path and no file or directory under contracts/ has the basename profile.schema.json (casefolded),
      and no CONTRACTS digest and no file under contracts/ is profile v2's schema by its sha256.
    - Every .rs file under crates/*/src and crates/*/tests is read without comments, literals kept (rust_code; one it
      cannot lex refuses).
    - (b) Its include_bytes! and include_str! literals resolve against its directory (posixpath.normpath, as
      check_i01b_contracts resolves them): exactly one, in the digest replay (I01B4_ROW79_READER), resolves to row
      79's file, and none in any other source; row 79's file name occurs in the digest replay only in that literal,
      and in no other source (a concat! form or a runtime read included).
    - (c) No fn or mod is named validate_profile or precondition, or has profile_v2 in its name.
    - (c1) No fn, mod, struct, enum, trait, type, const, static or macro_rules identifier, a leading r# stripped and
      read with i01b4_folded, is validateprofile, precondition or preconditions, or contains proxyprofilev2.
    - (c2) No part of a source's path below its crate (each directory, and the file's stem), read with i01b4_folded,
      contains profilev2 unless it also contains nativeprofile.
    - (c3) No source but the digest replay holds one of row 79's 28 distinct negative expect texts (read from the
      vendored file) or profile v2's schema sha256.
    The number of crate sources read."""
    rule = "the replay scope, G-I01B4-1"
    for rel, digest in CONTRACTS.items():
        require(posixpath.basename(rel).casefold() != PROFILE_V2_SCHEMA_NAME,
                "CONTRACTS registers %s, profile v2's schema by name (%s)" % (rel, rule))
        require(digest != PROFILE_V2_SCHEMA_SHA256, "CONTRACTS registers %s at profile v2's schema sha256 (%s)" % (rel, rule))
    for path in sorted((base / "contracts").rglob("*")):
        rel = path.relative_to(base).as_posix()
        require(path.name.casefold() != PROFILE_V2_SCHEMA_NAME, "%s is profile v2's schema by name (%s)" % (rel, rule))
        if path.is_file():
            require(sha256(path.read_bytes()) != PROFILE_V2_SCHEMA_SHA256,
                    "%s holds profile v2's schema bytes (%s)" % (rel, rule))
    try:
        negatives = json.loads((base / I01B4_ROW79).read_text(encoding="utf-8"))["negative"]
        texts = sorted({row["expect"] for row in negatives})
    except (OSError, ValueError, KeyError, TypeError):
        raise GateError("%s has no readable negative expect texts (%s)" % (I01B4_ROW79, rule)) from None
    require(len(texts) == I01B4_ROW79_TEXTS and all(type(text) is str and text for text in texts),
            "%s does not hold %d distinct negative expect texts (%s)" % (I01B4_ROW79, I01B4_ROW79_TEXTS, rule))
    file_name = posixpath.basename(I01B4_ROW79)
    sources = sorted((base / "crates").glob("*/src/**/*.rs")) + sorted((base / "crates").glob("*/tests/**/*.rs"))
    reader_includes = 0
    for path in sources:
        rel = path.relative_to(base).as_posix()
        try:
            code = rust_code(path.read_text(encoding="utf-8"), literals=True)
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
        reader = rel == I01B4_ROW79_READER
        targets = [posixpath.normpath(posixpath.join(posixpath.dirname(rel), literal))
                   for literal in OBSERVER_INCLUDE_FORM.findall(code)]
        includes = targets.count(I01B4_ROW79)
        require(reader or not includes, "%s includes %s, which only %s may (%s)" % (rel, I01B4_ROW79, I01B4_ROW79_READER,
                                                                                    rule))
        if reader:
            reader_includes = includes
            require(code.count(file_name) == includes,
                    "%s names %s other than in its include literal (%s)" % (rel, file_name, rule))
        else:
            require(file_name not in code, "%s names %s (%s)" % (rel, file_name, rule))
        for kind, macro, name in I01B4_ITEM.findall(code):
            kind = kind or macro
            require(kind not in ("fn", "mod") or (name not in I01B4_FN_MOD_NAMES and I01B4_FN_MOD_PART not in name),
                    "%s declares %s %s, a profile v2 validator's name (%s, clause (c))" % (rel, kind, name, rule))
            folded = i01b4_folded(name)
            require(folded not in I01B4_ITEM_NAMES and I01B4_ITEM_PART not in folded,
                    "%s declares %s %s, a profile v2 validator's name (%s, clause (c1))" % (rel, kind, name, rule))
        for part in rel.split("/")[2:]:
            folded = i01b4_folded(part[:-3] if part.endswith(".rs") else part)
            require(I01B4_PATH_PART not in folded or I01B4_PATH_EXEMPT in folded,
                    "%s is named after profile v2 (%s, clause (c2))" % (rel, rule))
        if not reader:
            for text in texts:
                require(text not in code, "%s holds row 79's negative text %r (%s, clause (c3))" % (rel, text, rule))
            require(PROFILE_V2_SCHEMA_SHA256 not in code,
                    "%s holds profile v2's schema sha256 (%s, clause (c3))" % (rel, rule))
    require(reader_includes == 1, "%s does not include %s exactly once (%s)" % (I01B4_ROW79_READER, I01B4_ROW79, rule))
    return len(sources)


def casefold_siblings(directory: str, entries: list[str], names: set[str], rule: str) -> None:
    """HE-004-I01B1 R-B3-PIN, I1D-10's casefold clause over one directory's listing (entry names, so the clause is
    exercised on any file system; PR review round 1, R1-4): an entry whose casefold equals a guarded name's, other than
    that name itself, refuses."""
    folded = {name.casefold(): name for name in names}
    for entry in sorted(entries):
        name = folded.get(entry.casefold())
        require(name is None or entry == name, "%s/%s casefolds to the guarded name %s (%s, I1D-10)"
                % (directory, entry, name, rule))


def check_i01b_guarded_pins(base: Path) -> int:
    """HE-004-I01B1 R-B3-PIN (DESIGN-I01B1 rev 2 section 1; the section review's I1D-3 and I1D-10), in
    check_observer_home_pins' form:
    - every I01B_GUARDED_PINS file is present, a regular file and not a symlink, and byte-exact (its sha256 equals its
      pin);
    - every I01B_ABSENT path has no directory entry (a dangling symlink, an empty file or a directory refuses);
    - no entry of a guarded file's directory casefolds to a guarded name (the pinned, absent and home-pinned socket
      files) other than that name itself;
    - each guarded module is declared in its crate's lib.rs exactly once, in file form, as a line-anchored `pub mod
      <name>;` (a cfg attribute before it aside), and no source of either crate holds an inline `mod <name> {`, so no
      inline module can orphan a pinned file.
    The sources are read without comments, literal contents emptied and the whitespace around `::` removed. The number
    of guarded entries (six pins and one absence in HE-004-I01B1 and I01B2; seven pins from HE-004-I01B3, whose
    i01_answer.rs absence became its pin, so I01B_ABSENT is empty)."""
    rule = "guarded pin, R-B3-PIN"
    for rel, expected in I01B_GUARDED_PINS.items():
        path = base / rel
        require(path.is_file() and not path.is_symlink(), "%s is missing or a symlink (%s)" % (rel, rule))
        require(sha256(path.read_bytes()) == expected, "%s differs from its pinned bytes (%s)" % (rel, rule))
    for rel in I01B_ABSENT:
        path = base / rel
        require(not path.is_symlink() and not path.exists(),
                "%s exists; it stays absent until HE-004-I01B3 pins it (%s)" % (rel, rule))
    guarded = list(I01B_GUARDED_PINS) + list(I01B_ABSENT) + [rel for rel in OBSERVER_HOME_PINS
                                                             if rel in (OBSERVER_LINUX_NET, OBSERVER_LINUX_LISTEN)]
    by_directory: dict[str, set[str]] = {}
    for rel in guarded:
        by_directory.setdefault(posixpath.dirname(rel), set()).add(posixpath.basename(rel))
    for directory, names in sorted(by_directory.items()):
        entries = [entry.name for entry in (base / directory).iterdir()] if (base / directory).is_dir() else []
        casefold_siblings(directory, entries, names, rule)
    codes = {}
    for rel, raw in observer_sources(base, (EFFECT_GATE_CRATE, OBSERVER_CRATE)):
        try:
            codes[rel] = PATH_SPACE.sub("::", rust_code(raw))
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
    for lib, modules in I01B_FILE_FORM.items():
        require(lib in codes, "%s is missing (%s, I1D-3)" % (lib, rule))
        for name in modules:
            line = re.compile(r"(?m)^[ \t]*(?:#\s*\[\s*cfg\s*\([^\]]*\)\s*\]\s*)?pub\s+mod\s+%s\s*;" % name)
            require(len(line.findall(codes[lib])) == 1, "%s does not declare `pub mod %s;` exactly once, in file form "
                    "(%s, I1D-3)" % (lib, name, rule))
    names = sorted({name for modules in I01B_FILE_FORM.values() for name in modules})
    inline = re.compile(r"\bmod\s+(%s)\s*\{" % "|".join(names))
    for rel, code in sorted(codes.items()):
        found = inline.search(code)
        require(not found, "%s holds an inline `mod %s {` (%s, I1D-3)" % (rel, found.group(1) if found else "", rule))
    return len(I01B_GUARDED_PINS) + len(I01B_ABSENT)


def check_socket_module_aliases(base: Path) -> int:
    """HE-004-I01B1 B3-1, G-I01B-6 (e) (DESIGN-I01B1 rev 2 sections 2 and 6; exactly as the section review's I1D-1 and
    I1D-2 state it). Every non-test source of crates/effect-gate/src and crates/observer/src (and, from HE-005A,
    crates/broker/src), main.rs included, is read
    as observer_code reads it (comments removed, literal contents emptied, the whitespace around `::` removed, strict
    test blocks blanked), and its use trees are expanded as use_paths expands them (an unreadable tree refuses). Each use
    path is read after its leading `crate`, `self` and `super` segments (and, in a binary's main.rs, its library's name,
    MAIN_LIBRARY_ROOTS: `planeon_observer` or `planeon_broker`) are dropped, a trailing `self` read as its module:
    - a path that is exactly a socket module of its crate (SOCKET_CRATE_MODULES), renamed or not, refuses, and so does a
      glob through one; an item import passes: a path that continues past the socket module to an item other than
      `self`, and is not pub (today's three: effect-gate linux_os.rs's `crate::linux_net::SharedNet`, the observer's
      linux_net.rs `crate::linux_listen::I01Socket` and main.rs's `planeon_observer::linux_net::LinuxWire`);
    - a `pub` or `pub(..)` use whose path names a socket module refuses;
    - a use whose path is a scope root alone refuses (`use crate as ..`, `use crate::{self as ..}`, `use self as ..`,
      `use super as ..`, and in main.rs `planeon_observer` itself); there are none at dd7422ed;
    - a glob of a scope root (`use crate::*;`, `pub use super::*;`, `use self::*;`, and in main.rs
      `use planeon_observer::*;`), at any visibility, refuses everywhere but at the top level of a crate's lib.rs (PR
      review round 1, R1-2): in any other module a pub glob of the crate root re-exports its pub socket modules under a
      new path; there are none outside strict test blocks at dd7422ed.
    The alias route needs a use site in a socket file too, which the whole-file pins refuse from I01B1 on
    (R-B3-PIN); this rule is the tripwire beside them. The number of sources read."""
    rule = "socket-module aliases, G-I01B-6 (e)"
    count = 0
    for crate, modules in SOCKET_CRATE_MODULES.items():
        for rel, raw in observer_sources(base, (crate,)):
            try:
                code = PATH_SPACE.sub("::", rust_code(raw))
            except GateError as error:
                raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
            for start, end in reversed(cfg_test_blocks(code)):
                code = code[:start] + " " * (end - start) + code[end:]
            roots = SCOPE_ROOTS + ((MAIN_LIBRARY_ROOTS[rel],) if rel in MAIN_LIBRARY_ROOTS else ())
            library_root = rel == "%s/src/lib.rs" % crate
            for declaration in USE_DECLARATION.finditer(code):
                public = bool(PUB_PREFIX.search(code, 0, declaration.start()))
                top_level = library_root and brace_depth(code, declaration.start()) == 0
                try:
                    paths = use_paths(declaration.group(1))
                except GateError:
                    raise GateError("%s holds a use declaration the alias rule cannot read (%s)" % (rel, rule)) from None
                for path, _ in paths:
                    target = path[:-1] if path[-1:] == ("self",) else path
                    head = 0
                    while head < len(target) and target[head] in roots:
                        head += 1
                    rest = target[head:]
                    require(rest, "%s imports or renames a scope root (%s)" % (rel, rule))
                    require(rest != ("*",) or top_level, "%s globs a scope root outside its crate root (%s)" % (rel, rule))
                    require(not public or not any(segment in modules for segment in rest),
                            "%s re-exports a path through a socket module (%s)" % (rel, rule))
                    require(rest[0] not in modules or (len(rest) > 1 and rest[1] not in ("self", "*")),
                            "%s imports the socket module %s itself, renamed or not (%s)" % (rel, rest[0], rule))
            count += 1
    return count


# HE-004-I01B2 G-I01B-3, `I01Binding` closed (DESIGN-I01B rev 3 section 6 (i)-(vi); DESIGN-I01B2 rev 3 sections 6 and 7;
# B3-8 and B3-11 (a); Q-I01B-19, SR-2, B2-1), in G-D2-8's token-rule form: the struct-expression-or-pattern form, read
# after `::` normalisation with any spacing inside `< >`; the three exact signatures that hold (vi)'s positions 3, 5 and
# 6; the fields and the derive. Each clause is its own function, called from check_i01b_binding.
I01B2_REQUEST = "crates/observer/src/i01_request.rs"
I01B2_CONFIG = "crates/observer/src/config.rs"
BINDING_LITERAL = re.compile(r"\bI01Binding(?:::\s*<\s*>)?\s*\{")
BINDING_FIELDS = ["signed_digest: String", "signed_nonce: String"]
BINDING_DERIVE = {"Debug", "PartialEq", "Eq"}
BINDING_SIGNATURES = (
    (re.compile(r"\bpub\s+fn\s+from_config\s*\(\s*binding\s*:\s*&\s*Value\s*\)\s*->\s*Option\s*<\s*(I01Binding)\s*>\s*\{"),
     "pub fn from_config(binding: &Value) -> Option<I01Binding>"),
    (re.compile(r"\bpub\s+fn\s+binding_gate\s*\(\s*request\s*:\s*&\s*I01Request\s*,\s*binding\s*:\s*Option\s*<\s*&\s*"
                r"(I01Binding)\s*>\s*\)\s*->\s*Result\s*<\s*\(\s*\)\s*,\s*RequestRefusal\s*>\s*\{"),
     "pub fn binding_gate(request: &I01Request, binding: Option<&I01Binding>) -> Result<(), RequestRefusal>"),
    (re.compile(r"\bpub\s+fn\s+check_request\s*\(\s*bytes\s*:\s*&\s*\[\s*u8\s*\]\s*,\s*truncated\s*:\s*bool\s*,\s*chain\s*:"
                r"\s*&\s*mut\s+Chain\s*,\s*binding\s*:\s*Option\s*<\s*&\s*(I01Binding)\s*>\s*\)\s*->\s*Result\s*<\s*"
                r"I01Request\s*,\s*RequestRefusal\s*>\s*\{"),
     "pub fn check_request(bytes: &[u8], truncated: bool, chain: &mut Chain, binding: Option<&I01Binding>) -> "
     "Result<I01Request, RequestRefusal>"))


def function_span(code: str, name: str) -> tuple[int, int] | None:
    """(the `{`, the index after the `}`) of the one `fn <name>(` of a source read without comments and with literal
    contents emptied; None when there is not exactly one."""
    found = list(re.finditer(r"\bfn\s+%s\s*\(" % name, code))
    if len(found) != 1:
        return None
    opening = code.find("{", found[0].end())
    return (opening, block_end(code, opening)) if opening >= 0 else None


def closed_binding_i_definition(codes: dict[str, str], rule: str) -> None:
    """G-I01B-3 (i): i01_request.rs defines struct I01Binding once; its fields are exactly `signed_digest: String` and
    `signed_nonce: String`, with no visibility; its attributes are exactly one `#[derive(..)]` of {Debug, PartialEq, Eq}
    (no cfg_attr or other attribute, so Clone, Copy and Default are never derived)."""
    code = codes[I01B2_REQUEST]
    structs = list(re.finditer(r"\bstruct\s+I01Binding\b", code))
    require(len(structs) == 1, "%s does not define struct I01Binding exactly once (%s (i))" % (I01B2_REQUEST, rule))
    fields = [re.sub(r"\s+", " ", field.strip()) for field in struct_fields(code, structs[0].end())]
    require(not any(re.match(r"pub\b", field) for field in fields),
            "%s holds a field of I01Binding with a visibility (%s (i))" % (I01B2_REQUEST, rule))
    require(sorted(fields) == BINDING_FIELDS, "%s's I01Binding fields are not exactly %s (%s (i))"
            % (I01B2_REQUEST, " and ".join(BINDING_FIELDS), rule))
    start = re.search(r"(?:\bpub\s*(?:\([^)]*\)\s*)?)?\bstruct\s+I01Binding\b", code).start()
    attributes = [re.sub(r"\s+", "", attribute) for attribute in token_attributes(code, start)]
    derives = [re.fullmatch(r"#\[derive\(([^()]*)\)\]", attribute) for attribute in attributes]
    require(len(attributes) == 1 and derives[0], "%s carries an attribute other than its one derive on I01Binding (%s (i))"
            % (I01B2_REQUEST, rule))
    names = {name for name in derives[0].group(1).split(",") if name}
    for refused in ("Default", "Clone", "Copy"):
        require(refused not in names, "%s derives %s on I01Binding (%s (i))" % (I01B2_REQUEST, refused, rule))
    require(names == BINDING_DERIVE, "%s derives other than Debug, PartialEq and Eq on I01Binding (%s (i))"
            % (I01B2_REQUEST, rule))


def closed_binding_ii_construction(codes: dict[str, str], rule: str) -> None:
    """G-I01B-3 (ii): in i01_request.rs BINDING_LITERAL matches exactly once outside the definition and the impl header,
    inside fn from_config's body (a return type before a body brace, `-> I01Binding {`, also matches and fails closed);
    `Self {` and `Self(` occur nowhere there; and no other observer source matches it."""
    code = codes[I01B2_REQUEST]
    found = SELF_LITERAL.search(code)
    require(not found, "%s writes `Self{` or `Self(`; I01Binding's one literal names its type (%s (ii))"
            % (I01B2_REQUEST, rule))
    excluded = {found.start(1) for found in re.finditer(r"\b(?:struct|impl)\s+(I01Binding)\b", code)}
    literals = [found.start() for found in BINDING_LITERAL.finditer(code) if found.start() not in excluded]
    span = function_span(code, "from_config")
    require(len(literals) == 1 and span is not None and span[0] < literals[0] < span[1],
            "%s writes the I01Binding literal other than once, in fn from_config (%s (ii))" % (I01B2_REQUEST, rule))
    for rel, other in sorted(codes.items()):
        if rel != I01B2_REQUEST:
            require(not BINDING_LITERAL.search(other), "%s writes the I01Binding literal; only %s's fn from_config does "
                    "(%s (ii))" % (rel, I01B2_REQUEST, rule))


def closed_binding_iii_impls(codes: dict[str, str], rule: str) -> None:
    """G-I01B-3 (iii): every impl header in the observer that names I01Binding is exactly `impl I01Binding {`, one, in
    i01_request.rs, so no trait impl exists; its body holds exactly fn from_config and the two getters, whose bodies are
    `&self.signed_digest` and `&self.signed_nonce`, and no const, type or static."""
    homes = []
    for rel, code in sorted(codes.items()):
        for position, header in impl_headers(rel, code):
            if "I01Binding" in header.split():
                require(rel == I01B2_REQUEST and header == "impl I01Binding", "%s holds an impl naming I01Binding other "
                        "than %s's one `impl I01Binding {` (%s (iii))" % (rel, I01B2_REQUEST, rule))
                homes.append(position)
    require(len(homes) == 1, "%s holds an impl naming I01Binding other than its one `impl I01Binding {` (%s (iii))"
            % (I01B2_REQUEST, rule))
    code = codes[I01B2_REQUEST]
    opening = code.find("{", homes[0])
    body = code[opening + 1:block_end(code, opening) - 1]
    require(sorted(re.findall(r"\bfn\s+([A-Za-z_]\w*)", body)) == ["from_config", "signed_digest", "signed_nonce"],
            "%s's impl I01Binding holds a fn other than from_config and its two getters (%s (iii))" % (I01B2_REQUEST, rule))
    for name in ("signed_digest", "signed_nonce"):
        span = function_span(body, name)
        require(span is not None and re.sub(r"\s+", "", body[span[0] + 1:span[1] - 1]) == "&self.%s" % name,
                "%s's getter %s is not `&self.%s` (%s (iii))" % (I01B2_REQUEST, name, name, rule))
    require(not re.search(r"(?<!')\b(?:const|type|static)\b", body), "%s's impl I01Binding holds a const, type or static "
            "(%s (iii))" % (I01B2_REQUEST, rule))


def closed_binding_iv_fields(codes: dict[str, str], rule: str) -> None:
    """G-I01B-3 (iv): outside i01_request.rs's impl I01Binding, `.signed_digest` and `.signed_nonce` occur only as the
    getter calls."""
    code = codes[I01B2_REQUEST]
    impls = list(re.finditer(r"\bimpl\s+I01Binding\s*\{", code))
    span = (impls[0].start(), block_end(code, impls[0].end() - 1)) if len(impls) == 1 else (0, 0)
    for rel, other in sorted(codes.items()):
        for use in re.finditer(r"\.\s*(?:r#)?(signed_digest|signed_nonce)\b(?!\s*\()", other):
            require(rel == I01B2_REQUEST and span[0] <= use.start() < span[1], "%s uses the I01Binding field %s other "
                    "than through its getter (%s (iv))" % (rel, use.group(1), rule))


def closed_binding_v_names(codes: dict[str, str], rule: str) -> None:
    """G-I01B-3 (v): I01Binding is renamed with `as` nowhere and named by no `type` item (read to its `;` at bracket
    depth 0, at any nesting)."""
    for rel, code in sorted(codes.items()):
        try:
            type_items = [item_text(code, found.start(), "type") for found in re.finditer(r"\btype\b", code)]
        except GateError:
            raise GateError("%s holds a type item the alias rule cannot read (%s (v))" % (rel, rule)) from None
        require(not re.search(r"\bI01Binding\s+as\b|\bas\s+I01Binding\b", code)
                and not any(re.search(r"\bI01Binding\b", text) for text in type_items),
                "%s renames or aliases I01Binding (%s (v))" % (rel, rule))


def closed_binding_vi_name_count(codes: dict[str, str], rule: str) -> None:
    """G-I01B-3 (vi), G-D2-8's name count with B3-11 (a)'s and B3-8's exact signatures: in i01_request.rs the word
    I01Binding occurs exactly six times, at `struct I01Binding`, `impl I01Binding {`, from_config's return type in `pub
    fn from_config(binding: &Value) -> Option<I01Binding>`, its one literal, and the parameter of binding_gate's and
    check_request's exact signatures."""
    code = codes[I01B2_REQUEST]
    positions = []
    for pattern, signature in BINDING_SIGNATURES:
        found = list(pattern.finditer(code))
        require(len(found) == 1, "%s does not hold `%s` exactly once (%s (vi), B3-8, B3-11 (a))"
                % (I01B2_REQUEST, signature, rule))
        positions.append(found[0].start(1))
    words = [found.start() for found in re.finditer(r"\bI01Binding\b", code)]
    span = function_span(code, "from_config")
    expected = set(positions) | {found.start(1) for found in re.finditer(r"\b(?:struct|impl)\s+(I01Binding)\b", code)}
    expected |= {found.start() for found in BINDING_LITERAL.finditer(code) if span and span[0] < found.start() < span[1]}
    require(len(words) == 6 and set(words) == expected, "%s names I01Binding %d times, not at its six positions (%s (vi))"
            % (I01B2_REQUEST, len(words), rule))


def check_i01b_binding(base: Path) -> int:
    """HE-004-I01B2 G-I01B-3, `I01Binding` closed (DESIGN-I01B rev 3 section 6; DESIGN-I01B2 rev 3 section 7, with
    (vi)'s position 3 read as B3-11 (a)'s exact signature and positions 5 and 6 as B3-8's). crates/observer's non-test
    sources are read as observer_code reads them (comments removed, literal contents emptied, the whitespace around `::`
    removed, strict test blocks blanked), and each clause is its own function: (i) the definition, (iii) the impls, (ii)
    the construction, (iv) the fields, (v) the names, (vi) the name count. The macro rule and `#![forbid(unsafe_code)]`
    stand beside it. The number of clauses."""
    rule = "I01Binding closed, G-I01B-3"
    codes = observer_code(base, rule)
    require(I01B2_REQUEST in codes, "%s is missing (%s)" % (I01B2_REQUEST, rule))
    closed_binding_i_definition(codes, rule)
    closed_binding_iii_impls(codes, rule)
    closed_binding_ii_construction(codes, rule)
    closed_binding_iv_fields(codes, rule)
    closed_binding_v_names(codes, rule)
    closed_binding_vi_name_count(codes, rule)
    return 6


# HE-004-I01B2 G-I01B-4, one constructor call (DESIGN-I01B rev 3 section 6 (a)-(c); DESIGN-I01B2 rev 3 sections 3, 5 and
# 7: B3-2, B3-3, I2D-1, I2D-3, I2D-4 (1), I2D-13, I2E-1..3, I2E-5, I2E-7). serve's three pinned statements, each matched
# whole with any spacing, as WIRE_SETUP_MATCH matches the wire's; the words the positional counts read; the accessor.
FROM_CONFIG_STATEMENT = re.compile(r"\blet\s+Some\s*\(\s*binding\s*\)\s*=\s*I01Binding::from_config\s*\(\s*config\s*\.\s*"
                                   r"binding\s*\(\s*\)\s*\)\s*else\s*\{\s*return\s+status::CONFIG_CHECK\s*;?\s*\}\s*;")
LOAD_STATEMENT = re.compile(r"\blet\s+document\s*=\s*match\s+signed_config::load\s*\(\s*\)\s*\{\s*Ok\s*\(\s*document\s*\)\s*"
                            r"=>\s*document\s*,\s*Err\s*\(\s*error\s*\)\s*=>\s*return\s+status::config_load\s*\(\s*&\s*"
                            r"error\s*\)\s*,?\s*\}\s*;")
PARSE_STATEMENT = re.compile(r"\blet\s+Ok\s*\(\s*\(\s*config\s*,\s*record_ref\s*\)\s*\)\s*=\s*ObserverConfig::parse_v3\s*"
                             r"\(\s*&\s*document\s*\)\s*else\s*\{\s*return\s+status::CONFIG_CHECK\s*;?\s*\}\s*;")
DROP_DOCUMENT = re.compile(r"drop\s*\(\s*document\s*\)\s*;")
OBSERVE_RUN_CALL = re.compile(r"(?<![\w:])observe::run\s*\(")
OBSERVE_RUN_ARGUMENTS = ["wire", "config", "tls", "closure", "captures", "server", "binding"]
DOCUMENT_WORD = re.compile(r"\bdocument\b")
CONFIG_WORD = re.compile(r"\bconfig\b(?!::)")
CONFIG_PLACES = (re.compile(r"(?<![\w:])config::check_lifetime\s*\(\s*&\s*(config)\s*,"),
                 re.compile(r"\bI01Binding::from_config\s*\(\s*(config)\s*\.\s*binding\s*\(\s*\)\s*\)"),
                 re.compile(r"\bcredentials::observer_inputs\s*\(\s*&\s*(config)\s*\.\s*credentials\s*\)"))
OBSERVER_CONFIG_LITERAL = re.compile(r"\bObserverConfig(?:::\s*<\s*>)?\s*\{")
DOT_BINDING = re.compile(r"\.\s*(?:r#)?binding\b")
BINDING_ACCESSOR = re.compile(r"\bpub\s+fn\s+binding\s*\(\s*&\s*self\s*\)\s*->\s*&\s*Value\s*\{")


def outermost_statements(code: str, opening: int, rule: str) -> list[tuple[int, int]]:
    """The statements of the block whose `{` is at `opening`, each as (start past its leading whitespace, end)."""
    return [(start + len(code[start:end]) - len(code[start:end].lstrip()), end)
            for start, end in block_statements(code, opening + 1, rule)]


def holding(statements: list[tuple[int, int]], position: int) -> tuple[int, int] | None:
    """The statement that holds `position`, if any."""
    return next((span for span in statements if span[0] <= position < span[1]), None)


def paren_end(code: str, opening: int) -> int:
    """The index after the `)` that closes the `(` at `opening` (literal contents emptied)."""
    depth = 0
    for index in range(opening, len(code)):
        depth += {"(": 1, ")": -1}.get(code[index], 0)
        if depth == 0:
            return index + 1
    raise GateError("a call without its closing parenthesis")


def constructor_a_from_config(codes: dict[str, str], body: str, statements: list[tuple[int, int]], rule: str) -> None:
    """G-I01B-4 (a): over the whole crate's non-test sources (main.rs included), the word from_config occurs exactly
    twice: `fn from_config(` inside i01_request.rs's `impl I01Binding {`, and serve's pinned statement, a statement of
    serve's outermost block. A reference, wrapper, alias, qualified spelling or non-strict `#[cfg(test)] fn` adds a
    word."""
    words = sum(len(re.findall(r"\bfrom_config\b", code)) for code in codes.values())
    require(words == 2, "from_config occurs %d times, not exactly twice: fn from_config( and serve's one statement (%s (a))"
            % (words, rule))
    code = codes[I01B2_REQUEST]
    impls = list(re.finditer(r"\bimpl\s+I01Binding\s*\{", code))
    definitions = list(re.finditer(r"\bfn\s+from_config\s*\(", code))
    require(len(impls) == 1 and len(definitions) == 1
            and impls[0].end() <= definitions[0].start() < block_end(code, impls[0].end() - 1),
            "%s does not define fn from_config inside its one impl I01Binding (%s (a))" % (I01B2_REQUEST, rule))
    found = [(match.start(), match.end()) for match in FROM_CONFIG_STATEMENT.finditer(body)]
    require(len(found) == 1 and found[0] in statements, "serve does not hold `let Some(binding) = I01Binding::from_config("
            "config.binding()) else { return status::CONFIG_CHECK };` exactly once, as a statement of its outermost block "
            "(%s (a))" % rule)


def constructor_b_wiring(main: str, body: str, rule: str) -> None:
    """G-I01B-4 (b), beside check_observer_serve's fourteen calls and refused parses and the seal-order grammar's imports:
    in main.rs (comments removed), `\\bserve\\s*\\(` matches exactly twice (B2-10) and the word serve occurs exactly twice
    (B3-3), `fn serve(` and OBSERVER_TAIL's call; and serve's one observe::run( takes exactly OBSERVE_RUN_ARGUMENTS."""
    calls, words = len(re.findall(r"\bserve\s*\(", main)), len(re.findall(r"\bserve\b", main))
    require(calls == 2, "main.rs matches `serve(` %d times, not its definition and the tail's call (%s (b), B2-10)"
            % (calls, rule))
    require(words == 2, "main.rs names the word serve %d times, not only `fn serve(` and OBSERVER_TAIL's call (%s (b), "
            "B3-3)" % (words, rule))
    runs = list(OBSERVE_RUN_CALL.finditer(body))
    require(len(runs) == 1 and call_arguments(body, runs[0].end() - 1) == OBSERVE_RUN_ARGUMENTS,
            "serve's observe::run( arguments are not exactly %s (%s (b))" % (", ".join(OBSERVE_RUN_ARGUMENTS), rule))


def constructor_b1_load_pin(body: str, rule: str) -> None:
    """G-I01B-4 (b1) [I2E-1]: the load statement is exactly once `let document = match signed_config::load() {
    Ok(document) => document, Err(error) => return status::config_load(&error), };`, spacing free."""
    require(len(LOAD_STATEMENT.findall(body)) == 1, "serve's load statement is not exactly once `let document = match "
            "signed_config::load() { Ok(document) => document, Err(error) => return status::config_load(&error), };` (%s "
            "(b1), I2E-1)" % rule)


def constructor_b2_document(body: str, statements: list[tuple[int, int]], rule: str) -> None:
    """G-I01B-4 (b2) [I2E-2 (i)], positional: the word document occurs exactly 5 times in serve's body: 3 in the
    outermost statement holding `signed_config::load(` (the pinned load statement), 1 in the outermost statement holding
    parse_v3 (the pinned parse statement), and 1 in `drop(document);`, an outermost statement after it."""
    words = [found.start() for found in DOCUMENT_WORD.finditer(body)]
    load = next((span for span in statements if re.search(r"\bsigned_config::load\s*\(", body[span[0]:span[1]])), None)
    parse_word = re.search(r"\bparse_v3\b", body)
    parse = holding(statements, parse_word.start()) if parse_word else None
    drops = [span for span in statements if DROP_DOCUMENT.fullmatch(body[span[0]:span[1]].strip())]
    count = lambda span: sum(span[0] <= word < span[1] for word in words)
    require(len(words) == 5 and load is not None and parse is not None and len(drops) == 1 and count(load) == 3
            and count(parse) == 1 and count(drops[0]) == 1 and drops[0][0] >= parse[1],
            "serve names document %d times, not 3 in the pinned load statement, 1 in the pinned parse statement and 1 in "
            "`drop(document);`, an outermost statement after it (%s (b2), I2E-2 (i))" % (len(words), rule))


def constructor_b3_config(body: str, statements: list[tuple[int, int]], rule: str) -> None:
    """G-I01B-4 (b3) [I2E-2 (ii)], positional: the word config not followed by `::` occurs exactly 5 times in serve's
    body: once in the outermost statement holding parse_v3 (the pinned parse statement's pattern), once each in
    `config::check_lifetime(&config, `, the from_config statement's `config.binding()` and
    `credentials::observer_inputs(&config.credentials)`, and once as observe::run('s second argument."""
    words = [found.start() for found in CONFIG_WORD.finditer(body)]
    places = []
    parse_word = re.search(r"\bparse_v3\b", body)
    parse = holding(statements, parse_word.start()) if parse_word else None
    if parse:
        places.append([word for word in words if parse[0] <= word < parse[1]])
    for pattern in CONFIG_PLACES:
        places.append([found.start(1) for found in pattern.finditer(body)])
    runs = list(OBSERVE_RUN_CALL.finditer(body))
    if len(runs) == 1:
        opening = runs[0].end() - 1
        arguments = call_arguments(body, opening)
        inside = [word for word in words if opening < word < paren_end(body, opening)]
        places.append(inside if arguments[1:2] == ["config"] else [])
    require(len(words) == 5 and len(places) == 5 and all(len(place) == 1 for place in places)
            and sorted(place[0] for place in places) == words,
            "serve names config (not before ::) %d times, not once each in the pinned parse statement, `config::"
            "check_lifetime(&config, `, the from_config statement's `config.binding()`, `credentials::observer_inputs("
            "&config.credentials)` and observe::run('s second argument (%s (b3), I2E-2 (ii))" % (len(words), rule))


def constructor_b4_outermost(body: str, statements: list[tuple[int, int]], rule: str) -> None:
    """G-I01B-4 (b4) [I2E-2 (iii)]: every match of the pinned load and parse statements is a statement of serve's
    outermost block, and the load statement comes before the parse statement."""
    loads = [(found.start(), found.end()) for found in LOAD_STATEMENT.finditer(body)]
    parses = [(found.start(), found.end()) for found in PARSE_STATEMENT.finditer(body)]
    require(all(span in statements for span in loads + parses) and all(load[1] <= parse[0] for load in loads
                                                                       for parse in parses),
            "serve's pinned load and parse statements are not statements of its outermost block, in that order (%s (b4), "
            "I2E-2 (iii))" % rule)


def constructor_b5_parse_pin(body: str, rule: str) -> None:
    """G-I01B-4 (b5) [I2D-4 (1)]: the parse statement is exactly once `let Ok((config, record_ref)) =
    ObserverConfig::parse_v3(&document) else { return status::CONFIG_CHECK };`, spacing free."""
    require(len(PARSE_STATEMENT.findall(body)) == 1, "serve's parse statement is not exactly once `let Ok((config, "
            "record_ref)) = ObserverConfig::parse_v3(&document) else { return status::CONFIG_CHECK };` (%s (b5), I2D-4 "
            "(1))" % rule)


def constructor_b6_parse_v3(codes: dict[str, str], rule: str) -> None:
    """G-I01B-4 (b6) [I2E-2 (iv)]: over every observer source as observer_code reads it (use declarations kept, lib.rs
    and main.rs included), the word parse_v3 occurs exactly twice: its definition `fn parse_v3(` inside config.rs's one
    `impl ObserverConfig {`, and once inside main.rs's fn serve."""
    words = sum(len(re.findall(r"\bparse_v3\b", code)) for code in codes.values())
    config, main = codes.get(I01B2_CONFIG, ""), codes.get(OBSERVER_MAIN, "")
    impls = list(re.finditer(r"\bimpl\s+ObserverConfig\s*\{", config))
    definitions = list(re.finditer(r"\bfn\s+parse_v3\s*\(", config))
    defined = (len(impls) == 1 and len(definitions) == 1
               and impls[0].end() <= definitions[0].start() < block_end(config, impls[0].end() - 1))
    serve = function_span(main, "serve")
    called = serve is not None and len(re.findall(r"\bparse_v3\b", main[serve[0]:serve[1]])) == 1
    require(words == 2 and defined and called, "parse_v3 occurs %d times in the observer's non-test sources, not exactly "
            "its definition inside impl ObserverConfig in config.rs and serve's one call (%s (b6), I2E-2 (iv))"
            % (words, rule))


def literal_fields(code: str, opening: int) -> list[str]:
    """HE-004-I01B5 (R1-1, HUNT-22; DESIGN-I01B5 rev 5 section 6.6): the top-level field texts of the struct expression
    or pattern whose `{` is at `opening`, in a source read without comments and with literal contents emptied: its body
    split at the commas at bracket depth 0 of `(`, `[` and `{`, each stripped, empty ones dropped. A field nested in
    another field's initialiser (a nested literal's, a call's or a block's) is never a top-level field."""
    close = block_end(code, opening) - 1
    fields, depth, start = [], 0, opening + 1
    for index in range(opening + 1, close):
        char = code[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            fields.append(code[start:index].strip())
            start = index + 1
    fields.append(code[start:close].strip())
    return [field for field in fields if field]


def constructor_c_accessor(codes: dict[str, str], rule: str) -> None:
    """G-I01B-4 (c), restated as B3-2 requires: in config.rs, ObserverConfig's field binding is exactly `binding: Value`
    (no visibility); `pub fn binding(&self) -> &Value` is its one fn binding, with its body exactly `&self.binding`; and
    the struct-expression-or-pattern form OBSERVER_CONFIG_LITERAL matches exactly once outside the struct definition and
    the impl headers, inside fn members, holding `binding: Value::Null`. `Self` is (c4)'s and the dot forms (c2)'s.
    HE-004-I01B5 (R1-1, HUNT-22; DESIGN-I01B5 rev 5 section 6.6): `binding: Value::Null` counts only as the literal's own
    top-level field initialiser (literal_fields): exactly one top-level field is named binding, and it is exactly
    `binding: Value::Null`, spacing free; one nested in another field's initialiser (HUNT-22's `W { binding:
    Value::Null }`), a shorthand `binding` or a longer initialiser (HUNT-24's `Value::Null.forged()`) refuses."""
    code = codes[I01B2_CONFIG]
    structs = list(re.finditer(r"\bstruct\s+ObserverConfig\b", code))
    fields = [re.sub(r"\s+", " ", field.strip()) for field in struct_fields(code, structs[0].end())] if len(structs) == 1 else []
    named = [field for field in fields if re.match(r"(?:pub\s*(?:\([^)]*\)\s*)?)?binding\s*:", field)]
    accessors = list(re.finditer(r"\bfn\s+binding\s*\(", code))
    exact = list(BINDING_ACCESSOR.finditer(code))
    body = code[exact[0].end():block_end(code, exact[0].end() - 1) - 1] if len(exact) == 1 else ""
    require(len(structs) == 1 and named == ["binding: Value"] and len(accessors) == 1 and len(exact) == 1
            and exact[0].start() <= accessors[0].start() < exact[0].end() and re.sub(r"\s+", "", body) == "&self.binding",
            "%s: ObserverConfig's binding accessor or field is not as pinned (%s (c))" % (I01B2_CONFIG, rule))
    headers = []
    for position, header in impl_headers(I01B2_CONFIG, code):
        if "ObserverConfig" in header.split():
            headers.append((position, bracket_scan(code, position + 4, "{;", "%s: an impl header" % I01B2_CONFIG)[0] + 1))
    name = structs[0].end() - len("ObserverConfig")
    literals = [found for found in OBSERVER_CONFIG_LITERAL.finditer(code)
                if found.start() != name and not any(start <= found.start() < end for start, end in headers)]
    members = function_span(code, "members")
    fields = literal_fields(code, literals[0].end() - 1) if len(literals) == 1 else []
    own = [field for field in fields if re.match(r"(?:r#)?binding\b(?!\s*::)", field)]
    require(len(literals) == 1 and members is not None and members[0] < literals[0].start() < members[1]
            and len(own) == 1 and re.fullmatch(r"binding\s*:\s*Value::Null", own[0]),
            "%s writes the ObserverConfig literal or pattern other than once, in fn members holding `binding: Value::Null` "
            "as its own top-level field initialiser (%s (c), B3-2, R1-1)" % (I01B2_CONFIG, rule))


def constructor_c1_alias(codes: dict[str, str], rule: str) -> None:
    """G-I01B-4 (c1) [I2D-1; I2E-5]: crate-wide, use declarations kept, ObserverConfig is renamed with `as` in no use
    declaration or use tree, and no `type` item at any nesting (associated types included), read to its `;` at bracket
    depth 0, names it."""
    for rel, code in sorted(codes.items()):
        try:
            type_items = [item_text(code, found.start(), "type") for found in re.finditer(r"\btype\b", code)]
        except GateError:
            raise GateError("%s holds a type item the alias rule cannot read (%s (c1))" % (rel, rule)) from None
        renamed = any(re.search(r"\bObserverConfig\s+as\b", found.group(1)) for found in USE_DECLARATION.finditer(code))
        require(not renamed and not any(re.search(r"\bObserverConfig\b", text) for text in type_items),
                "%s renames ObserverConfig with `as` or names it in a type item (%s (c1), I2D-1, I2E-5)" % (rel, rule))


def constructor_c2_dot_form(codes: dict[str, str], rule: str) -> None:
    """G-I01B-4 (c2) [I2D-13]: in config.rs the dot form `\\.\\s*(?:r#)?binding\\b` (G-D2-8's reading, so a call such as
    `self.binding()` counts) occurs exactly twice: once in the accessor's body and once in fn parse_v3's body."""
    code = codes[I01B2_CONFIG]
    uses = [found.start() for found in DOT_BINDING.finditer(code)]
    spans = [function_span(code, "binding"), function_span(code, "parse_v3")]
    require(len(uses) == 2 and all(span is not None and sum(span[0] < use < span[1] for use in uses) == 1 for span in spans),
            "%s reads or writes the dot form .binding %d times, not once in the accessor's body and once in parse_v3 (%s "
            "(c2), I2D-13)" % (I01B2_CONFIG, len(uses), rule))


def constructor_c3_bound_once(codes: dict[str, str], rule: str) -> None:
    """G-I01B-4 (c3) [I2D-3; I2E-3], over fn parse_v3's body: (1) the word binding, other than in a dot form (c2's) and
    other than a `field:` name in a struct expression or pattern, occurs exactly twice: once as the pattern of the one
    outermost `let binding = ..;` (no `mut`, `ref mut` or `&mut`), and once as the right side of the one outermost
    `config.binding = binding;` after it; so (2) binding is the left side of `=` nowhere else, and (3) the assignment
    is a statement of parse_v3's outermost block, not in a nested fn, closure, loop or arm."""
    code = codes[I01B2_CONFIG]
    span = function_span(code, "parse_v3")
    message = ("%s's fn parse_v3 does not bind the local binding once, as an outermost `let binding = ..;`, and assign it "
               "once, as the outermost `config.binding = binding;` after it (%s (c3), I2D-3, I2E-3)" % (I01B2_CONFIG, rule))
    require(span is not None, message)
    words = []
    for found in re.finditer(r"\bbinding\b", code[span[0]:span[1]]):
        position = span[0] + found.start()
        before = code[:position][:-2] if code[:position].endswith("r#") else code[:position]
        if re.search(r"\.\s*$", before):
            continue
        if re.search(r"[{,]\s*$", before) and re.match(r"\s*:(?!:)", code[position + len("binding"):]):
            continue
        words.append(position)
    statements = outermost_statements(code, span[0], rule)
    lets = [statement for statement in statements if re.match(r"let\s+binding\s*=(?![=>])", code[statement[0]:statement[1]])]
    assigns = [statement for statement in statements
               if re.fullmatch(r"config\s*\.\s*binding\s*=\s*binding\s*;", code[statement[0]:statement[1]].strip())]
    require(len(words) == 2 and len(lets) == 1 and len(assigns) == 1 and lets[0][1] <= assigns[0][0]
            and lets[0][0] <= words[0] < lets[0][1] and assigns[0][0] <= words[1] < assigns[0][1], message)


def constructor_c4_no_self(codes: dict[str, str], rule: str) -> None:
    """G-I01B-4 (c4) [I2E-7]: config.rs, read without comments, names no word Self (none at 330e9d83; it fails closed),
    so no `Self {`, `Self(`, `-> Self {` or Self pattern reaches the binding."""
    found = len(re.findall(r"\bSelf\b", codes[I01B2_CONFIG]))
    require(not found, "%s names Self %d time(s); it names no Self (%s (c4), I2E-7)" % (I01B2_CONFIG, found, rule))


# HE-004-I01B5 (R1-1, HUNT-22, I5D-10): the kinds of D2_TYPE_ITEM whose bodies declare fields, and a field named binding
# (raw or not, `::` aside) anywhere in an item's text.
FIELD_ITEM_KINDS = ("struct", "enum", "union")
BINDING_FIELD = re.compile(r"\b(?:r#)?binding\s*:(?!:)")


def field_item_text(code: str, start: int, what: str) -> str:
    """The text of the struct, enum or union whose name ends at `start` (comments removed, literal contents emptied):
    its generic parameters skipped with bracket_scan's angle rule as struct_fields does, then up to its `;` at depth 0
    (a unit or tuple struct) or to the `}` closing its body."""
    index = start + len(code[start:]) - len(code[start:].lstrip())
    if code.startswith("<", index):
        index = bracket_scan(code, index + 1, ">", what)[0] + 1
    stop = bracket_scan(code, index, "{;", what)[0]
    return code[start:stop] if code[stop] == ";" else code[start:block_end(code, stop)]


def constructor_c5_binding_fields(codes: dict[str, str], rule: str) -> None:
    """G-I01B-4 (c5) [I2E-7 as a gate check; R1-1, HUNT-22; I5D-10]: in config.rs, read without comments, every struct,
    enum and union item (D2_TYPE_ITEM's kinds FIELD_ITEM_KINDS, at any nesting) is read whole (field_item_text), and a
    field named binding (BINDING_FIELD: a struct's or union's field, an enum struct-variant's field) occurs only in
    ObserverConfig's, exactly once. So HUNT-22's `struct W { binding: Value }`, an enum variant's `Carry { binding: Value
    }` and a union's binding field refuse; today's config.rs declares only ObserverConfig's."""
    code = codes[I01B2_CONFIG]
    what = "%s: a type item (%s (c5))" % (I01B2_CONFIG, rule)
    owner = 0
    for found in D2_TYPE_ITEM.finditer(code):
        kind = found.group(0).split()[0]
        if kind not in FIELD_ITEM_KINDS:
            continue
        count = len(BINDING_FIELD.findall(field_item_text(code, found.end(), what)))
        if kind == "struct" and found.group(1) == "ObserverConfig":
            owner += count
            continue
        require(not count, "%s declares a binding field in %s %s; only ObserverConfig declares one (%s (c5), I2E-7, R1-1)"
                % (I01B2_CONFIG, kind, found.group(1), rule))
    require(owner == 1, "%s declares ObserverConfig's binding field %d times, not once (%s (c5), I2E-7, R1-1)"
            % (I01B2_CONFIG, owner, rule))


def check_i01b_constructor(base: Path) -> int:
    """HE-004-I01B2 G-I01B-4, one constructor call (DESIGN-I01B rev 3 section 6; DESIGN-I01B2 rev 3 sections 3, 5 and 7).
    crates/observer's non-test sources are read as observer_code reads them (use declarations kept), serve's body as
    check_observer_serve reads it (use declarations removed) and main.rs whole without comments. Each sub-clause is its
    own function, so that exactly one can be disabled: (a) from_config twice, serve's statement outermost; (b) serve
    twice in main.rs and observe::run('s arguments; (b1) the pinned load statement; (b2) document 5 times and (b3) config
    5 times at their places; (b4) both pinned statements outermost and in order; (b5) the pinned parse statement; (b6)
    parse_v3 twice; (c) the accessor, the field and the one ObserverConfig literal, its own top-level binding
    initialiser `Value::Null` (HE-004-I01B5, R1-1); (c1) no rename or type item naming ObserverConfig; (c2) the dot form
    twice; (c3) the local binding bound once and assigned once; (c4) no Self in config.rs; (c5) no binding field in
    config.rs but ObserverConfig's (HE-004-I01B5, I2E-7 as a gate check). The number of clauses."""
    rule = "one constructor call, G-I01B-4"
    codes = observer_code(base, rule)
    for rel in (OBSERVER_MAIN, I01B2_CONFIG, I01B2_REQUEST):
        require(rel in codes, "%s is missing (%s)" % (rel, rule))
    try:
        main = PATH_SPACE.sub("::", rust_code((base / OBSERVER_MAIN).read_text(encoding="utf-8")))
    except GateError as error:
        raise GateError("%s: %s (%s)" % (OBSERVER_MAIN, error, rule)) from None
    body = serve_body(base, rule)
    statements = outermost_statements(body, 0, rule)
    constructor_a_from_config(codes, body, statements, rule)
    constructor_b_wiring(main, body, rule)
    constructor_b1_load_pin(body, rule)
    constructor_b2_document(body, statements, rule)
    constructor_b3_config(body, statements, rule)
    constructor_b4_outermost(body, statements, rule)
    constructor_b5_parse_pin(body, rule)
    constructor_b6_parse_v3(codes, rule)
    constructor_c_accessor(codes, rule)
    constructor_c1_alias(codes, rule)
    constructor_c2_dot_form(codes, rule)
    constructor_c3_bound_once(codes, rule)
    constructor_c4_no_self(codes, rule)
    constructor_c5_binding_fields(codes, rule)
    return 14


# HE-004-I01B3 G-I01B-9, `Derived` closed (DESIGN-I01B3 rev 4 section 4; DIB section 6; I3D-3, I3E-1, I3E-5, I3E-6,
# I3F-4..6), as G-I01B-3's construction: the field list the build chose (each name distinct from every field of
# I01Request, ProjectionValue, EnforcementValue, DigestSnapshot, CaptureFacts and LatestSet), the literal's pattern, the
# call form, and the three exact signatures that hold (vi)'s places 3, 5 and 6.
DERIVED_FIELDS = ("policy_values", "digest_values", "namespace_member", "binding_member", "bound_digest", "bound_nonce",
                  "enrolled_record", "boot_id", "quota_pair", "generation_hex", "scope_window", "record_window",
                  "config_window")
DERIVED_LITERAL = re.compile(r"\bDerived(?:::\s*<\s*>)?\s*\{")
DERIVED_CALL = re.compile(r"\bDerived(?:::\s*<\s*>)?\s*\(")
DERIVED_HEADER = re.compile(r"\b(?:struct|impl)\s+(Derived)\b")
RAW_IDENTIFIER = re.compile(r"\br#(?=[A-Za-z_])")
DERIVED_SIGNATURES = (
    (re.compile(r"\bpub\s+fn\s+derive\s*\(\s*inputs\s*:\s*&\s*Inputs\s*,\s*resource_version\s*:\s*&\s*Value\s*,\s*"
                r"configuration\s*:\s*&\s*Value\s*,\s*adm4_loaded_hash\s*:\s*&\s*Value\s*,\s*record\s*:\s*&\s*Value\s*,\s*"
                r"closure\s*:\s*&\s*Closure\s*,\s*binding\s*:\s*&\s*Value\s*,\s*quota\s*:\s*&\s*Value\s*,\s*generation\s*:"
                r"\s*&\s*str\s*,\s*not_before\s*:\s*u64\s*,\s*not_after\s*:\s*u64\s*\)\s*->\s*Result\s*<\s*(Derived)\s*,"
                r"\s*&\s*'static\s+str\s*>\s*\{"),
     "pub fn derive(inputs: &Inputs, resource_version: &Value, configuration: &Value, adm4_loaded_hash: &Value, record: "
     "&Value, closure: &Closure, binding: &Value, quota: &Value, generation: &str, not_before: u64, not_after: u64) -> "
     "Result<Derived, &'static str>"),
    (re.compile(r"\bpub\s+fn\s+refusals\s*\(\s*derived\s*:\s*&\s*(Derived)\s*,\s*facts\s*:\s*&\s*CaptureFacts\s*\)\s*->"
                r"\s*Vec\s*<\s*&\s*'static\s+str\s*>\s*\{"),
     "pub fn refusals(derived: &Derived, facts: &CaptureFacts) -> Vec<&'static str>"),
    (re.compile(r"\bpub\s+fn\s+answer\s*\(\s*derived\s*:\s*&\s*(Derived)\s*,\s*checked\s*:\s*&\s*I01Request\s*,\s*facts"
                r"\s*:\s*&\s*CaptureFacts\s*,\s*wall_ms\s*:\s*u64\s*,\s*last_observed\s*:\s*Option\s*<\s*u64\s*>\s*\)\s*->"
                r"\s*Result\s*<\s*Vec\s*<\s*u8\s*>\s*,\s*&\s*'static\s+str\s*>\s*\{"),
     "pub fn answer(derived: &Derived, checked: &I01Request, facts: &CaptureFacts, wall_ms: u64, last_observed: "
     "Option<u64>) -> Result<Vec<u8>, &'static str>"))


def derived_i_struct(codes: dict[str, str], rule: str) -> None:
    """G-I01B-9 (i) [I3E-6]: exactly one `struct Derived {` in i01_answer.rs, the brace directly after the name (no
    generic parameter, where-clause, tuple or unit form), at its top level; its fields exactly DERIVED_FIELDS, in order,
    each `<name>: <type>` with no visibility and no attribute; its attributes exactly one `#[derive(Debug)]` (no
    cfg_attr, repr or other attribute)."""
    code = codes[I01_ANSWER]
    structs = list(re.finditer(r"\bstruct\s+Derived\b", code))
    require(len(structs) == 1 and re.match(r"\s*\{", code[structs[0].end():]) is not None
            and brace_depth(code, structs[0].start()) == 0,
            "%s does not define one `struct Derived {` at its top level, the brace directly after the name (%s (i))"
            % (I01_ANSWER, rule))
    try:
        fields = [re.sub(r"\s+", " ", field.strip()) for field in struct_fields(code, structs[0].end())]
    except GateError:
        raise GateError("%s's struct Derived cannot be read (%s (i))" % (I01_ANSWER, rule)) from None
    named = [re.match(r"([A-Za-z_]\w*) ?:(?!:)", field) for field in fields]
    require(all(named) and [found.group(1) for found in named] == list(DERIVED_FIELDS),
            "%s's Derived fields are not exactly DERIVED_FIELDS, in order, each `<name>: <type>` with no visibility or "
            "attribute (%s (i))" % (I01_ANSWER, rule))
    start = re.search(r"(?:\bpub\s*(?:\([^)]*\)\s*)?)?\bstruct\s+Derived\b", code).start()
    try:
        attributes = [re.sub(r"\s+", "", attribute) for attribute in token_attributes(code, start)]
    except GateError:
        raise GateError("%s's struct Derived carries an attribute that cannot be read (%s (i))" % (I01_ANSWER, rule)) from None
    require(attributes == ["#[derive(Debug)]"], "%s's struct Derived carries attributes other than exactly one "
            "#[derive(Debug)] (%s (i))" % (I01_ANSWER, rule))


def derived_ii_literal(codes: dict[str, str], rule: str) -> None:
    """G-I01B-9 (ii) [I3E-1 (a), I3F-6]: outside the `struct Derived {` and `impl Derived {` headers, DERIVED_LITERAL
    matches exactly once in i01_answer.rs, as the tail of fn derive's outermost block: its last outermost statement
    (outermost_statements) begins `Ok(` and whitespace, the literal sits at that offset, and the literal's closing
    brace (block_end) is followed only by whitespace and `)` to the statement's end. There is no `Self {` or `Self(`, no
    `Derived(` or `Derived::<>(` call form (the `struct Derived` header excluded), and no other observer source matches
    the pattern."""
    code = codes[I01_ANSWER]
    require(not SELF_LITERAL.search(code), "%s writes `Self{` or `Self(` (%s (ii))" % (I01_ANSWER, rule))
    headers = {found.start(1) for found in DERIVED_HEADER.finditer(code)}
    require(not [found for found in DERIVED_CALL.finditer(code) if found.start() not in headers],
            "%s writes a `Derived(` call form (%s (ii))" % (I01_ANSWER, rule))
    literals = [found for found in DERIVED_LITERAL.finditer(code) if found.start() not in headers]
    span = function_span(code, "derive")
    tail = False
    if len(literals) == 1 and span is not None:
        statements = outermost_statements(code, span[0], rule)
        if statements:
            start, end = statements[-1]
            head = re.match(r"Ok\(\s*", code[start:end])
            if head and start + head.end() == literals[0].start():
                close = block_end(code, literals[0].end() - 1)
                tail = close <= end and re.fullmatch(r"\s*\)\s*", code[close:end]) is not None
    require(tail, "%s writes the Derived literal other than once, as `Ok(Derived { .. })`, the tail of fn derive's "
            "outermost block (%s (ii))" % (I01_ANSWER, rule))
    for rel, other in sorted(codes.items()):
        if rel != I01_ANSWER:
            require(not DERIVED_LITERAL.search(other), "%s writes the Derived literal; only %s's fn derive does (%s (ii))"
                    % (rel, I01_ANSWER, rule))


def derived_iii_impls(codes: dict[str, str], rule: str) -> None:
    """G-I01B-9 (iii) [I3E-6], in G-I01B-3 (iii)'s form: every impl header in the observer whose tokens name Derived is
    exactly `impl Derived {`, one, in i01_answer.rs; it holds only getters, one per DERIVED_FIELDS field, each `fn
    <field>(&self) -> <type> { &self.<field> }` or `{ self.<field> }` (a `pub` visibility allowed), and no const, type,
    static, `&mut self` or other item."""
    homes = []
    for rel, code in sorted(codes.items()):
        for position, header in impl_headers(rel, code):
            if "Derived" in header.split():
                require(rel == I01_ANSWER and header == "impl Derived", "%s holds an impl naming Derived other than %s's "
                        "one `impl Derived {` (%s (iii))" % (rel, I01_ANSWER, rule))
                homes.append(position)
    require(len(homes) == 1, "%s holds an impl naming Derived other than its one `impl Derived {` (%s (iii))"
            % (I01_ANSWER, rule))
    code = codes[I01_ANSWER]
    opening = code.find("{", homes[0])
    rest = code[opening + 1:block_end(code, opening) - 1]
    require(not re.search(r"(?<!')\b(?:const|type|static)\b", rest), "%s's impl Derived holds a const, type or static "
            "(%s (iii))" % (I01_ANSWER, rule))
    for name in DERIVED_FIELDS:
        getters = list(re.finditer(r"(?:\bpub\s*(?:\([^)]*\)\s*)?)?\bfn\s+%s\s*\(\s*&\s*self\s*\)\s*->\s*[^{;]+\{" % name,
                                   rest))
        body = rest[getters[0].end():block_end(rest, getters[0].end() - 1) - 1] if len(getters) == 1 else ""
        require(len(getters) == 1 and re.sub(r"\s+", "", body) in ("&self.%s" % name, "self.%s" % name),
                "%s's impl Derived does not hold the one getter `fn %s(&self) -> .. { &self.%s }` (%s (iii))"
                % (I01_ANSWER, name, name, rule))
        rest = rest[:getters[0].start()] + rest[block_end(rest, getters[0].end() - 1):]
    require(not rest.strip(), "%s's impl Derived holds an item other than one getter per field (%s (iii))"
            % (I01_ANSWER, rule))


def derived_iv_fields(codes: dict[str, str], rule: str) -> None:
    """G-I01B-9 (iv) [I3F-4]: G-I01B-3 (iv)'s regex, `\\.\\s*(?:r#)?(<fields>)\\b(?!\\s*\\()`, finds no match in
    i01_answer.rs outside `impl Derived {`: every `.<field>` is a getter call, so no field is written, moved or reached
    through `&mut`; the literal's own initialisers are (ii)'s."""
    code = codes[I01_ANSWER]
    impls = list(re.finditer(r"\bimpl\s+Derived\s*\{", code))
    span = (impls[0].start(), block_end(code, impls[0].end() - 1)) if len(impls) == 1 else (0, 0)
    for use in re.finditer(r"\.\s*(?:r#)?(%s)\b(?!\s*\()" % "|".join(DERIVED_FIELDS), code):
        require(span[0] <= use.start() < span[1], "%s uses the Derived field %s other than through its getter (%s (iv))"
                % (I01_ANSWER, use.group(1), rule))


def derived_v_names(codes: dict[str, str], rule: str) -> None:
    """G-I01B-9 (v): Derived is renamed with `as` nowhere in the observer and named by no `type` item (read to its `;` at
    bracket depth 0, at any nesting, associated types included)."""
    for rel, code in sorted(codes.items()):
        try:
            type_items = [item_text(code, found.start(), "type") for found in re.finditer(r"\btype\b", code)]
        except GateError:
            raise GateError("%s holds a type item the alias rule cannot read (%s (v))" % (rel, rule)) from None
        require(not re.search(r"\bDerived\s+as\b|\bas\s+Derived\b", code)
                and not any(re.search(r"\bDerived\b", text) for text in type_items),
                "%s renames or aliases Derived (%s (v))" % (rel, rule))


def derived_vi_name_count(codes: dict[str, str], rule: str) -> None:
    """G-I01B-9 (vi) [I3E-1 (b), I3F-6], G-I01B-3 (vi)'s construction: in i01_answer.rs the word Derived occurs exactly
    six times, at `struct Derived`, `impl Derived {`, derive's return type, the literal (the pattern's one match inside
    derive's span), and the `derived: &Derived` parameter of refusals' and answer's exact signatures; each signature
    matches once, at brace depth 0 (R1-3's brace_depth). A helper takes the getters' values, not a Derived."""
    code = codes[I01_ANSWER]
    positions = []
    for pattern, signature in DERIVED_SIGNATURES:
        found = list(pattern.finditer(code))
        require(len(found) == 1 and brace_depth(code, found[0].start()) == 0, "%s does not hold `%s` exactly once, at its "
                "top level (%s (vi))" % (I01_ANSWER, signature, rule))
        positions.append(found[0].start(1))
    words = [found.start() for found in re.finditer(r"\bDerived\b", code)]
    span = function_span(code, "derive")
    expected = set(positions) | {found.start(1) for found in DERIVED_HEADER.finditer(code)}
    expected |= {found.start() for found in DERIVED_LITERAL.finditer(code) if span and span[0] < found.start() < span[1]}
    require(len(words) == 6 and set(words) == expected, "%s names Derived %d times, not at its six places (%s (vi))"
            % (I01_ANSWER, len(words), rule))


def derived_vii_top_level(codes: dict[str, str], rule: str) -> None:
    """G-I01B-9 (vii) [I3E-1 (a)], R1-3's construction: every impl header in i01_answer.rs lies at its top level (brace
    depth 0), and i01_answer.rs defines no module, inline or not."""
    code = codes[I01_ANSWER]
    require(not MODULE_ITEM.search(code), "%s defines a module (%s (vii))" % (I01_ANSWER, rule))
    for position, header in impl_headers(I01_ANSWER, code):
        require(brace_depth(code, position) == 0, "%s holds `%s` below its top level (%s (vii))"
                % (I01_ANSWER, header, rule))


def check_i01b_derived(base: Path) -> int:
    """HE-004-I01B3 G-I01B-9, `Derived` closed (DESIGN-I01B3 rev 4 section 4; DIB section 6). crates/observer's non-test
    sources are read as observer_code reads them (comments removed, literal contents emptied, the whitespace around `::`
    removed, strict test blocks blanked), `r#<name>` read as `<name>`; each sub-clause is its own function with its own
    message, so that any one can be disabled: (i) the struct, (ii) the literal as derive's tail, (iii) the impl of
    getters, (iv) the fields only through the getters, (v) no rename or type item, (vi) the name count at six places,
    (vii) every impl at the top level and no module. The number of clauses."""
    rule = "Derived closed, G-I01B-9"
    codes = {rel: RAW_IDENTIFIER.sub("", code) for rel, code in observer_code(base, rule).items()}
    require(I01_ANSWER in codes, "%s is missing (%s)" % (I01_ANSWER, rule))
    derived_i_struct(codes, rule)
    derived_ii_literal(codes, rule)
    derived_iii_impls(codes, rule)
    derived_iv_fields(codes, rule)
    derived_v_names(codes, rule)
    derived_vi_name_count(codes, rule)
    derived_vii_top_level(codes, rule)
    return 7


def check_i01b_sources(base: Path) -> int:
    """HE-004-I01B1 G-I01B-7 (a)-(d) (DESIGN-I01B rev 3 sections 2, 6 and 7.5; Q-I01B-28 amended; B1-4). Over
    crates/observer's sources, read as observer_code reads them (comments removed, literal contents emptied, the
    whitespace around `::` removed, strict test blocks blanked):
    (a) the `src/**/i01_*.rs` files (rglob) are exactly I01_FILES_BUILT (five in I01B1, six from HE-004-I01B3);
    (b) lib.rs's module declarations are exactly OBSERVER_LIB_MODULES, each once and in file form (`mod <name>;`), so a
        response module not named i01_* refuses too (HE-004-I01A PR review R1-4);
    (c) no other observer source declares a module item;
    (d) I01_LOGIC_BUILT and I01_NO_PANIC_BUILT hold the three I01B1 modules and, from HE-004-I01B3, i01_answer.
    The number of i01_ sources."""
    rule = "the i01_ sources, G-I01B-7"
    source = base / OBSERVER_CRATE / "src"
    present = sorted(path.relative_to(base).as_posix() for path in source.rglob("i01_*.rs"))
    require(present == sorted(I01_FILES_BUILT), "the i01_ sources present (%s) are not exactly %s (%s)"
            % (", ".join(present) or "none", ", ".join(sorted(I01_FILES_BUILT)), rule))
    codes = observer_code(base, rule)
    require(OBSERVER_LIB in codes, "%s is missing (%s)" % (OBSERVER_LIB, rule))
    declared = MODULE_DECLARATION.findall(codes[OBSERVER_LIB])
    require(sorted(name for name, _ in declared) == sorted(OBSERVER_LIB_MODULES) and all(end == ";" for _, end in declared),
            "%s declares the modules [%s], not exactly OBSERVER_LIB_MODULES, each once in file form (%s)"
            % (OBSERVER_LIB, ", ".join(name + end for name, end in declared), rule))
    for rel, code in sorted(codes.items()):
        if rel != OBSERVER_LIB:
            require(not MODULE_ITEM.search(code), "%s declares a module; only lib.rs does (%s)" % (rel, rule))
    missing = [name for name in I01B3_MODULES if name not in I01_LOGIC_BUILT or name not in I01_NO_PANIC_BUILT]
    require(not missing, "%s miss the logic or the no-panic rule (%s)" % (", ".join(missing), rule))
    return len(present)


def pinned_constant(base: Path, rel: str, name: str, kind: str, form: str,
                    rule: str) -> tuple[int | str, list[str], int]:
    """HE-004-I01B1 G-I01B-8: the one line-anchored `pub const <name>: <kind> = <form>;` of a raw source, the only
    `const <name>` there: its value (the form's integer, underscores removed), the source's lines and the line's
    index. HE-004-I01B3 (DESIGN-I01B3 rev 4 section 5; I3E-3): extended to `&str`, whose form is STR_FORM (printable
    ASCII without `"` or `\\`, so no escape) and whose value is the text. HE-004-I01B5 (DESIGN-I01B5 rev 5 section 6.4;
    I5E-7): an array kind (`[&str; 5]`) is read as its text too, compared whole."""
    path = base / rel
    require(path.is_file(), "%s is missing (%s)" % (rel, rule))
    raw = path.read_text(encoding="utf-8")
    lines = raw.split("\n")
    pattern = re.compile(r"pub const %s: %s = %s;" % (re.escape(name), re.escape(kind), form))
    found = [(index, match) for index, line in enumerate(lines) if (match := pattern.fullmatch(line))]
    require(len(found) == 1 and len(re.findall(r"\bconst\s+%s\b" % re.escape(name), raw)) == 1,
            "%s does not define %s exactly once, as a line-anchored pub const (%s)" % (rel, name, rule))
    index, match = found[0]
    value = match.group(1)
    return (value if kind == "&str" or kind.startswith("[") else int(value.replace("_", ""))), lines, index


def check_i01b_constants(base: Path) -> int:
    """HE-004-I01B1 G-I01B-8, the constants (DESIGN-I01B rev 3 section 6; B2-7), each against its own source, read from
    the raw sources (pinned_constant):
    - i01_gate.rs's GATE_BOUND_MS is the vendored definitions.json's captureGate.boundMs, which is its bound's cycleMs
      plus scrapeToSetMs plus setBudgetMs;
    - observe.rs's CYCLE and capture.rs's SCRAPE_TO_SET and SET_BUDGET (`Duration::from_secs(<n>)`, read in place) are
      those three, in seconds;
    - i01_gate.rs's ANSWER_LIMIT (65,536; VPO :86-88), FRESHNESS_WINDOW_SECONDS (5; VPO :128) and
      EXCHANGE_DEADLINE_SECONDS (2; Q-I01B-21 (a)) are their literal pins, each with its citation in the doc comment
      directly above it.
    One refusal per constant. The number of constants (seven)."""
    rule = "constants and texts, G-I01B-8"
    try:
        capture_gate = json.loads((base / I01B_DEFINITIONS).read_text(encoding="utf-8"))["captureGate"]
        bound, parts = capture_gate["boundMs"], capture_gate["bound"]
        sources = {member: parts[member] for _, _, member in I01B_DURATION_PINS}
    except (OSError, ValueError, KeyError, TypeError):
        raise GateError("%s has no readable captureGate bound (%s)" % (I01B_DEFINITIONS, rule)) from None
    require(all(type(value) is int for value in [bound, *sources.values()]) and bound == sum(sources.values()),
            "%s's captureGate.boundMs is not its bound's three parts (%s)" % (I01B_DEFINITIONS, rule))
    name, kind = I01B_GATE_BOUND
    value, _, _ = pinned_constant(base, I01_GATE_RS, name, kind, r"([0-9][0-9_]*)", rule)
    require(value == bound, "%s's %s is not %s's captureGate.boundMs (%s)" % (I01_GATE_RS, name, I01B_DEFINITIONS, rule))
    for rel, name, member in I01B_DURATION_PINS:
        value, _, _ = pinned_constant(base, rel, name, "Duration", r"Duration::from_secs\(([0-9][0-9_]*)\)", rule)
        require(value * 1000 == sources[member],
                "%s's %s is not %s's captureGate.bound.%s (%s)" % (rel, name, I01B_DEFINITIONS, member, rule))
    for name, kind, pinned, citation in I01B_LITERAL_PINS:
        value, lines, index = pinned_constant(base, I01_GATE_RS, name, kind, r"([0-9][0-9_]*)", rule)
        above = index
        while above > 0 and lines[above - 1].startswith("///"):
            above -= 1
        documented = " ".join(line[3:].strip() for line in lines[above:index])
        require(value == pinned and citation in documented,
                "%s does not pin %s to %d with its citation %s (%s)" % (I01_GATE_RS, name, pinned, citation, rule))
    return 1 + len(I01B_DURATION_PINS) + len(I01B_LITERAL_PINS)


def check_i01b_refusal_texts(base: Path) -> int:
    """HE-004-I01B1 G-I01B-8, the texts (DESIGN-I01B rev 3 section 6): the refusal texts the three I01B1 modules write,
    their string literals read without comments and with literals kept that start with one of the contract's eleven
    keys and `: `, are exactly the vendored definitions.json's refusalTexts, each written at least once, and no other
    key-prefixed text is written. The number of texts."""
    rule = "constants and texts, G-I01B-8"
    try:
        definitions = json.loads((base / I01B_DEFINITIONS).read_text(encoding="utf-8"))
        pinned = definitions["refusalTexts"]
        keys = list(definitions["projections"]) + list(definitions["enforcementDigests"])
    except (OSError, ValueError, KeyError, TypeError):
        raise GateError("%s has no readable refusalTexts and keys (%s)" % (I01B_DEFINITIONS, rule)) from None
    require(type(pinned) is list and all(type(text) is str for text in pinned) and len(set(pinned)) == len(pinned)
            and len(keys) == 11, "%s's refusalTexts or keys are not readable (%s)" % (I01B_DEFINITIONS, rule))
    prefix = re.compile(r"(?:%s): " % "|".join(re.escape(key) for key in keys))
    written = set()
    for name in I01B1_MODULES:
        rel = "crates/observer/src/%s.rs" % name
        require((base / rel).is_file(), "%s is missing (%s)" % (rel, rule))
        try:
            kept = rust_code((base / rel).read_text(encoding="utf-8"), literals=True)
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
        written |= {literal for literal in RUST_STRING.findall(kept) if prefix.match(literal)}
    extra, missing = sorted(written - set(pinned)), sorted(set(pinned) - written)
    require(not extra and not missing, "the I01B1 modules' refusal texts are not exactly %s's refusalTexts: extra %s, "
            "missing %s (%s)" % (I01B_DEFINITIONS, extra, missing, rule))
    return len(pinned)


# HE-004-I01B3 G-I01B-8's I01B3 checks (DESIGN-I01B3 rev 4 section 5; I3D-7, I3E-3, I3F-1..3; the monitor's rulings on
# round 3): every text self_check and answer write is a pinned `pub const <NAME>_TEXT: &str` in i01_answer.rs with its
# citation; the JSON member names and schemaVersion's value are pinned `pub const KEY_<NAME>: &str`; the sha256: prefix
# and the zero digest come only from sha256::prefixed and crate::i01_request::ZERO_DIGEST. Each check (t1)-(t7) is its
# own function with its own message, called from check_i01b3_texts.
STR_FORM = r'"([ !#-\[\]-~]*)"'
VPO_CITATION = "scripts/validate_policy_observation.py:%s"
R10_CITATION = "R10-defined, MODEL_DEFINED R201"
I01B3_TEXT_PINS = (
    ("OBSERVATION_BYTES_TEXT", "observation bytes exceeded", VPO_CITATION % "77"),
    ("INVALID_OBSERVATION_TEXT", "invalid protected observation data", VPO_CITATION % "138"),
    ("OBSERVED_IDENTITY_TEXT", "observed identity or digest", VPO_CITATION % "107-108"),
    ("OBSERVED_NAMESPACE_TEXT", "observed namespace", VPO_CITATION % "109"),
    ("REQUEST_BINDING_TEXT", "request binding", VPO_CITATION % "110-111"),
    ("RESPONSE_SUBSTITUTION_TEXT", "response substitution", VPO_CITATION % "112-113"),
    ("INITIAL_CHAIN_TEXT", "initial chain", VPO_CITATION % "114-115"),
    ("CHAIN_GAP_TEXT", "chain gap", VPO_CITATION % "116-121"),
    ("RESTART_TEXT", "restart, drift or reused challenge", VPO_CITATION % "122-124"),
    ("CLOCK_ROLLBACK_TEXT", "clock rollback", VPO_CITATION % "125"),
    ("STALE_OR_FUTURE_TEXT", "stale or future", VPO_CITATION % "126-127"),
    ("FRESHNESS_WINDOW_TEXT", "freshness window", VPO_CITATION % "128"),
    ("ENFORCEMENT_PROOF_TEXT", "enforcement proof mismatch", VPO_CITATION % "129-130"),
    ("QUOTA_HEADROOM_TEXT", "actual quota headroom", VPO_CITATION % "131-134"),
    ("RECORD_DIGEST_TEXT", "capture record digest differs", R10_CITATION),
    ("ANSWER_WINDOW_TEXT", "answer outside its windows", R10_CITATION),
    ("ANSWER_ROLLBACK_TEXT", "answer clock rollback", R10_CITATION),
)
I01B3_KEY_CONSTS = (
    # The observation's 14 members (CS `$defs.observation`).
    ("KEY_SCHEMA_VERSION", "schemaVersion"), ("KEY_BINDING_DIGEST", "bindingDigest"), ("KEY_RUN_NONCE", "runNonce"),
    ("KEY_CHALLENGE", "challenge"), ("KEY_SEQUENCE", "sequence"), ("KEY_PREVIOUS_DIGEST", "previousObservationDigest"),
    ("KEY_BOOT_ID", "observerBootId"), ("KEY_GENERATION", "generation"), ("KEY_OBSERVED_AT", "observedAt"),
    ("KEY_EXPIRES_AT", "expiresAt"), ("KEY_NAMESPACE", "namespace"), ("KEY_PROJECTIONS", "projections"),
    ("KEY_QUOTA", "quota"), ("KEY_ENFORCEMENT", "enforcement"),
    # The namespace member's and a projection's members.
    ("KEY_NAME", "name"), ("KEY_UID", "uid"), ("KEY_RESOURCE_VERSION", "resourceVersion"), ("KEY_API_VERSION", "apiVersion"),
    ("KEY_KIND", "kind"), ("KEY_PROJECTION_DIGEST", "projectionDigest"),
    # The quota pair's members and units, and the enforcement member's generation.
    ("KEY_HARD", "hard"), ("KEY_USED", "used"), ("KEY_PODS", "pods"), ("KEY_CONFIG_MAPS", "configMaps"),
    ("KEY_SERVICES", "services"), ("KEY_CPU_MILLIS", "cpuMillis"), ("KEY_MEMORY_BYTES", "memoryBytes"),
    ("KEY_EPHEMERAL_STORAGE_BYTES", "ephemeralStorageBytes"), ("KEY_POLICY_GENERATION", "policyGeneration"),
    # The signed binding's members (`$defs.binding`), the v4 record's host and boot id, the configuration's namespace and
    # a listed object's metadata.
    ("KEY_SCOPE", "scope"), ("KEY_VALID_FROM", "validFrom"), ("KEY_ENFORCEMENT_PINS", "enforcementPins"),
    ("KEY_HOST", "host"), ("KEY_HOST_BOOT_ID", "bootId"), ("KEY_QUALIFICATION_NAMESPACE", "qualificationNamespace"),
    ("KEY_METADATA", "metadata"),
    # schemaVersion's value (`$defs.observation`'s const).
    ("KEY_OBSERVATION_SCHEMA", "planeon.internal.policy-observation/v1"),
)
I01B3_R10_TEXTS = ("RECORD_DIGEST_TEXT", "ANSWER_WINDOW_TEXT", "ANSWER_ROLLBACK_TEXT")
# (t4): the routes to a &'static str other than a pinned const, in OBSERVER_LOGIC_WORDS' form.
I01B3_REFUSED_MACROS = re.compile(r"\b(?:stringify|concat|include_str|include_bytes|env|option_env|format_args|file|"
                                  r"module_path)\s*!")
I01B3_REFUSED_WORDS = re.compile(r"\b(?:leak|from_utf8|from_utf8_unchecked|transmute)\b")
# (t5): the positions every refusal text passes through, each word called past an optional turbofish (call_opening;
# PR review round 1's R1-1 (a)), and the I01B1 methods that return one contract refusal text (`pub fn <name>(self) ->
# &'static str` in i01_digest.rs's impl DigestKey, read at check time).
I01B3_REFUSAL_WORDS = re.compile(r"\b(Err|ok_or|ok_or_else|map_err)\b")
I01B3_RULE_WORD = re.compile(r"(?<![\w.])require\b")
I01B3_PUSH_WORD = re.compile(r"\.\s*push\b")
# The positions whose argument is a closure, never a fn item: map_err( [R1-1 (d)] and ok_or_else( [R2-1].
I01B3_CLOSURE_ONLY = ("map_err", "ok_or_else")
I01B1_REFUSAL_METHODS = ("malformed", "bound_exceeded", "differs")
I01B1_DIGEST_RS = "crates/observer/src/i01_digest.rs"
# (t5)'s refusals' list [R1-1 (c), tightened by PR review round 2's R2-3]: its one declaration in fn refusals' outermost
# block, and the only two methods it may be named with there, the write `.push(` and the read `.contains(`.
I01B3_LIST_DECLARATION = re.compile(r"\blet\s+mut\s+([a-z_][a-z0-9_]*)\s*:\s*Vec\s*<\s*&\s*'static\s+str\s*>\s*=\s*"
                                    r"Vec::new\(\s*\)\s*;")
I01B3_LIST_METHODS = ("push", "contains")
# (t8) [R1-1 (b)]: the words that occur only as a call, in OBSERVER_LOGIC_WORDS' form; (t2) and (t9) [R1-2 (a), (b)]:
# str named as a word, parenthesized or not.
I01B3_CALL_ONLY = tuple((re.compile(r"(?<![\w.])%s\b" % word if word == "require" else r"\b%s\b" % word), word)
                        for word in ("Err", "require", "ok_or", "ok_or_else", "map_err"))
I01B3_STR_WORD = re.compile(r"\bstr\b")


def call_opening(code: str, index: int) -> int | None:
    """R1-1 (a): the index of the `(` that calls the word ending at `index`, past whitespace and an optional turbofish
    `::<..>` (DERIVED_LITERAL's `(?:::\\s*<..>)?` style, its angle brackets balanced, a `>` after `-` closing none and a
    `;`, `{` or `}` ending the search); None when the word is not called there."""
    at = index + len(code[index:]) - len(code[index:].lstrip())
    if code.startswith("::", at):
        at += 2
        at += len(code[at:]) - len(code[at:].lstrip())
        if not code.startswith("<", at):
            return None
        depth = 0
        while at < len(code):
            char = code[at]
            if char == "<":
                depth += 1
            elif char == ">" and code[at - 1] != "-":
                depth -= 1
                if depth == 0:
                    break
            elif char in ";{}":
                return None
            at += 1
        else:
            return None
        at += 1
        at += len(code[at:]) - len(code[at:].lstrip())
    return at if code.startswith("(", at) else None


def answer_source(base: Path, rule: str) -> tuple[str, str, str]:
    """i01_answer.rs's raw text, its code without comments with literals kept (rust_code), and its code without comments
    with literal contents emptied and the whitespace around `::` removed."""
    path = base / I01_ANSWER
    require(path.is_file(), "%s is missing (%s)" % (I01_ANSWER, rule))
    raw = path.read_text(encoding="utf-8")
    try:
        return raw, rust_code(raw, literals=True), PATH_SPACE.sub("::", rust_code(raw))
    except GateError as error:
        raise GateError("%s: %s (%s)" % (I01_ANSWER, error, rule)) from None


def answer_item_names(code: str) -> set[str]:
    """(t5)'s item names [PR review round 2's R2-1, the first of its two changes]: every `fn` (`\\bfn\\s+(name)`, whatever
    precedes it: `const fn`, `pub const fn`, `unsafe fn`, `async fn`) and every `const` or `static` item
    (`\\b(?:const|static)\\s+(name)\\s*[:=]`) of i01_answer.rs, so that no qualifier hides one. HE-004-I01B5 (the round-3
    NOTE, DESIGN-I01B5 rev 5 section 6.7) names it, so that each of R2-1's two changes has a row that only it refuses."""
    return (set(re.findall(r"\bfn\s+([A-Za-z_]\w*)", code))
            | set(re.findall(r"\b(?:const|static)\s+([A-Za-z_]\w*)\s*[:=]", code)))


def generic_parameter(code: str, position: int) -> bool:
    """R2-4 (HE-004-I01B3 PR review round 3, a NOTE carried to HE-004-I01B5; DESIGN-I01B5 rev 5 section 6.7): whether
    the `const` at `position` opens a const generic parameter, which (t2) skips: the text before it, past whitespace,
    ends with `<` or `,`, and walking back from there over balanced `(`, `[` and `<` brackets (a `>` after `-` closing
    none) an unmatched `<` comes before any `;`, `{`, `}`, or unmatched `(` or `[`. A const item never follows `<` or `,`,
    so no item is skipped."""
    before = code[:position].rstrip()
    if not before.endswith(("<", ",")):
        return False
    depth = 0
    for index in range(len(before) - 1, -1, -1):
        char = before[index]
        if char in ";{}":
            return False
        if char in ")]" or (char == ">" and before[index - 1:index] != "-"):
            depth += 1
        elif char in "([":
            if depth == 0:
                return False
            depth -= 1
        elif char == "<":
            if depth == 0:
                return True
            depth -= 1
    return False


def answer_texts_t1_pins(base: Path, rule: str) -> int:
    """(t1) The pins: pinned_constant (`&str`) holds each I01B3_TEXT_PINS const to its text with its citation in the
    `///` doc comment directly above it, and each I01B3_KEY_CONSTS const to its value."""
    for name, text, citation in I01B3_TEXT_PINS:
        value, lines, index = pinned_constant(base, I01_ANSWER, name, "&str", STR_FORM, rule + " (t1)")
        above = index
        while above > 0 and lines[above - 1].startswith("///"):
            above -= 1
        documented = " ".join(line[3:].strip() for line in lines[above:index])
        require(value == text and citation in documented, "%s does not pin %s to %r with its citation %s (%s (t1))"
                % (I01_ANSWER, name, text, citation, rule))
    for name, text in I01B3_KEY_CONSTS:
        value, _, _ = pinned_constant(base, I01_ANSWER, name, "&str", STR_FORM, rule + " (t1)")
        require(value == text, "%s does not pin %s to %r (%s (t1))" % (I01_ANSWER, name, text, rule))
    return len(I01B3_TEXT_PINS) + len(I01B3_KEY_CONSTS)


def answer_texts_t2_set(base: Path, rule: str) -> None:
    """(t2) The set [I3F-2; PR review round 1's R1-2 (a)]: in i01_answer.rs read without comments, every const item
    whose type text names str as a word (I01B3_STR_WORD: `&str`, `&'static str`, `&(str)`, `&'static (str)`, a const
    array or Option of them), at any depth, is one of the 17 text names or a listed key name, each defined exactly
    once, as a top-level, line-anchored `pub const <NAME>: &str = "<text>";`; their values are pairwise distinct; no
    key value equals a text, a contract refusal text (definitions.json's refusalTexts, B1_MALFORMED's among them); no
    R10 text equals a VPO text or a contract text. A str named through a `type` alias is (t9)'s. HE-004-I01B5 (R2-4): a
    `const` that opens a const generic parameter (generic_parameter) is no const item and is skipped."""
    _, kept, code = answer_source(base, rule)
    try:
        refusals = json.loads((base / I01B_DEFINITIONS).read_text(encoding="utf-8"))["refusalTexts"]
    except (OSError, ValueError, KeyError, TypeError):
        raise GateError("%s has no readable refusalTexts (%s (t2))" % (I01B_DEFINITIONS, rule)) from None
    texts = {name: text for name, text, _ in I01B3_TEXT_PINS}
    keys = {name: text for name, text in I01B3_KEY_CONSTS}
    defined: dict[str, int] = {}
    for item in re.finditer(r"\bconst\s+([A-Za-z_]\w*)\s*:", code):
        if generic_parameter(code, item.start()):
            continue
        try:
            declared = item_text(code, item.start(), "const")
        except GateError:
            raise GateError("%s holds a const item (t2) cannot read (%s (t2))" % (I01_ANSWER, rule)) from None
        name, kind = item.group(1), declared[item.end() - item.start():].split("=", 1)[0]
        if not I01B3_STR_WORD.search(kind):
            continue
        require(name in texts or name in keys, "%s defines the str const %s, neither a pinned text nor a listed key "
                "(%s (t2))" % (I01_ANSWER, name, rule))
        require(brace_depth(code, item.start()) == 0, "%s defines the str const %s below its top level (%s (t2))"
                % (I01_ANSWER, name, rule))
        defined[name] = defined.get(name, 0) + 1
    values: dict[str, str] = {}
    for line in kept.split("\n"):
        form = re.fullmatch(r"pub const ([A-Z][A-Z0-9_]*): &str = %s;" % STR_FORM, line)
        if form and (form.group(1) in texts or form.group(1) in keys):
            values.setdefault(form.group(1), form.group(2))
    listed = sorted(set(texts) | set(keys))
    missing = [name for name in listed if name not in values or defined.get(name) != 1]
    require(not missing, "%s does not define %s exactly once, as a top-level, line-anchored pub const (%s (t2))"
            % (I01_ANSWER, ", ".join(missing), rule))
    require(len(set(values.values())) == len(values), "%s holds two str consts with one value (%s (t2))" % (I01_ANSWER, rule))
    text_values = {values[name] for name in texts}
    for name in keys:
        require(values[name] not in text_values and values[name] not in refusals, "%s's key const %s holds a refusal "
                "text (%s (t2))" % (I01_ANSWER, name, rule))
    vpo = {values[name] for name in texts if name not in I01B3_R10_TEXTS}
    for name in I01B3_R10_TEXTS:
        require(values[name] not in vpo and values[name] not in refusals, "%s's R10 text %s equals a VPO or contract text "
                "(%s (t2))" % (I01_ANSWER, name, rule))


def answer_texts_t3_no_other_string(base: Path, rule: str) -> None:
    """(t3) No other string [I3F-3]: in i01_answer.rs read without comments and with literals kept, no `"` appears
    outside the lines (t1)'s fullmatch accepts, the pinned text and key consts' lines; so no `"..."`, raw, byte or C
    string (`r"`, `r#"`, `b"`, `br"`, `c"`, `cr"`), `format!` string or quote character is written."""
    _, kept, _ = answer_source(base, rule)
    pinned = {name for name, _, _ in I01B3_TEXT_PINS} | {name for name, _ in I01B3_KEY_CONSTS}
    for number, line in enumerate(kept.split("\n"), 1):
        if '"' not in line:
            continue
        form = re.fullmatch(r"pub const ([A-Z][A-Z0-9_]*): &str = %s;" % STR_FORM, line)
        require(form is not None and form.group(1) in pinned, "%s writes a string outside its pinned const lines, at "
                "code line %d (%s (t3))" % (I01_ANSWER, number, rule))


def answer_texts_t4_routes(base: Path, rule: str) -> None:
    """(t4) No other route to a `&'static str` [I3F-1]: i01_answer.rs, read as OBSERVER_LOGIC_WORDS reads a logic module,
    names none of the macros stringify!, concat!, include_str!, include_bytes!, env!, option_env!, format_args!, file!
    and module_path!, and none of the words leak, from_utf8, from_utf8_unchecked and transmute."""
    _, _, code = answer_source(base, rule)
    found = I01B3_REFUSED_MACROS.search(code) or I01B3_REFUSED_WORDS.search(code)
    require(not found, "%s names %s, a route to a text other than a pinned const (%s (t4))"
            % (I01_ANSWER, found.group(0) if found else "", rule))


def answer_texts_t5_positions(base: Path, rule: str) -> int:
    """(t5) Every refusal names a const, positively [I3F-1], read with call_arguments as G-I01B-4 (b) reads observe::run(:
    the argument of every `Err(`, `ok_or(`, `ok_or_else(` and `map_err(` (for a closure, its body), the rule helper
    `require(`'s text argument, and every `.push(` argument, each word called past an optional turbofish (call_opening,
    PR review round 1's R1-1 (a)), is exactly one const named in I01B3_TEXT_PINS, one lower-case binding, or one
    I01B1_REFUSAL_METHODS method called on a lower-case binding. A lower-case name counts as a binding only when no
    `fn`, `const` or `static` item of i01_answer.rs has that name [R1-2 (c)], each item name read so that no qualifier
    hides it (`\\bfn\\s+(name)` whatever precedes `fn`, as in `const fn`, `pub const fn`, `unsafe fn` or `async fn`, and
    `\\b(?:const|static)\\s+(name)\\s*[:=]`; PR review round 2's R2-1); and the arguments of `map_err(` [R1-1 (d)] and
    `ok_or_else(` [R2-1] are closures, never fn items. An `Err(` pattern (followed by `=>`, by `=` other than `==`, or
    by `|` other than `||`) constructs nothing and is not read; a word that is not called is (t8)'s. Refusals' list
    [R1-1 (c), tightened by R2-3; refusals_list_names]: fn refusals declares it once, in its outermost block, as
    `let mut <list>: Vec<&'static str> = Vec::new();`, its tail is `<list>`, and in its body the list is named only
    there and as the receiver of `.push(` (a position read above) or `.contains(`. Each listed method is
    `pub fn <name>(self) -> &'static str` in i01_digest.rs. The number of positions read."""
    _, _, code = answer_source(base, rule)
    digest = base / I01B1_DIGEST_RS
    require(digest.is_file(), "%s is missing (%s (t5))" % (I01B1_DIGEST_RS, rule))
    digest_code = PATH_SPACE.sub("::", rust_code(digest.read_text(encoding="utf-8")))
    for method in I01B1_REFUSAL_METHODS:
        require(len(re.findall(r"\bpub\s+fn\s+%s\s*\(\s*self\s*\)\s*->\s*&\s*'static\s+str\s*\{" % method, digest_code)) == 1,
                "%s does not define the refusal method %s returning one text (%s (t5))" % (I01B1_DIGEST_RS, method, rule))
    texts = {name for name, _, _ in I01B3_TEXT_PINS}
    items = answer_item_names(code)
    method = re.compile(r"([a-z_][a-z0-9_]*)\s*\.\s*(?:%s)\s*\(\s*\)" % "|".join(I01B1_REFUSAL_METHODS))

    def binding(name: str) -> bool:
        return re.fullmatch(r"[a-z_][a-z0-9_]*", name) is not None and name not in items

    def named(argument: str, closure_only: bool = False) -> bool:
        closure = re.fullmatch(r"(?:move\s+)?\|[^|]*\|\s*(.*)", argument.strip(), re.S)
        if closure_only and closure is None:
            return False
        argument = (closure.group(1) if closure else argument).strip()
        receiver = method.fullmatch(argument)
        return argument in texts or binding(argument) or (receiver is not None and binding(receiver.group(1)))

    def refused(word: str, arguments: list[str]) -> str:
        return ("%s's %s( argument(s) `%s` not one pinned text const, one lower-case binding that no item names, or one "
                "I01B1 refusal method on such a binding%s (%s (t5))"
                % (I01_ANSWER, word, " ".join(" ".join(arguments).split()), ", %s( taking a closure" % word
                   if word in I01B3_CLOSURE_ONLY else "", rule))

    read = 0
    for word in I01B3_REFUSAL_WORDS.finditer(code):
        opening = call_opening(code, word.end())
        if opening is None:
            continue
        after = code[paren_end(code, opening):].lstrip()
        if word.group(1) == "Err" and (after.startswith("=>") or re.match(r"=(?!=)", after) or re.match(r"\|(?!\|)", after)):
            continue
        arguments = call_arguments(code, opening)
        require(len(arguments) == 1 and named(arguments[0], word.group(1) in I01B3_CLOSURE_ONLY),
                refused(word.group(1), arguments))
        read += 1
    for word in I01B3_RULE_WORD.finditer(code):
        opening = call_opening(code, word.end())
        if opening is None or re.search(r"\bfn\s*$", code[:word.start()]):
            continue
        arguments = call_arguments(code, opening)
        require(len(arguments) == 2 and named(arguments[1]), refused("require", arguments))
        read += 1
    for word in I01B3_PUSH_WORD.finditer(code):
        opening = call_opening(code, word.end())
        if opening is None:
            continue
        arguments = call_arguments(code, opening)
        require(len(arguments) == 1 and named(arguments[0]), refused(".push", arguments))
        read += 1
    refusals_list_names(code, rule)
    return read


def refusals_list_names(code: str, rule: str) -> None:
    """(t5)'s refusals' list [R1-1 (c)], as answer_texts_t5_positions states it. U6's refusals_list_positions,
    tightened by PR review round 2's R2-3 and renamed, since it no longer returns positions: inside fn refusals the
    list's name occurs only at its one declaration (in the outermost block), its tail, and as the receiver of `.push(`
    (whose argument the push loop reads) or `.contains(`; `.extend(`, `.insert(`, `Vec::push(&mut <list>, ..)`, a
    helper taking `&mut <list>` (a module fn named push included) and any other naming refuse. Outside fn refusals,
    `.extend(` and `.insert(` stay legal (the shipped file uses both)."""
    span = function_span(code, "refusals")
    require(span is not None, "%s does not define fn refusals once (%s (t5))" % (I01_ANSWER, rule))
    opening, end = span
    declared = list(I01B3_LIST_DECLARATION.finditer(code, opening, end))
    statements = outermost_statements(code, opening, rule)
    outermost = {start for start, _ in statements}
    require(len(declared) == 1 and declared[0].start() in outermost, "%s's fn refusals does not declare its list once, in "
            "its outermost block, as `let mut <list>: Vec<&'static str> = Vec::new();` (%s (t5))" % (I01_ANSWER, rule))
    name, declaration = declared[0].group(1), declared[0].start(1)
    tail = statements[-1]
    require(code[tail[0]:tail[1]].strip() == name, "%s's fn refusals does not return its list %s as its tail (%s (t5))"
            % (I01_ANSWER, name, rule))
    for found in re.finditer(r"\b%s\b" % name, code[:end]):
        if found.start() < opening or found.start() in (declaration, tail[0]):
            continue
        call = re.match(r"\s*\.\s*(%s)\b" % "|".join(I01B3_LIST_METHODS), code[found.end():])
        require(call is not None and call_opening(code, found.end() + call.end()) is not None,
                "%s's fn refusals names its list %s other than at its declaration, its tail and the receivers of %s "
                "(%s (t5))" % (I01_ANSWER, name, " and ".join(".%s(" % method for method in I01B3_LIST_METHODS), rule))


def answer_texts_t6_key_prefixed(base: Path, rule: str) -> None:
    """(t6) The key-prefixed clause [I3E-3]: i01_answer.rs writes no string literal, const values included, that starts
    with one of the contract's eleven keys and `: `; an empty set, checked on its own, not as part of
    check_i01b_refusal_texts' union."""
    _, kept, _ = answer_source(base, rule)
    try:
        definitions = json.loads((base / I01B_DEFINITIONS).read_text(encoding="utf-8"))
        keys = list(definitions["projections"]) + list(definitions["enforcementDigests"])
    except (OSError, ValueError, KeyError, TypeError):
        raise GateError("%s has no readable keys (%s (t6))" % (I01B_DEFINITIONS, rule)) from None
    require(len(keys) == 11, "%s's keys are not readable (%s (t6))" % (I01B_DEFINITIONS, rule))
    prefix = re.compile(r"(?:%s): " % "|".join(re.escape(key) for key in keys))
    written = sorted({literal for literal in RUST_STRING.findall(kept) if prefix.match(literal)})
    require(not written, "%s writes the key-prefixed text(s) %s; it writes none (%s (t6))" % (I01_ANSWER, written, rule))


def answer_texts_t7_no_static(base: Path, rule: str) -> None:
    """(t7) No static [I3F-1]: i01_answer.rs names no `static`, in LINUX_OS_STATE's form `(?<!')\\bstatic\\b`."""
    _, _, code = answer_source(base, rule)
    require(not re.search(r"(?<!')\bstatic\b", code), "%s names static (%s (t7))" % (I01_ANSWER, rule))


def answer_texts_t8_calls_only(base: Path, rule: str) -> None:
    """(t8) Calls only [PR review round 1's R1-1 (b)], in OBSERVER_LOGIC_WORDS' form (I01B3_CALL_ONLY): in i01_answer.rs
    read without comments, each of the words Err, require (the rule helper), ok_or, ok_or_else and map_err occurs only
    as a call, past an optional turbofish (call_opening). So `Err` or the rule helper as a function value
    (`.map_or(Ok(()), Err)`, `let rule = require;`) is refused; an `Err(` pattern and `fn require(` are call-shaped and
    pass."""
    _, _, code = answer_source(base, rule)
    for pattern, word in I01B3_CALL_ONLY:
        for found in pattern.finditer(code):
            require(call_opening(code, found.end()) is not None, "%s names %s other than as a call (%s (t8))"
                    % (I01_ANSWER, word, rule))


def answer_texts_t9_no_str_alias(base: Path, rule: str) -> None:
    """(t9) No alias of str [PR review round 1's R1-2 (b)]: i01_answer.rs, read without comments, defines no `type` item
    whose right side names str as a word (I01B3_STR_WORD: `type Text = str;`, `type Text = (str);`), so no const's type
    names str without the word (t2) reads."""
    _, _, code = answer_source(base, rule)
    for item in re.finditer(r"\btype\s+([A-Za-z_]\w*)", code):
        declared = code[item.end():].split(";", 1)[0]
        right = declared.split("=", 1)[1] if "=" in declared else ""
        require(not I01B3_STR_WORD.search(right), "%s defines the type %s, whose right side names str (%s (t9))"
                % (I01_ANSWER, item.group(1), rule))


def answer_texts_t10_refusals_no_return(base: Path, rule: str) -> None:
    """(t10) No early exit from fn refusals [PR review round 2's R2-2]: in i01_answer.rs read without comments, the word
    `return` occurs nowhere inside fn refusals' span (function_span, its closures included), so the answer list leaves
    refusals only as its tail, the list (t5) pins; `return vec![..]` or `return Vec::from([..])` is refused."""
    _, _, code = answer_source(base, rule)
    span = function_span(code, "refusals")
    require(span is not None, "%s does not define fn refusals once (%s (t10))" % (I01_ANSWER, rule))
    require(not re.search(r"\breturn\b", code[span[0]:span[1]]), "%s's fn refusals returns early; its list leaves only "
            "as its tail (%s (t10))" % (I01_ANSWER, rule))


# (t11) [HE-004-I01B3 PR review round 3's R3-1, carried to HE-004-I01B5; DESIGN-I01B5 rev 5 section 6.7]: answer's step 2,
# the answer list's one consumer, matched whole, spacing free, the binding named twice the same.
I01B5_STEP_TWO = re.compile(r"if\s+let\s+Some\s*\(\s*&\s*([a-z_][a-z0-9_]*)\s*\)\s*=\s*refusals\s*\(\s*derived\s*,\s*facts\s*\)"
                            r"\s*\.\s*first\s*\(\s*\)\s*\{\s*return\s+Err\s*\(\s*\1\s*\)\s*;\s*\}")


def answer_texts_t11_step_two(base: Path, rule: str) -> None:
    """(t11) The answer list's consumer [R3-1]: in i01_answer.rs read without comments (literal contents emptied), fn
    answer's outermost block (outermost_statements) holds exactly one statement that is exactly `if let Some(&<b>) =
    refusals(derived, facts).first() { return Err(<b>); }` (I01B5_STEP_TWO, spacing free), and the word refusals occurs
    exactly twice: `fn refusals(` and that statement's call. So a key text fed in at the consumer without a local, as
    `.first().or(Some(&KEY_SCOPE))` (S1) or `.iter().chain(&[KEY_SCOPE]).next()` (S2), refuses, and so do a second call
    and a fn-item reference."""
    _, _, code = answer_source(base, rule)
    span = function_span(code, "answer")
    require(span is not None, "%s does not define fn answer once (%s (t11))" % (I01_ANSWER, rule))
    statements = outermost_statements(code, span[0], rule)
    steps = [statement for statement in statements if I01B5_STEP_TWO.fullmatch(code[statement[0]:statement[1]].strip())]
    words = [found.start() for found in re.finditer(r"\brefusals\b", code)]
    definitions = [found.start(1) for found in re.finditer(r"\bfn\s+(refusals)\s*\(", code)]
    require(len(steps) == 1 and len(definitions) == 1 and len(words) == 2 and definitions[0] in words
            and sum(steps[0][0] <= word < steps[0][1] for word in words) == 1,
            "%s's fn answer does not consume its answer list once, as the outermost statement `if let Some(&<b>) = "
            "refusals(derived, facts).first() { return Err(<b>); }`, with refusals named only there and at its definition "
            "(%s (t11))" % (I01_ANSWER, rule))


def check_i01b3_texts(base: Path) -> int:
    """HE-004-I01B3 G-I01B-8's I01B3 checks (DESIGN-I01B3 rev 4 section 5; I3D-7, I3E-3, I3F-1..3; PR review round 1's
    R1-1 and R1-2), each its own function with its own message: (t1) the 17 text pins with their citations and the key
    consts' pins; (t2) the str-const set, str read as a word; (t3) no `"` outside the pinned const lines; (t4) no other
    route to a text; (t5) every refusal position, turbofish or not, names a pinned text, a binding no item names (item
    names read past any qualifier) or an I01B1 refusal method, map_err( and ok_or_else( take a closure, and refusals'
    list is named only at its declaration, its tail and the .push( and .contains( receivers; (t6) no key-prefixed
    literal; (t7) no static; (t8) the refusal words only as calls; (t9) no `type` naming str; (t10) no `return` in fn
    refusals; (t11) answer's step 2 read exactly, refusals called only there (HE-004-I01B5, R3-1). They run in the order
    (t1), (t6), (t2), (t9), (t3), (t4), (t8), (t5), (t7), (t10), (t11), so that a key-prefixed literal, which only a const
    line can hold, is refused with (t6)'s message, and a str const or alias reaching a refusal with (t2)'s or (t9)'s. The
    stated limit (a text reaching a refusal through a local; a helper other than the rule helper returning `Err(param)`;
    `?` on an I01B1 result) stays with R-TEXT and the tests' expected texts. The number of pins."""
    rule = "constants and texts, G-I01B-8"
    pins = answer_texts_t1_pins(base, rule)
    answer_texts_t6_key_prefixed(base, rule)
    answer_texts_t2_set(base, rule)
    answer_texts_t9_no_str_alias(base, rule)
    answer_texts_t3_no_other_string(base, rule)
    answer_texts_t4_routes(base, rule)
    answer_texts_t8_calls_only(base, rule)
    answer_texts_t5_positions(base, rule)
    answer_texts_t7_no_static(base, rule)
    answer_texts_t10_refusals_no_return(base, rule)
    answer_texts_t11_step_two(base, rule)
    return pins


def check_native_profile_use(base: Path) -> int:
    """HE-004D1 DESIGN-D1 section 19 (G-D1-9, R2-5), generalised by HE-004D2 (DESIGN-D2 section 12, G-D2-3) to each of
    NATIVE_PROFILE_SCHEMAS: read without comments, the constant occurs in crates/observer's sources only as its definition
    in contracts.rs and once in capture_schema.rs, inside CaptureSchema::embedded, so each schema's bytes have one use
    site (G-D1-16 checks the binary for the v4 one). The number of occurrences (two per schema)."""
    rule = "native-profile schema use, G-D1-9, G-D2-3"
    schema_rs = "crates/observer/src/capture_schema.rs"
    total = 0
    sources = []
    for rel, raw in observer_sources(base, (OBSERVER_CRATE,)):
        try:
            sources.append((rel, PATH_SPACE.sub("::", rust_code(raw))))
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
    for constant in NATIVE_PROFILE_SCHEMAS:
        word = re.compile(r"\b%s\b" % constant)
        count = 0
        for rel, code in sources:
            found = list(word.finditer(code))
            if rel == OBSERVER_CONTRACTS:
                require(len(found) == 1 and re.search(r"\bpub\s+const\s+%s\s*:" % constant, code),
                        "%s does not define %s exactly once (%s)" % (rel, constant, rule))
            elif rel == schema_rs:
                start, end = body_of(code, re.compile(r"\bfn\s+embedded\s*\("), "%s's fn embedded (%s)" % (rel, rule))
                require(len(found) == 1 and start < found[0].start() < end,
                        "%s does not use %s exactly once, in CaptureSchema::embedded (%s)" % (rel, constant, rule))
            else:
                require(not found, "%s names %s; only %s uses it (%s)" % (rel, constant, schema_rs, rule))
            count += len(found)
        require(count == 2, "%s is not defined and used once each (%s)" % (constant, rule))
        total += count
    return total


# --- HE-004-I01a: the observer's I01 listener (DESIGN-I01A rev 6 section 12) ---------------------------------------------

OBSERVER_CLIENT = "crates/observer/src/client.rs"
# G-I01-1: the observer never removes or renames a path.
I01_REMOVALS = re.compile(r"\b(?:unlink|remove_file|remove_dir|remove_dir_all|rename|hard_link)\b")
# G-I01-2: the one wire wait and the one step call.
WAIT_WORD = re.compile(r"\bwait\b")
WAIT_DEFINITION = re.compile(r"\bfn\s+wait\b")
STEP_WORD = re.compile(r"\bserve_peer_step\b")
STEP_DEFINITION = re.compile(r"\bfn\s+serve_peer_step\b")
STEP_PATH = re.compile(r"::\s*serve_peer_step\b")
# G-I01-4: the I01 path, written once as linux_listen.rs's private constant.
I01_PATH = "/run/planeon/live-proxy/policy-observer.sock"
I01_SOCKET_NAME = "policy-observer.sock"
I01_PATH_CONSTANT = re.compile(r'(?m)^[ \t]*const\s+I01_PATH\s*:\s*&\s*str\s*=\s*"%s"\s*;' % re.escape(I01_PATH))
# G-I01-5: nothing leaves I01a. The i01_ sources as their units add them (U4: the service and its request checks;
# U3 held none).
# HE-004-I01B1 (G-I01B-7 (a); Q-I01B-28 amended): the digest port's three logic modules make five. HE-004-I01B3
# (G-I01B-7 (a); G-I01-5, I3D-10): i01_answer.rs makes six, and G-I01-5's refused words apply to it.
I01_FILES = ("crates/observer/src/i01_service.rs", "crates/observer/src/i01_request.rs") + tuple(
    "crates/observer/src/%s.rs" % name for name in I01B3_MODULES)
I01_FILES_BUILT = I01_FILES
# HE-004-I01B1 G-I01B-7 (b) (DESIGN-I01B rev 3 section 6; B1-4; HE-004-I01A PR review R1-4's "a response module not named
# i01_*"): the observer's lib.rs declares exactly these modules, each once and in file form: HE-004-I01A2's 35, I01B1's
# three and HE-004-I01B3's i01_answer, 39.
OBSERVER_LIB_MODULES = ("admission", "capture", "capture_check", "capture_schema", "client", "composition", "config",
                        "contracts", "credentials", "enrolled", "exposition", "http", "i01_request", "i01_service",
                        "i06_evidence", "inputs", "kernel_text", "linux_capture", "linux_listen", "linux_net", "observe",
                        "observer_rbac", "operational", "qualification", "quota", "rbac", "record_check", "requests",
                        "seal", "signed_config", "snapshot", "status", "tls", "utc", "watch") + I01B3_MODULES
MODULE_DECLARATION = re.compile(r"\bmod\s+([A-Za-z_]\w*)\s*([;{])")
# HE-004-I01B1 G-I01B-8 (DESIGN-I01B rev 3 section 6; B2-7): each constant against its own source. The gate bound and
# the three R10 constants it sums, from the vendored definitions.json (captureGate); G-I01B-8's three literal pins in
# i01_gate.rs, each with the citation its doc comment must hold; and the refusal texts the three modules write, read
# with literals kept, exactly definitions.json's refusalTexts. HE-004-I01B4 (DESIGN-I01B4 rev 2 section 5, I4D-10; the
# section's own choice, which the rulings do not name): the contract v2's definitions.json, the file the port now reads.
# Its refusalTexts, captureGate and eleven keys equal v1's, so G-I01B-8's counts stay 90 and 90,000.
I01_GATE_RS = "crates/observer/src/i01_gate.rs"
I01B_DEFINITIONS = "contracts/i01-digests-v2/definitions.json"
I01B_GATE_BOUND = ("GATE_BOUND_MS", "u64")
I01B_DURATION_PINS = (("crates/observer/src/observe.rs", "CYCLE", "cycleMs"),
                      ("crates/observer/src/capture.rs", "SCRAPE_TO_SET", "scrapeToSetMs"),
                      ("crates/observer/src/capture.rs", "SET_BUDGET", "setBudgetMs"))
I01B_LITERAL_PINS = (("ANSWER_LIMIT", "usize", 65536, "scripts/validate_policy_observation.py:86-88"),
                     ("FRESHNESS_WINDOW_SECONDS", "u64", 5, "scripts/validate_policy_observation.py:128"),
                     ("EXCHANGE_DEADLINE_SECONDS", "u64", 2, "Q-I01B-21 (a)"))
RUST_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"', re.S)
I01_MODULE = re.compile(r"\bmod\s+(i01_\w*)")
I01_REFUSED_WORDS = re.compile(r"\b(?:Wire|connect|ConnId|Client)\b")
PEER_SEND = re.compile(r"\bpeer_send\b")
PEER_OPS_TRAIT = re.compile(r"\btrait\s+PeerOps\b")
PEER_OPS_HEADER = re.compile(r"\bpub\s+trait\s+PeerOps\s*\{")
CHANNEL_SEND = re.compile(r"\bchannel::send\b")
# HE-004-I01A2 (R1-3): `extern crate gate_sys as gs;` is a crate alias no use declaration shows.
EXTERN_CRATE = re.compile(r"\bextern\s+crate\b")
# G-I01-6: I01Socket's two homes and its one construction, in the spellings of a path to `open` (G-D2-11's forms).
I01_SOCKET = re.compile(r"\bI01Socket\b")
I01_SOCKET_OPEN = re.compile(r"\bI01Socket\b(?:\s*<\s*>)?(?:\s*\))*(?:\s*>)?(?:\s*::\s*<\s*>)?\s*::\s*open\b")
SELF_OPEN_CALL = re.compile(r"\bSelf\s*>?(?:\s*::\s*<\s*>)?\s*::\s*open\b")
# G-I01-3 (unit U6): the role pin's one call in observe.rs, right after the closure check.
OBSERVER_OBSERVE = "crates/observer/src/observe.rs"
OBSERVER_RBAC = "crates/observer/src/observer_rbac.rs"
ROLE_PIN_WORD = re.compile(r"\bcheck_observer_snapshot\b")
ROLE_PIN_CALL = re.compile(r"\bobserver_rbac::check_observer_snapshot\s*\(")
CLOSURE_CHECK = re.compile(r"\bself\s*\.\s*closure\s*\.\s*check\s*\(")
BLOCK_STATEMENT = re.compile(r"(?:if|match|for|while|loop|unsafe)\b|\{")
STATEMENT_GOES_ON = re.compile(r"\s*(?:else\b|[.?;])")
LET_STATEMENT = re.compile(r"let\b")
LET_DROPPED = re.compile(r"let\s+dropped\s*=")
DROP_PRODUCED = re.compile(r"drop\s*\(\s*produced\s*\)\s*;")
# The role pin's constants (DESIGN-I01A section 10, Q-I01A-4 (a); review r2 I2-12), read from observer_rbac.rs with
# literals kept and held to the v4 vectors' objectsPositive.
I06_V4_VECTORS = "contracts/i06-v4/vectors.json"
ROLE_PIN_TEXTS = ("RBAC_API_VERSION", "OBSERVER_USER", "ROLE_NAME", "BINDING_NAME")
ROLE_PIN_PAIRS = ("ROLE_REF", "SUBJECT")
RUST_TEXT = r'"([^"\\]*)"'
ROLE_PIN_PAIR = re.compile(r"\(\s*%s\s*,\s*%s\s*\)" % (RUST_TEXT, RUST_TEXT))
CONTRACT_RULE = re.compile(r"\bContractRule\s*\{([^{}]*)\}")
CONTRACT_RULE_FIELD = re.compile(r"\b(\w+)\s*:\s*&\s*\[([^\[\]]*)\]")
RULE_FIELDS = (("api_groups", "apiGroups"), ("resources", "resources"), ("non_resource_urls", "nonResourceURLs"),
               ("verbs", "verbs"), ("resource_names", "resourceNames"))
ONLY_SEPARATORS = re.compile(r"[\s,]*")


# --- HE-004-I01B5: the pushes, the send path and the re-pins (DESIGN-I01B5 rev 5 sections 1 and 3-8) -----------------
#
# Each pinned text below is matched whole and spacing free (pinned_pattern, WIRE_SETUP_MATCH's construction) over the
# sources as observer_code reads them (comments removed, literal contents emptied, the whitespace around `::` removed,
# strict test blocks blanked); a text whose string literals name members is matched once more with literals kept. Every
# rule's sub-clause is its own function with its own message, so that exactly one can be disabled.
OBSERVER_SERVICE = "crates/observer/src/i01_service.rs"
OBSERVER_CAPTURE = "crates/observer/src/capture.rs"
# The tokens of a pinned text: a string literal, a word, `::`, `=>`, `->` or any one other character.
STATEMENT_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|\w+|::|=>|->|\S')
# observe.rs's check_snapshot (B3-6 (1); I5D-3, I5D-12; I5E-2; I5F-1 (2); rev 5): the quota match, then ADM-4's
# statement, the configuration Value, the quota Value and the derive statement, four adjacent outermost statements,
# then `drop(inputs);`.
I01B5_QUOTA_MATCH = ("let quotas = match quotas { Ok(quotas) => quotas, Err(QuotaError::Unsettled) => return "
                     "Err(Stop::Restart(Cause::Unsettled)), Err(QuotaError::Refused(why)) => return "
                     "Err(self.stop(ObserverExit::Quota, why)), };")
I01B5_FOUR = (
    ("ADM-4's statement", "let (record, digest) = self.adm4(samples, window).map_err(Stop::Exit)?;"),
    ("the configuration Value",
     'let configuration = object([("qualificationNamespace", Some(Value::str(&self.config.namespace))), '
     '("pinnedManifestHash", Some(Value::str(&self.config.pinned_manifest_hash))), ("sealedAdmission", '
     'self.config.sealed.as_ref().map(|sealed| object([("ipFamily", Some(Value::str(&sealed.ip_family))), '
     '("serviceCIDR", Some(Value::str(&sealed.service_cidr))), ("defaultTolerationSeconds", '
     'Some(Value::int(sealed.default_toleration_seconds as i64))), ]))), ]);'),
    ("the quota Value",
     'let quota = object([("hard", Some(quota_side(&quotas.pairs, |pair| pair.hard))), '
     '("used", Some(quota_side(&quotas.pairs, |pair| pair.used)))]);'),
    ("the derive statement",
     "let derived = match self.captures.as_deref() { Some(cycle) => crate::i01_answer::derive(&inputs, "
     "&Value::str(resource_version), &configuration, &record.loaded_hash().map_or(Value::Null, Value::str), "
     "cycle.record(), &self.closure, self.config.binding(), &quota, &self.config.generation, self.config.not_before, "
     "self.config.not_after), None => Err(NO_CAPTURE_ENGINE_TEXT), };"))
I01B5_DROP_INPUTS = "drop(inputs);"
# The two observe.rs helpers the configuration and quota Values call (the crate's spelling of "one i05 JSON object" and
# "from quotas.pairs with quota::UNITS' member names", I5D-12), each pinned whole.
I01B5_HELPERS = (("object", "fn object<const N: usize>(members: [(&str, Option<Value>); N]) -> Value { let mut built = "
                  "Object::new(); for (name, member) in members { if let Some(member) = member { built.insert("
                  "JStr::new(name), member); } } Value::Object(built) }"),
                 ("quota_side", "fn quota_side(pairs: &QuotaPairs, side: fn(&Pair) -> u64) -> Value { let ordered = "
                  "[pairs.pods, pairs.config_maps, pairs.services, pairs.cpu_millis, pairs.memory_bytes, "
                  "pairs.ephemeral_storage_bytes]; let mut built = Object::new(); for ((unit, _, _), pair) in "
                  "quota::UNITS.iter().zip(ordered.iter()) { built.insert(JStr::new(unit), "
                  "Value::Int(Int::from_u64(side(pair)))); } Value::Object(built) }"))
# The SnapshotView literal (I5D-11), the capture push at its two sites (I5D-4, I5E-3), the round's start (I5F-2 (1)),
# the Passed statement and the Availability push that carries it (I5E-3, I5F-2 (4)).
I01B5_SNAPSHOT_LITERAL = "SnapshotView { phase: self.phase, mark, fresh_stamp: stamp, derived }"
I01B5_CAPTURE_PUSH = ("if let Some(captures) = self.captures.as_deref() { self.client.push_capture_view("
                      "CaptureGate::from_view(captures.view(), self.capture_expired.get())); }")
I01B5_CAPTURE_SITES = ("check_capture_expiry", "capture_cycle")
I01B5_ROUND_STARTED = "let started = self.client.now();"
I01B5_ROUND_START = ("self.request_round = Some(RequestRound { started, deadline: after(started, REQUEST_ROUND_DEADLINE), "
                     "mark: None });")
I01B5_PASSED = ("let passed = self.request_round.take().and_then(|round| round.mark.map(|mark| Passed { started: "
                "round.started, mark, stamp: self.client.now() }));")
I01B5_AVAILABILITY_PASSED = ("self.client.push_availability(Availability { phase: self.phase, established, fresh, round: "
                             "passed.map(Round::Passed) });")
# client.rs's one CaptureGate constructor, whole (I5D-4; I5E-7).
I01B5_FROM_VIEW = ("pub fn from_view(view: &CaptureView, expired: bool) -> CaptureGate { let taken = |slot: &Slot| "
                   "matches!(slot, Slot::Taken { .. }); let mut slots: Vec<(String, bool)> = CAPTURE_ROLE_SLOTS.iter()"
                   ".zip(view.roles.iter()).map(|(name, slot)| (name.to_string(), taken(slot))).collect(); "
                   "slots.push((CAPTURE_LIFECYCLE_SLOT.to_string(), taken(&view.lifecycle))); "
                   "slots.extend(view.backends.iter().map(|(component, slot)| "
                   '(format!("{CAPTURE_BACKEND_SLOT_PREFIX}{component}"), taken(slot)))); CaptureGate { scheduled: '
                   "view.scheduled, set_started_ms: view.set_started_ms, slots, record_digest: view.record_digest.clone(), "
                   "expired } }")
# i01_service.rs's fn respond (section 4.3; I5E-1, I5E-6, I5F-4, I5F-6; B3-6 (2), I3D-12): the freshness statement
# directly before the clock statement, the CaptureFacts literal, and the answer, self-check and send statements.
I01B5_FRESHNESS = ("if now >= after(received, I01_EXCHANGE_DEADLINE) || now >= session.outer { return "
                   "Some(Closed::NotServed); }")
I01B5_CLOCK = "let wall_ms = match wall_ms { Some(ms) => ms, None => return Some(Closed::Window) };"
I01B5_FACTS = ("let facts = crate::i01_answer::CaptureFacts { completed: gate.scheduled.is_some(), expired: gate.expired, "
               "scheduled_after_now: gate.scheduled > Some(now), slots: gate.slots.clone(), mono_age_ms: "
               "gate.scheduled.filter(|at| *at <= now).map_or(0, |at| ms(now - at)), wall_age_ms: wall_ms as i64 - "
               "gate.set_started_ms as i64, record_digest: gate.record_digest.clone(), };")
I01B5_ANSWER = ("let bytes = match crate::i01_answer::answer(derived, &checked, &facts, wall_ms, session.last_observed) { "
                "Ok(bytes) => bytes, Err(refusal) => return Some(Closed::Answer(refusal)), };")
I01B5_SELF_CHECK = ("let observation = match ::std::str::from_utf8(&bytes).ok().and_then(|text| "
                    "::i05_protocol::json::parse(text).ok()) { Some(observation) => match crate::i01_answer::self_check("
                    "&observation, &checked, derived.binding_member(), wall_ms / 1000, session.previous.as_ref()) { "
                    "Ok(()) => observation, Err(refusal) => return Some(Closed::Answer(refusal)), }, None => return "
                    "Some(Closed::NotServed), };")
I01B5_SEND = ("match ops.peer_send(session.peer, &bytes) { PeerSent::Sent => session.sent(&checked, &bytes, observation, "
              "wall_ms), PeerSent::Failed(_) => return Some(Closed::NotServed), }")
# serve_peer_deadlines (section 4.2; I5E-1, I5F-4, B3-4, B3-10): the statement closing at the exchange deadline and the
# bounds, before the one statement calling respond when ready.
I01B5_DEADLINES_CLOSE = ("let closed = if !inside { Some(Closed::Window) } else if session.pending.as_ref().is_some_and(|(_, "
                         "received)| now >= after(*received, I01_EXCHANGE_DEADLINE)) { Some(Closed::NotServed) } else if "
                         "now >= session.outer || (session.pending.is_none() && now >= session.idle) { Some(Closed::Bound) "
                         "} else { None };")
I01B5_RESPOND_CALL = ("let closed = if self.ready(&session, now) { self.respond(ops, &mut session, wall_ms, now) } else { "
                      "None };")
# G-I01B-5 (section 6.2; DIB section 5; I5D-7, I5D-9): the send path's declaration, LinuxWire's send, I01Socket's one
# send, PeerService's two signatures that take PeerOps, and linux_net.rs's readable-only interest.
I01B5_PEER_SEND_DECLARATION = "fn peer_send(&mut self, peer: PeerId, bytes: &[u8]) -> PeerSent;"
I01B5_PEER_SEND_WIRE = "fn peer_send(&mut self, peer: PeerId, bytes: &[u8]) -> PeerSent { self.i01.send_answer(peer, bytes) }"
I01B5_SEND_ANSWER = ("pub(crate) fn send_answer(&self, peer: PeerId, bytes: &[u8]) -> PeerSent { let Some(held) = "
                     "self.held_peer(peer) else { return PeerSent::Failed(NO_PEER) }; match channel::send(&held.conn, "
                     "bytes) { Ok(()) => PeerSent::Sent, Err(error) => PeerSent::Failed(errno(&error)), } }")
I01B5_STEP_SIGNATURE = ("fn serve_peer_step(&mut self, ops: &mut dyn PeerOps, wall_ms: Option<u64>, now: Instant, ready: "
                        "PeerReady) -> PeerOutcome;")
I01B5_DEADLINES_SIGNATURE = "fn serve_peer_deadlines(&mut self, ops: &mut dyn PeerOps, wall_ms: Option<u64>, now: Instant);"
I01B5_READABLE = "let readable = channel::Interest { readable: true, writable: false };"
TRAIT_HEADER = re.compile(r"\btrait\s+([A-Za-z_]\w*)")
RESPOND_WORD = re.compile(r"\brespond\b")
DEADLINES_WORD = re.compile(r"\bserve_peer_deadlines\b")
DEADLINES_DEFINITION = re.compile(r"\bfn\s+serve_peer_deadlines\b")
DEADLINES_PATH = re.compile(r"::\s*serve_peer_deadlines\b")
# G-I01B-5 (i) [I5D-8, I5E-4, I5F-5]: in i01_service.rs the session's chain, previous and last_observed at their fixed
# places, reads included; a place marked True lies inside fn sent.
I01B5_SESSION_PLACES = {
    "chain": ((re.compile(r"\bchain\s*:\s*Chain\s*,"), False), (re.compile(r"\bchain\s*:\s*Chain::default\s*\(\s*\)\s*,"), False),
              (re.compile(r"\bcheck_request\s*\(\s*bytes\s*,\s*false\s*,\s*&\s*mut\s+session\s*\.\s*chain\s*,"), False),
              (re.compile(r"\bself\s*\.\s*chain\s*\.\s*answered\s*\("), True)),
    "previous": ((re.compile(r"\bprevious\s*:\s*Option\s*<\s*Value\s*>\s*,"), False),
                 (re.compile(r"\bprevious\s*:\s*None\s*,"), False),
                 (re.compile(r"\bself\s*\.\s*previous\s*=\s*Some\s*\(\s*observation\s*\)\s*;"), True),
                 (I01B5_SELF_CHECK, False)),
    "last_observed": ((re.compile(r"\blast_observed\s*:\s*Option\s*<\s*u64\s*>\s*,"), False),
                      (re.compile(r"\blast_observed\s*:\s*None\s*,"), False),
                      (re.compile(r"\bself\s*\.\s*last_observed\s*=\s*Some\s*\(\s*wall_ms\s*/\s*1_000\s*\)\s*;"), True),
                      (I01B5_ANSWER, False)),
}
# Round 3's folds (section 6.8; I5F-1..3): check_snapshot's names and their counts at rev 5's shape; snapshot_once's
# destructuring of the fresh list and its check_snapshot call; adm4's Match arm; request_round's seven places; the word
# captures by enclosing fn (None: the Epoch struct's field); the struct-expression patterns.
I01B5_SNAPSHOT_NAMES = (("inputs", 12), ("quotas", 9), ("resource_version", 2), ("samples", 1), ("window", 1),
                        ("record", 4))
I01B5_FRESH_TEXT = ('let Some((resource_text, mark, stamp)) = fresh else { return Err(self.stop(ObserverExit::Answer, '
                    '"no list was read")); };')
I01B5_CHECK_CALL = ("let (observation, view) = self.check_snapshot(pairs, exposition.samples, window, &resource_text, mark, "
                    "stamp)?;")
I01B5_ADM4_ARM = "Verdict::Match => { let digest = record.digest(); Ok((record, digest)) }"
I01B5_ROUND_PLACES = ("request_round: Option<RequestRound>,", "request_round: None,", I01B5_ROUND_START,
                      "self.request_round.as_ref().map(|round| (round.deadline, round.mark))", "self.request_round = None;",
                      "if let Some(round) = self.request_round.as_mut() { round.mark = Some(mark); }", I01B5_PASSED)
I01B5_CAPTURES_PLACES = {None: 1, "run": 2, "new": 1, "with_captures": 3, "capture_view": 4, "check_capture_expiry": 7,
                         "capture_cycle": 7, "wake": 3, "check_snapshot": 1}
REQUEST_ROUND_LITERAL = re.compile(r"\bRequestRound(?:::\s*<\s*>)?\s*\{")
PASSED_LITERAL = re.compile(r"\bPassed(?:::\s*<\s*>)?\s*\{")
CAPTURE_VIEW_LITERAL = re.compile(r"\bCaptureView(?:::\s*<\s*>)?\s*\{")
CAPTURE_GATE_LITERAL = re.compile(r"\bCaptureGate(?:::\s*<\s*>)?\s*\{")
SNAPSHOT_VIEW_LITERAL = re.compile(r"\bSnapshotView(?:::\s*<\s*>)?\s*\{")
# SnapshotView closed (section 6.5; B3-7; I5D-11): its places in client.rs and observe.rs (use declarations aside).
I01B5_SNAPSHOT_CLIENT = (re.compile(r"\bpub\s+struct\s+SnapshotView\s*\{"), "fn peer_snapshot_view(&mut self, view: SnapshotView);",
                         "pub fn push_snapshot_view(&mut self, view: SnapshotView) {")
I01B5_SNAPSHOT_OBSERVE = ("fn check_snapshot(&mut self, pairs: Vec<ListInput>, samples: Vec<MetricSample>, window: "
                          "(Option<u64>, Option<u64>), resource_version: &str, mark: u64, stamp: Instant) -> "
                          "Result<(Observation, SnapshotView), Stop> {", I01B5_SNAPSHOT_LITERAL)
# The new literal pins (section 6.4; G-I01B-8's form; I5E-7): (file, name, kind, form, value or None, the citation its
# doc comment holds, the i01_gate.rs constant it equals or None). REQUEST_ROUND_SPACING also equals observe.rs's
# COALESCE, its source.
DURATION_FORM = r"Duration::from_secs\(([0-9][0-9_]*)\)"
TEXT_LIST_FORM = r'(\["[ !#-\[\]-~]*"(?:, "[ !#-\[\]-~]*")*\])'
I01B5_LITERAL_PINS = (
    ("crates/observer/src/observe.rs", "REQUEST_ROUND_SPACING", "Duration", DURATION_FORM, 1, "COALESCE's source", None),
    ("crates/observer/src/observe.rs", "REQUEST_ROUND_DEADLINE", "Duration", DURATION_FORM, 2, "EXCHANGE_DEADLINE_SECONDS",
     ("EXCHANGE_DEADLINE_SECONDS", "u64", r"([0-9][0-9_]*)")),
    ("crates/observer/src/i01_service.rs", "I01_EXCHANGE_DEADLINE", "Duration", DURATION_FORM, 2,
     "EXCHANGE_DEADLINE_SECONDS", ("EXCHANGE_DEADLINE_SECONDS", "u64", r"([0-9][0-9_]*)")),
    ("crates/observer/src/observe.rs", "NO_CAPTURE_ENGINE_TEXT", "&str", r'"([ !#-\[\]-~]*)"', "no capture engine",
     "Q-I01B5D-4 (a)", None),
    ("crates/observer/src/client.rs", "CAPTURE_ROLE_SLOTS", "[&str; 5]", TEXT_LIST_FORM, None, "i01_gate.rs:37-45",
     ("ROLE_SLOTS", "[&str; 5]", TEXT_LIST_FORM)),
    ("crates/observer/src/client.rs", "CAPTURE_LIFECYCLE_SLOT", "&str", r'"([ !#-\[\]-~]*)"', None, "i01_gate.rs:37-45",
     ("LIFECYCLE_SLOT", "&str", r'"([ !#-\[\]-~]*)"')),
    ("crates/observer/src/client.rs", "CAPTURE_BACKEND_SLOT_PREFIX", "&str", r'"([ !#-\[\]-~]*)"', None,
     "i01_gate.rs:37-45", ("BACKEND_SLOT_PREFIX", "&str", r'"([ !#-\[\]-~]*)"')))


def pinned_pattern(text: str, literals: bool = False) -> re.Pattern:
    """HE-004-I01B5 (DESIGN-I01B5 rev 5 sections 6.2, 6.4 and 6.8): a pinned statement or body as one pattern, matched
    whole and spacing free in WIRE_SETUP_MATCH's construction: `text`'s tokens (STATEMENT_TOKEN) in order, any
    whitespace between two tokens and at least one between two words, the first not preceded by a word character, `.`
    or `:`. Without `literals` a string literal is read as `""`, as observer_code empties it."""
    tokens = STATEMENT_TOKEN.findall(text)
    parts = []
    for index, token in enumerate(tokens):
        if index:
            parts.append(r"\s+" if re.match(r"\w", tokens[index - 1][-1]) and re.match(r"\w", token[0]) else r"\s*")
        parts.append(re.escape('""' if token.startswith('"') and not literals else token))
    return re.compile(r"(?<![\w.:])" + "".join(parts))


def place_pattern(place: str | re.Pattern) -> re.Pattern:
    """A fixed place: a pattern as given, or a pinned text (pinned_pattern)."""
    return place if isinstance(place, re.Pattern) else pinned_pattern(place)


def named_at(code: str, word: str, places: tuple) -> bool:
    """Whether `word` occurs in `code` exactly at its fixed places (G-I01-2's count construction with positions): each
    place (a pinned text or a pattern, or a (place, times) pair) matches exactly once (or `times` times), and the word's
    occurrences are exactly those inside the places' matches."""
    pattern = re.compile(r"\b%s\b" % re.escape(word))
    words = [found.start() for found in pattern.finditer(code)]
    expected = []
    for place in places:
        place, times = place if isinstance(place, tuple) else (place, 1)
        found = list(place_pattern(place).finditer(code))
        if len(found) != times:
            return False
        expected.extend(match.start() + inner.start() for match in found for inner in pattern.finditer(match.group(0)))
    return sorted(expected) == words


def function_statements(code: str, name: str, rule: str) -> list[tuple[int, int]]:
    """The outermost statements of the one `fn <name>(` (outermost_statements); none when there is not exactly one."""
    span = function_span(code, name)
    return outermost_statements(code, span[0], rule) if span else []


def statement_indexes(code: str, statements: list[tuple[int, int]], text: str) -> list[int]:
    """The indexes of the statements that are exactly the pinned `text`."""
    pattern = pinned_pattern(text)
    return [index for index, (start, end) in enumerate(statements) if pattern.fullmatch(code[start:end])]


def function_spans(code: str) -> list[tuple[str, int, int]]:
    """Each `fn <name>` with a body, as (name, the `fn` keyword's position, the index after its body's `}`), its
    signature read with bracket_scan up to the body's `{` (a `;` first: a declaration without a body)."""
    spans = []
    for found in re.finditer(r"\bfn\s+([A-Za-z_]\w*)", code):
        stop = bracket_scan(code, found.end(), "{;", "a fn signature the I01B5 rules")[0]
        if code[stop] == "{":
            spans.append((found.group(1), found.start(), block_end(code, stop)))
    return spans


def enclosing_function(spans: list[tuple[str, int, int]], position: int) -> str | None:
    """The name of the innermost fn whose text holds `position`, or None."""
    inside = [(end - start, name) for name, start, end in spans if start <= position < end]
    return min(inside)[1] if inside else None


def blank_uses(code: str) -> str:
    """`code` with every use declaration blanked in place."""
    return blank(re.compile(USE_DECLARATION.pattern), code)


# G-I01B-5, one send path.

def send_a_peer_send(codes: dict[str, str], rule: str) -> None:
    """G-I01B-5 (a) [I5D-7]: over crates/observer the word peer_send occurs exactly three times: PeerOps' declaration
    `fn peer_send(&mut self, peer: PeerId, bytes: &[u8]) -> PeerSent;`, matched whole (so no default body) inside
    client.rs's `pub trait PeerOps {`; LinuxWire's `fn peer_send(..) -> PeerSent { self.i01.send_answer(peer, bytes) }`,
    matched whole inside linux_net.rs's `impl PeerOps for LinuxWire {`; and the one call `ops.peer_send(` in
    i01_service.rs."""
    words = [(rel, found.start()) for rel, code in sorted(codes.items()) for found in PEER_SEND.finditer(code)]
    require(len(words) == 3, "peer_send occurs %d times, not exactly 3: PeerOps' declaration, LinuxWire's fn and the one "
            "call (%s (a))" % (len(words), rule))
    places = []
    for rel, header, shown, text in ((OBSERVER_CLIENT, r"\bpub\s+trait\s+PeerOps\s*\{", "pub trait PeerOps {",
                                      I01B5_PEER_SEND_DECLARATION),
                                     (OBSERVER_LINUX_NET, r"\bimpl\s+PeerOps\s+for\s+LinuxWire\s*\{",
                                      "impl PeerOps for LinuxWire {", I01B5_PEER_SEND_WIRE)):
        code = codes.get(rel, "")
        blocks, found = list(re.finditer(header, code)), list(pinned_pattern(text).finditer(code))
        require(len(blocks) == 1 and len(found) == 1
                and blocks[0].end() <= found[0].start() < block_end(code, blocks[0].end() - 1),
                "%s does not hold `%s` exactly once, whole, inside its one `%s` (%s (a), I5D-7)" % (rel, text, shown, rule))
        places.append((rel, found[0].start() + found[0].group(0).index("peer_send")))
    service = codes.get(OBSERVER_SERVICE, "")
    calls = [(rel, at) for rel, at in words if rel == OBSERVER_SERVICE and re.search(r"\bops\s*\.\s*$", service[:at])
             and re.match(r"peer_send\s*\(", service[at:])]
    require(len(calls) == 1 and sorted(places + calls) == words, "the peer_send call is not in %s, as its one "
            "`ops.peer_send(` (%s (a))" % (OBSERVER_SERVICE, rule))


def send_b_send_answer(codes: dict[str, str], rule: str) -> None:
    """G-I01B-5 (b) [I5D-7]: send_answer occurs exactly twice in crates/observer: `fn send_answer(` in linux_listen.rs's
    `impl I01Socket {`, its whole fn matched as pinned (no peer held is `Failed(NO_PEER)`; else `match
    channel::send(&held.conn, bytes) { Ok(()) => PeerSent::Sent, Err(error) => PeerSent::Failed(errno(&error)), }`, the
    bytes unchanged), and `self.i01.send_answer(peer, bytes)`, the whole body of LinuxWire's peer_send."""
    words = [(rel, found.start()) for rel, code in sorted(codes.items())
             for found in re.finditer(r"\bsend_answer\b", code)]
    require(len(words) == 2, "send_answer occurs %d times, not exactly twice: its definition and LinuxWire::peer_send's "
            "body (%s (b))" % (len(words), rule))
    listen = codes.get(OBSERVER_LINUX_LISTEN, "")
    impls, found = list(re.finditer(r"\bimpl\s+I01Socket\s*\{", listen)), list(pinned_pattern(I01B5_SEND_ANSWER).finditer(listen))
    require(len(impls) == 1 and len(found) == 1
            and impls[0].end() <= found[0].start() < block_end(listen, impls[0].end() - 1),
            "%s's fn send_answer is not exactly as pinned, once, inside its one `impl I01Socket {` (%s (b), I5D-7)"
            % (OBSERVER_LINUX_LISTEN, rule))
    wire = list(pinned_pattern(I01B5_PEER_SEND_WIRE).finditer(codes.get(OBSERVER_LINUX_NET, "")))
    places = [(OBSERVER_LINUX_LISTEN, found[0].start() + found[0].group(0).index("send_answer"))]
    places += [(OBSERVER_LINUX_NET, match.start() + match.group(0).index("send_answer")) for match in wire]
    require(sorted(places) == words, "send_answer is named other than at its definition and as LinuxWire::peer_send's "
            "whole body (%s (b))" % rule)


def send_c_channel_send(codes: dict[str, str], rule: str) -> None:
    """G-I01B-5 (c) (G-I01-5's channel::send clause as a count, F6.5): `channel::send` (the word form, called or not,
    any prefix) occurs exactly once in crates/observer, inside linux_listen.rs's fn send_answer."""
    words = [(rel, found.start()) for rel, code in sorted(codes.items()) for found in CHANNEL_SEND.finditer(code)]
    span = function_span(codes.get(OBSERVER_LINUX_LISTEN, ""), "send_answer")
    require(len(words) == 1 and words[0][0] == OBSERVER_LINUX_LISTEN and span is not None and span[0] < words[0][1] < span[1],
            "channel::send occurs %d times, not exactly once inside I01Socket::send_answer (%s (c))" % (len(words), rule))


def send_d_use_paths(base: Path, rule: str) -> None:
    """G-I01B-5 (d), the backstops beside G-I01-5's use-path refusals (which stay, under G-I01B-6's own-scope reading):
    in linux_net.rs and linux_listen.rs, their use paths read with resolved_uses in the file's own scope, no path ends
    in send, none renames a path ending in channel (a trailing self read as its module) and none is a glob."""
    for rel in (OBSERVER_LINUX_NET, OBSERVER_LINUX_LISTEN):
        require((base / rel).is_file(), "%s is missing (%s (d))" % (rel, rule))
        uses = resolved_uses(source_uses(rel, (base / rel).read_text(encoding="utf-8")), posixpath.basename(rel)[:-3])
        for path, rename in uses:
            target = path[:-1] if path[-1:] == ("self",) and len(path) > 1 else path
            require(path[-1] != "send", "%s imports a path ending in send (%s (d))" % (rel, rule))
            require(rename is None or target[-1:] != ("channel",), "%s renames a path ending in channel (%s (d))"
                    % (rel, rule))
            require(path[-1] != "*", "%s imports a glob (%s (d))" % (rel, rule))


def send_e_peer_ops(codes: dict[str, str], rule: str) -> None:
    """G-I01B-5 (e) [B3-4; Q-6 (a); I5D-9]: in client.rs's `pub trait PeerService {` body PeerOps occurs only in the two
    signatures of serve_peer_step and serve_peer_deadlines (each matched whole, once), so no push takes the peer
    operations; crate-wide no use declaration or `as` renames PeerOps and no type item (read to its `;` at bracket
    depth 0) names it; and every trait header, read whole to its `{` with bracket_scan as impl_headers reads impl
    headers, names PeerOps nowhere (a supertrait, a generic bound, a where clause), PeerOps' own name aside."""
    client = codes.get(OBSERVER_CLIENT, "")
    headers = list(re.finditer(r"\bpub\s+trait\s+PeerService\s*\{", client))
    require(len(headers) == 1, "%s does not hold `pub trait PeerService {` exactly once (%s (e))" % (OBSERVER_CLIENT, rule))
    opening = headers[0].end() - 1
    body = client[opening + 1:block_end(client, opening) - 1]
    for text in (I01B5_STEP_SIGNATURE, I01B5_DEADLINES_SIGNATURE):
        found = list(pinned_pattern(text).finditer(body))
        require(len(found) == 1, "PeerService does not declare `%s` exactly once (%s (e))" % (text, rule))
        body = body[:found[0].start()] + " " * (found[0].end() - found[0].start()) + body[found[0].end():]
    require(not re.search(r"\bPeerOps\b", body), "PeerService names PeerOps outside serve_peer_step and "
            "serve_peer_deadlines (%s (e), B3-4)" % rule)
    for rel, code in sorted(codes.items()):
        try:
            type_items = [item_text(code, found.start(), "type") for found in re.finditer(r"\btype\b", code)]
        except GateError:
            raise GateError("%s holds a type item the alias rule cannot read (%s (e))" % (rel, rule)) from None
        require(not re.search(r"\bPeerOps\s+as\b|\bas\s+PeerOps\b", code)
                and not any(re.search(r"\bPeerOps\b", text) for text in type_items),
                "%s renames or aliases PeerOps (%s (e))" % (rel, rule))
        for found in TRAIT_HEADER.finditer(code):
            end = bracket_scan(code, found.end(), "{;", "%s: a trait header (%s (e))" % (rel, rule))[0]
            rest = code[found.end():end] if found.group(1) == "PeerOps" else code[found.start():end]
            require(not re.search(r"\bPeerOps\b", rest), "%s has a trait header naming PeerOps, `%s` (%s (e), I5D-9)"
                    % (rel, " ".join(code[found.start():end].split()), rule))


def send_f_respond(codes: dict[str, str], rule: str) -> None:
    """G-I01B-5 (f) [B2-3; B3-4; B3-11 (b); SR-1 amend; I5D-13 (ii); I5E-5, I5F-6]: the answer, self-check and send
    statements (I01B5_ANSWER, I01B5_SELF_CHECK, I01B5_SEND; the self-check spelling ::std::str::from_utf8( and
    ::i05_protocol::json::parse( in full) each match exactly once in i01_service.rs and are three adjacent statements of
    fn respond's outermost block; and the word respond occurs exactly twice in crates/observer: `fn respond(` and one
    call in the form `self.respond(` (as G-I01-2 reads `.serve_peer_step(`, so `Self::respond` refuses, X5-5), inside fn
    serve_peer_deadlines' body in `impl PeerService for I01Service {`."""
    service = codes.get(OBSERVER_SERVICE, "")
    words = [(rel, found.start()) for rel, code in sorted(codes.items()) for found in RESPOND_WORD.finditer(code)]
    require(len(words) == 2, "respond occurs %d times, not its definition and one call (%s (f))" % (len(words), rule))
    definitions = [found.start() + found.group(0).index("respond") for found in re.finditer(r"\bfn\s+respond\s*\(", service)]
    impls = list(re.finditer(r"\bimpl\s+PeerService\s+for\s+I01Service\s*\{", service))
    deadlines = None
    if len(impls) == 1:
        opening = impls[0].end() - 1
        inner = function_span(service[opening:block_end(service, opening)], "serve_peer_deadlines")
        deadlines = (opening + inner[0], opening + inner[1]) if inner else None
    calls = [at for rel, at in words if rel == OBSERVER_SERVICE and at not in definitions]
    require(len(definitions) == 1 and len(calls) == 1 and all(rel == OBSERVER_SERVICE for rel, _ in words)
            and deadlines is not None and deadlines[0] < calls[0] < deadlines[1]
            and re.search(r"\bself\s*\.\s*$", service[:calls[0]]) is not None and re.match(r"respond\s*\(", service[calls[0]:]),
            "the one respond call is not `self.respond(` inside fn serve_peer_deadlines of `impl PeerService for "
            "I01Service {` (%s (f), B3-4, X5-5)" % rule)
    spans = []
    for name, text in (("answer", I01B5_ANSWER), ("self-check", I01B5_SELF_CHECK), ("send", I01B5_SEND)):
        found = [(match.start(), match.end()) for match in pinned_pattern(text).finditer(service)]
        require(len(found) == 1, "the %s statement is not exactly as pinned, once (%s (f))" % (name, rule))
        spans.append(found[0])
    statements = function_statements(service, "respond", rule)
    require(any(statements[index:index + 3] == spans for index in range(len(statements))),
            "the answer, self-check and send statements are not adjacent in fn respond's outermost block (%s (f), SR-1 "
            "amend)" % rule)


def send_g_readable(codes: dict[str, str], rule: str) -> None:
    """G-I01B-5 (g) [F6.10], beside linux_net.rs's whole-file pin: no `writable: true` in linux_net.rs or
    linux_listen.rs; every binding of readable in linux_net.rs is `let readable = channel::Interest { readable: true,
    writable: false };`; every `.add(` there of the I01 listener or peer (a first argument naming i01 or watched)
    passes readable last; and every `.modify(` is of a `channel::Watched::TcpConn(`."""
    net = codes.get(OBSERVER_LINUX_NET, "")
    for rel in (OBSERVER_LINUX_NET, OBSERVER_LINUX_LISTEN):
        require(not re.search(r"\bwritable\s*:\s*true\b", codes.get(rel, "")), "%s registers a write interest (%s (g))"
                % (rel, rule))
    require(len(re.findall(r"\blet\s+(?:mut\s+)?readable\b", net)) == len(pinned_pattern(I01B5_READABLE).findall(net)),
            "%s binds readable other than as `%s` (%s (g))" % (OBSERVER_LINUX_NET, I01B5_READABLE, rule))
    for found in re.finditer(r"\.\s*(add|modify)\s*\(", net):
        arguments = call_arguments(net, found.end() - 1)
        first = arguments[0] if arguments else ""
        if found.group(1) == "modify":
            require(first.startswith("channel::Watched::TcpConn("), "%s modifies an I01 registration (%s (g))"
                    % (OBSERVER_LINUX_NET, rule))
        elif re.search(r"\bi01\b|\bwatched\b", first):
            require(arguments[-1:] == ["readable"], "%s registers the I01 listener or peer other than readable only "
                    "(%s (g))" % (OBSERVER_LINUX_NET, rule))


def send_h_deadlines_call(codes: dict[str, str], rule: str) -> None:
    """G-I01B-5 (h) [B2-10; B3-11 (d)], G-I01-2's construction for serve_peer_step: serve_peer_deadlines, its `fn`
    definitions aside (the trait declaration and the service's impl), occurs exactly once in crates/observer, as the
    method call `.serve_peer_deadlines(` inside client.rs's fn wait_serving; any `::serve_peer_deadlines` path refuses."""
    client = codes.get(OBSERVER_CLIENT, "")
    serving = body_of(client, re.compile(r"\bfn\s+wait_serving\s*\("), "%s's fn wait_serving (%s (h))"
                      % (OBSERVER_CLIENT, rule))
    calls = []
    for rel, code in sorted(codes.items()):
        kept = blank(DEADLINES_DEFINITION, code)
        require(not DEADLINES_PATH.search(kept), "%s names a ::serve_peer_deadlines path (%s (h))" % (rel, rule))
        calls.extend((rel, found.start()) for found in DEADLINES_WORD.finditer(kept))
    require(len(calls) == 1 and calls[0][0] == OBSERVER_CLIENT and serving[0] < calls[0][1] < serving[1]
            and re.search(r"\.\s*$", client[:calls[0][1]]) is not None
            and re.match(r"serve_peer_deadlines\s*\(", client[calls[0][1]:]) is not None,
            "serve_peer_deadlines is not called exactly once, as `.serve_peer_deadlines(` inside %s's fn wait_serving "
            "(%s (h))" % (OBSERVER_CLIENT, rule))


def send_i_chain(codes: dict[str, str], rule: str) -> None:
    """G-I01B-5 (i) [I5D-8, I5E-4, I5F-5], G-I01-2's count construction: over crates/observer the word answered, its
    `fn answered` definition aside, occurs exactly once, as the call `.answered(` inside i01_service.rs's fn sent; in
    i01_service.rs the word sent, `fn sent` aside, occurs once, as `.sent(` inside the pinned send statement; and the
    session's chain, previous and last_observed are named only at their fixed places (I01B5_SESSION_PLACES), reads
    included: the field, the Session literal, check_request's argument or the answer or self-check statement's read,
    and fn sent's call or write."""
    service = codes.get(OBSERVER_SERVICE, "")
    sent = function_span(service, "sent")
    require(sent is not None, "%s does not define fn sent once (%s (i))" % (OBSERVER_SERVICE, rule))
    answered = [(rel, found.start()) for rel, code in sorted(codes.items())
                for found in re.finditer(r"\banswered\b", blank(re.compile(r"\bfn\s+answered\b"), code))]
    require(len(answered) == 1 and answered[0][0] == OBSERVER_SERVICE and sent[0] < answered[0][1] < sent[1]
            and re.search(r"\.\s*$", service[:answered[0][1]]) is not None
            and re.match(r"answered\s*\(", service[answered[0][1]:]) is not None,
            "answered occurs %d times outside its definition, not once, as the call `.answered(` inside fn sent (%s (i), "
            "I5D-8)" % (len(answered), rule))
    calls = [found.start() for found in re.finditer(r"\bsent\b", blank(re.compile(r"\bfn\s+sent\b"), service))]
    sends = [(match.start(), match.end()) for match in pinned_pattern(I01B5_SEND).finditer(service)]
    require(len(calls) == 1 and len(sends) == 1 and sends[0][0] < calls[0] < sends[0][1]
            and re.search(r"\.\s*$", service[:calls[0]]) is not None,
            "sent occurs %d times outside its definition, not once, as the call `.sent(` in the pinned send statement (%s "
            "(i), I5D-8)" % (len(calls), rule))
    for word, places in I01B5_SESSION_PLACES.items():
        inside = all(sent[0] < match.start() < sent[1] for place, in_sent in places if in_sent
                     for match in place_pattern(place).finditer(service))
        require(named_at(service, word, tuple(place for place, _ in places)) and inside,
                "%s names %s other than at its %d fixed places (%s (i), I5E-4, I5F-5)" % (OBSERVER_SERVICE, word,
                                                                                         len(places), rule))


def check_i01b5_send(base: Path) -> int:
    """HE-004-I01B5 G-I01B-5, one send path (DESIGN-I01B5 rev 5 section 6.2; DIB sections 5 and 6; B3-4, B3-11 (b),
    (d); Q-6 (a); I5D-7..9, I5E-4, I5F-5, I5F-6). Over crates/observer's non-test sources, read as observer_code reads
    them, its sub-clauses are each their own function: (a) peer_send three times, PeerOps' declaration and LinuxWire's
    fn matched whole; (b) send_answer twice, its fn matched whole; (c) channel::send once, inside send_answer; (d) the
    use-path backstops in the two socket files, under G-I01B-6's own-scope reading; (e) PeerOps only in PeerService's
    two signatures, renamed and aliased nowhere, in no trait header; (f) the answer, self-check and send statements
    pinned and adjacent in respond's outermost block, respond's one call `self.respond(` inside serve_peer_deadlines;
    (g) readable-only registrations; (h) serve_peer_deadlines called once, inside wait_serving; (i) answered, sent and
    the session's chain, previous and last_observed at their fixed places. So every byte the observer sends is
    respond's, after answer and the public self_check. The number of clauses (nine)."""
    rule = "one send path, G-I01B-5"
    codes = observer_code(base, rule)
    for rel in (OBSERVER_CLIENT, OBSERVER_LINUX_NET, OBSERVER_LINUX_LISTEN, OBSERVER_SERVICE):
        require(rel in codes, "%s is missing (%s)" % (rel, rule))
    send_a_peer_send(codes, rule)
    send_b_send_answer(codes, rule)
    send_c_channel_send(codes, rule)
    send_d_use_paths(base, rule)
    send_e_peer_ops(codes, rule)
    send_f_respond(codes, rule)
    send_g_readable(codes, rule)
    send_h_deadlines_call(codes, rule)
    send_i_chain(codes, rule)
    return 9


# The pinned statements (section 6.4).

def statements_s1_check_snapshot(codes: dict[str, str], kept: dict[str, str], rule: str) -> None:
    """(s1) [B3-6 (1); I5D-3, I5D-12; I5E-2; I5F-1 (2); rev 5]: in observe.rs's fn check_snapshot the quota match
    (I01B5_QUOTA_MATCH) is exactly one outermost statement, and the next five are exactly ADM-4's statement, the
    configuration Value, the quota Value, the derive statement (I01B5_FOUR) and `drop(inputs);`, each matched whole;
    read with literals kept, the configuration Value's text occurs once in observe.rs, so its members are exactly
    qualificationNamespace, pinnedManifestHash and sealedAdmission's ipFamily, serviceCIDR and
    defaultTolerationSeconds; and the two helpers those Values call, `fn object` and `fn quota_side`, are each defined
    once and matched whole (I01B5_HELPERS)."""
    code = codes[OBSERVER_OBSERVE]
    spans = function_spans(code)
    for name, text in I01B5_HELPERS:
        homes = [(start, end) for found, start, end in spans if found == name]
        match = pinned_pattern(text).match(code, homes[0][0]) if len(homes) == 1 else None
        require(match is not None and match.end() == homes[0][1], "%s's fn %s is not defined once, exactly as pinned "
                "(%s (s1), I5D-12)" % (OBSERVER_OBSERVE, name, rule))
    statements = function_statements(code, "check_snapshot", rule)
    anchors = statement_indexes(code, statements, I01B5_QUOTA_MATCH)
    after = [statement_indexes(code, statements, text) for _, text in I01B5_FOUR + (("drop", I01B5_DROP_INPUTS),)]
    require(len(anchors) == 1 and all(found == [anchors[0] + 1 + index] for index, found in enumerate(after)),
            "%s's check_snapshot does not hold the quota match, then ADM-4's statement, the configuration Value, the quota "
            "Value and the derive statement, each as pinned, as four adjacent outermost statements directly before "
            "`drop(inputs);` (%s (s1), B3-6 (1), I5D-3, I5E-2)" % (OBSERVER_OBSERVE, rule))
    require(len(pinned_pattern(I01B5_FOUR[1][1], literals=True).findall(kept.get(OBSERVER_OBSERVE, ""))) == 1,
            "%s's configuration Value does not name exactly qualificationNamespace, pinnedManifestHash and "
            "sealedAdmission's ipFamily, serviceCIDR and defaultTolerationSeconds (%s (s1), rev 5)" % (OBSERVER_OBSERVE, rule))


def statements_s2_snapshot_literal(codes: dict[str, str], rule: str) -> None:
    """(s2) [I5D-11]: observe.rs writes the SnapshotView literal exactly once, exactly `SnapshotView { phase: self.phase,
    mark, fresh_stamp: stamp, derived }` to its closing brace, inside check_snapshot's last outermost statement."""
    code = codes[OBSERVER_OBSERVE]
    literals = list(SNAPSHOT_VIEW_LITERAL.finditer(code))
    statements = function_statements(code, "check_snapshot", rule)
    whole = False
    if len(literals) == 1 and statements:
        match = pinned_pattern(I01B5_SNAPSHOT_LITERAL).match(code, literals[0].start())
        whole = (match is not None and match.end() == block_end(code, literals[0].end() - 1)
                 and statements[-1][0] <= literals[0].start() < statements[-1][1])
    require(whole, "%s does not write the SnapshotView literal once, exactly `%s`, in check_snapshot's tail (%s (s2), "
            "I5D-11)" % (OBSERVER_OBSERVE, I01B5_SNAPSHOT_LITERAL, rule))


def statements_s3_capture_push(codes: dict[str, str], rule: str) -> None:
    """(s3) [I5D-4, I5E-3]: the capture push statement, binding from the field (I01B5_CAPTURE_PUSH), occurs exactly
    twice in observe.rs, once in fn check_capture_expiry and once in fn capture_cycle."""
    code = codes[OBSERVER_OBSERVE]
    found = [match.start() for match in pinned_pattern(I01B5_CAPTURE_PUSH).finditer(code)]
    spans = [function_span(code, name) for name in I01B5_CAPTURE_SITES]
    require(len(found) == 2 and all(span is not None and sum(span[0] < at < span[1] for at in found) == 1 for span in spans),
            "%s does not hold the capture push statement `%s` exactly once in each of fn check_capture_expiry and fn "
            "capture_cycle (%s (s3), I5D-4, I5E-3)" % (OBSERVER_OBSERVE, I01B5_CAPTURE_PUSH, rule))


def statements_s4_passed(codes: dict[str, str], rule: str) -> None:
    """(s4) [I5D-4, I5E-3, I5F-2 (4)]: the Passed statement, taking the round from its field (I01B5_PASSED), occurs once
    in observe.rs, inside fn push_availability, and the next statement of its block is exactly the Availability push
    that carries it (I01B5_AVAILABILITY_PASSED)."""
    code = codes[OBSERVER_OBSERVE]
    found = list(pinned_pattern(I01B5_PASSED).finditer(code))
    span = function_span(code, "push_availability")
    pushed = False
    if len(found) == 1 and span is not None and span[0] < found[0].start() < span[1]:
        block = [(start + len(code[start:end]) - len(code[start:end].lstrip()), end)
                 for start, end in block_statements(code, found[0].start(), rule)]
        here = (found[0].start(), found[0].end())
        if here in block and block.index(here) + 1 < len(block):
            start, end = block[block.index(here) + 1]
            pushed = pinned_pattern(I01B5_AVAILABILITY_PASSED).fullmatch(code[start:end]) is not None
    require(pushed, "%s does not hold the Passed statement once, in fn push_availability, directly followed by the "
            "Availability push that carries it, each as pinned (%s (s4), I5E-3, I5F-2 (4))" % (OBSERVER_OBSERVE, rule))


def statements_s5_round_start(codes: dict[str, str], rule: str) -> None:
    """(s5) [I5F-2 (1)]: the round-start statement (I01B5_ROUND_START) occurs once in observe.rs, an outermost statement
    of fn start_round directly after `let started = self.client.now();`."""
    code = codes[OBSERVER_OBSERVE]
    statements = function_statements(code, "start_round", rule)
    starts = statement_indexes(code, statements, I01B5_ROUND_START)
    lets = statement_indexes(code, statements, I01B5_ROUND_STARTED)
    require(len(pinned_pattern(I01B5_ROUND_START).findall(code)) == 1 and len(starts) == 1 and starts[0] - 1 in lets,
            "%s does not start the round once, as `%s` directly after `%s` in fn start_round (%s (s5), I5F-2 (1))"
            % (OBSERVER_OBSERVE, I01B5_ROUND_START, I01B5_ROUND_STARTED, rule))


def statements_s6_from_view(codes: dict[str, str], kept: dict[str, str], rule: str) -> None:
    """(s6) [I5D-4; I5E-7]: client.rs's one `pub fn from_view(` is exactly I01B5_FROM_VIEW to its closing brace, and
    with literals kept that text, the backend slot's format included, occurs once in client.rs."""
    client = codes[OBSERVER_CLIENT]
    definitions = list(re.finditer(r"\bpub\s+fn\s+from_view\s*\(", client))
    span = function_span(client, "from_view")
    require(len(definitions) == 1 and span is not None
            and pinned_pattern(I01B5_FROM_VIEW).fullmatch(client[definitions[0].start():span[1]]) is not None
            and len(pinned_pattern(I01B5_FROM_VIEW, literals=True).findall(kept.get(OBSERVER_CLIENT, ""))) == 1,
            "%s's CaptureGate::from_view is not exactly as pinned, whole (%s (s6), I5D-4, I5E-7)" % (OBSERVER_CLIENT, rule))


def statements_s7_clock(codes: dict[str, str], rule: str) -> None:
    """(s7) [I5E-1, I5E-6, I5F-4]: in i01_service.rs the clock statement (I01B5_CLOCK) occurs once, an outermost
    statement of fn respond, and the outermost statement directly before it is the freshness statement
    (I01B5_FRESHNESS), each matched whole."""
    service = codes[OBSERVER_SERVICE]
    statements = function_statements(service, "respond", rule)
    clocks = statement_indexes(service, statements, I01B5_CLOCK)
    fresh = statement_indexes(service, statements, I01B5_FRESHNESS)
    require(len(pinned_pattern(I01B5_CLOCK).findall(service)) == 1 and len(clocks) == 1 and fresh == [clocks[0] - 1],
            "%s's fn respond does not hold the freshness statement directly before the one clock statement, each as "
            "pinned and outermost (%s (s7), I5E-1, I5E-6, I5F-4)" % (OBSERVER_SERVICE, rule))


def statements_s8_facts(codes: dict[str, str], rule: str) -> None:
    """(s8) [B3-6 (2); I3D-12; I5D-12; I5E-6]: the CaptureFacts statement (I01B5_FACTS), its initialisers the latest
    CaptureGate's fields and the two ages from `wall_ms` and `now`, occurs once in i01_service.rs, an outermost
    statement of fn respond."""
    service = codes[OBSERVER_SERVICE]
    statements = function_statements(service, "respond", rule)
    require(len(statement_indexes(service, statements, I01B5_FACTS)) == 1
            and len(pinned_pattern(I01B5_FACTS).findall(service)) == 1,
            "%s's CaptureFacts literal's initialisers are not exactly as pinned, in fn respond's outermost block (%s "
            "(s8), B3-6 (2), I3D-12)" % (OBSERVER_SERVICE, rule))


def statements_s9_order(codes: dict[str, str], rule: str) -> None:
    """(s9) [I5E-1, I5F-4; B3-10], G-I01B-4 (b4)'s order construction: fn serve_peer_deadlines' outermost block holds
    the statement closing at the window, the exchange deadline and the bounds (I01B5_DEADLINES_CLOSE) and, after it,
    the one statement calling respond when ready (I01B5_RESPOND_CALL), each matched whole."""
    service = codes[OBSERVER_SERVICE]
    statements = function_statements(service, "serve_peer_deadlines", rule)
    closes = statement_indexes(service, statements, I01B5_DEADLINES_CLOSE)
    calls = statement_indexes(service, statements, I01B5_RESPOND_CALL)
    require(len(closes) == 1 and len(calls) == 1 and closes[0] < calls[0],
            "%s's fn serve_peer_deadlines does not hold the statement closing at the exchange deadline and the bounds, "
            "then the one statement calling respond when ready, each as pinned and outermost, in that order (%s (s9), "
            "I5E-1, I5F-4, B3-10)" % (OBSERVER_SERVICE, rule))


def check_i01b5_statements(base: Path) -> int:
    """HE-004-I01B5's pinned statements (DESIGN-I01B5 rev 5 section 6.4; B3-6 (1), (2); I5D-3, I5D-4, I5D-11, I5D-12;
    I5E-2, I5E-3, I5E-6, I5E-7; I5F-2 (1), I5F-4), each matched whole and spacing free, each sub-clause its own
    function: (s1) check_snapshot's quota match and four adjacent statements before drop(inputs), the configuration's
    members read with literals kept; (s2) the SnapshotView literal; (s3) the capture push at its two sites; (s4) the
    Passed statement and the push that carries it; (s5) the round's start; (s6) CaptureGate::from_view whole; (s7)
    respond's freshness statement directly before its one clock statement; (s8) the CaptureFacts literal; (s9)
    serve_peer_deadlines' closing statement before its respond call. The number of clauses (nine)."""
    rule = "pinned statements, B3-6"
    codes = observer_code(base, rule)
    kept = observer_code(base, rule, literals=True)
    for rel in (OBSERVER_OBSERVE, OBSERVER_CLIENT, OBSERVER_SERVICE):
        require(rel in codes, "%s is missing (%s)" % (rel, rule))
    statements_s1_check_snapshot(codes, kept, rule)
    statements_s2_snapshot_literal(codes, rule)
    statements_s3_capture_push(codes, rule)
    statements_s4_passed(codes, rule)
    statements_s5_round_start(codes, rule)
    statements_s6_from_view(codes, kept, rule)
    statements_s7_clock(codes, rule)
    statements_s8_facts(codes, rule)
    statements_s9_order(codes, rule)
    return 9


# Round 3's folds (section 6.8; I5F-1..3, I5F-7), each with its existing construction.

def fold_1_snapshot_names(codes: dict[str, str], rule: str) -> None:
    """I5F-1 (1), G-I01B-4 (b2)'s count: in fn check_snapshot's body inputs, quotas, resource_version, samples, window
    and record each occur exactly I01B5_SNAPSHOT_NAMES' times (rev 5's shape), so no shadow of one before the four
    statements (A2-A4) passes."""
    code = codes[OBSERVER_OBSERVE]
    span = function_span(code, "check_snapshot")
    require(span is not None, "%s does not define fn check_snapshot once (%s, I5F-1 (1))" % (OBSERVER_OBSERVE, rule))
    body = code[span[0]:span[1]]
    for word, count in I01B5_SNAPSHOT_NAMES:
        found = len(re.findall(r"\b%s\b" % word, body))
        require(found == count, "%s's check_snapshot names %s %d times, not %d, its fixed places (%s, I5F-1 (1))"
                % (OBSERVER_OBSERVE, word, found, count, rule))


def fold_1_snapshot_call(codes: dict[str, str], rule: str) -> None:
    """I5F-1 (3): fn snapshot_once's outermost block holds the fresh list's destructuring (I01B5_FRESH_TEXT) and the
    check_snapshot call (I01B5_CHECK_CALL), each matched whole, and its body names resource_text only there (twice)."""
    code = codes[OBSERVER_OBSERVE]
    statements = function_statements(code, "snapshot_once", rule)
    span = function_span(code, "snapshot_once")
    words = len(re.findall(r"\bresource_text\b", code[span[0]:span[1]])) if span else 0
    require(len(statement_indexes(code, statements, I01B5_FRESH_TEXT)) == 1
            and len(statement_indexes(code, statements, I01B5_CHECK_CALL)) == 1 and words == 2,
            "%s's snapshot_once does not hold the fresh list's destructuring and the check_snapshot call, each as pinned "
            "and outermost, naming resource_text only there (%s, I5F-1 (3))" % (OBSERVER_OBSERVE, rule))


def fold_1_adm4_arm(codes: dict[str, str], rule: str) -> None:
    """I5F-1 (4), WIRE_SETUP_MATCH's construction: fn adm4 holds its Verdict::Match arm exactly as `Verdict::Match => {
    let digest = record.digest(); Ok((record, digest)) }`, once, so ADM-4's digest is the record's."""
    code = codes[OBSERVER_OBSERVE]
    span = function_span(code, "adm4")
    found = [match.start() for match in pinned_pattern(I01B5_ADM4_ARM).finditer(code)]
    require(span is not None and len(found) == 1 and span[0] < found[0] < span[1],
            "%s's fn adm4 does not hold its Verdict::Match arm exactly as `%s` (%s, I5F-1 (4))"
            % (OBSERVER_OBSERVE, I01B5_ADM4_ARM, rule))


def fold_2_round_literals(codes: dict[str, str], rule: str) -> None:
    """I5F-2 (2), G-I01B-9 (ii)'s literal-once construction: the RequestRound struct expression occurs once in the crate
    (its struct header aside), inside the pinned round-start statement, and the Passed struct expression once
    (client.rs's struct header and i01_service.rs's read-only `Round::Passed(Passed {` patterns aside), inside the
    pinned Passed statement."""
    observe = codes[OBSERVER_OBSERVE]
    asides = {"RequestRound": ((OBSERVER_OBSERVE, r"\bstruct\s+(RequestRound)\b"),),
              "Passed": ((OBSERVER_CLIENT, r"\bstruct\s+(Passed)\b"), (OBSERVER_SERVICE, r"\bRound::Passed\s*\(\s*(Passed)\b"))}
    for name, literal, text, home in (("RequestRound", REQUEST_ROUND_LITERAL, I01B5_ROUND_START, "round-start"),
                                      ("Passed", PASSED_LITERAL, I01B5_PASSED, "Passed")):
        aside = {(rel, found.start(1)) for rel, header in asides[name] for found in re.finditer(header, codes.get(rel, ""))}
        literals = [(rel, found.start()) for rel, code in sorted(codes.items()) for found in literal.finditer(code)
                    if (rel, found.start()) not in aside]
        homes = [(match.start(), match.end()) for match in pinned_pattern(text).finditer(observe)]
        require(len(literals) == 1 and len(homes) == 1 and literals[0][0] == OBSERVER_OBSERVE
                and homes[0][0] < literals[0][1] < homes[0][1],
                "the %s literal is written %d times, not once, in the pinned %s statement (%s, I5F-2 (2))"
                % (name, len(literals), home, rule))


def fold_2_request_round(codes: dict[str, str], rule: str) -> None:
    """I5F-2 (3), G-I01-2's count with positions: observe.rs names request_round only at its seven fixed places
    (I01B5_ROUND_PLACES: the field, the Epoch literal's None, the round's start, its one read, the failed round's
    clear, the mark's record and the Passed statement's take), each matched whole once."""
    code = codes[OBSERVER_OBSERVE]
    words = len(re.findall(r"\brequest_round\b", code))
    require(named_at(code, "request_round", I01B5_ROUND_PLACES), "%s names request_round %d times, not once at each of "
            "its seven fixed places (%s, I5F-2 (3))" % (OBSERVER_OBSERVE, words, rule))


def fold_2_passed_names(codes: dict[str, str], rule: str) -> None:
    """I5F-2 (4): fn push_availability names passed exactly twice, once in the Passed statement and once in the
    Availability push that carries it, each matched whole."""
    code = codes[OBSERVER_OBSERVE]
    span = function_span(code, "push_availability")
    body = code[span[0]:span[1]] if span else ""
    require(named_at(body, "passed", (I01B5_PASSED, I01B5_AVAILABILITY_PASSED)), "%s's fn push_availability names passed "
            "other than once in the Passed statement and once in the Availability push that carries it (%s, I5F-2 (4))"
            % (OBSERVER_OBSERVE, rule))


def fold_3_capture_counts(codes: dict[str, str], rule: str) -> None:
    """I5F-3 (1), G-I01-2's count with positions: push_capture_view occurs only at client.rs's definition and in the two
    pinned push statements; from_view only at its definition and in those two; peer_capture_view only at PeerService's
    declaration, client.rs's forwarding call and the service's impl."""
    places = {"push_capture_view": {OBSERVER_CLIENT: (re.compile(r"\bpub\s+fn\s+push_capture_view\s*\("),),
                                    OBSERVER_OBSERVE: ((I01B5_CAPTURE_PUSH, 2),)},
              "from_view": {OBSERVER_CLIENT: (re.compile(r"\bpub\s+fn\s+from_view\s*\("),),
                            OBSERVER_OBSERVE: ((I01B5_CAPTURE_PUSH, 2),)},
              "peer_capture_view": {OBSERVER_CLIENT: ("fn peer_capture_view(&mut self, gate: CaptureGate);",
                                                      "service.peer_capture_view(gate);"),
                                    OBSERVER_SERVICE: (re.compile(r"\bfn\s+peer_capture_view\s*\("),)}}
    for word, homes in places.items():
        for rel, code in sorted(codes.items()):
            require(named_at(code, word, homes.get(rel, ())), "%s names %s other than at its fixed places (%s, I5F-3 (1))"
                    % (rel, word, rule))


def fold_3_captures(codes: dict[str, str], rule: str) -> None:
    """I5F-3 (2): observe.rs names captures only at its fixed places, counted by enclosing fn (I01B5_CAPTURES_PLACES:
    the field, the Epoch literal, run's parameter and call, with_captures' assignment, capture_view,
    check_capture_expiry, capture_cycle, the expiry wake, the derive statement and the two push statements), and
    with_captures occurs in the crate only at its definition and as run's one call `.with_captures(`."""
    code = codes[OBSERVER_OBSERVE]
    spans = function_spans(code)
    counts: dict[str | None, int] = {}
    for found in re.finditer(r"\bcaptures\b", code):
        name = enclosing_function(spans, found.start())
        counts[name] = counts.get(name, 0) + 1
    shown = ", ".join("%s %d" % (name or "the field", count) for name, count in sorted(counts.items(), key=lambda item: item[0] or ""))
    require(counts == I01B5_CAPTURES_PLACES, "%s names captures %s, not at its fixed places (%s, I5F-3 (2))"
            % (OBSERVER_OBSERVE, shown, rule))
    words = [(rel, found.start()) for rel, other in sorted(codes.items()) for found in re.finditer(r"\bwith_captures\b", other)]
    definitions = [found.start() + found.group(0).index("with_captures")
                   for found in re.finditer(r"\bfn\s+with_captures\s*\(", code)]
    calls = [at for rel, at in words if rel == OBSERVER_OBSERVE and at not in definitions
             and re.search(r"\.\s*$", code[:at]) and re.match(r"with_captures\s*\(", code[at:])
             and enclosing_function(spans, at) == "run"]
    require(len(words) == 2 and len(definitions) == 1 and len(calls) == 1, "with_captures occurs %d times, not its "
            "definition and run's one call (%s, I5F-3 (2))" % (len(words), rule))


def fold_3_capture_literals(codes: dict[str, str], rule: str) -> None:
    """I5F-3 (3), G-I01B-9 (ii)'s "no other source" rule: no observer source but capture.rs writes the CaptureView
    struct expression, and no source but client.rs's CaptureGate::from_view writes the CaptureGate one (client.rs's
    struct and impl headers aside)."""
    client = codes.get(OBSERVER_CLIENT, "")
    headers = {found.start(1) for found in re.finditer(r"\b(?:struct|impl)\s+(CaptureGate)\b", client)}
    definitions = list(re.finditer(r"\bpub\s+fn\s+from_view\s*\(", client))
    span = function_span(client, "from_view")
    home = (definitions[0].start(), span[1]) if len(definitions) == 1 and span else (0, 0)
    for rel, code in sorted(codes.items()):
        require(rel == OBSERVER_CAPTURE or not CAPTURE_VIEW_LITERAL.search(code), "%s writes the CaptureView literal; "
                "only capture.rs does (%s, I5F-3 (3))" % (rel, rule))
        for found in CAPTURE_GATE_LITERAL.finditer(code):
            require(rel == OBSERVER_CLIENT and (found.start() in headers or home[0] < found.start() < home[1]),
                    "%s writes the CaptureGate literal; only %s's CaptureGate::from_view does (%s, I5F-3 (3))"
                    % (rel, OBSERVER_CLIENT, rule))


def fold_7_respond_clock(codes: dict[str, str], rule: str) -> None:
    """I5F-7, G-I01B-4 (c3)'s bound-once reading: in fn respond's body wall_ms and now occur only inside its pinned
    outermost statements (the freshness, clock, CaptureFacts, answer, self-check and send statements), so wall_ms is
    bound by `let` only in the clock statement, now by no `let`, and neither is the left side of `=` (G1, G2)."""
    service = codes.get(OBSERVER_SERVICE, "")
    span = function_span(service, "respond")
    require(span is not None, "%s does not define fn respond once (%s, I5F-7)" % (OBSERVER_SERVICE, rule))
    statements = outermost_statements(service, span[0], rule)
    pinned = [(start, end) for start, end in statements
              if any(pinned_pattern(text).fullmatch(service[start:end]) for text in
                     (I01B5_FRESHNESS, I01B5_CLOCK, I01B5_FACTS, I01B5_ANSWER, I01B5_SELF_CHECK, I01B5_SEND))]
    clocks = [statement for statement in pinned if pinned_pattern(I01B5_CLOCK).fullmatch(service[statement[0]:statement[1]])]
    outside = [found.group(0) for found in re.finditer(r"\b(?:wall_ms|now)\b", service[span[0]:span[1]])
               if not any(start <= span[0] + found.start() < end for start, end in pinned)]
    require(not outside and len(clocks) == 1, "%s's fn respond names %s outside its pinned statements; wall_ms is bound "
            "by let only in the clock statement and now by none (%s, I5F-7)"
            % (OBSERVER_SERVICE, " and ".join(sorted(set(outside))) or "wall_ms", rule))


# PR review round 1's R1-1 (MON-I01B5-R1): derive's live sources in observe.rs, self.config and self.closure (and their
# fields), are never rewritten there. An assignment `=` (compound forms included, `<<=` and `>>=` too; not `==`, `!=`,
# `<=`, `>=` or `=>`); a derive source as a place; a mutable borrow of one; and std::mem's three exchanging calls, by a
# bare, `mem::` or `std::`/`core::` path (not a method call).
I01B5_ASSIGN = re.compile(r"(?:(?<![=!<>])|(?<=<<)|(?<=>>))=(?![=>])")
I01B5_DERIVE_SOURCE = re.compile(r"\bself\s*\.\s*(?:config|closure)\b")
I01B5_MUT_SOURCE = re.compile(r"&\s*(?:raw\s+)?mut\b[\s(]*self\s*\.\s*(?:config|closure)\b")
I01B5_MEM_CALL = re.compile(r"(?<![\w.:])(?:(?:::)?(?:std|core)::)?(?:mem::)?(?:swap|replace|take)\s*\(")


def left_side(code: str, index: int) -> str:
    """The left side of the `=` at `index`: back to the nearest `;`, `{`, `}`, `,`, `|` or `=>` outside brackets, or the
    `(` or `[` that encloses it (so a closure's or a call's own assignment stops at its parameter list or argument)."""
    depth, position = 0, index
    while position > 0:
        position -= 1
        char = code[position]
        if char in ")]":
            depth += 1
        elif char in "([":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and (char in "{};,|" or (char == ">" and code[position - 1:position] == "=")):
            break
    else:
        return code[:index]
    return code[position + 1:index]


def fold_r1_1_assignments(codes: dict[str, str], rule: str) -> None:
    """R1-1 (1), G-I01B-4 (c3)'s left-side reading: in observe.rs no assignment's left side names self.config or
    self.closure (or a field of either), compound assignments included (R-P6, R-P7, R-P8)."""
    code = codes.get(OBSERVER_OBSERVE, "")
    for found in I01B5_ASSIGN.finditer(code):
        side = left_side(code, found.start())
        require(not I01B5_DERIVE_SOURCE.search(side), "%s assigns to %s; derive's sources are never the left side of `=` "
                "(%s, R1-1 (1), MON-I01B5-R1)" % (OBSERVER_OBSERVE, " ".join(side.split()), rule))


def fold_r1_1_borrows(codes: dict[str, str], rule: str) -> None:
    """R1-1 (2): in observe.rs neither self.config nor self.closure (nor a field of either) is borrowed `&mut` (or `&raw
    mut`), parenthesised forms included (R-P9)."""
    code = codes.get(OBSERVER_OBSERVE, "")
    found = I01B5_MUT_SOURCE.search(code)
    require(not found, "%s borrows %s; derive's sources are never borrowed &mut (%s, R1-1 (2), MON-I01B5-R1)"
            % (OBSERVER_OBSERVE, " ".join(found.group(0).split()) if found else "", rule))


def fold_r1_1_exchanges(codes: dict[str, str], rule: str) -> None:
    """R1-1 (3), G-I01-2's named_at reading of the call: in observe.rs no swap, replace or take call by a bare, `mem::`,
    `std::mem::` or `core::mem::` path (a method call aside) names self.config or self.closure in its arguments (R-P9)."""
    code = codes.get(OBSERVER_OBSERVE, "")
    for found in I01B5_MEM_CALL.finditer(code):
        arguments = code[found.end() - 1:paren_end(code, found.end() - 1)]
        require(not I01B5_DERIVE_SOURCE.search(arguments), "%s passes derive's sources to %s; never an argument of "
                "std::mem::{swap, replace, take} (%s, R1-1 (3), MON-I01B5-R1)"
                % (OBSERVER_OBSERVE, found.group(0).rstrip("( "), rule))


def check_i01b5_folds(base: Path) -> int:
    """HE-004-I01B5, round 3's folds (DESIGN-I01B5 rev 5 section 6.8; I5F-1..3, I5F-7; I5F-4 is (s7) and (s9), I5F-5
    G-I01B-5 (i), I5F-6 (f)'s pinned text), each with its existing construction and its own function: (I5F-1 (1))
    check_snapshot's names counted; (I5F-1 (2)) the quota match is (s1)'s anchor; (I5F-1 (3)) snapshot_once's
    destructuring and call; (I5F-1 (4)) adm4's Match arm; (I5F-2 (2)) the RequestRound and Passed literals once; (I5F-2
    (3)) request_round at seven places; (I5F-2 (4)) passed twice; (I5F-3 (1)) the push words at their places; (I5F-3
    (2)) captures by enclosing fn and with_captures twice; (I5F-3 (3)) the CaptureView and CaptureGate literals' homes;
    (I5F-7) respond's clock words only in its pinned statements; and PR review round 1's R1-1 (MON-I01B5-R1), over
    observe.rs: (R1-1 (1)) derive's sources never the left side of `=`, (R1-1 (2)) never borrowed &mut, (R1-1 (3)) never
    an argument of std::mem's swap, replace or take. The number of clauses (thirteen)."""
    rule = "round 3's folds"
    codes = observer_code(base, rule)
    for rel in (OBSERVER_OBSERVE, OBSERVER_CLIENT, OBSERVER_SERVICE):
        require(rel in codes, "%s is missing (%s)" % (rel, rule))
    fold_1_snapshot_names(codes, rule)
    fold_1_snapshot_call(codes, rule)
    fold_1_adm4_arm(codes, rule)
    fold_2_round_literals(codes, rule)
    fold_2_request_round(codes, rule)
    fold_2_passed_names(codes, rule)
    fold_3_capture_counts(codes, rule)
    fold_3_captures(codes, rule)
    fold_3_capture_literals(codes, rule)
    fold_7_respond_clock(codes, rule)
    fold_r1_1_assignments(codes, rule)
    fold_r1_1_exchanges(codes, rule)
    fold_r1_1_borrows(codes, rule)
    return 13


# SnapshotView closed (section 6.5; B3-7; I5D-11), with G-I01B-9's names clauses.

def snapshot_view_i_struct(codes: dict[str, str], rule: str) -> None:
    """(i): client.rs defines `struct SnapshotView` once, at its top level, and no other source defines it; its
    attributes are exactly one `#[derive(Debug)]`, so it derives none of Clone, PartialEq and Eq."""
    client = codes.get(OBSERVER_CLIENT, "")
    structs = [(rel, found.start()) for rel, code in sorted(codes.items())
               for found in re.finditer(r"\bstruct\s+SnapshotView\b", code)]
    require(len(structs) == 1 and structs[0][0] == OBSERVER_CLIENT and brace_depth(client, structs[0][1]) == 0,
            "%s does not define struct SnapshotView once, at its top level (%s (i), B3-7)" % (OBSERVER_CLIENT, rule))
    start = re.search(r"(?:\bpub\s*(?:\([^)]*\)\s*)?)?\bstruct\s+SnapshotView\b", client).start()
    try:
        attributes = [re.sub(r"\s+", "", attribute) for attribute in token_attributes(client, start)]
    except GateError:
        raise GateError("%s's struct SnapshotView carries an attribute that cannot be read (%s (i))"
                        % (OBSERVER_CLIENT, rule)) from None
    require(attributes == ["#[derive(Debug)]"], "%s's struct SnapshotView carries attributes other than exactly one "
            "#[derive(Debug)] (%s (i), B3-7)" % (OBSERVER_CLIENT, rule))


def snapshot_view_ii_literal(codes: dict[str, str], rule: str) -> None:
    """(ii) [I5D-11]: outside its struct header and impl headers ((iii)'s) the SnapshotView struct expression occurs
    once in the crate, in observe.rs (the pinned literal, (s2))."""
    literals = [rel for rel, code in sorted(codes.items()) for found in SNAPSHOT_VIEW_LITERAL.finditer(code)
                if not re.search(r"\b(?:struct|impl|for)\s+$", code[:found.start()])]
    require(literals == [OBSERVER_OBSERVE], "the SnapshotView literal is written %d times, not once, in %s (%s (ii))"
            % (len(literals), OBSERVER_OBSERVE, rule))


def snapshot_view_iii_impls(codes: dict[str, str], rule: str) -> None:
    """(iii): no impl header in the crate names SnapshotView (no trait impl, PartialEq or Clone among them)."""
    for rel, code in sorted(codes.items()):
        for _, header in impl_headers(rel, code):
            require("SnapshotView" not in header.split(), "%s holds an impl naming SnapshotView, `%s` (%s (iii))"
                    % (rel, header, rule))


def snapshot_view_v_names(codes: dict[str, str], rule: str) -> None:
    """(v): SnapshotView is renamed with `as` nowhere and named by no `type` item (read to its `;` at bracket depth 0)."""
    for rel, code in sorted(codes.items()):
        try:
            type_items = [item_text(code, found.start(), "type") for found in re.finditer(r"\btype\b", code)]
        except GateError:
            raise GateError("%s holds a type item the alias rule cannot read (%s (v))" % (rel, rule)) from None
        require(not re.search(r"\bSnapshotView\s+as\b|\bas\s+SnapshotView\b", code)
                and not any(re.search(r"\bSnapshotView\b", text) for text in type_items),
                "%s renames or aliases SnapshotView (%s (v))" % (rel, rule))


def snapshot_view_vi_places(codes: dict[str, str], rule: str) -> None:
    """(vi) [I5D-11], G-I01B-9 (vi)'s construction: SnapshotView is named in client.rs only at its definition,
    PeerService's method and Client's forwarding method; in observe.rs, use declarations aside, only in
    check_snapshot's exact signature and its one literal; in i01_service.rs (pinned whole) as it is; in no other
    source."""
    for rel, code in sorted(codes.items()):
        if rel == OBSERVER_CLIENT:
            ok = named_at(code, "SnapshotView", I01B5_SNAPSHOT_CLIENT)
        elif rel == OBSERVER_OBSERVE:
            ok = named_at(blank_uses(code), "SnapshotView", I01B5_SNAPSHOT_OBSERVE)
        else:
            ok = rel == OBSERVER_SERVICE or not re.search(r"\bSnapshotView\b", code)
        require(ok, "%s names SnapshotView other than at its fixed places (%s (vi), I5D-11)" % (rel, rule))


def check_i01b5_snapshot_view(base: Path) -> int:
    """HE-004-I01B5, SnapshotView closed (DESIGN-I01B5 rev 5 section 6.5; B3-7; I5D-11), G-I01B-9's construction:
    (i) one definition with exactly #[derive(Debug)]; (ii) one literal, in observe.rs; (iii) no impl; (v) no rename or
    type item; (vi) named only at its fixed places. The number of clauses (five)."""
    rule = "SnapshotView closed, B3-7"
    codes = observer_code(base, rule)
    for rel in (OBSERVER_OBSERVE, OBSERVER_CLIENT):
        require(rel in codes, "%s is missing (%s)" % (rel, rule))
    snapshot_view_i_struct(codes, rule)
    snapshot_view_ii_literal(codes, rule)
    snapshot_view_iii_impls(codes, rule)
    snapshot_view_v_names(codes, rule)
    snapshot_view_vi_places(codes, rule)
    return 5


def check_i01b5_constants(base: Path) -> int:
    """HE-004-I01B5's literal pins (DESIGN-I01B5 rev 5 section 6.4; G-I01B-8's form, pinned_constant; I5E-7): each of
    I01B5_LITERAL_PINS is one line-anchored `pub const`, its value pinned (or equal to its i01_gate.rs constant: the two
    2 s deadlines to EXCHANGE_DEADLINE_SECONDS, the three slot names to ROLE_SLOTS, LIFECYCLE_SLOT and
    BACKEND_SLOT_PREFIX, which client.rs may not name), with its citation in the doc comment directly above it;
    REQUEST_ROUND_SPACING also equals observe.rs's COALESCE. One refusal per constant. The number of constants
    (seven)."""
    rule = "I01B5 literal pins, G-I01B-8"
    for rel, name, kind, form, pinned, citation, source in I01B5_LITERAL_PINS:
        value, lines, index = pinned_constant(base, rel, name, kind, form, rule)
        above = index
        while above > 0 and lines[above - 1].startswith("///"):
            above -= 1
        documented = " ".join(line[3:].strip() for line in lines[above:index])
        if source is not None:
            pinned = pinned_constant(base, I01_GATE_RS, source[0], source[1], source[2], rule)[0]
        if name == "REQUEST_ROUND_SPACING":
            coalesce = pinned_constant(base, rel, "COALESCE", "Duration", DURATION_FORM, rule)[0]
            pinned = pinned if coalesce == pinned else None
        require(value == pinned and citation in documented, "%s does not pin %s to %s with its citation %s%s (%s)"
                % (rel, name, pinned, citation, ", equal to %s's %s" % (I01_GATE_RS, source[0]) if source else "", rule))
    return len(I01B5_LITERAL_PINS)


def observer_code(base: Path, rule: str, literals: bool = False) -> dict[str, str]:
    """crates/observer's non-test sources as the G-I01 rules read them: without comments (literal contents emptied
    unless `literals`), the whitespace around `::` removed, and strict #[cfg(test)] mod tests blocks blanked in place."""
    codes = {}
    for rel, raw in observer_sources(base, (OBSERVER_CRATE,)):
        try:
            code = PATH_SPACE.sub("::", rust_code(raw, literals=literals))
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
        for start, end in reversed(cfg_test_blocks(code)):
            code = code[:start] + " " * (end - start) + code[end:]
        codes[rel] = code
    return codes


def blank(pattern: re.Pattern, text: str) -> str:
    """`text` with every match of `pattern` replaced by as many spaces (positions kept)."""
    return pattern.sub(lambda match: " " * len(match.group(0)), text)


def check_observer_never_unlinks(base: Path) -> int:
    """HE-004-I01a G-I01-1 (DESIGN-I01A sections 4 and 12; review r3 I3-7, r4 I4-7): crates/observer's non-test sources,
    read without comments (literal contents emptied, strict test blocks aside), name none of unlink, remove_file,
    remove_dir, remove_dir_all, rename and hard_link. The observer binds its I01 path after the seal and never removes
    it: the unit's ExecStartPre= clears it as init_t (HS53), and the seccomp-v5 OBSERVER row has no unlink call. Its
    tests may clean their scratch directories. The number of sources."""
    rule = "never unlinks, G-I01-1"
    codes = observer_code(base, rule)
    for rel, code in codes.items():
        found = I01_REMOVALS.search(code)
        require(not found, "%s names %s; the observer never removes or renames a path (%s)"
                % (rel, found.group(0) if found else "", rule))
    return len(codes)


def check_observer_wait_point(base: Path) -> int:
    """HE-004-I01a G-I01-2 (DESIGN-I01A sections 5 and 12; review r4 I4-1, r5 I5-5): over crates/observer's non-test
    sources, read without comments and with the whitespace around `::` removed, every reference to `wait` is counted,
    called or not and whatever the spacing (`.wait(`, `::wait(`, `W::wait`, `Wire::wait`, `<.. as Wire>::wait`, a
    bare name), only `fn wait` definitions aside. There are exactly two: the one wire wait, `.wait(` inside client.rs's
    `fn wait_serving`, and linux_net.rs's `self.poller.wait(` inside its one `fn wait` (LinuxWire's `Wire::wait`).
    Likewise `serve_peer_step`, its `fn` definitions aside, occurs exactly once, as the method call `.serve_peer_step(`
    inside `fn wait_serving`; any `::serve_peer_step` path refuses. So every wire wait of the observer serves I01
    (Q-HE4I1-6 (a)). The number of counted occurrences (three)."""
    rule = "the single wait point, G-I01-2"
    codes = observer_code(base, rule)
    for rel in (OBSERVER_CLIENT, OBSERVER_LINUX_NET):
        require(rel in codes, "%s is missing (%s)" % (rel, rule))
    client, net = codes[OBSERVER_CLIENT], codes[OBSERVER_LINUX_NET]
    serving = body_of(client, re.compile(r"\bfn\s+wait_serving\s*\("), "%s's fn wait_serving (%s)" % (OBSERVER_CLIENT, rule))
    waiting = body_of(net, re.compile(r"\bfn\s+wait\s*\("), "%s's fn wait (%s)" % (OBSERVER_LINUX_NET, rule))
    waits, steps = [], []
    for rel, code in codes.items():
        waits.extend((rel, found.start()) for found in WAIT_WORD.finditer(blank(WAIT_DEFINITION, code)))
        kept = blank(STEP_DEFINITION, code)
        require(not STEP_PATH.search(kept), "%s names a ::serve_peer_step path; the step is called only as the one method "
                "call in wait_serving (%s)" % (rel, rule))
        steps.extend((rel, found.start()) for found in STEP_WORD.finditer(kept))
    sites = dict(waits)
    client_at, net_at = sites.get(OBSERVER_CLIENT, -1), sites.get(OBSERVER_LINUX_NET, -1)
    require(len(waits) == 2 and len(sites) == 2, "crates/observer names wait %d times outside its definitions, not once in "
            "each of %s and %s (%s)" % (len(waits), OBSERVER_CLIENT, OBSERVER_LINUX_NET, rule))
    require(serving[0] < client_at < serving[1] and re.search(r"\.\s*$", client[:client_at])
            and re.match(r"wait\s*\(", client[client_at:]),
            "%s's one wait is not the call `.wait(` inside fn wait_serving (%s)" % (OBSERVER_CLIENT, rule))
    require(waiting[0] < net_at < waiting[1] and re.search(r"\bself\s*\.\s*poller\s*\.\s*$", net[:net_at])
            and re.match(r"wait\s*\(", net[net_at:]),
            "%s's one wait is not `self.poller.wait(` inside its fn wait (%s)" % (OBSERVER_LINUX_NET, rule))
    require(len(steps) == 1 and steps[0][0] == OBSERVER_CLIENT and serving[0] < steps[0][1] < serving[1]
            and re.search(r"\.\s*$", client[:steps[0][1]]) and re.match(r"serve_peer_step\s*\(", client[steps[0][1]:]),
            "serve_peer_step is not called exactly once, as `.serve_peer_step(` inside %s's fn wait_serving (%s)"
            % (OBSERVER_CLIENT, rule))
    return len(waits) + len(steps)


def check_observer_i01_path(base: Path) -> int:
    """HE-004-I01a G-I01-4 (DESIGN-I01A sections 4 and 12): in crates/observer's non-test sources, raw text (comments
    included), the I01 socket's name occurs only in linux_listen.rs, exactly once, inside its line-anchored private
    constant `const I01_PATH: &str = "/run/planeon/live-proxy/policy-observer.sock";` (HOST_PATHS' binary scan cannot
    say which source holds a literal). The number of occurrences (one)."""
    rule = "the I01 path, G-I01-4"
    found = 0
    for rel, raw in observer_sources(base, (OBSERVER_CRATE,)):
        if rel == OBSERVER_LINUX_LISTEN:
            require(raw.count(I01_SOCKET_NAME) == 1 and len(I01_PATH_CONSTANT.findall(raw)) == 1,
                    "%s does not hold the I01 path exactly once, as its private constant I01_PATH (%s)" % (rel, rule))
            found += 1
        else:
            require(I01_SOCKET_NAME not in raw, "%s names the I01 socket; only %s does (%s)"
                    % (rel, OBSERVER_LINUX_LISTEN, rule))
    require(found == 1, "%s is missing (%s)" % (OBSERVER_LINUX_LISTEN, rule))
    return found


def check_observer_no_send(base: Path) -> int:
    """HE-004-I01a G-I01-5 (DESIGN-I01A sections 0, 5 and 12; review r2 I2-2, r4 I4-7, r5 I5-3): nothing leaves I01a.
    Read without comments (literals kept), no crates/observer source spells peer_send. In the two socket files,
    linux_net.rs and linux_listen.rs, gate-sys's channel send is unreachable (a `Watched::Conn` hands out a `&Conn`):
    read with source_uses, as the socket-item rule reads them, no use path imports `send` from gate_sys::channel
    (braced, renamed or not) and none renames the channel module; and no `channel::send` path occurs, with any prefix.
    The i01_ sources are exactly I01_FILES_BUILT (the I01 service and its request checks, and from HE-004-I01B1 the
    digest port's three logic modules, from HE-004-I01B3 the unreachable answer logic: no I01 response or observation
    module), lib.rs declares exactly those i01_ modules, and they name none of Wire, connect,
    ConnId and Client. PeerOps is declared once, in client.rs, exactly as `pub trait PeerOps {` (no supertrait).
    HE-004-I01A2 (HE-004-I01a PR review round 1, R1-3; Q-U7-2 (a)): in the two socket files the use paths are read with
    the source's aliases followed (resolved_uses), so `use gate_sys as gs; use gs::channel::{send};` imports send and
    `use gs::channel as c;` renames the channel module, braced or not, and both refuse; a `name::send` path through any
    name bound to the channel module refuses as `channel::send` does; and, so that every route to the channel module is
    spelled through gate_sys, neither file renames gate_sys (`use gate_sys as ..`, `use gate_sys::{self as ..}`), imports
    a glob of it or declares an extern crate. HE-004-I01B5 (DESIGN-I01B5 rev 5 section 6.3; F6.5): the observer sends,
    through respond's one statement, so the "no peer_send" and "no channel::send path" clauses become G-I01B-5 (a) and
    (c)'s exact counts; the use paths of the two socket files are read in each file's own scope (G-I01B-6 (a)); every
    other clause stays. The number of sources."""
    rule = "nothing leaves I01a, G-I01-5"
    codes = observer_code(base, rule, literals=True)
    for rel in (OBSERVER_LINUX_NET, OBSERVER_LINUX_LISTEN, OBSERVER_CLIENT, OBSERVER_LIB):
        require(rel in codes, "%s is missing (%s)" % (rel, rule))
    for rel in (OBSERVER_LINUX_NET, OBSERVER_LINUX_LISTEN):
        raw = (base / rel).read_text(encoding="utf-8")
        code = PATH_SPACE.sub("::", rust_code(raw))
        uses = resolved_uses(source_uses(rel, raw), posixpath.basename(rel)[:-3])
        channel_uses = [(path, rename) for path, rename in uses if path[:2] == ("gate_sys", "channel")]
        for path, _ in channel_uses:
            require("send" not in path[2:], "%s imports gate-sys's channel send (%s)" % (rel, rule))
        for name in sorted({rename for path, rename in channel_uses if rename and path[2:] in ((), ("self",))}):
            require(not re.search(r"(?<![\w:])%s::send\b" % re.escape(name), code),
                    "%s names gate-sys's channel send through %s (%s)" % (rel, name, rule))
        for path, rename in channel_uses:
            require(path[2:] not in ((), ("self",)) or rename is None, "%s renames gate-sys's channel module (%s)" % (rel, rule))
        require(not gate_sys_aliases(uses), "%s renames gate_sys (%s)" % (rel, rule))
        require(("gate_sys", "*") not in {path for path, _ in uses}, "%s imports a glob of gate_sys (%s)" % (rel, rule))
        require(not EXTERN_CRATE.search(code), "%s declares an extern crate (%s)" % (rel, rule))
    source = base / OBSERVER_CRATE / "src"
    present = sorted(path.relative_to(base).as_posix() for path in source.glob("i01_*.rs"))
    require(present == sorted(I01_FILES_BUILT), "the i01_ sources present (%s) are not exactly %s (%s)"
            % (", ".join(present) or "none", ", ".join(sorted(I01_FILES_BUILT)) or "none", rule))
    declared = sorted(I01_MODULE.findall(codes[OBSERVER_LIB]))
    require(declared == sorted(posixpath.basename(rel)[:-3] for rel in I01_FILES_BUILT),
            "%s declares the i01_ modules %s, not exactly those built (%s)" % (OBSERVER_LIB, declared, rule))
    for rel in I01_FILES_BUILT:
        found = I01_REFUSED_WORDS.search(codes[rel])
        require(not found, "%s names %s; the I01 service is handed only the peer operations (%s)"
                % (rel, found.group(0) if found else "", rule))
    traits = [(rel, match.start()) for rel, code in codes.items() for match in PEER_OPS_TRAIT.finditer(code)]
    header = PEER_OPS_HEADER.search(codes[OBSERVER_CLIENT])
    require(len(traits) == 1 and traits[0][0] == OBSERVER_CLIENT and header and header.start() < traits[0][1] < header.end(),
            "PeerOps is not declared once, in %s, exactly as `pub trait PeerOps {` (%s)" % (OBSERVER_CLIENT, rule))
    return len(codes)


# HE-GATE-001 Fix B (HE-005A PR review round 2, R2-1): the observer's gate_sys crate import, each clause its own
# function (check_seal_tokens' named-clause pattern), over observer_code's literals-emptied reading.

def gate_sys_crate_uses(code: str) -> tuple[list[tuple[tuple[str, ...], str | None]], int]:
    """HE-GATE-001 (HG-D2-1): a source's use paths, every use declaration read with use_paths, and the number of
    declarations use_paths cannot read, which (i) and (ii) set aside for (iii)."""
    uses, unreadable = [], 0
    for declaration in USE_DECLARATION.finditer(code):
        try:
            uses.extend(use_paths(declaration.group(1)))
        except GateError:
            unreadable += 1
    return uses, unreadable


def observer_gate_sys_bare(codes: dict[str, str], rule: str) -> None:
    """HE-GATE-001 (i): in every crates/observer source except OBSERVER_LINUX_NET and OBSERVER_LINUX_LISTEN, no use path
    is `gate_sys` or `gate_sys::{self}` (`use gate_sys;`, `use gate_sys::{self};`, `use ::gate_sys;`,
    `use ::{gate_sys};`, `use gate_sys::{Dir, self};`), renamed or not, at any visibility, so no such source imports or
    re-exports the gate_sys crate itself. Only the declarations use_paths can read; the rest are (iii)'s. HE-GATE-002
    (HG-R1-1): each path is compared folded (use_path_self_folded), so `use gate_sys::{self::{self}};` and its renamed
    and deeper forms refuse too; (i) stays rename-blind."""
    for rel, code in sorted(codes.items()):
        if rel in (OBSERVER_LINUX_NET, OBSERVER_LINUX_LISTEN):
            continue
        uses, _ = gate_sys_crate_uses(code)
        for path, _ in uses:
            require(use_path_self_folded(path) not in (("gate_sys",), ("gate_sys", "self")),
                    "%s imports the gate_sys crate itself (%s (i))" % (rel, rule))


def observer_gate_sys_after_head(codes: dict[str, str], rule: str) -> None:
    """HE-GATE-001 (ii): in every crates/observer source, the socket files included, no use path holds gate_sys after
    its head (`crate::wire::gate_sys::Dir`, `self::gate_sys`, `super::gate_sys`,
    `crate::client::gate_sys::channel::{send}`), so no path reaches gate_sys through another module, a re-export
    elsewhere included. Only the declarations use_paths can read; the rest are (iii)'s."""
    for rel, code in sorted(codes.items()):
        uses, _ = gate_sys_crate_uses(code)
        for path, _ in uses:
            require("gate_sys" not in path[1:], "%s reaches gate_sys through another path, %s (%s (ii))"
                    % (rel, "::".join(path), rule))


def observer_gate_sys_readable(codes: dict[str, str], rule: str) -> None:
    """HE-GATE-001 (iii): in every crates/observer source, a use declaration that use_paths cannot read (for example
    `use r#gate_sys;`) refuses."""
    for rel, code in sorted(codes.items()):
        _, unreadable = gate_sys_crate_uses(code)
        require(not unreadable, "%s holds a use declaration the gate_sys crate rule cannot read (%s (iii))"
                % (rel, rule))


def check_observer_gate_sys_crate(base: Path) -> int:
    """HE-GATE-001 (HE-005A PR review round 2, R2-1; R1-1's form for role_seal): outside the two socket files, no
    crates/observer source imports the gate_sys crate itself (i); in every observer source, no use path holds gate_sys
    after its head (ii), and an unreadable use declaration refuses (iii). Imports of gate_sys's items stay allowed.
    extern crate gate_sys is refused by check_linked_sources, and globs and socket-module imports outside the socket
    files by check_socket_modules. Read with its own observer_code call (comments removed, literal contents emptied, the
    whitespace around `::` removed, strict test blocks blanked), every use declaration with use_paths; (i) and (ii) read
    only the declarations use_paths can read, and leave every other declaration to (iii) (HG-D2-1). The number of
    sources."""
    rule = "observer gate_sys crate, HE-GATE-001"
    codes = observer_code(base, rule)
    observer_gate_sys_bare(codes, rule)
    observer_gate_sys_after_head(codes, rule)
    observer_gate_sys_readable(codes, rule)
    return len(codes)


def check_observer_i01_socket(base: Path) -> int:
    """HE-004-I01a G-I01-6 (DESIGN-I01A sections 0, 4 and 12; review r3 I3-1, r4 I4-6): read without comments and with
    the whitespace around `::` removed, I01Socket is named only in linux_listen.rs (its definition and impls) and
    linux_net.rs (LinuxWire's private field and constructor); it is renamed with `as` nowhere and named by no `type`
    item of the crate (each read to its `;` at bracket depth 0, as G-D2-11's rule reads them); I01Socket::open is called
    exactly once, inside LinuxWire::new, counting its qualified spellings (`<I01Socket>::open`, `I01Socket::<>::open`,
    `<(I01Socket)>::open`), and neither file calls `Self::open`. Both files are pinned whole (OBSERVER_HOME_PINS) and
    I01Socket is a Debug hazard (DEBUG_HAZARDS). The number of sources."""
    rule = "the I01 socket, G-I01-6"
    codes = observer_code(base, rule)
    for rel in (OBSERVER_LINUX_NET, OBSERVER_LINUX_LISTEN):
        require(rel in codes, "%s is missing (%s)" % (rel, rule))
    calls = []
    for rel, code in codes.items():
        try:
            type_items = [item_text(code, found.start(), "type") for found in re.finditer(r"\btype\b", code)]
        except GateError:
            raise GateError("%s holds a type item the alias rule cannot read (%s)" % (rel, rule)) from None
        require(not re.search(r"\bI01Socket\s+as\b|\bas\s+I01Socket\b", code)
                and not any(I01_SOCKET.search(text) for text in type_items),
                "%s renames or aliases I01Socket (%s)" % (rel, rule))
        if rel not in (OBSERVER_LINUX_NET, OBSERVER_LINUX_LISTEN):
            require(not I01_SOCKET.search(code), "%s names I01Socket; only %s and %s do (%s)"
                    % (rel, OBSERVER_LINUX_LISTEN, OBSERVER_LINUX_NET, rule))
            continue
        require(not SELF_OPEN_CALL.search(code), "%s calls Self::open, a second route to the listener (%s)" % (rel, rule))
        calls.extend((rel, found.start()) for found in I01_SOCKET_OPEN.finditer(code))
    net = codes[OBSERVER_LINUX_NET]
    impls = list(re.finditer(r"\bimpl\s+LinuxWire\s*\{", net))
    require(len(impls) == 1, "%s does not hold exactly one `impl LinuxWire {` (%s)" % (OBSERVER_LINUX_NET, rule))
    opening = impls[0].end() - 1
    start, end = body_of(net[opening:block_end(net, opening)], re.compile(r"\bfn\s+new\s*\("),
                         "%s's LinuxWire::new (%s)" % (OBSERVER_LINUX_NET, rule))
    require(len(calls) == 1 and calls[0][0] == OBSERVER_LINUX_NET and opening + start < calls[0][1] < opening + end,
            "I01Socket::open is called %d times, not exactly once, inside LinuxWire::new (%s)" % (len(calls), rule))
    return len(codes)


def block_statements(code: str, inside: int, rule: str) -> list[tuple[int, int]]:
    """The statements, as (start, end) spans, of the innermost `{ }` block around position `inside` of a source read
    without comments and with literal contents emptied. A statement ends at its `;` at bracket depth 0; one that starts
    as a block expression (if, match, for, while, loop, unsafe or a bare block) ends at the `}` that brings it back to
    depth 0, unless `else`, `.`, `?` or `;` follows."""
    depth, opening = 0, -1
    for index in range(inside - 1, -1, -1):
        char = code[index]
        if char in ")]}":
            depth += 1
        elif char in "([{":
            if depth == 0 and char == "{":
                opening = index
                break
            depth = max(depth - 1, 0)
    require(opening >= 0, "no block holds the statement (%s)" % rule)
    spans, start, depth = [], opening + 1, 0
    for index in range(opening + 1, len(code)):
        char = code[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                if code[start:index].strip():
                    spans.append((start, index))
                return spans
            depth -= 1
            if (depth == 0 and char == "}" and BLOCK_STATEMENT.match(code[start:index + 1].lstrip())
                    and not STATEMENT_GOES_ON.match(code, index + 1)):
                spans.append((start, index + 1))
                start = index + 1
        elif char == ";" and depth == 0:
            spans.append((start, index + 1))
            start = index + 1
    raise GateError("a block without its closing brace (%s)" % rule)


def check_observer_role_pin(base: Path) -> int:
    """HE-004-I01a G-I01-3 (DESIGN-I01A sections 10 and 12; review r4 I4-5, r5 I5-4): in observe.rs's non-test code,
    read without comments, with literal contents emptied and the whitespace around `::` removed, check_observer_snapshot
    is named exactly once, as the call `observer_rbac::check_observer_snapshot(`, and `self.closure.check(` occurs
    exactly once. Among the statements of the block that holds the closure check (block_statements), the one holding
    the role pin's call comes later, with only `let` statements between (the three lists), and the next two are
    `let dropped = ...` and `drop(produced);`, in that order. So I06 v4's RB check judges every snapshot the closure
    check accepts, before the producer's output is dropped and before OR02, OR05 and OR06, and its 87 comes before
    their 88. A comment naming Closure::check is no anchor. The number of `let` statements between."""
    rule = "the role pin's call, G-I01-3"
    codes = observer_code(base, rule)
    require(OBSERVER_OBSERVE in codes, "%s is missing (%s)" % (OBSERVER_OBSERVE, rule))
    code = codes[OBSERVER_OBSERVE]
    words, calls = list(ROLE_PIN_WORD.finditer(code)), list(ROLE_PIN_CALL.finditer(code))
    require(len(words) == 1 and len(calls) == 1 and words[0].start() == calls[0].start() + len("observer_rbac::"),
            "%s does not name check_observer_snapshot exactly once, as the call observer_rbac::check_observer_snapshot( "
            "(%s)" % (OBSERVER_OBSERVE, rule))
    closures = list(CLOSURE_CHECK.finditer(code))
    require(len(closures) == 1, "%s does not hold `self.closure.check(` exactly once (%s)" % (OBSERVER_OBSERVE, rule))
    spans = block_statements(code, closures[0].start(), rule)

    def holding(position: int) -> int:
        found = [number for number, (start, end) in enumerate(spans) if start <= position < end]
        return found[0] if found else -1

    first, pin = holding(closures[0].start()), holding(calls[0].start())
    require(0 <= first < pin, "the role pin's call is not a later statement of the block that holds the closure check "
            "(%s)" % rule)
    between = [code[start:end].strip() for start, end in spans[first + 1:pin]]
    require(all(LET_STATEMENT.match(text) for text in between), "a statement other than `let` stands between the "
            "closure check and the role pin's call (%s)" % rule)
    after = [code[start:end].strip() for start, end in spans[pin + 1:pin + 3]]
    require(len(after) == 2 and LET_DROPPED.match(after[0]) and DROP_PRODUCED.fullmatch(after[1]),
            "the role pin's call is not followed by `let dropped = ...` and then `drop(produced);` (%s)" % rule)
    return len(between)


def literal_bracket_end(code: str, opening: int, rule: str) -> int:
    """The index after the bracket that closes the one at `opening`, in a source read with literals kept (a string
    literal's brackets do not count)."""
    depth, index, quoted = 0, opening, False
    while index < len(code):
        char = code[index]
        if quoted:
            if char == "\\":
                index += 1
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    raise GateError("%s: a bracket without its closing one (%s)" % (OBSERVER_RBAC, rule))


def constant_body(code: str, header: str, rule: str) -> tuple[str, int]:
    """The text inside the `[ ]` of the one `pub const` item whose header (up to its `= [`) `header` matches, and the
    length its type declares; the item ends with `];`."""
    found = list(re.finditer(r"(?m)^[ \t]*pub\s+const\s+" + header + r"\s*=\s*\[", code))
    require(len(found) == 1, "%s: not exactly one plain `pub const` item %s (%s)"
            % (OBSERVER_RBAC, header.split("\\")[0], rule))
    opening = found[0].end() - 1
    end = literal_bracket_end(code, opening, rule)
    require(re.match(r"\s*;", code[end:]), "%s: a constant array not ended by `];` (%s)" % (OBSERVER_RBAC, rule))
    return code[opening + 1:end - 1], int(found[0].group("length"))


def rust_texts(items: str, rule: str) -> list[str]:
    """The plain string literals of a comma-separated list, which holds nothing else."""
    require(ONLY_SEPARATORS.fullmatch(re.sub(RUST_TEXT, "", items)), "%s: a list of the role pin's constants holds more "
            "than plain string literals (%s)" % (OBSERVER_RBAC, rule))
    return re.findall(RUST_TEXT, items)


def check_observer_role_constants(base: Path) -> int:
    """HE-004-I01a DESIGN-I01A section 10 (owner decision Q-I01A-4 (a); review r2 I2-12): the role pin's rule data,
    compiled into observer_rbac.rs as R10 constants, is the contract's. Read with comments removed and literals kept:
    RBAC_API_VERSION, OBSERVER_USER, ROLE_NAME and BINDING_NAME are each one plain `pub const NAME: &str = "..";`;
    ROLE_REF and SUBJECT one `[(&str, &str); N]` array of plain text pairs; OBSERVER_RULES one `[ContractRule; N]` array
    of ContractRule literals, each with the five list fields once as plain `&[..]` lists of string literals. Against
    contracts/i06-v4/vectors.json's objectsPositive (registered bytes): the first ClusterRole's rules are exactly the
    eight, in order, each list as the model reads it (absent or null is empty, no other member); the role's and the
    binding's names and apiVersion are the four texts' (the observer user is the subject's name); the binding's roleRef
    is ROLE_REF and its subjects exactly [SUBJECT]. The number of constants checked."""
    rule = "the role pin's constants, DESIGN-I01A section 10"
    require((base / OBSERVER_RBAC).is_file(), "%s is missing (%s)" % (OBSERVER_RBAC, rule))
    require((base / I06_V4_VECTORS).is_file(), "%s is missing (%s)" % (I06_V4_VECTORS, rule))
    try:
        code = PATH_SPACE.sub("::", rust_code((base / OBSERVER_RBAC).read_text(encoding="utf-8"), literals=True))
    except GateError as error:
        raise GateError("%s: %s (%s)" % (OBSERVER_RBAC, error, rule)) from None
    texts = {}
    for name in ROLE_PIN_TEXTS:
        found = re.findall(r"(?m)^[ \t]*pub\s+const\s+%s\s*:\s*&\s*str\s*=\s*%s\s*;" % (name, RUST_TEXT), code)
        require(len(found) == 1, "%s: not one plain `pub const %s: &str` (%s)" % (OBSERVER_RBAC, name, rule))
        texts[name] = found[0]
    pairs = {}
    for name in ROLE_PIN_PAIRS:
        body, length = constant_body(code, r"%s\s*:\s*\[\s*\(\s*&\s*str\s*,\s*&\s*str\s*\)\s*;\s*(?P<length>\d+)\s*\]"
                                     % name, rule)
        found = ROLE_PIN_PAIR.findall(body)
        require(ONLY_SEPARATORS.fullmatch(ROLE_PIN_PAIR.sub("", body)) and len(found) == length
                and len({key for key, _ in found}) == length,
                "%s: %s is not %s distinct plain text pairs (%s)" % (OBSERVER_RBAC, name, length, rule))
        pairs[name] = dict(found)
    body, length = constant_body(code, r"OBSERVER_RULES\s*:\s*\[\s*ContractRule\s*;\s*(?P<length>\d+)\s*\]", rule)
    require(ONLY_SEPARATORS.fullmatch(CONTRACT_RULE.sub("", body)), "%s: OBSERVER_RULES holds more than ContractRule "
            "literals (%s)" % (OBSERVER_RBAC, rule))
    rules = []
    for entry in CONTRACT_RULE.finditer(body):
        fields = CONTRACT_RULE_FIELD.findall(entry.group(1))
        require(ONLY_SEPARATORS.fullmatch(CONTRACT_RULE_FIELD.sub("", entry.group(1)))
                and sorted(field for field, _ in fields) == sorted(field for field, _ in RULE_FIELDS),
                "%s: a ContractRule of OBSERVER_RULES does not set its five lists once each (%s)" % (OBSERVER_RBAC, rule))
        lists = {field: rust_texts(items, rule) for field, items in fields}
        rules.append({key: lists[field] for field, key in RULE_FIELDS})
    require(len(rules) == length, "%s: OBSERVER_RULES declares %d rules and holds %d (%s)"
            % (OBSERVER_RBAC, length, len(rules), rule))
    try:
        positive = json.loads((base / I06_V4_VECTORS).read_text(encoding="utf-8"))["objectsPositive"]
        role, binding = positive["clusterRoles"][0], positive["clusterRoleBindings"][0]
        wanted_rules = role["rules"]
    except (ValueError, KeyError, IndexError, TypeError):
        raise GateError("%s has no readable objectsPositive (%s)" % (I06_V4_VECTORS, rule)) from None
    require(type(wanted_rules) is list and len(wanted_rules) == 8 == len(rules),
            "the contract role holds %s rules and OBSERVER_RULES %d, not eight each (%s)"
            % (len(wanted_rules) if type(wanted_rules) is list else "no", len(rules), rule))
    for number, (wanted, held) in enumerate(zip(wanted_rules, rules), 1):
        read = (type(wanted) is dict and set(wanted) <= set(held)
                and {key: [] if wanted.get(key) is None else wanted[key] for key in held} == held)
        require(read, "OBSERVER_RULES' rule %d is not the contract role's (%s)" % (number, rule))
    role_meta, binding_meta = role.get("metadata"), binding.get("metadata")
    require(type(role_meta) is dict and role_meta.get("name") == texts["ROLE_NAME"]
            and type(binding_meta) is dict and binding_meta.get("name") == texts["BINDING_NAME"],
            "ROLE_NAME or BINDING_NAME is not the contract objects' name (%s)" % rule)
    require(role.get("apiVersion") == binding.get("apiVersion") == texts["RBAC_API_VERSION"],
            "RBAC_API_VERSION is not the contract objects' apiVersion (%s)" % rule)
    require(binding.get("roleRef") == pairs["ROLE_REF"] and pairs["ROLE_REF"].get("name") == texts["ROLE_NAME"],
            "ROLE_REF is not the contract binding's roleRef (%s)" % rule)
    require(binding.get("subjects") == [pairs["SUBJECT"]] and pairs["SUBJECT"].get("kind") == "User"
            and pairs["SUBJECT"].get("name") == texts["OBSERVER_USER"],
            "SUBJECT and OBSERVER_USER are not the contract binding's one subject (%s)" % rule)
    return len(rules) + len(texts) + len(pairs)


# --- HE-004D2: the D2 logic modules' isolation and host-path literal, and their absence from the binary (DESIGN-D2 12) ---

def module_isolation(base: Path, names: tuple[str, ...], built: tuple[str, ...], label: str, rule: str,
                     places: dict[str, tuple[re.Pattern, ...]] | None = None) -> int:
    """G-D2-5's construction over a list of crates/observer modules (HE-004D2's D2 modules; HE-004-I01B1's three digest
    port modules, G-I01B-1's I01B1 form). Over crates/observer's non-test sources, read without comments, literal
    contents emptied and the whitespace around `::` removed: the module files present are exactly `built` (so each takes
    the logic rule); (a) the module names occur outside the modules' files only in lib.rs, each built one exactly as its
    line-anchored `pub mod <name>;` and nothing else there; (b) the type set is derived from the modules' files, every
    name they define as a struct, enum, union, trait or type item at any depth outside strict test blocks, each defined
    once among them, and none of those names occurs in another crates/observer source (whatever it is there, a
    definition included); (c) in the modules' files every impl header is exactly `impl <a name of that set> {` (no
    `for`, no generic parameter) and every `pub use` names only the modules' paths. `label` names the modules in the
    refusals. HE-004-I01B5 (G-I01B-1's I01B5 form; DESIGN-I01B5 rev 5 section 6.1; B3-5): with `places`, each listed
    occurrence in its file (a pattern of the full `crate::<module>::…` spelling) is present, and its first match is set
    aside before (a) and (b) read the file, so it is allowed exactly once and any second one, a use declaration or
    another spelling refuses. The number of type names."""
    sources = observer_sources(base, (OBSERVER_CRATE,))
    module_files = {"crates/observer/src/%s.rs" % name: name for name in names}
    present = sorted(name for rel, name in module_files.items() if (base / rel).is_file())
    require(present == sorted(built), "the %s modules present (%s) are not exactly those that take the logic rule "
            "(%s) (%s)" % (label, ", ".join(present) or "none", ", ".join(built), rule))
    codes = {}
    for rel, raw in sources:
        try:
            codes[rel] = PATH_SPACE.sub("::", rust_code(raw))
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
    defined: dict[str, str] = {}
    for rel in sorted(rel for rel in codes if rel in module_files):
        scanned = codes[rel]
        for start, end in reversed(cfg_test_blocks(scanned)):
            scanned = scanned[:start] + " " + scanned[end:]
        for item in D2_TYPE_ITEM.finditer(scanned):
            name = item.group(1)
            require(name not in defined, "%s defines %s, which %s defines too (%s)" % (rel, name, defined.get(name), rule))
            defined[name] = rel
    module_words = re.compile(r"\b(?:%s)\b" % "|".join(names))
    type_words = re.compile(r"\b(?:%s)\b" % "|".join(re.escape(name) for name in sorted(defined))) if defined else None
    for rel, place in sorted(((rel, place) for rel, listed in (places or {}).items() for place in listed),
                             key=lambda item: (item[0], item[1].pattern)):
        require(rel in codes and place.search(codes[rel]), "%s does not name the %s module at its listed place `%s` (%s)"
                % (rel, label, place.pattern, rule))
    for rel, code in codes.items():
        if rel in module_files:
            continue
        for place in (places or {}).get(rel, ()):
            found = place.search(code)
            code = code[:found.start()] + " " * (found.end() - found.start()) + code[found.end():]
        rest = code
        if rel == OBSERVER_LIB:
            for name in built:
                declaration = re.compile(r"(?m)^[ \t]*pub\s+mod\s+%s\s*;" % name)
                require(len(declaration.findall(rest)) == 1, "%s does not declare `pub mod %s;` exactly once, on its own line (%s)"
                        % (rel, name, rule))
                rest = declaration.sub(" ", rest)
        found = module_words.search(rest)
        require(not found, "%s names the %s module %s other than in lib.rs's one `pub mod` line%s (%s)"
                % (rel, label, found.group(0) if found else "", " and its listed places" if places else "", rule))
        hit = type_words.search(code) if type_words else None
        require(not hit, "%s names %s, a type the %s module %s defines (%s)"
                % (rel, hit.group(0) if hit else "", label, defined.get(hit.group(0)) if hit else "", rule))
    for rel in sorted(rel for rel in codes if rel in module_files):
        code = codes[rel]
        for _, header in impl_headers(rel, code):
            form = re.fullmatch(r"impl ([A-Za-z_]\w*)", header)
            require(form and form.group(1) in defined, "%s has the impl header `%s`; every impl in a %s module is exactly "
                    "`impl <a type it defines> {` (%s)" % (rel, header, label, rule))
        for declaration in PUB_USE_DECLARATION.finditer(code):
            for path, _ in use_paths(declaration.group(1)):
                require(len(path) > 1 and path[0] in ("crate", "self") and path[1] in names,
                        "%s re-exports %s, not a %s item (%s)" % (rel, "::".join(path), label, rule))
    return len(defined)


def check_observer_d2_isolation(base: Path) -> int:
    """HE-004D2 DESIGN-D2 sections 9 and 12 (G-D2-5; owner decision Q-HE4D2-5 (a); D2-4): the source-level construction
    that keeps the D2 logic modules unreachable from serve (module_isolation over D2_LOGIC_NAMES, the built ones
    D2_LOGIC_BUILT). With the existing pre-main, macro and included-code rules (forced exports, assembled names), no other
    source can reach a D2 item. The number of D2 type names."""
    return module_isolation(base, D2_LOGIC_NAMES, D2_LOGIC_BUILT, "D2", "D2 isolation, G-D2-5")


def i01b_direction(base: Path, rule: str) -> int:
    """G-I01B-1 (e), the direction clause (DESIGN-I01B3 rev 4 section 6; I3D-4, I3E-4), its own function with its own
    message, holding every per-module half beside module_isolation's union (a)-(d). The four modules' files are read as
    module_isolation reads them (comments removed, literal contents emptied, the whitespace around `::` removed; strict
    test blocks set aside for the type sets): the three I01B1 files name neither i01_answer nor any name of i01_answer's
    own type set (its struct, enum, union, trait and type items, D2_TYPE_ITEM); and each of the four files' impl headers
    is `impl <a type that file defines> {`. The number of i01_answer's type names."""
    codes, own = {}, {}
    for name in I01B3_MODULES:
        rel = "crates/observer/src/%s.rs" % name
        require((base / rel).is_file(), "%s is missing (%s (e))" % (rel, rule))
        try:
            codes[rel] = PATH_SPACE.sub("::", rust_code((base / rel).read_text(encoding="utf-8")))
        except GateError as error:
            raise GateError("%s: %s (%s (e))" % (rel, error, rule)) from None
        scanned = codes[rel]
        for start, end in reversed(cfg_test_blocks(scanned)):
            scanned = scanned[:start] + " " + scanned[end:]
        own[rel] = {item.group(1) for item in D2_TYPE_ITEM.finditer(scanned)}
    answer_names = sorted(own[I01_ANSWER])
    words = re.compile(r"\b(?:%s)\b" % "|".join([I01_ANSWER_NAME] + [re.escape(name) for name in answer_names]))
    for name in I01B1_MODULES:
        rel = "crates/observer/src/%s.rs" % name
        found = words.search(codes[rel])
        require(not found, "%s names %s, i01_answer or a type it defines; no I01B1 module names them (%s (e))"
                % (rel, found.group(0) if found else "", rule))
    for rel, code in sorted(codes.items()):
        for _, header in impl_headers(rel, code):
            form = re.fullmatch(r"impl ([A-Za-z_]\w*)", header)
            require(form is not None and form.group(1) in own[rel], "%s has the impl header `%s`; each of the four "
                    "modules' impls is `impl <a type its own file defines> {` (%s (e))" % (rel, header, rule))
    return len(answer_names)


# HE-004-I01B5 G-I01B-1's I01B5 form (DESIGN-I01B5 rev 5 section 6.1; B3-5; I5E-5): the only places outside its file
# that name i01_answer, each written `crate::i01_answer::…` (no use declaration), each once: observe.rs's derive call,
# client.rs's Derived type path, and i01_service.rs's CaptureFacts literal, answer call and self_check call. Derived
# and CaptureFacts, of its type set, are named only there.
I01B5_ANSWER_PLACES = {
    OBSERVER_OBSERVE: (re.compile(r"(?<![\w:])crate::i01_answer::derive\s*\("),),
    OBSERVER_CLIENT: (re.compile(r"(?<![\w:])crate::i01_answer::Derived\b"),),
    OBSERVER_SERVICE: (re.compile(r"(?<![\w:])crate::i01_answer::CaptureFacts\s*\{"),
                       re.compile(r"(?<![\w:])crate::i01_answer::answer\s*\("),
                       re.compile(r"(?<![\w:])crate::i01_answer::self_check\s*\(")),
}


def check_i01b_isolation(base: Path) -> int:
    """HE-004-I01B3 G-I01B-1, its I01B3 form (DESIGN-I01B3 rev 4 section 6; Q-8; I3D-4, I3E-4), replacing the I01B1 form
    (HE-004-I01B1, DESIGN-I01B1 rev 2 section 4, I1D-5): (a)-(d) are module_isolation's union construction, unchanged
    (G-D2-5's), over the four modules i01_digest, i01_admission_render, i01_gate and i01_answer: (a) their names occur
    outside their files only in lib.rs's line-anchored `pub mod <name>;`; (b) the union type set they define is named in
    no other observer source; (c) every impl header in them is `impl <a name of the union set> {`; (d) every `pub use`
    in them names only the four modules' paths. Then (e), the direction clause (i01b_direction). HE-004-I01B5, its
    I01B5 form (DESIGN-I01B5 rev 5 section 6.1; B3-5; Q-8 (a)): i01_answer becomes reachable at exactly
    I01B5_ANSWER_PLACES, each present and allowed once (module_isolation's `places`), every other occurrence still
    refused at (a) or (b); the I01B1 modules stay as I01B3 left them, and (e) stays. The symbol check retires. The
    number of type names."""
    rule = "I01B5 isolation, G-I01B-1"
    names = module_isolation(base, I01B3_MODULES, I01B3_MODULES, "I01B3", rule, I01B5_ANSWER_PLACES)
    i01b_direction(base, rule)
    return names


def check_observer_interpreter_tree(base: Path) -> int:
    """HE-004D2 DESIGN-D2 sections 5.4 and 9 (G-D2-6): in crates/observer's non-test sources, raw text, `/opt/planeon/`
    occurs only in record_check.rs, exactly once, as the line-anchored `const INTERPRETER_TREE: &str =
    "/opt/planeon/python/";` (G-D1-5's anchoring: a `pub` form, a raw string, a second one or a comment is not removed and
    refuses). The number of excepted expressions."""
    rule = "host-path literal, G-D2-6"
    count = 0
    for rel, raw in observer_sources(base, (OBSERVER_CRATE,)):
        rest = raw
        if rel == OBSERVER_RECORD_CHECK:
            found = len(INTERPRETER_TREE[1].findall(raw))
            require(found == 1, "%s holds `%s` %d times, not exactly once (%s)" % (rel, INTERPRETER_TREE[0], found, rule))
            rest = INTERPRETER_TREE[1].sub(" ", raw, count=1)
            count += 1
        require("/opt/planeon/" not in rest, "%s holds /opt/planeon/ other than as record_check.rs's one `%s` (%s)"
                % (rel, INTERPRETER_TREE[0], rule))
    require(count == 1 or "record_check" not in D2_LOGIC_BUILT, "%s is missing (%s)" % (OBSERVER_RECORD_CHECK, rule))
    return count


def check_d2_absent(names: set[str]) -> int:
    """HE-004D2 DESIGN-D2 sections 9 and 12 (G-D2-7; D2-4): no symbol of planeon-observer's .symtab has an item path
    (legacy or v0, `item_path`) or a first-crate-root path (`symbol_path`, which also reads trait impls and closures)
    beginning `planeon_observer::<a D2 module>`. A symbol that only mentions a D2 name (another module, a generic argument)
    passes. Build-time corroboration of G-D2-5, not its proof: an inlined function leaves no symbol. It holds until a
    reviewed packet wires the composition (W02-PROD). The number of symbols read."""
    for name in names:
        for path in (item_path(name), symbol_path(name)[0]):
            if path[:1] == ("planeon_observer",) and path[1:2] and path[1] in D2_LOGIC_NAMES:
                raise GateError("planeon-observer's symbol table holds %s, a symbol of the D2 module %s (G-D2-7)" % (name, path[1]))
    return len(names)


def check_he005b_absent(names: set[str]) -> int:
    """HE-005B G-HE5B-6 (MON-HE005B-PLAN; check_d2_absent's form, G-D2-7, run in check_broker_binary's per-binary path,
    whose own rules are unchanged): no symbol of planeon-broker's .symtab has an item path (legacy or v0, `item_path`) or
    a first-crate-root path (`symbol_path`, which also reads trait impls and closures) beginning `planeon_broker::<one of
    HE005B_MODULES>`. A symbol that only mentions a module's name (another crate, a generic argument) passes.
    Build-time corroboration of G-HE5B-1, not its proof: an inlined function leaves no symbol. The number of symbols
    read."""
    for name in names:
        for path in (item_path(name), symbol_path(name)[0]):
            if path[:1] == ("planeon_broker",) and path[1:2] and path[1] in HE005B_MODULES:
                raise GateError("planeon-broker's symbol table holds %s, a symbol of the HE-005B module %s (G-HE5B-6)"
                                % (name, path[1]))
    return len(names)


# HE-004-I01B1's check_i01b1_absent, G-I01B-1's symbol-table corroboration (extended to i01_answer in HE-004-I01B3),
# retired in HE-004-I01B5 with its gate line (Q-I01B3-8 (a); DESIGN-I01B5 rev 5 section 6.1): I01B5 makes the modules
# reachable, so their symbols are linked. G-D2-7 (check_d2_absent) stays.


# HE-004D2 DESIGN-D2 sections 8.1 and 12 (G-D2-8; owner decision Q-HE4D2-6 (a); D2-1; design review round 2, R2-1): the
# acceptance tokens, each with its file and its one minting function, as their units add them (EvidenceAccepted in A3,
# QualificationAccepted in B2, Composed in B3); the three token files; a token field's closed type list.
D2_TOKENS = {"EvidenceAccepted": ("crates/observer/src/i06_evidence.rs", "check_evidence"),
             "QualificationAccepted": ("crates/observer/src/qualification.rs", "check_qualification"),
             "Composed": ("crates/observer/src/composition.rs", "compose_fixture")}
D2_TOKENS_BUILT = ("EvidenceAccepted", "QualificationAccepted", "Composed")
# G-D2-8: the production entry, whose body names none of these (it answers Unavailable until W02-PROD wires it).
PRODUCTION_ENTRY = ("crates/observer/src/composition.rs", "compose_production")
PRODUCTION_REFUSED_NAMES = ("compose_fixture", "Composed", "check_qualification", "check_evidence")
D2_TOKEN_FILES = tuple("crates/observer/src/%s.rs" % name for name in ("qualification", "i06_evidence", "composition"))
TOKEN_FIELD_TYPES = ("String", "bool", "u64", "i64", "&'staticstr")
TOKEN_DERIVE_REFUSED = re.compile(r"\b(?:Clone|Copy|Default|Hash|Deserialize|Serialize)\b")
SELF_LITERAL = re.compile(r"\bSelf\s*[({]")
GETTER = re.compile(r"(?:\bpub\s*(?:\([^)]*\)\s*)?)?\bfn\s+[A-Za-z_]\w*\s*\(\s*&\s*self\s*\)\s*->\s*([^{;]+)\{")


def token_attributes(code: str, start: int) -> list[str]:
    """The outer attributes directly before the item at `start` (a `pub` visibility skipped), innermost last."""
    found, cursor = [], start
    while True:
        before = code[:cursor].rstrip()
        before = re.sub(r"\bpub\s*(?:\([^)]*\))?\s*$", "", before).rstrip() if not found else before
        if not before.endswith("]"):
            return found
        depth, index = 0, len(before) - 1
        while index >= 0:
            depth += {"]": 1, "[": -1}.get(before[index], 0)
            if depth == 0:
                break
            index -= 1
        opening = re.search(r"#\s*$", before[:index])
        require(index >= 0 and opening, "an attribute the token rule cannot read")
        found.append(before[opening.start():])
        cursor = opening.start()


def check_observer_child_modules(base: Path) -> int:
    """HE-004D2 PR review round 1, R1-6 (beside G-D2-5, G-D2-4 and G-D2-8): a child module of a logic module in its own
    file (`mod bridge;` in i06_evidence.rs, loading src/i06_evidence/bridge.rs) reaches its parent's private items and
    fields through `super::` without naming the module or its types, and the rules that read the logic files by path would
    not see it. So the observer crate's src/ holds no directory, and no logic module (B1's, D1's and D2's), read without
    comments and outside strict test blocks, declares a module, out-of-line or inline. The number of logic modules."""
    rule = "observer child modules, R1-6"
    source = base / OBSERVER_CRATE / "src"
    directories = sorted(path.relative_to(base).as_posix() for path in source.rglob("*") if path.is_dir())
    require(not directories, "%s is a directory under %s/src; a child module's file there could reach a module's private "
            "items (%s)" % (directories[0] if directories else "", OBSERVER_CRATE, rule))
    for rel, _ in LOGIC_MODULES:
        require((base / rel).is_file(), "%s is missing (%s)" % (rel, rule))
        try:
            code = rust_code((base / rel).read_text(encoding="utf-8"))
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None
        for start, end in reversed(cfg_test_blocks(code)):
            code = code[:start] + " " * (end - start) + code[end:]
        found = re.search(r"\bmod\s+(?:r#)?[A-Za-z_]\w*\s*[;{]", code)
        require(not found, "%s declares a module (`%s`) outside a strict test block (%s)"
                % (rel, re.sub(r"\s+", " ", found.group(0)) if found else "", rule))
    return len(LOGIC_MODULES)


def check_observer_tokens(base: Path) -> int:
    """HE-004D2 DESIGN-D2 sections 8.1 and 12 (G-D2-8, D2-1, R2-1). Each built token, read without comments and with
    literal contents emptied: one struct, whose fields are private and each of a type in TOKEN_FIELD_TYPES (no Cell,
    RefCell, atomic, Mutex, RwLock, OnceCell or other type that a `&self` method could change), and none of whose
    attributes derives (also inside cfg_attr) Clone, Copy, Default, Hash, Deserialize or Serialize; one inherent impl
    `impl <Token> {` holding only getters `fn <name>(&self) -> <type>` whose type names neither the token nor Self; in its
    file the token's name only in the struct, that impl header, the minting function's signature and its one literal
    `<Token> {` inside that function's body; the literal form nowhere else; outside the impl and strict test blocks,
    every `.<field>` of a token field name is a getter call `.<field>(`, so no assignment, compound assignment,
    parenthesised place, borrow, method call or rebinding reaches a field (HE-004D2 PR review round 1, R1-1); and each
    getter's body is exactly `self.<name>` or `&self.<name>`, its own field. In the token files present, no `Self {` or
    `Self(` outside strict test blocks (a child module's file is check_observer_child_modules', R1-6). Once Composed is built, `fn compose_production`'s body names none of
    PRODUCTION_REFUSED_NAMES. The number of tokens checked."""
    rule = "acceptance token, G-D2-8"
    codes = {}
    for rel, raw in observer_sources(base, (OBSERVER_CRATE,)):
        try:
            codes[rel] = PATH_SPACE.sub("::", rust_code(raw))
        except GateError as error:
            raise GateError("%s: %s (%s)" % (rel, error, rule)) from None

    def outside_tests(code: str) -> str:
        for start, end in reversed(cfg_test_blocks(code)):
            code = code[:start] + " " * (end - start) + code[end:]
        return code

    for rel in D2_TOKEN_FILES:
        if rel in codes:
            found = SELF_LITERAL.search(outside_tests(codes[rel]))
            require(not found, "%s writes `%s`; a token file names every struct or variant literal's type (%s)"
                    % (rel, re.sub(r"\s+", "", found.group(0)) if found else "", rule))
    for token in D2_TOKENS_BUILT:
        rel, minting = D2_TOKENS[token]
        require(rel in codes, "%s is missing (%s)" % (rel, rule))
        code = codes[rel]
        scanned = outside_tests(code)
        name = re.compile(r"\b%s\b" % token)
        literal = re.compile(r"\b%s\s*\{" % token)
        structs = list(re.finditer(r"\bstruct\s+%s\b" % token, code))
        require(len(structs) == 1, "%s does not define struct %s exactly once (%s)" % (rel, token, rule))
        fields = struct_fields(code, structs[0].end())
        names = []
        for field in fields:
            form = re.fullmatch(r"\s*([a-z_]\w*)\s*:\s*(.+?)\s*", field, re.S)
            require(form, "%s's %s has a field the token rule cannot read: %r (%s)" % (rel, token, field.strip(), rule))
            require(re.sub(r"\s+", "", form.group(2)) in TOKEN_FIELD_TYPES, "%s's %s field %s is of type %s, outside %s (%s)"
                    % (rel, token, form.group(1), form.group(2), ", ".join(TOKEN_FIELD_TYPES), rule))
            names.append(form.group(1))
        require(names, "%s's %s has no named field (%s)" % (rel, token, rule))
        for attribute in token_attributes(code, re.search(r"(?:\bpub\s*(?:\([^)]*\)\s*)?)?\bstruct\s+%s\b" % token,
                                                           code).start()):
            if re.search(r"\bderive\b", attribute):
                refused = TOKEN_DERIVE_REFUSED.search(attribute)
                require(not refused, "%s derives %s on %s (%s)" % (rel, refused.group(0) if refused else "", token, rule))
        impls = list(re.finditer(r"\bimpl\s+%s\s*\{" % token, code))
        require(len(impls) == 1, "%s does not hold exactly one `impl %s {` (%s)" % (rel, token, rule))
        body = code[impls[0].end():block_end(code, impls[0].end() - 1) - 1]
        functions = len(re.findall(r"\bfn\b", body))
        getters = list(GETTER.finditer(body))
        require(functions == len(getters), "%s's impl %s holds a method other than a `fn <name>(&self) -> <type>` getter (%s)"
                % (rel, token, rule))
        for getter in getters:
            require(not re.search(r"\b(?:%s|Self)\b" % token, getter.group(1)), "%s's impl %s has a getter returning %s (%s)"
                    % (rel, token, getter.group(1).strip(), rule))
            # R1-1: a getter answers its own field, so no getter reads other than the minted value.
            getter_name = re.search(r"\bfn\s+([A-Za-z_]\w*)", getter.group(0)).group(1)
            getter_body = re.sub(r"\s+", "", body[getter.end():block_end(body, getter.end() - 1) - 1])
            require(getter_name in names and getter_body in ("self.%s" % getter_name, "&self.%s" % getter_name),
                    "%s's impl %s has a getter %s whose body is not `self.%s` or `&self.%s` of its own field (%s)"
                    % (rel, token, getter_name, getter_name, getter_name, rule))
        require(not re.search(r"(?<!')\b(?:const|type|static)\b", re.sub(r"\{[^{}]*\}", "", body)),
                "%s's impl %s holds an item other than its getters (%s)" % (rel, token, rule))
        definition = re.compile(r"\bfn\s+%s\s*\(" % minting)
        opening, end = body_of(code, definition, "%s's fn %s (%s)" % (rel, minting, rule))
        signature = code[definition.search(code).start():opening]
        inside = [found for found in literal.finditer(code) if opening < found.start() < end]
        outside = [found for found in literal.finditer(code) if not (opening < found.start() < end)
                   and found.start() not in (structs[0].end() - len(token), impls[0].start() + code[impls[0].start():].find(token))]
        require(len(inside) == 1 and not outside, "%s writes the %s literal other than once, in fn %s (%s)"
                % (rel, token, minting, rule))
        require(len(name.findall(signature)) == 1 and len(name.findall(code)) == 4,
                "%s names %s other than in its struct, its impl header, fn %s's signature and its one literal (%s)"
                % (rel, token, minting, rule))
        for other, other_code in codes.items():
            if other != rel:
                require(not literal.search(other_code), "%s writes the %s literal; only %s's fn %s does (%s)"
                        % (other, token, rel, minting, rule))
        # R1-1: outside the impl (whose getters read `self.<field>`), a token field name follows a dot only as a getter
        # call, so no assignment, compound assignment, parenthesised place, `&mut`, method call or rebinding reaches it.
        impl_end = block_end(code, impls[0].end() - 1)
        for field in names:
            for use in re.finditer(r"\.\s*(?:r#)?%s\b(?!\s*\()" % field, scanned):
                require(impls[0].start() <= use.start() < impl_end,
                        "%s uses the %s field %s other than through its getter (%s)" % (rel, token, field, rule))
    if "Composed" in D2_TOKENS_BUILT:
        rel, entry = PRODUCTION_ENTRY
        code = codes.get(rel, "")
        opening, end = body_of(code, re.compile(r"\bfn\s+%s\s*\(" % entry), "%s's fn %s (%s)" % (rel, entry, rule))
        found = re.search(r"\b(?:%s)\b" % "|".join(PRODUCTION_REFUSED_NAMES), code[opening:end])
        require(not found, "%s's fn %s names %s; the production entry answers Unavailable until W02-PROD (%s)"
                % (rel, entry, found.group(0) if found else "", rule))
    return len(D2_TOKENS_BUILT)


def check_observer_wiring(base: Path) -> int:
    """HE-003A3 DESIGN section 5 (D1-3, D2-2): the binary's main.rs (read without comments) holds serve's two pinned
    statements, ROOTS_STATEMENT and OBSERVER_STATEMENT, each exactly once and in WIRING_ORDER (after LinuxOs::with_net
    the roots, before FileStores::open_bound; after it the observer, before Substrate::new, which takes that gate);
    with_observer, KernelRoots, LinuxKernelReads and KernelObserver occur nowhere else but in its imports; and exactly
    two `let gate` bindings, the second the observer's. So a production gate always carries the Linux observer. The
    number of statements."""
    try:
        code = rust_code((base / GATE_MAIN).read_text(encoding="utf-8"))
    except GateError as error:
        raise GateError("%s: %s (observer wiring)" % (GATE_MAIN, error)) from None
    positions = []
    for pattern in WIRING_ORDER:
        found = list(pattern.finditer(code))
        require(len(found) == 1, "%s does not hold exactly one %s (observer wiring)" % (GATE_MAIN, pattern.pattern[:48]))
        positions.append(found[0].start())
    require(positions == sorted(positions), "%s holds serve's statements out of order (observer wiring)" % GATE_MAIN)
    uses = re.sub(r"\buse\b[^;]*;", " ", code)
    for word, count in (("with_observer", 1), ("KernelRoots", 1), ("LinuxKernelReads", 1), ("KernelObserver", 1)):
        require(len(re.findall(r"\b%s\b" % word, uses)) == count,
                "%s names %s outside its imports and pinned statement (observer wiring)" % (GATE_MAIN, word))
    bindings = [match.start() for match in re.finditer(r"\blet\s+gate\b", code)]
    require(len(bindings) == 2 and bindings[1] == positions[3],
            "%s rebinds gate other than as the PolicyGate and its observer (observer wiring)" % GATE_MAIN)
    # HE-003A3 PR review round 1, R1-2 (carried to HE-004B1): no other binding form of gate anywhere (a let pattern
    # holding gate is exactly `gate`: no `let (gate, ..)`, `let mut gate`, `let Some(gate)`), no assignment to it, and
    # after the observer's attach gate occurs only as `gate.apiserver_address()` and in `Substrate::new(gate, ..)`, so no
    # later shadowing, rebinding or moving call can hand the substrate another gate.
    for word in LET_WORD.finditer(code):
        pattern = let_pattern(code, word.end())
        require(not re.search(r"\bgate\b", pattern) or pattern.strip() == "gate",
                "%s binds gate in the pattern `let %s` (observer wiring, R1-2)" % (GATE_MAIN, " ".join(pattern.split())))
    for assignment in GATE_ASSIGNMENT.finditer(code):
        require(re.search(r"\blet\s+$", code[:assignment.start()]),
                "%s assigns to gate (observer wiring, R1-2)" % GATE_MAIN)
    after = OBSERVER_STATEMENT.search(code).end()
    tail = code[after:]
    allowed = ({match.start() for match in AFTER_ATTACH_USES[0].finditer(tail)}
               | {match.start(1) for match in AFTER_ATTACH_USES[1].finditer(tail)})
    for use in re.finditer(r"\bgate\b", tail):
        require(use.start() in allowed, "%s names gate after the observer's attach other than in gate.apiserver_address() "
                "and Substrate::new(gate, ..) (observer wiring, R1-2)" % GATE_MAIN)
    return 2


def let_pattern(code: str, start: int) -> str:
    """A let statement's pattern: from `start` (after `let`) to the first `=` (not `==`, `=>`, `<=`, `>=` or `!=`), type
    annotation `:` (not `::`) or `;` at bracket depth 0."""
    depth, index = 0, start
    while index < len(code):
        char = code[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif depth == 0 and char == ";":
            break
        elif depth == 0 and char == ":" and not code.startswith("::", index) and code[index - 1] != ":":
            break
        elif depth == 0 and char == "=" and code[index + 1:index + 2] not in ("=", ">") and code[index - 1] not in "=<>!":
            break
        index += 1
    return code[start:index]


def check_macros(base: Path) -> int:
    """R1-3 (Q-HE3D-R1 (a)): no linked source (the binary included), read without comments, defines a macro_rules
    macro, a `macro` item or carries #[macro_export] (none exists today)."""
    sources = linked_sources(base)
    for rel, raw in sources:
        try:
            code = rust_code(raw)
        except GateError as error:
            raise GateError("%s: %s (macro rule)" % (rel, error)) from None
        for pattern, name in MACROS:
            require(not pattern.search(code), "%s defines %s (macro rule)" % (rel, name))
    return len(sources)


def check_pre_main(base: Path) -> int:
    """HE-003D DESIGN section 5 (D1-3): no linked source (the binary included), read without comments, names
    link_section, #[used], init_array, no_mangle or export_name: no code runs before main (none exists today)."""
    sources = linked_sources(base)
    for rel, raw in sources:
        code = rust_code(raw)
        for pattern, name in PRE_MAIN:
            require(not pattern.search(code), "%s names %s (code before main)" % (rel, name))
    return len(sources)


def check_prints(base: Path) -> int:
    """HE-003D DESIGN sections 4 and 5 (D1-10, D2-6): no linked source (the binary included), read without comments,
    names print!, println!, eprint!, eprintln!, dbg!, or stdout or stderr in any case: nothing is printed by design (a
    panic message may still reach fd 2, a residual)."""
    sources = linked_sources(base)
    for rel, raw in sources:
        code = rust_code(raw)
        for pattern, name in PRINTS:
            require(not pattern.search(code), "%s names %s (print rule)" % (rel, name))
    return len(sources)


def check_signer_key(base: Path, rel: str = SIGNER_KEY) -> int:
    """HE-003D DESIGN section 3.1 (Q-HE3D-7 (d)): the compiled-in signer key file is a regular file of exactly 0 (not
    yet set: every document is refused) or 32 bytes. Its size. HE-004C (G6): the gate run reads each of SIGNER_KEYS, the
    gate's and the observer's."""
    path = base / rel
    require(path.is_file() and not path.is_symlink(), "%s is missing (signer key)" % rel)
    size = len(path.read_bytes())
    require(size in (0, 32), "%s holds %d bytes, not 0 or 32 (signer key)" % (rel, size))
    return size


def check_gate_symbols(names: set[str]) -> list[str]:
    """HE-003D DESIGN section 5 (O3, C8): planeon-gate's .symtab has no membarrier or __membarrier (musl's
    membarrier.lo would kill the first thread after the seal), and the musl wrappers of KILLED_WRAPPERS it holds are
    each in WRAPPER_JUSTIFICATIONS (a reviewed list; an unlisted one fails). Owner decision Q-HE3D-B1 (a): it also
    holds gate-tls, rustls and ring symbols (CRATE_SYMBOLS), so the evidence describes the composed gate. The
    wrappers present."""
    for crate, pattern in CRATE_SYMBOLS:
        require(any(pattern.search(name) for name in names),
                "planeon-gate's symbol table holds no %s symbol: the composed gate is not linked (composition check)"
                % crate)
    require(not names & set(MEMBARRIER), "planeon-gate links %s (membarrier check)" % sorted(names & set(MEMBARRIER)))
    present = sorted(names & set(KILLED_WRAPPERS))
    unlisted = [name for name in present if name not in WRAPPER_JUSTIFICATIONS]
    require(not unlisted, "planeon-gate links the musl wrappers %s of calls the EFFECT_GATE filter kills, without a "
            "reviewed justification (symbol inventory)" % unlisted)
    return present


def check_observer_binary(names: set[str], raw: bytes, program: bytes) -> int:
    """HE-004A DESIGN-A section 6 (D1-1; D1-10, D2-5): planeon-observer's .symtab (`names`) has no membarrier or
    __membarrier (musl's membarrier.lo passes no zero third argument, which the OBSERVER row's exact-argument rule kills),
    and the binary (`raw`) holds its architecture's OBSERVER program bytes exactly once (SEC-4 evidence beyond the source
    pin; PR review round 1, R1-3: stage 1 also names the program, so a dropped stage 2 is the seal-order grammar's to
    catch, not this check's). Its wrapper inventory is not checked here: owner decision Q-HE4A-B2 (a)
    dropped it from HE-004A (MODEL_DEFINED, OBSERVER-WRAPPER-INVENTORY). The program's size."""
    require(not names & set(MEMBARRIER), "planeon-observer links %s (membarrier check)" % sorted(names & set(MEMBARRIER)))
    require(program, "an empty OBSERVER program (program-bytes check)")
    count = raw.count(program)
    require(count == 1, "planeon-observer holds its OBSERVER program %d times, not exactly once (program-bytes check)"
            % count)
    return len(program)


def check_broker_binary(names: set[str], raw: bytes, program: bytes) -> int:
    """HE-005A (DESIGN-HE005 revision 5 sections 3.5 and 4, HE-005A; SEC-4 for BROKER): planeon-broker's .symtab (`names`)
    holds no membarrier or __membarrier and none of BROKER_ABSENT_SYMBOLS (DESIGN section 3.5's list, in the MEMBARRIER
    form: an absent symbol, so no musl setxid or process-creation wrapper and no pthread_create is linked), and the binary
    (`raw`) holds its architecture's BROKER program bytes exactly once. The program's size."""
    require(not names & set(MEMBARRIER), "planeon-broker links %s (membarrier check)" % sorted(names & set(MEMBARRIER)))
    present = sorted(names & set(BROKER_ABSENT_SYMBOLS))
    require(not present, "planeon-broker links %s (DESIGN-HE005 section 3.5 symbol check)" % present)
    require(program, "an empty BROKER program (program-bytes check)")
    count = raw.count(program)
    require(count == 1, "planeon-broker holds its BROKER program %d times, not exactly once (program-bytes check)" % count)
    return len(program)


def symbol_path(name: str) -> tuple[tuple[str, ...], str]:
    """A mangled symbol's own path: the identifiers from its first crate root on (as far as they run consecutively)
    and the rest of the name after that crate root. Legacy names (`_ZN`) start at their first identifier; v0 names
    (`_R`) are followed down the first component of their path: `N` and its namespace, `M` and `X` (with an optional
    `s<base62>_` disambiguator), `Y` and `I`, to the crate root `C` (and its disambiguator). Anything else gives no
    path."""
    if name.startswith("_ZN"):
        at = 3
    elif name.startswith("_R"):
        at = 2
        while True:
            tag = name[at:at + 1]
            if tag == "N" and len(name) > at + 1:
                at += 2
            elif tag in ("M", "X"):
                at += 1
                if name[at:at + 1] == "s":
                    end = name.find("_", at)
                    if end < 0:
                        return (), ""
                    at = end + 1
            elif tag in ("Y", "I"):
                at += 1
            elif tag == "C":
                at += 1
                if name[at:at + 1] == "s":
                    end = name.find("_", at)
                    if end < 0:
                        return (), ""
                    at = end + 1
                break
            else:
                return (), ""
    else:
        return (), ""
    rest, parts = name[at:], []
    while True:
        match = SYMBOL_IDENT.match(name, at)
        if not match:
            break
        length = int(match.group(1))
        if length == 0 or match.end() + length > len(name):
            break
        parts.append(name[match.end():match.end() + length])
        at = match.end() + length
    return tuple(parts), rest


def check_observer_symbols(names: set[str]) -> tuple[str, str]:
    """HE-004C DESIGN-C section 15 (G9, D1-6, D2-8): beside check_observer_binary's no-membarrier and program rules,
    planeon-observer's .symtab (`names`), each symbol read by its own path (symbol_path), holds a rustls symbol naming
    ClientConnection or, if LTO inlined them all, the recorded substitute (a rustls::client::hs or rustls::client::tls13
    symbol, OBSERVER_CLIENT_MODULES), and a planeon_observer symbol of its client, http, watch or observe module
    (OBSERVER_MODULES). What was found: the client symbol's kind ("ClientConnection" or "substitute") and the first module
    symbol in name order."""
    paths = {name: symbol_path(name) for name in names}
    client = sorted(name for name, (path, rest) in paths.items()
                    if path[:1] == ("rustls",) and OBSERVER_CLIENT_CONNECTION.search(rest))
    substitute = sorted(name for name, (path, _) in paths.items() if path[:3] in OBSERVER_CLIENT_MODULES)
    require(client or substitute, "planeon-observer's symbol table holds no rustls ClientConnection symbol and no recorded "
            "substitute: the composed client is not linked (observer symbols)")
    modules = sorted(name for name, (path, _) in paths.items()
                     if path[:1] == ("planeon_observer",) and path[1:2] and path[1] in OBSERVER_MODULES)
    require(modules, "planeon-observer's symbol table holds no planeon_observer client, http, watch or observe symbol: the "
            "composed client is not linked (observer symbols)")
    return ("ClientConnection" if client else "substitute", modules[0])


# HE-004D1 DESIGN-D1 section 19 (G-D1-14, D1-7): the two constructors marked #[inline(never)], run once after the seal,
# whose symbols planeon-observer's .symtab must hold (G9's LTO fallback named in advance); recorded in MODEL_DEFINED R134.
CAPTURE_SYMBOLS = (("observer_sys", "kernel", "Roots", "open"),
                   ("planeon_observer", "linux_capture", "LinuxCapture", "new"))
BASE62 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


def v0_path(name: str) -> tuple[str, ...]:
    """The item path of a v0-mangled (`_R`) symbol: crate roots (`C`), nested names (`N`), inherent impls (`M`, read as
    their self type's path) and backrefs (`B`), so `<observer_sys::kernel::Roots>::open` reads as observer_sys, kernel,
    Roots, open. Generic arguments, trait impls and every other form give no path (an empty tuple)."""
    if not name.startswith("_R"):
        return ()
    text = name[2:]

    def number(at: int) -> tuple[int, int]:
        end = text.index("_", at)
        value = 0
        for char in text[at:end]:
            value = value * 62 + BASE62.index(char)
        return (value + 1 if end > at else 0), end + 1

    def identifier(at: int) -> tuple[str, int]:
        if text[at] == "s":
            _, at = number(at + 1)
        match = re.match(r"(0|[1-9][0-9]*)_?", text[at:])
        if text[at] == "u" or not match:
            raise ValueError("an identifier v0_path does not read")
        start = at + match.end()
        length = int(match.group(1))
        if start + length > len(text):
            raise ValueError("a truncated identifier")
        return text[start:start + length], start + length

    def path(at: int, depth: int) -> tuple[list[str], int]:
        if depth > 32:
            raise ValueError("too deep")
        tag = text[at]
        if tag == "C":
            crate, at = identifier(at + 1)
            return [crate], at
        if tag == "N":
            parent, at = path(at + 2, depth + 1)
            ident, at = identifier(at)
            return parent + [ident], at
        if tag == "M":
            at += 1
            if text[at] == "s":
                _, at = number(at + 1)
            _, at = path(at, depth + 1)
            return path(at, depth + 1)
        if tag == "B":
            target, end = number(at + 1)
            if target >= at:
                raise ValueError("a backref that does not point back")
            return path(target, depth + 1)[0], end
        raise ValueError("a path form v0_path does not read")

    try:
        return tuple(path(0, 0)[0])
    except (ValueError, IndexError):
        return ()


def item_path(name: str) -> tuple[str, ...]:
    """A symbol's whole item path: a legacy name's identifiers without the trailing hash, or v0_path's."""
    if name.startswith("_ZN"):
        parts = symbol_path(name)[0]
        return parts[:-1] if parts and re.fullmatch(r"h[0-9a-f]{16}", parts[-1]) else parts
    return v0_path(name)


def check_capture_symbols(names: set[str]) -> list[str]:
    """HE-004D1 DESIGN-D1 section 19 (G-D1-14): planeon-observer's .symtab holds, each by its whole item path, a symbol of
    observer_sys::kernel::Roots::open and one of planeon_observer::linux_capture::LinuxCapture::new (CAPTURE_SYMBOLS);
    another function's symbol, a closure inside them or a name that only mentions them does not count. The symbols
    found, one per path."""
    found = []
    for wanted in CAPTURE_SYMBOLS:
        matches = sorted(name for name in names if item_path(name) == wanted)
        require(matches, "planeon-observer's symbol table holds no %s symbol: the capture roots are not linked as built "
                "(observer symbols, G-D1-14)" % "::".join(wanted))
        found.append(matches[0])
    return found


def lock_closure(packages: list[dict], name: str) -> set:
    """The package names a lock package reaches through its `dependencies`, itself included."""
    by_name = {package["name"]: package for package in packages}
    seen, todo = set(), [name]
    while todo:
        current = todo.pop()
        if current in seen or current not in by_name:
            continue
        seen.add(current)
        todo.extend(dependency.split(" ")[0] for dependency in by_name[current].get("dependencies", []))
    return seen


def vendor_components(vendor_rows: list[dict], closure: set) -> list[dict]:
    """HE-003B DESIGN section 2.7: an SBOM component for each LINKED vendor row in a binary's lock closure."""
    return [{"type": "library", "name": row["name"], "version": row["version"],
             "licenses": [{"expression": row["canonical"]}], "hashes": [{"alg": "SHA-256", "content": row["sha256"]}],
             "properties": [{"name": "planeon:path", "value": "host-enforcement/vendor/%s-%s" % (row["name"], row["version"])},
                            {"name": "planeon:outcome", "value": row["outcome"]}]}
            for row in vendor_rows if row["role"] == "LINKED" and row["name"] in closure]


def sbom(binary: str, target: str, digest: str, rows: list[dict], workspace: set, vendored: list[dict] = ()) -> bytes:
    """workspace: the workspace crates in the binary's dependency closure; vendored: its vendored components."""
    components = [{"type": "library", "name": row["component"], "version": row["version"],
                   "licenses": [{"expression": row["canonical"]}], "hashes": [{"alg": "SHA-256", "content": row["sha256"]}],
                   "properties": [{"name": "planeon:path", "value": row["path"]},
                                  {"name": "planeon:outcome", "value": row["outcome"]}]}
                  for row in rows if row["target"] == target and row["role"] == "LINKED"]
    components += [{"type": "library", "name": name, "version": VERSION, "licenses": [{"expression": "Apache-2.0"}],
                    "properties": [{"name": "planeon:path", "value": "host-enforcement (workspace crate)"}]}
                   for name in sorted(workspace)]
    components += list(vendored)
    components.sort(key=lambda item: canonical(item))
    document = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components,
                "metadata": {"component": {"type": "application", "name": binary, "version": VERSION,
                                           "hashes": [{"alg": "SHA-256", "content": digest}],
                                           "properties": [{"name": "planeon:target", "value": target}]}}}
    # RFC 4122 name-based (version 5) UUID of the document's content: deterministic, with version and variant bits.
    document["serialNumber"] = uuid.uuid5(uuid.NAMESPACE_URL, "urn:planeon:sbom:sha256:" + sha256(canonical(document))).urn
    return canonical(document)


def self_test() -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    stream = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromName("test_gate")
    result = unittest.TextTestRunner(stream=stream, verbosity=1).run(suite)
    for line in stream.getvalue().splitlines():
        if line.strip():
            say("self-test: " + line)
    require(result.wasSuccessful(), "the gate's self-test failed")


def main() -> int:
    try:
        self_test()
        pin = json.loads((HE / "toolchain.json").read_text(encoding="utf-8"))
        sysroot = Path(check_toolchain(pin))
        targets = list(pin["targets"])
        require(sorted(targets) == sorted(MACHINE), "toolchain.json must name both musl targets")
        require(TABLE.name == "closure-%s.json" % pin["rustc"]["release"], "the closure table is not the pinned release's")
        c_toolchain = pin["cToolchain"]
        say("C toolchain: %s and %s, x86_64 flags %r (a failing pin: the Command Line Tools' version and SDK, "
            "xcode-select, the first cc and ar on PATH)" % (c_toolchain["compiler"], c_toolchain["archiver"],
                                                              c_toolchain["cflags"]["x86_64-unknown-linux-musl"]))
        check_cargo_config(pin, ROOT)
        say("cargo config: [net] offline; both targets linked through %s, which execs the pinned rust-lld; crates.io "
            "replaced by the vendored directory source host-enforcement/vendor; [env] is %s, each forced"
            % (pin["linkerWrapper"], ", ".join(sorted(cargo_env(pin)))))
        vendor_rows, vendor_files = check_vendor(HE, VENDOR_TABLE.read_bytes())
        roles = {role: sum(row["role"] == role for row in vendor_rows) for role in ("LINKED", "BUILD_HOST", "LOCK_ONLY")}
        say("vendor: %d crates (%d linked, %d build-host, %d lock-only stubs), %d files match the vendor table %s; "
            "build scripts only in %s among the linked and build-host crates; C-family, assembly and perl files only in "
            "ring and cc's two compiler probes" % (len(vendor_rows), roles["LINKED"], roles["BUILD_HOST"],
                                                   roles["LOCK_ONLY"], vendor_files, VENDOR_TABLE_SHA256,
                                                   ", ".join(sorted(BUILD_SCRIPTS))))
        workspace = check_workspace(HE, vendor_rows)
        say("workspace: %d crates, no build script or proc-macro; the only registry dependencies are %s, each of %s "
            "with the same pinned line (HE-004C); the only [patch] maps the %d LINKED vendored crates to their vendor/ "
            "paths, and Cargo.lock lists them as path packages with their vendor rows' versions and edges; its %d "
            "registry packages are exactly the other vendor rows, with their checksums and dependency lists"
            % (len(workspace), ", ".join(sorted(GATE_TLS_REGISTRY_LINES)),
               " and ".join(crate.split("/")[1] for crate in sorted(REGISTRY_LINES)), len(PATCH_CRATES),
               len(vendor_rows) - len(PATCH_CRATES)))
        say("workspace shape: %d members, each crates/<name> and inheriting edition %s; crates is not a symlink; "
            "effect-gate, gate-tls and planeon-gate link exactly %s; planeon-observer links exactly %s; planeon-broker "
            "links exactly %s (HE-005A; i05-protocol since HE-005B, G-HE5B-3)"
            % (check_workspace_shape(HE, workspace), WORKSPACE_EDITION, ", ".join(LINKED_CRATES),
               ", ".join(OBSERVER_LINKED_CRATES), ", ".join(BROKER_LINKED_CRATES)))
        say("contracts: %d files match the registered harness-onion bytes" % check_contracts(HE))
        rows = load_table(TABLE.read_bytes(), TABLE_SHA256)
        check_tree(rows, sysroot, targets)
        say("closure: %d shipped files match the reviewed table %s" % (len(rows), TABLE_SHA256))
        for target in targets:
            for name in CRT_OBJECTS:
                check_crt_symbols(name, symbol_names((sysroot / "lib/rustlib" / target / "lib/self-contained" / name)
                                                     .read_bytes()))
        say("crt objects: compiler-rt's crtbegin and crtend on both targets")
        say("start-up lint: %d workspace sources without a forbidden API (excepted once each: %s)"
            % (check_sources(HE), "; ".join("%s in %s" % (expression, rel) for rel, expressions
                                             in STARTUP_EXCEPTIONS.items() for expression, _ in expressions)))
        say("included code: %d workspace sources pass the lexical tripwire (no path attribute, include!, raw "
            "identifier or inline assembly; no manifest target path, build key or symlink), crates' src/ hold only .rs "
            "files" % check_included_code(HE))
        linked_names = ", ".join(crate.split("/")[1] for crate in SCANNED_CRATES)
        say("linked sources: %d sources of %s name no refused std path, rename or glob no std module or item and do not "
            "name asm (lexical tripwire), crate roots forbid or deny unsafe_code" % (check_linked_sources(HE), linked_names))
        say("interior self (HE-GATE-003, R351): %d workspace sources hold no leading shebang, BOM, bare CR or "
            "frontmatter fence (d) and only ASCII outside comments and literals (c); the %d sources of %s hold no "
            "interior `self` in a use path (a) and no `::self` in code (b)"
            % (check_interior_self(HE), len(linked_sources(HE)), linked_names))
        say("foreign items: %d sources of the linked crates, every extern read with comments and "
            "literal contents removed; %s; no other declares a foreign item, none is public or safe, no link_name, no "
            "macro in any of them (lexical tripwire)"
            % (check_foreign_items(HE), "; ".join("%s declares exactly %s" % (rel, ", ".join(sorted(items)))
                                                  for rel, items in FOREIGN_ITEMS.items())))
        say("Debug: %d sources of the linked crates derive Debug on no struct or enum named %s or whose field types "
            "mention %s (lexical tripwire)" % (check_debug_derives(HE), ", ".join(SECRET_TYPES),
                                               ", ".join(DEBUG_HAZARDS + SECRET_TYPES)))
        observer_tls = check_observer_tls(HE)
        say("TLS deny-list, two groups: %d sources. Group G, gate-tls and the binary: none of its %d refused tokens; %s "
            "are each set exactly once as the closed setting; tls.rs names with_cert_resolver( and SingleCertAndKey::from( "
            "once each; with_client_auth_cert and with_webpki_verifier are mentioned once each, in tls_client.rs; outside "
            "exchange.rs none names UpstreamResponse, and none defines a macro_rules macro. Group O, crates/observer (%d "
            "sources, HE-004C): none of those tokens nor of its %d server-side tokens; %s each set exactly once; "
            "with_client_auth_cert and with_webpki_verifier mentioned once each, in %s; no macro_rules"
            % (check_tls(HE), len(TLS_FORBIDDEN), ", ".join(name for name, _ in TLS_SETTINGS), observer_tls,
               len(OBSERVER_TLS_FORBIDDEN), ", ".join(name for name, _ in OBSERVER_TLS_SETTINGS), OBSERVER_TLS))
        say("seal order: %s holds one Linux main that starts with seal stage 1, calls between the stages only %s "
            "(status::seal inside ExitCode::from) and runs stage 2 as the exact statement `let <n> = match "
            "seal_stage2(<stage 1>) { Ok(<x>) => <x>, Err(<e>) => return ExitCode::from(status::seal(&<e>)), };`; its "
            "imports are the pinned set, its only items fn main (two) and fn serve, its only attributes the crate's "
            "forbid and the two cfgs; no socket or thread name through that statement, nor in %s and %s (one use "
            "gate_sys::Dir; excepted in the latter)" % (GATE_MAIN, check_seal_order(HE), GATE_CONFIG, SIGNED_CONFIG))
        say("seal order (observer): %s holds one Linux main whose first statement is exactly `let <n> = match seal_stage1() "
            "{ Ok(<x>) => <x>, Err(<e>) => return ExitCode::from(status::seal(&<e>)), };`, followed with nothing between by "
            "the exact stage-2 statement and then exactly `ExitCode::from(serve(&<the stage-2 binding>))`, which closes "
            "main (HE-004C); calls between the stages only %s; its imports are the pinned set (serve's included), its only "
            "items two fn main and fn serve, its only attributes the crate's forbid and the two cfgs; no socket or thread "
            "name through the stage-2 statement" % (OBSERVER_MAIN, check_seal_order(HE, OBSERVER_SEAL_SITE)))
        say("seal order (broker, HE-005A; Q-HE5A-1 (a)): %s holds the observer's form: stage 1 first and exact, nothing "
            "between the stages, the exact stage-2 statement and then exactly `ExitCode::from(serve(&<the stage-2 "
            "binding>))`, which closes main; calls between the stages only %s; its imports are the pinned set (serve's "
            "LinuxI02 and serve_unanswered included), its only items two fn main and fn serve, its only attributes the "
            "crate's forbid and the two cfgs; no socket or thread name through the stage-2 statement"
            % (BROKER_MAIN, check_seal_order(HE, BROKER_SEAL_SITE)))
        say("observer wiring order: serve calls %d steps each exactly once, in this order: %s, and neither the v1 nor the "
            "v2 parse (HE-004C, G5; HE-004D1, G-D1-8; HE-004-I01B2); LinuxWire and LinuxCapture are constructed exactly once each, their "
            "qualified forms counted (HE-004D2, G-D2-11); the wire's refusal maps through status::wire_setup "
            "(HE-004-I01A2, R1-5)"
            % (check_observer_serve(HE), ", ".join(name for _, name in OBSERVER_WIRING)))
        say("socket modules: %d linked sources reach gate-sys's channel and tcp modules only from %s (which re-export "
            "nothing and name those modules' items in no pub type, const, static or fn signature, pub field or pub enum "
            "variant except the data types %s, and hold no fn-pointer or Fn-trait type in a pub alias, const, static, "
            "field or enum variant) and gate-sys, by use tree or qualified path; none names std::thread or thread::"
            % (check_socket_modules(HE), " and ".join(SOCKET_FILES), ", ".join(SOCKET_DATA_TYPES)))
        say("store opening: %d sources of crates/gate call FileStores::open_bound exactly once, name ::open only as "
            "PolicyGate::open and rename or alias neither type; no linked source calls FileStores::open"
            % check_gate_stores(HE))
        say("read_link: the word occurs %d times in the linked sources, as its definition in %s and the one call "
            "read_link(\"exe\", ..) in %s; readlinkat occurs only in %s, as its declaration and the one call in "
            "read_link (HE-003A2)" % (check_read_link(HE), OPENAT, CHANNEL, OPENAT))
        say("observation: %d linked sources call open_kernel_root, open_after_seal, FixedPath::from_constant, "
            "FixedPath::pid_stat and open_fixed only by their pinned forms (the two root opens inside "
            "KernelRoots::open_after_seal, the probe-worker leaf literal exact); implement WorkerObserver and KernelReads "
            "only by the pairs %s; name the fake kernel only in %s, lib.rs's pub mod and strict #[cfg(test)] mod tests "
            "blocks (it defines nothing else); rename or alias none of %s; LinuxKernelReads holds two KernelRoots and "
            "linux_os.rs no static state (HE-003A3)"
            % (check_observation(HE), "; ".join(OBSERVATION_IMPLS), FAKE_KERNEL, ", ".join(OBSERVATION_TYPES)))
        say("observer wiring: %d statements of serve, the kernel roots after LinuxOs::with_net and before the stores "
            "(status OBSERVER_ROOTS) and the Linux observer on the PolicyGate before Substrate::new, each exactly once "
            "(HE-003A3)" % check_observer_wiring(HE))
        say("macros: %d linked sources define no macro_rules or macro item and carry no #[macro_export]"
            % check_macros(HE))
        say("code before main: %d linked sources name no link_section, #[used], init_array, no_mangle or export_name"
            % check_pre_main(HE))
        say("print rule: %d linked sources name no print!, println!, eprint!, eprintln!, dbg!, stdout or stderr"
            % check_prints(HE))
        say("signer keys: %s (0: not yet set, every document refused)"
            % "; ".join("%s holds %d bytes" % (rel, check_signer_key(HE, rel)) for rel in SIGNER_KEYS))
        say("post-seal: %d sources of the linked crates name none of HE-002S DESIGN section 5's "
            "std APIs (plus set_modified and is_terminal), each of which reaches a system call the EFFECT_GATE filter "
            "kills (lexical tripwire)" % check_post_seal_sources(HE))
        say("observer post-seal: %d sources of %s name none of those std APIs nor, in any form, %s, each of which reaches "
            "a system call the OBSERVER filter kills or runs code under it (lexical tripwire, %s only; %s's one impl Drop "
            "for Value excepted)"
            % (check_observer_post_seal(HE), " and ".join(OBSERVER_POST_SEAL_CRATES),
               ", ".join(name.split(" ")[0] for _, name in OBSERVER_POST_SEAL_FORBIDDEN), " and ".join(OBSERVER_POST_SEAL_CRATES),
               I05_JSON))
        say("observer logic: %d modules of %s (%s; HE-004D1, G-D1-10: %s, whose whitelist adds i05_protocol::schema and "
            "the three modules; HE-004D2, G-D2-4: %s, whose whitelist adds the four D2 modules; HE-004-I01a: %s, whose "
            "whitelist adds the I01 logic modules, and HE-004-I01B3's i01_answer's exactly crate::kernel_text::utc_text "
            "and crate::kernel_text::utc_seconds besides) name only the whitelisted "
            "path roots %s, no super:: or foreign self:: path, glob, renaming import, HashMap, HashSet, RandomState or "
            "include macro, and no panicking macro or call outside strict #[cfg(test)] blocks (lexical tripwire, HE-004B1)"
            % (check_observer_logic(HE), OBSERVER_CRATE, ", ".join(OBSERVER_LOGIC_NAMES), ", ".join(D1_LOGIC_NAMES),
               ", ".join(D2_LOGIC_BUILT), ", ".join(I01_LOGIC_BUILT),
               ", ".join("::".join(prefix) for prefix in OBSERVER_LOGIC_PATHS)))
        say("observer D2 isolation: the D2 modules present are %s; outside them the module names occur only as lib.rs's "
            "pub mod lines, and none of the %d type names they define occurs in another %s source; every D2 impl is "
            "`impl <its own type> {` and no D2 file re-exports another item (HE-004D2, G-D2-5)"
            % (", ".join(D2_LOGIC_BUILT), check_observer_d2_isolation(HE), OBSERVER_CRATE))
        say("observer child modules: %s/src holds no directory, and none of the %d logic modules declares a module "
            "outside a strict test block (HE-004D2 PR review round 1, R1-6)" % (OBSERVER_CRATE, check_observer_child_modules(HE)))
        say("observer host-path literal: /opt/planeon/ occurs in %s only as %d exact `%s` (HE-004D2, G-D2-6)"
            % (OBSERVER_CRATE, check_observer_interpreter_tree(HE), INTERPRETER_TREE[0]))
        say("observer acceptance tokens: %d token(s) (%s), each with private fields of %s, no Clone, Copy, Default, Hash or "
            "serde derive (cfg_attr included), one impl of `&self` getters returning neither it nor Self, named only in its "
            "struct, impl header, minting signature and one literal inside the minting function, each getter returning its "
            "own field, a field reached outside the impl only by its getter call (R1-1); no `Self {` or `Self(` in %s "
            "(HE-004D2, G-D2-8)"
            % (check_observer_tokens(HE), ", ".join("%s in %s's %s" % (token, D2_TOKENS[token][0], D2_TOKENS[token][1])
                                                     for token in D2_TOKENS_BUILT),
               ", ".join(TOKEN_FIELD_TYPES), ", ".join(D2_TOKEN_FILES)))
        say("observer contracts: %d embedded files, each one plain literal naming a registered contract file, only in %s "
            "and (the OBSERVER programs) %s (HE-004B1); besides them only %s's include_bytes!(\"%s\") (HE-004C)"
            % (check_observer_includes(HE), OBSERVER_CONTRACTS, OBSERVER_SEAL_RS, OBSERVER_SIGNED_CONFIG,
               OBSERVER_KEY_INCLUDE))
        say("contracts pin: %s holds %d items, each a pub const of a registered contract file's bytes or of a registered "
            "pin, and nothing else (HE-004C, R1-3); it embeds only %s (HE-004D2, G-D2-2)"
            % (OBSERVER_CONTRACTS, check_observer_contracts_module(HE), ", ".join(OBSERVER_EMBEDDED_CONTRACTS)))
        say("observer no-panic: %d sources (the HE-004C modules, main.rs, status.rs, enrolled.rs, capture.rs and "
            "linux_capture.rs, HE-004-I01a's %s, %s (HE-005A0), and observer-sys's three after their item-level "
            "compile-time asserts) name no panicking macro or call outside strict #[cfg(test)] blocks (HE-004C, G8; "
            "HE-004D1, G-D1-11; HE-004-I01a, I01_NO_PANIC_BUILT)"
            % (check_observer_no_panic(HE), ", ".join("%s.rs" % name for name in I01_NO_PANIC_BUILT), ROLE_SEAL_LIB))
        say("role-seal (HE-005A0, D6; MON-HE005A0-U1): %s/src holds only lib.rs (a); outside its strict test block its %d "
            "public items are exactly %s, its pub methods %s and its pub fields %s, so SealOps and the engine stay "
            "crate-private (b); it holds no include_bytes! or include_str!, no u8-typed const or static, no RoleSpec "
            "literal and none of the tests' fixture names %s (c); its one dependency is gate-sys by path (d); HE-005A: "
            "neither it nor the broker's sources format a seal token, name fmt or unwrap an error carrying one (e, "
            "MON-HE005A0-U4); it holds no type item naming u8 and renames u8 nowhere (f, R1-2); and no fn whose return "
            "type names u8 holds an array or byte-string literal (g, R1-3)"
            % (ROLE_SEAL, check_role_seal(HE), ", ".join("%s %s" % pair for pair in sorted(ROLE_SEAL_PUBLIC)),
               ", ".join("%s::%s" % pair for pair in sorted(ROLE_SEAL_PUBLIC_METHODS)),
               ", ".join("%s.%s" % pair for pair in sorted(ROLE_SEAL_PUBLIC_FIELDS)), ", ".join(ROLE_SEAL_FIXTURE_NAMES)))
        say("seal tokens closed (HE-005A, R1-1): %d clauses over %s and the observer's and the broker's sources: Stage1 "
            "and Sealed are defined once each with exactly their private fields %s and the attributes %s (i); each one "
            "literal lies inside its stage, no other source writes it, and no `Self{` or `Self(` (ii); %s are the exact "
            "signatures, the stages named once each (iii); no impl names either token (iv); neither is renamed or aliased (v)"
            % (check_seal_tokens(HE), ROLE_SEAL_LIB, " and ".join(fields[0] for fields, _ in SEAL_TOKENS.values()),
               " and ".join(SEAL_TOKEN_ATTRIBUTES), " and ".join(signature for _, signature in SEAL_STAGE_SIGNATURES)))
        say("role-seal stage calls (HE-005A, R1-5; PR review round 1, R1-1; HE-GATE-002, interior self folded): over the "
            "observer's and the broker's sources, "
            "no use path (role_seal's aliases followed) imports the role_seal crate itself, reaches it through another "
            "path, renames or globs it or imports a stage (a), no role_seal::seal_stage1 or ::seal_stage2 path, whatever "
            "precedes it, lies outside the %d seal.rs files %s (b), and each calls each stage exactly once, inside its own "
            "wrapper (c)" % (check_role_seal_stage_calls(HE), " and ".join(ROLE_SEAL_SITES)))
        say("broker includes (HE-005A; HE-005B, G-HE5B-4): %d embedded files, each with include_bytes!: %s; no other "
            "broker source embeds, and none names vectors.json" % (check_broker_includes(HE), "; ".join(
                "%s embeds exactly %s" % (rel, " and ".join(files)) for rel, files in BROKER_EMBEDS.items())))
        say("broker bytes (HE-005A, R1-2; HE-005C): %d broker sources outside %s hold no const or static whose type names "
            "u8 but a lone u8 and the named items %s, once each, no type item naming u8 and no u8 rename"
            % (check_broker_bytes(HE), BROKER_SEAL_RS, "; ".join("%s in %s" % (", ".join(sorted(items)), rel)
                                                                 for rel, items in BROKER_BYTES_ALLOWED.items())))
        say("broker no-panic: %d sources (%s) name no panicking macro or call outside strict #[cfg(test)] blocks, "
            "seal.rs's item-level compile-time asserts removed first (HE-005A)"
            % (check_broker_no_panic(HE), ", ".join(BROKER_NO_PANIC)))
        say("broker status table (HE-005A, Q-HE5A-2 (a)): %s's seal_step (%d arms), NOT_LINUX and NOT_YET_SERVING equal "
            "%s's token for token" % (BROKER_STATUS, check_broker_status_table(HE), OBSERVER_STATUS))
        say("broker never unlinks (HE-005A, PR review round 1, R1-4; G-I01-1's form): %d broker sources name none of "
            "unlink, remove_file, remove_dir, remove_dir_all, rename or hard_link outside strict test blocks"
            % check_broker_never_unlinks(HE))
        say("broker serve (HE-005A, PR review round 1, R1-5; G5's form; HE-005C, G-HE5C-11): %s's fn serve names %d "
            "calls exactly once each, in order (%s) (a), its body is exactly `%s` and startup_run's and derive_hold's "
            "bodies are pinned (b; PR review round 1, R1-1), and the lifecycle is reached only through serve's three "
            "entries (c)" % (BROKER_MAIN, check_broker_serve(HE),
                                                                 ", ".join(name for _, name in BROKER_SERVE_CALLS),
                                                                 BROKER_SERVE_BODY))
        say("HE-005B isolation (G-HE5B-1): the modules %s, defining %d type names, are named outside their files only by "
            "%s's one `pub mod` line each (a); no other broker source names one of their types (b); their impls are "
            "`impl <own type> {` (c); they hold no pub use, and no use path of theirs through them renames or globs (d)"
            % (", ".join(HE005B_MODULES), check_broker_isolation(HE), BROKER_LIB))
        say("HE-005B pure (G-HE5B-2): the %d modules name no std::fs, std::net, std::os, std::io, std::process, "
            "std::thread, gate_sys, role_seal, extern or unsafe and join the no-panic list (a); %s's fn %s names its %d "
            "steps once each, in decode_frame's order, its limits are %s, and decode runs the kind limit after it (b); "
            "%s calls decode_frame and %s and names the forms %s (c); PR review round 1: they name no HashMap, HashSet "
            "or RandomState (d), and every path they import or root starts with one of %d whitelist entries (e)"
            % (check_broker_pure(HE), BROKER_I02, HE005B_DECODE_FUNCTION, len(HE005B_DECODE_STEPS),
               ", ".join(name for _, name in HE005B_LIMITS), HE005B_DIFFERENTIAL, HE005B_DECODE_FUNCTION,
               ", ".join(HE005B_FORMS), len(HE005B_LOGIC_PATHS)))
        say("gate-qualification token (G-HE5B-5; R240's clauses in G-D2-8's form): %d clauses over the broker's sources: "
            "%s is defined once, in %s, with private fields of %s and exactly %s (i); its one literal lies inside fn %s, "
            "and no `Self{` or `Self(` (ii); `%s` once (iii); no impl names it (iv); no rename, alias or re-export (v)"
            % (check_he005b_token(HE), HE005B_TOKEN, HE005B_TOKEN_HOME, ", ".join(TOKEN_FIELD_TYPES),
               " and ".join(SEAL_TOKEN_ATTRIBUTES), HE005B_TOKEN_MINT, HE005B_TOKEN_SIGNATURE[1]))
        say("HE-005C child-path span (G-HE5C-1..3): %s's %s hash to their pinned texts and start #[inline(never)] (1); "
            "their raw calls are the pinned sequence, the reset loops over 1..64 without 9 and 19, the unblock directly "
            "precedes setresgid, and the child path runs on clone3's return-0 branch (2); %d raw calls, each with a "
            "pinned number and six arguments, no index, slice, arithmetic or other operation (3); reading raw.rs's code, "
            "non-test" % (BROKER_SYS_RAW, " and ".join(SPAN_PINS), check_child_span(HE)))
        say("HE-005C measured exec (G-HE5C-4, across the seam): %d pinned forms: clone3 and execveat at one non-test call "
            "site each, in the span (a); the exec's descriptor is the plan's script (b); W5's opened script is the one "
            "it measures and W2's plan takes, never rebound (c); reading code, non-test" % check_measured_exec(HE))
        say("HE-005C W4 thaw (G-HE5C-5): w4_thaw is exactly its pinned text, taking W3's pass and BIND's ticket (a); "
            "W3Passed is closed and made only by w3, and no broker source writes a BindTicket or GateTicket literal (b); "
            "w4_thaw is "
            "called once, after W3 and BIND and before NP-9's bracket, LeafWrite::Thaw is written at exactly %d sites "
            "%s, and W5, W1, W2, W3 and W6's entry are called only in startup and startup only in startup_run (c; PR "
            "review round 1, R1-1); reading crates/broker's code, non-test" % (check_w4_thaw(HE), ", ".join(
                "%s %s" % site for site in THAW_SITES)))
        say("HE-005C control opener (G-HE5C-6): %s's raw text names %s once each, on their pinned lines (a); its "
            "non-test code holds CONTROL_FLAGS (O_WRONLY|O_CLOEXEC|O_NOFOLLOW) and one opener in the function that maps "
            "the leaf writes, and no O_CREAT, O_TRUNC, O_RDWR or O_TMPFILE (b); %d other broker and broker-sys files, "
            "src and tests, raw text, name neither (c)" % (BROKER_SYS_RAW, " and ".join(CONTROL_FILE_LINES),
                                                            check_control_opener(HE)))
        say("HE-005C broker-sys lists (G-HE5C-7; the seam note section 1): %d memberships: broker-sys in SCANNED_CRATES, "
            "BROKER_LINKED_CRATES and POST_SEAL_CRATES (Q-U4-1 (a)), raw.rs in UNSAFE_FILES and FD_FILES with "
            "FOREIGN_ITEMS {syscall}, lib.rs's crate "
            "root #![deny(unsafe_code)], the no-panic list, exactly the three per-file start-up exceptions, and LEAF_PATH "
            "under PROBE_WORKER_LEAF (SM-R1-20)" % check_he005c_lists(HE))
        say("HE-005C broker-sys calls (G-HE5C-7 in G-D1-3's form; Q-RAW-R1-3): %s declares syscall once and calls it once "
            "with the trait's number and six arguments (a); its numbers modules hold exactly the %d pinned call numbers "
            "and two open flags per target (b); %d raw.call and sys sites, each passing a pinned SYS_ name first, and no "
            "SYS_ name elsewhere in non-test code (c); no other broker or broker-sys file names syscall or a SYS_ name (d)"
            % (BROKER_SYS_RAW, len(BROKER_SYS_NUMBERS["x86_64"]), check_broker_sys_calls(HE)))
        say("role programs (HE-005A PR review round 1, R1-3, carried to HE-005C): in %d seal.rs files (%s) fn program is "
            "exactly its pinned text, its statics are named only there, and the RoleSpec's program is the arch's "
            "program()" % (check_role_programs(HE), " and ".join(seal for seal, _, _ in ROLE_PROGRAM_SITES)))
        say("HE-005C markers, text half (G-HE5C-9): %d #[inline(never)] markers (%s), each defined once and called once, "
            "from its arm's file (a, b); the WORKER statics exactly pinned and named only in ChildPlan::new's argument "
            "in %s (c); reading code, non-test" % (check_he005c_markers(HE), ", ".join(
                name for _, name, _ in HE005C_MARKERS), BROKER_SPAWN))
        say("HE-005C stand-ins (G-HE5C-10): %d clauses: the two traits, the payloads and answers, the stand-ins and their "
            "black_box bodies exactly (i-iii); the stand-ins are the only impls (iv); no rename, glob or alias (v); no "
            "dyn (vi); `%s` pinned by text (vii)" % (check_he005c_seams(HE), W6_BOUND_LINE))
        say("HE-005C key through black_box (G-HE5C-12): %s's load is exactly `load_from(PRODUCTION_DIR, "
            "core::hint::black_box(COMPILED_KEY))`, the key line exact, no alias (a); its %d tokens equal %s's, "
            "PRODUCTION_DIR's value aside (b)" % (BROKER_SIGNED_CONFIG, check_broker_load(HE), OBSERVER_SIGNED_CONFIG))
        say("observer-sys calls: %s declares the one foreign item syscall and calls it %d times, each with seven "
            "arguments, the first one of the six numbers %s (pinned per target), openat's flags, ioctl's request and "
            "bpf's command single named constants (%s; %s), no other route to syscall and no SYS_ name elsewhere "
            "(HE-004D1, G-D1-3)" % (OBSERVER_SYS_KERNEL, check_observer_sys_calls(HE), ", ".join(SYS_NUMBERS["x86_64"]),
                                    ", ".join(IOCTL_REQUESTS), ", ".join(BPF_COMMANDS)))
        say("observer read-only (NP-3): %d openat calls, each with one of the four named flag sets %s built only from %s "
            "and asserted against %s; kernel.rs's cgroup file names exactly %s; no observer source names freeze; "
            "observer-sys names no write (HE-004D1, G-D1-4)"
            % (check_observer_read_only(HE), ", ".join(OPEN_FLAG_SETS), ", ".join(READ_ONLY_FLAGS), WRITE_MASK,
               ", ".join(CGROUP_FILE_NAMES)))
        say("capture callers: %d sources of %s; only %s names observer_sys, re-exports nothing and names no observer-sys "
            "item in a pub item, field or variant; LinuxCapture::new is called once, as LinuxCapture::new(sealed) in serve, "
            "its qualified forms counted (HE-004D2, G-D2-11); LinuxCapture is defined, implemented and renamed nowhere "
            "else (HE-004D1, G-D1-6); neither LinuxCapture nor LinuxWire is renamed or named by a type item, and each is "
            "named only in its own file and in serve (HE-004D2 PR review rounds 2 and 3, R2-1, R3-1)"
            % (check_observer_capture_callers(HE), OBSERVER_CRATE, OBSERVER_LINUX_CAPTURE))
        say("link reads: link_text reads only ProcLink's five names %s and own_pid only the proc root's self link, both "
            "defined once in %s and called (%d calls) only in %s (HE-004D1, G-D1-7)"
            % (", ".join(PROC_LINK_NAMES), OBSERVER_SYS_KERNEL, check_observer_links(HE), OBSERVER_LINUX_CAPTURE))
        say("observer-sys pinned names: %d function bodies of %s hold no item, no use declaration renames, each flag set, "
            "the verity request and each BPF command occur exactly in their definition, assert and the calls passing them, "
            "and link_text, own_pid and link_at name `name` and link_at only as pinned and bind no top-level name "
            "(HE-004D1 PR review round 1, R1-2; every observer-sys source without a renaming use, R2-2)"
            % (check_observer_sys_names(HE), OBSERVER_SYS_KERNEL))
        say("link-read path: %d functions of %s (%s) equal their pinned signatures and bodies, whitespace and comments "
            "aside (HE-004D1 PR review round 2, R2-1)" % (check_observer_link_pins(HE), OBSERVER_SYS_KERNEL,
                                                          ", ".join(LINK_PATH_PINS)))
        say("observer-sys pins: %d files match their pinned sha256 (%s) (HE-004D1 PR review round 3, R3-1; HE-004D2, "
            "G-D2-10: R4-1's lib.rs, dirent.rs and Cargo.toml)"
            % (check_observer_sys_pins(HE), ", ".join("%s %s" % item for item in OBSERVER_SYS_PINS.items())))
        say("constructor home pins: %d files match their pinned sha256 (%s) (HE-004D2, owner decision Q-D2-END)"
            % (check_observer_home_pins(HE), ", ".join("%s %s" % item for item in OBSERVER_HOME_PINS.items())))
        say("I01 digest contract files (HE-004-I01B1 and HE-004-I01B4, G-I01B-2): %d files, edge record v10's %s and "
            "edge record v11's %s, each at its record's row sha256, mode 100644, with its one PROVENANCE.md line, and "
            "none embedded (OBSERVER_EMBEDDED_CONTRACTS stays at %d)"
            % (check_i01b_contracts(HE), ", ".join("%s (row %d)" % (rel, row[0]) for rel, row in I01B_EDGE_V10_ROWS.items()),
               ", ".join("%s (row %d)" % (rel, row[0]) for rel, row in I01B_EDGE_V11_ROWS.items()),
               len(OBSERVER_EMBEDDED_CONTRACTS)))
        say("I01B4 replay scope (HE-004-I01B4, G-I01B4-1): %d crate sources; no registered or contracts/ file is profile "
            "v2's %s, by name or by sha256 %s; %s is included exactly once, by %s, and named in no other source; no fn "
            "(a const fn read as its fn), mod or other item takes a profile v2 validator's name (clauses (c), (c1)), no "
            "source path is named after "
            "profile v2 (c2), and row 79's %d negative texts and the schema's sha256 occur in no other source (c3)"
            % (check_i01b4_replay_scope(HE), PROFILE_V2_SCHEMA_NAME, PROFILE_V2_SCHEMA_SHA256, I01B4_ROW79,
               I01B4_ROW79_READER, I01B4_ROW79_TEXTS))
        say("I01b guarded pins (HE-004-I01B1, R-B3-PIN): %d entries: %s pinned whole by sha256 (config.rs at "
            "HE-004-I01B2's bytes, i01_answer.rs's absence became its pin at HE-004-I01B3's, i01_request.rs, "
            "i01_service.rs and client.rs re-pinned at HE-004-I01B5's, effect-gate's two at dd7422ed's), %s absent; no "
            "directory entry casefolds to a guarded name but "
            "itself, and each guarded module is declared once, in file form, in its crate's lib.rs and never inline "
            "(I1D-3, I1D-10)"
            % (check_i01b_guarded_pins(HE), ", ".join(I01B_GUARDED_PINS), ", ".join(I01B_ABSENT) or "none"))
        say("I01Binding closed (HE-004-I01B2, G-I01B-3): %d clauses over %s's sources: %s defines struct I01Binding once, "
            "with only the private fields signed_digest and signed_nonce and the one derive of Debug, PartialEq and Eq "
            "(i); its one impl is `impl I01Binding {` with fn from_config and the two getters (iii); its one literal is "
            "inside fn from_config, no other source writes it and it holds no `Self{` (ii); the fields are read outside "
            "the impl only through the getters (iv); it is renamed and aliased nowhere (v); and it names I01Binding "
            "exactly six times, at from_config's, binding_gate's and check_request's exact signatures (vi; B3-8, B3-11 "
            "(a))" % (check_i01b_binding(HE), OBSERVER_CRATE, I01B2_REQUEST))
        say("one constructor call (HE-004-I01B2, G-I01B-4): %d clauses: from_config occurs twice, its definition and "
            "serve's one outermost statement (a); serve occurs twice in main.rs and observe::run( takes %s (b); serve's "
            "load statement is pinned (b1), document occurs 5 times (b2) and config 5 times (b3) at their places, the "
            "pinned load and parse statements are outermost and in order (b4), the parse statement is pinned (b5) and "
            "parse_v3 occurs twice in the crate (b6); in %s the accessor, the private field and the one ObserverConfig "
            "literal in fn members, its own top-level binding initialiser exactly Value::Null (c; HE-004-I01B5, R1-1), no "
            "rename or type item naming ObserverConfig (c1), the dot form .binding twice (c2), parse_v3's local binding "
            "bound once and assigned once (c3), no Self (c4) and no struct, enum or union field binding but "
            "ObserverConfig's (c5; HE-004-I01B5, I2E-7)"
            % (check_i01b_constructor(HE), ", ".join(OBSERVE_RUN_ARGUMENTS), I01B2_CONFIG))
        say("Derived closed (HE-004-I01B3, G-I01B-9): %d clauses over %s's sources: %s defines one `struct Derived {` at "
            "its top level, its fields exactly %s, its one attribute #[derive(Debug)] (i); its one literal is `Ok(Derived "
            "{ .. })`, the tail of fn derive's outermost block, with no Self or Derived( form and no literal elsewhere (ii); "
            "its one impl is `impl Derived {` of one getter per field (iii); the fields are read only through the getters "
            "(iv); it is renamed and aliased nowhere (v); the word Derived occurs six times, at its struct, its impl, the "
            "literal and derive's, refusals' and answer's top-level exact signatures (vi); every impl is at the top level "
            "and no module is defined (vii)"
            % (check_i01b_derived(HE), OBSERVER_CRATE, I01_ANSWER, ", ".join(DERIVED_FIELDS)))
        say("socket-module aliases (HE-004-I01B1, B3-1, G-I01B-6 (e)): %d sources of %s; no use declaration "
            "targets a socket module (%s) itself, renamed or not, or globs one, no pub use names one, none names a "
            "scope root alone and none globs one outside a crate root; item imports through a socket module pass"
            % (check_socket_module_aliases(HE), ", ".join(SOCKET_CRATE_MODULES),
               "; ".join("%s: %s" % (crate, ", ".join(modules)) for crate, modules in SOCKET_CRATE_MODULES.items())))
        say("observer I01B5 isolation (HE-004-I01B5, G-I01B-1, its I01B5 form): the modules present are %s; outside them "
            "their names occur only as lib.rs's pub mod lines and i01_answer's %d listed places, each once and written "
            "crate::i01_answer::… (observe.rs's derive( call, client.rs's Derived, i01_service.rs's CaptureFacts {, "
            "answer( and self_check(), none of the %d type names they define occurs in another %s source but there, "
            "every impl in them is `impl <a type of the set> {` and none re-exports another item ((a)-(d)); and the "
            "three I01B1 files name neither i01_answer nor its %d type names, and each module's impls name only its own "
            "types ((e)); the symbol check is retired (Q-8 (a))"
            % (", ".join(I01B3_MODULES), sum(len(listed) for listed in I01B5_ANSWER_PLACES.values()),
               check_i01b_isolation(HE), OBSERVER_CRATE, i01b_direction(HE, "G-I01B-1 (e)")))
        say("one send path (HE-004-I01B5, G-I01B-5): %d clauses over %s: peer_send three times, PeerOps' declaration and "
            "LinuxWire's fn matched whole (a); send_answer twice, its fn matched whole (b); channel::send once, inside "
            "send_answer (c); in the two socket files no use path ending in send, no rename of channel, no glob, read in "
            "each file's own scope (d); PeerOps only in PeerService's two signatures, renamed, aliased and named in a "
            "trait header nowhere (e); respond's answer, self-check and send statements pinned and adjacent, its one call "
            "`self.respond(` inside serve_peer_deadlines (f); readable-only registrations (g); serve_peer_deadlines "
            "called once, inside wait_serving (h); answered, sent, and the session's chain, previous and last_observed "
            "at their fixed places (i)" % (check_i01b5_send(HE), OBSERVER_CRATE))
        say("I01B5 pinned statements (HE-004-I01B5, B3-6): %d clauses: check_snapshot's quota match, then ADM-4's "
            "statement, the configuration Value (its members read with literals kept), the quota Value and the derive "
            "statement before drop(inputs), and the object and quota_side helpers whole (s1); the SnapshotView literal "
            "(s2); the capture push at its two sites (s3); "
            "the Passed statement and the push that carries it (s4); the round's start (s5); CaptureGate::from_view "
            "whole (s6); respond's freshness statement directly before its one clock statement (s7); the CaptureFacts "
            "literal (s8); serve_peer_deadlines' closing statement before its respond call (s9)"
            % check_i01b5_statements(HE))
        say("I01B5 round 3's folds (HE-004-I01B5, I5F-1..3, I5F-7, R1-1): %d clauses: check_snapshot's names counted, "
            "snapshot_once's destructuring and call, adm4's Match arm; the RequestRound and Passed literals once, "
            "request_round at its seven places, passed twice; the push words at their places, captures by enclosing fn "
            "and with_captures twice, the CaptureView and CaptureGate literals' homes; respond's clock words only in its "
            "pinned statements; R1-1: observe.rs's self.config and self.closure never assigned, borrowed &mut or "
            "passed to std::mem's swap, replace or take" % check_i01b5_folds(HE))
        say("SnapshotView closed (HE-004-I01B5, B3-7): %d clauses: one definition deriving exactly Debug, one literal, no "
            "impl, no rename or type item, named only at its fixed places" % check_i01b5_snapshot_view(HE))
        say("I01B5 literal pins (HE-004-I01B5, G-I01B-8): %d constants (%s), each a line-anchored pub const with its "
            "citation; the deadlines and slot names equal %s's" % (check_i01b5_constants(HE),
                                                                    ", ".join(pin[1] for pin in I01B5_LITERAL_PINS),
                                                                    I01_GATE_RS))
        say("observer i01_ sources (HE-004-I01B1, G-I01B-7): %d files, exactly %s; lib.rs declares exactly the %d "
            "OBSERVER_LIB_MODULES, each once in file form, and no other source declares a module; the I01B1 modules and "
            "i01_answer take the logic and no-panic rules"
            % (check_i01b_sources(HE), ", ".join(I01_FILES_BUILT), len(OBSERVER_LIB_MODULES)))
        say("I01B1 constants and texts (HE-004-I01B1, G-I01B-8): %d constants against their sources (GATE_BOUND_MS, CYCLE, "
            "SCRAPE_TO_SET and SET_BUDGET against %s's captureGate; %s as literal pins with their citations); the three "
            "modules' %d refusal texts are exactly its refusalTexts"
            % (check_i01b_constants(HE), I01B_DEFINITIONS, ", ".join(name for name, _, _, _ in I01B_LITERAL_PINS),
               check_i01b_refusal_texts(HE)))
        say("I01B3 texts (HE-004-I01B3, G-I01B-8 (t1)-(t11)): %d pins in %s, its %d texts with their VPO or MODEL_DEFINED "
            "citations and its %d key consts with their values (t1); its consts whose type names str exactly those, each "
            "once, top-level and line-anchored (a const generic parameter skipped, HE-004-I01B5, R2-4), the values "
            "distinct and no key or R10 text a refusal or VPO text (t2); no "
            "string outside those lines (t3); no stringify!, concat!, include_str!, include_bytes!, env!, option_env!, "
            "format_args!, file!, module_path!, leak, from_utf8 or transmute (t4); %d refusal positions, turbofish or "
            "not, each naming a pinned text, a binding no item names or one of %s on such a binding, map_err( and "
            "ok_or_else( taking a closure, and refusals' list named only at its declaration, its tail and the .push( and "
            ".contains( receivers (t5); no key-prefixed text (t6); no static (t7); %s only as calls (t8); no type alias "
            "naming str (t9); no return in fn refusals (t10); answer's step 2 exactly `if let Some(&<b>) = "
            "refusals(derived, facts).first() { return Err(<b>); }`, refusals called only there (t11; HE-004-I01B5, R3-1)"
            % (check_i01b3_texts(HE), I01_ANSWER, len(I01B3_TEXT_PINS), len(I01B3_KEY_CONSTS),
               answer_texts_t5_positions(HE, "G-I01B-8 (t5)"), ", ".join(I01B1_REFUSAL_METHODS),
               ", ".join(word for _, word in I01B3_CALL_ONLY)))
        say("observer never unlinks (HE-004-I01a, G-I01-1): %d sources of %s name no unlink, remove_file, remove_dir, "
            "remove_dir_all, rename or hard_link outside strict test blocks" % (check_observer_never_unlinks(HE), OBSERVER_CRATE))
        say("observer wait point (HE-004-I01a, G-I01-2): %d counted occurrences: wait once as the one wire wait inside "
            "%s's fn wait_serving and once as %s's self.poller.wait( inside its fn wait, and serve_peer_step once, as the "
            "method call inside wait_serving; no ::serve_peer_step path"
            % (check_observer_wait_point(HE), OBSERVER_CLIENT, OBSERVER_LINUX_NET))
        say("observer I01 path (HE-004-I01a, G-I01-4): %s occurs %d time(s) in %s, only as %s's private constant I01_PATH"
            % (I01_PATH, check_observer_i01_path(HE), OBSERVER_CRATE, OBSERVER_LINUX_LISTEN))
        say("observer I01 sources and socket imports (HE-004-I01a, G-I01-5, as HE-004-I01B5 rewrote it): %d sources; %s "
            "and %s neither import gate-sys's channel send nor name it through a channel alias nor rename the channel "
            "module, their aliases followed in each file's own scope, and neither renames or globs gate_sys nor declares "
            "an extern crate (HE-004-I01A2, R1-3); peer_send and channel::send are G-I01B-5 (a) and (c)'s counts; the "
            "i01_ sources are exactly %s, naming none of Wire, connect, ConnId and Client; PeerOps is declared once, as "
            "`pub trait PeerOps {`"
            % (check_observer_no_send(HE), OBSERVER_LINUX_NET, OBSERVER_LINUX_LISTEN, ", ".join(I01_FILES_BUILT) or "none yet"))
        say("observer gate_sys crate (HE-GATE-001; HE-005A PR review round 2, R2-1; HE-GATE-002, interior self folded in "
            "(i)): %d sources; outside %s and %s "
            "none imports the gate_sys crate itself (i), none holds gate_sys after a use path's head (ii), and every "
            "use declaration is readable (iii); extern crate is check_linked_sources', globs and socket modules "
            "check_socket_modules'"
            % (check_observer_gate_sys_crate(HE), OBSERVER_LINUX_NET, OBSERVER_LINUX_LISTEN))
        say("observer I01 socket (HE-004-I01a, G-I01-6): %d sources; I01Socket is named only in %s and %s, renamed and "
            "aliased nowhere, and I01Socket::open is called once, inside LinuxWire::new, its qualified forms counted"
            % (check_observer_i01_socket(HE), OBSERVER_LINUX_LISTEN, OBSERVER_LINUX_NET))
        say("observer role pin (HE-004-I01a, G-I01-3): %s calls observer_rbac::check_observer_snapshot once, right after "
            "self.closure.check( with %d let statement(s) between, then `let dropped` and drop(produced)"
            % (OBSERVER_OBSERVE, check_observer_role_pin(HE)))
        say("observer role pin constants (HE-004-I01a, DESIGN-I01A section 10): %d constants of %s match %s's "
            "objectsPositive (the eight rules, the names, the apiVersion, the roleRef and the subject)"
            % (check_observer_role_constants(HE), OBSERVER_RBAC, I06_V4_VECTORS))
        say("native-profile schemas: %s occur %d times in %s, each its definition in %s and its one use in "
            "CaptureSchema::embedded (HE-004D1, G-D1-9; HE-004D2, G-D2-3)"
            % (" and ".join(NATIVE_PROFILE_SCHEMAS), check_native_profile_use(HE), OBSERVER_CRATE, OBSERVER_CONTRACTS))
        say("unsafe: the lexical tripwire finds the word only in %s among %d workspace sources"
            % (" and ".join(UNSAFE_FILES), check_unsafe(HE)))
        lock = tomllib.loads((HE / "Cargo.lock").read_text(encoding="utf-8"))["package"]
        markers = comment_markers(pin)
        host_paths = HOST_PATHS + tuple(path.encode() for path in (str(ROOT), str(Path.home())) if len(path) > 1)
        for target in targets:
            shape = pin["targets"][target]["shape"]
            for binary in BINARIES:
                raw = (HE / "target" / target / "release" / binary).read_bytes()
                exempt = binary_exempt(binary, HE)
                offset = check_binary(raw, target, shape, markers, host_paths, exempt)
                if binary == "planeon-observer":
                    names = symbol_names(raw)
                    size = check_observer_binary(names, raw, (HE / OBSERVER_PROGRAMS[target]).read_bytes())
                    client, module = check_observer_symbols(names)
                    say("%s planeon-observer program and symbols: the %d bytes of %s occur exactly once; no membarrier "
                        "or __membarrier; the composed client is linked: a rustls %s symbol and %s (no wrapper "
                        "inventory: owner decision Q-HE4A-B2 (a))" % (target, size, OBSERVER_PROGRAMS[target], client, module))
                    say("%s planeon-observer capture symbols (G-D1-14): %s" % (target, ", ".join(check_capture_symbols(names))))
                    say("%s planeon-observer D2 symbols (G-D2-7): none of its %d symbols has a path in planeon_observer::%s"
                        % (target, check_d2_absent(names), ", ::".join(D2_LOGIC_NAMES)))
                    say("%s planeon-observer exempt span (G-D1-16): the %d bytes of %s occur exactly once, at offset %d "
                        "(length %d); the host-path scan (%s, the build root and the home directory) reads the binary "
                        "with that one span blanked and finds none; HOST_PATHS is unchanged, and every other binary is "
                        "scanned whole" % (target, len(exempt), EXEMPT_SPANS[binary], offset, len(exempt),
                                           ", ".join(needle.decode() for needle in HOST_PATHS)))
                if binary == "planeon-broker":
                    size = check_broker_binary(symbol_names(raw), raw, (HE / BROKER_PROGRAMS[target]).read_bytes())
                    say("%s planeon-broker program and symbols (HE-005A): the %d bytes of %s occur exactly once; no "
                        "membarrier or __membarrier, and none of %s (DESIGN-HE005 section 3.5)"
                        % (target, size, BROKER_PROGRAMS[target], ", ".join(BROKER_ABSENT_SYMBOLS)))
                    say("%s planeon-broker HE-005B symbols (G-HE5B-6): none of its %d symbols has a path in "
                        "planeon_broker::%s" % (target, check_he005b_absent(symbol_names(raw)), ", ::".join(HE005B_MODULES)))
                    worker = check_broker_worker(raw, (HE / BROKER_WORKER_PROGRAMS[target]).read_bytes())
                    say("%s planeon-broker WORKER program (HE-005C, G-HE5C-8 and G-HE5C-9): the %d bytes of %s occur "
                        "exactly once" % (target, worker, BROKER_WORKER_PROGRAMS[target]))
                    say("%s planeon-broker markers (HE-005C, G-HE5C-9; G-D1-14's form): %s"
                        % (target, ", ".join(check_broker_markers(symbol_names(raw)))))
                if binary == "planeon-gate":
                    present = check_gate_symbols(symbol_names(raw))
                    say("%s planeon-gate symbols: gate-tls, rustls and ring present (the composed gate); no membarrier "
                        "or __membarrier; the musl wrappers of killed calls present are %s, each with its reviewed "
                        "justification" % (target, ", ".join(present) or "none"))
                digest = sha256(raw)
                vendored = vendor_components(vendor_rows, lock_closure(lock, binary))
                document = sbom(binary, target, digest, rows, linked(workspace, binary), vendored)
                out = HE / "target/sbom" / target / (binary + ".cdx.json")
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(document)
                say("%s %s: %s, sha256 %s, SBOM sha256 %s" % (target, binary, shape, digest, sha256(document)))
    except Exception as error:   # fail closed on anything, with the prefix on every line
        say("FAILED: %s: %s" % (type(error).__name__, error))
        return 1
    say("passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
