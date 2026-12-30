//! Outside tests for I05 v5 (HE-003A4), group 5: starts on journals that are already there. The expected values come
//! from the text of contracts/i05-v5/README.md; the section stands above each test.
mod file_support;
mod outside_support;
mod policy_support;
mod support;

use std::collections::BTreeSet;

use effect_gate::file_store::{journal_name, marker_name, INDEX_NAME};
use effect_gate::{frame, status as exit_status};
use effect_gate::{Gate, GateError, PolicyGate};
use file_support::Place;
use outside_support::*;
use support::{field, load, show};

const NONCE: &str = "run-one";

/// `run-one` with seven cases of one manifest each. The wire does not know the last two names; section 2 accepts them,
/// and a BIND record does not name its case.
const SEVEN: [&str; 7] = [
    WIRE_CASES[0],
    WIRE_CASES[1],
    WIRE_CASES[2],
    WIRE_CASES[3],
    WIRE_CASES[4],
    "SIXTH_CASE",
    "SEVENTH_CASE",
];

fn seven() -> Spec {
    let mut items = Vec::new();
    let mut cases = Vec::new();
    for (index, id) in SEVEN.iter().enumerate() {
        let own = digest(0x5000 + index as u64);
        items.push(item(&own, "Pod", SPACE, &format!("pod-{index}")));
        cases.push(case(id, 0x900 + index as u64, &[own.as_str()]));
    }
    spec(GEN_A, items, vec![run(NONCE, 1, cases)])
}

/// A place whose journal file and index entry of GEN_A are there; the journal is empty.
fn prepared(name: &str) -> Place {
    let place = Place::fresh("outside-starts", name);
    drop(place.stores(GEN_A, None));
    place
}

fn write_journal(place: &Place, bytes: &[u8]) {
    std::fs::write(place.file(&journal_name(GEN_A)), bytes).expect("the journal is written");
}

/// The state after a restart, or `MISFIT` when a record does not fit the configuration.
fn start(spec: &Spec, place: &Place, context: &str) -> String {
    match Drive::again(spec, place.stores(&spec.generation, None)) {
        Ok((_, state)) => state,
        Err(GateError::JournalMisfit) => "MISFIT".to_string(),
        Err(other) => panic!("{context}: another refusal: {other:?}"),
    }
}

/// The case's BIND, one armed action and its seal.
fn sealed_case(spec: &Spec, index: usize) -> Vec<String> {
    let id = SEVEN[index];
    let manifest = spec.case_of(NONCE, id).manifests[0].clone();
    vec![bind_record(spec, NONCE, id, index as u64 + 1), arm_record(1, &manifest), sealed_record(1)]
}

// The form of the records.

struct Forms {
    rows: Vec<(bool, String)>,
}

impl Forms {
    fn new() -> Forms {
        Forms { rows: Vec::new() }
    }

    /// Puts each value in the place of `@` in the record's text.
    fn put(&mut self, whole: bool, record: &str, values: &[String]) {
        for value in values {
            self.rows.push((whole, record.replace('@', value)));
        }
    }

    fn whole(&mut self, record: &str, values: &[&str]) {
        self.put(true, record, &strings(values));
    }

    fn torn(&mut self, record: &str, values: &[&str]) {
        self.put(false, record, &strings(values));
    }

    fn number(&mut self, record: &str) {
        self.whole(record, &["1", "2", "255", "256"]);
        self.torn(record, &["0", "257", "-1", "\"1\"", "true", "null", "1.0", "[1]"]);
    }

    fn hex(&mut self, record: &str) {
        let whole = ["0".repeat(64), "f".repeat(64), "0123456789abcdef".repeat(4)];
        self.put(true, record, &whole.map(|sign| format!("\"{sign}\"")));
        let torn = [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            format!("A{}", "a".repeat(63)),
            format!("g{}", "a".repeat(63)),
            format!("sha256:{}", "a".repeat(64)),
        ];
        self.put(false, record, &torn.map(|sign| format!("\"{sign}\"")));
        self.torn(record, &["null", "1"]);
    }

    fn digest(&mut self, record: &str) {
        let whole = ["0".repeat(64), "f".repeat(64)];
        self.put(true, record, &whole.map(|sign| format!("\"sha256:{sign}\"")));
        let torn = [
            String::new(),
            "a".repeat(64),
            format!("sha256:{}", "a".repeat(63)),
            format!("sha256:{}", "a".repeat(65)),
            format!("sha256:{}", "A".repeat(64)),
            format!("SHA256:{}", "a".repeat(64)),
            format!("sha512:{}", "a".repeat(64)),
        ];
        self.put(false, record, &torn.map(|sign| format!("\"{sign}\"")));
        self.torn(record, &["1"]);
    }

    /// A text of 1 to `most` signs out of letters and digits, and hyphens where `hyphen` says so.
    fn signs(&mut self, record: &str, most: usize, hyphen: bool) {
        let whole = ["0".to_string(), "Z".to_string(), "a".repeat(most)];
        self.put(true, record, &whole.map(|sign| format!("\"{sign}\"")));
        let torn = [String::new(), "a".repeat(most + 1), "a_b".to_string(), "a.b".to_string(), "a b".to_string()];
        self.put(false, record, &torn.map(|sign| format!("\"{sign}\"")));
        self.put(hyphen, record, &["\"a-b\"".to_string()]);
        self.torn(record, &["1"]);
    }

    /// Each row alone, and in a journal between a BIND that fits and a BIND that fits no case: a whole record lets the
    /// start compare and refuse, a torn one makes it HELD without a comparison (section 5.2).
    fn check(&self, name: &str) {
        let spec = seven();
        let place = prepared(name);
        let good = bind_record(&spec, NONCE, SEVEN[0], 1);
        let misfit = raw_bind(2, "run-nobody", &[], &[]);
        for (whole, record) in &self.rows {
            let decoded = frame::decode_record(record.as_bytes()).is_some();
            assert_eq!(decoded, *whole, "the form alone, whole is {whole}: {record}");
            write_journal(&place, &entries(&[good.clone(), record.clone(), misfit.clone()]));
            let want = if *whole { "MISFIT" } else { "HELD" };
            assert_eq!(start(&spec, &place, record), want, "in a journal, whole is {whole}: {record}");
        }
        place.remove();
    }

    /// The kinds that have a whole row and a torn row.
    fn kinds(&self) -> BTreeSet<String> {
        let kind = |record: &String| record.split('"').nth(1).unwrap_or("").to_string();
        let whole: BTreeSet<String> = self.rows.iter().filter(|row| row.0).map(|row| kind(&row.1)).collect();
        let torn: BTreeSet<String> = self.rows.iter().filter(|row| !row.0).map(|row| kind(&row.1)).collect();
        whole.intersection(&torn).cloned().collect()
    }
}

const ANSWER: &str = "\"sha256:8888888888888888888888888888888888888888888888888888888888888888\"";

/// The details of a delivered answer with one open place.
fn delivered(status: &str, uid: &str, version: &str, digest: &str) -> String {
    format!(
        "{{\"httpStatus\":{status},\"observedResourceVersion\":{version},\"observedUid\":{uid},\
         \"resultDigest\":{digest}}}"
    )
}

/// The rows that `TERMINAL` and `WRITE_TERMINAL` share; `head` goes up to the classification, with `@` for it.
fn details(forms: &mut Forms, head: &str, aborted: &[&str], not_aborted: &[&str]) {
    let given = head.replace('@', "\"DELIVERED_RESULT\"");
    let lost = head.replace('@', "\"IO_AMBIGUOUS\"");
    let open = format!("{given}{}]", delivered("@", "null", "null", ANSWER));
    forms.whole(&open, &["100", "404", "599"]);
    forms.torn(&open, &["99", "600", "null", "\"200\"", "200.0", "true"]);
    let open = format!("{given}{}]", delivered("200", "@", "null", ANSWER));
    forms.whole(&open, &["null"]);
    forms.signs(&open, 128, true);
    let open = format!("{given}{}]", delivered("200", "null", "@", ANSWER));
    forms.whole(&open, &["null"]);
    forms.signs(&open, 64, false);
    let open = format!("{given}{}]", delivered("200", "null", "null", "@"));
    forms.digest(&open);
    forms.torn(&open, &["null"]);
    let unknown = format!("{lost}{{\"httpStatus\":@,\"resultDigest\":{ANSWER}}}]");
    forms.whole(&unknown, &["100", "200", "399", "408", "500", "599"]);
    forms.torn(&unknown, &["99", "400", "404", "407", "409", "499", "600", "null"]);
    forms.digest(&format!("{lost}{{\"httpStatus\":500,\"resultDigest\":@}}]"));
    let ended = format!("{lost}{{\"aborted\":\"@\"}}]");
    forms.whole(&ended, aborted);
    forms.torn(&ended, not_aborted);
    forms.whole(&format!("{lost}@]"), &["{}"]);
    let full = delivered("200", "null", "null", ANSWER);
    let two = format!("{{\"httpStatus\":500,\"resultDigest\":{ANSWER}}}");
    let mixed = format!("{{\"aborted\":\"UPSTREAM_TIMEOUT\",\"httpStatus\":500,\"resultDigest\":{ANSWER}}}");
    forms.torn(&format!("{lost}@]"), &[full.as_str(), mixed.as_str(), "[]", "null", "{\"httpStatus\":500}"]);
    forms.torn(&format!("{given}@]"), &["{}", two.as_str(), "{\"aborted\":\"UPSTREAM_TIMEOUT\"}", "null"]);
    let more = full.replace("}", ",\"size\":1}");
    forms.torn(&format!("{given}@]"), &[more.as_str()]);
    for class in ["\"NOT_FORWARDED\"", "\"delivered_result\"", "null"] {
        forms.torn(&format!("{}@]", head.replace('@', class)), &[full.as_str(), "{}"]);
    }
}

// Section 6, the first eight of I05's kinds: BIND, ARM, CONSUMED, TERMINAL, SEALED, DENIED, EXPIRED, LATE_UPSTREAM.
fn action_kinds() -> Forms {
    let mut forms = Forms::new();
    let id = "a".repeat(64);
    let some = digest(1);
    forms.hex(&format!("[\"BIND\",@,\"n\",\"{some}\",[],[]]"));
    let nonce = format!("[\"BIND\",\"{id}\",\"@\",\"{some}\",[],[]]");
    let longest = "z".repeat(63);
    let too_long = "z".repeat(64);
    forms.whole(&nonce, &["a", "0", "a.-", "9-z.0", longest.as_str()]);
    forms.torn(&nonce, &["", "-a", ".a", "A", "aB", "a_b", "a/b", too_long.as_str()]);
    forms.digest(&format!("[\"BIND\",\"{id}\",\"n\",@,[],[]]"));
    forms.digest(&format!("[\"BIND\",\"{id}\",\"n\",\"{some}\",[@],[]]"));
    let digests = format!("[\"BIND\",\"{id}\",\"n\",\"{some}\",@,[]]");
    let two = format!("[\"{}\",\"{}\"]", digest(2), digest(1));
    let twice = format!("[\"{some}\",\"{some}\"]");
    // The order and a digest that stands twice belong to the comparison, not to the form (section 5.3).
    forms.whole(&digests, &["[]", two.as_str(), twice.as_str()]);
    forms.torn(&digests, &["null", "{}", "[null]", "\"\""]);
    let names = format!("[\"BIND\",\"{id}\",\"n\",\"{some}\",[],@]");
    forms.whole(&names, &["[\"Pod/a/b\"]", "[\"Service/a/b\",\"ConfigMap/a/b\"]", "[\"Pod/a/b\",\"Pod/a/b\"]"]);
    forms.torn(&names, &["[\"Secret/a/b\"]", "[\"pod/a/b\"]", "[\"Pod//b\"]", "[\"Pod/a/\"]", "[\"/a/b\"]"]);
    forms.torn(&names, &["[\"Pod/a\"]", "[\"Pod/a/b/c\"]", "[\"\"]", "[1]", "null"]);
    forms.torn("[\"BIND\",@]", &["1"]);
    forms.torn(&format!("[\"BIND\",\"{id}\",\"n\",\"{some}\",[]@]"), &["", ",[],[]", ",[],\"KUBERNETES_SMOKE\""]);

    forms.number(&format!("[\"ARM\",@,\"GET\",\"{some}\",null,\"{some}\"]"));
    let verb = format!("[\"ARM\",1,@,\"{some}\",null,\"{some}\"]");
    forms.whole(&verb, &["\"GET\"", "\"CREATE\""]);
    forms.torn(&verb, &["\"DELETE\"", "\"PATCH\"", "\"get\"", "\"\"", "null"]);
    forms.digest(&format!("[\"ARM\",1,\"GET\",@,null,\"{some}\"]"));
    forms.digest(&format!("[\"ARM\",1,\"GET\",\"{some}\",null,@]"));
    let delete = format!("[\"ARM\",1,\"DELETE\",\"{some}\",@,\"{some}\"]");
    forms.signs(&delete, 128, true);
    forms.torn(&delete, &["null"]);
    for verb in ["GET", "CREATE"] {
        forms.torn(&format!("[\"ARM\",1,\"{verb}\",\"{some}\",@,\"{some}\"]"), &["\"a\"", "\"\""]);
    }
    forms.torn(&format!("[\"ARM\",1,\"GET\",\"{some}\",null@]"), &["", ",null"]);

    for kind in ["CONSUMED", "DENIED", "LATE_UPSTREAM"] {
        forms.number(&format!("[\"{kind}\",@]"));
        forms.torn(&format!("[\"{kind}\"@]"), &["", ",1,1", ",1,null"]);
    }

    forms.number(&format!("[\"TERMINAL\",@,\"IO_AMBIGUOUS\",false,{{}}]"));
    let others = ["WRITER_CHANNEL_LOST", "WRITER_PEER_DEVIATION", "WRITER_PROTOCOL_FAILURE", "OTHER", ""];
    details(&mut forms, "[\"TERMINAL\",1,@,false,", &["UPSTREAM_TIMEOUT"], &others);
    let admitted = "[\"TERMINAL\",1,\"IO_AMBIGUOUS\",@,{}]";
    forms.whole(admitted, &["true", "false"]);
    forms.torn(admitted, &["0", "1", "null", "\"true\""]);
    forms.torn("[\"TERMINAL\",1,\"IO_AMBIGUOUS\",false@]", &["", ",{},{}"]);

    forms.number("[\"SEALED\",@,\"DELIVERED_RESULT\",false]");
    for admitted in ["true", "false"] {
        let class = format!("[\"SEALED\",1,\"@\",{admitted}]");
        forms.whole(&class, &["NOT_FORWARDED", "DELIVERED_RESULT", "IO_AMBIGUOUS"]);
        forms.torn(&class, &["DENIED", "FORWARDED", ""]);
    }
    forms.torn("[\"SEALED\",1,\"NOT_FORWARDED\"@]", &["", ",0", ",1", ",null", ",false,{}"]);

    forms.hex("[\"EXPIRED\",@]");
    forms.torn("[\"EXPIRED\"@]", &["", &format!(",\"{id}\",1")]);
    forms
}

// Section 6, I05's other six kinds and the pairs of INVALIDATED.
fn state_kinds() -> Forms {
    let mut forms = Forms::new();
    for reason in ["REVOCATION", "EXPIRY", "PEER_FAILURE", "OBSERVATION_FAILURE"] {
        let record = format!("[\"INVALIDATED\",\"{reason}\",\"@\"]");
        forms.whole(&record, &["INVALIDATED"]);
        forms.torn(&record, &["HELD", "CLOSED", "ACTIVE"]);
    }
    forms.whole("[\"INVALIDATED\",\"STORAGE_FAILURE\",\"@\"]", &["INVALIDATED", "HELD"]);
    forms.torn("[\"INVALIDATED\",\"STORAGE_FAILURE\",\"@\"]", &["CLOSED", ""]);
    let mut held = strings(&[
        "RECONCILIATION_REQUIRED",
        "PEER_LOST",
        "PEER_CHANGED",
        "PEER_QUALIFICATION_MISMATCH",
        "WRITER_PEER_DEVIATION",
        "RESPONSE_OUT_OF_BOUNDS",
        "ANSWER_LATE",
        "DIRECTION",
        "CHAIN_BROKEN",
        "GENERATION_MISMATCH",
        "OPENING_FRAME_REQUIRED",
        "CHALLENGE_MISMATCH",
    ]);
    for number in 0..=7 {
        held.push(format!("F0{number}_INVALID_FRAME"));
    }
    forms.put(true, "[\"INVALIDATED\",\"@\",\"HELD\"]", &held);
    forms.put(false, "[\"INVALIDATED\",\"@\",\"INVALIDATED\"]", &held);
    for state in ["INVALIDATED", "HELD", "CLOSED"] {
        let record = format!("[\"INVALIDATED\",\"@\",\"{state}\"]");
        forms.torn(&record, &["NORMAL_DRAIN", "F08_INVALID_FRAME", "OTHER", ""]);
    }
    forms.torn("[\"INVALIDATED\",\"REVOCATION\"@]", &["", ",\"INVALIDATED\",null"]);

    forms.whole("[\"CLOSED\",\"NORMAL_DRAIN\",\"@\"]", &["CLOSED", "HELD"]);
    forms.torn("[\"CLOSED\",\"NORMAL_DRAIN\",\"@\"]", &["INVALIDATED", "ACTIVE", ""]);
    forms.torn("[\"CLOSED\",\"@\",\"CLOSED\"]", &["REVOCATION", "EXPIRY", "STORAGE_FAILURE", ""]);
    forms.torn("[\"CLOSED\",\"NORMAL_DRAIN\"@]", &["", ",\"CLOSED\",1"]);

    forms.whole("[\"DRAIN_STARTED\"@]", &[""]);
    forms.torn("[\"DRAIN_STARTED\"@]", &[",1", ",null", ",[]"]);
    for kind in ["DRAINED", "RESTARTED"] {
        let record = format!("[\"{kind}\",\"@\"]");
        forms.whole(&record, &["CLOSED", "INVALIDATED", "HELD"]);
        forms.torn(&record, &["ACTIVE", "DRAINING", "INSPECTING", "closed", ""]);
        forms.torn(&format!("[\"{kind}\"@]"), &["", ",null", ",\"HELD\",\"HELD\""]);
    }
    forms.whole("[\"CHANNEL_ENDED\",\"@\"]", &["BEFORE_FIRST_FRAME", "ORDERLY"]);
    forms.torn("[\"CHANNEL_ENDED\",\"@\"]", &["LOST", "orderly", ""]);
    forms.torn("[\"CHANNEL_ENDED\"@]", &["", ",\"ORDERLY\",1"]);
    forms
}

// Section 6, the policy writer's eight kinds.
fn policy_kinds() -> Forms {
    let mut forms = Forms::new();
    forms.hex("[\"MAINT_REQUESTED\",@]");
    forms.torn("[\"MAINT_REQUESTED\"@]", &[""]);
    forms.whole("[\"MAINT_OPEN\",\"@\"]", &["CLOSED", "INVALIDATED"]);
    forms.torn("[\"MAINT_OPEN\",\"@\"]", &["HELD", "ACTIVE", ""]);
    forms.whole("[\"MAINT_HELD\",\"@\"]", &["HELD"]);
    forms.torn("[\"MAINT_HELD\",\"@\"]", &["CLOSED", "INVALIDATED", ""]);

    let some = digest(1);
    let tail = format!("\"v1\",\"Role\",\"space\",\"name\",\"{some}\",null]");
    forms.number(&format!("[\"WRITE_FORWARDED\",@,\"CREATE\",{tail}"));
    forms.torn(&format!("[\"WRITE_FORWARDED\",1,\"@\",{tail}"), &["GET", "PATCH", "create", ""]);
    forms.torn(&format!("[\"WRITE_FORWARDED\",1,\"CREATE\",@,\"Role\",\"s\",\"n\",\"{some}\",null]"), &["null", "1"]);
    forms.torn(&format!("[\"WRITE_FORWARDED\",1,\"CREATE\",\"v1\",@,\"s\",\"n\",\"{some}\",null]"), &["null", "1"]);
    let third = format!("[\"WRITE_FORWARDED\",1,\"CREATE\",\"v1\",\"Role\",@,\"n\",\"{some}\",null]");
    forms.whole(&third, &["null", "\"space\""]);
    forms.torn(&third, &["1", "false"]);
    forms.torn(&format!("[\"WRITE_FORWARDED\",1,\"CREATE\",\"v1\",\"Role\",\"s\",@,\"{some}\",null]"), &["null", "1"]);
    forms.digest("[\"WRITE_FORWARDED\",1,\"CREATE\",\"v1\",\"Role\",\"s\",\"n\",@,null]");
    let prior = |digest: &str, version: &str, uid: &str| {
        format!("{{\"projectionDigest\":{digest},\"resourceVersion\":{version},\"uid\":{uid}}}")
    };
    let quoted = format!("\"{some}\"");
    let last = format!("[\"WRITE_FORWARDED\",1,\"UPDATE\",\"v1\",\"Role\",\"s\",\"n\",\"{some}\",");
    forms.digest(&format!("{last}{}]", prior("@", "\"1\"", "\"u\"")));
    forms.signs(&format!("{last}{}]", prior(&quoted, "@", "\"u\"")), 64, false);
    forms.signs(&format!("{last}{}]", prior(&quoted, "\"1\"", "@")), 128, true);
    forms.torn(&format!("{last}{}]", prior("@", "\"1\"", "\"u\"")), &["null"]);
    forms.torn(&format!("{last}{}]", prior(&quoted, "@", "\"u\"")), &["null"]);
    forms.torn(&format!("{last}{}]", prior(&quoted, "\"1\"", "@")), &["null"]);
    let less = format!("{{\"projectionDigest\":{quoted},\"uid\":\"u\"}}");
    let more = prior(&quoted, "\"1\"", "\"u\",\"verb\":\"UPDATE\"");
    forms.torn(&format!("{last}@]"), &["{}", "[]", less.as_str(), more.as_str()]);
    let delete = last.replace("UPDATE", "DELETE");
    forms.whole(&format!("{delete}@]"), &[prior(&quoted, "\"1\"", "\"u\"").as_str()]);

    forms.number("[\"WRITE_TERMINAL\",@,\"IO_AMBIGUOUS\",{}]");
    let aborted = ["WRITER_CHANNEL_LOST", "WRITER_PEER_DEVIATION", "WRITER_PROTOCOL_FAILURE", "UPSTREAM_TIMEOUT"];
    details(&mut forms, "[\"WRITE_TERMINAL\",1,@,", &aborted, &["PEER_LOST", "OTHER", ""]);
    forms.torn("[\"WRITE_TERMINAL\",1,\"IO_AMBIGUOUS\"@]", &["", ",false,{}", ",{},{}"]);

    let every: Vec<String> = (1..=256).map(|number| number.to_string()).collect();
    let every = format!("[{}]", every.join(","));
    forms.whole("[\"MAINT_ENDED\",\"@\",0,[]]", &["WRITE_END", "SESSION_ENDED", "SESSION_FATAL"]);
    forms.torn("[\"MAINT_ENDED\",\"@\",0,[]]", &["ENDED", "FATAL", ""]);
    forms.whole("[\"MAINT_ENDED\",\"WRITE_END\",@,[]]", &["0", "1", "256"]);
    forms.torn("[\"MAINT_ENDED\",\"WRITE_END\",@,[]]", &["-1", "257", "null", "false", "0.0", "\"0\""]);
    let numbers = "[\"MAINT_ENDED\",\"SESSION_FATAL\",256,@]";
    forms.whole(numbers, &["[]", "[1]", "[256]", "[1,256]", every.as_str()]);
    forms.torn(numbers, &["[0]", "[257]", "[0,1]", "[256,257]", "[2,1]", "[1,1]", "[1,3,2]", "[\"1\"]", "null"]);
    forms.torn("[\"MAINT_ENDED\",\"WRITE_END\",0@]", &["", ",[],[]"]);

    forms.whole("[\"WRITER_SESSION_ENDED\",\"@\"]", &["ENDED", "FATAL"]);
    forms.torn("[\"WRITER_SESSION_ENDED\",\"@\"]", &["SESSION_ENDED", "ended", ""]);
    forms.number("[\"WRITE_LATE_UPSTREAM\",@]");
    forms.torn("[\"WRITE_LATE_UPSTREAM\"@]", &["", ",1,1"]);
    forms
}

// Section 6: the ranges of the kinds that carry an executionId or an action number.
#[test]
fn the_form_of_the_action_records() {
    action_kinds().check("action-records");
}

// Section 6: the ranges of the kinds that carry a state, a reason or an end.
#[test]
fn the_form_of_the_state_records() {
    state_kinds().check("state-records");
}

// Section 6: the ranges of the policy writer's kinds.
#[test]
fn the_form_of_the_policy_records() {
    policy_kinds().check("policy-records");
}

// Section 6: "There are 22 kinds and no other." The three tables above have a whole and a torn row for each of them.
#[test]
fn the_tables_hold_every_kind() {
    let mut kinds = action_kinds().kinds();
    kinds.extend(state_kinds().kinds());
    kinds.extend(policy_kinds().kinds());
    let want = [
        "ARM", "BIND", "CHANNEL_ENDED", "CLOSED", "CONSUMED", "DENIED", "DRAINED", "DRAIN_STARTED", "EXPIRED",
        "INVALIDATED", "LATE_UPSTREAM", "MAINT_ENDED", "MAINT_HELD", "MAINT_OPEN", "MAINT_REQUESTED", "RESTARTED",
        "SEALED", "TERMINAL", "WRITER_SESSION_ENDED", "WRITE_FORWARDED", "WRITE_LATE_UPSTREAM", "WRITE_TERMINAL",
    ];
    let want: BTreeSet<String> = want.iter().map(|kind| kind.to_string()).collect();
    assert_eq!(kinds, want, "the kinds with a whole and a torn row");
}

// Section 5.3 and section 6: another kind, another shape and another spelling of a right record are torn.
#[test]
fn another_spelling_is_torn() {
    let mut forms = Forms::new();
    forms.torn("[\"@\"]", &["TORN", "MARKER", "BOUND", "drain_started", " DRAIN_STARTED", ""]);
    forms.torn("[\"@\",1]", &["TORN", "RELEASED", "consumed", "WRITE_SEALED"]);
    forms.torn("@", &["[]", "{}", "null", "1", "\"DRAIN_STARTED\"", "[[\"DRAIN_STARTED\"]]", "{\"CONSUMED\":1}"]);
    forms.whole("@", &["[\"CONSUMED\",1]", "[\"DRAIN_STARTED\"]"]);
    forms.torn("@", &["[ \"CONSUMED\",1]", "[\"CONSUMED\", 1]", "[\"CONSUMED\",1] ", " [\"CONSUMED\",1]"]);
    forms.torn("@", &["[\"CONSUMED\",1]\n","[\"CONSUMED\",1.0]", "[\"CONSUMED\",1e0]", "[\"CONSUMED\",01]"]);
    forms.torn("@", &["[\"\\u0043ONSUMED\",1]", "[\"CONSUMED\",1", "[\"CONSUMED\",1][\"CONSUMED\",1]"]);
    let turned = format!("[\"TERMINAL\",1,\"IO_AMBIGUOUS\",false,{{\"resultDigest\":{ANSWER},\"httpStatus\":500}}]");
    let right = format!("[\"TERMINAL\",1,\"IO_AMBIGUOUS\",false,{{\"httpStatus\":500,\"resultDigest\":{ANSWER}}}]");
    let blank = right.replace("500,", "500, ");
    let double = right.replace("500,", "500,\"httpStatus\":500,");
    forms.torn("@", &[turned.as_str(), blank.as_str(), double.as_str()]);
    forms.whole("@", &[right.as_str()]);
    forms.check("spelling");
}

/// Journals of whole records of which one does not fit (section 5.2).
fn misfits(spec: &Spec) -> Vec<(&'static str, Vec<String>)> {
    let bind_of = |index: usize, number: u64| bind_record(spec, NONCE, SEVEN[index], number);
    let digest_of = |index: usize| spec.case_of(NONCE, SEVEN[index]).manifests[0].clone();
    let name_of = |index: usize| spec.identity_of(&digest_of(index));
    let crossed = raw_bind(3, NONCE, &[digest_of(2)], &[name_of(3)]);
    let both = raw_bind(3, NONCE, &[digest_of(2), digest_of(3)], &[name_of(2), name_of(3)]);
    let none = raw_bind(3, NONCE, &[], &[]);
    let nobody = raw_bind(3, "run-nobody", &[digest_of(2)], &[name_of(2)]);
    vec![
        ("(Ba) the digests of one case and the identities of another", vec![bind_of(0, 1), bind_of(1, 2), crossed]),
        ("(Ba) the manifests of two cases", vec![bind_of(0, 1), bind_of(1, 2), both]),
        ("(Ba) no manifest, and no case is empty", vec![bind_of(0, 1), none]),
        ("(Ba) a nonce that is not signed", vec![bind_of(0, 1), nobody]),
        ("(Bb) the first of three cases again", vec![bind_of(0, 1), bind_of(1, 2), bind_of(2, 3), bind_of(0, 4)]),
        ("(Bc) the first executionId again", vec![bind_of(0, 1), bind_of(1, 2), bind_of(2, 3), bind_of(3, 1)]),
        ("ARM of the case before", vec![bind_of(0, 1), bind_of(1, 2), arm_record(1, &digest_of(0))]),
        ("ARM of the case after", vec![bind_of(0, 1), arm_record(1, &digest_of(1)), bind_of(1, 2)]),
        ("ARM before the first BIND", vec![arm_record(1, &digest_of(0)), bind_of(0, 1)]),
        ("EXPIRED of the case before", vec![bind_of(0, 1), bind_of(1, 2), expired_record(1)]),
        ("EXPIRED of the case after", vec![bind_of(0, 1), expired_record(2), bind_of(1, 2)]),
        ("a misfit before an end that would be CLOSED", vec![bind_of(0, 1), bind_of(0, 2), CLOSED.to_string()]),
    ]
}

// Section 5.2: a record that does not fit refuses the start before a record or the marker is written, so both folders
// stay as they are byte for byte; a second start gives the same; the marker does not change it.
#[test]
fn a_misfit_leaves_both_folders() {
    let spec = seven();
    for marked in [false, true] {
        let place = prepared(if marked { "misfit-marked" } else { "misfit" });
        if marked {
            let marker = frame::marker_payload(GEN_A, "STORAGE_FAILURE");
            let marker = frame::encode(&marker, frame::COMMITTED).expect("a marker");
            std::fs::write(place.marker_file(&marker_name(GEN_A)), marker).expect("the marker is written");
        }
        for (what, records) in misfits(&spec) {
            write_journal(&place, &entries(&records));
            let before = (folder(&place.journal), folder(&place.marker));
            for turn in ["first", "second"] {
                let context = format!("{what}, marker {marked}, {turn} start");
                assert_eq!(start(&spec, &place, &context), "MISFIT", "{context}");
                assert!((folder(&place.journal), folder(&place.marker)) == before, "{context}: a folder changed");
            }
        }
        place.remove();
    }
}

// Section 5.1 and 5.2: the refusal has the program's status 27 and its own text; a journal that fits starts with the
// same configuration. The gate of the program is the one with the policy writer.
#[test]
fn a_misfit_gives_status_27() {
    let mut spec = seven();
    spec.extra = ",\"policyWriter\":{\"apiserverAuthority\":\"127.0.0.1:6443\",\
                  \"qualificationNamespace\":\"planeon-qual\"}"
        .to_string();
    assert_eq!(exit_status::JOURNAL_MISFIT, 27, "the status of its own");
    assert_eq!(effect_gate::JOURNAL_MISFIT, "a journal record does not fit the signed configuration", "the text");
    let kinds = load(policy_support::KINDS);
    let document = spec.value();
    let place = prepared("status");
    for (what, records) in misfits(&spec) {
        write_journal(&place, &entries(&records));
        let before = (folder(&place.journal), folder(&place.marker));
        match PolicyGate::open(&document, &kinds, place.stores(GEN_A, None)) {
            Ok(_) => panic!("{what}: the start is not refused"),
            Err(error) => assert_eq!(exit_status::gate_open(&error), 27, "{what}: {error:?}"),
        }
        assert!((folder(&place.journal), folder(&place.marker)) == before, "{what}: a folder changed");
    }
    write_journal(&place, &entries(&sealed_case(&spec, 0)));
    if let Err(error) = PolicyGate::open(&document, &kinds, place.stores(GEN_A, None)) {
        panic!("a journal that fits is refused: {error:?}");
    }
    place.remove();
}

// Section 5.2: "Nobody can bind or write in that generation any more; a new generation can start." And section 5.1: the
// record that did not fit still blocks its executionId, its nonce and its manifests there.
#[test]
fn after_a_misfit_a_new_generation_starts() {
    let spec = seven();
    let place = prepared("misfit-then-new");
    let first = bind_record(&spec, NONCE, SEVEN[0], 1);
    let nobody = raw_bind(2, "run-nobody", &[digest(0x99)], &["Pod/planeon-qual/lost".to_string()]);
    write_journal(&place, &entries(&[first, nobody]));
    assert_eq!(start(&spec, &place, "the old generation"), "MISFIT", "the old generation");
    let items = vec![item(&digest(0x99), "Pod", SPACE, "new"), item(&digest(0x9a), "Pod", SPACE, "free")];
    let runs = vec![
        run("run-nobody", 1, vec![case(SEVEN[1], 0x901, &[])]),
        run("run-lost", 2, vec![case(SEVEN[1], 0x902, &[digest(0x99).as_str()])]),
        run("run-free", 3, vec![case(SEVEN[1], 0x903, &[digest(0x9a).as_str()])]),
    ];
    let later = self::spec(GEN_B, items, runs);
    let mut drive = Drive::first(&later, place.stores(GEN_B, None));
    drive.refused(&bind(&later, "run-nobody", SEVEN[1], 3), "EXECUTION_REPLAY", "the nonce of the misfit");
    drive.refused(&bind(&later, "run-lost", SEVEN[1], 3), "MANIFEST_REUSED", "the manifest of the misfit");
    drive.refused(&bind(&later, "run-free", SEVEN[1], 2), "EXECUTION_REPLAY", "the executionId of the misfit");
    assert_eq!(drive.ask(&bind(&later, "run-free", SEVEN[1], 3), "free"), "OK", "a new nonce binds");
    drop(drive);
    place.remove();
}

/// The entry of a record with one changed sign inside its text: the entry's own digest no longer agrees.
fn damaged(record: &str) -> Vec<u8> {
    let mut bytes = entry(record);
    let size = record.len();
    let at = bytes.windows(size).position(|part| part == record.as_bytes()).unwrap_or(0) + size / 2;
    bytes[at] ^= 1;
    bytes
}

// Section 5.2 and 5.5: a torn record makes the start HELD, wherever it stands and whichever record it was, also beside
// a record that does not fit.
#[test]
fn a_torn_record_is_held() {
    let spec = seven();
    let place = prepared("torn");
    let mut records = sealed_case(&spec, 0);
    records.extend(sealed_case(&spec, 1));
    records.push(CLOSED.to_string());
    write_journal(&place, &entries(&records));
    assert_eq!(start(&spec, &place, "whole"), "CLOSED", "the whole journal");
    for torn in 0..records.len() {
        for misfit in [false, true] {
            let mut bytes = Vec::new();
            for (index, record) in records.iter().enumerate() {
                bytes.extend(if index == torn { damaged(record) } else { entry(record) });
            }
            if misfit {
                bytes.extend(entry(&raw_bind(9, "run-nobody", &[], &[])));
            }
            write_journal(&place, &bytes);
            let context = format!("record {torn} is damaged, a misfit after it: {misfit}");
            assert_eq!(start(&spec, &place, &context), "HELD", "{context}");
            assert_eq!(start(&spec, &place, &context), "HELD", "{context}, the start after it");
        }
    }
    let last = entry(CLOSED).len();
    let whole = entries(&records);
    for cut in [1, last / 2, last - 1] {
        write_journal(&place, &whole[..whole.len() - cut]);
        let context = format!("the last record lacks its last {cut} bytes");
        assert_eq!(start(&spec, &place, &context), "HELD", "{context}");
    }
    place.remove();
}

// Section 5.1: what a first start is. The journal file, the index entry, an empty journal and no marker: if one of them
// is not so, it is a restart, which `create` refuses and `open` answers with HELD and one RESTARTED record.
#[test]
fn a_first_start_and_a_restart() {
    let spec = seven();
    let fresh = Place::fresh("outside-starts", "first");
    let stores = fresh.stores(GEN_A, None);
    assert!(stores.journal_created(), "this start made the journal file");
    assert!(stores.indexed_now(), "this start made the index entry");
    assert!(!stores.marker_file_exists(), "there is no marker");
    let drive = Drive::first(&spec, stores);
    assert!(drive.journal().is_empty(), "a first start writes no record");
    drop(drive);
    fresh.remove();

    for (number, what) in ["an empty journal", "no journal", "no index entry", "a marker alone"].iter().enumerate() {
        for create in [true, false] {
            let place = if number == 3 {
                Place::fresh("outside-starts", "marker-alone")
            } else {
                prepared(&format!("restart-{number}"))
            };
            match number {
                0 => {}
                1 => std::fs::remove_file(place.file(&journal_name(GEN_A))).expect("the journal goes"),
                2 => std::fs::remove_file(place.file(INDEX_NAME)).expect("the index goes"),
                _ => {
                    let marker = frame::marker_payload(GEN_A, "STORAGE_FAILURE");
                    let marker = frame::encode(&marker, frame::COMMITTED).expect("a marker");
                    std::fs::write(place.marker_file(&marker_name(GEN_A)), marker).expect("the marker");
                }
            }
            let stores = place.stores(GEN_A, None);
            if create {
                match Gate::create(spec.config(), stores) {
                    Err(GateError::NotFresh) => {}
                    Err(other) => panic!("{what}: another refusal: {other:?}"),
                    Ok(_) => panic!("{what}: taken as a first start"),
                }
            } else {
                let (drive, state) = Drive::again(&spec, stores).expect("a restart");
                assert_eq!(state, "HELD", "{what}");
                assert_eq!(drive.journal(), vec!["[\"RESTARTED\",\"HELD\"]".to_string()], "{what}: the journal");
                let marker = show(field(&drive.snapshot(), "failureMarker"));
                let want = if number == 3 { format!("[[\"{GEN_A}\",\"STORAGE_FAILURE\"]]") } else { "[]".to_string() };
                assert_eq!(marker, want, "{what}: the marker");
            }
            place.remove();
        }
    }
}

// Section 5.1, the file store's rule: a generation that is not the index's last entry does not start again; the journal
// of an earlier indexed generation must be there and have no more than 64 MiB.
#[test]
fn the_index_and_the_earlier_journals() {
    let place = prepared("index");
    drop(place.stores(GEN_B, None));
    assert_eq!(place.index(), vec![GEN_A.to_string(), GEN_B.to_string()], "the order of the generations");
    assert!(place.open(GEN_A, None).is_err(), "the earlier generation starts again");
    assert!(place.open(GEN_B, None).is_ok(), "the last generation starts again");
    let earlier = place.file(&journal_name(GEN_A));
    let file = std::fs::OpenOptions::new().write(true).open(&earlier).expect("the earlier journal opens");
    file.set_len(64 * 1024 * 1024 + 1).expect("the earlier journal grows");
    drop(file);
    assert!(place.open(GEN_B, None).is_err(), "the earlier journal has more than 64 MiB");
    std::fs::remove_file(&earlier).expect("the earlier journal goes");
    assert!(place.open(GEN_B, None).is_err(), "the earlier journal is missing");
    place.remove();
}

// Section 5.2, 5.4 and 5.5: seven cases, each bound once and each action sealed, restart CLOSED. An action that is open
// in any one of them makes the start HELD, and so does a case that is bound twice refuse it.
#[test]
fn seven_cases_in_a_journal() {
    let spec = seven();
    let place = prepared("seven");
    let journal = |open: Option<usize>, turned: bool| {
        let mut records = Vec::new();
        for place in 0..SEVEN.len() {
            let index = if turned { SEVEN.len() - 1 - place } else { place };
            let mut own = sealed_case(&spec, index);
            if open == Some(index) {
                own.pop();
            }
            records.extend(own);
        }
        records.push(CLOSED.to_string());
        records
    };
    for turned in [false, true] {
        write_journal(&place, &entries(&journal(None, turned)));
        assert_eq!(start(&spec, &place, "all sealed"), "CLOSED", "all sealed, turned {turned}");
        for open in 0..SEVEN.len() {
            write_journal(&place, &entries(&journal(Some(open), turned)));
            let context = format!("the action of case {open} is open, turned {turned}");
            assert_eq!(start(&spec, &place, &context), "HELD", "{context}");
        }
    }
    for again in 0..SEVEN.len() {
        let mut records = journal(None, false);
        records.push(bind_record(&spec, NONCE, SEVEN[again], 50));
        write_journal(&place, &entries(&records));
        let context = format!("case {again} is bound a second time");
        assert_eq!(start(&spec, &place, &context), "MISFIT", "{context}");
    }
    place.remove();
}
