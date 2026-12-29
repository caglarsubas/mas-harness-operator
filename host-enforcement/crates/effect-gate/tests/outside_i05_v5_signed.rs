//! Outside tests for I05 v5 (HE-003A4), group 4: the signed file and the configuration in it. The expected values come
//! from the text of contracts/i05-v5/README.md; the section stands above each test.
mod outside_support;
mod support;

use effect_gate::fake_kernel::convert_v4_config;
use effect_gate::gate_config::{GateConfig, FORMAT, MAX_MANIFESTS};
use i05_protocol::json::{self, Value};
use outside_support::*;
use support::{load, show};

const NOT_A_RUN: &str = "a run is not a closed v5 run";

/// Two nonces with four cases each, two manifests in every case.
fn two_runs() -> Spec {
    let mut items = Vec::new();
    let mut runs = Vec::new();
    for (number, nonce) in ["run-a", "run-z"].iter().enumerate() {
        let mut cases = Vec::new();
        for (index, id) in WIRE_CASES.iter().take(4).enumerate() {
            let base = 0x5000 + (number * 256 + index * 16) as u64;
            let (one, two) = (digest(base), digest(base + 1));
            items.push(item(&one, "Pod", SPACE, &format!("pod-{number}-{index}")));
            items.push(item(&two, "Service", SPACE, &format!("service-{number}-{index}")));
            cases.push(case(id, 0x900 + base, &[one.as_str(), two.as_str()]));
        }
        runs.push(run(nonce, number as u64 + 1, cases));
    }
    let mut made = spec(GEN_A, items, runs);
    // The policy writer's member: the gate of the signed file has it.
    made.extra = ",\"policyWriter\":{\"apiserverAuthority\":\"127.0.0.1:6443\",\
                  \"qualificationNamespace\":\"planeon-qual\"}"
        .to_string();
    made
}

/// The same configuration for `Config`, which knows no policy writer.
fn plain_config(spec: &Spec) -> Value {
    let mut plain = spec.clone();
    plain.extra = String::new();
    plain.value()
}

// The signed file, in the form of PUBLIC-NAMES.addendum-1.

/// One file of the credentials: its path and its digest.
fn file(name: &str, number: u64) -> String {
    format!("{{\"path\":\"/planeon/{name}\",\"sha256\":\"{}\"}}", digest(number))
}

/// An identity of the credentials: a chain of one file, and a key.
fn chain_and_key(name: &str, number: u64) -> String {
    let chain = file(&format!("{name}.chain"), number);
    let key = file(&format!("{name}.key"), number + 1);
    format!("{{\"chain\":[{chain}],\"key\":{key}}}")
}

/// The signed file around a whole gate configuration, in canonical JSON; `lifetimes` has the nonces of `spec`.
fn signed(spec: &Spec, gate: &Value) -> Vec<u8> {
    let lifetimes: Vec<String> = spec.runs.iter().map(|run| format!("\"{}\":600", run.nonce)).collect();
    let text = format!(
        "{{\"format\":\"{FORMAT}\",\"gate\":{},\"lifetimes\":{{{}}},\
         \"stores\":{{\"journalDirectory\":\"/planeon/journal\",\"markerDirectory\":\"/planeon/marker\"}},\
         \"credentials\":{{\"i04Server\":{},\"i04ClientCa\":{},\"apiserverServingCa\":{},\
         \"effectIdentity\":{},\"writerIdentity\":{}}},\"enrolledWriter\":{{\"executable\":\"/planeon/writer\"}}}}",
        show(gate),
        lifetimes.join(","),
        chain_and_key("server", 0xf1),
        file("client-ca", 0xf3),
        file("serving-ca", 0xf4),
        chain_and_key("effect", 0xf5),
        chain_and_key("writer", 0xf7)
    );
    json::canonical(&load(&text)).unwrap_or_else(|_| panic!("the file has no canonical form"))
}

/// `None` when the file is accepted, else the error's text.
fn parsed(spec: &Spec, gate: &Value) -> Option<String> {
    match GateConfig::parse(&signed(spec, gate)) {
        Ok(_) => None,
        Err(error) => Some(format!("{error:?}")),
    }
}

// Section 2: v5's form in the signed file is accepted, with two nonces of four cases each.
#[test]
fn a_right_signed_file_is_accepted() {
    let spec = two_runs();
    assert_eq!(parsed(&spec, &spec.value()), None, "the right file");
    assert_eq!(refusal(&plain_config(&spec)), None, "its configuration");
}

/// A run in v4's form.
fn older_run(run: &RunSpec) -> String {
    format!(
        "\"{}\":{{\"bindingDigest\":\"{}\",\"caseId\":\"{}\",\"manifests\":{},\"requestDigest\":\"{}\",\
         \"serverCertificateDigest\":\"{}\"}}",
        run.nonce,
        run.binding,
        run.cases[0].id,
        list(&run.cases[0].manifests),
        run.cases[0].request,
        run.certificate
    )
}

// Section 2, "a v4 file is refused, never guessed": the older form in all runs or in one of them, in the configuration
// and in the signed file.
#[test]
fn the_older_form_is_refused() {
    let mut spec = two_runs();
    for run in &mut spec.runs {
        run.cases.truncate(1);
    }
    assert_eq!(parsed(&spec, &spec.value()), None, "one case for each nonce in v5's form");
    let whole = spec.runs_text();
    let first = older_run(&spec.runs[0]);
    let last = older_run(&spec.runs[1]);
    let mut single = spec.clone();
    single.runs.truncate(1);
    let new_first = single.runs_text();
    let new_first = &new_first[1..new_first.len() - 1];
    let rows = [
        ("both runs", format!("{{{first},{last}}}")),
        ("the first run", format!("{{{first},{}", &whole[new_first.len() + 2..])),
        ("the last run", format!("{{{new_first},{last}}}")),
    ];
    for (what, runs) in rows {
        let document = load(&spec.text_with_runs(&runs));
        let error = parsed(&spec, &document).unwrap_or_else(|| panic!("{what}: the signed file is accepted"));
        assert!(error.contains(NOT_A_RUN), "{what}: the signed file is refused as {error}");
        let mut plain = spec.clone();
        plain.extra = String::new();
        let document = load(&plain.text_with_runs(&runs));
        assert_eq!(refusal(&document).as_deref(), Some(NOT_A_RUN), "{what}: the configuration");
    }
}

// Section 2, "The converter": each nonce gets one case with the run's caseId, request digest and list of manifests, and
// nothing is sorted, dropped or repaired.
#[test]
fn the_converter_changes_the_runs_only() {
    let mut spec = two_runs();
    spec.extra = String::new();
    for run in &mut spec.runs {
        run.cases.truncate(1);
        run.cases[0].manifests.reverse();
    }
    let older = format!("{{{},{}}}", older_run(&spec.runs[0]), older_run(&spec.runs[1]));
    let converted = convert_v4_config(&load(&spec.text_with_runs(&older))).expect("v5's conversion");
    assert_eq!(show(&converted), show(&spec.value()), "the converted configuration, the lists unsorted as before");
    // A digest that stands twice in a run stays twice, so the configuration is refused with v4's text.
    let own = spec.runs[1].cases[0].manifests[0].clone();
    spec.runs[1].cases[0].manifests.push(own);
    let older = format!("{{{},{}}}", older_run(&spec.runs[0]), older_run(&spec.runs[1]));
    let text = "a manifest digest resolves to more than one run";
    match convert_v4_config(&load(&spec.text_with_runs(&older))) {
        Ok(converted) => assert_eq!(refusal(&converted).as_deref(), Some(text), "refused after the conversion"),
        Err(error) => assert_eq!(error, text, "refused by the conversion"),
    }
}

/// One fault of the table in section 2: its text, its step, and for step 5 its row.
struct Fault {
    text: &'static str,
    step: usize,
    row: usize,
}

const FAULTS: [Fault; 10] = [
    Fault { text: NOT_A_RUN, step: 5, row: 1 },
    Fault { text: "a case is not a closed v5 case", step: 5, row: 2 },
    Fault { text: "a request digest belongs to more than one case", step: 5, row: 3 },
    Fault { text: "a run with several cases has a case without a manifest", step: 5, row: 4 },
    Fault { text: "a manifest digest belongs to more than one case", step: 5, row: 5 },
    Fault { text: "a run manifest is not in the signed profile", step: 6, row: 0 },
    Fault { text: "a manifest digest resolves to more than one run", step: 7, row: 0 },
    Fault { text: "a manifest digest resolves to more than one run", step: 7, row: 0 },
    Fault { text: "a manifest identity resolves to more than one manifest", step: 8, row: 0 },
    Fault { text: "an incomplete priorBindings record", step: 9, row: 0 },
];

/// Puts fault `number` into the run with this index; no fault makes an earlier one.
fn spoil(spec: &mut Spec, number: usize, index: usize) {
    match number {
        0 => spec.runs[index].extra = ",\"lifetime\":600".to_string(),
        1 => spec.runs[index].cases[0].extra = ",\"timeout\":1".to_string(),
        2 => {
            let first = spec.runs[index].cases[0].request.clone();
            spec.runs[index].cases[1].request = first;
        }
        3 => spec.runs[index].cases[3].manifests.clear(),
        4 => {
            let theirs = spec.runs[index].cases[2].manifests[0].clone();
            spec.runs[index].cases[1].manifests.push(theirs);
        }
        5 => spec.runs[index].cases[0].manifests.push(digest(0xdead00 + index as u64)),
        6 => {
            let own = spec.runs[index].cases[2].manifests[1].clone();
            spec.runs[index].cases[2].manifests.push(own);
        }
        7 => {
            let theirs = spec.runs[1 - index].cases[0].manifests[0].clone();
            spec.runs[index].cases[1].manifests.push(theirs);
        }
        8 => {
            let from = spec.runs[index].cases[2].manifests[1].clone();
            let to = spec.runs[index].cases[0].manifests[1].clone();
            let model = spec.items.iter().find(|item| item.digest == from).expect("a manifest").clone();
            let changed = spec.items.iter_mut().find(|item| item.digest == to).expect("a manifest");
            changed.kind = model.kind;
            changed.namespace = model.namespace;
            changed.name = model.name;
        }
        _ => {
            if spec.prior.len() == 4 {
                spec.prior.remove(index);
            }
        }
    }
}

/// The place of a fault in the order of section 2: the step; in step 5 the nonce, then the row.
fn place_of(number: usize, index: usize) -> (usize, usize, usize) {
    let fault = &FAULTS[number];
    if fault.step == 5 {
        (5, index, fault.row)
    } else {
        (fault.step, 0, 0)
    }
}

// Section 2, "The first fault in this order gives the text": every pair of faults, in one nonce and in two, with the
// nonces listed in the order of their bytes and against it.
#[test]
fn the_first_of_two_faults_gives_the_text() {
    let mut base = two_runs();
    base.extra = String::new();
    assert_eq!(refusal(&base.value()), None, "no fault");
    for one in 0..FAULTS.len() {
        for one_at in 0..2 {
            let mut single = base.clone();
            spoil(&mut single, one, one_at);
            assert_eq!(refusal(&single.value()).as_deref(), Some(FAULTS[one].text), "fault {one} alone in {one_at}");
            for other in 0..FAULTS.len() {
                for other_at in 0..2 {
                    let mut double = single.clone();
                    if (one, one_at) != (other, other_at) {
                        spoil(&mut double, other, other_at);
                    }
                    let first = if place_of(one, one_at) <= place_of(other, other_at) { one } else { other };
                    for turned in [false, true] {
                        if turned {
                            double.runs.reverse();
                        }
                        let got = refusal(&double.value());
                        let context = format!("fault {one} in {one_at}, {other} in {other_at}, turned {turned}");
                        assert_eq!(got.as_deref(), Some(FAULTS[first].text), "{context}");
                    }
                }
            }
        }
    }
}

// Section 2, step 1 before all others: a static worker list beside each other fault.
#[test]
fn a_static_worker_list_is_the_first_fault() {
    let text = "v4 observes the kernel; a static observedWorkers list is refused (convert_v3_config)";
    for number in 0..FAULTS.len() {
        let mut spec = two_runs();
        spec.extra = ",\"observedWorkers\":[[4101,900001]]".to_string();
        spoil(&mut spec, number, 0);
        assert_eq!(refusal(&spec.value()).as_deref(), Some(text), "a worker list and fault {number}");
    }
}

// Section 2, step 9: a priorBindings record without any one of its four lists.
#[test]
fn each_list_of_the_prior_record_is_needed() {
    for index in 0..4 {
        let mut spec = two_runs();
        spec.extra = String::new();
        let (name, _) = spec.prior.remove(index);
        let text = "an incomplete priorBindings record";
        assert_eq!(refusal(&spec.value()).as_deref(), Some(text), "without {name}");
    }
}

// Section 2, "Step 8 looks only at manifests that stand in a case".
#[test]
fn an_identity_counts_in_a_case_only() {
    let mut spec = two_runs();
    spec.extra = String::new();
    let mut double = spec.items[0].clone();
    double.digest = digest(0xabc);
    spec.items.push(double);
    assert_eq!(refusal(&spec.value()), None, "the second manifest of the identity stands in no case");
    spec.runs[1].cases[3].manifests.push(digest(0xabc));
    let text = "a manifest identity resolves to more than one manifest";
    assert_eq!(refusal(&spec.value()).as_deref(), Some(text), "both stand in cases of two nonces");
}

/// One nonce whose cases hold `count` manifests together, spread over `cases` cases.
fn wide(count: usize, cases: usize) -> Spec {
    let mut spec = two_runs();
    spec.items.clear();
    spec.runs.truncate(1);
    spec.runs[0].cases.truncate(cases);
    for case in &mut spec.runs[0].cases {
        case.manifests.clear();
    }
    for number in 0..count {
        let own = digest(0x8000 + number as u64);
        spec.items.push(item(&own, "ConfigMap", SPACE, &format!("map-{number}")));
        spec.runs[0].cases[number % cases].manifests.push(own);
    }
    spec
}

// The brief, group 4 (section 2 says that I05 itself sets no limit): the signed file takes 32 manifests and not 33. All
// of them are in the profile and in cases of one nonce, so both ways of counting give the same number.
#[test]
fn thirty_two_manifests_and_not_thirty_three() {
    assert_eq!(MAX_MANIFESTS, 32, "the limit");
    let most = wide(32, 1);
    assert_eq!(parsed(&most, &most.value()), None, "32 manifests in one case");
    let more = wide(33, 1);
    assert!(parsed(&more, &more.value()).is_some(), "33 manifests in one case");
    assert_eq!(refusal(&plain_config(&more)), None, "I05's configuration has no limit");
}

// Section 2, "Not refused here" and "The gate program": one binding digest for two nonces passes the configuration, and
// the signed file with it is refused.
#[test]
fn two_nonces_with_one_binding_digest() {
    let mut spec = two_runs();
    assert_eq!(parsed(&spec, &spec.value()), None, "two binding digests");
    spec.runs[1].binding = spec.runs[0].binding.clone();
    assert_eq!(refusal(&plain_config(&spec)), None, "one binding digest: the configuration");
    assert!(parsed(&spec, &spec.value()).is_some(), "one binding digest: the signed file");
}

// Section 2, "Not refused here" and "The gate program": an identity with an empty part or a `/` in it.
#[test]
fn an_identity_with_an_empty_part_or_a_slash() {
    let right = two_runs();
    assert_eq!(parsed(&right, &right.value()), None, "the right file");
    let rows = [("an empty name", SPACE, ""), ("an empty namespace", "", "name"), ("a slash", SPACE, "na/me")];
    for (what, namespace, name) in rows {
        let mut spec = right.clone();
        spec.items[0].namespace = namespace.to_string();
        spec.items[0].name = name.to_string();
        assert_eq!(refusal(&plain_config(&spec)), None, "{what}: the configuration");
        assert!(parsed(&spec, &spec.value()).is_some(), "{what}: the signed file");
    }
}
