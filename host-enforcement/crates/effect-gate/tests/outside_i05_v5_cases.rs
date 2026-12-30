//! Outside tests for I05 v5 (HE-003A4), group 1: the cases of one run nonce. The expected values come from the text of
//! contracts/i05-v5/README.md; the section stands above each test.
mod outside_support;
mod support;

use outside_support::*;
use support::{field, show, text};

/// `run-many` lists every known wire case with two manifests each, `run-side` two of the same case names.
fn many() -> Spec {
    let kinds = ["Pod", "ConfigMap", "Service"];
    let mut items = Vec::new();
    let mut cases = Vec::new();
    for (index, id) in WIRE_CASES.iter().enumerate() {
        let number = index as u64;
        // The digests rise while the identities fall, so the two sorted lists do not run in parallel.
        let low = digest(0x5000 + number * 16);
        let high = digest(0x5001 + number * 16);
        items.push(item(&low, kinds[index % 3], SPACE, &format!("z-{index}")));
        items.push(item(&high, kinds[index % 3], SPACE, &format!("a-{index}")));
        // The configuration lists them unsorted.
        cases.push(case(id, 0x900 + number, &[high.as_str(), low.as_str()]));
    }
    let mut side = Vec::new();
    for (index, id) in WIRE_CASES.iter().take(2).enumerate() {
        let own = digest(0x7000 + index as u64);
        items.push(item(&own, "Pod", SPACE, &format!("side-{index}")));
        side.push(case(id, 0xa00 + index as u64, &[own.as_str()]));
    }
    spec(GEN_A, items, vec![run("run-many", 1, cases), run("run-side", 2, side)])
}

/// Every pair of nonce and case, with the two of `run-side` between those of `run-many`.
fn pairs() -> Vec<(&'static str, &'static str)> {
    let mut pairs = Vec::new();
    for (index, id) in WIRE_CASES.iter().enumerate() {
        pairs.push(("run-many", *id));
        if index == 1 || index == 3 {
            pairs.push(("run-side", WIRE_CASES[index / 2]));
        }
    }
    pairs
}

// Section 1 (all cases of a nonce bind in one generation) and section 3, step 10 (the record holds the bound case's
// digests and identities only, each list sorted on its own).
#[test]
fn seven_cases_bind_in_a_row() {
    let spec = many();
    let pairs = pairs();
    assert_eq!(pairs.len(), WIRE_CASES.len() + 2, "seven pairs with the five known names");
    let mut drive = Drive::memory(&spec);
    let mut journal = Vec::new();
    for (index, (nonce, id)) in pairs.iter().enumerate() {
        let number = index as u64 + 1;
        let context = format!("BIND {number}: {nonce} {id}");
        let output = drive.step(&bind(&spec, nonce, id, number), &context);
        assert_eq!(answer(&output), "OK", "{context}");
        assert_eq!(text(field(&output, "response"), "executionId"), execution(number), "{context}");
        journal.push(bind_record(&spec, nonce, id, number));
        assert_eq!(drive.journal(), journal, "{context}: the journal");
        let bound = drive.gate.bound_run().unwrap_or_else(|| panic!("{context}: nothing is bound"));
        assert_eq!(bound.execution_id, execution(number), "{context}: the bound execution");
        assert_eq!(bound.run_nonce, *nonce, "{context}: the bound nonce");
        assert!(!bound.expired, "{context}: nothing has expired");
        assert_eq!(drive.state(), "ACTIVE", "{context}: the state");
    }
}

// Section 1 and section 3, step 4 (4b): a pair that was bound never binds again, at whatever place it was bound.
#[test]
fn no_case_binds_twice() {
    let spec = many();
    let pairs = pairs();
    let mut drive = Drive::memory(&spec);
    for (index, (nonce, id)) in pairs.iter().enumerate() {
        let number = index as u64 + 1;
        let context = format!("BIND {number}: {nonce} {id}");
        assert_eq!(drive.ask(&bind(&spec, nonce, id, number), &context), "OK", "{context}");
        // At once and with a new executionId.
        let context = format!("{nonce} {id} again at once");
        drive.refused(&bind(&spec, nonce, id, 20 + number), "EXECUTION_REPLAY", &context);
    }
    for (index, (nonce, id)) in pairs.iter().enumerate() {
        let context = format!("{nonce} {id} again after all others");
        drive.refused(&bind(&spec, nonce, id, 40 + index as u64), "EXECUTION_REPLAY", &context);
    }
}

// Section 3, step 4 (4a), and "a refused BIND uses up nothing".
#[test]
fn a_used_execution_id_binds_no_other_case() {
    let spec = many();
    let mut drive = Drive::memory(&spec);
    assert_eq!(drive.ask(&bind(&spec, "run-many", WIRE_CASES[2], 1), "the first"), "OK", "the first case binds");
    for (nonce, id) in [("run-many", WIRE_CASES[0]), ("run-side", WIRE_CASES[1])] {
        let context = format!("{nonce} {id} with the executionId of the first");
        let reused = patched(&bind(&spec, nonce, id, 2), "executionId", &execution(1));
        drive.refused(&reused, "EXECUTION_REPLAY", &context);
    }
    for (number, nonce, id) in [(2, "run-many", WIRE_CASES[0]), (3, "run-side", WIRE_CASES[1])] {
        let context = format!("{nonce} {id} with its own executionId after the refusal");
        assert_eq!(drive.ask(&bind(&spec, nonce, id, number), &context), "OK", "{context}");
    }
    // The first executionId stays used after two more BINDs.
    let late = patched(&bind(&spec, "run-many", WIRE_CASES[4], 4), "executionId", &execution(1));
    drive.refused(&late, "EXECUTION_REPLAY", "the first executionId after two more BINDs");
}

// Section 3, step 6 (6c): a case that the nonce does not list, before and after a BIND of the nonce.
#[test]
fn a_case_that_is_not_listed_is_unknown() {
    let mut spec = many();
    // run-many loses its last case; run-side still has the first two names only.
    let gone = spec.runs[0].cases.pop().expect("a last case");
    let full = many();
    let missing = bind(&full, "run-many", &gone.id, 1);
    let mut drive = Drive::memory(&spec);
    drive.refused(&missing, "UNKNOWN_BINDING", "the case that left, with its own request digest");
    let borrowed = patched(&missing, "requestDigest", &spec.runs[0].cases[0].request);
    drive.refused(&borrowed, "UNKNOWN_BINDING", "the case that left, with a listed case's request digest");
    let other = patched(&bind(&spec, "run-side", WIRE_CASES[0], 1), "caseId", WIRE_CASES[2]);
    drive.refused(&other, "UNKNOWN_BINDING", "a case of run-many asked under run-side");
    let theirs = patched(&other, "requestDigest", &spec.runs[0].cases[2].request);
    drive.refused(&theirs, "UNKNOWN_BINDING", "a case of run-many under run-side, with its request digest");
    // The refusals used up neither the executionId nor a pair.
    assert_eq!(drive.ask(&bind(&spec, "run-side", WIRE_CASES[0], 1), "listed"), "OK", "the listed case binds");
    drive.refused(&patched(&missing, "executionId", &execution(2)), "UNKNOWN_BINDING", "after another BIND");
    assert_eq!(drive.ask(&bind(&spec, "run-many", WIRE_CASES[2], 3), "listed"), "OK", "run-many still binds");
    drive.refused(&patched(&missing, "executionId", &execution(4)), "UNKNOWN_BINDING", "after a BIND of its nonce");
}

// Section 3, step 6 (6d): every listed case with the request digest of every other case, of the same case name under
// the other nonce, and of nobody.
#[test]
fn a_case_takes_only_its_own_request_digest() {
    let spec = many();
    let mut drive = Drive::memory(&spec);
    let cases = spec.run_of("run-many").cases.clone();
    for asked in &cases {
        for owner in &cases {
            if asked.id == owner.id {
                continue;
            }
            let wrong = patched(&bind(&spec, "run-many", &asked.id, 1), "requestDigest", &owner.request);
            drive.refused(&wrong, "UNKNOWN_BINDING", &format!("{} with the digest of {}", asked.id, owner.id));
        }
        let nobody = patched(&bind(&spec, "run-many", &asked.id, 1), "requestDigest", &digest(0xfff));
        drive.refused(&nobody, "UNKNOWN_BINDING", &format!("{} with nobody's digest", asked.id));
    }
    for theirs in spec.run_of("run-side").cases.clone() {
        let wrong = patched(&bind(&spec, "run-many", &theirs.id, 1), "requestDigest", &theirs.request);
        drive.refused(&wrong, "UNKNOWN_BINDING", &format!("{} with the digest of its namesake", theirs.id));
    }
    assert!(drive.journal().is_empty(), "no refusal left a record");
    for (index, asked) in cases.iter().enumerate() {
        let context = format!("{} with its own digest after the refusals", asked.id);
        assert_eq!(drive.ask(&bind(&spec, "run-many", &asked.id, index as u64 + 1), &context), "OK", "{context}");
    }
}

// Section 3, step 6 (6d) after a BIND: the digest of the bound case does not open another case, and the other way round
// the bound case with another case's digest is a replay (step 4 before step 6).
#[test]
fn the_bound_cases_request_digest_opens_nothing() {
    let spec = many();
    let mut drive = Drive::memory(&spec);
    let first = spec.runs[0].cases[0].clone();
    assert_eq!(drive.ask(&bind(&spec, "run-many", &first.id, 1), "first"), "OK", "the first case binds");
    for (index, next) in spec.runs[0].cases.iter().enumerate().skip(1) {
        let number = 10 + index as u64;
        let wrong = patched(&bind(&spec, "run-many", &next.id, number), "requestDigest", &first.request);
        drive.refused(&wrong, "UNKNOWN_BINDING", &format!("{} with the bound case's digest", next.id));
        let turned = patched(&bind(&spec, "run-many", &first.id, number), "requestDigest", &next.request);
        drive.refused(&turned, "EXECUTION_REPLAY", &format!("the bound case with the digest of {}", next.id));
    }
}

// Section 3, step 10: a nonce with one case may have an empty one; its record has two empty lists and nothing can be
// armed. Another nonce binds after it.
#[test]
fn the_only_case_of_a_nonce_may_be_empty() {
    let items = vec![known(&POD)];
    let empty = run("run-empty", 1, vec![case(WIRE_CASES[3], 0x901, &[])]);
    let full = run("run-full", 2, vec![case(WIRE_CASES[0], 0x902, &[POD.digest])]);
    let spec = spec(GEN_A, items, vec![empty, full]);
    let mut drive = Drive::memory(&spec);
    assert_eq!(drive.ask(&bind(&spec, "run-empty", WIRE_CASES[3], 1), "empty"), "OK", "the empty case binds");
    assert_eq!(drive.journal(), vec![raw_bind(1, "run-empty", &[], &[])], "two empty lists");
    drive.refused(&arm_get(1, 1, &POD), "MANIFEST_OUTSIDE_CASE", "a manifest of the other nonce");
    drive.refused(&bind(&spec, "run-empty", WIRE_CASES[3], 2), "EXECUTION_REPLAY", "the empty case again");
    assert_eq!(drive.ask(&bind(&spec, "run-full", WIRE_CASES[0], 3), "full"), "OK", "the other nonce binds");
    assert_eq!(drive.ask(&arm_get(3, 1, &POD), "armed"), "OK", "its manifest is armed as action 1");
}

// Section 2, step 5, row 4: in a nonce with several cases no case may be empty, wherever it stands; the same case alone
// in its nonce is accepted.
#[test]
fn an_empty_case_cannot_stand_beside_others() {
    let text = "a run with several cases has a case without a manifest";
    let full = many();
    for index in 0..full.runs[0].cases.len() {
        let mut changed = full.clone();
        changed.runs[0].cases[index].manifests.clear();
        let id = changed.runs[0].cases[index].id.clone();
        assert_eq!(refusal(&changed.value()).as_deref(), Some(text), "{id} is empty beside the others");
        let alone = changed.runs[0].cases[index].clone();
        changed.runs[0].cases = vec![alone];
        assert_eq!(refusal(&changed.value()), None, "{id} is empty and alone");
    }
}

// Section 3, step 10: `caseManifestSetDigest` is taken over the bound case's sorted digests, so it is the same as in a
// configuration where this case stands alone, in either order of the list, and it differs from case to case.
#[test]
fn the_answers_digest_is_the_cases_own() {
    let spec = many();
    let mut drive = Drive::memory(&spec);
    let mut seen: Vec<String> = Vec::new();
    for (index, listed) in spec.runs[0].cases.iter().enumerate() {
        let number = index as u64 + 1;
        let output = drive.step(&bind(&spec, "run-many", &listed.id, number), &listed.id);
        assert_eq!(answer(&output), "OK", "{} binds: {}", listed.id, show(&output));
        let got = text(field(&output, "response"), "caseManifestSetDigest").to_string();
        for turned in [false, true] {
            let mut single = spec.clone();
            let mut only = listed.clone();
            if turned {
                only.manifests.reverse();
            }
            single.runs = vec![run("run-many", 1, vec![only])];
            let mut other = Drive::memory(&single);
            let output = other.step(&bind(&single, "run-many", &listed.id, number), &listed.id);
            let alone = text(field(&output, "response"), "caseManifestSetDigest").to_string();
            assert_eq!(got, alone, "{} alone, turned {turned}", listed.id);
            assert_eq!(other.journal(), vec![bind_record(&spec, "run-many", &listed.id, number)], "{}", listed.id);
        }
        assert!(!seen.contains(&got), "{} has a digest of its own", listed.id);
        seen.push(got);
    }
}
