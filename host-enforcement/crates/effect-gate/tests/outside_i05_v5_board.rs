//! Outside tests for I05 v5 (HE-003A4), group 6: the starts after an INVALIDATED gate that came back HELD. The expected
//! values come from the text of contracts/i05-v5/README.md; the section stands above each test.
mod file_support;
mod outside_support;
mod policy_support;
mod support;

use effect_gate::file_store::{journal_name, marker_name};
use effect_gate::frame;
use file_support::Place;
use outside_support::*;
use support::{load, text};

const NONCE: &str = "run-one";
const FIRST: &str = "KUBERNETES_SMOKE";
const SECOND: &str = "ARBITRARY_NON_ROOT_UID";

fn two() -> Spec {
    let items = vec![known(&POD), known(&POD_TWO)];
    let cases = vec![case(FIRST, 0x901, &[POD.digest]), case(SECOND, 0x902, &[POD_TWO.digest])];
    spec(GEN_A, items, vec![run(NONCE, 1, cases)])
}

/// A gate on file stores whose first case has one armed action, sealed when `sealed` says so, and then a revocation.
fn invalidated(spec: &Spec, place: &Place, sealed: bool) {
    let mut drive = Drive::first(spec, place.stores(GEN_A, None));
    assert_eq!(drive.ask(&bind(spec, NONCE, FIRST, 1), "bind"), "OK", "the first case binds");
    assert_eq!(drive.ask(&arm_get(1, 1, &POD), "arm"), "OK", "its action is armed");
    if sealed {
        drive.seal(1, 1);
    }
    assert_eq!(drive.ask(&close("REVOCATION"), "close"), "OK", "the revocation");
    assert_eq!(drive.state(), "INVALIDATED", "after the revocation");
}

fn start(spec: &Spec, place: &Place, context: &str) -> String {
    let started = Drive::again(spec, place.stores(GEN_A, None));
    let (drive, state) = started.unwrap_or_else(|error| panic!("{context}: {error:?}"));
    assert_eq!(drive.state(), state, "{context}: the state and the answer");
    state
}

// Section 5.5: the last recorded state decides, and RESTARTED records one. An INVALIDATED gate with every action sealed
// comes back INVALIDATED every time; with an action that is not sealed it comes back HELD, and stays so.
#[test]
fn an_invalidated_gate_comes_back() {
    let spec = two();
    for (sealed, want) in [(true, "INVALIDATED"), (false, "HELD")] {
        let place = Place::fresh("outside-board", want);
        invalidated(&spec, &place, sealed);
        for turn in 1..=3 {
            let context = format!("sealed {sealed}, start {turn}");
            assert_eq!(start(&spec, &place, &context), want, "{context}");
        }
        assert_eq!(place.index(), vec![GEN_A.to_string()], "sealed {sealed}: one generation in the index");
        place.remove();
    }
}

// Section 5.5: a start that was HELD only for the failure marker records RESTARTED HELD. When the marker is gone, every
// action is sealed and an INVALIDATED stands in the journal, but the last recorded state is HELD, so the start is HELD.
#[test]
fn held_for_the_marker_stays_held_without_it() {
    let spec = two();
    let place = Place::fresh("outside-board", "marker");
    invalidated(&spec, &place, true);
    let marker = place.marker_file(&marker_name(GEN_A));
    let bytes = frame::encode(&frame::marker_payload(GEN_A, "STORAGE_FAILURE"), frame::COMMITTED).expect("a marker");
    std::fs::write(&marker, bytes).expect("the marker is written");
    assert_eq!(start(&spec, &place, "with the marker"), "HELD", "with the marker");
    std::fs::remove_file(&marker).expect("the marker goes");
    assert_eq!(start(&spec, &place, "without the marker"), "HELD", "without the marker");
    place.remove();
}

// Section 5.5: the order of the recorded states, not their kinds, decides; a MAINT_OPEN and a MAINT_HELD do not count.
#[test]
fn the_last_recorded_state_decides() {
    let spec = two();
    let place = Place::fresh("outside-board", "order");
    drop(place.stores(GEN_A, None));
    let invalidated = INVALIDATED.to_string();
    let restarted = |state: &str| format!("[\"RESTARTED\",\"{state}\"]");
    let drained = |state: &str| format!("[\"DRAINED\",\"{state}\"]");
    let maintenance = vec!["[\"MAINT_OPEN\",\"CLOSED\"]".to_string(), "[\"MAINT_HELD\",\"HELD\"]".to_string()];
    let rows = vec![
        (vec![invalidated.clone(), restarted("HELD")], "HELD"),
        (vec![invalidated.clone(), restarted("INVALIDATED"), restarted("HELD")], "HELD"),
        (vec![restarted("HELD"), invalidated.clone()], "INVALIDATED"),
        (vec![CLOSED.to_string(), invalidated.clone()], "INVALIDATED"),
        (vec![invalidated.clone(), drained("HELD")], "HELD"),
        (vec![invalidated.clone(), drained("INVALIDATED")], "INVALIDATED"),
        (vec![invalidated.clone(), maintenance[0].clone()], "INVALIDATED"),
        (vec![invalidated.clone(), maintenance[1].clone()], "INVALIDATED"),
        (vec![invalidated, "[\"INVALIDATED\",\"STORAGE_FAILURE\",\"HELD\"]".to_string()], "HELD"),
    ];
    for (states, want) in rows {
        let mut records = vec![bind_record(&spec, NONCE, FIRST, 1), arm_record(1, POD.digest), sealed_record(1)];
        records.extend(states.clone());
        std::fs::write(place.file(&journal_name(GEN_A)), entries(&records)).expect("the journal");
        let context = format!("after {}", states.join(" "));
        assert_eq!(start(&spec, &place, &context), want, "{context}");
    }
    place.remove();
}

// Section 5.5, "the RESTARTED record cannot be written", and v3's rule for a failed write (the marker, then an
// INVALIDATED with HELD): the gate comes back HELD, and so does the next start, with the marker or without it.
#[test]
fn a_failed_restart_record_is_held_for_good() {
    let spec = two();
    for marker_fails in [false, true] {
        let mut drive = Drive::memory(&spec);
        assert_eq!(drive.ask(&bind(&spec, NONCE, FIRST, 1), "bind"), "OK", "the first case binds");
        assert_eq!(drive.ask(&close("REVOCATION"), "close"), "OK", "the revocation");
        if marker_fails {
            drive.step(&plain("MARKER_FAIL_NEXT"), "the marker will fail");
        }
        drive.step(&load("{\"type\":\"STORAGE_FAIL_NEXT\",\"torn\":false}"), "the next record will fail");
        for turn in 1..=2 {
            let output = drive.step(&plain("GATE_RESTART"), "a restart");
            let context = format!("restart {turn}, the marker fails: {marker_fails}");
            assert_eq!(text(&output, "restartState"), "HELD", "{context}");
        }
    }
}

// Section 5.2, "a new generation can start", and section 1: after the HELD start a new generation is ACTIVE, refuses
// the nonce whole, the case that was never bound too, and binds a new nonce.
#[test]
fn a_new_generation_after_the_held_start() {
    let spec = two();
    let place = Place::fresh("outside-board", "new-generation");
    invalidated(&spec, &place, false);
    assert_eq!(start(&spec, &place, "the old generation"), "HELD", "the old generation");
    let mut later = two();
    later.generation = GEN_B.to_string();
    later.items.push(item(&digest(0x31), "Pod", SPACE, "fresh"));
    later.runs.push(run("run-two", 2, vec![case(FIRST, 0x911, &[digest(0x31).as_str()])]));
    let mut drive = Drive::first(&later, place.stores(GEN_B, None));
    for id in [FIRST, SECOND] {
        let context = format!("{id} of the earlier nonce");
        drive.refused(&bind(&later, NONCE, id, 2), "EXECUTION_REPLAY", &context);
    }
    assert_eq!(drive.ask(&bind(&later, "run-two", FIRST, 2), "new"), "OK", "a new nonce binds");
    drop(drive);
    assert!(place.open(GEN_A, None).is_err(), "the old generation is no longer the index's last entry");
    place.remove();
}
