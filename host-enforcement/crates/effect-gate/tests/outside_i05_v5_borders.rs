//! Outside tests for I05 v5 (HE-003A4), group 2: the borders between two cases of one nonce. The expected values come
//! from the text of contracts/i05-v5/README.md; the section stands above each test.
mod file_support;
mod outside_support;
mod policy_support;
mod support;

use file_support::Place;
use outside_support::*;
use support::{field, load, rows, show, text};

const NONCE: &str = "run-one";
const FIRST: &str = "KUBERNETES_SMOKE";
const SECOND: &str = "ARBITRARY_NON_ROOT_UID";
const THIRD: &str = "DURABLE_RESTART";

/// `run-one` with three cases, one manifest each: POD, POD_TWO, MAP; and `run-other` with one case.
fn three() -> Spec {
    let far = digest(0x7001);
    let items = vec![known(&POD), known(&POD_TWO), known(&MAP), item(&far, "Service", SPACE, "far")];
    let cases = vec![
        case(FIRST, 0x901, &[POD.digest]),
        case(SECOND, 0x902, &[POD_TWO.digest]),
        case(THIRD, 0x903, &[MAP.digest]),
    ];
    let other = vec![case(FIRST, 0x904, &[far.as_str()])];
    spec(GEN_A, items, vec![run(NONCE, 1, cases), run("run-other", 2, other)])
}

fn bound(drive: &mut Drive, spec: &Spec, id: &str, number: u64) {
    let context = format!("BIND {number} of {id}");
    assert_eq!(drive.ask(&bind(spec, NONCE, id, number), &context), "OK", "{context}");
}

// Section 3, "After a BIND only that case's manifests can be armed. Actions count from 1 again": every manifest in
// every case, in an order of BINDs that is not the order of the configuration.
#[test]
fn a_manifest_is_armed_in_its_own_case_only() {
    let spec = three();
    let all = [(FIRST, &POD), (SECOND, &POD_TWO), (THIRD, &MAP)];
    let mut drive = Drive::memory(&spec);
    for (index, id) in [THIRD, FIRST, SECOND].iter().enumerate() {
        let number = index as u64 + 1;
        bound(&mut drive, &spec, id, number);
        for (owner, manifest) in &all {
            if owner != id {
                let context = format!("in {id}: the manifest of {owner}");
                drive.refused(&arm_get(number, 1, manifest), "MANIFEST_OUTSIDE_CASE", &context);
            }
        }
        for (owner, manifest) in &all {
            if owner == id {
                let context = format!("in {id}: its own manifest");
                drive.refused(&arm_get(number, 2, manifest), "ACTION_ID_OUT_OF_ORDER", &context);
                assert_eq!(drive.ask(&arm_get(number, 1, manifest), &context), "OK", "{context}");
                drive.seal(number, 1);
                assert_eq!(drive.ask(&arm_get(number, 2, manifest), &context), "OK", "{context}, action 2");
                drive.seal(number, 2);
            }
        }
    }
}

// Section 3, "a DELETE takes only UIDs that this case created": the second case neither deletes with the first case's
// UID before nor after it created an object of its own; its own UID is taken.
#[test]
fn a_uid_is_deleted_in_its_own_case_only() {
    let spec = three();
    let certificate = spec.runs[0].certificate.clone();
    let mut drive = Drive::memory(&spec);
    bound(&mut drive, &spec, FIRST, 1);
    drive.create(1, 1, &POD, &certificate, UID_ONE);
    drive.seal(1, 1);
    bound(&mut drive, &spec, SECOND, 2);
    let stolen = |action| arm(2, action, "DELETE", POD_TWO.digest, Some(UID_ONE), DELETE_POD_TWO_ONE);
    drive.refused(&stolen(1), "UID_NOT_CREATED", "the first case's UID before a CREATE");
    drive.create(2, 1, &POD_TWO, &certificate, UID_THREE);
    drive.seal(2, 1);
    drive.refused(&stolen(2), "UID_NOT_CREATED", "the first case's UID after a CREATE");
    let theirs = arm(2, 2, "DELETE", POD.digest, Some(UID_ONE), DELETE_POD_ONE);
    drive.refused(&theirs, "MANIFEST_OUTSIDE_CASE", "the first case's object itself");
    let own = arm(2, 2, "DELETE", POD_TWO.digest, Some(UID_THREE), DELETE_POD_TWO_THREE);
    assert_eq!(drive.ask(&own, "own"), "OK", "the second case's own UID");
}

// Section 3, steps 3, 4 and 6 in this order (v3: the next BIND waits until every action is terminal and sealed): an
// action that is armed, in flight, or terminal and not sealed stops the next case, the bound case and a wrong case.
#[test]
fn an_open_action_stops_the_next_bind() {
    let spec = three();
    let certificate = spec.runs[0].certificate.clone();
    for stage in ["armed", "in flight", "terminal and not sealed"] {
        let mut drive = Drive::memory(&spec);
        bound(&mut drive, &spec, FIRST, 1);
        match stage {
            "armed" => {
                assert_eq!(drive.ask(&arm_get(1, 1, &POD), stage), "OK", "{stage}");
            }
            "in flight" => {
                let request = arm(1, 1, "CREATE", POD.digest, None, POD.create);
                assert_eq!(drive.ask(&request, stage), "OK", "{stage}");
                drive.consume(1, 1, &POD, &certificate);
            }
            _ => drive.create(1, 1, &POD, &certificate, UID_ONE),
        }
        let next = bind(&spec, NONCE, SECOND, 2);
        drive.refused(&next, "ACTION_OUTSTANDING", &format!("{stage}: the next case"));
        let again = bind(&spec, NONCE, FIRST, 2);
        drive.refused(&again, "ACTION_OUTSTANDING", &format!("{stage}: the bound case"));
        let wrong = patched(&next, "requestDigest", &digest(0xfff));
        drive.refused(&wrong, "ACTION_OUTSTANDING", &format!("{stage}: a wrong request digest"));
        let other = bind(&spec, "run-other", FIRST, 2);
        drive.refused(&other, "ACTION_OUTSTANDING", &format!("{stage}: another nonce"));
        if stage != "in flight" {
            drive.seal(1, 1);
            assert_eq!(drive.ask(&next, stage), "OK", "{stage}: the next case after the seal");
        }
    }
}

// Section 4: once EXPIRED is recorded for one case, every further case of the nonce is unknown, also after another
// nonce was bound; a bound case stays a replay (step 4 before 6), and another nonce is free.
#[test]
fn the_end_between_two_cases_ends_the_nonce() {
    let spec = three();
    let certificate = spec.runs[0].certificate.clone();
    let mut drive = Drive::memory(&spec);
    bound(&mut drive, &spec, FIRST, 1);
    drive.create(1, 1, &POD, &certificate, UID_ONE);
    drive.seal(1, 1);
    let output = drive.step(&plain("EXPIRE"), "the end");
    assert_eq!(show(&output), "{\"denied\":[]}", "the end denies nothing between two cases");
    assert_eq!(drive.journal().last(), Some(&expired_record(1)), "the end is recorded for the bound case");
    assert!(drive.gate.bound_run().expect("the case stays bound").expired, "the bound run has expired");
    let get = arm_get(1, 2, &POD);
    drive.refused(&get, "EXECUTION_EXPIRED", "an ARM after the end");
    for id in [SECOND, THIRD] {
        drive.refused(&bind(&spec, NONCE, id, 2), "UNKNOWN_BINDING", &format!("{id} after the end"));
    }
    drive.refused(&bind(&spec, NONCE, FIRST, 2), "EXECUTION_REPLAY", "the bound case after the end");
    assert_eq!(drive.ask(&bind(&spec, "run-other", FIRST, 2), "other"), "OK", "another nonce after the end");
    assert!(!drive.gate.bound_run().expect("a bound case").expired, "the other nonce has not expired");
    for id in [SECOND, THIRD] {
        let context = format!("{id} after another nonce was bound");
        drive.refused(&bind(&spec, NONCE, id, 3), "UNKNOWN_BINDING", &context);
    }
}

// Section 4: the end that comes before the nonce's first BIND, and the end that comes while another nonce is bound, are
// not recorded for this nonce; its case binds.
#[test]
fn an_end_nobody_recorded_does_not_stop_a_bind() {
    let spec = three();
    let mut drive = Drive::memory(&spec);
    drive.step(&plain("EXPIRE"), "an end with nothing bound");
    assert!(drive.journal().is_empty(), "an end with nothing bound leaves no record");
    assert_eq!(drive.ask(&bind(&spec, "run-other", FIRST, 1), "other"), "OK", "the other nonce binds");
    drive.step(&plain("EXPIRE"), "the end of the other nonce");
    bound(&mut drive, &spec, SECOND, 2);
    bound(&mut drive, &spec, THIRD, 3);
    drive.step(&plain("EXPIRE"), "the end of run-one");
    let records = vec![
        bind_record(&spec, "run-other", FIRST, 1),
        expired_record(1),
        bind_record(&spec, NONCE, SECOND, 2),
        bind_record(&spec, NONCE, THIRD, 3),
        expired_record(3),
    ];
    assert_eq!(drive.journal(), records, "each end stands with the case that was bound");
    drive.refused(&bind(&spec, NONCE, FIRST, 4), "UNKNOWN_BINDING", "the first case after the end of its nonce");
}

// Section 3, "A refused BIND uses up nothing": between two cases four kinds of refusal leave the bound case bound, its
// count going on, and the next case free.
#[test]
fn a_refused_bind_leaves_the_bound_case() {
    let spec = three();
    let mut drive = Drive::memory(&spec);
    bound(&mut drive, &spec, FIRST, 1);
    assert_eq!(drive.ask(&arm_get(1, 1, &POD), "armed"), "OK", "action 1");
    drive.seal(1, 1);
    let next = bind(&spec, NONCE, SECOND, 2);
    let rows = [
        ("dispatchGeneration", GEN_B, "GENERATION_MISMATCH"),
        ("bindingDigest", BODY, "UNKNOWN_BINDING"),
        ("requestDigest", BODY, "UNKNOWN_BINDING"),
        ("runNonce", "run-nobody", "UNKNOWN_BINDING"),
        ("serverCertificateDigest", BODY, "CERTIFICATE_MISMATCH"),
    ];
    for (key, value, reason) in rows {
        drive.refused(&patched(&next, key, value), reason, &format!("the next case with another {key}"));
    }
    assert_eq!(drive.ask(&arm_get(1, 2, &POD), "action 2"), "OK", "the bound case goes on with action 2");
    drive.seal(1, 2);
    assert_eq!(drive.ask(&next, "next"), "OK", "the next case binds with the same executionId");
    drive.refused(&arm_get(1, 3, &POD), "EXECUTION_NOT_BOUND", "the first case is no longer bound");
}

// Section 5 and 5.5: a restart between two cases on file stores. The gate is HELD because no end state is recorded, it
// takes no frame, and a second restart is HELD as well.
#[test]
fn a_restart_between_two_cases_is_held() {
    let spec = three();
    let certificate = spec.runs[0].certificate.clone();
    let place = Place::fresh("outside-borders", "between");
    let mut drive = Drive::first(&spec, place.stores(GEN_A, None));
    bound(&mut drive, &spec, FIRST, 1);
    drive.create(1, 1, &POD, &certificate, UID_ONE);
    drive.seal(1, 1);
    let mut journal = drive.journal();
    drop(drive);
    for turn in ["first", "second"] {
        let (mut drive, state) = Drive::again(&spec, place.stores(GEN_A, None)).expect("a restart");
        assert_eq!(state, "HELD", "the {turn} restart");
        journal.push("[\"RESTARTED\",\"HELD\"]".to_string());
        assert_eq!(drive.journal(), journal, "the {turn} restart: one more record");
        assert_eq!(place.scan(GEN_A).len(), journal.len(), "the {turn} restart: on the disk");
        let output = drive.step(&status(), "a frame after the restart");
        assert_eq!(show(&output), "{\"refusedChannel\":\"GENERATION_CHANNEL_USED\"}", "the {turn} restart");
        drive.step(&bind(&spec, NONCE, SECOND, 2), "a BIND after the restart");
        assert_eq!(drive.journal(), journal, "the {turn} restart: no further case is bound");
        drop(drive);
    }
    place.remove();
}

// Section 5.5 and 5.6: a restart after two cases with sealed actions and a normal close is CLOSED; the bound execution
// and the list of actions are those of the last BIND.
#[test]
fn a_restart_after_two_closed_cases_shows_the_last() {
    let spec = three();
    let certificate = spec.runs[0].certificate.clone();
    let place = Place::fresh("outside-borders", "closed");
    let mut drive = Drive::first(&spec, place.stores(GEN_A, None));
    bound(&mut drive, &spec, FIRST, 1);
    drive.create(1, 1, &POD, &certificate, UID_ONE);
    drive.seal(1, 1);
    assert_eq!(drive.ask(&arm_get(1, 2, &POD), "action 2"), "OK", "action 2 of the first case");
    drive.seal(1, 2);
    bound(&mut drive, &spec, SECOND, 2);
    assert_eq!(drive.ask(&arm_get(2, 1, &POD_TWO), "action 1"), "OK", "action 1 of the second case");
    drive.seal(2, 1);
    assert_eq!(drive.ask(&close("NORMAL_DRAIN"), "close"), "OK", "a normal close");
    drive.step(&plain("CHANNEL_LOST"), "the channel ends");
    drop(drive);
    let (drive, state) = Drive::again(&spec, place.stores(GEN_A, None)).expect("a restart");
    assert_eq!(state, "CLOSED", "every action of both cases is sealed");
    let end = drive.snapshot();
    assert_eq!(text(&end, "boundExecutionId"), execution(2), "the last BIND's execution");
    assert_eq!(text(&end, "channel"), "CLOSED", "the channel");
    let want = "{\"1\":{\"admittedBeforeInvalidation\":false,\"classification\":\"NOT_FORWARDED\",\"sealed\":true,\
                \"status\":\"TERMINAL\"}}";
    assert_eq!(show(field(&end, "actions")), want, "only the last BIND's actions");
    assert!(rows(&end, "failureMarker").is_empty(), "no marker");
    drop(drive);
    place.remove();
}

// Section 5.4: an ambiguous action of the first case stops the nonce at once (v3: the generation is HELD), and the
// restart is HELD.
#[test]
fn an_ambiguous_action_lets_no_case_follow() {
    let spec = three();
    let certificate = spec.runs[0].certificate.clone();
    let mut drive = Drive::memory(&spec);
    bound(&mut drive, &spec, FIRST, 1);
    let request = arm(1, 1, "CREATE", POD.digest, None, POD.create);
    assert_eq!(drive.ask(&request, "armed"), "OK", "the CREATE is armed");
    drive.consume(1, 1, &POD, &certificate);
    drive.step(&load("{\"type\":\"UPSTREAM_LOST\",\"conn\":\"c1x1\"}"), "the answer is lost");
    drive.seal(1, 1);
    assert_eq!(drive.state(), "HELD", "an ambiguous action holds the generation");
    for id in [FIRST, SECOND, THIRD] {
        drive.refused(&bind(&spec, NONCE, id, 2), "NOT_ACTIVE", &format!("{id} after the ambiguous action"));
    }
    let output = drive.step(&plain("GATE_RESTART"), "the restart");
    assert_eq!(text(&output, "restartState"), "HELD", "the restart");
}
