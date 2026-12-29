//! Outside tests for I05 v5 (HE-003A4), group 3: two generations in one place, and one name in two cases. The expected
//! values come from the text of contracts/i05-v5/README.md; the section stands above each test.
mod file_support;
mod outside_support;
mod policy_support;
mod support;

use effect_gate::file_store::journal_name;
use file_support::Place;
use outside_support::*;

const FIRST: &str = "KUBERNETES_SMOKE";
const SECOND: &str = "ARBITRARY_NON_ROOT_UID";
const THIRD: &str = "DURABLE_RESTART";

fn pod(number: u64, name: &str) -> Item {
    item(&digest(number), "Pod", SPACE, name)
}

fn one_case(id: &str, request: u64, manifests: &[u64]) -> CaseSpec {
    let mut made = case(id, request, &[]);
    made.manifests = manifests.iter().map(|number| digest(*number)).collect();
    made
}

/// Generation A: `run-old` binds its first case only (manifests 1 to 4); its second case (5) and the whole nonce
/// `run-signed` (6) are signed and never bound.
fn earlier() -> Spec {
    let items = (1..=6).map(|number| pod(number, &format!("old-{number}"))).collect();
    let old = vec![one_case(FIRST, 0x901, &[1, 2, 3, 4]), one_case(SECOND, 0x902, &[5])];
    let signed = vec![one_case(FIRST, 0x903, &[6])];
    spec(GEN_A, items, vec![run("run-old", 1, old), run("run-signed", 2, signed)])
}

/// A place in which generation A has bound `run-old`'s first case as execution 1 and ended.
fn after_the_earlier(name: &str) -> Place {
    let place = Place::fresh("outside-generations", name);
    let spec = earlier();
    let mut drive = Drive::first(&spec, place.stores(GEN_A, None));
    assert_eq!(drive.ask(&bind(&spec, "run-old", FIRST, 1), "earlier"), "OK", "the earlier generation binds");
    drop(drive);
    place
}

// Section 1 and section 3, step 4 (4c): a later generation refuses the nonce whole, also the case that was never bound
// and a case that is new, with the signed configuration of the nonce as it was.
#[test]
fn an_earlier_nonce_is_refused_whole() {
    let place = after_the_earlier("nonce");
    let mut later = earlier();
    later.generation = GEN_B.to_string();
    later.items.push(pod(7, "new-7"));
    later.runs[0].cases.push(one_case(THIRD, 0x904, &[7]));
    let mut drive = Drive::first(&later, place.stores(GEN_B, None));
    for id in [FIRST, SECOND, THIRD] {
        let event = bind(&later, "run-old", id, 2);
        drive.refused(&event, "EXECUTION_REPLAY", &format!("{id} of the earlier nonce"));
        let wrong = patched(&event, "requestDigest", BODY);
        drive.refused(&wrong, "EXECUTION_REPLAY", &format!("{id} of the earlier nonce, a wrong request digest"));
    }
    // A nonce that was only signed for the earlier generation is free (section 3, "Had bound").
    assert_eq!(drive.ask(&bind(&later, "run-signed", FIRST, 2), "signed"), "OK", "the nonce that was only signed");
    drop(drive);
    place.remove();
}

// Section 3, step 8 (8a to 8d) against an earlier generation's journal, and step 4 (4a).
#[test]
fn an_earlier_manifest_stops_the_whole_nonce() {
    let place = after_the_earlier("manifests");
    // Digest 1 comes back under a new name, name 2 under a new digest; so do 3 and 4 in the other case of a nonce.
    let items = vec![
        pod(1, "new-1"),
        pod(0x12, "old-2"),
        pod(3, "new-3"),
        pod(0x14, "old-4"),
        pod(0x21, "clean-1"),
        pod(0x22, "clean-2"),
        pod(0x23, "clean-3"),
        pod(5, "old-5"),
    ];
    let runs = vec![
        run("run-digest", 1, vec![one_case(FIRST, 0x911, &[1])]),
        run("run-name", 2, vec![one_case(FIRST, 0x912, &[0x12])]),
        run("run-other-digest", 3, vec![one_case(FIRST, 0x913, &[0x21]), one_case(SECOND, 0x914, &[3])]),
        run("run-other-name", 4, vec![one_case(FIRST, 0x915, &[0x22]), one_case(SECOND, 0x916, &[0x14])]),
        run("run-clean", 5, vec![one_case(FIRST, 0x917, &[0x23]), one_case(SECOND, 0x918, &[5])]),
    ];
    let later = spec(GEN_B, items, runs);
    let mut drive = Drive::first(&later, place.stores(GEN_B, None));
    let rows = [
        ("run-digest", FIRST, "(8a) a digest of this case"),
        ("run-name", FIRST, "(8b) an identity of this case"),
        ("run-other-digest", FIRST, "(8c) a digest of another case"),
        ("run-other-digest", SECOND, "(8a) beside a clean case"),
        ("run-other-name", FIRST, "(8d) an identity of another case"),
        ("run-other-name", SECOND, "(8b) beside a clean case"),
    ];
    for (nonce, id, context) in rows {
        let event = bind(&later, nonce, id, 2);
        drive.refused(&event, "MANIFEST_REUSED", context);
        // Step 7 comes before step 8.
        let wrong = patched(&event, "serverCertificateDigest", BODY);
        drive.refused(&wrong, "CERTIFICATE_MISMATCH", &format!("{context}, another certificate"));
    }
    // Manifest 5 stood in a case that the earlier generation never bound, so it does not count.
    let used = bind(&later, "run-clean", FIRST, 1);
    drive.refused(&used, "EXECUTION_REPLAY", "(4a) the earlier executionId");
    assert_eq!(drive.ask(&bind(&later, "run-clean", FIRST, 2), "clean"), "OK", "a clean case");
    assert_eq!(drive.ask(&bind(&later, "run-clean", SECOND, 3), "clean"), "OK", "a manifest that was only signed");
    drop(drive);
    place.remove();
}

// Section 3, "Manifests that this generation has bound do not count": also after a case of another nonce.
#[test]
fn this_generations_manifests_do_not_count() {
    let spec = earlier();
    let mut drive = Drive::memory(&spec);
    let rows = [("run-old", FIRST), ("run-signed", FIRST), ("run-old", SECOND)];
    for (index, (nonce, id)) in rows.iter().enumerate() {
        let context = format!("{id} of {nonce}");
        assert_eq!(drive.ask(&bind(&spec, nonce, id, index as u64 + 1), &context), "OK", "{context}");
    }
}

// Section 5.1: a record of an earlier generation is not compared with the configuration, and a torn one there blocks
// nothing and stops no new generation; the whole records beside it still block.
#[test]
fn torn_records_of_an_earlier_generation_block_nothing() {
    let place = after_the_earlier("torn");
    let old = earlier();
    let records = [
        // Malformed, so torn: an executionId in capitals, and one member too many.
        bind_record(&old, "run-old", FIRST, 1).replace(&execution(1), &"A".repeat(64)),
        bind_record(&old, "run-old", SECOND, 5).replace("[\"BIND\"", "[\"BIND\",1"),
        raw_bind(3, "run-gone", &[digest(0x77)], &["Pod/planeon-qual/gone".to_string()]),
    ];
    std::fs::write(place.file(&journal_name(GEN_A)), entries(&records)).expect("the earlier journal");
    let mut later = earlier();
    later.generation = GEN_B.to_string();
    later.items.push(pod(0x77, "again"));
    later.runs.push(run("run-gone", 3, vec![one_case(FIRST, 0x921, &[0x77])]));
    let mut drive = Drive::first(&later, place.stores(GEN_B, None));
    drive.refused(&bind(&later, "run-gone", FIRST, 9), "EXECUTION_REPLAY", "the nonce of the whole record");
    drive.refused(&bind(&later, "run-old", FIRST, 3), "EXECUTION_REPLAY", "the executionId of the whole record");
    let context = "the nonce and the manifests of the torn records";
    assert_eq!(drive.ask(&bind(&later, "run-old", FIRST, 1), context), "OK", "{context}");
    assert_eq!(drive.ask(&bind(&later, "run-old", SECOND, 5), context), "OK", "{context}, the next case");
    drop(drive);
    place.remove();
}

// Section 3, "Had bound means": an entry of the signed `priorBindings` blocks without any journal, each list alone.
// The entry of a manifest is one of the nonce's other case (8c, 8d).
#[test]
fn the_signed_prior_record_blocks_too() {
    let mut spec = earlier();
    let rows = [
        (0, execution(1), "EXECUTION_REPLAY"),
        (1, digest(5), "MANIFEST_REUSED"),
        (2, "Pod/planeon-qual/old-5".to_string(), "MANIFEST_REUSED"),
        (3, "run-old".to_string(), "EXECUTION_REPLAY"),
    ];
    for (list, value, reason) in rows {
        spec.prior[list].1 = vec![value];
        let mut drive = Drive::memory(&spec);
        let context = format!("an entry in {}", spec.prior[list].0);
        // The entry names the second case's manifest; the first case is asked.
        drive.refused(&bind(&spec, "run-old", FIRST, 1), reason, &context);
        assert_eq!(drive.ask(&bind(&spec, "run-signed", FIRST, 2), &context), "OK", "{context}: another nonce");
        spec.prior[list].1.clear();
    }
}

// Section 2, steps 5 and 8: one manifest or one object cannot stand in two cases of a nonce; one name under another
// kind or in another namespace is another object, and both cases bind.
#[test]
fn one_name_in_two_cases() {
    let first = pod(1, "same");
    let rows = [
        (item(&digest(2), "Pod", SPACE, "same"), Some("a manifest identity resolves to more than one manifest")),
        (item(&digest(2), "Service", SPACE, "same"), None),
        (item(&digest(2), "ConfigMap", SPACE, "same"), None),
        (item(&digest(2), "Pod", "planeon-qual-two", "same"), None),
    ];
    for (second, text) in rows {
        let context = format!("Pod/planeon-qual/same and {}", second.identity());
        let cases = vec![one_case(FIRST, 0x901, &[1]), one_case(SECOND, 0x902, &[2])];
        let spec = spec(GEN_A, vec![first.clone(), second], vec![run("run-one", 1, cases)]);
        assert_eq!(refusal(&spec.value()).as_deref(), text, "{context}");
        if text.is_none() {
            let mut drive = Drive::memory(&spec);
            assert_eq!(drive.ask(&bind(&spec, "run-one", FIRST, 1), &context), "OK", "{context}: the first");
            assert_eq!(drive.ask(&bind(&spec, "run-one", SECOND, 2), &context), "OK", "{context}: the second");
        }
    }
    let cases = vec![one_case(FIRST, 0x901, &[1]), one_case(SECOND, 0x902, &[1])];
    let spec = spec(GEN_A, vec![first], vec![run("run-one", 1, cases)]);
    let text = "a manifest digest belongs to more than one case";
    assert_eq!(refusal(&spec.value()).as_deref(), Some(text), "one manifest in two cases");
}
