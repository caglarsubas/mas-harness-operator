//! The I05 v5 contract replay (HE-003A4): the 60 case transcripts V01-V60 and the 18 order transcripts OB01-OB18 through
//! effect-gate's observation driver on the fake kernel, on both frame paths and on file stores where the restart is a
//! process restart; the 63 configuration refusals, the 9 model-event refusals, and the 201 starts with their 23 end
//! states, each start on real files (index, journals and marker written as frames before the stores open).

mod file_support;
mod observation_support;
mod policy_support;
mod support;

use std::collections::{BTreeMap, BTreeSet};

use effect_gate::fake_kernel::{convert_v3_config, convert_v4_config, FakeKernel};
use effect_gate::file_store::{document_name, journal_name, marker_name, INDEX_NAME};
use effect_gate::{frame, status, Event, FaultHandle, FileStores, Gate, GateError, KernelObserver, Observation,
                  PolicyGate, PolicyGateError, Stores, JOURNAL_MISFIT};
use file_support::{distinct_devices, generation_of, kept, Place};
use i05_protocol::json::{self, JStr, Value};
use i05_protocol::sha256;
use observation_support::*;
use support::*;

const V5_VECTORS: &str = include_str!("../../../contracts/i05-v5/vectors.json");
const V3_VECTORS: &str = include_str!("../../../contracts/i05-v3/vectors.json");
const V3_SUPPLEMENT: &str = include_str!("../../../contracts/i05-v3-supplement/vectors.json");
const V3_SCHEMA: &str = include_str!("../../../contracts/i05-v3/channel.schema.json");
const V3_MAPPING: &str = include_str!("../../../contracts/i05-v3/outcome-mapping.json");

fn ids(rows: &[Value]) -> Vec<&str> {
    rows.iter().map(|row| text(row, "id")).collect()
}

fn numbered(prefix: &str, count: usize) -> Vec<String> {
    (1..=count).map(|n| format!("{prefix}{n:02}")).collect()
}

#[test]
fn the_header_pins_the_v3_inputs_and_the_counts_are_the_contracts() {
    let vectors = load(V5_VECTORS);
    assert_eq!(text(&vectors, "schemaVersion"), "planeon.internal.effect-gate-model-vectors/v5");
    assert_eq!(text(&vectors, "modelVersion"), "planeon.internal.effect-gate-model/v5");
    assert_eq!(text(&vectors, "frameVersion"), i05_protocol::FRAME_VERSION);
    assert_eq!(text(&vectors, "evidenceClass"), "DATA_CHECK_ONLY");
    for (key, bytes) in [("vectors", V3_VECTORS), ("supplement", V3_SUPPLEMENT), ("schema", V3_SCHEMA),
                         ("outcomeMapping", V3_MAPPING)] {
        let ours = sha256::hex(&sha256::digest(bytes.as_bytes()));
        assert_eq!(text(field(field(&vectors, "v3"), key), "sha256"), ours, "{key}: the pinned v3 file is ours");
    }
    let count = |key: &str| rows(&vectors, key).len();
    assert_eq!((count("transcripts"), count("orderTranscripts"), count("configRefusals"), count("eventRefusals"),
                count("starts"), count("endStates")), (60, 18, 63, 9, 201, 23));
    for name in ["CASES", "CASES_LATER"] {
        assert!(split_v5(field(field(&vectors, "configs"), name)).is_ok(), "{name} is accepted");
    }
}

/// One transcript row in memory, on both frame paths: outputs, final snapshot, log, and the kernel's injections used up.
fn check_row(row: &Value, configs: &Value, failures: &mut Vec<String>) -> Observed {
    let id = text(row, "id");
    let config = field(configs, text(row, "config"));
    let mut last = None;
    for mode in [Mode::Value, Mode::Bytes] {
        let split = split_v5(config).unwrap_or_else(|error| panic!("{id}: configuration refused: {error}"));
        let run = replay_observed(split, config, rows(row, "events"), mode, id);
        if let Err(difference) = compare(&run.replay, row) {
            failures.push(format!("{id} ({mode:?}): {difference}"));
        }
        if run.log != expected_log(row) {
            failures.push(format!("{id} ({mode:?}): log {:?} expected {:?}", run.log, expected_log(row)));
        }
        if run.dropped != 0 || !run.kernel.idle() || run.kernel.fault().is_some() {
            failures.push(format!("{id} ({mode:?}): dropped {}, idle {}, fault {:?}", run.dropped, run.kernel.idle(),
                                  run.kernel.fault()));
        }
        assert_eq!(run.replay.value_fallbacks, 0, "{id}: every built frame has a canonical encoding");
        last = Some(run);
    }
    last.expect("a run")
}

#[test]
fn case_transcripts_v01_to_v60() {
    let vectors = load(V5_VECTORS);
    let transcripts = rows(&vectors, "transcripts");
    assert_eq!(ids(transcripts), numbered("V", 60));
    let mut failures = Vec::new();
    let refused: usize =
        transcripts.iter().map(|row| check_row(row, field(&vectors, "configs"), &mut failures).refused).sum();
    assert!(failures.is_empty(), "{} differences:\n{}", failures.len(), failures.join("\n"));
    assert!(refused > 0, "a worker outside the cgroup is refused and changes nothing");
}

#[test]
fn order_transcripts_ob01_to_ob18() {
    let vectors = load(V5_VECTORS);
    let transcripts = rows(&vectors, "orderTranscripts");
    assert_eq!(ids(transcripts), numbered("OB", 18));
    let mut failures = Vec::new();
    let mut answers = BTreeSet::new();
    for (index, row) in transcripts.iter().enumerate() {
        assert_eq!(text(row, "worker"), ["OUTSIDER", "WRONG_START"][index % 2]);
        let run = check_row(row, field(&vectors, "configs"), &mut failures);
        // The refused BIND is never observed: the log holds only what earlier BINDs observed.
        assert!(run.log.iter().all(|entry| entry.observation == Observation::Observed), "{}", text(row, "id"));
        let last = run.replay.outputs.last().expect("an output");
        assert_eq!(text(field(last, "response"), "reason"), text(row, "answer"), "{}", text(row, "id"));
        answers.insert(text(row, "answer"));
    }
    assert!(failures.is_empty(), "{} differences:\n{}", failures.len(), failures.join("\n"));
    assert_eq!(answers.into_iter().collect::<Vec<_>>(),
               ["CERTIFICATE_MISMATCH", "EXECUTION_REPLAY", "GENERATION_MISMATCH", "MANIFEST_REUSED", "UNKNOWN_BINDING"]);
}

/// One vector event on a gate beside its fake kernel; its output.
fn step(gate: &mut Gate, kernel: &FakeKernel, config: &Value, event: &Value, context: &str) -> Value {
    if text(event, "type") != "FRAME" && kernel.event(event).unwrap_or_else(|error| panic!("{context}: {error}")) {
        return empty();
    }
    let typed = if text(event, "type") == "FRAME" {
        let built = broker_frame(config, gate.next_sequence(), gate.last_digest(), event);
        let mut fallbacks = 0;
        let input = frame_input(built, Mode::Bytes, &mut fallbacks);
        assert_eq!(fallbacks, 0, "{context}: a canonical frame");
        Event::Frame(input)
    } else {
        base_event(event, context)
    };
    gate.handle(typed).unwrap_or_else(|error| panic!("{context}: {error:?}")).to_doc().to_value()
}

/// Every transcript again on file stores; a GATE_RESTART drops the gate and opens it on the same files. The outputs are
/// the vectors', and so is the end state without the members a process restart does not keep.
#[test]
fn case_transcripts_on_files_with_process_restarts() {
    let vectors = load(V5_VECTORS);
    let mut failures = Vec::new();
    let mut restarts = 0;
    for row in rows(&vectors, "transcripts") {
        let id = text(row, "id");
        let config = field(field(&vectors, "configs"), text(row, "config"));
        let generation = generation_of(config);
        let place = Place::fresh("i05-v5-files", id);
        let plan = FaultHandle::default();
        let (typed, kernel) = split_v5(config).expect("a configuration");
        let mut gate = Gate::create(typed, place.stores(&generation, Some(plan.clone()))).expect("a first start")
            .with_observer(Box::new(KernelObserver::new(kernel.clone())));
        let mut outputs = Vec::new();
        let mut restarted = false;
        for (index, event) in rows(row, "events").iter().enumerate() {
            if text(event, "type") != "GATE_RESTART" {
                outputs.push(step(&mut gate, &kernel, config, event, &format!("{id} event {index}")));
                continue;
            }
            drop(gate);
            let (typed, _) = split_v5(config).expect("a configuration");
            let (reopened, output) =
                Gate::open(typed, place.stores(&generation, Some(plan.clone()))).unwrap_or_else(|error| panic!("{id}: {error:?}"));
            gate = reopened.with_observer(Box::new(KernelObserver::new(kernel.clone())));
            outputs.push(output.to_doc().to_value());
            restarted = true;
            restarts += 1;
        }
        let want = rows(row, "outputs");
        if outputs.len() != want.len() || !outputs.iter().zip(want).all(|(got, want)| json::json_eq(got, want)) {
            failures.push(format!("{id}: outputs {:?}", outputs.iter().map(show).collect::<Vec<_>>()));
        }
        let (got, want) = (gate.snapshot().to_value(), field(row, "final").clone());
        let (got, want) = if restarted { (kept(&got, &[]), kept(&want, &[])) } else { (got, want) };
        if !json::json_eq(&got, &want) {
            failures.push(format!("{id}: final\n  got  {}\n  want {}", show(&got), show(&want)));
        }
        if place.scan(&generation) != gate.journal() {
            failures.push(format!("{id}: the journal file's scan differs from the mirror"));
        }
        drop(gate);
        place.remove();
    }
    assert!(failures.is_empty(), "{} differences:\n{}", failures.len(), failures.join("\n"));
    assert_eq!(restarts, 7);
}

/// A row's configuration: the named one, `override` put in, then `absent` taken out.
fn configured(vectors: &Value, name: &str, row: &Value) -> Value {
    let changed = merged(field(field(vectors, "configs"), name), field(row, "override"));
    let mut object = changed.as_object().expect("a configuration").clone();
    for name in row.get("absent").and_then(Value::as_array).unwrap_or_default() {
        object.remove(&JStr::new(name.as_str().expect("a member name"))).expect("the member is there");
    }
    Value::Object(object)
}

#[test]
fn configuration_refusals_c01_to_c63() {
    let vectors = load(V5_VECTORS);
    let refusals = rows(&vectors, "configRefusals");
    assert_eq!(ids(refusals), numbered("C", 63));
    let mut failures = Vec::new();
    for row in refusals {
        let refusal = split_v5(&configured(&vectors, "CASES", row)).err();
        if refusal.as_deref() != Some(text(row, "expect")) {
            failures.push(format!("{}: {refusal:?}, expected {}", text(row, "id"), text(row, "expect")));
        }
    }
    assert!(failures.is_empty(), "{} differences:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn model_event_refusals_m01_to_m09() {
    let vectors = load(V5_VECTORS);
    let config = field(field(&vectors, "configs"), "CASES");
    let refusals = rows(&vectors, "eventRefusals");
    assert_eq!(ids(refusals), numbered("M", 9));
    for row in refusals {
        let id = text(row, "id");
        let (typed, kernel) = split_v5(config).expect("CASES");
        let mut gate = Gate::new(typed).expect("gate").with_observer(Box::new(KernelObserver::new(kernel.clone())));
        let mut refusal = None;
        for event in rows(row, "events") {
            match kernel.event(event) {
                Ok(true) => {}
                Ok(false) => {
                    step(&mut gate, &kernel, config, event, id);
                }
                Err(text) => {
                    refusal = Some(text);
                    break;
                }
            }
        }
        assert_eq!(refusal.as_deref(), Some(text(row, "expect")), "model-event refusal {id}");
    }
}

/// How a row's `["TORN"]` entry is written: a committed frame that holds no record, or a frame never committed.
#[derive(Clone, Copy, Debug)]
enum TornAs {
    NoRecord,
    Uncommitted,
}

/// A journal entry of the vectors as its frame: a list canonically, `recordText` byte for byte.
fn entry_frame(entry: &Value, torn: TornAs) -> Vec<u8> {
    let payload = match entry.get("recordText") {
        Some(text) => text.as_str().expect("recordText is text").as_bytes().to_vec(),
        None => json::canonical(entry).expect("a canonical entry"),
    };
    let mark = match torn {
        TornAs::Uncommitted if payload == br#"["TORN"]"# => frame::PENDING,
        _ => frame::COMMITTED,
    };
    frame::encode(&payload, mark).expect("a frame")
}

fn journal_bytes(entries: &Value, torn: TornAs) -> Vec<u8> {
    entries.as_array().expect("a journal").iter().flat_map(|entry| entry_frame(entry, torn)).collect()
}

/// Every file below the two store directories, by path.
fn files(place: &Place) -> BTreeMap<String, Vec<u8>> {
    let mut found = BTreeMap::new();
    for directory in [&place.journal, &place.marker] {
        for entry in std::fs::read_dir(directory).expect("a store directory") {
            let path = entry.expect("an entry").path().to_string_lossy().into_owned();
            found.insert(path.clone(), std::fs::read(&path).expect("a file"));
        }
    }
    found
}

/// Writes what a start row says is there: the index, the earlier journals, its own journal and the marker.
fn plant(place: &Place, generation: &str, row: &Value, torn: TornAs) {
    let index: Vec<u8> = rows(row, "index")
        .iter()
        .flat_map(|name| frame::encode(&frame::generation_payload(name.as_str().expect("a generation")), frame::COMMITTED))
        .flatten()
        .collect();
    if !index.is_empty() {
        std::fs::write(place.file(INDEX_NAME), index).expect("the index");
    }
    for earlier in rows(row, "earlierJournals") {
        let bytes = journal_bytes(field(earlier, "journal"), torn);
        std::fs::write(place.file(&journal_name(text(earlier, "generation"))), bytes).expect("an earlier journal");
    }
    if !matches!(field(row, "journal"), Value::Null) {
        std::fs::write(place.file(&journal_name(generation)), journal_bytes(field(row, "journal"), torn)).expect("the journal");
    }
    if let Some(marker) = rows(row, "failureMarker").first() {
        let part = |at: usize| marker.as_array().and_then(|parts| parts.get(at)).and_then(Value::as_str).expect("a marker");
        let bytes = frame::encode(&frame::marker_payload(part(0), part(1)), frame::COMMITTED).expect("a frame");
        std::fs::write(place.marker_file(&marker_name(generation)), bytes).expect("the marker");
    }
}

/// One start on files; the end state after it, `None` for a refused start.
fn start(vectors: &Value, row: &Value, torn: TornAs) -> Result<Option<Value>, String> {
    let id = text(row, "id");
    let config = configured(vectors, text(row, "config"), row);
    let generation = generation_of(&config);
    let place = Place::fresh("i05-v5-starts", &format!("{id}-{torn:?}"));
    plant(&place, &generation, row, torn);
    let planted = files(&place);
    let expect = field(row, "expect");
    let (typed, kernel) = split_v5(&config).map_err(|error| format!("configuration refused: {error}"))?;
    let stores = place.stores(&generation, None);
    let own = place.file(&journal_name(&generation));
    let before = planted.get(&own).cloned().unwrap_or_default();
    let entries = stores.entries().to_vec();
    // The gate program's own choice between a first start and a restart.
    let fresh = stores.journal_created() && stores.indexed_now() && entries.is_empty() && !stores.marker_file_exists();
    let started = if fresh { Gate::create(typed, stores) } else { Gate::open(typed, stores).map(|(gate, _)| gate) };
    let mut gate = match (started, text(expect, "start")) {
        (Err(GateError::JournalMisfit), "REFUSED") => {
            if text(expect, "text") != JOURNAL_MISFIT {
                return Err(format!("the refusal's text is {JOURNAL_MISFIT:?}"));
            }
            if files(&place) != planted {
                return Err("a refused start changed a file".to_string());
            }
            place.remove();
            return Ok(None);
        }
        (Ok(gate), "FIRST_START") if fresh => gate,
        (Ok(gate), "RESTART") if !fresh => gate,
        (got, want) => return Err(format!("started {:?} (fresh {fresh}), expected {want}", got.map(|_| "a gate"))),
    };
    gate = gate.with_observer(Box::new(KernelObserver::new(kernel.clone())));
    let state = gate.snapshot().to_value();
    if text(&state, "state") != text(expect, "state") || text(&state, "channel") != text(expect, "channel") {
        return Err(format!("{} {}, expected {}", text(&state, "state"), text(&state, "channel"), show(expect)));
    }
    let scan = place.scan(&generation);
    let added: Vec<Value> = scan.iter().skip(entries.len()).map(|entry| entry.to_doc().to_value()).collect();
    if !json::json_eq(&Value::Array(added.clone()), field(expect, "newRecords")) {
        return Err(format!("new records {:?}", added.iter().map(show).collect::<Vec<_>>()));
    }
    if scan != gate.journal() || !Place::bytes(&own).starts_with(&before) {
        return Err("the journal file is not what was there and the new records".to_string());
    }
    for (index, after) in rows(row, "then").iter().enumerate() {
        let got = step(&mut gate, &kernel, &config, field(after, "frame"), &format!("{id} then {index}"));
        if !json::json_eq(&got, field(after, "answer")) {
            return Err(format!("then {index}: got {} expected {}", show(&got), show(field(after, "answer"))));
        }
    }
    drop(gate);
    place.remove();
    Ok(Some(state))
}

#[test]
fn starts_on_files_and_their_end_states() {
    let vectors = load(V5_VECTORS);
    let ends: BTreeMap<&str, &Value> =
        rows(&vectors, "endStates").iter().map(|row| (text(row, "start"), field(row, "final"))).collect();
    assert_eq!(ends.len(), 23);
    let mut failures = Vec::new();
    let (mut refused, mut compared) = (0, 0);
    for row in rows(&vectors, "starts") {
        let id = text(row, "id");
        for torn in [TornAs::NoRecord, TornAs::Uncommitted] {
            match (start(&vectors, row, torn), ends.get(id)) {
                (Err(error), _) => failures.push(format!("{id} ({torn:?}): {error}")),
                (Ok(None), None) => refused += 1,
                (Ok(None), Some(_)) => failures.push(format!("{id} ({torn:?}): refused, but it has an end state")),
                (Ok(Some(state)), Some(want)) if !json::json_eq(&state, want) => {
                    failures.push(format!("{id} ({torn:?}): end state\n  got  {}\n  want {}", show(&state), show(want)));
                }
                (Ok(Some(_)), Some(_)) => compared += 1,
                (Ok(Some(_)), None) => {}
            }
        }
    }
    assert!(failures.is_empty(), "{} differences:\n{}", failures.len(), failures.join("\n"));
    assert_eq!((refused, compared), (2 * 29, 2 * 23));
}

/// The I07 vectors' ACTIVE configuration in v5's form, its generation, and a journal of it that holds a BIND which is no
/// case of the configuration (the first refused start's).
fn policy_misfit() -> (Value, String, Vec<u8>) {
    let i07 = load(policy_support::I07_VECTORS);
    let (v4, _) = convert_v3_config(field(field(&i07, "configs"), "ACTIVE")).expect("v4's conversion");
    let config = convert_v4_config(&v4).expect("v5's conversion");
    let generation = generation_of(&config);
    let vectors = load(V5_VECTORS);
    let refused = rows(&vectors, "starts").iter().find(|row| text(field(row, "expect"), "start") == "REFUSED").expect("a refusal");
    let bytes = journal_bytes(field(refused, "journal"), TornAs::NoRecord);
    (config, generation, bytes)
}

/// The gate program starts a `PolicyGate`: for a generation that the index names it refuses the same journal, writes
/// nothing, and its exit status is 27.
#[test]
fn a_policy_gate_refuses_a_journal_that_does_not_fit() {
    let (config, generation, bytes) = policy_misfit();
    let place = Place::fresh("i05-v5-policy", "misfit");
    let index = frame::encode(&frame::generation_payload(&generation), frame::COMMITTED).expect("a frame");
    std::fs::write(place.file(INDEX_NAME), index).expect("the index");
    std::fs::write(place.file(&journal_name(&generation)), bytes).expect("the journal");
    let before = files(&place);
    let error = match PolicyGate::open(&config, &load(policy_support::KINDS), place.stores(&generation, None)) {
        Ok(_) => panic!("the start is not refused"),
        Err(error) => error,
    };
    assert!(matches!(error, PolicyGateError::Gate(GateError::JournalMisfit)), "{error:?}");
    assert_eq!(status::gate_open(&error), 27);
    assert_eq!(files(&place), before);
    place.remove();
}

/// The index does not name the generation, but its journal is there: a restart too, opened as the gate program opens it.
/// The opening has written the document file and the index entry before the comparison refuses. No record and no failure
/// marker is written, and a second start refuses again and changes nothing.
#[test]
fn a_misfit_that_the_index_does_not_name_leaves_only_the_openings_files() {
    let (config, generation, bytes) = policy_misfit();
    let kinds = load(policy_support::KINDS);
    let place = Place::fresh("i05-v5-policy", "misfit-not-indexed");
    let own = place.file(&journal_name(&generation));
    std::fs::write(&own, &bytes).expect("the journal");
    let digest = format!("sha256:{}", "d".repeat(64));
    let refuse = || {
        let stores = FileStores::open_bound(&place.journal, &place.marker, &generation, &digest, &distinct_devices, None)
            .expect("the stores open");
        let found = (stores.journal_created(), stores.indexed_now(), stores.entries().is_empty());
        match PolicyGate::open(&config, &kinds, stores) {
            Ok(_) => panic!("the start is not refused"),
            Err(error) => (found, status::gate_open(&error)),
        }
    };
    assert_eq!(refuse(), ((false, true, false), 27));
    let after = files(&place);
    let names = [place.file(INDEX_NAME), own.clone(), place.file(&document_name(&generation))];
    assert_eq!(after.keys().cloned().collect::<BTreeSet<_>>(), names.into_iter().collect::<BTreeSet<_>>());
    assert_eq!(after.get(&own), Some(&bytes), "the journal is as it was");
    assert_eq!(place.index(), std::slice::from_ref(&generation));
    assert_eq!(refuse(), ((false, false, false), 27));
    assert_eq!(files(&place), after, "a second refused start changes nothing");
    place.remove();
}
