//! Helpers of the outside tests for I05 v5 (HE-003A4). They build configurations, events and journal records from
//! plain text and step one gate. Every file that uses them also has `mod support;`.
#![allow(dead_code)]

use effect_gate::fake_kernel::FakeKernel;
use effect_gate::frame;
use effect_gate::{Config, Event, FileStores, Gate, GateError, KernelObserver};
use i05_protocol::json::{JStr, Value};

use crate::support::{base_event, broker_frame, field, frame_input, load, rows, show, text, Mode};

/// The case names that the published vectors show the wire to know. A sixth and a seventh name can be added here;
/// the tests take the length from this list.
pub const WIRE_CASES: [&str; 5] = [
    "KUBERNETES_SMOKE",
    "ARBITRARY_NON_ROOT_UID",
    "DURABLE_RESTART",
    "CONTROL_CONTAINER_STARTUP",
    "DEFAULT_DENY_NETWORK",
];

pub const GEN_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const GEN_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub const CHALLENGE: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
pub const PEER: &str = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
pub const BODY: &str = "sha256:8888888888888888888888888888888888888888888888888888888888888888";
pub const SPACE: &str = "planeon-qual";
pub const UID_ONE: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
pub const UID_TWO: &str = "22222222-aaaa-4bbb-8ccc-000000000002";
pub const UID_THREE: &str = "11111111-aaaa-4bbb-8ccc-000000000002";

/// A manifest whose request templates the published vectors give (endpoint 198.51.100.7:6443).
pub struct Known {
    pub digest: &'static str,
    pub kind: &'static str,
    pub plural: &'static str,
    pub name: &'static str,
    pub size: u64,
    pub create: &'static str,
    pub get: &'static str,
}

pub const POD: Known = Known {
    digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    kind: "Pod",
    plural: "pods",
    name: "probe-pod",
    size: 1234,
    create: "sha256:3a27a2635d71e1c068c2be15e3f027bec15470b7ec035fd421bb51179337f57c",
    get: "sha256:815309fdb6f3da836521fc354b0fa853941e82501260e1e58117896a962780e0",
};

pub const MAP: Known = Known {
    digest: "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    kind: "ConfigMap",
    plural: "configmaps",
    name: "probe-config",
    size: 321,
    create: "sha256:11bf1f7916c698c04c4b3cda90e2c0d6ee50beef7be5acab6a17c88498e7e7c2",
    get: "sha256:ca76af0c6701b32976294e3837d74c195b362ad522b33a04e8407a2ddf3fb7b1",
};

pub const POD_TWO: Known = Known {
    digest: "sha256:0000000000000000000000000000000000000000000000000000000000000d01",
    kind: "Pod",
    plural: "pods",
    name: "probe-pod-two",
    size: 501,
    create: "sha256:5b3c7c450c391e9b5ca0fe1a52f7b3d50635f99f23ceb3b9c24b25de25c8879d",
    get: "sha256:9daab98edfc8430a34469ade3d8c0c8d9c73650643020f978978f2315185b1fa",
};

/// The published templates of a DELETE: of POD with UID_ONE, of POD_TWO with UID_ONE and with UID_THREE.
pub const DELETE_POD_ONE: &str = "sha256:f1e8a5ef962479a3889c694d36628ca36196f1abd9fd2670cf098419c24e06c0";
pub const DELETE_POD_TWO_ONE: &str = "sha256:e5fe7489e4464b08bfa9fc2dcb65f653826ac19e0340f0b4f05e294922d3b177";
pub const DELETE_POD_TWO_THREE: &str = "sha256:50b9151a03cff39ef5be78e75bde44410e68c8730c98d02ec9bb32ec7cf726fe";

pub fn digest(number: u64) -> String {
    format!("sha256:{number:064x}")
}

pub fn execution(number: u64) -> String {
    format!("{number:064x}")
}

pub fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

/// A list of texts as JSON.
pub fn list(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|item| format!("\"{item}\"")).collect();
    format!("[{}]", quoted.join(","))
}

/// A manifest of the signed profile.
#[derive(Clone)]
pub struct Item {
    pub digest: String,
    pub kind: String,
    pub namespace: String,
    pub name: String,
    pub size: u64,
}

impl Item {
    pub fn identity(&self) -> String {
        format!("{}/{}/{}", self.kind, self.namespace, self.name)
    }
}

pub fn item(digest: &str, kind: &str, namespace: &str, name: &str) -> Item {
    Item {
        digest: digest.to_string(),
        kind: kind.to_string(),
        namespace: namespace.to_string(),
        name: name.to_string(),
        size: 100,
    }
}

pub fn known(which: &Known) -> Item {
    let mut made = item(which.digest, which.kind, SPACE, which.name);
    made.size = which.size;
    made
}

#[derive(Clone)]
pub struct CaseSpec {
    pub id: String,
    pub request: String,
    pub manifests: Vec<String>,
    /// More members as JSON text, each with a comma before it.
    pub extra: String,
}

pub fn case(id: &str, request: u64, manifests: &[&str]) -> CaseSpec {
    CaseSpec { id: id.to_string(), request: digest(request), manifests: strings(manifests), extra: String::new() }
}

#[derive(Clone)]
pub struct RunSpec {
    pub nonce: String,
    pub binding: String,
    pub certificate: String,
    pub cases: Vec<CaseSpec>,
    /// More members as JSON text, each with a comma before it.
    pub extra: String,
}

pub fn run(nonce: &str, number: u64, cases: Vec<CaseSpec>) -> RunSpec {
    RunSpec {
        nonce: nonce.to_string(),
        binding: digest(0xb000 + number),
        certificate: digest(0xc000 + number),
        cases,
        extra: String::new(),
    }
}

/// One configuration of the gate in v5's form.
#[derive(Clone)]
pub struct Spec {
    pub generation: String,
    pub items: Vec<Item>,
    pub runs: Vec<RunSpec>,
    /// The four lists of `priorBindings`; a missing one makes the record incomplete.
    pub prior: Vec<(String, Vec<String>)>,
    /// More members of the configuration as JSON text, each with a comma before it.
    pub extra: String,
}

pub fn spec(generation: &str, items: Vec<Item>, runs: Vec<RunSpec>) -> Spec {
    let names = ["executionIds", "manifestDigests", "manifestIdentities", "runNonces"];
    Spec {
        generation: generation.to_string(),
        items,
        runs,
        prior: names.iter().map(|name| (name.to_string(), Vec::new())).collect(),
        extra: String::new(),
    }
}

impl Spec {
    pub fn run_of(&self, nonce: &str) -> &RunSpec {
        self.runs.iter().find(|run| run.nonce == nonce).unwrap_or_else(|| panic!("no run {nonce}"))
    }

    pub fn case_of(&self, nonce: &str, id: &str) -> &CaseSpec {
        let run = self.run_of(nonce);
        run.cases.iter().find(|case| case.id == id).unwrap_or_else(|| panic!("no case {id} in {nonce}"))
    }

    pub fn identity_of(&self, digest: &str) -> String {
        let found = self.items.iter().find(|item| item.digest == digest);
        found.unwrap_or_else(|| panic!("no manifest {digest}")).identity()
    }

    pub fn runs_text(&self) -> String {
        let mut runs = Vec::new();
        for run in &self.runs {
            let mut cases = Vec::new();
            for case in &run.cases {
                cases.push(format!(
                    "\"{}\":{{\"requestDigest\":\"{}\",\"manifests\":{}{}}}",
                    case.id,
                    case.request,
                    list(&case.manifests),
                    case.extra
                ));
            }
            runs.push(format!(
                "\"{}\":{{\"bindingDigest\":\"{}\",\"serverCertificateDigest\":\"{}\",\"cases\":{{{}}}{}}}",
                run.nonce,
                run.binding,
                run.certificate,
                cases.join(","),
                run.extra
            ));
        }
        format!("{{{}}}", runs.join(","))
    }

    /// The configuration's text around a given `runs` member.
    pub fn text_with_runs(&self, runs: &str) -> String {
        let mut manifests = Vec::new();
        for item in &self.items {
            manifests.push(format!(
                "\"{}\":{{\"apiVersion\":\"v1\",\"digest\":\"{}\",\"kind\":\"{}\",\"namespace\":\"{}\",\
                 \"name\":\"{}\",\"size\":{}}}",
                item.digest, item.digest, item.kind, item.namespace, item.name, item.size
            ));
        }
        let mut prior = Vec::new();
        for (name, values) in &self.prior {
            prior.push(format!("\"{name}\":{}", list(values)));
        }
        format!(
            "{{\"brokerChallenge\":\"{CHALLENGE}\",\"endpoint\":\"198.51.100.7:6443\",\"generation\":\"{}\",\
             \"manifests\":{{{}}},\"peerQualificationDigest\":\"{PEER}\",\"priorBindings\":{{{}}},\"runs\":{},\
             \"state\":\"ACTIVE\"{}}}",
            self.generation,
            manifests.join(","),
            prior.join(","),
            runs,
            self.extra
        )
    }

    pub fn value(&self) -> Value {
        load(&self.text_with_runs(&self.runs_text()))
    }

    pub fn config(&self) -> Config {
        match Config::from_value(&self.value()) {
            Ok(config) => config,
            Err(error) => panic!("the configuration is refused: {}", error.message()),
        }
    }
}

/// The text with which a configuration is refused; `None` when it is accepted.
pub fn refusal(document: &Value) -> Option<String> {
    match Config::from_value(document) {
        Ok(_) => None,
        Err(error) => Some(error.message().to_string()),
    }
}

/// The kernel table of all tests: worker n has the PID 4100 + n and the start 900000 + n.
pub fn kernel() -> FakeKernel {
    let mut processes = Vec::new();
    for number in 1..=60 {
        processes.push(format!(
            "{{\"cgroup\":\"/planeon.slice/planeon-capacity-broker.service/probe-worker\",\"pid\":{},\
             \"startTicks\":{}}}",
            4100 + number,
            900000 + number
        ));
    }
    let table = load(&format!("{{\"processes\":[{}]}}", processes.join(",")));
    FakeKernel::from_table(Some(&table)).unwrap_or_else(|error| panic!("the kernel table: {error}"))
}

// Events.

pub fn plain(kind: &str) -> Value {
    load(&format!("{{\"type\":\"{kind}\"}}"))
}

pub fn status() -> Value {
    load("{\"type\":\"FRAME\",\"operation\":\"GENERATION_STATUS\",\"payload\":{}}")
}

/// A right BIND_EXECUTION for a case of the configuration; `number` gives the executionId and the worker.
pub fn bind(spec: &Spec, nonce: &str, id: &str, number: u64) -> Value {
    let run = spec.run_of(nonce);
    let case = spec.case_of(nonce, id);
    load(&format!(
        "{{\"type\":\"FRAME\",\"operation\":\"BIND_EXECUTION\",\"payload\":{{\"executionId\":\"{}\",\
         \"bindingDigest\":\"{}\",\"reservationDigest\":\"{}\",\"runNonce\":\"{}\",\"caseId\":\"{}\",\
         \"requestDigest\":\"{}\",\"dispatchGeneration\":\"{}\",\"serverCertificateDigest\":\"{}\",\
         \"workerPid\":{},\"workerStartTicks\":{},\"peerQualificationDigest\":\"{PEER}\"}}}}",
        execution(number),
        run.binding,
        digest(0xdd0000 + number),
        nonce,
        id,
        case.request,
        spec.generation,
        run.certificate,
        4100 + number,
        900000 + number
    ))
}

/// The same event with another text in one member of its payload.
pub fn patched(event: &Value, key: &str, value: &str) -> Value {
    let mut payload = field(event, "payload").as_object().expect("a payload").clone();
    payload.insert(JStr::new(key), Value::str(value));
    let mut outer = event.as_object().expect("an event").clone();
    outer.insert(JStr::new("payload"), Value::Object(payload));
    Value::Object(outer)
}

pub fn arm(number: u64, action: u64, verb: &str, manifest: &str, uid: Option<&str>, template: &str) -> Value {
    let uid = match uid {
        Some(uid) => format!("\"{uid}\""),
        None => "null".to_string(),
    };
    load(&format!(
        "{{\"type\":\"FRAME\",\"operation\":\"ARM_ACTION\",\"payload\":{{\"executionId\":\"{}\",\"actionId\":{action},\
         \"verb\":\"{verb}\",\"manifestDigest\":\"{manifest}\",\"recordedUid\":{uid},\
         \"requestTemplateDigest\":\"{template}\"}}}}",
        execution(number)
    ))
}

pub fn arm_get(number: u64, action: u64, which: &Known) -> Value {
    arm(number, action, "GET", which.digest, None, which.get)
}

pub fn outcome(number: u64, action: u64) -> Value {
    load(&format!(
        "{{\"type\":\"FRAME\",\"operation\":\"ACTION_OUTCOME\",\"payload\":{{\"executionId\":\"{}\",\
         \"actionId\":{action}}}}}",
        execution(number)
    ))
}

pub fn close(reason: &str) -> Value {
    load(&format!(
        "{{\"type\":\"FRAME\",\"operation\":\"CLOSE_GENERATION\",\"payload\":{{\"reason\":\"{reason}\"}}}}"
    ))
}

/// The answer in one word: `OK`, the reason of a refusal, or the whole output when it is no response.
pub fn answer(output: &Value) -> String {
    match output.get("response") {
        Some(response) => {
            if text(response, "result") == "OK" {
                "OK".to_string()
            } else {
                text(response, "reason").to_string()
            }
        }
        None => show(output),
    }
}

/// One gate with its configuration.
pub struct Drive {
    pub gate: Gate,
    pub config: Value,
}

impl Drive {
    /// A gate in memory after its first frame.
    pub fn memory(spec: &Spec) -> Drive {
        let gate = Gate::new(spec.config()).expect("a gate in memory");
        Drive::opened(gate, spec)
    }

    /// A first start on file stores, after its first frame.
    pub fn first(spec: &Spec, stores: FileStores) -> Drive {
        let gate = Gate::create(spec.config(), stores).expect("a first start");
        Drive::opened(gate, spec)
    }

    fn opened(gate: Gate, spec: &Spec) -> Drive {
        let gate = gate.with_observer(Box::new(KernelObserver::new(kernel())));
        let mut drive = Drive { gate, config: spec.value() };
        assert_eq!(drive.ask(&status(), "the opening frame"), "OK", "the opening frame");
        assert_eq!(drive.state(), "ACTIVE", "a first start is ACTIVE");
        drive
    }

    /// A restart on file stores with the state that it reports.
    pub fn again(spec: &Spec, stores: FileStores) -> Result<(Drive, String), GateError> {
        let (gate, output) = Gate::open(spec.config(), stores)?;
        let gate = gate.with_observer(Box::new(KernelObserver::new(kernel())));
        let output = output.to_doc().to_value();
        let state = text(&output, "restartState").to_string();
        Ok((Drive { gate, config: spec.value() }, state))
    }

    pub fn step(&mut self, event: &Value, context: &str) -> Value {
        let mut fallbacks = 0usize;
        let typed = if text(event, "type") == "FRAME" {
            let built = broker_frame(&self.config, self.gate.next_sequence(), self.gate.last_digest(), event);
            Event::Frame(frame_input(built, Mode::Bytes, &mut fallbacks))
        } else {
            base_event(event, context)
        };
        assert_eq!(fallbacks, 0, "{context}: the frame has a canonical encoding");
        let output = self.gate.handle(typed).unwrap_or_else(|error| panic!("{context}: {error:?}"));
        output.to_doc().to_value()
    }

    pub fn ask(&mut self, event: &Value, context: &str) -> String {
        answer(&self.step(event, context))
    }

    pub fn snapshot(&self) -> Value {
        self.gate.snapshot().to_value()
    }

    pub fn state(&self) -> String {
        text(&self.snapshot(), "state").to_string()
    }

    /// The journal, one record a line in canonical JSON.
    pub fn journal(&self) -> Vec<String> {
        rows(&self.snapshot(), "journal").iter().map(show).collect()
    }

    /// Asks and expects a refusal that leaves the whole end state as it was.
    pub fn refused(&mut self, event: &Value, reason: &str, context: &str) {
        let before = show(&self.snapshot());
        assert_eq!(self.ask(event, context), reason, "{context}");
        assert_eq!(show(&self.snapshot()), before, "{context}: a refusal changes nothing");
    }

    /// Arms the action, forwards its CREATE and delivers a 201 with this UID; the action stays unsealed.
    pub fn create(&mut self, number: u64, action: u64, which: &Known, certificate: &str, uid: &str) {
        let context = format!("execution {number} action {action} creates {}", which.name);
        let request = arm(number, action, "CREATE", which.digest, None, which.create);
        assert_eq!(self.ask(&request, &context), "OK", "{context}: ARM");
        self.consume(number, action, which, certificate);
        let conn = format!("c{number}x{action}");
        let delivered = load(&format!(
            "{{\"type\":\"UPSTREAM_RESPONSE\",\"conn\":\"{conn}\",\"httpStatus\":201,\"bodyDigest\":\"{BODY}\",\
             \"uid\":\"{uid}\",\"resourceVersion\":\"41\"}}"
        ));
        let output = self.step(&delivered, &context);
        assert_eq!(text(&output, "classification"), "DELIVERED_RESULT", "{context}: the answer");
    }

    /// Sends the exact CREATE request of an armed action; the action is consumed and in flight.
    pub fn consume(&mut self, number: u64, action: u64, which: &Known, certificate: &str) {
        let context = format!("execution {number} action {action} sends {}", which.name);
        let conn = format!("c{number}x{action}");
        for kind in ["BACKLOG", "ACCEPT"] {
            self.step(&load(&format!("{{\"type\":\"{kind}\",\"conn\":\"{conn}\"}}")), &context);
        }
        let head = format!(
            "POST /api/v1/namespaces/{SPACE}/{} HTTP/1.1\\r\\nHost: 198.51.100.7:6443\\r\\n\
             Accept: application/json\\r\\nContent-Type: application/json\\r\\nContent-Length: {}\\r\\n\\r\\n",
            which.plural, which.size
        );
        let request = load(&format!(
            "{{\"type\":\"REQUEST\",\"conn\":\"{conn}\",\"certificateDigest\":\"{certificate}\",\
             \"head\":\"{head}\",\"bodyDigest\":\"{}\"}}",
            which.digest
        ));
        let output = self.step(&request, &context);
        assert_eq!(text(&output, "decision"), "FORWARD", "{context}: the request");
    }

    pub fn seal(&mut self, number: u64, action: u64) {
        let context = format!("execution {number} action {action} is sealed");
        assert_eq!(self.ask(&outcome(number, action), &context), "OK", "{context}");
    }
}

// Journal records as text.

/// The BIND record of a case (README section 3, step 10): its digests sorted, its identities sorted.
pub fn bind_record(spec: &Spec, nonce: &str, id: &str, number: u64) -> String {
    let mut digests = spec.case_of(nonce, id).manifests.clone();
    let mut identities: Vec<String> = digests.iter().map(|digest| spec.identity_of(digest)).collect();
    digests.sort();
    identities.sort();
    raw_bind(number, nonce, &digests, &identities)
}

pub fn raw_bind(number: u64, nonce: &str, digests: &[String], identities: &[String]) -> String {
    format!(
        "[\"BIND\",\"{}\",\"{nonce}\",\"{}\",{},{}]",
        execution(number),
        digest(0xdd0000 + number),
        list(digests),
        list(identities)
    )
}

pub fn arm_record(action: u64, manifest: &str) -> String {
    format!("[\"ARM\",{action},\"GET\",\"{manifest}\",null,\"{}\"]", digest(0x7e))
}

pub fn sealed_record(action: u64) -> String {
    format!("[\"SEALED\",{action},\"NOT_FORWARDED\",false]")
}

pub fn expired_record(number: u64) -> String {
    format!("[\"EXPIRED\",\"{}\"]", execution(number))
}

pub const CLOSED: &str = "[\"CLOSED\",\"NORMAL_DRAIN\",\"CLOSED\"]";
pub const INVALIDATED: &str = "[\"INVALIDATED\",\"REVOCATION\",\"INVALIDATED\"]";

/// One whole journal entry around a record's text.
pub fn entry(record: &str) -> Vec<u8> {
    frame::encode(record.as_bytes(), frame::COMMITTED).unwrap_or_else(|| panic!("no entry for {record}"))
}

/// The bytes of a journal file with these records.
pub fn entries(records: &[String]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for record in records {
        bytes.extend_from_slice(&entry(record));
    }
    bytes
}

/// Every file of a folder with its bytes, by name.
pub fn folder(path: &str) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    for found in std::fs::read_dir(path).expect("the folder reads") {
        let found = found.expect("a folder entry");
        let name = found.file_name().to_string_lossy().into_owned();
        let bytes = std::fs::read(found.path()).unwrap_or_else(|error| panic!("{name} reads: {error}"));
        files.push((name, bytes));
    }
    files.sort();
    files
}
