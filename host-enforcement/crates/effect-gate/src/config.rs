//! The gate's resolved inputs for one generation (the vectors' `configs`): its generation and initial state, the
//! peer-qualification digest, the signed endpoint, the signed profile's manifests, the runs and the bindings of
//! earlier generations.
//!
//! HE-003A3 (I05 v4, DESIGN section 3, owner decision Q-A3-1 (a)): the configuration lists no worker; the gate
//! observes the kernel at every BIND (`observation`). A configuration carrying v3's static `observedWorkers` list is
//! refused with v4's text (vector C01), and that check runs first, before the unknown-field check, so C01 answers C01.
//! v4's conversion of a v3 configuration is the test-only fake kernel's.
//!
//! HE-003A4 (I05 v5, README section 2): a run nonce holds one or more cases, each with its own request digest and its
//! own manifests. The refusals come in the contract's order and wording, each step over the whole configuration before
//! the next: the static worker list; `runs` absent or no object; for one nonce after the other, in the order of their
//! bytes, the five rows of its step 5; then a manifest outside the signed profile, a manifest digest in two runs or
//! twice in one case, an identity of two manifests, and the priorBindings shape. A member of a wrong type below `runs`
//! counts as not closed. Any other field of a wrong type and an unknown field are refused after `runs` was seen to be
//! an object and before its members are read (R10-defined: the model would raise KeyError or TypeError, or ignore it).

use std::collections::{BTreeMap, BTreeSet};

use i05_protocol::json::{Object, Value};
use i05_protocol::{Kind, Manifest};

use crate::types::State;

/// One case of a run (I05 v5): the request it answers and the digests of the manifests it may arm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    pub request_digest: String,
    pub manifests: Vec<String>,
}

/// One run's resolved binding: what all its cases share, and the cases, keyed by case ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub binding_digest: String,
    pub server_certificate_digest: String,
    pub cases: BTreeMap<String, Case>,
}

/// The bindings of earlier generations, from their durable BIND records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PriorBindings {
    pub execution_ids: BTreeSet<String>,
    pub run_nonces: BTreeSet<String>,
    pub manifest_digests: BTreeSet<String>,
    pub manifest_identities: BTreeSet<String>,
}

/// A validated configuration.
#[derive(Clone, Debug)]
pub struct Config {
    pub generation: String,
    pub state: State,
    pub peer_qualification_digest: String,
    pub endpoint: String,
    /// The signed profile, keyed by manifest digest.
    pub manifests: BTreeMap<String, Manifest>,
    /// The runs, keyed by run nonce.
    pub runs: BTreeMap<String, Run>,
    pub prior: PriorBindings,
}

/// A refused configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl ConfigError {
    pub fn message(&self) -> &str {
        &self.0
    }
}

fn refuse<T>(message: &str) -> Result<T, ConfigError> {
    Err(ConfigError(message.to_string()))
}

const FIELDS: [&str; 8] = ["generation", "brokerChallenge", "state", "peerQualificationDigest", "endpoint", "manifests",
                           "runs", "priorBindings"];

/// I05 v4's refusal of a static worker list (vector C01, contract text).
pub const STATIC_WORKERS_REFUSED: &str =
    "v4 observes the kernel; a static observedWorkers list is refused (convert_v3_config)";

fn text(object: &Object, key: &str) -> Result<String, ConfigError> {
    match object.get(key).and_then(Value::as_str) {
        Some(value) => Ok(value.to_string()),
        None => refuse(&format!("configuration field {key} is missing or not text")),
    }
}

fn object<'a>(value: Option<&'a Value>, what: &str) -> Result<&'a Object, ConfigError> {
    value.and_then(Value::as_object).map_or_else(|| refuse(&format!("configuration field {what} is not an object")), Ok)
}

fn text_list(value: Option<&Value>, what: &str) -> Result<Vec<String>, ConfigError> {
    let Some(items) = value.and_then(Value::as_array) else {
        return refuse(&format!("configuration field {what} is not a list"));
    };
    items
        .iter()
        .map(|item| item.as_str().map(str::to_string))
        .collect::<Option<Vec<String>>>()
        .map_or_else(|| refuse(&format!("configuration field {what} holds a value that is not text")), Ok)
}

/// An object's members in the order of their names' bytes.
fn in_byte_order<'a>(object: &'a Object, refusal: &str) -> Result<BTreeMap<&'a str, &'a Value>, ConfigError> {
    let named = object.iter().map(|(name, member)| name.as_str().map(|name| (name, member)));
    named.collect::<Option<BTreeMap<_, _>>>().map_or_else(|| refuse(refusal), Ok)
}

/// A closed v5 run, its cases not yet read: exactly the three members, with at least one case.
fn closed_run(entry: &Value) -> Option<(String, String, &Object)> {
    let run = entry.as_object().filter(|run| run.len() == 3)?;
    let binding = run.get("bindingDigest")?.as_str()?;
    let certificate = run.get("serverCertificateDigest")?.as_str()?;
    let cases = run.get("cases")?.as_object().filter(|cases| !cases.is_empty())?;
    Some((binding.to_string(), certificate.to_string(), cases))
}

/// A closed v5 case: exactly the two members.
fn closed_case(entry: &Value) -> Option<Case> {
    let case = entry.as_object().filter(|case| case.len() == 2)?;
    let manifests = case.get("manifests")?.as_array()?.iter().map(|digest| digest.as_str().map(str::to_string));
    Some(Case { request_digest: case.get("requestDigest")?.as_str()?.to_string(), manifests: manifests.collect::<Option<_>>()? })
}

/// Step 5 of I05 v5's refusals: the five rows from top to bottom for one nonce, then for the next.
fn read_runs(runs: &Object) -> Result<BTreeMap<String, Run>, ConfigError> {
    let mut read = BTreeMap::new();
    for (nonce, entry) in in_byte_order(runs, "a run nonce is not text")? {
        let Some((binding_digest, server_certificate_digest, entries)) = closed_run(entry) else {
            return refuse("a run is not a closed v5 run");
        };
        let mut cases = BTreeMap::new();
        for (case_id, entry) in in_byte_order(entries, "a case ID is not text")? {
            let Some(case) = closed_case(entry) else { return refuse("a case is not a closed v5 case") };
            cases.insert(case_id.to_string(), case);
        }
        if cases.values().map(|case| &case.request_digest).collect::<BTreeSet<_>>().len() != cases.len() {
            return refuse("a request digest belongs to more than one case");
        }
        if cases.len() > 1 && cases.values().any(|case| case.manifests.is_empty()) {
            return refuse("a run with several cases has a case without a manifest");
        }
        // A digest that stands twice in one case is a later step's fault, so each case counts it once here.
        let mut seen = BTreeSet::new();
        for case in cases.values() {
            let own: BTreeSet<&String> = case.manifests.iter().collect();
            if own.iter().any(|digest| seen.contains(digest)) {
                return refuse("a manifest digest belongs to more than one case");
            }
            seen.extend(own);
        }
        read.insert(nonce.to_string(), Run { binding_digest, server_certificate_digest, cases });
    }
    Ok(read)
}

impl Config {
    /// What a BIND record says of a case (I05 v5 section 3, step 10): its manifests' digests and their identities, each
    /// list sorted on its own.
    pub fn lists_of(&self, case: &Case) -> (Vec<String>, Vec<String>) {
        let mut digests = case.manifests.clone();
        digests.sort();
        let mut identities: Vec<String> =
            digests.iter().filter_map(|digest| self.manifests.get(digest)).map(Manifest::identity).collect();
        identities.sort();
        (digests, identities)
    }

    /// Parses and validates a configuration document.
    pub fn from_value(document: &Value) -> Result<Config, ConfigError> {
        let root = object(Some(document), "configuration")?;
        if root.get("observedWorkers").is_some() {
            return refuse(STATIC_WORKERS_REFUSED);
        }
        let entries = object(root.get("runs"), "runs")?;
        for (key, _) in root.iter() {
            if !key.as_str().is_some_and(|name| FIELDS.contains(&name)) {
                return refuse("unknown configuration field");
            }
        }
        let generation = text(root, "generation")?;
        let state = State::parse(&text(root, "state")?).map_or_else(|| refuse("configuration field state is not a state"), Ok)?;
        let peer_qualification_digest = text(root, "peerQualificationDigest")?;
        let endpoint = text(root, "endpoint")?;
        let mut manifests = BTreeMap::new();
        for (digest, entry) in object(root.get("manifests"), "manifests")?.iter() {
            let digest = digest.as_str().map_or_else(|| refuse("a manifest digest is not text"), Ok)?;
            let entry = object(Some(entry), "manifests entry")?;
            let kind = Kind::parse(&text(entry, "kind")?).map_or_else(|| refuse("a manifest kind is not renderable"), Ok)?;
            let size = entry.get("size").and_then(Value::as_int).and_then(|size| size.to_u64());
            let size = size.map_or_else(|| refuse("a manifest size is not a byte count"), Ok)?;
            manifests.insert(digest.to_string(), Manifest {
                api_version: text(entry, "apiVersion")?,
                kind,
                namespace: text(entry, "namespace")?,
                name: text(entry, "name")?,
                digest: text(entry, "digest")?,
                size,
            });
        }
        let runs = read_runs(entries)?;
        // The contract's steps 6 to 8, over the manifests that stand in a case.
        let cases = runs.values().flat_map(|run| run.cases.values());
        let listed: Vec<&String> = cases.flat_map(|case| case.manifests.iter()).collect();
        if !listed.iter().all(|digest| manifests.contains_key(*digest)) {
            return refuse("a run manifest is not in the signed profile");
        }
        if listed.iter().collect::<BTreeSet<_>>().len() != listed.len() {
            return refuse("a manifest digest resolves to more than one run");
        }
        let identities: Vec<String> = listed.iter().filter_map(|digest| manifests.get(*digest)).map(Manifest::identity).collect();
        if identities.iter().collect::<BTreeSet<_>>().len() != identities.len() {
            return refuse("a manifest identity resolves to more than one manifest");
        }
        let prior = match root.get("priorBindings") {
            Some(Value::Object(prior))
                if prior.len() == 4
                    && ["executionIds", "runNonces", "manifestDigests", "manifestIdentities"]
                        .iter()
                        .all(|key| matches!(prior.get(key), Some(Value::Array(_)))) =>
            {
                prior
            }
            _ => return refuse("an incomplete priorBindings record"),
        };
        let set = |key: &str| -> Result<BTreeSet<String>, ConfigError> {
            Ok(text_list(prior.get(key), "priorBindings")?.into_iter().collect())
        };
        let prior = PriorBindings {
            execution_ids: set("executionIds")?,
            run_nonces: set("runNonces")?,
            manifest_digests: set("manifestDigests")?,
            manifest_identities: set("manifestIdentities")?,
        };
        Ok(Config { generation, state, peer_qualification_digest, endpoint, manifests, runs, prior })
    }
}
