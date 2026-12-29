"""OP-ADOPT-001: the records of H1's baseline agree with go.mod, go.sum, each other and the packet's contracts.

Reads files of this repository only, writes nothing and opens no socket. It judges records: no cluster, no upstream
page and no licence text is read here.
"""
from __future__ import annotations

import hashlib
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KUBERNETES = ROOT / "adoption/kubernetes"
HELM = ROOT / "adoption/helm"
JSON_FILES = (KUBERNETES / "PROVIDER.json", KUBERNETES / "SBOM.cdx.json", KUBERNETES / "LICENCES.json",
              KUBERNETES / "VECTORS.json", HELM / "PROVIDER.json")
FILES = JSON_FILES + (KUBERNETES / "NOTICE.md", HELM / "NOTICE.md", Path(__file__).resolve(),
                      ROOT / "task-packets/OP-ADOPT-001.yaml")
HEX64 = re.compile(r"[0-9a-f]{64}")
E_MAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+([.][A-Za-z0-9-]+)*[.][A-Za-z]{2,}")
ZERO_BILL_WORDS = ("Load" + "Balancer", "Node" + "Port")
PLACEHOLDER = re.compile(r"(?i)\b(TODO|TBD|FIXME|XXX|PLACEHOLDER)\b|<[A-Za-z][A-Za-z -]*>")
OWNER = "ACCEPTED_BY_OWNER"
POLICY_DIGESTS = ["fa3a4398acafc3960eaaae9f5396d4e96d91e6ff252b83f6c53e1f5f0d8a40d0",
                  "f6a8c0796857cf40906df3e6bc483122988b91271cc77b3aaed4d4e213d864c2"]
TABLES = {
    "OP-ADOPT-001-LICENCE-OUTCOMES.r0.tsv": (52, "012e453406dc5056867b801048cbdf38e7f7ea8dc61eeed85861a0e39f617889"),
    "OP-ADOPT-001-LICENCE-REVIEW.r1.tsv": (97, "01a5b7e044abbd40ce38fce7a46326fdbade228b28007c5fe7c203675ea9f744"),
}
RENEW = ("A packet that changes go.mod, go.sum or the Go version in tools.lock names adoption/kubernetes/ and tests/adoption/ in "
         "its allowedPaths and renews PROVIDER.json, SBOM.cdx.json, LICENCES.json, NOTICE.md and the counts and digests in "
         "tests/adoption/test_provider_records.py, after a new licence review.")
CHECKED = ("OP-ENGINE-CONNECT-001 names the same two folders when it fills checkedVersions or changes the adapter's state "
           "NOT_BUILT.")
GO = json.loads((ROOT / "tools.lock").read_text(encoding="utf-8"))["tools"]["go"]["version"]
GO_OF_THE_ORDER = "1.26.7"
STDLIB = ("Go's standard library and runtime, Go {}, are linked as well; their licence texts and known security faults are not "
          "reviewed here.")
G2_PARTS = ["licences", "notices", "parts list", "signatures", "known security faults"]
IDENTIFIERS = {"Apache-2.0", "BSD-3-Clause", "ISC", "MIT"}
OWNER_BASIS = ("the project owner's written answer 2 of 2026-12-16; the project keeps the file, sha256 "
               "54b118e1924d4bd3eb2986d069aef895f94f680341ca4f4b43be2f82890e397e")
REVIEW = "the project's own licence review of December 2026: "
CASES = [
    ("A", OWNER, "sigs.k8s.io/randfill NOTICE: contributors who could not be reached for the CNCF agreement", OWNER_BASIS),
    ("B", OWNER, "the PATENTS text of seven modules", OWNER_BASIS),
    ("C", "COVERED", "sigs.k8s.io/json README: an unused link label; it has no row",
     REVIEW + "the label points to Creative Commons 4.0 and nothing uses it, so no text falls under it"),
    ("D", "COVERED", "gnostic-models third_party/google: 13 .proto files with a header of their own",
     REVIEW + "the headers are Apache-2.0 or BSD-3-Clause, each file has a row, and no .go file names the folder"),
    ("E", "COVERED", "client_golang NOTICE: it points to two other projects for licence details",
     REVIEW + "the notice has a row and must be carried with the image"),
]
METHOD = [
    "Files whose name begins with LICENSE, LICENCE, COPYING or NOTICE, in upper or lower case and with any ending, at any "
    "depth, and PATENTS files at a module's root were hashed and read.",
    "In the 7,906 .go files the text before the package clause was searched for Apache, BSD, GPL, LGPL, AGPL and MPL "
    "wording. No GPL, LGPL, AGPL or MPL header was found. Six modules have both Apache and BSD headers, and all six have an "
    "AND expression.",
    "Not searched: other file types, apart from the 13 .proto files of case D, and other licence names.",
    "A module's expression is every distinct identifier in its rows, sorted and joined with AND.",
]
SUPPORTED_BASIS = ("owner's answer of 2026-12-27; supported is the owner's word, checked is said only after a check has passed on "
                   "that version")
CLIENT_BASIS = ("general rule in the README of k8s.io/client-go v0.36.0: what client and server have in common works, and the "
                "client cannot use what only the server has; the README's own table ends at 1.34")
VECTOR_BASIS = ("Data of this repository, not a public contract. The form is that of internal/controller/foundation/plan.go; its "
                "function validateManifest took both on 2026-12-29 at commit 74ab003287add0de1887787e20e1fdae55bffc46. No API "
                "server has seen them.")
OPEN_POINTS = [
    ("NOT_READ", "until when Kubernetes repairs 1.36 and 1.37", "a read of upstream's release pages"),
    ("NOT_READ", "whether the API server looks at the object's name when an apply creates it, on 1.36 and on 1.37; the adapter "
     "is to have rights for named objects only",
     "a read of upstream's source at 1.36 and 1.37.1, then the check of OP-ENGINE-CONNECT-001"),
    ("NOT_RUN", "whether the operator works against an API server of 1.36 and of 1.37",
     "the check of OP-ENGINE-CONNECT-001, once for each version"),
    ("NOT_READ", "known security faults of the 52 modules", "a read of the Go vulnerability index"),
    ("NOT_READ", f"licence texts and known security faults of Go's standard library and runtime, Go {GO}",
     f"a licence review of Go {GO} and a read of the Go vulnerability index"),
    ("NOT_DECIDED", "when a newer version is supported and when 1.36 is dropped", "an answer of the owner"),
]
GATE_MEANINGS = {
    "asks": {
        "G1": "Publish exact owner packet and public-contract compatibility; preserve all existing predecessors and source locks.",
        "G2": "Pin provider version, image/package and transitive offline assets; component licenses, model/dataset rights, SBOM, notices, signatures and vulnerabilities pass review.",
        "G3": "Build a thin adapter using released interfaces; compare real pinned-package behavior to contract vectors. Fake surfaces do not qualify an upstream.",
        "G4": "Verify built-in managed, external attachment and custom modes separately. Existing external systems are never provisioned, migrated, upgraded or deleted by attachment.",
        "G5": "Prove denied egress, no hosted API/key/download/telemetry/license check and no incremental billing on existing authorized capacity.",
        "G6": "Independently test tenant isolation, policy failure, permission escalation, cancellation, stale state and domain/data readiness.",
        "G7": "Qualify exact Linux profile and selected bundle offline install, restart, outage, upgrade, export/reindex, data migration and recovery. macOS source tests are not Linux evidence.",
        "G8": "Keep source, CI, merge, artifact, deployment, runtime, assurance and tenant acceptance separate; only exact capability/version/mode/environment evidence satisfies a release floor.",
    },
    "closureG2": "The licences, the notices and the parts list are recorded. Signatures and known security faults are not reviewed, so "
                 "the gate as a whole is not passed.",
    "source": {"atCommit": "0be0eb99939409042d6658fd0b5b5eff4f1b2625", "member": "commonGates",
               "path": "architecture/research-adoption.json", "repository": "harness-onion",
               "sha256": "18dadbbe9aa29b69d18b9ded27e27f6057cf03b437190d14477b2c6908dbc5d5"},
    "states": {
        "NOT_RUN": "The check has not been run.",
        "OPEN": "Not recorded yet.",
        "PARTIAL": "A part is recorded; the rest is named OPEN.",
        "RECORDED": "The facts are written in these files. It does not mean that the gate is passed.",
        "RECORDED_BY_REFERENCE": "The facts stand in another file, which is named here.",
    },
}
MODULE_TIME_BASIS = ("version time of sigs.k8s.io/controller-runtime v0.24.1 in the pinned module cache, which is upstream's commit "
                     "time")
SOURCE_DIGESTS = {"go.mod": "7818fee4e93564b8d436fef8e62392a2312a86e09915da305f2f19df5491a24b",
                  "go.sum": "7c202da36b53f925dce64a431e6bd41ec40a925af2d2162ab35b8374229ad99d"}
PROSE_DIGESTS = {"adoption/kubernetes/NOTICE.md": "88ea728f5d876a4c9aacbc2ce8183b3166149f626de38fd159f7ab5bee610ad0",
                 "adoption/helm/NOTICE.md": "ded4075e356835e936f1f253e87b9db2c41a27b58b243c9776e2034ad63592c5"}
PROSE = "The words of this notice changed. Read it whole against the records beside it; if it is true, put its new digest here."
BASE = "74ab003287add0de1887787e20e1fdae55bffc46"
RBAC, OPERATOR_CHART = "rbac.authorization.k8s.io", "deploy/helm/operator/templates/resources.yaml"
VERIFIER_CHART, PLAN = "deploy/helm/bundle-verifier/templates/resources.yaml", "internal/controller/foundation/plan.go"
INTERFACES = [
    ("CHART_OBJECT", "apiextensions.k8s.io", "v1", ["CustomResourceDefinition"],
     "config/crd/harness.planeon.ai_harnessinstallations.yaml"),
    ("CHART_OBJECT", "apps", "v1", ["Deployment"], "config/manager/manager.yaml"),
    ("CHART_OBJECT", RBAC, "v1", ["Role"], "config/rbac/role.yaml"),
    ("CHART_OBJECT", RBAC, "v1", ["RoleBinding"], "config/rbac/role_binding.yaml"),
    ("CHART_OBJECT", "core", "v1", ["ServiceAccount"], "config/rbac/service_account.yaml"),
    ("CHART_OBJECT", "batch", "v1", ["Job"], VERIFIER_CHART),
    ("CHART_OBJECT", "core", "v1", ["ServiceAccount"], VERIFIER_CHART),
    ("CHART_OBJECT", "networking.k8s.io", "v1", ["NetworkPolicy"], VERIFIER_CHART),
    ("CHART_OBJECT", "apps", "v1", ["Deployment"], OPERATOR_CHART),
    ("CHART_OBJECT", "core", "v1", ["Service", "ServiceAccount"], OPERATOR_CHART),
    ("CHART_OBJECT", RBAC, "v1", ["Role", "RoleBinding"], OPERATOR_CHART),
    ("OPERATOR_RIGHT", "coordination.k8s.io", "v1", ["Lease"], "config/rbac/role.yaml"),
    ("OPERATOR_RIGHT", "core", "v1", ["Event"], "config/rbac/role.yaml"),
    ("OPERATOR_RIGHT", "harness.planeon.ai", "v1alpha1",
     ["HarnessInstallation", "HarnessInstallation/finalizers", "HarnessInstallation/status"], "config/rbac/role.yaml"),
    ("PLAN_KIND", "core", "v1", ["ConfigMap", "LimitRange", "ResourceQuota", "ServiceAccount"], PLAN),
    ("PLAN_KIND", "networking.k8s.io", "v1", ["NetworkPolicy"], PLAN),
    ("PLAN_KIND", RBAC, "v1", ["Role", "RoleBinding"], PLAN),
]
ROW_COLUMNS = ("module", "version", "path", "where", "kind", "identifier", "sha256", "bytes", "case")
MODULE_COLUMNS = ("module", "version", "expression", "outcome")
TEXT_KINDS = ("LICENCE_TEXT", "NOTICE", "PATENT_GRANT")
LATER_GATES = {**{f"G{number}": "NOT_RUN" for number in range(3, 8)}, "G8": "RECORDED"}
QUARANTINE = {"minimumDays": 7, "policyItem": "SUPPLY-QUARANTINE-001", "source": "OWNER_DECISION"}
ADVISORIES = {"due": "before the first packet that publishes the operator image", "state": "NOT_ASKED"}
PRODUCT_GROUP = "harness.planeon.ai"
QUOTA_KEYS = {"configmaps", "limits.cpu", "limits.memory", "pods", "requests.cpu", "requests.memory", "services"}
VECTOR_DIGESTS = {
    "default-deny": (210, "sha256:92fc525c2c0cfbab72f70aca9e3c1dd74c7b29a3c8d9ae849bfda3a09585b5bf"),
    "foundation-quota": (256, "sha256:697589ae43ca46e5a723edfb6d0dc83b127052a942be756470a6b57a8ffddd83"),
}


def no_duplicates(pairs):
    names = [name for name, _ in pairs]
    if len(names) != len(set(names)):
        raise ValueError(f"duplicate key in {names}")
    return dict(pairs)


def load(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)


def strings(value):
    if isinstance(value, dict):
        for name, member in value.items():
            yield name
            yield from strings(member)
    elif isinstance(value, list):
        for member in value:
            yield from strings(member)
    elif isinstance(value, str):
        yield value


def digests(value):
    if isinstance(value, dict):
        for name, member in value.items():
            if name == "sha256":
                yield member
            yield from digests(member)
    elif isinstance(value, list):
        for member in value:
            yield from digests(member)


def required_modules():
    """The require lines of go.mod, in a block or on a line of their own."""
    found, block = [], False
    for line in (ROOT / "go.mod").read_text(encoding="utf-8").splitlines():
        words = line.split("//")[0].replace("(", " ( ").replace(")", " ) ").split()
        if words[:2] == ["require", "("]:
            block = True
        elif block and words[:1] == [")"]:
            block = False
        elif words[:1] == ["require"]:
            found.append(tuple(words[1:]))
        elif block and words:
            found.append(tuple(words))
    return set(found)


def other_lines():
    """The first word of each line of go.mod outside its require lines and blocks."""
    found, block = [], False
    for line in (ROOT / "go.mod").read_text(encoding="utf-8").splitlines():
        words = line.split("//")[0].replace("(", " ( ").replace(")", " ) ").split()
        if block or words[:1] == ["require"]:
            block = words[:1] != [")"] and (block or words[1:2] == ["("])
        elif words:
            found.append(words[0])
    return found


def scalars(value):
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        for member in value:
            yield from scalars(member)
    else:
        yield value


def prose_digest(path):
    """The sha256 of a notice without its table lines, which are compared with the rows."""
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if not line.startswith("|")]
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def table_digest(columns, rows):
    """The sha256 of the tab-separated source table that these rows come from; null stands there as a dash."""
    lines = [columns] + [["-" if row[name] is None else str(row[name]) for name in columns] for row in rows]
    return hashlib.sha256("".join("\t".join(line) + "\n" for line in lines).encode("utf-8")).hexdigest()


def flat(path):
    return " ".join(path.read_text(encoding="utf-8").split())


def pairs(rows):
    return [(row["module"], row["version"]) for row in rows]


def expression(rows):
    found = set()
    for row in rows:
        if row["identifier"] is not None:
            found.update(row["identifier"].split(" AND "))
    return " AND ".join(sorted(found))


class ProviderRecordsTest(unittest.TestCase):
    maxDiff = None

    def keys(self, value, *names):
        self.assertEqual(set(value), set(names))

    def test_files_are_there_and_in_the_one_form(self):
        for path in FILES:
            with self.subTest(path=path.name):
                raw = path.read_bytes()
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
                self.assertNotIn(b"\r", raw)
                self.assertTrue(raw.endswith(b"\n") and not raw.endswith(b"\n\n"))
                raw.decode("utf-8")
        for path in JSON_FILES:
            with self.subTest(path=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertEqual(text, json.dumps(load(path), ensure_ascii=False, indent=1, sort_keys=True) + "\n")
                self.assertLessEqual({type(value) for value in scalars(load(path))}, {str, int, type(None)})

    def test_no_address_no_billed_service_no_placeholder(self):
        for path in FILES:
            with self.subTest(path=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertIsNone(E_MAIL.search(text))
                for word in ZERO_BILL_WORDS:
                    self.assertNotIn(word.casefold(), text.casefold())
        for path in JSON_FILES:
            for value in strings(load(path)):
                with self.subTest(path=path.name, value=value):
                    self.assertNotEqual(value.strip(), "")
                    self.assertIsNone(PLACEHOLDER.search(value))

    def test_every_digest_has_64_lowercase_hex_characters(self):
        count = 0
        for path in JSON_FILES:
            for value in digests(load(path)):
                count += 1
                self.assertIsNotNone(HEX64.fullmatch(value), value)
        self.assertGreater(count, 97)

    def test_closure_sbom_and_licences_equal_go_mod(self):
        wanted = required_modules()
        self.assertEqual(len(wanted), 52, RENEW)
        closure = load(KUBERNETES / "PROVIDER.json")["closure"]["modules"]
        licences = load(KUBERNETES / "LICENCES.json")
        components = load(KUBERNETES / "SBOM.cdx.json")["components"]
        self.assertEqual(pairs(closure), sorted(wanted), RENEW)
        self.assertEqual(pairs(licences["modules"]), sorted(wanted), RENEW)
        self.assertEqual([(row["name"], row["version"]) for row in components], sorted(wanted), RENEW)
        self.assertEqual(set(pairs(licences["rows"])), wanted, RENEW)

    def test_go_mod_and_go_sum_are_those_of_the_records(self):
        self.assertEqual(other_lines(), ["module", "go"], "no replace, exclude or other line: the records name what go.mod requires. " + RENEW)
        for name, digest in SOURCE_DIGESTS.items():
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name + " changed. " + RENEW)

    def test_every_h1_is_that_of_go_sum(self):
        text = (ROOT / "go.sum").read_text(encoding="utf-8")
        sums = {(name, version): value for name, version, value in re.findall(r"(?m)^(\S+) (\S+) (h1:\S+)$", text)}
        for row in load(KUBERNETES / "PROVIDER.json")["closure"]["modules"]:
            self.keys(row, "h1", "module", "version")
            self.assertEqual(row["h1"], sums.get((row["module"], row["version"])), RENEW)

    def test_renewal_rule_and_standard_library_are_said(self):
        notice, order = flat(KUBERNETES / "NOTICE.md"), flat(ROOT / "task-packets/OP-ADOPT-001.yaml")
        for sentence in (RENEW, CHECKED):
            self.assertIn(sentence, notice)
            self.assertIn(sentence, order)
        self.assertIn(STDLIB.format(GO_OF_THE_ORDER), order)
        self.assertEqual(re.findall(r"runtime, Go ([0-9.]+[0-9])", notice), [GO], RENEW)
        self.assertIn(STDLIB.format(GO), notice, RENEW)
        self.assertIn("and Go's own licence with them", flat(KUBERNETES / "NOTICE.md"))

    def test_sbom(self):
        sbom = load(KUBERNETES / "SBOM.cdx.json")
        self.keys(sbom, "bomFormat", "components", "metadata", "specVersion", "version")
        self.assertEqual((sbom["bomFormat"], sbom["specVersion"], sbom["version"]), ("CycloneDX", "1.5", 1))
        self.assertEqual(sbom["metadata"], {
            "component": {"name": "mas-harness-operator", "type": "application"},
            "properties": [
                {"name": "scope", "value": "the Go modules that cmd/operator links for linux/amd64 and linux/arm64; "
                                           "cmd/bundle-verifier links none. " + STDLIB.format(GO)},
                {"name": "golang:h1", "value": "a hash over a module's folder as go.sum has it, not the SHA-256 of a file"},
            ],
        }, RENEW)
        closure = {row["module"]: row for row in load(KUBERNETES / "PROVIDER.json")["closure"]["modules"]}
        licences = {row["module"]: row for row in load(KUBERNETES / "LICENCES.json")["modules"]}
        for row in sbom["components"]:
            with self.subTest(module=row["name"]):
                self.assertEqual(row, {
                    "licenses": [{"expression": licences[row["name"]]["expression"]}],
                    "name": row["name"],
                    "properties": [{"name": "golang:h1", "value": closure[row["name"]]["h1"]}],
                    "purl": f"pkg:golang/{row['name']}@{row['version']}",
                    "type": "library",
                    "version": row["version"],
                })

    def test_licence_rows_modules_and_outcomes(self):
        licences = load(KUBERNETES / "LICENCES.json")
        self.keys(licences, "cases", "method", "modules", "policy", "rows", "tables")
        rows = licences["rows"]
        self.assertEqual(len(rows), 97, RENEW)
        self.assertEqual(licences["method"], METHOD, RENEW)
        self.keys(licences["policy"], "custody", "files", "kind", "note")
        self.assertEqual((licences["policy"]["kind"], licences["policy"]["custody"], licences["policy"]["note"]),
                         ("GO_MODULE", "UPSTREAM_PINNED", "a reading of the policy, not legal advice"))
        self.assertEqual(licences["policy"]["files"], [
            {"path": "legal/third-party-license-policy.yaml", "repository": "harness-onion", "sha256": POLICY_DIGESTS[0]},
            {"amendment": "LIC-HOST-A1", "path": "legal/license-policy-amendment/amendment.json",
             "repository": "harness-onion", "sha256": POLICY_DIGESTS[1]},
        ])
        self.assertEqual(licences["tables"], [{"name": name, "rows": TABLES[name][0], "sha256": TABLES[name][1]}
                                              for name in sorted(TABLES, reverse=True)], RENEW)
        self.assertEqual(table_digest(ROW_COLUMNS, rows), TABLES["OP-ADOPT-001-LICENCE-REVIEW.r1.tsv"][1], RENEW)
        self.assertEqual(table_digest(MODULE_COLUMNS, licences["modules"]),
                         TABLES["OP-ADOPT-001-LICENCE-OUTCOMES.r0.tsv"][1], RENEW)
        kinds = {"LICENCE_TEXT", "NOTICE", "PATENT_GRANT", "SOURCE_HEADER", "SOURCE_FILE_NAME_MATCH"}
        for row in rows:
            self.keys(row, "bytes", "case", "identifier", "kind", "module", "path", "sha256", "version", "where")
            self.assertIn(row["kind"], kinds)
            self.assertIn(row["where"], {"ROOT", "SUBFOLDER"})
            self.assertIn(row["case"], {None, "A", "B", "D", "E"})
            self.assertGreater(row["bytes"], 0)
        self.assertEqual(len({(row["module"], row["path"]) for row in rows}), 97)
        outcomes = {"DEFAULT_ALLOWED": 0, "ACCEPTED_AND": 0}
        for module in licences["modules"]:
            with self.subTest(module=module["module"]):
                self.keys(module, "expression", "module", "outcome", "version")
                own = [row for row in rows if row["module"] == module["module"]]
                self.assertTrue(any(row["where"] == "ROOT" and row["kind"] == "LICENCE_TEXT" for row in own))
                self.assertEqual(module["expression"], expression(own))
                self.assertLessEqual(set(module["expression"].split(" AND ")), IDENTIFIERS, RENEW)
                wanted = "ACCEPTED_AND" if " AND " in module["expression"] else "DEFAULT_ALLOWED"
                self.assertEqual(module["outcome"], wanted)
                outcomes[wanted] += 1
        self.assertEqual(outcomes, {"DEFAULT_ALLOWED": 41, "ACCEPTED_AND": 11}, RENEW)

    def test_licence_cases_carry_the_rulings(self):
        licences = load(KUBERNETES / "LICENCES.json")
        self.assertEqual(licences["cases"], [{"basis": basis, "case": case, "ruling": ruling, "subject": subject}
                                             for case, ruling, subject, basis in CASES])
        marked = {letter: sum(row["case"] == letter for row in licences["rows"]) for letter in "ABDE"}
        self.assertEqual(marked, {"A": 1, "B": 7, "D": 13, "E": 1}, RENEW)
        self.assertEqual({(row["case"], row["module"], row["path"]) for row in licences["rows"] if row["case"] in {"A", "E"}},
                         {("A", "sigs.k8s.io/randfill", "NOTICE"), ("E", "github.com/prometheus/client_golang", "NOTICE")})

    def test_versions_and_compatibility(self):
        provider = load(KUBERNETES / "PROVIDER.json")
        self.assertEqual(provider["supportedVersions"], ["1.36", "1.37"])
        self.assertEqual(provider["supportedVersionsBasis"], SUPPORTED_BASIS)
        self.assertEqual(provider["checkedVersions"], [], CHECKED)
        self.assertEqual((provider["clientServerCompatibility"]["client"], provider["clientServerCompatibility"]["basis"]),
                         ("v0.36.0", CLIENT_BASIS), RENEW)
        self.keys(provider["clientServerCompatibility"], "basis", "client", "rows")
        for row in provider["clientServerCompatibility"]["rows"]:
            self.keys(row, "relation", "tested", "version")
        self.assertEqual({row["version"]: (row["relation"], row["tested"]) for row in
                          provider["clientServerCompatibility"]["rows"]},
                         {"1.36": ("SAME_MINOR_AS_CLIENT", "NOT_RUN"), "1.37": ("SERVER_ONE_MINOR_NEWER", "NOT_RUN")}, CHECKED)
        self.assertEqual(len(provider["clientServerCompatibility"]["rows"]), 2)

    def test_interfaces_are_stable_ones(self):
        interfaces = load(KUBERNETES / "PROVIDER.json")["interfaces"]
        self.keys(interfaces, "atCommit", "rows")
        self.assertEqual(interfaces["atCommit"], BASE)
        self.assertEqual([(row["use"], row["group"], row["version"], row["kinds"], row["source"]) for row in interfaces["rows"]],
                         INTERFACES)
        for row in interfaces["rows"]:
            self.keys(row, "group", "kinds", "source", "use", "version")
            if row["group"] != PRODUCT_GROUP:
                self.assertRegex(row["version"], r"^v[0-9]+$")

    def test_kubernetes_provider_and_gates(self):
        provider = load(KUBERNETES / "PROVIDER.json")
        self.keys(provider, "adapter", "advisories", "checkedVersions", "clientServerCompatibility", "closure",
                  "closureCustody", "clusterBinariesCustody", "gateMeanings", "gates", "interfaces", "open", "qualificationProfile", "quarantine",
                  "supportedVersions", "supportedVersionsBasis", "upstream")
        self.keys(provider["closure"], "modules", "newestModuleTime", "newestModuleTimeBasis")
        self.assertEqual(provider["upstream"], "kubernetes/kubernetes")
        self.assertEqual(provider["closureCustody"], "UPSTREAM_PINNED")
        self.assertEqual(provider["closure"]["newestModuleTime"], "2026-05-11T18:05:52Z", RENEW)
        self.assertEqual(provider["closure"]["newestModuleTimeBasis"], MODULE_TIME_BASIS, RENEW)
        self.assertEqual(provider["clusterBinariesCustody"], "TENANT_ATTESTED_PINNED")
        self.assertEqual(provider["adapter"], {
            "form": "Kubernetes server-side apply, no force, no delete",
            "package": "internal/apply",
            "packet": "OP-ENGINE-CONNECT-001",
            "state": "NOT_BUILT",
        }, CHECKED)
        self.assertEqual(provider["qualificationProfile"], {
            "id": "SEALED_SINGLE_NODE_CONTROL_PLANE_V1",
            "kubernetesVersion": "v1.37.1",
            "reference": {"path": "architecture/backend-distribution/selection.json", "repository": "harness-onion",
                          "sha256Prefix": "e6750f20"},
        })
        self.assertEqual(provider["quarantine"], QUARANTINE)
        self.assertEqual(provider["advisories"], ADVISORIES)
        self.assertEqual(provider["gates"], {
            "G1": {"closure": "RECORDED", "clusterBinaries": "RECORDED_BY_REFERENCE"},
            "G2": {"closure": {"state": "PARTIAL", "recorded": G2_PARTS[:3], "open": G2_PARTS[3:],
                               "licencesRecordedOnlyIfEveryCaseIs": [OWNER, "COVERED"], "casesOf": "LICENCES.json"},
                   "clusterBinaries": "OPEN"},
            **LATER_GATES,
        })
        self.assertEqual(provider["open"], [{"settledBy": settled, "state": state, "what": what}
                                            for state, what, settled in OPEN_POINTS], RENEW)

    def test_the_closures_g2_is_recorded_only_when_nothing_is_open(self):
        provider = load(KUBERNETES / "PROVIDER.json")
        gate = provider["gates"]["G2"]["closure"]
        self.assertEqual(gate["recorded"] + gate["open"], G2_PARTS)
        ruled = all(case["ruling"] in gate["licencesRecordedOnlyIfEveryCaseIs"]
                    for case in load(KUBERNETES / "LICENCES.json")["cases"])
        self.assertEqual("licences" in gate["recorded"], ruled)
        unread = provider["advisories"]["state"] == "NOT_ASKED" or any("known security faults" in row["what"]
                                                                       for row in provider["open"])
        self.assertEqual("known security faults" in gate["open"], unread)
        self.assertEqual(gate["state"], "PARTIAL" if gate["open"] else "RECORDED")

    def test_gates_and_states_are_explained(self):
        self.assertEqual(load(KUBERNETES / "PROVIDER.json")["gateMeanings"], GATE_MEANINGS)
        for path in JSON_FILES + (KUBERNETES / "NOTICE.md", HELM / "NOTICE.md"):
            self.assertNotIn("R00", path.read_text(encoding="utf-8"))

    def test_helm_provider_and_gates(self):
        provider = load(HELM / "PROVIDER.json")
        self.keys(provider, "advisories", "artifacts", "gateMeanings", "gates", "linkedModules", "linuxAmd64", "quarantine", "signature",
                  "sourceCommit", "sourceCommitBasis", "sourceCommitTime", "upstream", "version")
        self.assertEqual((provider["upstream"], provider["version"]), ("helm/helm", "4.2.0"))
        self.assertEqual(provider["sourceCommit"], "06468084e85c244c712834933d25ea232a4c2093")
        self.assertEqual(provider["sourceCommitBasis"], "BINARY_BUILD_RECORD")
        self.assertEqual(provider["sourceCommitTime"], "2026-05-06T04:06:02Z")
        self.assertEqual(provider["artifacts"], [{
            "bytes": 61669138,
            "meaning": "a build tool: the repository mas-harness-distribution renders its charts with it on a Mac and pins it "
                       "in its work order DIST-004; it is in no product",
            "platform": "darwin/arm64",
            "role": "R11_RENDER_TOOL_ON_MAC",
            "sha256": "87c4f99aa4edc63a5536838123680bece0e63c51019e515b122ba27f6276a3c9",
            "source": "DIST-004",
        }])
        self.assertEqual((provider["linuxAmd64"], provider["signature"]), ("OPEN", "OPEN"))
        self.assertEqual(provider["linkedModules"], {"count": 106, "licenceReview": "OPEN"})
        self.assertEqual(provider["quarantine"], QUARANTINE)
        self.assertEqual(provider["advisories"], ADVISORIES)
        self.assertEqual(provider["gates"], {"G1": "PARTIAL", "G2": "OPEN", **LATER_GATES})
        self.assertEqual(provider["gateMeanings"], "adoption/kubernetes/PROVIDER.json, member gateMeanings; G1 is PARTIAL "
                                                   "because the source commit is read from the installed program and is not "
                                                   "yet confirmed against upstream's tag")
        self.assertIn("The review is OPEN, and so are the Linux program and its signature.", flat(HELM / "NOTICE.md"))

    def test_vectors_are_rebuilt(self):
        record = load(KUBERNETES / "VECTORS.json")
        self.keys(record, "applyPortVectors", "basis", "checks", "publicContractRule")
        self.assertEqual(record["basis"], VECTOR_BASIS)
        self.assertEqual([row["id"] for row in record["applyPortVectors"]], sorted(VECTOR_DIGESTS))
        for row in record["applyPortVectors"]:
            with self.subTest(vector=row["id"]):
                self.keys(row, "id", "identity", "manifest", "manifestDigest")
                manifest = row["manifest"]
                raw = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("utf-8")
                self.assertEqual((len(raw), "sha256:" + hashlib.sha256(raw).hexdigest()), VECTOR_DIGESTS[row["id"]])
                self.assertEqual(row["manifestDigest"], VECTOR_DIGESTS[row["id"]][1])
                self.keys(manifest, "apiVersion", "kind", "metadata", "spec")
                self.keys(manifest["metadata"], "name", "namespace")
                self.assertEqual(manifest["metadata"]["name"], row["id"])
                self.assertEqual(row["identity"], {"apiVersion": manifest["apiVersion"], "kind": manifest["kind"],
                                                   **manifest["metadata"]})
        policy, quota = (row["manifest"]["spec"] for row in record["applyPortVectors"])
        self.assertEqual(policy, {"egress": [], "ingress": [], "podSelector": {}, "policyTypes": ["Egress", "Ingress"]})
        self.keys(quota, "hard")
        self.keys(quota["hard"], *QUOTA_KEYS)
        self.assertTrue(all(type(value) is str for value in quota["hard"].values()))

    def test_checks_beside_the_vectors_are_not_run(self):
        record = load(KUBERNETES / "VECTORS.json")
        self.assertEqual(record["checks"], [
            {"expected": "the operator image runs under a user number that the platform picks, with a read-only root file "
                         "system", "id": "arbitrary-uid-read-only-image", "state": "NOT_RUN"},
            {"expected": "the labels of the restricted Pod Security level stand on the administrator's Namespace; they are "
                         "read and reported, never written", "id": "namespace-pod-security-labels", "state": "NOT_RUN"},
        ])
        self.assertEqual(record["publicContractRule"],
                         "CON-EXT-001, SDK-EXT-001 and CONF-EXT-001 fall due if any public contract changes.")

    def test_notice_names_every_text_and_copies_none(self):
        notice = (KUBERNETES / "NOTICE.md").read_text(encoding="utf-8")
        rows = load(KUBERNETES / "LICENCES.json")["rows"]
        texts = [row for row in rows if row["kind"] in TEXT_KINDS]
        headers = [row for row in rows if row["kind"] not in TEXT_KINDS]
        wanted = []
        for title, part in ((f"## {len(texts)} texts", texts),
                            (f"## {len(headers)} source files with a licence header of their own, or named like a licence", headers)):
            wanted += [title, "| Module | Version | Path | Kind | sha256 |", "|---|---|---|---|---|"]
            wanted += [f"| {row['module']} | {row['version']} | {row['path']} | {row['kind']} | {row['sha256']} |" for row in part]
        lines = notice.splitlines()
        self.assertEqual([line for line in lines if line.startswith("|") or re.match(r"## [0-9]", line)], wanted, RENEW)
        for name, digest in PROSE_DIGESTS.items():
            self.assertEqual(prose_digest(ROOT / name), digest, PROSE)
        for text in (notice, (HELM / "NOTICE.md").read_text(encoding="utf-8")):
            self.assertIn("NOT DECIDED", text)
            self.assertIn("verbatim", text)
            self.assertNotIn("WITHOUT WARRANTIES", text.upper())
            self.assertNotIn("PERMISSION IS HEREBY GRANTED", text.upper())


if __name__ == "__main__":
    unittest.main()
