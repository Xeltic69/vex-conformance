"""Golden tests: the committed corpus matches the case files and every document is well formed."""

import json
import re
from pathlib import Path

import pytest

from vex_conformance import fixtures, harness, reference
from vex_conformance.model import JUSTIFICATIONS, STATUSES, load_cases

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
ALL = fixtures.read_fixtures(FIXTURES)
BOM_LINK = re.compile(
    r"^urn:cdx:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[1-9][0-9]*#.+$"
)
CDX_STATES = {
    "resolved",
    "resolved_with_pedigree",
    "exploitable",
    "in_triage",
    "false_positive",
    "not_affected",
}
CDX_JUST = {
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
}
CSAF_STATUS = {
    "first_affected",
    "first_fixed",
    "fixed",
    "known_affected",
    "known_not_affected",
    "last_affected",
    "recommended",
    "under_investigation",
}


def load(p):
    return json.loads(p.read_text(encoding="utf-8"))


def test_spdx_variant_preserves_packages_and_relationships():
    directory = FIXTURES / "status-not-affected"
    cdx = load(directory / "sbom.cdx.json")
    spdx = load(directory / "sbom.spdx.json")
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert spdx["dataLicense"] == "CC0-1.0"
    packages = spdx["packages"]
    purls = {p["SPDXID"]: p["externalRefs"][0]["referenceLocator"] for p in packages}
    expected = [cdx["metadata"]["component"], *cdx["components"]]
    assert list(purls.values()) == [p["purl"] for p in expected]
    assert [p["versionInfo"] for p in packages] == [p["version"] for p in expected]
    described = [r for r in spdx["relationships"] if r["relationshipType"] == "DESCRIBES"]
    assert len(described) == 1
    assert described[0]["spdxElementId"] == spdx["SPDXID"]
    root = described[0]["relatedSpdxElement"]
    assert purls[root] == cdx["metadata"]["component"]["purl"]
    dependencies = [r for r in spdx["relationships"] if r["relationshipType"] == "DEPENDS_ON"]
    assert all(r["spdxElementId"] == root for r in dependencies)
    assert {purls[r["relatedSpdxElement"]] for r in dependencies} == {p["purl"] for p in cdx["components"]}


def test_corpus_is_up_to_date():
    assert fixtures.diff_corpus(FIXTURES) == []


def test_corpus_size():
    cases = load_cases()
    assert len(cases) >= 45
    assert len(ALL) >= 95
    assert sum(len(f.expectations) for f in ALL) >= 120
    index = load(FIXTURES / "index.json")
    assert [c["id"] for c in index["cases"]] == [c.id for c in cases]


@pytest.mark.parametrize("fx", ALL, ids=lambda f: f"{f.case_id}-{f.fmt}")
def test_reference_consumer_meets_expectations(fx):
    sbom, vex = load(fx.sbom), load(fx.vex)
    for e in fx.expectations:
        assert reference.decide(sbom, vex, e["component"], set(e["ids"])).verdict == e["verdict"], e


@pytest.mark.parametrize("fx", ALL, ids=lambda f: f"{f.case_id}-{f.fmt}")
def test_document_shape(fx):
    doc = load(fx.vex)
    if fx.fmt == "openvex":
        assert doc["@context"] == "https://openvex.dev/ns/v0.2.0"
        for key in ("@id", "author", "timestamp", "version", "statements"):
            assert key in doc
        for s in doc["statements"]:
            assert s["vulnerability"]["name"] and s["status"] in STATUSES and s["products"]
            if s["status"] == "not_affected":
                assert s.get("justification") in JUSTIFICATIONS or s.get("impact_statement")
            if s["status"] == "affected":
                assert s.get("action_statement")
    elif fx.fmt == "cyclonedx":
        sbom = load(fx.sbom)
        assert doc["specVersion"] == "1.6" and doc["serialNumber"] != sbom["serialNumber"]
        for v in doc["vulnerabilities"]:
            assert v["analysis"]["state"] in CDX_STATES
            assert v["analysis"].get("justification", "code_not_present") in CDX_JUST
            for a in v["affects"]:
                assert BOM_LINK.match(a["ref"]), a["ref"]
    else:
        d = doc["document"]
        assert d["category"] == "csaf_vex" and d["csaf_version"] == "2.0"
        for key in ("publisher", "title", "tracking"):
            assert key in d
        tree = doc["product_tree"]
        known = {p["product_id"] for p in tree.get("full_product_names", [])}
        known |= {r["full_product_name"]["product_id"] for r in tree.get("relationships", [])}
        stack = list(tree.get("branches", []))
        while stack:
            b = stack.pop()
            if "product" in b:
                known.add(b["product"]["product_id"])
            stack.extend(b.get("branches", []))
        groups = {g["group_id"]: g["product_ids"] for g in tree.get("product_groups", [])}
        for g in groups.values():
            assert len(set(g)) >= 2 and set(g) <= known  # CSAF 2.0 3.2.2.3: two or more unique items
        for v in doc["vulnerabilities"]:
            assert v.get("cve") or v.get("ids")
            assert v["notes"]
            assert set(v["product_status"]) <= CSAF_STATUS
            listed = [p for ids in v["product_status"].values() for p in ids]
            assert set(listed) <= known and len(listed) == len(set(listed))  # CSAF 6.1.6
            covered = set()
            for item in v.get("flags", []) + v.get("threats", []):
                covered |= set(item.get("product_ids", []))
                for gid in item.get("group_ids", []):
                    covered |= set(groups[gid])
            # CSAF 2.0 4.5: every known_not_affected product needs an impact statement
            assert set(v["product_status"].get("known_not_affected", [])) <= covered
            remediated = set()
            for r in v.get("remediations", []):
                remediated |= set(r.get("product_ids", []))
                for gid in r.get("group_ids", []):
                    remediated |= set(groups[gid])
            assert set(v["product_status"].get("known_affected", [])) <= remediated


def test_every_expectation_has_a_spec_reference():
    for fx in ALL:
        assert fx.meta["spec_refs"], fx.case_id


def test_reference_run_has_no_failures():
    result = harness.run_reference(ALL)
    assert {r["outcome"] for r in result["results"]} == {"pass"}
