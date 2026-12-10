"""Reference consumer on hand-written documents (independent of the fixture renderer)."""

import pytest

from vex_conformance import reference

ROOT = "pkg:npm/acme-web@1.0.0"
LODASH = "pkg:npm/lodash@4.17.20"
SERIAL = "3e671687-395b-41f5-a30f-a58921a69b79"
IDS = {"CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"}

SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "serialNumber": f"urn:uuid:{SERIAL}",
    "version": 1,
    "metadata": {"component": {"type": "application", "bom-ref": "root", "name": "acme-web", "purl": ROOT}},
    "components": [{"type": "library", "bom-ref": "lodash-ref", "name": "lodash", "purl": LODASH}],
}


def openvex(*statements, ts="2026-01-15T00:00:00Z"):
    return {"@context": "https://openvex.dev/ns/v0.2.0", "timestamp": ts, "statements": list(statements)}


def st(status, products, vuln="CVE-2021-23337", **extra):
    return {"vulnerability": {"name": vuln}, "products": products, "status": status, **extra}


def test_detect_format():
    assert reference.detect_format(openvex()) == "openvex"
    assert reference.detect_format({"bomFormat": "CycloneDX"}) == "cyclonedx"
    assert reference.detect_format({"document": {"csaf_version": "2.0"}}) == "csaf"
    with pytest.raises(reference.VexFormatError):
        reference.detect_format({"foo": 1})
    with pytest.raises(reference.VexFormatError):
        reference.load_sbom({"spdxVersion": "SPDX-2.3"})


def test_openvex_package_product():
    d = reference.decide(SBOM, openvex(st("not_affected", [{"@id": LODASH}])), LODASH, IDS)
    assert (d.status, d.verdict, d.source) == ("not_affected", "suppress", "statements[0]")


def test_openvex_alias_match_and_no_match():
    doc = openvex(st("fixed", [{"@id": LODASH}], vuln="GHSA-35jh-r3h4-6jhm"))
    assert reference.decide(SBOM, doc, LODASH, IDS).verdict == "suppress"
    assert reference.decide(SBOM, doc, LODASH, {"CVE-2020-28500"}).status is None


def test_openvex_tie_goes_to_later_statement():
    doc = openvex(st("not_affected", [{"@id": LODASH}]), st("affected", [{"@id": LODASH}]))
    assert reference.decide(SBOM, doc, LODASH, IDS).status == "affected"


def test_openvex_statement_timestamp_beats_order():
    doc = openvex(
        st("affected", [{"@id": LODASH}], timestamp="2026-03-01T00:00:00Z"),
        st("not_affected", [{"@id": LODASH}], timestamp="2026-02-01T00:00:00+00:00"),
    )
    assert reference.decide(SBOM, doc, LODASH, IDS).status == "affected"


def test_openvex_root_product_with_and_without_subcomponents():
    sub = openvex(st("not_affected", [{"@id": ROOT, "subcomponents": [{"@id": "pkg:npm/lodash"}]}]))
    assert reference.decide(SBOM, sub, LODASH, IDS).verdict == "suppress"
    other = openvex(st("not_affected", [{"@id": ROOT, "subcomponents": [{"@id": "pkg:npm/minimist"}]}]))
    assert reference.decide(SBOM, other, LODASH, IDS).verdict == "keep"
    whole = openvex(st("not_affected", [{"@id": ROOT}]))
    assert reference.decide(SBOM, whole, LODASH, IDS).verdict == "suppress"


def cdx(*vulns):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": list(vulns)}


def test_cyclonedx_bom_link_rules():
    good = cdx(
        {
            "id": "CVE-2021-23337",
            "analysis": {"state": "not_affected"},
            "affects": [{"ref": f"urn:cdx:{SERIAL}/1#lodash-ref"}],
        }
    )
    assert reference.decide(SBOM, good, LODASH, IDS).verdict == "suppress"
    plain = cdx(
        {"id": "CVE-2021-23337", "analysis": {"state": "not_affected"}, "affects": [{"ref": "lodash-ref"}]}
    )
    assert reference.decide(SBOM, plain, LODASH, IDS).status is None
    stale = cdx(
        {
            "id": "CVE-2021-23337",
            "analysis": {"state": "not_affected"},
            "affects": [{"ref": f"urn:cdx:{SERIAL}/2#lodash-ref"}],
        }
    )
    assert reference.decide(SBOM, stale, LODASH, IDS).status is None


def test_cyclonedx_states_and_references():
    for state, verdict in [
        ("resolved", "suppress"),
        ("false_positive", "suppress"),
        ("exploitable", "keep"),
        ("in_triage", "keep"),
    ]:
        doc = cdx(
            {
                "id": "GHSA-35jh-r3h4-6jhm",
                "analysis": {"state": state},
                "affects": [{"ref": f"urn:cdx:{SERIAL}/1#lodash-ref"}],
            }
        )
        assert reference.decide(SBOM, doc, LODASH, {"GHSA-35jh-r3h4-6jhm"}).verdict == verdict
    unknown = cdx(
        {
            "id": "CVE-2021-23337",
            "analysis": {"state": "bogus"},
            "affects": [{"ref": f"urn:cdx:{SERIAL}/1#lodash-ref"}],
        }
    )
    assert reference.decide(SBOM, unknown, LODASH, IDS).status is None


def csaf(tree, status):
    return {
        "document": {"csaf_version": "2.0", "category": "csaf_vex"},
        "product_tree": tree,
        "vulnerabilities": [{"cve": "CVE-2021-23337", "product_status": status}],
    }


def fpn(pid, p):
    return {"name": pid, "product_id": pid, "product_identification_helper": {"purl": p}}


def test_csaf_relationship_scoping():
    tree = {
        "full_product_names": [fpn("A", LODASH), fpn("R", ROOT), fpn("O", "pkg:npm/other@1")],
        "relationships": [
            {
                "category": "default_component_of",
                "full_product_name": {"name": "x", "product_id": "AR"},
                "product_reference": "A",
                "relates_to_product_reference": "R",
            },
            {
                "category": "default_component_of",
                "full_product_name": {"name": "y", "product_id": "AO"},
                "product_reference": "A",
                "relates_to_product_reference": "O",
            },
        ],
    }
    assert (
        reference.decide(SBOM, csaf(tree, {"known_not_affected": ["AR"]}), LODASH, IDS).verdict == "suppress"
    )
    assert reference.decide(SBOM, csaf(tree, {"known_not_affected": ["AO"]}), LODASH, IDS).verdict == "keep"
    assert (
        reference.decide(SBOM, csaf(tree, {"known_not_affected": ["R"]}), LODASH, IDS).verdict == "suppress"
    )
    both = {"known_not_affected": ["R"], "known_affected": ["AR"]}
    assert reference.decide(SBOM, csaf(tree, both), LODASH, IDS).status == "affected"


def test_csaf_branches_and_unknown_ids():
    tree = {
        "branches": [
            {
                "category": "vendor",
                "name": "v",
                "branches": [{"category": "product_version", "name": "4.17.20", "product": fpn("B", LODASH)}],
            }
        ]
    }
    assert reference.decide(SBOM, csaf(tree, {"first_fixed": ["B"]}), LODASH, IDS).verdict == "suppress"
    assert reference.decide(SBOM, csaf(tree, {"fixed": ["MISSING"]}), LODASH, IDS).status is None


def test_mentioned_vulnerabilities():
    doc = openvex(
        st("fixed", [{"@id": LODASH}]),
        st("fixed", [{"@id": LODASH}], vuln="CVE-2020-28500"),
        st("fixed", [{"@id": LODASH}]),
    )
    assert reference.mentioned_vulnerabilities(doc) == ["CVE-2021-23337", "CVE-2020-28500"]
