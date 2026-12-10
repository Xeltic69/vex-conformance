import json

import pytest

from vex_conformance import render
from vex_conformance.model import Case, CaseError, load_cases, verdict_for, vuln_ids

BASE = {
    "id": "x",
    "title": "t",
    "category": "c",
    "spec_refs": ["s"],
    "components": ["pkg:npm/lodash@4.17.20"],
    "statements": [{"vuln": "CVE-2021-23337", "status": "fixed", "products": ["pkg:npm/lodash@4.17.20"]}],
    "expect": [{"component": "pkg:npm/lodash@4.17.20", "vuln": "CVE-2021-23337", "verdict": "suppress"}],
}


def variant(**changes):
    d = json.loads(json.dumps(BASE))
    d.update(changes)
    return d


def test_valid_case_and_helpers():
    case = Case.from_dict(variant())
    assert case.formats == ["openvex", "cyclonedx", "csaf"]
    assert verdict_for("fixed") == "suppress" and verdict_for(None) == "keep"
    assert vuln_ids("CVE-2021-23337") == {"CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"}


@pytest.mark.parametrize(
    "bad",
    [
        variant(statements=[{"vuln": "CVE-2021-23337", "status": "bogus", "products": ["@root"]}]),
        variant(statements=[{"vuln": "CVE-2021-23337", "status": "not_affected", "products": ["@root"]}]),
        variant(statements=[{"vuln": "CVE-1999-0001", "status": "fixed", "products": ["@root"]}]),
        variant(
            statements=[
                {
                    "vuln": "CVE-2021-23337",
                    "status": "not_affected",
                    "justification": "nope",
                    "products": ["@root"],
                }
            ]
        ),
        variant(components=["pkg:npm/lodash"]),
        variant(expect=[]),
        variant(expect=[{"component": "pkg:npm/other@1", "vuln": "CVE-2021-23337", "verdict": "keep"}]),
        variant(
            expect=[{"component": "pkg:npm/lodash@4.17.20", "vuln": "CVE-2021-23337", "verdict": "maybe"}]
        ),
        variant(formats=["spdx"]),
        variant(
            formats=["openvex"],
            expect=[
                {
                    "component": "pkg:npm/lodash@4.17.20",
                    "vuln": "CVE-2021-23337",
                    "verdict": "keep",
                    "formats": ["csaf"],
                }
            ],
        ),
        {"id": "missing-fields"},
    ],
)
def test_invalid_cases(bad):
    with pytest.raises(CaseError):
        Case.from_dict(bad)


def test_not_expressible_cases_raise():
    other = variant(
        statements=[{"vuln": "CVE-2021-23337", "status": "fixed", "products": ["pkg:npm/other@1"]}]
    )
    with pytest.raises(CaseError):
        render.render_cyclonedx(Case.from_dict(other))
    conflict = variant(
        statements=[
            {"vuln": "CVE-2021-23337", "status": "fixed", "products": ["pkg:npm/lodash@4.17.20"]},
            {"vuln": "CVE-2021-23337", "status": "affected", "products": ["pkg:npm/lodash@4.17.20"]},
        ]
    )
    with pytest.raises(CaseError):
        render.render_csaf(Case.from_dict(conflict))
    group = variant(render={"csaf": {"use_groups": True}})
    with pytest.raises(CaseError):
        render.render_csaf(Case.from_dict(group))


def test_load_cases_from_directory(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps({"cases": [variant()]}), encoding="utf-8")
    assert [c.id for c in load_cases(tmp_path)] == ["x"]
    (tmp_path / "b.json").write_text(json.dumps({"cases": [variant()]}), encoding="utf-8")
    with pytest.raises(CaseError):
        load_cases(tmp_path)


def test_render_is_deterministic():
    case = Case.from_dict(variant())
    assert render.render_csaf(case) == render.render_csaf(case)
    assert (
        render.render_sbom(case)["serialNumber"]
        == render.render_sbom(Case.from_dict(variant()))["serialNumber"]
    )
