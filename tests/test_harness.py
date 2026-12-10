import json
import sys
from pathlib import Path

from vex_conformance import harness, matrix
from vex_conformance.fixtures import read_fixtures

DATA = Path(__file__).parent / "data"
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
LODASH_IDS = {"CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"}


def test_parse_trivy():
    findings = harness.parse_trivy(json.loads((DATA / "trivy-sample.json").read_text()))
    assert len(findings) == 2
    assert findings[0].matches("pkg:npm/lodash@4.17.20", LODASH_IDS)
    assert not findings[0].matches("pkg:npm/lodash@4.17.19", LODASH_IDS)
    # no purl in output: fall back to scoped name + version
    assert findings[1].matches("pkg:npm/%40babel/traverse@7.22.0", {"CVE-2023-45133"})


def test_parse_grype_ignores_ignored_matches():
    findings = harness.parse_grype(json.loads((DATA / "grype-sample.json").read_text()))
    assert len(findings) == 1
    assert findings[0].matches("pkg:npm/lodash@4.17.20", {"CVE-2021-23337"})
    assert not findings[0].matches("pkg:npm/lodash@4.17.20", {"CVE-2020-28500"})


class FakeTool(harness.Tool):
    """Reports lodash CVE-2021-23337 without VEX; with VEX it reports nothing."""

    name = "fake"

    def __init__(self, behaviour):
        super().__init__("fake")
        self.behaviour = behaviour

    def scan(self, sbom, vex):
        finding = harness.Finding("pkg:npm/lodash@4.17.20", "lodash", "4.17.20", frozenset(LODASH_IDS))
        if self.behaviour == "error" and vex is not None:
            return harness.ScanResult(error="exit 1: boom")
        if self.behaviour == "blind":
            return harness.ScanResult()
        if vex is None or self.behaviour == "ignore-vex":
            return harness.ScanResult(findings=[finding])
        return harness.ScanResult()


def _select(case):
    return [f for f in read_fixtures(FIXTURES) if f.case_id == case and f.fmt == "openvex"]


def test_outcomes():
    fx = _select("status-not-affected")
    rows = harness.run_tool(FakeTool("suppress-all"), fx)["results"]
    by = {r["vulnerability"]: r for r in rows}
    assert by["CVE-2021-23337"]["outcome"] == "pass"
    assert by["CVE-2020-28500"]["outcome"] == "inconclusive"
    rows = harness.run_tool(FakeTool("ignore-vex"), fx)["results"]
    assert {r["vulnerability"]: r["outcome"] for r in rows}["CVE-2021-23337"] == "fail"
    rows = harness.run_tool(FakeTool("error"), fx)["results"]
    assert {r["outcome"] for r in rows} == {"error"}
    rows = harness.run_tool(FakeTool("blind"), _select("status-affected"))["results"]
    assert rows[0]["outcome"] == "inconclusive"


def test_subprocess_tool_with_fake_binary(tmp_path):
    script = tmp_path / "fake_trivy.py"
    script.write_text(
        "import json, sys\n"
        "vex = '--vex' in sys.argv\n"
        "vulns = [] if vex else [{'VulnerabilityID': 'CVE-2021-23337', 'PkgName': 'lodash',"
        " 'InstalledVersion': '4.17.20', 'PkgIdentifier': {'PURL': 'pkg:npm/lodash@4.17.20'}}]\n"
        "print(json.dumps({'Results': [{'Vulnerabilities': vulns}]}))\n",
        encoding="utf-8",
    )

    class ScriptTrivy(harness.Trivy):
        def command(self, sbom, vex):
            return [sys.executable, str(script), *super().command(sbom, vex)[1:]]

    tool = ScriptTrivy(sys.executable)
    assert tool.available()
    result = harness.run_tool(tool, _select("status-fixed"))
    assert result["results"][0]["outcome"] == "pass"

    class Broken(harness.Grype):
        def command(self, sbom, vex):
            return [sys.executable, "-c", "import sys; print('nope'); sys.exit(3)"]

    rows = harness.run_tool(Broken(sys.executable), _select("status-fixed"))["results"]
    assert rows[0]["outcome"] == "error" and "exit 3" in rows[0]["detail"]

    class Garbage(harness.Grype):
        def command(self, sbom, vex):
            return [sys.executable, "-c", "print('not json')"]

    rows = harness.run_tool(Garbage(sys.executable), _select("status-fixed"))["results"]
    assert rows[0]["detail"].startswith("unparsable output")


def test_commands():
    t = harness.Trivy("trivy", ["--skip-db-update"])
    assert t.command(Path("s.json"), Path("v.json")) == [
        "trivy",
        "sbom",
        "--format",
        "json",
        "--quiet",
        "--skip-db-update",
        "--vex",
        "v.json",
        "s.json",
    ]
    g = harness.Grype("grype")
    assert g.command(Path("s.json"), None) == ["grype", "sbom:s.json", "-o", "json", "-q"]
    assert g.env()["GRYPE_CHECK_FOR_APP_UPDATE"] == "false"
    assert not harness.Trivy("definitely-not-installed-xyz").available()


def test_matrix_markdown():
    fx = _select("status-not-affected")
    runs = [harness.run_reference(fx), harness.run_tool(FakeTool("ignore-vex"), fx)]
    m = matrix.build_matrix(runs)
    assert {s["tool"] for s in m["summary"]} == {"reference", "fake"}
    md = matrix.to_markdown(m)
    assert "| reference | openvex | must |" in md and "FAIL" in md
    only = matrix.to_markdown(m, failures_only=True)
    assert only.count("status-not-affected") == 2
