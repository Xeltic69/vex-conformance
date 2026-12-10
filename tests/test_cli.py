import json
from pathlib import Path

from vex_conformance.cli import main

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
CASE = FIXTURES / "product-root-two-subcomponents-different-status"


def test_list(capsys):
    assert main(["list"]) == 0
    assert "expectations" in capsys.readouterr().out


def test_generate_and_check(tmp_path, capsys):
    assert main(["generate", "--out", str(tmp_path)]) == 0
    assert main(["generate", "--check", "--out", str(tmp_path)]) == 0
    (tmp_path / "status-fixed" / "vex.csaf.json").write_text("{}", encoding="utf-8")
    (tmp_path / "stale.json").write_text("{}", encoding="utf-8")
    assert main(["generate", "--check", "--out", str(tmp_path)]) == 1
    err = capsys.readouterr().err
    assert "status-fixed/vex.csaf.json" in err and "stale.json" in err


def test_evaluate_text_and_json(capsys):
    for vex in ("vex.openvex.json", "vex.cdx.json", "vex.csaf.json"):
        assert (
            main(["evaluate", "--sbom", str(CASE / "sbom.cdx.json"), "--vex", str(CASE / vex), "--json"]) == 0
        )
        out = json.loads(capsys.readouterr().out)
        verdicts = {d["component"]: d["verdict"] for d in out["decisions"]}
        assert verdicts == {"pkg:npm/lodash@4.17.20": "suppress", "pkg:npm/lodash@4.17.19": "keep"}
    assert (
        main(
            [
                "evaluate",
                "--sbom",
                str(CASE / "sbom.cdx.json"),
                "--vex",
                str(CASE / "vex.cdx.json"),
                "--component",
                "pkg:npm/lodash@4.17.20",
                "--vuln",
                "CVE-2021-23337",
            ]
        )
        == 0
    )
    assert "suppress" in capsys.readouterr().out


def test_evaluate_errors(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    assert main(["evaluate", "--sbom", str(CASE / "sbom.cdx.json"), "--vex", str(bad)]) == 2
    assert "unrecognised VEX format" in capsys.readouterr().err


def test_run_reference_and_matrix(tmp_path, capsys):
    out = tmp_path / "ref.json"
    assert (
        main(
            [
                "run",
                "--tool",
                "reference",
                "--fixtures",
                str(FIXTURES),
                "--out",
                str(out),
                "--case",
                "csaf-",
                "--label",
                "ref2",
                "--fail-on-fail",
            ]
        )
        == 0
    )
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["tool"] == "ref2"
    assert data["results"] and all(r["format"] == "csaf" for r in data["results"])
    md = tmp_path / "m.md"
    assert main(["matrix", str(out), "--md", str(md), "--json", str(tmp_path / "m.json")]) == 0
    assert "# VEX consumer conformance matrix" in md.read_text(encoding="utf-8")
    assert main(["run", "--tool", "reference", "--case", "no-such-case"]) == 2


def test_run_packaged_cases_and_missing_binary(capsys):
    assert main(["run", "--tool", "reference", "--format", "openvex", "--out", "-"]) == 0
    assert '"tool": "reference"' in capsys.readouterr().out
    assert (
        main(["run", "--tool", "trivy", "--binary", "no-such-trivy-binary", "--fixtures", str(FIXTURES)]) == 2
    )
