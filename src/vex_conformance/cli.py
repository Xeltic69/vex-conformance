"""Command-line interface: ``vex-conformance``."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import __version__, fixtures, harness, matrix, reference
from .model import CaseError, load_cases, vuln_ids


def _load_json(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write(path: str | None, text: str) -> None:
    if path in (None, "-"):
        sys.stdout.write(text)
    else:
        Path(path).write_text(text, encoding="utf-8", newline="\n")


def cmd_generate(args: argparse.Namespace) -> int:
    if args.check:
        problems = fixtures.diff_corpus(args.out, args.cases)
        if problems:
            print(f"{len(problems)} fixture file(s) out of date:", file=sys.stderr)
            for p in problems[:50]:
                print(f"  {p}", file=sys.stderr)
            print("run: vex-conformance generate --out " + str(args.out), file=sys.stderr)
            return 1
        print("fixtures are up to date")
        return 0
    n = fixtures.write_corpus(args.out, args.cases)
    print(f"wrote {n} files to {args.out}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    cases = load_cases(args.cases)
    total = 0
    for c in cases:
        n = sum(len([e for e in c.expectations if e.applies_to(f)]) for f in c.formats)
        total += n
        print(f"{c.id:<44} {c.category:<20} {','.join(c.formats):<24} {n:>3} expectation(s)")
    fixtures_n = sum(len(c.formats) for c in cases)
    print(f"\n{len(cases)} cases, {fixtures_n} (case, format) fixtures, {total} expectations")
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    sbom = _load_json(args.sbom)
    vex = _load_json(args.vex)
    sbom_info = reference.load_sbom(sbom)
    components = (
        [args.component]
        if args.component
        else [p for ref, p in sbom_info.components.items() if ref != sbom_info.root_ref]
    )
    vulns = [args.vuln] if args.vuln else reference.mentioned_vulnerabilities(vex)
    rows = []
    for comp in components:
        for v in vulns:
            ids = vuln_ids(v) | set(args.alias or [])
            d = reference.decide(sbom, vex, comp, ids)
            if d.status is None and not (args.component or args.vuln) and not args.all:
                continue
            rows.append({"component": comp, "vulnerability": v, **d.to_dict()})
    if args.json:
        print(json.dumps({"format": reference.detect_format(vex), "decisions": rows}, indent=2))
    else:
        print(f"format: {reference.detect_format(vex)}")
        for r in rows:
            print(
                f"{r['verdict']:<9} {r['status'] or '-':<20} {r['vulnerability']:<16} "
                f"{r['component']}  <- {r['source']}"
            )
    return 0


def _resolve_fixtures(path: str | None) -> tuple[Path, tempfile.TemporaryDirectory[str] | None]:
    if path:
        return Path(path), None
    tmp = tempfile.TemporaryDirectory(prefix="vex-conformance-")
    fixtures.write_corpus(tmp.name)
    return Path(tmp.name), tmp


def cmd_run(args: argparse.Namespace) -> int:
    root, tmp = _resolve_fixtures(args.fixtures)
    try:
        fx = fixtures.read_fixtures(root)
        if args.case:
            fx = [f for f in fx if any(c in f.case_id for c in args.case)]
        if args.format:
            fx = [f for f in fx if f.fmt in args.format]
        if not fx:
            print("no fixtures selected", file=sys.stderr)
            return 2
        if args.tool == "reference":
            result = harness.run_reference(fx)
        else:
            tool = harness.TOOLS[args.tool](args.binary, args.tool_arg)
            if not tool.available():
                print(f"{args.tool} binary not found: {tool.binary}", file=sys.stderr)
                return 2
            progress = (lambda m: print(m, file=sys.stderr)) if args.verbose else None
            result = harness.run_tool(tool, fx, progress)
    finally:
        if tmp is not None:
            tmp.cleanup()
    if args.label:
        result["tool"] = args.label
    _write(args.out, json.dumps(result, indent=2) + "\n")
    s = matrix.summarise(result)
    for row in s:
        print(
            f"{row['tool']:<10} {row['format']:<10} {row['strength']:<7} pass {row['pass']:>3}  "
            f"fail {row['fail']:>3}  inconclusive {row['inconclusive']:>3}  error {row['error']:>3}",
            file=sys.stderr,
        )
    if args.fail_on_fail and any(r["outcome"] == "fail" for r in result["results"]):
        return 1
    return 0


def cmd_matrix(args: argparse.Namespace) -> int:
    runs = [_load_json(p) for p in args.results]
    m = matrix.build_matrix(runs)
    if args.json:
        _write(args.json, json.dumps(m, indent=2) + "\n")
    _write(args.md, matrix.to_markdown(m, failures_only=args.failures_only))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vex-conformance",
        description=(
            "VEX consumer conformance suite: OpenVEX, CycloneDX VEX and CSAF VEX fixtures with "
            "paired SBOMs and expected suppress/keep verdicts, a reference consumer, and a harness "
            "that runs Trivy and Grype against the corpus."
        ),
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("generate", help="render the case files into the fixture corpus")
    g.add_argument("--out", default="fixtures", help="output directory (default: fixtures)")
    g.add_argument("--cases", help="directory of case JSON files (default: packaged cases)")
    g.add_argument("--check", action="store_true", help="only verify the corpus is up to date")
    g.set_defaults(func=cmd_generate)

    ls = sub.add_parser("list", help="list cases, formats and expectation counts")
    ls.add_argument("--cases", help="directory of case JSON files (default: packaged cases)")
    ls.set_defaults(func=cmd_list)

    e = sub.add_parser("evaluate", help="apply a VEX document to an SBOM with the reference consumer")
    e.add_argument("--sbom", required=True, help="CycloneDX SBOM (JSON)")
    e.add_argument("--vex", required=True, help="OpenVEX, CycloneDX VEX or CSAF VEX document (JSON)")
    e.add_argument("--component", help="purl of one SBOM component (default: all)")
    e.add_argument("--vuln", help="vulnerability id (default: every id named in the VEX)")
    e.add_argument("--alias", action="append", help="extra identifier the finding is known by")
    e.add_argument("--all", action="store_true", help="also print pairs without an applicable statement")
    e.add_argument("--json", action="store_true", help="JSON output")
    e.set_defaults(func=cmd_evaluate)

    r = sub.add_parser("run", help="run a consumer against the fixtures and record outcomes")
    r.add_argument("--tool", required=True, choices=["reference", *harness.TOOLS])
    r.add_argument("--fixtures", help="fixture directory (default: render packaged cases to a temp dir)")
    r.add_argument("--binary", help="path to the scanner binary (default: from PATH)")
    r.add_argument("--tool-arg", action="append", help="extra argument for the scanner (repeatable)")
    r.add_argument("--case", action="append", help="only cases whose id contains this text")
    r.add_argument("--format", action="append", choices=["openvex", "cyclonedx", "csaf"])
    r.add_argument("--out", help="write the result JSON here (default: stdout)")
    r.add_argument("--label", help="tool name to record in the results (e.g. grype-by-cve)")
    r.add_argument("--fail-on-fail", action="store_true", help="exit 1 if any expectation fails")
    r.add_argument("-v", "--verbose", action="store_true", help="print progress to stderr")
    r.set_defaults(func=cmd_run)

    m = sub.add_parser("matrix", help="combine result files into a Markdown/JSON matrix")
    m.add_argument("results", nargs="+", help="result JSON files from 'run'")
    m.add_argument("--md", help="write Markdown here (default: stdout)")
    m.add_argument("--json", help="also write the combined matrix as JSON")
    m.add_argument("--failures-only", action="store_true", help="only list rows with a non-pass")
    m.set_defaults(func=cmd_matrix)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (CaseError, reference.VexFormatError, json.JSONDecodeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
