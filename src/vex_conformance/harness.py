"""Run VEX consumers against the fixture corpus and normalise their verdicts.

For every fixture the harness scans the SBOM twice: once without VEX (baseline) and once
with the VEX document. An expectation is

* ``pass``  - the finding is present in the baseline and the with-VEX result matches the
  expected verdict (present = keep, absent = suppress);
* ``fail``  - present in the baseline, but the with-VEX result contradicts the expectation;
* ``inconclusive`` - the tool did not report the finding even without VEX, so its VEX
  handling cannot be judged;
* ``error`` - the tool exited non-zero or produced unparsable output.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import purl, reference
from .fixtures import Fixture

TIMEOUT_S = 600


@dataclass(frozen=True)
class Finding:
    purl: str | None
    name: str | None
    version: str | None
    ids: frozenset[str]

    def matches(self, component: str, ids: set[str]) -> bool:
        if not self.ids & ids:
            return False
        if self.purl and purl.same_package(self.purl, component):
            return True
        comp = purl.parse(component)
        full = f"{comp.namespace}/{comp.name}" if comp.namespace else comp.name
        return self.version == comp.version and self.name in {comp.name, full}


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None


def parse_trivy(doc: dict[str, Any]) -> list[Finding]:
    out = []
    for result in doc.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            ids = {v.get("VulnerabilityID"), *(v.get("VendorIDs") or [])}
            out.append(
                Finding(
                    purl=(v.get("PkgIdentifier") or {}).get("PURL"),
                    name=v.get("PkgName"),
                    version=v.get("InstalledVersion"),
                    ids=frozenset(i for i in ids if i),
                )
            )
    return out


def parse_grype(doc: dict[str, Any]) -> list[Finding]:
    out = []
    for m in doc.get("matches") or []:
        art = m.get("artifact") or {}
        ids = {(m.get("vulnerability") or {}).get("id")}
        ids |= {r.get("id") for r in m.get("relatedVulnerabilities") or []}
        out.append(
            Finding(
                purl=art.get("purl"),
                name=art.get("name"),
                version=art.get("version"),
                ids=frozenset(i for i in ids if i),
            )
        )
    return out


class Tool:
    name = "tool"
    default_binary = ""

    def __init__(self, binary: str | None = None, extra_args: list[str] | None = None) -> None:
        self.binary = binary or self.default_binary
        self.extra_args = list(extra_args or [])

    def available(self) -> bool:
        return shutil.which(self.binary) is not None or Path(self.binary).is_file()

    def version(self) -> str:
        return "unknown"

    def command(self, sbom: Path, vex: Path | None) -> list[str]:
        raise NotImplementedError

    def parse(self, doc: dict[str, Any]) -> list[Finding]:
        raise NotImplementedError

    def env(self) -> dict[str, str]:
        return dict(os.environ)

    def scan(self, sbom: Path, vex: Path | None) -> ScanResult:
        cmd = self.command(sbom, vex)
        try:
            proc = subprocess.run(  # noqa: S603 - fixed argument vector, no shell
                cmd, capture_output=True, text=True, timeout=TIMEOUT_S, env=self.env(), check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ScanResult(error=f"{type(exc).__name__}: {exc}")
        if proc.returncode != 0:
            tail = (proc.stderr or proc.stdout).strip().splitlines()[-3:]
            return ScanResult(error=f"exit {proc.returncode}: {' | '.join(tail)}"[:500])
        try:
            return ScanResult(findings=self.parse(json.loads(proc.stdout)))
        except (json.JSONDecodeError, AttributeError, TypeError) as exc:
            return ScanResult(error=f"unparsable output: {exc}")

    def _first_line(self, args: list[str]) -> str:
        try:
            proc = subprocess.run(  # noqa: S603
                [self.binary, *args], capture_output=True, text=True, timeout=60, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            return "unknown"
        for line in proc.stdout.splitlines():
            if line.strip():
                return line.strip()
        return "unknown"


class Trivy(Tool):
    name = "trivy"
    default_binary = "trivy"

    def version(self) -> str:
        return self._first_line(["--version"])

    def command(self, sbom: Path, vex: Path | None) -> list[str]:
        cmd = [self.binary, "sbom", "--format", "json", "--quiet", *self.extra_args]
        if vex is not None:
            cmd += ["--vex", str(vex)]
        return [*cmd, str(sbom)]

    def parse(self, doc: dict[str, Any]) -> list[Finding]:
        return parse_trivy(doc)


class Grype(Tool):
    name = "grype"
    default_binary = "grype"

    def version(self) -> str:
        for line in self._first_line_all(["version"]):
            if line.lower().startswith("version:"):
                return line.split(":", 1)[1].strip()
        return "unknown"

    def _first_line_all(self, args: list[str]) -> list[str]:
        try:
            proc = subprocess.run(  # noqa: S603
                [self.binary, *args], capture_output=True, text=True, timeout=60, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            return []
        return proc.stdout.splitlines()

    def env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.setdefault("GRYPE_CHECK_FOR_APP_UPDATE", "false")
        return env

    def command(self, sbom: Path, vex: Path | None) -> list[str]:
        cmd = [self.binary, f"sbom:{sbom}", "-o", "json", "-q", *self.extra_args]
        if vex is not None:
            cmd += ["--vex", str(vex)]
        return cmd

    def parse(self, doc: dict[str, Any]) -> list[Finding]:
        return parse_grype(doc)


TOOLS: dict[str, type[Tool]] = {"trivy": Trivy, "grype": Grype}


def _outcome(expected: str, baseline: bool, with_vex: bool) -> tuple[str, str]:
    if not baseline:
        return "inconclusive", "not detected without VEX"
    observed = "keep" if with_vex else "suppress"
    return ("pass" if observed == expected else "fail"), observed


def run_reference(fixtures: list[Fixture]) -> dict[str, Any]:
    """Run the built-in reference consumer (no scanner binary or vulnerability DB needed)."""
    rows = []
    for fx in fixtures:
        sbom = json.loads(fx.sbom.read_text(encoding="utf-8"))
        vex = json.loads(fx.vex.read_text(encoding="utf-8"))
        for e in fx.expectations:
            d = reference.decide(sbom, vex, e["component"], set(e["ids"]))
            outcome = "pass" if d.verdict == e["verdict"] else "fail"
            rows.append(_row(fx, e, outcome, d.verdict, d.source))
    return {"tool": "reference", "version": _own_version(), "results": rows}


def run_tool(
    tool: Tool, fixtures: list[Fixture], progress: Callable[[str], None] | None = None
) -> dict[str, Any]:
    baselines: dict[Path, ScanResult] = {}
    rows = []
    for fx in fixtures:
        if progress:
            progress(f"{tool.name}: {fx.case_id} [{fx.fmt}]")
        if fx.sbom not in baselines:
            baselines[fx.sbom] = tool.scan(fx.sbom, None)
        base = baselines[fx.sbom]
        res = tool.scan(fx.sbom, fx.vex)
        for e in fx.expectations:
            ids = set(e["ids"])
            if base.error or res.error:
                rows.append(_row(fx, e, "error", None, base.error or res.error or ""))
                continue
            in_base = any(f.matches(e["component"], ids) for f in base.findings)
            in_vex = any(f.matches(e["component"], ids) for f in res.findings)
            outcome, observed = _outcome(e["verdict"], in_base, in_vex)
            rows.append(_row(fx, e, outcome, observed if in_base else None, "" if in_base else observed))
    return {"tool": tool.name, "version": tool.version(), "results": rows}


def _row(fx: Fixture, e: dict[str, Any], outcome: str, observed: str | None, detail: str) -> dict[str, Any]:
    return {
        "case": fx.case_id,
        "category": fx.meta.get("category", ""),
        "format": fx.fmt,
        "component": e["component"],
        "vulnerability": e["vulnerability"],
        "expected": e["verdict"],
        "strength": e["strength"],
        "observed": observed,
        "outcome": outcome,
        "detail": detail,
    }


def _own_version() -> str:
    from . import __version__

    return __version__
