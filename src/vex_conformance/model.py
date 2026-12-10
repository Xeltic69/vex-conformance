"""Format-neutral test case model.

A case describes one SBOM, a list of VEX statements in neutral form, rendering hints
per output format, and the expected consumer verdict for each (component, vulnerability)
pair. Cases live in ``data/cases/*.json``; ``render`` turns them into OpenVEX,
CycloneDX VEX and CSAF VEX documents.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

from . import purl

FORMATS = ("openvex", "cyclonedx", "csaf")
STATUSES = ("not_affected", "affected", "fixed", "under_investigation")
SUPPRESSING = frozenset({"not_affected", "fixed"})
VERDICTS = ("suppress", "keep")
STRENGTHS = ("must", "should")
JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)
ROOT = "@root"
DEFAULT_ROOT = "pkg:npm/acme-web@1.0.0"
DEFAULT_TIMESTAMP = "2026-01-15T10:00:00Z"


class CaseError(ValueError):
    """Raised when a case file is inconsistent."""


def verdict_for(status: str | None) -> str:
    return "suppress" if status in SUPPRESSING else "keep"


@cache
def _vulnerability_catalogue() -> dict[str, dict[str, Any]]:
    text = resources.files("vex_conformance").joinpath("data/vulnerabilities.json").read_text("utf-8")
    data = json.loads(text)
    data.pop("_comment", None)
    return data


def load_vulnerabilities() -> dict[str, dict[str, Any]]:
    """Return the catalogue of real advisories used by the fixtures (CVE -> metadata)."""
    return dict(_vulnerability_catalogue())


def vuln_ids(cve: str) -> set[str]:
    """CVE plus its known aliases."""
    entry = _vulnerability_catalogue().get(cve, {})
    return {cve, *entry.get("aliases", [])}


@dataclass
class Statement:
    vuln: str
    status: str
    products: list[str]
    subcomponents: list[str] = field(default_factory=list)
    justification: str | None = None
    impact_statement: str | None = None
    timestamp: str | None = None
    aliases: bool = True

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Statement:
        st = cls(
            vuln=d["vuln"],
            status=d["status"],
            products=list(d["products"]),
            subcomponents=list(d.get("subcomponents", [])),
            justification=d.get("justification"),
            impact_statement=d.get("impact_statement"),
            timestamp=d.get("timestamp"),
            aliases=bool(d.get("aliases", True)),
        )
        if st.status not in STATUSES:
            raise CaseError(f"unknown status {st.status!r}")
        if st.justification is not None and st.justification not in JUSTIFICATIONS:
            raise CaseError(f"unknown justification {st.justification!r}")
        if st.status == "not_affected" and not (st.justification or st.impact_statement):
            raise CaseError("not_affected needs a justification or impact_statement")
        return st


@dataclass
class Expectation:
    component: str
    vuln: str
    verdict: str
    strength: str = "must"
    formats: list[str] | None = None
    why: str = ""

    def applies_to(self, fmt: str) -> bool:
        return self.formats is None or fmt in self.formats

    def to_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "vulnerability": self.vuln,
            "verdict": self.verdict,
            "strength": self.strength,
            "why": self.why,
        }


@dataclass
class Case:
    id: str
    title: str
    category: str
    spec_refs: list[str]
    components: list[str]
    statements: list[Statement]
    expectations: list[Expectation]
    formats: list[str]
    root: str = DEFAULT_ROOT
    render: dict[str, dict[str, Any]] = field(default_factory=dict)
    notes: str = ""
    related_issues: list[str] = field(default_factory=list)

    def hint(self, fmt: str, key: str, default: Any = None) -> Any:
        return self.render.get(fmt, {}).get(key, default)

    def resolve(self, ref: str) -> str:
        return self.root if ref == ROOT else ref

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Case:
        try:
            case = cls(
                id=d["id"],
                title=d["title"],
                category=d["category"],
                spec_refs=list(d["spec_refs"]),
                components=list(d["components"]),
                statements=[Statement.from_dict(s) for s in d["statements"]],
                expectations=[Expectation(**_expectation_kwargs(e)) for e in d["expect"]],
                formats=list(d.get("formats", FORMATS)),
                root=d.get("root", DEFAULT_ROOT),
                render=dict(d.get("render", {})),
                notes=d.get("notes", ""),
                related_issues=list(d.get("related_issues", [])),
            )
        except KeyError as exc:
            raise CaseError(f"case {d.get('id', '?')}: missing field {exc}") from exc
        case.validate()
        return case

    def validate(self) -> None:
        vulns = load_vulnerabilities()
        for fmt in self.formats:
            if fmt not in FORMATS:
                raise CaseError(f"{self.id}: unknown format {fmt}")
        for c in [self.root, *self.components]:
            if purl.try_parse(c) is None or purl.parse(c).version is None:
                raise CaseError(f"{self.id}: SBOM component needs a versioned purl: {c}")
        for st in self.statements:
            if st.vuln not in vulns:
                raise CaseError(f"{self.id}: vulnerability {st.vuln} not in catalogue")
        if not self.expectations:
            raise CaseError(f"{self.id}: no expectations")
        for e in self.expectations:
            if e.component not in self.components:
                raise CaseError(f"{self.id}: expectation component {e.component} not in SBOM")
            if e.vuln not in vulns:
                raise CaseError(f"{self.id}: vulnerability {e.vuln} not in catalogue")
            if e.verdict not in VERDICTS or e.strength not in STRENGTHS:
                raise CaseError(f"{self.id}: bad verdict/strength in {e}")
            for fmt in e.formats or []:
                if fmt not in self.formats:
                    raise CaseError(f"{self.id}: expectation format {fmt} not rendered")


def _expectation_kwargs(e: dict[str, Any]) -> dict[str, Any]:
    return {
        "component": e["component"],
        "vuln": e["vuln"],
        "verdict": e["verdict"],
        "strength": e.get("strength", "must"),
        "formats": e.get("formats"),
        "why": e.get("why", ""),
    }


def load_cases(directory: str | Path | None = None) -> list[Case]:
    """Load all cases, from a directory or from the packaged case files."""
    raw: list[dict[str, Any]] = []
    if directory is None:
        root = resources.files("vex_conformance").joinpath("data/cases")
        files = sorted((p for p in root.iterdir() if p.name.endswith(".json")), key=lambda p: p.name)
        for p in files:
            raw.extend(json.loads(p.read_text("utf-8"))["cases"])
    else:
        for p in sorted(Path(directory).glob("*.json")):
            raw.extend(json.loads(p.read_text("utf-8"))["cases"])
    cases = [Case.from_dict(d) for d in raw]
    seen: set[str] = set()
    for c in cases:
        if c.id in seen:
            raise CaseError(f"duplicate case id {c.id}")
        seen.add(c.id)
    return cases
