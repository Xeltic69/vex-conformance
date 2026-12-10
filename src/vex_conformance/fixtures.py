"""Write and read the on-disk fixture corpus (format-neutral JSON, reusable by other ports)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .model import Case, CaseError, load_cases, vuln_ids
from .render import FILENAMES, RENDERERS, render_sbom, render_spdx_sbom

SBOM_FILE = "sbom.cdx.json"
EXPECTED_FILE = "expected.json"


def dumps(doc: Any) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def build_files(case: Case) -> dict[str, str]:
    """Render every file of one case directory: name -> text."""
    files = {SBOM_FILE: dumps(render_sbom(case))}
    if case.hint("sbom", "spdx", False):
        files["sbom.spdx.json"] = dumps(render_spdx_sbom(case))
    expectations: dict[str, list[dict[str, Any]]] = {}
    documents: dict[str, str] = {}
    for fmt in case.formats:
        try:
            doc = RENDERERS[fmt](case)
        except CaseError as exc:
            raise CaseError(f"{case.id} ({fmt}): {exc}") from exc
        files[FILENAMES[fmt]] = dumps(doc)
        documents[fmt] = FILENAMES[fmt]
        expectations[fmt] = [
            {**e.to_dict(), "ids": sorted(vuln_ids(e.vuln))} for e in case.expectations if e.applies_to(fmt)
        ]
    meta = {
        "id": case.id,
        "title": case.title,
        "category": case.category,
        "spec_refs": case.spec_refs,
        "related_issues": case.related_issues,
        "notes": case.notes,
        "sbom": SBOM_FILE,
        "documents": documents,
        "expectations": expectations,
    }
    files[EXPECTED_FILE] = dumps(meta)
    return files


def build_corpus(cases: list[Case]) -> dict[str, str]:
    """All fixture files keyed by relative POSIX path."""
    out: dict[str, str] = {}
    index = []
    for case in cases:
        for name, text in build_files(case).items():
            out[f"{case.id}/{name}"] = text
        index.append(
            {
                "id": case.id,
                "category": case.category,
                "formats": case.formats,
                "expectations": sum(
                    len([e for e in case.expectations if e.applies_to(f)]) for f in case.formats
                ),
            }
        )
    out["index.json"] = dumps({"cases": index})
    return out


def write_corpus(out_dir: str | Path, cases_dir: str | Path | None = None) -> int:
    corpus = build_corpus(load_cases(cases_dir))
    root = Path(out_dir)
    for rel, text in corpus.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return len(corpus)


def diff_corpus(out_dir: str | Path, cases_dir: str | Path | None = None) -> list[str]:
    """Paths whose on-disk content differs from a fresh render (missing, changed or stale)."""
    corpus = build_corpus(load_cases(cases_dir))
    root = Path(out_dir)
    problems = []
    for rel, text in corpus.items():
        path = root / rel
        if not path.is_file() or path.read_text(encoding="utf-8") != text:
            problems.append(rel)
    if root.is_dir():
        known = set(corpus)
        for path in root.rglob("*.json"):
            rel = path.relative_to(root).as_posix()
            if rel not in known:
                problems.append(rel)
    return sorted(problems)


@dataclass(frozen=True)
class Fixture:
    case_id: str
    fmt: str
    directory: Path
    sbom: Path
    vex: Path
    expectations: list[dict[str, Any]]
    meta: dict[str, Any]


def read_fixtures(directory: str | Path) -> list[Fixture]:
    out = []
    for exp in sorted(Path(directory).glob(f"*/{EXPECTED_FILE}")):
        meta = json.loads(exp.read_text(encoding="utf-8"))
        for fmt, name in meta["documents"].items():
            out.append(
                Fixture(
                    case_id=meta["id"],
                    fmt=fmt,
                    directory=exp.parent,
                    sbom=exp.parent / meta["sbom"],
                    vex=exp.parent / name,
                    expectations=meta["expectations"][fmt],
                    meta=meta,
                )
            )
    return out
