"""Combine harness result files into a conformance matrix (JSON and Markdown)."""

from __future__ import annotations

from collections import Counter
from typing import Any

from .model import FORMATS

OUTCOMES = ("pass", "fail", "inconclusive", "error")


def summarise(run: dict[str, Any]) -> list[dict[str, Any]]:
    """Per (format, strength) counts for one tool run."""
    rows = []
    for fmt in FORMATS:
        for strength in ("must", "should"):
            sel = [r for r in run["results"] if r["format"] == fmt and r["strength"] == strength]
            if not sel:
                continue
            c = Counter(r["outcome"] for r in sel)
            rows.append(
                {
                    "tool": run["tool"],
                    "version": run.get("version", ""),
                    "format": fmt,
                    "strength": strength,
                    "total": len(sel),
                    **{o: c.get(o, 0) for o in OUTCOMES},
                }
            )
    return rows


def build_matrix(runs: list[dict[str, Any]]) -> dict[str, Any]:
    summary = [row for run in runs for row in summarise(run)]
    cells: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for run in runs:
        for r in run["results"]:
            key = (r["case"], r["format"], r["component"], r["vulnerability"])
            cell = cells.setdefault(
                key,
                {
                    "case": r["case"],
                    "format": r["format"],
                    "component": r["component"],
                    "vulnerability": r["vulnerability"],
                    "expected": r["expected"],
                    "strength": r["strength"],
                    "tools": {},
                },
            )
            cell["tools"][run["tool"]] = {"outcome": r["outcome"], "observed": r["observed"]}
    return {
        "tools": [{"tool": r["tool"], "version": r.get("version", "")} for r in runs],
        "summary": summary,
        "cells": list(cells.values()),
    }


def to_markdown(matrix: dict[str, Any], failures_only: bool = False) -> str:
    tools = [t["tool"] for t in matrix["tools"]]
    lines = ["# VEX consumer conformance matrix", ""]
    lines.append("Tools: " + ", ".join(f"{t['tool']} {t['version']}" for t in matrix["tools"]))
    lines += ["", "## Summary", ""]
    lines.append("| tool | format | strength | pass | fail | inconclusive | error | total |")
    lines.append("|---|---|---|---:|---:|---:|---:|---:|")
    for s in matrix["summary"]:
        lines.append(
            f"| {s['tool']} | {s['format']} | {s['strength']} | {s['pass']} | {s['fail']} "
            f"| {s['inconclusive']} | {s['error']} | {s['total']} |"
        )
    lines += ["", "## Results" + (" (rows with at least one non-pass)" if failures_only else ""), ""]
    lines.append("| case | format | component | vuln | expected | strength | " + " | ".join(tools) + " |")
    lines.append("|---|---|---|---|---|---|" + "---|" * len(tools))
    for c in matrix["cells"]:
        outcomes = [c["tools"].get(t, {}).get("outcome", "-") for t in tools]
        if failures_only and all(o == "pass" for o in outcomes):
            continue
        shown = [o.upper() if o == "fail" else o for o in outcomes]
        lines.append(
            f"| {c['case']} | {c['format']} | `{c['component']}` | {c['vulnerability']} "
            f"| {c['expected']} | {c['strength']} | " + " | ".join(shown) + " |"
        )
    lines.append("")
    return "\n".join(lines)
