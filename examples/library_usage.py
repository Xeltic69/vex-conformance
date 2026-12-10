"""Library usage: apply a VEX document to an SBOM with the reference consumer,
and render one of the packaged cases yourself.

Run from the repository root:  python examples/library_usage.py
"""

import json
from pathlib import Path

from vex_conformance import reference
from vex_conformance.model import load_cases, vuln_ids
from vex_conformance.render import render_csaf

here = Path(__file__).parent
sbom = json.loads((here / "sbom.cdx.json").read_text(encoding="utf-8"))

for name in ("vex.openvex.json", "vex.csaf.json"):
    vex = json.loads((here / name).read_text(encoding="utf-8"))
    for component in ("pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.19"):
        decision = reference.decide(sbom, vex, component, vuln_ids("CVE-2021-23337"))
        print(f"{name:<18} {component:<24} {decision.verdict:<9} ({decision.status}, {decision.source})")

case = next(c for c in load_cases() if c.id == "csaf-product-groups")
print(json.dumps(render_csaf(case)["product_tree"]["product_groups"], indent=2))
