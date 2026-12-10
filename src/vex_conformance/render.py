"""Render format-neutral cases into CycloneDX SBOMs and OpenVEX / CycloneDX / CSAF VEX documents.

Spec versions: OpenVEX v0.2.0, CycloneDX 1.6 (independent BOM and VEX BOM linked by BOM-Link),
CSAF 2.0 profile 5 "VEX" (section 4.5). Output is deterministic: identifiers are derived
from the case id so regenerated fixtures are byte-identical.
"""

from __future__ import annotations

import uuid
from typing import Any

from . import purl
from .model import DEFAULT_TIMESTAMP, Case, CaseError, Statement, load_vulnerabilities

_NS = uuid.UUID("6f1d2a4e-8c1b-4f5e-9a0d-3c2b1a0f9e8d")

# Mapping of the CISA/OpenVEX justification labels to CycloneDX impactAnalysisJustification.
# CycloneDX defines its own enum; this mapping is an assumption documented in the README.
CDX_JUSTIFICATION = {
    "vulnerable_code_not_present": "code_not_present",
    "vulnerable_code_not_in_execute_path": "code_not_reachable",
    "inline_mitigations_already_exist": "protected_by_mitigating_control",
}
CDX_STATE = {
    "not_affected": "not_affected",
    "fixed": "resolved",
    "affected": "exploitable",
    "under_investigation": "in_triage",
}
CSAF_STATUS = {
    "not_affected": "known_not_affected",
    "fixed": "fixed",
    "affected": "known_affected",
    "under_investigation": "under_investigation",
}


def case_uuid(case: Case, salt: str = "") -> str:
    return str(uuid.uuid5(_NS, f"{case.id}{salt}"))


def _cdx_component(p: str, ctype: str) -> dict[str, Any]:
    parsed = purl.parse(p)
    comp: dict[str, Any] = {"type": ctype, "bom-ref": p}
    if parsed.namespace:
        comp["group"] = parsed.namespace
    comp["name"] = parsed.name
    comp["version"] = parsed.version
    comp["purl"] = p
    return comp


def render_sbom(case: Case) -> dict[str, Any]:
    """CycloneDX 1.6 SBOM whose metadata.component is the product (case root)."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{case_uuid(case)}",
        "version": 1,
        "metadata": {
            "timestamp": DEFAULT_TIMESTAMP,
            "component": _cdx_component(case.root, "application"),
        },
        "components": [_cdx_component(c, "library") for c in case.components],
        "dependencies": [
            {"ref": case.root, "dependsOn": list(case.components)},
            *({"ref": c, "dependsOn": []} for c in case.components),
        ],
    }


def render_spdx_sbom(case: Case) -> dict[str, Any]:
    """SPDX 2.3 variant: Sections 6 (packages), 7 (relationships), Annex F (purl)."""
    packages = []
    for index, value in enumerate([case.root, *case.components]):
        parsed = purl.parse(value)
        packages.append(
            {
                "SPDXID": f"SPDXRef-Package-{index}",
                "name": f"{parsed.namespace}/{parsed.name}" if parsed.namespace else parsed.name,
                "versionInfo": parsed.version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": value,
                    }
                ],
            }
        )
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": case.id,
        "documentNamespace": f"https://example.com/vex-conformance/{case.id}/{case_uuid(case, 'spdx')}",
        "creationInfo": {"creators": ["Tool: vex-conformance"], "created": DEFAULT_TIMESTAMP},
        "packages": packages,
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": packages[0]["SPDXID"],
            },
            *(
                {
                    "spdxElementId": packages[0]["SPDXID"],
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": package["SPDXID"],
                }
                for package in packages[1:]
            ),
        ],
    }


def _vuln_meta(cve: str) -> dict[str, Any]:
    return load_vulnerabilities()[cve]


# --------------------------------------------------------------------------- OpenVEX


def render_openvex(case: Case) -> dict[str, Any]:
    style = case.hint("openvex", "product_id_style", "@id")
    name_style = case.hint("openvex", "vuln_name", "cve")

    def component(p: str) -> dict[str, Any]:
        if style == "identifiers":
            return {"identifiers": {"purl": p}}
        return {"@id": p}

    statements = []
    for st in case.statements:
        aliases = _vuln_meta(st.vuln)["aliases"]
        if name_style == "alias":
            vuln: dict[str, Any] = {"name": aliases[0], "aliases": [st.vuln]}
        else:
            vuln = {"name": st.vuln}
            if st.aliases:
                vuln["aliases"] = list(aliases)
        out: dict[str, Any] = {"vulnerability": vuln}
        if st.timestamp:
            out["timestamp"] = st.timestamp
        products = []
        for p in st.products:
            prod = component(case.resolve(p))
            if st.subcomponents:
                prod["subcomponents"] = [component(case.resolve(s)) for s in st.subcomponents]
            products.append(prod)
        out["products"] = products
        out["status"] = st.status
        if st.justification:
            out["justification"] = st.justification
        if st.impact_statement:
            out["impact_statement"] = st.impact_statement
        if st.status == "affected":
            out["action_statement"] = "Upgrade to a version that contains the fix."
        statements.append(out)
    if case.hint("openvex", "statement_order") == "reverse":
        statements.reverse()
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://example.com/vex-conformance/{case.id}",
        "author": "vex-conformance fixture generator",
        "timestamp": DEFAULT_TIMESTAMP,
        "version": 1,
        "statements": statements,
    }


# --------------------------------------------------------------------------- CycloneDX


def render_cyclonedx(case: Case) -> dict[str, Any]:
    serial = case_uuid(case)
    version = 1
    link_mode = case.hint("cyclonedx", "bom_link", "valid")
    if link_mode == "wrong_serial":
        serial = case_uuid(case, "/other-bom")
    elif link_mode == "wrong_version":
        version = 2
    state_override = case.hint("cyclonedx", "state")
    in_sbom = {case.root, *case.components}

    def link(ref: str) -> str:
        if ref not in in_sbom:
            raise CaseError(f"{case.id}: {ref} is not in the SBOM; not expressible as a BOM-Link")
        return f"urn:cdx:{serial}/{version}#{ref}"

    vulns = []
    for i, st in enumerate(case.statements):
        meta = _vuln_meta(st.vuln)
        targets = st.subcomponents or st.products
        if st.subcomponents and any(case.resolve(p) != case.root for p in st.products):
            raise CaseError(f"{case.id}: CycloneDX affects[] cannot scope a subcomponent to a product")
        obj: dict[str, Any] = {
            "bom-ref": f"vuln-{i + 1}",
            "id": st.vuln,
            "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{st.vuln}"},
        }
        if st.aliases:
            obj["references"] = [
                {
                    "id": a,
                    "source": {"name": "GitHub Advisories", "url": f"https://github.com/advisories/{a}"},
                }
                for a in meta["aliases"]
            ]
        analysis: dict[str, Any] = {"state": state_override or CDX_STATE[st.status]}
        if st.justification in CDX_JUSTIFICATION:
            analysis["justification"] = CDX_JUSTIFICATION[st.justification]
        detail = st.impact_statement or (st.justification or "").replace("_", " ")
        if detail:
            analysis["detail"] = detail
        if st.status == "affected":
            analysis["response"] = ["update"]
        if st.timestamp:
            analysis["lastUpdated"] = st.timestamp
        obj["analysis"] = analysis
        obj["affects"] = [{"ref": link(case.resolve(t))} for t in targets]
        vulns.append(obj)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{case_uuid(case, '/vex')}",
        "version": 1,
        "metadata": {"timestamp": DEFAULT_TIMESTAMP},
        "vulnerabilities": vulns,
    }


# --------------------------------------------------------------------------- CSAF


class _CsafProducts:
    def __init__(self, case: Case) -> None:
        self.case = case
        self.ids: dict[str, str] = {}
        self.rels: dict[tuple[str, str], str] = {}
        self.counter = 0

    def _next(self) -> str:
        self.counter += 1
        return f"CSAFPID-{self.counter:04d}"

    def product(self, p: str) -> str:
        if p not in self.ids:
            self.ids[p] = self._next()
        return self.ids[p]

    def relationship(self, sub: str, prod: str) -> str:
        key = (sub, prod)
        if key not in self.rels:
            self.product(sub)
            self.product(prod)
            self.rels[key] = self._next()
        return self.rels[key]

    def ids_for(self, st: Statement) -> list[str]:
        prods = [self.case.resolve(p) for p in st.products]
        if st.subcomponents:
            subs = [self.case.resolve(s) for s in st.subcomponents]
            return [self.relationship(s, p) for p in prods for s in subs]
        return [self.product(p) for p in prods]

    @staticmethod
    def label(p: str) -> str:
        parsed = purl.parse(p)
        name = f"{parsed.namespace}/{parsed.name}" if parsed.namespace else parsed.name
        return f"{name} {parsed.version}" if parsed.version else f"{name} (all versions)"

    def tree(self, style: str, category: str) -> dict[str, Any]:
        tree: dict[str, Any] = {}
        fpns = []
        branches: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for p, pid in self.ids.items():
            fpn = {
                "name": self.label(p),
                "product_id": pid,
                "product_identification_helper": {"purl": p},
            }
            parsed = purl.parse(p)
            if style == "branches" and parsed.version:
                vendor = parsed.namespace or parsed.name
                branches.setdefault((vendor, parsed.name), []).append(
                    {"category": "product_version", "name": parsed.version, "product": fpn}
                )
            else:
                fpns.append(fpn)
        if branches:
            vendors: dict[str, list[dict[str, Any]]] = {}
            for (vendor, name), versions in branches.items():
                vendors.setdefault(vendor, []).append(
                    {"category": "product_name", "name": name, "branches": versions}
                )
            tree["branches"] = [
                {"category": "vendor", "name": v, "branches": names} for v, names in vendors.items()
            ]
        if fpns:
            tree["full_product_names"] = fpns
        if self.rels:
            tree["relationships"] = [
                {
                    "category": category,
                    "full_product_name": {
                        "name": f"{self.label(sub)} as a component of {self.label(prod)}",
                        "product_id": rid,
                    },
                    "product_reference": self.ids[sub],
                    "relates_to_product_reference": self.ids[prod],
                }
                for (sub, prod), rid in self.rels.items()
            ]
        return tree


def render_csaf(case: Case) -> dict[str, Any]:
    products = _CsafProducts(case)
    use_groups = bool(case.hint("csaf", "use_groups", False))
    impact_style = case.hint("csaf", "impact", "flags")
    fixed_key = case.hint("csaf", "fixed_key", "fixed")
    groups: list[dict[str, Any]] = []

    by_vuln: dict[str, list[Statement]] = {}
    for st in case.statements:
        by_vuln.setdefault(st.vuln, []).append(st)

    vulnerabilities = []
    for cve, stmts in by_vuln.items():
        meta = _vuln_meta(cve)
        status: dict[str, list[str]] = {}
        owner: dict[str, str] = {}
        flags: list[dict[str, Any]] = []
        threats: list[dict[str, Any]] = []
        remediations: list[dict[str, Any]] = []
        for st in stmts:
            ids = products.ids_for(st)
            key = CSAF_STATUS[st.status]
            if key == "fixed":
                key = fixed_key
            for pid in ids:
                if owner.get(pid, key) != key:
                    raise CaseError(f"{case.id}: CSAF cannot give {pid} two statuses for {cve}")
                owner[pid] = key
                if pid not in status.setdefault(key, []):
                    status[key].append(pid)
            ref: dict[str, Any] = {"product_ids": ids}
            if use_groups:
                if len(ids) < 2:
                    raise CaseError(f"{case.id}: a CSAF product group needs two or more products")
                gid = f"CSAFGID-{len(groups) + 1:04d}"
                groups.append(
                    {"group_id": gid, "product_ids": ids, "summary": "Products covered by one statement"}
                )
                ref = {"group_ids": [gid]}
            if st.status == "not_affected":
                if st.justification and impact_style == "flags":
                    flags.append({"label": st.justification, **ref})
                else:
                    details = st.impact_statement or st.justification.replace("_", " ")  # type: ignore[union-attr]
                    threats.append({"category": "impact", "details": details, **ref})
            elif st.status == "affected":
                remediations.append(
                    {
                        "category": "vendor_fix",
                        "details": f"Upgrade the component to {meta['fixed']} or later.",
                        **ref,
                    }
                )
        vuln: dict[str, Any] = {"cve": cve}
        if any(st.aliases for st in stmts):
            vuln["ids"] = [{"system_name": "GitHub Advisory Database", "text": a} for a in meta["aliases"]]
        vuln["notes"] = [{"category": "description", "text": meta["summary"], "title": "Summary"}]
        vuln["product_status"] = status
        if flags:
            vuln["flags"] = flags
        if threats:
            vuln["threats"] = threats
        if remediations:
            vuln["remediations"] = remediations
        vulnerabilities.append(vuln)

    tree = products.tree(
        case.hint("csaf", "product_tree", "full_product_names"),
        case.hint("csaf", "relationship_category", "default_component_of"),
    )
    if groups:
        tree["product_groups"] = groups
    return {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "notes": [
                {
                    "category": "summary",
                    "text": f"vex-conformance fixture: {case.title}",
                    "title": "Fixture summary",
                }
            ],
            "publisher": {
                "category": "vendor",
                "name": "Example Vendor (vex-conformance fixture)",
                "namespace": "https://example.com",
            },
            "title": case.title,
            "tracking": {
                "current_release_date": DEFAULT_TIMESTAMP,
                "id": f"VEXC-{case.id}",
                "initial_release_date": DEFAULT_TIMESTAMP,
                "revision_history": [
                    {"date": DEFAULT_TIMESTAMP, "number": "1", "summary": "Initial version."}
                ],
                "status": "final",
                "version": "1",
            },
        },
        "product_tree": tree,
        "vulnerabilities": vulnerabilities,
    }


RENDERERS = {"openvex": render_openvex, "cyclonedx": render_cyclonedx, "csaf": render_csaf}
FILENAMES = {"openvex": "vex.openvex.json", "cyclonedx": "vex.cdx.json", "csaf": "vex.csaf.json"}
