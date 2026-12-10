"""Reference VEX consumer.

Given a CycloneDX SBOM and a VEX document (OpenVEX v0.2.0, CycloneDX 1.6 VEX or CSAF 2.0 VEX),
decide for one (component, vulnerability) pair which VEX status applies and whether a
scanner should suppress or keep the finding. It reads the native documents, not the neutral
case model, so it doubles as an independent check of the fixture renderer.

Decision rules (see README "Verdict rules" for the citations):

* A statement applies when its vulnerability identifier or one of its aliases equals one of
  the finding's identifiers, and its product covers the component: either the product
  identifier matches the component purl, or the product is the SBOM's root component and
  the statement either names the component as a subcomponent / relationship member or has
  no subcomponents (a product-level statement).
* Component-level statements win over product-level statements.
* Among applicable statements of the same level, the one with the latest timestamp wins;
  ties go to the later statement in document order (OpenVEX "Updating Statements with
  Inherited Data"; CycloneDX ``analysis.lastUpdated``).
* ``not_affected`` and ``fixed`` suppress, every other status keeps the finding.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from . import purl
from .model import verdict_for

CDX_STATE = {
    "not_affected": "not_affected",
    "false_positive": "not_affected",
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
    "exploitable": "affected",
    "in_triage": "under_investigation",
}
CSAF_STATE = {
    "known_not_affected": "not_affected",
    "fixed": "fixed",
    "first_fixed": "fixed",
    "recommended": "fixed",
    "known_affected": "affected",
    "first_affected": "affected",
    "last_affected": "affected",
    "under_investigation": "under_investigation",
}
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class VexFormatError(ValueError):
    """Raised for documents that are not recognisable VEX or SBOM documents."""


@dataclass(frozen=True)
class Sbom:
    root_ref: str | None
    root_purl: str | None
    serial: str | None
    version: int
    components: dict[str, str]  # bom-ref -> purl

    def ref_for(self, component_purl: str) -> str | None:
        for ref, p in self.components.items():
            if purl.same_package(p, component_purl):
                return ref
        return None


@dataclass(frozen=True)
class Decision:
    status: str | None
    verdict: str
    source: str  # human-readable pointer to the deciding statement

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status, "verdict": self.verdict, "source": self.source}


@dataclass(frozen=True)
class _Candidate:
    level: int  # 1 = component-level, 0 = product-level
    when: datetime
    order: int
    status: str
    source: str


def load_sbom(doc: dict[str, Any]) -> Sbom:
    if doc.get("bomFormat") != "CycloneDX":
        raise VexFormatError("only CycloneDX SBOMs are supported")
    meta = doc.get("metadata", {}).get("component") or {}
    comps: dict[str, str] = {}
    for c in doc.get("components", []) or []:
        if c.get("purl"):
            comps[c.get("bom-ref") or c["purl"]] = c["purl"]
    if meta.get("purl"):
        comps.setdefault(meta.get("bom-ref") or meta["purl"], meta["purl"])
    return Sbom(
        root_ref=meta.get("bom-ref") or meta.get("purl"),
        root_purl=meta.get("purl"),
        serial=doc.get("serialNumber"),
        version=int(doc.get("version", 1)),
        components=comps,
    )


def detect_format(doc: dict[str, Any]) -> str:
    ctx = doc.get("@context")
    if isinstance(ctx, str) and ctx.startswith("https://openvex.dev/ns"):
        return "openvex"
    if doc.get("bomFormat") == "CycloneDX":
        return "cyclonedx"
    if isinstance(doc.get("document"), dict) and doc["document"].get("csaf_version"):
        return "csaf"
    raise VexFormatError("unrecognised VEX format (expected OpenVEX, CycloneDX or CSAF)")


def _ts(value: object, default: datetime = _EPOCH) -> datetime:
    if not isinstance(value, str) or not value:
        return default
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return default
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _pick(cands: list[_Candidate]) -> Decision:
    if not cands:
        return Decision(None, "keep", "no applicable statement")
    best = max(cands, key=lambda c: (c.level, c.when, c.order))
    return Decision(best.status, verdict_for(best.status), best.source)


def _covers(product_ids: list[str], sub_ids: list[str], sbom: Sbom, component: str) -> int | None:
    """Return the match level (1 component, 0 product) or None."""
    # A statement that lists subcomponents is about those subcomponents, not the product itself.
    if not sub_ids and any(purl.matches(p, component) for p in product_ids):
        return 1
    if sbom.root_purl and any(purl.matches(p, sbom.root_purl) for p in product_ids):
        if not sub_ids:
            return 0
        if any(purl.matches(s, component) for s in sub_ids):
            return 1
    return None


# --------------------------------------------------------------------------- OpenVEX


def _openvex_ids(component: dict[str, Any]) -> list[str]:
    ids = []
    if isinstance(component.get("@id"), str):
        ids.append(component["@id"])
    idents = component.get("identifiers") or {}
    if isinstance(idents.get("purl"), str):
        ids.append(idents["purl"])
    return ids


def _decide_openvex(doc: dict[str, Any], sbom: Sbom, component: str, ids: set[str]) -> Decision:
    doc_ts = _ts(doc.get("timestamp"))
    cands = []
    for i, st in enumerate(doc.get("statements", []) or []):
        v = st.get("vulnerability") or {}
        names = {v.get("name"), v.get("@id"), *(v.get("aliases") or [])}
        if not names & ids:
            continue
        for prod in st.get("products", []) or []:
            subs = [s for sc in prod.get("subcomponents", []) or [] for s in _openvex_ids(sc)]
            level = _covers(_openvex_ids(prod), subs, sbom, component)
            if level is not None:
                when = _ts(st.get("timestamp"), doc_ts)
                cands.append(_Candidate(level, when, i, st.get("status"), f"statements[{i}]"))
                break
    return _pick(cands)


# --------------------------------------------------------------------------- CycloneDX


def _resolve_bom_link(ref: str, sbom: Sbom) -> str | None:
    if not ref.startswith("urn:cdx:"):
        return None  # a plain bom-ref points into the VEX document itself
    body, _, bom_ref = ref[len("urn:cdx:") :].partition("#")
    serial, _, version = body.partition("/")
    expected_serial = (sbom.serial or "").removeprefix("urn:uuid:")
    if serial != expected_serial or version != str(sbom.version):
        return None
    return bom_ref


def _decide_cyclonedx(doc: dict[str, Any], sbom: Sbom, component: str, ids: set[str]) -> Decision:
    comp_ref = sbom.ref_for(component)
    doc_ts = _ts((doc.get("metadata") or {}).get("timestamp"))
    cands = []
    for i, v in enumerate(doc.get("vulnerabilities", []) or []):
        names = {v.get("id"), *((r or {}).get("id") for r in v.get("references", []) or [])}
        if not names & ids:
            continue
        analysis = v.get("analysis") or {}
        status = CDX_STATE.get(analysis.get("state", ""))
        if status is None:
            continue
        for a in v.get("affects", []) or []:
            target = _resolve_bom_link(str(a.get("ref", "")), sbom)
            if target is None:
                continue
            level = 1 if target == comp_ref else 0 if target == sbom.root_ref else None
            if level is not None:
                when = _ts(analysis.get("lastUpdated"), doc_ts)
                cands.append(_Candidate(level, when, i, status, f"vulnerabilities[{i}]"))
                break
    return _pick(cands)


# --------------------------------------------------------------------------- CSAF


def _csaf_products(tree: dict[str, Any]) -> dict[str, tuple[str | None, str | None]]:
    """product_id -> (purl, parent purl for relationships)."""
    out: dict[str, tuple[str | None, str | None]] = {}

    def add(fpn: dict[str, Any]) -> None:
        helper = fpn.get("product_identification_helper") or {}
        if fpn.get("product_id"):
            out[fpn["product_id"]] = (helper.get("purl"), None)

    def walk(branches: list[dict[str, Any]]) -> None:
        for b in branches or []:
            if isinstance(b.get("product"), dict):
                add(b["product"])
            walk(b.get("branches", []))

    walk(tree.get("branches", []))
    for fpn in tree.get("full_product_names", []) or []:
        add(fpn)
    for rel in tree.get("relationships", []) or []:
        rid = (rel.get("full_product_name") or {}).get("product_id")
        child = out.get(rel.get("product_reference", ""), (None, None))[0]
        parent = out.get(rel.get("relates_to_product_reference", ""), (None, None))[0]
        if rid:
            out[rid] = (child, parent)
    return out


def _decide_csaf(doc: dict[str, Any], sbom: Sbom, component: str, ids: set[str]) -> Decision:
    products = _csaf_products(doc.get("product_tree") or {})
    cands = []
    order = 0
    for vi, v in enumerate(doc.get("vulnerabilities", []) or []):
        names = {v.get("cve"), *((x or {}).get("text") for x in v.get("ids", []) or [])}
        if not names & ids:
            continue
        for key, pids in (v.get("product_status") or {}).items():
            status = CSAF_STATE.get(key)
            if status is None:
                continue
            for pid in pids or []:
                order += 1
                p, parent = products.get(pid, (None, None))
                if p is None:
                    continue
                level = None
                if parent is None:
                    level = _covers([p], [], sbom, component)
                elif sbom.root_purl and purl.matches(parent, sbom.root_purl):
                    level = 1 if purl.matches(p, component) else None
                if level is not None:
                    src = f"vulnerabilities[{vi}].product_status.{key} ({pid})"
                    cands.append(_Candidate(level, _EPOCH, order, status, src))
    return _pick(cands)


_DECIDERS = {"openvex": _decide_openvex, "cyclonedx": _decide_cyclonedx, "csaf": _decide_csaf}


def decide(sbom_doc: dict[str, Any], vex_doc: dict[str, Any], component: str, vuln_ids: set[str]) -> Decision:
    """Decide the VEX status for one SBOM component and one vulnerability (with aliases)."""
    sbom = load_sbom(sbom_doc)
    return _DECIDERS[detect_format(vex_doc)](vex_doc, sbom, component, set(vuln_ids))


def mentioned_vulnerabilities(vex_doc: dict[str, Any]) -> list[str]:
    """Primary vulnerability identifiers named in a VEX document, in document order."""
    fmt = detect_format(vex_doc)
    names: list[str] = []
    if fmt == "openvex":
        names = [(s.get("vulnerability") or {}).get("name") for s in vex_doc.get("statements", [])]
    elif fmt == "cyclonedx":
        names = [v.get("id") for v in vex_doc.get("vulnerabilities", [])]
    else:
        names = [v.get("cve") for v in vex_doc.get("vulnerabilities", [])]
    return list(dict.fromkeys(n for n in names if isinstance(n, str)))
