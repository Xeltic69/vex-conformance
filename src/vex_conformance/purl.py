"""Minimal Package URL (purl) parsing and VEX-oriented matching.

Parsing follows the purl specification (https://github.com/package-url/purl-spec).
Matching follows the rules that the OpenVEX community converged on in
https://github.com/openvex/spec/issues/27 and that Trivy documents for VEX
processing: a VEX purl without a version matches every version, and every
qualifier present in the VEX purl must be present with the same value in the
scanned purl (extra qualifiers on the scanned side are ignored). These rules are
not part of the purl specification itself, so test vectors that depend on them
carry the strength "should", not "must".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import unquote

# Package types whose namespace and name are case-insensitive per the purl spec.
_LOWERCASE_TYPES = {"npm", "pypi", "github", "bitbucket", "deb", "apk", "golang", "hex"}


class PurlError(ValueError):
    """Raised for strings that are not valid package URLs."""


@dataclass(frozen=True)
class PackageURL:
    type: str
    namespace: str | None
    name: str
    version: str | None = None
    qualifiers: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    subpath: str | None = None

    @property
    def qualifier_map(self) -> dict[str, str]:
        return dict(self.qualifiers)

    def without_version(self) -> PackageURL:
        return PackageURL(self.type, self.namespace, self.name, None, self.qualifiers, self.subpath)


def parse(text: str) -> PackageURL:
    """Parse a purl string. Raises PurlError for malformed input."""
    if not isinstance(text, str) or not text.startswith("pkg:"):
        raise PurlError(f"not a package URL: {text!r}")
    rest = text[4:].lstrip("/")
    subpath = None
    if "#" in rest:
        rest, sub = rest.split("#", 1)
        subpath = "/".join(unquote(s) for s in sub.strip("/").split("/") if s not in ("", ".", ".."))
        subpath = subpath or None
    qualifiers: dict[str, str] = {}
    if "?" in rest:
        rest, query = rest.split("?", 1)
        for pair in query.split("&"):
            if not pair or "=" not in pair:
                continue
            key, value = pair.split("=", 1)
            value = unquote(value)
            if value:
                qualifiers[key.lower()] = value
    version = None
    if "@" in rest:
        head, tail = rest.rsplit("@", 1)
        # An unencoded "@" inside the namespace (e.g. "@babel/traverse") is not a version.
        if "/" not in tail:
            rest, version = head, unquote(tail) or None
    if "/" not in rest:
        raise PurlError(f"package URL lacks a type or name: {text!r}")
    ptype, path = rest.split("/", 1)
    ptype = ptype.lower()
    segments = [unquote(s) for s in path.strip("/").split("/") if s]
    if not ptype or not segments:
        raise PurlError(f"package URL lacks a type or name: {text!r}")
    name = segments[-1]
    namespace = "/".join(segments[:-1]) or None
    if ptype in _LOWERCASE_TYPES:
        name = name.lower()
        namespace = namespace.lower() if namespace else None
    if ptype == "pypi":
        name = name.replace("_", "-")
    return PackageURL(ptype, namespace, name, version, tuple(sorted(qualifiers.items())), subpath)


def try_parse(text: object) -> PackageURL | None:
    if not isinstance(text, str):
        return None
    try:
        return parse(text)
    except PurlError:
        return None


def matches(vex_purl: str | PackageURL, scanned_purl: str | PackageURL) -> bool:
    """Return True if a purl named in a VEX statement covers a scanned package purl."""
    v = vex_purl if isinstance(vex_purl, PackageURL) else try_parse(vex_purl)
    s = scanned_purl if isinstance(scanned_purl, PackageURL) else try_parse(scanned_purl)
    if v is None or s is None:
        return False
    if (v.type, v.namespace, v.name) != (s.type, s.namespace, s.name):
        return False
    if v.version is not None and v.version != s.version:
        return False
    scanned_q = s.qualifier_map
    if any(scanned_q.get(k) != val for k, val in v.qualifiers):
        return False
    return not (v.subpath is not None and v.subpath != s.subpath)


def same_package(a: str | PackageURL, b: str | PackageURL) -> bool:
    """Identity check used to correlate scanner output with fixtures (ignores qualifiers)."""
    pa = a if isinstance(a, PackageURL) else try_parse(a)
    pb = b if isinstance(b, PackageURL) else try_parse(b)
    if pa is None or pb is None:
        return False
    return (pa.type, pa.namespace, pa.name, pa.version) == (pb.type, pb.namespace, pb.name, pb.version)
