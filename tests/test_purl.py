import pytest

from vex_conformance import purl


@pytest.mark.parametrize(
    ("text", "ns", "name", "version", "quals"),
    [
        ("pkg:npm/lodash@4.17.20", None, "lodash", "4.17.20", ()),
        ("pkg:npm/%40babel/traverse@7.22.0", "@babel", "traverse", "7.22.0", ()),
        ("pkg:npm/@babel/traverse@7.22.0", "@babel", "traverse", "7.22.0", ()),
        ("pkg:npm/@babel/traverse", "@babel", "traverse", None, ()),
        ("pkg:npm/LoDash@1.0", None, "lodash", "1.0", ()),
        ("pkg:pypi/Django_Rest@3.0", None, "django-rest", "3.0", ()),
        (
            "pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie",
            "debian",
            "curl",
            "7.50.3-1",
            (("arch", "i386"), ("distro", "jessie")),
        ),
        ("pkg:maven/org.apache/Log4J@2.4?empty=", "org.apache", "Log4J", "2.4", ()),
    ],
)
def test_parse(text, ns, name, version, quals):
    p = purl.parse(text)
    assert (p.namespace, p.name, p.version, p.qualifiers) == (ns, name, version, quals)


def test_parse_subpath_and_errors():
    assert purl.parse("pkg:golang/x/y@v1#sub/dir").subpath == "sub/dir"
    for bad in ["npm/lodash", "pkg:npm", "pkg:/x", "", None]:
        assert purl.try_parse(bad) is None
    with pytest.raises(purl.PurlError):
        purl.parse("pkg:npm")


@pytest.mark.parametrize(
    ("vex", "scanned", "expected"),
    [
        ("pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.20", True),
        ("pkg:npm/lodash", "pkg:npm/lodash@4.17.20", True),
        ("pkg:npm/lodash@4.17.19", "pkg:npm/lodash@4.17.20", False),
        ("pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.20?repository_url=x", True),
        ("pkg:npm/lodash@4.17.20?repository_url=x", "pkg:npm/lodash@4.17.20", False),
        ("pkg:npm/lodash@4.17.20?repository_url=x", "pkg:npm/lodash@4.17.20?repository_url=y", False),
        ("pkg:npm/@babel/traverse@7.22.0", "pkg:npm/%40babel/traverse@7.22.0", True),
        ("pkg:npm/lodash@4.17.20", "pkg:pypi/lodash@4.17.20", False),
        ("pkg:golang/x/y@v1#a", "pkg:golang/x/y@v1#b", False),
        ("not a purl", "pkg:npm/lodash@1", False),
    ],
)
def test_matches(vex, scanned, expected):
    assert purl.matches(vex, scanned) is expected


def test_same_package_ignores_qualifiers():
    assert purl.same_package("pkg:npm/lodash@1?a=b", "pkg:npm/lodash@1")
    assert not purl.same_package("pkg:npm/lodash@1", "pkg:npm/lodash@2")
    assert not purl.same_package("garbage", "pkg:npm/lodash@2")
