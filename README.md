# vex-conformance

[![CI](https://github.com/Xeltic69/vex-conformance/actions/workflows/ci.yml/badge.svg)](https://github.com/Xeltic69/vex-conformance/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Xeltic69/vex-conformance?sort=semver)](https://github.com/Xeltic69/vex-conformance/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Language](https://img.shields.io/github/languages/top/Xeltic69/vex-conformance)
[![Last commit](https://img.shields.io/github/last-commit/Xeltic69/vex-conformance)](https://github.com/Xeltic69/vex-conformance/commits/main)

A conformance test suite for **VEX consumers**: scanners and platforms that read a VEX document
and decide whether to hide a vulnerability finding. The corpus pairs CycloneDX SBOMs with
OpenVEX, CycloneDX VEX and CSAF VEX documents and states the expected verdict (`suppress` or `keep`)
for each (component, vulnerability) pair, with a spec citation per case. A Python harness runs Trivy
and Grype against the corpus and publishes a pass/fail matrix; a reference consumer shows that the
expectations are consistent and serves as a readable model of the rules.

Status: **alpha** (v0.1.0). The expectations are an interpretation of the specifications.
Where the text is not normative or is ambiguous, the expectation is marked `should` instead of
`must`. Please open an issue if you think an expectation is wrong.

## Why this exists / what exists already

VEX only works if consumers apply statements the way the publisher meant them. A wrong suppression
hides a real vulnerability without any warning. Existing tools check the *producer* side:

- [openvex/vexctl](https://github.com/openvex/vexctl) can create, merge and attest OpenVEX documents
  and check that they are valid OpenVEX. It does not test how scanners apply them.
- [secvisogram/csaf-validator-lib](https://github.com/secvisogram/csaf-validator-lib) and
  [gocsaf/csaf](https://github.com/gocsaf/csaf) validate CSAF documents (schema and the CSAF
  section 6 tests).
- [OWASP dep-scan](https://github.com/owasp-dep-scan/dep-scan) generates and validates VEX.
- [guardx-sirez-org/guardx-vex-fixture](https://github.com/guardx-sirez-org/guardx-vex-fixture)
  contains one synthetic CycloneDX VEX interoperability fixture.
- [arXiv 2503.14388, "Vexed by VEX tools"](https://arxiv.org/abs/2503.14388) compares VEX
  *generation* tools on container images and finds "a low level of consistency among the tools".

There was no shared corpus that tests the *consumer* side across all three formats. Recent open
consumer bugs show the gap: [anchore/grype#3844](https://github.com/anchore/grype/issues/3844)
(CSAF product groups silently ignored),
[anchore/grype#3864](https://github.com/anchore/grype/issues/3864) (conditions on VEX ignore rules
not evaluated) and [aquasecurity/trivy#11396](https://github.com/aquasecurity/trivy/issues/11396)
(CycloneDX VEX uses only the last vulnerability object for a repeated id). Two of the three are
reproduced by fixtures in this corpus (see "Tested against").

## What is in the corpus

`fixtures/` holds 49 cases rendered into 99 (case, format) fixtures with 132 expected verdicts
(98 `must`, 34 `should`). Every case directory contains:

```
fixtures/<case-id>/
  sbom.cdx.json      CycloneDX 1.6 SBOM; metadata.component is the product (pkg:npm/acme-web@1.0.0)
  vex.openvex.json   OpenVEX v0.2.0        (if the case is expressible in OpenVEX)
  vex.cdx.json       CycloneDX 1.6 VEX     (separate VEX BOM, affects[].ref are BOM-Links)
  vex.csaf.json      CSAF 2.0, profile VEX (csaf_vex)
  expected.json      expectations per format, spec references, related upstream issues
```

The fixtures are plain JSON so ports in other languages can reuse them. They are generated from the
format-neutral case files in `src/vex_conformance/data/cases/`; CI checks that the two agree.
The `status-not-affected` case also includes `sbom.spdx.json`, an SPDX 2.3 variant
with the same product, package versions, purls and dependency graph. It is generated
alongside the CycloneDX SBOM and can be paired with that case's OpenVEX or CSAF
document when checking a scanner's SPDX input. For example:

```sh
grype sbom:fixtures/status-not-affected/sbom.spdx.json --vex fixtures/status-not-affected/vex.openvex.json -o json
```

The default harness/reference run continues to use `sbom.cdx.json`; the SPDX file
is an additional scanner input and is not used for CycloneDX BOM-Link checks.

All findings use real advisories that scanners detect without VEX (lodash 4.17.19/4.17.20,
minimist 1.2.5, ansi-regex 5.0.0, @babel/traverse 7.22.0; aliases checked against
[OSV](https://osv.dev)), so a scanner that misses a finding in the baseline run is reported as
`inconclusive`, never as a pass.

| category | what it tests |
|---|---|
| status | each status label, impact statement without justification, several statements per document |
| product-scope | product = package, product = SBOM root with and without subcomponents, other products |
| multiple-statements | several statements or vulnerability objects sharing one id (trivy#11396) |
| purl-matching | versionless purls, qualifiers, scoped npm names (`%40`), name case |
| vulnerability-id | CVE without aliases, OpenVEX name = GHSA with the CVE as alias |
| precedence | newer statement wins (OpenVEX spec example), document order vs timestamps |
| csaf | branches, relationships, product groups (grype#3844), threats instead of flags, first_fixed |
| cyclonedx | BOM-Link to a different serial number or version, false_positive, resolved_with_pedigree |

## Verdict rules and spec sources

- **Suppress** on OpenVEX `not_affected` / `fixed`, CycloneDX `not_affected` / `resolved` /
  `resolved_with_pedigree` / `false_positive`, CSAF `known_not_affected` / `fixed` / `first_fixed`.
  **Keep** on `affected` / `exploitable` / `known_affected`, `under_investigation` / `in_triage`,
  and when no statement applies.
  Sources: [OpenVEX v0.2.0 Status Labels](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md#status-labels),
  [CycloneDX 1.6 `impactAnalysisState`](https://cyclonedx.org/docs/1.6/json/#vulnerabilities_items_analysis_state),
  [CSAF 2.0 section 3.2.3.9 Product Status](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html#3239-vulnerabilities-property---product-status).
- **Product scope.** A statement applies when its product matches the component, or its product
  is the SBOM root and it names the component as a subcomponent
  ([OpenVEX Subcomponent](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md#subcomponent))
  or a CSAF relationship member
  ([CSAF 2.0 section 3.2.2.4](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html#3224-product-tree-property---relationships)).
  A statement about the root product without subcomponents covers its components (`should`).
- **CycloneDX** VEX is a separate BOM; `affects[].ref` must be a
  [BOM-Link](https://cyclonedx.org/capabilities/bomlink/) (`urn:cdx:serial/version#bom-ref`)
  that resolves to the scanned SBOM. A link to another serial number or version does not apply (`should`).
- **purl matching** follows the convention from
  [openvex/spec#27](https://github.com/openvex/spec/issues/27), also documented by
  [Trivy](https://trivy.dev/latest/docs/supply-chain/vex/file/#purl-matching): a versionless VEX
  purl matches all versions, and qualifiers in the VEX purl must be present in the scanned purl.
  These cases are `should` because the [purl spec](https://github.com/package-url/purl-spec) does not
  define matching.
- **Precedence.** The newest statement for the same product and vulnerability wins; ties go to the
  later statement in the document. The OpenVEX
  ["Updating Statements with Inherited Data"](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md#updating-statements-with-inherited-data)
  example is a `must`; other ordering cases are `should`. A component-level statement beats a
  product-level one (`should`, by analogy with the OpenVEX inheritance rule).

Documented assumptions:

1. The OpenVEX/CISA justification labels are mapped to CycloneDX justifications as
   `vulnerable_code_not_present -> code_not_present`,
   `vulnerable_code_not_in_execute_path -> code_not_reachable` and
   `inline_mitigations_already_exist -> protected_by_mitigating_control`; other labels are written
   to `analysis.detail` only. The mapping does not affect any verdict.
2. Cases that a format cannot express are not rendered in that format (for example, CycloneDX
   `affects[]` cannot scope a package to a different product, and CSAF cannot give one product two
   statuses for one vulnerability, section 6.1.6).

## Install

Python 3.10 or newer. Not published on PyPI; install from GitHub:

```sh
pip install git+https://github.com/Xeltic69/vex-conformance
```

## Quickstart

```sh
vex-conformance list                                 # 49 cases, 99 fixtures, 132 expectations
vex-conformance generate --out fixtures              # write the corpus
vex-conformance run --tool reference --out ref.json  # reference consumer, no scanner needed

# real scanners (need trivy / grype on PATH with their databases downloaded)
vex-conformance run --tool trivy --out trivy.json -v
vex-conformance run --tool grype --out grype.json
vex-conformance run --tool grype --tool-arg=--by-cve --label grype-by-cve --out grype-by-cve.json
vex-conformance matrix ref.json trivy.json grype.json --md matrix.md --failures-only
```

Without `--fixtures`, `run` renders the packaged cases into a temporary directory first.

Apply any VEX document to an SBOM with the reference consumer:

```console
$ vex-conformance evaluate --sbom examples/sbom.cdx.json --vex examples/vex.csaf.json
format: csaf
suppress  not_affected         CVE-2021-23337   pkg:npm/lodash@4.17.20  <- vulnerabilities[0].product_status.known_not_affected (CSAFPID-0003)
keep      affected             CVE-2021-23337   pkg:npm/lodash@4.17.19  <- vulnerabilities[0].product_status.known_affected (CSAFPID-0005)
```

## Library usage

```python
import json
from vex_conformance import reference
from vex_conformance.model import load_cases, vuln_ids
from vex_conformance.render import render_openvex

sbom = json.load(open("examples/sbom.cdx.json"))
vex = json.load(open("examples/vex.openvex.json"))
d = reference.decide(sbom, vex, "pkg:npm/lodash@4.17.20", vuln_ids("CVE-2021-23337"))
print(d.verdict, d.status, d.source)  # suppress not_affected statements[0]

case = next(c for c in load_cases() if c.id == "product-root-with-subcomponent")
print(render_openvex(case)["statements"][0]["products"])
```

See [`examples/`](examples/) for a runnable script and a shell script for the scanner run.
The harness API is `vex_conformance.harness` (`Trivy`, `Grype`, `run_tool`, `run_reference`);
new consumers are added by subclassing `harness.Tool` (`command` and `parse`).

## Supported spec versions

- [OpenVEX v0.2.0](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md)
- [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) (SBOM and separate VEX BOM with BOM-Links)
- [CSAF 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html), profile 5 "VEX" (section 4.5)

## Tested against

The [Conformance workflow](.github/workflows/conformance.yml) installs pinned scanner versions with
their official install scripts and runs the harness on GitHub Actions (Ubuntu). Result of the run on
2026-12-10 (Trivy v0.77.0, Grype v0.122.1, databases downloaded the same day); the full matrix is in
[`docs/matrix-2026-12-10.md`](docs/matrix-2026-12-10.md).

| consumer | must pass | should pass | errors | inconclusive |
|---|---:|---:|---:|---:|
| reference consumer (this repo) | 98 / 98 | 34 / 34 | 0 | 0 |
| Trivy 0.77.0 | 91 / 98 | 28 / 34 | 4 | 0 |
| Grype 0.122.1 | 43 / 98 | 8 / 34 | 35 | 0 |
| Grype 0.122.1 with `--by-cve` | 60 / 98 | 12 / 34 | 35 | 0 |

What the failures are (checked by hand against the fixtures and, where linked, the scanner source):

- **Trivy, CycloneDX, repeated vulnerability id (3 `must` failures).** When two vulnerability
  objects share an id, only the last one is applied. This reproduces the open
  [aquasecurity/trivy#11396](https://github.com/aquasecurity/trivy/issues/11396).
- **Trivy, CSAF product groups (4 errors).** A valid CSAF document with `product_tree.product_groups`
  stops the scan with `cannot unmarshal array into Go struct field Advisory.product_tree.product_groups
  of type csaf.ProductGroups`. This looks like the same gocsaf typing problem described in
  [anchore/grype#3844](https://github.com/anchore/grype/issues/3844); in Trivy it is a hard error,
  not a silent skip. No Trivy issue for it was found.
- **Trivy, `should` cases (6).** Upper-case npm name in the VEX purl not matched, CSAF `first_fixed`
  and `optional_component_of` not applied, and a product-level `not_affected` wins over a
  component-level `affected` statement.
- **Grype, CycloneDX VEX (35 errors).** Grype rejects CycloneDX VEX documents
  (`unable to detect document format`); its README lists OpenVEX support only.
- **Grype, CSAF and GHSA ids.** For npm packages Grype keys findings on GHSA ids, and its CSAF
  matcher compares only the `cve` field with the finding id
  ([csaf.go](https://github.com/anchore/grype/blob/main/grype/vex/csaf/csaf.go)), so CSAF
  statements never applied in the default run (14 / 38 `must` pass, all of them `keep` cases).
  With `--by-cve` the basic CSAF cases pass.
- **Grype, product = SBOM root (OpenVEX and CSAF).** For SBOM input Grype derives the product as
  `pkg:generic/<name>@<version>`
  ([implementation.go](https://github.com/anchore/grype/blob/main/grype/vex/openvex/implementation.go)),
  so statements that name the SBOM's root component purl with subcomponents or relationships do
  not apply. CSAF product groups also fail (grype#3844).
- **Grype, precedence.** In all five OpenVEX timestamp-ordering fixtures Grype's verdict matches the *older*
  statement, including the OpenVEX spec's own example (a `must`).
- **Grype, purl matching (`should`).** Versionless purls, extra SBOM qualifiers and percent-encoding
  differences are not matched in CSAF; Grype compares purl strings exactly there.

None of these findings has been reported upstream from this project yet.

## Limitations

- Only Trivy and Grype are wired into the harness. Dependency-Track (needs a running server),
  vexctl (filters SARIF reports rather than scanning SBOMs) and osv-scanner are not covered yet.
- All fixtures use npm packages and a CycloneDX SBOM. OS packages (deb/rpm/apk), SPDX SBOMs,
  container image targets, embedded VEX in the SBOM and multi-document VEX input are not covered.
- The fixtures are checked for the structural requirements the tests list (CSAF profile 5
  requirements, BOM-Link pattern, OpenVEX required fields), not against the full JSON schemas.
- Results depend on scanner vulnerability databases; a finding missing from a database is reported
  as `inconclusive`.
- The expectations are this project's reading of the specifications, with `should` marking the
  interpretive ones. They are not endorsed by OpenVEX, CycloneDX or OASIS.

## License

MIT, see [LICENSE](LICENSE).
