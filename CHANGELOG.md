# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-10

### Added
- 49 format-neutral conformance cases (status labels, product/subcomponent scoping, purl matching,
  vulnerability aliases, statement precedence, CSAF product tree features, CycloneDX BOM-Links)
  with spec-section references and a must/should strength per expectation.
- Generated corpus in `fixtures/`: 99 (case, format) fixtures with 132 expected verdicts across
  OpenVEX v0.2.0, CycloneDX 1.6 VEX and CSAF 2.0 VEX, each paired with a CycloneDX 1.6 SBOM.
- Reference consumer (`vex_conformance.reference.decide`) that reads the native documents.
- Harness for Trivy and Grype (baseline scan plus with-VEX scan, normalised outcomes:
  pass / fail / inconclusive / error) and a Markdown/JSON matrix builder.
- CLI: `generate`, `list`, `evaluate`, `run`, `matrix`.
- CI on Ubuntu and Windows (Python 3.10 and 3.13) and a conformance workflow that runs pinned
  Trivy v0.77.0 and Grype v0.122.1 against the corpus.

[0.1.0]: https://github.com/Xeltic69/vex-conformance/releases/tag/v0.1.0
