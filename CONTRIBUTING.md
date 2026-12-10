# Contributing

Thanks for helping make VEX consumers agree with each other.

## Development setup

```sh
python -m venv .venv
.venv/bin/pip install -e ".[dev]"     # Windows: .venv\Scripts\pip
ruff check . && ruff format --check . && pytest -q
```

## Adding a test case

1. Add the case to a file in `src/vex_conformance/data/cases/` (format-neutral JSON, see existing cases).
   Every case needs `spec_refs` pointing at the section of the OpenVEX, CycloneDX or CSAF text that
   justifies the expected verdict. Use `"strength": "should"` when the verdict rests on an
   interpretation or community convention rather than on normative text, and explain it in `notes`.
2. Only use real advisories from `src/vex_conformance/data/vulnerabilities.json` so real scanners
   detect the finding in the baseline run. Add new advisories with their aliases checked against
   https://osv.dev.
3. Regenerate the corpus: `vex-conformance generate --out fixtures` and commit the result.
   CI fails if `fixtures/` is out of date.
4. `vex-conformance run --tool reference --fixtures fixtures --fail-on-fail` must pass.

## Reporting scanner behaviour

If the matrix shows a failure for a scanner, check the fixture by hand before reporting it upstream,
and link the fixture directory in the upstream issue. Do not change an expectation only because a
popular scanner disagrees with it; open an issue here with the spec text instead.
