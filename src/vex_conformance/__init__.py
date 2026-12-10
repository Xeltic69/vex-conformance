"""vex-conformance: interoperability test suite for VEX consumers.

Library entry points:

* :func:`vex_conformance.model.load_cases` - the format-neutral case catalogue
* :mod:`vex_conformance.render` - render cases to OpenVEX, CycloneDX VEX and CSAF VEX
* :func:`vex_conformance.reference.decide` - reference consumer for one finding
* :mod:`vex_conformance.harness` - run Trivy / Grype against the corpus
* :mod:`vex_conformance.matrix` - build the conformance matrix
"""

__version__ = "0.1.0"
