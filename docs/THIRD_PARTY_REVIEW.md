# Third-party dependency and notices review

Korona does not vendor third-party source code in this candidate. Direct runtime dependencies declared in `pyproject.toml` are Rich, Pydantic, and DefusedXML. Development dependencies are declared separately.

On December 4, 2026, an isolated environment synchronized from `uv.lock` examined 54 third-party distributions. Actual packaged license text was present for 52 distributions, including all three direct runtime dependencies: Rich (MIT), Pydantic (MIT), and DefusedXML (Python Software Foundation License). The reviewed text set also covered Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, MPL-2.0, and PSF-family terms. The two development-only audit transitive packages without bundled license-text files, `packageurl-python` and `pip-requirements-parser`, declare MIT in their installed distribution metadata; neither is bundled into Korona's wheel.

The review also identified NOTICE-style files in installed development-tool dependencies (`cyclonedx-python-lib`, `license-expression`, `requests`, and `virtualenv`). Those files apply to their own distributions and are not copied into Korona: the verified Korona wheel contains Korona source and its Apache-2.0 license, not vendored third-party dependency code or embedded dependency wheels.

Conclusion: no project-level `NOTICE` or attribution file is appropriate for this candidate. Dependency installers distribute the reviewed packages separately with their own license/notice material. This conclusion applies only to the current lockfile and wheel contents; any future vendoring, bundled executable, embedded wheel, or copied third-party source requires a new license and notice review.
