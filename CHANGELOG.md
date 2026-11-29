# Changelog

## v7.1.0

* Added bounded enumeration of inclusion-minimal retained-node certificates across policy branches.
* Separated requester preview and redacted download from administrator audit output.
* Suppressed graph and export on a PDP mismatch and cleared stale analysis on policy replacement.
* Added certificate and audience regressions, an executable request, and largest-explanation timing.

## v7.0.0 (November 2026) - corrected engine and evaluation harness

The v7 evaluation replaced the demonstration metrics in v6.5 with measurements
from the executable benchmark. The v6.5 display used fixed or randomized values
for consistency, accuracy, and average explanation length. Those values are
excluded from the archived experimental results.

### Added
* `engine/exg-engine.js`: XACML 3.0 evaluation with extended Indeterminate
  values, request-independent EXG (Algorithm 1), request-specific explanation
  extraction (Algorithm 2), sufficiency/minimality checks, administrator and
  requester renderings. The same file is used by the browser tool and the harness.
* `experiments/run_experiments.js`: exhaustive evaluation over the attribute
  domains (lenient and strict attribute handling), baselines, timing.
* `oracle/xacml_oracle.py`: independent Python evaluator used to cross-check every
  decision, on the original files and on their XACML 3.0 conversions.
* `experiments/convert_to_xacml3.js`, `policies/xacml3/`: standard XACML 3.0
  versions of the datasets for use with third-party PDPs.
* `policies/examples/nested_example_xacml3.xml`, `experiments/worked_examples.js`,
  `docs/worked_examples.md`, `docs/fig_nested_explanation.*`.
* JSON export with policy hash, policy version, request, decision, explanation,
  validity checks and timings.
