# Experimental evaluation

The v7.1.0 engine is the version used throughout. The previously reproduced main corpus and its raw results are included alongside the targeted evaluation below.

## Semantic reference cases

Ten reference cases were specified directly from the policies, requests and combining semantics. The expectations record the visible decisions or internal variants, the alternative sets of actual supporting rules and the exact evidence leaves attached to rules. Selected cases also check exclusion of overridden branches, first-applicable ordering, diagnostic text and minimal retained-node sets. All ten cases passed. The case definitions in `experiments/reference/cases.json` include the reasoning for each expectation. This is a deterministic semantic reference on selected cases. It does not estimate population-level explanation accuracy and was not adjudicated by a panel of experts.

The two same-outcome cases isolate classification and schedule, respectively. Both trigger Deny, with distinct evidence. When both match, either rule is a valid sufficient alternative. The nested override case shows a Permit child and a Deny child under deny-overrides, with only the Deny branch on the explanation paths. The early-error case verifies that first-applicable preserves an Indeterminate before a later Permit. The NotApplicable case shows both failed targets. The cross-branch case keeps actual supporting evidence and minimal retained-node sets separate.

## External decision comparison

We ran the unmodified AuthzForce Core PDP CLI 21.0.1 on the ten reference requests and 13 corpus requests. For each of the six corpus configurations we selected the first request for each visible decision available in its pre-existing archived sample. The comparison uses the final XML decision only. The internal Indeterminate subtypes and the explanation structure are tested separately by the reference cases.

AuthzForce and EXG agreed on all 23 requests when given equivalent XML-representable inputs. Comparing AuthzForce to the original internal corpus representation directly yields 22/23. In SIS-strict-1, the internal request explicitly supplied an empty context bag, giving Permit. XML omitted that empty bag, and both evaluators returned Indeterminate for the omitted attribute. AuthzForce reported missing context. Both comparisons and the raw XML are kept in `results/authzforce_validation.json`. Agreement on this sample does not establish conformance over the full XACML language.

For the nested administrator case, AuthzForce returns Indeterminate and its status detail cites missing location. The full EXG labelling of the same request lists all intermediate outcomes. The EXG explanation identifies condition r031, the jointly relevant r032 Permit and their route to the root. Supplying the corrective attributes yields Permit in both engines. This diagnostic example demonstrates the output produced by the tool. It does not measure administrator performance or perceived interpretability.

## Main evaluation and baseline

Across six HACS, FMS and SIS configurations, the main corpus contains 2,047,639 evaluations. The Python evaluator agreed on 4,095,278 comparisons across original and converted policy encodings. The actual-decision explanation experiment performed 4,481,271 retained-set checks under the engine's intervention semantics. That count concerns returned sets and excludes NotApplicable why-not explanations. It is separate from external PDP agreement and the handwritten explanation reference.

The full-labelling baseline and EXG receive identical request evaluations. The baseline counts all labelled, evaluated nodes, while EXG counts nodes on explanations. The timing columns are separate process measurements in microseconds. The largest case is selected by path count with distinct node count as the tiebreaker. Raw wall-clock tails, outcome counts and hardware are in `results/summary.json`.

| Corpus | Mode | Mean full-labelling nodes | Mean EXG explanation nodes | Paths p95 / max | Median build / evaluate / extract (µs) |
|---|---|---:|---:|---:|---:|
| HACS | Lenient | 28.29 | 8.95 | 6 / 10 | 6.10 / 4.14 / 19.42 |
| HACS | Strict | 32.25 | 9.67 | 10 / 19 | 4.13 / 11.91 / 15.66 |
| FMS | Lenient | 38.50 | 9.32 | 4 / 5 | 19.51 / 5.08 / 16.20 |
| FMS | Strict | 44.80 | 10.05 | 7 / 22 | 19.16 / 9.04 / 19.72 |
| SIS | Lenient | 18.83 | 10.38 | 8 / 9 | 12.08 / 5.49 / 28.11 |
| SIS | Strict | 22.90 | 11.46 | 14 / 17 | 3.92 / 7.89 / 23.41 |

## Separate certificate experiment

The certificate experiment times only the bounded retained-node search. XML parsing, EXG construction, request evaluation, reference checking and UI rendering are outside its timing scope. It covers the 64,000-request stress suite and the 120 archived corpus samples. The stress suite yielded 38,668 complete searches with zero work-limit exits, 67,967 certificates and at most 26 certificates per request. The 25,332 NotApplicable requests use why-not evidence and are excluded from the search latency denominator. In the archived corpus sample, 116 searches completed and four used why-not evidence. The independent exhaustive retention comparison covered 774 small stress cases.

To make the work limit observable, we used flat deny-overrides policies with 16 to 1,024 unconditional Deny alternatives. At each size we ran five warm-up searches and 15 timed repetitions with a work limit of 100,000. All 15 searches completed through 64 rules. At 128 and above all 15 returned an explicit work-limit status. Those latencies measure time to the limit. The controlled saturation test characterizes this search budget and policy family. No general throughput or industrial scalability claim follows.

Use `results/certificate_benchmark.json` for latency quantiles and `results/certificate_validation.json` for validity counts. Browser rendering and human interpretability remain outside the measured scope.

The measured stress-search median was 6.33 µs and p95 was 41.57 µs.

| Rules | Completed / repetitions | Work-limit exits | Median (µs) |
|---:|---:|---:|---:|
| 16 | 15 / 15 | 0 | 50.89 |
| 32 | 15 / 15 | 0 | 242.16 |
| 64 | 15 / 15 | 0 | 2746.77 |
| 128 | 0 / 15 | 15 | 2487.49 |
| 256 | 0 / 15 | 15 | 2425.62 |
| 512 | 0 / 15 | 15 | 2248.80 |
| 1024 | 0 / 15 | 15 | 2228.55 |

## Explanation paths for Example 4

[Figure 2](figure2_explanation.pdf) replays the Deny and Permit requests from the manuscript on the Listing 1 policy. The experiment checks the exact extracted paths, their evidence outcomes, and the NotApplicable status of the other rule for each request. See `results/figure2_case.json` and the [paper caption](figure2_caption.md). The separate [nested diagnostic figure](nested_diagnosis.pdf) shows the missing-location case used in the external PDP experiment.
