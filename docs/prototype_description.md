# Prototype description for the manuscript

To demonstrate feasibility, we implemented EXG-Explainer as an external analysis tool for XACML authorization decisions. It evaluates the policy and request locally over the supported XACML subset and leaves the underlying policy decision point (PDP) unchanged. When a PDP decision is available, the tool can compare it with the visible decision from its own evaluation. The prototype has three main modules:

1. **Policy parser.** The parser reads policy sets, policies, rules, targets, conditions, rule effects, and combining algorithm identifiers from the XACML policy document.
2. **EXG constructor.** The constructor builds a request-independent graph from the parsed policy. The graph represents policy structure and possible evaluation dependencies.
3. **Explanation engine.** The engine evaluates targets, conditions, and combining algorithms for the supplied request. It labels the EXG with the resulting outcomes and traces the dependencies selected by the combining semantics back to the relevant conditions, targets, or rules.

Figure 2 compares the two requests from Example 4 on the policy in Listing 1. For the staff request to a confidential resource, the administrator can trace Deny to the true resource condition of DenyConfidential. For the admin request to a public resource, the administrator can trace Permit to the matched role target of PermitAdmin. Each view also identifies why the other rule is NotApplicable. The replication package includes the policy and requests and reproduces the extracted paths. A separate nested example illustrates diagnosis of a missing required attribute.
