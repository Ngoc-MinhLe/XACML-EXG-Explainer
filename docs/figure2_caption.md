# Figure 2

**Caption.** Request-specific explanations for the two requests in Example 4 using the policy in Listing 1. In (a), the administrator can trace Deny to the true resource condition of DenyConfidential. In (b), the administrator can trace Permit to the matched role target of PermitAdmin. The gray note in each panel identifies why the other rule is NotApplicable. Solid arrows show the selected evaluation dependencies toward the decision. Dotted arrows associate the requests with the displayed evidence. Each purple box groups the policy and its combining algorithm.

**Placement.** Insert the vector PDF at the full text width. For LaTeX, use `\includegraphics[width=\linewidth]{figure2_explanation.pdf}`.

**Example 4 alignment.** In the current manuscript, the paths list Policy before CombiningAlg. The implemented evaluation paths place CombiningAlg before Policy. They also start at the condition or target. Use the following paths when updating Example 4:

- Condition(DenyConfidential) → Rule(DenyConfidential) → deny-overrides(example-policy) → Policy(example-policy) → Decision(Deny)
- Target(PermitAdmin) → Rule(PermitAdmin) → deny-overrides(example-policy) → Policy(example-policy) → Decision(Permit)
