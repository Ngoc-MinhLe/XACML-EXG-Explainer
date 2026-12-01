# EXG-Explainer supplementary examples

The inputs are synthetic. The root files cover the nested diagnostic case. The `listing1/` directory covers the two requests shown in Figure 2. The package uses EXG-Explainer v7.1.0 and includes recorded AuthzForce responses.

- `policy.xml` and `request.xml` are the recorded PDP inputs.
- `pdp.xml` configures an independent, unmodified AuthzForce CLI.
- `pdp-response.xml` contains the raw external response. `pdp-record.json` records its UTC observation time and SHA-256 fingerprints.
- `explanation.json` is the prototype export with the replay wrapper's SHA-256 identities and external PDP provenance.
- `exg-engine.js` is the prototype engine module required by this case. `replay.js` is the minimal reproduction entry point.

With Node.js 18 or later, run:

```sh
node replay.js > explanation-replayed.json
```

For a fresh independent evaluation, use Java 17 or later and the
[AuthzForce Core PDP CLI 21.0.1 executable JAR](https://repo.maven.apache.org/maven2/org/ow2/authzforce/authzforce-ce-core-pdp-cli/21.0.1/authzforce-ce-core-pdp-cli-21.0.1.jar):

```sh
node replay.js /path/to/authzforce-ce-core-pdp-cli-21.0.1.jar fresh > explanation-fresh.json
```

The first command verifies the recorded inputs and response and reruns the prototype. The second also invokes the PDP and saves the fresh response and provenance in `fresh/`. Timestamps change between runs. The expected visible result is Indeterminate, with missing `location` and a decisive branch through `r031` and `r032`. This case demonstrates export generation and replay.

## Listing 1 and Figure 2

The `listing1/` directory contains the executable policy, both requests,
their observed PDP responses, and the verified explanation paths.

```sh
node verify-listing1.js
node verify-listing1.js /path/to/authzforce-ce-core-pdp-cli-21.0.1.jar
```

The second command is optional and reruns AuthzForce.

## Requester output and supplementary PDF

The requester export for the same nested request is in `requester.json`.
Reproduce it with:

```sh
node replay.js --requester > requester-replayed.json
```

The requester preview is a view inside an administrator application.
For untrusted requesters, disclose only the separately exported redacted
output.

`EXG_Supplement.tex` is self-contained and can be compiled as follows.
It uses standard LaTeX packages `geometry`, `xcolor`, `listings`, and
`hyperref`.

```sh
pdflatex -interaction=nonstopmode -halt-on-error EXG_Supplement.tex
pdflatex -interaction=nonstopmode -halt-on-error EXG_Supplement.tex
```
