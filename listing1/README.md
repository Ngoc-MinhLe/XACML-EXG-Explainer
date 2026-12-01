# Executable counterpart of Listing 1

This XACML 3.0 policy reproduces the two single-valued Example 4 requests.
Its resource equality uses `string-one-and-only` to convert the designator's
bag to the scalar expected by `string-equal`. The checked equivalence concerns
the two included requests and their explanation paths.

With AuthzForce Core PDP CLI 21.0.1, run these commands from this directory:

```sh
java -jar /path/to/authzforce-ce-core-pdp-cli-21.0.1.jar pdp.xml request-deny.xml
java -jar /path/to/authzforce-ce-core-pdp-cli-21.0.1.jar pdp.xml request-permit.xml
```

The captured responses and the verified EXG paths are provided. These two
additional PDP checks are separate from the 23-case comparison in Section 4.
