#!/usr/bin/env python3
"""
Independent reference evaluator for the EXG-Explainer evaluation.

Written separately from engine/exg-engine.js (different language, different code
structure) directly from the XACML 3.0 core specification:
  * Section 7.7  (Target evaluation: AnyOf = OR of AllOf, AllOf = AND of Match)
  * Section 7.11 (Rule evaluation, Table 4)
  * Section 7.12-7.13 (Policy / PolicySet evaluation, Tables 6-7, Indeterminate target)
  * Appendix C   (combining algorithms with the extended Indeterminate values)

It re-enumerates the request space recorded in results/domain_<ds>_<mode>.json,
computes the decision of every request and compares it with the decision string
written by the JavaScript harness (results/requests_<ds>_<mode>.decisions).

usage: python3 oracle/xacml_oracle.py results/
"""
import itertools
import json
import os
import sys
import xml.etree.ElementTree as ET

PERMIT, DENY, NA, IND_D, IND_P, IND_DP = "P", "D", "N", "d", "p", "x"


def strip(tag):
    return tag.split("}", 1)[-1]


class Missing(Exception):
    """Indeterminate caused by a missing attribute or a processing error."""


def bag(request, attr, must_be_present):
    if attr not in request:
        if must_be_present:
            raise Missing(attr)
        return []
    v = request[attr]
    return [str(x) for x in v] if isinstance(v, list) else [str(v)]


def fn(name):
    return (name or "").rsplit(":", 1)[-1].lower()


class Oracle:
    def __init__(self, xml_path, default_mbp, context_attr="context"):
        self.default_mbp = default_mbp
        self.context_attr = context_attr
        self.root = ET.parse(xml_path).getroot()

    # ---------------------------------------------------------------- expressions
    def mbp(self, el):
        v = el.get("MustBePresent")
        return self.default_mbp if v is None else v == "true"

    def expr(self, el, req):
        t = strip(el.tag)
        if t == "AttributeValue":
            return (el.text or "").strip()
        if t == "AttributeDesignator":
            return bag(req, el.get("AttributeId"), self.mbp(el))
        if t == "Apply":
            return self.apply(fn(el.get("FunctionId")), [c for c in el if strip(c.tag) != "Description"], req)
        raise Missing("unsupported " + t)

    @staticmethod
    def one(x):
        if isinstance(x, list):
            if len(x) != 1:
                raise Missing("bag size")
            return x[0]
        return x

    def apply(self, f, args, req):
        if f == "and":
            err = None
            for a in args:
                try:
                    if self.expr(a, req) is False:
                        return False
                except Missing as e:
                    err = e
            if err:
                raise err
            return True
        if f == "or":
            err = None
            for a in args:
                try:
                    if self.expr(a, req) is True:
                        return True
                except Missing as e:
                    err = e
            if err:
                raise err
            return False
        vals = [self.expr(a, req) for a in args]
        if f == "not":
            return not vals[0]
        if f in ("string-equal", "anyuri-equal"):
            return self.one(vals[0]) == self.one(vals[1])
        if f in ("string-is-in", "anyuri-is-in"):
            b = vals[1] if isinstance(vals[1], list) else [vals[1]]
            return self.one(vals[0]) in b
        if f.endswith("-one-and-only"):
            return self.one(vals[0])
        if f.startswith("integer-"):
            try:
                a, b = int(self.one(vals[0])), int(self.one(vals[1]))
            except ValueError:
                raise Missing("integer")
            return {"integer-equal": a == b, "integer-greater-than": a > b, "integer-less-than": a < b,
                    "integer-greater-than-or-equal": a >= b, "integer-less-than-or-equal": a <= b}[f]
        raise Missing("function " + f)

    # ---------------------------------------------------------------- targets
    def match(self, m, req):
        """Returns 'M', 'N' or 'I'."""
        if m.get("AttributeId") is not None and m.get("Value") is not None:   # simplified dialect
            attr, value, f, mbp = m.get("AttributeId"), m.get("Value"), "string-equal", self.mbp(m)
        else:
            av = next(c for c in m if strip(c.tag) == "AttributeValue")
            ad = next(c for c in m if strip(c.tag) == "AttributeDesignator")
            attr, value, f, mbp = ad.get("AttributeId"), (av.text or "").strip(), fn(m.get("MatchId")), self.mbp(ad)
        try:
            b = bag(req, attr, mbp)
        except Missing:
            return "I"
        if f in ("string-equal", "anyuri-equal"):
            return "M" if value in b else "N"
        if f == "integer-equal":
            return "M" if any(int(x) == int(value) for x in b) else "N"
        return "I"

    def target(self, el, req):
        t = next((c for c in el if strip(c.tag) == "Target"), None)
        if t is None:
            return "M"
        any_ofs = [c for c in t if strip(c.tag) == "AnyOf"]
        if not any_ofs:
            matches = [c for c in t if strip(c.tag) == "Match"]
            groups = [[matches]] if matches else []
        else:
            groups = [[[m for m in all_of if strip(m.tag) == "Match"] for all_of in a if strip(all_of.tag) == "AllOf"]
                      for a in any_ofs]
        result = "M"
        for any_of in groups:                      # Target = AND over AnyOf
            any_val = "N"
            for all_of in any_of:                  # AnyOf = OR over AllOf
                vals = [self.match(m, req) for m in all_of]
                all_val = "N" if "N" in vals else ("I" if "I" in vals else "M")
                if all_val == "M":
                    any_val = "M"
                    break
                if all_val == "I":
                    any_val = "I"
            if any_val == "N":
                return "N"
            if any_val == "I":
                result = "I"
        return result

    # ---------------------------------------------------------------- rules / policies
    def condition(self, el, req):
        c = next((x for x in el if strip(x.tag) == "Condition"), None)
        if c is None:
            return "T"
        inner = [x for x in c if strip(x.tag) != "Description"]
        try:
            if len(inner) == 1 and strip(inner[0].tag) == "AttributeValue":   # simplified dialect
                v = (inner[0].text or "").strip()
                return "T" if v in bag(req, self.context_attr, self.default_mbp) else "F"
            return "T" if self.expr(inner[0], req) is True else "F"
        except Missing:
            return "I"

    def rule(self, el, req, forced):
        eff = DENY if el.get("Effect") == "Deny" else PERMIT
        ind = IND_D if eff == DENY else IND_P
        t = self.target(el, req)
        if t == "N":
            return NA
        if t == "I":
            return ind
        c = self.condition(el, req)
        if c == "F":
            return NA
        if c == "I":
            return ind
        return eff

    @staticmethod
    def alg_name(el):
        a = el.get("PolicyCombiningAlgId") or el.get("RuleCombiningAlgId") or "deny-overrides"
        a = a.rsplit(":", 1)[-1].lower()
        return a[len("ordered-"):] if a.startswith("ordered-") else a

    @staticmethod
    def overrides(win, decs):
        """Appendix C deny-overrides with win=D, permit-overrides with win=P."""
        lose = PERMIT if win == DENY else DENY
        ind_win = IND_D if win == DENY else IND_P
        ind_lose = IND_P if win == DENY else IND_D
        if win in decs:
            return win
        if IND_DP in decs:
            return IND_DP
        if ind_win in decs and (ind_lose in decs or lose in decs):
            return IND_DP
        if ind_win in decs:
            return ind_win
        if lose in decs:
            return lose
        if ind_lose in decs:
            return ind_lose
        return NA

    def node(self, el, req):
        tag = strip(el.tag)
        if tag == "Rule":
            return self.rule(el, req, None)
        t = self.target(el, req)
        if t == "N":
            return NA
        children = [c for c in el if strip(c.tag) in ("PolicySet", "Policy", "Rule")]
        alg = self.alg_name(el)
        if alg == "only-one-applicable":
            ts = [self.target(c, req) for c in children]
            if "I" in ts:
                combined = IND_DP
            else:
                applicable = [c for c, tv in zip(children, ts) if tv == "M"]
                combined = IND_DP if len(applicable) > 1 else (self.node(applicable[0], req) if applicable else NA)
        else:
            decs = [self.node(c, req) for c in children]
            if alg == "deny-overrides":
                combined = self.overrides(DENY, decs)
            elif alg == "permit-overrides":
                combined = self.overrides(PERMIT, decs)
            elif alg == "first-applicable":
                combined = next((d for d in decs if d != NA), NA)
            elif alg == "deny-unless-permit":
                combined = PERMIT if PERMIT in decs else DENY
            elif alg == "permit-unless-deny":
                combined = DENY if DENY in decs else PERMIT
            else:
                raise ValueError(alg)
        if t == "I":   # Table 7: Indeterminate target
            return {PERMIT: IND_P, DENY: IND_D, NA: NA}.get(combined, IND_DP)
        return combined

    def decide(self, req):
        return self.node(self.root, req)


def main(results_dir):
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    ok_all = True
    report = []
    for f in sorted(os.listdir(results_dir)):
        if not (f.startswith("domain_") and f.endswith(".json")):
            continue
        tag = f[len("domain_"):-len(".json")]
        spec = json.load(open(os.path.join(results_dir, f)))
        expected = open(os.path.join(results_dir, "requests_%s.decisions" % tag)).read()
        variants = [("simplified", Oracle(os.path.join(root, spec["policy"]), spec["mustBePresent"]))]
        conv = spec["policy"].replace("policies/original/", "policies/xacml3/").replace(".xml", "_%s.xml" % tag.split("_")[-1])
        if os.path.exists(os.path.join(root, conv)):
            variants.append(("xacml3", Oracle(os.path.join(root, conv), False)))
        for vname, oracle in variants:
            ok_all &= check(tag, vname, oracle, spec, expected, report)
    json.dump(report, open(os.path.join(results_dir, "oracle_agreement.json"), "w"), indent=1)
    return 0 if ok_all else 1


def check(tag, vname, oracle, spec, expected, report):
        doms = spec["domains"]
        n = agree = 0
        first_diff = None
        for combo in itertools.product(*[d["vals"] for d in doms]):
            req = {d["attr"]: v for d, v in zip(doms, combo) if v != spec["absent"]}
            got = oracle.decide(req)
            if n < len(expected) and got == expected[n]:
                agree += 1
            elif first_diff is None:
                first_diff = (n, req, got, expected[n] if n < len(expected) else None)
            n += 1
        same_len = n == len(expected)
        ok = same_len and agree == n
        report.append({"run": tag, "policyVariant": vname, "requests": n, "agree": agree, "lengthMatches": same_len, "firstDifference": first_diff})
        print("%-14s %-10s requests=%8d agree=%8d %s" % (tag, vname, n, agree, "OK" if ok else "MISMATCH %s" % (first_diff,)), flush=True)
        return ok


def stress(stress_dir):
    """Cross-checks the random policies of experiments/random_stress.js."""
    pol = os.path.join(stress_dir, "policies")
    vals = ["v1", "v2", "__other__", "__absent__"]
    n = agree = files = 0
    first = None
    for f in sorted(os.listdir(pol)):
        if not f.endswith(".xml"):
            continue
        files += 1
        oracle = Oracle(os.path.join(pol, f), False)
        expected = open(os.path.join(pol, f[:-4] + ".decisions")).read()
        k = 0
        for a in vals:
            for b in vals:
                for c in vals:
                    req = {x: v for x, v in (("a", a), ("b", b), ("c", c)) if v != "__absent__"}
                    got = oracle.decide(req)
                    if got == expected[k]:
                        agree += 1
                    elif first is None:
                        first = (f, req, got, expected[k])
                    k += 1
                    n += 1
    res = {"policies": files, "requests": n, "agree": agree, "firstDifference": first}
    json.dump(res, open(os.path.join(stress_dir, "oracle_agreement.json"), "w"), indent=1)
    print("stress: policies=%d requests=%d agree=%d %s" % (files, n, agree, "OK" if agree == n else first))
    return 0 if agree == n else 1


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--stress":
        sys.exit(stress(sys.argv[2]))
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "results"))
