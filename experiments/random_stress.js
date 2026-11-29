#!/usr/bin/env node
/*
 * Stress test over randomly generated XACML 3.0 policies that use all six combining
 * algorithms (deny-/permit-overrides, first-applicable, only-one-applicable at the
 * policy level, deny-unless-permit, permit-unless-deny), nested policy sets, targets
 * with conjunctions/disjunctions, conditions and MustBePresent attributes.
 * For every policy all 4^3 requests over attributes a,b,c with values
 * {v1, v2, other, absent} are evaluated and explained; every explanation is checked
 * for sufficiency and irredundancy. Decisions are written for the Python oracle.
 *
 * usage: node experiments/random_stress.js [numPolicies=1000] [seed=20261124]
 */
'use strict';
const fs = require('fs');
const path = require('path');
const EXG = require('../engine/exg-engine.js');
const ROOT = path.join(__dirname, '..');
const DIR = path.join(ROOT, 'results', 'stress');
fs.mkdirSync(path.join(DIR, 'policies'), { recursive: true });

const N = Number(process.argv[2] || 1000);
let seed = Number(process.argv[3] || 20261124) >>> 0;
const rnd = () => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed / 4294967296; };
const pick = (a) => a[Math.floor(rnd() * a.length)];

const STR = 'http://www.w3.org/2001/XMLSchema#string';
const CAT = 'urn:oasis:names:tc:xacml:3.0:attribute-category:resource';
const RULE_ALGS = ['deny-overrides', 'permit-overrides', 'first-applicable', 'deny-unless-permit', 'permit-unless-deny', 'ordered-deny-overrides'];
const POLICY_ALGS = RULE_ALGS.concat(['only-one-applicable']);
const algUrn = (lvl, a) => `urn:oasis:names:tc:xacml:${a === 'first-applicable' || a === 'only-one-applicable' ? '1.0' : '3.0'}:${lvl}-combining-algorithm:${a}`;
const des = (attr) => `<AttributeDesignator Category="${CAT}" AttributeId="${attr}" DataType="${STR}" MustBePresent="${rnd() < 0.3}"/>`;
const match = () => { const at = pick(['a', 'b', 'c']); return `<Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><AttributeValue DataType="${STR}">${pick(['v1', 'v2'])}</AttributeValue>${des(at)}</Match>`; };
function target(p) {
  if (rnd() > p) return '<Target/>';
  const anyOfs = 1 + Math.floor(rnd() * 2);
  let t = '<Target>';
  for (let i = 0; i < anyOfs; i++) {
    t += '<AnyOf>';
    const allOfs = 1 + Math.floor(rnd() * 2);
    for (let j = 0; j < allOfs; j++) { t += '<AllOf>'; const ms = 1 + Math.floor(rnd() * 2); for (let k = 0; k < ms; k++) t += match(); t += '</AllOf>'; }
    t += '</AnyOf>';
  }
  return t + '</Target>';
}
function condition() {
  if (rnd() < 0.6) return '';
  const at = pick(['a', 'b', 'c']);
  return `<Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-one-and-only">${des(at)}</Apply><AttributeValue DataType="${STR}">${pick(['v1', 'v2'])}</AttributeValue></Apply></Condition>`;
}
let cnt = 0;
function gen(depth, isRoot) {
  const id = 'n' + (cnt++);
  if (depth === 0) return `<Rule RuleId="${id}" Effect="${rnd() < 0.5 ? 'Permit' : 'Deny'}">${target(0.6)}${condition()}</Rule>`;
  const set = depth >= 2;
  const k = 2 + Math.floor(rnd() * 3);
  if (set) {
    const kids = Array.from({ length: k }, () => gen(rnd() < 0.5 ? depth - 1 : 1, false)).join('');
    return `<PolicySet ${isRoot ? 'xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ' : ''}PolicySetId="${id}" Version="1.0" PolicyCombiningAlgId="${algUrn('policy', pick(POLICY_ALGS))}">${target(0.4)}${kids}</PolicySet>`;
  }
  const kids = Array.from({ length: k }, () => gen(0, false)).join('');
  return `<Policy ${isRoot ? 'xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ' : ''}PolicyId="${id}" Version="1.0" RuleCombiningAlgId="${algUrn('rule', pick(RULE_ALGS))}">${target(0.4)}${kids}</Policy>`;
}
const VALS = ['v1', 'v2', '__other__', '__absent__'];
const CODE = { P: 'P', D: 'D', NA: 'N', IndD: 'd', IndP: 'p', IndDP: 'x' };
const S = { policies: N, requests: 0, outcomes: { P: 0, D: 0, NA: 0, IndD: 0, IndP: 0, IndDP: 0 }, explained: 0, sets: 0, sufficient: 0, irredundant: 0, requestsAllValid: 0, algorithmsUsed: {} };
const failures = [];
for (let i = 0; i < N; i++) {
  cnt = 0;
  const xml = '<?xml version="1.0" encoding="UTF-8"?>\n' + gen(1 + Math.floor(rnd() * 3), true);
  const file = path.join(DIR, 'policies', `p${String(i).padStart(4, '0')}.xml`);
  fs.writeFileSync(file, xml);
  const model = EXG.parsePolicy(xml);
  const exg = EXG.buildEXG(model);
  (function walk(n) { if (n.alg) S.algorithmsUsed[n.alg] = (S.algorithmsUsed[n.alg] || 0) + 1; (n.children || []).forEach(walk); })(model.root);
  let dec = '';
  for (const a of VALS) for (const b of VALS) for (const c of VALS) {
    const req = {};
    if (a !== '__absent__') req.a = a; if (b !== '__absent__') req.b = b; if (c !== '__absent__') req.c = c;
    const ev = EXG.evaluate(model, req);
    S.requests++; S.outcomes[ev.decision]++; dec += CODE[ev.decision];
    if (ev.decision === 'NA') continue;
    const ex = EXG.explain(exg, ev, { altCap: 64 });
    S.explained++;
    let ok = true;
    for (const E of ex.keepSets) {
      const r = EXG.checkExplanation(model, req, ev.decision, E);
      S.sets++; if (r.sufficient) S.sufficient++; if (r.minimal) S.irredundant++;
      if (!(r.sufficient && r.minimal)) { ok = false; if (failures.length < 20) failures.push({ policy: path.basename(file), request: req, decision: ev.decision, set: E, check: r }); }
    }
    if (ok) S.requestsAllValid++;
  }
  fs.writeFileSync(file.replace(/\.xml$/, '.decisions'), dec);
}
S.failures = failures;
fs.writeFileSync(path.join(DIR, 'stress_summary.json'), JSON.stringify(S, null, 2));
console.log(JSON.stringify(S, null, 1));
