'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const EXG = require('../engine/exg-engine');
const root = path.join(__dirname, '..');
const load = (relative) => EXG.parsePolicy(fs.readFileSync(path.join(root, relative), 'utf8'));
const normalize = (sets) => sets.map(set => JSON.stringify(set.slice().sort())).sort();

function nodesOf(node) {
  return [node, ...node.children.flatMap(nodesOf)];
}

// Independent search over all retained subtrees, using the evaluator as decision oracle.
function exhaustive(model, request, decision) {
  const nodes = nodesOf(model.root);
  const index = new Map(nodes.map((node, i) => [node.uid, i]));
  const sufficient = [];
  for (let mask = 1; mask < 2 ** nodes.length; mask += 2) {
    const retained = (i) => Boolean(mask & (1 << i));
    if (nodes.some((n, i) => !retained(i) && n.children.some(child => retained(index.get(child.uid))))) continue;
    const forceNA = new Set(nodes.filter((_, i) => !retained(i)).map(n => n.uid));
    if (EXG.evaluate(model, request, { forceNA }).decision === decision) sufficient.push(mask);
  }
  return sufficient.filter(mask => !sufficient.some(other => other < mask && (other & mask) === other))
    .map(mask => nodes.filter((_, i) => mask & (1 << i)).map(n => n.uid));
}

const model = load('policies/examples/cross_branch_certificate.xml');
const evaluated = EXG.evaluate(model, {});
assert.equal(evaluated.decision, 'IndDP');
const expected = [['root', 'root/A', 'root/A/ad', 'root/A/ap'], ['root', 'root/A', 'root/A/ad', 'root/B', 'root/B/bp']];
assert.deepEqual(normalize(EXG.retainedCertificates(model, evaluated).sets), normalize(expected));
assert.deepEqual(normalize(exhaustive(model, {}, 'IndDP')), normalize(expected));
assert.deepEqual(EXG.retainedCertificates(model, evaluated, { workLimit: 1 }), { status: 'work-limit', sets: [] });

const listing = load('policies/original/example_policy.xml');
for (const [request, decision, rule] of [
  [{ role: 'staff', resource: 'confidential' }, 'D', 'DenyConfidential'],
  [{ role: 'admin', resource: 'public' }, 'P', 'PermitAdmin'],
  [{ role: 'staff', resource: 'public' }, 'NA', null],
]) {
  const lab = EXG.evaluate(listing, request);
  const explanation = EXG.explain(EXG.buildEXG(listing), lab);
  assert.equal(lab.decision, decision);
  if (rule) assert.deepEqual(explanation.alternatives, [['example-policy/' + rule]]);
  else {
    assert.equal(explanation.paths.length, 2);
    assert.equal(EXG.retainedCertificates(listing, lab).status, 'why-not');
  }
  assert.deepEqual(Object.keys(EXG.requesterExport(explanation)), ['decision', 'message']);
}

const firstApplicable = EXG.parsePolicy(
  fs.readFileSync(path.join(root, 'policies/examples/cross_branch_certificate.xml'), 'utf8')
    .replace(/rule-combining-algorithm:deny-overrides/g, 'rule-combining-algorithm:first-applicable')
);
const firstResult = EXG.evaluate(firstApplicable, {});
assert.equal(firstResult.lab['root/A'].value, 'IndD');
assert.equal(firstResult.lab['root/A/ap'].skippedByFA, true);
assert.equal(firstResult.decision, 'IndDP');

const dir = path.join(root, 'results/stress/policies');
let checked = 0;
let requests = 0;
let complete = 0;
let setsChecked = 0;
let workLimited = 0;
let whyNot = 0;
const outcomes = new Set();
for (const name of fs.readdirSync(dir).filter(name => name.endsWith('.xml')).sort()) {
  const sample = EXG.parsePolicy(fs.readFileSync(path.join(dir, name), 'utf8'));
  const sampleNodes = nodesOf(sample.root);
  const values = ['v1', 'v2', 'other', undefined];
  const exhaustiveRequests = new Set([JSON.stringify({}), JSON.stringify({ a: 'v1', b: 'v2', c: 'other' }), JSON.stringify({ a: 'v2', b: 'v1' })]);
  for (const a of values) for (const b of values) for (const c of values) {
    const request = { a, b, c };
    const lab = EXG.evaluate(sample, request);
    const result = EXG.retainedCertificates(sample, lab);
    requests++;
    if (result.status === 'why-not') {
      assert.equal(lab.decision, 'NA');
      whyNot++;
      continue;
    }
    if (result.status === 'work-limit') {
      assert.equal(result.sets.length, 0);
      workLimited++;
      continue;
    }
    assert.equal(result.status, 'complete', name);
    assert.ok(result.sets.length, name);
    complete++;
    for (const set of result.sets) {
      const forceNA = new Set(sampleNodes.filter(n => !set.includes(n.uid)).map(n => n.uid));
      assert.equal(EXG.evaluate(sample, request, { forceNA }).decision, lab.decision, name);
      setsChecked++;
    }
    if (sampleNodes.length <= 10 && exhaustiveRequests.has(JSON.stringify(request))) {
      assert.deepEqual(normalize(result.sets), normalize(exhaustive(sample, request, lab.decision)), name);
      outcomes.add(lab.decision);
      checked++;
    }
  }
}
assert.ok(checked > 100);
console.log(JSON.stringify({ crossBranchCertificates: expected.length, exhaustiveComparisons: checked, requests, complete, setsChecked, workLimited, whyNot, outcomes: [...outcomes].sort() }));
