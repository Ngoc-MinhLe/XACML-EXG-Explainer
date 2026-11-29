'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const EXG = require('../engine/exg-engine');
const root = path.join(__dirname, '..');
const cases = require('./reference/cases.json');
const canonical = (sets) => sets.map(set => JSON.stringify([...set].sort())).sort();

const results = cases.map(test => {
  const model = EXG.parsePolicy(fs.readFileSync(path.join(root, test.policy), 'utf8'));
  const exg = EXG.buildEXG(model);
  const evaluation = EXG.evaluate(model, test.request);
  const explanation = EXG.explain(exg, evaluation);
  const text = EXG.render(explanation, 'admin');
  assert.equal(evaluation.decision, test.decision, test.id);
  assert.deepEqual(canonical(explanation.alternatives), canonical(test.alternatives), test.id);
  const leaves = explanation.paths.map(([node]) => [node.id, node.value]);
  const ruleLeaves = explanation.paths.filter(([first, second]) => first.type === 'Rule' || second?.type === 'Rule')
    .map(([node]) => [node.id, node.value]);
  const orderedLeaves = (items) => items.map(item => JSON.stringify(item)).sort();
  assert.deepEqual(orderedLeaves(ruleLeaves), orderedLeaves(test.leaves), test.id);
  for (const uid of test.skipped || []) assert.ok(evaluation.lab[uid].skippedByFA, test.id);
  for (const id of test.overridden || []) {
    assert.ok(explanation.tree.overridden.some(node => node.id === id), test.id);
    assert.ok(explanation.paths.every(pathNodes => pathNodes.every(node => node.id !== id)), test.id);
  }
  for (const part of test.textIncludes || []) assert.ok(text.includes(part), test.id);
  if (test.certificates) {
    const certificates = EXG.retainedCertificates(model, evaluation);
    assert.equal(certificates.status, 'complete', test.id);
    assert.deepEqual(canonical(certificates.sets), canonical(test.certificates), test.id);
  }
  return { ...test, visibleDecision: EXG.visible(evaluation.decision), observedLeaves: leaves, paths: explanation.paths, administratorText: text, passed: true };
});
console.log(JSON.stringify({ engine: EXG.VERSION, cases: results }, null, 2));
