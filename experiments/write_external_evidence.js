'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const EXG = require('../engine/exg-engine');
const root = path.join(__dirname, '..');
const read = filename => JSON.parse(fs.readFileSync(path.join(root, filename), 'utf8'));
const pdp = read('results/authzforce_validation.json');
const reference = read('results/reference_validation.json');
const row = pdp.cases.find(test => test.id === 'administrator-diagnosis');
const expected = reference.cases.find(test => test.id === row.id);
assert.equal(row.policy, expected.policy);
assert.ok(row.match);

const policyText = fs.readFileSync(path.join(root, row.policy), 'utf8');
const model = EXG.parsePolicy(policyText);
const evaluation = EXG.evaluate(model, expected.request);
const explanation = EXG.explain(EXG.buildEXG(model), evaluation);
assert.equal(EXG.visible(evaluation.decision), row.decision);
const audit = EXG.administratorExport({
  model, policyText, policyName: path.basename(row.policy), request: expected.request,
  explanation, certificates: EXG.retainedCertificates(model, evaluation),
  checks: explanation.keepSets.map(set => ({ set, ...EXG.checkExplanation(model, expected.request, evaluation.decision, set) })),
  pdpDecision: row.decision,
});
audit.externalPdp = { implementation: pdp.pdp, observedAtUtc: pdp.observedAtUtc,
  requestXml: row.requestXml, responseXml: row.responseXml };
fs.writeFileSync(path.join(root, 'docs/example_export_nested_with_pdp.json'), JSON.stringify(audit, null, 2) + '\n');
