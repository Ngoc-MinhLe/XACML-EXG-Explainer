'use strict';
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const EXG = require('./exg-engine');
const read = name => fs.readFileSync(path.join(__dirname, name));
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const pinnedJar = '44b3212f15e0bae5e3410bfe5b6fd4b9a613ce7a687413c185d98cf866691107';
const policyBytes = read('policy.xml');
const requestBytes = read('request.xml');
const requesterOnly = process.argv[2] === "--requester";
const jar = requesterOnly ? undefined : process.argv[2];
let responseBytes;
let observedAtUtc;
if (jar) {
  assert.equal(sha256(fs.readFileSync(jar)), pinnedJar, 'Unexpected AuthzForce CLI JAR');
  responseBytes = execFileSync('java', ['-jar', path.resolve(jar),
    path.join(__dirname, 'pdp.xml'), path.join(__dirname, 'request.xml')]);
  observedAtUtc = new Date().toISOString();
} else {
  responseBytes = read('pdp-response.xml');
  const record = JSON.parse(read('pdp-record.json'));
  assert.deepEqual(record.inputs, { policySha256: sha256(policyBytes), requestSha256: sha256(requestBytes) });
  assert.equal(record.responseSha256, sha256(responseBytes));
  observedAtUtc = record.observedAtUtc;
}

const requestXml = EXG.parseXML(requestBytes);
assert.equal(requestXml.tag, 'Request');
const request = Object.create(null);
for (const category of requestXml.children) {
  assert.equal(category.tag, 'Attributes');
  for (const attribute of category.children) {
    assert.equal(attribute.tag, 'Attribute');
    const id = attribute.attrs.AttributeId;
    assert(id && !(id in request));
    const values = attribute.children.map(node => {
      assert.equal(node.tag, 'AttributeValue');
      return node.text;
    });
    assert(values.length);
    request[id] = values.length === 1 ? values[0] : values;
  }
}

const response = EXG.parseXML(responseBytes);
assert.equal(response.tag, 'Response');
const results = response.children.filter(node => node.tag === 'Result');
assert.equal(results.length, 1);
const pdpDecision = results[0].children.find(node => node.tag === 'Decision').text.trim();
const model = EXG.parsePolicy(policyBytes.toString('utf8'));
const evaluation = EXG.evaluate(model, request);
const explanation = EXG.explain(EXG.buildEXG(model), evaluation);
assert.equal(pdpDecision, 'Indeterminate');
assert.equal(evaluation.decision, 'IndDP');
assert.equal(evaluation.lab['PS-01/P-03/r031'].condition.missing, 'location');
assert.deepEqual(explanation.alternatives, [['PS-01/P-03/r031', 'PS-01/P-03/r032']]);
if (requesterOnly) {
  console.log(JSON.stringify(EXG.requesterExport(explanation), null, 2));
  process.exit(0);
}
const audit = EXG.administratorExport({
  model, policyName: 'policy.xml', policyText: policyBytes.toString('utf8'),
  request, explanation, certificates: EXG.retainedCertificates(model, evaluation),
  checks: explanation.keepSets.map(set => ({ set, ...EXG.checkExplanation(model, request, evaluation.decision, set) })),
  pdpDecision,
});
const identity = { policySha256: sha256(policyBytes), requestSha256: sha256(requestBytes) };
const provenance = { implementation: 'AuthzForce Core PDP CLI 21.0.1', observedAtUtc,
  inputs: identity, responseSha256: sha256(responseBytes) };
console.log(JSON.stringify({ ...audit, identity, externalPdp: provenance }, null, 2));
if (jar && process.argv[3]) {
  const output = process.argv[3];
  fs.mkdirSync(output, { recursive: true });
  fs.writeFileSync(path.join(output, 'pdp-response.xml'), responseBytes);
  fs.writeFileSync(path.join(output, 'pdp-record.json'), JSON.stringify(provenance, null, 2) + '\n');
}
