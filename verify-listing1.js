'use strict';
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const EXG = require('./exg-engine');

const folder = path.join(__dirname, 'listing1');
const read = file => readFileSync(path.join(folder, file), 'utf8');
const jar = process.argv[2] ? path.resolve(process.argv[2]) : null;
if (jar) {
  const digest = createHash('sha256').update(readFileSync(jar)).digest('hex');
  assert.equal(digest, '44b3212f15e0bae5e3410bfe5b6fd4b9a613ce7a687413c185d98cf866691107', 'Unexpected AuthzForce CLI JAR');
}
const model = EXG.parsePolicy(read('policy.xml'));
const graph = EXG.buildEXG(model);
const expected = JSON.parse(read('verified-paths.json'));
for (const [index, tag] of ['deny', 'permit'].entries()) {
  const requestFile = 'request-' + tag + '.xml';
  const requestXml = EXG.parseXML(read(requestFile));
  const request = Object.fromEntries(requestXml.children.flatMap(category =>
    category.children.map(attr => [attr.attrs.AttributeId, attr.children[0].text])));
  assert.deepEqual(request, expected[index].request);
  const saved = read('pdp-' + tag + '.xml');
  const response = jar ? execFileSync('java', ['-jar', jar,
    path.join(folder, 'pdp.xml'), path.join(folder, requestFile)], { encoding: 'utf8' }) : saved;
  const result = EXG.parseXML(response).children.find(node => node.tag === 'Result');
  const actual = result.children.find(node => node.tag === 'Decision').text.trim();
  assert.equal(actual, expected[index].visibleDecision);
  const evaluation = EXG.evaluate(model, request);
  assert.equal(EXG.visible(evaluation.decision), actual);
  assert.deepEqual(EXG.explain(graph, evaluation).paths, expected[index].paths);
  console.log(tag + ': ' + actual + ' and expected explanation path verified');
}
