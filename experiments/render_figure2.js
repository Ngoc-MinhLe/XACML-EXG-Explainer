'use strict';
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const EXG = require('../engine/exg-engine');

const root = path.join(__dirname, '..');
const policy = 'policies/original/example_policy.xml';
const model = EXG.parsePolicy(fs.readFileSync(path.join(root, policy), 'utf8'));
const graph = EXG.buildEXG(model);
const cases = [
  { id: 'deny', request: { role: 'staff', resource: 'confidential' },
    decision: 'D', rule: 'DenyConfidential', leaf: 'Condition(DenyConfidential)',
    value: 'True', test: 'resource = confidential', excluded: 'PermitAdmin', inactive: 'Target: NoMatch' },
  { id: 'permit', request: { role: 'admin', resource: 'public' },
    decision: 'P', rule: 'PermitAdmin', leaf: 'Target(PermitAdmin)',
    value: 'Match', test: 'role = admin', excluded: 'DenyConfidential', inactive: 'Condition: False' },
];

const results = cases.map(test => {
  const evaluation = EXG.evaluate(model, test.request);
  const explanation = EXG.explain(graph, evaluation);
  const expectedPath = [test.leaf, test.rule, 'deny-overrides(example-policy)', 'example-policy', 'Decision'];
  assert.equal(evaluation.decision, test.decision);
  assert.deepEqual(explanation.alternatives, [['example-policy/' + test.rule]]);
  assert.equal(explanation.paths.length, 1);
  assert.deepEqual(explanation.paths[0].map(node => node.id), expectedPath);
  assert.equal(explanation.paths[0][0].value, test.value);
  const excluded = evaluation.lab['example-policy/' + test.excluded];
  assert.equal(excluded.value, 'NA');
  assert.equal(test.id === 'deny' ? excluded.target.val : excluded.condition.val,
    test.id === 'deny' ? 'NoMatch' : 'False');
  return { ...test, policy, visibleDecision: EXG.visible(evaluation.decision), path: explanation.paths[0] };
});

const style = {
  deny: { dark: '#922C45', pale: '#FCE8ED', ink: '#641B30' },
  permit: { dark: '#186249', pale: '#E1F5EC', ink: '#124733' },
};
function panel(test) {
  const { id, request, visibleDecision } = test;
  const { dark, pale, ink } = style[id];
  const evidence = id === 'deny' ? 'Condition: True' : 'Target: Match';
  const tag = id === 'deny' ? '(a) Deny case' : '(b) Permit case';
  return `  subgraph cluster_${id} {
    label="${tag}"; labelloc=b; labeljust=c; fontsize=14; fontcolor="${ink}";
    style="rounded,filled"; color="${dark}"; fillcolor="#FAFBFC"; margin=13;
    ${id}_request [group="${id}", label="Request · role: ${request.role}\\nresource: ${request.resource}", shape=note, fillcolor="#E8F1FA", color="#446888"];
    ${id}_evidence [group="${id}", label="${evidence}\\n${test.test}", fillcolor="#FFF3DA", color="#9B631E"];
    ${id}_rule [group="${id}", label="${test.rule}\\n${visibleDecision}", fillcolor="${pale}", color="${dark}", fontcolor="${ink}"];
    ${id}_combine [group="${id}", label="example-policy\\ndeny-overrides", fillcolor="#EEE8F8", color="#654783"];
    ${id}_decision [group="${id}", label="${visibleDecision}", shape=oval, fillcolor="${dark}", color="${dark}", fontcolor="white", width=1.08, penwidth=1.5];
    ${id}_inactive [group="${id}", label="${test.excluded}\\n${test.inactive} → NotApplicable", shape=plaintext, width=2.46, fontcolor="#475467", fontsize=10];
    ${id}_request:s -> ${id}_evidence:n [style=dotted, color="#64748B"];
    ${id}_evidence:s -> ${id}_rule:n;
    ${id}_rule:s -> ${id}_combine:n;
    ${id}_combine:s -> ${id}_decision:n [color="${dark}"];
    ${id}_decision -> ${id}_inactive [style=invis];
  }`;
}
const dot = [
  'digraph Explanation {',
  '  graph [bgcolor="white", pad=0.03, nodesep=0.18, ranksep=0.20, fontname="DejaVu Sans", newrank=true, splines=line];',
  '  node [shape=box, width=2.14, height=0.50, style="rounded,filled", fontname="DejaVu Sans", fontsize=12, margin="0.085,0.065", fontcolor="#182536"];',
  '  edge [arrowsize=0.49, penwidth=1.05, color="#334155"];',
  ...results.map(panel),
  ...['request', 'evidence', 'rule', 'combine', 'decision', 'inactive'].map(node => `  {rank=same; deny_${node}; permit_${node};}`),
  '  deny_request -> permit_request [style=invis];',
  '}',
  '',
].join('\n');
const stem = path.join(root, 'docs', 'figure2_explanation');
fs.writeFileSync(stem + '.dot', dot);
for (const format of ['pdf', 'svg', 'png']) {
  execFileSync('dot', [format === 'png' ? '-Gdpi=300' : '-Gdpi=72', '-T' + format, stem + '.dot', '-o', stem + '.' + format]);
}
fs.writeFileSync(path.join(root, 'results', 'figure2_case.json'),
  JSON.stringify({ engine: EXG.VERSION, policy, cases: results }, null, 2) + '\n');
