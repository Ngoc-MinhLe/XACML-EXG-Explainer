'use strict';
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const EXG = require('../engine/exg-engine');
const root = path.join(__dirname, '..');
const folder = path.join(root, 'docs');
const cases = require('./reference/cases.json');
const test = cases.find(row => row.id === 'administrator-diagnosis');
const model = EXG.parsePolicy(fs.readFileSync(path.join(root, test.policy), 'utf8'));
const evaluation = EXG.evaluate(model, test.request);
const explanation = EXG.explain(EXG.buildEXG(model), evaluation);

const suffix = [
  ['deny-overrides(P-03)', 'IndDP'], ['P-03', 'IndDP'],
  ['deny-overrides(PS-01)', 'IndDP'], ['PS-01', 'IndDP'], ['Decision', 'IndDP'],
];
const paths = [
  [['Condition(r031)', 'Ind'], ['r031', 'IndD'], ...suffix],
  [['r032', 'P'], ...suffix],
];
for (const expected of paths) {
  assert.ok(explanation.paths.some(items =>
    JSON.stringify(items.map(({ id, value }) => [id, value])) === JSON.stringify(expected)));
}
assert.equal(evaluation.lab['PS-01/P-03/r031'].condition.missing, 'location');
assert.equal(EXG.visible(evaluation.decision), 'Indeterminate');

const html = value => String(value).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
const palettes = {
  request: ['#EDF3FC', '#315986', '#142F50'],
  missing: ['#FFF0D4', '#A55012', '#71310C'],
  deny: ['#FDECEF', '#9B3551', '#701B35'],
  permit: ['#E1F6EE', '#28765C', '#17513E'],
  combine: ['#F0EAFB', '#695499', '#4A347A'],
  result: ['#15324C', '#15324C', '#FFFFFF'],
};
function card(id, kind, title, detail, width) {
  const [fill, border, ink] = palettes[kind];
  return `  ${id} [label=<<TABLE BORDER="1" COLOR="${border}" BGCOLOR="${fill}" CELLBORDER="0" CELLSPACING="0" CELLPADDING="5" WIDTH="${width}">
    <TR><TD><FONT COLOR="${ink}" POINT-SIZE="12"><B>${html(title)}</B></FONT></TD></TR>
    <TR><TD><FONT COLOR="${ink}" POINT-SIZE="11">${html(detail)}</FONT></TD></TR>
  </TABLE>>];`;
}

const label = code => EXG.VAL_TEXT[code];
const missing = evaluation.lab['PS-01/P-03/r031'].condition.missing;
const dot = [
  'digraph Explanation {',
  '  graph [bgcolor="white", pad=0.05, nodesep=0.18, ranksep=0.18, splines=polyline];',
  '  node [shape=plain, fontname="DejaVu Sans"];',
  '  edge [color="#475569", penwidth=1.25, arrowsize=0.72];',
  card('request', 'request', 'Request attributes', `role: ${test.request.role}  |  resource-type: ${test.request['resource-type']}`, 260),
  card('missing', 'missing', 'Inspect condition r031', `Required ${missing} is missing`, 168),
  card('deny', 'deny', 'Deny rule r031', label(paths[0][1][1]), 155),
  card('permit', 'permit', 'Permit rule r032', label(paths[1][0][1]), 130),
  card('policy', 'combine', 'Policy P-03 · deny-overrides', label(suffix[1][1]), 252),
  card('root', 'combine', 'PolicySet PS-01 · deny-overrides', label(suffix[3][1]), 252),
  card('decision', 'result', 'Visible authorization decision', EXG.visible(evaluation.decision), 252),
  '  {rank=same; deny; permit;}',
  '  request -> missing [style=invis];',
  '  missing -> deny [color="#A55012", penwidth=1.6];',
  '  deny -> policy [color="#9B3551"];',
  '  permit -> policy [color="#28765C"];',
  '  policy -> root;',
  '  root -> decision;',
  '}',
  '',
].join('\n');

const stem = path.join(folder, 'nested_diagnosis');
fs.writeFileSync(stem + '.dot', dot);
for (const format of ['pdf', 'svg', 'png']) {
  execFileSync('dot', [format === 'png' ? '-Gdpi=300' : '-Gdpi=72', '-T' + format, stem + '.dot', '-o', stem + '.' + format]);
}
const result = { engine: EXG.VERSION, caseId: test.id, policy: test.policy,
  request: test.request, internalDecision: evaluation.decision,
  visibleDecision: EXG.visible(evaluation.decision), missingAttribute: 'location', paths };
fs.writeFileSync(path.join(root, 'results', 'nested_diagnosis_figure.json'), JSON.stringify(result, null, 2) + '\n');
