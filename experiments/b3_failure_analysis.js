#!/usr/bin/env node
// Classifies every failure of baseline B3 (first matching rule) on all datasets/modes.
'use strict';
const fs = require('fs'), path = require('path');
const EXG = require('../engine/exg-engine.js');
const ROOT = path.join(__dirname, '..');
const out = {};
for (const f of ['hacs', 'fms', 'sis']) for (const [mode, mbp] of [['lenient', false], ['strict', true]]) {
  const m = EXG.parsePolicy(fs.readFileSync(path.join(ROOT, `policies/original/${f}_policy.xml`), 'utf8'), { mustBePresent: mbp });
  const g = EXG.buildEXG(m);
  const dom = JSON.parse(fs.readFileSync(path.join(ROOT, `results/domain_${f.toUpperCase()}_${mode}.json`), 'utf8'));
  const D = dom.domains, idx = D.map(() => 0), total = D.reduce((p, d) => p * d.vals.length, 1);
  const reasons = {};
  for (let t = 0; t < total; t++) {
    const req = {};
    D.forEach((d, i) => { const v = d.vals[idx[i]]; if (v !== dom.absent) req[d.attr] = v; });
    for (let i = D.length - 1; i >= 0; i--) { idx[i]++; if (idx[i] < D[i].vals.length) break; idx[i] = 0; }
    const ev = EXG.evaluate(m, req);
    if (!['P', 'D'].includes(ev.decision)) continue;
    const cand = m.rules.find(r => r.effect === ev.decision && ev.lab[r.uid].value === r.effect);
    const ex = EXG.explain(g, ev, { altCap: 64 });
    if (cand && ex.alternatives.some(E => E.length === 1 && E[0] === cand.uid)) continue;
    let why = 'no applicable rule with the decided effect';
    if (cand) { const pv = ev.lab[cand.uid.split('/').slice(0, -1).join('/')].value; why = pv !== ev.decision ? `enclosing policy value ${pv} differs from decision` : 'enclosing policy agrees, rule not decisive'; }
    reasons[why] = (reasons[why] || 0) + 1;
  }
  out[`${f.toUpperCase()}_${mode}`] = reasons;
  console.log(f, mode, JSON.stringify(reasons));
}
fs.writeFileSync(path.join(ROOT, 'results', 'b3_failures.json'), JSON.stringify(out, null, 1));
