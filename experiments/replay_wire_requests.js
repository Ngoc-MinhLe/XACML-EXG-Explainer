'use strict';
const fs = require('node:fs');
const path = require('node:path');
const EXG = require('../engine/exg-engine');
const root = path.join(__dirname, '..');
const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
const decisions = cases.map(({ policy, request }) => {
  const model = EXG.parsePolicy(fs.readFileSync(path.join(root, policy), 'utf8'));
  return EXG.visible(EXG.evaluate(model, request).decision);
});
console.log(JSON.stringify(decisions));
