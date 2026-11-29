'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const EXG = require('../engine/exg-engine');

const elements = new Map();
const element = (id) => {
  if (!elements.has(id)) elements.set(id, {
    style: {}, textContent: '', value: '', innerHTML: '',
    classList: { add() {}, remove() {} },
    replaceChildren() { this.innerHTML = ''; },
  });
  return elements.get(id);
};
let download;
const runtime = vm.createContext({
  EXG, Blob, URL, setTimeout,
  document: { getElementById: element, createElement: () => ({ click() { download = this; } }) },
  mermaid: { initialize() {} },
});
const html = fs.readFileSync(path.join(__dirname, '../index.html'), 'utf8');
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
for (const script of scripts) vm.runInContext(script[1], runtime);
vm.runInContext(`
  last = {
    ev: { decision: 'IndDP' },
    ex: { decision: 'IndDP' },
    request: { confidentialField: 'secret' },
    pdpAgrees: true,
  };
`, runtime);
element('audience').value = 'requester';
for (const id of ['graphOutput', 'modalGraph']) element(id).innerHTML = 'secret';
vm.runInContext('setAudience(); exportResults()', runtime);
for (const id of ['adminToolbar', 'adminInputs', 'adminGraph']) assert.equal(element(id).style.display, 'none');
for (const id of ['graphOutput', 'modalGraph']) assert.equal(element(id).innerHTML, '');
assert.equal(element('requesterExport').hidden, false);
assert.equal(download.download, 'EXG_requester_message.json');

(async () => {
  const payload = await (await fetch(download.href)).json();
  assert.deepEqual(payload, { decision: 'Indeterminate', message: 'The request could not be evaluated.' });
  download = undefined;
  vm.runInContext('last.pdpAgrees = false; setAudience(); exportResults()', runtime);
  assert.equal(element('requesterExport').hidden, true);
  assert.equal(element('metricsArea').textContent, 'An explanation is unavailable.');
  assert.equal(download, undefined);
  console.log('Requester preview, export and PDP mismatch checks passed.');
})().catch(error => { console.error(error); process.exitCode = 1; });
