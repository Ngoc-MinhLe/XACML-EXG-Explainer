'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { performance } = require('node:perf_hooks');
const EXG = require('../engine/exg-engine');
const root = path.join(__dirname, '..');
const workLimit = 100000;

function measure(cases) {
  const times = [];
  const statuses = { complete: 0, 'why-not': 0, 'work-limit': 0 };
  let sets = 0;
  let maxSets = 0;
  for (const [model, evaluation] of cases) {
    const start = performance.now();
    const result = EXG.retainedCertificates(model, evaluation, { workLimit });
    const elapsedUs = (performance.now() - start) * 1000;
    statuses[result.status]++;
    sets += result.sets.length;
    maxSets = Math.max(maxSets, result.sets.length);
    if (result.status !== 'why-not') times.push(elapsedUs);
  }
  times.sort((a, b) => a - b);
  const quantile = p => times[Math.ceil(times.length * p) - 1];
  return { statuses, sets, maxSets, latencyUs: times.length ? {
    samples: times.length, median: quantile(0.5), p95: quantile(0.95), max: times.at(-1),
  } : null };
}

function* stressCases(dir) {
  const values = ['v1', 'v2', '__other__', undefined];
  for (const file of fs.readdirSync(dir).filter(name => name.endsWith('.xml')).sort()) {
    const model = EXG.parsePolicy(fs.readFileSync(path.join(dir, file), 'utf8'));
    for (const a of values) for (const b of values) for (const c of values) {
      yield [model, EXG.evaluate(model, { a, b, c })];
    }
  }
}

function flatPolicy(rules) {
  const children = Array.from({ length: rules }, (_, index) => `<Rule RuleId="r${index}" Effect="Deny"/>`).join('');
  return EXG.parsePolicy(`<Policy PolicyId="wide" RuleCombiningAlgId="deny-overrides"><Target/>${children}</Policy>`);
}

const stressDir = path.join(root, 'results/stress/policies');
const warmupRequests = 512;
let warmed = 0;
for (const [model, evaluation] of stressCases(stressDir)) {
  EXG.retainedCertificates(model, evaluation, { workLimit });
  if (++warmed === warmupRequests) break;
}
const stress = measure(stressCases(stressDir));
const corpusSamples = [];
const resultsDir = path.join(root, 'results');
for (const file of fs.readdirSync(resultsDir).filter(name => /^samples_.*\.json$/.test(name)).sort()) {
  const [, dataset, mode] = file.slice(0, -5).split('_');
  const filename = path.join(root, 'policies', 'original', dataset.toLowerCase() + '_policy.xml');
  const model = EXG.parsePolicy(fs.readFileSync(filename, 'utf8'), { mustBePresent: mode === 'strict' });
  const samples = JSON.parse(fs.readFileSync(path.join(resultsDir, file), 'utf8'));
  const cases = samples.map(({ request, decision }) => {
    const evaluation = EXG.evaluate(model, request);
    if (EXG.VAL_TEXT[evaluation.decision] !== decision) throw new Error(`Sample decision mismatch in ${file}`);
    return [model, evaluation];
  });
  corpusSamples.push({ dataset, mode, requests: cases.length, ...measure(cases) });
}

const repetitions = 15;
const synthetic = [16, 32, 64, 128, 256, 512, 1024].map(rules => {
  const model = flatPolicy(rules);
  const sample = [model, EXG.evaluate(model, {})];
  for (let w = 0; w < 5; w++) EXG.retainedCertificates(...sample, { workLimit });
  return { rules, repetitions, ...measure(Array(repetitions).fill(sample)) };
});
console.log(JSON.stringify({ engine: EXG.VERSION, node: process.version, cpu: os.cpus()[0]?.model,
  platform: `${os.type()} ${os.release()} ${os.arch()}`, workLimit, warmupRequests, stress, corpusSamples, synthetic }, null, 2));
