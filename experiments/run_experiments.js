#!/usr/bin/env node
/*
 * Evaluation harness for EXG-Explainer v7.
 *
 * For every policy and every attribute-handling mode it enumerates the complete
 * request space over the equivalence classes of the attribute domains (each policy
 * constant, one value matching no constant and, in strict mode, the absent value),
 * evaluates each request, extracts the explanation with Algorithm 2 and checks it
 * with the independent sufficiency / minimality test. It also computes three
 * baselines, timing statistics and writes:
 *
 *   results/requests_<dataset>_<mode>.decisions   one character per request (for the oracle)
 *   results/summary.json, results/summary.csv     aggregated metrics
 *   results/samples_<dataset>_<mode>.json         20 sampled explanations per dataset/mode
 *
 * usage: node experiments/run_experiments.js [--quick]
 */
'use strict';
const fs = require('fs');
const path = require('path');
const os = require('os');
const EXG = require('../engine/exg-engine.js');

const ROOT = path.join(__dirname, '..');
const OUT = path.join(ROOT, 'results');
fs.mkdirSync(OUT, { recursive: true });
const QUICK = process.argv.includes('--quick');

const DATASETS = [
  { name: 'HACS', file: 'policies/original/hacs_policy.xml' },
  { name: 'FMS', file: 'policies/original/fms_policy.xml' },
  { name: 'SIS', file: 'policies/original/sis_policy.xml' },
];
const MODES = [
  { name: 'lenient', mustBePresent: false },
  { name: 'strict', mustBePresent: true },
];
const ALT_CHECK_CAP = 64;   // alternatives checked per request (all are counted)
const OTHER = '__other__', ABSENT = '__absent__';
const CODE = { P: 'P', D: 'D', NA: 'N', IndD: 'd', IndP: 'p', IndDP: 'x' };

// ------------------------------------------------------------ request space
function domains(model, mode) {
  const attrs = Object.keys(model.attributes).sort();
  return attrs.map(a => {
    const consts = model.attributes[a].slice().sort();
    let vals;
    if (a === model.options.contextAttribute) {
      vals = [];
      for (let mask = 0; mask < (1 << consts.length); mask++) vals.push(consts.filter((_, i) => mask & (1 << i)));
    } else if (consts.length && consts.every(c => /^-?\d+$/.test(c))) {
      const s = new Set();
      consts.forEach(c => { const n = Number(c); s.add(String(n - 1)); s.add(String(n)); s.add(String(n + 1)); });
      vals = Array.from(s).sort((x, y) => Number(x) - Number(y));
    } else vals = consts.concat([OTHER]);
    if (mode.mustBePresent) vals = vals.concat([ABSENT]);
    return { attr: a, vals };
  });
}
function* requests(doms) {
  const idx = new Array(doms.length).fill(0);
  const total = doms.reduce((p, d) => p * d.vals.length, 1);
  for (let k = 0; k < total; k++) {
    const req = {};
    for (let i = 0; i < doms.length; i++) {
      const v = doms[i].vals[idx[i]];
      if (v !== ABSENT) req[doms[i].attr] = v;
    }
    yield req;
    for (let i = doms.length - 1; i >= 0; i--) { idx[i]++; if (idx[i] < doms[i].vals.length) break; idx[i] = 0; }
  }
}

// ------------------------------------------------------------ statistics
const q = (arr, p) => { if (!arr.length) return 0; const s = Float64Array.from(arr).sort(); return s[Math.min(s.length - 1, Math.floor(p * (s.length - 1)))]; };
const mean = (arr) => arr.length ? arr.reduce((a, b) => a + b, 0) / arr.length : 0;
const mx = (arr) => { let m = -Infinity; for (const x of arr) if (x > m) m = x; return m; };
const mn = (arr) => { let m = Infinity; for (const x of arr) if (x < m) m = x; return m; };
const r2 = (x) => Math.round(x * 100) / 100;

// subtree node count of an explanation (distinct EXG nodes on its paths)
function explanationNodes(expl) {
  const s = new Set();
  for (const p of expl.paths) for (const n of p) s.add(n.type + ':' + n.id);
  return s.size;
}

function runOne(ds, mode) {
  const text = fs.readFileSync(path.join(ROOT, ds.file), 'utf8');
  const model = EXG.parsePolicy(text, { mustBePresent: mode.mustBePresent });
  // Algorithm 1 timing (median of 200 builds)
  const bt = [];
  let exg;
  for (let i = 0; i < 200; i++) { const t0 = process.hrtime.bigint(); exg = EXG.buildEXG(model); bt.push(Number(process.hrtime.bigint() - t0) / 1e3); }
  const doms = domains(model, mode);
  const total = doms.reduce((p, d) => p * d.vals.length, 1);
  fs.writeFileSync(path.join(OUT, `domain_${ds.name}_${mode.name}.json`), JSON.stringify({ policy: ds.file, mustBePresent: mode.mustBePresent, other: OTHER, absent: ABSENT, domains: doms }));
  const stride = QUICK ? Math.max(1, Math.floor(total / 2000)) : 1;

  const S = {
    dataset: ds.name, mode: mode.name, rootCombiningAlgorithm: model.root.alg, policyHash: EXG.policyHash(text),
    exgNodes: exg.V.length, exgStructEdges: exg.Estruct.length, exgEvalEdges: exg.Eeval.length,
    rules: model.rules.length, attributes: doms.map(d => `${d.attr}:${d.vals.length}`).join(' '),
    requests: 0, outcomes: { P: 0, D: 0, NA: 0, IndD: 0, IndP: 0, IndDP: 0 },
    explained: 0, altsChecked: 0, altsSufficient: 0, altsMinimal: 0, requestsAllValid: 0, requestsAltTruncated: 0,
    altCountHist: { '1': 0, '2-3': 0, '4-10': 0, '>10': 0 }, altCountMax: 0,
    algorithmsOnExplanation: {},
    b2_applicableRules_contradicting: 0, b3_firstMatching_sufficient: 0, b3_firstMatching_valid: 0, b3_defined: 0,
  };
  const pathsPer = [], pathLen = [], explNodes = [], tEval = [], tExpl = [], tTotal = [], naLeaves = [];
  const traceNodes = [], applicableRules = [];
  const samples = [];
  let decisions = '';
  let largestExplanation = null;
  let k = 0;
  for (const req of requests(doms)) {
    if (k++ % stride !== 0) continue;
    S.requests++;
    const t0 = process.hrtime.bigint();
    const ev = EXG.evaluate(model, req);
    const t1 = process.hrtime.bigint();
    const ex = EXG.explain(exg, ev, { altCap: ALT_CHECK_CAP });
    const t2 = process.hrtime.bigint();
    tEval.push(Number(t1 - t0) / 1e3); tExpl.push(Number(t2 - t1) / 1e3); tTotal.push(Number(t2 - t0) / 1e3);
    S.outcomes[ev.decision]++;
    decisions += CODE[ev.decision];
    pathsPer.push(ex.paths.length);
    ex.paths.forEach(p => pathLen.push(p.length));
    const nodeCount = explanationNodes(ex);
    explNodes.push(nodeCount);
    if (!largestExplanation || ex.paths.length > largestExplanation.paths ||
        (ex.paths.length === largestExplanation.paths && nodeCount > largestExplanation.nodes)) {
      largestExplanation = {
        request: req, decision: ev.decision, paths: ex.paths.length, nodes: nodeCount,
        evaluate_us: tEval[tEval.length - 1], explain_us: tExpl[tExpl.length - 1],
      };
    }
    // baseline B1: full evaluation trace = every EXG node that the evaluation visited
    let tn = 0;
    for (const v of exg.V) {
      if (v.type === 'Decision') { tn++; continue; }
      const L = ev.lab[v.ref.uid];
      if (!L || !L.evaluated) continue;
      if (v.type === 'Condition' && L.condition.val === 'NotEvaluated') continue;
      if (v.type === 'CombiningAlg' && L.target.val === 'NoMatch') continue;
      tn++;
    }
    traceNodes.push(tn);
    const appl = model.rules.filter(r => ev.lab[r.uid].value !== 'NA');
    applicableRules.push(appl.length);

    if (ev.decision === 'NA') {
      naLeaves.push(ex.paths.length);
    } else {
      S.explained++;
      const c = ex.altCount;
      S.altCountMax = Math.max(S.altCountMax, c);
      S.altCountHist[c === 1 ? '1' : c <= 3 ? '2-3' : c <= 10 ? '4-10' : '>10']++;
      if (c > ex.alternatives.length) S.requestsAltTruncated++;
      let allOk = true;
      for (const E of ex.keepSets) {
        const r = EXG.checkExplanation(model, req, ev.decision, E);
        S.altsChecked++;
        if (r.sufficient) S.altsSufficient++; else allOk = false;
        if (r.minimal) S.altsMinimal++; else allOk = false;
      }
      if (allOk) S.requestsAllValid++;
      const algs = new Set();
      (function walk(t) { if (!t.ruleUid) { algs.add(t.n.alg); Object.values(t.children || {}).forEach(walk); } })(ex.tree);
      algs.forEach(a => { S.algorithmsOnExplanation[a] = (S.algorithmsOnExplanation[a] || 0) + 1; });
      // B2: list of applicable rules (what a raw trace shows). Count requests in which it
      // contains a rule whose own effect contradicts the visible decision.
      const vis = EXG.visible(ev.decision);
      if (['Permit', 'Deny'].includes(vis) && appl.some(r => (r.effect === 'P' ? 'Permit' : 'Deny') !== vis)) S.b2_applicableRules_contradicting++;
      // B3: naive "dominant rule" = first applicable rule (document order) whose effect equals the decision
      if (['P', 'D'].includes(ev.decision)) {
        const cand = appl.find(r => r.effect === ev.decision && ev.lab[r.uid].value === r.effect);
        S.b3_defined++;
        if (cand) {
          const r = EXG.checkExplanation(model, req, ev.decision, [cand.uid]);
          if (r.sufficient) S.b3_firstMatching_sufficient++;
          const inSome = ex.alternatives.some(E => E.length === 1 && E[0] === cand.uid);
          if (inSome) S.b3_firstMatching_valid++;
        }
      }
    }
    if (samples.length < 20 && (S.requests % Math.max(1, Math.floor(total / stride / 20)) === 1)) {
      samples.push({ request: req, decision: EXG.VAL_TEXT[ev.decision], alternatives: ex.alternatives.slice(0, 5), altCount: ex.altCount, paths: ex.paths.map(p => p.map(n => n.id).join(' -> ')), admin: EXG.render(ex, 'admin'), requester: EXG.render(ex, 'requester') });
    }
  }
  fs.writeFileSync(path.join(OUT, `requests_${ds.name}_${mode.name}.decisions`), decisions);
  fs.writeFileSync(path.join(OUT, `samples_${ds.name}_${mode.name}.json`), JSON.stringify(samples, null, 1));
  Object.assign(S, {
    exhaustive: stride === 1, requestSpace: total, largestExplanation,
    pathsPerRequest: { mean: r2(mean(pathsPer)), median: q(pathsPer, 0.5), p95: q(pathsPer, 0.95), max: mx(pathsPer) },
    pathLength: { mean: r2(mean(pathLen)), min: mn(pathLen), max: mx(pathLen) },
    explanationNodes: { mean: r2(mean(explNodes)), max: mx(explNodes) },
    whyNotLeaves: naLeaves.length ? { mean: r2(mean(naLeaves)), max: mx(naLeaves) } : null,
    baselineTraceNodes: { mean: r2(mean(traceNodes)), max: mx(traceNodes) },
    applicableRules: { mean: r2(mean(applicableRules)), max: mx(applicableRules) },
    timeBuildEXG_us: { median: r2(q(bt, 0.5)) },
    timeEvaluate_us: { median: r2(q(tEval, 0.5)), p95: r2(q(tEval, 0.95)), max: r2(mx(tEval)) },
    timeExplain_us: { median: r2(q(tExpl, 0.5)), p95: r2(q(tExpl, 0.95)), max: r2(mx(tExpl)) },
    timePerRequest_us: { median: r2(q(tTotal, 0.5)), p95: r2(q(tTotal, 0.95)), max: r2(mx(tTotal)) },
  });
  return S;
}

const t0 = Date.now();
const all = [];
for (const ds of DATASETS) for (const mode of MODES) {
  const s = runOne(ds, mode);
  all.push(s);
  console.log(`${s.dataset}/${s.mode}: ${s.requests} requests, outcomes ${JSON.stringify(s.outcomes)}, valid ${s.requestsAllValid}/${s.explained}, alts ${s.altsSufficient}/${s.altsChecked} sufficient, ${s.altsMinimal} minimal`);
}
const env = { node: process.version, platform: `${os.type()} ${os.release()} ${os.arch()}`, cpu: os.cpus()[0].model, cores: os.cpus().length, memGB: Math.round(os.totalmem() / 2 ** 30), engine: EXG.VERSION, date: new Date().toISOString(), wallclock_s: (Date.now() - t0) / 1000, quick: QUICK };
fs.writeFileSync(path.join(OUT, 'summary.json'), JSON.stringify({ env, results: all }, null, 2));
const cols = ['dataset', 'mode', 'rules', 'exgNodes', 'requests', 'P', 'D', 'NA', 'IndD', 'IndP', 'IndDP', 'explained', 'requestsAllValid', 'altsChecked', 'altsSufficient', 'altsMinimal', 'alt1', 'alt2_3', 'alt4_10', 'alt10p', 'altMax', 'paths_mean', 'paths_max', 'pathlen_mean', 'pathlen_max', 'explnodes_mean', 'trace_mean', 'b2_contradicting', 'b3_defined', 'b3_valid', 'build_us', 'req_us_median', 'req_us_p95', 'req_us_max'];
const rows = all.map(s => [s.dataset, s.mode, s.rules, s.exgNodes, s.requests, s.outcomes.P, s.outcomes.D, s.outcomes.NA, s.outcomes.IndD, s.outcomes.IndP, s.outcomes.IndDP, s.explained, s.requestsAllValid, s.altsChecked, s.altsSufficient, s.altsMinimal, s.altCountHist['1'], s.altCountHist['2-3'], s.altCountHist['4-10'], s.altCountHist['>10'], s.altCountMax, s.pathsPerRequest.mean, s.pathsPerRequest.max, s.pathLength.mean, s.pathLength.max, s.explanationNodes.mean, s.baselineTraceNodes.mean, s.b2_applicableRules_contradicting, s.b3_defined, s.b3_firstMatching_valid, s.timeBuildEXG_us.median, s.timePerRequest_us.median, s.timePerRequest_us.p95, s.timePerRequest_us.max].join(','));
fs.writeFileSync(path.join(OUT, 'summary.csv'), cols.join(',') + '\n' + rows.join('\n') + '\n');
console.log('env', JSON.stringify(env));
