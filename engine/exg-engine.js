/*
 * EXG engine v7.0 -- Evaluation Explanation Graph for XACML policies.
 *
 * One implementation is shared by the browser tool (index.html) and the
 * Node.js experiment harness (experiments/run_experiments.js).
 *
 *  - parsePolicy(xmlText, options)    : XACML (3.0 or the simplified dialect used by
 *                                        the HACS/FMS/SIS datasets) -> policy model
 *  - buildEXG(model)                  : Algorithm 1, request-independent graph
 *  - evaluate(model, request, opts)   : XACML 3.0 evaluation, returns the value
 *                                        labelling lambda_r of every EXG node
 *  - explain(exg, labelling)          : Algorithm 2, request-specific explanation
 *  - checkExplanation(...)            : sufficiency / minimality checks used in
 *                                        the evaluation (independent of Algorithm 2)
 *
 * Semantics follow the XACML 3.0 core specification (OASIS, 2013), sections 7.6-7.14
 * and Appendix C (extended Indeterminate values).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.EXG = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';
  const VERSION = '7.1.0';

  // ------------------------------------------------------------------ XML
  function parseXML(text) {
    let s = String(text).replace(/^﻿/, '');
    s = s.replace(/<\?[\s\S]*?\?>/g, '').replace(/<!--[\s\S]*?-->/g, '').replace(/<!DOCTYPE[\s\S]*?>/gi, '');
    const rootEl = { tag: '#root', attrs: {}, children: [], text: '' };
    const stack = [rootEl];
    const re = /<!\[CDATA\[([\s\S]*?)\]\]>|<(\/?)([A-Za-z_][\w.\-:]*)((?:\s+[\w.\-:]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>|([^<]+)/g;
    let m;
    while ((m = re.exec(s)) !== null) {
      const top = stack[stack.length - 1];
      if (m[1] !== undefined) { top.text += m[1]; continue; }
      if (m[6] !== undefined) { top.text += decode(m[6]); continue; }
      const closing = m[2] === '/', name = local(m[3]), selfClose = m[5] === '/';
      if (closing) {
        if (stack.length > 1) stack.pop();
        continue;
      }
      const attrs = {};
      const ar = /([\w.\-:]+)\s*=\s*("([^"]*)"|'([^']*)')/g;
      let a;
      while ((a = ar.exec(m[4] || '')) !== null) attrs[local(a[1])] = decode(a[3] !== undefined ? a[3] : a[4]);
      const el = { tag: name, attrs, children: [], text: '' };
      top.children.push(el);
      if (!selfClose) stack.push(el);
    }
    const docEl = rootEl.children[0];
    if (!docEl) throw new Error('Empty XML document');
    return docEl;
  }
  function local(n) { const i = n.indexOf(':'); return i >= 0 ? n.slice(i + 1) : n; }
  function decode(t) {
    return t.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
  }
  const kids = (el, tag) => el.children.filter(c => c.tag === tag);
  const kid = (el, tag) => el.children.find(c => c.tag === tag) || null;

  // ------------------------------------------------------------ model
  // Combining algorithm identifiers: short names or full URNs.
  function normAlg(id, level) {
    if (!id) return level === 'policy' ? 'deny-overrides' : 'deny-overrides';
    let n = String(id).split(':').pop().toLowerCase();
    n = n.replace(/^ordered-/, '');
    const known = ['deny-overrides', 'permit-overrides', 'first-applicable', 'only-one-applicable', 'deny-unless-permit', 'permit-unless-deny'];
    if (!known.includes(n)) throw new Error('Unsupported combining algorithm: ' + id);
    return n;
  }
  function fnName(id) { return String(id || '').split(':').pop().toLowerCase(); }

  /**
   * options.mustBePresent : default MustBePresent for designators that do not
   *                         state it (simplified dialect). false = lenient, true = strict.
   * options.contextAttribute : attribute id used for the designator-less
   *                         <Condition><AttributeValue>v</AttributeValue></Condition>
   *                         of the simplified dialect, read as string-is-in(v, context).
   */
  function parsePolicy(xmlText, options) {
    const opt = Object.assign({ mustBePresent: false, contextAttribute: 'context' }, options || {});
    const docEl = typeof xmlText === 'string' ? parseXML(xmlText) : xmlText;
    const attributes = new Map(); // attr -> Set of constants
    const noteAttr = (attr, value) => {
      if (!attributes.has(attr)) attributes.set(attr, new Set());
      if (value !== undefined && value !== null) attributes.get(attr).add(String(value));
    };
    let counter = 0;

    function parseDesignator(el) {
      const mbpRaw = el.attrs.MustBePresent;
      const mbp = mbpRaw === undefined ? opt.mustBePresent : mbpRaw === 'true';
      const attr = el.attrs.AttributeId;
      noteAttr(attr);
      return { op: 'designator', attr, category: el.attrs.Category || null, mustBePresent: mbp };
    }
    function parseExpr(el) {
      switch (el.tag) {
        case 'Apply': {
          const args = el.children.filter(c => c.tag !== 'Description').map(parseExpr);
          const vs = args.filter(a => a.op === 'value');
          const ds = [];
          (function g(xs) { for (const a of xs) { if (a.op === 'designator') ds.push(a); else if (a.op === 'apply') g(a.args); } })(args);
          for (const d of ds) for (const v of vs) noteAttr(d.attr, v.v);
          return { op: 'apply', fn: fnName(el.attrs.FunctionId), args };
        }
        case 'AttributeValue': return { op: 'value', v: el.text.trim() };
        case 'AttributeDesignator': return parseDesignator(el);
        case 'Function': return { op: 'function', fn: fnName(el.attrs.FunctionId) };
        default: throw new Error('Unsupported expression element <' + el.tag + '>');
      }
    }
    function parseMatch(el) {
      // simplified: <Match AttributeId="role" Value="admin"/>
      if (el.attrs.AttributeId !== undefined && el.attrs.Value !== undefined) {
        noteAttr(el.attrs.AttributeId, el.attrs.Value);
        return { fn: 'string-equal', value: el.attrs.Value, des: { op: 'designator', attr: el.attrs.AttributeId, category: null, mustBePresent: el.attrs.MustBePresent === undefined ? opt.mustBePresent : el.attrs.MustBePresent === 'true' } };
      }
      // XACML 3.0: <Match MatchId=..><AttributeValue/><AttributeDesignator/></Match>
      const av = kid(el, 'AttributeValue'), ad = kid(el, 'AttributeDesignator');
      if (!av || !ad) throw new Error('Unsupported <Match> (AttributeSelector is not supported)');
      const des = parseDesignator(ad);
      noteAttr(des.attr, av.text.trim());
      return { fn: fnName(el.attrs.MatchId) || 'string-equal', value: av.text.trim(), des };
    }
    function parseTarget(el) {
      if (!el) return null;
      const anyOfs = kids(el, 'AnyOf');
      let t;
      if (anyOfs.length) {
        t = anyOfs.map(ao => kids(ao, 'AllOf').map(all => kids(all, 'Match').map(parseMatch)));
      } else {
        const ms = kids(el, 'Match');
        t = ms.length ? [[ms.map(parseMatch)]] : [];     // simplified: one AllOf (conjunction)
      }
      return t.length ? t : null;                       // empty target = always Match
    }
    function parseCondition(el) {
      if (!el) return null;
      const inner = el.children.filter(c => c.tag !== 'Description');
      if (inner.length === 1 && inner[0].tag === 'AttributeValue') {
        // simplified dialect: designator-less condition -> string-is-in(v, context bag)
        const v = inner[0].text.trim();
        noteAttr(opt.contextAttribute, v);
        return { op: 'apply', fn: 'string-is-in', args: [{ op: 'value', v }, { op: 'designator', attr: opt.contextAttribute, category: null, mustBePresent: opt.mustBePresent }], simplified: true };
      }
      if (inner.length !== 1) throw new Error('Condition must contain exactly one expression');
      return parseExpr(inner[0]);
    }
    function walk(el, path) {
      const tag = el.tag;
      if (!['PolicySet', 'Policy', 'Rule'].includes(tag)) return null;
      const id = el.attrs.PolicySetId || el.attrs.PolicyId || el.attrs.RuleId || (tag + '_' + (++counter));
      const uid = (path ? path + '/' : '') + id;
      const node = { kind: tag, id, uid, target: parseTarget(kid(el, 'Target')), children: [] };
      if (tag === 'Rule') {
        node.effect = el.attrs.Effect === 'Deny' ? 'D' : 'P';
        node.condition = parseCondition(kid(el, 'Condition'));
      } else {
        node.alg = normAlg(el.attrs.PolicyCombiningAlgId || el.attrs.RuleCombiningAlgId, tag === 'PolicySet' ? 'policy' : 'rule');
        node.algId = el.attrs.PolicyCombiningAlgId || el.attrs.RuleCombiningAlgId || '(default)';
        node.version = el.attrs.Version || null;
        for (const c of el.children) {
          const ch = walk(c, uid);
          if (ch) node.children.push(ch);
        }
      }
      return node;
    }
    const root = walk(docEl, '');
    if (!root) throw new Error('Root element must be PolicySet, Policy or Rule');
    const rules = [];
    (function collect(n) { if (n.kind === 'Rule') rules.push(n); else n.children.forEach(collect); })(root);
    const attrs = {};
    for (const [k, v] of attributes) attrs[k] = Array.from(v);
    return { root, rules, attributes: attrs, options: opt };
  }

  // ------------------------------------------------- Algorithm 1: build EXG
  // Request-independent graph. Node types: PolicySet, Policy, Rule, Target,
  // Condition, CombiningAlg, Decision. E_struct = containment, E_eval = evaluation
  // dependencies: Target/Condition -> Rule -> CombiningAlg(parent) -> parent
  // container; Target(container) -> container; root container -> Decision.
  function buildEXG(model) {
    const V = [], Es = [], Ee = [];
    const add = (type, ref, label) => { const v = { idx: V.length, type, ref, label }; V.push(v); return v; };
    const byUid = {};
    function visit(n, parentNode) {
      const v = add(n.kind, n, n.id);
      byUid[n.uid] = { node: v };
      if (parentNode) Es.push([parentNode.idx, v.idx]);
      if (n.target) {
        const t = add('Target', n, 'Target(' + n.id + ')');
        Es.push([v.idx, t.idx]); Ee.push([t.idx, v.idx]);
        byUid[n.uid].target = t;
      }
      if (n.kind === 'Rule') {
        if (n.condition) {
          const c = add('Condition', n, 'Condition(' + n.id + ')');
          Es.push([v.idx, c.idx]); Ee.push([c.idx, v.idx]);
          byUid[n.uid].condition = c;
        }
      } else {
        const a = add('CombiningAlg', n, n.alg + '(' + n.id + ')');
        Es.push([v.idx, a.idx]); Ee.push([a.idx, v.idx]);
        byUid[n.uid].alg = a;
        for (const c of n.children) {
          const cv = visit(c, v);
          Ee.push([cv.idx, a.idx]);
        }
      }
      return v;
    }
    const rootV = visit(model.root, null);
    const d = add('Decision', null, 'Decision');
    Ee.push([rootV.idx, d.idx]);
    return { V, Estruct: Es, Eeval: Ee, byUid, decision: d, root: rootV, model };
  }

  // --------------------------------------------- XACML 3.0 evaluation
  const IND = new Set(['IndD', 'IndP', 'IndDP']);
  function indOf(effect) { return effect === 'D' ? 'IndD' : 'IndP'; }
  function mu(d) { // Indeterminate target of a Policy/PolicySet (XACML 3.0, Table 7)
    if (d === 'P') return 'IndP';
    if (d === 'D') return 'IndD';
    if (d === 'NA') return 'NA';
    return 'IndDP';
  }
  class Indet extends Error { constructor(missing) { super('Indeterminate'); this.missing = missing || null; } }

  function bagOf(request, des) {
    const raw = request[des.attr];
    if (raw === undefined || raw === null) {
      if (des.mustBePresent) throw new Indet(des.attr);
      return [];
    }
    return Array.isArray(raw) ? raw.map(String) : [String(raw)];
  }
  function evalExpr(e, request, used) {
    switch (e.op) {
      case 'value': return e.v;
      case 'designator': {
        const b = bagOf(request, e);
        used.push({ attr: e.attr, values: b });
        return b;
      }
      case 'apply': return applyFn(e, request, used);
      default: throw new Indet();
    }
  }
  const single = (x) => {
    if (Array.isArray(x)) { if (x.length !== 1) throw new Indet(); return x[0]; }
    return x;
  };
  const num = (x) => { const n = Number(single(x)); if (Number.isNaN(n)) throw new Indet(); return n; };
  function applyFn(e, request, used) {
    const f = e.fn;
    const args = () => e.args.map(a => evalExpr(a, request, used));
    switch (f) {
      case 'and': { // XACML: false wins over Indeterminate
        let err = null;
        for (const a of e.args) { try { if (evalExpr(a, request, used) === false) return false; } catch (x) { err = x; } }
        if (err) throw err; return true;
      }
      case 'or': {
        let err = null;
        for (const a of e.args) { try { if (evalExpr(a, request, used) === true) return true; } catch (x) { err = x; } }
        if (err) throw err; return false;
      }
      case 'not': return !args()[0];
      case 'string-equal': case 'anyuri-equal': { const [a, b] = args(); return single(a) === single(b); }
      case 'string-equal-ignore-case': { const [a, b] = args(); return String(single(a)).toLowerCase() === String(single(b)).toLowerCase(); }
      case 'string-is-in': case 'anyuri-is-in': { const [a, b] = args(); return (Array.isArray(b) ? b : [b]).includes(single(a)); }
      case 'string-one-and-only': case 'integer-one-and-only': case 'anyuri-one-and-only': return single(args()[0]);
      case 'string-bag-size': case 'integer-bag-size': return (args()[0] || []).length;
      case 'string-at-least-one-member-of': { const [a, b] = args(); return a.some(x => b.includes(x)); }
      case 'integer-equal': { const [a, b] = args(); return num(a) === num(b); }
      case 'integer-greater-than': { const [a, b] = args(); return num(a) > num(b); }
      case 'integer-greater-than-or-equal': { const [a, b] = args(); return num(a) >= num(b); }
      case 'integer-less-than': { const [a, b] = args(); return num(a) < num(b); }
      case 'integer-less-than-or-equal': { const [a, b] = args(); return num(a) <= num(b); }
      case 'any-of': { // any-of(function, value, bag)
        const fn = e.args[0], v = evalExpr(e.args[1], request, used), bag = evalExpr(e.args[2], request, used);
        if (!fn || fn.op !== 'function') throw new Indet();
        return bag.some(x => applyFn({ fn: fn.fn, args: [{ op: 'value', v: single(v) }, { op: 'value', v: x }] }, request, used));
      }
      default: throw new Indet();
    }
  }
  function evalMatch(m, request) {
    // returns {val:'Match'|'NoMatch'|'Ind', attr, values, missing}
    let bag;
    try { bag = bagOf(request, m.des); }
    catch (x) { return { val: 'Ind', attr: m.des.attr, expected: m.value, values: [], missing: x.missing }; }
    let ok;
    try {
      if (m.fn === 'string-equal' || m.fn === 'anyuri-equal') ok = bag.includes(m.value);
      else if (m.fn === 'string-equal-ignore-case') ok = bag.some(x => x.toLowerCase() === m.value.toLowerCase());
      else if (m.fn === 'integer-equal') ok = bag.some(x => Number(x) === Number(m.value));
      else if (m.fn === 'string-regexp-match') ok = bag.some(x => new RegExp(m.value).test(x));
      else return { val: 'Ind', attr: m.des.attr, expected: m.value, values: bag };
    } catch (x) { return { val: 'Ind', attr: m.des.attr, expected: m.value, values: bag }; }
    return { val: ok ? 'Match' : 'NoMatch', attr: m.des.attr, expected: m.value, values: bag };
  }
  function evalTarget(t, request) {
    // returns {val, evidence:[match results that determine the value]}
    if (!t) return { val: 'Match', evidence: [] };
    const evidence = [];
    let anyInd = false;
    for (const anyOf of t) {
      // AnyOf = OR of AllOf ; AllOf = AND of Match
      let aoVal = 'NoMatch', aoEv = [], indEv = [], failEv = [];
      for (const allOf of anyOf) {
        let alVal = 'Match', ev = [];
        for (const m of allOf) {
          const r = evalMatch(m, request);
          if (r.val === 'NoMatch') { alVal = 'NoMatch'; ev = [r]; break; }
          if (r.val === 'Ind') { alVal = 'Ind'; ev.push(r); } else if (alVal !== 'Ind') ev.push(r);
        }
        if (alVal === 'Match') { aoVal = 'Match'; aoEv = ev; break; }
        if (alVal === 'Ind') { indEv = indEv.concat(ev.filter(x => x.val === 'Ind')); }
        else failEv = failEv.concat(ev);
      }
      if (aoVal !== 'Match') aoVal = indEv.length ? 'Ind' : 'NoMatch';
      if (aoVal === 'NoMatch') return { val: 'NoMatch', evidence: failEv };
      if (aoVal === 'Ind') { anyInd = true; evidence.push(...indEv); }
      else evidence.push(...aoEv);
    }
    if (anyInd) return { val: 'Ind', evidence: evidence.filter(x => x.val === 'Ind') };
    return { val: 'Match', evidence };
  }
  function evalCondition(c, request) {
    if (!c) return { val: 'True', evidence: [] };
    const used = [];
    try {
      const r = evalExpr(c, request, used);
      return { val: r === true ? 'True' : 'False', evidence: used };
    } catch (x) {
      const ev = used.slice();
      if (x.missing) ev.push({ attr: x.missing, values: [], missing: x.missing });
      return { val: 'Ind', evidence: ev, missing: x.missing || null };
    }
  }

  function combine(alg, vals) {
    const has = (v) => vals.includes(v);
    switch (alg) {
      case 'deny-overrides': {
        if (has('D')) return 'D';
        const eD = has('IndD'), eP = has('IndP'), eDP = has('IndDP'), p = has('P');
        if (eDP) return 'IndDP';
        if (eD && (eP || p)) return 'IndDP';
        if (eD) return 'IndD';
        if (p) return 'P';
        if (eP) return 'IndP';
        return 'NA';
      }
      case 'permit-overrides': {
        if (has('P')) return 'P';
        const eD = has('IndD'), eP = has('IndP'), eDP = has('IndDP'), d = has('D');
        if (eDP) return 'IndDP';
        if (eP && (eD || d)) return 'IndDP';
        if (eP) return 'IndP';
        if (d) return 'D';
        if (eD) return 'IndD';
        return 'NA';
      }
      case 'first-applicable': {
        for (const v of vals) if (v !== 'NA') return v;
        return 'NA';
      }
      case 'deny-unless-permit': return has('P') ? 'P' : 'D';
      case 'permit-unless-deny': return has('D') ? 'D' : 'P';
      case 'only-one-applicable': // used for kept-child sets in decisive(); evaluation uses targets
        return vals.length === 0 ? 'NA' : vals.length === 1 ? vals[0] : 'IndDP';
      default: throw new Error('combine: ' + alg);
    }
  }

  /**
   * evaluate(model, request, {forceNA:Set(rule uid)}) -> labelling
   * labelling[uid] = {value, target:{val,evidence}, condition:{val,evidence}, evaluated}
   */
  function evaluate(model, request, opts) {
    const forceNA = (opts && opts.forceNA) || null;
    const lab = {};
    function ev(n) {
      const L = { value: 'NA', evaluated: true };
      lab[n.uid] = L;
      L.target = evalTarget(n.target, request);
      if (n.kind === 'Rule') {
        L.condition = L.target.val === 'NoMatch' ? { val: 'NotEvaluated', evidence: [] } : evalCondition(n.condition, request);
        let v;
        if (L.target.val === 'NoMatch') v = 'NA';
        else if (L.target.val === 'Ind') v = indOf(n.effect);
        else if (L.condition.val === 'False') v = 'NA';
        else if (L.condition.val === 'Ind') v = indOf(n.effect);
        else v = n.effect;
        if (forceNA && forceNA.has(n.uid)) { L.forced = true; v = 'NA'; }
        L.value = v;
        return v;
      }
      if (L.target.val === 'NoMatch' || (forceNA && forceNA.has(n.uid))) {
        markSkipped(n);
        if (L.target.val !== 'NoMatch') L.forced = true;
        L.value = 'NA';
        return 'NA';
      }
      let combined;
      if (n.alg === 'only-one-applicable') {
        const tv = n.children.map(c => (forceNA && forceNA.has(c.uid)) ? 'NoMatch' : evalTarget(c.target, request).val);
        if (tv.includes('Ind')) { n.children.forEach(ev); combined = 'IndDP'; L.ooa = 'target-indeterminate'; }
        else {
          const idx = tv.map((v, i) => v === 'Match' ? i : -1).filter(i => i >= 0);
          n.children.forEach(ev);
          if (idx.length > 1) { combined = 'IndDP'; L.ooa = 'multiple-applicable'; }
          else if (idx.length === 1) combined = lab[n.children[idx[0]].uid].value;
          else combined = 'NA';
        }
      } else {
        const vals = n.children.map(ev);
        combined = combine(n.alg, vals);
        if (n.alg === 'first-applicable') {
          let decided = false;
          n.children.forEach(c => { if (decided) lab[c.uid].skippedByFA = true; else if (lab[c.uid].value !== 'NA') decided = true; });
        }
      }
      L.combined = combined;
      L.value = L.target.val === 'Ind' ? mu(combined) : combined;
      return L.value;
    }
    function markSkipped(n) {
      for (const c of n.children || []) {
        lab[c.uid] = { value: 'NA', evaluated: false, target: { val: 'NotEvaluated', evidence: [] }, condition: { val: 'NotEvaluated', evidence: [] } };
        markSkipped(c);
      }
    }
    const decision = ev(model.root);
    return { decision, lab };
  }

  // ------------------------------------- decisive children (per algorithm)
  const DOM = ['P', 'D', 'IndD', 'IndP', 'IndDP'];
  // value of container n when only the children in keep (index -> value) are kept
  function containerValue(n, L, keepVals) {
    const c = combine(n.alg, keepVals);
    return L.target.val === 'Ind' ? mu(c) : c;
  }
  function subsets(arr, maxSize) {
    const out = [[]];
    for (let k = 1; k <= Math.min(maxSize, arr.length); k++) {
      (function rec(start, cur) {
        if (cur.length === k) { out.push(cur.slice()); return; }
        for (let i = start; i < arr.length; i++) { cur.push(arr[i]); rec(i + 1, cur); cur.pop(); }
      })(0, []);
    }
    return out;
  }
  /**
   * Decisive children of container n for a required value set Req (Definition 3.6).
   * Returns {alts:[{members:[child idx], req:{idx:Set}}], kind}
   *  - first-applicable: the first child that is not NotApplicable (actual cause);
   *  - only-one-applicable: the applicable child(ren);
   *  - other algorithms: all inclusion-minimal sets S of non-NA children such that the
   *    container value with only S kept lies in Req (sizes up to 3 are sufficient for
   *    the XACML 3.0 tables; the empty set covers the defaults of DUP/PUD).
   * For each member c, req[c] is the set of values of c that keep the container value
   * in Req when the other members keep their actual values.
   */
  function decisive(n, L, lab, Req) {
    const vals = n.children.map(c => lab[c.uid].value);
    if (L.combined === 'NA' && !Req.has('NA')) Req = new Set([L.value]);
    if (L.value === 'NA') return { alts: [{ members: vals.map((_, i) => i), req: {} }], kind: 'why-not' };
    const childReq = (S, i) => {
      const r = new Set();
      const proper = subsets(S, S.length - 1).filter(T => T.length < S.length && T.includes(i));
      for (const v of DOM) {
        const val = (T) => containerValue(n, L, T.map(j => j === i ? v : vals[j]));
        // c may take value v if S still yields a required value and S stays minimal
        if (Req.has(val(S)) && !proper.some(T => Req.has(val(T)))) r.add(v);
      }
      return r;
    };
    const mk = (S) => { const req = {}; S.forEach(i => { req[i] = childReq(S, i); }); return { members: S, req }; };
    if (n.alg === 'first-applicable') {
      const k = vals.findIndex(v => v !== 'NA');
      return { alts: [mk([k])], kind: 'cause' };
    }
    if (n.alg === 'only-one-applicable') {
      const m = n.children.map((c, i) => lab[c.uid].target.val !== 'NoMatch' ? i : -1).filter(i => i >= 0);
      if (L.ooa) // Indeterminate because of the targets: only the applicability of the children matters
        return { alts: [{ members: m, req: {}, applicabilityOnly: true }], kind: 'cause' };
      return { alts: [mk(m)], kind: 'cause' };
    }
    const nonNA = vals.map((v, i) => v !== 'NA' ? i : -1).filter(i => i >= 0);
    const ok = subsets(nonNA, 3).filter(S => Req.has(containerValue(n, L, S.map(i => vals[i]))));
    const minimal = ok.filter(S => !ok.some(T => T.length < S.length && T.every(x => S.includes(x))));
    if (!minimal.length) throw new Error('decisive: no sufficient subset at ' + n.id);
    if (minimal.length === 1 && minimal[0].length === 0) return { alts: [{ members: [], req: {} }], kind: 'default', whyNot: vals.map((_, i) => i) };
    return { alts: minimal.map(mk), kind: 'cause' };
  }

  // ------------------------------------------------ Algorithm 2: explain
  /**
   * Backward traversal over E_eval, restricted by the labelling lambda_r: from the
   * Decision node to the root container, from a container to its combining-algorithm
   * node, from the combining-algorithm node only to its decisive children, and from a
   * rule to the Target/Condition that determined its value. Traversal stops at
   * Target/Condition leaves (or at an unconditional rule).
   * Returns tree (AND/OR structure), paths, alternatives (minimal rule sets), altCount.
   */
  function explain(exg, evalResult, opts) {
    const cap = (opts && opts.altCap) || 2000;
    const lab = evalResult.lab;
    const pathSet = new Map();
    const addPath = (p) => { const k = p.map(x => x.type + ':' + x.id).join('|'); if (!pathSet.has(k)) pathSet.set(k, p); };

    function evidenceLeaf(kind, n) {
      const L = lab[n.uid];
      const r = kind === 'Target' ? L.target : L.condition;
      return {
        type: kind, of: n.id, uid: n.uid, value: r.val,
        facts: (r.evidence || []).map(e => e.expected !== undefined
          ? { attr: e.attr, expected: e.expected, actual: e.values, result: e.val, missing: e.missing || null }
          : { attr: e.attr, actual: e.values, missing: e.missing || null })
      };
    }
    function trace(n, suffix, Req, applicabilityOnly) {
      const L = lab[n.uid];
      const here = [{ type: n.kind, id: n.id, value: L.value }].concat(suffix);
      const leaves = [];
      if (applicabilityOnly) { // only the target of n explains its contribution
        if (n.target) {
          const leaf = evidenceLeaf('Target', n);
          leaves.push(leaf);
          addPath([{ type: 'Target', id: 'Target(' + n.id + ')', value: leaf.value }].concat(here));
        } else addPath(here);
        return { n, value: L.value, leaves, kind: 'applicability', alts: [{ members: [], sub: {} }], children: {} };
      }
      if (n.kind === 'Rule') {
        const comps = [];
        if (L.target.val === 'NoMatch' || L.target.val === 'Ind') comps.push('Target');
        else if (L.condition.val === 'False' || L.condition.val === 'Ind') comps.push('Condition');
        else { if (n.target) comps.push('Target'); if (n.condition) comps.push('Condition'); }
        if (!comps.length) {
          addPath(here);
          return { n, value: L.value, ruleUid: n.uid, leaves: [{ type: 'Unconditional', of: n.id, facts: [] }] };
        }
        for (const c of comps) {
          const leaf = evidenceLeaf(c, n);
          leaves.push(leaf);
          addPath([{ type: c, id: c + '(' + n.id + ')', value: leaf.value }].concat(here));
        }
        return { n, value: L.value, ruleUid: n.uid, leaves };
      }
      if (n.target) { // applicability of the container is part of the explanation
        const leaf = evidenceLeaf('Target', n);
        leaves.push(leaf);
        addPath([{ type: 'Target', id: 'Target(' + n.id + ')', value: leaf.value }].concat(here));
      }
      if (L.target.val === 'NoMatch') return { n, value: L.value, leaves, kind: 'why-not-target', alts: [{ members: [], sub: {} }], children: {} };
      const alg = [{ type: 'CombiningAlg', id: n.alg + '(' + n.id + ')', value: L.combined }].concat(here);
      const dec = decisive(n, L, lab, Req);
      const children = {};
      const alts = dec.alts.map(a => {
        const sub = {};
        for (const i of a.members) {
          const r = a.req[i] || new Set([lab[n.children[i].uid].value]);
          sub[i] = trace(n.children[i], alg, r, a.applicabilityOnly);
          if (!(i in children)) children[i] = sub[i];
        }
        return { members: a.members, sub };
      });
      if (dec.kind === 'default') for (const i of dec.whyNot) if (!(i in children)) children[i] = trace(n.children[i], alg, new Set([lab[n.children[i].uid].value]));
      if (!Object.keys(children).length) addPath(alg);
      const involved = new Set(Object.keys(children).map(Number));
      const overridden = dec.kind === 'cause' ? n.children.map((c, i) => ({ c, i })).filter(x => !involved.has(x.i) && lab[x.c.uid].value !== 'NA')
        .map(x => ({ id: x.c.id, kind: x.c.kind, value: lab[x.c.uid].value, skippedByFA: !!lab[x.c.uid].skippedByFA })) : [];
      return { n, value: L.value, leaves, alts, children, kind: dec.kind, overridden };
    }
    const tree = trace(exg.model.root, [{ type: 'Decision', id: 'Decision', value: evalResult.decision }], new Set([evalResult.decision]));

    function count(t) {
      if (t.ruleUid) return 1;
      let total = 0;
      for (const a of t.alts) { let p = 1; for (const i of a.members) p *= count(a.sub[i]); total += p; }
      return total;
    }
    function enumerate(t, limit) {
      if (t.ruleUid) return [[t.ruleUid]];
      const out = [];
      for (const a of t.alts) {
        let partial = [[t.n.uid]];
        for (const i of a.members) {
          const sub = enumerate(a.sub[i], limit);
          const next = [];
          for (const p of partial) { for (const s2 of sub) { next.push(p.concat(s2)); if (next.length >= limit) break; } if (next.length >= limit) break; }
          partial = next;
        }
        for (const p of partial) { out.push(p); if (out.length >= limit) return out; }
      }
      return out;
    }
    const cause = evalResult.decision !== 'NA';
    const seen = new Set();
    const ruleUids = new Set(exg.model.rules.map(r => r.uid));
    const keepSets = cause ? enumerate(tree, cap).map(x => Array.from(new Set(x)).sort()).filter(x => { const k = x.join('|'); if (seen.has(k)) return false; seen.add(k); return true; }) : [];
    const alternatives = keepSets.map(x => x.filter(u => ruleUids.has(u)));
    const altCount = cause ? count(tree) : 0;
    const ruleSet = new Set();
    (function collect(t) { if (t.ruleUid) ruleSet.add(t.ruleUid); else Object.values(t.children || {}).forEach(collect); })(tree);
    return { decision: evalResult.decision, tree, paths: Array.from(pathSet.values()), alternatives, keepSets, altCount, rulesInExplanation: Array.from(ruleSet) };
  }

  // ----------------------------------- validation (independent of Algorithm 2)
  // Sufficiency: keeping only the rules of E (all other rules forced to NA)
  // reproduces the decision. Minimality: removing any rule of E breaks it.
  // Sufficiency: keeping only the nodes of E and their ancestors (every other rule,
  // policy and policy set is treated as NotApplicable) reproduces the decision.
  // Irredundancy: removing any single rule of E no longer reproduces it.
  // E may contain rule and container uids; uids are paths, so ancestors are prefixes.
  function checkExplanation(model, request, decision, E) {
    const all = [];
    (function collect(n) { all.push(n.uid); (n.children || []).forEach(collect); })(model.root);
    const closure = (S) => {
      const k = new Set();
      for (const u of S) { const parts = u.split('/'); for (let i = 1; i <= parts.length; i++) k.add(parts.slice(0, i).join('/')); }
      return k;
    };
    const forced = (S) => { const k = closure(S); return new Set(all.filter(u => !k.has(u))); };
    const suff = evaluate(model, request, { forceNA: forced(E) }).decision === decision;
    const ruleSet = new Set(model.rules.map(r => r.uid));
    let minimal = true;
    for (const e of E) {
      if (!ruleSet.has(e)) continue;
      const S = E.filter(x => x !== e);
      if (evaluate(model, request, { forceNA: forced(S) }).decision === decision) { minimal = false; break; }
    }
    return { sufficient: suff, minimal };
  }

  // A retained-node certificate keeps the root and an ancestor-closed subset of
  // its descendants. Removing a subtree is equivalent to forcing it to NA.
  // Keep minimal masks per intermediate state: any superset producing the same
  // state can be replaced in every enclosing combining computation.
  function retainedCertificates(model, evaluated, { workLimit = 100000 } = {}) {
    if (evaluated.decision === 'NA') return { status: 'why-not', sets: [] };
    if (!Number.isSafeInteger(workLimit) || workLimit < 1) throw new RangeError('Invalid certificate work limit');
    const nodes = [];
    let work = 0;
    const limit = Symbol('certificate work limit');
    const tick = () => { if (++work > workLimit) throw limit; };
    function add(groups, state, mask) {
      const previous = groups.get(state) || [];
      for (const other of previous) {
        tick();
        if ((mask & other) === other) return;
      }
      const minimal = previous.filter(other => {
        tick();
        return (other & mask) !== mask;
      });
      minimal.push(mask);
      groups.set(state, minimal);
    }
    function advance(alg, state, value, target) {
      if (alg === 'only-one-applicable') {
        if (target === 'Ind' || state === 'error') return 'error';
        if (target !== 'Match' || state === 'multiple') return state;
        return state === 'none' ? value : 'multiple';
      }
      if (alg === 'deny-unless-permit') return state === 'P' || value === 'P' ? 'P' : 'NA';
      if (alg === 'permit-unless-deny') return state === 'D' || value === 'D' ? 'D' : 'NA';
      return combine(alg, [state, value]);
    }
    function visit(node) {
      const own = 1n << BigInt(nodes.length);
      nodes.push(node.uid);
      const label = evaluated.lab[node.uid];
      if (node.kind === 'Rule' || label.target.val === 'NoMatch') return new Map([[label.value, [own]]]);
      let groups = new Map([[node.alg === 'only-one-applicable' ? 'none' : 'NA', [own]]]);
      for (const child of node.children) {
        const included = visit(child);
        const next = new Map();
        for (const [state, prefixMasks] of groups) {
          for (const prefix of prefixMasks) {
            tick();
            add(next, state, prefix);
            for (const [value, childMasks] of included) {
              const combined = advance(node.alg, state, value, evaluated.lab[child.uid].target.val);
              for (const mask of childMasks) {
                tick();
                add(next, combined, prefix | mask);
              }
            }
          }
        }
        groups = next;
      }
      const results = new Map();
      for (const [state, masks] of groups) {
        let value = state;
        if (state === 'none') value = 'NA';
        else if (state === 'multiple' || state === 'error') value = 'IndDP';
        else if (state === 'NA' && node.alg === 'deny-unless-permit') value = 'D';
        else if (state === 'NA' && node.alg === 'permit-unless-deny') value = 'P';
        if (label.target.val === 'Ind') value = mu(value);
        for (const mask of masks) add(results, value, mask);
      }
      return results;
    }
    try {
      const masks = visit(model.root).get(evaluated.decision) || [];
      return {
        status: 'complete',
        sets: masks.map(mask => nodes.filter((_, index) => (mask & (1n << BigInt(index))) !== 0n)),
      };
    } catch (error) {
      if (error !== limit) throw error;
      return { status: 'work-limit', sets: [] };
    }
  }

  function requesterExport(explanation) {
    return { decision: visible(explanation.decision), message: render(explanation, 'requester') };
  }

  function administratorExport({ model, policyName, policyText, request, explanation, certificates, checks, timing, pdpDecision = null }) {
    const decision = visible(explanation.decision);
    return {
      tool: 'XACML-EXG Reasoner', engineVersion: VERSION, exportedAt: new Date().toISOString(),
      policy: {
        file: policyName, hash: policyHash(policyText), rootId: model.root.id,
        version: model.root.version ?? null, strictAttributes: model.options.mustBePresent,
      },
      request, decision: VAL_TEXT[explanation.decision], visibleDecision: decision,
      pdpDecision, pdpAgrees: pdpDecision === null ? null : pdpDecision === decision,
      explanation: {
        alternatives: explanation.alternatives, alternativeCount: explanation.altCount,
        paths: explanation.paths, administratorText: render(explanation, 'admin'),
      },
      certificates, validity: checks, timing_ms: timing,
    };
  }

  // ------------------------------------------------------------ helpers
  function policyHash(text) { // FNV-1a 64-bit (browser and node, no crypto dependency)
    let h1 = 0x811c9dc5, h2 = 0x01000193;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 16777619) >>> 0;
      h2 = Math.imul(h2 ^ (c + i), 2246822519) >>> 0;
    }
    return ('00000000' + h1.toString(16)).slice(-8) + ('00000000' + h2.toString(16)).slice(-8);
  }
  const VAL_TEXT = { P: 'Permit', D: 'Deny', NA: 'NotApplicable', IndD: 'Indeterminate{D}', IndP: 'Indeterminate{P}', IndDP: 'Indeterminate{DP}' };
  function visible(v) { return IND.has(v) ? 'Indeterminate' : VAL_TEXT[v]; }

  // Human-readable explanation for the administrator, and a redacted one for the requester
  function render(expl, audience) {
    const lines = [];
    const fact = (f) => f.missing ? `${f.attr} is missing (MustBePresent)` :
      (f.expected !== undefined ? `${f.attr}=${JSON.stringify(f.actual.length === 1 ? f.actual[0] : f.actual)} ${f.result === 'Match' ? 'matches' : 'does not match'} "${f.expected}"`
        : `${f.attr}=${JSON.stringify(f.actual)}`);
    function walk(t, depth) {
      const pad = '  '.repeat(depth);
      const n = t.n;
      if (t.ruleUid) {
        const why = t.leaves.map(l => l.type === 'Unconditional' ? 'no target/condition (always applicable)'
          : `${l.type}=${l.value}` + (l.facts.length ? ': ' + l.facts.map(fact).join('; ') : '')).join(' | ');
        lines.push(`${pad}Rule ${n.id} (Effect=${n.effect === 'D' ? 'Deny' : 'Permit'}) -> ${VAL_TEXT[t.value]}  [${why}]`);
        return;
      }
      const tl = t.leaves.map(l => `Target=${l.value}` + (l.facts.length ? ': ' + l.facts.map(fact).join('; ') : '')).join(' ');
      lines.push(`${pad}${n.kind} ${n.id} [${n.alg}] -> ${VAL_TEXT[t.value]}${tl ? '  (' + tl + ')' : ''}`);
      if (t.kind === 'applicability') {
        const target = t.leaves[0]?.value;
        lines.push(`${pad}  (${target === 'Ind' ? 'target evaluation is Indeterminate' : 'target matches in the only-one-applicable check'})`);
        return;
      }
      if (t.kind === 'why-not-target') { lines.push(`${pad}  (not applicable: target does not match; children not evaluated)`); return; }
      if (t.alts && t.alts.length > 1 && t.kind === 'cause') lines.push(`${pad}  ${t.alts.length} alternative causes (each is sufficient on its own): ` + t.alts.map(a => '{' + a.members.map(i => n.children[i].id).join(' + ') + '}').join(' or '));
      if (t.kind === 'default') lines.push(`${pad}  default result of ${n.alg}: no child returned ${n.alg === 'deny-unless-permit' ? 'Permit' : 'Deny'}`);
      Object.keys(t.children).forEach(i => walk(t.children[i], depth + 1));
      if (t.overridden && t.overridden.length) lines.push(`${pad}  also applicable but not decisive under ${n.alg}: ` + t.overridden.map(o => `${o.kind} ${o.id} (${VAL_TEXT[o.value]}${o.skippedByFA ? ', after the first applicable child' : ''})`).join(', '));
    }
    if (audience === 'requester') {
      const d = expl.decision;
      if (d === 'P') return 'Access permitted.';
      if (d === 'D') return 'Access denied by organisational policy. Contact the policy administrator if you need assistance.';
      if (d === 'NA') return 'No policy applies to this request.';
      return 'The request could not be evaluated.';
    }
    walk(expl.tree, 0);
    return lines.join('\n');
  }

  return { VERSION, parseXML, parsePolicy, buildEXG, evaluate, explain, checkExplanation, combine, mu, decisive, policyHash, visible, render, retainedCertificates, requesterExport, administratorExport, VAL_TEXT };
});
