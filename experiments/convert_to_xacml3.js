#!/usr/bin/env node
/*
 * Converts the simplified HACS/FMS/SIS policy files into standard XACML 3.0 policies
 * that can be loaded by any XACML 3.0 PDP (e.g. AuthzForce, WSO2 Balana).
 *   <Match AttributeId="a" Value="v"/>                  -> AnyOf/AllOf/Match string-equal
 *   several <Match> in one <Target>                      -> one AllOf (conjunction)
 *   <Condition><AttributeValue>v</AttributeValue>        -> string-is-in(v, context bag)
 * Two variants are written, with MustBePresent="false" (lenient) and "true" (strict).
 * usage: node experiments/convert_to_xacml3.js
 */
'use strict';
const fs = require('fs');
const path = require('path');
const EXG = require('../engine/exg-engine.js');
const ROOT = path.join(__dirname, '..');

const NS = 'urn:oasis:names:tc:xacml:3.0:core:schema:wd-17';
const STR = 'http://www.w3.org/2001/XMLSchema#string';
const CAT = {
  role: 'urn:oasis:names:tc:xacml:1.0:subject-category:access-subject',
  dept: 'urn:oasis:names:tc:xacml:1.0:subject-category:access-subject',
  origin: 'urn:oasis:names:tc:xacml:1.0:subject-category:access-subject',
  action: 'urn:oasis:names:tc:xacml:3.0:attribute-category:action',
  resource: 'urn:oasis:names:tc:xacml:3.0:attribute-category:resource',
  zone: 'urn:oasis:names:tc:xacml:3.0:attribute-category:resource',
  sensitivity: 'urn:oasis:names:tc:xacml:3.0:attribute-category:resource',
  mode: 'urn:oasis:names:tc:xacml:3.0:attribute-category:environment',
  context: 'urn:oasis:names:tc:xacml:3.0:attribute-category:environment',
};
const ALG = {
  rule: (a) => `urn:oasis:names:tc:xacml:${a === 'first-applicable' ? '1.0' : '3.0'}:rule-combining-algorithm:${a}`,
  policy: (a) => `urn:oasis:names:tc:xacml:${a === 'first-applicable' || a === 'only-one-applicable' ? '1.0' : '3.0'}:policy-combining-algorithm:${a}`,
};
const x = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
const cat = (a) => CAT[a] || 'urn:oasis:names:tc:xacml:3.0:attribute-category:resource';

function designator(attr, mbp) {
  return `<AttributeDesignator Category="${cat(attr)}" AttributeId="${x(attr)}" DataType="${STR}" MustBePresent="${mbp}"/>`;
}
function target(t, mbp, ind) {
  if (!t) return `${ind}<Target/>`;
  const anyOfs = t.map(anyOf => `${ind}  <AnyOf>\n` + anyOf.map(allOf => `${ind}    <AllOf>\n` + allOf.map(m =>
    `${ind}      <Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><AttributeValue DataType="${STR}">${x(m.value)}</AttributeValue>${designator(m.des.attr, mbp)}</Match>\n`).join('') + `${ind}    </AllOf>\n`).join('') + `${ind}  </AnyOf>\n`).join('');
  return `${ind}<Target>\n${anyOfs}${ind}</Target>`;
}
function condition(c, mbp, ind) {
  if (!c) return '';
  if (!c.simplified) throw new Error('only simplified conditions are converted');
  const v = c.args[0].v, attr = c.args[1].attr;
  return `\n${ind}<Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-is-in"><AttributeValue DataType="${STR}">${x(v)}</AttributeValue>${designator(attr, mbp)}</Apply></Condition>`;
}
function node(n, mbp, ind, top) {
  if (n.kind === 'Rule') {
    return `${ind}<Rule RuleId="${x(n.id)}" Effect="${n.effect === 'D' ? 'Deny' : 'Permit'}">\n${target(n.target, mbp, ind + '  ')}${condition(n.condition, mbp, ind + '  ')}\n${ind}</Rule>\n`;
  }
  const isSet = n.kind === 'PolicySet';
  const algAttr = isSet ? `PolicyCombiningAlgId="${ALG.policy(n.alg)}"` : `RuleCombiningAlgId="${ALG.rule(n.alg)}"`;
  const idAttr = isSet ? `PolicySetId="${x(n.id)}"` : `PolicyId="${x(n.id)}"`;
  return `${ind}<${n.kind} ${top ? `xmlns="${NS}" ` : ''}${idAttr} Version="1.0" ${algAttr}>\n${target(n.target, mbp, ind + '  ')}\n` +
    n.children.map(c => node(c, mbp, ind + '  ', false)).join('') + `${ind}</${n.kind}>\n`;
}
for (const f of ['hacs', 'fms', 'sis']) {
  const text = fs.readFileSync(path.join(ROOT, 'policies/original', f + '_policy.xml'), 'utf8');
  for (const [mode, mbp] of [['lenient', false], ['strict', true]]) {
    const model = EXG.parsePolicy(text, { mustBePresent: mbp });
    const out = '<?xml version="1.0" encoding="UTF-8"?>\n' + `<!-- Converted from policies/original/${f}_policy.xml (${mode}: MustBePresent=${mbp}) by experiments/convert_to_xacml3.js -->\n` + node(model.root, mbp, '', true);
    fs.writeFileSync(path.join(ROOT, 'policies/xacml3', `${f}_policy_${mode}.xml`), out);
  }
}
console.log('written to policies/xacml3/');
