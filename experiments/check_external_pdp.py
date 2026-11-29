"""Replay fixed XACML 3.0 cases using the unmodified AuthzForce Core CLI."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
XACML = 'urn:oasis:names:tc:xacml:3.0:core:schema:wd-17'
PDP = 'http://authzforce.github.io/core/xmlns/pdp/8'
XSI = 'http://www.w3.org/2001/XMLSchema-instance'
SHA = '44b3212f15e0bae5e3410bfe5b6fd4b9a613ce7a687413c185d98cf866691107'
ET.register_namespace('', XACML)


def q(name):
    return f'{{{XACML}}}{name}'


def request_xml(policy, values):
    types = {}
    for designator in policy.iter(q('AttributeDesignator')):
        key = designator.get('AttributeId')
        signature = (designator.get('Category'), designator.get('DataType'))
        if key in types and types[key] != signature:
            raise ValueError(f'Ambiguous attribute: {key}')
        types[key] = signature
    request = ET.Element(q('Request'), ReturnPolicyIdList='false', CombinedDecision='false')
    categories = {}
    for key, value in sorted(values.items()):
        bag = value if isinstance(value, list) else [value]
        if not bag:
            continue
        category, data_type = types[key]
        if category not in categories:
            categories[category] = ET.SubElement(request, q('Attributes'), Category=category)
        attr = ET.SubElement(categories[category], q('Attribute'), AttributeId=key, IncludeInResult='false')
        for member in bag:
            ET.SubElement(attr, q('AttributeValue'), DataType=data_type).text = str(member)
    if not categories:
        ET.SubElement(request, q('Attributes'), Category=XACML.replace('core:schema:wd-17', 'attribute-category:resource'))
    return ET.tostring(request, encoding='unicode')


def run(jar, case):
    policy_path = ROOT / case['policy']
    policy = ET.parse(policy_path).getroot()
    content = request_xml(policy, case['request'])
    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        request_file = temp / 'request.xml'
        request_file.write_text(content, encoding='utf-8')
        config = ET.Element('pdp', xmlns=PDP, version='8.1')
        provider = ET.SubElement(config, 'policyProvider', {f'{{{XSI}}}type': 'StaticPolicyProvider', 'id': 'local'})
        ET.SubElement(provider, 'policyLocation').text = policy_path.as_uri()
        config_file = temp / 'pdp.xml'
        ET.ElementTree(config).write(config_file, encoding='utf-8', xml_declaration=True)
        proc = subprocess.run(['java', '-jar', str(jar), str(config_file), str(request_file)],
                              capture_output=True, text=True, timeout=60)
        if proc.returncode:
            raise RuntimeError(f"{case['id']}: {proc.stderr}")
        result = ET.fromstring(proc.stdout)
        decisions = [node.text for node in result.iter(q('Decision'))]
        if len(decisions) != 1:
            raise ValueError(f"{case['id']}: expected one decision")
        return {'id': case['id'], 'policy': case['policy'], 'requestXml': content,
                'corpusDecision': case['visibleDecision'], 'wireDecision': case['wireDecision'],
                'omittedEmptyBags': case['omittedEmptyBags'], 'decision': decisions[0],
                'corpusMatch': decisions[0] == case['visibleDecision'],
                'match': decisions[0] == case['wireDecision'], 'responseXml': proc.stdout.strip()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('jar', type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    if hashlib.sha256(args.jar.read_bytes()).hexdigest() != SHA:
        parser.error('Expected the pinned AuthzForce Core PDP CLI 21.0.1 JAR.')
    cases = json.loads((ROOT / 'results/reference_validation.json').read_text())['cases']
    # Select the first available request for each visible decision in the previously
    # shipped sample file, separately for each corpus and missing-attribute mode.
    for samples in sorted((ROOT / 'results').glob('samples_*.json')):
        dataset, mode = samples.stem[len('samples_'):].split('_')
        seen = set()
        for index, sample in enumerate(json.loads(samples.read_text()), 1):
            visible = sample['decision'].partition('{')[0]
            if visible in seen:
                continue
            seen.add(visible)
            cases.append({'id': f'{dataset}-{mode}-{index}',
                          'policy': f'policies/xacml3/{dataset.lower()}_policy_{mode}.xml',
                          'request': sample['request'], 'visibleDecision': visible})
    wire_inputs = []
    for case in cases:
        case['omittedEmptyBags'] = [key for key, value in case['request'].items() if value == []]
        wire_inputs.append({'policy': case['policy'], 'request': {
            key: value for key, value in case['request'].items() if value != []}})
    replay = subprocess.run(['node', 'experiments/replay_wire_requests.js'], input=json.dumps(wire_inputs),
                            cwd=ROOT, text=True, capture_output=True, check=True)
    for case, decision in zip(cases, json.loads(replay.stdout)):
        case['wireDecision'] = decision
    with ThreadPoolExecutor(max_workers=3) as pool:
        rows = list(pool.map(lambda case: run(args.jar, case), cases))
    print(json.dumps({'pdp': 'AuthzForce Core PDP CLI 21.0.1', 'jarSha256': SHA,
                      'observedAtUtc': datetime.now(timezone.utc).isoformat(), 'requests': len(rows), 'matches': sum(row['match'] for row in rows),
                      'corpusMatches': sum(row['corpusMatch'] for row in rows),
                      'cases': rows}, indent=2))
    return 0 if all(row['match'] for row in rows) else 1


if __name__ == '__main__':
    raise SystemExit(main())
