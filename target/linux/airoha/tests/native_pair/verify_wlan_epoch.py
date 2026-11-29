#!/usr/bin/env python3
"""Test routed WLAN admission and learning extracted from the production driver."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import subprocess


def function(source, name):
    pattern = r'^static [^;{}]+\b' + re.escape(name) + r'\([^;{}]*\)\n\{'
    matches = list(re.finditer(pattern, source, re.M))
    assert len(matches) == 1, name
    start = matches[0].start()
    position = source.index('{', start) + 1
    depth = 1
    while depth:
        depth += (source[position] == '{') - (source[position] == '}')
        position += 1
    return source[start:position] + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--orb-machine')
    parser.add_argument('--cc', default=os.environ.get('CC', 'clang'))
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    tests = Path(__file__).resolve().parent
    inputs = {}
    for name in ('airoha_ppe.c', 'airoha_eth.h'):
        path = args.source / 'drivers/net/ethernet/airoha' / name
        if args.orb_machine:
            data = subprocess.run(['orb', '-m', args.orb_machine, 'cat', str(path)],
                                  check=True, capture_output=True, timeout=30).stdout
        else:
            data = path.read_bytes()
        inputs[name] = data
    source = inputs['airoha_ppe.c'].decode()
    header = inputs['airoha_eth.h'].decode()
    begin = header.index('enum {\n\tAIROHA_FOE_STATE_INVALID,')
    ending = 'static_assert(sizeof(struct airoha_foe_entry) == PPE_ENTRY_SIZE);'
    end = header.index(ending, begin) + len(ending)
    (output / 'wlan_epoch_types.inc').write_text(header[begin:end] + '\n')
    names = ('airoha_ppe_ct_wlan_dest', 'airoha_ppe_ct_epoch_locked',
             'airoha_ppe_ct_route_wlan_epoch', 'airoha_ppe_foe_compare_entry',
             'airoha_ppe_foe_insert_entry', 'airoha_ppe_foe_flow_commit_entry')
    production = ''.join(function(source, name) for name in names)
    template = (tests / 'wlan_epoch_test.c').read_text()
    test_path = output / 'wlan_epoch_test.c'
    test_path.write_text(template)
    extracted = output / 'wlan_epoch_production.inc'
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    def run(label, content, sanitized=True, negative=False):
        extracted.write_text(content)
        binary = output / label
        command = [args.cc, '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                   '-Wno-unused-parameter', '-Wno-unused-but-set-variable',
                   '-fno-omit-frame-pointer']
        if sanitized:
            command += ['-fsanitize=address,undefined', '-fno-sanitize-recover=all']
        compiled = subprocess.run([*command, str(test_path), '-o', str(binary)],
                                  capture_output=True, text=True, timeout=60)
        (output / (label + '-build.log')).write_text(compiled.stdout + compiled.stderr)
        assert compiled.returncode == 0, compiled.stderr
        tested = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        (output / (label + '.log')).write_text(tested.stdout + tested.stderr)
        if negative:
            assert tested.returncode != 0 and 'Assertion' in tested.stderr, (label, tested)
            return tested.returncode
        assert tested.returncode == 0, tested.stderr
        match = re.fullmatch(r'PASS (\d+) routed WLAN epoch cases\s*', tested.stdout)
        assert match, tested.stdout
        return int(match[1])

    cases = run('plain', production, sanitized=False)
    assert run('sanitized', production) == cases
    mutations = {
        'skip-admission-epoch': ('if (!e->ct_bridge && !e->egress_dev) {',
                                 'if (false) {'),
        'accept-zero-bind-epoch': ('!e->ct_dest.epoch ||', 'false ||'),
        'accept-reused-wcid': ('e->ct_dest.epoch != airoha_ppe_ct_route_wlan_epoch(ppe, &e->data)',
                              '!airoha_ppe_ct_route_wlan_epoch(ppe, &e->data)'),
        'ignore-blocked-station': ('ppe->ct_wlan_blocked[band][wcid]', 'false'),
        'permit-epoch-reuse': (
            'epoch == U32_MAX || ppe->ct_wlan_blocked[band][wcid] ? 0 : epoch + 1',
            'ppe->ct_wlan_blocked[band][wcid] ? 0 : (epoch == U32_MAX ? 1 : epoch + 1)'),
        'alias-radio-epoch': ('ppe->ct_wlan_epoch[band][wcid]', 'ppe->ct_wlan_epoch[0][wcid]'),
    }
    rejected = {}
    for label, (before, after) in mutations.items():
        assert production.count(before) == 1, label
        rejected[label] = run(label, production.replace(before, after), negative=True)
    extracted.write_text(production)
    report = {
        'passed': True, 'cases': cases, 'functions': names,
        'source_sha256': {name: hashlib.sha256(data).hexdigest() for name, data in inputs.items()},
        'test_sha256': hashlib.sha256(template.encode()).hexdigest(),
        'mutations': rejected, 'sanitizers': ['address', 'undefined'],
    }
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'PASS {cases} routed WLAN epoch cases; {len(rejected)} negative controls')


if __name__ == '__main__':
    main()
