#!/usr/bin/env python3
"""Verify CT wired UDP hardware teardown or exercise fresh default-table flows."""
import argparse
import json
import re
import time

from test_ifc_limit import neighbours
from test_ifc_live import check, remote, status
from test_ifc_policy import LAN, NAT, WAN, bindings


TABLE = 'ct_ifc_lifecycle'
PORT = 47789


def create_table(ports):
    sources = ', '.join(map(str, ports))
    command = f"""nft -f - <<'END'
create table inet {TABLE} {{
    flowtable lab {{
        hook ingress priority -1;
        devices = {{ lan1, lan4 }};
        flags offload;
        counter;
    }}
    chain lab_forward {{
        type filter hook forward priority -1;
        ct state established ct original ip saddr {LAN} ct original ip daddr {WAN} meta l4proto udp ct original proto-src {{ {sources} }} ct original proto-dst {PORT} counter flow add @lab
    }}
}}
END"""
    remote(command.replace('nft -f', 'nft -c -f'))
    remote(command)


def snapshot():
    return remote(f"""awk '$3 == "udp" && index($0, "src={LAN} dst={WAN} ") && index($0, " dport={PORT} ")' /proc/net/nf_conntrack &&
        awk '/ BND / && index($0, "{WAN}:{PORT}")' entries""").splitlines()


def udp_state(lines):
    rows = [line for line in lines if ' BND ' in line and re.search(r'\bib1=[67][0-9a-fA-F]{7}\b', line)]
    hardware = set()
    software = set()
    for line in lines:
        if 'OFFLOAD]' not in line or not re.search(r'\budp\s+17\b', line):
            continue
        legs = re.findall(r'\bsrc=(\S+) dst=(\S+) sport=(\d+) dport=(\d+)\b', line)
        if len(legs) != 2 or legs[0][:2] != (LAN, WAN) or legs[0][3] != str(PORT):
            continue
        local = int(legs[0][2])
        if legs[1][:3] != (WAN, NAT, str(PORT)):
            continue
        target = hardware if '[HW_OFFLOAD]' in line else software
        target.add((local, int(legs[1][3])))
    return rows, hardware, software


def observe(phase, ports, mapping):
    rows, hardware, software = udp_state(snapshot())
    bound = [len(bindings(rows, port, mapping[index], PORT)) if index in mapping else 0
             for index, port in enumerate(ports)]
    expected = {(port, mapping.get(index)) for index, port in enumerate(ports)}
    hardware &= expected
    software &= expected
    target = 0 if phase == 'removed' else 2
    print(json.dumps(dict(phase=phase, hardware=len(hardware), bindings=sum(bound),
                          software_only=sorted(port for port, _ in software - hardware),
                          missing_hw=sorted(port for port, _ in expected - hardware) if target else [],
                          unexpected=[port for port, count in zip(ports, bound) if count != target])), flush=True)
    return len(hardware), sum(bound)


def exercise(phase, ports):
    with neighbours(ports) as (mapping, replies, errors):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            time.sleep(.4)
            check(not errors, errors)
            if min(replies) >= 50 and observe(phase, ports, mapping) == (len(ports), 2 * len(ports)):
                return mapping
        raise RuntimeError(f'{phase} failed to bind both directions')


def run(fresh_batches=0):
    state = status()
    check(state['ready'] and not any(state[key] for key in ('active', 'arming', 'isolated')), state)
    check(TABLE not in remote('nft list tables'), 'lab table already present')
    lines = snapshot()
    used = set(map(int, re.findall(r'\bsport=(\d+)', '\n'.join(lines))))
    if fresh_batches:
        used.update(map(int, re.findall(rf'{re.escape(LAN)}:(\d+)', '\n'.join(lines))))
        count = 50 * fresh_batches
        ports = [port for port in range(48000, 49000) if port not in used][:count]
        check(len(ports) == count, 'wait for previous UDP sessions to expire')
        for offset in range(0, count, 50):
            exercise(f'fresh{offset}', ports[offset:offset + 50])
        print(json.dumps(dict(passed=True, connections=count)))
        return
    check(not any(' BND ' in line or 'OFFLOAD]' in line for line in lines), 'lab endpoint busy')
    ports = [port for port in range(48000, 49000) if port not in used][:80]
    check(len(ports) == 80, 'need 80 fresh ports')
    create_table(ports[:16])
    try:
        mapping = exercise('isolated', ports[:16])
        rule = remote(f'nft list chain inet {TABLE} lab_forward')
        check(re.search(r'counter packets [1-9]', rule), 'isolated table unused')
    finally:
        remote(f'nft delete table inet {TABLE}')
    deadline = time.monotonic() + 3
    while observe('removed', ports[:16], mapping) != (0, 0):
        check(time.monotonic() < deadline, 'PPE bindings survived flowtable removal')
        time.sleep(.2)
    exercise('default', ports[16:])
    print(json.dumps(dict(passed=True, retired=16, fresh=64)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fresh-batches', type=int, choices=range(1, 17), default=0,
                        help='test batches of 50 new UDP flows without modifying the flowtable')
    run(**vars(parser.parse_args()))
