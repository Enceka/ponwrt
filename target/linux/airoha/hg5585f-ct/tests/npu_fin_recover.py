"""Inspect one active FIN-stuck TCP flow and optionally withdraw its conntrack."""

import argparse
import ipaddress
import json
import re
import shlex
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Tuple:
    source: str
    destination: str
    source_port: int
    destination_port: int

    def __post_init__(self):
        source = ipaddress.ip_address(self.source)
        destination = ipaddress.ip_address(self.destination)
        if source.version != destination.version:
            raise ValueError('source and destination families differ')
        if not all(1 <= port <= 65535 for port in
                   (self.source_port, self.destination_port)):
            raise ValueError('ports must be between 1 and 65535')
        object.__setattr__(self, 'source', str(source))
        object.__setattr__(self, 'destination', str(destination))

    def reverse(self):
        return Tuple(self.destination, self.source,
                     self.destination_port, self.source_port)

    def arguments(self):
        family = 'ipv6' if ipaddress.ip_address(self.source).version == 6 else 'ipv4'
        return ['-f', family, '-p', 'tcp', '-s', self.source,
                '-d', self.destination, '--sport', str(self.source_port),
                '--dport', str(self.destination_port)]


def fields_tuple(fields):
    return Tuple(fields['src'], fields['dst'],
                 int(fields['sport']), int(fields['dport']))


def conntrack_original(text, requested):
    matches = []
    for line in text.splitlines():
        if not re.match(r'^ipv[46]\s+\d+\s+tcp\s', line):
            continue
        fields = re.findall(r'\b(src|dst|sport|dport)=([^\s]+)', line)
        if len(fields) != 8:
            continue
        original = fields_tuple(dict(fields[:4]))
        reply = fields_tuple(dict(fields[4:]))
        if requested not in (original, reply):
            continue
        if re.search(r'\b(?:FIN_WAIT|CLOSE_WAIT|LAST_ACK|TIME_WAIT|CLOSE|SYN_SENT|SYN_RECV)\b', line):
            raise ValueError('matching TCP conntrack is not an established data flow')
        if reply != original.reverse():
            raise ValueError('this recovery tool requires an untranslated LAN flow')
        if any(int(zone) for zone in re.findall(r'\b(?:orig-|reply-)?zone=(\d+)', line)):
            raise ValueError('nonzero conntrack zones require separate handling')
        matches.append(original)
    if len(matches) != 1:
        raise ValueError(f'expected one matching TCP conntrack, found {len(matches)}')
    return matches[0]


def ppe_states(text, requested):
    states = {}
    directions = set()
    for line in text.splitlines():
        match = re.match(r'^([0-9a-f]+) (BND|FIN|UNB) IPv[46] 5T orig=(\S+)->(\S+)', line)
        if not match:
            continue
        ib1 = re.search(r'\bib1=([0-9a-f]+)\b', line)
        if not ib1 or int(ib1[1], 16) & (1 << 30):
            continue
        try:
            source, source_port = match[3].rsplit(':', 1)
            destination, destination_port = match[4].rsplit(':', 1)
            current = Tuple(source, destination, int(source_port), int(destination_port))
        except ValueError:
            continue
        if current in (requested, requested.reverse()):
            if current in directions:
                raise ValueError('duplicate hardware entries for one direction')
            directions.add(current)
            states[match[1]] = match[2]
    return states


def require_active(text, original):
    directions = set()
    for line in text.splitlines():
        fields = dict(re.findall(r'(\w+)=([^\s]+)', line))
        if fields.get('proto') != '6' or not all(key in fields for key in
                                               ('src', 'dst', 'sport', 'dport')):
            continue
        if fields_tuple(fields) not in (original, original.reverse()):
            continue
        if any(fields.get(key) != value for key, value in
               [('state', 'installed'), ('hw_mask', '3'), ('dying', '0'),
                ('closing', '0'), ('teardown', '0')]):
            raise ValueError('matching software flow is closing or not installed')
        directions.add(fields.get('dir'))
    if directions != {'original', 'reply'}:
        raise ValueError('both installed software flow directions are required')


def board(ssh, command):
    return subprocess.check_output([str(ssh), command], text=True, timeout=15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ssh', type=Path, required=True)
    parser.add_argument('--withdraw', action='store_true')
    parser.add_argument('--source-port', type=int, required=True)
    parser.add_argument('--destination-port', type=int, required=True)
    parser.add_argument('source')
    parser.add_argument('destination')
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    requested = Tuple(args.source, args.destination,
                      args.source_port, args.destination_port)
    args.output.mkdir(parents=True, exist_ok=False)

    def record(name, command):
        text = board(args.ssh, command)
        (args.output / name).write_text(text)
        return text

    model = record('board.txt', 'cat /tmp/sysinfo/board_name').strip()
    if model != 'fiberhome,hg5585f-ct':
        raise ValueError('this recovery helper requires HG5585F CT')
    boot = record('boot.txt', 'cat /proc/sys/kernel/random/boot_id').strip()
    record('p7-before.txt', 'devmem 0x1fb5016c')
    entries = record('ppe-before.txt', 'cat /sys/kernel/debug/ppe/entries')
    states = ppe_states(entries, requested)
    if 'FIN' not in states.values():
        raise ValueError('requested flow has no FIN hardware entry')
    original = conntrack_original(record('conntrack-before.txt',
        shlex.join(['conntrack', '-L'] + requested.arguments()[:2] +
                   ['-p', 'tcp', '-o', 'extended'])), requested)
    require_active(record('flowtable-before.txt', 'cat /proc/net/nf_flowtable_hw'), original)
    command = shlex.join(['conntrack', '-D'] + original.arguments())
    plan = dict(original=original.__dict__, states=states, command=command,
                withdraw=args.withdraw)
    (args.output / 'plan.json').write_text(json.dumps(plan, indent=2) + '\n')
    print(json.dumps(plan, indent=2), flush=True)
    if not args.withdraw:
        return

    current = board(args.ssh, 'cat /proc/sys/kernel/random/boot_id').strip()
    if current != boot:
        raise ValueError('boot changed before withdrawal')
    conntrack_original(board(args.ssh, shlex.join(
        ['conntrack', '-L'] + original.arguments() + ['-o', 'extended'])), original)
    require_active(board(args.ssh, 'cat /proc/net/nf_flowtable_hw'), original)
    if 'FIN' not in ppe_states(board(args.ssh, 'cat /sys/kernel/debug/ppe/entries'),
                              requested).values():
        raise ValueError('FIN entry disappeared before withdrawal')
    started = time.monotonic()
    record('withdraw.txt', command)
    for index in range(15):
        entries = record(f'ppe-after-{index}.txt', 'cat /sys/kernel/debug/ppe/entries')
        states = ppe_states(entries, requested)
        if len(states) == 2 and all(state == 'BND' for state in states.values()):
            current = record('boot-after.txt', 'cat /proc/sys/kernel/random/boot_id').strip()
            record('p7-after.txt', 'devmem 0x1fb5016c')
            result = dict(rebound=True, seconds=time.monotonic() - started,
                          same_boot=current == boot, states=states)
            (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
            print(json.dumps(result, indent=2))
            return
        time.sleep(1)
    raise RuntimeError('withdrawal completed; both BND directions did not return within 15 seconds')


if __name__ == '__main__':
    main()
