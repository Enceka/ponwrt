"""Compare an exact IPv4 TCP flow with two RAM-only native meter rates."""

import argparse
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import time


METER = '/sys/kernel/debug/ppe/test_meter'
ENTRY = re.compile(r'^([0-9a-f]+) (BND|FIN|UNB) IPv4 5T '
                   r'orig=([0-9.]+):(\d+)->([0-9.]+):(\d+) .*?data=([0-9a-f]+)', re.M)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ssh', type=Path, required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--destination', required=True)
    parser.add_argument('--source-port', type=int)
    parser.add_argument('--destination-port', type=int)
    parser.add_argument('--flows', type=int, default=1)
    parser.add_argument('--bank', type=int, choices=(0, 1), default=0)
    parser.add_argument('--rates', type=int, nargs=2, default=[100000, 200000])
    parser.add_argument('--seconds', type=int, default=15)
    parser.add_argument('--burst', type=int, default=131072)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    source = str(ipaddress.IPv4Address(args.source))
    destination = str(ipaddress.IPv4Address(args.destination))
    if not 1 <= args.flows <= 8 or not 5 <= args.seconds <= 60:
        parser.error('use 1..8 flows and 5..60 seconds per stage')
    for port in (args.source_port, args.destination_port):
        if port is not None and not 1 <= port <= 65535:
            parser.error('ports must be 1..65535')
    if not args.source_port and not args.destination_port:
        parser.error('select at least one TCP port')
    if any(not 64 <= rate <= 1000000 for rate in args.rates):
        parser.error('rates must be 64..1000000 kbit/s')
    if not 2048 <= args.burst <= 0x8000000:
        parser.error('burst must be 2048..134217728 bytes')
    args.output.mkdir(parents=True, exist_ok=False)
    events = []
    boot = None
    sequence = 0

    def board(command):
        return subprocess.check_output([str(args.ssh), command], text=True, timeout=20)

    def snapshot(label):
        nonlocal sequence, boot
        text = board('cat /proc/sys/kernel/random/boot_id; '
                     f'cat {METER}; cat /sys/kernel/debug/ppe/entries; '
                     'head -1 /proc/stat; devmem 0x1fb5016c')
        current = text.splitlines()[0]
        if boot is None:
            boot = current
        elif current != boot:
            raise ValueError('router boot changed during native meter test')
        (args.output / f'{sequence:03d}-{label}.txt').write_text(text)
        sequence += 1
        return text

    def event(command):
        board(f'echo "{command}" > {METER}')
        events.append(dict(command=command, time=time.time()))
        (args.output / 'events.json').write_text(json.dumps(events, indent=2) + '\n')

    initial = snapshot('initial')
    if 'id=126 saved=0 flows=0' not in initial:
        raise ValueError('native meter helper is missing or already owned')
    bank_match = re.search(r' bank=(\d+) ', initial)
    if args.bank != (int(bank_match[1]) if bank_match else 0):
        event(f'bank {args.bank}')
        initial = snapshot('bank-selected')
        if f'bank={args.bank} ' not in initial:
            raise ValueError('native meter bank selection did not complete')
    for state, data in re.findall(r'^[0-9a-f]+ (BND|FIN) .*?data=([0-9a-f]+)',
                                  initial, re.M):
        if (int(data, 16) >> 16) & 0xff == 126:
            raise ValueError('meter 126 is already referenced by an existing flow')
    selected = []
    for entry in ENTRY.findall(initial):
        slot, state, src, sport, dst, dport, data = entry
        if (state == 'BND' and src == source and dst == destination and
                (args.source_port is None or int(sport) == args.source_port) and
                (args.destination_port is None or int(dport) == args.destination_port)):
            if (int(data, 16) >> 16) & 0xff != 127:
                raise ValueError('selected flow already has a meter')
            selected.append(entry)
    if len(selected) != args.flows:
        raise ValueError(f'expected {args.flows} bound data flows, found {len(selected)}')
    print(json.dumps(dict(boot=boot, selected=selected)), flush=True)
    owned = False
    try:
        for stage, rate in enumerate(args.rates):
            owned = True
            event(f'rate {rate} {args.burst}')
            if stage == 0:
                for slot, state, src, sport, dst, dport, data in selected:
                    event(f'flow {slot} {src} {dst} {sport} {dport}')
            text = snapshot(f'rate-{rate}')
            if f'id=126 saved=1 flows={args.flows}' not in text:
                raise ValueError('native meter attachment count mismatch')
            for iteration in range(args.seconds):
                time.sleep(1)
                snapshot(f'rate-{rate}-{iteration}')
        event('restore')
        owned = False
        restored = snapshot('restored')
        if 'id=126 saved=0 flows=0' not in restored:
            raise ValueError('native meter restoration did not complete')
        before = re.findall(r'^parameter\d=([0-9a-f]+)$', initial, re.M)
        after = re.findall(r'^parameter\d=([0-9a-f]+)$', restored, re.M)
        if len(before) != 4 or after != before:
            raise ValueError('native meter parameters differ after restoration')
        for iteration in range(args.seconds):
            time.sleep(1)
            snapshot(f'restored-{iteration}')
        result = dict(boot_id=boot, bank=args.bank, flows=selected, rates=args.rates,
                      burst=args.burst, parameters_restored=True, events=events)
        (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result, indent=2), flush=True)
    finally:
        if owned:
            current = board('cat /proc/sys/kernel/random/boot_id').strip()
            if current == boot:
                event('restore')
                snapshot('error-restored')


if __name__ == '__main__':
    main()
