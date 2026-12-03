"""Compare default-off and enabled FIN recovery on one live RAM-only TCP flow."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ssh', type=Path, required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--destination', required=True)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--repeats', type=int, default=8)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or not 1 <= args.repeats <= 32:
        parser.error('invalid port or repeat count')
    args.output.mkdir(parents=True, exist_ok=False)
    parameter = '/sys/module/mt7915e/parameters/npu_fin_relearn'
    counter = '/sys/kernel/debug/ieee80211/phy1/mt76/npu_ppe'

    def board(command):
        return subprocess.check_output([str(args.ssh), command], text=True, timeout=15)

    initial = board(f'cat /proc/sys/kernel/random/boot_id; cat {parameter}; '
                    'test -f /etc/npu-ram-test.json && cat /etc/npu-ram-test.json; '
                    'test -z "$(ls /sys/class/mtd/mtd* 2>/dev/null)" && '
                    'test -w /sys/kernel/debug/ppe/test_fin')
    (args.output / 'initial.txt').write_text(initial)
    boot, original = initial.splitlines()[:2]
    source = args.source.lower()
    destination = args.destination.lower()
    if ':' in source:
        import ipaddress
        source = ipaddress.IPv6Address(source).exploded
        destination = ipaddress.IPv6Address(destination).exploded
    pattern = re.compile(r'^([0-9a-f]+) (BND|FIN|UNB) IPv[46] 5T orig=' +
                         re.escape(source) + r':(\d+)->' + re.escape(destination) +
                         ':' + str(args.port) + r' ', re.M)
    sequence = 0

    def snapshot(label):
        nonlocal sequence
        text = board('cat /proc/sys/kernel/random/boot_id; '
                     'cat /sys/kernel/debug/ppe/entries; cat /proc/net/nf_flowtable_hw; '
                     f'cat {counter}; conntrack -L -p tcp 2>/dev/null; '
                     'head -1 /proc/stat; devmem 0x1fb5016c; '
                     'echo FIN_REBINDS; cat /sys/kernel/debug/ppe/test_fin_rebind')
        (args.output / f'{sequence:03d}-{label}.txt').write_text(text)
        sequence += 1
        if text.splitlines()[0] != boot:
            raise ValueError('boot changed during FIN recovery test')
        return text, pattern.findall(text)

    text, matches = snapshot('before')
    count_pattern = re.compile(r'^FIN_REBINDS\n(\d+)$', re.M)
    before_count = count_pattern.search(text)
    if not before_count:
        raise ValueError('RAM backend commit counter is missing')
    before_count = int(before_count[1])
    bound = [entry for entry in matches if entry[1] == 'BND']
    if not bound:
        raise ValueError('no bound live data-direction entry; start an upload first')
    selected, unused_state, source_port = bound[0]
    request = f'{selected} {int(source_port)} {args.port}'
    results = []

    def inject():
        board(f'echo "{request}" > /sys/kernel/debug/ppe/test_fin')

    def selected_state(entries):
        states = [state for slot, state, port in entries
                  if slot == selected and port == source_port]
        return states[0] if len(states) == 1 else 'missing'

    try:
        board(f'echo N > {parameter}')
        inject()
        disabled_started = time.monotonic()
        disabled_fin_seen = False
        disabled_bound_seconds = None
        for index in range(60):
            text, matches = snapshot(f'disabled-{index}')
            state = selected_state(matches)
            if state == 'FIN':
                disabled_fin_seen = True
            elif state == 'BND':
                disabled_bound_seconds = time.monotonic() - disabled_started
                break
            time.sleep(.1)
        if not disabled_fin_seen:
            raise ValueError('disabled control did not observe the injected FIN state')
        if disabled_bound_seconds is not None:
            inject()
        board(f'echo Y > {parameter}')
        started = time.monotonic()
        for attempt in range(30):
            text, matches = snapshot(f'enabled-{attempt}')
            if selected_state(matches) == 'BND':
                results.append(dict(event='enable', seconds=time.monotonic() - started))
                break
            time.sleep(.5)
        else:
            raise ValueError('enabled recovery did not bind the selected flow')
        for iteration in range(args.repeats):
            inject()
            started = time.monotonic()
            for attempt in range(20):
                text, matches = snapshot(f'repeat-{iteration}-{attempt}')
                if selected_state(matches) == 'BND':
                    results.append(dict(event=f'inject-{iteration}',
                                        seconds=time.monotonic() - started))
                    break
                time.sleep(.5)
            else:
                raise ValueError(f'repeated recovery {iteration} did not bind')
            time.sleep(1)
        result = dict(boot_id=boot, slot=selected, source=args.source,
                      destination=args.destination, source_port=int(source_port),
                      destination_port=args.port, disabled_fin_seen=disabled_fin_seen,
                      disabled_bound_seconds=disabled_bound_seconds,
                      recovery_events=results, original_parameter=original)
        after_count = int(count_pattern.search(text)[1])
        if after_count - before_count < len(results):
            raise ValueError('the guarded backend did not commit every selected recovery')
        result.update(backend_rebind_before=before_count, backend_rebind_after=after_count)
        (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result, indent=2), flush=True)
    finally:
        board(f'echo {original} > {parameter}')
        snapshot('final')


if __name__ == '__main__':
    main()
